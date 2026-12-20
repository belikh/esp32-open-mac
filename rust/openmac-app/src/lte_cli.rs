//! Compact, strictly RX-only `lte` CLI handler for `openmac-app`.
//!
//! Keeps `openmac_cli`'s stack frame small by placing large capture/protocol
//! buffers in Octal PSRAM (with internal heap fallback only for small structs)
//! and running the real-crypto `lte loopback` self-test on a short-lived task.
//!
//! Cellular RF transmission is never performed here (`tx-lab` stays off).

#[cfg(openmac_has_app_bindings)]
pub mod device {
    use crate::bindings;
    use crate::util::{atoi, calloc, free, pd_ms_to_ticks, printf, strcmp, strlen, SyncCell};
    use core::ffi::{c_char, c_int, c_uint, c_ulong, c_ulonglong, c_void};
    use core::mem;
    use core::ptr;
    use core::slice;
    use core::sync::atomic::{AtomicBool, Ordering};
    use openmac_lte::sim::{zeroize, SimProfile};
    use openmac_lte::sim_adapter::{SimCrypto, SoftUsim};
    use openmac_lte::stack::loopback::{
        decode_ipv4_tcp, decode_ipv4_udp, encode_ipv4_tcp, encode_ipv4_udp, FakeEnodeB,
        FakeEnodeBConfig, TcpHeader, TCP_ACK, TCP_FIN, TCP_PSH, TCP_SYN,
    };
    use openmac_lte::stack::traits::IpSink;
    use openmac_lte::stack::ue::{LteUe, UeConfig, UeState, MAX_IP_FRAME_LEN};
    use openmac_lte::{LteError, LteResult};

    const MALLOC_CAP_SPIRAM: u32 = 1 << 10;
    const MALLOC_CAP_INTERNAL: u32 = 1 << 11;
    const MALLOC_CAP_8BIT: u32 = 1 << 2;

    const LOOPBACK_TASK_STACK: u32 = 12_288;
    const LOOPBACK_QUEUE_CAP: usize = 512;
    const LOOPBACK_UDP_LEN: usize = 200;

    extern "C" {
        fn heap_caps_calloc(nmemb: usize, size: usize, caps: u32) -> *mut c_void;
        fn heap_caps_get_free_size(caps: u32) -> usize;
        fn heap_caps_get_largest_free_block(caps: u32) -> usize;
        fn uxTaskGetStackHighWaterMark(xTask: bindings::TaskHandle_t) -> bindings::UBaseType_t;
    }

    static S_SIM_PROFILE: SyncCell<Option<SimProfile>> = SyncCell::new(None);
    static S_LOOPBACK_DONE: AtomicBool = AtomicBool::new(false);
    static S_LOOPBACK_RUNNING: AtomicBool = AtomicBool::new(false);

    #[inline]
    unsafe fn alloc_psram_only(nmemb: usize, size: usize) -> *mut c_void {
        heap_caps_calloc(nmemb, size, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT)
    }

    #[inline]
    unsafe fn alloc_psram_or_heap(nmemb: usize, size: usize) -> *mut c_void {
        let p = alloc_psram_only(nmemb, size);
        if !p.is_null() {
            p
        } else {
            calloc(nmemb, size)
        }
    }

    #[inline]
    fn stack_hwm_bytes() -> u32 {
        unsafe { uxTaskGetStackHighWaterMark(ptr::null_mut()) as u32 }
    }

    unsafe fn print_c_slice(bytes: &[u8], buf: &mut [u8; 65]) -> *const c_char {
        let n = bytes.len().min(buf.len() - 1);
        buf[..n].copy_from_slice(&bytes[..n]);
        buf[n] = 0;
        buf.as_ptr() as *const c_char
    }

    unsafe fn print_sim_status() {
        let slot = &*S_SIM_PROFILE.get();
        let Some(p) = slot.as_ref() else {
            printf(c"lte sim: loaded=0 (RAM-only, no profile loaded)\n".as_ptr());
            return;
        };
        let mut imsi_c = [0u8; 65];
        let mut apn_c = [0u8; 65];
        let mut iccid_c = [0u8; 65];
        let mut mcc_c = [0u8; 65];
        let mut mnc_c = [0u8; 65];
        printf(
            c"lte sim: loaded=1 imsi=%s plmn=%s-%s amf=%02x%02x sqn=0x%012llx apn=%s iccid=%s k=<redacted> opc=<redacted>\n"
                .as_ptr(),
            print_c_slice(p.imsi_str().as_bytes(), &mut imsi_c),
            print_c_slice(p.plmn.mcc_str().as_bytes(), &mut mcc_c),
            print_c_slice(p.plmn.mnc_str().as_bytes(), &mut mnc_c),
            p.amf[0] as c_uint,
            p.amf[1] as c_uint,
            p.sqn as c_ulonglong,
            if p.apn_str().is_empty() {
                c"-".as_ptr()
            } else {
                print_c_slice(p.apn_str().as_bytes(), &mut apn_c)
            },
            if p.iccid_str().is_empty() {
                c"-".as_ptr()
            } else {
                print_c_slice(p.iccid_str().as_bytes(), &mut iccid_c)
            },
        );
    }

    #[inline(never)]
    unsafe fn cli_handle_lte_status() {
        let (res_start, res_end) = openmac_sdr::runtime::reserved_bank_range();
        let res_kib = (res_end.saturating_sub(res_start)) / 1024;
        let ring_ready = (res_end.saturating_sub(res_start)) >= 128 * 1024;
        let sim_loaded = (*S_SIM_PROFILE.get()).is_some();
        let free_int = heap_caps_get_free_size(MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT);
        let largest_int = heap_caps_get_largest_free_block(MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT);
        let free_psram = heap_caps_get_free_size(MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
        printf(
            c"lte: sdr_ring=%s reserved=0x%08lx..0x%08lx (%lu KiB) sim_loaded=%d tx_enabled=0 (rx-only)\n"
                .as_ptr(),
            if ring_ready {
                c"enabled".as_ptr()
            } else {
                c"disabled".as_ptr()
            },
            res_start as c_ulong,
            res_end as c_ulong,
            res_kib as c_ulong,
            if sim_loaded { 1 } else { 0 } as c_int,
        );
        printf(
            c"lte: free_int=%lu largest_int=%lu free_psram=%lu cli_hwm=%lu\n".as_ptr(),
            free_int as c_ulong,
            largest_int as c_ulong,
            free_psram as c_ulong,
            stack_hwm_bytes() as c_ulong,
        );
    }

    #[inline(never)]
    unsafe fn cli_handle_lte_sim(argc: usize, argv: &[*mut c_char; 8]) {
        if argc < 3 || strcmp(argv[2], c"status".as_ptr()) == 0 {
            print_sim_status();
            return;
        }
        if strcmp(argv[2], c"clear".as_ptr()) == 0 {
            let old = (*S_SIM_PROFILE.get()).take();
            drop(old);
            printf(c"lte sim: cleared (zeroised in RAM)\n".as_ptr());
            return;
        }
        if strcmp(argv[2], c"load".as_ptr()) == 0 {
            if argc < 4 {
                printf(
                    c"usage: lte sim load <k=v[,k=v...]> (RAM-only; required: imsi, plmn, k, opc|op)\n"
                        .as_ptr(),
                );
                return;
            }
            let mut kv_buf = [0u8; 192];
            let mut pos = 0usize;
            for arg_ptr in argv.iter().take(argc).skip(3) {
                let len = strlen(*arg_ptr);
                let src = slice::from_raw_parts(*arg_ptr as *const u8, len);
                for &b in src {
                    if pos >= kv_buf.len() {
                        zeroize(&mut kv_buf);
                        zeroize_cli_args(argc, argv, 3);
                        printf(c"lte sim load err: profile text too long (max 192 B)\n".as_ptr());
                        return;
                    }
                    kv_buf[pos] = if b == b',' || b == b';' { b'\n' } else { b };
                    pos += 1;
                }
                if pos < kv_buf.len() {
                    kv_buf[pos] = b'\n';
                    pos += 1;
                }
            }
            // Scrub raw key material from the CLI input buffer immediately.
            zeroize_cli_args(argc, argv, 3);

            let parsed = core::str::from_utf8(&kv_buf[..pos])
                .map_err(|_| LteError::ParseError)
                .and_then(SimProfile::parse_kv);
            zeroize(&mut kv_buf);

            match parsed {
                Ok(prof) => {
                    *S_SIM_PROFILE.get() = Some(prof);
                    print_sim_status();
                }
                Err(e) => {
                    printf(
                        c"lte sim load err: %s\n".as_ptr(),
                        lte_err_name(e),
                    );
                }
            }
            return;
        }
        printf(c"usage: lte sim status | load <kv> | clear\n".as_ptr());
    }

    unsafe fn zeroize_cli_args(argc: usize, argv: &[*mut c_char; 8], start_idx: usize) {
        for arg_ptr in argv.iter().take(argc).skip(start_idx) {
            if !arg_ptr.is_null() {
                let len = strlen(*arg_ptr);
                let s = slice::from_raw_parts_mut(*arg_ptr as *mut u8, len);
                zeroize(s);
            }
        }
    }

    fn lte_err_name(e: LteError) -> *const c_char {
        match e {
            LteError::InvalidArg => c"invalid_arg".as_ptr(),
            LteError::BufferTooShort => c"buffer_too_short".as_ptr(),
            LteError::BufferTooSmall => c"buffer_too_small".as_ptr(),
            LteError::CrcMismatch => c"crc_mismatch".as_ptr(),
            LteError::AuthFailed => c"auth_failed".as_ptr(),
            LteError::SqnSyncFailure => c"sqn_sync_failure".as_ptr(),
            LteError::Unsupported => c"unsupported".as_ptr(),
            LteError::NotFound => c"not_found".as_ptr(),
            LteError::InvalidState => c"invalid_state".as_ptr(),
            LteError::ParseError => c"parse_error".as_ptr(),
        }
    }

    #[repr(C)]
    struct LoopbackSink {
        dl_buf: [u8; LOOPBACK_QUEUE_CAP],
        dl_len: usize,
        dl_ready: bool,
        ul_buf: [u8; LOOPBACK_QUEUE_CAP],
        ul_len: usize,
        ul_ready: bool,
    }

    impl IpSink for LoopbackSink {
        fn on_dl_ipv4(&mut self, packet: &[u8]) -> LteResult<()> {
            if packet.len() > self.dl_buf.len() {
                return Err(LteError::BufferTooSmall);
            }
            self.dl_buf[..packet.len()].copy_from_slice(packet);
            self.dl_len = packet.len();
            self.dl_ready = true;
            Ok(())
        }

        fn poll_ul_ipv4(&mut self, out: &mut [u8]) -> LteResult<Option<usize>> {
            if !self.ul_ready {
                return Ok(None);
            }
            if out.len() < self.ul_len {
                return Err(LteError::BufferTooSmall);
            }
            out[..self.ul_len].copy_from_slice(&self.ul_buf[..self.ul_len]);
            let n = self.ul_len;
            self.ul_ready = false;
            self.ul_len = 0;
            Ok(Some(n))
        }
    }

    struct LoopbackSummary {
        ok: bool,
        resync: bool,
        detach: bool,
        udp_bytes: usize,
        tcp_bytes: usize,
        elapsed_ms: u32,
        hwm_bytes: u32,
        fail_stage: *const c_char,
    }

    impl LoopbackSummary {
        const fn fail(stage: *const c_char) -> Self {
            Self {
                ok: false,
                resync: false,
                detach: false,
                udp_bytes: 0,
                tcp_bytes: 0,
                elapsed_ms: 0,
                hwm_bytes: 0,
                fail_stage: stage,
            }
        }
    }

    unsafe fn build_autn(
        m: &openmac_lte::sim::Milenage,
        rand: &[u8; 16],
        sqn: u64,
        amf: &[u8; 2],
    ) -> [u8; 16] {
        let sqn_b = openmac_lte::sim::sqn_to_bytes(sqn);
        let keys = m.f2345(rand);
        let mac_a = m.f1(rand, &sqn_b, amf);
        let mut autn = [0u8; 16];
        for i in 0..6 {
            autn[i] = sqn_b[i] ^ keys.ak[i];
        }
        autn[6..8].copy_from_slice(amf);
        autn[8..16].copy_from_slice(&mac_a);
        autn
    }

    unsafe fn pump_loopback(
        ue: &mut LteUe,
        enb: &mut FakeEnodeB,
        sec: &SimCrypto,
        usim: &mut SoftUsim,
        sink: &mut LoopbackSink,
        frame: &mut [u8; 400],
    ) -> LteResult<()> {
        for _ in 0..160 {
            let mut moved = false;
            while let Some(len) = ue.poll_ul_mac_pdu(sec, sink, frame, 140)? {
                enb.on_ul_mac_pdu(&frame[..len], sec, sec)?;
                moved = true;
            }
            while let Some(len) = enb.poll_dl_mac_pdu(frame)? {
                ue.on_dl_mac_pdu(&frame[..len], sec, sec, usim, sink)?;
                moved = true;
            }
            if !moved {
                break;
            }
        }
        Ok(())
    }

    unsafe fn run_loopback_inner(summary: &mut LoopbackSummary) {
        let t0_us = bindings::esp_timer_get_time();

        // Explicit public 3GPP TS 35.207 V19.0.0 Test Set 1 lab test vector (NOT a real subscriber SIM).
        let profile_kv = "\
            imsi=001010123456789\n\
            plmn=001-01\n\
            k=465b5ce8b199b49faa5f0a2ee238a6bc\n\
            op=cdc202d5123e20f62b6d676ac72cb318\n\
            amf=b9b9\n\
            sqn=0xff9bb4d0b607\n\
            apn=internet\n";
        let Ok(profile) = SimProfile::parse_kv(profile_kv) else {
            *summary = LoopbackSummary::fail(c"profile_parse".as_ptr());
            return;
        };

        let ue_ptr = alloc_psram_or_heap(1, mem::size_of::<LteUe>()) as *mut LteUe;
        let enb_ptr = alloc_psram_or_heap(1, mem::size_of::<FakeEnodeB>()) as *mut FakeEnodeB;
        let sink_ptr = alloc_psram_or_heap(1, mem::size_of::<LoopbackSink>()) as *mut LoopbackSink;
        let pkt_ptr = alloc_psram_or_heap(1, MAX_IP_FRAME_LEN) as *mut u8;
        let frame_ptr = alloc_psram_or_heap(1, 400) as *mut [u8; 400];
        if ue_ptr.is_null()
            || enb_ptr.is_null()
            || sink_ptr.is_null()
            || pkt_ptr.is_null()
            || frame_ptr.is_null()
        {
            if !ue_ptr.is_null() { free(ue_ptr as *mut c_void); }
            if !enb_ptr.is_null() { free(enb_ptr as *mut c_void); }
            if !sink_ptr.is_null() { free(sink_ptr as *mut c_void); }
            if !pkt_ptr.is_null() { free(pkt_ptr as *mut c_void); }
            if !frame_ptr.is_null() { free(frame_ptr as *mut c_void); }
            *summary = LoopbackSummary::fail(c"oom".as_ptr());
            return;
        }

        let res: Result<(), *const c_char> = (|| {
            let net_mil = profile.to_milenage();
            let rand = [
                0x23, 0x55, 0x3c, 0xbe, 0x96, 0x37, 0xa8, 0x9d, 0x21, 0x8a, 0xe6, 0x4d, 0xae,
                0x47, 0xbf, 0x35,
            ];
            let sqn_ms = profile.sqn;
            let sqn_stale = sqn_ms - 0x0107;
            let sqn_fresh = sqn_ms + 0x0019;
            let autn_stale = build_autn(&net_mil, &rand, sqn_stale, &profile.amf);
            let autn_fresh = build_autn(&net_mil, &rand, sqn_fresh, &profile.amf);
            let exp_auts = net_mil.build_auts(&rand, sqn_ms);
            let exp_f = net_mil.f2345(&rand);

            let mut cfg = FakeEnodeBConfig::lab_default();
            cfg.simulate_sqn_mismatch_once = true;
            cfg.rand_challenge = rand;
            cfg.autn_stale = autn_stale;
            cfg.autn_fresh = autn_fresh;
            cfg.expected_res = exp_f.res;
            cfg.expected_res_len = 8;
            cfg.expected_auts = exp_auts;
            cfg.ck = exp_f.ck;
            cfg.ik = exp_f.ik;
            cfg.sqn_xor_ak.copy_from_slice(&autn_fresh[0..6]);

            let ue_cfg = UeConfig::default()
                .with_apn(b"internet")
                .map_err(|_| c"ue_cfg".as_ptr())?;
            LteUe::init_in_place(ue_ptr, ue_cfg);
            FakeEnodeB::init_in_place(enb_ptr, cfg);
            let ue = &mut *ue_ptr;
            let enb = &mut *enb_ptr;
            let sink = &mut *sink_ptr;
            let pkt = slice::from_raw_parts_mut(pkt_ptr, MAX_IP_FRAME_LEN);
            let frame = &mut *frame_ptr;
            let mut usim = SoftUsim::from_profile(&profile);
            let sec = SimCrypto;

            // 1. Cell selection from real UPER SIB1/SIB2.
            let mut s1 = [0u8; 64];
            let mut s2 = [0u8; 64];
            let (mib, l1, l2) = enb
                .broadcast_sibs(&mut s1, &mut s2)
                .map_err(|_| c"sib_encode".as_ptr())?;
            ue.select_cell(mib, &s1[..l1], &s2[..l2])
                .map_err(|_| c"select_cell".as_ptr())?;

            // 2. RRC Connection Request + RAR.
            let mlen = ue
                .build_rrc_connection_request(frame)
                .map_err(|_| c"rrc_req".as_ptr())?;
            enb.on_ul_mac_pdu(&frame[..mlen], &sec, &sec)
                .map_err(|_| c"enb_rrc_req".as_ptr())?;
            let rar = enb.take_pending_rar().ok_or(c"rar_missing".as_ptr())?;
            ue.on_rar(&rar, Some(7)).map_err(|_| c"ue_rar".as_ptr())?;

            // 3. Full real-crypto attach with AUTS resync.
            pump_loopback(ue, enb, &sec, &mut usim, sink, frame)
                .map_err(|_| c"attach_pump".as_ptr())?;
            if ue.auth_sync_failures() != 1 || !enb.resync_received || !enb.is_attached() {
                return Err(c"attach_verify".as_ptr());
            }
            let bearer = ue.bearer().ok_or(c"bearer_missing".as_ptr())?;
            if ue.state() != UeState::Attached(bearer) || usim.sqn() != sqn_fresh {
                return Err(c"attach_state".as_ptr());
            }
            summary.resync = true;

            // 4. Real IPv4/UDP echo (200 B payload forces multi-segment RLC AM over encrypted DRB1).
            let ue_ip = bearer.ipv4;
            let peer_ip = [10, 45, 0, 1];
            let mut udp_pay = [0u8; LOOPBACK_UDP_LEN];
            for (i, b) in udp_pay.iter_mut().enumerate() {
                *b = ((i * 11) ^ 0x5a) as u8;
            }
            let ulen = encode_ipv4_udp(ue_ip, peer_ip, 50000, 5353, &udp_pay, pkt)
                .map_err(|_| c"udp_enc".as_ptr())?;
            sink.ul_buf[..ulen].copy_from_slice(&pkt[..ulen]);
            sink.ul_len = ulen;
            sink.ul_ready = true;
            pump_loopback(ue, enb, &sec, &mut usim, sink, frame)
                .map_err(|_| c"udp_pump".as_ptr())?;
            if !sink.dl_ready {
                return Err(c"udp_missing".as_ptr());
            }
            let rx_udp = decode_ipv4_udp(&sink.dl_buf[..sink.dl_len])
                .map_err(|_| c"udp_dec".as_ptr())?;
            if rx_udp.payload != udp_pay.as_slice() {
                return Err(c"udp_mismatch".as_ptr());
            }
            sink.dl_ready = false;
            summary.udp_bytes = udp_pay.len();

            // 5. Real IPv4/TCP 3-way handshake, payload echo, and FIN+ACK close.
            let syn_len = encode_ipv4_tcp(
                ue_ip,
                peer_ip,
                TcpHeader {
                    src_port: 49152,
                    dst_port: 8080,
                    seq: 1000,
                    ack: 0,
                    flags: TCP_SYN,
                    window: 4096,
                },
                &[],
                pkt,
            )
            .map_err(|_| c"tcp_syn_enc".as_ptr())?;
            sink.ul_buf[..syn_len].copy_from_slice(&pkt[..syn_len]);
            sink.ul_len = syn_len;
            sink.ul_ready = true;
            pump_loopback(ue, enb, &sec, &mut usim, sink, frame)
                .map_err(|_| c"tcp_syn_pump".as_ptr())?;
            if !sink.dl_ready {
                return Err(c"tcp_synack_missing".as_ptr());
            }
            let syn_ack = decode_ipv4_tcp(&sink.dl_buf[..sink.dl_len])
                .map_err(|_| c"tcp_synack_dec".as_ptr())?;
            if syn_ack.header.flags != (TCP_SYN | TCP_ACK) || syn_ack.header.ack != 1001 {
                return Err(c"tcp_synack_bad".as_ptr());
            }
            sink.dl_ready = false;
            let server_ack = syn_ack.header.seq.wrapping_add(1);

            let ack_len = encode_ipv4_tcp(
                ue_ip,
                peer_ip,
                TcpHeader {
                    src_port: 49152,
                    dst_port: 8080,
                    seq: 1001,
                    ack: server_ack,
                    flags: TCP_ACK,
                    window: 4096,
                },
                &[],
                pkt,
            )
            .map_err(|_| c"tcp_ack_enc".as_ptr())?;
            sink.ul_buf[..ack_len].copy_from_slice(&pkt[..ack_len]);
            sink.ul_len = ack_len;
            sink.ul_ready = true;
            pump_loopback(ue, enb, &sec, &mut usim, sink, frame)
                .map_err(|_| c"tcp_ack_pump".as_ptr())?;

            let tcp_msg = b"openmac-lte real-crypto ts35.207 tcp echo!";
            let dlen = encode_ipv4_tcp(
                ue_ip,
                peer_ip,
                TcpHeader {
                    src_port: 49152,
                    dst_port: 8080,
                    seq: 1001,
                    ack: server_ack,
                    flags: TCP_PSH | TCP_ACK,
                    window: 4096,
                },
                tcp_msg,
                pkt,
            )
            .map_err(|_| c"tcp_data_enc".as_ptr())?;
            sink.ul_buf[..dlen].copy_from_slice(&pkt[..dlen]);
            sink.ul_len = dlen;
            sink.ul_ready = true;
            pump_loopback(ue, enb, &sec, &mut usim, sink, frame)
                .map_err(|_| c"tcp_data_pump".as_ptr())?;
            if !sink.dl_ready {
                return Err(c"tcp_echo_missing".as_ptr());
            }
            let echo = decode_ipv4_tcp(&sink.dl_buf[..sink.dl_len])
                .map_err(|_| c"tcp_echo_dec".as_ptr())?;
            if echo.header.flags != (TCP_PSH | TCP_ACK)
                || echo.payload != tcp_msg.as_slice()
                || echo.header.ack != 1001 + tcp_msg.len() as u32
            {
                return Err(c"tcp_echo_bad".as_ptr());
            }
            sink.dl_ready = false;
            summary.tcp_bytes = tcp_msg.len();

            let flen = encode_ipv4_tcp(
                ue_ip,
                peer_ip,
                TcpHeader {
                    src_port: 49152,
                    dst_port: 8080,
                    seq: 1001 + tcp_msg.len() as u32,
                    ack: echo.header.seq.wrapping_add(tcp_msg.len() as u32),
                    flags: TCP_FIN | TCP_ACK,
                    window: 4096,
                },
                &[],
                pkt,
            )
            .map_err(|_| c"tcp_fin_enc".as_ptr())?;
            sink.ul_buf[..flen].copy_from_slice(&pkt[..flen]);
            sink.ul_len = flen;
            sink.ul_ready = true;
            pump_loopback(ue, enb, &sec, &mut usim, sink, frame)
                .map_err(|_| c"tcp_fin_pump".as_ptr())?;
            if !sink.dl_ready {
                return Err(c"tcp_finack_missing".as_ptr());
            }
            let fin_ack = decode_ipv4_tcp(&sink.dl_buf[..sink.dl_len])
                .map_err(|_| c"tcp_finack_dec".as_ptr())?;
            if fin_ack.header.flags != (TCP_FIN | TCP_ACK) {
                return Err(c"tcp_finack_bad".as_ptr());
            }
            sink.dl_ready = false;

            // 6. Clean security-protected DetachRequest.
            ue.initiate_detach(false, &sec, &sec)
                .map_err(|_| c"detach_init".as_ptr())?;
            pump_loopback(ue, enb, &sec, &mut usim, sink, frame)
                .map_err(|_| c"detach_pump".as_ptr())?;
            if !enb.detach_received {
                return Err(c"detach_missing".as_ptr());
            }
            summary.detach = true;
            Ok(())
        })();

        // Drop in-place to zeroise all UE/eNodeB keys before freeing heap/PSRAM memory.
        ptr::drop_in_place(ue_ptr);
        ptr::drop_in_place(enb_ptr);
        free(ue_ptr as *mut c_void);
        free(enb_ptr as *mut c_void);
        free(sink_ptr as *mut c_void);
        free(pkt_ptr as *mut c_void);
        free(frame_ptr as *mut c_void);

        summary.elapsed_ms = (bindings::esp_timer_get_time().saturating_sub(t0_us) / 1000) as u32;
        summary.hwm_bytes = stack_hwm_bytes();
        match res {
            Ok(()) => summary.ok = true,
            Err(stage) => {
                summary.ok = false;
                summary.fail_stage = stage;
            }
        }
    }

    unsafe extern "C" fn lte_loopback_task(arg: *mut c_void) {
        let summary = &mut *(arg as *mut LoopbackSummary);
        run_loopback_inner(summary);
        S_LOOPBACK_DONE.store(true, Ordering::Release);
        bindings::vTaskDelete(ptr::null_mut());
    }

    #[inline(never)]
    unsafe fn cli_handle_lte_loopback() {
        if S_LOOPBACK_RUNNING.swap(true, Ordering::AcqRel) {
            printf(c"lte loopback: already running\n".as_ptr());
            return;
        }
        let summary_ptr = calloc(1, mem::size_of::<LoopbackSummary>()) as *mut LoopbackSummary;
        if summary_ptr.is_null() {
            S_LOOPBACK_RUNNING.store(false, Ordering::Release);
            printf(c"lte loopback: FAIL (oom)\n".as_ptr());
            return;
        }
        ptr::write(summary_ptr, LoopbackSummary::fail(c"not_started".as_ptr()));
        S_LOOPBACK_DONE.store(false, Ordering::Release);

        let core_id = if cfg!(openmac_target_esp32s3) {
            1
        } else {
            bindings::APP_TSK_NO_AFFINITY
        };
        let created = bindings::xTaskCreatePinnedToCore(
            Some(lte_loopback_task),
            c"lte_loop".as_ptr(),
            LOOPBACK_TASK_STACK,
            summary_ptr as *mut c_void,
            4,
            ptr::null_mut(),
            core_id,
        );
        if created != bindings::APP_PD_PASS {
            let largest = heap_caps_get_largest_free_block(MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT);
            free(summary_ptr as *mut c_void);
            S_LOOPBACK_RUNNING.store(false, Ordering::Release);
            printf(
                c"lte loopback: FAIL (task create failed, largest_int=%lu need=%lu)\n".as_ptr(),
                largest as c_ulong,
                LOOPBACK_TASK_STACK as c_ulong,
            );
            return;
        }

        let mut waited_ms = 0u32;
        while !S_LOOPBACK_DONE.load(Ordering::Acquire) && waited_ms < 10_000 {
            bindings::vTaskDelay(pd_ms_to_ticks(10).max(1));
            waited_ms += 10;
        }
        if !S_LOOPBACK_DONE.load(Ordering::Acquire) {
            printf(c"lte loopback: FAIL (timeout after %lu ms)\n".as_ptr(), waited_ms as c_ulong);
            // Leave S_LOOPBACK_RUNNING set so `summary_ptr` is not freed while the task runs.
            return;
        }
        bindings::vTaskDelay(pd_ms_to_ticks(20).max(2));

        let s = &*summary_ptr;
        if s.ok {
            printf(
                c"lte loopback: PASS (ts35.207-set1 lab vector) dt=%lu ms resync=%d udp=%lu B tcp=%lu B detach=%d task_hwm=%lu cli_hwm=%lu\n"
                    .as_ptr(),
                s.elapsed_ms as c_ulong,
                s.resync as c_int,
                s.udp_bytes as c_ulong,
                s.tcp_bytes as c_ulong,
                s.detach as c_int,
                s.hwm_bytes as c_ulong,
                stack_hwm_bytes() as c_ulong,
            );
        } else {
            printf(
                c"lte loopback: FAIL stage=%s dt=%lu ms task_hwm=%lu cli_hwm=%lu\n".as_ptr(),
                s.fail_stage,
                s.elapsed_ms as c_ulong,
                s.hwm_bytes as c_ulong,
                stack_hwm_bytes() as c_ulong,
            );
        }
        free(summary_ptr as *mut c_void);
        S_LOOPBACK_RUNNING.store(false, Ordering::Release);
    }

    #[cfg(all(target_arch = "xtensa", openmac_target_esp32s3))]
    fn pingpong_err_name(rc: i32) -> *const c_char {
        match rc {
            -1 => c"invalid_arg".as_ptr(),
            -2 => c"unavailable_single_bank".as_ptr(),
            -3 => c"psram_oom".as_ptr(),
            -4 => c"timeout".as_ptr(),
            -5 => c"seam_overrun".as_ptr(),
            _ => c"unknown".as_ptr(),
        }
    }

    #[cfg(all(target_arch = "xtensa", openmac_target_esp32s3))]
    fn phich_ng_str(raw: u8) -> *const c_char {
        match raw & 0x03 {
            0 => c"1/6".as_ptr(),
            1 => c"1/2".as_ptr(),
            2 => c"1".as_ptr(),
            _ => c"2".as_ptr(),
        }
    }

    #[cfg(all(target_arch = "xtensa", openmac_target_esp32s3))]
    const MIB_TASK_STACK: u32 = 18_432;

    #[cfg(all(target_arch = "xtensa", openmac_target_esp32s3))]
    struct MibJob {
        mhz: u32,
        ms: u32,
        done: AtomicBool,
        hwm_bytes: u32,
    }

    #[cfg(all(target_arch = "xtensa", openmac_target_esp32s3))]
    static S_MIB_RUNNING: AtomicBool = AtomicBool::new(false);

    #[cfg(all(target_arch = "xtensa", openmac_target_esp32s3))]
    unsafe extern "C" fn lte_mib_task(arg: *mut c_void) {
        let job = &mut *(arg as *mut MibJob);
        run_lte_mib_inner(job.mhz, job.ms);
        job.hwm_bytes = stack_hwm_bytes();
        job.done.store(true, Ordering::Release);
        bindings::vTaskDelete(ptr::null_mut());
    }

    #[cfg(all(target_arch = "xtensa", openmac_target_esp32s3))]
    #[inline(never)]
    unsafe fn cli_handle_lte_mib(argc: usize, argv: &[*mut c_char; 8]) {
        use openmac_sdr::capture::PINGPONG_MAX_MS;

        if argc < 3 {
            printf(c"usage: lte mib <mhz> [ms]\n".as_ptr());
            return;
        }
        let mhz = atoi(argv[2]).max(0) as u32;
        if mhz == 0 {
            printf(c"lte mib err: invalid frequency\n".as_ptr());
            return;
        }
        let ms = if argc >= 4 {
            (atoi(argv[3]).max(1) as u32).min(PINGPONG_MAX_MS)
        } else {
            25
        };
        if S_MIB_RUNNING.swap(true, Ordering::AcqRel) {
            printf(c"lte mib: already running\n".as_ptr());
            return;
        }
        let job_ptr = calloc(1, mem::size_of::<MibJob>()) as *mut MibJob;
        if job_ptr.is_null() {
            S_MIB_RUNNING.store(false, Ordering::Release);
            printf(c"lte mib err: oom\n".as_ptr());
            return;
        }
        ptr::write(
            job_ptr,
            MibJob {
                mhz,
                ms,
                done: AtomicBool::new(false),
                hwm_bytes: 0,
            },
        );
        let created = bindings::xTaskCreatePinnedToCore(
            Some(lte_mib_task),
            c"lte_mib".as_ptr(),
            MIB_TASK_STACK,
            job_ptr as *mut c_void,
            4,
            ptr::null_mut(),
            1,
        );
        if created != bindings::APP_PD_PASS {
            let largest = heap_caps_get_largest_free_block(MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT);
            free(job_ptr as *mut c_void);
            S_MIB_RUNNING.store(false, Ordering::Release);
            printf(
                c"lte mib err: task create failed (largest_int=%lu need=%lu)\n".as_ptr(),
                largest as c_ulong,
                MIB_TASK_STACK as c_ulong,
            );
            return;
        }
        let mut waited_ms = 0u32;
        while !(*job_ptr).done.load(Ordering::Acquire) && waited_ms < 30_000 {
            bindings::vTaskDelay(pd_ms_to_ticks(10).max(1));
            waited_ms += 10;
        }
        if !(*job_ptr).done.load(Ordering::Acquire) {
            printf(c"lte mib err: task timeout after %lu ms\n".as_ptr(), waited_ms as c_ulong);
            return;
        }
        bindings::vTaskDelay(pd_ms_to_ticks(20).max(2));
        free(job_ptr as *mut c_void);
        S_MIB_RUNNING.store(false, Ordering::Release);
    }

    #[cfg(all(target_arch = "xtensa", openmac_target_esp32s3))]
    #[inline(never)]
    unsafe fn run_lte_mib_inner(mhz: u32, ms: u32) {
        use openmac_lte::phy::{decode_mib_from_stream, SUBFRAME_SAMPLES_1P92M};
        use openmac_lte::Iq16;
        use openmac_sdr::lte_scan::{
            scan_lte_1p92m_detailed, LteDuplex, LteScanConfig, PssPeakSummary,
        };
        use openmac_sdr::runtime::{openmac_sdr_pingpong_capture_1p92m, openmac_sdr_set_freq};
        use openmac_sdr::IqSample;

        let max_samples = (ms as usize) * SUBFRAME_SAMPLES_1P92M;
        let win_len = SUBFRAME_SAMPLES_1P92M;
        let win_step = SUBFRAME_SAMPLES_1P92M - 512;

        let raw_ptr = alloc_psram_only(max_samples, mem::size_of::<[i16; 2]>()) as *mut [i16; 2];
        let win_ptr = alloc_psram_only(win_len, mem::size_of::<IqSample>()) as *mut IqSample;
        let lte_ptr = alloc_psram_only(max_samples, mem::size_of::<Iq16>()) as *mut Iq16;
        if raw_ptr.is_null() || win_ptr.is_null() || lte_ptr.is_null() {
            if !raw_ptr.is_null() { free(raw_ptr as *mut c_void); }
            if !win_ptr.is_null() { free(win_ptr as *mut c_void); }
            if !lte_ptr.is_null() { free(lte_ptr as *mut c_void); }
            printf(
                c"lte mib err: psram oom (need %lu B for %lu ms)\n".as_ptr(),
                (max_samples * (mem::size_of::<[i16; 2]>() + mem::size_of::<Iq16>())
                    + win_len * mem::size_of::<IqSample>()) as c_ulong,
                ms as c_ulong,
            );
            return;
        }

        // Tune using `openmac_sdr_set_freq`, which applies any active CTDO `corr_ppb`.
        if openmac_sdr_set_freq(mhz) != 0 {
            printf(
                c"lte mib: warning - PLL may be out of window at %lu MHz\n".as_ptr(),
                mhz as c_ulong,
            );
        }

        let scan_cfg = LteScanConfig {
            min_pss_corr_x10k: 2_500,
            min_sss_corr_x10k: 3_500,
            ..LteScanConfig::default()
        };

        let raw = slice::from_raw_parts_mut(raw_ptr, max_samples);
        let win = slice::from_raw_parts_mut(win_ptr, win_len);
        let lte = slice::from_raw_parts_mut(lte_ptr, max_samples);

        for attempt in 1u32..=3 {
            bindings::vTaskDelay(1);
            let t0_us = bindings::esp_timer_get_time();
            let mut overruns: u32 = 0;
            let rc = openmac_sdr_pingpong_capture_1p92m(raw_ptr, max_samples, ms, &mut overruns);
            if rc < 0 {
                printf(
                    c"lte mib [%lu/3] cap err: %s (rc=%ld overruns=%lu)\n".as_ptr(),
                    attempt as c_ulong,
                    pingpong_err_name(rc),
                    rc as c_int,
                    overruns as c_ulong,
                );
                continue;
            }
            let n = (rc as usize).min(max_samples);
            if n < win_len {
                printf(
                    c"lte mib [%lu/3] cap too short: n=%lu overruns=%lu\n".as_ptr(),
                    attempt as c_ulong,
                    n as c_ulong,
                    overruns as c_ulong,
                );
                continue;
            }

            // Ping-pong already applies `invert_q = true`, so copy `(i, q)` verbatim.
            let mut best_peak = PssPeakSummary::default();
            let mut max_pwr_x10 = i16::MIN;
            let mut hit: Option<(openmac_sdr::lte_scan::LteCellObservation, usize)> = None;
            let mut w_start = 0usize;
            let mut w_count = 0usize;
            while w_start + win_len <= n && w_count < 10 {
                bindings::vTaskDelay(1);
                for (j, dst) in win.iter_mut().enumerate() {
                    let p = raw[w_start + j];
                    *dst = IqSample { i: p[0], q: p[1], gain: 0 };
                }
                if let Ok((obs, pk)) = scan_lte_1p92m_detailed(win, mhz, 0, &scan_cfg) {
                    if pk.power_db_x10 > max_pwr_x10 {
                        max_pwr_x10 = pk.power_db_x10;
                    }
                    if pk.score_x10k > best_peak.score_x10k {
                        best_peak = pk;
                    }
                    if let Some(o) = obs {
                        hit = Some((o, w_start));
                        break;
                    }
                }
                w_start += win_step;
                w_count += 1;
            }

            let Some((obs, obs_base)) = hit else {
                let pwr_disp = if max_pwr_x10 == i16::MIN { 0 } else { max_pwr_x10 };
                let dt_ms = (bindings::esp_timer_get_time().saturating_sub(t0_us) / 1000) as u32;
                printf(
                    c"lte mib [%lu/3]: no cell @ %lu MHz (n=%lu ms=%lu best_pss=%u.%02u nid2=%u cfo=%ldHz pwr=%d.%ddB overruns=%lu dt=%lu ms)\n"
                        .as_ptr(),
                    attempt as c_ulong,
                    mhz as c_ulong,
                    n as c_ulong,
                    ms as c_ulong,
                    (best_peak.score_x10k / 100) as c_uint,
                    (best_peak.score_x10k % 100) as c_uint,
                    best_peak.nid2 as c_uint,
                    best_peak.coarse_cfo_hz as c_int,
                    (pwr_disp / 10) as c_int,
                    (pwr_disp.unsigned_abs() % 10) as c_int,
                    overruns as c_ulong,
                    dt_ms as c_ulong,
                );
                continue;
            };

            let dup_s = match obs.duplex {
                LteDuplex::Fdd => c"FDD".as_ptr(),
                LteDuplex::Tdd => c"TDD".as_ptr(),
            };
            printf(
                c"lte mib [%lu/3]: cell %lu MHz pci=%u dup=%s sf=%u pss=%u.%02u sss=%u.%02u snr=%d.%ddB pwr=%d.%ddB cfo=%ldHz n=%lu overruns=%lu\n"
                    .as_ptr(),
                attempt as c_ulong,
                mhz as c_ulong,
                obs.pci as c_uint,
                dup_s,
                obs.subframe as c_uint,
                (obs.pss_corr_x10k / 100) as c_uint,
                (obs.pss_corr_x10k % 100) as c_uint,
                (obs.sss_corr_x10k / 100) as c_uint,
                (obs.sss_corr_x10k % 100) as c_uint,
                (obs.snr_db_x10 / 10) as c_int,
                (obs.snr_db_x10.unsigned_abs() % 10) as c_int,
                (obs.power_db_x10 / 10) as c_int,
                (obs.power_db_x10.unsigned_abs() % 10) as c_int,
                obs.cfo_hz as c_int,
                n as c_ulong,
                overruns as c_ulong,
            );

            for i in 0..n {
                let p = raw[i];
                lte[i] = Iq16::new(p[0], p[1]);
            }

            let mut decoded = None;
            let mut tries = 0u32;
            if obs.duplex == LteDuplex::Fdd {
                // FDD normal-CP PSS useful symbol starts at sample 832 in subframe 0 and subframe 5.
                // Step by 9,600 (5 ms) so both phases are checked even if sf0/sf5 swapped.
                let pss_global = obs_base + obs.pss_sample_idx;
                let base_mod = ((pss_global as isize) - 832).rem_euclid(9_600) as usize;
                let mut sf_base = base_mod;
                'search: while sf_base + SUBFRAME_SAMPLES_1P92M <= n {
                    for delta in [0isize, -1, 1, -2, 2, -3, 3] {
                        let cand = (sf_base as isize) + delta;
                        if cand < 0 {
                            continue;
                        }
                        let off = cand as usize;
                        if off + SUBFRAME_SAMPLES_1P92M > n {
                            continue;
                        }
                        tries += 1;
                        if tries % 5 == 0 {
                            bindings::vTaskDelay(1);
                        }
                        if let Ok(mut res) = decode_mib_from_stream(
                            &lte[off..off + SUBFRAME_SAMPLES_1P92M],
                            obs.pci,
                            obs.cfo_hz as f32,
                        ) {
                            res.subframe0_offset = off;
                            decoded = Some(res);
                            break 'search;
                        }
                    }
                    sf_base += 9_600;
                }
            } else {
                // Bounded fallback for non-FDD captures (avoids watchdog stalls on long buffers).
                let mut chunk = 0usize;
                while chunk + 2 * SUBFRAME_SAMPLES_1P92M <= n && chunk < 12 * SUBFRAME_SAMPLES_1P92M
                {
                    bindings::vTaskDelay(1);
                    tries += 1;
                    if let Ok(mut res) = decode_mib_from_stream(
                        &lte[chunk..chunk + 2 * SUBFRAME_SAMPLES_1P92M],
                        obs.pci,
                        obs.cfo_hz as f32,
                    ) {
                        res.subframe0_offset += chunk;
                        decoded = Some(res);
                        break;
                    }
                    chunk += SUBFRAME_SAMPLES_1P92M;
                }
            }

            let dt_ms = (bindings::esp_timer_get_time().saturating_sub(t0_us) / 1000) as u32;
            match decoded {
                Some(res) => {
                    let mib = res.mib;
                    let snr_x10 = (res.snr_db * 10.0) as i32;
                    printf(
                        c"lte mib: OK %lu MHz pci=%u bw=%uPRB sfn=%u (msb8=%u mod4=%u) ports=%u phich=%s/%s snr=%d.%ddB sf0_off=%lu cfo=%ldHz overruns=%lu tries=%lu dt=%lu ms cli_hwm=%lu\n"
                            .as_ptr(),
                        mhz as c_ulong,
                        obs.pci as c_uint,
                        mib.dl_bw_prb as c_uint,
                        mib.sfn() as c_uint,
                        mib.sfn_msb8 as c_uint,
                        mib.sfn_mod4 as c_uint,
                        mib.num_ant_ports as c_uint,
                        if mib.phich_duration_extended {
                            c"ext".as_ptr()
                        } else {
                            c"norm".as_ptr()
                        },
                        phich_ng_str(mib.phich_resource_raw),
                        (snr_x10 / 10) as c_int,
                        (snr_x10.unsigned_abs() % 10) as c_uint,
                        res.subframe0_offset as c_ulong,
                        obs.cfo_hz as c_int,
                        overruns as c_ulong,
                        tries as c_ulong,
                        dt_ms as c_ulong,
                        stack_hwm_bytes() as c_ulong,
                    );
                    free(raw_ptr as *mut c_void);
                    free(win_ptr as *mut c_void);
                    free(lte_ptr as *mut c_void);
                    return;
                }
                None => {
                    printf(
                        c"lte mib [%lu/3]: FAIL (PBCH/MIB not decoded after %lu tries; pci=%u cfo=%ldHz overruns=%lu dt=%lu ms cli_hwm=%lu)\n"
                            .as_ptr(),
                        attempt as c_ulong,
                        tries as c_ulong,
                        obs.pci as c_uint,
                        obs.cfo_hz as c_int,
                        overruns as c_ulong,
                        dt_ms as c_ulong,
                        stack_hwm_bytes() as c_ulong,
                    );
                }
            }
        }

        free(raw_ptr as *mut c_void);
        free(win_ptr as *mut c_void);
        free(lte_ptr as *mut c_void);
    }

    #[cfg(not(all(target_arch = "xtensa", openmac_target_esp32s3)))]
    #[inline(never)]
    unsafe fn cli_handle_lte_mib(_argc: usize, _argv: &[*mut c_char; 8]) {
        printf(c"lte mib: ESP32-S3 target only\n".as_ptr());
    }

    #[inline(never)]
    pub unsafe fn cli_handle_lte(argc: usize, argv: &[*mut c_char; 8]) {
        if argc < 2 || strcmp(argv[1], c"status".as_ptr()) == 0 {
            cli_handle_lte_status();
        } else if strcmp(argv[1], c"sim".as_ptr()) == 0 {
            cli_handle_lte_sim(argc, argv);
        } else if strcmp(argv[1], c"mib".as_ptr()) == 0 {
            cli_handle_lte_mib(argc, argv);
        } else if strcmp(argv[1], c"loopback".as_ptr()) == 0 {
            cli_handle_lte_loopback();
        } else {
            printf(
                c"usage: lte status | sim status|load <kv>|clear | mib <mhz> [ms] | loopback\n"
                    .as_ptr(),
            );
        }
    }
}
