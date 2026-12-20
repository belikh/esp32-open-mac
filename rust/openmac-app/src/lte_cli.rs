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

    const NVS_SIM_NS: *const c_char = c"openmac_sim".as_ptr();
    const NVS_SIM_KEY: *const c_char = c"profile".as_ptr();
    const NVS_READONLY: c_int = 0;
    const NVS_READWRITE: c_int = 1;
    const ESP_ERR_NVS_NOT_FOUND: bindings::esp_err_t = 0x1102;
    const SIM_TLV_MAX_BYTES: usize = 192;

    extern "C" {
        fn heap_caps_calloc(nmemb: usize, size: usize, caps: u32) -> *mut c_void;
        fn heap_caps_get_free_size(caps: u32) -> usize;
        fn heap_caps_get_largest_free_block(caps: u32) -> usize;
        fn uxTaskGetStackHighWaterMark(xTask: bindings::TaskHandle_t) -> bindings::UBaseType_t;
        fn nvs_open(
            namespace_name: *const c_char,
            open_mode: c_int,
            out_handle: *mut u32,
        ) -> bindings::esp_err_t;
        fn nvs_set_blob(
            handle: u32,
            key: *const c_char,
            value: *const c_void,
            length: usize,
        ) -> bindings::esp_err_t;
        fn nvs_get_blob(
            handle: u32,
            key: *const c_char,
            out_value: *mut c_void,
            length: *mut usize,
        ) -> bindings::esp_err_t;
        fn nvs_erase_key(handle: u32, key: *const c_char) -> bindings::esp_err_t;
        fn nvs_commit(handle: u32) -> bindings::esp_err_t;
        fn nvs_close(handle: u32);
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

    unsafe fn nvs_has_sim_profile() -> bool {
        let mut handle: u32 = 0;
        if nvs_open(NVS_SIM_NS, NVS_READONLY, &mut handle) != bindings::APP_ESP_OK {
            return false;
        }
        let mut len: usize = 0;
        let rc = nvs_get_blob(handle, NVS_SIM_KEY, ptr::null_mut(), &mut len);
        nvs_close(handle);
        rc == bindings::APP_ESP_OK && len > 0 && len <= SIM_TLV_MAX_BYTES
    }

    fn encode_sim_tlv(p: &SimProfile, out: &mut [u8; SIM_TLV_MAX_BYTES]) -> LteResult<usize> {
        use openmac_lte::sim::tlv_tag;
        let mut pos = 0usize;
        let mut push = |tag: u8, val: &[u8]| -> LteResult<()> {
            if val.len() > 255 || pos + 2 + val.len() > out.len() {
                return Err(LteError::BufferTooSmall);
            }
            out[pos] = tag;
            out[pos + 1] = val.len() as u8;
            out[pos + 2..pos + 2 + val.len()].copy_from_slice(val);
            pos += 2 + val.len();
            Ok(())
        };
        let iccid = p.iccid_str().as_bytes();
        if !iccid.is_empty() {
            push(tlv_tag::ICCID, iccid)?;
        }
        push(tlv_tag::IMSI, p.imsi_str().as_bytes())?;
        let sn_id = p.plmn.to_sn_id();
        push(tlv_tag::PLMN, &sn_id)?;
        push(tlv_tag::K, &p.k)?;
        push(tlv_tag::OPC, &p.opc)?;
        push(tlv_tag::AMF, &p.amf)?;
        let sqn_be = p.sqn.to_be_bytes();
        push(tlv_tag::SQN, &sqn_be[2..8])?;
        let apn = p.apn_str().as_bytes();
        if !apn.is_empty() {
            push(tlv_tag::APN, apn)?;
        }
        Ok(pos)
    }

    unsafe fn print_sim_status() {
        let nvs_saved = if nvs_has_sim_profile() { 1 } else { 0 };
        let slot = &*S_SIM_PROFILE.get();
        let Some(p) = slot.as_ref() else {
            printf(
                c"lte sim: loaded=0 nvs_saved=%d (no active profile in RAM)\n".as_ptr(),
                nvs_saved as c_int,
            );
            return;
        };
        let mut imsi_c = [0u8; 65];
        let mut apn_c = [0u8; 65];
        let mut iccid_c = [0u8; 65];
        let mut mcc_c = [0u8; 65];
        let mut mnc_c = [0u8; 65];
        printf(
            c"lte sim: loaded=1 nvs_saved=%d imsi=%s plmn=%s-%s amf=%02x%02x sqn=0x%012llx apn=%s iccid=%s k=<redacted> opc=<redacted>\n"
                .as_ptr(),
            nvs_saved as c_int,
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
        let netif_inited = crate::lte_netif::device::lte_netif_is_inited();
        let netif_up = crate::lte_netif::device::lte_netif_has_bearer();
        let free_int = heap_caps_get_free_size(MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT);
        let largest_int = heap_caps_get_largest_free_block(MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT);
        let free_psram = heap_caps_get_free_size(MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
        printf(
            c"lte: sdr_ring=%s reserved=0x%08lx..0x%08lx (%lu KiB) sim_loaded=%d netif=%s tx_enabled=0 (rx-only)\n"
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
            if !netif_inited {
                c"uninit".as_ptr()
            } else if netif_up {
                c"up".as_ptr()
            } else {
                c"down".as_ptr()
            },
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
    unsafe fn cli_handle_lte_bands() {
        use openmac_lte::ul::{DuplexMode, SUPPORTED_BANDS};
        printf(c"lte bands (ESP32-S3 native RFPLL 2000..=2800 MHz, rx-only default):\n".as_ptr());
        for b in SUPPORTED_BANDS {
            let dup = match b.duplex {
                DuplexMode::Tdd => c"TDD".as_ptr(),
                DuplexMode::Fdd => c"FDD".as_ptr(),
            };
            printf(
                c"  B%-2u %s DL=%u..%uMHz UL=%u..%uMHz dl_s3=%d ul_s3=%d duplexer=%d retune=%uMHz\n"
                    .as_ptr(),
                b.band as c_uint,
                dup,
                b.dl_low_mhz as c_uint,
                b.dl_high_mhz as c_uint,
                b.ul_low_mhz as c_uint,
                b.ul_high_mhz as c_uint,
                if b.esp32s3_dl_supported { 1 } else { 0 } as c_int,
                if b.esp32s3_ul_supported { 1 } else { 0 } as c_int,
                if b.requires_duplexer { 1 } else { 0 } as c_int,
                b.retune_delta_mhz as c_uint,
            );
            let note = b.note.as_bytes();
            printf(c"      %.*s\n".as_ptr(), note.len() as c_int, note.as_ptr() as *const c_char);
        }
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
            let mut nvs_erased = 0i32;
            let mut handle: u32 = 0;
            if nvs_open(NVS_SIM_NS, NVS_READWRITE, &mut handle) == bindings::APP_ESP_OK {
                let er = nvs_erase_key(handle, NVS_SIM_KEY);
                if er == bindings::APP_ESP_OK {
                    let _ = nvs_commit(handle);
                    nvs_erased = 1;
                } else if er != ESP_ERR_NVS_NOT_FOUND {
                    printf(
                        c"lte sim clear warn: nvs_erase_key=%s\n".as_ptr(),
                        bindings::esp_err_to_name(er),
                    );
                }
                nvs_close(handle);
            }
            printf(
                c"lte sim: cleared (zeroised in RAM, nvs_erased=%d)\n".as_ptr(),
                nvs_erased as c_int,
            );
            return;
        }
        if strcmp(argv[2], c"save".as_ptr()) == 0 {
            let slot = &*S_SIM_PROFILE.get();
            let Some(prof) = slot.as_ref() else {
                printf(c"lte sim save err: no active profile in RAM\n".as_ptr());
                return;
            };
            let mut tlv = [0u8; SIM_TLV_MAX_BYTES];
            let encoded = encode_sim_tlv(prof, &mut tlv);
            let len = match encoded {
                Ok(n) => n,
                Err(e) => {
                    zeroize(&mut tlv);
                    printf(c"lte sim save err: %s\n".as_ptr(), lte_err_name(e));
                    return;
                }
            };
            let mut handle: u32 = 0;
            let rc = nvs_open(NVS_SIM_NS, NVS_READWRITE, &mut handle);
            if rc != bindings::APP_ESP_OK {
                zeroize(&mut tlv);
                printf(
                    c"lte sim save err: nvs_open=%s\n".as_ptr(),
                    bindings::esp_err_to_name(rc),
                );
                return;
            }
            let set_rc = nvs_set_blob(handle, NVS_SIM_KEY, tlv.as_ptr() as *const c_void, len);
            zeroize(&mut tlv);
            if set_rc != bindings::APP_ESP_OK {
                nvs_close(handle);
                printf(
                    c"lte sim save err: nvs_set_blob=%s\n".as_ptr(),
                    bindings::esp_err_to_name(set_rc),
                );
                return;
            }
            let com_rc = nvs_commit(handle);
            nvs_close(handle);
            if com_rc != bindings::APP_ESP_OK {
                printf(
                    c"lte sim save err: nvs_commit=%s\n".as_ptr(),
                    bindings::esp_err_to_name(com_rc),
                );
                return;
            }
            printf(
                c"lte sim: saved to NVS namespace=openmac_sim bytes=%lu (k=<redacted> opc=<redacted>)\n"
                    .as_ptr(),
                len as c_ulong,
            );
            return;
        }
        if strcmp(argv[2], c"load".as_ptr()) == 0 {
            if argc < 4 {
                // Explicit NVS load when no inline KV text is provided.
                let mut handle: u32 = 0;
                let open_rc = nvs_open(NVS_SIM_NS, NVS_READONLY, &mut handle);
                if open_rc != bindings::APP_ESP_OK {
                    printf(
                        c"lte sim load err: nvs_open=%s (use 'lte sim load <kv>' for RAM load)\n"
                            .as_ptr(),
                        bindings::esp_err_to_name(open_rc),
                    );
                    return;
                }
                let mut tlv = [0u8; SIM_TLV_MAX_BYTES];
                let mut len = tlv.len();
                let get_rc = nvs_get_blob(
                    handle,
                    NVS_SIM_KEY,
                    tlv.as_mut_ptr() as *mut c_void,
                    &mut len,
                );
                nvs_close(handle);
                if get_rc != bindings::APP_ESP_OK {
                    zeroize(&mut tlv);
                    printf(
                        c"lte sim load err: nvs_get_blob=%s\n".as_ptr(),
                        bindings::esp_err_to_name(get_rc),
                    );
                    return;
                }
                let parsed = SimProfile::parse_tlv(&tlv[..len]);
                zeroize(&mut tlv);
                match parsed {
                    Ok(prof) => {
                        *S_SIM_PROFILE.get() = Some(prof);
                        print_sim_status();
                    }
                    Err(e) => {
                        printf(c"lte sim load err: %s\n".as_ptr(), lte_err_name(e));
                    }
                }
                return;
            }
            let mut kv_buf = [0u8; SIM_TLV_MAX_BYTES];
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
        printf(c"usage: lte sim status | save | load [kv] | clear\n".as_ptr());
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
            let mut last_err = LteError::NotFound;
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
                        match decode_mib_from_stream(
                            &lte[off..off + SUBFRAME_SAMPLES_1P92M],
                            obs.pci,
                            obs.cfo_hz as f32,
                        ) {
                            Ok(mut res) => {
                                res.subframe0_offset = off;
                                decoded = Some(res);
                                break 'search;
                            }
                            Err(e) => {
                                last_err = e;
                            }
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
                    match decode_mib_from_stream(
                        &lte[chunk..chunk + 2 * SUBFRAME_SAMPLES_1P92M],
                        obs.pci,
                        obs.cfo_hz as f32,
                    ) {
                        Ok(mut res) => {
                            res.subframe0_offset += chunk;
                            decoded = Some(res);
                            break;
                        }
                        Err(e) => {
                            last_err = e;
                        }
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
                    // `openmac_sdr::runtime` does not expose an active CTDO getter yet, so
                    // report the cell's measured residual correction (`obs.xtal_ppb`).
                    printf(
                        c"lte mib [%lu/3]: FAIL (PBCH/MIB err=%s after %lu tries; pci=%u cfo_hz=%ld pwr_db=%d.%d corr_ppb=%ld overruns=%lu dt=%lu ms cli_hwm=%lu)\n"
                            .as_ptr(),
                        attempt as c_ulong,
                        lte_err_name(last_err),
                        tries as c_ulong,
                        obs.pci as c_uint,
                        obs.cfo_hz as c_int,
                        (obs.power_db_x10 / 10) as c_int,
                        (obs.power_db_x10.unsigned_abs() % 10) as c_int,
                        obs.xtal_ppb as c_int,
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

    #[cfg(all(target_arch = "xtensa", openmac_target_esp32s3))]
    const SIB_TASK_STACK: u32 = 20_480;

    #[cfg(all(target_arch = "xtensa", openmac_target_esp32s3))]
    static S_SIB_RUNNING: AtomicBool = AtomicBool::new(false);

    #[cfg(all(target_arch = "xtensa", openmac_target_esp32s3))]
    unsafe extern "C" fn lte_sib_task(arg: *mut c_void) {
        let job = &mut *(arg as *mut MibJob);
        run_lte_sib_inner(job.mhz, job.ms);
        job.hwm_bytes = stack_hwm_bytes();
        job.done.store(true, Ordering::Release);
        bindings::vTaskDelete(ptr::null_mut());
    }

    #[cfg(all(target_arch = "xtensa", openmac_target_esp32s3))]
    #[inline(never)]
    unsafe fn cli_handle_lte_sib(argc: usize, argv: &[*mut c_char; 8]) {
        use openmac_sdr::capture::PINGPONG_MAX_MS;

        if argc < 3 {
            printf(c"usage: lte sib <mhz> [ms]\n".as_ptr());
            return;
        }
        let mhz = atoi(argv[2]).max(0) as u32;
        if mhz == 0 {
            printf(c"lte sib err: invalid frequency\n".as_ptr());
            return;
        }
        let ms = if argc >= 4 {
            (atoi(argv[3]).max(1) as u32).min(PINGPONG_MAX_MS)
        } else {
            30
        };
        if S_SIB_RUNNING.swap(true, Ordering::AcqRel) {
            printf(c"lte sib: already running\n".as_ptr());
            return;
        }
        let job_ptr = calloc(1, mem::size_of::<MibJob>()) as *mut MibJob;
        if job_ptr.is_null() {
            S_SIB_RUNNING.store(false, Ordering::Release);
            printf(c"lte sib err: oom\n".as_ptr());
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
            Some(lte_sib_task),
            c"lte_sib".as_ptr(),
            SIB_TASK_STACK,
            job_ptr as *mut c_void,
            4,
            ptr::null_mut(),
            1,
        );
        if created != bindings::APP_PD_PASS {
            let largest = heap_caps_get_largest_free_block(MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT);
            free(job_ptr as *mut c_void);
            S_SIB_RUNNING.store(false, Ordering::Release);
            printf(
                c"lte sib err: task create failed (largest_int=%lu need=%lu)\n".as_ptr(),
                largest as c_ulong,
                SIB_TASK_STACK as c_ulong,
            );
            return;
        }
        let mut waited_ms = 0u32;
        while !(*job_ptr).done.load(Ordering::Acquire) && waited_ms < 30_000 {
            bindings::vTaskDelay(pd_ms_to_ticks(10).max(1));
            waited_ms += 10;
        }
        if !(*job_ptr).done.load(Ordering::Acquire) {
            printf(c"lte sib err: task timeout after %lu ms\n".as_ptr(), waited_ms as c_ulong);
            return;
        }
        bindings::vTaskDelay(pd_ms_to_ticks(20).max(2));
        free(job_ptr as *mut c_void);
        S_SIB_RUNNING.store(false, Ordering::Release);
    }

    #[cfg(all(target_arch = "xtensa", openmac_target_esp32s3))]
    unsafe fn report_decoded_sib_tb(tb: &[u8], sf_idx: u8, rnti: u16, snr_db: f32) {
        use openmac_lte::stack::uper::{Sib1, Sib2};
        let snr_x10 = (snr_db * 10.0) as i32;
        if let Ok(s1) = Sib1::decode(tb) {
            let mut mcc = [0u8; 4];
            let mut mnc = [0u8; 4];
            if s1.plmn_count > 0 {
                let plmn = &s1.plmn_list[0].plmn;
                for i in 0..3 {
                    mcc[i] = b'0' + plmn.mcc[i];
                }
                let ml = (plmn.mnc_len as usize).min(3);
                for i in 0..ml {
                    mnc[i] = b'0' + plmn.mnc[i];
                }
            }
            printf(
                c"lte sib: OK SIB1 sf=%u rnti=0x%04x plmn=%s-%s tac=0x%04x cell_id=0x%07lx band=%u barred=%d snr=%d.%ddB bytes=%lu\n"
                    .as_ptr(),
                sf_idx as c_uint,
                rnti as c_uint,
                mcc.as_ptr() as *const c_char,
                mnc.as_ptr() as *const c_char,
                s1.tac as c_uint,
                s1.cell_id as c_ulong,
                s1.freq_band_indicator as c_uint,
                if s1.cell_barred { 1 } else { 0 } as c_int,
                (snr_x10 / 10) as c_int,
                (snr_x10.unsigned_abs() % 10) as c_uint,
                tb.len() as c_ulong,
            );
        } else if let Ok(s2) = Sib2::decode(tb) {
            printf(
                c"lte sib: OK SIB2 sf=%u rnti=0x%04x ul_bw=%uPRB prach_cfg=%u rsi=%u t300=%ums snr=%d.%ddB bytes=%lu\n"
                    .as_ptr(),
                sf_idx as c_uint,
                rnti as c_uint,
                s2.ul_bw_prb as c_uint,
                s2.prach_config_index as c_uint,
                s2.root_seq_index as c_uint,
                s2.t300_ms as c_uint,
                (snr_x10 / 10) as c_int,
                (snr_x10.unsigned_abs() % 10) as c_uint,
                tb.len() as c_ulong,
            );
        } else {
            printf(
                c"lte sib: OK TB (non-SIB1/SIB2 UPER) sf=%u rnti=0x%04x snr=%d.%ddB bytes=%lu\n"
                    .as_ptr(),
                sf_idx as c_uint,
                rnti as c_uint,
                (snr_x10 / 10) as c_int,
                (snr_x10.unsigned_abs() % 10) as c_uint,
                tb.len() as c_ulong,
            );
        }
    }

    #[cfg(all(target_arch = "xtensa", openmac_target_esp32s3))]
    unsafe fn try_decode_sib_subframe(
        samples: &[openmac_lte::Iq16],
        pci: u16,
        subframe_idx: u8,
        cfo_hz: f32,
        n_rb_dl: usize,
        n_fft: usize,
        mib: &openmac_lte::phy::Mib,
    ) -> LteResult<bool> {
        use openmac_lte::phy::{
            decode_dl_subframe_tb, Complex32, CyclicPrefix, Modulation, PdcchRegCoord, TurboScratch,
            N_SC_RB, SI_RNTI, TURBO_MAX_K, TURBO_WIN,
        };
        let cp = CyclicPrefix::Normal;
        let n_sc = n_rb_dl * N_SC_RB;
        let n_sym_sf = cp.symbols_per_subframe();
        let grid_len = n_sym_sf * n_sc;
        let reg_len = (3 * 3 * n_rb_dl).max(180);
        let llr_len = grid_len * 2;
        let d_len = TURBO_MAX_K + 4;
        let n_win = TURBO_MAX_K.div_ceil(TURBO_WIN);
        let need_h1 = mib.num_ant_ports >= 2;

        let fft_ptr = alloc_psram_only(n_fft, mem::size_of::<Complex32>()) as *mut Complex32;
        let rx_ptr = alloc_psram_only(grid_len, mem::size_of::<Complex32>()) as *mut Complex32;
        let h0_ptr = alloc_psram_only(grid_len, mem::size_of::<Complex32>()) as *mut Complex32;
        let h1_ptr = if need_h1 {
            alloc_psram_only(grid_len, mem::size_of::<Complex32>()) as *mut Complex32
        } else {
            ptr::null_mut()
        };
        let reg_ptr = alloc_psram_only(reg_len, mem::size_of::<PdcchRegCoord>()) as *mut PdcchRegCoord;
        let llr_ptr = alloc_psram_only(llr_len, mem::size_of::<f32>()) as *mut f32;
        let s0_ptr = alloc_psram_only(d_len, mem::size_of::<f32>()) as *mut f32;
        let s1_ptr = alloc_psram_only(d_len, mem::size_of::<f32>()) as *mut f32;
        let s2_ptr = alloc_psram_only(d_len, mem::size_of::<f32>()) as *mut f32;
        let ext_ptr = alloc_psram_only(TURBO_MAX_K, mem::size_of::<f32>()) as *mut f32;
        let ext2_ptr = alloc_psram_only(TURBO_MAX_K, mem::size_of::<f32>()) as *mut f32;
        let acp_ptr = alloc_psram_only(n_win, mem::size_of::<[f32; 8]>()) as *mut [f32; 8];
        let bits_ptr = alloc_psram_only(TURBO_MAX_K, mem::size_of::<u8>()) as *mut u8;

        let oom = fft_ptr.is_null()
            || rx_ptr.is_null()
            || h0_ptr.is_null()
            || (need_h1 && h1_ptr.is_null())
            || reg_ptr.is_null()
            || llr_ptr.is_null()
            || s0_ptr.is_null()
            || s1_ptr.is_null()
            || s2_ptr.is_null()
            || ext_ptr.is_null()
            || ext2_ptr.is_null()
            || acp_ptr.is_null()
            || bits_ptr.is_null();

        let result = if oom {
            Err(LteError::BufferTooSmall)
        } else {
            let mut tb = [0u8; 256];
            let mut turbo_scratch = TurboScratch {
                ext: slice::from_raw_parts_mut(ext_ptr, TURBO_MAX_K),
                ext_tmp: slice::from_raw_parts_mut(ext2_ptr, TURBO_MAX_K),
                alpha_cp: slice::from_raw_parts_mut(acp_ptr, n_win),
            };
            let h1_opt = if need_h1 {
                Some(slice::from_raw_parts_mut(h1_ptr, grid_len))
            } else {
                None
            };
            let sample_rate_hz = (n_fft as f32) * 15_000.0;
            let skip_sync_pbch = subframe_idx == 0 || subframe_idx == 5;
            match decode_dl_subframe_tb(
                samples,
                pci,
                subframe_idx,
                cfo_hz,
                sample_rate_hz,
                n_rb_dl,
                n_fft,
                cp,
                mib,
                &[SI_RNTI],
                Modulation::Qpsk,
                skip_sync_pbch,
                slice::from_raw_parts_mut(fft_ptr, n_fft),
                slice::from_raw_parts_mut(rx_ptr, grid_len),
                slice::from_raw_parts_mut(h0_ptr, grid_len),
                h1_opt,
                slice::from_raw_parts_mut(reg_ptr, reg_len),
                slice::from_raw_parts_mut(llr_ptr, llr_len),
                slice::from_raw_parts_mut(s0_ptr, d_len),
                slice::from_raw_parts_mut(s1_ptr, d_len),
                slice::from_raw_parts_mut(s2_ptr, d_len),
                &mut turbo_scratch,
                slice::from_raw_parts_mut(bits_ptr, TURBO_MAX_K),
                &mut tb,
            ) {
                Ok((grant, meta, _metrics)) => {
                    report_decoded_sib_tb(&tb[..meta.byte_len], subframe_idx, grant.rnti, meta.snr_db);
                    Ok(true)
                }
                Err(e) => Err(e),
            }
        };

        if !fft_ptr.is_null() { free(fft_ptr as *mut c_void); }
        if !rx_ptr.is_null() { free(rx_ptr as *mut c_void); }
        if !h0_ptr.is_null() { free(h0_ptr as *mut c_void); }
        if !h1_ptr.is_null() { free(h1_ptr as *mut c_void); }
        if !reg_ptr.is_null() { free(reg_ptr as *mut c_void); }
        if !llr_ptr.is_null() { free(llr_ptr as *mut c_void); }
        if !s0_ptr.is_null() { free(s0_ptr as *mut c_void); }
        if !s1_ptr.is_null() { free(s1_ptr as *mut c_void); }
        if !s2_ptr.is_null() { free(s2_ptr as *mut c_void); }
        if !ext_ptr.is_null() { free(ext_ptr as *mut c_void); }
        if !ext2_ptr.is_null() { free(ext2_ptr as *mut c_void); }
        if !acp_ptr.is_null() { free(acp_ptr as *mut c_void); }
        if !bits_ptr.is_null() { free(bits_ptr as *mut c_void); }
        result
    }

    #[cfg(all(target_arch = "xtensa", openmac_target_esp32s3))]
    #[inline(never)]
    unsafe fn run_lte_sib_inner(mhz: u32, ms: u32) {
        use openmac_lte::phy::{
            decode_mib_from_stream, fft_len_for_prb, CyclicPrefix, SUBFRAME_SAMPLES_1P92M,
        };
        use openmac_lte::Iq16;
        use openmac_sdr::capture::{burst_capture_raw, BurstConfig};
        use openmac_sdr::lte_scan::{
            scan_lte_1p92m_detailed, LteDuplex, LteScanConfig, PssPeakSummary,
        };
        use openmac_sdr::regs::DUMP_BURST_MAX_WORDS;
        use openmac_sdr::runtime::{openmac_sdr_pingpong_capture_1p92m, openmac_sdr_set_freq};
        use openmac_sdr::{IqSample, SdrRate};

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
            printf(c"lte sib err: psram oom\n".as_ptr());
            return;
        }

        if openmac_sdr_set_freq(mhz) != 0 {
            printf(c"lte sib: warning - PLL may be out of window at %lu MHz\n".as_ptr(), mhz as c_ulong);
        }

        let raw = slice::from_raw_parts_mut(raw_ptr, max_samples);
        let win = slice::from_raw_parts_mut(win_ptr, win_len);
        let lte = slice::from_raw_parts_mut(lte_ptr, max_samples);

        let mut overruns: u32 = 0;
        let rc = openmac_sdr_pingpong_capture_1p92m(raw_ptr, max_samples, ms, &mut overruns);
        if rc < 0 {
            printf(
                c"lte sib cap err: %s (rc=%ld overruns=%lu)\n".as_ptr(),
                pingpong_err_name(rc),
                rc as c_int,
                overruns as c_ulong,
            );
            free(raw_ptr as *mut c_void);
            free(win_ptr as *mut c_void);
            free(lte_ptr as *mut c_void);
            return;
        }
        let n = (rc as usize).min(max_samples);

        let scan_cfg = LteScanConfig {
            min_pss_corr_x10k: 2_500,
            min_sss_corr_x10k: 3_500,
            ..LteScanConfig::default()
        };
        let mut best_peak = PssPeakSummary::default();
        let mut hit = None;
        let mut w_start = 0usize;
        let mut w_count = 0usize;
        while w_start + win_len <= n && w_count < 10 {
            bindings::vTaskDelay(1);
            for (j, dst) in win.iter_mut().enumerate() {
                let p = raw[w_start + j];
                *dst = IqSample { i: p[0], q: p[1], gain: 0 };
            }
            if let Ok((obs, pk)) = scan_lte_1p92m_detailed(win, mhz, 0, &scan_cfg) {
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
            printf(
                c"lte sib: no cell @ %lu MHz (n=%lu best_pss=%u.%02u overruns=%lu)\n".as_ptr(),
                mhz as c_ulong,
                n as c_ulong,
                (best_peak.score_x10k / 100) as c_uint,
                (best_peak.score_x10k % 100) as c_uint,
                overruns as c_ulong,
            );
            free(raw_ptr as *mut c_void);
            free(win_ptr as *mut c_void);
            free(lte_ptr as *mut c_void);
            return;
        };

        for i in 0..n {
            let p = raw[i];
            lte[i] = Iq16::new(p[0], p[1]);
        }

        let mut decoded = None;
        if obs.duplex == LteDuplex::Fdd {
            let pss_global = obs_base + obs.pss_sample_idx;
            let base_mod = ((pss_global as isize) - 832).rem_euclid(9_600) as usize;
            let mut sf_base = base_mod;
            'search: while sf_base + SUBFRAME_SAMPLES_1P92M <= n {
                for delta in [0isize, -1, 1, -2, 2, -3, 3] {
                    let cand = (sf_base as isize) + delta;
                    if cand < 0 { continue; }
                    let off = cand as usize;
                    if off + SUBFRAME_SAMPLES_1P92M > n { continue; }
                    bindings::vTaskDelay(1);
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
        } else if let Ok(res) = decode_mib_from_stream(&lte[..n], obs.pci, obs.cfo_hz as f32) {
            decoded = Some(res);
        }

        let Some(mib_res) = decoded else {
            printf(
                c"lte sib: FAIL (MIB not decoded for pci=%u @ %lu MHz, overruns=%lu)\n".as_ptr(),
                obs.pci as c_uint,
                mhz as c_ulong,
                overruns as c_ulong,
            );
            free(raw_ptr as *mut c_void);
            free(win_ptr as *mut c_void);
            free(lte_ptr as *mut c_void);
            return;
        };

        let mib = mib_res.mib;
        let snr_x10 = (mib_res.snr_db * 10.0) as i32;
        printf(
            c"lte sib: MIB %lu MHz pci=%u bw=%uPRB sfn=%u ports=%u snr=%d.%ddB sf0_off=%lu cfo=%ldHz\n"
                .as_ptr(),
            mhz as c_ulong,
            obs.pci as c_uint,
            mib.dl_bw_prb as c_uint,
            mib.sfn() as c_uint,
            mib.num_ant_ports as c_uint,
            (snr_x10 / 10) as c_int,
            (snr_x10.unsigned_abs() % 10) as c_uint,
            mib_res.subframe0_offset as c_ulong,
            obs.cfo_hz as c_int,
        );

        if mib.dl_bw_prb > 50 {
            printf(
                c"lte sib: bw=%uPRB exceeds ESP32-S3 16 MS/s dump engine (PDCCH spans full BW; SIB decode unavailable on native hardware)\n"
                    .as_ptr(),
                mib.dl_bw_prb as c_uint,
            );
            free(raw_ptr as *mut c_void);
            free(win_ptr as *mut c_void);
            free(lte_ptr as *mut c_void);
            return;
        }

        if mib.num_ant_ports >= 4 {
            printf(
                c"lte sib: note - 4-port SFBC-FSTD PDCCH/PDSCH not yet implemented; trying 2-port fallback\n"
                    .as_ptr(),
            );
        }

        if mib.dl_bw_prb == 6 {
            let mut last_err = LteError::NotFound;
            let mut any_ok = false;
            let mut tried = 0u32;
            let mut off = mib_res.subframe0_offset;
            let mut sf = 0u8;
            while off + SUBFRAME_SAMPLES_1P92M <= n && tried < 12 {
                bindings::vTaskDelay(1);
                tried += 1;
                match try_decode_sib_subframe(
                    &lte[off..off + SUBFRAME_SAMPLES_1P92M],
                    obs.pci,
                    sf,
                    obs.cfo_hz as f32,
                    6,
                    128,
                    &mib,
                ) {
                    Ok(true) => any_ok = true,
                    Ok(false) => {}
                    Err(e) => last_err = e,
                }
                off += SUBFRAME_SAMPLES_1P92M;
                sf = (sf + 1) % 10;
            }
            if !any_ok {
                printf(
                    c"lte sib: no SIB TB decoded across %lu 6PRB subframes (last_err=%s)\n"
                        .as_ptr(),
                    tried as c_ulong,
                    lte_err_name(last_err),
                );
            }
            free(raw_ptr as *mut c_void);
            free(win_ptr as *mut c_void);
            free(lte_ptr as *mut c_void);
            return;
        }

        // 15/25/50 PRB fits 16 MS/s raw dump engine; attempt one Bank 2 burst resampled to `n_fft * 15 kHz`.
        let n_rb = mib.dl_bw_prb as usize;
        let Some(n_fft) = fft_len_for_prb(n_rb) else {
            printf(c"lte sib: unsupported bw=%uPRB\n".as_ptr(), mib.dl_bw_prb as c_uint);
            free(raw_ptr as *mut c_void);
            free(win_ptr as *mut c_void);
            free(lte_ptr as *mut c_void);
            return;
        };
        let target_fs = (n_fft as u32) * 15_000;
        let sf_samples = CyclicPrefix::Normal.subframe_samples(n_fft);
        printf(
            c"lte sib: bw=%uPRB fits 16 MS/s dump engine (need %lu.%02lu MS/s); attempting 1.02 ms raw Bank 2 burst (unaligned single-shot)\n"
                .as_ptr(),
            mib.dl_bw_prb as c_uint,
            (target_fs / 1_000_000) as c_ulong,
            ((target_fs % 1_000_000) / 10_000) as c_ulong,
        );

        let words_ptr = alloc_psram_only(DUMP_BURST_MAX_WORDS, mem::size_of::<u32>()) as *mut u32;
        let rs_ptr = alloc_psram_only(sf_samples, mem::size_of::<Iq16>()) as *mut Iq16;
        if words_ptr.is_null() || rs_ptr.is_null() {
            if !words_ptr.is_null() { free(words_ptr as *mut c_void); }
            if !rs_ptr.is_null() { free(rs_ptr as *mut c_void); }
            printf(c"lte sib err: psram oom for 16 MS/s burst\n".as_ptr());
            free(raw_ptr as *mut c_void);
            free(win_ptr as *mut c_void);
            free(lte_ptr as *mut c_void);
            return;
        }
        let words = slice::from_raw_parts_mut(words_ptr, DUMP_BURST_MAX_WORDS);
        let rs = slice::from_raw_parts_mut(rs_ptr, sf_samples);
        let cfg = match BurstConfig::new(DUMP_BURST_MAX_WORDS, SdrRate::Msps16) {
            Ok(c) => c,
            Err(_) => {
                free(words_ptr as *mut c_void);
                free(rs_ptr as *mut c_void);
                free(raw_ptr as *mut c_void);
                free(win_ptr as *mut c_void);
                free(lte_ptr as *mut c_void);
                return;
            }
        };
        match burst_capture_raw(&cfg, words) {
            Ok(res) if !res.timed_out && res.sentinel_hits == 0 => {
                // Linear resample 16 MS/s -> target_fs; raw Bank 2 needs `q` negation!
                let step = 16_000_000.0f32 / (target_fs as f32);
                let max_idx = res.count.saturating_sub(2);
                for (i, dst) in rs.iter_mut().enumerate() {
                    let pos = (i as f32) * step;
                    let idx = (pos as usize).min(max_idx);
                    let frac = pos - (idx as f32);
                    let mut s0 = IqSample::from_raw(words[idx]);
                    let mut s1 = IqSample::from_raw(words[idx + 1]);
                    s0.q = s0.q.saturating_neg();
                    s1.q = s1.q.saturating_neg();
                    let ii = (s0.i as f32) + ((s1.i - s0.i) as f32) * frac;
                    let qq = (s0.q as f32) + ((s1.q - s0.q) as f32) * frac;
                    *dst = Iq16::new(ii as i16, qq as i16);
                }
                let mut ok_any = false;
                let mut last_err = LteError::NotFound;
                for sf in [5u8, 0u8] {
                    bindings::vTaskDelay(1);
                    match try_decode_sib_subframe(
                        rs,
                        obs.pci,
                        sf,
                        obs.cfo_hz as f32,
                        n_rb,
                        n_fft,
                        &mib,
                    ) {
                        Ok(true) => {
                            ok_any = true;
                            break;
                        }
                        Ok(false) => {}
                        Err(e) => last_err = e,
                    }
                }
                if !ok_any {
                    printf(
                        c"lte sib: no SIB TB decoded from single-shot %uPRB burst (last_err=%s; requires subframe-aligned capture)\n"
                            .as_ptr(),
                        mib.dl_bw_prb as c_uint,
                        lte_err_name(last_err),
                    );
                }
            }
            Ok(res) => {
                printf(
                    c"lte sib: 16 MS/s Bank 2 capture incomplete (timeout=%d sentinels=%lu)\n"
                        .as_ptr(),
                    if res.timed_out { 1 } else { 0 } as c_int,
                    res.sentinel_hits as c_ulong,
                );
            }
            Err(_) => {
                printf(c"lte sib: 16 MS/s Bank 2 capture failed\n".as_ptr());
            }
        }

        free(words_ptr as *mut c_void);
        free(rs_ptr as *mut c_void);
        free(raw_ptr as *mut c_void);
        free(win_ptr as *mut c_void);
        free(lte_ptr as *mut c_void);
    }

    #[cfg(not(all(target_arch = "xtensa", openmac_target_esp32s3)))]
    #[inline(never)]
    unsafe fn cli_handle_lte_sib(_argc: usize, _argv: &[*mut c_char; 8]) {
        printf(c"lte sib: ESP32-S3 target only\n".as_ptr());
    }

    #[inline(never)]
    pub unsafe fn cli_handle_lte(argc: usize, argv: &[*mut c_char; 8]) {
        if argc < 2 || strcmp(argv[1], c"status".as_ptr()) == 0 {
            cli_handle_lte_status();
        } else if strcmp(argv[1], c"bands".as_ptr()) == 0 {
            cli_handle_lte_bands();
        } else if strcmp(argv[1], c"netif".as_ptr()) == 0 {
            crate::lte_netif::device::cli_handle_lte_netif(argc, argv);
        } else if strcmp(argv[1], c"sim".as_ptr()) == 0 {
            cli_handle_lte_sim(argc, argv);
        } else if strcmp(argv[1], c"mib".as_ptr()) == 0 {
            cli_handle_lte_mib(argc, argv);
        } else if strcmp(argv[1], c"sib".as_ptr()) == 0 {
            cli_handle_lte_sib(argc, argv);
        } else if strcmp(argv[1], c"loopback".as_ptr()) == 0 {
            cli_handle_lte_loopback();
        } else {
            printf(
                c"usage: lte status | bands | netif status|init | sim status|save|load [kv]|clear | mib <mhz> [ms] | sib <mhz> [ms] | loopback\n"
                    .as_ptr(),
            );
        }
    }
}
