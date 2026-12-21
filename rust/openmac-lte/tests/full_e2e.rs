//! Full cross-layer end-to-end tests combining `openmac_lte::{phy, sim, sim_adapter, stack}`:
//! 1. `PBCH/MIB` IQ encode -> unaligned multi-ms stream decode -> `stack::traits::MibInfo`.
//! 2. Real UPER `Sib1` / `Sib2` -> `DCI 1C` / `SI-RNTI` Turbo-coded PDSCH IQ -> decode bit-exact.
//! 3. Full `LteUe` <-> `FakeEnodeB` attach with real 3GPP TS 35.207 Test Set 1 Milenage
//!    (`AUTS` resync + success), real `EEA2`/`EIA2`/`KDF`, IPv4/UDP echo, TCP handshake/echo/FIN,
//!    and protected `DetachRequest`.

use openmac_lte::phy::{
    decode_dl_subframe_tb, decode_mib_from_stream, encode_dl_sib_subframe, encode_pbch_subframe0,
    sin_cos_f32, Complex32, CyclicPrefix, DciFormat, DciGrant, Mib, Modulation, PdcchRegCoord,
    TurboScratch, DCI_1C_TBS_TABLE, N_SC_RB, SAMPLE_RATE_1P92M_HZ, SI_RNTI,
    SUBFRAME_SAMPLES_1P92M, TAU, TURBO_WIN,
};
use openmac_lte::sim::{sqn_to_bytes, Milenage, SimProfile};
use openmac_lte::sim_adapter::{plmn_to_stack_id, SimCrypto, SoftUsim};
use openmac_lte::stack::loopback::{
    decode_ipv4_tcp, decode_ipv4_udp, encode_ipv4_tcp, encode_ipv4_udp, FakeEnodeB,
    FakeEnodeBConfig, TcpHeader, TCP_ACK, TCP_FIN, TCP_PSH, TCP_SYN,
};
use openmac_lte::stack::traits::{
    CipherAlgo, Direction, IntegrityAlgo, IpSink, MibInfo, NasSecurity, PlmnId, UsimAuth,
};
use openmac_lte::stack::ue::{LteUe, UeConfig, UeState, MAX_IP_FRAME_LEN};
use openmac_lte::stack::uper::{
    PlmnIdentityInfo, SiPeriodicity, SiWindowLength, Sib1, Sib2, MAX_PLMN_LIST,
};
use openmac_lte::{Iq16, LteError, LteResult};

struct Rng(u64);

impl Rng {
    fn next_u32(&mut self) -> u32 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        (x >> 16) as u32
    }

    fn next_uniform(&mut self) -> f32 {
        ((self.next_u32() & 0x00ff_ffff) as f32) / (0x0100_0000 as f32)
    }

    fn next_normal(&mut self) -> f32 {
        let mut s = 0.0f32;
        for _ in 0..12 {
            s += self.next_uniform();
        }
        s - 6.0
    }
}

fn add_awgn_iq16(samples: &mut [Iq16], sigma: f32, rng: &mut Rng) {
    for s in samples.iter_mut() {
        let i = (s.i as f32 + sigma * rng.next_normal()).clamp(-32767.0, 32767.0);
        let q = (s.q as f32 + sigma * rng.next_normal()).clamp(-32767.0, 32767.0);
        *s = Iq16::new(i as i16, q as i16);
    }
}

fn apply_cfo_iq16(samples: &mut [Iq16], cfo_hz: f32, sample_rate_hz: f32) {
    for (n, s) in samples.iter_mut().enumerate() {
        let phase = TAU * cfo_hz * (n as f32) / sample_rate_hz;
        let (sin_p, cos_p) = sin_cos_f32(phase);
        let i = s.i as f32;
        let q = s.q as f32;
        let ri = (i * cos_p - q * sin_p).clamp(-32767.0, 32767.0);
        let rq = (i * sin_p + q * cos_p).clamp(-32767.0, 32767.0);
        *s = Iq16::new(ri as i16, rq as i16);
    }
}

fn build_autn(m: &Milenage, rand: &[u8; 16], sqn: u64, amf: &[u8; 2]) -> [u8; 16] {
    let sqn_b = sqn_to_bytes(sqn);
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

fn select_dci_1c_mcs(min_bits: usize) -> (u8, usize) {
    for (mcs, &tbs) in DCI_1C_TBS_TABLE.iter().enumerate() {
        if (tbs as usize) >= min_bits {
            return (mcs as u8, tbs as usize);
        }
    }
    panic!("payload ({min_bits} bits) exceeds DCI 1C TBS table");
}

struct VecIpSink {
    dl_packets: Vec<Vec<u8>>,
    ul_packets: Vec<Vec<u8>>,
}

impl VecIpSink {
    fn new() -> Self {
        Self {
            dl_packets: Vec::new(),
            ul_packets: Vec::new(),
        }
    }
}

impl IpSink for VecIpSink {
    fn on_dl_ipv4(&mut self, packet: &[u8]) -> LteResult<()> {
        self.dl_packets.push(packet.to_vec());
        Ok(())
    }

    fn poll_ul_ipv4(&mut self, out: &mut [u8]) -> LteResult<Option<usize>> {
        if self.ul_packets.is_empty() {
            return Ok(None);
        }
        let pkt = self.ul_packets.remove(0);
        if out.len() < pkt.len() {
            return Err(LteError::BufferTooSmall);
        }
        out[..pkt.len()].copy_from_slice(&pkt);
        Ok(Some(pkt.len()))
    }
}

fn pump_until_quiet(
    ue: &mut LteUe,
    enb: &mut FakeEnodeB,
    sec: &SimCrypto,
    usim: &mut SoftUsim,
    sink: &mut VecIpSink,
) {
    let mut frame = [0u8; 400];
    for _ in 0..200 {
        let mut moved = false;
        while let Some(len) = ue
            .poll_ul_mac_pdu(sec, sink, &mut frame, 140)
            .expect("UL poll failed")
        {
            enb.on_ul_mac_pdu(&frame[..len], sec, sec)
                .expect("eNodeB UL rx failed");
            moved = true;
        }
        while let Some(len) = enb.poll_dl_mac_pdu(&mut frame).expect("DL poll failed") {
            ue.on_dl_mac_pdu(&frame[..len], sec, sec, usim, sink)
                .expect("UE DL rx failed");
            moved = true;
        }
        if !moved {
            break;
        }
    }
}

#[test]
fn phy_pbch_mib_roundtrip_into_stack_mib_info() {
    let mut rng = Rng(0x2026_1220_0001);
    let cases = [
        (151u16, 1u8, 50u8, 73u8, 2u8, 1_150.0f32),
        (246u16, 2u8, 100u8, 201u8, 1u8, -850.0f32),
    ];

    for (pci, ports, bw_prb, sfn_msb8, sfn_mod4, cfo_hz) in cases {
        let mib = Mib {
            dl_bw_prb: bw_prb,
            phich_duration_extended: false,
            phich_resource_raw: 1,
            sfn_msb8,
            sfn_mod4,
            num_ant_ports: ports,
            spare: 0,
        };
        let mut p0 = vec![Complex32::ZERO; SUBFRAME_SAMPLES_1P92M];
        let mut p1 = vec![Complex32::ZERO; SUBFRAME_SAMPLES_1P92M];
        if ports == 2 {
            encode_pbch_subframe0(&mib, pci, CyclicPrefix::Normal, &mut p0, Some(&mut p1)).unwrap();
        } else {
            encode_pbch_subframe0(&mib, pci, CyclicPrefix::Normal, &mut p0, None).unwrap();
        }

        // Embed subframe 0 at an arbitrary non-aligned offset inside a 5 ms stream.
        let sf0_off = 1920 + 613;
        let mut stream = vec![Iq16::default(); 5 * SUBFRAME_SAMPLES_1P92M];
        for i in 0..SUBFRAME_SAMPLES_1P92M {
            let s = if ports == 2 {
                Complex32::new(p0[i].re + p1[i].re, p0[i].im + p1[i].im)
            } else {
                p0[i]
            };
            stream[sf0_off + i] = Iq16::new(
                (s.re * 6000.0).clamp(-32767.0, 32767.0) as i16,
                (s.im * 6000.0).clamp(-32767.0, 32767.0) as i16,
            );
        }
        apply_cfo_iq16(&mut stream, cfo_hz, SAMPLE_RATE_1P92M_HZ);
        add_awgn_iq16(&mut stream, 90.0, &mut rng);

        let decoded = decode_mib_from_stream(&stream, pci, cfo_hz).unwrap();
        assert_eq!(decoded.mib, mib);
        assert!(
            decoded.subframe0_offset.abs_diff(sf0_off) <= 4,
            "subframe0_offset={} expected {}±4 (within CP)",
            decoded.subframe0_offset,
            sf0_off
        );
        assert!(
            decoded.snr_db > 5.0,
            "pci={pci} ports={ports} off={} (expected {sf0_off}) snr_db={}",
            decoded.subframe0_offset,
            decoded.snr_db
        );

        let info = MibInfo {
            dl_bw_prb: decoded.mib.dl_bw_prb,
            sfn: decoded.mib.sfn(),
            num_ant_ports: decoded.mib.num_ant_ports,
        };
        assert_eq!(info.dl_bw_prb, bw_prb);
        assert_eq!(info.sfn, ((sfn_msb8 as u16) << 2) | (sfn_mod4 as u16));
        assert_eq!(info.num_ant_ports, ports);
    }
}

#[test]
fn uper_sib1_sib2_through_phy_dci1c_bit_exact() {
    let mut rng = Rng(0x2026_1220_0002);
    let pci = 151u16;
    let cp = CyclicPrefix::Normal;
    let n_rb_dl = 6usize;
    let n_fft = 128usize;
    let n_sc = n_rb_dl * N_SC_RB;
    let n_sym_sf = cp.symbols_per_subframe();

    let mib = Mib {
        dl_bw_prb: 6,
        phich_duration_extended: false,
        phich_resource_raw: 0,
        sfn_msb8: 10,
        sfn_mod4: 2,
        num_ant_ports: 1,
        spare: 0,
    };

    let mut plmn_list = [PlmnIdentityInfo::default(); MAX_PLMN_LIST];
    plmn_list[0] = PlmnIdentityInfo {
        plmn: PlmnId::new([0, 0, 1], [0, 1, 0], 2),
        cell_reserved_for_operator_use: false,
    };
    let sib1 = Sib1 {
        plmn_list,
        plmn_count: 1,
        tac: 0x0042,
        cell_id: 0x01AB_CDE,
        cell_barred: false,
        intra_freq_reselection_allowed: true,
        freq_band_indicator: 1,
        si_window_length_ms: SiWindowLength::Ms20,
        si_periodicity_rf: SiPeriodicity::Rf16,
        q_rx_lev_min: -64,
        tdd_config: None,
        system_info_value_tag: 0,
    };
    let sib2 = Sib2 {
        ul_earfcn: Some(18_100),
        ul_bw_prb: 6,
        prach_config_index: 3,
        root_seq_index: 12,
        high_speed_flag: false,
        zero_correlation_zone: 2,
        prach_freq_offset: 1,
        t300_ms: 1000,
        t301_ms: 1000,
        t310_ms: 1000,
        t311_ms: 10000,
        n310: 10,
        n311: 1,
    };

    let mut sib1_uper = [0u8; 64];
    let sib1_len = sib1.encode(&mut sib1_uper).unwrap();
    let mut sib2_uper = [0u8; 64];
    let sib2_len = sib2.encode(&mut sib2_uper).unwrap();

    // Shared scratch buffers for encode + decode.
    let mut grid = vec![Complex32::ZERO; n_sym_sf * n_sc];
    let mut rx_grid = vec![Complex32::ZERO; n_sym_sf * n_sc];
    let mut h0_grid = vec![Complex32::ZERO; n_sym_sf * n_sc];
    let mut fft_work = vec![Complex32::ZERO; n_fft];
    let mut regs = vec![PdcchRegCoord { sym: 0, k_start: 0 }; 180];
    let mut wa = vec![0u8; 6144];
    let mut wb = vec![0u8; 6148];
    let mut wc = vec![0u8; 6148];
    let mut wd = vec![0u8; 6148];
    let mut e_buf = vec![0u8; 4096];
    let mut llrs = vec![0.0f32; 4096];
    let mut s0 = vec![0.0f32; 6148];
    let mut s1 = vec![0.0f32; 6148];
    let mut s2 = vec![0.0f32; 6148];
    let mut ext = vec![0.0f32; 6144];
    let mut ext_tmp = vec![0.0f32; 6144];
    let mut alpha_cp = vec![[0.0f32; 8]; (6144 + TURBO_WIN - 1) / TURBO_WIN];
    let mut bits_buf = vec![0u8; 6144];

    for (label, raw_uper, sf_idx) in [
        ("SIB1", &sib1_uper[..sib1_len], 5u8),
        ("SIB2", &sib2_uper[..sib2_len], 1u8),
    ] {
        let (mcs, tbs_bits) = select_dci_1c_mcs(raw_uper.len() * 8);
        let tb_bytes_len = (tbs_bits + 7) / 8;
        let mut tx_tb = vec![0u8; tb_bytes_len];
        tx_tb[..raw_uper.len()].copy_from_slice(raw_uper);

        let grant = DciGrant {
            format: DciFormat::Format1C,
            rnti: SI_RNTI,
            aggregation: 4,
            cce_start: 0,
            prb_start: 0,
            prb_len: 6,
            distributed: true,
            mcs,
            harq_pid: 0,
            ndi: false,
            rv_idx: 0,
            tpc: 0,
            gap_value: 0,
        };

        let mut iq = vec![Iq16::default(); cp.subframe_samples(n_fft)];
        encode_dl_sib_subframe(
            &tx_tb,
            tbs_bits,
            pci,
            sf_idx,
            2, // CFI=2 -> 3 control symbols at 6 PRB
            &mib,
            &grant,
            Modulation::Qpsk,
            n_rb_dl,
            n_fft,
            cp,
            sf_idx == 5,
            5500.0,
            &mut iq,
            &mut grid,
            &mut fft_work,
            &mut regs,
            &mut wa,
            &mut wb,
            &mut wc,
            &mut wd,
            &mut e_buf,
        )
        .unwrap();

        add_awgn_iq16(&mut iq, 200.0, &mut rng);

        let mut t_scratch = TurboScratch {
            ext: &mut ext,
            ext_tmp: &mut ext_tmp,
            alpha_cp: &mut alpha_cp,
        };
        let mut rx_tb = vec![0u8; tb_bytes_len];
        let (got_grant, meta, metrics) = decode_dl_subframe_tb(
            &iq,
            pci,
            sf_idx,
            0.0,
            SAMPLE_RATE_1P92M_HZ,
            n_rb_dl,
            n_fft,
            cp,
            &mib,
            &[SI_RNTI],
            Modulation::Qpsk,
            sf_idx == 5,
            &mut fft_work,
            &mut rx_grid,
            &mut h0_grid,
            None,
            &mut regs,
            &mut llrs,
            &mut s0,
            &mut s1,
            &mut s2,
            &mut t_scratch,
            &mut bits_buf,
            &mut rx_tb,
        )
        .unwrap();

        assert_eq!(got_grant.format, DciFormat::Format1C, "{label} format");
        assert_eq!(got_grant.rnti, SI_RNTI, "{label} rnti");
        assert_eq!(got_grant.mcs, mcs, "{label} mcs");
        assert_eq!(meta.bit_len, tbs_bits, "{label} tbs bits");
        assert_eq!(rx_tb, tx_tb, "{label} TB bytes not bit-exact");
        assert!(metrics.snr_db > 15.0, "{label} snr too low: {}", metrics.snr_db);

        if label == "SIB1" {
            assert_eq!(Sib1::decode(&rx_tb[..sib1_len]).unwrap(), sib1);
        } else {
            assert_eq!(Sib2::decode(&rx_tb[..sib2_len]).unwrap(), sib2);
        }
    }
}

#[test]
fn full_real_crypto_attach_resync_udp_tcp_and_detach() {
    // Official ETSI/3GPP TS 35.207 V19.0.0 Test Set 1 (public lab test vector, NOT a real SIM).
    // Test PLMN 001-01 (3GPP test network) with AMF 0xb9b9 (EPS separation MSB set).
    let profile_kv = "\
        imsi=001010123456789\n\
        plmn=001-01\n\
        k=465b5ce8b199b49faa5f0a2ee238a6bc\n\
        op=cdc202d5123e20f62b6d676ac72cb318\n\
        amf=b9b9\n\
        sqn=0xff9bb4d0b607\n\
        apn=internet\n";
    let profile = SimProfile::parse_kv(profile_kv).unwrap();
    let disp = format!("{profile}");
    let dbg = format!("{profile:?}");
    assert!(!disp.contains("465b5ce8") && !dbg.contains("465b5ce8"));
    assert!(!disp.contains("cd63cb71") && !dbg.contains("cd63cb71"));

    let plmn = plmn_to_stack_id(&profile.plmn).unwrap();
    assert_eq!(plmn, PlmnId::new([0, 0, 1], [0, 1, 0], 2));

    let sec = SimCrypto;
    // Unsupported / null-integrity algorithms must fail honestly.
    assert_eq!(
        sec.mac_nas(
            IntegrityAlgo::Eia0,
            0,
            0,
            Direction::Uplink,
            &[0u8; 16],
            b"x"
        ),
        Err(LteError::Unsupported)
    );
    assert_eq!(
        sec.crypt_nas(
            CipherAlgo::Eea1,
            0,
            0,
            Direction::Uplink,
            &[0u8; 16],
            &mut [1u8]
        ),
        Err(LteError::Unsupported)
    );

    let net_milenage = profile.to_milenage();
    let rand = [
        0x23, 0x55, 0x3c, 0xbe, 0x96, 0x37, 0xa8, 0x9d, 0x21, 0x8a, 0xe6, 0x4d, 0xae, 0x47, 0xbf,
        0x35,
    ];
    let sqn_ms = profile.sqn; // 0xff9bb4d0b607
    let sqn_stale = sqn_ms - 0x0107; // 0xff9bb4d0b500 (strictly stale)
    let sqn_fresh = sqn_ms + 0x0019; // 0xff9bb4d0b620 (fresh, SEQ delta = 1)
    let autn_stale = build_autn(&net_milenage, &rand, sqn_stale, &profile.amf);
    let autn_fresh = build_autn(&net_milenage, &rand, sqn_fresh, &profile.amf);
    let expected_auts = net_milenage.build_auts(&rand, sqn_ms);
    let expected_f = net_milenage.f2345(&rand);

    // Tampered MAC-A and cleared EPS AMF separation bit must fail with AuthFailed.
    let mut usim_chk = SoftUsim::from_profile(&profile);
    let mut bad_mac = autn_fresh;
    bad_mac[15] ^= 0x01;
    assert_eq!(
        usim_chk.authenticate(&rand, &bad_mac),
        Err(LteError::AuthFailed)
    );
    let non_eps_autn = build_autn(&net_milenage, &rand, sqn_fresh, &[0x39, 0xb9]);
    assert_eq!(
        usim_chk.authenticate(&rand, &non_eps_autn),
        Err(LteError::AuthFailed)
    );

    let mut cfg = FakeEnodeBConfig::lab_default();
    cfg.simulate_sqn_mismatch_once = true;
    cfg.rand_challenge = rand;
    cfg.autn_stale = autn_stale;
    cfg.autn_fresh = autn_fresh;
    cfg.expected_res = expected_f.res;
    cfg.expected_res_len = 8;
    cfg.expected_auts = expected_auts;
    cfg.ck = expected_f.ck;
    cfg.ik = expected_f.ik;
    cfg.sqn_xor_ak.copy_from_slice(&autn_fresh[0..6]);

    let mut enb = FakeEnodeB::new(cfg);
    let mut usim = SoftUsim::from_profile(&profile);
    let mut ue = LteUe::new(UeConfig::default().with_apn(b"internet").unwrap());
    let mut sink = VecIpSink::new();

    // 1. Cell selection from UPER SIB1/SIB2.
    let mut s1 = [0u8; 64];
    let mut s2 = [0u8; 64];
    let (mib, l1, l2) = enb.broadcast_sibs(&mut s1, &mut s2).unwrap();
    ue.select_cell(mib, &s1[..l1], &s2[..l2]).unwrap();
    assert_eq!(ue.state(), UeState::CellSelected);

    // 2. RRC Connection Request (CCCH) + RAR -> TC-RNTI.
    let mut mac_buf = [0u8; 128];
    let mlen = ue.build_rrc_connection_request(&mut mac_buf).unwrap();
    enb.on_ul_mac_pdu(&mac_buf[..mlen], &sec, &sec).unwrap();
    let rar = enb.take_pending_rar().expect("expected RAR");
    assert_eq!(ue.on_rar(&rar, Some(7)).unwrap(), cfg.assigned_c_rnti);

    // 3. Complete full Attach with real Milenage (AUTS resync + success) and real EEA2/EIA2/KDF.
    pump_until_quiet(&mut ue, &mut enb, &sec, &mut usim, &mut sink);
    assert_eq!(ue.auth_sync_failures(), 1);
    assert_eq!(usim.sqn(), sqn_fresh);
    assert!(enb.resync_received);
    assert!(enb.is_attached());
    let bearer = ue.bearer().expect("UE must be attached with BearerInfo");
    assert_eq!(bearer, cfg.bearer);

    // 4. Real IPv4/UDP echo (400 B payload forces multi-segment RLC AM + real AES-128-CTR DRB1).
    let ue_ip = bearer.ipv4;
    let peer_ip = [10, 45, 0, 1];
    let udp_payload: Vec<u8> = (0..400u16).map(|i| ((i * 7) & 0xff) as u8).collect();
    let mut pkt = [0u8; MAX_IP_FRAME_LEN];
    let udp_len = encode_ipv4_udp(ue_ip, peer_ip, 50000, 5353, &udp_payload, &mut pkt).unwrap();
    sink.ul_packets.push(pkt[..udp_len].to_vec());
    pump_until_quiet(&mut ue, &mut enb, &sec, &mut usim, &mut sink);
    assert_eq!(sink.dl_packets.len(), 1);
    let rx_udp_buf = sink.dl_packets.remove(0);
    let rx_udp = decode_ipv4_udp(&rx_udp_buf).unwrap();
    assert_eq!(rx_udp.payload, udp_payload.as_slice());

    // Confirm corrupted IPv4 checksum is rejected.
    pkt[10] ^= 0xff;
    assert_eq!(decode_ipv4_udp(&pkt[..udp_len]), Err(LteError::CrcMismatch));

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
        &mut pkt,
    )
    .unwrap();
    sink.ul_packets.push(pkt[..syn_len].to_vec());
    pump_until_quiet(&mut ue, &mut enb, &sec, &mut usim, &mut sink);
    let syn_ack_buf = sink.dl_packets.remove(0);
    let syn_ack = decode_ipv4_tcp(&syn_ack_buf).unwrap();
    assert_eq!(syn_ack.header.flags, TCP_SYN | TCP_ACK);
    assert_eq!(syn_ack.header.ack, 1001);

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
        &mut pkt,
    )
    .unwrap();
    sink.ul_packets.push(pkt[..ack_len].to_vec());
    pump_until_quiet(&mut ue, &mut enb, &sec, &mut usim, &mut sink);

    let tcp_msg = b"openmac-lte real-crypto ts35.207 tcp echo!";
    let data_len = encode_ipv4_tcp(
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
        &mut pkt,
    )
    .unwrap();
    sink.ul_packets.push(pkt[..data_len].to_vec());
    pump_until_quiet(&mut ue, &mut enb, &sec, &mut usim, &mut sink);
    let echo_buf = sink.dl_packets.remove(0);
    let echo = decode_ipv4_tcp(&echo_buf).unwrap();
    assert_eq!(echo.header.flags, TCP_PSH | TCP_ACK);
    assert_eq!(echo.payload, tcp_msg);
    assert_eq!(echo.header.ack, 1001 + tcp_msg.len() as u32);

    let fin_len = encode_ipv4_tcp(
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
        &mut pkt,
    )
    .unwrap();
    sink.ul_packets.push(pkt[..fin_len].to_vec());
    pump_until_quiet(&mut ue, &mut enb, &sec, &mut usim, &mut sink);
    let fin_ack_buf = sink.dl_packets.remove(0);
    let fin_ack = decode_ipv4_tcp(&fin_ack_buf).unwrap();
    assert_eq!(fin_ack.header.flags, TCP_FIN | TCP_ACK);

    // 6. Clean security-protected DetachRequest.
    ue.initiate_detach(false, &sec, &sec).unwrap();
    pump_until_quiet(&mut ue, &mut enb, &sec, &mut usim, &mut sink);
    assert!(enb.detach_received);
}
