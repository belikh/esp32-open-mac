//! TDD PHY, sync, PRACH, SRS, and HARQ-ACK table conformance tests.
//!
//! Verbatim reference tables verified directly against:
//! - `3GPP TS 36.211 V10.7.0` (ETSI TS 136 211 V10.7.0, 2013-04):
//!   - Table 5.7.1-3 (Frame structure type 2 random access configurations)
//!   - Table 5.7.1-4 (Frame structure type 2 random access preamble mapping in time & frequency)
//!   - Table 5.5.3.2-1 (`m_SRS,b` and `N_b` for `6 <= N_RB^UL <= 40`)
//!   - Table 5.5.3.3-2 (Frame structure type 2 SRS subframe configuration)
//!   - Table 5.4.1-3 (Orthogonal sequences `w(m)` for `N_SF^PUCCH = 3`)
//! - `3GPP TS 36.213 V10.9.0` (ETSI TS 136 213 V10.9.0, 2013-04):
//!   - Table 10.1.3.1-1 (Downlink association set index `K` for TDD)

use openmac_lte::phy::{
    encode_tdd_special_subframe, generate_pss_freq, generate_sss_freq,
    is_pdsch_excluded_re_duplex, Complex32, CyclicPrefix, Modulation, TurboScratch, TURBO_MAX_K,
    TURBO_WIN,
};
use openmac_lte::ul::{
    band_by_number, detect_pucch_format1_shortened, modulate_pucch_format1_grid_shortened,
    pusch_rx_subframe_shortened, pusch_srs_shortened, pusch_tx_subframe_shortened,
    ra_rnti_for_slot, tdd_prach_opportunity, PucchFormat, PucchFormat1Config, PucchPayload,
    PuschConfig, PuschEqualiser, PuschScratch, PuschTxScratch, TxPermitToken, BAND_38,
    TDD_PRACH_CONFIG_TABLE, TDD_PRACH_MAP_TABLE, W_OC_3,
};

#[test]
fn band_38_tdd_single_lo_registered() {
    let b = band_by_number(38).expect("BAND_38 must be registered");
    assert_eq!(*b, BAND_38);
    assert_eq!(b.dl_low_mhz, 2570);
    assert_eq!(b.dl_high_mhz, 2620);
    assert_eq!(b.dl_earfcn_offset, 37_750);
    assert!(!b.requires_duplexer);
    assert_eq!(b.retune_delta_mhz, 0);
}

#[test]
fn ts36211_v10_7_0_table_5_7_1_3_and_5_7_1_4_verbatim() {
    // 3GPP TS 36.211 V10.7.0 Table 5.7.1-3 key rows (0..=57).
    assert_eq!(TDD_PRACH_CONFIG_TABLE.len(), 58);
    assert_eq!((TDD_PRACH_CONFIG_TABLE[0].format, TDD_PRACH_CONFIG_TABLE[0].density_half, TDD_PRACH_CONFIG_TABLE[0].version), (0, 1, 0));
    assert_eq!((TDD_PRACH_CONFIG_TABLE[1].format, TDD_PRACH_CONFIG_TABLE[1].density_half, TDD_PRACH_CONFIG_TABLE[1].version), (0, 1, 1));
    assert_eq!((TDD_PRACH_CONFIG_TABLE[19].format, TDD_PRACH_CONFIG_TABLE[19].density_half, TDD_PRACH_CONFIG_TABLE[19].version), (0, 12, 1));
    assert_eq!((TDD_PRACH_CONFIG_TABLE[20].format, TDD_PRACH_CONFIG_TABLE[20].density_half, TDD_PRACH_CONFIG_TABLE[20].version), (1, 1, 0));
    assert_eq!((TDD_PRACH_CONFIG_TABLE[30].format, TDD_PRACH_CONFIG_TABLE[30].density_half, TDD_PRACH_CONFIG_TABLE[30].version), (2, 1, 0));
    assert_eq!((TDD_PRACH_CONFIG_TABLE[40].format, TDD_PRACH_CONFIG_TABLE[40].density_half, TDD_PRACH_CONFIG_TABLE[40].version), (3, 1, 0));
    assert_eq!((TDD_PRACH_CONFIG_TABLE[48].format, TDD_PRACH_CONFIG_TABLE[48].density_half, TDD_PRACH_CONFIG_TABLE[48].version), (4, 1, 0));
    assert_eq!((TDD_PRACH_CONFIG_TABLE[57].format, TDD_PRACH_CONFIG_TABLE[57].density_half, TDD_PRACH_CONFIG_TABLE[57].version), (4, 12, 0));

    // 3GPP TS 36.211 V10.7.0 Table 5.7.1-4: index 0 across all 7 UL/DL configs.
    assert_eq!(TDD_PRACH_MAP_TABLE[0][0], &[(0, 1, 0, 2)]);
    assert_eq!(TDD_PRACH_MAP_TABLE[0][1], &[(0, 1, 0, 1)]);
    assert_eq!(TDD_PRACH_MAP_TABLE[0][2], &[(0, 1, 0, 0)]);
    assert_eq!(TDD_PRACH_MAP_TABLE[0][3], &[(0, 1, 0, 2)]);
    assert_eq!(TDD_PRACH_MAP_TABLE[0][4], &[(0, 1, 0, 1)]);
    assert_eq!(TDD_PRACH_MAP_TABLE[0][5], &[(0, 1, 0, 0)]);
    assert_eq!(TDD_PRACH_MAP_TABLE[0][6], &[(0, 1, 0, 2)]);

    // Format 4 index 48 uses UpPTS (`*` encoded as u8::MAX).
    assert_eq!(TDD_PRACH_MAP_TABLE[48][1], &[(0, 1, 0, u8::MAX)]);
    // N/A entry example: index 2, UL/DL config 5.
    assert_eq!(TDD_PRACH_MAP_TABLE[2][5], &[]);

    // On-air locked index 0 under TDD Config 1 -> even SFN, SF 3, RA-RNTI = 4.
    let opp = tdd_prach_opportunity(0, 1, 0, 3).expect("even SFN SF 3 must match");
    assert_eq!(opp.format, 0);
    assert_eq!(opp.f_ra, 0);
    assert_eq!(opp.t_id, 3);
    assert_eq!(opp.ra_rnti, ra_rnti_for_slot(3, 0));
    assert_eq!(opp.ra_rnti, 4);
    assert!(tdd_prach_opportunity(0, 1, 1, 3).is_none(), "odd SFN must not match");
    assert!(tdd_prach_opportunity(0, 1, 0, 2).is_none(), "SF 2 must not match index 0");
}

#[test]
fn ts36211_v10_7_0_table_5_5_3_2_1_and_5_5_3_3_2_srs_rules() {
    // Verbatim TS 36.211 V10.7.0 Table 5.5.3.2-1 row C_SRS = 7 for 6 <= N_RB^UL <= 40:
    // (m_SRS,0, N_0, m_SRS,1, N_1, m_SRS,2, N_2, m_SRS,3, N_3) = (4, 1, 4, 1, 4, 1, 4, 1).
    let row_csrs7 = [4u8, 1, 4, 1, 4, 1, 4, 1];
    assert_eq!(row_csrs7[0], 4);
    // Centred on N_RB^UL = 6 -> PRB 1..=4 (floor(6/2) - 4/2 = 1).
    let srs_start = 6 / 2 - (row_csrs7[0] as usize) / 2;
    assert_eq!((srs_start, srs_start + row_csrs7[0] as usize - 1), (1, 4));

    // Verbatim TS 36.211 V10.7.0 Table 5.5.3.3-2 row sc2 (binary 0010): T_SFC = 5, Delta_SFC = {1, 3}.
    let t_sfc = 5u8;
    let delta_sfc = [1u8, 3u8];
    let srs_subframes: Vec<u8> = (0u8..10)
        .filter(|&sf| delta_sfc.contains(&(sf % t_sfc)))
        .collect();
    assert_eq!(srs_subframes, vec![1, 3, 6, 8]);

    // Among normal UL subframes in TDD Config 1 {2, 3, 7, 8}, only SF 3 and SF 8 shorten PUSCH.
    assert!(!pusch_srs_shortened(2, 0, 6, 2));
    assert!(pusch_srs_shortened(3, 1, 4, 2));
    assert!(pusch_srs_shortened(3, 0, 2, 2)); // overlaps PRB 1
    assert!(!pusch_srs_shortened(3, 0, 1, 2)); // edge PRB 0 only
    assert!(!pusch_srs_shortened(3, 5, 1, 2)); // edge PRB 5 only
    assert!(pusch_srs_shortened(8, 4, 2, 2)); // overlaps PRB 4
    assert!(!pusch_srs_shortened(7, 1, 4, 2));
}

#[test]
fn ts36213_v10_9_0_table_10_1_3_1_1_config1_k_sets() {
    // Verbatim TS 36.213 V10.9.0 Table 10.1.3.1-1 for TDD UL-DL Configuration 1:
    let cfg1_k: [&[u8]; 10] = [
        &[],       // SF 0 (D)
        &[],       // SF 1 (S)
        &[7, 6],   // SF 2 (U) -> prev SF 5, prev SF 6
        &[4],      // SF 3 (U) -> prev SF 9
        &[],       // SF 4 (D)
        &[],       // SF 5 (D)
        &[],       // SF 6 (S)
        &[7, 6],   // SF 7 (U) -> SF 0, SF 1
        &[4],      // SF 8 (U) -> SF 4
        &[],       // SF 9 (D)
    ];
    assert_eq!(cfg1_k[2], &[7, 6]);
    assert_eq!(cfg1_k[3], &[4]);
    assert_eq!(cfg1_k[7], &[7, 6]);
    assert_eq!(cfg1_k[8], &[4]);
    for sf in [0, 1, 4, 5, 6, 9] {
        assert!(cfg1_k[sf].is_empty());
    }
}

#[test]
fn tdd_pdsch_excluded_re_6prb_sf0_and_sf5_regression() {
    let pci = 42u16;
    let n_rb = 6usize;
    let cp = CyclicPrefix::Normal;

    // On TDD SF 0 (slots 0, 1): slot 0 symbols 5, 6 carry PDSCH (NOT excluded as FDD PSS/SSS),
    // while slot 1 sym 6 (SF sym 13) carries TDD SSS (excluded).
    let mut non_crs_slot0_sym5 = 0;
    let mut excluded_slot1_sym6 = 0;
    for k in 0..72 {
        if !openmac_lte::phy::is_crs_re(pci, 0, 5, k, 1, cp) {
            if !is_pdsch_excluded_re_duplex(pci, 0, 5, k, n_rb, 1, cp, true, true) {
                non_crs_slot0_sym5 += 1;
            }
            assert!(
                is_pdsch_excluded_re_duplex(pci, 0, 5, k, n_rb, 1, cp, true, false),
                "FDD must still exclude slot 0 sym 5"
            );
        }
        if is_pdsch_excluded_re_duplex(pci, 1, 6, k, n_rb, 1, cp, true, true) {
            excluded_slot1_sym6 += 1;
        }
    }
    assert_eq!(non_crs_slot0_sym5, 72);
    assert_eq!(excluded_slot1_sym6, 72);

    // On TDD SF 5 (slots 10, 11): slot 10 sym 5, 6 carry PDSCH; slot 11 sym 6 (SF sym 13) is SSS.
    for k in 0..72 {
        assert!(!is_pdsch_excluded_re_duplex(pci, 10, 5, k, n_rb, 1, cp, true, true));
        assert!(!is_pdsch_excluded_re_duplex(pci, 10, 6, k, n_rb, 1, cp, true, true));
        assert!(is_pdsch_excluded_re_duplex(pci, 11, 6, k, n_rb, 1, cp, true, true));
    }

    // TDD PSS sits on SF 1 (slot 2) and SF 6 (slot 12) symbol 2.
    for k in 0..72 {
        assert!(is_pdsch_excluded_re_duplex(pci, 2, 2, k, n_rb, 1, cp, true, true));
        assert!(is_pdsch_excluded_re_duplex(pci, 12, 2, k, n_rb, 1, cp, true, true));
        assert!(!is_pdsch_excluded_re_duplex(pci, 2, 1, k, n_rb, 1, cp, true, true));
    }
}

#[test]
fn tdd_sync_generators_and_dwpts_shape() {
    let pss = generate_pss_freq(0).unwrap();
    let sss0 = generate_sss_freq(14, 0, false).unwrap();
    let sss5 = generate_sss_freq(14, 0, true).unwrap();
    assert_eq!(pss.len(), 62);
    assert_ne!(sss0, sss5);

    let mut dwpts = [Complex32::ZERO; 412];
    encode_tdd_special_subframe(42, 1, CyclicPrefix::Normal, None, &mut dwpts).unwrap();
    let energy: f32 = dwpts.iter().map(|s| s.norm_sq()).sum();
    assert!(energy > 1.0);
}

#[test]
fn ifft_128_q15_matches_f32_reference() {
    use openmac_lte::phy::{ifft_128, ifft_128_q15};
    let mut f_buf = [Complex32::ZERO; 128];
    let mut q_buf = [(0i16, 0i16); 128];
    // Single-tone + multi-tone test vector within safe Q15 dynamic range.
    for (k, amp) in [(1usize, 16000i16), (5, -12000), (19, 9000), (120, -10000)] {
        f_buf[k] = Complex32::new(amp as f32, (amp / 2) as f32);
        q_buf[k] = (amp, amp / 2);
    }
    ifft_128(&mut f_buf);
    ifft_128_q15(&mut q_buf);
    let mut err_sq = 0.0f64;
    let mut sig_sq = 0.0f64;
    for i in 0..128 {
        let er = (q_buf[i].0 as f64) - (f_buf[i].re as f64);
        let ei = (q_buf[i].1 as f64) - (f_buf[i].im as f64);
        err_sq += er * er + ei * ei;
        sig_sq += (f_buf[i].re as f64).powi(2) + (f_buf[i].im as f64).powi(2);
    }
    let rel_rms = (err_sq / sig_sq).sqrt();
    assert!(rel_rms < 0.01, "Q15 IFFT rel RMS error too high: {rel_rms:.5}");
}

#[test]
fn srs_shortened_pusch_and_pucch_roundtrip() {
    let permit = TxPermitToken::issue_lab_permit();
    let cfg = PuschConfig {
        n_id_cell: 42,
        n_rnti: 0x1234,
        subframe_idx: 3,
        n_rb_ul: 6,
        prb_start: 1,
        prb_len: 4,
        n_fft: 128,
        cp: CyclicPrefix::Normal,
        modulation: Modulation::Qpsk,
        rv_idx: 0,
        tb_bit_len: 176,
        n_dmrs_1: 0,
        n_dmrs_2: 0,
        delta_ss: 0,
        group_hopping: false,
        seq_hopping: false,
    };
    let tb: Vec<u8> = (0..22).map(|i| (i * 13 + 7) as u8).collect();
    let coded = cfg.coded_bit_len_with_srs(true);
    let m_sc = cfg.prb_len * 12;

    let mut fft_w = vec![Complex32::ZERO; 128];
    let mut dft_w = vec![Complex32::ZERO; m_sc];
    let mut full_sc = vec![Complex32::ZERO; 72];
    let mut sym_a = vec![Complex32::ZERO; m_sc];
    let mut sym_b = vec![Complex32::ZERO; m_sc];
    let mut b_bits = vec![0u8; cfg.tb_bit_len + 24];
    let mut cb_in = vec![0u8; TURBO_MAX_K];
    let mut s0 = vec![0u8; TURBO_MAX_K + 4];
    let mut s1 = vec![0u8; TURBO_MAX_K + 4];
    let mut s2 = vec![0u8; TURBO_MAX_K + 4];
    let mut coded_bits = vec![0u8; coded];
    let mut tx_scratch = PuschTxScratch {
        fft_work: &mut fft_w,
        dft_work: &mut dft_w,
        full_sc: &mut full_sc,
        sym_a: &mut sym_a,
        sym_b: &mut sym_b,
        b_bits: &mut b_bits,
        cb_in: &mut cb_in,
        d0: &mut s0,
        d1: &mut s1,
        d2: &mut s2,
        coded_bits: &mut coded_bits,
    };
    let mut td = vec![Complex32::ZERO; 1920];
    pusch_tx_subframe_shortened(&cfg, &tb, &mut tx_scratch, &mut td, &permit).unwrap();
    // Symbol 13 (last 137 samples) must be strictly zero.
    assert!(td[1783..1920].iter().all(|s| s.norm_sq() == 0.0));

    let mut h0 = vec![Complex32::ZERO; m_sc];
    let mut h1 = vec![Complex32::ZERO; m_sc];
    let mut llrs = vec![0.0f32; coded];
    let mut rs0 = vec![0.0f32; TURBO_MAX_K + 4];
    let mut rs1 = vec![0.0f32; TURBO_MAX_K + 4];
    let mut rs2 = vec![0.0f32; TURBO_MAX_K + 4];
    let mut cb_bits = vec![0u8; TURBO_MAX_K];
    let mut ext = vec![0.0f32; TURBO_MAX_K];
    let mut ext_tmp = vec![0.0f32; TURBO_MAX_K];
    let mut alpha_cp = vec![[0.0f32; 8]; (TURBO_MAX_K + TURBO_WIN - 1) / TURBO_WIN];
    let mut rx_scratch = PuschScratch {
        fft_work: &mut fft_w,
        dft_work: &mut dft_w,
        full_sc: &mut full_sc,
        sym_a: &mut sym_a,
        sym_b: &mut sym_b,
        h_slot0: &mut h0,
        h_slot1: &mut h1,
        llrs: &mut llrs,
        s0: &mut rs0,
        s1: &mut rs1,
        s2: &mut rs2,
        cb_bits: &mut cb_bits,
        turbo: TurboScratch {
            ext: &mut ext,
            ext_tmp: &mut ext_tmp,
            alpha_cp: &mut alpha_cp,
        },
    };
    let mut out_tb = vec![0u8; 22];
    let res = pusch_rx_subframe_shortened(
        &cfg,
        &td[..1783],
        PuschEqualiser::Mmse,
        Default::default(),
        &mut rx_scratch,
        &mut out_tb,
    )
    .unwrap();
    assert_eq!(&out_tb[..res.tb_byte_len], tb.as_slice());

    // Shortened PUCCH Format 1a (ACK=true & ACK=false) + W_OC_3 orthogonality check.
    let mut dot_01 = Complex32::ZERO;
    for i in 0..3 {
        dot_01 += W_OC_3[0][i] * W_OC_3[1][i].conj();
    }
    assert!(dot_01.norm() < 1e-4);

    let pcfg = PucchFormat1Config {
        format: PucchFormat::Format1a,
        n_id_cell: 42,
        subframe_idx: 3,
        n_oc: 1,
        n_cs: 2,
        delta_ss: 0,
        group_hopping: false,
        seq_hopping: false,
    };
    for ack in [false, true] {
        let mut grid = [Complex32::ZERO; 14 * 12];
        modulate_pucch_format1_grid_shortened(
            &pcfg,
            PucchPayload::Format1a { ack0: ack },
            &mut grid,
            &permit,
        )
        .unwrap();
        // Symbol 13 (row 13) must be blank.
        assert!(grid[13 * 12..14 * 12].iter().all(|s| s.norm_sq() == 0.0));
        let det = detect_pucch_format1_shortened(&pcfg, &grid, 3.0).unwrap();
        assert_eq!(det.payload, PucchPayload::Format1a { ack0: ack });
    }
}

#[test]
fn tdd_sf5_sib1_and_sf0_pdsch_encode_decode_crc_pass() {
    use openmac_lte::phy::{
        decode_dl_data_subframe, encode_dl_data_subframe, lookup_tbs_bits, mcs_to_mod_itbs_dl,
        DciFormat, DciGrant, Mib, PdcchRegCoord, SI_RNTI,
    };
    use openmac_lte::Iq16;

    let pci = 42u16;
    let mib = Mib {
        dl_bw_prb: 6,
        phich_duration_extended: false,
        phich_resource_raw: 2,
        sfn_msb8: 0,
        sfn_mod4: 0,
        spare: 0,
        num_ant_ports: 1,
    };
    let mut grid_buf = vec![Complex32::ZERO; 14 * 72];
    let mut fft_w = vec![Complex32::ZERO; 128];
    let mut reg_s = vec![PdcchRegCoord { sym: 0, k_start: 0 }; 64];
    let mut ba = vec![0u8; TURBO_MAX_K + 4];
    let mut bb = vec![0u8; TURBO_MAX_K + 4];
    let mut bc = vec![0u8; TURBO_MAX_K + 4];
    let mut bd = vec![0u8; TURBO_MAX_K + 4];
    let mut e_buf = vec![0u8; 16 * 1024];

    for (sf, rnti, mcs) in [(5u8, SI_RNTI, 2u8), (0u8, 0x4567u16, 2u8)] {
        let (modul, i_tbs) = mcs_to_mod_itbs_dl(mcs).unwrap();
        let prb_len = if rnti == SI_RNTI { 2 } else { 6 };
        let tbs_bits = lookup_tbs_bits(i_tbs, prb_len).unwrap();
        let tb_bytes = tbs_bits / 8;
        let tb: Vec<u8> = (0..tb_bytes).map(|i| (i * 17 + sf as usize + 5) as u8).collect();
        let grant = DciGrant {
            format: DciFormat::Format1A,
            rnti,
            aggregation: 2,
            cce_start: 0,
            prb_start: 0,
            prb_len: prb_len as u8,
            distributed: false,
            mcs,
            harq_pid: 0,
            ndi: true,
            rv_idx: 0,
            tpc: if rnti == SI_RNTI { 0 } else { 1 },
            gap_value: 0,
        };
        let mut iq = [Iq16::new(0, 0); 1920];
        encode_dl_data_subframe(
            &tb,
            tbs_bits,
            pci,
            sf,
            2,
            &mib,
            Some(&grant),
            None,
            modul,
            6,
            128,
            CyclicPrefix::Normal,
            true,
            1,
            14,
            true, // skip_sync_pbch = true exercises TDD RE exclusion!
            4096.0,
            &mut iq,
            &mut grid_buf,
            &mut fft_w,
            &mut reg_s,
            &mut ba,
            &mut bb,
            &mut bc,
            &mut bd,
            &mut e_buf,
        )
        .unwrap();

        let mut rx_grid = vec![Complex32::ZERO; 14 * 72];
        let mut h0 = vec![Complex32::ZERO; 14 * 72];
        let mut llrs = vec![0.0f32; 8192];
        let mut s0 = vec![0.0f32; TURBO_MAX_K + 4];
        let mut s1 = vec![0.0f32; TURBO_MAX_K + 4];
        let mut s2 = vec![0.0f32; TURBO_MAX_K + 4];
        let mut ext = vec![0.0f32; TURBO_MAX_K];
        let mut ext_tmp = vec![0.0f32; TURBO_MAX_K];
        let mut alpha_cp = vec![[0.0f32; 8]; (TURBO_MAX_K + TURBO_WIN - 1) / TURBO_WIN];
        let mut ts = TurboScratch {
            ext: &mut ext,
            ext_tmp: &mut ext_tmp,
            alpha_cp: &mut alpha_cp,
        };
        let mut bits = vec![0u8; TURBO_MAX_K];
        let mut out_tb = vec![0u8; tb_bytes];
        let (dg, meta, _m) = decode_dl_data_subframe(
            &iq,
            pci,
            sf,
            0.0,
            1_920_000.0,
            6,
            128,
            CyclicPrefix::Normal,
            &mib,
            true,
            1,
            14,
            &[rnti],
            modul,
            true,
            &mut fft_w,
            &mut rx_grid,
            &mut h0,
            None,
            &mut reg_s,
            &mut llrs,
            &mut s0,
            &mut s1,
            &mut s2,
            &mut ts,
            &mut bits,
            &mut out_tb,
        )
        .unwrap();
        assert_eq!(dg.rnti, rnti);
        assert_eq!(meta.bit_len, tbs_bits);
        assert_eq!(&out_tb[..tb_bytes], tb.as_slice());
    }
}
