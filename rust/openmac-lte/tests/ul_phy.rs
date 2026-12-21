//! Host verification suite for `openmac-lte::ul` (RX-only default and `--features tx-lab`).

use openmac_lte::phy::fft::{CyclicPrefix, N_SC_RB};
use openmac_lte::phy::math::{abs_f32, sin_cos_f32, Complex32, TAU};
use openmac_lte::phy::turbo::{prev_code_block_size, qpp_params, select_code_block_size, QPP_TABLE};
#[cfg(feature = "tx-lab")]
use openmac_lte::phy::pdcch_pdsch::Modulation;
#[cfg(feature = "tx-lab")]
use openmac_lte::phy::turbo::{TurboConfig, TurboScratch, TURBO_WIN};
use openmac_lte::ul::{
    apply_half_sc_shift, band_by_number, decode_rm20_soft, encode_rm20, logical_to_physical_root,
    logical_to_physical_root_format4, map_n_dmrs_2, mixed_radix_dft, prach_freq_offset_bins,
    prach_generate_fd, prach_n_cs, prach_zc_root, pucch_slot_prb, pusch_c_init,
    pusch_code_block_count, remove_cp, remove_half_sc_shift, scale_and_clip_to_dac10,
    scfdma_demod_slot, scfdma_demod_symbol, tdd_harq_process_count, tdd_k_phich, tdd_k_pusch,
    tdd_special_subframe_symbols, tdd_subframe_direction, tdd_switch_period_ms,
    tdd_ul_subframe_count, transform_deprecode, ul_dmrs_base_seq, ul_dmrs_group_u_v,
    ul_dmrs_sequence, ul_dmrs_sequence_with_cp, ul_sc_to_fft_bin, DuplexMode, PrachConfig,
    PrachFormat, PrachRootSpec, SubframeDirection, UlGrant, UlHarqScheduler, UlPowerControl,
    BAND_1, BAND_3, BAND_40, BAND_41, BAND_7, FDD_HARQ_PROCESSES, FDD_K_PHICH, FDD_K_PUSCH,
    FDD_K_RAR, N_DMRS_2_MAP, N_TA_MAX, N_TA_OFFSET_FDD, N_TA_OFFSET_TDD, RV_SEQUENCE,
    SUPPORTED_UL_N_RB, TA_CMD_NEUTRAL,
};

#[cfg(feature = "tx-lab")]
use openmac_lte::ul::{
    decode_pucch_format2, demodulate_pucch_subframe, detect_prach_preamble, detect_pucch_format1,
    insert_cp, modulate_pucch_format1_grid, modulate_pucch_format2_grid, modulate_pucch_subframe,
    pusch_rx_llrs, pusch_rx_subframe, pusch_rx_subframe_soft, pusch_tx_subframe, scfdma_mod_slot,
    scfdma_mod_symbol, synthesize_prach_tx, transform_precode, PucchFormat, PucchFormat1Config,
    PucchFormat2Config, PucchPayload, PuschConfig, PuschEqualiser, PuschScratch, PuschTxScratch,
    TxPermitToken,
};
#[cfg(feature = "tx-lab")]
use openmac_lte::LteError;

/// Deterministic LCG-based Gaussian-ish AWGN helper (zero external crates).
#[cfg(feature = "tx-lab")]
fn add_awgn(samples: &mut [Complex32], sigma: f32, seed: &mut u64) {
    let mut next_u = || {
        *seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
        ((*seed >> 33) as f32) / (u32::MAX as f32 / 2.0)
    };
    for s in samples.iter_mut() {
        let mut sum_re = 0.0f32;
        let mut sum_im = 0.0f32;
        for _ in 0..6 {
            sum_re += next_u() - 0.5;
            sum_im += next_u() - 0.5;
        }
        // Var(sum of 6 U(-0.5, 0.5)) = 6 / 12 = 0.5 => scale by sqrt(2) * sigma per axis.
        let scale = sigma; // variance per real/imag axis = sigma^2 / 2
        s.re += sum_re * scale;
        s.im += sum_im * scale;
    }
}

fn naive_dft(input: &[Complex32], inverse: bool) -> Vec<Complex32> {
    let n = input.len();
    let sign = if inverse { 1.0f32 } else { -1.0f32 };
    let mut out = vec![Complex32::ZERO; n];
    for (k, dst) in out.iter_mut().enumerate() {
        let mut acc = Complex32::ZERO;
        for (m, &x) in input.iter().enumerate() {
            let ph = sign * TAU * (((k * m) % n) as f32) / (n as f32);
            let (s, c) = sin_cos_f32(ph);
            acc += x * Complex32::new(c, s);
        }
        if inverse {
            acc = acc.scale(1.0 / (n as f32));
        }
        *dst = acc;
    }
    out
}

#[test]
fn bands_and_tdd_configs_match_esp32s3_capabilities() {
    assert_eq!(band_by_number(40), Some(&BAND_40));
    assert_eq!(band_by_number(41), Some(&BAND_41));
    assert_eq!(band_by_number(7), Some(&BAND_7));
    assert_eq!(band_by_number(1), Some(&BAND_1));
    assert_eq!(band_by_number(3), Some(&BAND_3));
    assert_eq!(band_by_number(99), None);

    assert_eq!(BAND_40.duplex, DuplexMode::Tdd);
    assert!(BAND_40.esp32s3_dl_supported && BAND_40.esp32s3_ul_supported);
    assert!(BAND_40.supports_tdd_no_duplexer());
    assert_eq!(BAND_40.retune_delta_mhz, 0);

    assert_eq!(BAND_41.duplex, DuplexMode::Tdd);
    assert!(BAND_41.esp32s3_dl_supported && BAND_41.esp32s3_ul_supported);
    assert!(BAND_41.supports_tdd_no_duplexer());

    assert_eq!(BAND_7.duplex, DuplexMode::Fdd);
    assert!(BAND_7.esp32s3_dl_supported && BAND_7.esp32s3_ul_supported);
    assert_eq!(BAND_7.retune_delta_mhz, 120);
    assert!(BAND_7.requires_duplexer);

    assert!(BAND_1.esp32s3_dl_supported && !BAND_1.esp32s3_ul_supported);
    assert!(BAND_1.note.contains("1920..=1980 MHz"));
    assert!(BAND_1.note.contains("2.0..=2.8 GHz"));

    assert!(!BAND_3.esp32s3_dl_supported && !BAND_3.esp32s3_ul_supported);

    // EARFCN spot checks.
    assert!((BAND_40.dl_freq_mhz_for_earfcn(38_650).unwrap() - 2300.0).abs() < 1e-4);
    assert!((BAND_7.ul_freq_mhz_for_earfcn(20_850).unwrap() - 2510.0).abs() < 1e-4);
    assert!(BAND_3.dl_freq_mhz_for_earfcn(1_199).is_none());

    // Verify all 7 TDD configs have valid timing cross-checks.
    let expected_ul_counts = [6, 4, 2, 3, 2, 1, 5];
    let expected_procs = [7, 4, 2, 3, 2, 1, 6];
    let expected_period = [5, 5, 5, 10, 10, 10, 5];
    for cfg in 0..=6u8 {
        assert_eq!(tdd_ul_subframe_count(cfg).unwrap(), expected_ul_counts[cfg as usize]);
        assert_eq!(tdd_harq_process_count(cfg).unwrap(), expected_procs[cfg as usize]);
        assert_eq!(tdd_switch_period_ms(cfg).unwrap(), expected_period[cfg as usize]);
        for sf in 0..=9u8 {
            let dir = tdd_subframe_direction(cfg, sf).unwrap();
            if let Some(k) = tdd_k_pusch(cfg, sf).unwrap() {
                assert_ne!(dir, SubframeDirection::Uplink);
                assert_eq!(
                    tdd_subframe_direction(cfg, (sf + k) % 10).unwrap(),
                    SubframeDirection::Uplink,
                    "cfg {cfg} sf {sf} k_pusch {k}"
                );
            }
            if let Some(k) = tdd_k_phich(cfg, sf).unwrap() {
                assert_eq!(dir, SubframeDirection::Uplink);
                assert_ne!(
                    tdd_subframe_direction(cfg, (sf + k) % 10).unwrap(),
                    SubframeDirection::Uplink,
                    "cfg {cfg} sf {sf} k_phich {k}"
                );
            }
        }
    }

    // Special subframe symbol totals equal slot*2 (14 normal, 12 extended).
    for ssf in 0..=8u8 {
        let (dw, gp, up) = tdd_special_subframe_symbols(ssf, CyclicPrefix::Normal).unwrap();
        assert_eq!(dw + gp + up, 14);
    }
    for ssf in 0..=6u8 {
        let (dw, gp, up) = tdd_special_subframe_symbols(ssf, CyclicPrefix::Extended).unwrap();
        assert_eq!(dw + gp + up, 12);
    }
}

#[test]
fn mixed_radix_dft_matches_naive_for_all_supported_ul_n_rb() {
    for &n_rb in &SUPPORTED_UL_N_RB {
        let m = n_rb * N_SC_RB;
        let input: Vec<Complex32> = (0..m)
            .map(|i| Complex32::from_polar(1.0 + ((i % 5) as f32) * 0.1, (i as f32) * 0.37))
            .collect();
        let mut out = vec![Complex32::ZERO; m];
        let mut work = vec![Complex32::ZERO; m];
        let mut inv_out = vec![Complex32::ZERO; m];

        mixed_radix_dft(&input, &mut out, &mut work, false).unwrap();
        // Check exact DFT for up to 180 directly and inverse roundtrip for all sizes.
        if m <= 180 {
            let expected = naive_dft(&input, false);
            let tol = 1.0e-3 + 2.0e-5 * (m as f32);
            for k in 0..m {
                let err = (out[k] - expected[k]).norm();
                assert!(err < tol, "n_rb={n_rb} k={k} err={err} tol={tol}");
            }
        }

        mixed_radix_dft(&out, &mut inv_out, &mut work, true).unwrap();
        for i in 0..m {
            let err = (inv_out[i] - input[i]).norm();
            assert!(err < 1.0e-3, "n_rb={n_rb} i={i} roundtrip err={err}");
        }
    }

    // Also test 1536-pt (PRACH Format 0..=3 at 1.92 MS/s).
    let n = 1536usize;
    let input: Vec<Complex32> = (0..n)
        .map(|i| Complex32::from_polar(0.7, (i as f32) * 0.19))
        .collect();
    let mut fd = vec![Complex32::ZERO; n];
    let mut td = vec![Complex32::ZERO; n];
    let mut work = vec![Complex32::ZERO; n];
    mixed_radix_dft(&input, &mut fd, &mut work, false).unwrap();
    mixed_radix_dft(&fd, &mut td, &mut work, true).unwrap();
    let max_err = input
        .iter()
        .zip(&td)
        .map(|(&a, &b)| (a - b).norm())
        .fold(0.0f32, f32::max);
    assert!(max_err < 1.0e-3, "1536-pt roundtrip max_err={max_err}");
}

#[test]
fn half_sc_shift_and_dmrs_sequences_are_unit_modulus_and_invertible() {
    let n_fft = 128usize;
    let cp_len = 10usize;
    let orig: Vec<Complex32> = (0..(n_fft + cp_len))
        .map(|i| Complex32::from_polar(1.0, (i as f32) * 0.23))
        .collect();
    let mut buf = orig.clone();
    apply_half_sc_shift(&mut buf, n_fft, cp_len, false).unwrap();
    remove_half_sc_shift(&mut buf, n_fft, cp_len).unwrap();
    for i in 0..orig.len() {
        assert!((buf[i] - orig[i]).norm() < 1.0e-5);
    }

    // Verify UL subcarrier mapping occupies DC bin 0 (no skipped DC bin).
    assert_eq!(ul_sc_to_fft_bin(36, 6, 128), 0);
    assert_eq!(ul_sc_to_fft_bin(35, 6, 128), 127);

    // Check DM-RS base sequences for N_RB = 1..=50 and hopping enabled/disabled.
    for n_rb in [1usize, 2, 3, 6, 15, 25, 50] {
        let mut seq = vec![Complex32::ZERO; n_rb * N_SC_RB];
        ul_dmrs_base_seq(n_rb, 7, 0, &mut seq).unwrap();
        for &s in &seq {
            assert!(abs_f32(s.norm() - 1.0) < 1.0e-4, "n_rb={n_rb} non-unit DM-RS");
        }
        ul_dmrs_sequence(n_rb, 123, 2, 3, 5, 4, true, false, &mut seq).unwrap();
        for &s in &seq {
            assert!(abs_f32(s.norm() - 1.0) < 1.0e-4);
        }
    }
    // Verify all 30 sequence groups for N_RB = 1, 2 plus ETSI TS 136 211 Table 5.5.1.2-2 spot checks.
    for n_rb in [1usize, 2] {
        let mut seq = vec![Complex32::ZERO; n_rb * N_SC_RB];
        for u in 0..30u8 {
            ul_dmrs_base_seq(n_rb, u, 0, &mut seq).unwrap();
            for &s in &seq {
                assert!(abs_f32(s.norm() - 1.0) < 1.0e-4, "n_rb={n_rb} u={u}");
            }
        }
    }
    let check_phi24 = |u: u8, expected: &[i8; 24]| {
        let mut seq = [Complex32::ZERO; 24];
        ul_dmrs_base_seq(2, u, 0, &mut seq).unwrap();
        for (n, &phi) in expected.iter().enumerate() {
            let ph = (phi as f32) * (core::f32::consts::PI * 0.25);
            let want = Complex32::from_polar(1.0, ph);
            assert!((seq[n] - want).norm() < 1.0e-4, "PHI_24 mismatch u={u} n={n}");
        }
    };
    check_phi24(2, &[3, -1, 3, 3, 1, 1, -3, 3, 3, 3, 3, 1, -1, 3, -1, 1, 1, -1, -3, -1, -1, 1, 3, 3]);
    check_phi24(10, &[-1, 1, -3, -3, 3, -1, 3, -1, -1, -3, -3, -3, -1, -3, -3, 1, -1, 1, 3, 3, -1, 1, -1, 3]);
    check_phi24(11, &[1, 3, 3, -3, -3, 1, 3, 1, -1, -3, -3, -3, 3, 3, -3, 3, 3, -1, -3, 3, -1, 1, -3, 1]);
    check_phi24(12, &[1, 3, 3, 1, 1, 1, -1, -1, 1, -3, 3, -1, 1, 1, -3, 3, 3, -1, -3, 3, -3, -1, -3, -1]);
    check_phi24(29, &[1, 1, -1, -1, -3, -1, 3, -1, 3, -1, 1, 3, 1, -1, 3, 1, 3, -3, -3, 1, -1, -1, 1, 3]);
    let (u0, _) = ul_dmrs_group_u_v(42, 0, 0, false, false, 6);
    let (u1, _) = ul_dmrs_group_u_v(42, 1, 0, false, false, 6);
    assert_eq!(u0, u1);
    let (uh0, _) = ul_dmrs_group_u_v(42, 0, 0, true, false, 6);
    let (uh1, _) = ul_dmrs_group_u_v(42, 1, 0, true, false, 6);
    assert_ne!(uh0, uh1);

    // Verify CP removal helper keeps exact useful samples.
    let mut out = vec![Complex32::ZERO; n_fft];
    assert_eq!(remove_cp(&orig, cp_len, n_fft, &mut out).unwrap(), n_fft);
    assert_eq!(&out[..], &orig[cp_len..cp_len + n_fft]);

    // Ensure RX-only demod accepts zero-filled buffers cleanly without panics.
    let mut fft_work = vec![Complex32::ZERO; n_fft];
    let mut out_sc = vec![Complex32::ZERO; 6 * N_SC_RB];
    scfdma_demod_symbol(&orig, cp_len, 6, &mut fft_work, &mut out_sc).unwrap();
    let slot_zero = vec![Complex32::ZERO; CyclicPrefix::Normal.slot_samples(n_fft)];
    let mut grid = vec![Complex32::ZERO; 7 * 6 * N_SC_RB];
    scfdma_demod_slot(&slot_zero, CyclicPrefix::Normal, 6, &mut fft_work, &mut grid).unwrap();
    let mut depre = vec![Complex32::ZERO; 6 * N_SC_RB];
    transform_deprecode(&out_sc, &mut depre, &mut vec![Complex32::ZERO; 6 * N_SC_RB]).unwrap();
}

#[test]
fn prach_zc_closed_form_dft_and_tables_match_spec() {
    assert_eq!(prach_n_cs(PrachFormat::Format0, 1, false).unwrap(), 13);
    assert_eq!(prach_n_cs(PrachFormat::Format0, 14, true).unwrap(), 237);
    assert_eq!(prach_n_cs(PrachFormat::Format4, 6, false).unwrap(), 15);
    assert_eq!(logical_to_physical_root(PrachFormat::Format0, 0).unwrap(), 129);
    assert_eq!(logical_to_physical_root(PrachFormat::Format0, 1).unwrap(), 710);
    assert_eq!(logical_to_physical_root(PrachFormat::Format0, 5).unwrap(), 719);
    assert_eq!(logical_to_physical_root(PrachFormat::Format0, 6).unwrap(), 210);
    assert_eq!(logical_to_physical_root(PrachFormat::Format0, 23).unwrap(), 838);
    assert_eq!(logical_to_physical_root(PrachFormat::Format0, 24).unwrap(), 56);
    assert_eq!(logical_to_physical_root(PrachFormat::Format0, 136).unwrap(), 228);
    assert_eq!(logical_to_physical_root(PrachFormat::Format0, 456).unwrap(), 230);
    assert_eq!(logical_to_physical_root(PrachFormat::Format0, 836).unwrap(), 229);
    assert_eq!(logical_to_physical_root(PrachFormat::Format0, 837).unwrap(), 610);
    assert!(logical_to_physical_root(PrachFormat::Format0, 838).is_err());

    // Confirm Table 5.7.2-4 is a full bijection over 1..=838 with conjugate pairs summing to 839.
    let mut seen = [false; 839];
    for i in 0..838u16 {
        let u = logical_to_physical_root(PrachFormat::Format0, i).unwrap();
        assert!((1..=838).contains(&u) && !seen[u as usize], "duplicate or invalid root at {i}: {u}");
        seen[u as usize] = true;
        if i % 2 == 1 {
            let prev = logical_to_physical_root(PrachFormat::Format0, i - 1).unwrap();
            assert_eq!(prev + u, 839, "pair sum mismatch at {i}");
        }
    }
    assert_eq!(logical_to_physical_root_format4(0), Some(1));
    assert_eq!(logical_to_physical_root_format4(1), Some(138));
    assert_eq!(logical_to_physical_root_format4(137), Some(70));
    assert_eq!(logical_to_physical_root_format4(138), None);

    // Compare O(N_ZC) closed-form DFT against naive O(N_ZC^2) DFT for Format 4 (N_ZC = 139).
    let n_zc = 139usize;
    let u = 7u16;
    let c_v = 16u16;
    let mut root_td = vec![Complex32::ZERO; n_zc];
    prach_zc_root(u, n_zc, &mut root_td).unwrap();
    let shifted_td: Vec<Complex32> = (0..n_zc).map(|n| root_td[(n + c_v as usize) % n_zc]).collect();
    let expected_fd = naive_dft(&shifted_td, false);
    let mut fast_fd = vec![Complex32::ZERO; n_zc];
    prach_generate_fd(u, c_v, n_zc, &mut fast_fd).unwrap();
    for k in 0..n_zc {
        let err = (fast_fd[k] - expected_fd[k]).norm();
        assert!(err < 1.0e-2, "k={k} err={err}");
    }
}

#[test]
fn pucch_rm20_code_roundtrip_and_minimum_distance() {
    // Check full (20, 6) distance and spot-check A = 1..=13 single-bit error correction.
    let mut min_dist_a6 = 20u32;
    for a in 1u16..(1 << 6) {
        let cw = encode_rm20(a, 6).unwrap();
        min_dist_a6 = min_dist_a6.min(cw.count_ones());
    }
    assert!(min_dist_a6 >= 6, "min_dist_a6={min_dist_a6}");

    for &a_len in &[1u8, 4, 8, 11, 13] {
        let msg = ((1u16 << a_len) - 1) & 0x15a7;
        let cw = encode_rm20(msg, a_len).unwrap();
        let mut llrs = [0.0f32; 20];
        for i in 0..20 {
            llrs[i] = if ((cw >> i) & 1) == 0 { 4.0 } else { -4.0 };
        }
        // Flip one bit to confirm soft ML error correction.
        llrs[7] = -llrs[7];
        let (decoded, margin) = decode_rm20_soft(&llrs, a_len).unwrap();
        assert_eq!(decoded, msg, "a_len={a_len}");
        assert!(margin > 0.0);
    }
}

#[test]
fn harq_scheduler_fdd_and_tdd_ta_and_retune_plan() {
    // FDD Band 7: 8 processes, k_PUSCH=4, k_PHICH=4, k_RAR=6, 120 MHz retune delta.
    let mut sched = UlHarqScheduler::new(&BAND_7, None, 2650, 2530, 80).unwrap();
    assert_eq!(sched.process_count(), FDD_HARQ_PROCESSES as u8);
    assert_eq!(sched.ta_total_ts(), N_TA_OFFSET_FDD);

    let rar_grant = UlGrant {
        prb_start: 0,
        prb_len: 2,
        mcs: 4,
        ndi: false,
        rv_idx: None,
        is_rar: true,
        tpc: 1,
        ul_index: 0,
    };
    let msg3 = sched.schedule_rar_grant(10, 2, 100, rar_grant).unwrap();
    assert_eq!(msg3.subframe, 2 + FDD_K_RAR);
    assert_eq!(msg3.retune.delta_mhz, 120);
    assert!(msg3.retune.needs_retune);
    assert!(msg3.retune.tx_supported);
    assert_eq!(sched.ta_steps(), 100);
    assert_eq!(sched.ta_total_ts(), 100 * 16);

    // MAC CE TA update: +5 and clamp check.
    assert_eq!(sched.apply_ta_command(TA_CMD_NEUTRAL + 5).unwrap(), 105 * 16);
    assert_eq!(sched.apply_ta_command(TA_CMD_NEUTRAL - 5).unwrap(), 100 * 16);
    sched.apply_rar_ta(N_TA_MAX).unwrap();
    assert_eq!(sched.apply_ta_command(63).unwrap(), (N_TA_MAX as u32) * 16);

    // Verify NDI toggle vs NACK RV sequence 0 -> 2 -> 3 -> 1.
    let grant = UlGrant {
        prb_start: 1,
        prb_len: 3,
        mcs: 6,
        ndi: true,
        rv_idx: None,
        is_rar: false,
        tpc: 1,
        ul_index: 0,
    };
    let tx0 = sched.on_ul_grant(20, 0, grant).unwrap();
    assert_eq!(tx0.subframe, FDD_K_PUSCH);
    assert_eq!(tx0.rv_idx, RV_SEQUENCE[0]);
    assert!(!tx0.is_retx);
    let polled = sched.poll_tx(tx0.sfn, tx0.subframe).unwrap();
    assert_eq!(polled.pid, tx0.pid);

    let mut cur_tx = tx0;
    for &expected_rv in &RV_SEQUENCE[1..] {
        let phich_abs = cur_tx.abs_sf + FDD_K_PHICH as u32;
        let retx = sched
            .on_phich((phich_abs / 10) as u16, (phich_abs % 10) as u8, false)
            .unwrap()
            .unwrap();
        assert!(retx.is_retx);
        assert_eq!(retx.rv_idx, expected_rv);
        cur_tx = retx;
    }
    // ACK clears the process.
    let phich_abs = cur_tx.abs_sf + FDD_K_PHICH as u32;
    assert!(sched
        .on_phich((phich_abs / 10) as u16, (phich_abs % 10) as u8, true)
        .unwrap()
        .is_none());
    assert!(!sched.process(tx0.pid).unwrap().active);

    // Band 40 TDD Config 1: 4 processes, N_TA_offset = 624, 0 MHz retune delta.
    let mut tdd = UlHarqScheduler::new(&BAND_40, Some(1), 2350, 2350, 0).unwrap();
    assert_eq!(tdd.process_count(), 4);
    assert_eq!(tdd.ta_total_ts(), N_TA_OFFSET_TDD);
    let tdd_tx = tdd.on_ul_grant(5, 1, grant).unwrap();
    assert_eq!(tdd_tx.subframe, 7); // sf 1 + k=6 => sf 7 (U)
    assert_eq!(tdd_tx.retune.delta_mhz, 0);
    assert!(!tdd_tx.retune.needs_retune);
    let tdd_retx = tdd.on_phich(6, 1, false).unwrap().unwrap();
    assert_eq!((tdd_retx.sfn, tdd_retx.subframe, tdd_retx.rv_idx), (6, 7, 2));

    // Band 1 UL is flagged unsupported on native ESP32-S3.
    let b1 = UlHarqScheduler::new(&BAND_1, None, 2140, 1950, 80).unwrap();
    assert!(!b1.plan_retune(0).tx_supported);

    // Sanity check PUSCH scrambling formula, CB count, and MCU struct size.
    assert_eq!(
        pusch_c_init(0x1234, 0, 4, 100),
        0x1234 * (1 << 14) + 2 * (1 << 9) + 100
    );
    assert_eq!(pusch_code_block_count(100), 1);
    assert_eq!(pusch_code_block_count(7000), 2);
    assert!(core::mem::size_of::<UlHarqScheduler>() < 1024);
}

#[cfg(feature = "tx-lab")]
#[test]
fn scfdma_symbol_and_slot_loopback_with_7p5khz_shift() {
    let permit = TxPermitToken::issue_lab_permit();
    let n_rb = 6usize;
    let m_sc = n_rb * N_SC_RB;
    let n_fft = 128usize;
    let cp = CyclicPrefix::Normal;

    let sym_in: Vec<Complex32> = (0..m_sc)
        .map(|i| Complex32::from_polar(1.0, (i as f32) * 0.41))
        .collect();
    let mut prec = vec![Complex32::ZERO; m_sc];
    let mut dft_work = vec![Complex32::ZERO; m_sc];
    transform_precode(&sym_in, &mut prec, &mut dft_work, &permit).unwrap();

    let mut fft_work = vec![Complex32::ZERO; n_fft];
    let cp_len = cp.cp_len(n_fft, 0);
    let mut time_sym = vec![Complex32::ZERO; cp_len + n_fft];
    scfdma_mod_symbol(&prec, cp_len, n_rb, &mut fft_work, &mut time_sym, &permit).unwrap();

    let mut rx_sc = vec![Complex32::ZERO; m_sc];
    scfdma_demod_symbol(&time_sym, cp_len, n_rb, &mut fft_work, &mut rx_sc).unwrap();
    let mut depre = vec![Complex32::ZERO; m_sc];
    transform_deprecode(&rx_sc, &mut depre, &mut dft_work).unwrap();
    for i in 0..m_sc {
        assert!((depre[i] - sym_in[i]).norm() < 1.0e-3);
    }

    // Slot roundtrip + insert_cp check.
    let mut cp_test = vec![Complex32::ZERO; cp_len + n_fft];
    assert_eq!(insert_cp(&fft_work, cp_len, &mut cp_test, &permit).unwrap(), cp_len + n_fft);
    let grid_in: Vec<Complex32> = (0..7 * m_sc)
        .map(|i| Complex32::from_polar(0.8, (i as f32) * 0.13))
        .collect();
    let mut slot_td = vec![Complex32::ZERO; cp.slot_samples(n_fft)];
    let mut grid_out = vec![Complex32::ZERO; 7 * m_sc];
    scfdma_mod_slot(&grid_in, cp, n_rb, &mut fft_work, &mut slot_td, &permit).unwrap();
    scfdma_demod_slot(&slot_td, cp, n_rb, &mut fft_work, &mut grid_out).unwrap();
    for i in 0..grid_in.len() {
        assert!((grid_out[i] - grid_in[i]).norm() < 1.0e-3);
    }
}

#[cfg(feature = "tx-lab")]
#[test]
fn prach_format0_and_format4_loopback_with_delay_and_awgn() {
    let permit = TxPermitToken::issue_lab_permit();

    for (fmt, zcz, target_id, delay) in [
        (PrachFormat::Format0, 1u8, 37u8, 12usize),
        (PrachFormat::Format2, 2u8, 19u8, 8usize),
        (PrachFormat::Format4, 2u8, 25u8, 3usize),
    ] {
        let cfg = PrachConfig {
            format: fmt,
            root: PrachRootSpec::Logical(0),
            zcz_config: zcz,
            high_speed_flag: false,
            freq_offset_bins: 48,
        };
        let n_zc = fmt.n_zc();
        let dft_len = fmt.fft_len_1p92m();
        let total = fmt.total_samples_1p92m();

        let mut zc_fd = vec![Complex32::ZERO; n_zc];
        let mut fft_work = vec![Complex32::ZERO; dft_len];
        let mut dft_work = vec![Complex32::ZERO; dft_len];
        let mut sym_out = vec![Complex32::ZERO; dft_len];
        let mut tx = vec![Complex32::ZERO; total];
        synthesize_prach_tx(
            &cfg,
            target_id,
            &mut zc_fd,
            &mut fft_work,
            &mut dft_work,
            &mut sym_out,
            &mut tx,
            &permit,
        )
        .unwrap();

        let mut rx = vec![Complex32::ZERO; total + delay];
        rx[delay..delay + total].copy_from_slice(&tx);
        let mut seed = 0x51a7_c0deu64;
        add_awgn(&mut rx, 0.25, &mut seed);

        let mut rx_fd = vec![Complex32::ZERO; dft_len];
        let mut pdp = vec![Complex32::ZERO; dft_len];
        let det = detect_prach_preamble(
            &cfg,
            &rx,
            delay + 10,
            10.0,
            &mut zc_fd,
            &mut rx_fd,
            &mut fft_work,
            &mut dft_work,
            &mut pdp,
        )
        .unwrap()
        .expect("PRACH preamble should be detected");

        assert_eq!(det.preamble_id, target_id, "fmt={fmt:?}");
        assert!(
            det.timing_offset_samples.abs_diff(delay) <= 1,
            "fmt={fmt:?} expected delay={delay}, got {}",
            det.timing_offset_samples
        );
        assert!(det.snr_db > 15.0, "fmt={fmt:?} snr_db={}", det.snr_db);
    }
}

#[cfg(feature = "tx-lab")]
#[test]
fn pucch_format1_1a_1b_and_format2_loopback() {
    let permit = TxPermitToken::issue_lab_permit();
    let mut seed = 0x9e37_79b9_7f4a_7c15u64;

    // Format 1 (SR on/off), 1a (ACK/NACK), 1b (2-bit ACK/NACK).
    for (fmt, payload) in [
        (PucchFormat::Format1, PucchPayload::Format1 { sr: true }),
        (PucchFormat::Format1a, PucchPayload::Format1a { ack0: false }),
        (PucchFormat::Format1a, PucchPayload::Format1a { ack0: true }),
        (PucchFormat::Format1b, PucchPayload::Format1b { ack0: false, ack1: false }),
        (PucchFormat::Format1b, PucchPayload::Format1b { ack0: false, ack1: true }),
        (PucchFormat::Format1b, PucchPayload::Format1b { ack0: true, ack1: false }),
        (PucchFormat::Format1b, PucchPayload::Format1b { ack0: true, ack1: true }),
    ] {
        let cfg = PucchFormat1Config {
            format: fmt,
            n_id_cell: 17,
            subframe_idx: 3,
            n_oc: 1,
            n_cs: 5,
            delta_ss: 0,
            group_hopping: true,
            seq_hopping: false,
        };
        let mut grid = [Complex32::ZERO; 14 * N_SC_RB];
        modulate_pucch_format1_grid(&cfg, payload, &mut grid, &permit).unwrap();
        // Apply flat complex channel phase & gain + light AWGN.
        let h = Complex32::from_polar(0.7, 0.9);
        for s in grid.iter_mut() {
            *s = *s * h;
        }
        add_awgn(&mut grid, 0.08, &mut seed);

        let rx = detect_pucch_format1(&cfg, &grid, 6.0).unwrap();
        assert_eq!(rx.payload, payload);
    }

    // Format 2 full time-domain SC-FDMA subframe loopback.
    let cfg2 = PucchFormat2Config {
        n_id_cell: 25,
        n_rnti: 0x00ab,
        subframe_idx: 2,
        a_len: 10,
        n_cs: 3,
        delta_ss: 2,
        group_hopping: true,
        seq_hopping: false,
    };
    let cqi = 0x02d5u16;
    let mut prb_grid = [Complex32::ZERO; 14 * N_SC_RB];
    modulate_pucch_format2_grid(&cfg2, cqi, &mut prb_grid, &permit).unwrap();

    let n_rb_ul = 6usize;
    let n_fft = 128usize;
    let cp = CyclicPrefix::Normal;
    let prb_idx = 0usize;
    let mut fft_work = vec![Complex32::ZERO; n_fft];
    let mut sym_sc = vec![Complex32::ZERO; 7 * n_rb_ul * N_SC_RB];
    let mut td = vec![Complex32::ZERO; cp.subframe_samples(n_fft)];
    modulate_pucch_subframe(
        &prb_grid,
        prb_idx,
        n_rb_ul,
        cp,
        &mut fft_work,
        &mut sym_sc,
        &mut td,
        &permit,
    )
    .unwrap();
    let h = Complex32::from_polar(0.9, -0.6);
    for s in td.iter_mut() {
        *s = *s * h;
    }
    add_awgn(&mut td, 0.08, &mut seed);

    let mut rx_prb = [Complex32::ZERO; 14 * N_SC_RB];
    let mut full_grid = vec![Complex32::ZERO; 7 * n_rb_ul * N_SC_RB];
    demodulate_pucch_subframe(&td, prb_idx, n_rb_ul, cp, &mut fft_work, &mut full_grid, &mut rx_prb)
        .unwrap();
    let rx2 = decode_pucch_format2(&cfg2, &rx_prb).unwrap();
    assert_eq!(rx2.payload, PucchPayload::Format2 { bits: cqi, len: 10 });
}

#[cfg(feature = "tx-lab")]
#[test]
fn pusch_qpsk_and_16qam_full_subframe_loopback_multipath_and_awgn() {
    let permit = TxPermitToken::issue_lab_permit();

    for (modulation, prb_len, tb_bytes, eq_mode) in [
        (
            Modulation::Qpsk,
            6usize,
            vec![0x55u8, 0xaa, 0x13, 0x37, 0xc0, 0xff, 0xee, 0x42, 0x99, 0x0f, 0x7a, 0x81, 0x24, 0x68, 0xbd, 0x33],
            PuschEqualiser::Mmse,
        ),
        (
            Modulation::Qam16,
            6usize,
            (0..32u8).map(|i| i.wrapping_mul(37).wrapping_add(11)).collect::<Vec<_>>(),
            PuschEqualiser::Mmse,
        ),
        (
            Modulation::Qpsk,
            5usize,
            vec![0xde, 0xad, 0xbe, 0xef, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0xfe, 0xdc],
            PuschEqualiser::Zf,
        ),
    ] {
        let cfg = PuschConfig {
            n_id_cell: 101,
            n_rnti: 0x0123,
            subframe_idx: 4,
            n_rb_ul: 6,
            prb_start: 0,
            prb_len,
            n_fft: 128,
            cp: CyclicPrefix::Normal,
            modulation,
            rv_idx: 0,
            tb_bit_len: tb_bytes.len() * 8,
            n_dmrs_1: 2,
            n_dmrs_2: 3,
            delta_ss: 1,
            group_hopping: true,
            seq_hopping: false,
        };
        let n_sc_full = cfg.n_rb_ul * N_SC_RB;
        let m_sc = cfg.prb_len * N_SC_RB;
        let coded_len = cfg.coded_bit_len();
        let b_total = cfg.tb_bit_len + 24;
        let k_max = 6144usize;

        let mut tx_fft = vec![Complex32::ZERO; cfg.n_fft];
        let mut tx_dft = vec![Complex32::ZERO; m_sc];
        let mut tx_full_sc = vec![Complex32::ZERO; n_sc_full];
        let mut tx_sym_a = vec![Complex32::ZERO; m_sc];
        let mut tx_sym_b = vec![Complex32::ZERO; m_sc];
        let mut b_bits = vec![0u8; b_total];
        let mut cb_in = vec![0u8; k_max];
        let mut d0 = vec![0u8; k_max + 4];
        let mut d1 = vec![0u8; k_max + 4];
        let mut d2 = vec![0u8; k_max + 4];
        let mut coded = vec![0u8; coded_len];
        let mut tx_samples = vec![Complex32::ZERO; cfg.cp.subframe_samples(cfg.n_fft)];

        let mut tx_scratch = PuschTxScratch {
            fft_work: &mut tx_fft,
            dft_work: &mut tx_dft,
            full_sc: &mut tx_full_sc,
            sym_a: &mut tx_sym_a,
            sym_b: &mut tx_sym_b,
            b_bits: &mut b_bits,
            cb_in: &mut cb_in,
            d0: &mut d0,
            d1: &mut d1,
            d2: &mut d2,
            coded_bits: &mut coded,
        };
        pusch_tx_subframe(&cfg, &tb_bytes, &mut tx_scratch, &mut tx_samples, &permit).unwrap();

        // 2-tap multipath channel (within normal CP) + AWGN.
        let mut rx_samples = vec![Complex32::ZERO; tx_samples.len()];
        let h0 = Complex32::from_polar(0.85, 0.35);
        let h1 = Complex32::from_polar(0.28, -1.1);
        for i in 0..tx_samples.len() {
            rx_samples[i] = tx_samples[i] * h0;
            if i >= 2 {
                rx_samples[i] += tx_samples[i - 2] * h1;
            }
        }
        let mut seed = 0xcafe_babe_1234_5678u64;
        add_awgn(&mut rx_samples, 0.12, &mut seed);

        let mut rx_fft = vec![Complex32::ZERO; cfg.n_fft];
        let mut rx_dft = vec![Complex32::ZERO; m_sc];
        let mut rx_full_sc = vec![Complex32::ZERO; n_sc_full];
        let mut rx_sym_a = vec![Complex32::ZERO; m_sc];
        let mut rx_sym_b = vec![Complex32::ZERO; m_sc];
        let mut h_slot0 = vec![Complex32::ZERO; m_sc];
        let mut h_slot1 = vec![Complex32::ZERO; m_sc];
        let mut llrs = vec![0.0f32; coded_len];
        let mut s0 = vec![0.0f32; k_max + 4];
        let mut s1 = vec![0.0f32; k_max + 4];
        let mut s2 = vec![0.0f32; k_max + 4];
        let mut cb_bits = vec![0u8; k_max];
        let mut ext = vec![0.0f32; k_max];
        let mut ext_tmp = vec![0.0f32; k_max];
        let mut alpha_cp = vec![[0.0f32; 8]; k_max.div_ceil(TURBO_WIN)];
        let mut decoded = vec![0u8; tb_bytes.len()];

        let mut rx_scratch = PuschScratch {
            fft_work: &mut rx_fft,
            dft_work: &mut rx_dft,
            full_sc: &mut rx_full_sc,
            sym_a: &mut rx_sym_a,
            sym_b: &mut rx_sym_b,
            h_slot0: &mut h_slot0,
            h_slot1: &mut h_slot1,
            llrs: &mut llrs,
            s0: &mut s0,
            s1: &mut s1,
            s2: &mut s2,
            cb_bits: &mut cb_bits,
            turbo: TurboScratch {
                ext: &mut ext,
                ext_tmp: &mut ext_tmp,
                alpha_cp: &mut alpha_cp,
            },
        };

        let meta = pusch_rx_subframe(
            &cfg,
            &rx_samples,
            eq_mode,
            TurboConfig::default(),
            &mut rx_scratch,
            &mut decoded,
        )
        .unwrap();
        assert_eq!(meta.tb_byte_len, tb_bytes.len());
        assert_eq!(decoded, tb_bytes, "mod={modulation:?} eq={eq_mode:?} prb={prb_len}");
    }
}

#[cfg(feature = "tx-lab")]
#[test]
fn prach_restricted_high_speed_loopback() {
    let permit = TxPermitToken::issue_lab_permit();
    let cfg = PrachConfig {
        format: PrachFormat::Format0,
        root: PrachRootSpec::Physical(129),
        zcz_config: 2,
        high_speed_flag: true,
        freq_offset_bins: 64,
    };
    let n_zc = cfg.format.n_zc();
    let dft_len = cfg.format.fft_len_1p92m();
    let total = cfg.format.total_samples_1p92m();
    let target_id = 11u8;

    let mut zc_fd = vec![Complex32::ZERO; n_zc];
    let mut fft_work = vec![Complex32::ZERO; dft_len];
    let mut dft_work = vec![Complex32::ZERO; dft_len];
    let mut sym_out = vec![Complex32::ZERO; dft_len];
    let mut tx = vec![Complex32::ZERO; total];
    synthesize_prach_tx(
        &cfg,
        target_id,
        &mut zc_fd,
        &mut fft_work,
        &mut dft_work,
        &mut sym_out,
        &mut tx,
        &permit,
    )
    .unwrap();

    let mut rx_fd = vec![Complex32::ZERO; dft_len];
    let mut pdp = vec![Complex32::ZERO; dft_len];
    let det = detect_prach_preamble(
        &cfg,
        &tx,
        8,
        12.0,
        &mut zc_fd,
        &mut rx_fd,
        &mut fft_work,
        &mut dft_work,
        &mut pdp,
    )
    .unwrap()
    .expect("restricted PRACH preamble should be detected");
    assert_eq!(det.preamble_id, target_id);
}

#[cfg(feature = "tx-lab")]
#[test]
fn pusch_extended_cp_multi_cb_crc24b_and_crc_reject() {
    let permit = TxPermitToken::issue_lab_permit();

    // 1. Extended CP single code block + CRC rejection on corrupted samples.
    let tb_ext = vec![0x12u8, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf0, 0x55, 0xaa, 0x33, 0xcc];
    let cfg_ext = PuschConfig {
        n_id_cell: 77,
        n_rnti: 0x0456,
        subframe_idx: 1,
        n_rb_ul: 6,
        prb_start: 0,
        prb_len: 6,
        n_fft: 128,
        cp: CyclicPrefix::Extended,
        modulation: Modulation::Qpsk,
        rv_idx: 0,
        tb_bit_len: tb_ext.len() * 8,
        n_dmrs_1: 1,
        n_dmrs_2: 4,
        delta_ss: 0,
        group_hopping: false,
        seq_hopping: false,
    };
    let n_sc = cfg_ext.n_rb_ul * N_SC_RB;
    let m_sc = cfg_ext.prb_len * N_SC_RB;
    let coded_len = cfg_ext.coded_bit_len();
    let k_max = 6144usize;
    let mut tx_buf = vec![Complex32::ZERO; cfg_ext.cp.subframe_samples(cfg_ext.n_fft)];
    let mut tx_scratch_fft = vec![Complex32::ZERO; cfg_ext.n_fft];
    let mut tx_scratch_dft = vec![Complex32::ZERO; m_sc];
    let mut tx_full_sc = vec![Complex32::ZERO; n_sc];
    let mut tx_sym_a = vec![Complex32::ZERO; m_sc];
    let mut tx_sym_b = vec![Complex32::ZERO; m_sc];
    let mut b_bits = vec![0u8; cfg_ext.tb_bit_len + 24];
    let mut cb_in = vec![0u8; k_max];
    let mut d0 = vec![0u8; k_max + 4];
    let mut d1 = vec![0u8; k_max + 4];
    let mut d2 = vec![0u8; k_max + 4];
    let mut coded = vec![0u8; coded_len];
    pusch_tx_subframe(
        &cfg_ext,
        &tb_ext,
        &mut PuschTxScratch {
            fft_work: &mut tx_scratch_fft,
            dft_work: &mut tx_scratch_dft,
            full_sc: &mut tx_full_sc,
            sym_a: &mut tx_sym_a,
            sym_b: &mut tx_sym_b,
            b_bits: &mut b_bits,
            cb_in: &mut cb_in,
            d0: &mut d0,
            d1: &mut d1,
            d2: &mut d2,
            coded_bits: &mut coded,
        },
        &mut tx_buf,
        &permit,
    )
    .unwrap();

    let mut rx_fft = vec![Complex32::ZERO; cfg_ext.n_fft];
    let mut rx_dft = vec![Complex32::ZERO; m_sc];
    let mut rx_full_sc = vec![Complex32::ZERO; n_sc];
    let mut rx_sym_a = vec![Complex32::ZERO; m_sc];
    let mut rx_sym_b = vec![Complex32::ZERO; m_sc];
    let mut h0 = vec![Complex32::ZERO; m_sc];
    let mut h1 = vec![Complex32::ZERO; m_sc];
    let mut llrs = vec![0.0f32; coded_len];
    let mut s0 = vec![0.0f32; k_max + 4];
    let mut s1 = vec![0.0f32; k_max + 4];
    let mut s2 = vec![0.0f32; k_max + 4];
    let mut cb_bits = vec![0u8; k_max];
    let mut ext = vec![0.0f32; k_max];
    let mut ext_tmp = vec![0.0f32; k_max];
    let mut alpha_cp = vec![[0.0f32; 8]; k_max.div_ceil(TURBO_WIN)];
    let mut decoded = vec![0u8; tb_ext.len()];
    let mut rx_scratch = PuschScratch {
        fft_work: &mut rx_fft,
        dft_work: &mut rx_dft,
        full_sc: &mut rx_full_sc,
        sym_a: &mut rx_sym_a,
        sym_b: &mut rx_sym_b,
        h_slot0: &mut h0,
        h_slot1: &mut h1,
        llrs: &mut llrs,
        s0: &mut s0,
        s1: &mut s1,
        s2: &mut s2,
        cb_bits: &mut cb_bits,
        turbo: TurboScratch {
            ext: &mut ext,
            ext_tmp: &mut ext_tmp,
            alpha_cp: &mut alpha_cp,
        },
    };
    pusch_rx_subframe(
        &cfg_ext,
        &tx_buf,
        PuschEqualiser::Mmse,
        TurboConfig::default(),
        &mut rx_scratch,
        &mut decoded,
    )
    .unwrap();
    assert_eq!(decoded, tb_ext);

    // Confirm Chase soft-decode API works and corrupt input returns CrcMismatch.
    let (clen, snr_db, nvar) =
        pusch_rx_llrs(&cfg_ext, &tx_buf, PuschEqualiser::Mmse, &mut rx_scratch).unwrap();
    pusch_rx_subframe_soft(
        &cfg_ext,
        &rx_scratch.llrs[..clen],
        TurboConfig::default(),
        snr_db,
        nvar,
        rx_scratch.s0,
        rx_scratch.s1,
        rx_scratch.s2,
        rx_scratch.cb_bits,
        &mut rx_scratch.turbo,
        &mut decoded,
    )
    .unwrap();
    assert_eq!(decoded, tb_ext);

    let mut noise_only = vec![Complex32::ZERO; tx_buf.len()];
    let mut seed = 0xfeed_faceu64;
    add_awgn(&mut noise_only, 0.5, &mut seed);
    let err = pusch_rx_subframe(
        &cfg_ext,
        &noise_only,
        PuschEqualiser::Mmse,
        TurboConfig::default(),
        &mut rx_scratch,
        &mut decoded,
    )
    .unwrap_err();
    assert_eq!(err, LteError::CrcMismatch);

    // 2. Multi-code-block (C = 2, CRC-24B) at N_RB = 50 (n_fft = 1024, 15.36 MS/s), 16QAM.
    let tb_big: Vec<u8> = (0..875u16).map(|i| (i.wrapping_mul(53).wrapping_add(7)) as u8).collect();
    assert_eq!(pusch_code_block_count(tb_big.len() * 8), 2);
    let cfg_big = PuschConfig {
        n_id_cell: 300,
        n_rnti: 0x1020,
        subframe_idx: 7,
        n_rb_ul: 50,
        prb_start: 0,
        prb_len: 50,
        n_fft: 1024,
        cp: CyclicPrefix::Normal,
        modulation: Modulation::Qam16,
        rv_idx: 0,
        tb_bit_len: tb_big.len() * 8,
        n_dmrs_1: 0,
        n_dmrs_2: 1,
        delta_ss: 0,
        group_hopping: false,
        seq_hopping: false,
    };
    let m_sc_big = 50 * N_SC_RB;
    let coded_big = cfg_big.coded_bit_len();
    let mut tx_big = vec![Complex32::ZERO; cfg_big.cp.subframe_samples(cfg_big.n_fft)];
    let mut t_fft = vec![Complex32::ZERO; 1024];
    let mut t_dft = vec![Complex32::ZERO; m_sc_big];
    let mut t_fsc = vec![Complex32::ZERO; m_sc_big];
    let mut t_sa = vec![Complex32::ZERO; m_sc_big];
    let mut t_sb = vec![Complex32::ZERO; m_sc_big];
    let mut t_bb = vec![0u8; cfg_big.tb_bit_len + 24];
    let mut t_coded = vec![0u8; coded_big];
    pusch_tx_subframe(
        &cfg_big,
        &tb_big,
        &mut PuschTxScratch {
            fft_work: &mut t_fft,
            dft_work: &mut t_dft,
            full_sc: &mut t_fsc,
            sym_a: &mut t_sa,
            sym_b: &mut t_sb,
            b_bits: &mut t_bb,
            cb_in: &mut cb_in,
            d0: &mut d0,
            d1: &mut d1,
            d2: &mut d2,
            coded_bits: &mut t_coded,
        },
        &mut tx_big,
        &permit,
    )
    .unwrap();

    let mut r_fft = vec![Complex32::ZERO; 1024];
    let mut r_dft = vec![Complex32::ZERO; m_sc_big];
    let mut r_fsc = vec![Complex32::ZERO; m_sc_big];
    let mut r_sa = vec![Complex32::ZERO; m_sc_big];
    let mut r_sb = vec![Complex32::ZERO; m_sc_big];
    let mut r_h0 = vec![Complex32::ZERO; m_sc_big];
    let mut r_h1 = vec![Complex32::ZERO; m_sc_big];
    let mut r_llrs = vec![0.0f32; coded_big];
    let mut decoded_big = vec![0u8; tb_big.len()];
    let mut rx_big_scratch = PuschScratch {
        fft_work: &mut r_fft,
        dft_work: &mut r_dft,
        full_sc: &mut r_fsc,
        sym_a: &mut r_sa,
        sym_b: &mut r_sb,
        h_slot0: &mut r_h0,
        h_slot1: &mut r_h1,
        llrs: &mut r_llrs,
        s0: &mut s0,
        s1: &mut s1,
        s2: &mut s2,
        cb_bits: &mut cb_bits,
        turbo: TurboScratch {
            ext: &mut ext,
            ext_tmp: &mut ext_tmp,
            alpha_cp: &mut alpha_cp,
        },
    };
    let meta_big = pusch_rx_subframe(
        &cfg_big,
        &tx_big,
        PuschEqualiser::Mmse,
        TurboConfig::default(),
        &mut rx_big_scratch,
        &mut decoded_big,
    )
    .unwrap();
    assert_eq!(meta_big.tb_byte_len, tb_big.len());
    assert_eq!(decoded_big, tb_big);
}

#[test]
fn turbo_188_qpp_table_dmrs_map_and_prach_spec_checks() {
    // 1. All 188 entries of 3GPP TS 36.212 Table 5.1.3-3 present and strictly ascending.
    assert_eq!(QPP_TABLE.len(), 188);
    assert_eq!(QPP_TABLE[0].0, 40);
    assert_eq!(QPP_TABLE[187].0, 6144);
    for w in QPP_TABLE.windows(2) {
        assert!(w[0].0 < w[1].0);
    }
    assert!(qpp_params(512).is_some());
    assert!(qpp_params(1216).is_some());
    assert_eq!(select_code_block_size(41), Some((48, 7)));
    assert_eq!(prev_code_block_size(48), Some(40));
    assert_eq!(prev_code_block_size(40), None);

    // 2. TS 36.211 Table 5.5.2.1.1-1 n_DMRS^(2) mapping and Extended CP n_PRS difference.
    assert_eq!(N_DMRS_2_MAP, [0, 6, 3, 4, 2, 8, 10, 9]);
    for dci in 0..8u8 {
        assert_eq!(map_n_dmrs_2(dci), N_DMRS_2_MAP[dci as usize]);
    }
    let mut dmrs_norm = [Complex32::ZERO; 12];
    let mut dmrs_ext = [Complex32::ZERO; 12];
    ul_dmrs_sequence_with_cp(
        1, 17, 1, 0, 0, 0, false, false, CyclicPrefix::Normal, &mut dmrs_norm,
    )
    .unwrap();
    ul_dmrs_sequence_with_cp(
        1, 17, 1, 0, 0, 0, false, false, CyclicPrefix::Extended, &mut dmrs_ext,
    )
    .unwrap();
    assert_ne!(dmrs_norm, dmrs_ext, "Extended CP must use 6 symbols/slot in n_PRS");

    // 3. PRACH Format 3 guard time = 21,984 T_s (total = 92,160 T_s = 3 subframes).
    assert_eq!(PrachFormat::Format3.t_gt_ts(), 21_984);
    assert_eq!(
        PrachFormat::Format3.t_cp_ts()
            + PrachFormat::Format3.t_seq_ts()
            + PrachFormat::Format3.t_gt_ts(),
        92_160
    );

    // 4. PRACH logical root wrap modulo 838 (Formats 0-3) and 138 (Format 4).
    let cfg_wrap0 = PrachConfig {
        format: PrachFormat::Format0,
        root: PrachRootSpec::Logical(837),
        zcz_config: 0, // 1 shift per root => preamble 1 wraps to logical root 0
        high_speed_flag: false,
        freq_offset_bins: 0,
    };
    assert_eq!(
        cfg_wrap0.resolve_preamble(0).unwrap().0,
        logical_to_physical_root(PrachFormat::Format0, 837).unwrap()
    );
    assert_eq!(
        cfg_wrap0.resolve_preamble(1).unwrap().0,
        logical_to_physical_root(PrachFormat::Format0, 0).unwrap()
    );

    let cfg_wrap4 = PrachConfig {
        format: PrachFormat::Format4,
        root: PrachRootSpec::Logical(137),
        zcz_config: 6, // N_CS = 15 => 139 / 15 = 9 shifts per root => preamble 9 wraps to root 0
        high_speed_flag: false,
        freq_offset_bins: 0,
    };
    assert_eq!(
        cfg_wrap4.resolve_preamble(9).unwrap().0,
        logical_to_physical_root(PrachFormat::Format4, 0).unwrap()
    );

    // 5. PRACH TS 36.211 §5.7.1 frequency offset helper + PUCCH slot-1 mirroring helper.
    // For n_prb_ra = 0, n_rb_ul = 6: k0 = -36; Format0: (7 + 12*(-36) + 6) mod 1536 = 1117.
    assert_eq!(prach_freq_offset_bins(PrachFormat::Format0, 0, 6).unwrap(), 1117);
    // Format4: (2 + 2*(-36) + 1) mod 256 = 187.
    assert_eq!(prach_freq_offset_bins(PrachFormat::Format4, 0, 6).unwrap(), 187);
    assert_eq!(pucch_slot_prb(0, 0, 6), 0);
    assert_eq!(pucch_slot_prb(0, 1, 6), 5);
    assert_eq!(pucch_slot_prb(1, 1, 6), 4);
}

#[test]
fn harq_tdd_config0_sfn_wrap_rv_power_control_and_dac10() {
    // TDD rejects mismatched DL/UL frequencies.
    assert!(UlHarqScheduler::new(&BAND_40, Some(0), 2350, 2360, 0).is_err());

    // TDD Config 0 ul_index (bit1=sf+4, bit0=sf+7, 3=both) and i_phich disambiguation.
    let mut cfg0 = UlHarqScheduler::new(&BAND_40, Some(0), 2350, 2350, 0).unwrap();
    let g_idx1 = UlGrant {
        prb_start: 0,
        prb_len: 2,
        mcs: 4,
        ndi: true,
        rv_idx: None,
        is_rar: false,
        tpc: 1,
        ul_index: 1, // LSB -> k=7 (sf 0 -> sf 7)
    };
    let tx_sf7 = cfg0.on_ul_grant(0, 0, g_idx1).unwrap();
    assert_eq!(tx_sf7.subframe, 7);
    let g_idx2 = UlGrant { ul_index: 2, ..g_idx1 }; // MSB -> k=4 (sf 0 -> sf 4)
    let tx_sf4 = cfg0.on_ul_grant(0, 0, g_idx2).unwrap();
    assert_eq!(tx_sf4.subframe, 4);
    assert_ne!(tx_sf4.pid, tx_sf7.pid);

    // SF 4 PHICH arrives at SF 0 (next frame, k_PHICH = 6, I_PHICH = 1);
    // SF 7 PHICH arrives at SF 1 (next frame, k_PHICH = 4, I_PHICH = 0).
    let retx4 = cfg0.on_phich_ex(1, 0, false, 1).unwrap().unwrap();
    assert_eq!(retx4.pid, tx_sf4.pid);
    assert_eq!(retx4.rv_idx, 2);
    let retx7 = cfg0.on_phich_ex(1, 1, false, 0).unwrap().unwrap();
    assert_eq!(retx7.pid, tx_sf7.pid);

    // Explicit adaptive retx `grant.rv_idx = Some(3)` must persist through `poll_tx`.
    let mut fdd = UlHarqScheduler::new(&BAND_7, None, 2650, 2530, 0).unwrap();
    let g_new = UlGrant { rv_idx: None, ndi: true, ..g_idx1 };
    let t0 = fdd.on_ul_grant(10, 0, g_new).unwrap();
    let g_adapt = UlGrant { rv_idx: Some(3), ndi: true, ..g_idx1 };
    let t1 = fdd.on_ul_grant(10, 8, g_adapt).unwrap();
    assert_eq!(t1.pid, t0.pid);
    assert_eq!(t1.rv_idx, 3);
    let polled = fdd.poll_tx(t1.sfn, t1.subframe).unwrap();
    assert_eq!(polled.rv_idx, 3);

    // SFN wrap across 1023 -> 0 keeps monotonic PID sequence on TDD Config 6 (5 UL/frame, 6 PIDs).
    let mut cfg6 = UlHarqScheduler::new(&BAND_40, Some(6), 2350, 2350, 0).unwrap();
    let mut seen_pids = Vec::new();
    for (sfn, sf) in [(1023u16, 0u8), (1023, 1), (1023, 5), (1023, 6), (1023, 9), (0, 0)] {
        let tx = cfg6.on_ul_grant(sfn, sf, g_new).unwrap();
        seen_pids.push(tx.pid);
    }
    // Six consecutive UL subframes across SFN wrap must hit all 6 distinct HARQ PIDs!
    seen_pids.sort_unstable();
    seen_pids.dedup();
    assert_eq!(seen_pids.len(), 6);

    // UL Power Control (TS 36.213 §5.1.1) + 10-bit DAC soft clipper.
    let mut pc = UlPowerControl::new(23.0, -85.0, 0.8, true).unwrap();
    let p_lo = pc.pusch_tx_power_dbm(1, 80.0, 0.0);
    let p_hi = pc.pusch_tx_power_dbm(25, 140.0, 0.0);
    assert!(p_lo < p_hi);
    assert!((p_hi - pc.p_cmax_dbm).abs() < 1e-4, "must clamp at P_CMAX");
    assert_eq!(pc.apply_tpc(3), 3.0);
    assert_eq!(pc.apply_tpc(0), 2.0);

    let iq_in = [
        Complex32::new(0.25, -0.5),
        Complex32::new(5.0, 5.0),
        Complex32::new(-10.0, 0.0),
    ];
    let mut dac = [[0i16; 2]; 3];
    assert_eq!(scale_and_clip_to_dac10(&iq_in, &mut dac, 200.0), 3);
    for [i, q] in dac {
        assert!((-511..=511).contains(&i) && (-511..=511).contains(&q));
    }
    // Radial peak clamp preserves 45-degree phase on (5, 5).
    assert_eq!(dac[1][0], dac[1][1]);
}

#[cfg(feature = "tx-lab")]
#[test]
fn pusch_validate_and_pucch_dtx_delta_ss_and_ext_cp_regressions() {
    let permit = TxPermitToken::issue_lab_permit();

    // PuschConfig::validate rejects non-power-of-two n_fft, rv_idx > 3, and tb_bit_len > coded_bit_len.
    let base = PuschConfig {
        n_id_cell: 1,
        n_rnti: 1,
        subframe_idx: 0,
        n_rb_ul: 6,
        prb_start: 0,
        prb_len: 1,
        n_fft: 128,
        cp: CyclicPrefix::Normal,
        modulation: Modulation::Qpsk,
        rv_idx: 0,
        tb_bit_len: 40,
        n_dmrs_1: 0,
        n_dmrs_2: 0,
        delta_ss: 0,
        group_hopping: false,
        seq_hopping: false,
    };
    assert!(base.validate().is_ok());
    assert!(PuschConfig { n_fft: 96, ..base }.validate().is_err());
    assert!(PuschConfig { rv_idx: 4, ..base }.validate().is_err());
    assert!(PuschConfig { tb_bit_len: base.coded_bit_len() + 8, ..base }.validate().is_err());

    // PUCCH Format 1 sr: false must be true zero DTX (zero data AND zero DM-RS).
    let cfg1 = PucchFormat1Config {
        format: PucchFormat::Format1,
        n_id_cell: 17,
        subframe_idx: 3,
        n_oc: 0,
        n_cs: 2,
        delta_ss: 0,
        group_hopping: true,
        seq_hopping: false,
    };
    let mut dtx_grid = [Complex32::new(1.0, 1.0); 14 * N_SC_RB];
    modulate_pucch_format1_grid(&cfg1, PucchPayload::Format1 { sr: false }, &mut dtx_grid, &permit)
        .unwrap();
    assert!(dtx_grid.iter().all(|c| c.re == 0.0 && c.im == 0.0));

    // PUCCH ignores delta_ss per TS 36.211 §5.5.1.3 (f_ss^PUCCH = N_ID^cell mod 30).
    let mut g_d0 = [Complex32::ZERO; 14 * N_SC_RB];
    let mut g_d9 = [Complex32::ZERO; 14 * N_SC_RB];
    let cfg_d0 = PucchFormat1Config { format: PucchFormat::Format1a, delta_ss: 0, ..cfg1 };
    let cfg_d9 = PucchFormat1Config { format: PucchFormat::Format1a, delta_ss: 9, ..cfg1 };
    modulate_pucch_format1_grid(&cfg_d0, PucchPayload::Format1a { ack0: true }, &mut g_d0, &permit).unwrap();
    modulate_pucch_format1_grid(&cfg_d9, PucchPayload::Format1a { ack0: true }, &mut g_d9, &permit).unwrap();
    assert_eq!(g_d0, g_d9);

    // Extended CP rejected cleanly by modulate_pucch_subframe / demodulate_pucch_subframe.
    let mut fft_w = vec![Complex32::ZERO; 128];
    let mut sym_sc = vec![Complex32::ZERO; 6 * 6 * N_SC_RB];
    let mut td = vec![Complex32::ZERO; CyclicPrefix::Extended.subframe_samples(128)];
    assert_eq!(
        modulate_pucch_subframe(&g_d0, 0, 6, CyclicPrefix::Extended, &mut fft_w, &mut sym_sc, &mut td, &permit),
        Err(LteError::Unsupported)
    );
}
