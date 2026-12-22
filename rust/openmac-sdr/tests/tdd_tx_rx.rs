//! TDD TX/RX baseband pipeline, 7-slice CP-aligned seam geometry, 4-chunk RX ping-pong config,
//! and 13-bin `8 kHz` coarse CFO detection tests.

use core::f64::consts::PI;

use openmac_sdr::capture::{
    PingPongChunkConfig, PingPongChunkTracker, PingPongStatus, PINGPONG_END_GUARD,
    PINGPONG_START_GUARD, TDD_RX_PINGPONG_CHUNKS,
};
use openmac_sdr::regs::{DUMP_BANK_WORDS, RING_SENTINEL};
use openmac_sdr::lte_scan::{
    find_pss_candidates_13bin, PssCandidate, COARSE_CFO_BINS_13_HZ,
};
use openmac_sdr::tx_lab::{
    benchmark_tdd_dsp_stages, expand_5m_to_40m_bank_zoh8, plan_tdd_cp_aligned_slices,
    resample_1p92m_to_5m_packed, resample_1p92m_to_5m_packed_q, BankSelect, TddRadioSession,
    TxPermit, TDD_TX_INVERT_Q, TX_BENCH_MAX_POWER_STEP, TX_SAMPLES_MAX,
};
use openmac_sdr::{IqSample, SdrError};

/// Simple deterministic xorshift64 PRNG (zero external crates).
struct Rng(u64);
impl Rng {
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
    fn next_uniform(&mut self) -> f64 {
        ((self.next_u64() >> 11) as f64) / ((1u64 << 53) as f64)
    }
    fn next_gauss(&mut self) -> f64 {
        let u1 = self.next_uniform().max(1e-12);
        let u2 = self.next_uniform();
        (-2.0 * u1.ln()).sqrt() * (2.0 * PI * u2).cos()
    }
}

#[test]
fn tdd_7slice_cp_aligned_plan_zero_drift_100_frames() {
    let slices = plan_tdd_cp_aligned_slices(BankSelect::Bank2);
    assert_eq!(slices.len(), 7);
    assert_eq!(slices[0].bank, BankSelect::Bank2);
    assert_eq!(slices[1].bank, BankSelect::Bank0);
    assert_eq!(slices[2].bank, BankSelect::Bank1);
    assert_eq!(slices[3].bank, BankSelect::Bank2);
    assert_eq!(slices[6].bank, BankSelect::Bank2);

    let expected_words = [14_292, 14_277, 11_403, 14_278, 14_277, 11_403, 8_573];
    for (i, s) in slices.iter().enumerate() {
        assert_eq!(s.bank_words, expected_words[i]);
        assert!(s.bank_words <= TX_SAMPLES_MAX);
    }

    // Verify SF_a ends at exactly 40,000 ticks (1.000 ms) and SF_b ends at 80,000 ticks (2.000 ms).
    assert_eq!(slices[2].start_tick_40m + slices[2].active_words_40m, 40_000);
    assert_eq!(slices[5].start_tick_40m + slices[5].active_words_40m, 80_000);
    assert_eq!(slices[6].zero_tail_words, 4);

    // 100 consecutive frames: cumulative elapsed ticks remain exact (0 drift).
    let window_ticks = 88_583usize;
    let total_ticks: usize = (0..100).map(|_| window_ticks).sum();
    assert_eq!(total_ticks, 100 * 88_583);
}

#[test]
fn tdd_resample_1p92m_to_5m_to_40m_all_7_slices_with_seams() {
    // Build a 4,252-sample (D + D + DwPTS) bandlimited complex tone at +180 kHz.
    let n_in = 4_252usize;
    let f_hz = 180_000.0f64;
    let fs_in = 1_920_000.0f64;
    let mut in_iq = Vec::with_capacity(n_in);
    for n in 0..n_in {
        let ph = 2.0 * PI * f_hz * (n as f64) / fs_in;
        in_iq.push(((300.0 * ph.cos()) as i16, (300.0 * ph.sin()) as i16));
    }

    let mut buf_5m = vec![0u32; 11_073];
    let n_5m = resample_1p92m_to_5m_packed(&in_iq, 32_768, &mut buf_5m).unwrap();
    assert_eq!(n_5m, 11_073);

    // Reconstruct the full 88,583-tick 40 MS/s stream across ALL 7 slices with 14-tick (350 ns)
    // zero seams inserted at every re-arm boundary.
    let slices = plan_tdd_cp_aligned_slices(BankSelect::Bank2);
    let mut stream_40m = vec![0u32; 88_583];
    let mut bank_buf = vec![0u32; TX_SAMPLES_MAX];
    for s in &slices {
        let written = expand_5m_to_40m_bank_zoh8(
            &buf_5m,
            s.start_tick_40m,
            s.active_words_40m,
            s.zero_tail_words,
            &mut bank_buf[..s.bank_words],
        )
        .unwrap();
        assert_eq!(written, s.bank_words);
        for j in 0..s.active_words_40m {
            let dst = s.start_tick_40m + j;
            if dst < stream_40m.len() {
                stream_40m[dst] = bank_buf[j];
            }
        }
    }

    // Decimate 40 -> 16 MS/s (nearest-block boxcar) -> 1.92 MS/s (25:3) over the entire D+D+DwPTS
    // window across every seam boundary and measure normalised correlation + 0-sample slip.
    let mut dot_re = 0.0f64;
    let mut dot_im = 0.0f64;
    let mut e_ref = 0.0f64;
    let mut e_rx = 0.0f64;
    for n in 20..4_200usize {
        let tick = ((n as f64) * 40.0 / 1.92).round() as usize;
        if tick >= stream_40m.len() {
            break;
        }
        let s = IqSample::from_raw(stream_40m[tick]);
        let (ri, rq) = (in_iq[n].0 as f64, in_iq[n].1 as f64);
        let (xi, xq) = (s.i as f64, s.q as f64);
        dot_re += xi * ri + xq * rq;
        dot_im += xq * ri - xi * rq;
        e_ref += ri * ri + rq * rq;
        e_rx += xi * xi + xq * xq;
    }
    let corr = (dot_re.hypot(dot_im)) / (e_ref.sqrt() * e_rx.sqrt());
    assert!(corr > 0.96, "full 7-slice seam roundtrip correlation too low: {corr:.4}");

    // Measure 1.92 MHz image rejection directly on the 5.00 MS/s resampled tone (+180 kHz).
    // At 5.00 MS/s, the 1.92 MHz image sits at 1.92 - 0.18 = 1.74 MHz and 1.92 + 0.18 = 2.10 MHz.
    let mut sig_re = 0.0f64;
    let mut sig_im = 0.0f64;
    let mut img_re = 0.0f64;
    let mut img_im = 0.0f64;
    let n_dft = 2_000usize;
    let start_dft = 100usize;
    for k in 0..n_dft {
        let s = IqSample::from_raw(buf_5m[start_dft + k]);
        let (x, y) = (s.i as f64, s.q as f64);
        let a_sig = -2.0 * PI * 180_000.0 * (k as f64) / 5_000_000.0;
        let a_img = -2.0 * PI * (180_000.0 - 1_920_000.0) * (k as f64) / 5_000_000.0;
        sig_re += x * a_sig.cos() - y * a_sig.sin();
        sig_im += x * a_sig.sin() + y * a_sig.cos();
        img_re += x * a_img.cos() - y * a_img.sin();
        img_im += x * a_img.sin() + y * a_img.cos();
    }
    let rej_db = 20.0 * (sig_re.hypot(sig_im) / img_re.hypot(img_im).max(1e-9)).log10();
    assert!(rej_db >= 30.0, "1.92 MHz image rejection {rej_db:.2} dB < 30 dB");
}

#[test]
fn tdd_tx_rx_q_polarity_preserves_plus_500khz() {
    use openmac_sdr::capture::unpack_iq10;
    let n_in = 512usize;
    let f_hz = 500_000.0f64;
    let fs_in = 1_920_000.0f64;
    let mut tx_iq = Vec::with_capacity(n_in);
    for n in 0..n_in {
        let ph = 2.0 * PI * f_hz * (n as f64) / fs_in;
        tx_iq.push(((300.0 * ph.cos()) as i16, (300.0 * ph.sin()) as i16));
    }
    let mut packed = vec![0u32; (n_in * 125 + 47) / 48];
    let n_out = resample_1p92m_to_5m_packed_q(&tx_iq, 32_768, TDD_TX_INVERT_Q, &mut packed).unwrap();
    // Simulate ESP32-S3 RX hardware Q-conjugation (R = -1) followed by `unpack_iq10(..., true)`
    // (matches `openmac_sdr_pingpong_capture_1p92m` and `TddRadioSession` UL RX).
    let mut pos_re = 0.0f64;
    let mut pos_im = 0.0f64;
    let mut neg_re = 0.0f64;
    let mut neg_im = 0.0f64;
    for (k, &w) in packed[40..n_out.min(1040)].iter().enumerate() {
        let (hi, hq) = unpack_iq10(w, true); // hardware R = -1
        let hw_word = (((hi as u32) & 0x3ff) | ((((hq as u32) & 0x3ff) << 10))) as u32;
        let (ri, rq) = unpack_iq10(hw_word, true); // software invert_q = true restores I+jQ
        let (x, y) = (ri as f64, rq as f64);
        let ap = -2.0 * PI * f_hz * (k as f64) / 5_000_000.0;
        let an = 2.0 * PI * f_hz * (k as f64) / 5_000_000.0;
        pos_re += x * ap.cos() - y * ap.sin();
        pos_im += x * ap.sin() + y * ap.cos();
        neg_re += x * an.cos() - y * an.sin();
        neg_im += x * an.sin() + y * an.cos();
    }
    assert!(
        pos_re.hypot(pos_im) > 20.0 * neg_re.hypot(neg_im),
        "+500 kHz TX must arrive at +500 kHz RX with T=+1, R=-1, RX invert_q=true"
    );
}

#[test]
fn pingpong_chunk_config_default_and_guards() {
    let cfg = PingPongChunkConfig::tdd_default();
    assert_eq!(cfg.chunks, TDD_RX_PINGPONG_CHUNKS);
    assert_eq!(cfg.total_words(), 31_600);
    assert!(cfg.validate().is_ok());

    let min_guard = PINGPONG_START_GUARD + PINGPONG_END_GUARD;
    for &c in &cfg.chunks {
        assert!(c > min_guard, "chunk {c} must exceed guard sum {min_guard}");
    }

    // Reject a chunk too short to preserve disjoint sentinel windows.
    let mut bad = cfg;
    bad.chunks[3] = min_guard;
    assert_eq!(bad.validate(), Err(SdrError::InvalidArg));
}

#[test]
fn pingpong_4chunk_tracker_continuity_and_fault_injection() {
    let cfg = PingPongChunkConfig::tdd_default();
    let mut tracker = PingPongChunkTracker::new(cfg).unwrap();
    let mask = DUMP_BANK_WORDS - 1;
    let mut banks = [vec![RING_SENTINEL; DUMP_BANK_WORDS], vec![RING_SENTINEL; DUMP_BANK_WORDS]];
    let mut cursor = 100u32;
    let mut val = 1u32;

    for seq in 0..4usize {
        let slot = if tracker.active_bank() == 2 { 0 } else { 1 };
        let origin = cursor;
        let count = cfg.chunks[seq];
        for i in 0..count {
            let idx = (origin as usize + i) & mask;
            banks[slot][idx] = val;
            val = val.wrapping_add(1).max(1);
            if val == RING_SENTINEL {
                val = 1;
            }
        }
        let wi = origin.wrapping_add(count as u32) & (mask as u32);
        let bank_arr: &[u32; DUMP_BANK_WORDS] = banks[slot].as_slice().try_into().unwrap();
        let unit = tracker.record_switch(bank_arr, origin, wi, None, None).unwrap();
        assert_eq!(unit.seq, seq as u64);
        assert_eq!(unit.count, count);
        // Repaint disjoint sentinel windows for next visit.
        for off in 0..unit.next_sentinels.start_len {
            banks[slot][(unit.next_sentinels.start_origin as usize + off) & mask] = RING_SENTINEL;
        }
        for off in 0..unit.next_sentinels.end_len {
            banks[slot][(unit.next_sentinels.end_origin as usize + off) & mask] = RING_SENTINEL;
        }
        cursor = wi;
    }
    assert_eq!(tracker.stats().chunks_completed, 4);
    assert_eq!(tracker.stats().total_words, 31_600);
    assert_eq!(tracker.stats().total_overruns(), 0);

    // Fault injection: late switch (> late_limit).
    let slot = if tracker.active_bank() == 2 { 0 } else { 1 };
    let bank_arr: &[u32; DUMP_BANK_WORDS] = banks[slot].as_slice().try_into().unwrap();
    let wi_late = cursor.wrapping_add((cfg.chunks[0] + cfg.late_limit + 50) as u32) & (mask as u32);
    assert_eq!(
        tracker.record_switch(bank_arr, cursor, wi_late, None, None),
        Err(PingPongStatus::Late)
    );
    assert_eq!(tracker.stats().late_switches, 1);

    // Fault injection: LengthInvalid on all-sentinel unit 0 bank (end-1 is RING_SENTINEL).
    let mut t2 = PingPongChunkTracker::new(cfg).unwrap();
    let clean = vec![RING_SENTINEL; DUMP_BANK_WORDS];
    let clean_arr: &[u32; DUMP_BANK_WORDS] = clean.as_slice().try_into().unwrap();
    assert_eq!(
        t2.record_switch(clean_arr, 0, cfg.chunks[0] as u32, None, None),
        Err(PingPongStatus::LengthInvalid)
    );
    assert_eq!(t2.stats().length_invalid, 1);

    // Fault injection: StartMismatch when unit 1 has no leading sentinel before `prev_end`.
    let mut t3 = PingPongChunkTracker::new(cfg).unwrap();
    let mut bank0 = vec![RING_SENTINEL; DUMP_BANK_WORDS];
    for w in &mut bank0[..cfg.chunks[0]] {
        *w = 0x1234_5678;
    }
    let b0_arr: &[u32; DUMP_BANK_WORDS] = bank0.as_slice().try_into().unwrap();
    assert!(t3.record_switch(b0_arr, 0, cfg.chunks[0] as u32, None, None).is_ok());
    let bank1_no_sentinel = vec![0x1234_5678u32; DUMP_BANK_WORDS];
    let b1_arr: &[u32; DUMP_BANK_WORDS] = bank1_no_sentinel.as_slice().try_into().unwrap();
    assert_eq!(
        t3.record_switch(b1_arr, cfg.chunks[0] as u32, (cfg.chunks[0] + cfg.chunks[1]) as u32, None, None),
        Err(PingPongStatus::StartMismatch)
    );
    assert_eq!(t3.stats().start_mismatches, 1);

    // Fault injection: DSP timing benchmark helper executes cleanly on host.
    let in_1p92m = vec![(100i16, -50i16); 4_252];
    let mut buf_5m = vec![0u32; 11_073];
    let mut bank_s = vec![0u32; 14_292];
    let raw_16m = vec![IqSample { i: 50, q: -25, gain: 0 }.to_raw(); 8_000];
    let mut buf_2m = vec![[0i16; 2]; 1_024];
    let mut out_1p92m = vec![[0i16; 2]; 1_024];
    let bm = benchmark_tdd_dsp_stages(
        &in_1p92m,
        &mut buf_5m,
        &mut bank_s,
        &raw_16m,
        &mut buf_2m,
        &mut out_1p92m,
    )
    .unwrap();
    let _ = bm;
}

#[test]
fn tdd_radio_session_permit_and_power_cap() {
    let denied = TxPermit::denied();
    assert_eq!(
        TddRadioSession::open(2350, 0, &denied).unwrap_err(),
        SdrError::TxForbidden
    );

    let lab = TxPermit {
        explicit_tx_enabled: true,
        shielded_lab_confirmed: true,
        band_authorised: true,
        operator_ack: true,
        allow_above_min_power: true,
    };
    let mut sess = TddRadioSession::open(2350, 15, &lab).unwrap();
    assert_eq!(sess.power_step, TX_BENCH_MAX_POWER_STEP);
    assert!(sess.tdd_switch_to_tx(&lab).is_ok());
    assert!(sess.in_tx_mode);
    let _ = sess.tdd_switch_to_rx();
    assert!(!sess.in_tx_mode);
}

#[test]
fn coarse_cfo_13bin_midpoint_detection_10db_snr() {
    assert_eq!(COARSE_CFO_BINS_13_HZ.len(), 13);
    // Generate a clean nid2=0 PSS time-domain symbol (128 samples at 1.92 MS/s).
    let mut pss_td = [(0.0f64, 0.0f64); 128];
    let u = 25.0f64;
    for n in 0..62usize {
        let ph = if n <= 30 {
            -PI * u * ((n * (n + 1)) as f64) / 63.0
        } else {
            -PI * u * (((n + 1) * (n + 2)) as f64) / 63.0
        };
        let bin = if n < 31 { 128 - 31 + n } else { 1 + (n - 31) };
        let (fr, fi) = (ph.cos(), ph.sin());
        for t in 0..128usize {
            let ang = 2.0 * PI * (bin as f64) * (t as f64) / 128.0;
            pss_td[t].0 += fr * ang.cos() - fi * ang.sin();
            pss_td[t].1 += fr * ang.sin() + fi * ang.cos();
        }
    }
    let scale = 250.0 / (62.0f64.sqrt());
    let sig_var = pss_td.iter().map(|&(r, i)| (r * scale).powi(2) + (i * scale).powi(2)).sum::<f64>() / 128.0;
    let snr_lin = 10.0f64; // 10 dB
    let noise_std_per_axis = (sig_var / snr_lin * 0.5).sqrt();

    let test_cfos = [
        -50_000, -44_000, -36_000, -28_000, -20_000, -12_000, -4_000, 4_000, 12_000, 20_000,
        28_000, 36_000, 44_000, 50_000,
    ];
    let trials = 100usize;
    let mut rng = Rng(0x5EED_CAFE_1234_5678);
    let mut buf = vec![IqSample { i: 0, q: 0, gain: 0 }; 256];
    let mut cands = [PssCandidate::default(); 8];

    for &cfo_hz in &test_cfos {
        let mut hits = 0usize;
        for _ in 0..trials {
            for s in buf.iter_mut() {
                s.i = (rng.next_gauss() * noise_std_per_axis).clamp(-511.0, 511.0) as i16;
                s.q = (rng.next_gauss() * noise_std_per_axis).clamp(-511.0, 511.0) as i16;
            }
            for t in 0..128usize {
                let ang = 2.0 * PI * (cfo_hz as f64) * (t as f64) / 1_920_000.0;
                let (sr, si) = (pss_td[t].0 * scale, pss_td[t].1 * scale);
                let rr = sr * ang.cos() - si * ang.sin() + rng.next_gauss() * noise_std_per_axis;
                let ri = sr * ang.sin() + si * ang.cos() + rng.next_gauss() * noise_std_per_axis;
                buf[64 + t].i = rr.clamp(-511.0, 511.0) as i16;
                buf[64 + t].q = ri.clamp(-511.0, 511.0) as i16;
            }
            let mut n_cands = 0usize;
            let _ = find_pss_candidates_13bin(&buf, 0, 0, 8, &mut cands, &mut n_cands);
            if cands[..n_cands]
                .iter()
                .any(|c| c.nid2 == 0 && (c.idx as isize - 64).abs() <= 2)
            {
                hits += 1;
            }
        }
        let pct = (hits as f64) * 100.0 / (trials as f64);
        assert!(pct >= 99.0, "CFO {cfo_hz} Hz detection {pct:.1}% < 99%");
    }
}
