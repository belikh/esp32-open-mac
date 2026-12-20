//! Host unit tests for 2-bank ping-pong capture, sentinel seam proofs,
//! phase-continuous streaming decimation (`16 MS/s -> 1.92 MS/s`), overrun
//! detection, and runtime fallback / argument validation.

use std::f64::consts::TAU;

use openmac_sdr::capture::{
    copy_bank_wrap, resample_2m_to_1p92m_cubic, unpack_iq10, Boxcar8Decimator, Decimator16mTo1p92m,
    PingPongSentinelPlan, PingPongStatus, PingPongTracker, PINGPONG_BANKS, PINGPONG_END_GUARD,
    PINGPONG_LATE_LIMIT, PINGPONG_LEAD, PINGPONG_MAX_MS, PINGPONG_START_GUARD, PINGPONG_THRESHOLD,
};
use openmac_sdr::lte_scan::decimate_16m_to_1p92m;
use openmac_sdr::regs::{DUMP_BANK_WORDS, DUMP_RING_MASK, RING_SENTINEL};
use openmac_sdr::runtime::openmac_sdr_pingpong_capture_1p92m;
use openmac_sdr::{IqSample, SdrError};

/// Paint a sentinel guard window into a simulated 64 KiB dump bank.
fn paint_window(bank: &mut [u32; DUMP_BANK_WORDS], at: u32, len: usize) {
    let mask = DUMP_RING_MASK as usize;
    let mut idx = (at & DUMP_RING_MASK) as usize;
    for _ in 0..len {
        bank[idx] = RING_SENTINEL;
        idx = (idx + 1) & mask;
    }
}

fn paint_plan(bank: &mut [u32; DUMP_BANK_WORDS], plan: PingPongSentinelPlan) {
    paint_window(bank, plan.start_origin, plan.start_len);
    paint_window(bank, plan.end_origin, plan.end_len);
}

/// Write contiguous raw words into a simulated circular bank starting at `start`.
fn write_bank_wrap(bank: &mut [u32; DUMP_BANK_WORDS], start: u32, words: &[u32]) {
    let mask = DUMP_RING_MASK as usize;
    let mut idx = (start & DUMP_RING_MASK) as usize;
    for &w in words {
        bank[idx] = w;
        idx = (idx + 1) & mask;
    }
}

/// Generate a continuous complex tone at `tone_hz` sampled at `16 MS/s`.
/// When `invert_q` is true, encodes `I - jQ` matching ESP32-S3 `DUMP_CONFIG_IQ`.
fn synth_tone_words(n: usize, tone_hz: f64, amp: f64, invert_q: bool) -> Vec<u32> {
    let fs = 16_000_000.0;
    (0..n)
        .map(|k| {
            let ph = TAU * tone_hz * (k as f64) / fs;
            let i = (amp * ph.cos()).round() as i16;
            let q_pos = (amp * ph.sin()).round() as i16;
            let q = if invert_q { -q_pos } else { q_pos };
            IqSample {
                i,
                q,
                gain: (k & 0x3f) as u8,
            }
            .to_raw()
        })
        .collect()
}

/// Compute instantaneous phase difference `arg(y[n] * conj(y[n-1]))` in radians.
fn phase_step_rad(prev: [i16; 2], cur: [i16; 2]) -> f64 {
    let re = cur[0] as f64 * prev[0] as f64 + cur[1] as f64 * prev[1] as f64;
    let im = cur[1] as f64 * prev[0] as f64 - cur[0] as f64 * prev[1] as f64;
    im.atan2(re)
}

#[test]
fn bank_validation_cycle_budgets_and_sentinel_disjointness() {
    assert_eq!(PingPongTracker::with_banks([2, 2]), Err(SdrError::InvalidArg));
    assert_eq!(PingPongTracker::with_banks([3, 1]), Err(SdrError::InvalidArg));
    assert_eq!(PingPongTracker::with_banks([0, 3]), Err(SdrError::InvalidArg));

    let t = PingPongTracker::with_banks([1, 2]).unwrap();
    assert_eq!(t.banks(), [1, 2]);
    assert_eq!(t.active_bank(), 1);
    assert_eq!(t.next_bank(), 2);

    let default_t = PingPongTracker::new();
    assert_eq!(default_t.banks(), PINGPONG_BANKS);
    assert_eq!(default_t.active_bank(), 2);
    assert_eq!(default_t.next_bank(), 1);

    let cpu_hz = 240_000_000u32;
    let thresh_cyc = ((PINGPONG_THRESHOLD as u64 * cpu_hz as u64) / 16_000_000) as u32;
    let max_cyc = PingPongTracker::max_bank_cycles(cpu_hz);
    let hard_cyc = PingPongTracker::hard_wrap_cycles(cpu_hz);
    let full_cyc = ((DUMP_BANK_WORDS as u64 * cpu_hz as u64) / 16_000_000) as u32;
    assert!(thresh_cyc < max_cyc && max_cyc < hard_cyc && hard_cyc < full_cyc);

    // Every possible circular start offset must yield strictly disjoint guard windows.
    let mut offsets: Vec<u32> = (0..DUMP_BANK_WORDS as u32).step_by(97).collect();
    offsets.extend_from_slice(&[0, 1, 63, 64, 8_191, 8_192, 16_383]);
    for end in offsets {
        let plan = PingPongTracker::sentinel_plan_for_next_visit(end);
        assert_eq!(plan.start_len, PINGPONG_START_GUARD);
        assert_eq!(plan.end_len, PINGPONG_END_GUARD);
        let mut seen = vec![0u8; DUMP_BANK_WORDS];
        for k in 0..plan.start_len {
            seen[(plan.start_origin as usize + k) & DUMP_RING_MASK as usize] |= 1;
        }
        for k in 0..plan.end_len {
            let slot = (plan.end_origin as usize + k) & DUMP_RING_MASK as usize;
            assert_eq!(seen[slot] & 1, 0, "guard overlap at end={end} slot={slot}");
            seen[slot] |= 2;
        }
    }
}

#[test]
fn pingpong_bank_alternation_and_seam_continuity_across_six_flips() {
    let mut banks = [
        vec![RING_SENTINEL; DUMP_BANK_WORDS].try_into().unwrap(),
        vec![RING_SENTINEL; DUMP_BANK_WORDS].try_into().unwrap(),
        vec![RING_SENTINEL; DUMP_BANK_WORDS].try_into().unwrap(),
    ];
    let visit_lens = [
        PINGPONG_THRESHOLD + 3, // backscan=3 on unit 0 + 0 late after w0
        PINGPONG_THRESHOLD + 17,
        PINGPONG_THRESHOLD + 420,
        PINGPONG_THRESHOLD + 910,
        PINGPONG_THRESHOLD + 5,
        PINGPONG_THRESHOLD + 633,
    ];
    let total_stream: usize = visit_lens.iter().sum();
    let truth: Vec<u32> = (0..total_stream as u32)
        .map(|i| 0x0010_0000 | (i.wrapping_mul(2654435761) & 0x000f_ffff))
        .collect();

    let mut tracker = PingPongTracker::new();
    let max_cyc = PingPongTracker::max_bank_cycles(240_000_000);
    let mut cursor = 0u32;
    let mut pos = 0usize;
    let mut drained = Vec::with_capacity(total_stream);
    let mut tmp = vec![0u32; DUMP_BANK_WORDS];

    let mut expected_banks = Vec::new();
    for (seq, &vlen) in visit_lens.iter().enumerate() {
        let bank_idx = tracker.active_bank();
        expected_banks.push(bank_idx);

        write_bank_wrap(&mut banks[bank_idx], cursor, &truth[pos..pos + vlen]);
        let origin_hint = if seq == 0 {
            // Simulate write index advancing 3 words between ENABLE and reading w0.
            cursor.wrapping_add(3) & DUMP_RING_MASK
        } else {
            // Simulate 2-word read/write switch skew on subsequent flips.
            cursor.wrapping_add(2) & DUMP_RING_MASK
        };
        let end_cursor = cursor.wrapping_add(vlen as u32) & DUMP_RING_MASK;
        let wi_switch = if seq == 0 {
            end_cursor
        } else {
            end_cursor.wrapping_sub(2) & DUMP_RING_MASK
        };
        assert!(PingPongTracker::should_switch(origin_hint, wi_switch).is_some());

        let unit = tracker
            .record_switch(
                &banks[bank_idx],
                origin_hint,
                wi_switch,
                Some(max_cyc - 1_000),
                Some(max_cyc),
            )
            .expect("valid ping-pong handoff");
        assert_eq!(unit.seq, seq as u64);
        assert_eq!(unit.bank, bank_idx);
        assert_eq!(unit.first, cursor);
        assert_eq!(unit.end, end_cursor);
        assert_eq!(unit.count, vlen);

        let copied = copy_bank_wrap(&banks[bank_idx], unit.first, unit.count, &mut tmp).unwrap();
        assert_eq!(copied, vlen);
        drained.extend_from_slice(&tmp[..copied]);

        paint_plan(&mut banks[bank_idx], unit.next_sentinels);
        cursor = end_cursor;
        pos += vlen;
    }

    assert_eq!(expected_banks, vec![2, 1, 2, 1, 2, 1]);
    assert_eq!(drained, truth);
    assert_eq!(tracker.total_words(), total_stream as u64);
    assert_eq!(tracker.overruns(), 0);
    assert_eq!(tracker.last_status(), PingPongStatus::Ok);
    assert!(tracker.late_max() <= PINGPONG_LATE_LIMIT as u32);
}

#[test]
fn decimator_16m_to_1p92m_exact_match_and_zero_phase_jump_across_four_flips() {
    let tone_hz = 237_000.0;
    let visit_lens = [12_291usize, 12_307, 12_295, 12_313, 12_289];
    let total_raw: usize = visit_lens.iter().sum();
    // Simulate ESP32-S3 DUMP_CONFIG_IQ spectral inversion (`I - jQ`).
    let raw_words = synth_tone_words(total_raw, tone_hz, 320.0, true);

    let mut banks = [
        vec![RING_SENTINEL; DUMP_BANK_WORDS].try_into().unwrap(),
        vec![RING_SENTINEL; DUMP_BANK_WORDS].try_into().unwrap(),
        vec![RING_SENTINEL; DUMP_BANK_WORDS].try_into().unwrap(),
    ];
    let mut tracker = PingPongTracker::new();
    let mut dec = Decimator16mTo1p92m::new();
    let mut streamed = Vec::new();
    let mut out_chunk = vec![[0i16; 2]; 2_048];
    let mut boundaries = Vec::new();

    let mut cursor = 14_000u32; // Force circular wrap inside the very first bank.
    let mut pos = 0usize;
    for &vlen in &visit_lens {
        let bank_idx = tracker.active_bank();
        write_bank_wrap(&mut banks[bank_idx], cursor, &raw_words[pos..pos + vlen]);
        let end_cursor = cursor.wrapping_add(vlen as u32) & DUMP_RING_MASK;
        let unit = tracker
            .record_switch(&banks[bank_idx], cursor, end_cursor, None, None)
            .unwrap();
        let before = streamed.len();
        let n = dec.push_bank_wrap(&banks[bank_idx], unit.first, unit.count, true, &mut out_chunk);
        streamed.extend_from_slice(&out_chunk[..n]);
        if before > 0 {
            boundaries.push(before);
        }
        paint_plan(&mut banks[bank_idx], unit.next_sentinels);
        cursor = end_cursor;
        pos += vlen;
    }
    let nf = dec.flush(&mut out_chunk);
    streamed.extend_from_slice(&out_chunk[..nf]);

    // Compare bit-for-bit against single-shot `lte_scan::decimate_16m_to_1p92m`.
    let iq_inverted: Vec<IqSample> = raw_words
        .iter()
        .map(|&w| {
            let mut s = IqSample::from_raw(w);
            s.q = s.q.saturating_neg();
            s
        })
        .collect();
    let mut ref_out = vec![IqSample::default(); (total_raw * 3) / 25];
    let ref_n = decimate_16m_to_1p92m(&iq_inverted, &mut ref_out);
    assert_eq!(streamed.len(), ref_n);
    for m in 0..ref_n {
        assert_eq!(
            streamed[m],
            [ref_out[m].i, ref_out[m].q],
            "sample mismatch at m={m}"
        );
    }

    // Prove zero phase jump across every single bank flip and exact +237 kHz sign.
    let expected_step = TAU * tone_hz / 1_920_000.0;
    assert_eq!(boundaries.len(), 4);
    for &b in &boundaries {
        for n in (b.saturating_sub(8))..(b + 8).min(streamed.len()) {
            let dphi = phase_step_rad(streamed[n - 1], streamed[n]);
            let err = (dphi - expected_step).abs();
            assert!(
                err < 0.03,
                "phase discontinuity at n={n} (boundary {b}): dphi={dphi:.5} expected={expected_step:.5}"
            );
        }
    }
}

#[test]
fn decimator_16m_to_1p92m_lte_like_burst_10ms_bit_exact() {
    let total_raw = 160_000usize; // 10 ms @ 16 MS/s
    let fs = 16_000_000.0;
    let raw_words: Vec<u32> = (0..total_raw)
        .map(|k| {
            let t = k as f64 / fs;
            // Multi-tone burst spanning bank seams (emulates OFDM subcarrier energy).
            let env = if (20_000..140_000).contains(&k) {
                1.0
            } else {
                0.25
            };
            let re = env
                * (110.0 * (TAU * 105_000.0 * t).cos()
                    + 95.0 * (TAU * (-315_000.0) * t).cos()
                    + 80.0 * (TAU * 480_000.0 * t).cos());
            let im = env
                * (110.0 * (TAU * 105_000.0 * t).sin()
                    + 95.0 * (TAU * (-315_000.0) * t).sin()
                    + 80.0 * (TAU * 480_000.0 * t).sin());
            IqSample {
                i: re.round() as i16,
                q: -(im.round() as i16), // Inverted Q (DUMP_CONFIG_IQ)
                gain: 42,
            }
            .to_raw()
        })
        .collect();

    let mut banks = [
        vec![RING_SENTINEL; DUMP_BANK_WORDS].try_into().unwrap(),
        vec![RING_SENTINEL; DUMP_BANK_WORDS].try_into().unwrap(),
        vec![RING_SENTINEL; DUMP_BANK_WORDS].try_into().unwrap(),
    ];
    let mut tracker = PingPongTracker::new();
    let mut dec = Decimator16mTo1p92m::new();
    let mut streamed = Vec::with_capacity(19_200);
    let mut out_chunk = vec![[0i16; 2]; 2_048];
    let mut cursor = 0u32;
    let mut pos = 0usize;
    let mut flips = 0usize;

    while pos < total_raw {
        let vlen = (PINGPONG_THRESHOLD + (flips % 5) * 37).min(total_raw - pos);
        if vlen < PINGPONG_THRESHOLD {
            // Final tail fed directly after stopping the ring.
            let n = dec.push_raw_slice(&raw_words[pos..], true, &mut out_chunk);
            streamed.extend_from_slice(&out_chunk[..n]);
            break;
        }
        let bank_idx = tracker.active_bank();
        write_bank_wrap(&mut banks[bank_idx], cursor, &raw_words[pos..pos + vlen]);
        let end_cursor = cursor.wrapping_add(vlen as u32) & DUMP_RING_MASK;
        let unit = tracker
            .record_switch(&banks[bank_idx], cursor, end_cursor, None, None)
            .unwrap();
        let n = dec.push_bank_wrap(&banks[bank_idx], unit.first, unit.count, true, &mut out_chunk);
        streamed.extend_from_slice(&out_chunk[..n]);
        paint_plan(&mut banks[bank_idx], unit.next_sentinels);
        cursor = end_cursor;
        pos += vlen;
        flips += 1;
    }
    let nf = dec.flush(&mut out_chunk);
    streamed.extend_from_slice(&out_chunk[..nf]);
    assert!(flips >= 12);
    assert_eq!(streamed.len(), 19_200);

    let iq_ref_in: Vec<IqSample> = raw_words
        .iter()
        .map(|&w| {
            let mut s = IqSample::from_raw(w);
            s.q = s.q.saturating_neg();
            s
        })
        .collect();
    let mut ref_out = vec![IqSample::default(); 19_200];
    assert_eq!(decimate_16m_to_1p92m(&iq_ref_in, &mut ref_out), 19_200);
    for m in 0..19_200 {
        assert_eq!(streamed[m], [ref_out[m].i, ref_out[m].q], "diff at m={m}");
    }

    // Verify reset clears state cleanly.
    dec.reset();
    assert_eq!(dec.input_count(), 0);
    assert_eq!(dec.output_count(), 0);
    assert_eq!(dec.phase(), 0);
}

#[test]
fn boxcar8_and_cubic_24_25_phase_continuous_across_misaligned_flips() {
    let tone_hz = 237_000.0;
    let visit_lens = [12_291usize, 12_307, 12_295, 12_313, 12_289]; // None divisible by 8!
    let total_raw: usize = visit_lens.iter().sum();
    let raw_words = synth_tone_words(total_raw, tone_hz, 320.0, true);

    let mut banks = [
        vec![RING_SENTINEL; DUMP_BANK_WORDS].try_into().unwrap(),
        vec![RING_SENTINEL; DUMP_BANK_WORDS].try_into().unwrap(),
        vec![RING_SENTINEL; DUMP_BANK_WORDS].try_into().unwrap(),
    ];
    let mut tracker = PingPongTracker::new();
    let mut boxcar = Boxcar8Decimator::new();
    let mut buf_2m = Vec::with_capacity(total_raw / 8 + 8);
    let mut tmp_2m = vec![[0i16; 2]; 2_048];
    let mut cursor = 15_500u32;
    let mut pos = 0usize;
    let mut raw_boundaries = Vec::new();

    for &vlen in &visit_lens {
        let bank_idx = tracker.active_bank();
        write_bank_wrap(&mut banks[bank_idx], cursor, &raw_words[pos..pos + vlen]);
        let end_cursor = cursor.wrapping_add(vlen as u32) & DUMP_RING_MASK;
        let unit = tracker
            .record_switch(&banks[bank_idx], cursor, end_cursor, None, None)
            .unwrap();
        let n = boxcar.push_bank_wrap(&banks[bank_idx], unit.first, unit.count, true, &mut tmp_2m);
        buf_2m.extend_from_slice(&tmp_2m[..n]);
        paint_plan(&mut banks[bank_idx], unit.next_sentinels);
        cursor = end_cursor;
        pos += vlen;
        if pos < total_raw {
            raw_boundaries.push((pos * 3) / 25);
        }
    }

    // Must equal single-pass unsplit Boxcar8 bit-for-bit.
    let mut ref_box = Boxcar8Decimator::new();
    let mut ref_2m = vec![[0i16; 2]; total_raw / 8 + 8];
    let ref_2m_n = ref_box.push_raw_slice(&raw_words, true, &mut ref_2m);
    assert_eq!(buf_2m.len(), ref_2m_n);
    assert_eq!(&buf_2m[..], &ref_2m[..ref_2m_n]);

    // Resample 2.0 MS/s -> 1.92 MS/s using exact integer 24:25 Catmull-Rom.
    let mut out_1p92m = vec![[0i16; 2]; (buf_2m.len() * 24) / 25 + 8];
    let n_out = resample_2m_to_1p92m_cubic(&buf_2m, &mut out_1p92m);
    assert!(n_out > 7_300);

    let expected_step = TAU * tone_hz / 1_920_000.0;
    for &b in &raw_boundaries {
        for n in (b.saturating_sub(8))..(b + 8).min(n_out) {
            let dphi = phase_step_rad(out_1p92m[n - 1], out_1p92m[n]);
            let err = (dphi - expected_step).abs();
            assert!(
                err < 0.04,
                "boxcar+cubic phase jump at n={n} (boundary {b}): dphi={dphi:.5} expected={expected_step:.5}"
            );
        }
    }

    // Extreme signed 10-bit Q=-512 saturation parity between unpack_iq10, fast path, and scalar.
    let neg_max = IqSample {
        i: -512,
        q: -512,
        gain: 0x55,
    }
    .to_raw();
    assert_eq!(unpack_iq10(neg_max, true), (-512, 512));
    assert_eq!(unpack_iq10(neg_max, false), (-512, -512));

    let burst = vec![neg_max; 19];
    let mut b_fast = Boxcar8Decimator::new();
    let mut out_fast = [[0i16; 2]; 1];
    assert_eq!(b_fast.push_raw_slice(&burst, true, &mut out_fast), 1);
    assert_eq!(out_fast[0], [-512, 511]);
    // Stops right before overwriting phase 7 so word 15 is neither dropped nor double-counted.
    assert_eq!(b_fast.input_count(), 15);
    assert_eq!(b_fast.phase(), 7);
    assert_eq!(b_fast.push_raw_slice(&burst[15..], true, &mut out_fast), 1);
    assert_eq!(out_fast[0], [-512, 511]);
    assert_eq!(b_fast.input_count(), 19);
    assert_eq!(b_fast.phase(), 3);
    b_fast.reset();
    assert_eq!(b_fast.input_count(), 0);
}

#[test]
fn pingpong_overrun_and_integrity_error_detection() {
    let max_cyc = PingPongTracker::max_bank_cycles(240_000_000);

    // 1. Wrap-safe cycle age overrun near u32::MAX.
    assert_eq!(
        PingPongTracker::check_age(5_000u32, u32::MAX - 10_000, max_cyc),
        PingPongStatus::Ok
    );
    assert_eq!(
        PingPongTracker::check_age(max_cyc, u32::MAX - 10_000, max_cyc),
        PingPongStatus::AgeExceeded
    );

    let full_sent = vec![RING_SENTINEL; DUMP_BANK_WORDS].try_into().unwrap();
    let mut t = PingPongTracker::new();
    assert_eq!(
        t.record_switch(&full_sent, 0, PINGPONG_THRESHOLD as u32, Some(max_cyc + 1), Some(max_cyc)),
        Err(PingPongStatus::AgeExceeded)
    );
    assert_eq!(t.overruns(), 1);
    assert_eq!(t.last_status(), PingPongStatus::AgeExceeded);

    // 2. Late switch past PINGPONG_LATE_LIMIT.
    assert_eq!(
        t.record_switch(
            &full_sent,
            0,
            (PINGPONG_THRESHOLD + PINGPONG_LATE_LIMIT + 1) as u32,
            None,
            None
        ),
        Err(PingPongStatus::Late)
    );
    assert_eq!(t.overruns(), 2);
    assert_eq!(t.last_status(), PingPongStatus::Late);

    // 3. Unit 0 missing start sentinel (backscan exhausted).
    let no_sent = vec![0x1234_5678u32; DUMP_BANK_WORDS].try_into().unwrap();
    assert_eq!(
        t.record_switch(&no_sent, 1_000, (1_000 + PINGPONG_THRESHOLD) as u32, None, None),
        Err(PingPongStatus::StartMismatch)
    );
    assert_eq!(t.overruns(), 3);

    // 4. Tail sentinel overwritten (wrap overrun -> EndNotFound).
    let mut b_tail = vec![RING_SENTINEL; DUMP_BANK_WORDS].try_into().unwrap();
    let words = vec![0x0001_0002u32; PINGPONG_THRESHOLD + PINGPONG_END_GUARD];
    write_bank_wrap(&mut b_tail, 0, &words);
    assert_eq!(
        t.record_switch(&b_tail, 0, PINGPONG_THRESHOLD as u32, None, None),
        Err(PingPongStatus::EndNotFound)
    );
    assert_eq!(t.overruns(), 4);
    assert_eq!(t.last_status(), PingPongStatus::EndNotFound);

    // 5. Seam gap between unit 0 end and unit 1 start -> StartMismatch.
    let mut b2: [u32; DUMP_BANK_WORDS] = vec![RING_SENTINEL; DUMP_BANK_WORDS].try_into().unwrap();
    let mut b1: [u32; DUMP_BANK_WORDS] = vec![RING_SENTINEL; DUMP_BANK_WORDS].try_into().unwrap();
    let w_unit = vec![0x0003_0004u32; PINGPONG_THRESHOLD];
    write_bank_wrap(&mut b2, 0, &w_unit);
    let mut t2 = PingPongTracker::new();
    let u0 = t2
        .record_switch(&b2, 0, PINGPONG_THRESHOLD as u32, None, None)
        .unwrap();
    assert_eq!(u0.end, PINGPONG_THRESHOLD as u32);
    // Start unit 1 five words late (gap!) so ring_find_first mismatches prev_end.
    write_bank_wrap(&mut b1, u0.end + 5, &w_unit);
    assert_eq!(
        t2.record_switch(
            &b1,
            u0.end,
            (u0.end + PINGPONG_THRESHOLD as u32) & DUMP_RING_MASK,
            None,
            None
        ),
        Err(PingPongStatus::StartMismatch)
    );
    assert_eq!(t2.overruns(), 1);

    // 6. LengthInvalid when actual written span is shorter than threshold - lead.
    let mut b1_short: [u32; DUMP_BANK_WORDS] =
        vec![RING_SENTINEL; DUMP_BANK_WORDS].try_into().unwrap();
    let short_words = vec![0x0005_0006u32; PINGPONG_THRESHOLD - PINGPONG_LEAD - 10];
    write_bank_wrap(&mut b1_short, u0.end, &short_words);
    assert_eq!(
        t2.record_switch(
            &b1_short,
            u0.end,
            (u0.end + PINGPONG_THRESHOLD as u32) & DUMP_RING_MASK,
            None,
            None
        ),
        Err(PingPongStatus::LengthInvalid)
    );
    assert_eq!(t2.overruns(), 2);
}

#[test]
fn runtime_pingpong_host_fallback_and_argument_validation() {
    let mut buf = vec![[0i16; 2]; 1_920];
    let mut overruns = 99u32;

    unsafe {
        // Invalid arguments return -1 and clear *out_overruns.
        assert_eq!(
            openmac_sdr_pingpong_capture_1p92m(std::ptr::null_mut(), 1_920, 10, &mut overruns),
            -1
        );
        assert_eq!(overruns, 0);

        overruns = 7;
        assert_eq!(
            openmac_sdr_pingpong_capture_1p92m(buf.as_mut_ptr(), 0, 10, &mut overruns),
            -1
        );
        assert_eq!(overruns, 0);

        assert_eq!(
            openmac_sdr_pingpong_capture_1p92m(buf.as_mut_ptr(), 1_920, 0, &mut overruns),
            -1
        );
        assert_eq!(
            openmac_sdr_pingpong_capture_1p92m(
                buf.as_mut_ptr(),
                1_920,
                PINGPONG_MAX_MS + 1,
                &mut overruns
            ),
            -1
        );

        // Valid arguments on host honestly report unsupported (-2).
        overruns = 123;
        assert_eq!(
            openmac_sdr_pingpong_capture_1p92m(buf.as_mut_ptr(), buf.len(), 10, &mut overruns),
            -2
        );
        assert_eq!(overruns, 0);
    }
}
