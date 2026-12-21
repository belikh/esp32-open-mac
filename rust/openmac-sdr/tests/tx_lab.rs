use openmac_sdr::regs::{bank_is_reserved, DUMP_BANK0_BASE, DUMP_BANK1_BASE, DUMP_BANK2_BASE};
use openmac_sdr::tx_lab::{
    advance_phase_for_seam, apply_edge_ramp, apply_zero_tail, clamp_power_step, dac_ctrl_word,
    dac_is_done, generate_cw_tone, generate_cw_tone_cont, generate_two_tone,
    generate_two_tone_cont, is_ism_24_mhz, is_valid_tx_rfpll_mhz, pack_baseband_to_dac10,
    plan_multi_bank_frame_from, plan_three_bank_frame, plan_three_bank_frame_from,
    reserved_tx_bank_count, resolve_power_step, resolve_power_step_for_chip, seam_cycles_for_cpu,
    tx_abort_requested, tx_clear_abort, tx_request_abort, validate_tx_permit, BankSelect, TxPermit,
    TxRate, TxStats, DAC_TRIG_80MSPS, DAC_TRIG_DONE, DAC_TRIG_ENABLE, DAC_TRIG_GO, DAC_TRIG_REG,
    MAC_DUMP_USAGE_MASK, SENSITIVE_INTERNAL_SRAM_USAGE_3_REG, TX_ARM_GUARD_US, TX_BANK0_ADDR,
    TX_BANK1_ADDR, TX_BANK2_ADDR, TX_DEFAULT_POWER_STEP, TX_DEFAULT_SEAM_CYCLES, TX_MAX_AMPLITUDE,
    TX_MAX_POWER_STEP, TX_POWER_LADDER, TX_POWER_LADDER_V1, TX_PRE_SPIN_US, TX_RFPLL_MAX_MHZ,
    TX_RFPLL_MIN_MHZ, TX_SAMPLES_MAX, TX_ZERO_TAIL_SAMPLES,
};
use openmac_sdr::{IqSample, SdrError, SdrRate};

#[test]
fn permit_rejects_default_and_ism_without_explicit_enable() {
    let denied = TxPermit::default();
    assert_eq!(denied, TxPermit::denied());
    for freq in [2400, 2412, 2437, 2483] {
        assert!(is_ism_24_mhz(freq));
        assert_eq!(validate_tx_permit(freq, &denied), Err(SdrError::TxForbidden));
    }

    // Even lab confirmation flags must not bypass explicit_tx_enabled.
    let no_master = TxPermit {
        explicit_tx_enabled: false,
        shielded_lab_confirmed: true,
        band_authorised: true,
        operator_ack: true,
        allow_above_min_power: true,
    };
    assert_eq!(validate_tx_permit(2412, &no_master), Err(SdrError::TxForbidden));
    assert_eq!(validate_tx_permit(1840, &no_master), Err(SdrError::TxForbidden));

    let ism_only = TxPermit {
        explicit_tx_enabled: true,
        ..TxPermit::denied()
    };
    assert_eq!(validate_tx_permit(2400, &ism_only), Ok(()));
    assert_eq!(validate_tx_permit(2483, &ism_only), Ok(()));
    assert_eq!(validate_tx_permit(2399, &ism_only), Err(SdrError::TxForbidden));
    assert_eq!(validate_tx_permit(2484, &ism_only), Err(SdrError::TxForbidden));
}

#[test]
fn permit_rejects_licensed_bands_without_full_lab_confirmation() {
    // Representative licensed downlink frequencies in bands 1, 3, and 7 (inside RFPLL range).
    let licensed = [2140, 1845, 2655];
    let base = TxPermit {
        explicit_tx_enabled: true,
        ..TxPermit::denied()
    };

    for &freq in &licensed {
        assert!(!is_ism_24_mhz(freq));
        assert_eq!(validate_tx_permit(freq, &base), Err(SdrError::TxForbidden));

        let missing_ack = TxPermit {
            shielded_lab_confirmed: true,
            band_authorised: true,
            operator_ack: false,
            ..base
        };
        assert_eq!(validate_tx_permit(freq, &missing_ack), Err(SdrError::TxForbidden));

        let missing_auth = TxPermit {
            shielded_lab_confirmed: true,
            band_authorised: false,
            operator_ack: true,
            ..base
        };
        assert_eq!(validate_tx_permit(freq, &missing_auth), Err(SdrError::TxForbidden));

        let missing_shield = TxPermit {
            shielded_lab_confirmed: false,
            band_authorised: true,
            operator_ack: true,
            ..base
        };
        assert_eq!(validate_tx_permit(freq, &missing_shield), Err(SdrError::TxForbidden));

        let full_lab = TxPermit {
            shielded_lab_confirmed: true,
            band_authorised: true,
            operator_ack: true,
            ..base
        };
        assert_eq!(validate_tx_permit(freq, &full_lab), Ok(()));
    }
}

#[test]
fn power_clamping_defaults_to_weakest_step() {
    let locked = TxPermit {
        explicit_tx_enabled: true,
        allow_above_min_power: false,
        ..TxPermit::denied()
    };
    assert_eq!(TX_DEFAULT_POWER_STEP, 0);
    for step in [0, 1, 9, 17, 99] {
        assert_eq!(clamp_power_step(step, &locked), 0);
        assert_eq!(resolve_power_step(step, &locked), TX_POWER_LADDER[0]);
    }

    let unlocked = TxPermit {
        allow_above_min_power: true,
        ..locked
    };
    assert_eq!(clamp_power_step(0, &unlocked), 0);
    assert_eq!(clamp_power_step(7, &unlocked), 7);
    assert_eq!(clamp_power_step(TX_MAX_POWER_STEP, &unlocked), TX_MAX_POWER_STEP);
    assert_eq!(clamp_power_step(99, &unlocked), TX_MAX_POWER_STEP);
    assert_eq!(
        resolve_power_step(99, &unlocked),
        TX_POWER_LADDER[TX_MAX_POWER_STEP]
    );
}

#[test]
fn power_ladder_is_strictly_monotonic_weakest_to_strongest() {
    assert_eq!(TX_POWER_LADDER.len(), 18);
    assert_eq!(TX_POWER_LADDER[0].gain_mem_index, 0);
    assert_eq!(TX_POWER_LADDER[0].bb_code, 0);
    assert_eq!(TX_POWER_LADDER[17].gain_mem_index, 127);

    for pair in TX_POWER_LADDER.windows(2) {
        assert!(
            pair[0].power_qdb < pair[1].power_qdb,
            "expected {:?} < {:?}",
            pair[0],
            pair[1]
        );
    }
}

#[test]
fn dac_ctrl_word_packs_expected_bits_and_bounds() {
    assert_eq!(DAC_TRIG_REG, 0x6003_3d64);
    assert_eq!(SENSITIVE_INTERNAL_SRAM_USAGE_3_REG, 0x600c_101c);
    assert_eq!(TxRate::from_sdr_rate(SdrRate::Msps40), Some(TxRate::Msps40));
    assert_eq!(TxRate::from_sdr_rate(SdrRate::Msps80), Some(TxRate::Msps80));
    assert_eq!(TxRate::from_sdr_rate(SdrRate::Msps16), None);
    assert_eq!(TxRate::Msps40.to_sdr_rate(), SdrRate::Msps40);
    assert_eq!(TxRate::Msps80.to_sdr_rate(), SdrRate::Msps80);

    let arm_40 = dac_ctrl_word(1234, TxRate::Msps40, false).unwrap();
    assert_eq!(arm_40, DAC_TRIG_ENABLE | 1234);
    assert_eq!(arm_40 & DAC_TRIG_80MSPS, 0);
    assert_eq!(arm_40 & DAC_TRIG_GO, 0);
    assert!(!dac_is_done(arm_40));

    let go_80 = dac_ctrl_word(TX_SAMPLES_MAX, TxRate::Msps80, true).unwrap();
    assert_eq!(
        go_80,
        DAC_TRIG_ENABLE | DAC_TRIG_GO | DAC_TRIG_80MSPS | (TX_SAMPLES_MAX as u32)
    );
    assert!(dac_is_done(DAC_TRIG_DONE));
    assert!(!dac_is_done(DAC_TRIG_ENABLE | DAC_TRIG_GO));

    assert_eq!(dac_ctrl_word(0, TxRate::Msps40, false), Err(SdrError::InvalidArg));
    assert_eq!(
        dac_ctrl_word(TX_SAMPLES_MAX + 1, TxRate::Msps80, true),
        Err(SdrError::InvalidArg)
    );
}

#[test]
fn bank_select_maps_addresses_and_preserves_upper_bits() {
    assert_eq!(BankSelect::from_index(0), Some(BankSelect::Bank0));
    assert_eq!(BankSelect::from_index(1), Some(BankSelect::Bank1));
    assert_eq!(BankSelect::from_index(2), Some(BankSelect::Bank2));
    assert_eq!(BankSelect::from_index(3), None);

    assert_eq!(BankSelect::Bank0.base_addr(), TX_BANK0_ADDR);
    assert_eq!(BankSelect::Bank1.base_addr(), TX_BANK1_ADDR);
    assert_eq!(BankSelect::Bank2.base_addr(), TX_BANK2_ADDR);

    assert_eq!(BankSelect::Bank0.usage_bit(), 1 << 2);
    assert_eq!(BankSelect::Bank1.usage_bit(), 1 << 1);
    assert_eq!(BankSelect::Bank2.usage_bit(), 1 << 0);

    let saved = 0xabcd_123a_u32;
    for bank in BankSelect::ALL {
        let updated = bank.apply_to_reg(saved);
        assert_eq!(updated & !MAC_DUMP_USAGE_MASK, saved & !MAC_DUMP_USAGE_MASK);
        assert_eq!(updated & MAC_DUMP_USAGE_MASK, bank.usage_bit());
    }
}

#[test]
fn plan_three_bank_frame_checks_timing_bounds_and_wraparound() {
    let cpu_mhz = 240u32;
    let guard = TX_ARM_GUARD_US * cpu_mhz;
    let pre = TX_PRE_SPIN_US * cpu_mhz;

    let sched = plan_three_bank_frame(
        [1000, 2000, 3000],
        TxRate::Msps40,
        cpu_mhz,
        10_000,
        TX_DEFAULT_SEAM_CYCLES,
    )
    .unwrap();
    assert_eq!(sched.cycles_per_sample, 6);
    assert_eq!(sched.guard_cycles, guard);
    assert_eq!(sched.pre_spin_cycles, pre);

    assert_eq!(sched.banks[0].arm_cycle, 10_000);
    assert_eq!(sched.banks[0].pre_spin_cycle, 10_000 - pre);
    assert_eq!(sched.banks[0].fire_cycle, 10_000 + guard);
    assert_eq!(sched.banks[0].end_cycle, 10_000 + guard + 6_000);

    assert_eq!(
        sched.banks[1].fire_cycle,
        sched.banks[0].end_cycle + TX_DEFAULT_SEAM_CYCLES
    );
    assert_eq!(
        sched.banks[1].arm_cycle,
        sched.banks[1].fire_cycle - guard
    );
    assert_eq!(
        sched.banks[2].fire_cycle,
        sched.banks[1].end_cycle + TX_DEFAULT_SEAM_CYCLES
    );
    assert_eq!(sched.total_end_cycle, sched.banks[2].end_cycle);
    assert_eq!(
        sched.banks[2].trigger_word,
        dac_ctrl_word(3000, TxRate::Msps40, true).unwrap()
    );

    // Wraparound across u32::MAX using explicit reference cycle.
    let now = u32::MAX - 1_000;
    let target = 500;
    let wrapped = plan_three_bank_frame_from(
        [2_000, 2_000, 2_000],
        TxRate::Msps80,
        cpu_mhz,
        now,
        target,
        TX_DEFAULT_SEAM_CYCLES,
    )
    .unwrap();
    assert_eq!(wrapped.cycles_per_sample, 3);
    assert_eq!(wrapped.banks[0].arm_cycle, target);
    assert_eq!(wrapped.banks[0].pre_spin_cycle, target.wrapping_sub(pre));
    assert_eq!(wrapped.banks[0].fire_cycle, target.wrapping_add(guard));

    // Past or insufficient-lead targets are rejected (both direct and wrapped).
    assert_eq!(
        plan_three_bank_frame([1, 1, 1], TxRate::Msps40, cpu_mhz, pre, TX_DEFAULT_SEAM_CYCLES),
        Err(SdrError::InvalidArg)
    );
    assert_eq!(
        plan_three_bank_frame_from(
            [1, 1, 1],
            TxRate::Msps40,
            cpu_mhz,
            now,
            now.wrapping_add(pre - 1),
            TX_DEFAULT_SEAM_CYCLES
        ),
        Err(SdrError::InvalidArg)
    );
    assert_eq!(
        plan_three_bank_frame_from(
            [1, 1, 1],
            TxRate::Msps40,
            cpu_mhz,
            now,
            now.wrapping_sub(100),
            TX_DEFAULT_SEAM_CYCLES
        ),
        Err(SdrError::InvalidArg)
    );

    // Invalid counts and clock ratios are rejected.
    assert_eq!(
        plan_three_bank_frame([0, 10, 10], TxRate::Msps40, cpu_mhz, 10_000, 84),
        Err(SdrError::InvalidArg)
    );
    assert_eq!(
        plan_three_bank_frame([10, TX_SAMPLES_MAX + 1, 10], TxRate::Msps40, cpu_mhz, 10_000, 84),
        Err(SdrError::InvalidArg)
    );
    assert_eq!(
        plan_three_bank_frame([10, 10, 10], TxRate::Msps80, 120, 10_000, 84),
        Err(SdrError::InvalidArg)
    );
    assert_eq!(
        plan_three_bank_frame([10, 10, 10], TxRate::Msps40, 0, 10_000, 84),
        Err(SdrError::InvalidArg)
    );
}

#[test]
fn cw_tone_is_orthogonal_and_bounded() {
    let mut buf = [IqSample::default(); 256];
    let amp = 400i16;
    // 256 samples at 40 MS/s, 8 cycles -> 1.25 MHz exact periodic tone.
    generate_cw_tone(&mut buf, 1_250_000, TxRate::Msps40, amp, 5).unwrap();

    let mut dot = 0i64;
    let mut energy_i = 0i64;
    let mut energy_q = 0i64;
    for s in buf {
        assert!(s.i >= -amp && s.i <= amp);
        assert!(s.q >= -amp && s.q <= amp);
        assert_eq!(s.gain, 5);
        let mag_sq = (s.i as i64) * (s.i as i64) + (s.q as i64) * (s.q as i64);
        let target_sq = (amp as i64) * (amp as i64);
        assert!(
            (mag_sq - target_sq).abs() <= 2_500,
            "unexpected CW envelope: mag_sq={mag_sq}, target_sq={target_sq}"
        );
        dot += (s.i as i64) * (s.q as i64);
        energy_i += (s.i as i64) * (s.i as i64);
        energy_q += (s.q as i64) * (s.q as i64);
    }

    assert!(dot.abs() < energy_i / 1_000, "I/Q not orthogonal: dot={dot}");
    assert!((energy_i - energy_q).abs() < energy_i / 1_000);

    // Negative frequency conjugate: same I, negated Q.
    let mut neg = [IqSample::default(); 256];
    generate_cw_tone(&mut neg, -1_250_000, TxRate::Msps40, amp, 5).unwrap();
    for (p, n) in buf.iter().zip(neg.iter()) {
        assert_eq!(p.i, n.i);
        assert_eq!(p.q, -n.q);
    }

    // Invalid parameters rejected.
    assert_eq!(
        generate_cw_tone(&mut buf, 1_000_000, TxRate::Msps40, TX_MAX_AMPLITUDE + 1, 0),
        Err(SdrError::InvalidArg)
    );
    assert_eq!(
        generate_cw_tone(&mut buf, 1_000_000, TxRate::Msps40, -1, 0),
        Err(SdrError::InvalidArg)
    );
    assert_eq!(
        generate_cw_tone(&mut buf, 20_000_001, TxRate::Msps40, 100, 0),
        Err(SdrError::InvalidArg)
    );
}

#[test]
fn two_tone_stays_within_dac_bounds_and_checks_nyquist() {
    let mut buf = [IqSample::default(); 256];
    generate_two_tone(
        &mut buf,
        1_250_000,
        -2_500_000,
        TxRate::Msps40,
        TX_MAX_AMPLITUDE,
        3,
    )
    .unwrap();

    // At sample 0 both cosines sum constructively to TX_MAX_AMPLITUDE and sines cancel to 0.
    assert_eq!(buf[0].i, TX_MAX_AMPLITUDE);
    assert_eq!(buf[0].q, 0);
    assert_eq!(buf[0].gain, 3);

    for s in buf {
        assert!(s.i >= -TX_MAX_AMPLITUDE && s.i <= TX_MAX_AMPLITUDE);
        assert!(s.q >= -TX_MAX_AMPLITUDE && s.q <= TX_MAX_AMPLITUDE);
    }

    assert_eq!(
        generate_two_tone(&mut buf, 0, 40_000_001, TxRate::Msps80, 200, 0),
        Err(SdrError::InvalidArg)
    );
}

#[test]
fn permit_enforces_rfpll_hardware_bounds_even_with_full_lab_flags() {
    let full_lab = TxPermit {
        explicit_tx_enabled: true,
        shielded_lab_confirmed: true,
        band_authorised: true,
        operator_ack: true,
        allow_above_min_power: true,
    };
    assert!(is_valid_tx_rfpll_mhz(TX_RFPLL_MIN_MHZ));
    assert!(is_valid_tx_rfpll_mhz(TX_RFPLL_MAX_MHZ));
    assert!(!is_valid_tx_rfpll_mhz(0));
    assert!(!is_valid_tx_rfpll_mhz(TX_RFPLL_MIN_MHZ - 1));
    assert!(!is_valid_tx_rfpll_mhz(TX_RFPLL_MAX_MHZ + 1));

    assert_eq!(validate_tx_permit(0, &full_lab), Err(SdrError::InvalidArg));
    assert_eq!(
        validate_tx_permit(TX_RFPLL_MIN_MHZ - 1, &full_lab),
        Err(SdrError::PllOutOfWindow)
    );
    assert_eq!(
        validate_tx_permit(TX_RFPLL_MAX_MHZ + 1, &full_lab),
        Err(SdrError::PllOutOfWindow)
    );
    assert_eq!(validate_tx_permit(TX_RFPLL_MIN_MHZ, &full_lab), Ok(()));
    assert_eq!(validate_tx_permit(TX_RFPLL_MAX_MHZ, &full_lab), Ok(()));
}

#[test]
fn tx_rate_code_roundtrip_and_seam_scaling() {
    assert_eq!(TxRate::from_code(0), Some(TxRate::Msps80));
    assert_eq!(TxRate::from_code(1), Some(TxRate::Msps40));
    assert_eq!(TxRate::from_code(2), None);
    assert_eq!(TxRate::from_code(6), None);
    assert_eq!(TxRate::Msps80.code(), 0);
    assert_eq!(TxRate::Msps40.code(), 1);

    assert_eq!(seam_cycles_for_cpu(240), TX_DEFAULT_SEAM_CYCLES);
    assert_eq!(seam_cycles_for_cpu(160), 56);
    assert_eq!(seam_cycles_for_cpu(80), 28);
}

#[test]
fn multi_bank_planner_supports_1_2_3_banks_and_rejects_short_chain_banks() {
    let cpu_mhz = 240u32;
    let seam = seam_cycles_for_cpu(cpu_mhz);
    let now = 1_000u32;
    let target = 20_000u32;

    // Single-bank schedule accepts short final bank (no chaining needed).
    let s1 = plan_multi_bank_frame_from(&[16], TxRate::Msps80, cpu_mhz, now, target, seam).unwrap();
    assert_eq!(s1.bank_count, 1);
    assert_eq!(s1.active_banks().len(), 1);
    assert_eq!(s1.banks[0].bank, BankSelect::Bank0);
    assert_eq!(s1.total_samples(), 16);

    // Two-bank schedule (matches `reserve-two-banks` builds: Bank0 + Bank1).
    let s2 = plan_multi_bank_frame_from(&[2000, 512], TxRate::Msps80, cpu_mhz, now, target, seam)
        .unwrap();
    assert_eq!(s2.bank_count, 2);
    assert_eq!(s2.banks[0].bank, BankSelect::Bank0);
    assert_eq!(s2.banks[1].bank, BankSelect::Bank1);
    assert_eq!(s2.banks[1].fire_cycle, s2.banks[0].end_cycle.wrapping_add(seam));
    assert_eq!(s2.total_samples(), 2512);

    // Three-bank schedule matches `plan_three_bank_frame_from`.
    let s3 = plan_multi_bank_frame_from(
        &[1000, 1000, 64],
        TxRate::Msps40,
        cpu_mhz,
        now,
        target,
        seam,
    )
    .unwrap();
    assert_eq!(s3.bank_count, 3);
    assert_eq!(s3.total_samples(), 2064);

    // Non-final bank shorter than `guard_cycles + pre_spin_cycles` (5280 cycles at 240 MHz)
    // must be rejected to prevent impossible overlapping arm/fire deadlines.
    // At 80 MS/s (`3 cyc/sample`), 1000 samples = 3000 cycles < 5280 cycles.
    assert_eq!(
        plan_multi_bank_frame_from(&[1000, 2000], TxRate::Msps80, cpu_mhz, now, target, seam),
        Err(SdrError::InvalidArg)
    );
    assert_eq!(
        plan_three_bank_frame_from(
            [1000, 1000, 1000],
            TxRate::Msps80,
            cpu_mhz,
            now,
            target,
            seam
        ),
        Err(SdrError::InvalidArg)
    );

    // 0 or >3 banks rejected.
    assert_eq!(
        plan_multi_bank_frame_from(&[], TxRate::Msps40, cpu_mhz, now, target, seam),
        Err(SdrError::InvalidArg)
    );
    assert_eq!(
        plan_multi_bank_frame_from(
            &[1000, 1000, 1000, 1000],
            TxRate::Msps40,
            cpu_mhz,
            now,
            target,
            seam
        ),
        Err(SdrError::InvalidArg)
    );
}

#[test]
fn phase_continuity_and_seam_compensation() {
    let rate = TxRate::Msps40;
    let tone_hz = 1_250_000i32;
    let cpu_mhz = 240u32;
    let seam_cycles = seam_cycles_for_cpu(cpu_mhz); // 84 cycles = exactly 14 samples at 40 MS/s

    // Reference continuous buffer of 128 + 14 + 128 samples.
    let mut ref_buf = [IqSample::default(); 270];
    generate_cw_tone(&mut ref_buf, tone_hz, rate, 400, 0).unwrap();

    // Two banks generated with phase continuity + seam phase compensation.
    let mut b0 = [IqSample::default(); 128];
    let mut b1 = [IqSample::default(); 128];
    let mut phase = 0u32;
    generate_cw_tone_cont(&mut b0, tone_hz, rate, 400, 0, &mut phase, false).unwrap();
    phase = advance_phase_for_seam(phase, tone_hz, rate, cpu_mhz, seam_cycles);
    generate_cw_tone_cont(&mut b1, tone_hz, rate, 400, 0, &mut phase, false).unwrap();

    for i in 0..128 {
        assert_eq!(b0[i], ref_buf[i]);
        assert!(
            (b1[i].i - ref_buf[142 + i].i).abs() <= 1 && (b1[i].q - ref_buf[142 + i].q).abs() <= 1,
            "seam discontinuity at {i}: got {:?}, expected {:?}",
            b1[i],
            ref_buf[142 + i]
        );
    }

    // Two-tone phase continuity with invert_q = true.
    let mut t0 = [IqSample::default(); 64];
    let mut t1 = [IqSample::default(); 64];
    let mut p1 = 0u32;
    let mut p2 = 0u32;
    generate_two_tone_cont(&mut t0, 1_000_000, -2_000_000, rate, 400, 0, &mut p1, &mut p2, true)
        .unwrap();
    generate_two_tone_cont(&mut t1, 1_000_000, -2_000_000, rate, 400, 0, &mut p1, &mut p2, true)
        .unwrap();

    let mut t_ref = [IqSample::default(); 128];
    generate_two_tone(&mut t_ref, 1_000_000, -2_000_000, rate, 400, 0).unwrap();
    for i in 0..64 {
        assert_eq!(t0[i].i, t_ref[i].i);
        assert_eq!(t0[i].q, -t_ref[i].q);
        assert_eq!(t1[i].i, t_ref[64 + i].i);
        assert_eq!(t1[i].q, -t_ref[64 + i].q);
    }
}

#[test]
fn edge_ramp_and_zero_tail() {
    let mut buf = [IqSample { i: 400, q: -400, gain: 0 }; 64];
    apply_edge_ramp(&mut buf, 16);

    // Leading edge ramps monotonically upward, trailing edge downward, centre untouched.
    assert!(buf[0].i.abs() < 20);
    assert!(buf[63].i.abs() < 20);
    for k in 0..15 {
        assert!(buf[k].i <= buf[k + 1].i);
        assert!(buf[63 - k].i <= buf[62 - k].i);
    }
    assert_eq!(buf[32].i, 400);
    assert_eq!(buf[32].q, -400);

    // Zero tail enforces at least TX_ZERO_TAIL_SAMPLES (4) zeros even if caller asks for 1.
    apply_zero_tail(&mut buf, 1);
    for s in &buf[64 - TX_ZERO_TAIL_SAMPLES..] {
        assert_eq!(s.i, 0);
        assert_eq!(s.q, 0);
    }
}

#[test]
fn pack_baseband_to_dac10_resamples_clips_ramps_and_tails() {
    // 16 samples at 4 MS/s -> 160 active samples at 40 MS/s + 4 zero-tail = 164 samples.
    let mut input = [[0i16; 2]; 16];
    for (k, slot) in input.iter_mut().enumerate() {
        let sign = if k % 2 == 0 { 1 } else { -1 };
        *slot = [sign * 20_000, -sign * 10_000];
    }

    let mut out = [IqSample { i: 99, q: 99, gain: 7 }; 200];
    let n = pack_baseband_to_dac10(&input, 4_000_000, &mut out, TxRate::Msps40, 400, true).unwrap();
    assert_eq!(n, 160 + TX_ZERO_TAIL_SAMPLES);

    // Every sample stays strictly within [-400, 400] (<= TX_MAX_AMPLITUDE).
    for s in &out[..n] {
        assert!(s.i >= -400 && s.i <= 400);
        assert!(s.q >= -400 && s.q <= 400);
    }
    // Leading edge ramped down near zero.
    assert!(out[0].i.abs() < 80);
    // Final 4 samples strictly zero.
    for s in &out[160..n] {
        assert_eq!(s.i, 0);
        assert_eq!(s.q, 0);
    }

    // Invalid inputs rejected cleanly.
    assert_eq!(
        pack_baseband_to_dac10(&[], 4_000_000, &mut out, TxRate::Msps40, 400, false),
        Err(SdrError::InvalidArg)
    );
    assert_eq!(
        pack_baseband_to_dac10(&input, 0, &mut out, TxRate::Msps40, 400, false),
        Err(SdrError::InvalidArg)
    );
    assert_eq!(
        pack_baseband_to_dac10(&input, 50_000_000, &mut out, TxRate::Msps40, 400, false),
        Err(SdrError::InvalidArg)
    );
    assert_eq!(
        pack_baseband_to_dac10(
            &input,
            4_000_000,
            &mut out,
            TxRate::Msps40,
            TX_MAX_AMPLITUDE + 1,
            false
        ),
        Err(SdrError::InvalidArg)
    );
    // Undersized output buffer rejected.
    let mut small = [IqSample::default(); 32];
    assert_eq!(
        pack_baseband_to_dac10(&input, 4_000_000, &mut small, TxRate::Msps40, 400, false),
        Err(SdrError::InvalidArg)
    );
}

#[test]
fn power_ladder_v1_monotonic_and_chip_selection() {
    assert_eq!(TX_POWER_LADDER_V1.len(), 18);
    assert_eq!(TX_POWER_LADDER_V1[0].gain_mem_index, 0x02);
    assert_eq!(TX_POWER_LADDER_V1[17].gain_mem_index, 0x7f);
    assert_eq!(TX_POWER_LADDER_V1[17].bb_code, 0x020);
    for pair in TX_POWER_LADDER_V1.windows(2) {
        assert!(pair[0].power_qdb < pair[1].power_qdb);
    }

    let unlocked = TxPermit {
        explicit_tx_enabled: true,
        allow_above_min_power: true,
        ..TxPermit::denied()
    };
    let locked = TxPermit {
        explicit_tx_enabled: true,
        allow_above_min_power: false,
        ..TxPermit::denied()
    };
    assert_eq!(resolve_power_step_for_chip(17, 0, &unlocked), TX_POWER_LADDER[17]);
    assert_eq!(resolve_power_step_for_chip(17, 1, &unlocked), TX_POWER_LADDER_V1[17]);
    assert_eq!(resolve_power_step_for_chip(17, 1, &locked), TX_POWER_LADDER_V1[0]);
}

#[test]
fn bank_reservation_matches_build_features() {
    // Bank0 (0x3fcd_0000 = DUMP_BANK2_BASE) is always reserved.
    assert!(bank_is_reserved(DUMP_BANK2_BASE));
    assert!(BankSelect::Bank0.is_reserved());
    assert!(!bank_is_reserved(0x3fca_0000));
    assert!(!bank_is_reserved(0x3fce_0000));
    assert!(!bank_is_reserved(u32::MAX));

    #[cfg(feature = "reserve-all-banks")]
    {
        assert!(bank_is_reserved(DUMP_BANK0_BASE));
        assert!(bank_is_reserved(DUMP_BANK1_BASE));
        assert_eq!(reserved_tx_bank_count(), 3);
    }
    #[cfg(all(feature = "reserve-two-banks", not(feature = "reserve-all-banks")))]
    {
        assert!(!bank_is_reserved(DUMP_BANK0_BASE));
        assert!(bank_is_reserved(DUMP_BANK1_BASE));
        assert_eq!(reserved_tx_bank_count(), 2);
    }
    #[cfg(not(any(feature = "reserve-two-banks", feature = "reserve-all-banks")))]
    {
        assert!(!bank_is_reserved(DUMP_BANK0_BASE));
        assert!(!bank_is_reserved(DUMP_BANK1_BASE));
        assert_eq!(reserved_tx_bank_count(), 1);
    }
}

#[test]
fn tx_stats_and_abort_flag_work() {
    let stats = TxStats::new();
    stats.record_attempt();
    stats.record_success(4096);
    stats.record_timeout();
    stats.record_abort();
    stats.record_permit_denial();
    stats.record_bank_denial();
    stats.record_pll_unlock_denial();
    // Test 32-bit carry into 64-bit total_samples.
    stats.add_samples(u32::MAX);

    let snap = stats.snapshot();
    assert_eq!(snap.bursts_attempted, 1);
    assert_eq!(snap.bursts_succeeded, 1);
    assert_eq!(snap.timeouts, 1);
    assert_eq!(snap.aborts, 1);
    assert_eq!(snap.permit_denials, 1);
    assert_eq!(snap.bank_denials, 1);
    assert_eq!(snap.pll_unlock_denials, 1);
    assert_eq!(snap.total_samples, 4096u64 + u32::MAX as u64);

    stats.reset();
    assert_eq!(stats.snapshot().total_samples, 0);
    assert_eq!(stats.snapshot().bursts_attempted, 0);

    tx_clear_abort();
    assert!(!tx_abort_requested());
    tx_request_abort();
    assert!(tx_abort_requested());
    tx_clear_abort();
    assert!(!tx_abort_requested());
}
