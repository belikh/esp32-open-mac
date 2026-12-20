use openmac_sdr::tx_lab::{
    clamp_power_step, dac_ctrl_word, dac_is_done, generate_cw_tone, generate_two_tone,
    is_ism_24_mhz, plan_three_bank_frame, plan_three_bank_frame_from, resolve_power_step,
    validate_tx_permit, BankSelect, TxPermit, TxRate, DAC_TRIG_80MSPS, DAC_TRIG_DONE,
    DAC_TRIG_ENABLE, DAC_TRIG_GO, DAC_TRIG_REG, MAC_DUMP_USAGE_MASK,
    SENSITIVE_INTERNAL_SRAM_USAGE_3_REG, TX_ARM_GUARD_US, TX_BANK0_ADDR, TX_BANK1_ADDR,
    TX_BANK2_ADDR, TX_DEFAULT_POWER_STEP, TX_DEFAULT_SEAM_CYCLES, TX_MAX_AMPLITUDE,
    TX_MAX_POWER_STEP, TX_POWER_LADDER, TX_PRE_SPIN_US, TX_SAMPLES_MAX,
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
    // Representative licensed downlink frequencies in bands 1, 3, and 7.
    let licensed = [2140, 1840, 2655];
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
        [1_000, 1_000, 1_000],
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
