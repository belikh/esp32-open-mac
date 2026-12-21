//! Host integration tests for `openmac_sdr::{regs, lo, capture, probe}` and shared `IqSample`/`SdrRate`.

use openmac_sdr::capture::{
    burst_capture_raw, check_ring_age, find_first_written, resolve_span_seams, ring_find_end,
    ring_find_first, span_capture_raw, verify_burst_sentinels, BurstConfig, RingStatus,
    RingTracker, SpanPlan, RING_END_GUARD, RING_LATE_LIMIT, RING_START_GUARD, RING_THRESHOLD,
    RING_WORDS, SPAN_LEAD_WORDS, SPAN_MAX_WORDS, SPAN_UNIT_WORDS,
};
use openmac_sdr::lo::{
    apply_xtal_ppb_to_phy_freq_mem, compute_freq_mem_sdm_delta, compute_rfpll_sdm,
    decode_agc_max_gain, is_wifi_channel_mhz, lpf_bandwidth_to_dcap, lpf_dcap_to_approx_mhz,
    plan_lo, sdm_from_word24, sdm_to_word24, FastLockCache, LpfState, RfI2c, RxGainMode,
    RxGainTracker, DEFAULT_XTAL_HZ, GAIN_REFRESH_MS, LPF_CAL_POINTS,
};
use openmac_sdr::probe::{
    empirical_ksps, probe_coex_rx, probe_ctrl_sweep, probe_lanes_sweep, CoexProbeResult,
    CtrlProbeEntry, LaneProbeEntry, ProbeClass, ProbeReport, ProbeStats,
};
use openmac_sdr::regs::{
    apply_bank_owner, bank_base, bank_usage_bit, check_all_banks_safe, check_bank_safe,
    decode_bank_owner, DumpConfig, DumpCtrl, SramBounds, AGC_GAIN_MAX_SHIFT, BBTOP_BLOCK,
    BBTOP_HOST, BBTOP_LPF_REG_I, BBTOP_LPF_REG_Q, BURST_SENTINEL, DIRAM_DRAM_START,
    DIRAM_I_TO_D_OFFSET, DUMP_BANK0_BASE, DUMP_BANK1_BASE, DUMP_BANK2_BASE, DUMP_BANK_WORDS,
    DUMP_BURST_MAX_WORDS, DUMP_CONFIG_IQ, DUMP_CTRL_CIRCULAR_MODE, DUMP_CTRL_ENABLE_BIT,
    DUMP_RING_MASK, RFPLL_CAP_BLOCK, RFPLL_HOST, RFPLL_SDM_BLOCK, RFPLL_SDM_BYTE0_REG,
    RFPLL_SDM_BYTE1_REG, RFPLL_SDM_BYTE2_REG, RFPLL_SDM_LATCH_REG, RFPLL_SDM_LOCK_VAL,
    RFPLL_SDM_UNLOCK_VAL, RING_SENTINEL, SPAN_BANK_ORDER,
};
use openmac_sdr::{IqSample, SdrError, SdrRate};

#[derive(Default)]
struct MockI2c {
    regs: Vec<((u8, u8, u8), u8)>,
    writes: Vec<(u8, u8, u8, u8)>,
}

impl MockI2c {
    fn seed(&mut self, block: u8, host: u8, reg: u8, val: u8) {
        self.write_internal(block, host, reg, val);
    }

    fn write_internal(&mut self, block: u8, host: u8, reg: u8, val: u8) {
        if let Some((_, existing)) = self
            .regs
            .iter_mut()
            .find(|(key, _)| *key == (block, host, reg))
        {
            *existing = val;
        } else {
            self.regs.push(((block, host, reg), val));
        }
    }

    fn peek(&self, block: u8, host: u8, reg: u8) -> u8 {
        self.regs
            .iter()
            .find(|(key, _)| *key == (block, host, reg))
            .map(|(_, val)| *val)
            .unwrap_or(0)
    }
}

impl RfI2c for MockI2c {
    fn read_reg(&mut self, block: u8, host: u8, reg: u8) -> u8 {
        self.peek(block, host, reg)
    }

    fn write_reg(&mut self, block: u8, host: u8, reg: u8, val: u8) {
        self.write_internal(block, host, reg, val);
        self.writes.push((block, host, reg, val));
    }
}

#[test]
fn iq_sample_and_rate_roundtrip() {
    let cases = [
        IqSample {
            i: 0,
            q: 0,
            gain: 0,
        },
        IqSample {
            i: -512,
            q: 511,
            gain: 0x5a,
        },
        IqSample {
            i: 511,
            q: -512,
            gain: 0xff,
        },
        IqSample {
            i: -123,
            q: 234,
            gain: 42,
        },
    ];
    for s in cases {
        let raw = s.to_raw();
        assert_eq!(IqSample::from_raw(raw), s);
        assert_eq!(s.to_i8(), ((s.i >> 2) as i8, (s.q >> 2) as i8));
    }

    // Values outside signed 10-bit range clamp cleanly.
    let clamped = IqSample {
        i: -1000,
        q: 999,
        gain: 17,
    };
    assert_eq!(
        IqSample::from_raw(clamped.to_raw()),
        IqSample {
            i: -512,
            q: 511,
            gain: 17,
        }
    );

    assert_eq!(SdrRate::Msps80.hz(), 80_000_000);
    assert_eq!(SdrRate::Msps40.hz(), 40_000_000);
    assert_eq!(SdrRate::Msps16.hz(), 16_000_000);
    assert_eq!(SdrRate::from_code(0), Some(SdrRate::Msps80));
    assert_eq!(SdrRate::from_code(1), Some(SdrRate::Msps40));
    assert_eq!(SdrRate::from_code(6), Some(SdrRate::Msps16));
    assert_eq!(SdrRate::from_code(2), None);
}

#[test]
fn regs_bitfields_banks_and_sram_guards() {
    let burst = DumpCtrl::burst(SdrRate::Msps40, 1024).unwrap();
    let enc = burst.encode();
    assert_eq!(enc & DUMP_CTRL_ENABLE_BIT, DUMP_CTRL_ENABLE_BIT);
    assert_eq!(DumpCtrl::decode(enc), burst);
    assert!(!burst.is_circular());

    let circ = DumpCtrl::circular_iq(SdrRate::Msps16);
    assert!(circ.is_circular());
    assert_eq!(
        circ.encode() & DUMP_CTRL_CIRCULAR_MODE,
        DUMP_CTRL_CIRCULAR_MODE
    );
    assert_eq!(DumpCtrl::decode(circ.encode()), circ);

    assert_eq!(
        DumpCtrl::burst(SdrRate::Msps80, 0),
        Err(SdrError::InvalidArg)
    );
    assert_eq!(
        DumpCtrl::burst(SdrRate::Msps80, DUMP_BURST_MAX_WORDS + 1),
        Err(SdrError::InvalidArg)
    );
    assert_eq!(DumpCtrl::probe(8, 0, 0, 64), Err(SdrError::InvalidArg));
    assert_eq!(DumpCtrl::probe(0, 16, 0, 64), Err(SdrError::InvalidArg));
    assert_eq!(DumpCtrl::probe(0, 0, 8, 64), Err(SdrError::InvalidArg));

    let probe_ctrl = DumpCtrl::probe(5, 13, 6, 256).unwrap();
    assert_eq!(DumpCtrl::decode(probe_ctrl.encode()), probe_ctrl);

    assert_eq!(DumpConfig::IQ_DEFAULT.encode(), DUMP_CONFIG_IQ);
    let cfg = DumpConfig {
        lane0: 1,
        lane1: 17,
        lane2: 42,
        lane3: 63,
        aux: 0xa5,
    };
    assert_eq!(DumpConfig::decode(cfg.encode()), cfg);
    assert_eq!(
        DumpConfig::uniform(63, 0x3c).encode(),
        DumpConfig {
            lane0: 63,
            lane1: 63,
            lane2: 63,
            lane3: 63,
            aux: 0x3c,
        }
        .encode()
    );
    assert_eq!(
        DumpConfig::consecutive(62, 0),
        DumpConfig {
            lane0: 62,
            lane1: 63,
            lane2: 0,
            lane3: 1,
            aux: 0,
        }
    );

    assert_eq!(bank_base(0), Ok(DUMP_BANK0_BASE));
    assert_eq!(bank_base(1), Ok(DUMP_BANK1_BASE));
    assert_eq!(bank_base(2), Ok(DUMP_BANK2_BASE));
    assert_eq!(bank_base(3), Err(SdrError::InvalidArg));
    assert_eq!(bank_usage_bit(0), Ok(1));
    assert_eq!(bank_usage_bit(1), Ok(2));
    assert_eq!(bank_usage_bit(2), Ok(4));
    assert_eq!(bank_usage_bit(3), Err(SdrError::InvalidArg));

    let merged = apply_bank_owner(0xffff_fff0, bank_usage_bit(2).unwrap());
    assert_eq!(merged, 0xffff_fff4);
    assert_eq!(decode_bank_owner(merged), 4);

    let safe_bounds = SramBounds {
        data_end: 0x3fca_0000,
        bss_end: 0x3fcb_0000,
        iram_end: (0x3fca_8000) + DIRAM_I_TO_D_OFFSET,
    };
    assert_eq!(check_all_banks_safe(safe_bounds), Ok(()));

    let overlap_bank0 = SramBounds {
        data_end: 0x3fca_0000,
        bss_end: 0x3fcb_0001,
        iram_end: DIRAM_DRAM_START + DIRAM_I_TO_D_OFFSET,
    };
    assert_eq!(
        check_bank_safe(0, overlap_bank0),
        Err(SdrError::BankUnavailable)
    );
    assert_eq!(check_bank_safe(1, overlap_bank0), Ok(()));
    assert_eq!(
        check_all_banks_safe(overlap_bank0),
        Err(SdrError::BankUnavailable)
    );

    // `_iram_end` crossing into bank 1 via the D/IRAM alias must reject banks 0 and 1.
    let iram_overlap = SramBounds {
        data_end: 0x3fc9_0000,
        bss_end: 0x3fc9_8000,
        iram_end: 0x3fcc_1000 + DIRAM_I_TO_D_OFFSET,
    };
    assert_eq!(
        check_bank_safe(0, iram_overlap),
        Err(SdrError::BankUnavailable)
    );
    assert_eq!(
        check_bank_safe(1, iram_overlap),
        Err(SdrError::BankUnavailable)
    );
    assert_eq!(check_bank_safe(2, iram_overlap), Ok(()));
}

#[test]
fn plan_lo_divider_boundary_and_validation() {
    assert_eq!(plan_lo(99, 0, 0), Err(SdrError::InvalidArg));
    assert_eq!(plan_lo(6001, 0, 0), Err(SdrError::InvalidArg));
    assert_eq!(plan_lo(2412, 0, 100_001), Err(SdrError::InvalidArg));
    assert_eq!(plan_lo(2412, 0, -100_001), Err(SdrError::InvalidArg));

    let below = plan_lo(1841, 0, 0).unwrap();
    assert!(!below.use_div_5_6);
    assert_eq!(below.target_pll_hz, 1_841_000_000);

    let lo_edge = plan_lo(1842, 0, 0).unwrap();
    assert!(lo_edge.use_div_5_6);
    assert_eq!(lo_edge.target_pll_hz, 2_210_400_000);
    assert_eq!(lo_edge.pll_mhz, 2210);
    assert_eq!(lo_edge.pll_offset_khz, 400);
    assert_eq!(lo_edge.residual_hz, 0);

    let hi_div = plan_lo(2209, 0, 0).unwrap();
    assert!(hi_div.use_div_5_6);
    assert_eq!(hi_div.target_pll_hz, 2_650_800_000);
    assert_eq!(hi_div.pll_mhz, 2650);
    assert_eq!(hi_div.pll_offset_khz, 800);

    let hi_direct = plan_lo(2210, 0, 0).unwrap();
    assert!(!hi_direct.use_div_5_6);
    assert_eq!(hi_direct.target_pll_hz, 2_210_000_000);
    assert_eq!(hi_direct.pll_mhz, 2210);
    assert_eq!(hi_direct.pll_offset_khz, 0);

    let ch1 = plan_lo(2412, 0, 0).unwrap();
    assert!(!ch1.use_div_5_6);
    assert!(ch1.is_wifi_channel);
    assert!(is_wifi_channel_mhz(2484));
    assert!(!is_wifi_channel_mhz(2413));

    // Any non-zero offset or crystal correction forces direct off-channel tuning.
    assert!(!plan_lo(2412, 250, 0).unwrap().is_wifi_channel);
    assert!(!plan_lo(2412, 0, 1200).unwrap().is_wifi_channel);

    // Extreme accepted bounds (100..=6000 MHz).
    assert!(plan_lo(100, 0, 0).is_ok());
    assert!(plan_lo(6000, 0, 0).is_ok());

    // Large frequency offsets fold whole MHz into `pll_mhz` so `pll_offset_khz` never overflows `i16`.
    let big_pos = plan_lo(2412, 40_000, 0).unwrap();
    assert_eq!(big_pos.pll_mhz, 2452);
    assert_eq!(big_pos.pll_offset_khz, 0);
    assert!(i16::try_from(big_pos.pll_offset_khz).is_ok());

    let big_neg = plan_lo(2412, -40_000, 0).unwrap();
    assert_eq!(big_neg.pll_mhz, 2372);
    assert_eq!(big_neg.pll_offset_khz, 0);
    assert!(i16::try_from(big_neg.pll_offset_khz).is_ok());

    let big_div = plan_lo(2000, 40_000, 0).unwrap();
    assert!(big_div.use_div_5_6);
    assert_eq!(big_div.pll_mhz, 2448);
    assert_eq!(big_div.pll_offset_khz, 0);
    assert!(i16::try_from(big_div.pll_offset_khz).is_ok());
}

#[test]
fn compute_rfpll_sdm_sub_khz_accuracy_and_ppb() {
    // Exact integer anchor: 2400 MHz direct on 40 MHz xtal -> N = 48 (0x30_00_00).
    let exact = compute_rfpll_sdm(2_400_000_000, DEFAULT_XTAL_HZ, 0);
    assert_eq!(exact.bytes, [48, 0, 0]);
    assert_eq!(exact.word24, 0x30_0000);
    assert_eq!(exact.residual_hz, 0);
    assert!(!exact.divided);
    assert_eq!(sdm_to_word24(sdm_from_word24(0x3a_bc_de)), 0x3a_bc_de);

    // Direct band sweep: max rounding error must be strictly < 230 Hz (~228.9 Hz).
    for offset in (0u64..10_000).step_by(173) {
        let rf_hz = 2_412_000_000 + offset;
        let t = compute_rfpll_sdm(rf_hz, DEFAULT_XTAL_HZ, 0);
        assert!(!t.divided);
        assert!(
            t.residual_hz.abs() < 230,
            "direct residual {} Hz at {} Hz",
            t.residual_hz,
            rf_hz
        );
        assert_eq!(t.achieved_rf_hz as i128 - rf_hz as i128, t.residual_hz as i128);
    }

    // Divided 5/6 band sweep (1842..2210 MHz): max rounding error must be < 192 Hz (~190.7 Hz).
    for base in [1_842_000_000u64, 2_001_000_000, 2_140_000_000, 2_209_990_000] {
        for offset in (0u64..10_000).step_by(191) {
            let rf_hz = base + offset;
            let t = compute_rfpll_sdm(rf_hz, DEFAULT_XTAL_HZ, 0);
            assert!(t.divided);
            assert!(
                t.residual_hz.abs() < 192,
                "divided residual {} Hz at {} Hz",
                t.residual_hz,
                rf_hz
            );
        }
    }

    // Crystal ppb compensation shifts the target PLL inversely and keeps residual tight.
    let fast_xtal = compute_rfpll_sdm(2_442_000_000, DEFAULT_XTAL_HZ, 25_000);
    assert!(fast_xtal.target_pll_hz < 2_442_000_000);
    assert!(fast_xtal.residual_hz.abs() < 230);

    let slow_xtal_div = compute_rfpll_sdm(2_140_000_000, DEFAULT_XTAL_HZ, -15_000);
    assert!(slow_xtal_div.divided);
    assert!(slow_xtal_div.target_pll_hz > 2_140_000_000 * 6 / 5);
    assert!(slow_xtal_div.residual_hz.abs() < 192);

    // 26 MHz and 32 MHz crystal support sanity.
    let x26 = compute_rfpll_sdm(2_412_000_000, 26_000_000, 0);
    assert!(x26.residual_hz.abs() < 160);
    let x32 = compute_rfpll_sdm(2_412_000_000, 32_000_000, 0);
    assert!(x32.residual_hz.abs() < 190);

    // Hardware frequency-memory SDM delta: +10 ppm at 2440 MHz = -24.4 kHz ≈ -53 LSB.
    assert_eq!(
        compute_freq_mem_sdm_delta(2440, 10_000, DEFAULT_XTAL_HZ),
        -53
    );
    assert_eq!(
        compute_freq_mem_sdm_delta(2440, -10_000, DEFAULT_XTAL_HZ),
        53
    );
    assert_eq!(compute_freq_mem_sdm_delta(2440, 0, DEFAULT_XTAL_HZ), 0);
    assert_eq!(
        apply_xtal_ppb_to_phy_freq_mem(200_000),
        Err(SdrError::InvalidArg)
    );
    assert_eq!(
        apply_xtal_ppb_to_phy_freq_mem(5_000),
        Err(SdrError::UnsupportedTarget)
    );
}

#[test]
fn fast_lock_cache_and_latch_sequence() {
    let mut i2c = MockI2c::default();
    for r in 0..16u8 {
        i2c.seed(RFPLL_CAP_BLOCK, RFPLL_HOST, r, 0x20 + r);
    }
    for r in 0..8u8 {
        i2c.seed(RFPLL_SDM_BLOCK, RFPLL_HOST, r, 0x80 + r);
    }

    let mut cache = FastLockCache::new();
    assert!(!cache.is_enabled());
    assert_eq!(cache.active_settle_us(), 3000);
    cache.set_enabled(true);
    cache.set_settle_us(450);
    assert_eq!(cache.active_settle_us(), 450);
    cache.set_settle_us(9999);
    assert_eq!(cache.active_settle_us(), 3000);

    cache.save_from_i2c(2412, &mut i2c);
    i2c.writes.clear();
    assert!(cache.restore_to_i2c(2412, &mut i2c));
    assert_eq!(
        i2c.writes,
        vec![
            (RFPLL_CAP_BLOCK, RFPLL_HOST, 1, 0x21),
            (RFPLL_CAP_BLOCK, RFPLL_HOST, 2, 0x22),
            (
                RFPLL_SDM_BLOCK,
                RFPLL_HOST,
                RFPLL_SDM_LATCH_REG,
                RFPLL_SDM_UNLOCK_VAL
            ),
            (RFPLL_SDM_BLOCK, RFPLL_HOST, RFPLL_SDM_BYTE0_REG, 0x83),
            (RFPLL_SDM_BLOCK, RFPLL_HOST, RFPLL_SDM_BYTE1_REG, 0x84),
            (RFPLL_SDM_BLOCK, RFPLL_HOST, RFPLL_SDM_BYTE2_REG, 0x85),
            (
                RFPLL_SDM_BLOCK,
                RFPLL_HOST,
                RFPLL_SDM_LATCH_REG,
                RFPLL_SDM_LOCK_VAL
            ),
        ]
    );

    // Fill remaining 3 slots and confirm 5th frequency evicts oldest slot cleanly.
    for freq in [2437, 2462, 2140] {
        cache.save_profile(freq, [0; 16], [0; 8]);
    }
    cache.save_profile(2650, [7; 16], [9; 8]);
    assert!(cache.get(2412).is_none());
    assert!(cache.get(2437).is_some());
    assert!(cache.get(2650).is_some());

    cache.invalidate(2437);
    assert!(cache.get(2437).is_none());
    assert!(!cache.restore_to_i2c(2437, &mut i2c));
}

#[test]
fn lpf_curve_and_gain_refresh_tracker() {
    assert_eq!(lpf_bandwidth_to_dcap(0), Ok(0));
    assert_eq!(lpf_bandwidth_to_dcap(12), Err(SdrError::InvalidArg));
    assert_eq!(lpf_bandwidth_to_dcap(70), Err(SdrError::InvalidArg));

    for &(code, mhz) in &LPF_CAL_POINTS {
        assert_eq!(lpf_bandwidth_to_dcap(mhz as u32), Ok(code));
        assert_eq!(lpf_dcap_to_approx_mhz(code), mhz);
    }
    // Check monotonic dcap increase as target bandwidth narrows.
    let mut prev = 0u8;
    for bw in (13..=69).rev() {
        let code = lpf_bandwidth_to_dcap(bw).unwrap();
        assert!(code >= prev);
        prev = code;
    }

    // LpfState masks bits 5:0 only and restores saved originals.
    let mut i2c = MockI2c::default();
    i2c.seed(BBTOP_BLOCK, BBTOP_HOST, BBTOP_LPF_REG_I, 0b1100_1010);
    i2c.seed(BBTOP_BLOCK, BBTOP_HOST, BBTOP_LPF_REG_Q, 0b1000_0101);
    let mut lpf = LpfState::new();
    let dcap = lpf.set_bandwidth_mhz(21).unwrap();
    assert_eq!(dcap, 32);
    lpf.apply_to_i2c(&mut i2c);
    assert_eq!(i2c.peek(BBTOP_BLOCK, BBTOP_HOST, BBTOP_LPF_REG_I), 0b1110_0000);
    assert_eq!(i2c.peek(BBTOP_BLOCK, BBTOP_HOST, BBTOP_LPF_REG_Q), 0b1010_0000);
    lpf.restore_to_i2c(&mut i2c);
    assert_eq!(i2c.peek(BBTOP_BLOCK, BBTOP_HOST, BBTOP_LPF_REG_I), 0b1100_1010);
    assert_eq!(i2c.peek(BBTOP_BLOCK, BBTOP_HOST, BBTOP_LPF_REG_Q), 0b1000_0101);

    // AGC max gain decode & 20 ms refresh policy.
    assert_eq!(decode_agc_max_gain(78u32 << AGC_GAIN_MAX_SHIFT), 78);
    assert_eq!(decode_agc_max_gain(90u32 << AGC_GAIN_MAX_SHIFT), 0);

    let mut gain = RxGainTracker::new(75);
    assert_eq!(gain.hw_args(), (false, 40));
    assert!(!gain.needs_refresh(100));
    assert_eq!(gain.set_mode(RxGainMode::Manual(76)), Err(SdrError::InvalidArg));
    gain.set_mode(RxGainMode::Manual(55)).unwrap();
    assert!(gain.needs_refresh(100));
    gain.mark_applied(100);
    assert!(!gain.needs_refresh(100 + GAIN_REFRESH_MS));
    assert!(gain.needs_refresh(100 + GAIN_REFRESH_MS + 1));
}

#[test]
fn burst_span_and_seam_binary_search() {
    let mut dummy = [0u32; 64];
    let cfg = BurstConfig::new(64, SdrRate::Msps80).unwrap();
    assert_eq!(burst_capture_raw(&cfg, &mut dummy), Err(SdrError::UnsupportedTarget));
    assert_eq!(
        verify_burst_sentinels(&[1, BURST_SENTINEL, 2, BURST_SENTINEL], BURST_SENTINEL),
        2
    );

    assert_eq!(SpanPlan::new(0, SdrRate::Msps80), Err(SdrError::InvalidArg));
    assert_eq!(
        SpanPlan::new(SPAN_MAX_WORDS + 1, SdrRate::Msps80),
        Err(SdrError::InvalidArg)
    );
    let plan = SpanPlan::new(40_000, SdrRate::Msps16).unwrap();
    assert_eq!(plan.units, 3);
    assert_eq!(plan.last_unit_words, 40_000 - 2 * SPAN_UNIT_WORDS);
    assert_eq!(plan.bank_order, SPAN_BANK_ORDER);
    assert_eq!(span_capture_raw(&plan, &mut vec![0u32; 40_000]), Err(SdrError::UnsupportedTarget));

    // Build a wrapped 3-bank synthetic span starting at ring index 15_500.
    let w0 = 15_500u32;
    let start0 = 15_490u32; // 10 samples written before w0 was read.
    let late1 = 45usize;
    let late2 = 120usize;
    let start1 = plan
        .predicted_start(w0, 1)
        .wrapping_add(late1 as u32)
        & DUMP_RING_MASK;
    let start2 = plan
        .predicted_start(w0, 2)
        .wrapping_add(late2 as u32)
        & DUMP_RING_MASK;

    let mut banks = [
        [RING_SENTINEL; DUMP_BANK_WORDS],
        [RING_SENTINEL; DUMP_BANK_WORDS],
        [RING_SENTINEL; DUMP_BANK_WORDS],
    ];
    let mut seq = 1u32;
    let len0 = (start1.wrapping_sub(start0) & DUMP_RING_MASK) as usize;
    let len1 = (start2.wrapping_sub(start1) & DUMP_RING_MASK) as usize;
    let len2 = plan.last_unit_words;

    for i in 0..len0 {
        banks[2][(start0 as usize + i) & DUMP_RING_MASK as usize] = seq;
        seq += 1;
    }
    for i in 0..len1 {
        banks[1][(start1 as usize + i) & DUMP_RING_MASK as usize] = seq;
        seq += 1;
    }
    for i in 0..len2 {
        banks[0][(start2 as usize + i) & DUMP_RING_MASK as usize] = seq;
        seq += 1;
    }

    // Verify `find_first_written` binary search across wrap boundary.
    assert_eq!(
        find_first_written(
            &banks[1],
            (plan.predicted_start(w0, 1).wrapping_sub(SPAN_LEAD_WORDS as u32) & DUMP_RING_MASK)
                as usize,
            SPAN_LEAD_WORDS + 768,
            RING_SENTINEL
        ),
        Some(SPAN_LEAD_WORDS + late1)
    );

    let res = resolve_span_seams([&banks[0], &banks[1], &banks[2]], &plan, w0).unwrap();
    assert_eq!(res.total_words, len0 + len1 + len2);
    assert_eq!(res.max_late_words, late2);
    let mut out = vec![0u32; res.total_words];
    res.copy_into([&banks[0], &banks[1], &banks[2]], &mut out)
        .unwrap();
    for (idx, &word) in out.iter().enumerate() {
        assert_eq!(word, idx as u32 + 1);
    }

    // Injecting a 1-word gap at handoff 1 must fail seam integrity check.
    banks[2][(start1.wrapping_sub(1) & DUMP_RING_MASK) as usize] = RING_SENTINEL;
    assert_eq!(
        resolve_span_seams([&banks[0], &banks[1], &banks[2]], &plan, w0),
        Err(SdrError::IntegrityFailed)
    );
}

#[test]
fn ring_tracker_wrap_and_failure_modes() {
    let mut tracker = RingTracker::new(0).unwrap();
    assert_eq!(RingTracker::new(3), Err(SdrError::InvalidArg));

    let (sw_start, sw_len, ew_start, ew_len) = RingTracker::sentinel_windows(16_000);
    assert_eq!(sw_start, 16_000);
    assert_eq!(sw_len, RING_START_GUARD);
    assert_eq!(ew_start, (16_000 + RING_THRESHOLD) as u32 & DUMP_RING_MASK);
    assert_eq!(ew_len, RING_END_GUARD);

    // Unit 0 wraps around index 16_384.
    let origin0 = 15_000u32;
    let end0 = (origin0 + RING_THRESHOLD as u32 + 50) & DUMP_RING_MASK;
    let wi0 = (origin0 + RING_THRESHOLD as u32 + 12) & DUMP_RING_MASK;
    assert_eq!(RingTracker::should_switch(origin0, wi0), Some(12));
    assert_eq!(
        RingTracker::should_switch(origin0, (origin0 + 100) & DUMP_RING_MASK),
        None
    );

    let mut bank0 = [RING_SENTINEL; RING_WORDS];
    let len0 = (end0.wrapping_sub(origin0) & DUMP_RING_MASK) as usize;
    for i in 0..len0 {
        bank0[(origin0 as usize + i) & DUMP_RING_MASK as usize] = 0x1000 + i as u32;
    }
    let u0 = tracker.record_switch(&bank0, origin0, wi0).unwrap();
    assert_eq!(u0.bank, 0);
    assert_eq!(u0.first, origin0);
    assert_eq!(u0.end, end0);
    assert_eq!(u0.count, len0);
    assert_eq!(tracker.active_bank(), 1);
    assert_eq!(tracker.prev_end(), Some(end0));

    // Unit 1 starts strictly at `end0` inside sentinel window originating at `origin1`.
    let origin1 = (end0.wrapping_sub(128)) & DUMP_RING_MASK;
    let end1 = (end0 + RING_THRESHOLD as u32 + 80) & DUMP_RING_MASK;
    let wi1 = (end0 + RING_THRESHOLD as u32 + 20) & DUMP_RING_MASK;
    let mut bank1 = [RING_SENTINEL; RING_WORDS];
    let len1 = (end1.wrapping_sub(end0) & DUMP_RING_MASK) as usize;
    for i in 0..len1 {
        bank1[(end0 as usize + i) & DUMP_RING_MASK as usize] = 0x2000 + i as u32;
    }
    assert_eq!(
        ring_find_first(&bank1, origin1, RING_START_GUARD),
        Some(end0)
    );
    assert_eq!(
        ring_find_end(
            &bank1,
            (origin1 + RING_THRESHOLD as u32) & DUMP_RING_MASK,
            wi1,
            RING_END_GUARD
        ),
        Some(end1)
    );
    let u1 = tracker.record_switch(&bank1, origin1, wi1).unwrap();
    assert_eq!(u1.seq, 1);
    assert_eq!(u1.bank, 1);
    assert_eq!(u1.first, end0);
    assert_eq!(u1.end, end1);
    assert_eq!(tracker.active_bank(), 2);
    assert_eq!(tracker.total_pairs(), (len0 + len1) as u64);

    // Late switch rejected.
    let late_wi = (origin1 + RING_THRESHOLD as u32 + RING_LATE_LIMIT as u32 + 10) & DUMP_RING_MASK;
    assert_eq!(
        tracker.record_switch(&bank1, origin1, late_wi),
        Err(RingStatus::Late)
    );
    assert_eq!(tracker.last_status(), RingStatus::Late);

    // Start mismatch rejected.
    let mut bad_bank = bank1;
    bad_bank[end0 as usize] = RING_SENTINEL;
    assert_eq!(
        tracker.record_switch(&bad_bank, origin1, wi1),
        Err(RingStatus::StartMismatch)
    );

    // Age wraparound check.
    assert_eq!(check_ring_age(100, u32::MAX - 50, 200), RingStatus::Ok);
    assert_eq!(
        check_ring_age(300, u32::MAX - 50, 200),
        RingStatus::AgeExceeded
    );

    tracker.record_frame();
    tracker.record_drop();
    tracker.record_abandon();
    assert_eq!(tracker.frames(), 1);
    assert_eq!(tracker.drops(), 1);
    assert_eq!(tracker.abandoned(), 1);
}

#[test]
fn probe_stats_classification_and_report() {
    assert_eq!(ProbeStats::analyze(&[], BURST_SENTINEL).class, ProbeClass::Dead);
    assert_eq!(
        ProbeStats::analyze(&[0; 64], BURST_SENTINEL).class,
        ProbeClass::Dead
    );
    assert_eq!(
        ProbeStats::analyze(&[BURST_SENTINEL; 64], BURST_SENTINEL).class,
        ProbeClass::Dead
    );
    assert_eq!(
        ProbeStats::analyze(&[0xdead_beef; 64], BURST_SENTINEL).class,
        ProbeClass::Constant
    );

    // Monotonic ramp.
    let ramp: Vec<u32> = (0..128u32).collect();
    let ramp_stats = ProbeStats::analyze(&ramp, BURST_SENTINEL);
    assert_eq!(ramp_stats.class, ProbeClass::RampOrClock);

    // Two-state clock square wave.
    let clock: Vec<u32> = (0..128u32).map(|i| if i & 1 == 0 { 0 } else { 0x10 }).collect();
    assert_eq!(
        ProbeStats::analyze(&clock, BURST_SENTINEL).class,
        ProbeClass::RampOrClock
    );

    // Sparse status bitfield (few distinct states, narrow toggle mask).
    let bf: Vec<u32> = (0..128u32).map(|i| [0x01, 0x01, 0x01, 0x05, 0x04, 0x05, 0x00, 0x01][(i % 8) as usize]).collect();
    assert_eq!(
        ProbeStats::analyze(&bf, BURST_SENTINEL).class,
        ProbeClass::Bitfield
    );

    // Pseudo-random multi-bit IQ-like waveform via deterministic LCG.
    let mut state = 0x1234_5678u32;
    let iq: Vec<u32> = (0..256)
        .map(|_| {
            state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            let i = ((state >> 22) as i16) - 512;
            let q = (((state >> 12) & 0x3ff) as i16) - 512;
            IqSample { i, q, gain: 48 }.to_raw()
        })
        .collect();
    let iq_stats = ProbeStats::analyze(&iq, BURST_SENTINEL);
    assert_eq!(iq_stats.class, ProbeClass::AnalogNoiseOrIq);
    assert!(iq_stats.distinct_capped >= 200);
    assert!(iq_stats.byte_entropy_mbits >= 3_500);

    // Empirical sample-rate calculation: 256 samples in 768 cycles at 240 MHz = 80,000 kS/s.
    assert_eq!(empirical_ksps(256, 768, 240_000_000), 80_000);
    assert_eq!(empirical_ksps(256, 0, 240_000_000), 0);

    let lane = LaneProbeEntry {
        lane_code: 0,
        aux_bits: 0,
        dump_config_raw: DUMP_CONFIG_IQ,
        timed_out: false,
        stats: iq_stats,
    };
    let ctrl = CtrlProbeEntry {
        clk_div: 0,
        source: 0,
        mode: 0,
        dump_ctrl_raw: 0x8000_0100,
        elapsed_cycles: 768,
        sample_count: 256,
        empirical_ksps: 80_000,
        timed_out: false,
        stats: ramp_stats,
    };
    let coex = CoexProbeResult {
        captured_ok: true,
        wifi_rx_preserved: true,
        ble_rx_preserved: false,
        elapsed_cycles: 768,
        stats: iq_stats,
    };
    let report = ProbeReport::from_entries(&[lane], &[ctrl], Some(coex));
    assert_eq!(report.total_entries, 2);
    assert_eq!(report.analog_iq_count, 1);
    assert_eq!(report.ramp_or_clock_count, 1);
    assert_eq!(report.fastest_ksps, 80_000);
    assert_eq!(report.timeout_count, 0);

    // Host stubs report UnsupportedTarget cleanly without panicking.
    let mut scratch = [0u32; 32];
    let mut lanes_out = [lane];
    let mut ctrls_out = [ctrl];
    assert_eq!(
        probe_lanes_sweep(32, false, 2, &mut scratch, &mut lanes_out),
        Err(SdrError::UnsupportedTarget)
    );
    assert_eq!(
        probe_ctrl_sweep(32, 240_000_000, 2, 0..=1, 0..=0, 0..=0, &mut scratch, &mut ctrls_out),
        Err(SdrError::UnsupportedTarget)
    );
    assert_eq!(
        probe_coex_rx(32, SdrRate::Msps80, 2, &mut scratch, None),
        Err(SdrError::UnsupportedTarget)
    );
}
