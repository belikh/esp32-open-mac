//! Safe, capture-only ESP32-S3 silicon discovery engine for dump-engine muxes,
//! clock dividers, modes, and concurrent Wi-Fi/BLE RX coexistence probing.
//!
//! Strictly receive-only: never modifies transmit registers or emits RF energy.
//! Pure `core` compatible (`#![no_std]`, zero heap allocation).

use core::ops::RangeInclusive;

use crate::regs::{DumpCtrl, DUMP_BURST_MAX_WORDS};
use crate::{SdrError, SdrRate};

#[cfg(all(target_arch = "xtensa", openmac_target_esp32s3))]
use crate::regs::{
    apply_bank_owner, bank_base, bank_usage_bit, check_bank_safe_live, read_ccount, DumpConfig,
    BURST_SENTINEL, DUMP_CONFIG_IQ, DUMP_CONFIG_REG, DUMP_CTRL_DONE_BIT, DUMP_CTRL_REG,
    DUMP_CTRL_TRIGGER_BIT, DUMP_TIMEOUT_US, SRAM_USAGE_3_REG,
};
#[cfg(all(target_arch = "xtensa", openmac_target_esp32s3))]
use openmac_idf_sys::mmio::{read32, write32};

/// Default sample count captured per probe point (bounded for fast, safe sweeps).
pub const DEFAULT_PROBE_SAMPLES: usize = 256;

/// Empirically mapped `DUMP_CONFIG_REG` (`0x6003_3d90`) lane mux IDs on ESP32-S3 rev v0.2.
///
/// Sweeping `0..=63` with `DumpConfig::uniform(lane, 0)` revealed 15 non-dead lanes;
/// lanes `0..=3` carry the standard baseband I/Q + gain word, lane `4` exposes a live
/// 6-bit dynamic counter/state bus (`mask=0x3f`), and lane `23` exposes a sparse 1-bit
/// hardware strobe (`mask=0x20`).
pub const LANE_IQ_I_LOW: u8 = 0;
pub const LANE_IQ_Q_LOW: u8 = 1;
pub const LANE_IQ_MSBS_LOW: u8 = 2;
pub const LANE_GAIN_BYTE: u8 = 3;
pub const LANE_BB_STATE6: u8 = 4;
pub const LANE_HW_STROBE_BIT5: u8 = 23;

/// Pack `DUMP_CONFIG_REG` to co-capture 10-bit baseband I/Q (lanes `0,1,2`) alongside
/// the live 6-bit internal state bus (lane `4`) or 1-bit hardware strobe (lane `23`)
/// in bits `31:24` of every 32-bit dump word.
#[inline]
pub const fn dump_cfg_iq_with_lane3(lane3: u8, aux: u8) -> u32 {
    ((LANE_IQ_I_LOW as u32) & 0x3f)
        | (((LANE_IQ_Q_LOW as u32) & 0x3f) << 6)
        | (((LANE_IQ_MSBS_LOW as u32) & 0x3f) << 12)
        | (((lane3 as u32) & 0x3f) << 18)
        | ((aux as u32) << 24)
}

/// Coarse behavioural classification assigned to each probed register configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProbeClass {
    /// All zeros, empty capture, or entirely untouched sentinel words.
    Dead,
    /// Single non-zero constant value across the whole capture.
    Constant,
    /// Monotonic counter/ramp or high-frequency two-state clock square wave.
    RampOrClock,
    /// Sparse state/status word with low distinct count, narrow bit toggle mask, or low entropy.
    Bitfield,
    /// Rich multi-bit waveform characteristic of analogue noise, CW tone, or live baseband I/Q.
    AnalogNoiseOrIq,
}

/// Statistics computed over one raw probe capture window (zero heap allocation).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProbeStats {
    pub sample_count: u32,
    pub nonzero_count: u32,
    pub sentinel_count: u32,
    /// Distinct word count capped at 255.
    pub distinct_capped: u16,
    pub transition_count: u32,
    /// Bitwise OR of `word ^ first_word` across all non-sentinel samples.
    pub toggle_mask: u32,
    /// Number of bits that toggled at least once during the capture.
    pub active_bits: u8,
    /// Mean absolute delta between consecutive samples (low 16-bit folded view).
    pub mean_delta_abs: u32,
    /// Count of consecutive steps matching the most recent non-zero wrapping stride.
    pub monotonic_steps: u32,
    /// Approximate Shannon entropy (milli-bits/sample, `0..=8000`) of folded 8-bit bytes.
    pub byte_entropy_mbits: u32,
    pub class: ProbeClass,
}

impl ProbeStats {
    /// Analyse raw capture words against `sentinel` and classify the signal behaviour.
    pub fn analyze(words: &[u32], sentinel: u32) -> Self {
        let sample_count = words.len() as u32;
        if words.is_empty() {
            return Self {
                sample_count: 0,
                nonzero_count: 0,
                sentinel_count: 0,
                distinct_capped: 0,
                transition_count: 0,
                toggle_mask: 0,
                active_bits: 0,
                mean_delta_abs: 0,
                monotonic_steps: 0,
                byte_entropy_mbits: 0,
                class: ProbeClass::Dead,
            };
        }

        let mut nonzero_count = 0u32;
        let mut sentinel_count = 0u32;
        let mut transition_count = 0u32;
        let mut toggle_mask = 0u32;
        let mut first_valid: Option<u32> = None;
        let mut prev_valid: Option<u32> = None;
        let mut prev_step: Option<u32> = None;
        let mut monotonic_steps = 0u32;
        let mut delta_sum = 0u64;
        let mut delta_n = 0u32;

        // Compact stack hash set (open addressing) capping distinct words at 255.
        let mut set_vals = [0u32; 256];
        let mut set_used = [false; 256];
        let mut distinct = 0u16;

        // 256-bin histogram of XOR-folded bytes so changes in any byte lane contribute entropy.
        let mut hist = [0u32; 256];
        let mut valid_n = 0u32;

        for &w in words {
            if w == sentinel {
                sentinel_count += 1;
                continue;
            }
            valid_n += 1;
            if w != 0 {
                nonzero_count += 1;
            }

            let folded = (w ^ (w >> 8) ^ (w >> 16) ^ (w >> 24)) as u8;
            hist[folded as usize] += 1;

            if let Some(first) = first_valid {
                toggle_mask |= w ^ first;
            } else {
                first_valid = Some(w);
            }

            if let Some(prev) = prev_valid {
                if w != prev {
                    transition_count += 1;
                    let step = w.wrapping_sub(prev);
                    if prev_step == Some(step) {
                        monotonic_steps += 1;
                    }
                    prev_step = Some(step);
                }
                let d = (w as i32).wrapping_sub(prev as i32).unsigned_abs();
                delta_sum += d as u64;
                delta_n += 1;
            }
            prev_valid = Some(w);

            if distinct < 255 {
                let mut slot = ((w.wrapping_mul(0x9e37_79b1)) >> 24) as usize;
                loop {
                    if !set_used[slot] {
                        set_used[slot] = true;
                        set_vals[slot] = w;
                        distinct += 1;
                        break;
                    }
                    if set_vals[slot] == w {
                        break;
                    }
                    slot = (slot + 1) & 0xff;
                }
            }
        }

        let active_bits = toggle_mask.count_ones() as u8;
        let mean_delta_abs = if delta_n > 0 {
            (delta_sum / delta_n as u64) as u32
        } else {
            0
        };
        let byte_entropy_mbits = approx_entropy_mbits(&hist, valid_n);

        let class = classify(
            valid_n,
            nonzero_count,
            distinct,
            transition_count,
            monotonic_steps,
            active_bits,
            byte_entropy_mbits,
        );

        Self {
            sample_count,
            nonzero_count,
            sentinel_count,
            distinct_capped: distinct,
            transition_count,
            toggle_mask,
            active_bits,
            mean_delta_abs,
            monotonic_steps,
            byte_entropy_mbits,
            class,
        }
    }
}

/// Pure-integer base-2 logarithm scaled by 1000 (`log2(x) * 1000`) for `x >= 1`.
fn log2_milli(x: u32) -> u32 {
    if x <= 1 {
        return 0;
    }
    let exp = 31 - x.leading_zeros();
    // Normalise mantissa into [1.0, 2.0) in Q16.
    let norm_q16 = if exp <= 16 {
        x << (16 - exp)
    } else {
        x >> (exp - 16)
    };
    // Piecewise-refined log2(1 + f) ≈ f + 0.343 * f * (1 - f), accurate within ~12 milli-bits.
    let f = norm_q16 - 65_536;
    let one_minus_f = 65_536u64 - f as u64;
    let correction = ((f as u64 * one_minus_f) >> 16) * 343 / 1000;
    let frac_milli = (((f as u64 + correction) * 1000) >> 16) as u32;
    exp * 1000 + frac_milli
}

/// Compute approximate Shannon entropy in milli-bits/sample (`0..=8000`).
fn approx_entropy_mbits(hist: &[u32; 256], total: u32) -> u32 {
    if total <= 1 {
        return 0;
    }
    let log_total = log2_milli(total) as u64;
    let mut sum = 0u64;
    for &c in hist {
        if c > 0 {
            let term = log_total.saturating_sub(log2_milli(c) as u64);
            sum += (c as u64) * term;
        }
    }
    (sum / total as u64) as u32
}

fn classify(
    valid_n: u32,
    nonzero_count: u32,
    distinct: u16,
    transitions: u32,
    monotonic_steps: u32,
    active_bits: u8,
    entropy_mbits: u32,
) -> ProbeClass {
    if valid_n == 0 || nonzero_count == 0 {
        return ProbeClass::Dead;
    }
    if distinct <= 1 {
        return ProbeClass::Constant;
    }
    // Constant-stride ramp/counter or high-rate 2-state clock toggle.
    if (transitions >= 4 && monotonic_steps * 4 >= transitions * 3)
        || (distinct == 2 && transitions * 2 >= valid_n)
    {
        return ProbeClass::RampOrClock;
    }
    if distinct >= 16 && active_bits >= 8 && entropy_mbits >= 3_500 {
        return ProbeClass::AnalogNoiseOrIq;
    }
    ProbeClass::Bitfield
}

/// Calculate empirical sample rate in kS/s from sample count, elapsed CPU cycles, and CPU clock Hz.
#[inline]
pub const fn empirical_ksps(sample_count: u32, elapsed_cycles: u32, cpu_hz: u32) -> u32 {
    if elapsed_cycles == 0 || cpu_hz == 0 {
        return 0;
    }
    let num = (sample_count as u64) * (cpu_hz as u64);
    let den = (elapsed_cycles as u64) * 1_000;
    (num / den) as u32
}

/// Result of probing one `DUMP_CONFIG_REG` (`0x6003_3d90`) lane mux / aux configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LaneProbeEntry {
    pub lane_code: u8,
    pub aux_bits: u8,
    pub dump_config_raw: u32,
    pub timed_out: bool,
    pub stats: ProbeStats,
}

/// Result of probing one `DUMP_CTRL_REG` (`0x6003_3d5c`) `(clk_div, source, mode)` tuple.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CtrlProbeEntry {
    pub clk_div: u8,
    pub source: u8,
    pub mode: u8,
    pub dump_ctrl_raw: u32,
    pub elapsed_cycles: u32,
    pub sample_count: u32,
    pub empirical_ksps: u32,
    pub timed_out: bool,
    pub stats: ProbeStats,
}

/// Result of checking whether `DUMP_CTRL` captures cleanly alongside live Wi-Fi/BLE RX.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CoexProbeResult {
    pub captured_ok: bool,
    pub wifi_rx_preserved: bool,
    pub ble_rx_preserved: bool,
    pub elapsed_cycles: u32,
    pub stats: ProbeStats,
}

/// Aggregated summary of a silicon discovery sweep.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ProbeReport {
    pub total_entries: u32,
    pub dead_count: u32,
    pub constant_count: u32,
    pub ramp_or_clock_count: u32,
    pub bitfield_count: u32,
    pub analog_iq_count: u32,
    pub timeout_count: u32,
    pub fastest_ksps: u32,
    pub coex: Option<CoexProbeResult>,
}

impl ProbeReport {
    /// Summarise slices of lane and control probe entries plus optional coexistence probe outcome.
    pub fn from_entries(
        lanes: &[LaneProbeEntry],
        ctrls: &[CtrlProbeEntry],
        coex: Option<CoexProbeResult>,
    ) -> Self {
        let mut report = Self {
            coex,
            ..Self::default()
        };
        for entry in lanes {
            report.tally(entry.stats.class, entry.timed_out, 0);
        }
        for entry in ctrls {
            report.tally(entry.stats.class, entry.timed_out, entry.empirical_ksps);
        }
        report
    }

    fn tally(&mut self, class: ProbeClass, timed_out: bool, ksps: u32) {
        self.total_entries += 1;
        if timed_out {
            self.timeout_count += 1;
        }
        if ksps > self.fastest_ksps {
            self.fastest_ksps = ksps;
        }
        match class {
            ProbeClass::Dead => self.dead_count += 1,
            ProbeClass::Constant => self.constant_count += 1,
            ProbeClass::RampOrClock => self.ramp_or_clock_count += 1,
            ProbeClass::Bitfield => self.bitfield_count += 1,
            ProbeClass::AnalogNoiseOrIq => self.analog_iq_count += 1,
        }
    }
}

#[cfg(all(target_arch = "xtensa", openmac_target_esp32s3))]
fn run_single_probe(
    dump_cfg: u32,
    dump_ctrl: u32,
    sample_count: usize,
    bank: usize,
    scratch: &mut [u32],
) -> Result<(u32, bool), SdrError> {
    if sample_count == 0 || sample_count > DUMP_BURST_MAX_WORDS || scratch.len() < sample_count {
        return Err(SdrError::InvalidArg);
    }
    check_bank_safe_live(bank)?;
    let base = bank_base(bank)?;
    let owner_bit = bank_usage_bit(bank)?;
    let bank_ptr = base as *mut u32;

    unsafe {
        for i in 0..sample_count {
            bank_ptr.add(i).write_volatile(BURST_SENTINEL);
        }
    }

    let saved_owner = unsafe { read32(SRAM_USAGE_3_REG) };
    let saved_cfg = unsafe { read32(DUMP_CONFIG_REG) };
    let start_us = openmac_idf_sys::rtos::time_us();
    let start_cycles = read_ccount();

    let done = unsafe {
        write32(DUMP_CTRL_REG, 0);
        write32(DUMP_CONFIG_REG, dump_cfg);
        write32(SRAM_USAGE_3_REG, apply_bank_owner(saved_owner, owner_bit));
        write32(DUMP_CTRL_REG, dump_ctrl);
        write32(DUMP_CTRL_REG, dump_ctrl | DUMP_CTRL_TRIGGER_BIT);
        write32(DUMP_CTRL_REG, dump_ctrl);

        let mut finished = false;
        while openmac_idf_sys::rtos::time_us().saturating_sub(start_us) < DUMP_TIMEOUT_US as i64 {
            if (read32(DUMP_CTRL_REG) & DUMP_CTRL_DONE_BIT) != 0 {
                finished = true;
                break;
            }
        }
        write32(DUMP_CTRL_REG, 0);
        write32(DUMP_CONFIG_REG, saved_cfg);
        write32(SRAM_USAGE_3_REG, saved_owner);
        finished
    };

    let elapsed_cycles = read_ccount().wrapping_sub(start_cycles);
    unsafe {
        for (i, dst) in scratch.iter_mut().take(sample_count).enumerate() {
            *dst = bank_ptr.add(i).read_volatile();
        }
    }
    Ok((elapsed_cycles, !done))
}

/// Sweep `DUMP_CONFIG_REG` (`0x6003_3d90`) lane mux codes `0..=63` and optionally aux bits `0..=255`.
///
/// Strictly capture-only (zero TX). Returns the number of entries written into `out`.
#[cfg(all(target_arch = "xtensa", openmac_target_esp32s3))]
pub fn probe_lanes_sweep(
    sample_count: usize,
    aux_sweep: bool,
    bank: usize,
    scratch: &mut [u32],
    out: &mut [LaneProbeEntry],
) -> Result<usize, SdrError> {
    if sample_count == 0 || sample_count > DUMP_BURST_MAX_WORDS || scratch.len() < sample_count {
        return Err(SdrError::InvalidArg);
    }
    let ctrl_word = DumpCtrl::burst(SdrRate::Msps80, sample_count)?.encode();
    let mut count = 0usize;

    for lane in 0u8..=63 {
        if count >= out.len() {
            break;
        }
        let cfg = DumpConfig::uniform(lane, 0).encode();
        let (cycles, timed_out) = run_single_probe(cfg, ctrl_word, sample_count, bank, scratch)?;
        let _ = cycles;
        out[count] = LaneProbeEntry {
            lane_code: lane,
            aux_bits: 0,
            dump_config_raw: cfg,
            timed_out,
            stats: ProbeStats::analyze(&scratch[..sample_count], BURST_SENTINEL),
        };
        count += 1;
    }

    if aux_sweep {
        for aux in 0u8..=255 {
            if count >= out.len() {
                break;
            }
            let cfg = DumpConfig {
                lane0: 0,
                lane1: 1,
                lane2: 2,
                lane3: 3,
                aux,
            }
            .encode();
            let (_cycles, timed_out) =
                run_single_probe(cfg, ctrl_word, sample_count, bank, scratch)?;
            out[count] = LaneProbeEntry {
                lane_code: 0,
                aux_bits: aux,
                dump_config_raw: cfg,
                timed_out,
                stats: ProbeStats::analyze(&scratch[..sample_count], BURST_SENTINEL),
            };
            count += 1;
        }
    }

    Ok(count)
}

/// Host / non-ESP32-S3 stub for [`probe_lanes_sweep`].
#[cfg(not(all(target_arch = "xtensa", openmac_target_esp32s3)))]
pub fn probe_lanes_sweep(
    sample_count: usize,
    _aux_sweep: bool,
    _bank: usize,
    scratch: &mut [u32],
    _out: &mut [LaneProbeEntry],
) -> Result<usize, SdrError> {
    if sample_count == 0 || sample_count > DUMP_BURST_MAX_WORDS || scratch.len() < sample_count {
        return Err(SdrError::InvalidArg);
    }
    Err(SdrError::UnsupportedTarget)
}

/// Sweep `DUMP_CTRL_REG` (`0x6003_3d5c`) `(clk_div 0..=7, source 0..=15, mode 0..=7)` tuples,
/// measuring elapsed `ccount` cycles to derive empirical sample rates in kS/s.
#[cfg(all(target_arch = "xtensa", openmac_target_esp32s3))]
pub fn probe_ctrl_sweep(
    sample_count: usize,
    cpu_hz: u32,
    bank: usize,
    clk_range: RangeInclusive<u8>,
    source_range: RangeInclusive<u8>,
    mode_range: RangeInclusive<u8>,
    scratch: &mut [u32],
    out: &mut [CtrlProbeEntry],
) -> Result<usize, SdrError> {
    if sample_count == 0
        || sample_count > DUMP_BURST_MAX_WORDS
        || scratch.len() < sample_count
        || *clk_range.end() > 7
        || *source_range.end() > 15
        || *mode_range.end() > 7
    {
        return Err(SdrError::InvalidArg);
    }

    let mut count = 0usize;
    for mode in mode_range {
        for source in source_range.clone() {
            for clk_div in clk_range.clone() {
                if count >= out.len() {
                    return Ok(count);
                }
                let ctrl_raw = DumpCtrl::probe(clk_div, source, mode, sample_count)?.encode();
                let (elapsed_cycles, timed_out) =
                    run_single_probe(DUMP_CONFIG_IQ, ctrl_raw, sample_count, bank, scratch)?;
                let stats = ProbeStats::analyze(&scratch[..sample_count], BURST_SENTINEL);
                let ksps = if timed_out {
                    0
                } else {
                    empirical_ksps(sample_count as u32, elapsed_cycles, cpu_hz)
                };
                out[count] = CtrlProbeEntry {
                    clk_div,
                    source,
                    mode,
                    dump_ctrl_raw: ctrl_raw,
                    elapsed_cycles,
                    sample_count: sample_count as u32,
                    empirical_ksps: ksps,
                    timed_out,
                    stats,
                };
                count += 1;
            }
        }
    }
    Ok(count)
}

/// Host / non-ESP32-S3 stub for [`probe_ctrl_sweep`].
#[cfg(not(all(target_arch = "xtensa", openmac_target_esp32s3)))]
pub fn probe_ctrl_sweep(
    sample_count: usize,
    _cpu_hz: u32,
    _bank: usize,
    clk_range: RangeInclusive<u8>,
    source_range: RangeInclusive<u8>,
    mode_range: RangeInclusive<u8>,
    scratch: &mut [u32],
    _out: &mut [CtrlProbeEntry],
) -> Result<usize, SdrError> {
    if sample_count == 0
        || sample_count > DUMP_BURST_MAX_WORDS
        || scratch.len() < sample_count
        || *clk_range.end() > 7
        || *source_range.end() > 15
        || *mode_range.end() > 7
    {
        return Err(SdrError::InvalidArg);
    }
    Err(SdrError::UnsupportedTarget)
}

/// Test whether a bounded `DUMP_CTRL` capture completes while Wi-Fi and BLE RX remain active,
/// without resetting the modem. Pass `modem_rx_state` returning `(wifi_rx_on, ble_rx_on)`.
#[cfg(all(target_arch = "xtensa", openmac_target_esp32s3))]
pub fn probe_coex_rx(
    sample_count: usize,
    rate: SdrRate,
    bank: usize,
    scratch: &mut [u32],
    modem_rx_state: Option<fn() -> (bool, bool)>,
) -> Result<CoexProbeResult, SdrError> {
    let (wifi_before, ble_before) = modem_rx_state.map_or((false, false), |f| f());
    let ctrl_raw = DumpCtrl::burst(rate, sample_count)?.encode();
    let (elapsed_cycles, timed_out) =
        run_single_probe(DUMP_CONFIG_IQ, ctrl_raw, sample_count, bank, scratch)?;
    let (wifi_after, ble_after) = modem_rx_state.map_or((false, false), |f| f());
    let stats = ProbeStats::analyze(&scratch[..sample_count], BURST_SENTINEL);
    let captured_ok = !timed_out && stats.sentinel_count == 0;

    Ok(CoexProbeResult {
        captured_ok,
        wifi_rx_preserved: wifi_before && wifi_after,
        ble_rx_preserved: ble_before && ble_after,
        elapsed_cycles,
        stats,
    })
}

/// Host / non-ESP32-S3 stub for [`probe_coex_rx`].
#[cfg(not(all(target_arch = "xtensa", openmac_target_esp32s3)))]
pub fn probe_coex_rx(
    sample_count: usize,
    rate: SdrRate,
    _bank: usize,
    scratch: &mut [u32],
    _modem_rx_state: Option<fn() -> (bool, bool)>,
) -> Result<CoexProbeResult, SdrError> {
    let _ = DumpCtrl::burst(rate, sample_count)?;
    if scratch.len() < sample_count {
        return Err(SdrError::InvalidArg);
    }
    Err(SdrError::UnsupportedTarget)
}
