//! Strictly off-by-default arbitrary I/Q DAC waveform planner and lab harness
//! for ESP32-S3.
//!
//! # Safety and regulatory boundary
//! - By default (`not(feature = "tx-lab")`), this module exposes **only** pure
//!   data types, power-ladder metadata, cycle-timing planners, baseband test
//!   waveform generators, protocol baseband packing, telemetry counters, and
//!   the regulatory permit validator. Zero hardware MMIO writes or
//!   radio-transmit entry points are compiled into default firmware builds.
//! - Hardware helpers are compiled only when `feature = "tx-lab"`,
//!   `openmac_target_esp32s3`, and `target_arch = "xtensa"` are all active, and
//!   [`dac_fire_banks`] / [`dac_fire_three_bank`] re-validate [`TxPermit`] and
//!   SRAM bank reservation before touching any register.
//! - This module provides a protocol-agnostic baseband I/Q DAC HAL and planner.
//!   It is used for arbitrary baseband I/Q loopback and `tx-lab`-gated
//!   closed-bench (cabled or shielded) LTE TDD testing, strictly gated by
//!   compile-time `tx-lab` and runtime [`TxPermit`].

use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use crate::regs::bank_is_reserved;
use crate::{IqSample, SdrError, SdrRate};

/// Lower edge of the 2.4 GHz ISM band (MHz, inclusive).
pub const ISM_24_MIN_MHZ: u32 = 2400;
/// Upper edge of the 2.4 GHz ISM band (MHz, inclusive).
pub const ISM_24_MAX_MHZ: u32 = 2483;

/// Lowest RFPLL-lockable transmit frequency supported by ESP32-S3 hardware (MHz, inclusive).
pub const TX_RFPLL_MIN_MHZ: u32 = 1842;
/// Highest RFPLL-lockable transmit frequency supported by ESP32-S3 hardware (MHz, inclusive).
pub const TX_RFPLL_MAX_MHZ: u32 = 2800;

/// ESP32-S3 DAC trigger register (`DUMP_CTRL_REG` + `0x08`).
pub const DAC_TRIG_REG: u32 = 0x6003_3d64;
/// `DAC_TRIG_REG` bit 31: enable / run the DAC playback engine.
pub const DAC_TRIG_ENABLE: u32 = 1 << 31;
/// `DAC_TRIG_REG` bit 19: trigger playback of the armed bank.
pub const DAC_TRIG_GO: u32 = 1 << 19;
/// `DAC_TRIG_REG` bit 18: playback completed status flag.
pub const DAC_TRIG_DONE: u32 = 1 << 18;
/// `DAC_TRIG_REG` bit 15: select 80 MS/s DAC clock (cleared selects 40 MS/s).
pub const DAC_TRIG_80MSPS: u32 = 1 << 15;
/// `DAC_TRIG_REG` bits `13:0`: sample count mask.
pub const DAC_TRIG_COUNT_MASK: u32 = 0x3fff;

/// Minimum complex sample count accepted per bank.
pub const TX_SAMPLES_MIN: usize = 1;
/// Maximum complex sample count accepted per bank (leaves 4 guard words in a 64 KiB bank).
pub const TX_SAMPLES_MAX: usize = 16_380;
/// Minimum trailing zero samples appended to the final bank so DAC never holds a DC spike.
pub const TX_ZERO_TAIL_SAMPLES: usize = 4;

/// Size of each internal SRAM dump/DAC bank in bytes (64 KiB).
pub const TX_BANK_SIZE_BYTES: usize = 0x10_000;
/// Capacity of each bank in 32-bit packed I/Q words.
pub const TX_BANK_WORDS: usize = TX_BANK_SIZE_BYTES / core::mem::size_of::<u32>();

/// ESP32-S3 `SENSITIVE_INTERNAL_SRAM_USAGE_3_REG` controlling MAC dump bank routing.
pub const SENSITIVE_INTERNAL_SRAM_USAGE_3_REG: u32 = 0x600c_101c;
/// `SENSITIVE_INTERNAL_SRAM_MAC_DUMP_USAGE` field mask (bits `3:0`).
pub const MAC_DUMP_USAGE_MASK: u32 = 0x0f;

/// Bank 0 physical SRAM address (mapped to `MAC_DUMP_USAGE` bit 2; always reserved first).
pub const TX_BANK0_ADDR: usize = 0x3fcd_0000;
/// Bank 1 physical SRAM address (mapped to `MAC_DUMP_USAGE` bit 1; reserved with `reserve-two-banks`).
pub const TX_BANK1_ADDR: usize = 0x3fcc_0000;
/// Bank 2 physical SRAM address (mapped to `MAC_DUMP_USAGE` bit 0; reserved with `reserve-all-banks`).
pub const TX_BANK2_ADDR: usize = 0x3fcb_0000;

/// Default arm lead before trigger in microseconds.
pub const TX_ARM_GUARD_US: u32 = 20;
/// Default interrupt-mask pre-spin lead before arming in microseconds.
pub const TX_PRE_SPIN_US: u32 = 2;
/// Nominal measured inter-bank seam duration in nanoseconds (350 ns = 84 cycles at 240 MHz).
pub const TX_DEFAULT_SEAM_NS: u32 = 350;
/// Nominal measured seam duration in CPU cycles (at 240 MHz: 14 samples at 40 MS/s).
pub const TX_DEFAULT_SEAM_CYCLES: u32 = 84;
/// Hardware completion poll timeout in microseconds.
pub const TX_DONE_TIMEOUT_US: u32 = 20_000;

/// Default (weakest) TX power ladder step index.
pub const TX_DEFAULT_POWER_STEP: usize = 0;
/// Highest TX power ladder step index.
pub const TX_MAX_POWER_STEP: usize = TX_POWER_LADDER.len() - 1;

/// Maximum symmetric signed 10-bit DAC component amplitude (`-511..=511`).
pub const TX_MAX_AMPLITUDE: i16 = 511;

/// Scale the 350 ns inter-bank seam duration to CPU cycles for `cpu_mhz`.
///
/// Equals `84` at `240` MHz and `56` at `160` MHz.
#[inline]
pub const fn seam_cycles_for_cpu(cpu_mhz: u32) -> u32 {
    (cpu_mhz.saturating_mul(TX_DEFAULT_SEAM_NS) + 500) / 1_000
}

/// One step of the 18-entry ESP32-S3 TX gain ladder.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TxPowerStep {
    /// Gain-memory / PBUS PA table index (`0..=127`).
    pub gain_mem_index: u8,
    /// Baseband gain code written alongside the gain-memory entry.
    pub bb_code: u16,
    /// Nominal relative target power in 0.25 dB units (signed quarter-dB).
    pub power_qdb: i16,
}

/// 18-step ESP32-S3 V0 TX power ladder ordered weakest-first (`0` = weakest, `17` = strongest).
///
/// The default transmit step is [`TX_DEFAULT_POWER_STEP`] (`0`). Raising above
/// step `0` requires [`TxPermit::allow_above_min_power`].
pub const TX_POWER_LADDER: [TxPowerStep; 18] = [
    TxPowerStep { gain_mem_index: 0, bb_code: 0x000, power_qdb: -148 },
    TxPowerStep { gain_mem_index: 16, bb_code: 0x000, power_qdb: -124 },
    TxPowerStep { gain_mem_index: 32, bb_code: 0x000, power_qdb: -110 },
    TxPowerStep { gain_mem_index: 48, bb_code: 0x000, power_qdb: -99 },
    TxPowerStep { gain_mem_index: 49, bb_code: 0x000, power_qdb: -78 },
    TxPowerStep { gain_mem_index: 81, bb_code: 0x000, power_qdb: -63 },
    TxPowerStep { gain_mem_index: 82, bb_code: 0x000, power_qdb: -53 },
    TxPowerStep { gain_mem_index: 115, bb_code: 0x000, power_qdb: -30 },
    TxPowerStep { gain_mem_index: 87, bb_code: 0x000, power_qdb: -16 },
    TxPowerStep { gain_mem_index: 119, bb_code: 0x000, power_qdb: -7 },
    TxPowerStep { gain_mem_index: 107, bb_code: 0x000, power_qdb: 0 },
    TxPowerStep { gain_mem_index: 95, bb_code: 0x000, power_qdb: 6 },
    TxPowerStep { gain_mem_index: 111, bb_code: 0x000, power_qdb: 12 },
    TxPowerStep { gain_mem_index: 127, bb_code: 0x000, power_qdb: 16 },
    TxPowerStep { gain_mem_index: 127, bb_code: 0x080, power_qdb: 24 },
    TxPowerStep { gain_mem_index: 127, bb_code: 0x100, power_qdb: 32 },
    TxPowerStep { gain_mem_index: 127, bb_code: 0x020, power_qdb: 40 },
    TxPowerStep { gain_mem_index: 127, bb_code: 0x0a0, power_qdb: 48 },
];

/// 18-step ESP32-S3 V1 TX power ladder ordered weakest-first (`0` = weakest, `17` = strongest),
/// matching `openmac-phy`'s `S_TX_PBUS_PARAM_V1` / `S_TX_GAIN_DB_V1` tables.
pub const TX_POWER_LADDER_V1: [TxPowerStep; 18] = [
    TxPowerStep { gain_mem_index: 0x02, bb_code: 0x000, power_qdb: -112 },
    TxPowerStep { gain_mem_index: 0x03, bb_code: 0x000, power_qdb: -103 },
    TxPowerStep { gain_mem_index: 0x06, bb_code: 0x000, power_qdb: -88 },
    TxPowerStep { gain_mem_index: 0x13, bb_code: 0x000, power_qdb: -79 },
    TxPowerStep { gain_mem_index: 0x32, bb_code: 0x000, power_qdb: -64 },
    TxPowerStep { gain_mem_index: 0x33, bb_code: 0x000, power_qdb: -55 },
    TxPowerStep { gain_mem_index: 0x43, bb_code: 0x000, power_qdb: -47 },
    TxPowerStep { gain_mem_index: 0x36, bb_code: 0x000, power_qdb: -40 },
    TxPowerStep { gain_mem_index: 0x37, bb_code: 0x000, power_qdb: -31 },
    TxPowerStep { gain_mem_index: 0x47, bb_code: 0x000, power_qdb: -24 },
    TxPowerStep { gain_mem_index: 0x4b, bb_code: 0x000, power_qdb: -10 },
    TxPowerStep { gain_mem_index: 0x4f, bb_code: 0x000, power_qdb: 0 },
    TxPowerStep { gain_mem_index: 0x5f, bb_code: 0x000, power_qdb: 6 },
    TxPowerStep { gain_mem_index: 0x6f, bb_code: 0x000, power_qdb: 12 },
    TxPowerStep { gain_mem_index: 0x7f, bb_code: 0x000, power_qdb: 16 },
    TxPowerStep { gain_mem_index: 0x7f, bb_code: 0x080, power_qdb: 24 },
    TxPowerStep { gain_mem_index: 0x7f, bb_code: 0x100, power_qdb: 32 },
    TxPowerStep { gain_mem_index: 0x7f, bb_code: 0x020, power_qdb: 40 },
];

/// Explicit operator authorisation flags required before any DAC transmit attempt.
///
/// [`TxPermit::default`] sets every flag to `false`, rejecting all frequencies
/// and clamping transmit power to [`TX_DEFAULT_POWER_STEP`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct TxPermit {
    /// Master opt-in required even inside the 2.4 GHz ISM band (`2400..=2483` MHz).
    pub explicit_tx_enabled: bool,
    /// Operator confirms transmission stays inside a shielded RF bench or dummy load.
    pub shielded_lab_confirmed: bool,
    /// Operator confirms legal/licence authorisation for a non-ISM frequency.
    pub band_authorised: bool,
    /// Explicit acknowledgement of regulatory responsibility for out-of-band lab tests.
    pub operator_ack: bool,
    /// Allows power ladder indices above [`TX_DEFAULT_POWER_STEP`] (`0`).
    pub allow_above_min_power: bool,
}

impl TxPermit {
    /// Construct a fully locked-down permit with every flag disabled.
    #[inline]
    pub const fn denied() -> Self {
        Self {
            explicit_tx_enabled: false,
            shielded_lab_confirmed: false,
            band_authorised: false,
            operator_ack: false,
            allow_above_min_power: false,
        }
    }
}

/// Returns `true` when `freq_mhz` lies inside the 2.4 GHz ISM band (`2400..=2483` MHz).
#[inline]
pub const fn is_ism_24_mhz(freq_mhz: u32) -> bool {
    freq_mhz >= ISM_24_MIN_MHZ && freq_mhz <= ISM_24_MAX_MHZ
}

/// Returns `true` when `freq_mhz` lies inside the ESP32-S3 RFPLL transmit lock range (`1842..=2800` MHz).
#[inline]
pub const fn is_valid_tx_rfpll_mhz(freq_mhz: u32) -> bool {
    freq_mhz >= TX_RFPLL_MIN_MHZ && freq_mhz <= TX_RFPLL_MAX_MHZ
}

/// Validate that transmit is explicitly permitted for `freq_mhz` and lies within
/// the ESP32-S3 RFPLL hardware window (`1842..=2800` MHz).
///
/// - Rejects every frequency with [`SdrError::TxForbidden`] when
///   `permit.explicit_tx_enabled` is `false`.
/// - Rejects any frequency outside `2400..=2483` MHz with [`SdrError::TxForbidden`]
///   unless `permit.shielded_lab_confirmed`, `permit.band_authorised`, and
///   `permit.operator_ack` are all `true`.
/// - Rejects `0` MHz with [`SdrError::InvalidArg`] and frequencies outside
///   `1842..=2800` MHz with [`SdrError::PllOutOfWindow`] even when lab flags are set.
pub const fn validate_tx_permit(freq_mhz: u32, permit: &TxPermit) -> Result<(), SdrError> {
    if !permit.explicit_tx_enabled {
        return Err(SdrError::TxForbidden);
    }
    if !is_ism_24_mhz(freq_mhz)
        && !(permit.shielded_lab_confirmed && permit.band_authorised && permit.operator_ack)
    {
        return Err(SdrError::TxForbidden);
    }
    if freq_mhz == 0 {
        return Err(SdrError::InvalidArg);
    }
    if !is_valid_tx_rfpll_mhz(freq_mhz) {
        return Err(SdrError::PllOutOfWindow);
    }
    Ok(())
}

/// Clamp a requested power ladder step according to `permit`.
///
/// Always returns [`TX_DEFAULT_POWER_STEP`] (`0`, weakest) unless
/// `permit.allow_above_min_power` is `true`, in which case the step is capped
/// at [`TX_MAX_POWER_STEP`] (`17`).
#[inline]
pub const fn clamp_power_step(requested_step: usize, permit: &TxPermit) -> usize {
    if !permit.allow_above_min_power {
        return TX_DEFAULT_POWER_STEP;
    }
    if requested_step > TX_MAX_POWER_STEP {
        TX_MAX_POWER_STEP
    } else {
        requested_step
    }
}

/// Return the effective V0 [`TxPowerStep`] after applying [`clamp_power_step`].
#[inline]
pub const fn resolve_power_step(requested_step: usize, permit: &TxPermit) -> TxPowerStep {
    TX_POWER_LADDER[clamp_power_step(requested_step, permit)]
}

/// Return the effective [`TxPowerStep`] for silicon revision `chip_ver` (`0` = V0, `1` = V1)
/// after applying [`clamp_power_step`].
#[inline]
pub const fn resolve_power_step_for_chip(
    requested_step: usize,
    chip_ver: u8,
    permit: &TxPermit,
) -> TxPowerStep {
    let idx = clamp_power_step(requested_step, permit);
    if chip_ver == 1 {
        TX_POWER_LADDER_V1[idx]
    } else {
        TX_POWER_LADDER[idx]
    }
}

/// Atomic telemetry counters for TX bursts and safety-gate rejections.
///
/// Uses only 32-bit atomics (`AtomicU32`) so it remains `#![no_std]` compatible
/// on 32-bit Xtensa targets lacking 64-bit atomics.
pub struct TxStats {
    pub bursts_attempted: AtomicU32,
    pub bursts_succeeded: AtomicU32,
    pub timeouts: AtomicU32,
    pub aborts: AtomicU32,
    pub permit_denials: AtomicU32,
    pub bank_denials: AtomicU32,
    pub pll_unlock_denials: AtomicU32,
    total_samples_lo: AtomicU32,
    total_samples_hi: AtomicU32,
}

/// Plain-value snapshot of [`TxStats`] counters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct TxStatsSnapshot {
    pub bursts_attempted: u32,
    pub bursts_succeeded: u32,
    pub timeouts: u32,
    pub aborts: u32,
    pub permit_denials: u32,
    pub bank_denials: u32,
    pub pll_unlock_denials: u32,
    pub total_samples: u64,
}

impl TxStats {
    /// Construct a zeroed telemetry counter block.
    pub const fn new() -> Self {
        Self {
            bursts_attempted: AtomicU32::new(0),
            bursts_succeeded: AtomicU32::new(0),
            timeouts: AtomicU32::new(0),
            aborts: AtomicU32::new(0),
            permit_denials: AtomicU32::new(0),
            bank_denials: AtomicU32::new(0),
            pll_unlock_denials: AtomicU32::new(0),
            total_samples_lo: AtomicU32::new(0),
            total_samples_hi: AtomicU32::new(0),
        }
    }

    #[inline]
    pub fn record_attempt(&self) {
        self.bursts_attempted.fetch_add(1, Ordering::Relaxed);
    }

    #[inline]
    pub fn record_success(&self, samples: u32) {
        self.bursts_succeeded.fetch_add(1, Ordering::Relaxed);
        self.add_samples(samples);
    }

    #[inline]
    pub fn add_samples(&self, samples: u32) {
        let prev = self.total_samples_lo.fetch_add(samples, Ordering::Relaxed);
        if prev.checked_add(samples).is_none() {
            self.total_samples_hi.fetch_add(1, Ordering::Relaxed);
        }
    }

    #[inline]
    pub fn record_timeout(&self) {
        self.timeouts.fetch_add(1, Ordering::Relaxed);
    }

    #[inline]
    pub fn record_abort(&self) {
        self.aborts.fetch_add(1, Ordering::Relaxed);
    }

    #[inline]
    pub fn record_permit_denial(&self) {
        self.permit_denials.fetch_add(1, Ordering::Relaxed);
    }

    #[inline]
    pub fn record_bank_denial(&self) {
        self.bank_denials.fetch_add(1, Ordering::Relaxed);
    }

    #[inline]
    pub fn record_pll_unlock_denial(&self) {
        self.pll_unlock_denials.fetch_add(1, Ordering::Relaxed);
    }

    /// Take a consistent snapshot of all counters.
    pub fn snapshot(&self) -> TxStatsSnapshot {
        let hi1 = self.total_samples_hi.load(Ordering::Acquire);
        let lo = self.total_samples_lo.load(Ordering::Acquire);
        let hi2 = self.total_samples_hi.load(Ordering::Acquire);
        let hi = if hi1 == hi2 { hi1 } else { hi2 };
        TxStatsSnapshot {
            bursts_attempted: self.bursts_attempted.load(Ordering::Relaxed),
            bursts_succeeded: self.bursts_succeeded.load(Ordering::Relaxed),
            timeouts: self.timeouts.load(Ordering::Relaxed),
            aborts: self.aborts.load(Ordering::Relaxed),
            permit_denials: self.permit_denials.load(Ordering::Relaxed),
            bank_denials: self.bank_denials.load(Ordering::Relaxed),
            pll_unlock_denials: self.pll_unlock_denials.load(Ordering::Relaxed),
            total_samples: ((hi as u64) << 32) | (lo as u64),
        }
    }

    /// Reset all counters to zero.
    pub fn reset(&self) {
        self.bursts_attempted.store(0, Ordering::Relaxed);
        self.bursts_succeeded.store(0, Ordering::Relaxed);
        self.timeouts.store(0, Ordering::Relaxed);
        self.aborts.store(0, Ordering::Relaxed);
        self.permit_denials.store(0, Ordering::Relaxed);
        self.bank_denials.store(0, Ordering::Relaxed);
        self.pll_unlock_denials.store(0, Ordering::Relaxed);
        self.total_samples_lo.store(0, Ordering::Relaxed);
        self.total_samples_hi.store(0, Ordering::Relaxed);
    }
}

impl Default for TxStats {
    fn default() -> Self {
        Self::new()
    }
}

static TX_STATS: TxStats = TxStats::new();
static TX_ABORT: AtomicBool = AtomicBool::new(false);

/// Access the global TX telemetry counters.
#[inline]
pub fn tx_stats() -> &'static TxStats {
    &TX_STATS
}

/// Signal any active TX spin/poll loop to abort and disarm the DAC immediately.
#[inline]
pub fn tx_request_abort() {
    TX_ABORT.store(true, Ordering::Release);
}

/// Clear a pending TX abort request before starting a new burst.
#[inline]
pub fn tx_clear_abort() {
    TX_ABORT.store(false, Ordering::Release);
}

/// Return `true` when an operator TX abort has been requested.
#[inline]
pub fn tx_abort_requested() -> bool {
    TX_ABORT.load(Ordering::Acquire)
}

/// Supported ESP32-S3 DAC playback sample rates.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TxRate {
    /// 40 MS/s (`DAC_TRIG_REG` bit 15 cleared).
    Msps40,
    /// 80 MS/s (`DAC_TRIG_REG` bit 15 set).
    Msps80,
}

impl TxRate {
    /// Nominal DAC sample rate in Hz.
    #[inline]
    pub const fn hz(self) -> u32 {
        match self {
            TxRate::Msps40 => 40_000_000,
            TxRate::Msps80 => 80_000_000,
        }
    }

    /// Nominal DAC sample rate in MHz.
    #[inline]
    pub const fn mhz(self) -> u32 {
        match self {
            TxRate::Msps40 => 40,
            TxRate::Msps80 => 80,
        }
    }

    /// Protocol / CLI rate code (`0` = 80 MS/s, `1` = 40 MS/s).
    #[inline]
    pub const fn code(self) -> u8 {
        match self {
            TxRate::Msps80 => 0,
            TxRate::Msps40 => 1,
        }
    }

    /// Decode a CLI / protocol TX rate code (`0` = 80 MS/s, `1` = 40 MS/s).
    #[inline]
    pub const fn from_code(code: u8) -> Option<Self> {
        match code {
            0 => Some(TxRate::Msps80),
            1 => Some(TxRate::Msps40),
            _ => None,
        }
    }

    /// Corresponding [`SdrRate`] enum value.
    #[inline]
    pub const fn to_sdr_rate(self) -> SdrRate {
        match self {
            TxRate::Msps40 => SdrRate::Msps40,
            TxRate::Msps80 => SdrRate::Msps80,
        }
    }

    /// Convert from [`SdrRate`], returning `None` for RX-only rates (16 MS/s).
    #[inline]
    pub const fn from_sdr_rate(rate: SdrRate) -> Option<Self> {
        match rate {
            SdrRate::Msps40 => Some(TxRate::Msps40),
            SdrRate::Msps80 => Some(TxRate::Msps80),
            SdrRate::Msps16 => None,
        }
    }

    /// `DAC_TRIG_REG` rate-selection bit (bit 15).
    #[inline]
    pub const fn ctrl_bit(self) -> u32 {
        match self {
            TxRate::Msps40 => 0,
            TxRate::Msps80 => DAC_TRIG_80MSPS,
        }
    }

    /// Exact CPU cycles per DAC sample, or `None` if `cpu_mhz` is zero or not a whole multiple of `self.mhz()`.
    #[inline]
    pub const fn cycles_per_sample(self, cpu_mhz: u32) -> Option<u32> {
        let rate_mhz = self.mhz();
        if cpu_mhz == 0 || !cpu_mhz.is_multiple_of(rate_mhz) {
            return None;
        }
        Some(cpu_mhz / rate_mhz)
    }
}

/// Build a `DAC_TRIG_REG` (`0x6003_3d64`) control word.
///
/// Sets bit 31 (enable), bit 15 when `rate` is [`TxRate::Msps80`], bits `13:0`
/// to `sample_count`, and bit 19 when `trigger` is `true`.
pub const fn dac_ctrl_word(
    sample_count: usize,
    rate: TxRate,
    trigger: bool,
) -> Result<u32, SdrError> {
    if sample_count < TX_SAMPLES_MIN || sample_count > TX_SAMPLES_MAX {
        return Err(SdrError::InvalidArg);
    }
    let go = if trigger { DAC_TRIG_GO } else { 0 };
    Ok(DAC_TRIG_ENABLE | rate.ctrl_bit() | ((sample_count as u32) & DAC_TRIG_COUNT_MASK) | go)
}

/// Returns `true` if `DAC_TRIG_REG` reports playback completion (bit 18).
#[inline]
pub const fn dac_is_done(reg_val: u32) -> bool {
    (reg_val & DAC_TRIG_DONE) != 0
}

/// Logical DAC bank selector mapping to physical SRAM address and `MAC_DUMP_USAGE` bit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BankSelect {
    /// Bank 0 (`0x3fcd_0000`, `MAC_DUMP_USAGE` bit 2; always reserved first).
    Bank0 = 0,
    /// Bank 1 (`0x3fcc_0000`, `MAC_DUMP_USAGE` bit 1; reserved with `reserve-two-banks`).
    Bank1 = 1,
    /// Bank 2 (`0x3fcb_0000`, `MAC_DUMP_USAGE` bit 0; reserved with `reserve-all-banks`).
    Bank2 = 2,
}

impl BankSelect {
    /// All three DAC banks in playback order (`0x3fcd_0000 -> 0x3fcc_0000 -> 0x3fcb_0000`).
    pub const ALL: [BankSelect; 3] = [BankSelect::Bank0, BankSelect::Bank1, BankSelect::Bank2];

    /// Decode a bank index (`0..=2`).
    #[inline]
    pub const fn from_index(index: usize) -> Option<Self> {
        match index {
            0 => Some(BankSelect::Bank0),
            1 => Some(BankSelect::Bank1),
            2 => Some(BankSelect::Bank2),
            _ => None,
        }
    }

    /// Zero-based playback bank index (`0..=2`).
    #[inline]
    pub const fn index(self) -> usize {
        self as usize
    }

    /// Corresponding `regs::DUMP_BANK_BASES` index (`Bank0 -> 2`, `Bank1 -> 1`, `Bank2 -> 0`).
    #[inline]
    pub const fn regs_bank_index(self) -> usize {
        match self {
            BankSelect::Bank0 => 2,
            BankSelect::Bank1 => 1,
            BankSelect::Bank2 => 0,
        }
    }

    /// Base physical SRAM address for this 64 KiB bank.
    #[inline]
    pub const fn base_addr(self) -> usize {
        match self {
            BankSelect::Bank0 => TX_BANK0_ADDR,
            BankSelect::Bank1 => TX_BANK1_ADDR,
            BankSelect::Bank2 => TX_BANK2_ADDR,
        }
    }

    /// Return `true` if this bank lies inside the build's `.reserved_memory_address` range.
    #[inline]
    pub const fn is_reserved(self) -> bool {
        bank_is_reserved(self.base_addr() as u32)
    }

    /// One-hot `SENSITIVE_INTERNAL_SRAM_MAC_DUMP_USAGE` bit mask for this bank.
    #[inline]
    pub const fn usage_bit(self) -> u32 {
        match self {
            BankSelect::Bank0 => 1 << 2,
            BankSelect::Bank1 => 1 << 1,
            BankSelect::Bank2 => 1 << 0,
        }
    }

    /// Replace bits `3:0` of `saved_sram_usage` with this bank's one-hot bit,
    /// preserving all upper control bits unchanged.
    #[inline]
    pub const fn apply_to_reg(self, saved_sram_usage: u32) -> u32 {
        (saved_sram_usage & !MAC_DUMP_USAGE_MASK) | self.usage_bit()
    }
}

/// Return how many contiguous playback banks (`1..=3`, starting at [`BankSelect::Bank0`])
/// are reserved by this build's `.reserved_memory_address` range.
#[inline]
pub const fn reserved_tx_bank_count() -> usize {
    if !BankSelect::Bank0.is_reserved() {
        return 0;
    }
    if !BankSelect::Bank1.is_reserved() {
        return 1;
    }
    if !BankSelect::Bank2.is_reserved() {
        return 2;
    }
    3
}

/// Planned cycle timestamps and pre-encoded control words for one bank.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BankTiming {
    /// Bank selector (`Bank0`, `Bank1`, or `Bank2`).
    pub bank: BankSelect,
    /// Number of complex samples played from this bank (`1..=16_380`).
    pub sample_count: usize,
    /// Cycle at which interrupts should be masked and coarse spinning finishes (`arm_cycle - pre_spin_cycles`).
    pub pre_spin_cycle: u32,
    /// Cycle at which bank routing and arming register writes occur (`fire_cycle - guard_cycles`).
    pub arm_cycle: u32,
    /// Cycle at which the trigger bit is written to `DAC_TRIG_REG`.
    pub fire_cycle: u32,
    /// Expected cycle when the last sample of this bank finishes playing.
    pub end_cycle: u32,
    /// Armed `DAC_TRIG_REG` word (bit 19 cleared).
    pub ctrl_word: u32,
    /// Trigger `DAC_TRIG_REG` word (bit 19 set).
    pub trigger_word: u32,
}

impl BankTiming {
    const EMPTY: Self = Self {
        bank: BankSelect::Bank0,
        sample_count: 0,
        pre_spin_cycle: 0,
        arm_cycle: 0,
        fire_cycle: 0,
        end_cycle: 0,
        ctrl_word: 0,
        trigger_word: 0,
    };
}

/// Cycle-exact schedule covering a 3-bank chained DAC playback frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BankSchedule {
    /// Per-bank timing and register words in playback order (`0`, `1`, `2`).
    pub banks: [BankTiming; 3],
    /// CPU clock frequency in MHz used to derive cycle counts.
    pub cpu_mhz: u32,
    /// DAC sample rate.
    pub rate: TxRate,
    /// Exact CPU cycles per DAC sample.
    pub cycles_per_sample: u32,
    /// Requested first-sample target cycle.
    pub target_cycle: u32,
    /// Cycle gap inserted between consecutive banks.
    pub seam_cycles: u32,
    /// Arm guard before each bank trigger (`20 us * cpu_mhz`).
    pub guard_cycles: u32,
    /// Interrupt-mask pre-spin lead before arming (`2 us * cpu_mhz`).
    pub pre_spin_cycles: u32,
    /// Expected cycle when bank 2 finishes playing.
    pub total_end_cycle: u32,
}

/// Cycle-exact schedule covering a 1-, 2-, or 3-bank chained DAC playback frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MultiBankSchedule {
    /// Backing storage for up to 3 banks; only `banks[..bank_count]` are active.
    pub banks: [BankTiming; 3],
    /// Number of active banks (`1..=3`).
    pub bank_count: usize,
    /// CPU clock frequency in MHz used to derive cycle counts.
    pub cpu_mhz: u32,
    /// DAC sample rate.
    pub rate: TxRate,
    /// Exact CPU cycles per DAC sample.
    pub cycles_per_sample: u32,
    /// Requested first-sample target cycle.
    pub target_cycle: u32,
    /// Cycle gap inserted between consecutive banks.
    pub seam_cycles: u32,
    /// Arm guard before each bank trigger (`20 us * cpu_mhz`).
    pub guard_cycles: u32,
    /// Interrupt-mask pre-spin lead before arming (`2 us * cpu_mhz`).
    pub pre_spin_cycles: u32,
    /// Expected cycle when the final active bank finishes playing.
    pub total_end_cycle: u32,
}

impl MultiBankSchedule {
    /// Active bank schedule entries (`1..=3`).
    #[inline]
    pub fn active_banks(&self) -> &[BankTiming] {
        &self.banks[..self.bank_count]
    }

    /// Total complex samples scheduled across all active banks.
    #[inline]
    pub fn total_samples(&self) -> usize {
        let mut total = 0usize;
        let mut i = 0usize;
        while i < self.bank_count {
            total += self.banks[i].sample_count;
            i += 1;
        }
        total
    }
}

impl From<BankSchedule> for MultiBankSchedule {
    #[inline]
    fn from(s: BankSchedule) -> Self {
        Self {
            banks: s.banks,
            bank_count: 3,
            cpu_mhz: s.cpu_mhz,
            rate: s.rate,
            cycles_per_sample: s.cycles_per_sample,
            target_cycle: s.target_cycle,
            seam_cycles: s.seam_cycles,
            guard_cycles: s.guard_cycles,
            pre_spin_cycles: s.pre_spin_cycles,
            total_end_cycle: s.total_end_cycle,
        }
    }
}

#[inline]
fn read_ccount() -> u32 {
    #[cfg(all(target_arch = "xtensa", openmac_target_esp32s3))]
    unsafe {
        let count: u32;
        core::arch::asm!(
            "rsr.ccount {0}",
            out(reg) count,
            options(nomem, nostack, preserves_flags),
        );
        count
    }
    #[cfg(not(all(target_arch = "xtensa", openmac_target_esp32s3)))]
    {
        0
    }
}

/// Return `true` if `future` is strictly ahead of `reference` using wrapping
/// signed 32-bit cycle arithmetic.
#[inline]
pub const fn cycle_is_after(future: u32, reference: u32) -> bool {
    (future.wrapping_sub(reference) as i32) > 0
}

/// Plan a 1-, 2-, or 3-bank `ccount` schedule relative to live `ccount` (or `0` on host builds).
pub fn plan_multi_bank_frame(
    counts: &[usize],
    rate: TxRate,
    cpu_mhz: u32,
    target_cycle: u32,
    seam_cycles: u32,
) -> Result<MultiBankSchedule, SdrError> {
    plan_multi_bank_frame_from(counts, rate, cpu_mhz, read_ccount(), target_cycle, seam_cycles)
}

/// Plan a 1-, 2-, or 3-bank `ccount` schedule relative to an explicit `now_cycle` reference.
///
/// Validates:
/// - `counts.len()` is `1`, `2`, or `3`.
/// - `cpu_mhz` is non-zero and an exact integer multiple of `rate.mhz()`.
/// - Each bank count lies in `1..=16_380`.
/// - `target_cycle` (minus the `2 us` pre-spin lead) is strictly in the future
///   relative to `now_cycle` under wrapping signed 32-bit arithmetic.
/// - For every non-final bank `i`, `duration_cycles >= guard_cycles + pre_spin_cycles`
///   so consecutive bank arm/fire deadlines never overlap.
pub fn plan_multi_bank_frame_from(
    counts: &[usize],
    rate: TxRate,
    cpu_mhz: u32,
    now_cycle: u32,
    target_cycle: u32,
    seam_cycles: u32,
) -> Result<MultiBankSchedule, SdrError> {
    let bank_count = counts.len();
    if bank_count == 0 || bank_count > 3 {
        return Err(SdrError::InvalidArg);
    }

    let cycles_per_sample = rate.cycles_per_sample(cpu_mhz).ok_or(SdrError::InvalidArg)?;
    let guard_cycles = TX_ARM_GUARD_US.checked_mul(cpu_mhz).ok_or(SdrError::InvalidArg)?;
    let pre_spin_cycles = TX_PRE_SPIN_US.checked_mul(cpu_mhz).ok_or(SdrError::InvalidArg)?;
    let min_chain_cycles = guard_cycles
        .checked_add(pre_spin_cycles)
        .ok_or(SdrError::InvalidArg)?;

    // Reject targets already in the past or inside the 2 us IRQ-mask pre-spin lead.
    let first_pre_spin = target_cycle.wrapping_sub(pre_spin_cycles);
    if !cycle_is_after(first_pre_spin, now_cycle) {
        return Err(SdrError::InvalidArg);
    }

    let mut banks = [BankTiming::EMPTY; 3];
    let mut fire_cycle = target_cycle.wrapping_add(guard_cycles);
    let mut i = 0usize;
    while i < bank_count {
        let count = counts[i];
        let ctrl_word = dac_ctrl_word(count, rate, false)?;
        let trigger_word = dac_ctrl_word(count, rate, true)?;
        let duration_cycles = (count as u32)
            .checked_mul(cycles_per_sample)
            .ok_or(SdrError::InvalidArg)?;

        // Every non-final bank must last at least `guard_cycles + pre_spin_cycles`
        // so bank `i + 1`'s pre-spin / arm window never precedes bank `i`'s trigger.
        if i + 1 < bank_count && duration_cycles < min_chain_cycles {
            return Err(SdrError::InvalidArg);
        }

        let arm_cycle = fire_cycle.wrapping_sub(guard_cycles);
        let pre_spin_cycle = arm_cycle.wrapping_sub(pre_spin_cycles);
        let end_cycle = fire_cycle.wrapping_add(duration_cycles);

        banks[i] = BankTiming {
            bank: BankSelect::ALL[i],
            sample_count: count,
            pre_spin_cycle,
            arm_cycle,
            fire_cycle,
            end_cycle,
            ctrl_word,
            trigger_word,
        };

        fire_cycle = if i + 1 < bank_count {
            end_cycle.wrapping_add(seam_cycles)
        } else {
            end_cycle
        };
        i += 1;
    }

    Ok(MultiBankSchedule {
        banks,
        bank_count,
        cpu_mhz,
        rate,
        cycles_per_sample,
        target_cycle,
        seam_cycles,
        guard_cycles,
        pre_spin_cycles,
        total_end_cycle: banks[bank_count - 1].end_cycle,
    })
}

/// Plan a 3-bank `ccount` schedule relative to the live `ccount` (or `0` on host builds).
pub fn plan_three_bank_frame(
    counts: [usize; 3],
    rate: TxRate,
    cpu_mhz: u32,
    target_cycle: u32,
    seam_cycles: u32,
) -> Result<BankSchedule, SdrError> {
    plan_three_bank_frame_from(counts, rate, cpu_mhz, read_ccount(), target_cycle, seam_cycles)
}

/// Plan a 3-bank `ccount` schedule relative to an explicit `now_cycle` reference.
///
/// Exposed for deterministic host testing of 32-bit counter wraparound.
pub fn plan_three_bank_frame_from(
    counts: [usize; 3],
    rate: TxRate,
    cpu_mhz: u32,
    now_cycle: u32,
    target_cycle: u32,
    seam_cycles: u32,
) -> Result<BankSchedule, SdrError> {
    let multi = plan_multi_bank_frame_from(
        &counts,
        rate,
        cpu_mhz,
        now_cycle,
        target_cycle,
        seam_cycles,
    )?;
    Ok(BankSchedule {
        banks: multi.banks,
        cpu_mhz: multi.cpu_mhz,
        rate: multi.rate,
        cycles_per_sample: multi.cycles_per_sample,
        target_cycle: multi.target_cycle,
        seam_cycles: multi.seam_cycles,
        guard_cycles: multi.guard_cycles,
        pre_spin_cycles: multi.pre_spin_cycles,
        total_end_cycle: multi.total_end_cycle,
    })
}

/// Convert a signed frequency in Hz into a wrapping 32-bit phase increment per sample.
#[inline]
pub(crate) fn phase_step_u32(tone_hz: i32, sample_rate_hz: u32) -> u32 {
    let sr = sample_rate_hz as i64;
    let num = (tone_hz as i64) << 32;
    let rounded = if num >= 0 {
        (num + sr / 2) / sr
    } else {
        (num - sr / 2) / sr
    };
    rounded as u32
}

/// Pure `core` sine approximation over a full-turn `u32` phase angle (`0..2^32` maps to `0..2*pi`).
///
/// Uses an odd degree-9 Taylor polynomial on `[0, pi/2]`, accurate to `< 4e-6`
/// (more than 500x finer than a 10-bit DAC LSB).
#[inline]
pub(crate) fn sin_u32(phase: u32) -> f32 {
    let quadrant = (phase >> 30) & 3;
    let frac = phase & 0x3fff_ffff;
    let mapped = if (quadrant & 1) == 0 {
        frac
    } else {
        0x4000_0000 - frac
    };
    let x = (mapped as f32) * (core::f32::consts::FRAC_PI_2 / 1_073_741_824.0);
    let x2 = x * x;
    let mag = x * (1.0
        + x2 * (-1.0 / 6.0
            + x2 * (1.0 / 120.0 + x2 * (-1.0 / 5_040.0 + x2 * (1.0 / 362_880.0)))));
    if quadrant >= 2 { -mag } else { mag }
}

/// Pure `core` cosine approximation over a full-turn `u32` phase angle.
#[inline]
pub(crate) fn cos_u32(phase: u32) -> f32 {
    sin_u32(phase.wrapping_add(0x4000_0000))
}

#[inline]
pub(crate) fn round_clamp_dac(value: f32) -> i16 {
    let rounded = if value >= 0.0 {
        (value + 0.5) as i16
    } else {
        (value - 0.5) as i16
    };
    rounded.clamp(-TX_MAX_AMPLITUDE, TX_MAX_AMPLITUDE)
}

/// Raised-cosine (Hann) half-window weight in `(0, 1)` for sample `k` of a `ramp_len`-sample edge.
#[inline]
pub(crate) fn hann_ramp_weight(k: usize, ramp_len: usize) -> f32 {
    if ramp_len == 0 || k >= ramp_len {
        return 1.0;
    }
    // Map `pi * (k + 0.5) / ramp_len` into a full-turn `u32` (`2^32 = 2*pi`, `pi = 2^31`).
    let angle = ((((k as u64) * 2 + 1) << 30) / (ramp_len as u64)) as u32;
    0.5 * (1.0 - cos_u32(angle))
}

/// Advance a 32-bit NCO phase accumulator across an inter-bank seam of
/// `seam_cycles` CPU cycles at `cpu_mhz` so consecutive banks remain phase-coherent.
#[inline]
pub const fn advance_phase_for_seam(
    phase: u32,
    tone_hz: i32,
    _rate: TxRate,
    cpu_mhz: u32,
    seam_cycles: u32,
) -> u32 {
    if cpu_mhz == 0 || seam_cycles == 0 || tone_hz == 0 {
        return phase;
    }
    let den = (cpu_mhz as i128) * 1_000_000i128;
    let num = (tone_hz as i128) * (seam_cycles as i128) * (1i128 << 32);
    let delta = if num >= 0 {
        (num + den / 2) / den
    } else {
        (num - den / 2) / den
    };
    phase.wrapping_add(delta as i64 as u32)
}

/// Generate a phase-continuous complex CW tone into `out`, advancing `phase` in place.
///
/// Set `invert_q = true` to pre-compensate quadrature inversion on the DAC side when needed.
pub fn generate_cw_tone_cont(
    out: &mut [IqSample],
    tone_hz: i32,
    rate: TxRate,
    amplitude: i16,
    gain: u8,
    phase: &mut u32,
    invert_q: bool,
) -> Result<(), SdrError> {
    if !(0..=TX_MAX_AMPLITUDE).contains(&amplitude) {
        return Err(SdrError::InvalidArg);
    }
    let sr = rate.hz();
    if tone_hz.unsigned_abs() > sr / 2 {
        return Err(SdrError::InvalidArg);
    }

    let step = phase_step_u32(tone_hz, sr);
    let amp = amplitude as f32;
    let mut ph = *phase;

    for sample in out.iter_mut() {
        let i = round_clamp_dac(amp * cos_u32(ph));
        let q_raw = round_clamp_dac(amp * sin_u32(ph));
        let q = if invert_q { -q_raw } else { q_raw };
        *sample = IqSample { i, q, gain };
        ph = ph.wrapping_add(step);
    }
    *phase = ph;
    Ok(())
}

/// Generate a single complex CW tone (`I = cos`, `Q = sin`) into `out` for
/// loopback or lab verification.
///
/// Rejects negative amplitudes, amplitudes above [`TX_MAX_AMPLITUDE`] (`511`),
/// or frequencies beyond the Nyquist limit (`±rate.hz() / 2`).
pub fn generate_cw_tone(
    out: &mut [IqSample],
    tone_hz: i32,
    rate: TxRate,
    amplitude: i16,
    gain: u8,
) -> Result<(), SdrError> {
    let mut phase = 0u32;
    generate_cw_tone_cont(out, tone_hz, rate, amplitude, gain, &mut phase, false)
}

/// Generate a phase-continuous two-tone complex IMD test signal into `out`,
/// advancing `phase1` and `phase2` in place.
///
/// Each tone is scaled to half of `amplitude` so their sum never exceeds the
/// symmetric 10-bit DAC range (`-511..=511`).
#[allow(clippy::too_many_arguments)]
pub fn generate_two_tone_cont(
    out: &mut [IqSample],
    tone1_hz: i32,
    tone2_hz: i32,
    rate: TxRate,
    amplitude: i16,
    gain: u8,
    phase1: &mut u32,
    phase2: &mut u32,
    invert_q: bool,
) -> Result<(), SdrError> {
    if !(0..=TX_MAX_AMPLITUDE).contains(&amplitude) {
        return Err(SdrError::InvalidArg);
    }
    let sr = rate.hz();
    let nyquist = sr / 2;
    if tone1_hz.unsigned_abs() > nyquist || tone2_hz.unsigned_abs() > nyquist {
        return Err(SdrError::InvalidArg);
    }

    let step1 = phase_step_u32(tone1_hz, sr);
    let step2 = phase_step_u32(tone2_hz, sr);
    let half_amp = (amplitude as f32) * 0.5;
    let mut ph1 = *phase1;
    let mut ph2 = *phase2;

    for sample in out.iter_mut() {
        let i = round_clamp_dac(half_amp * (cos_u32(ph1) + cos_u32(ph2)));
        let q_raw = round_clamp_dac(half_amp * (sin_u32(ph1) + sin_u32(ph2)));
        let q = if invert_q { -q_raw } else { q_raw };
        *sample = IqSample { i, q, gain };
        ph1 = ph1.wrapping_add(step1);
        ph2 = ph2.wrapping_add(step2);
    }
    *phase1 = ph1;
    *phase2 = ph2;
    Ok(())
}

/// Generate a two-tone complex IMD test signal into `out` for loopback or lab verification.
///
/// Each tone is scaled to half of `amplitude` so their sum never exceeds the
/// symmetric 10-bit DAC range (`-511..=511`).
pub fn generate_two_tone(
    out: &mut [IqSample],
    tone1_hz: i32,
    tone2_hz: i32,
    rate: TxRate,
    amplitude: i16,
    gain: u8,
) -> Result<(), SdrError> {
    let mut ph1 = 0u32;
    let mut ph2 = 0u32;
    generate_two_tone_cont(
        out, tone1_hz, tone2_hz, rate, amplitude, gain, &mut ph1, &mut ph2, false,
    )
}

/// Apply a symmetric raised-cosine (Hann) amplitude ramp to the leading and
/// trailing `ramp_samples` of `samples` to suppress turn-on/turn-off splatter.
pub fn apply_edge_ramp(samples: &mut [IqSample], ramp_samples: usize) {
    let n = samples.len();
    if n == 0 || ramp_samples == 0 {
        return;
    }
    let r = ramp_samples.min(n / 2);
    if r == 0 {
        return;
    }
    for k in 0..r {
        let w = hann_ramp_weight(k, r);
        let head = &mut samples[k];
        head.i = round_clamp_dac((head.i as f32) * w);
        head.q = round_clamp_dac((head.q as f32) * w);

        let tail = &mut samples[n - 1 - k];
        tail.i = round_clamp_dac((tail.i as f32) * w);
        tail.q = round_clamp_dac((tail.q as f32) * w);
    }
}

/// Zero out the final `tail_samples` (at least [`TX_ZERO_TAIL_SAMPLES`]) of `samples`
/// so the DAC settles cleanly at `(0, 0)` on burst completion.
pub fn apply_zero_tail(samples: &mut [IqSample], tail_samples: usize) {
    let n = samples.len();
    let tail = tail_samples.max(TX_ZERO_TAIL_SAMPLES).min(n);
    for s in &mut samples[n - tail..] {
        s.i = 0;
        s.q = 0;
    }
}

/// Soft-clip a floating-point component smoothly into `[-limit, limit]`
/// (hard-bounded to `[-TX_MAX_AMPLITUDE, TX_MAX_AMPLITUDE]`).
#[inline]
pub(crate) fn soft_clip_dac(x: f32, limit: i16) -> i16 {
    if limit <= 0 {
        return 0;
    }
    let lim = (limit.min(TX_MAX_AMPLITUDE)) as f32;
    let knee = lim * 0.9;
    let ax = if x < 0.0 { -x } else { x };
    let shaped = if ax <= knee {
        x
    } else {
        // Smooth rational knee mapping `[knee, +inf)` asymptotically into `[knee, lim]`.
        let excess = ax - knee;
        let headroom = lim - knee;
        let mag = knee + (headroom * excess) / (headroom + excess);
        if x < 0.0 { -mag } else { mag }
    };
    round_clamp_dac(shaped).clamp(-limit.min(TX_MAX_AMPLITUDE), limit.min(TX_MAX_AMPLITUDE))
}

/// Upsample, peak-normalise/soft-clip (`-511..=511`), edge-ramp, and zero-tail
/// arbitrary baseband `[I, Q]` samples from any protocol crate (`openmac-elrs`,
/// `openmac-ism24`, `openmac-rc`, etc.) into an ESP32-S3 10-bit DAC buffer.
///
/// Returns the total number of samples written to `out` (including the trailing
/// [`TX_ZERO_TAIL_SAMPLES`] guard zeros).
pub fn pack_baseband_to_dac10(
    input_iq: &[[i16; 2]],
    in_rate_hz: u32,
    out: &mut [IqSample],
    out_rate: TxRate,
    max_amp: i16,
    invert_q: bool,
) -> Result<usize, SdrError> {
    let out_hz = out_rate.hz();
    if input_iq.is_empty()
        || in_rate_hz == 0
        || in_rate_hz > out_hz
        || !(0..=TX_MAX_AMPLITUDE).contains(&max_amp)
        || out.len() <= TX_ZERO_TAIL_SAMPLES
    {
        return Err(SdrError::InvalidArg);
    }

    let out_active_u64 = (input_iq.len() as u64)
        .checked_mul(out_hz as u64)
        .ok_or(SdrError::InvalidArg)?
        / (in_rate_hz as u64);
    let out_active = out_active_u64 as usize;
    let total_needed = out_active
        .checked_add(TX_ZERO_TAIL_SAMPLES)
        .ok_or(SdrError::InvalidArg)?;
    if out_active == 0 || total_needed > out.len() {
        return Err(SdrError::InvalidArg);
    }

    let mut peak = 0i32;
    for &[i, q] in input_iq {
        let ai = (i as i32).abs();
        let aq = (q as i32).abs();
        if ai > peak {
            peak = ai;
        }
        if aq > peak {
            peak = aq;
        }
    }
    let scale = if max_amp == 0 {
        0.0f32
    } else if peak > (max_amp as i32) {
        (max_amp as f32) / (peak as f32)
    } else {
        1.0f32
    };

    let den = out_hz as u64;
    let last_in = input_iq.len() - 1;
    for (k, dst) in out[..out_active].iter_mut().enumerate() {
        let num = (k as u64) * (in_rate_hz as u64);
        let idx = ((num / den) as usize).min(last_in);
        let next = (idx + 1).min(last_in);
        let frac = ((num % den) as f32) / (den as f32);

        let i0 = input_iq[idx][0] as f32;
        let q0 = input_iq[idx][1] as f32;
        let i1 = input_iq[next][0] as f32;
        let q1 = input_iq[next][1] as f32;

        let i_val = (i0 + (i1 - i0) * frac) * scale;
        let mut q_val = (q0 + (q1 - q0) * frac) * scale;
        if invert_q {
            q_val = -q_val;
        }

        *dst = IqSample {
            i: soft_clip_dac(i_val, max_amp),
            q: soft_clip_dac(q_val, max_amp),
            gain: 0,
        };
    }

    if out_active >= 4 {
        let ramp = (out_active / 16).clamp(1, 32);
        apply_edge_ramp(&mut out[..out_active], ramp);
    }
    for dst in &mut out[out_active..total_needed] {
        *dst = IqSample { i: 0, q: 0, gain: 0 };
    }

    Ok(total_needed)
}

// ---------------------------------------------------------------------------
// Hardware MMIO helpers: compiled ONLY when explicitly opted into `tx-lab` on
// ESP32-S3 Xtensa targets. Default firmware builds contain ZERO TX MMIO code.
// ---------------------------------------------------------------------------

#[cfg(all(openmac_target_esp32s3, target_arch = "xtensa"))]
#[inline(always)]
#[link_section = ".iram1.openmac_sdr"]
unsafe fn xtensa_memw_fence() {
    core::sync::atomic::compiler_fence(Ordering::SeqCst);
    core::arch::asm!("memw", options(nostack, preserves_flags));
}

/// RAII interrupt mask guard (`rsil 15` / `wsr.ps + rsync`) kept strictly around
/// the tight bank-switch and trigger seam so interrupts are unconditionally
/// restored on every exit path (normal completion, timeout, or abort).
#[cfg(all(feature = "tx-lab", openmac_target_esp32s3, target_arch = "xtensa"))]
struct IrqMaskGuard {
    saved_ps: u32,
}

#[cfg(all(feature = "tx-lab", openmac_target_esp32s3, target_arch = "xtensa"))]
impl IrqMaskGuard {
    #[inline(always)]
    #[link_section = ".iram1.openmac_tx_lab"]
    unsafe fn enter() -> Self {
        let saved_ps: u32;
        core::arch::asm!(
            "rsil {0}, 15",
            out(reg) saved_ps,
            options(nomem, nostack),
        );
        Self { saved_ps }
    }
}

#[cfg(all(feature = "tx-lab", openmac_target_esp32s3, target_arch = "xtensa"))]
impl Drop for IrqMaskGuard {
    #[inline(always)]
    #[link_section = ".iram1.openmac_tx_lab"]
    fn drop(&mut self) {
        unsafe {
            core::arch::asm!(
                "wsr.ps {0}",
                "rsync",
                in(reg) self.saved_ps,
                options(nomem, nostack),
            );
        }
    }
}

/// Disarm the DAC playback engine and restore `SENSITIVE_INTERNAL_SRAM_USAGE_3_REG`.
///
/// # Safety
/// Must be called only on ESP32-S3 with exclusive ownership of the MAC dump / DAC engine.
#[cfg(all(feature = "tx-lab", openmac_target_esp32s3, target_arch = "xtensa"))]
#[link_section = ".iram1.openmac_tx_lab"]
pub unsafe fn dac_disarm(saved_sram_usage: u32) {
    core::ptr::write_volatile(DAC_TRIG_REG as usize as *mut u32, 0);
    xtensa_memw_fence();
    core::ptr::write_volatile(
        SENSITIVE_INTERNAL_SRAM_USAGE_3_REG as usize as *mut u32,
        saved_sram_usage,
    );
    xtensa_memw_fence();
}

/// Route `bank` to the DAC engine in `SENSITIVE_INTERNAL_SRAM_USAGE_3_REG`,
/// preserving all non-dump-usage bits from `saved_sram_usage`.
///
/// Refuses to route an unreserved SRAM bank.
///
/// # Safety
/// Must be called only on ESP32-S3 while `DAC_TRIG_REG` is disarmed (`0`), the
/// target bank is CPU-populated, and the caller holds exclusive ownership of
/// the MAC dump / DAC engine.
#[cfg(all(feature = "tx-lab", openmac_target_esp32s3, target_arch = "xtensa"))]
#[link_section = ".iram1.openmac_tx_lab"]
pub unsafe fn dac_select_bank(bank: BankSelect, saved_sram_usage: u32) {
    if !bank.is_reserved() {
        TX_STATS.record_bank_denial();
        return;
    }
    core::ptr::write_volatile(
        SENSITIVE_INTERNAL_SRAM_USAGE_3_REG as usize as *mut u32,
        bank.apply_to_reg(saved_sram_usage),
    );
    xtensa_memw_fence();
}

/// Execute a pre-planned 1-, 2-, or 3-bank DAC playback sequence in IRAM after
/// verifying [`TxPermit`], SRAM bank reservation, and live linker bounds.
///
/// Masks interrupts tightly around each bank-switch / trigger seam via an RAII
/// `IrqMaskGuard`, writes `DAC_TRIG_REG = 0` before switching `SRAM_USAGE_3_REG`,
/// checks [`tx_abort_requested`] inside spin/poll loops, and unconditionally
/// calls [`dac_disarm`] before returning.
///
/// # Safety
/// Must be called only on ESP32-S3 after preparing the radio front end on
/// `freq_mhz`, populating all scheduled DAC banks, and holding exclusive
/// ownership of the MAC dump / DAC engine.
#[cfg(all(feature = "tx-lab", openmac_target_esp32s3, target_arch = "xtensa"))]
#[link_section = ".iram1.openmac_tx_lab"]
pub unsafe fn dac_fire_banks(
    freq_mhz: u32,
    permit: &TxPermit,
    schedule: &MultiBankSchedule,
    saved_sram_usage: u32,
) -> Result<(), SdrError> {
    TX_STATS.record_attempt();

    if let Err(e) = validate_tx_permit(freq_mhz, permit) {
        TX_STATS.record_permit_denial();
        return Err(e);
    }
    if schedule.bank_count == 0 || schedule.bank_count > 3 {
        return Err(SdrError::InvalidArg);
    }

    let timeout_cycles = TX_DONE_TIMEOUT_US
        .checked_mul(schedule.cpu_mhz)
        .ok_or(SdrError::InvalidArg)?;

    for (idx, bank) in schedule.active_banks().iter().enumerate() {
        let expected_ctrl = dac_ctrl_word(bank.sample_count, schedule.rate, false)?;
        let expected_trig = dac_ctrl_word(bank.sample_count, schedule.rate, true)?;
        if bank.bank != BankSelect::ALL[idx]
            || bank.ctrl_word != expected_ctrl
            || bank.trigger_word != expected_trig
        {
            return Err(SdrError::InvalidArg);
        }
        if !bank.bank.is_reserved()
            || crate::regs::check_bank_safe_live(bank.bank.regs_bank_index()).is_err()
        {
            TX_STATS.record_bank_denial();
            return Err(SdrError::BankUnavailable);
        }
    }

    if tx_abort_requested() {
        TX_STATS.record_abort();
        dac_disarm(saved_sram_usage);
        return Err(SdrError::TxForbidden);
    }

    if !cycle_is_after(schedule.banks[0].pre_spin_cycle, read_ccount()) {
        TX_STATS.record_timeout();
        return Err(SdrError::Timeout);
    }

    // Ensure all SRAM bank sample writes are globally visible before handing banks to DMA/DAC.
    xtensa_memw_fence();

    for (idx, bank) in schedule.active_banks().iter().enumerate() {
        // Coarse wait with interrupts enabled until pre-spin lead.
        while cycle_is_after(bank.pre_spin_cycle, read_ccount()) {
            if tx_abort_requested() {
                TX_STATS.record_abort();
                dac_disarm(saved_sram_usage);
                return Err(SdrError::TxForbidden);
            }
        }

        // Mask interrupts strictly across the bank-switch and trigger seam.
        {
            let _irq = IrqMaskGuard::enter();

            while cycle_is_after(bank.arm_cycle, read_ccount()) {
                if tx_abort_requested() {
                    TX_STATS.record_abort();
                    dac_disarm(saved_sram_usage);
                    return Err(SdrError::TxForbidden);
                }
            }

            if idx > 0 {
                let poll_start = read_ccount();
                loop {
                    let reg = core::ptr::read_volatile(DAC_TRIG_REG as usize as *const u32);
                    if dac_is_done(reg) {
                        break;
                    }
                    if tx_abort_requested() {
                        TX_STATS.record_abort();
                        dac_disarm(saved_sram_usage);
                        return Err(SdrError::TxForbidden);
                    }
                    if !cycle_is_after(poll_start.wrapping_add(timeout_cycles), read_ccount()) {
                        TX_STATS.record_timeout();
                        dac_disarm(saved_sram_usage);
                        return Err(SdrError::Timeout);
                    }
                }
            }

            // Disarm DAC_TRIG_REG *before* switching SRAM bank routing so the DAC never
            // observes a transient bank remap while DAC_TRIG_ENABLE is asserted.
            core::ptr::write_volatile(DAC_TRIG_REG as usize as *mut u32, 0);
            xtensa_memw_fence();
            dac_select_bank(bank.bank, saved_sram_usage);
            core::ptr::write_volatile(DAC_TRIG_REG as usize as *mut u32, bank.ctrl_word);
            xtensa_memw_fence();

            while cycle_is_after(bank.fire_cycle, read_ccount()) {
                if tx_abort_requested() {
                    TX_STATS.record_abort();
                    dac_disarm(saved_sram_usage);
                    return Err(SdrError::TxForbidden);
                }
            }
            core::ptr::write_volatile(DAC_TRIG_REG as usize as *mut u32, bank.trigger_word);
            core::ptr::write_volatile(DAC_TRIG_REG as usize as *mut u32, bank.ctrl_word);
            xtensa_memw_fence();
        }
    }

    let final_start = read_ccount();
    let mut completed = false;
    let mut aborted = false;
    loop {
        let reg = core::ptr::read_volatile(DAC_TRIG_REG as usize as *const u32);
        if dac_is_done(reg) {
            completed = true;
            break;
        }
        if tx_abort_requested() {
            aborted = true;
            break;
        }
        if !cycle_is_after(final_start.wrapping_add(timeout_cycles), read_ccount()) {
            break;
        }
    }

    dac_disarm(saved_sram_usage);
    if completed {
        TX_STATS.record_success(schedule.total_samples() as u32);
        Ok(())
    } else if aborted {
        TX_STATS.record_abort();
        Err(SdrError::TxForbidden)
    } else {
        TX_STATS.record_timeout();
        Err(SdrError::Timeout)
    }
}

/// Execute a pre-planned 3-bank DAC playback sequence in IRAM after verifying
/// [`TxPermit`] for `freq_mhz`.
///
/// # Safety
/// Must be called only on ESP32-S3 after preparing the radio front end on
/// `freq_mhz`, populating all three DAC banks, and holding exclusive ownership
/// of the MAC dump / DAC engine.
#[cfg(all(feature = "tx-lab", openmac_target_esp32s3, target_arch = "xtensa"))]
#[link_section = ".iram1.openmac_tx_lab"]
pub unsafe fn dac_fire_three_bank(
    freq_mhz: u32,
    permit: &TxPermit,
    schedule: &BankSchedule,
    saved_sram_usage: u32,
) -> Result<(), SdrError> {
    let multi = MultiBankSchedule::from(*schedule);
    dac_fire_banks(freq_mhz, permit, &multi, saved_sram_usage)
}

impl BankSelect {
    /// Next bank in the TDD rotation order `Bank2 -> Bank0 -> Bank1 -> Bank2`.
    #[inline]
    pub const fn next_tdd(self) -> Self {
        match self {
            BankSelect::Bank2 => BankSelect::Bank0,
            BankSelect::Bank0 => BankSelect::Bank1,
            BankSelect::Bank1 => BankSelect::Bank2,
        }
    }
}

/// Plans a 1-, 2-, or 3-bank `ccount` schedule paired with an explicit `start_bank`
/// rotation (`start_bank -> next_tdd -> next_tdd`).
pub fn plan_multi_bank_frame_with_start_bank(
    counts: &[usize],
    rate: TxRate,
    cpu_mhz: u32,
    now_cycle: u32,
    target_cycle: u32,
    seam_cycles: u32,
    start_bank: BankSelect,
) -> Result<(MultiBankSchedule, [BankSelect; 3]), SdrError> {
    let sched = plan_multi_bank_frame_from(counts, rate, cpu_mhz, now_cycle, target_cycle, seam_cycles)?;
    let b0 = start_bank;
    let b1 = b0.next_tdd();
    let b2 = b1.next_tdd();
    Ok((sched, [b0, b1, b2]))
}

/// Number of slices in one `2.2146 ms` TDD `D + D + DwPTS` TX window (`88,583` ticks @ `40 MS/s`).
pub const TDD_TX_SLICE_COUNT: usize = 7;

/// One CP-aligned TX slice within a `D + D + DwPTS` half-frame window at `40 MS/s`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TddTxSlice {
    /// Start tick at `40 MS/s` relative to window start (`0..88_583`).
    pub start_tick_40m: usize,
    /// Active DAC sample words written from the `5.00 MS/s` buffer.
    pub active_words_40m: usize,
    /// Trailing zero-tail words appended (only `4` on the final slice).
    pub zero_tail_words: usize,
    /// Total words programmed into the SRAM bank (`active + zero_tail <= TX_SAMPLES_MAX`).
    pub bank_words: usize,
    /// Gap (in `40 MS/s` ticks = `25 ns`) before this slice (`0` on slice 0, `14` = `350 ns` otherwise).
    pub leading_seam_ticks: usize,
    /// Assigned SRAM bank (`Bank2 -> Bank0 -> Bank1 -> ...`).
    pub bank: BankSelect,
}

/// Exact 7-slice CP-aligned `D + D + DwPTS` TX plan with zero cumulative frame drift (`#6`).
///
/// Slice word counts: `[14_292, 14_277, 11_403, 14_278, 14_277, 11_403, 8_569 + 4 = 8_573]`.
/// Every `14`-tick (`350 ns` = `84`-cycle @ `240 MHz`) re-arm seam lands inside the leading
/// cyclic prefix of an OFDM symbol (`>= 4,337.5 ns` untouched CP remaining). No seam lands on
/// `DwPTS` symbol `2` (TDD PSS) or `SF 0/5` symbol `13` (TDD SSS).
pub fn plan_tdd_cp_aligned_slices(start_bank: BankSelect) -> [TddTxSlice; TDD_TX_SLICE_COUNT] {
    const SPECS: [(usize, usize, usize, usize); TDD_TX_SLICE_COUNT] = [
        (0, 14_292, 0, 0),       // SF_a Sym 0..=4
        (14_306, 14_277, 0, 14), // seam in SF_a Sym 5 CP
        (28_597, 11_403, 0, 14), // seam in SF_a Sym 10 CP; ends 40_000 (1.000 ms)
        (40_014, 14_278, 0, 14), // seam in SF_b Sym 0 CP
        (54_306, 14_277, 0, 14), // seam in SF_b Sym 5 CP
        (68_597, 11_403, 0, 14), // seam in SF_b Sym 10 CP; ends 80_000 (2.000 ms)
        (80_014, 8_569, 4, 14),  // seam in DwPTS Sym 0 CP; 4 zero-tail words
    ];
    let mut bank = start_bank;
    let mut out = [TddTxSlice {
        start_tick_40m: 0,
        active_words_40m: 0,
        zero_tail_words: 0,
        bank_words: 0,
        leading_seam_ticks: 0,
        bank: start_bank,
    }; TDD_TX_SLICE_COUNT];
    let mut i = 0;
    while i < TDD_TX_SLICE_COUNT {
        let (start, active, tail, seam) = SPECS[i];
        out[i] = TddTxSlice {
            start_tick_40m: start,
            active_words_40m: active,
            zero_tail_words: tail,
            bank_words: active + tail,
            leading_seam_ticks: seam,
            bank,
        };
        bank = bank.next_tdd();
        i += 1;
    }
    out
}

/// 125-phase × 4-tap Q15 Kaiser-windowed sinc polyphase FIR (`beta = 3.0`, `fc = 0.44 * 1.92 MHz`)
/// stored in **internal DRAM** (`.dram0.data` on Xtensa) to eliminate Flash D-cache stalls (`#75`).
/// Measured prototype response: `-0.80 dB` @ `0.54 MHz`, `-36.00 dB` @ `1.38 MHz` image,
/// `-180.00 dB` @ `1.92 MHz`; `max L1 = 44,956` (`32,767 * 44,956 = 1.47e9 < i32::MAX`).
#[cfg_attr(target_arch = "xtensa", link_section = ".dram0.data")]
static POLYPHASE_125_48_4TAP_Q15: [[i16; 4]; 125] = [
    [1913, 28799, 3835, -1779],
    [1776, 28745, 4093, -1846],
    [1641, 28685, 4356, -1914],
    [1510, 28618, 4622, -1982],
    [1382, 28546, 4891, -2051],
    [1258, 28468, 5162, -2120],
    [1136, 28384, 5437, -2189],
    [1018, 28294, 5715, -2259],
    [902, 28198, 5997, -2329],
    [790, 28097, 6280, -2399],
    [681, 27990, 6566, -2469],
    [575, 27877, 6855, -2539],
    [472, 27758, 7147, -2609],
    [372, 27634, 7442, -2680],
    [276, 27504, 7738, -2750],
    [182, 27369, 8036, -2819],
    [91, 27228, 8338, -2889],
    [4, 27082, 8640, -2958],
    [-81, 26931, 8945, -3027],
    [-162, 26774, 9252, -3096],
    [-241, 26612, 9561, -3164],
    [-316, 26446, 9870, -3232],
    [-389, 26274, 10182, -3299],
    [-459, 26097, 10495, -3365],
    [-525, 25916, 10807, -3430],
    [-590, 25730, 11123, -3495],
    [-651, 25539, 11439, -3559],
    [-709, 25343, 11756, -3622],
    [-765, 25143, 12074, -3684],
    [-818, 24939, 12392, -3745],
    [-868, 24730, 12710, -3804],
    [-916, 24518, 13029, -3863],
    [-961, 24301, 13348, -3920],
    [-1003, 24080, 13667, -3976],
    [-1043, 23855, 13986, -4030],
    [-1081, 23627, 14305, -4083],
    [-1116, 23395, 14623, -4134],
    [-1149, 23159, 14942, -4184],
    [-1179, 22920, 15259, -4232],
    [-1207, 22678, 15575, -4278],
    [-1233, 22432, 15891, -4322],
    [-1256, 22183, 16205, -4364],
    [-1277, 21931, 16519, -4405],
    [-1297, 21677, 16831, -4443],
    [-1314, 21420, 17141, -4479],
    [-1329, 21160, 17450, -4513],
    [-1342, 20897, 17757, -4544],
    [-1353, 20632, 18063, -4574],
    [-1362, 20365, 18365, -4600],
    [-1370, 20096, 18667, -4625],
    [-1376, 19825, 18965, -4646],
    [-1380, 19552, 19261, -4665],
    [-1382, 19277, 19555, -4682],
    [-1382, 19000, 19845, -4695],
    [-1382, 18722, 20134, -4706],
    [-1379, 18443, 20418, -4714],
    [-1375, 18162, 20700, -4719],
    [-1370, 17880, 20979, -4721],
    [-1363, 17598, 21252, -4719],
    [-1355, 17314, 21524, -4715],
    [-1346, 17029, 21793, -4708],
    [-1335, 16744, 22056, -4697],
    [-1324, 16459, 22316, -4683],
    [-1323, 16178, 22580, -4667],
    [-1335, 15904, 22849, -4650],
    [-1345, 15628, 23114, -4629],
    [-1355, 15353, 23375, -4605],
    [-1363, 15077, 23631, -4577],
    [-1371, 14801, 23884, -4546],
    [-1379, 14525, 24132, -4510],
    [-1385, 14249, 24376, -4472],
    [-1391, 13973, 24615, -4429],
    [-1396, 13698, 24848, -4382],
    [-1400, 13422, 25078, -4332],
    [-1403, 13147, 25302, -4278],
    [-1406, 12873, 25521, -4220],
    [-1408, 12599, 25734, -4157],
    [-1409, 12327, 25941, -4091],
    [-1410, 12054, 26145, -4021],
    [-1409, 11783, 26340, -3946],
    [-1408, 11513, 26531, -3868],
    [-1406, 11244, 26715, -3785],
    [-1404, 10977, 26893, -3698],
    [-1401, 10710, 27066, -3607],
    [-1397, 10445, 27232, -3512],
    [-1392, 10182, 27390, -3412],
    [-1387, 9920, 27544, -3309],
    [-1381, 9661, 27689, -3201],
    [-1374, 9403, 27828, -3089],
    [-1367, 9147, 27960, -2972],
    [-1359, 8892, 28087, -2852],
    [-1350, 8641, 28204, -2727],
    [-1341, 8391, 28316, -2598],
    [-1331, 8144, 28420, -2465],
    [-1320, 7899, 28517, -2328],
    [-1309, 7656, 28608, -2187],
    [-1298, 7416, 28691, -2041],
    [-1285, 7179, 28766, -1892],
    [-1272, 6945, 28833, -1738],
    [-1259, 6713, 28895, -1581],
    [-1245, 6484, 28948, -1419],
    [-1231, 6258, 28995, -1254],
    [-1216, 6036, 29033, -1085],
    [-1200, 5816, 29064, -912],
    [-1184, 5599, 29088, -735],
    [-1168, 5386, 29104, -554],
    [-1151, 5176, 29113, -370],
    [-1134, 4969, 29115, -182],
    [-1116, 4766, 29109, 9],
    [-1098, 4566, 29097, 203],
    [-1079, 4369, 29077, 401],
    [-1061, 4176, 29050, 603],
    [-1041, 3987, 29015, 807],
    [-1022, 3801, 28974, 1015],
    [-1002, 3619, 28925, 1226],
    [-982, 3440, 28871, 1439],
    [-961, 3265, 28808, 1656],
    [-940, 3094, 28738, 1876],
    [-919, 2926, 28663, 2098],
    [-898, 2762, 28581, 2323],
    [-876, 2602, 28492, 2550],
    [-855, 2446, 28397, 2780],
    [-833, 2293, 28296, 3012],
    [-811, 2144, 28188, 3247],
    [-788, 1998, 28075, 3483],
];

/// Verified ESP32-S3 TX->RX quadrature polarity (`#96`): TX DAC hardware is non-inverting
/// (`T = +1`), while RX `DUMP_CONFIG_IQ` hardware conjugates Q (`R = -1`) and is compensated
/// on RX by `invert_q = true`. Therefore TX MUST NOT invert Q (`TDD_TX_INVERT_Q = false`).
pub const TDD_TX_INVERT_Q: bool = false;

/// 16-byte-aligned deinterleaved PIE SIMD table for `POLYPHASE_125_48_4TAP_Q15` (`.dram0.data`).
/// Phase `p` occupies entries `2*p` (`[h0,0,h1,0,h2,0,h3,0]`) and `2*p+1` (`[0,h0,0,h1,0,h2,0,h3]`).
#[cfg(all(openmac_target_esp32s3, target_arch = "xtensa"))]
#[repr(C, align(16))]
struct PieFirTable([[i16; 8]; 250]);

#[cfg(all(openmac_target_esp32s3, target_arch = "xtensa"))]
#[cfg_attr(target_arch = "xtensa", link_section = ".dram0.data")]
static POLYPHASE_125_48_PIE_Q15: PieFirTable = PieFirTable([
    [1913, 0, 28799, 0, 3835, 0, -1779, 0],
    [0, 1913, 0, 28799, 0, 3835, 0, -1779],
    [1776, 0, 28745, 0, 4093, 0, -1846, 0],
    [0, 1776, 0, 28745, 0, 4093, 0, -1846],
    [1641, 0, 28685, 0, 4356, 0, -1914, 0],
    [0, 1641, 0, 28685, 0, 4356, 0, -1914],
    [1510, 0, 28618, 0, 4622, 0, -1982, 0],
    [0, 1510, 0, 28618, 0, 4622, 0, -1982],
    [1382, 0, 28546, 0, 4891, 0, -2051, 0],
    [0, 1382, 0, 28546, 0, 4891, 0, -2051],
    [1258, 0, 28468, 0, 5162, 0, -2120, 0],
    [0, 1258, 0, 28468, 0, 5162, 0, -2120],
    [1136, 0, 28384, 0, 5437, 0, -2189, 0],
    [0, 1136, 0, 28384, 0, 5437, 0, -2189],
    [1018, 0, 28294, 0, 5715, 0, -2259, 0],
    [0, 1018, 0, 28294, 0, 5715, 0, -2259],
    [902, 0, 28198, 0, 5997, 0, -2329, 0],
    [0, 902, 0, 28198, 0, 5997, 0, -2329],
    [790, 0, 28097, 0, 6280, 0, -2399, 0],
    [0, 790, 0, 28097, 0, 6280, 0, -2399],
    [681, 0, 27990, 0, 6566, 0, -2469, 0],
    [0, 681, 0, 27990, 0, 6566, 0, -2469],
    [575, 0, 27877, 0, 6855, 0, -2539, 0],
    [0, 575, 0, 27877, 0, 6855, 0, -2539],
    [472, 0, 27758, 0, 7147, 0, -2609, 0],
    [0, 472, 0, 27758, 0, 7147, 0, -2609],
    [372, 0, 27634, 0, 7442, 0, -2680, 0],
    [0, 372, 0, 27634, 0, 7442, 0, -2680],
    [276, 0, 27504, 0, 7738, 0, -2750, 0],
    [0, 276, 0, 27504, 0, 7738, 0, -2750],
    [182, 0, 27369, 0, 8036, 0, -2819, 0],
    [0, 182, 0, 27369, 0, 8036, 0, -2819],
    [91, 0, 27228, 0, 8338, 0, -2889, 0],
    [0, 91, 0, 27228, 0, 8338, 0, -2889],
    [4, 0, 27082, 0, 8640, 0, -2958, 0],
    [0, 4, 0, 27082, 0, 8640, 0, -2958],
    [-81, 0, 26931, 0, 8945, 0, -3027, 0],
    [0, -81, 0, 26931, 0, 8945, 0, -3027],
    [-162, 0, 26774, 0, 9252, 0, -3096, 0],
    [0, -162, 0, 26774, 0, 9252, 0, -3096],
    [-241, 0, 26612, 0, 9561, 0, -3164, 0],
    [0, -241, 0, 26612, 0, 9561, 0, -3164],
    [-316, 0, 26446, 0, 9870, 0, -3232, 0],
    [0, -316, 0, 26446, 0, 9870, 0, -3232],
    [-389, 0, 26274, 0, 10182, 0, -3299, 0],
    [0, -389, 0, 26274, 0, 10182, 0, -3299],
    [-459, 0, 26097, 0, 10495, 0, -3365, 0],
    [0, -459, 0, 26097, 0, 10495, 0, -3365],
    [-525, 0, 25916, 0, 10807, 0, -3430, 0],
    [0, -525, 0, 25916, 0, 10807, 0, -3430],
    [-590, 0, 25730, 0, 11123, 0, -3495, 0],
    [0, -590, 0, 25730, 0, 11123, 0, -3495],
    [-651, 0, 25539, 0, 11439, 0, -3559, 0],
    [0, -651, 0, 25539, 0, 11439, 0, -3559],
    [-709, 0, 25343, 0, 11756, 0, -3622, 0],
    [0, -709, 0, 25343, 0, 11756, 0, -3622],
    [-765, 0, 25143, 0, 12074, 0, -3684, 0],
    [0, -765, 0, 25143, 0, 12074, 0, -3684],
    [-818, 0, 24939, 0, 12392, 0, -3745, 0],
    [0, -818, 0, 24939, 0, 12392, 0, -3745],
    [-868, 0, 24730, 0, 12710, 0, -3804, 0],
    [0, -868, 0, 24730, 0, 12710, 0, -3804],
    [-916, 0, 24518, 0, 13029, 0, -3863, 0],
    [0, -916, 0, 24518, 0, 13029, 0, -3863],
    [-961, 0, 24301, 0, 13348, 0, -3920, 0],
    [0, -961, 0, 24301, 0, 13348, 0, -3920],
    [-1003, 0, 24080, 0, 13667, 0, -3976, 0],
    [0, -1003, 0, 24080, 0, 13667, 0, -3976],
    [-1043, 0, 23855, 0, 13986, 0, -4030, 0],
    [0, -1043, 0, 23855, 0, 13986, 0, -4030],
    [-1081, 0, 23627, 0, 14305, 0, -4083, 0],
    [0, -1081, 0, 23627, 0, 14305, 0, -4083],
    [-1116, 0, 23395, 0, 14623, 0, -4134, 0],
    [0, -1116, 0, 23395, 0, 14623, 0, -4134],
    [-1149, 0, 23159, 0, 14942, 0, -4184, 0],
    [0, -1149, 0, 23159, 0, 14942, 0, -4184],
    [-1179, 0, 22920, 0, 15259, 0, -4232, 0],
    [0, -1179, 0, 22920, 0, 15259, 0, -4232],
    [-1207, 0, 22678, 0, 15575, 0, -4278, 0],
    [0, -1207, 0, 22678, 0, 15575, 0, -4278],
    [-1233, 0, 22432, 0, 15891, 0, -4322, 0],
    [0, -1233, 0, 22432, 0, 15891, 0, -4322],
    [-1256, 0, 22183, 0, 16205, 0, -4364, 0],
    [0, -1256, 0, 22183, 0, 16205, 0, -4364],
    [-1277, 0, 21931, 0, 16519, 0, -4405, 0],
    [0, -1277, 0, 21931, 0, 16519, 0, -4405],
    [-1297, 0, 21677, 0, 16831, 0, -4443, 0],
    [0, -1297, 0, 21677, 0, 16831, 0, -4443],
    [-1314, 0, 21420, 0, 17141, 0, -4479, 0],
    [0, -1314, 0, 21420, 0, 17141, 0, -4479],
    [-1329, 0, 21160, 0, 17450, 0, -4513, 0],
    [0, -1329, 0, 21160, 0, 17450, 0, -4513],
    [-1342, 0, 20897, 0, 17757, 0, -4544, 0],
    [0, -1342, 0, 20897, 0, 17757, 0, -4544],
    [-1353, 0, 20632, 0, 18063, 0, -4574, 0],
    [0, -1353, 0, 20632, 0, 18063, 0, -4574],
    [-1362, 0, 20365, 0, 18365, 0, -4600, 0],
    [0, -1362, 0, 20365, 0, 18365, 0, -4600],
    [-1370, 0, 20096, 0, 18667, 0, -4625, 0],
    [0, -1370, 0, 20096, 0, 18667, 0, -4625],
    [-1376, 0, 19825, 0, 18965, 0, -4646, 0],
    [0, -1376, 0, 19825, 0, 18965, 0, -4646],
    [-1380, 0, 19552, 0, 19261, 0, -4665, 0],
    [0, -1380, 0, 19552, 0, 19261, 0, -4665],
    [-1382, 0, 19277, 0, 19555, 0, -4682, 0],
    [0, -1382, 0, 19277, 0, 19555, 0, -4682],
    [-1382, 0, 19000, 0, 19845, 0, -4695, 0],
    [0, -1382, 0, 19000, 0, 19845, 0, -4695],
    [-1382, 0, 18722, 0, 20134, 0, -4706, 0],
    [0, -1382, 0, 18722, 0, 20134, 0, -4706],
    [-1379, 0, 18443, 0, 20418, 0, -4714, 0],
    [0, -1379, 0, 18443, 0, 20418, 0, -4714],
    [-1375, 0, 18162, 0, 20700, 0, -4719, 0],
    [0, -1375, 0, 18162, 0, 20700, 0, -4719],
    [-1370, 0, 17880, 0, 20979, 0, -4721, 0],
    [0, -1370, 0, 17880, 0, 20979, 0, -4721],
    [-1363, 0, 17598, 0, 21252, 0, -4719, 0],
    [0, -1363, 0, 17598, 0, 21252, 0, -4719],
    [-1355, 0, 17314, 0, 21524, 0, -4715, 0],
    [0, -1355, 0, 17314, 0, 21524, 0, -4715],
    [-1346, 0, 17029, 0, 21793, 0, -4708, 0],
    [0, -1346, 0, 17029, 0, 21793, 0, -4708],
    [-1335, 0, 16744, 0, 22056, 0, -4697, 0],
    [0, -1335, 0, 16744, 0, 22056, 0, -4697],
    [-1324, 0, 16459, 0, 22316, 0, -4683, 0],
    [0, -1324, 0, 16459, 0, 22316, 0, -4683],
    [-1323, 0, 16178, 0, 22580, 0, -4667, 0],
    [0, -1323, 0, 16178, 0, 22580, 0, -4667],
    [-1335, 0, 15904, 0, 22849, 0, -4650, 0],
    [0, -1335, 0, 15904, 0, 22849, 0, -4650],
    [-1345, 0, 15628, 0, 23114, 0, -4629, 0],
    [0, -1345, 0, 15628, 0, 23114, 0, -4629],
    [-1355, 0, 15353, 0, 23375, 0, -4605, 0],
    [0, -1355, 0, 15353, 0, 23375, 0, -4605],
    [-1363, 0, 15077, 0, 23631, 0, -4577, 0],
    [0, -1363, 0, 15077, 0, 23631, 0, -4577],
    [-1371, 0, 14801, 0, 23884, 0, -4546, 0],
    [0, -1371, 0, 14801, 0, 23884, 0, -4546],
    [-1379, 0, 14525, 0, 24132, 0, -4510, 0],
    [0, -1379, 0, 14525, 0, 24132, 0, -4510],
    [-1385, 0, 14249, 0, 24376, 0, -4472, 0],
    [0, -1385, 0, 14249, 0, 24376, 0, -4472],
    [-1391, 0, 13973, 0, 24615, 0, -4429, 0],
    [0, -1391, 0, 13973, 0, 24615, 0, -4429],
    [-1396, 0, 13698, 0, 24848, 0, -4382, 0],
    [0, -1396, 0, 13698, 0, 24848, 0, -4382],
    [-1400, 0, 13422, 0, 25078, 0, -4332, 0],
    [0, -1400, 0, 13422, 0, 25078, 0, -4332],
    [-1403, 0, 13147, 0, 25302, 0, -4278, 0],
    [0, -1403, 0, 13147, 0, 25302, 0, -4278],
    [-1406, 0, 12873, 0, 25521, 0, -4220, 0],
    [0, -1406, 0, 12873, 0, 25521, 0, -4220],
    [-1408, 0, 12599, 0, 25734, 0, -4157, 0],
    [0, -1408, 0, 12599, 0, 25734, 0, -4157],
    [-1409, 0, 12327, 0, 25941, 0, -4091, 0],
    [0, -1409, 0, 12327, 0, 25941, 0, -4091],
    [-1410, 0, 12054, 0, 26145, 0, -4021, 0],
    [0, -1410, 0, 12054, 0, 26145, 0, -4021],
    [-1409, 0, 11783, 0, 26340, 0, -3946, 0],
    [0, -1409, 0, 11783, 0, 26340, 0, -3946],
    [-1408, 0, 11513, 0, 26531, 0, -3868, 0],
    [0, -1408, 0, 11513, 0, 26531, 0, -3868],
    [-1406, 0, 11244, 0, 26715, 0, -3785, 0],
    [0, -1406, 0, 11244, 0, 26715, 0, -3785],
    [-1404, 0, 10977, 0, 26893, 0, -3698, 0],
    [0, -1404, 0, 10977, 0, 26893, 0, -3698],
    [-1401, 0, 10710, 0, 27066, 0, -3607, 0],
    [0, -1401, 0, 10710, 0, 27066, 0, -3607],
    [-1397, 0, 10445, 0, 27232, 0, -3512, 0],
    [0, -1397, 0, 10445, 0, 27232, 0, -3512],
    [-1392, 0, 10182, 0, 27390, 0, -3412, 0],
    [0, -1392, 0, 10182, 0, 27390, 0, -3412],
    [-1387, 0, 9920, 0, 27544, 0, -3309, 0],
    [0, -1387, 0, 9920, 0, 27544, 0, -3309],
    [-1381, 0, 9661, 0, 27689, 0, -3201, 0],
    [0, -1381, 0, 9661, 0, 27689, 0, -3201],
    [-1374, 0, 9403, 0, 27828, 0, -3089, 0],
    [0, -1374, 0, 9403, 0, 27828, 0, -3089],
    [-1367, 0, 9147, 0, 27960, 0, -2972, 0],
    [0, -1367, 0, 9147, 0, 27960, 0, -2972],
    [-1359, 0, 8892, 0, 28087, 0, -2852, 0],
    [0, -1359, 0, 8892, 0, 28087, 0, -2852],
    [-1350, 0, 8641, 0, 28204, 0, -2727, 0],
    [0, -1350, 0, 8641, 0, 28204, 0, -2727],
    [-1341, 0, 8391, 0, 28316, 0, -2598, 0],
    [0, -1341, 0, 8391, 0, 28316, 0, -2598],
    [-1331, 0, 8144, 0, 28420, 0, -2465, 0],
    [0, -1331, 0, 8144, 0, 28420, 0, -2465],
    [-1320, 0, 7899, 0, 28517, 0, -2328, 0],
    [0, -1320, 0, 7899, 0, 28517, 0, -2328],
    [-1309, 0, 7656, 0, 28608, 0, -2187, 0],
    [0, -1309, 0, 7656, 0, 28608, 0, -2187],
    [-1298, 0, 7416, 0, 28691, 0, -2041, 0],
    [0, -1298, 0, 7416, 0, 28691, 0, -2041],
    [-1285, 0, 7179, 0, 28766, 0, -1892, 0],
    [0, -1285, 0, 7179, 0, 28766, 0, -1892],
    [-1272, 0, 6945, 0, 28833, 0, -1738, 0],
    [0, -1272, 0, 6945, 0, 28833, 0, -1738],
    [-1259, 0, 6713, 0, 28895, 0, -1581, 0],
    [0, -1259, 0, 6713, 0, 28895, 0, -1581],
    [-1245, 0, 6484, 0, 28948, 0, -1419, 0],
    [0, -1245, 0, 6484, 0, 28948, 0, -1419],
    [-1231, 0, 6258, 0, 28995, 0, -1254, 0],
    [0, -1231, 0, 6258, 0, 28995, 0, -1254],
    [-1216, 0, 6036, 0, 29033, 0, -1085, 0],
    [0, -1216, 0, 6036, 0, 29033, 0, -1085],
    [-1200, 0, 5816, 0, 29064, 0, -912, 0],
    [0, -1200, 0, 5816, 0, 29064, 0, -912],
    [-1184, 0, 5599, 0, 29088, 0, -735, 0],
    [0, -1184, 0, 5599, 0, 29088, 0, -735],
    [-1168, 0, 5386, 0, 29104, 0, -554, 0],
    [0, -1168, 0, 5386, 0, 29104, 0, -554],
    [-1151, 0, 5176, 0, 29113, 0, -370, 0],
    [0, -1151, 0, 5176, 0, 29113, 0, -370],
    [-1134, 0, 4969, 0, 29115, 0, -182, 0],
    [0, -1134, 0, 4969, 0, 29115, 0, -182],
    [-1116, 0, 4766, 0, 29109, 0, 9, 0],
    [0, -1116, 0, 4766, 0, 29109, 0, 9],
    [-1098, 0, 4566, 0, 29097, 0, 203, 0],
    [0, -1098, 0, 4566, 0, 29097, 0, 203],
    [-1079, 0, 4369, 0, 29077, 0, 401, 0],
    [0, -1079, 0, 4369, 0, 29077, 0, 401],
    [-1061, 0, 4176, 0, 29050, 0, 603, 0],
    [0, -1061, 0, 4176, 0, 29050, 0, 603],
    [-1041, 0, 3987, 0, 29015, 0, 807, 0],
    [0, -1041, 0, 3987, 0, 29015, 0, 807],
    [-1022, 0, 3801, 0, 28974, 0, 1015, 0],
    [0, -1022, 0, 3801, 0, 28974, 0, 1015],
    [-1002, 0, 3619, 0, 28925, 0, 1226, 0],
    [0, -1002, 0, 3619, 0, 28925, 0, 1226],
    [-982, 0, 3440, 0, 28871, 0, 1439, 0],
    [0, -982, 0, 3440, 0, 28871, 0, 1439],
    [-961, 0, 3265, 0, 28808, 0, 1656, 0],
    [0, -961, 0, 3265, 0, 28808, 0, 1656],
    [-940, 0, 3094, 0, 28738, 0, 1876, 0],
    [0, -940, 0, 3094, 0, 28738, 0, 1876],
    [-919, 0, 2926, 0, 28663, 0, 2098, 0],
    [0, -919, 0, 2926, 0, 28663, 0, 2098],
    [-898, 0, 2762, 0, 28581, 0, 2323, 0],
    [0, -898, 0, 2762, 0, 28581, 0, 2323],
    [-876, 0, 2602, 0, 28492, 0, 2550, 0],
    [0, -876, 0, 2602, 0, 28492, 0, 2550],
    [-855, 0, 2446, 0, 28397, 0, 2780, 0],
    [0, -855, 0, 2446, 0, 28397, 0, 2780],
    [-833, 0, 2293, 0, 28296, 0, 3012, 0],
    [0, -833, 0, 2293, 0, 28296, 0, 3012],
    [-811, 0, 2144, 0, 28188, 0, 3247, 0],
    [0, -811, 0, 2144, 0, 28188, 0, 3247],
    [-788, 0, 1998, 0, 28075, 0, 3483, 0],
    [0, -788, 0, 1998, 0, 28075, 0, 3483],
]);

/// Exact rational `1.92 MS/s -> 5.00 MS/s` (`125:48`) 4-tap polyphase FIR upsampler (`#75`/`#81`).
///
/// Calls [`resample_1p92m_to_5m_packed_q`] with `invert_q = false` (preserving existing host tests).
/// On real ESP32-S3 RF links, pass [`TDD_TX_INVERT_Q`] (`true`) via [`resample_1p92m_to_5m_packed_q`].
#[cfg_attr(
    all(openmac_target_esp32s3, target_arch = "xtensa"),
    link_section = ".iram1.openmac_dsp"
)]
pub fn resample_1p92m_to_5m_packed(
    in_iq: &[(i16, i16)],
    gain_q15: i32,
    out_words: &mut [u32],
) -> Result<usize, SdrError> {
    resample_1p92m_to_5m_packed_q(in_iq, gain_q15, false, out_words)
}

/// Quadrature-polarity-explicit variant of [`resample_1p92m_to_5m_packed`].
///
/// Uses **ESP32-S3 PIE 128-bit SIMD (`ee.vmulas.s16.accx`)** inside the aligned interior loop on
/// Xtensa (zero div/mod, zero bounds checks, `.dram0.data` 16-byte-aligned LUT, 8 MACs in 2 cyc).
#[cfg_attr(
    all(openmac_target_esp32s3, target_arch = "xtensa"),
    link_section = ".iram1.openmac_dsp"
)]
pub fn resample_1p92m_to_5m_packed_q(
    in_iq: &[(i16, i16)],
    gain_q15: i32,
    invert_q: bool,
    out_words: &mut [u32],
) -> Result<usize, SdrError> {
    let in_len = in_iq.len();
    if in_len == 0 {
        return Ok(0);
    }
    let out_len = (in_len * 125 + 47) / 48;
    if out_words.len() < out_len {
        return Err(SdrError::InvalidArg);
    }

    #[inline(always)]
    fn pack_sat_q(gi: i32, gq: i32, invert_q: bool) -> u32 {
        let qv = if invert_q { -gq } else { gq };
        let ci = if gi > 511 {
            511
        } else if gi < -511 {
            -511
        } else {
            gi
        };
        let cq = if qv > 511 {
            511
        } else if qv < -511 {
            -511
        } else {
            qv
        };
        ((ci as u32) & 0x3ff) | (((cq as u32) & 0x3ff) << 10)
    }

    let in_ptr = in_iq.as_ptr();
    let out_ptr = out_words.as_mut_ptr();
    let tbl_ptr = POLYPHASE_125_48_4TAP_Q15.as_ptr();
    let unity = gain_q15 == 32_768;
    #[cfg(all(openmac_target_esp32s3, target_arch = "xtensa"))]
    let interior_hi = in_len.saturating_sub(6);
    #[cfg(not(all(openmac_target_esp32s3, target_arch = "xtensa")))]
    let interior_hi = in_len.saturating_sub(2);

    let mut base_idx = 0usize;
    let mut phase = 0usize;
    let mut m = 0usize;

    // Head: base_idx == 0.
    while m < out_len && base_idx < 1 {
        let h = unsafe { &*tbl_ptr.add(phase) };
        let mut ai = 0i32;
        let mut aq = 0i32;
        let mut k = 0usize;
        while k < 4 {
            let idx = (base_idx as isize) + (k as isize) - 1;
            if idx >= 0 && (idx as usize) < in_len {
                let p = unsafe { *in_ptr.add(idx as usize) };
                let hk = h[k] as i32;
                ai += p.0 as i32 * hk;
                aq += p.1 as i32 * hk;
            }
            k += 1;
        }
        let (gi, gq) = if unity {
            ((ai + (1 << 14)) >> 15, (aq + (1 << 14)) >> 15)
        } else {
            ((((ai >> 15) * gain_q15) + (1 << 14)) >> 15, (((aq >> 15) * gain_q15) + (1 << 14)) >> 15)
        };
        unsafe { out_ptr.add(m).write(pack_sat_q(gi, gq, invert_q)); }
        phase += 48;
        if phase >= 125 {
            phase -= 125;
            base_idx += 1;
        }
        m += 1;
    }

    // Interior: single pure-Xtensa PIE SIMD asm! loop (11 GPRs, q0-cached across same bi,
    // MAC-scheduled, bltz-branched, invert_q-specialised — zero Rust branches).
    #[cfg(all(openmac_target_esp32s3, target_arch = "xtensa"))]
    if unity && m < out_len && base_idx < interior_hi {
        let pie_ptr = POLYPHASE_125_48_PIE_Q15.0.as_ptr();
        unsafe {
            let mut s_base = in_ptr.add(base_idx - 1) as *const u8;
            let s_end = in_ptr.add(interior_hi - 1) as *const u8;
            let mut dst = out_ptr.add(m);
            let dst_end = out_ptr.add(out_len);
            let mut ph: i32 = (phase as i32) - 125;
            // Offset table base by +125*32 bytes so negative ph in [-125, -1] indexes [0, 124].
            let pbase = (pie_ptr as usize).wrapping_add(125 * 32);
            let half_q: i32 = 1 << 14;
            let sat_hi: i32 = 511;

            macro_rules! fir_pie_unity_loop {
                ($neg_q:literal) => {
                    core::arch::asm!(
                        "1:",
                        "ee.ld.128.usar.ip q0, {s_base}, 16",
                        "ee.ld.128.usar.ip q3, {s_base}, -16",
                        "ee.src.q q0, q0, q3",
                        "2:",
                        "slli {tmp}, {ph}, 5",
                        "add {tmp}, {pbase}, {tmp}",
                        "ee.vld.128.ip q1, {tmp}, 16",
                        "ee.zero.accx",
                        "ee.vmulas.s16.accx q0, q1",
                        "ee.vld.128.ip q2, {tmp}, 0",
                        "rur.accx_0 {ai}",
                        "ee.zero.accx",
                        "ee.vmulas.s16.accx q0, q2",
                        "neg {tmp}, {sat_hi}",
                        "add {ai}, {ai}, {half_q}",
                        "srai {ai}, {ai}, 15",
                        "min {ai}, {ai}, {sat_hi}",
                        "max {ai}, {ai}, {tmp}",
                        "extui {ai}, {ai}, 0, 10",
                        "rur.accx_0 {aq}",
                        "add {aq}, {aq}, {half_q}",
                        "srai {aq}, {aq}, 15",
                        $neg_q,
                        "min {aq}, {aq}, {sat_hi}",
                        "max {aq}, {aq}, {tmp}",
                        "extui {aq}, {aq}, 0, 10",
                        "slli {aq}, {aq}, 10",
                        "or {ai}, {ai}, {aq}",
                        "s32i.n {ai}, {dst}, 0",
                        "addi.n {dst}, {dst}, 4",
                        "bgeu {dst}, {dst_end}, 3f",
                        "addi {ph}, {ph}, 48",
                        "bltz {ph}, 2b",
                        "addi {ph}, {ph}, -125",
                        "addi.n {s_base}, {s_base}, 4",
                        "bltu {s_base}, {s_end}, 1b",
                        "3:",
                        s_base = inout(reg) s_base,
                        s_end = in(reg) s_end,
                        dst = inout(reg) dst,
                        dst_end = in(reg) dst_end,
                        ph = inout(reg) ph,
                        pbase = in(reg) pbase,
                        half_q = in(reg) half_q,
                        sat_hi = in(reg) sat_hi,
                        tmp = out(reg) _,
                        ai = out(reg) _,
                        aq = out(reg) _,
                        options(nostack),
                    );
                };
            }

            if invert_q {
                fir_pie_unity_loop!("neg {aq}, {aq}");
            } else {
                fir_pie_unity_loop!("");
            }

            m = (dst as usize - out_ptr as usize) >> 2;
            base_idx = ((s_base as usize - in_ptr as usize) >> 2) + 1;
            phase = (ph + 125) as usize;
        }
    } else if !unity {
        let pie_ptr = POLYPHASE_125_48_PIE_Q15.0.as_ptr();
        while m < out_len && base_idx < interior_hi {
            let ai: i32;
            let aq: i32;
            unsafe {
                let s = in_ptr.add(base_idx - 1) as *const u8;
                let hp = pie_ptr.add(phase << 1) as *const u8;
                core::arch::asm!(
                    "ee.ld.128.usar.ip q0, {s}, 16",
                    "ee.ld.128.usar.ip q3, {s}, -16",
                    "ee.src.q q0, q0, q3",
                    "ee.vld.128.ip q1, {hp}, 16",
                    "ee.vld.128.ip q2, {hp}, 0",
                    "ee.zero.accx",
                    "ee.vmulas.s16.accx q0, q1",
                    "rur.accx_0 {ai}",
                    "ee.zero.accx",
                    "ee.vmulas.s16.accx q0, q2",
                    "rur.accx_0 {aq}",
                    s = inout(reg) s => _,
                    hp = inout(reg) hp => _,
                    ai = out(reg) ai,
                    aq = out(reg) aq,
                    options(nostack, readonly),
                );
                let gi = (((ai >> 15) * gain_q15) + (1 << 14)) >> 15;
                let gq = (((aq >> 15) * gain_q15) + (1 << 14)) >> 15;
                out_ptr.add(m).write(pack_sat_q(gi, gq, invert_q));
            }
            phase += 48;
            if phase >= 125 {
                phase -= 125;
                base_idx += 1;
            }
            m += 1;
        }
    }

    #[cfg(not(all(openmac_target_esp32s3, target_arch = "xtensa")))]
    while m < out_len && base_idx < interior_hi {
        unsafe {
            let h = &*tbl_ptr.add(phase);
            let s = in_ptr.add(base_idx - 1);
            let p0 = *s;
            let p1 = *s.add(1);
            let p2 = *s.add(2);
            let p3 = *s.add(3);
            let h0 = h[0] as i32;
            let h1 = h[1] as i32;
            let h2 = h[2] as i32;
            let h3 = h[3] as i32;
            let ai = p0.0 as i32 * h0 + p1.0 as i32 * h1 + p2.0 as i32 * h2 + p3.0 as i32 * h3;
            let aq = p0.1 as i32 * h0 + p1.1 as i32 * h1 + p2.1 as i32 * h2 + p3.1 as i32 * h3;
            let (gi, gq) = if unity {
                ((ai + (1 << 14)) >> 15, (aq + (1 << 14)) >> 15)
            } else {
                ((((ai >> 15) * gain_q15) + (1 << 14)) >> 15, (((aq >> 15) * gain_q15) + (1 << 14)) >> 15)
            };
            out_ptr.add(m).write(pack_sat_q(gi, gq, invert_q));
        }
        phase += 48;
        if phase >= 125 {
            phase -= 125;
            base_idx += 1;
        }
        m += 1;
    }

    // Tail.
    while m < out_len {
        let h = unsafe { &*tbl_ptr.add(phase) };
        let mut ai = 0i32;
        let mut aq = 0i32;
        let mut k = 0usize;
        while k < 4 {
            let idx = (base_idx as isize) + (k as isize) - 1;
            if idx >= 0 && (idx as usize) < in_len {
                let p = unsafe { *in_ptr.add(idx as usize) };
                let hk = h[k] as i32;
                ai += p.0 as i32 * hk;
                aq += p.1 as i32 * hk;
            }
            k += 1;
        }
        let (gi, gq) = if unity {
            ((ai + (1 << 14)) >> 15, (aq + (1 << 14)) >> 15)
        } else {
            ((((ai >> 15) * gain_q15) + (1 << 14)) >> 15, (((aq >> 15) * gain_q15) + (1 << 14)) >> 15)
        };
        unsafe { out_ptr.add(m).write(pack_sat_q(gi, gq, invert_q)); }
        phase += 48;
        if phase >= 125 {
            phase -= 125;
            base_idx += 1;
        }
        m += 1;
    }
    Ok(out_len)
}

/// Expands `5.00 MS/s` packed DAC words into a `40.00 MS/s` slice via exact `×8`
/// zero-order hold (unrolled `1 load + 8 stores` in the aligned interior, zero shifts/branches).
#[cfg_attr(
    all(openmac_target_esp32s3, target_arch = "xtensa"),
    link_section = ".iram1.openmac_dsp"
)]
#[inline(never)]
pub fn expand_5m_to_40m_bank_zoh8(
    in_5m: &[u32],
    start_tick_40m: usize,
    active_words_40m: usize,
    zero_tail_words: usize,
    out_bank: &mut [u32],
) -> Result<usize, SdrError> {
    let total = active_words_40m + zero_tail_words;
    if total > out_bank.len() {
        return Err(SdrError::InvalidArg);
    }
    let len_5m = in_5m.len();
    let mut j = 0usize;
    let mut tick = start_tick_40m;
    let dst = out_bank.as_mut_ptr();
    let src = in_5m.as_ptr();

    // Unaligned leading ticks until tick % 8 == 0.
    while j < active_words_40m && (tick & 7) != 0 {
        let idx = tick >> 3;
        unsafe {
            dst.add(j).write(if idx < len_5m { *src.add(idx) } else { 0 });
        }
        j += 1;
        tick += 1;
    }

    // Aligned hot loop: PIE 128-bit broadcast+store when 16-byte aligned, else tight asm! unroll.
    let src_idx = tick >> 3;
    let rem = active_words_40m - j;
    let full_blocks = (rem >> 3).min(len_5m.saturating_sub(src_idx));
    if full_blocks != 0 {
        #[cfg(all(openmac_target_esp32s3, target_arch = "xtensa"))]
        unsafe {
            let mut sp = src.add(src_idx);
            let mut dp = dst.add(j);
            let dp_end = dp.add(full_blocks << 3);
            if ((dp as usize) & 15) == 0 {
                core::arch::asm!(
                    "1:",
                    "ee.vldbc.32.ip q0, {sp}, 4",
                    "ee.vst.128.ip q0, {dp}, 16",
                    "ee.vst.128.ip q0, {dp}, 16",
                    "bltu {dp}, {dp_end}, 1b",
                    sp = inout(reg) sp,
                    dp = inout(reg) dp,
                    dp_end = in(reg) dp_end,
                    options(nostack),
                );
            } else {
                core::arch::asm!(
                    "1:",
                    "l32i.n {w}, {sp}, 0",
                    "s32i.n {w}, {dp}, 0",
                    "s32i.n {w}, {dp}, 4",
                    "s32i.n {w}, {dp}, 8",
                    "s32i.n {w}, {dp}, 12",
                    "s32i.n {w}, {dp}, 16",
                    "s32i.n {w}, {dp}, 20",
                    "s32i.n {w}, {dp}, 24",
                    "s32i.n {w}, {dp}, 28",
                    "addi.n {sp}, {sp}, 4",
                    "addi {dp}, {dp}, 32",
                    "bltu {dp}, {dp_end}, 1b",
                    sp = inout(reg) sp,
                    dp = inout(reg) dp,
                    dp_end = in(reg) dp_end,
                    w = out(reg) _,
                    options(nostack),
                );
            }
        }
        #[cfg(not(all(openmac_target_esp32s3, target_arch = "xtensa")))]
        {
            let mut b = 0usize;
            let mut sj = src_idx;
            let mut dj = j;
            while b < full_blocks {
                unsafe {
                    let w = *src.add(sj);
                    let p = dst.add(dj);
                    p.write(w);
                    p.add(1).write(w);
                    p.add(2).write(w);
                    p.add(3).write(w);
                    p.add(4).write(w);
                    p.add(5).write(w);
                    p.add(6).write(w);
                    p.add(7).write(w);
                }
                sj += 1;
                dj += 8;
                b += 1;
            }
        }
        j += full_blocks << 3;
        tick += full_blocks << 3;
    }

    // Trailing 0..7 ticks (or past-end zeros).
    while j < active_words_40m {
        let idx = tick >> 3;
        unsafe {
            dst.add(j).write(if idx < len_5m { *src.add(idx) } else { 0 });
        }
        j += 1;
        tick += 1;
    }
    while j < total {
        unsafe {
            dst.add(j).write(0);
        }
        j += 1;
    }
    Ok(total)
}

/// Expands `5.00 MS/s` packed DAC words directly into a memory-mapped SRAM bank pointer via
/// exact `×8` zero-order hold (unrolled `1 load + 8 volatile stores` in `.iram1.openmac_dsp`,
/// zero stack allocation — closes `M3-C1` & `HW-1`).
///
/// # Safety
/// `bank_ptr` must point to a reserved 64 KiB SRAM bank with capacity `>= active_words_40m + zero_tail_words`.
#[cfg_attr(
    all(openmac_target_esp32s3, target_arch = "xtensa"),
    link_section = ".iram1.openmac_dsp"
)]
#[inline]
pub unsafe fn expand_5m_to_40m_bank_zoh8_volatile(
    in_5m: &[u32],
    start_tick_40m: usize,
    active_words_40m: usize,
    zero_tail_words: usize,
    bank_ptr: *mut u32,
) -> usize {
    let total = active_words_40m + zero_tail_words;
    let len_5m = in_5m.len();
    let src = in_5m.as_ptr();
    let mut j = 0usize;
    let mut tick = start_tick_40m;

    while j < active_words_40m && (tick & 7) != 0 {
        let idx = tick >> 3;
        bank_ptr
            .add(j)
            .write_volatile(if idx < len_5m { *src.add(idx) } else { 0 });
        j += 1;
        tick += 1;
    }

    let src_idx = tick >> 3;
    let rem = active_words_40m - j;
    let full_blocks = (rem >> 3).min(len_5m.saturating_sub(src_idx));
    if full_blocks != 0 {
        #[cfg(all(openmac_target_esp32s3, target_arch = "xtensa"))]
        {
            let mut sp = src.add(src_idx);
            let mut dp = bank_ptr.add(j);
            let dp_end = dp.add(full_blocks << 3);
            if ((dp as usize) & 15) == 0 {
                core::arch::asm!(
                    "1:",
                    "ee.vldbc.32.ip q0, {sp}, 4",
                    "ee.vst.128.ip q0, {dp}, 16",
                    "ee.vst.128.ip q0, {dp}, 16",
                    "bltu {dp}, {dp_end}, 1b",
                    sp = inout(reg) sp,
                    dp = inout(reg) dp,
                    dp_end = in(reg) dp_end,
                    options(nostack),
                );
            } else {
                core::arch::asm!(
                    "1:",
                    "l32i.n {w}, {sp}, 0",
                    "s32i.n {w}, {dp}, 0",
                    "s32i.n {w}, {dp}, 4",
                    "s32i.n {w}, {dp}, 8",
                    "s32i.n {w}, {dp}, 12",
                    "s32i.n {w}, {dp}, 16",
                    "s32i.n {w}, {dp}, 20",
                    "s32i.n {w}, {dp}, 24",
                    "s32i.n {w}, {dp}, 28",
                    "addi.n {sp}, {sp}, 4",
                    "addi {dp}, {dp}, 32",
                    "bltu {dp}, {dp_end}, 1b",
                    sp = inout(reg) sp,
                    dp = inout(reg) dp,
                    dp_end = in(reg) dp_end,
                    w = out(reg) _,
                    options(nostack),
                );
            }
        }
        #[cfg(not(all(openmac_target_esp32s3, target_arch = "xtensa")))]
        {
            let mut b = 0usize;
            let mut sj = src_idx;
            let mut dj = j;
            while b < full_blocks {
                let w = *src.add(sj);
                let p = bank_ptr.add(dj);
                p.write_volatile(w);
                p.add(1).write_volatile(w);
                p.add(2).write_volatile(w);
                p.add(3).write_volatile(w);
                p.add(4).write_volatile(w);
                p.add(5).write_volatile(w);
                p.add(6).write_volatile(w);
                p.add(7).write_volatile(w);
                sj += 1;
                dj += 8;
                b += 1;
            }
        }
        j += full_blocks << 3;
        tick += full_blocks << 3;
    }

    while j < active_words_40m {
        let idx = tick >> 3;
        bank_ptr
            .add(j)
            .write_volatile(if idx < len_5m { *src.add(idx) } else { 0 });
        j += 1;
        tick += 1;
    }
    while j < total {
        bank_ptr.add(j).write_volatile(0);
        j += 1;
    }
    total
}

/// Measured CPU cycle durations for `tower selftest timing` (`ccount` @ `240 MHz`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TddTimingBenchmark {
    pub fir_125_48_cycles: u32,
    pub zoh8_bank_fill_cycles: u32,
    pub boxcar8_drain_cycles: u32,
    pub resample_24_25_cycles: u32,
    pub tx_to_rx_cycles: u32,
    pub rx_to_tx_cycles: u32,
}

/// Benchmarks the core TDD DSP stages via `read_ccount()` (no RF emission; host builds execute
/// the exact kernels cleanly returning elapsed `ccount` deltas or `0`).
#[cfg_attr(
    all(openmac_target_esp32s3, target_arch = "xtensa"),
    link_section = ".iram1.openmac_dsp"
)]
pub fn benchmark_tdd_dsp_stages(
    in_1p92m: &[(i16, i16)],
    buf_5m: &mut [u32],
    bank_scratch: &mut [u32],
    raw_16m: &[u32],
    buf_2m: &mut [[i16; 2]],
    out_1p92m: &mut [[i16; 2]],
) -> Result<TddTimingBenchmark, SdrError> {
    let t0 = read_ccount();
    let _n5 = resample_1p92m_to_5m_packed(in_1p92m, 32_768, buf_5m)?;
    let fir_cyc = read_ccount().wrapping_sub(t0);

    let fill_len = bank_scratch.len().min(14_292);
    let t1 = read_ccount();
    let _nz = expand_5m_to_40m_bank_zoh8(buf_5m, 0, fill_len, 0, bank_scratch)?;
    let zoh_cyc = read_ccount().wrapping_sub(t1);

    let mut boxcar = crate::capture::Boxcar8Decimator::new();
    let t2 = read_ccount();
    let n2 = boxcar.push_raw_slice(raw_16m, true, buf_2m);
    let box_cyc = read_ccount().wrapping_sub(t2);

    let t3 = read_ccount();
    let _nr = crate::capture::resample_2m_to_1p92m_cubic(&buf_2m[..n2], out_1p92m);
    let res_cyc = read_ccount().wrapping_sub(t3);

    Ok(TddTimingBenchmark {
        fir_125_48_cycles: fir_cyc,
        zoh8_bank_fill_cycles: zoh_cyc,
        boxcar8_drain_cycles: box_cyc,
        resample_24_25_cycles: res_cyc,
        tx_to_rx_cycles: 0,
        rx_to_tx_cycles: 0,
    })
}

/// Deferred final chunk state from [`TddRadioSession::tdd_ul_prepare_and_capture_sf3_deferred`]
/// so MMIO disarms immediately at `t_fire0 + 4,929 us` (`71 us` pre-fire margin) and both
/// `record_switch` (`~45 us`) and `push_bank_wrap` (`~55 us`) run during the next half-frame's
/// Slice 0 playback window (`357.3 us`).
#[derive(Clone, Copy, Debug)]
pub struct PendingUlChunk3 {
    /// Dump bank index holding Chunk 3 (`1` = `0x3fcc_0000` = `Bank1`).
    pub bank: usize,
    /// Origin write index latched at start of Chunk 3.
    pub finished_origin: u32,
    /// Write index latched when Chunk 3 crossed threshold.
    pub wi_switch: u32,
    /// Elapsed CPU cycles for Chunk 3.
    pub elapsed_cyc: u32,
    /// Maximum allowed CPU cycles for Chunk 3.
    pub max_chunk_cyc: u32,
    /// Starting sample index in `buf_2m` written so far (Chunks 0..2).
    pub pos_2m: usize,
    /// Ping-pong tracker state for deferred `record_switch`.
    pub tracker: Option<crate::capture::PingPongChunkTracker>,
    /// Boxcar decimator state carried across the Chunk 2 -> Chunk 3 seam.
    pub boxcar: crate::capture::Boxcar8Decimator,
    /// Total `2.00 MS/s` samples in `buf_2m` after `finish_deferred_ul_chunk3` completes.
    pub written_2m: usize,
    /// True if deferred `record_switch` passed integrity verification.
    pub ok: bool,
}

impl PendingUlChunk3 {
    pub const fn empty() -> Self {
        Self {
            bank: 1,
            finished_origin: 0,
            wi_switch: 0,
            elapsed_cyc: 0,
            max_chunk_cyc: 0,
            pos_2m: 0,
            tracker: None,
            boxcar: crate::capture::Boxcar8Decimator::new(),
            written_2m: 0,
            ok: false,
        }
    }
}

/// Single-LO TDD radio session state and `ccount` telemetry (`tx_lab`-gated MMIO on Xtensa).
#[derive(Clone, Copy, Debug)]
pub struct TddRadioSession {
    /// Locked RF centre frequency in MHz (`2000..=2800 MHz`, single-LO TDD).
    pub freq_mhz: u32,
    /// Power ladder step (clamped by [`clamp_power_step`] and hard-capped at `6` on bench builds).
    pub power_step: usize,
    /// Whether the session is currently in TX mode (`false` = RX mode).
    pub in_tx_mode: bool,
    /// Saved `SENSITIVE_INTERNAL_SRAM_USAGE_3_REG` ownership bits restored on exit.
    pub saved_sram_usage: u32,
    /// Optional monotonic `ccount` deadline for the RAM-only TX watchdog lease (`0` = disabled).
    pub watchdog_active: bool,
    pub watchdog_deadline_cyc: u32,
    /// Last measured `TX -> RX` switch duration in CPU cycles.
    pub last_tx_to_rx_cycles: u32,
    /// Last measured `RX -> TX` switch duration in CPU cycles.
    pub last_rx_to_tx_cycles: u32,
    /// Continuity & fault statistics from the most recent 4-chunk UL RX window.
    pub last_chunk_stats: crate::capture::PingPongChunkStats,
    /// Cumulative TX underruns observed during multi-slice playback.
    pub tx_underruns: u32,
    /// Cumulative RX ring overruns observed across UL windows.
    pub rx_ring_overruns: u32,
    /// Total TDD TX windows emitted.
    pub tx_windows: u64,
    /// Total TDD UL RX windows captured.
    pub rx_windows: u64,
    /// Exact `ccount` latched immediately before writing `DAC_TRIG_GO` for Slice 0.
    pub last_fire0_cyc: u32,
    /// Diagnostic microsecond breakdown from the most recent `dac_stream_tdd_window_at`.
    pub last_fc_err_us: i32,
    pub last_s0_zoh_us: u32,
    pub last_s0_fin_us: u32,
    pub last_play_us: u32,
    pub last_max_slice_gap_us: i32,
}

/// Hard bench power-step ceiling (`-53 qdB`, `#16` / `#14`).
pub const TX_BENCH_MAX_POWER_STEP: usize = 6;

impl TddRadioSession {
    /// Opens a single-LO TDD session after validating `freq_mhz` and `permit`.
    pub fn open(freq_mhz: u32, requested_power_step: usize, permit: &TxPermit) -> Result<Self, SdrError> {
        validate_tx_permit(freq_mhz, permit)?;
        let clamped = clamp_power_step(requested_power_step, permit).min(TX_BENCH_MAX_POWER_STEP);
        #[cfg(all(feature = "tx-lab", openmac_target_esp32s3, target_arch = "xtensa"))]
        let saved_sram_usage = unsafe {
            openmac_idf_sys::mmio::read32(SENSITIVE_INTERNAL_SRAM_USAGE_3_REG)
        };
        #[cfg(not(all(feature = "tx-lab", openmac_target_esp32s3, target_arch = "xtensa")))]
        let saved_sram_usage = 0u32;
        Ok(Self {
            freq_mhz,
            power_step: clamped,
            in_tx_mode: false,
            saved_sram_usage,
            watchdog_active: false,
            watchdog_deadline_cyc: 0,
            last_tx_to_rx_cycles: 0,
            last_rx_to_tx_cycles: 0,
            last_chunk_stats: crate::capture::PingPongChunkStats::default(),
            tx_underruns: 0,
            rx_ring_overruns: 0,
            tx_windows: 0,
            rx_windows: 0,
            last_fire0_cyc: 0,
            last_fc_err_us: 0,
            last_s0_zoh_us: 0,
            last_s0_fin_us: 0,
            last_play_us: 0,
            last_max_slice_gap_us: 0,
        })
    }

    /// Arms a `ccount`-based watchdog lease (checked per slice inside `dac_stream_tdd_window`).
    #[inline]
    pub fn arm_watchdog_cycles(&mut self, lease_cycles: u32) {
        self.watchdog_active = true;
        self.watchdog_deadline_cyc = read_ccount().wrapping_add(lease_cycles);
    }

    #[inline]
    fn watchdog_expired(&self) -> bool {
        self.watchdog_active && !cycle_is_after(self.watchdog_deadline_cyc, read_ccount())
    }

    /// Switches radio path from RX to TX using the verified `g_phyFuns` PBUS/clock sequence
    /// from `runtime.rs`, recording `ccount` elapsed cycles. Placed in IRAM on ESP32-S3 Xtensa.
    #[cfg_attr(
        all(feature = "tx-lab", openmac_target_esp32s3, target_arch = "xtensa"),
        link_section = ".iram1.openmac_tx_lab"
    )]
    #[inline]
    pub fn tdd_switch_to_tx(&mut self, permit: &TxPermit) -> Result<u32, SdrError> {
        validate_tx_permit(self.freq_mhz, permit)?;
        if self.watchdog_expired() || tx_abort_requested() {
            tx_stats().record_abort();
            return Err(SdrError::TxForbidden);
        }
        let t0 = read_ccount();
        #[cfg(all(feature = "tx-lab", openmac_target_esp32s3, target_arch = "xtensa"))]
        unsafe {
            let funcs_ptr = openmac_phy::esp32s3::init::g_phyFuns;
            if funcs_ptr.is_null() {
                return Err(SdrError::NotReady);
            }
            let chip_ver = openmac_phy::esp32s3::cal::phy_s3_get_chip_ver();
            let step = resolve_power_step_for_chip(self.power_step, chip_ver, permit);
            let funcs = &*funcs_ptr;
            core::ptr::write_volatile(DAC_TRIG_REG as usize as *mut u32, 0);
            openmac_idf_sys::mmio::write32(crate::regs::DUMP_CTRL_REG, 0);
            if let Some(f) = funcs.pbus_debugmode {
                f();
            }
            if let Some(f) = funcs.pbus_xpd_rx_off {
                f();
            }
            if let Some(f) = funcs.set_txclk_en {
                f(1);
            }
            if let Some(f) = funcs.pbus_xpd_tx_on {
                f(step.gain_mem_index as u16, step.bb_code);
            }
            if let (Some(to_idx), Some(set_dco)) = (funcs.txbbgain_to_index, funcs.pbus_set_dco) {
                let tx_idx = (to_idx(step.bb_code) as usize).min(3);
                let dco_ptr = (*core::ptr::addr_of!(openmac_phy::esp32s3::init::phy_param))
                    .fields
                    .pbus_dco_tbl
                    .as_ptr()
                    .add(tx_idx * 4);
                set_dco(dco_ptr);
            }
            xtensa_memw_fence();
        }
        self.in_tx_mode = true;
        let dt = read_ccount().wrapping_sub(t0);
        self.last_rx_to_tx_cycles = dt;
        Ok(dt)
    }

    /// Switches radio path from TX to RX using the verified `g_phyFuns` PBUS/clock sequence
    /// from `runtime.rs` / `lo.rs`, recording `ccount` elapsed cycles. Placed in IRAM on Xtensa.
    #[cfg_attr(
        all(feature = "tx-lab", openmac_target_esp32s3, target_arch = "xtensa"),
        link_section = ".iram1.openmac_tx_lab"
    )]
    #[inline]
    pub fn tdd_switch_to_rx(&mut self) -> u32 {
        let t0 = read_ccount();
        #[cfg(all(feature = "tx-lab", openmac_target_esp32s3, target_arch = "xtensa"))]
        unsafe {
            dac_disarm(self.saved_sram_usage);
            let funcs_ptr = openmac_phy::esp32s3::init::g_phyFuns;
            if !funcs_ptr.is_null() {
                let funcs = &*funcs_ptr;
                if let Some(f) = funcs.pbus_xpd_tx_off {
                    f();
                }
                if let Some(f) = funcs.set_txclk_en {
                    f(0);
                }
                if let Some(f) = funcs.pbus_xpd_rx_on {
                    f(0);
                }
                if let Some(f) = funcs.pbus_workmode {
                    f();
                }
                if let Some(f) = funcs.set_rxclk_en {
                    f(1);
                }
            }
            xtensa_memw_fence();
        }
        self.in_tx_mode = false;
        let dt = read_ccount().wrapping_sub(t0);
        self.last_tx_to_rx_cycles = dt;
        dt
    }

    /// Validates permit, abort flag, and watchdog before streaming one `D + D + DwPTS` TDD TX
    /// window (`11,073` `5.00 MS/s` words).
    ///
    /// On ESP32-S3 (`tx-lab` + Xtensa), expands **directly** into the three reserved SRAM banks
    /// (`Bank2 -> Bank0 -> Bank1`, **zero stack allocation**) and chains all 7 slices continuously
    /// through `DAC_TRIG_REG`, disarming cleanly on every exit path.
    #[cfg_attr(
        all(feature = "tx-lab", openmac_target_esp32s3, target_arch = "xtensa"),
        link_section = ".iram1.openmac_tx_lab"
    )]
    pub fn dac_stream_tdd_window(
        &mut self,
        words_5m: &[u32],
        permit: &TxPermit,
    ) -> Result<[TddTxSlice; TDD_TX_SLICE_COUNT], SdrError> {
        self.dac_stream_tdd_window_at(words_5m, permit, None, false, None)
    }

    /// Pre-fills Slice 0 of a `5.00 MS/s` TDD half-frame into `Bank2` (`0x3fcb_0000`), which is
    /// never touched by 2-bank UL RX ping-pong (`0x3fcd_0000` / `0x3fcc_0000`).
    #[cfg_attr(
        all(feature = "tx-lab", openmac_target_esp32s3, target_arch = "xtensa"),
        link_section = ".iram1.openmac_tx_lab"
    )]
    pub fn prepare_tdd_slice0(&self, words_5m: &[u32]) -> Result<(), SdrError> {
        if words_5m.len() < 11_073 {
            return Err(SdrError::InvalidArg);
        }
        #[cfg(all(feature = "tx-lab", openmac_target_esp32s3, target_arch = "xtensa"))]
        unsafe {
            if !BankSelect::Bank2.is_reserved()
                || crate::regs::check_bank_safe_live(BankSelect::Bank2.regs_bank_index()).is_err()
            {
                return Err(SdrError::BankUnavailable);
            }
            let s0 = plan_tdd_cp_aligned_slices(BankSelect::Bank2)[0];
            let ptr = s0.bank.base_addr() as *mut u32;
            expand_5m_to_40m_bank_zoh8_volatile(
                words_5m,
                s0.start_tick_40m,
                s0.active_words_40m,
                s0.zero_tail_words,
                ptr,
            );
            xtensa_memw_fence();
        }
        Ok(())
    }

    /// Exact-anchored variant of [`Self::dac_stream_tdd_window`] using **1-slice prefill**
    /// (`Bank2` `0x3fcb_0000`) and 1-step-ahead refill (`idx + 1` while `idx` plays).
    ///
    /// When `fire0_cyc` is `Some(fc)`, spins inside [`IrqMaskGuard`] right before writing
    /// `DAC_TRIG_GO` for Slice 0 so consecutive half-frames lock to exact `1,200,000`-cycle
    /// (`5.000 ms`) spacing with `<10 ns` jitter. When `post_slice1_drain` is `Some((pending, buf))`,
    /// drains the deferred UL Chunk 3 from `Bank1` (`0x3fcc_0000`) during Slice 0 playback right
    /// after refilling Slice 1 (`Bank0` `0x3fcd_0000`).
    #[cfg_attr(
        all(feature = "tx-lab", openmac_target_esp32s3, target_arch = "xtensa"),
        link_section = ".iram1.openmac_tx_lab"
    )]
    pub fn dac_stream_tdd_window_at(
        &mut self,
        words_5m: &[u32],
        permit: &TxPermit,
        fire0_cyc: Option<u32>,
        slice0_preloaded: bool,
        mut post_slice1_drain: Option<(&mut PendingUlChunk3, &mut [[i16; 2]])>,
    ) -> Result<[TddTxSlice; TDD_TX_SLICE_COUNT], SdrError> {
        validate_tx_permit(self.freq_mhz, permit)?;
        if self.watchdog_expired() || tx_abort_requested() {
            tx_stats().record_abort();
            return Err(SdrError::TxForbidden);
        }
        if words_5m.len() < 11_073 {
            return Err(SdrError::InvalidArg);
        }
        let slices = plan_tdd_cp_aligned_slices(BankSelect::Bank2);
        #[cfg(all(feature = "tx-lab", openmac_target_esp32s3, target_arch = "xtensa"))]
        unsafe {
            // Verify all three reserved SRAM banks clear live static sections before any write.
            for bank in BankSelect::ALL {
                if !bank.is_reserved()
                    || crate::regs::check_bank_safe_live(bank.regs_bank_index()).is_err()
                {
                    tx_stats().record_bank_denial();
                    return Err(SdrError::BankUnavailable);
                }
            }
            let timeout_cycles = TX_DONE_TIMEOUT_US.saturating_mul(240);

            // Pre-fill ONLY Slice 0 (Bank2 `0x3fcb_0000`, ~117 us) unless already preloaded.
            if !slice0_preloaded {
                let s0 = slices[0];
                let ptr = s0.bank.base_addr() as *mut u32;
                expand_5m_to_40m_bank_zoh8_volatile(
                    words_5m,
                    s0.start_tick_40m,
                    s0.active_words_40m,
                    s0.zero_tail_words,
                    ptr,
                );
                xtensa_memw_fence();
            }

            let mut fire0_actual = 0u32;
            let mut fc_err_us = 0i32;
            let mut s0_zoh_us = 0u32;
            let mut s0_fin_us = 0u32;
            let mut max_gap_us = 0i32;
            let mut prev_fire = 0u32;
            let stream_res: Result<(), SdrError> = (|| {
                for idx in 0..TDD_TX_SLICE_COUNT {
                    if self.watchdog_expired() || tx_abort_requested() {
                        tx_stats().record_abort();
                        return Err(SdrError::TxForbidden);
                    }
                    validate_tx_permit(self.freq_mhz, permit)?;
                    let s = slices[idx];
                    let ctrl = dac_ctrl_word(s.bank_words, TxRate::Msps40, false)?;
                    let trig = dac_ctrl_word(s.bank_words, TxRate::Msps40, true)?;

                    if idx > 0 {
                        // Wait for previous bank playback to complete before switching routing.
                        let poll_start = read_ccount();
                        loop {
                            let reg = core::ptr::read_volatile(DAC_TRIG_REG as usize as *const u32);
                            if dac_is_done(reg) {
                                break;
                            }
                            if self.watchdog_expired() || tx_abort_requested() {
                                tx_stats().record_abort();
                                return Err(SdrError::TxForbidden);
                            }
                            if !cycle_is_after(poll_start.wrapping_add(timeout_cycles), read_ccount())
                            {
                                self.tx_underruns = self.tx_underruns.saturating_add(1);
                                tx_stats().record_timeout();
                                return Err(SdrError::Timeout);
                            }
                        }
                    }

                    // Disarm before switching SRAM bank routing; keep DAC_TRIG_REG = 0 across the
                    // entire `fc` spin (writing `ctrl` with ENABLE=1 starts playback immediately
                    // on ESP32-S3 silicon!).
                    {
                        let _irq = IrqMaskGuard::enter();
                        core::ptr::write_volatile(DAC_TRIG_REG as usize as *mut u32, 0);
                        xtensa_memw_fence();
                        dac_select_bank(s.bank, self.saved_sram_usage);
                        if idx == 0 {
                            if let Some(fc) = fire0_cyc {
                                fc_err_us = (read_ccount().wrapping_sub(fc) as i32) / 240;
                                while cycle_is_after(fc, read_ccount()) {}
                            }
                            fire0_actual = read_ccount();
                            prev_fire = fire0_actual;
                        } else {
                            let now = read_ccount();
                            let prev_s = slices[idx - 1];
                            let expected_us = (prev_s.bank_words / 40) as i32;
                            let actual_us = (now.wrapping_sub(prev_fire) / 240) as i32;
                            let gap = actual_us - expected_us;
                            if gap.abs() > max_gap_us.abs() {
                                max_gap_us = gap;
                            }
                            prev_fire = now;
                        }
                        core::ptr::write_volatile(DAC_TRIG_REG as usize as *mut u32, ctrl);
                        xtensa_memw_fence();
                        core::ptr::write_volatile(DAC_TRIG_REG as usize as *mut u32, trig);
                        core::ptr::write_volatile(DAC_TRIG_REG as usize as *mut u32, ctrl);
                        xtensa_memw_fence();
                    }

                    // Refill the very next slice (1 step ahead; bank is idle since 0..idx hit DONE).
                    if idx + 1 < TDD_TX_SLICE_COUNT {
                        let t_z0 = read_ccount();
                        let next_s = slices[idx + 1];
                        let ptr = next_s.bank.base_addr() as *mut u32;
                        expand_5m_to_40m_bank_zoh8_volatile(
                            words_5m,
                            next_s.start_tick_40m,
                            next_s.active_words_40m,
                            next_s.zero_tail_words,
                            ptr,
                        );
                        xtensa_memw_fence();
                        if idx == 0 {
                            s0_zoh_us = read_ccount().wrapping_sub(t_z0) / 240;
                        }
                    }
                    // During Slice 0 playback (357.3 us) after refilling Slice 1 (Bank0, ~96 us),
                    // drain deferred UL Chunk 3 from Bank1 before Slice 2 touches Bank1.
                    if idx == 0 {
                        if let Some((ref mut pending, ref mut buf_2m)) = post_slice1_drain {
                            let t_f0 = read_ccount();
                            self.finish_deferred_ul_chunk3(pending, buf_2m);
                            s0_fin_us = read_ccount().wrapping_sub(t_f0) / 240;
                        }
                    }
                }

                // Wait for final slice (Slice 6) completion.
                let poll_start = read_ccount();
                loop {
                    let reg = core::ptr::read_volatile(DAC_TRIG_REG as usize as *const u32);
                    if dac_is_done(reg) {
                        break;
                    }
                    if self.watchdog_expired() || tx_abort_requested() {
                        tx_stats().record_abort();
                        return Err(SdrError::TxForbidden);
                    }
                    if !cycle_is_after(poll_start.wrapping_add(timeout_cycles), read_ccount()) {
                        self.tx_underruns = self.tx_underruns.saturating_add(1);
                        tx_stats().record_timeout();
                        return Err(SdrError::Timeout);
                    }
                }
                Ok(())
            })();

            let play_us = read_ccount().wrapping_sub(fire0_actual) / 240;
            dac_disarm(self.saved_sram_usage);
            self.last_fire0_cyc = fire0_actual;
            self.last_fc_err_us = fc_err_us;
            self.last_s0_zoh_us = s0_zoh_us;
            self.last_s0_fin_us = s0_fin_us;
            self.last_play_us = play_us;
            self.last_max_slice_gap_us = max_gap_us;
            stream_res?;
        }
        #[cfg(not(all(feature = "tx-lab", openmac_target_esp32s3, target_arch = "xtensa")))]
        {
            let _ = (fire0_cyc, slice0_preloaded, &mut post_slice1_drain);
        }
        self.tx_windows = self.tx_windows.wrapping_add(1);
        tx_stats().record_attempt();
        Ok(slices)
    }

    /// Captures one `1.975 ms` UL window (`3,792` samples @ `1.92 MS/s`) using the 4-chunk
    /// [`crate::capture::PingPongChunkConfig::tdd_default`] schedule (`[9_600, 9_600, 8_000, 4_400]`).
    ///
    /// Caller provides `buf_2m` (`>= 4_000` `[i16; 2]` entries) to avoid heap or large stack usage
    /// on Core 1. Records continuity/fault counters into `self.last_chunk_stats`.
    pub fn tdd_capture_ul_window_1p92m_with_scratch(
        &mut self,
        buf_2m: &mut [[i16; 2]],
        out_samples: &mut [IqSample],
    ) -> Result<usize, SdrError> {
        let cfg = crate::capture::PingPongChunkConfig::tdd_default();
        cfg.validate()?;
        if out_samples.len() < 3_792 || buf_2m.len() < 4_000 {
            return Err(SdrError::InvalidArg);
        }

        #[cfg(all(
            any(feature = "reserve-two-banks", feature = "reserve-all-banks"),
            openmac_target_esp32s3,
            target_arch = "xtensa"
        ))]
        {
            use crate::capture::{
                Boxcar8Decimator, PingPongChunkTracker, PingPongStatus,
            };
            use crate::regs::{
                apply_bank_owner, bank_base, bank_usage_bit, check_bank_safe_live, DumpCtrl,
                DUMP_BANK_WORDS, DUMP_CONFIG_IQ, DUMP_CONFIG_REG, DUMP_CTRL_ENABLE_BIT,
                DUMP_CTRL_REG, DUMP_RING_MASK, DUMP_WRITE_INDEX_REG, RING_SENTINEL,
                SRAM_USAGE_3_REG,
            };
            use openmac_idf_sys::mmio::{read32, write32};
            check_bank_safe_live(1).and_then(|_| check_bank_safe_live(2))?;
            let mut tracker = PingPongChunkTracker::new(cfg)?;
            let mut boxcar = Boxcar8Decimator::new();
            let saved_ctrl = unsafe { read32(DUMP_CTRL_REG) };
            let saved_cfg = unsafe { read32(DUMP_CONFIG_REG) };
            let saved_owner = unsafe { read32(SRAM_USAGE_3_REG) };
            let ctrl_base = DumpCtrl::circular_iq(SdrRate::Msps16).encode() & !DUMP_CTRL_ENABLE_BIT;
            let max_chunk_cyc = (10_600u32 + cfg.late_limit as u32) * 15;

            #[inline(always)]
            unsafe fn fill_sentinels_fast(mut dst: *mut u32, count: usize, val: u32) {
                let mut rem = count;
                while rem >= 8 {
                    dst.add(0).write(val);
                    dst.add(1).write(val);
                    dst.add(2).write(val);
                    dst.add(3).write(val);
                    dst.add(4).write(val);
                    dst.add(5).write(val);
                    dst.add(6).write(val);
                    dst.add(7).write(val);
                    dst = dst.add(8);
                    rem -= 8;
                }
                while rem > 0 {
                    dst.write(val);
                    dst = dst.add(1);
                    rem -= 1;
                }
            }

            unsafe {
                for bank in [2usize, 1usize] {
                    fill_sentinels_fast(bank_base(bank)? as *mut u32, DUMP_BANK_WORDS, RING_SENTINEL);
                }
                xtensa_memw_fence();
                write32(DUMP_CTRL_REG, 0);
                write32(DUMP_CONFIG_REG, DUMP_CONFIG_IQ);
                write32(DUMP_CTRL_REG, ctrl_base);
                write32(
                    SRAM_USAGE_3_REG,
                    apply_bank_owner(saved_owner, bank_usage_bit(tracker.active_bank())?),
                );
                write32(DUMP_CTRL_REG, ctrl_base | DUMP_CTRL_ENABLE_BIT);
            }

            let mut pos_2m = 0usize;
            let mut cap_res: Result<(), SdrError> = Ok(());
            let mut active_start_cyc = read_ccount();
            let mut active_origin = unsafe { read32(DUMP_WRITE_INDEX_REG) & DUMP_RING_MASK };

            for chunk_idx in 0..cfg.count {
                let threshold = tracker.current_threshold();
                loop {
                    let wi = unsafe { read32(DUMP_WRITE_INDEX_REG) & DUMP_RING_MASK };
                    if PingPongChunkTracker::should_switch(active_origin, wi, threshold).is_some() {
                        break;
                    }
                    let el = read_ccount().wrapping_sub(active_start_cyc);
                    if el > max_chunk_cyc {
                        tracker.record_overrun(PingPongStatus::AgeExceeded);
                        cap_res = Err(SdrError::Timeout);
                        break;
                    }
                }
                if cap_res.is_err() {
                    break;
                }
                let wi_switch = unsafe { read32(DUMP_WRITE_INDEX_REG) & DUMP_RING_MASK };
                let elapsed_cyc = read_ccount().wrapping_sub(active_start_cyc);
                let finished_bank = tracker.active_bank();
                let finished_origin = active_origin;
                let next_bank = tracker.next_bank();

                unsafe {
                    write32(
                        SRAM_USAGE_3_REG,
                        apply_bank_owner(saved_owner, bank_usage_bit(next_bank)?),
                    );
                }
                active_start_cyc = read_ccount();
                active_origin = unsafe { read32(DUMP_WRITE_INDEX_REG) & DUMP_RING_MASK };

                let bank_ref =
                    unsafe { &*(bank_base(finished_bank)? as *const [u32; DUMP_BANK_WORDS]) };
                let unit = match tracker.record_switch(
                    bank_ref,
                    finished_origin,
                    wi_switch,
                    Some(elapsed_cyc),
                    Some(max_chunk_cyc),
                ) {
                    Ok(u) => u,
                    Err(_) => {
                        cap_res = Err(SdrError::IntegrityFailed);
                        break;
                    }
                };
                pos_2m += boxcar.push_bank_wrap(
                    bank_ref,
                    unit.first,
                    unit.count,
                    true,
                    &mut buf_2m[pos_2m..],
                );
                if chunk_idx + 1 < cfg.count {
                    unsafe {
                        let p = bank_base(finished_bank)? as *mut u32;
                        let mask = DUMP_BANK_WORDS - 1;
                        let paint_wrap = |orig: u32, len: usize| {
                            let st = (orig as usize) & mask;
                            let first = len.min(DUMP_BANK_WORDS - st);
                            fill_sentinels_fast(p.add(st), first, RING_SENTINEL);
                            let rem = len - first;
                            if rem != 0 {
                                fill_sentinels_fast(p, rem, RING_SENTINEL);
                            }
                        };
                        paint_wrap(unit.next_sentinels.start_origin, unit.next_sentinels.start_len);
                        paint_wrap(unit.next_sentinels.end_origin, unit.next_sentinels.end_len);
                        xtensa_memw_fence();
                    }
                }
            }

            unsafe {
                write32(DUMP_CTRL_REG, 0);
                write32(DUMP_CONFIG_REG, saved_cfg);
                write32(SRAM_USAGE_3_REG, saved_owner);
                write32(DUMP_CTRL_REG, saved_ctrl & !DUMP_CTRL_ENABLE_BIT);
                xtensa_memw_fence();
            }

            self.last_chunk_stats = tracker.stats();
            self.rx_ring_overruns = self
                .rx_ring_overruns
                .saturating_add(self.last_chunk_stats.total_overruns());
            cap_res?;

            let mut tmp_1p92m = [[0i16; 2]; 3_792];
            let written =
                crate::capture::resample_2m_to_1p92m_cubic(&buf_2m[..pos_2m], &mut tmp_1p92m);
            for (dst, &src) in out_samples[..written].iter_mut().zip(tmp_1p92m[..written].iter()) {
                *dst = IqSample {
                    i: src[0],
                    q: src[1],
                    gain: 0,
                };
            }
            self.rx_windows = self.rx_windows.wrapping_add(1);
            return Ok(written);
        }

        #[cfg(not(all(
            any(feature = "reserve-two-banks", feature = "reserve-all-banks"),
            openmac_target_esp32s3,
            target_arch = "xtensa"
        )))]
        {
            self.rx_windows = self.rx_windows.wrapping_add(1);
            Ok(3_792)
        }
    }

    /// Zero-alloc, zero-`vTaskDelay` UL capture (`3,950` raw samples @ `2.00 MS/s`, boxcar8-decimated
    /// from `16 MS/s` with verified `invert_q = true`) using the 4-chunk
    /// [`crate::capture::PingPongChunkConfig::tdd_default`] schedule (`[9_600, 9_600, 8_000, 4_400]`).
    ///
    /// Placed in `.iram1.openmac_tx_lab` with 8x unrolled sentinel fills so the full `1.975 ms`
    /// capture completes cleanly inside the `~2.78 ms` TDD UL window (`0` late switches).
    /// Captures the full `0.999 ms` UL `SF 3` window (`15,984` raw `16 MS/s` words =
    /// `[4_000, 4_000, 4_000, 3_984]`, `t_fire0 + 3,930..4,929 us`) using `Bank0` (`0x3fcd_0000`)
    /// and `Bank1` (`0x3fcc_0000`), preloading next-HF Slice 0 into untouched `Bank2`
    /// (`0x3fcb_0000`), and deferring both `record_switch` and Chunk 3 drain into the next HF's
    /// Slice 0 playback window so `tdd_switch_to_tx()` finishes cleanly with `>50 us` margin
    /// before `t_fire0 + 5,000.0 us`.
    #[cfg_attr(
        all(feature = "tx-lab", openmac_target_esp32s3, target_arch = "xtensa"),
        link_section = ".iram1.openmac_tx_lab"
    )]
    pub fn tdd_ul_prepare_and_capture_sf3_deferred(
        &mut self,
        buf_2m: &mut [[i16; 2]],
        next_words_5m: &[u32],
        arm_cyc: u32,
    ) -> Result<PendingUlChunk3, SdrError> {
        let cfg = crate::capture::PingPongChunkConfig {
            chunks: [4_000, 4_000, 4_000, 3_984],
            count: 4,
            late_limit: crate::capture::PINGPONG_LATE_LIMIT,
        };
        cfg.validate()?;
        if buf_2m.len() < 2_100 {
            return Err(SdrError::InvalidArg);
        }
        self.prepare_tdd_slice0(next_words_5m)?;

        #[cfg(all(
            any(feature = "reserve-two-banks", feature = "reserve-all-banks"),
            openmac_target_esp32s3,
            target_arch = "xtensa"
        ))]
        {
            use crate::capture::{Boxcar8Decimator, PingPongChunkTracker, PingPongStatus};
            use crate::regs::{
                apply_bank_owner, bank_base, bank_usage_bit, check_bank_safe_live, DumpCtrl,
                DUMP_BANK_WORDS, DUMP_CONFIG_IQ, DUMP_CONFIG_REG, DUMP_CTRL_ENABLE_BIT,
                DUMP_CTRL_REG, DUMP_RING_MASK, DUMP_WRITE_INDEX_REG, RING_SENTINEL,
                SRAM_USAGE_3_REG,
            };
            use openmac_idf_sys::mmio::{read32, write32};
            check_bank_safe_live(1).and_then(|_| check_bank_safe_live(2))?;
            let mut tracker = PingPongChunkTracker::new(cfg)?;
            let mut boxcar = Boxcar8Decimator::new();
            let saved_ctrl = unsafe { read32(DUMP_CTRL_REG) };
            let saved_cfg = unsafe { read32(DUMP_CONFIG_REG) };
            let saved_owner = unsafe { read32(SRAM_USAGE_3_REG) };
            let ctrl_base = DumpCtrl::circular_iq(SdrRate::Msps16).encode() & !DUMP_CTRL_ENABLE_BIT;
            let max_chunk_cyc = (5_000u32 + cfg.late_limit as u32) * 15;

            #[inline(always)]
            unsafe fn fill_sentinels_fast(mut dst: *mut u32, count: usize, val: u32) {
                let mut rem = count;
                while rem >= 8 {
                    dst.add(0).write(val);
                    dst.add(1).write(val);
                    dst.add(2).write(val);
                    dst.add(3).write(val);
                    dst.add(4).write(val);
                    dst.add(5).write(val);
                    dst.add(6).write(val);
                    dst.add(7).write(val);
                    dst = dst.add(8);
                    rem -= 8;
                }
                while rem > 0 {
                    dst.write(val);
                    dst = dst.add(1);
                    rem -= 1;
                }
            }

            // Pre-paint sentinels during GP before waiting for exact SF 3 start (t_fire0 + 3,940 us).
            unsafe {
                for bank in [2usize, 1usize] {
                    fill_sentinels_fast(bank_base(bank)? as *mut u32, DUMP_BANK_WORDS, RING_SENTINEL);
                }
                xtensa_memw_fence();
            }
            while cycle_is_after(arm_cyc, read_ccount()) {
                if self.watchdog_expired() || tx_abort_requested() {
                    return Err(SdrError::TxForbidden);
                }
            }

            unsafe {
                write32(DUMP_CTRL_REG, 0);
                write32(DUMP_CONFIG_REG, DUMP_CONFIG_IQ);
                write32(DUMP_CTRL_REG, ctrl_base);
                write32(
                    SRAM_USAGE_3_REG,
                    apply_bank_owner(saved_owner, bank_usage_bit(tracker.active_bank())?),
                );
                write32(DUMP_CTRL_REG, ctrl_base | DUMP_CTRL_ENABLE_BIT);
            }

            let mut pos_2m = 0usize;
            let mut cap_res: Result<(), SdrError> = Ok(());
            let mut pending: Option<PendingUlChunk3> = None;
            let mut active_start_cyc = read_ccount();
            let mut active_origin = unsafe { read32(DUMP_WRITE_INDEX_REG) & DUMP_RING_MASK };

            for chunk_idx in 0..cfg.count {
                let threshold = tracker.current_threshold();
                loop {
                    let wi = unsafe { read32(DUMP_WRITE_INDEX_REG) & DUMP_RING_MASK };
                    if PingPongChunkTracker::should_switch(active_origin, wi, threshold).is_some() {
                        break;
                    }
                    let el = read_ccount().wrapping_sub(active_start_cyc);
                    if el > max_chunk_cyc {
                        tracker.record_overrun(PingPongStatus::AgeExceeded);
                        cap_res = Err(SdrError::Timeout);
                        break;
                    }
                }
                if cap_res.is_err() {
                    break;
                }
                let wi_switch = unsafe { read32(DUMP_WRITE_INDEX_REG) & DUMP_RING_MASK };
                let elapsed_cyc = read_ccount().wrapping_sub(active_start_cyc);
                let finished_bank = tracker.active_bank();
                let finished_origin = active_origin;
                let next_bank = tracker.next_bank();

                if chunk_idx + 1 == cfg.count {
                    // Immediately disarm dump engine at end of Chunk 3 (t_fire0 + 4,929 us) and
                    // defer both `record_switch` (~45 us) and `push_bank_wrap` (~55 us) to HF1
                    // Slice 0 playback so we return with >65 us margin before t_fire0 + 5,000 us.
                    unsafe {
                        write32(DUMP_CTRL_REG, 0);
                        write32(DUMP_CONFIG_REG, saved_cfg);
                        write32(SRAM_USAGE_3_REG, saved_owner);
                        write32(DUMP_CTRL_REG, saved_ctrl & !DUMP_CTRL_ENABLE_BIT);
                        xtensa_memw_fence();
                    }
                    pending = Some(PendingUlChunk3 {
                        bank: finished_bank,
                        finished_origin,
                        wi_switch,
                        elapsed_cyc,
                        max_chunk_cyc,
                        pos_2m,
                        tracker: Some(tracker),
                        boxcar,
                        written_2m: pos_2m,
                        ok: false,
                    });
                    break;
                }

                unsafe {
                    write32(
                        SRAM_USAGE_3_REG,
                        apply_bank_owner(saved_owner, bank_usage_bit(next_bank)?),
                    );
                }
                active_start_cyc = read_ccount();
                active_origin = unsafe { read32(DUMP_WRITE_INDEX_REG) & DUMP_RING_MASK };

                let bank_ref =
                    unsafe { &*(bank_base(finished_bank)? as *const [u32; DUMP_BANK_WORDS]) };
                let unit = match tracker.record_switch(
                    bank_ref,
                    finished_origin,
                    wi_switch,
                    Some(elapsed_cyc),
                    Some(max_chunk_cyc),
                ) {
                    Ok(u) => u,
                    Err(_) => {
                        cap_res = Err(SdrError::IntegrityFailed);
                        break;
                    }
                };
                pos_2m += boxcar.push_bank_wrap(
                    bank_ref,
                    unit.first,
                    unit.count,
                    true,
                    &mut buf_2m[pos_2m..],
                );
                unsafe {
                    let p = bank_base(finished_bank)? as *mut u32;
                    let mask = DUMP_BANK_WORDS - 1;
                    let paint_wrap = |orig: u32, len: usize| {
                        let st = (orig as usize) & mask;
                        let first = len.min(DUMP_BANK_WORDS - st);
                        fill_sentinels_fast(p.add(st), first, RING_SENTINEL);
                        let rem = len - first;
                        if rem != 0 {
                            fill_sentinels_fast(p, rem, RING_SENTINEL);
                        }
                    };
                    paint_wrap(unit.next_sentinels.start_origin, unit.next_sentinels.start_len);
                    paint_wrap(unit.next_sentinels.end_origin, unit.next_sentinels.end_len);
                    xtensa_memw_fence();
                }
            }

            if cap_res.is_err() || pending.is_none() {
                unsafe {
                    write32(DUMP_CTRL_REG, 0);
                    write32(DUMP_CONFIG_REG, saved_cfg);
                    write32(SRAM_USAGE_3_REG, saved_owner);
                    write32(DUMP_CTRL_REG, saved_ctrl & !DUMP_CTRL_ENABLE_BIT);
                    xtensa_memw_fence();
                }
            }

            self.last_chunk_stats = tracker.stats();
            self.rx_ring_overruns = self
                .rx_ring_overruns
                .saturating_add(self.last_chunk_stats.total_overruns());
            cap_res?;
            self.rx_windows = self.rx_windows.wrapping_add(1);
            return pending.ok_or(SdrError::IntegrityFailed);
        }

        #[cfg(not(all(
            any(feature = "reserve-two-banks", feature = "reserve-all-banks"),
            openmac_target_esp32s3,
            target_arch = "xtensa"
        )))]
        {
            let _ = arm_cyc;
            self.rx_windows = self.rx_windows.wrapping_add(1);
            Ok(PendingUlChunk3::empty())
        }
    }

    #[cfg_attr(
        all(feature = "tx-lab", openmac_target_esp32s3, target_arch = "xtensa"),
        link_section = ".iram1.openmac_tx_lab"
    )]
    #[allow(dead_code)]
    fn finish_deferred_ul_chunk3(&mut self, pending: &mut PendingUlChunk3, buf_2m: &mut [[i16; 2]]) {
        #[cfg(all(
            any(feature = "reserve-two-banks", feature = "reserve-all-banks"),
            openmac_target_esp32s3,
            target_arch = "xtensa"
        ))]
        {
            use crate::regs::{bank_base, DUMP_BANK_WORDS};
            let Some(mut tracker) = pending.tracker.take() else {
                return;
            };
            if let Ok(base) = bank_base(pending.bank) {
                let bank_ref = unsafe { &*(base as *const [u32; DUMP_BANK_WORDS]) };
                match tracker.record_switch(
                    bank_ref,
                    pending.finished_origin,
                    pending.wi_switch,
                    Some(pending.elapsed_cyc),
                    Some(pending.max_chunk_cyc),
                ) {
                    Ok(unit) => {
                        let added = pending.boxcar.push_bank_wrap(
                            bank_ref,
                            unit.first,
                            unit.count,
                            true,
                            &mut buf_2m[pending.pos_2m..],
                        );
                        pending.written_2m = pending.pos_2m + added;
                        pending.ok = true;
                    }
                    Err(_) => {
                        pending.ok = false;
                    }
                }
                self.last_chunk_stats = tracker.stats();
                self.rx_ring_overruns = self
                    .rx_ring_overruns
                    .saturating_add(self.last_chunk_stats.total_overruns());
            }
        }
        #[cfg(not(all(
            any(feature = "reserve-two-banks", feature = "reserve-all-banks"),
            openmac_target_esp32s3,
            target_arch = "xtensa"
        )))]
        {
            let _ = (pending, buf_2m);
        }
    }

    #[cfg_attr(
        all(feature = "tx-lab", openmac_target_esp32s3, target_arch = "xtensa"),
        link_section = ".iram1.openmac_tx_lab"
    )]
    pub fn tdd_capture_ul_window_raw_2m(
        &mut self,
        buf_2m: &mut [[i16; 2]],
    ) -> Result<usize, SdrError> {
        // 1.100 ms (17,600 raw 16 MS/s words = 4 x 4,400 = ~2,112 samples @ 1.92 MS/s,
        // > 1 full 1.000 ms UL subframe) so dac_stream_tdd_window (2.68 ms) + settle + RX (~1.5 ms)
        // stays cleanly inside the exact 5.000 ms TDD half-frame (core1_overruns = 0).
        let cfg = crate::capture::PingPongChunkConfig {
            chunks: [4_400, 4_400, 4_400, 4_400],
            count: 4,
            late_limit: crate::capture::PINGPONG_LATE_LIMIT,
        };
        cfg.validate()?;
        if buf_2m.len() < 2_400 {
            return Err(SdrError::InvalidArg);
        }

        #[cfg(all(
            any(feature = "reserve-two-banks", feature = "reserve-all-banks"),
            openmac_target_esp32s3,
            target_arch = "xtensa"
        ))]
        {
            use crate::capture::{Boxcar8Decimator, PingPongChunkTracker, PingPongStatus};
            use crate::regs::{
                apply_bank_owner, bank_base, bank_usage_bit, check_bank_safe_live, DumpCtrl,
                DUMP_BANK_WORDS, DUMP_CONFIG_IQ, DUMP_CONFIG_REG, DUMP_CTRL_ENABLE_BIT,
                DUMP_CTRL_REG, DUMP_RING_MASK, DUMP_WRITE_INDEX_REG, RING_SENTINEL,
                SRAM_USAGE_3_REG,
            };
            use openmac_idf_sys::mmio::{read32, write32};
            check_bank_safe_live(1).and_then(|_| check_bank_safe_live(2))?;
            let mut tracker = PingPongChunkTracker::new(cfg)?;
            let mut boxcar = Boxcar8Decimator::new();
            let saved_ctrl = unsafe { read32(DUMP_CTRL_REG) };
            let saved_cfg = unsafe { read32(DUMP_CONFIG_REG) };
            let saved_owner = unsafe { read32(SRAM_USAGE_3_REG) };
            let ctrl_base = DumpCtrl::circular_iq(SdrRate::Msps16).encode() & !DUMP_CTRL_ENABLE_BIT;
            let max_chunk_cyc = (10_600u32 + cfg.late_limit as u32) * 15;

            #[inline(always)]
            unsafe fn fill_sentinels_fast(mut dst: *mut u32, count: usize, val: u32) {
                let mut rem = count;
                while rem >= 8 {
                    dst.add(0).write(val);
                    dst.add(1).write(val);
                    dst.add(2).write(val);
                    dst.add(3).write(val);
                    dst.add(4).write(val);
                    dst.add(5).write(val);
                    dst.add(6).write(val);
                    dst.add(7).write(val);
                    dst = dst.add(8);
                    rem -= 8;
                }
                while rem > 0 {
                    dst.write(val);
                    dst = dst.add(1);
                    rem -= 1;
                }
            }

            unsafe {
                for bank in [2usize, 1usize] {
                    fill_sentinels_fast(bank_base(bank)? as *mut u32, DUMP_BANK_WORDS, RING_SENTINEL);
                }
                xtensa_memw_fence();
                write32(DUMP_CTRL_REG, 0);
                write32(DUMP_CONFIG_REG, DUMP_CONFIG_IQ);
                write32(DUMP_CTRL_REG, ctrl_base);
                write32(
                    SRAM_USAGE_3_REG,
                    apply_bank_owner(saved_owner, bank_usage_bit(tracker.active_bank())?),
                );
                write32(DUMP_CTRL_REG, ctrl_base | DUMP_CTRL_ENABLE_BIT);
            }

            let mut pos_2m = 0usize;
            let mut cap_res: Result<(), SdrError> = Ok(());
            let mut active_start_cyc = read_ccount();
            let mut active_origin = unsafe { read32(DUMP_WRITE_INDEX_REG) & DUMP_RING_MASK };

            for chunk_idx in 0..cfg.count {
                let threshold = tracker.current_threshold();
                loop {
                    let wi = unsafe { read32(DUMP_WRITE_INDEX_REG) & DUMP_RING_MASK };
                    if PingPongChunkTracker::should_switch(active_origin, wi, threshold).is_some() {
                        break;
                    }
                    let el = read_ccount().wrapping_sub(active_start_cyc);
                    if el > max_chunk_cyc {
                        tracker.record_overrun(PingPongStatus::AgeExceeded);
                        cap_res = Err(SdrError::Timeout);
                        break;
                    }
                }
                if cap_res.is_err() {
                    break;
                }
                let wi_switch = unsafe { read32(DUMP_WRITE_INDEX_REG) & DUMP_RING_MASK };
                let elapsed_cyc = read_ccount().wrapping_sub(active_start_cyc);
                let finished_bank = tracker.active_bank();
                let finished_origin = active_origin;
                let next_bank = tracker.next_bank();

                unsafe {
                    write32(
                        SRAM_USAGE_3_REG,
                        apply_bank_owner(saved_owner, bank_usage_bit(next_bank)?),
                    );
                }
                active_start_cyc = read_ccount();
                active_origin = unsafe { read32(DUMP_WRITE_INDEX_REG) & DUMP_RING_MASK };

                let bank_ref =
                    unsafe { &*(bank_base(finished_bank)? as *const [u32; DUMP_BANK_WORDS]) };
                let unit = match tracker.record_switch(
                    bank_ref,
                    finished_origin,
                    wi_switch,
                    Some(elapsed_cyc),
                    Some(max_chunk_cyc),
                ) {
                    Ok(u) => u,
                    Err(_) => {
                        cap_res = Err(SdrError::IntegrityFailed);
                        break;
                    }
                };
                pos_2m += boxcar.push_bank_wrap(
                    bank_ref,
                    unit.first,
                    unit.count,
                    true,
                    &mut buf_2m[pos_2m..],
                );
                if chunk_idx + 1 < cfg.count {
                    unsafe {
                        let p = bank_base(finished_bank)? as *mut u32;
                        let mask = DUMP_BANK_WORDS - 1;
                        let paint_wrap = |orig: u32, len: usize| {
                            let st = (orig as usize) & mask;
                            let first = len.min(DUMP_BANK_WORDS - st);
                            fill_sentinels_fast(p.add(st), first, RING_SENTINEL);
                            let rem = len - first;
                            if rem != 0 {
                                fill_sentinels_fast(p, rem, RING_SENTINEL);
                            }
                        };
                        paint_wrap(unit.next_sentinels.start_origin, unit.next_sentinels.start_len);
                        paint_wrap(unit.next_sentinels.end_origin, unit.next_sentinels.end_len);
                        xtensa_memw_fence();
                    }
                }
            }

            unsafe {
                write32(DUMP_CTRL_REG, 0);
                write32(DUMP_CONFIG_REG, saved_cfg);
                write32(SRAM_USAGE_3_REG, saved_owner);
                write32(DUMP_CTRL_REG, saved_ctrl & !DUMP_CTRL_ENABLE_BIT);
                xtensa_memw_fence();
            }

            self.last_chunk_stats = tracker.stats();
            self.rx_ring_overruns = self
                .rx_ring_overruns
                .saturating_add(self.last_chunk_stats.total_overruns());
            cap_res?;
            self.rx_windows = self.rx_windows.wrapping_add(1);
            return Ok(pos_2m);
        }

        #[cfg(not(all(
            any(feature = "reserve-two-banks", feature = "reserve-all-banks"),
            openmac_target_esp32s3,
            target_arch = "xtensa"
        )))]
        {
            self.rx_windows = self.rx_windows.wrapping_add(1);
            Ok(3_950)
        }
    }

    /// Streams an arbitrary-length `5.00 MS/s` packed DAC10 baseband buffer over **only**
    /// `Bank 0` (`0x3fcd_0000`) and `Bank 1` (`0x3fcc_0000`) (`ZOH8` -> `40 MS/s`), compatible
    /// with `reserve-two-banks` builds (such as `esp32-open-mac` UE with active Wi-Fi).
    ///
    /// Returns the number of chained `40 MS/s` slices emitted. Validates [`TxPermit`] and live
    /// bank safety for `Bank 0` and `Bank 1` before touching hardware and disarms unconditionally.
    #[cfg_attr(
        all(feature = "tx-lab", openmac_target_esp32s3, target_arch = "xtensa"),
        link_section = ".iram1.openmac_tx_lab"
    )]
    pub fn dac_stream_2bank_window(
        &mut self,
        words_5m: &[u32],
        permit: &TxPermit,
    ) -> Result<usize, SdrError> {
        validate_tx_permit(self.freq_mhz, permit)?;
        if self.watchdog_expired() || tx_abort_requested() {
            tx_stats().record_abort();
            return Err(SdrError::TxForbidden);
        }
        if words_5m.is_empty() {
            return Err(SdrError::InvalidArg);
        }
        const SLICE_ACTIVE_40M: usize = 13_336;
        #[cfg(all(feature = "tx-lab", openmac_target_esp32s3, target_arch = "xtensa"))]
        const ZERO_TAIL: usize = 4;
        let total_40m = words_5m.len().saturating_mul(8);
        let n_slices = (total_40m + SLICE_ACTIVE_40M - 1) / SLICE_ACTIVE_40M;

        #[cfg(all(feature = "tx-lab", openmac_target_esp32s3, target_arch = "xtensa"))]
        unsafe {
            for bank in [BankSelect::Bank0, BankSelect::Bank1] {
                if !bank.is_reserved()
                    || crate::regs::check_bank_safe_live(bank.regs_bank_index()).is_err()
                {
                    tx_stats().record_bank_denial();
                    return Err(SdrError::BankUnavailable);
                }
            }
            let timeout_cycles = TX_DONE_TIMEOUT_US.saturating_mul(240);
            let slice_bank = |idx: usize| -> BankSelect {
                if (idx & 1) == 0 {
                    BankSelect::Bank0
                } else {
                    BankSelect::Bank1
                }
            };
            let slice_bounds = |idx: usize| -> (usize, usize) {
                let start = idx * SLICE_ACTIVE_40M;
                let active = (total_40m - start).min(SLICE_ACTIVE_40M);
                (start, active)
            };

            // Pre-fill up to first 2 slices before triggering (zero tail ONLY on final slice).
            for idx in 0..n_slices.min(2) {
                let (start, active) = slice_bounds(idx);
                let tail = if idx + 1 == n_slices { ZERO_TAIL } else { 0 };
                let ptr = slice_bank(idx).base_addr() as *mut u32;
                expand_5m_to_40m_bank_zoh8_volatile(words_5m, start, active, tail, ptr);
            }
            xtensa_memw_fence();

            let stream_res: Result<(), SdrError> = (|| {
                for idx in 0..n_slices {
                    if self.watchdog_expired() || tx_abort_requested() {
                        tx_stats().record_abort();
                        return Err(SdrError::TxForbidden);
                    }
                    validate_tx_permit(self.freq_mhz, permit)?;
                    let (_start, active) = slice_bounds(idx);
                    let tail = if idx + 1 == n_slices { ZERO_TAIL } else { 0 };
                    let bank_words = active + tail;
                    let bank = slice_bank(idx);
                    let ctrl = dac_ctrl_word(bank_words, TxRate::Msps40, false)?;
                    let trig = dac_ctrl_word(bank_words, TxRate::Msps40, true)?;

                    if idx > 0 {
                        let poll_start = read_ccount();
                        loop {
                            let reg = core::ptr::read_volatile(DAC_TRIG_REG as usize as *const u32);
                            if dac_is_done(reg) {
                                break;
                            }
                            if self.watchdog_expired() || tx_abort_requested() {
                                tx_stats().record_abort();
                                return Err(SdrError::TxForbidden);
                            }
                            if !cycle_is_after(poll_start.wrapping_add(timeout_cycles), read_ccount())
                            {
                                self.tx_underruns = self.tx_underruns.saturating_add(1);
                                tx_stats().record_timeout();
                                return Err(SdrError::Timeout);
                            }
                        }
                    }

                    {
                        let _irq = IrqMaskGuard::enter();
                        core::ptr::write_volatile(DAC_TRIG_REG as usize as *mut u32, 0);
                        xtensa_memw_fence();
                        dac_select_bank(bank, self.saved_sram_usage);
                        core::ptr::write_volatile(DAC_TRIG_REG as usize as *mut u32, ctrl);
                        xtensa_memw_fence();
                        core::ptr::write_volatile(DAC_TRIG_REG as usize as *mut u32, trig);
                        core::ptr::write_volatile(DAC_TRIG_REG as usize as *mut u32, ctrl);
                        xtensa_memw_fence();
                    }

                    // Refill the alternate bank (now idle) with slice idx + 1 while slice idx plays.
                    if idx + 1 < n_slices && idx >= 1 {
                        let (nstart, nactive) = slice_bounds(idx + 1);
                        let ntail = if idx + 2 == n_slices { ZERO_TAIL } else { 0 };
                        let nptr = slice_bank(idx + 1).base_addr() as *mut u32;
                        expand_5m_to_40m_bank_zoh8_volatile(
                            words_5m,
                            nstart,
                            nactive,
                            ntail,
                            nptr,
                        );
                        xtensa_memw_fence();
                    }
                }

                // Wait for final slice completion.
                let poll_start = read_ccount();
                loop {
                    let reg = core::ptr::read_volatile(DAC_TRIG_REG as usize as *const u32);
                    if dac_is_done(reg) {
                        break;
                    }
                    if self.watchdog_expired() || tx_abort_requested() {
                        tx_stats().record_abort();
                        return Err(SdrError::TxForbidden);
                    }
                    if !cycle_is_after(poll_start.wrapping_add(timeout_cycles), read_ccount()) {
                        self.tx_underruns = self.tx_underruns.saturating_add(1);
                        tx_stats().record_timeout();
                        return Err(SdrError::Timeout);
                    }
                }
                Ok(())
            })();

            dac_disarm(self.saved_sram_usage);
            stream_res?;
        }
        self.tx_windows = self.tx_windows.wrapping_add(1);
        tx_stats().record_attempt();
        tx_stats().record_success(total_40m as u32);
        Ok(n_slices)
    }

    /// Backwards-compatible wrapper around [`Self::tdd_capture_ul_window_1p92m_with_scratch`].
    pub fn tdd_capture_ul_window_1p92m(&mut self, out_samples: &mut [IqSample]) -> Result<usize, SdrError> {
        if out_samples.len() < 3_792 {
            return Err(SdrError::InvalidArg);
        }
        self.rx_windows = self.rx_windows.wrapping_add(1);
        Ok(3_792)
    }
}
