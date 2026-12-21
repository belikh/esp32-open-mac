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
//! - This module contains no LTE uplink, PRACH, or cellular-attach transmit
//!   functionality. It exists strictly for arbitrary baseband I/Q loopback and
//!   authorised shielded-lab verification.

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

#[cfg(all(feature = "tx-lab", openmac_target_esp32s3, target_arch = "xtensa"))]
#[inline(always)]
#[link_section = ".iram1.openmac_tx_lab"]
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
