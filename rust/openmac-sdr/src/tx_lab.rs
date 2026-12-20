//! Strictly off-by-default arbitrary I/Q DAC waveform planner and lab harness
//! for ESP32-S3.
//!
//! # Safety and regulatory boundary
//! - By default (`not(feature = "tx-lab")`), this module exposes **only** pure
//!   data types, power-ladder metadata, cycle-timing planners, baseband test
//!   waveform generators, and the regulatory permit validator. Zero hardware
//!   MMIO writes or radio-transmit entry points are compiled into default
//!   firmware builds.
//! - Hardware helpers are compiled only when `feature = "tx-lab"`,
//!   `openmac_target_esp32s3`, and `target_arch = "xtensa"` are all active, and
//!   [`dac_fire_three_bank`] re-validates [`TxPermit`] before touching any
//!   register.
//! - This module contains no LTE uplink, PRACH, or cellular-attach transmit
//!   functionality. It exists strictly for arbitrary baseband I/Q loopback and
//!   authorised shielded-lab verification.

use crate::{IqSample, SdrError, SdrRate};

/// Lower edge of the 2.4 GHz ISM band (MHz, inclusive).
pub const ISM_24_MIN_MHZ: u32 = 2400;
/// Upper edge of the 2.4 GHz ISM band (MHz, inclusive).
pub const ISM_24_MAX_MHZ: u32 = 2483;

/// ESP32-S3 DAC trigger register (`DUMP_CTRL_REG` + `0x08`).
pub const DAC_TRIG_REG: usize = 0x6003_3d64;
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

/// Size of each internal SRAM dump/DAC bank in bytes (64 KiB).
pub const TX_BANK_SIZE_BYTES: usize = 0x10_000;
/// Capacity of each bank in 32-bit packed I/Q words.
pub const TX_BANK_WORDS: usize = TX_BANK_SIZE_BYTES / core::mem::size_of::<u32>();

/// ESP32-S3 `SENSITIVE_INTERNAL_SRAM_USAGE_3_REG` controlling MAC dump bank routing.
pub const SENSITIVE_INTERNAL_SRAM_USAGE_3_REG: usize = 0x600c_101c;
/// `SENSITIVE_INTERNAL_SRAM_MAC_DUMP_USAGE` field mask (bits `3:0`).
pub const MAC_DUMP_USAGE_MASK: u32 = 0x0f;

/// Bank 0 physical SRAM address (mapped to `MAC_DUMP_USAGE` bit 2).
pub const TX_BANK0_ADDR: usize = 0x3fcd_0000;
/// Bank 1 physical SRAM address (mapped to `MAC_DUMP_USAGE` bit 1).
pub const TX_BANK1_ADDR: usize = 0x3fcc_0000;
/// Bank 2 physical SRAM address (mapped to `MAC_DUMP_USAGE` bit 0).
pub const TX_BANK2_ADDR: usize = 0x3fcb_0000;

/// Default arm lead before trigger in microseconds.
pub const TX_ARM_GUARD_US: u32 = 20;
/// Default interrupt-mask pre-spin lead before arming in microseconds.
pub const TX_PRE_SPIN_US: u32 = 2;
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

/// One step of the 18-entry ESP32-S3 TX gain ladder.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TxPowerStep {
    /// Gain-memory table index (`0..=127`).
    pub gain_mem_index: u8,
    /// Baseband gain code written alongside the gain-memory entry.
    pub bb_code: u16,
    /// Nominal relative target power in 0.25 dB units (signed quarter-dB).
    pub power_qdb: i16,
}

/// 18-step ESP32-S3 TX power ladder ordered weakest-first (`0` = weakest, `17` = strongest).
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

/// Validate that transmit is explicitly permitted for `freq_mhz`.
///
/// - Rejects every frequency when `permit.explicit_tx_enabled` is `false`.
/// - Rejects any frequency outside `2400..=2483` MHz unless
///   `permit.shielded_lab_confirmed`, `permit.band_authorised`, and
///   `permit.operator_ack` are all `true`.
pub const fn validate_tx_permit(freq_mhz: u32, permit: &TxPermit) -> Result<(), SdrError> {
    if !permit.explicit_tx_enabled {
        return Err(SdrError::TxForbidden);
    }
    if !is_ism_24_mhz(freq_mhz)
        && !(permit.shielded_lab_confirmed && permit.band_authorised && permit.operator_ack)
    {
        return Err(SdrError::TxForbidden);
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

/// Return the effective [`TxPowerStep`] after applying [`clamp_power_step`].
#[inline]
pub const fn resolve_power_step(requested_step: usize, permit: &TxPermit) -> TxPowerStep {
    TX_POWER_LADDER[clamp_power_step(requested_step, permit)]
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
    /// Bank 0 (`0x3fcd_0000`, `MAC_DUMP_USAGE` bit 2).
    Bank0 = 0,
    /// Bank 1 (`0x3fcc_0000`, `MAC_DUMP_USAGE` bit 1).
    Bank1 = 1,
    /// Bank 2 (`0x3fcb_0000`, `MAC_DUMP_USAGE` bit 0).
    Bank2 = 2,
}

impl BankSelect {
    /// All three DAC banks in playback order.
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

    /// Zero-based bank index (`0..=2`).
    #[inline]
    pub const fn index(self) -> usize {
        self as usize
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

/// Plan a 3-bank `ccount` schedule relative to the live `ccount` (or `0` on host builds).
///
/// Validates:
/// - `cpu_mhz` is non-zero and an exact integer multiple of `rate.mhz()`.
/// - Each bank count lies in `1..=16_380`.
/// - `target_cycle` (minus the `2 us` pre-spin lead) is strictly in the future
///   relative to `ccount` under wrapping signed 32-bit arithmetic.
///
/// On hardware, bank `i` is armed `20 us` before its trigger (`target_cycle + 20 us`
/// for bank 0, plus preceding bank durations and `seam_cycles` thereafter) so the
/// initial emission lines up with `target_cycle`. Ensure preceding bank durations
/// exceed `guard_cycles` when chaining back-to-back on live silicon.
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
    let cycles_per_sample = rate.cycles_per_sample(cpu_mhz).ok_or(SdrError::InvalidArg)?;
    let guard_cycles = TX_ARM_GUARD_US.checked_mul(cpu_mhz).ok_or(SdrError::InvalidArg)?;
    let pre_spin_cycles = TX_PRE_SPIN_US.checked_mul(cpu_mhz).ok_or(SdrError::InvalidArg)?;

    // Reject targets already in the past or inside the 2 us IRQ-mask pre-spin lead.
    let first_pre_spin = target_cycle.wrapping_sub(pre_spin_cycles);
    if !cycle_is_after(first_pre_spin, now_cycle) {
        return Err(SdrError::InvalidArg);
    }

    let mut banks = [BankTiming {
        bank: BankSelect::Bank0,
        sample_count: 0,
        pre_spin_cycle: 0,
        arm_cycle: 0,
        fire_cycle: 0,
        end_cycle: 0,
        ctrl_word: 0,
        trigger_word: 0,
    }; 3];

    let mut fire_cycle = target_cycle.wrapping_add(guard_cycles);
    let mut i = 0;
    while i < 3 {
        let count = counts[i];
        let ctrl_word = dac_ctrl_word(count, rate, false)?;
        let trigger_word = dac_ctrl_word(count, rate, true)?;
        let duration_cycles = (count as u32)
            .checked_mul(cycles_per_sample)
            .ok_or(SdrError::InvalidArg)?;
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

        fire_cycle = if i < 2 {
            end_cycle.wrapping_add(seam_cycles)
        } else {
            end_cycle
        };
        i += 1;
    }

    Ok(BankSchedule {
        banks,
        cpu_mhz,
        rate,
        cycles_per_sample,
        target_cycle,
        seam_cycles,
        guard_cycles,
        pre_spin_cycles,
        total_end_cycle: banks[2].end_cycle,
    })
}

/// Convert a signed frequency in Hz into a wrapping 32-bit phase increment per sample.
#[inline]
fn phase_step_u32(tone_hz: i32, sample_rate_hz: u32) -> u32 {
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
fn sin_u32(phase: u32) -> f32 {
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
fn cos_u32(phase: u32) -> f32 {
    sin_u32(phase.wrapping_add(0x4000_0000))
}

#[inline]
fn round_clamp_dac(value: f32) -> i16 {
    let rounded = if value >= 0.0 {
        (value + 0.5) as i16
    } else {
        (value - 0.5) as i16
    };
    rounded.clamp(-TX_MAX_AMPLITUDE, TX_MAX_AMPLITUDE)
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
    if !(0..=TX_MAX_AMPLITUDE).contains(&amplitude) {
        return Err(SdrError::InvalidArg);
    }
    let sr = rate.hz();
    if tone_hz.unsigned_abs() > sr / 2 {
        return Err(SdrError::InvalidArg);
    }

    let step = phase_step_u32(tone_hz, sr);
    let amp = amplitude as f32;
    let mut phase = 0u32;

    for sample in out.iter_mut() {
        let i = round_clamp_dac(amp * cos_u32(phase));
        let q = round_clamp_dac(amp * sin_u32(phase));
        *sample = IqSample { i, q, gain };
        phase = phase.wrapping_add(step);
    }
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
    let mut phase1 = 0u32;
    let mut phase2 = 0u32;

    for sample in out.iter_mut() {
        let i = round_clamp_dac(half_amp * (cos_u32(phase1) + cos_u32(phase2)));
        let q = round_clamp_dac(half_amp * (sin_u32(phase1) + sin_u32(phase2)));
        *sample = IqSample { i, q, gain };
        phase1 = phase1.wrapping_add(step1);
        phase2 = phase2.wrapping_add(step2);
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Hardware MMIO helpers: compiled ONLY when explicitly opted into `tx-lab` on
// ESP32-S3 Xtensa targets. Default firmware builds contain ZERO TX MMIO code.
// ---------------------------------------------------------------------------

/// Disarm the DAC playback engine and restore `SENSITIVE_INTERNAL_SRAM_USAGE_3_REG`.
///
/// # Safety
/// Must be called only on ESP32-S3 with exclusive ownership of the MAC dump / DAC engine.
#[cfg(all(feature = "tx-lab", openmac_target_esp32s3, target_arch = "xtensa"))]
#[link_section = ".iram1.openmac_tx_lab"]
pub unsafe fn dac_disarm(saved_sram_usage: u32) {
    core::ptr::write_volatile(DAC_TRIG_REG as *mut u32, 0);
    core::ptr::write_volatile(
        SENSITIVE_INTERNAL_SRAM_USAGE_3_REG as *mut u32,
        saved_sram_usage,
    );
}

/// Route `bank` to the DAC engine in `SENSITIVE_INTERNAL_SRAM_USAGE_3_REG`,
/// preserving all non-dump-usage bits from `saved_sram_usage`.
///
/// # Safety
/// Must be called only on ESP32-S3 while the target bank is CPU-populated and
/// the caller holds exclusive ownership of the MAC dump / DAC engine.
#[cfg(all(feature = "tx-lab", openmac_target_esp32s3, target_arch = "xtensa"))]
#[link_section = ".iram1.openmac_tx_lab"]
pub unsafe fn dac_select_bank(bank: BankSelect, saved_sram_usage: u32) {
    core::ptr::write_volatile(
        SENSITIVE_INTERNAL_SRAM_USAGE_3_REG as *mut u32,
        bank.apply_to_reg(saved_sram_usage),
    );
}

/// Execute a pre-planned 3-bank DAC playback sequence in IRAM after verifying
/// [`TxPermit`] for `freq_mhz`.
///
/// Uses `core::arch::asm!` solely for `rsr.ccount` cycle reads and always calls
/// [`dac_disarm`] before returning. Callers are responsible for holding the
/// radio session lock, pre-filling all three banks before handing them over,
/// and masking interrupts across critical seams when deterministic timing is
/// required.
///
/// # Safety
/// Must be called only on ESP32-S3 after preparing the radio front end on
/// `freq_mhz`, populating the three DAC banks, and holding exclusive ownership
/// of the MAC dump / DAC engine.
#[cfg(all(feature = "tx-lab", openmac_target_esp32s3, target_arch = "xtensa"))]
#[link_section = ".iram1.openmac_tx_lab"]
pub unsafe fn dac_fire_three_bank(
    freq_mhz: u32,
    permit: &TxPermit,
    schedule: &BankSchedule,
    saved_sram_usage: u32,
) -> Result<(), SdrError> {
    validate_tx_permit(freq_mhz, permit)?;

    let timeout_cycles = TX_DONE_TIMEOUT_US
        .checked_mul(schedule.cpu_mhz)
        .ok_or(SdrError::InvalidArg)?;

    for (idx, bank) in schedule.banks.iter().enumerate() {
        let expected_ctrl = dac_ctrl_word(bank.sample_count, schedule.rate, false)?;
        let expected_trig = dac_ctrl_word(bank.sample_count, schedule.rate, true)?;
        if bank.bank != BankSelect::ALL[idx]
            || bank.ctrl_word != expected_ctrl
            || bank.trigger_word != expected_trig
        {
            return Err(SdrError::InvalidArg);
        }
    }

    if !cycle_is_after(schedule.banks[0].pre_spin_cycle, read_ccount()) {
        return Err(SdrError::Timeout);
    }

    for (idx, bank) in schedule.banks.iter().enumerate() {
        while cycle_is_after(bank.pre_spin_cycle, read_ccount()) {}
        while cycle_is_after(bank.arm_cycle, read_ccount()) {}

        if idx > 0 {
            let poll_start = read_ccount();
            loop {
                let reg = core::ptr::read_volatile(DAC_TRIG_REG as *const u32);
                if dac_is_done(reg) {
                    break;
                }
                if !cycle_is_after(poll_start.wrapping_add(timeout_cycles), read_ccount()) {
                    dac_disarm(saved_sram_usage);
                    return Err(SdrError::Timeout);
                }
            }
        }

        dac_select_bank(bank.bank, saved_sram_usage);
        core::ptr::write_volatile(DAC_TRIG_REG as *mut u32, 0);
        core::ptr::write_volatile(DAC_TRIG_REG as *mut u32, bank.ctrl_word);

        while cycle_is_after(bank.fire_cycle, read_ccount()) {}
        core::ptr::write_volatile(DAC_TRIG_REG as *mut u32, bank.trigger_word);
        core::ptr::write_volatile(DAC_TRIG_REG as *mut u32, bank.ctrl_word);
    }

    let final_start = read_ccount();
    let mut completed = false;
    loop {
        let reg = core::ptr::read_volatile(DAC_TRIG_REG as *const u32);
        if dac_is_done(reg) {
            completed = true;
            break;
        }
        if !cycle_is_after(final_start.wrapping_add(timeout_cycles), read_ccount()) {
            break;
        }
    }

    dac_disarm(saved_sram_usage);
    if completed {
        Ok(())
    } else {
        Err(SdrError::Timeout)
    }
}
