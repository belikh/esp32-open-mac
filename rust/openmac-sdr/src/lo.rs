//! ESP32-S3 LO planning, direct 24-bit fractional-N SDM tuning, fast-lock cache,
//! analogue LPF bandwidth curve, RX gain refresh tracker, and crystal-ppb propagation.
//!
//! Pure-Rust, `#![no_std]` compatible via `core`. All hardware accesses are routed
//! through `openmac_phy` primitives and `openmac_idf_sys::mmio` (zero proprietary blobs).

use crate::regs::{
    AGC_GAIN_MAX_MASK, AGC_GAIN_MAX_SHIFT, AGC_GAIN_MAX_VALID, BBTOP_BLOCK, BBTOP_HOST,
    BBTOP_LPF_DCAP_MASK, BBTOP_LPF_REG_I, BBTOP_LPF_REG_Q, RFPLL_CAP_BLOCK, RFPLL_HOST,
    RFPLL_SDM_BLOCK, RFPLL_SDM_BYTE0_REG, RFPLL_SDM_BYTE1_REG, RFPLL_SDM_BYTE2_REG,
    RFPLL_SDM_LATCH_REG, RFPLL_SDM_LOCK_VAL, RFPLL_SDM_UNLOCK_VAL,
};
use crate::SdrError;

#[cfg(openmac_target_esp32s3)]
use crate::regs::{
    CKGEN_BLOCK, CKGEN_HOST, CKGEN_LO_DIV_5_6_MASK, CKGEN_LO_DIV_REG, PHY_FREQ_MEM_ADDR_MASK,
    PHY_FREQ_MEM_CTRL_REG, PHY_FREQ_MEM_DATA_REG, PHY_FREQ_MEM_WDATA_REG,
    PHY_FREQ_MEM_WR_STROBE_BIT, RFPLL_STATUS_REG, RFPLL_STATUS_VCO_MASK,
};

#[cfg(openmac_target_esp32s3)]
use core::sync::atomic::{AtomicI32, Ordering};
#[cfg(openmac_target_esp32s3)]
use openmac_idf_sys::mmio::{clear_bits32, read32, rmw32, set_bits32, write32};

/// Minimum accepted LO frequency request in MHz.
pub const FREQ_MIN_MHZ: u32 = 100;

/// Maximum accepted LO frequency request in MHz.
pub const FREQ_MAX_MHZ: u32 = 6000;

/// Inclusive lower bound (MHz) where the 5/6 receive LO divider is engaged.
pub const LO_DIVIDER_MIN_MHZ: u32 = 1842;

/// Exclusive upper bound (MHz) where the 5/6 receive LO divider is disengaged.
pub const LO_DIVIDER_MAX_EXCLUSIVE_MHZ: u32 = 2210;

/// Default ESP32-S3 reference crystal frequency in Hz.
pub const DEFAULT_XTAL_HZ: u32 = 40_000_000;

/// Calibration Wi-Fi channel used before applying direct off-grid PLL tuning.
pub const CAL_CHANNEL_MHZ: u32 = 2412;

/// Safe symmetric crystal correction bound in ppb (±100 ppm).
pub const MAX_CORR_PPB: i32 = 100_000;

/// Maximum accepted frequency offset magnitude in kHz for `plan_lo`.
pub const MAX_FOFS_KHZ: i32 = 50_000;

/// Narrowest characterised ESP32-S3 analogue RX low-pass bandwidth (MHz).
pub const LPF_MIN_MHZ: u32 = 13;

/// Widest characterised ESP32-S3 analogue RX low-pass bandwidth (MHz).
pub const LPF_MAX_MHZ: u32 = 69;

/// Default hardware-AGC fallback index passed when releasing manual gain override.
pub const AGC_DEFAULT_INDEX: u8 = 40;

/// Periodic re-force interval for manual RX gain (ms).
pub const GAIN_REFRESH_MS: u64 = 20;

/// Number of cached RFPLL fast-lock register profiles.
pub const FASTLOCK_SLOTS: usize = 4;

/// Default fast-lock PLL settle wait (us) after restoring cached cap + SDM words.
pub const FASTLOCK_DEFAULT_SETTLE_US: u16 = 300;

/// Maximum fast-lock settle wait (us); matches conservative full-calibration settle.
pub const FASTLOCK_MAX_SETTLE_US: u16 = 3000;

/// Number of entries in the ESP32-S3 hardware frequency memory (`2400..=2484` MHz).
pub const PHY_FREQ_MEM_ENTRIES: usize = 85;

/// Characterised ESP32-S3 BBTOP RX low-pass curve: `(dcap_code, approx_full_bw_mhz)`.
pub const LPF_CAL_POINTS: [(u8, u8); 8] = [
    (0, 69),
    (4, 51),
    (8, 45),
    (16, 33),
    (24, 25),
    (32, 21),
    (48, 16),
    (60, 13),
];

/// Abstract analogue I2C bus interface so fast-lock and LPF helpers are host-testable.
pub trait RfI2c {
    /// Read one byte from `(block, host, reg)`.
    fn read_reg(&mut self, block: u8, host: u8, reg: u8) -> u8;
    /// Write one byte to `(block, host, reg)`.
    fn write_reg(&mut self, block: u8, host: u8, reg: u8, val: u8);
}

/// Signed round-to-nearest integer division using `i128` intermediates.
#[inline]
const fn div_round_i128(num: i128, den: i128) -> i128 {
    debug_assert!(den > 0);
    if num >= 0 {
        (num + den / 2) / den
    } else {
        (num - den / 2) / den
    }
}

/// Return true if `mhz` uses the ESP32-S3 5/6 receive LO divider (`1842..2210` MHz).
#[inline]
pub const fn uses_lo_div_5_6(mhz: u32) -> bool {
    mhz >= LO_DIVIDER_MIN_MHZ && mhz < LO_DIVIDER_MAX_EXCLUSIVE_MHZ
}

/// Return true if `mhz` is a standard 2.4 GHz Wi-Fi channel centre frequency.
#[inline]
pub const fn is_wifi_channel_mhz(mhz: u32) -> bool {
    (mhz >= 2412 && mhz <= 2472 && (mhz - 2412) % 5 == 0) || mhz == 2484
}

/// Direct 24-bit fractional-N RFPLL SDM tuning result.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SdmTuning {
    /// Three SDM register bytes written to `0x63:1:3`, `0x63:1:4`, and `0x63:1:5`.
    pub bytes: [u8; 3],
    /// Combined 24-bit SDM word `(bytes[0] << 16) | (bytes[1] << 8) | bytes[2]`.
    pub word24: u32,
    /// True when the 5/6 LO divider is active (`pll_hz = rf_hz * 6 / 5`).
    pub divided: bool,
    /// Reference crystal frequency used in the calculation (Hz).
    pub xtal_hz: u32,
    /// Target crystal-compensated PLL frequency (Hz).
    pub target_pll_hz: u64,
    /// Resulting RF frequency (Hz) after SDM quantisation and crystal error.
    pub achieved_rf_hz: u64,
    /// Signed error `achieved_rf_hz - rf_hz` (Hz).
    pub residual_hz: i32,
}

/// Pack a 24-bit SDM word into big-endian register bytes `[n, frac_hi, frac_lo]`.
#[inline]
pub const fn sdm_from_word24(word24: u32) -> [u8; 3] {
    [
        ((word24 >> 16) & 0xff) as u8,
        ((word24 >> 8) & 0xff) as u8,
        (word24 & 0xff) as u8,
    ]
}

/// Unpack register bytes `[n, frac_hi, frac_lo]` into a 24-bit SDM word.
#[inline]
pub const fn sdm_to_word24(bytes: [u8; 3]) -> u32 {
    ((bytes[0] as u32) << 16) | ((bytes[1] as u32) << 8) | (bytes[2] as u32)
}

/// Compute the direct 24-bit fractional-N RFPLL SDM bytes for an arbitrary RF frequency.
///
/// Matches ESP32-S3 `rfpll_set_freq`:
/// `denom = xtal_mhz * 3_000_000` (`= xtal_hz * 3`),
/// `num = pll_hz * 4 - 32 * denom`,
/// `sdm24 = round(num * 2^16 / denom)`.
///
/// Step resolution at 40 MHz reference:
/// - Direct path: `30 MHz / 65,536 ≈ 457.76 Hz/LSB` (rounding error `< 230 Hz`).
/// - 5/6 divided path (`1842..2210` MHz): `25 MHz / 65,536 ≈ 381.47 Hz/LSB` (`< 192 Hz`).
pub fn compute_rfpll_sdm(rf_hz: u64, xtal_hz: u32, corr_ppb: i32) -> SdmTuning {
    let xtal_eff = if xtal_hz == 0 { DEFAULT_XTAL_HZ } else { xtal_hz };
    let divided = (1_842_000_000..2_210_000_000).contains(&rf_hz);
    compute_rfpll_sdm_with_div(rf_hz, xtal_eff, corr_ppb, divided)
}

/// Same calculation as [`compute_rfpll_sdm`] with explicit 5/6 divider control.
pub fn compute_rfpll_sdm_with_div(
    rf_hz: u64,
    xtal_hz: u32,
    corr_ppb: i32,
    divided: bool,
) -> SdmTuning {
    let xtal_eff = if xtal_hz == 0 { DEFAULT_XTAL_HZ } else { xtal_hz };
    let ppb_clamped = corr_ppb.clamp(-MAX_CORR_PPB, MAX_CORR_PPB) as i128;
    let ppb_den = 1_000_000_000i128 + ppb_clamped;

    // Asking the synthesiser for f / (1 + corr_ppb * 1e-9) cancels crystal frequency error.
    let target_rf_hz = div_round_i128((rf_hz as i128) * 1_000_000_000i128, ppb_den);
    let target_pll_hz = if divided {
        div_round_i128(target_rf_hz * 6, 5)
    } else {
        target_rf_hz
    };

    // denom = xtal_mhz * 3_000_000 == xtal_hz * 3.
    let denom = (xtal_eff as i128) * 3;
    let num = target_pll_hz * 4 - 32 * denom;
    let sdm24_raw = div_round_i128(num * 65_536, denom);
    let sdm24 = sdm24_raw.clamp(0, 0x00ff_ffff);
    let word24 = sdm24 as u32;

    // Reconstruct achieved PLL and RF frequency including the actual crystal error.
    let nominal_pll_hz = div_round_i128((32 * 65_536 + sdm24) * denom, 4 * 65_536);
    let actual_pll_hz = div_round_i128(nominal_pll_hz * ppb_den, 1_000_000_000i128);
    let actual_rf_hz = if divided {
        div_round_i128(actual_pll_hz * 5, 6)
    } else {
        actual_pll_hz
    };

    let diff = actual_rf_hz - (rf_hz as i128);
    let residual_hz = diff.clamp(i32::MIN as i128, i32::MAX as i128) as i32;
    let achieved_rf_hz = if actual_rf_hz < 0 {
        0
    } else {
        actual_rf_hz as u64
    };

    SdmTuning {
        bytes: sdm_from_word24(word24),
        word24,
        divided,
        xtal_hz: xtal_eff,
        target_pll_hz: if target_pll_hz < 0 {
            0
        } else {
            target_pll_hz as u64
        },
        achieved_rf_hz,
        residual_hz,
    }
}

/// Complete LO tuning plan for an ESP32-S3 frequency request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LoPlan {
    /// Requested RF frequency in whole MHz.
    pub rf_mhz: u32,
    /// Requested signed RF frequency offset in kHz.
    pub rf_fofs_khz: i32,
    /// Applied crystal frequency correction in ppb.
    pub corr_ppb: i32,
    /// True when the 5/6 LO divider (`0x65:1:0[4]`) must be engaged (`1842..2210` MHz).
    pub use_div_5_6: bool,
    /// Target crystal-compensated PLL frequency in Hz.
    pub target_pll_hz: u64,
    /// Whole-MHz PLL argument for `set_rf_freq_offset`.
    pub pll_mhz: u32,
    /// Signed kHz offset argument for `set_rf_freq_offset`.
    pub pll_offset_khz: i32,
    /// True when `rf_mhz` is a standard Wi-Fi channel with zero offset and zero ppb correction.
    pub is_wifi_channel: bool,
    /// Residual RF error (Hz) of the whole-kHz `set_rf_freq_offset` representation.
    pub residual_hz: i32,
    /// Sub-kHz 24-bit SDM tuning parameters (40 MHz reference).
    pub sdm: SdmTuning,
}

/// Plan an ESP32-S3 LO tune for `100..=6000` MHz with optional offset and crystal ppb correction.
pub fn plan_lo(freq_mhz: u32, fofs_khz: i32, corr_ppb: i32) -> Result<LoPlan, SdrError> {
    if !(FREQ_MIN_MHZ..=FREQ_MAX_MHZ).contains(&freq_mhz) {
        return Err(SdrError::InvalidArg);
    }
    if !(-MAX_FOFS_KHZ..=MAX_FOFS_KHZ).contains(&fofs_khz) {
        return Err(SdrError::InvalidArg);
    }
    if !(-MAX_CORR_PPB..=MAX_CORR_PPB).contains(&corr_ppb) {
        return Err(SdrError::InvalidArg);
    }

    let rf_hz_signed = (freq_mhz as i128) * 1_000_000 + (fofs_khz as i128) * 1_000;
    if rf_hz_signed <= 0 {
        return Err(SdrError::InvalidArg);
    }
    let rf_hz = rf_hz_signed as u64;
    let use_div_5_6 = uses_lo_div_5_6(freq_mhz);

    let sdm = compute_rfpll_sdm_with_div(rf_hz, DEFAULT_XTAL_HZ, corr_ppb, use_div_5_6);
    let target_pll_hz = sdm.target_pll_hz as i128;
    // Fold whole MHz of `target_pll_hz` into `pll_mhz` so `pll_offset_khz` stays
    // in `0..=999` (never truncating when narrowed to `i16` for `set_rf_freq_offset`).
    let target_pll_khz = div_round_i128(target_pll_hz, 1_000);
    if target_pll_khz <= 0 || target_pll_khz / 1_000 > (u16::MAX as i128) {
        return Err(SdrError::InvalidArg);
    }
    let pll_mhz = (target_pll_khz / 1_000) as u32;
    let base_pll_hz = (pll_mhz as i128) * 1_000_000;
    let pll_offset_khz = (target_pll_khz - (pll_mhz as i128) * 1_000) as i32;

    let pll_err_hz = base_pll_hz + (pll_offset_khz as i128) * 1_000 - target_pll_hz;
    let rf_err_hz = if use_div_5_6 {
        div_round_i128(pll_err_hz * 5, 6)
    } else {
        pll_err_hz
    };
    let is_wifi_channel =
        fofs_khz == 0 && corr_ppb == 0 && !use_div_5_6 && is_wifi_channel_mhz(freq_mhz);

    Ok(LoPlan {
        rf_mhz: freq_mhz,
        rf_fofs_khz: fofs_khz,
        corr_ppb,
        use_div_5_6,
        target_pll_hz: sdm.target_pll_hz,
        pll_mhz,
        pll_offset_khz,
        is_wifi_channel,
        residual_hz: rf_err_hz.clamp(i32::MIN as i128, i32::MAX as i128) as i32,
        sdm,
    })
}

/// Compute the 24-bit SDM delta required to shift a 2.4 GHz frequency-memory entry by `delta_ppb`.
pub fn compute_freq_mem_sdm_delta(freq_mhz: u32, delta_ppb: i32, xtal_hz: u32) -> i32 {
    if delta_ppb == 0 || xtal_hz == 0 {
        return 0;
    }
    let rf_hz = (freq_mhz as i128) * 1_000_000;
    // df_hz = -rf_hz * delta_ppb / 1e9; delta_sdm = df_hz * 4 * 65536 / (3 * xtal_hz).
    let num = -4i128 * rf_hz * (delta_ppb as i128) * 65_536;
    let den = 3i128 * (xtal_hz as i128) * 1_000_000_000i128;
    div_round_i128(num, den) as i32
}

// ---------------------------------------------------------------------------
// RFPLL fast-lock profile cache (4 slots)
// ---------------------------------------------------------------------------

/// Snapshot of RFPLL register banks `0x62` (16 bytes) and `0x63` (8 bytes) for one frequency.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FastLockProfile {
    pub freq_mhz: u32,
    pub valid: bool,
    pub r62: [u8; 16],
    pub r63: [u8; 8],
}

impl FastLockProfile {
    pub const EMPTY: Self = Self {
        freq_mhz: 0,
        valid: false,
        r62: [0u8; 16],
        r63: [0u8; 8],
    };
}

/// Four-slot RFPLL register cache eliminating the ~1.15 ms VCO capacitor search on repeat tunes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FastLockCache {
    slots: [FastLockProfile; FASTLOCK_SLOTS],
    enabled: bool,
    settle_us: u16,
    next_evict: usize,
}

impl Default for FastLockCache {
    fn default() -> Self {
        Self::new()
    }
}

impl FastLockCache {
    /// Construct an empty, disabled fast-lock cache with a 300 us default settle time.
    pub const fn new() -> Self {
        Self {
            slots: [FastLockProfile::EMPTY; FASTLOCK_SLOTS],
            enabled: false,
            settle_us: FASTLOCK_DEFAULT_SETTLE_US,
            next_evict: 0,
        }
    }

    /// Clear all cached profiles and restore defaults.
    pub fn reset(&mut self) {
        *self = Self::new();
    }

    /// Enable or disable fast-lock profile reuse.
    pub fn set_enabled(&mut self, enabled: bool) {
        self.enabled = enabled;
        if self.settle_us == 0 {
            self.settle_us = FASTLOCK_DEFAULT_SETTLE_US;
        }
    }

    /// Return whether fast-lock reuse is currently enabled.
    #[inline]
    pub const fn is_enabled(&self) -> bool {
        self.enabled
    }

    /// Set the fast-lock PLL settle wait in microseconds (clamped to `<= 3000`).
    pub fn set_settle_us(&mut self, us: u32) {
        self.settle_us = us.min(FASTLOCK_MAX_SETTLE_US as u32) as u16;
    }

    /// Return the active settle delay: fast-lock delay when enabled, otherwise 3000 us.
    #[inline]
    pub const fn active_settle_us(&self) -> u32 {
        if self.enabled {
            self.settle_us as u32
        } else {
            FASTLOCK_MAX_SETTLE_US as u32
        }
    }

    fn find_slot(&self, freq_mhz: u32) -> Option<usize> {
        self.slots
            .iter()
            .position(|slot| slot.valid && slot.freq_mhz == freq_mhz)
    }

    fn alloc_slot(&mut self, freq_mhz: u32) -> usize {
        if let Some(idx) = self.find_slot(freq_mhz) {
            return idx;
        }
        if let Some(free) = self.slots.iter().position(|slot| !slot.valid) {
            return free;
        }
        let victim = self.next_evict % FASTLOCK_SLOTS;
        self.next_evict = (victim + 1) % FASTLOCK_SLOTS;
        victim
    }

    /// Store pre-captured RFPLL register snapshots for `freq_mhz`.
    pub fn save_profile(&mut self, freq_mhz: u32, r62: [u8; 16], r63: [u8; 8]) -> usize {
        let idx = self.alloc_slot(freq_mhz);
        self.slots[idx] = FastLockProfile {
            freq_mhz,
            valid: true,
            r62,
            r63,
        };
        idx
    }

    /// Look up a cached profile by frequency.
    pub fn get(&self, freq_mhz: u32) -> Option<&FastLockProfile> {
        self.find_slot(freq_mhz).map(|idx| &self.slots[idx])
    }

    /// Invalidate a single frequency slot if present.
    pub fn invalidate(&mut self, freq_mhz: u32) {
        if let Some(idx) = self.find_slot(freq_mhz) {
            self.slots[idx] = FastLockProfile::EMPTY;
        }
    }

    /// Read RFPLL `0x62:0..16` and `0x63:0..8` over `i2c` and store them for `freq_mhz`.
    pub fn save_from_i2c(&mut self, freq_mhz: u32, i2c: &mut impl RfI2c) -> usize {
        let mut r62 = [0u8; 16];
        let mut r63 = [0u8; 8];
        for (reg, slot) in r62.iter_mut().enumerate() {
            *slot = i2c.read_reg(RFPLL_CAP_BLOCK, RFPLL_HOST, reg as u8);
        }
        for (reg, slot) in r63.iter_mut().enumerate() {
            *slot = i2c.read_reg(RFPLL_SDM_BLOCK, RFPLL_HOST, reg as u8);
        }
        self.save_profile(freq_mhz, r62, r63)
    }

    /// Restore cached cap code (`0x62:1/2`) and latched SDM word (`0x63:0=0x07 -> 3/4/5 -> 0x17`).
    ///
    /// Returns `true` if a valid profile was found and applied.
    pub fn restore_to_i2c(&self, freq_mhz: u32, i2c: &mut impl RfI2c) -> bool {
        let Some(prof) = self.get(freq_mhz) else {
            return false;
        };
        i2c.write_reg(RFPLL_CAP_BLOCK, RFPLL_HOST, 1, prof.r62[1]);
        i2c.write_reg(RFPLL_CAP_BLOCK, RFPLL_HOST, 2, prof.r62[2]);
        write_sdm_bytes_to_i2c(i2c, [prof.r63[3], prof.r63[4], prof.r63[5]]);
        true
    }

    /// Restore only the cached VCO cap code (`0x62:1/2`) and latch a caller-supplied
    /// `sdm` word so `fofs_khz` and CTDO `corr_ppb` updates are never overwritten by
    /// stale cached `r63[3..6]` bytes.
    pub fn restore_cap_and_sdm(&self, freq_mhz: u32, sdm: [u8; 3], i2c: &mut impl RfI2c) -> bool {
        let Some(prof) = self.get(freq_mhz) else {
            return false;
        };
        i2c.write_reg(RFPLL_CAP_BLOCK, RFPLL_HOST, 1, prof.r62[1]);
        i2c.write_reg(RFPLL_CAP_BLOCK, RFPLL_HOST, 2, prof.r62[2]);
        write_sdm_bytes_to_i2c(i2c, sdm);
        true
    }
}

/// Write a 3-byte SDM word using the ESP32-S3 latch sequence (`0x63:0 = 0x07 -> 3/4/5 -> 0x17`).
pub fn write_sdm_bytes_to_i2c(i2c: &mut impl RfI2c, sdm: [u8; 3]) {
    i2c.write_reg(
        RFPLL_SDM_BLOCK,
        RFPLL_HOST,
        RFPLL_SDM_LATCH_REG,
        RFPLL_SDM_UNLOCK_VAL,
    );
    i2c.write_reg(RFPLL_SDM_BLOCK, RFPLL_HOST, RFPLL_SDM_BYTE0_REG, sdm[0]);
    i2c.write_reg(RFPLL_SDM_BLOCK, RFPLL_HOST, RFPLL_SDM_BYTE1_REG, sdm[1]);
    i2c.write_reg(RFPLL_SDM_BLOCK, RFPLL_HOST, RFPLL_SDM_BYTE2_REG, sdm[2]);
    i2c.write_reg(
        RFPLL_SDM_BLOCK,
        RFPLL_HOST,
        RFPLL_SDM_LATCH_REG,
        RFPLL_SDM_LOCK_VAL,
    );
}

// ---------------------------------------------------------------------------
// Analogue LPF bandwidth mapping (`0x67:0:4/5`, 6-bit dcap)
// ---------------------------------------------------------------------------

/// Map an analogue RX low-pass bandwidth request (`0` = widest, or `13..=69` MHz) to a 6-bit BBTOP code.
pub fn lpf_bandwidth_to_dcap(bw_mhz: u32) -> Result<u8, SdrError> {
    if bw_mhz == 0 {
        return Ok(0);
    }
    if !(LPF_MIN_MHZ..=LPF_MAX_MHZ).contains(&bw_mhz) {
        return Err(SdrError::InvalidArg);
    }
    let mhz = bw_mhz as u8;
    if mhz >= LPF_CAL_POINTS[0].1 {
        return Ok(LPF_CAL_POINTS[0].0);
    }
    let last = LPF_CAL_POINTS[LPF_CAL_POINTS.len() - 1];
    if mhz <= last.1 {
        return Ok(last.0);
    }
    for pair in LPF_CAL_POINTS.windows(2) {
        let (hi_code, hi_mhz) = pair[0];
        let (lo_code, lo_mhz) = pair[1];
        if mhz >= lo_mhz {
            let span = (hi_mhz - lo_mhz) as u32;
            let num = (lo_code - hi_code) as u32 * (hi_mhz - mhz) as u32 + span / 2;
            return Ok(hi_code + (num / span) as u8);
        }
    }
    Ok(last.0)
}

/// Approximate full -3 dB analogue bandwidth (MHz) for a 6-bit BBTOP dcap code.
pub fn lpf_dcap_to_approx_mhz(dcap: u8) -> u8 {
    let code = dcap & BBTOP_LPF_DCAP_MASK;
    let last = LPF_CAL_POINTS[LPF_CAL_POINTS.len() - 1];
    if code >= last.0 {
        return last.1;
    }
    for pair in LPF_CAL_POINTS.windows(2) {
        let (c0, m0) = pair[0];
        let (c1, m1) = pair[1];
        if code <= c1 {
            let span = (c1 - c0) as u32;
            let num = (m0 - m1) as u32 * (code - c0) as u32 + span / 2;
            return m0 - (num / span) as u8;
        }
    }
    LPF_CAL_POINTS[0].1
}

/// Saved/restorable BBTOP RX low-pass filter state (`0x67:0:4` and `0x67:0:5`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct LpfState {
    forced_dcap: Option<u8>,
    saved_regs: Option<(u8, u8)>,
}

impl LpfState {
    pub const fn new() -> Self {
        Self {
            forced_dcap: None,
            saved_regs: None,
        }
    }

    /// Select automatic PHY-calibrated filter control.
    pub fn set_auto(&mut self) {
        self.forced_dcap = None;
    }

    /// Select a raw 6-bit BBTOP dcap override (`0..=63`).
    pub fn set_dcap(&mut self, dcap: u8) -> Result<(), SdrError> {
        if dcap > BBTOP_LPF_DCAP_MASK {
            return Err(SdrError::InvalidArg);
        }
        self.forced_dcap = Some(dcap);
        Ok(())
    }

    /// Select an approximate bandwidth in MHz (`0` = widest, or `13..=69` MHz).
    pub fn set_bandwidth_mhz(&mut self, bw_mhz: u32) -> Result<u8, SdrError> {
        let dcap = lpf_bandwidth_to_dcap(bw_mhz)?;
        self.forced_dcap = Some(dcap);
        Ok(dcap)
    }

    /// Return the currently configured override code, or `None` for automatic mode.
    #[inline]
    pub const fn forced_dcap(&self) -> Option<u8> {
        self.forced_dcap
    }

    /// Apply the override to `0x67:0:4/5` (preserving bits 7:6), saving the calibrated originals once.
    pub fn apply_to_i2c(&mut self, i2c: &mut impl RfI2c) {
        let Some(dcap) = self.forced_dcap else {
            self.restore_to_i2c(i2c);
            return;
        };
        let (r4, r5) = match self.saved_regs {
            Some(saved) => saved,
            None => {
                let s4 = i2c.read_reg(BBTOP_BLOCK, BBTOP_HOST, BBTOP_LPF_REG_I);
                let s5 = i2c.read_reg(BBTOP_BLOCK, BBTOP_HOST, BBTOP_LPF_REG_Q);
                self.saved_regs = Some((s4, s5));
                (s4, s5)
            }
        };
        i2c.write_reg(
            BBTOP_BLOCK,
            BBTOP_HOST,
            BBTOP_LPF_REG_I,
            (r4 & !BBTOP_LPF_DCAP_MASK) | (dcap & BBTOP_LPF_DCAP_MASK),
        );
        i2c.write_reg(
            BBTOP_BLOCK,
            BBTOP_HOST,
            BBTOP_LPF_REG_Q,
            (r5 & !BBTOP_LPF_DCAP_MASK) | (dcap & BBTOP_LPF_DCAP_MASK),
        );
    }

    /// Restore the PHY-calibrated `0x67:0:4/5` values if an override was previously written.
    pub fn restore_to_i2c(&mut self, i2c: &mut impl RfI2c) {
        if let Some((r4, r5)) = self.saved_regs.take() {
            i2c.write_reg(BBTOP_BLOCK, BBTOP_HOST, BBTOP_LPF_REG_I, r4);
            i2c.write_reg(BBTOP_BLOCK, BBTOP_HOST, BBTOP_LPF_REG_Q, r5);
        }
    }
}

// ---------------------------------------------------------------------------
// Manual / automatic RX gain config & 20 ms refresh tracker
// ---------------------------------------------------------------------------

/// Decode the calibrated maximum RX gain index from `AGC_FORCE_REG` (`0x6001_c02c`).
#[inline]
pub const fn decode_agc_max_gain(agc_force_reg: u32) -> u8 {
    let max = ((agc_force_reg & AGC_GAIN_MAX_MASK) >> AGC_GAIN_MAX_SHIFT) as u8;
    if max <= AGC_GAIN_MAX_VALID {
        max
    } else {
        0
    }
}

/// Receive gain control policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RxGainMode {
    /// Hardware Wi-Fi AGC enabled.
    Auto,
    /// Fixed PHY gain-table index forced via `phy_force_rx_gain(1, idx)`.
    Manual(u8),
}

/// Tracks RX gain mode and enforces periodic re-forcing (> 20 ms) for manual gain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RxGainTracker {
    pub mode: RxGainMode,
    pub max_gain: u8,
    pub refresh_interval_ms: u64,
    pub last_applied_ms: u64,
    pub has_applied: bool,
}

impl RxGainTracker {
    /// Create a new tracker in automatic AGC mode with a 20 ms manual refresh interval.
    pub const fn new(max_gain: u8) -> Self {
        Self {
            mode: RxGainMode::Auto,
            max_gain,
            refresh_interval_ms: GAIN_REFRESH_MS,
            last_applied_ms: 0,
            has_applied: false,
        }
    }

    /// Update the calibrated maximum gain index read from `AGC_FORCE_REG`.
    pub fn set_max_gain(&mut self, max_gain: u8) {
        self.max_gain = max_gain;
    }

    /// Change the active gain mode, rejecting manual indices above `max_gain` (when non-zero).
    pub fn set_mode(&mut self, mode: RxGainMode) -> Result<(), SdrError> {
        if let RxGainMode::Manual(idx) = mode {
            if self.max_gain > 0 && idx > self.max_gain {
                return Err(SdrError::InvalidArg);
            }
        }
        self.mode = mode;
        self.has_applied = false;
        Ok(())
    }

    /// Return `(force_enable, clamped_gain_index)` for `phy_force_rx_gain`.
    #[inline]
    pub const fn hw_args(&self) -> (bool, u8) {
        match self.mode {
            RxGainMode::Auto => {
                let idx = if self.max_gain > 0 && AGC_DEFAULT_INDEX > self.max_gain {
                    self.max_gain
                } else {
                    AGC_DEFAULT_INDEX
                };
                (false, idx)
            }
            RxGainMode::Manual(idx) => {
                let clamped = if self.max_gain > 0 && idx > self.max_gain {
                    self.max_gain
                } else {
                    idx
                };
                (true, clamped)
            }
        }
    }

    /// Record that the gain configuration was just written to hardware at `now_ms`.
    pub fn mark_applied(&mut self, now_ms: u64) {
        self.last_applied_ms = now_ms;
        self.has_applied = true;
    }

    /// Return true when a manual gain must be re-forced (never applied, or older than `refresh_interval_ms`).
    #[inline]
    pub const fn needs_refresh(&self, now_ms: u64) -> bool {
        matches!(self.mode, RxGainMode::Manual(_))
            && (!self.has_applied
                || now_ms.saturating_sub(self.last_applied_ms) > self.refresh_interval_ms)
    }
}

// ---------------------------------------------------------------------------
// Hardware frequency-memory crystal-ppb propagation (`0x6000_e0c0/e0c4/e148`)
// ---------------------------------------------------------------------------

#[cfg(openmac_target_esp32s3)]
static S_APPLIED_FREQ_MEM_PPB: AtomicI32 = AtomicI32::new(0);

/// Apply a crystal correction (`corr_ppb`) to the 85-entry ESP32-S3 hardware Wi-Fi/BLE
/// channel frequency table (`0x6000_e0c0/e0c4/e148`) so packet radios inherit CTDO disciplining.
///
/// Tracks the previously applied ppb so repeated calls apply only the delta (idempotent).
/// Returns the delta in ppb that was applied (`0` if unchanged).
#[cfg(openmac_target_esp32s3)]
pub fn apply_xtal_ppb_to_phy_freq_mem(corr_ppb: i32) -> Result<i32, SdrError> {
    if !(-MAX_CORR_PPB..=MAX_CORR_PPB).contains(&corr_ppb) {
        return Err(SdrError::InvalidArg);
    }
    let prev_ppb = S_APPLIED_FREQ_MEM_PPB.load(Ordering::Relaxed);
    let delta_ppb = corr_ppb.saturating_sub(prev_ppb);
    if delta_ppb == 0 {
        return Ok(0);
    }

    for entry in 0..PHY_FREQ_MEM_ENTRIES {
        let addr = (entry as u32) * 3 + 1; // word 1 holds the 24-bit SDM word
        let delta_sdm =
            compute_freq_mem_sdm_delta(2400 + entry as u32, delta_ppb, DEFAULT_XTAL_HZ);
        if delta_sdm == 0 {
            continue;
        }
        // Safety: accesses ESP32-S3 hardware frequency memory registers via
        // `openmac_idf_sys::mmio`. The whole address/read/write/strobe sequence
        // runs under the MMIO RMW lock so no other core can interleave between
        // the steps; the plain (unlocked) helpers are correct inside because
        // `with_mmio_rmw_lock` already holds the lock.
        openmac_idf_sys::mmio::with_mmio_rmw_lock(|| unsafe {
            rmw32(PHY_FREQ_MEM_CTRL_REG, PHY_FREQ_MEM_ADDR_MASK, addr);
            let word = read32(PHY_FREQ_MEM_DATA_REG);
            let cur_sdm = (word & 0x00ff_ffff) as i32;
            let next_sdm = (cur_sdm.wrapping_add(delta_sdm) as u32) & 0x00ff_ffff;
            write32(PHY_FREQ_MEM_WDATA_REG, (word & 0xff00_0000) | next_sdm);
            set_bits32(PHY_FREQ_MEM_CTRL_REG, PHY_FREQ_MEM_WR_STROBE_BIT);
            clear_bits32(PHY_FREQ_MEM_CTRL_REG, PHY_FREQ_MEM_WR_STROBE_BIT);
        });
    }

    S_APPLIED_FREQ_MEM_PPB.store(corr_ppb, Ordering::Relaxed);
    Ok(delta_ppb)
}

/// Host / non-ESP32-S3 stub for [`apply_xtal_ppb_to_phy_freq_mem`].
#[cfg(not(openmac_target_esp32s3))]
pub fn apply_xtal_ppb_to_phy_freq_mem(corr_ppb: i32) -> Result<i32, SdrError> {
    if !(-MAX_CORR_PPB..=MAX_CORR_PPB).contains(&corr_ppb) {
        return Err(SdrError::InvalidArg);
    }
    Err(SdrError::UnsupportedTarget)
}

// ---------------------------------------------------------------------------
// ESP32-S3 hardware `RadioLo` wrapper (pure-Rust openmac-phy, zero blobs)
// ---------------------------------------------------------------------------

/// `RfI2c` adapter backed directly by `openmac_phy::esp32s3::init::g_phyFuns`.
#[cfg(openmac_target_esp32s3)]
struct PhyRomI2c {
    funcs: &'static openmac_phy::esp32s3::rom::PhyRomFuncs,
}

#[cfg(openmac_target_esp32s3)]
impl RfI2c for PhyRomI2c {
    fn read_reg(&mut self, block: u8, host: u8, reg: u8) -> u8 {
        if let Some(f) = self.funcs.i2c_readReg {
            unsafe { f(block, host, reg) }
        } else {
            0
        }
    }

    fn write_reg(&mut self, block: u8, host: u8, reg: u8, val: u8) {
        if let Some(f) = self.funcs.i2c_writeReg {
            unsafe { f(block, host, reg, val) }
        }
    }
}

/// ESP32-S3 RX-only LO / gain / LPF controller built on pure-Rust `openmac-phy`.
#[cfg(openmac_target_esp32s3)]
pub struct RadioLo {
    fast_lock: FastLockCache,
    lpf: LpfState,
    gain: RxGainTracker,
    last_plan: Option<LoPlan>,
}

#[cfg(openmac_target_esp32s3)]
impl Default for RadioLo {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(openmac_target_esp32s3)]
impl RadioLo {
    /// Create a new controller instance (call once `openmac_phy` has initialised `g_phyFuns`).
    pub fn new() -> Self {
        let max_gain = unsafe { decode_agc_max_gain(read32(crate::regs::AGC_FORCE_REG)) };
        Self {
            fast_lock: FastLockCache::new(),
            lpf: LpfState::new(),
            gain: RxGainTracker::new(max_gain),
            last_plan: None,
        }
    }

    fn rom_funcs() -> Result<&'static openmac_phy::esp32s3::rom::PhyRomFuncs, SdrError> {
        let ptr = unsafe { openmac_phy::esp32s3::init::g_phyFuns };
        if ptr.is_null() {
            return Err(SdrError::NotReady);
        }
        Ok(unsafe { &*ptr })
    }

    /// Borrow the RFPLL fast-lock cache.
    pub fn fast_lock_cache(&self) -> &FastLockCache {
        &self.fast_lock
    }

    /// Enable or disable RFPLL fast-lock caching and adjust its settle delay.
    pub fn set_fast_lock(&mut self, enabled: bool, settle_us: u32) {
        self.fast_lock.set_enabled(enabled);
        self.fast_lock.set_settle_us(settle_us);
    }

    /// Configure the analogue RX low-pass filter (`0` = widest, or `13..=69` MHz).
    pub fn set_lpf_mhz(&mut self, bw_mhz: u32) -> Result<u8, SdrError> {
        self.lpf.set_bandwidth_mhz(bw_mhz)
    }

    /// Restore automatic PHY-calibrated analogue RX low-pass filter control.
    pub fn set_lpf_auto(&mut self) {
        self.lpf.set_auto();
    }

    /// Apply any pending LPF override before a capture snapshot.
    pub fn apply_lpf(&mut self) -> Result<(), SdrError> {
        let funcs = Self::rom_funcs()?;
        let mut i2c = PhyRomI2c { funcs };
        self.lpf.apply_to_i2c(&mut i2c);
        Ok(())
    }

    /// Restore PHY-calibrated LPF registers after a capture or before retuning.
    pub fn restore_lpf(&mut self) -> Result<(), SdrError> {
        let funcs = Self::rom_funcs()?;
        let mut i2c = PhyRomI2c { funcs };
        self.lpf.restore_to_i2c(&mut i2c);
        Ok(())
    }

    /// Configure automatic AGC or fixed manual RX gain index.
    pub fn set_gain_mode(&mut self, mode: RxGainMode) -> Result<(), SdrError> {
        let max_gain = unsafe { decode_agc_max_gain(read32(crate::regs::AGC_FORCE_REG)) };
        self.gain.set_max_gain(max_gain);
        self.gain.set_mode(mode)?;
        self.apply_gain(0);
        Ok(())
    }

    /// Force the current gain configuration immediately and record `now_ms`.
    pub fn apply_gain(&mut self, now_ms: u64) {
        let (en, idx) = self.gain.hw_args();
        unsafe {
            openmac_phy::esp32s3::init::phy_force_rx_gain(if en { 1 } else { 0 }, idx);
        }
        self.gain.mark_applied(now_ms);
    }

    /// Re-apply forced manual gain if more than 20 ms have elapsed since last application.
    pub fn refresh_gain_if_due(&mut self, now_ms: u64) -> bool {
        if self.gain.needs_refresh(now_ms) {
            self.apply_gain(now_ms);
            true
        } else {
            false
        }
    }

    /// Toggle the ESP32-S3 5/6 receive LO divider (`0x65:1:0[4]`).
    pub fn select_lo_div_5_6(&self, enable: bool) -> Result<bool, SdrError> {
        let funcs = Self::rom_funcs()?;
        let mut i2c = PhyRomI2c { funcs };
        let old = i2c.read_reg(CKGEN_BLOCK, CKGEN_HOST, CKGEN_LO_DIV_REG);
        let next = if enable {
            old | CKGEN_LO_DIV_5_6_MASK
        } else {
            old & !CKGEN_LO_DIV_5_6_MASK
        };
        if next != old {
            i2c.write_reg(CKGEN_BLOCK, CKGEN_HOST, CKGEN_LO_DIV_REG, next);
            Ok(true)
        } else {
            Ok(false)
        }
    }

    /// Check whether the RFPLL VCO control voltage lies inside its lock window (`0x62:1:12[3:2] == 0`).
    pub fn pll_in_window(&self) -> Result<bool, SdrError> {
        let funcs = Self::rom_funcs()?;
        let mut i2c = PhyRomI2c { funcs };
        let status = i2c.read_reg(RFPLL_CAP_BLOCK, RFPLL_HOST, RFPLL_STATUS_REG);
        Ok((status & RFPLL_STATUS_VCO_MASK) == 0)
    }

    /// Tune the receiver front end cleanly for RX-only capture using pure-Rust `openmac-phy`.
    pub fn tune(
        &mut self,
        freq_mhz: u32,
        fofs_khz: i32,
        corr_ppb: i32,
        now_ms: u64,
    ) -> Result<LoPlan, SdrError> {
        let plan = plan_lo(freq_mhz, fofs_khz, corr_ppb)?;
        let funcs = Self::rom_funcs()?;

        // Always calibrate with the normal divider before toggling 5/6 post-setup.
        let mut i2c = PhyRomI2c { funcs };
        self.lpf.restore_to_i2c(&mut i2c);
        let old_ck = i2c.read_reg(CKGEN_BLOCK, CKGEN_HOST, CKGEN_LO_DIV_REG);
        if (old_ck & CKGEN_LO_DIV_5_6_MASK) != 0 {
            i2c.write_reg(
                CKGEN_BLOCK,
                CKGEN_HOST,
                CKGEN_LO_DIV_REG,
                old_ck & !CKGEN_LO_DIV_5_6_MASK,
            );
        }

        // Key the fast-lock cache on the VCO target `plan.pll_mhz` so tunes with
        // different `fofs_khz` or 5/6 divider states never reuse stale cap codes.
        let cache_key = plan.pll_mhz;
        let used_fast_lock = self.fast_lock.is_enabled()
            && self
                .fast_lock
                .restore_cap_and_sdm(cache_key, plan.sdm.bytes, &mut i2c);
        if !used_fast_lock {
            let cal_mhz = if plan.is_wifi_channel {
                freq_mhz as u16
            } else {
                CAL_CHANNEL_MHZ as u16
            };
            let pll_off_i16 = i16::try_from(plan.pll_offset_khz).map_err(|_| SdrError::InvalidArg)?;
            let pll_mhz_u16 = u16::try_from(plan.pll_mhz).map_err(|_| SdrError::InvalidArg)?;
            unsafe {
                openmac_phy::esp32s3::rfpll_freq::set_chanfreq(cal_mhz, 0);
                if !plan.is_wifi_channel {
                    openmac_phy::esp32s3::rfpll_freq::set_rf_freq_offset(
                        0,
                        pll_mhz_u16,
                        pll_off_i16,
                    );
                }
            }
        }

        // Force RX-only front end, disengage TX tone, enable RX clock, then apply 5/6 divider.
        unsafe {
            openmac_phy::esp32s3::reg_i2c::stop_tx_tone(1);
            if let Some(f) = funcs.pbus_workmode {
                f();
            }
            if let Some(f) = funcs.pbus_xpd_tx_off {
                f();
            }
            if let Some(f) = funcs.pbus_xpd_rx_on {
                f(1);
            }
            if let Some(f) = funcs.set_rxclk_en {
                f(1);
            }
        }

        self.apply_gain(now_ms);
        self.select_lo_div_5_6(plan.use_div_5_6)?;
        self.apply_lpf()?;
        openmac_idf_sys::rtos::delay_us(self.fast_lock.active_settle_us());

        self.last_plan = Some(plan);
        if !self.pll_in_window()? {
            self.fast_lock.invalidate(cache_key);
            return Err(SdrError::PllOutOfWindow);
        }
        if !used_fast_lock && self.fast_lock.is_enabled() {
            self.fast_lock.save_from_i2c(cache_key, &mut i2c);
        }
        Ok(plan)
    }

    /// Program the 24-bit SDM directly for sub-kHz fine tuning after initial channel calibration.
    pub fn tune_direct_sdm(
        &mut self,
        rf_hz: u64,
        xtal_hz: u32,
        corr_ppb: i32,
    ) -> Result<SdmTuning, SdrError> {
        let min_hz = (FREQ_MIN_MHZ as u64) * 1_000_000;
        let max_hz = (FREQ_MAX_MHZ as u64) * 1_000_000;
        if !(min_hz..=max_hz).contains(&rf_hz) || !(-MAX_CORR_PPB..=MAX_CORR_PPB).contains(&corr_ppb)
        {
            return Err(SdrError::InvalidArg);
        }
        let funcs = Self::rom_funcs()?;
        let sdm = compute_rfpll_sdm(rf_hz, xtal_hz, corr_ppb);

        // Disengage the 5/6 LO divider during VCO calibration, matching `tune()`.
        self.select_lo_div_5_6(false)?;
        let cal_ok = unsafe {
            openmac_phy::esp32s3::rfpll_freq::write_rfpll_sdm(sdm.bytes.as_ptr());
            openmac_phy::esp32s3::rfpll_freq::restart_cal();
            openmac_phy::esp32s3::rfpll_freq::wait_rfpll_cal_end()
        };
        self.select_lo_div_5_6(sdm.divided)?;
        openmac_idf_sys::rtos::delay_us(FASTLOCK_DEFAULT_SETTLE_US as u32);
        if !cal_ok || !self.pll_in_window()? {
            let mut i2c = PhyRomI2c { funcs };
            let _ = i2c.read_reg(RFPLL_CAP_BLOCK, RFPLL_HOST, RFPLL_STATUS_REG);
            return Err(SdrError::PllOutOfWindow);
        }

        let rf_mhz = (rf_hz / 1_000_000) as u32;
        let rf_fofs_khz = ((rf_hz % 1_000_000) / 1_000) as i32;
        let target_pll_khz = div_round_i128(sdm.target_pll_hz as i128, 1_000);
        let pll_mhz = (target_pll_khz / 1_000) as u32;
        let pll_offset_khz = (target_pll_khz - (pll_mhz as i128) * 1_000) as i32;
        self.last_plan = Some(LoPlan {
            rf_mhz,
            rf_fofs_khz,
            corr_ppb,
            use_div_5_6: sdm.divided,
            target_pll_hz: sdm.target_pll_hz,
            pll_mhz,
            pll_offset_khz,
            is_wifi_channel: false,
            residual_hz: sdm.residual_hz,
            sdm,
        });
        Ok(sdm)
    }

    /// Return the last successfully planned LO tune.
    pub fn last_plan(&self) -> Option<LoPlan> {
        self.last_plan
    }
}
