//! 3GPP TS 36.211 §5.7 Physical Random Access Channel (`PRACH`) Formats `0..=4`.
//!
//! Uses the exact `O(N_ZC)` closed-form DFT identity for prime-length Zadoff-Chu sequences
//! (`N_ZC = 839` for Formats `0..=3`, `N_ZC = 139` for Format `4`) and reuses
//! [`crate::ul::scfdma::mixed_radix_dft`] for `1.92 MS/s` baseband synthesis (`1536`-pt /
//! `256`-pt) and matched-filter correlation detection.
//!
//! Waveform synthesis ([`synthesize_prach_tx`]) is strictly gated behind `tx-lab` / `cfg(test)`
//! and requires a [`crate::ul::TxPermitToken`] (alias [`crate::ul::PrachPermit`]).

use crate::phy::math::{log10_f32, max_f32, Complex32, PI, TAU};
#[cfg(any(test, feature = "tx-lab"))]
use crate::phy::math::sqrt_f32;
use crate::ul::scfdma::mixed_radix_dft;
#[cfg(any(test, feature = "tx-lab"))]
use crate::ul::TxPermitToken;
use crate::{LteError, LteResult};

/// Zadoff-Chu length for PRACH preamble Formats `0..=3`.
pub const PRACH_N_ZC_LONG: usize = 839;
/// Zadoff-Chu length for PRACH preamble Format `4`.
pub const PRACH_N_ZC_SHORT: usize = 139;
/// Total number of random access preambles per cell.
pub const PRACH_NUM_PREAMBLES: u8 = 64;

/// 3GPP TS 36.211 Table 5.7.2-2 `N_CS` values for Formats `0..=3`, unrestricted set.
pub const N_CS_UNRESTRICTED_839: [u16; 16] = [
    0, 13, 15, 18, 22, 26, 32, 38, 46, 59, 76, 93, 119, 167, 279, 419,
];

/// 3GPP TS 36.211 Table 5.7.2-2 `N_CS` values for Formats `0..=3`, restricted set (`0..=14`).
pub const N_CS_RESTRICTED_839: [u16; 15] = [
    15, 18, 22, 26, 32, 38, 46, 55, 68, 82, 100, 128, 158, 202, 237,
];

/// 3GPP TS 36.211 Table 5.7.2-3 `N_CS` values for Format `4` (`0..=6`).
pub const N_CS_FORMAT4_139: [u16; 7] = [2, 4, 6, 8, 10, 12, 15];

/// Even-indexed physical roots from 3GPP TS 36.211 Table 5.7.2-4 (`N_ZC = 839`, all `838`
/// logical indices `0..=837`). Every consecutive pair satisfies `u_{2i+1} = 839 - u_{2i}`
/// (verified against ETSI TS 136 211 V8.9.0 Table 5.7.2-4), halving `.rodata` to `838` bytes.
const TABLE_5_7_2_4_EVEN: [u16; 419] = [
    129, 140, 120, 210, 168,  84, 105,  93,  70,  60,   2,   1,  56, 112,
    148,  80,  42,  40,  35,  73, 146,  31,  28,  30,  27,  29,  24,  48,
     68,  74, 178, 136,  86,  78,  43,  39,  20,  21,  95, 202, 190, 181,
    137, 125, 151, 217, 128, 142, 122, 203, 118, 110,  89, 103,  61,  55,
     15,  14,  12,  23,  34,  37,  46, 207, 179, 145, 130, 223, 228, 227,
    132, 133, 143, 135, 161, 201, 173, 106,  83,  91,  66,  53,  10,   9,
      7,   8,  16,  47,  64,  57, 104, 101, 108, 208, 184, 197, 191, 121,
    141, 149, 216, 218, 152, 144, 134, 138, 199, 162, 176, 119, 158, 164,
    174, 171, 170,  87, 169,  88, 107,  81,  82, 100,  98,  71,  59,  65,
     50,  49,  26,  17,  13,   6,   5,  33,  51,  75,  99,  96,  97, 166,
    172, 175, 187, 163, 185, 200, 114, 189, 115, 194, 195, 192, 182, 157,
    156, 211, 154, 123, 139, 212, 153, 213, 215, 150, 225, 224, 221, 220,
    127, 147, 124, 193, 205, 206, 116, 160, 186, 167,  79,  85,  77,  92,
     58,  62,  69,  54,  36,  32,  25,  18,  11,   4,   3,  19,  22,  41,
     38,  44,  52,  45,  63,  67,  72,  76,  94, 102,  90, 109, 165, 111,
    209, 204, 117, 188, 159, 198, 113, 183, 180, 177, 196, 155, 214, 126,
    131, 219, 222, 226, 230, 232, 262, 252, 418, 416, 413, 411, 376, 395,
    283, 285, 379, 390, 363, 384, 388, 386, 361, 387, 360, 310, 354, 328,
    315, 337, 349, 335, 324, 323, 320, 334, 359, 295, 385, 292, 291, 381,
    399, 380, 397, 369, 377, 410, 407, 281, 414, 247, 277, 271, 272, 264,
    259, 237, 239, 244, 243, 275, 278, 250, 246, 417, 248, 394, 393, 370,
    365, 300, 299, 364, 362, 298, 312, 313, 314, 353, 352, 343, 327, 350,
    326, 319, 332, 333, 348, 347, 322, 330, 338, 341, 340, 342, 301, 366,
    401, 371, 408, 375, 249, 269, 238, 234, 257, 273, 255, 254, 245, 251,
    412, 372, 282, 403, 396, 392, 391, 382, 389, 294, 297, 311, 344, 345,
    318, 331, 325, 321, 346, 339, 351, 306, 289, 400, 378, 374, 415, 270,
    241, 231, 260, 268, 276, 409, 398, 290, 304, 308, 358, 316, 293, 288,
    284, 368, 253, 256, 263, 242, 274, 402, 383, 357, 329, 317, 307, 286,
    287, 266, 261, 236, 303, 356, 355, 405, 404, 406, 235, 267, 302, 309,
    265, 233, 367, 296, 336, 305, 373, 280, 279, 419, 240, 258, 229,
];

/// LTE PRACH preamble format (TS 36.211 Table 5.7.1-1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PrachFormat {
    Format0,
    Format1,
    Format2,
    Format3,
    Format4,
}

impl PrachFormat {
    /// Zadoff-Chu sequence length (`839` for Formats `0..=3`, `139` for Format `4`).
    #[inline]
    pub const fn n_zc(self) -> usize {
        match self {
            Self::Format4 => PRACH_N_ZC_SHORT,
            _ => PRACH_N_ZC_LONG,
        }
    }

    /// Subcarrier spacing `delta_f_RA` in Hz (`1250` for Formats `0..=3`, `7500` for Format `4`).
    #[inline]
    pub const fn subcarrier_spacing_hz(self) -> u32 {
        match self {
            Self::Format4 => 7_500,
            _ => 1_250,
        }
    }

    /// Cyclic prefix duration `T_CP` in `T_s` units (`30.72 MHz`).
    #[inline]
    pub const fn t_cp_ts(self) -> usize {
        match self {
            Self::Format0 => 3_168,
            Self::Format1 => 21_024,
            Self::Format2 => 6_240,
            Self::Format3 => 21_024,
            Self::Format4 => 448,
        }
    }

    /// Sequence duration `T_SEQ` in `T_s` units (`30.72 MHz`).
    #[inline]
    pub const fn t_seq_ts(self) -> usize {
        match self {
            Self::Format0 | Self::Format1 => 24_576,
            Self::Format2 | Self::Format3 => 49_152,
            Self::Format4 => 4_096,
        }
    }

    /// Guard time duration `T_GT` in `T_s` units (`30.72 MHz`, TS 36.211 Table 5.7.1-1).
    #[inline]
    pub const fn t_gt_ts(self) -> usize {
        match self {
            Self::Format0 => 2_976,
            Self::Format1 => 15_840,
            Self::Format2 => 6_048,
            Self::Format3 => 21_984,
            Self::Format4 => 288,
        }
    }

    /// Number of identical ZC sequence repetitions (`2` for Formats `2`/`3`, `1` otherwise).
    #[inline]
    pub const fn repetitions(self) -> usize {
        match self {
            Self::Format2 | Self::Format3 => 2,
            _ => 1,
        }
    }

    /// Single-symbol DFT/IDFT length at `1.92 MS/s` (`1536` for Formats `0..=3`, `256` for `4`).
    #[inline]
    pub const fn fft_len_1p92m(self) -> usize {
        match self {
            Self::Format4 => 256,
            _ => 1_536,
        }
    }

    /// CP length in samples at `1.92 MS/s`.
    #[inline]
    pub const fn cp_samples_1p92m(self) -> usize {
        self.t_cp_ts() / 16
    }

    /// Guard time length in samples at `1.92 MS/s`.
    #[inline]
    pub const fn gt_samples_1p92m(self) -> usize {
        self.t_gt_ts() / 16
    }

    /// Total preamble length (CP + repeated sequence + guard time) in samples at `1.92 MS/s`.
    #[inline]
    pub const fn total_samples_1p92m(self) -> usize {
        self.cp_samples_1p92m() + self.repetitions() * self.fft_len_1p92m() + self.gt_samples_1p92m()
    }
}

/// Root sequence specifier: either a logical index mapped via TS 36.211 Tables 5.7.2-4/5
/// or a direct physical Zadoff-Chu root `u` (`1 <= u < N_ZC`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PrachRootSpec {
    Logical(u16),
    Physical(u16),
}

/// PRACH configuration shared by TX synthesis and RX preamble detection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PrachConfig {
    pub format: PrachFormat,
    pub root: PrachRootSpec,
    /// `zeroCorrelationZoneConfig` (`0..=15` unrestricted, `0..=14` restricted, `0..=6` Format 4).
    pub zcz_config: u8,
    /// Enables high-speed restricted cyclic-shift set (Formats `0..=3` only).
    pub high_speed_flag: bool,
    /// Starting DFT bin inside the `1.92 MS/s` PRACH FFT (`1536` or `256` bins).
    pub freq_offset_bins: usize,
}

impl PrachConfig {
    /// Returns the number of cyclic shifts available for the base root sequence.
    pub fn shifts_per_root(&self) -> LteResult<u16> {
        let n_cs = prach_n_cs(self.format, self.zcz_config, self.high_speed_flag)?;
        if n_cs == 0 {
            return Ok(1);
        }
        if self.high_speed_flag && self.format != PrachFormat::Format4 {
            let u = self.physical_root_at(0)?;
            return Ok(restricted_shift_count(u, self.format.n_zc() as u16, n_cs));
        }
        Ok((self.format.n_zc() as u16) / n_cs)
    }

    /// Resolves the physical root sequence `u` and cyclic shift `C_v` for `preamble_id` (`0..=63`).
    pub fn resolve_preamble(&self, preamble_id: u8) -> LteResult<(u16, u16)> {
        if preamble_id >= PRACH_NUM_PREAMBLES {
            return Err(LteError::InvalidArg);
        }
        let n_zc = self.format.n_zc();
        let n_cs = prach_n_cs(self.format, self.zcz_config, self.high_speed_flag)?;
        let per_root = if self.high_speed_flag && self.format != PrachFormat::Format4 {
            // Walk physical roots counting valid restricted shifts per root.
            let mut remaining = preamble_id as u16;
            let mut root_off = 0u16;
            loop {
                let u = self.physical_root_at(root_off)?;
                let count = restricted_shift_count(u, n_zc as u16, n_cs);
                if count == 0 {
                    root_off += 1;
                    if root_off >= n_zc as u16 {
                        return Err(LteError::InvalidArg);
                    }
                    continue;
                }
                if remaining < count {
                    let c_v = cyclic_shift_c_v_restricted(u, n_zc as u16, n_cs, remaining)?;
                    return Ok((u, c_v));
                }
                remaining -= count;
                root_off += 1;
            }
        } else if n_cs == 0 {
            let u = self.physical_root_at(preamble_id as u16)?;
            return Ok((u, 0));
        } else {
            (n_zc as u16) / n_cs
        };
        let root_off = (preamble_id as u16) / per_root;
        let v = (preamble_id as u16) % per_root;
        let u = self.physical_root_at(root_off)?;
        let c_v = cyclic_shift_c_v(self.format, u, n_cs, v, false)?;
        Ok((u, c_v))
    }

    fn physical_root_at(&self, offset: u16) -> LteResult<u16> {
        let n_zc = self.format.n_zc() as u16;
        let modulus = (n_zc - 1) as u32; // 838 for Formats 0..=3, 138 for Format 4
        match self.root {
            PrachRootSpec::Logical(idx) => {
                let wrapped = ((idx as u32) + (offset as u32)) % modulus;
                logical_to_physical_root(self.format, wrapped as u16)
            }
            PrachRootSpec::Physical(base_u) => {
                if base_u == 0 || base_u >= n_zc {
                    return Err(LteError::InvalidArg);
                }
                let u = ((base_u as u32 - 1 + offset as u32) % modulus) as u16 + 1;
                Ok(u)
            }
        }
    }
}

/// Computes the 3GPP TS 36.211 §5.7.1 PRACH starting DFT bin (`phi + K * (k_0 + 1/2)`)
/// wrapped modulo `format.fft_len_1p92m()`.
///
/// `n_prb_ra` is the starting PRB index (`0..=n_rb_ul - 6`) and `n_rb_ul` is the uplink
/// system bandwidth in PRBs (`6..=100`).
pub fn prach_freq_offset_bins(
    format: PrachFormat,
    n_prb_ra: usize,
    n_rb_ul: usize,
) -> LteResult<usize> {
    if n_rb_ul < 6 || n_prb_ra + 6 > n_rb_ul {
        return Err(LteError::InvalidArg);
    }
    let (phi, k_ratio): (isize, isize) = match format {
        PrachFormat::Format4 => (2, 2),
        _ => (7, 12),
    };
    let k0 = (n_prb_ra * 12) as isize - ((n_rb_ul * 12) as isize) / 2;
    let k_bar = phi + k_ratio * k0 + k_ratio / 2;
    let dft_len = format.fft_len_1p92m() as isize;
    Ok(k_bar.rem_euclid(dft_len) as usize)
}

/// Detected PRACH preamble report produced by [`detect_prach_preamble`].
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct PrachDetection {
    pub preamble_id: u8,
    pub root_u: u16,
    pub c_v: u16,
    /// Estimated arrival offset in `1.92 MS/s` samples relative to `rx_samples[0]`.
    pub timing_offset_samples: usize,
    /// Equivalent timing advance in `T_s` (`30.72 MHz`) ticks (`timing_offset_samples * 16`).
    pub timing_advance_ts: u32,
    pub peak_power: f32,
    pub noise_floor: f32,
    pub snr_db: f32,
}

/// Looks up `N_CS` from TS 36.211 Tables 5.7.2-2 and 5.7.2-3.
pub fn prach_n_cs(format: PrachFormat, zcz_config: u8, high_speed_flag: bool) -> LteResult<u16> {
    if format == PrachFormat::Format4 {
        return N_CS_FORMAT4_139
            .get(zcz_config as usize)
            .copied()
            .ok_or(LteError::InvalidArg);
    }
    if high_speed_flag {
        N_CS_RESTRICTED_839
            .get(zcz_config as usize)
            .copied()
            .ok_or(LteError::InvalidArg)
    } else {
        N_CS_UNRESTRICTED_839
            .get(zcz_config as usize)
            .copied()
            .ok_or(LteError::InvalidArg)
    }
}

/// Exact TS 36.211 Table 5.7.2-5 mapping for Format `4` (`N_ZC = 139`, logical `0..138`).
pub const fn logical_to_physical_root_format4(logical_idx: u16) -> Option<u16> {
    if logical_idx >= 138 {
        return None;
    }
    if logical_idx % 2 == 0 {
        Some(1 + logical_idx / 2)
    } else {
        Some(138 - logical_idx / 2)
    }
}

/// Maps a logical root sequence index to physical root `u` (`1..N_ZC`).
///
/// Format `4` covers the full `0..138` range (TS 36.211 Table 5.7.2-5); Formats `0..=3` cover
/// the full `0..838` range (TS 36.211 Table 5.7.2-4 via conjugate-pair compression).
pub fn logical_to_physical_root(format: PrachFormat, logical_idx: u16) -> LteResult<u16> {
    if format == PrachFormat::Format4 {
        return logical_to_physical_root_format4(logical_idx).ok_or(LteError::InvalidArg);
    }
    let idx = logical_idx as usize;
    let even = TABLE_5_7_2_4_EVEN
        .get(idx / 2)
        .copied()
        .ok_or(LteError::InvalidArg)?;
    if idx & 1 == 0 {
        Ok(even)
    } else {
        Ok((PRACH_N_ZC_LONG as u16) - even)
    }
}

/// Modular inverse `a^-1 mod m` for odd prime `m` (extended Euclidean algorithm).
const fn mod_inv_u16(a: u16, m: u16) -> u16 {
    let mut t: i32 = 0;
    let mut new_t: i32 = 1;
    let mut r: i32 = m as i32;
    let mut new_r: i32 = (a % m) as i32;
    while new_r != 0 {
        let q = r / new_r;
        let tmp_t = t - q * new_t;
        t = new_t;
        new_t = tmp_t;
        let tmp_r = r - q * new_r;
        r = new_r;
        new_r = tmp_r;
    }
    if t < 0 {
        t += m as i32;
    }
    t as u16
}

/// Computes `d_u` for TS 36.211 §5.7.2 restricted cyclic-shift sets.
const fn restricted_du(u: u16, n_zc: u16) -> u16 {
    let p = mod_inv_u16(u, n_zc);
    if p < n_zc / 2 {
        p
    } else {
        n_zc - p
    }
}

/// Computes `(d_start, n_shift, n_group, n_bar_shift)` per 3GPP TS 36.211 §5.7.2 restricted set.
fn restricted_set_params(u: u16, n_zc: u16, n_cs: u16) -> Option<(u16, u16, u16, u16)> {
    if n_cs == 0 {
        return None;
    }
    let d_u = restricted_du(u, n_zc);
    if d_u >= n_cs && d_u < n_zc / 3 {
        let n_shift = d_u / n_cs;
        let d_start = 2 * d_u + n_shift * n_cs;
        let n_group = n_zc / d_start;
        let rem = n_zc.saturating_sub(2 * d_u + n_group * d_start);
        let n_bar_shift = (rem / n_cs).min(n_shift);
        Some((d_start, n_shift, n_group, n_bar_shift))
    } else if d_u >= n_zc / 3 && d_u <= (n_zc - n_cs) / 2 {
        let n_shift = (n_zc - 2 * d_u) / n_cs;
        let d_start = n_zc - 2 * d_u + n_shift * n_cs;
        let n_group = d_u / d_start;
        let rem = d_u.saturating_sub(n_group * d_start);
        let n_bar_shift = (rem / n_cs).min(n_shift);
        Some((d_start, n_shift, n_group, n_bar_shift))
    } else {
        None
    }
}

/// Number of valid cyclic shifts for a root under TS 36.211 §5.7.2 restricted sets.
fn restricted_shift_count(u: u16, n_zc: u16, n_cs: u16) -> u16 {
    if n_cs == 0 {
        return 1;
    }
    match restricted_set_params(u, n_zc, n_cs) {
        Some((_, n_shift, n_group, n_bar_shift)) => n_group * n_shift + n_bar_shift,
        None => 0,
    }
}

fn cyclic_shift_c_v_restricted(u: u16, n_zc: u16, n_cs: u16, v: u16) -> LteResult<u16> {
    if n_cs == 0 {
        return Ok(0);
    }
    let Some((d_start, n_shift, n_group, n_bar_shift)) = restricted_set_params(u, n_zc, n_cs)
    else {
        return Err(LteError::InvalidArg);
    };
    let total = n_group * n_shift + n_bar_shift;
    if v >= total || n_shift == 0 {
        return Err(LteError::InvalidArg);
    }
    Ok((d_start * (v / n_shift) + (v % n_shift) * n_cs) % n_zc)
}

/// Computes cyclic shift `C_v` per TS 36.211 §5.7.2.
pub fn cyclic_shift_c_v(
    format: PrachFormat,
    root_u: u16,
    n_cs: u16,
    v: u16,
    high_speed_flag: bool,
) -> LteResult<u16> {
    let n_zc = format.n_zc() as u16;
    if root_u == 0 || root_u >= n_zc {
        return Err(LteError::InvalidArg);
    }
    if high_speed_flag && format != PrachFormat::Format4 {
        return cyclic_shift_c_v_restricted(root_u, n_zc, n_cs, v);
    }
    if n_cs == 0 {
        return Ok(0);
    }
    let max_v = n_zc / n_cs;
    if v >= max_v {
        return Err(LteError::InvalidArg);
    }
    Ok(v * n_cs)
}

/// Generates time-domain root Zadoff-Chu sequence `x_u(n) = exp(-j * pi * u * n * (n + 1) / N_ZC)`.
pub fn prach_zc_root(root_u: u16, n_zc: usize, out: &mut [Complex32]) -> LteResult<()> {
    if n_zc == 0 || root_u == 0 || root_u as usize >= n_zc {
        return Err(LteError::InvalidArg);
    }
    if out.len() < n_zc {
        return Err(LteError::BufferTooSmall);
    }
    let u = root_u as u64;
    let m2 = (2 * n_zc) as u64;
    let inv_nzc = -PI / (n_zc as f32);
    for (n, dst) in out[..n_zc].iter_mut().enumerate() {
        let nu = n as u64;
        let exp = (u * nu * (nu + 1)) % m2;
        *dst = Complex32::from_polar(1.0, inv_nzc * (exp as f32));
    }
    Ok(())
}

/// Computes the exact `N_ZC`-point DFT `X_{u,v}(k)` in `O(N_ZC)` operations using the prime-length
/// Zadoff-Chu closed-form DFT identity:
///
/// `X_u(k) = X_u(0) * x_u^*((u^-1 * k) mod N_ZC)`,
/// `X_{u,v}(k) = X_u(k) * exp(+j * 2 * pi * k * C_v / N_ZC)`.
pub fn prach_generate_fd(
    root_u: u16,
    c_v: u16,
    n_zc: usize,
    out_fd: &mut [Complex32],
) -> LteResult<()> {
    if (n_zc != PRACH_N_ZC_LONG && n_zc != PRACH_N_ZC_SHORT)
        || root_u == 0
        || root_u as usize >= n_zc
    {
        return Err(LteError::InvalidArg);
    }
    if out_fd.len() < n_zc {
        return Err(LteError::BufferTooSmall);
    }

    let u = root_u as u64;
    let n64 = n_zc as u64;
    let m2 = 2 * n64;
    let neg_pi_over_n = -PI / (n_zc as f32);
    let pos_pi_over_n = PI / (n_zc as f32);

    // Quadratic Gauss sum X_u(0) = sum_{n=0}^{N_ZC-1} x_u(n).
    let mut x0 = Complex32::ZERO;
    for n in 0..n64 {
        let exp = (u * n * (n + 1)) % m2;
        x0 += Complex32::from_polar(1.0, neg_pi_over_n * (exp as f32));
    }

    let u_inv = mod_inv_u16(root_u, n_zc as u16) as u64;
    let cv64 = (c_v as u64) % n64;
    let shift_step = TAU / (n_zc as f32);

    for (k, dst) in out_fd[..n_zc].iter_mut().enumerate() {
        let k64 = k as u64;
        let a = (u_inv * k64) % n64;
        let exp = (u * a * (a + 1)) % m2;
        let zc_conj = Complex32::from_polar(1.0, pos_pi_over_n * (exp as f32));
        let shift_exp = (k64 * cv64) % n64;
        let shift = Complex32::from_polar(1.0, shift_step * (shift_exp as f32));
        *dst = x0 * zc_conj * shift;
    }
    Ok(())
}

/// Synthesises a `1.92 MS/s` baseband PRACH preamble (`CP + repeated SEQ + GT`).
///
/// Strictly gated behind `tx-lab` / `cfg(test)` and requires [`TxPermitToken`].
#[cfg(any(test, feature = "tx-lab"))]
#[allow(clippy::too_many_arguments)]
pub fn synthesize_prach_tx(
    cfg: &PrachConfig,
    preamble_id: u8,
    zc_fd: &mut [Complex32],
    fft_work: &mut [Complex32],
    dft_work: &mut [Complex32],
    sym_out: &mut [Complex32],
    out_samples: &mut [Complex32],
    _permit: &TxPermitToken,
) -> LteResult<usize> {
    let n_zc = cfg.format.n_zc();
    let dft_len = cfg.format.fft_len_1p92m();
    let cp_len = cfg.format.cp_samples_1p92m();
    let reps = cfg.format.repetitions();
    let total = cfg.format.total_samples_1p92m();

    if zc_fd.len() < n_zc || fft_work.len() < dft_len || dft_work.len() < dft_len || sym_out.len() < dft_len {
        return Err(LteError::BufferTooSmall);
    }
    if out_samples.len() < total {
        return Err(LteError::BufferTooSmall);
    }

    let (root_u, c_v) = cfg.resolve_preamble(preamble_id)?;
    prach_generate_fd(root_u, c_v, n_zc, &mut zc_fd[..n_zc])?;

    for x in fft_work[..dft_len].iter_mut() {
        *x = Complex32::ZERO;
    }
    let k_start = cfg.freq_offset_bins % dft_len;
    // Normalise X_{u,v} by 1 / sqrt(N_ZC) before IDFT so preamble energy stays unit-variance.
    let norm_fd = 1.0 / sqrt_f32(n_zc as f32);
    for (k, &val) in zc_fd[..n_zc].iter().enumerate() {
        fft_work[(k_start + k) % dft_len] = val.scale(norm_fd);
    }
    mixed_radix_dft(&fft_work[..dft_len], &mut sym_out[..dft_len], &mut dft_work[..dft_len], true)?;

    let time_scale = sqrt_f32(dft_len as f32);
    for x in sym_out[..dft_len].iter_mut() {
        *x = x.scale(time_scale);
    }

    out_samples[..cp_len].copy_from_slice(&sym_out[dft_len - cp_len..dft_len]);
    let mut off = cp_len;
    for _ in 0..reps {
        out_samples[off..off + dft_len].copy_from_slice(&sym_out[..dft_len]);
        off += dft_len;
    }
    for x in out_samples[off..total].iter_mut() {
        *x = Complex32::ZERO;
    }
    Ok(total)
}

/// Detects the strongest PRACH preamble across `0..64` using frequency-domain ZC correlation
/// and an inverse mixed-radix DFT power-delay profile (`1.92 MS/s`).
///
/// Caller provides scratch buffers (`zc_fd` len `>= N_ZC`, `fft_work`/`dft_work`/`corr_time`
/// len `>= fft_len_1p92m`). Always enabled for host eNodeB loopback verification.
#[allow(clippy::too_many_arguments)]
pub fn detect_prach_preamble(
    cfg: &PrachConfig,
    rx_samples: &[Complex32],
    max_delay_samples: usize,
    threshold_snr_db: f32,
    zc_fd: &mut [Complex32],
    rx_fd: &mut [Complex32],
    fft_work: &mut [Complex32],
    dft_work: &mut [Complex32],
    pdp_buf: &mut [Complex32],
) -> LteResult<Option<PrachDetection>> {
    let n_zc = cfg.format.n_zc();
    let dft_len = cfg.format.fft_len_1p92m();
    let cp_len = cfg.format.cp_samples_1p92m();
    let reps = cfg.format.repetitions();
    let min_len = cp_len + reps * dft_len;

    if rx_samples.len() < min_len {
        return Err(LteError::BufferTooShort);
    }
    if zc_fd.len() < n_zc
        || rx_fd.len() < dft_len
        || fft_work.len() < dft_len
        || dft_work.len() < dft_len
        || pdp_buf.len() < dft_len
    {
        return Err(LteError::BufferTooSmall);
    }

    // Coherently average repetitions when Format 2 or 3 is used.
    let inv_reps = 1.0 / (reps as f32);
    for i in 0..dft_len {
        let mut acc = Complex32::ZERO;
        for r in 0..reps {
            acc += rx_samples[cp_len + r * dft_len + i];
        }
        fft_work[i] = acc.scale(inv_reps);
    }
    mixed_radix_dft(&fft_work[..dft_len], &mut rx_fd[..dft_len], &mut dft_work[..dft_len], false)?;

    let k_start = cfg.freq_offset_bins % dft_len;
    let n_cs = prach_n_cs(cfg.format, cfg.zcz_config, cfg.high_speed_flag)?;
    let max_zcz_win = if n_cs == 0 {
        dft_len
    } else {
        ((n_cs as usize) * dft_len / n_zc).max(1)
    };
    let delay_win = (max_delay_samples + 1).min(max_zcz_win);

    let mut cached_root: u16 = 0;
    let mut best: Option<PrachDetection> = None;
    let mut noise_sum = 0.0f32;
    let mut noise_count = 0usize;

    for preamble_id in 0..PRACH_NUM_PREAMBLES {
        let (root_u, c_v) = cfg.resolve_preamble(preamble_id)?;
        if root_u != cached_root {
            cached_root = root_u;
            prach_generate_fd(root_u, 0, n_zc, &mut zc_fd[..n_zc])?;
            for x in fft_work[..dft_len].iter_mut() {
                *x = Complex32::ZERO;
            }
            for k in 0..n_zc {
                fft_work[k] = rx_fd[(k_start + k) % dft_len] * zc_fd[k].conj();
            }
            mixed_radix_dft(
                &fft_work[..dft_len],
                &mut pdp_buf[..dft_len],
                &mut dft_work[..dft_len],
                true,
            )?;

            // Accumulate baseline noise power across all PDP bins of this root.
            for bin in &pdp_buf[..dft_len] {
                noise_sum += bin.norm_sq();
                noise_count += 1;
            }
        }

        // Expected zero-delay bin m_0 = ((N_ZC - C_v) * dft_len / N_ZC) mod dft_len.
        let m0 = ((((n_zc as u64 - c_v as u64) % n_zc as u64) * (dft_len as u64) + (n_zc as u64) / 2)
            / (n_zc as u64)) as usize
            % dft_len;

        let mut local_peak = 0.0f32;
        let mut local_delay = 0usize;
        for d in 0..delay_win {
            let idx = (m0 + d) % dft_len;
            let p = pdp_buf[idx].norm_sq();
            if p > local_peak {
                local_peak = p;
                local_delay = d;
            }
        }

        let replace = match best {
            Some(prev) => local_peak > prev.peak_power,
            None => true,
        };
        if replace {
            best = Some(PrachDetection {
                preamble_id,
                root_u,
                c_v,
                timing_offset_samples: local_delay,
                timing_advance_ts: (local_delay as u32) * 16,
                peak_power: local_peak,
                noise_floor: 0.0,
                snr_db: 0.0,
            });
        }
    }

    let Some(mut det) = best else {
        return Ok(None);
    };
    let excl = noise_count.saturating_sub(1).max(1);
    let noise_floor = max_f32((noise_sum - det.peak_power) / (excl as f32), 1.0e-12);
    let snr_db = 10.0 * log10_f32(max_f32(det.peak_power / noise_floor, 1.0e-6));
    det.noise_floor = noise_floor;
    det.snr_db = snr_db;

    if snr_db >= threshold_snr_db {
        Ok(Some(det))
    } else {
        Ok(None)
    }
}

/// Single 3GPP TS 36.211 V10.7.0 Table 5.7.1-3 row (`0..=57`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TddPrachTableRow {
    /// Preamble format (`0..=4`).
    pub format: u8,
    /// PRACH density per 10 ms doubled (`1` = 0.5, `2` = 1, `4` = 2, ..., `12` = 6).
    pub density_half: u8,
    /// Version index `r_RA` (`0..=2`).
    pub version: u8,
}

/// 3GPP TS 36.211 V10.7.0 Table 5.7.1-3: Frame structure type 2 random access configurations
/// for preamble formats `0..=4` (indices `0..=57`; `58..=63` are `N/A`).
pub const TDD_PRACH_CONFIG_TABLE: [TddPrachTableRow; 58] = [
    TddPrachTableRow { format: 0, density_half: 1, version: 0 }, // 0
    TddPrachTableRow { format: 0, density_half: 1, version: 1 }, // 1
    TddPrachTableRow { format: 0, density_half: 1, version: 2 }, // 2
    TddPrachTableRow { format: 0, density_half: 2, version: 0 }, // 3
    TddPrachTableRow { format: 0, density_half: 2, version: 1 }, // 4
    TddPrachTableRow { format: 0, density_half: 2, version: 2 }, // 5
    TddPrachTableRow { format: 0, density_half: 4, version: 0 }, // 6
    TddPrachTableRow { format: 0, density_half: 4, version: 1 }, // 7
    TddPrachTableRow { format: 0, density_half: 4, version: 2 }, // 8
    TddPrachTableRow { format: 0, density_half: 6, version: 0 }, // 9
    TddPrachTableRow { format: 0, density_half: 6, version: 1 }, // 10
    TddPrachTableRow { format: 0, density_half: 6, version: 2 }, // 11
    TddPrachTableRow { format: 0, density_half: 8, version: 0 }, // 12
    TddPrachTableRow { format: 0, density_half: 8, version: 1 }, // 13
    TddPrachTableRow { format: 0, density_half: 8, version: 2 }, // 14
    TddPrachTableRow { format: 0, density_half: 10, version: 0 }, // 15
    TddPrachTableRow { format: 0, density_half: 10, version: 1 }, // 16
    TddPrachTableRow { format: 0, density_half: 10, version: 2 }, // 17
    TddPrachTableRow { format: 0, density_half: 12, version: 0 }, // 18
    TddPrachTableRow { format: 0, density_half: 12, version: 1 }, // 19
    TddPrachTableRow { format: 1, density_half: 1, version: 0 }, // 20
    TddPrachTableRow { format: 1, density_half: 1, version: 1 }, // 21
    TddPrachTableRow { format: 1, density_half: 1, version: 2 }, // 22
    TddPrachTableRow { format: 1, density_half: 2, version: 0 }, // 23
    TddPrachTableRow { format: 1, density_half: 2, version: 1 }, // 24
    TddPrachTableRow { format: 1, density_half: 4, version: 0 }, // 25
    TddPrachTableRow { format: 1, density_half: 6, version: 0 }, // 26
    TddPrachTableRow { format: 1, density_half: 8, version: 0 }, // 27
    TddPrachTableRow { format: 1, density_half: 10, version: 0 }, // 28
    TddPrachTableRow { format: 1, density_half: 12, version: 0 }, // 29
    TddPrachTableRow { format: 2, density_half: 1, version: 0 }, // 30
    TddPrachTableRow { format: 2, density_half: 1, version: 1 }, // 31
    TddPrachTableRow { format: 2, density_half: 1, version: 2 }, // 32
    TddPrachTableRow { format: 2, density_half: 2, version: 0 }, // 33
    TddPrachTableRow { format: 2, density_half: 2, version: 1 }, // 34
    TddPrachTableRow { format: 2, density_half: 4, version: 0 }, // 35
    TddPrachTableRow { format: 2, density_half: 6, version: 0 }, // 36
    TddPrachTableRow { format: 2, density_half: 8, version: 0 }, // 37
    TddPrachTableRow { format: 2, density_half: 10, version: 0 }, // 38
    TddPrachTableRow { format: 2, density_half: 12, version: 0 }, // 39
    TddPrachTableRow { format: 3, density_half: 1, version: 0 }, // 40
    TddPrachTableRow { format: 3, density_half: 1, version: 1 }, // 41
    TddPrachTableRow { format: 3, density_half: 1, version: 2 }, // 42
    TddPrachTableRow { format: 3, density_half: 2, version: 0 }, // 43
    TddPrachTableRow { format: 3, density_half: 2, version: 1 }, // 44
    TddPrachTableRow { format: 3, density_half: 4, version: 0 }, // 45
    TddPrachTableRow { format: 3, density_half: 6, version: 0 }, // 46
    TddPrachTableRow { format: 3, density_half: 8, version: 0 }, // 47
    TddPrachTableRow { format: 4, density_half: 1, version: 0 }, // 48
    TddPrachTableRow { format: 4, density_half: 1, version: 1 }, // 49
    TddPrachTableRow { format: 4, density_half: 1, version: 2 }, // 50
    TddPrachTableRow { format: 4, density_half: 2, version: 0 }, // 51
    TddPrachTableRow { format: 4, density_half: 2, version: 1 }, // 52
    TddPrachTableRow { format: 4, density_half: 4, version: 0 }, // 53
    TddPrachTableRow { format: 4, density_half: 6, version: 0 }, // 54
    TddPrachTableRow { format: 4, density_half: 8, version: 0 }, // 55
    TddPrachTableRow { format: 4, density_half: 10, version: 0 }, // 56
    TddPrachTableRow { format: 4, density_half: 12, version: 0 }, // 57
];

/// Quadruple `(f_RA, t_RA^(0), t_RA^(1), t_RA^(2))` from 3GPP TS 36.211 V10.7.0 Table 5.7.1-4.
/// For preamble format 4 (`UpPTS`), `t_ra2` is encoded as `u8::MAX` (representing `*`).
pub type TddPrachQuad = (u8, u8, u8, u8);

/// 3GPP TS 36.211 V10.7.0 Table 5.7.1-4: Frame structure type 2 random access preamble mapping
/// in time and frequency (`[prach_config_index 0..=57][tdd_ul_dl_config 0..=6]`).
/// Empty slice `&[]` denotes `N/A`.
pub const TDD_PRACH_MAP_TABLE: [[&[TddPrachQuad]; 7]; 58] = [
    [&[(0, 1, 0, 2)], &[(0, 1, 0, 1)], &[(0, 1, 0, 0)], &[(0, 1, 0, 2)], &[(0, 1, 0, 1)], &[(0, 1, 0, 0)], &[(0, 1, 0, 2)]], // 0
    [&[(0, 2, 0, 2)], &[(0, 2, 0, 1)], &[(0, 2, 0, 0)], &[(0, 2, 0, 2)], &[(0, 2, 0, 1)], &[(0, 2, 0, 0)], &[(0, 2, 0, 2)]], // 1
    [&[(0, 1, 1, 2)], &[(0, 1, 1, 1)], &[(0, 1, 1, 0)], &[(0, 1, 0, 1)], &[(0, 1, 0, 0)], &[], &[(0, 1, 1, 1)]], // 2
    [&[(0, 0, 0, 2)], &[(0, 0, 0, 1)], &[(0, 0, 0, 0)], &[(0, 0, 0, 2)], &[(0, 0, 0, 1)], &[(0, 0, 0, 0)], &[(0, 0, 0, 2)]], // 3
    [&[(0, 0, 1, 2)], &[(0, 0, 1, 1)], &[(0, 0, 1, 0)], &[(0, 0, 0, 1)], &[(0, 0, 0, 0)], &[], &[(0, 0, 1, 1)]], // 4
    [&[(0, 0, 0, 1)], &[(0, 0, 0, 0)], &[], &[(0, 0, 0, 0)], &[], &[], &[(0, 0, 0, 1)]], // 5
    [&[(0, 0, 0, 2), (0, 0, 1, 2)], &[(0, 0, 0, 1), (0, 0, 1, 1)], &[(0, 0, 0, 0), (0, 0, 1, 0)], &[(0, 0, 0, 1), (0, 0, 0, 2)], &[(0, 0, 0, 0), (0, 0, 0, 1)], &[(0, 0, 0, 0), (1, 0, 0, 0)], &[(0, 0, 0, 2), (0, 0, 1, 1)]], // 6
    [&[(0, 0, 0, 1), (0, 0, 1, 1)], &[(0, 0, 0, 0), (0, 0, 1, 0)], &[], &[(0, 0, 0, 0), (0, 0, 0, 2)], &[], &[], &[(0, 0, 0, 1), (0, 0, 1, 0)]], // 7
    [&[(0, 0, 0, 0), (0, 0, 1, 0)], &[], &[], &[(0, 0, 0, 0), (0, 0, 0, 1)], &[], &[], &[(0, 0, 0, 0), (0, 0, 1, 1)]], // 8
    [&[(0, 0, 0, 1), (0, 0, 0, 2), (0, 0, 1, 2)], &[(0, 0, 0, 0), (0, 0, 0, 1), (0, 0, 1, 1)], &[(0, 0, 0, 0), (0, 0, 1, 0), (1, 0, 0, 0)], &[(0, 0, 0, 0), (0, 0, 0, 1), (0, 0, 0, 2)], &[(0, 0, 0, 0), (0, 0, 0, 1), (1, 0, 0, 1)], &[(0, 0, 0, 0), (1, 0, 0, 0), (2, 0, 0, 0)], &[(0, 0, 0, 1), (0, 0, 0, 2), (0, 0, 1, 1)]], // 9
    [&[(0, 0, 0, 0), (0, 0, 1, 0), (0, 0, 1, 1)], &[(0, 0, 0, 1), (0, 0, 1, 0), (0, 0, 1, 1)], &[(0, 0, 0, 0), (0, 0, 1, 0), (1, 0, 1, 0)], &[], &[(0, 0, 0, 0), (0, 0, 0, 1), (1, 0, 0, 0)], &[], &[(0, 0, 0, 0), (0, 0, 0, 2), (0, 0, 1, 0)]], // 10
    [&[], &[(0, 0, 0, 0), (0, 0, 0, 1), (0, 0, 1, 0)], &[], &[], &[], &[], &[(0, 0, 0, 1), (0, 0, 1, 0), (0, 0, 1, 1)]], // 11
    [&[(0, 0, 0, 1), (0, 0, 0, 2), (0, 0, 1, 1), (0, 0, 1, 2)], &[(0, 0, 0, 0), (0, 0, 0, 1), (0, 0, 1, 0), (0, 0, 1, 1)], &[(0, 0, 0, 0), (0, 0, 1, 0), (1, 0, 0, 0), (1, 0, 1, 0)], &[(0, 0, 0, 0), (0, 0, 0, 1), (0, 0, 0, 2), (1, 0, 0, 2)], &[(0, 0, 0, 0), (0, 0, 0, 1), (1, 0, 0, 0), (1, 0, 0, 1)], &[(0, 0, 0, 0), (1, 0, 0, 0), (2, 0, 0, 0), (3, 0, 0, 0)], &[(0, 0, 0, 1), (0, 0, 0, 2), (0, 0, 1, 0), (0, 0, 1, 1)]], // 12
    [&[(0, 0, 0, 0), (0, 0, 0, 2), (0, 0, 1, 0), (0, 0, 1, 2)], &[], &[], &[(0, 0, 0, 0), (0, 0, 0, 1), (0, 0, 0, 2), (1, 0, 0, 1)], &[], &[], &[(0, 0, 0, 0), (0, 0, 0, 1), (0, 0, 0, 2), (0, 0, 1, 1)]], // 13
    [&[(0, 0, 0, 0), (0, 0, 0, 1), (0, 0, 1, 0), (0, 0, 1, 1)], &[], &[], &[(0, 0, 0, 0), (0, 0, 0, 1), (0, 0, 0, 2), (1, 0, 0, 0)], &[], &[], &[(0, 0, 0, 0), (0, 0, 0, 2), (0, 0, 1, 0), (0, 0, 1, 1)]], // 14
    [&[(0, 0, 0, 0), (0, 0, 0, 1), (0, 0, 0, 2), (0, 0, 1, 1), (0, 0, 1, 2)], &[(0, 0, 0, 0), (0, 0, 0, 1), (0, 0, 1, 0), (0, 0, 1, 1), (1, 0, 0, 1)], &[(0, 0, 0, 0), (0, 0, 1, 0), (1, 0, 0, 0), (1, 0, 1, 0), (2, 0, 0, 0)], &[(0, 0, 0, 0), (0, 0, 0, 1), (0, 0, 0, 2), (1, 0, 0, 1), (1, 0, 0, 2)], &[(0, 0, 0, 0), (0, 0, 0, 1), (1, 0, 0, 0), (1, 0, 0, 1), (2, 0, 0, 1)], &[(0, 0, 0, 0), (1, 0, 0, 0), (2, 0, 0, 0), (3, 0, 0, 0), (4, 0, 0, 0)], &[(0, 0, 0, 0), (0, 0, 0, 1), (0, 0, 0, 2), (0, 0, 1, 0), (0, 0, 1, 1)]], // 15
    [&[(0, 0, 0, 1), (0, 0, 0, 2), (0, 0, 1, 0), (0, 0, 1, 1), (0, 0, 1, 2)], &[(0, 0, 0, 0), (0, 0, 0, 1), (0, 0, 1, 0), (0, 0, 1, 1), (1, 0, 1, 1)], &[(0, 0, 0, 0), (0, 0, 1, 0), (1, 0, 0, 0), (1, 0, 1, 0), (2, 0, 1, 0)], &[(0, 0, 0, 0), (0, 0, 0, 1), (0, 0, 0, 2), (1, 0, 0, 0), (1, 0, 0, 2)], &[(0, 0, 0, 0), (0, 0, 0, 1), (1, 0, 0, 0), (1, 0, 0, 1), (2, 0, 0, 0)], &[], &[]], // 16
    [&[(0, 0, 0, 0), (0, 0, 0, 1), (0, 0, 0, 2), (0, 0, 1, 0), (0, 0, 1, 2)], &[(0, 0, 0, 0), (0, 0, 0, 1), (0, 0, 1, 0), (0, 0, 1, 1), (1, 0, 0, 0)], &[], &[(0, 0, 0, 0), (0, 0, 0, 1), (0, 0, 0, 2), (1, 0, 0, 0), (1, 0, 0, 1)], &[], &[], &[]], // 17
    [&[(0, 0, 0, 0), (0, 0, 0, 1), (0, 0, 0, 2), (0, 0, 1, 0), (0, 0, 1, 1), (0, 0, 1, 2)], &[(0, 0, 0, 0), (0, 0, 0, 1), (0, 0, 1, 0), (0, 0, 1, 1), (1, 0, 0, 1), (1, 0, 1, 1)], &[(0, 0, 0, 0), (0, 0, 1, 0), (1, 0, 0, 0), (1, 0, 1, 0), (2, 0, 0, 0), (2, 0, 1, 0)], &[(0, 0, 0, 0), (0, 0, 0, 1), (0, 0, 0, 2), (1, 0, 0, 0), (1, 0, 0, 1), (1, 0, 0, 2)], &[(0, 0, 0, 0), (0, 0, 0, 1), (1, 0, 0, 0), (1, 0, 0, 1), (2, 0, 0, 0), (2, 0, 0, 1)], &[(0, 0, 0, 0), (1, 0, 0, 0), (2, 0, 0, 0), (3, 0, 0, 0), (4, 0, 0, 0), (5, 0, 0, 0)], &[(0, 0, 0, 0), (0, 0, 0, 1), (0, 0, 0, 2), (0, 0, 1, 0), (0, 0, 1, 1), (1, 0, 0, 2)]], // 18
    [&[], &[(0, 0, 0, 0), (0, 0, 0, 1), (0, 0, 1, 0), (0, 0, 1, 1), (1, 0, 0, 0), (1, 0, 1, 0)], &[], &[], &[], &[], &[(0, 0, 0, 0), (0, 0, 0, 1), (0, 0, 0, 2), (0, 0, 1, 0), (0, 0, 1, 1), (1, 0, 1, 1)]], // 19
    [&[(0, 1, 0, 1)], &[(0, 1, 0, 0)], &[], &[(0, 1, 0, 1)], &[(0, 1, 0, 0)], &[], &[(0, 1, 0, 1)]], // 20
    [&[(0, 2, 0, 1)], &[(0, 2, 0, 0)], &[], &[(0, 2, 0, 1)], &[(0, 2, 0, 0)], &[], &[(0, 2, 0, 1)]], // 21
    [&[(0, 1, 1, 1)], &[(0, 1, 1, 0)], &[], &[], &[], &[], &[(0, 1, 1, 0)]], // 22
    [&[(0, 0, 0, 1)], &[(0, 0, 0, 0)], &[], &[(0, 0, 0, 1)], &[(0, 0, 0, 0)], &[], &[(0, 0, 0, 1)]], // 23
    [&[(0, 0, 1, 1)], &[(0, 0, 1, 0)], &[], &[], &[], &[], &[(0, 0, 1, 0)]], // 24
    [&[(0, 0, 0, 1), (0, 0, 1, 1)], &[(0, 0, 0, 0), (0, 0, 1, 0)], &[], &[(0, 0, 0, 1), (1, 0, 0, 1)], &[(0, 0, 0, 0), (1, 0, 0, 0)], &[], &[(0, 0, 0, 1), (0, 0, 1, 0)]], // 25
    [&[(0, 0, 0, 1), (0, 0, 1, 1), (1, 0, 0, 1)], &[(0, 0, 0, 0), (0, 0, 1, 0), (1, 0, 0, 0)], &[], &[(0, 0, 0, 1), (1, 0, 0, 1), (2, 0, 0, 1)], &[(0, 0, 0, 0), (1, 0, 0, 0), (2, 0, 0, 0)], &[], &[(0, 0, 0, 1), (0, 0, 1, 0), (1, 0, 0, 1)]], // 26
    [&[(0, 0, 0, 1), (0, 0, 1, 1), (1, 0, 0, 1), (1, 0, 1, 1)], &[(0, 0, 0, 0), (0, 0, 1, 0), (1, 0, 0, 0), (1, 0, 1, 0)], &[], &[(0, 0, 0, 1), (1, 0, 0, 1), (2, 0, 0, 1), (3, 0, 0, 1)], &[(0, 0, 0, 0), (1, 0, 0, 0), (2, 0, 0, 0), (3, 0, 0, 0)], &[], &[(0, 0, 0, 1), (0, 0, 1, 0), (1, 0, 0, 1), (1, 0, 1, 0)]], // 27
    [&[(0, 0, 0, 1), (0, 0, 1, 1), (1, 0, 0, 1), (1, 0, 1, 1), (2, 0, 0, 1)], &[(0, 0, 0, 0), (0, 0, 1, 0), (1, 0, 0, 0), (1, 0, 1, 0), (2, 0, 0, 0)], &[], &[(0, 0, 0, 1), (1, 0, 0, 1), (2, 0, 0, 1), (3, 0, 0, 1), (4, 0, 0, 1)], &[(0, 0, 0, 0), (1, 0, 0, 0), (2, 0, 0, 0), (3, 0, 0, 0), (4, 0, 0, 0)], &[], &[(0, 0, 0, 1), (0, 0, 1, 0), (1, 0, 0, 1), (1, 0, 1, 0), (2, 0, 0, 1)]], // 28
    [&[(0, 0, 0, 1), (0, 0, 1, 1), (1, 0, 0, 1), (1, 0, 1, 1), (2, 0, 0, 1), (2, 0, 1, 1)], &[(0, 0, 0, 0), (0, 0, 1, 0), (1, 0, 0, 0), (1, 0, 1, 0), (2, 0, 0, 0), (2, 0, 1, 0)], &[], &[(0, 0, 0, 1), (1, 0, 0, 1), (2, 0, 0, 1), (3, 0, 0, 1), (4, 0, 0, 1), (5, 0, 0, 1)], &[(0, 0, 0, 0), (1, 0, 0, 0), (2, 0, 0, 0), (3, 0, 0, 0), (4, 0, 0, 0), (5, 0, 0, 0)], &[], &[(0, 0, 0, 1), (0, 0, 1, 0), (1, 0, 0, 1), (1, 0, 1, 0), (2, 0, 0, 1), (2, 0, 1, 0)]], // 29
    [&[(0, 1, 0, 1)], &[(0, 1, 0, 0)], &[], &[(0, 1, 0, 1)], &[(0, 1, 0, 0)], &[], &[(0, 1, 0, 1)]], // 30
    [&[(0, 2, 0, 1)], &[(0, 2, 0, 0)], &[], &[(0, 2, 0, 1)], &[(0, 2, 0, 0)], &[], &[(0, 2, 0, 1)]], // 31
    [&[(0, 1, 1, 1)], &[(0, 1, 1, 0)], &[], &[], &[], &[], &[(0, 1, 1, 0)]], // 32
    [&[(0, 0, 0, 1)], &[(0, 0, 0, 0)], &[], &[(0, 0, 0, 1)], &[(0, 0, 0, 0)], &[], &[(0, 0, 0, 1)]], // 33
    [&[(0, 0, 1, 1)], &[(0, 0, 1, 0)], &[], &[], &[], &[], &[(0, 0, 1, 0)]], // 34
    [&[(0, 0, 0, 1), (0, 0, 1, 1)], &[(0, 0, 0, 0), (0, 0, 1, 0)], &[], &[(0, 0, 0, 1), (1, 0, 0, 1)], &[(0, 0, 0, 0), (1, 0, 0, 0)], &[], &[(0, 0, 0, 1), (0, 0, 1, 0)]], // 35
    [&[(0, 0, 0, 1), (0, 0, 1, 1), (1, 0, 0, 1)], &[(0, 0, 0, 0), (0, 0, 1, 0), (1, 0, 0, 0)], &[], &[(0, 0, 0, 1), (1, 0, 0, 1), (2, 0, 0, 1)], &[(0, 0, 0, 0), (1, 0, 0, 0), (2, 0, 0, 0)], &[], &[(0, 0, 0, 1), (0, 0, 1, 0), (1, 0, 0, 1)]], // 36
    [&[(0, 0, 0, 1), (0, 0, 1, 1), (1, 0, 0, 1), (1, 0, 1, 1)], &[(0, 0, 0, 0), (0, 0, 1, 0), (1, 0, 0, 0), (1, 0, 1, 0)], &[], &[(0, 0, 0, 1), (1, 0, 0, 1), (2, 0, 0, 1), (3, 0, 0, 1)], &[(0, 0, 0, 0), (1, 0, 0, 0), (2, 0, 0, 0), (3, 0, 0, 0)], &[], &[(0, 0, 0, 1), (0, 0, 1, 0), (1, 0, 0, 1), (1, 0, 1, 0)]], // 37
    [&[(0, 0, 0, 1), (0, 0, 1, 1), (1, 0, 0, 1), (1, 0, 1, 1), (2, 0, 0, 1)], &[(0, 0, 0, 0), (0, 0, 1, 0), (1, 0, 0, 0), (1, 0, 1, 0), (2, 0, 0, 0)], &[], &[(0, 0, 0, 1), (1, 0, 0, 1), (2, 0, 0, 1), (3, 0, 0, 1), (4, 0, 0, 1)], &[(0, 0, 0, 0), (1, 0, 0, 0), (2, 0, 0, 0), (3, 0, 0, 0), (4, 0, 0, 0)], &[], &[(0, 0, 0, 1), (0, 0, 1, 0), (1, 0, 0, 1), (1, 0, 1, 0), (2, 0, 0, 1)]], // 38
    [&[(0, 0, 0, 1), (0, 0, 1, 1), (1, 0, 0, 1), (1, 0, 1, 1), (2, 0, 0, 1), (2, 0, 1, 1)], &[(0, 0, 0, 0), (0, 0, 1, 0), (1, 0, 0, 0), (1, 0, 1, 0), (2, 0, 0, 0), (2, 0, 1, 0)], &[], &[(0, 0, 0, 1), (1, 0, 0, 1), (2, 0, 0, 1), (3, 0, 0, 1), (4, 0, 0, 1), (5, 0, 0, 1)], &[(0, 0, 0, 0), (1, 0, 0, 0), (2, 0, 0, 0), (3, 0, 0, 0), (4, 0, 0, 0), (5, 0, 0, 0)], &[], &[(0, 0, 0, 1), (0, 0, 1, 0), (1, 0, 0, 1), (1, 0, 1, 0), (2, 0, 0, 1), (2, 0, 1, 0)]], // 39
    [&[(0, 1, 0, 0)], &[], &[], &[(0, 1, 0, 0)], &[], &[], &[(0, 1, 0, 0)]], // 40
    [&[(0, 2, 0, 0)], &[], &[], &[(0, 2, 0, 0)], &[], &[], &[(0, 2, 0, 0)]], // 41
    [&[(0, 1, 1, 0)], &[], &[], &[], &[], &[], &[]], // 42
    [&[(0, 0, 0, 0)], &[], &[], &[(0, 0, 0, 0)], &[], &[], &[(0, 0, 0, 0)]], // 43
    [&[(0, 0, 1, 0)], &[], &[], &[], &[], &[], &[]], // 44
    [&[(0, 0, 0, 0), (0, 0, 1, 0)], &[], &[], &[(0, 0, 0, 0), (1, 0, 0, 0)], &[], &[], &[(0, 0, 0, 0), (1, 0, 0, 0)]], // 45
    [&[(0, 0, 0, 0), (0, 0, 1, 0), (1, 0, 0, 0)], &[], &[], &[(0, 0, 0, 0), (1, 0, 0, 0), (2, 0, 0, 0)], &[], &[], &[(0, 0, 0, 0), (1, 0, 0, 0), (2, 0, 0, 0)]], // 46
    [&[(0, 0, 0, 0), (0, 0, 1, 0), (1, 0, 0, 0), (1, 0, 1, 0)], &[], &[], &[(0, 0, 0, 0), (1, 0, 0, 0), (2, 0, 0, 0), (3, 0, 0, 0)], &[], &[], &[(0, 0, 0, 0), (1, 0, 0, 0), (2, 0, 0, 0), (3, 0, 0, 0)]], // 47
    [&[(0, 1, 0, u8::MAX)], &[(0, 1, 0, u8::MAX)], &[(0, 1, 0, u8::MAX)], &[(0, 1, 0, u8::MAX)], &[(0, 1, 0, u8::MAX)], &[(0, 1, 0, u8::MAX)], &[(0, 1, 0, u8::MAX)]], // 48
    [&[(0, 2, 0, u8::MAX)], &[(0, 2, 0, u8::MAX)], &[(0, 2, 0, u8::MAX)], &[(0, 2, 0, u8::MAX)], &[(0, 2, 0, u8::MAX)], &[(0, 2, 0, u8::MAX)], &[(0, 2, 0, u8::MAX)]], // 49
    [&[(0, 1, 1, u8::MAX)], &[(0, 1, 1, u8::MAX)], &[(0, 1, 1, u8::MAX)], &[], &[], &[], &[(0, 1, 1, u8::MAX)]], // 50
    [&[(0, 0, 0, u8::MAX)], &[(0, 0, 0, u8::MAX)], &[(0, 0, 0, u8::MAX)], &[(0, 0, 0, u8::MAX)], &[(0, 0, 0, u8::MAX)], &[(0, 0, 0, u8::MAX)], &[(0, 0, 0, u8::MAX)]], // 51
    [&[(0, 0, 1, u8::MAX)], &[(0, 0, 1, u8::MAX)], &[(0, 0, 1, u8::MAX)], &[], &[], &[], &[(0, 0, 1, u8::MAX)]], // 52
    [&[(0, 0, 0, u8::MAX), (0, 0, 1, u8::MAX)], &[(0, 0, 0, u8::MAX), (0, 0, 1, u8::MAX)], &[(0, 0, 0, u8::MAX), (0, 0, 1, u8::MAX)], &[(0, 0, 0, u8::MAX), (1, 0, 0, u8::MAX)], &[(0, 0, 0, u8::MAX), (1, 0, 0, u8::MAX)], &[(0, 0, 0, u8::MAX), (1, 0, 0, u8::MAX)], &[(0, 0, 0, u8::MAX), (0, 0, 1, u8::MAX)]], // 53
    [&[(0, 0, 0, u8::MAX), (0, 0, 1, u8::MAX), (1, 0, 0, u8::MAX)], &[(0, 0, 0, u8::MAX), (0, 0, 1, u8::MAX), (1, 0, 0, u8::MAX)], &[(0, 0, 0, u8::MAX), (0, 0, 1, u8::MAX), (1, 0, 0, u8::MAX)], &[(0, 0, 0, u8::MAX), (1, 0, 0, u8::MAX), (2, 0, 0, u8::MAX)], &[(0, 0, 0, u8::MAX), (1, 0, 0, u8::MAX), (2, 0, 0, u8::MAX)], &[(0, 0, 0, u8::MAX), (1, 0, 0, u8::MAX), (2, 0, 0, u8::MAX)], &[(0, 0, 0, u8::MAX), (0, 0, 1, u8::MAX), (1, 0, 0, u8::MAX)]], // 54
    [&[(0, 0, 0, u8::MAX), (0, 0, 1, u8::MAX), (1, 0, 0, u8::MAX), (1, 0, 1, u8::MAX)], &[(0, 0, 0, u8::MAX), (0, 0, 1, u8::MAX), (1, 0, 0, u8::MAX), (1, 0, 1, u8::MAX)], &[(0, 0, 0, u8::MAX), (0, 0, 1, u8::MAX), (1, 0, 0, u8::MAX), (1, 0, 1, u8::MAX)], &[(0, 0, 0, u8::MAX), (1, 0, 0, u8::MAX), (2, 0, 0, u8::MAX), (3, 0, 0, u8::MAX)], &[(0, 0, 0, u8::MAX), (1, 0, 0, u8::MAX), (2, 0, 0, u8::MAX), (3, 0, 0, u8::MAX)], &[(0, 0, 0, u8::MAX), (1, 0, 0, u8::MAX), (2, 0, 0, u8::MAX), (3, 0, 0, u8::MAX)], &[(0, 0, 0, u8::MAX), (0, 0, 1, u8::MAX), (1, 0, 0, u8::MAX), (1, 0, 1, u8::MAX)]], // 55
    [&[(0, 0, 0, u8::MAX), (0, 0, 1, u8::MAX), (1, 0, 0, u8::MAX), (1, 0, 1, u8::MAX), (2, 0, 0, u8::MAX)], &[(0, 0, 0, u8::MAX), (0, 0, 1, u8::MAX), (1, 0, 0, u8::MAX), (1, 0, 1, u8::MAX), (2, 0, 0, u8::MAX)], &[(0, 0, 0, u8::MAX), (0, 0, 1, u8::MAX), (1, 0, 0, u8::MAX), (1, 0, 1, u8::MAX), (2, 0, 0, u8::MAX)], &[(0, 0, 0, u8::MAX), (1, 0, 0, u8::MAX), (2, 0, 0, u8::MAX), (3, 0, 0, u8::MAX), (4, 0, 0, u8::MAX)], &[(0, 0, 0, u8::MAX), (1, 0, 0, u8::MAX), (2, 0, 0, u8::MAX), (3, 0, 0, u8::MAX), (4, 0, 0, u8::MAX)], &[(0, 0, 0, u8::MAX), (1, 0, 0, u8::MAX), (2, 0, 0, u8::MAX), (3, 0, 0, u8::MAX), (4, 0, 0, u8::MAX)], &[(0, 0, 0, u8::MAX), (0, 0, 1, u8::MAX), (1, 0, 0, u8::MAX), (1, 0, 1, u8::MAX), (2, 0, 0, u8::MAX)]], // 56
    [&[(0, 0, 0, u8::MAX), (0, 0, 1, u8::MAX), (1, 0, 0, u8::MAX), (1, 0, 1, u8::MAX), (2, 0, 0, u8::MAX), (2, 0, 1, u8::MAX)], &[(0, 0, 0, u8::MAX), (0, 0, 1, u8::MAX), (1, 0, 0, u8::MAX), (1, 0, 1, u8::MAX), (2, 0, 0, u8::MAX), (2, 0, 1, u8::MAX)], &[(0, 0, 0, u8::MAX), (0, 0, 1, u8::MAX), (1, 0, 0, u8::MAX), (1, 0, 1, u8::MAX), (2, 0, 0, u8::MAX), (2, 0, 1, u8::MAX)], &[(0, 0, 0, u8::MAX), (1, 0, 0, u8::MAX), (2, 0, 0, u8::MAX), (3, 0, 0, u8::MAX), (4, 0, 0, u8::MAX), (5, 0, 0, u8::MAX)], &[(0, 0, 0, u8::MAX), (1, 0, 0, u8::MAX), (2, 0, 0, u8::MAX), (3, 0, 0, u8::MAX), (4, 0, 0, u8::MAX), (5, 0, 0, u8::MAX)], &[(0, 0, 0, u8::MAX), (1, 0, 0, u8::MAX), (2, 0, 0, u8::MAX), (3, 0, 0, u8::MAX), (4, 0, 0, u8::MAX), (5, 0, 0, u8::MAX)], &[(0, 0, 0, u8::MAX), (0, 0, 1, u8::MAX), (1, 0, 0, u8::MAX), (1, 0, 1, u8::MAX), (2, 0, 0, u8::MAX), (2, 0, 1, u8::MAX)]], // 57
];

/// Resolved TDD PRACH opportunity for a given `(sfn, subframe)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TddPrachOpportunity {
    pub format: u8,
    pub f_ra: u8,
    pub t_id: u8,
    pub ra_rnti: u16,
}

/// Computes `RA-RNTI = 1 + t_id + 10 * f_id` (3GPP TS 36.321 §5.1.3).
#[inline]
pub const fn ra_rnti_for_slot(t_id: u8, f_id: u8) -> u16 {
    1 + (t_id as u16) + 10 * (f_id as u16)
}

/// Returns the PRACH opportunity (if any) matching `(prach_cfg_idx, tdd_ul_dl_cfg, sfn, subframe)`
/// per 3GPP TS 36.211 V10.7.0 Tables 5.7.1-3 and 5.7.1-4.
pub fn tdd_prach_opportunity(
    prach_cfg_idx: u8,
    tdd_ul_dl_cfg: u8,
    sfn: u16,
    subframe: u8,
) -> Option<TddPrachOpportunity> {
    if prach_cfg_idx > 57 || tdd_ul_dl_cfg > 6 || subframe > 9 {
        return None;
    }
    let row = TDD_PRACH_CONFIG_TABLE[prach_cfg_idx as usize];
    let quads = TDD_PRACH_MAP_TABLE[prach_cfg_idx as usize][tdd_ul_dl_cfg as usize];
    if quads.is_empty() {
        return None;
    }
    // TS 36.211 §5.7.1: determine first UL subframe index per half-frame for t_ra2.
    let ul_after_s: &[u8] = match tdd_ul_dl_cfg {
        0 => &[2, 3, 4],
        1 => &[2, 3],
        2 => &[2],
        3 => &[2, 3, 4],
        4 => &[2, 3],
        5 => &[2],
        6 => &[2, 3, 4],
        _ => return None,
    };
    let s_sf: &[u8] = match tdd_ul_dl_cfg {
        0 | 1 | 2 | 6 => &[1, 6],
        3 | 4 | 5 => &[1],
        _ => return None,
    };
    for &(f_ra, t0_ra, t1_ra, t2_ra) in quads {
        let sfn_ok = match t0_ra {
            0 => true,
            1 => (sfn % 2) == 0,
            2 => (sfn % 2) == 1,
            _ => false,
        };
        if !sfn_ok {
            continue;
        }
        if t2_ra == u8::MAX {
            // Format 4 in UpPTS of special subframe.
            let target_sf = *s_sf.get(t1_ra as usize)?;
            if target_sf == subframe {
                return Some(TddPrachOpportunity {
                    format: row.format,
                    f_ra,
                    t_id: subframe,
                    ra_rnti: ra_rnti_for_slot(subframe, f_ra),
                });
            }
        } else {
            let base = if t1_ra == 0 { 0u8 } else { 5u8 };
            let off = *ul_after_s.get(t2_ra as usize)?;
            let target_sf = base + off;
            if target_sf == subframe {
                return Some(TddPrachOpportunity {
                    format: row.format,
                    f_ra,
                    t_id: subframe,
                    ra_rnti: ra_rnti_for_slot(subframe, f_ra),
                });
            }
        }
    }
    None
}
