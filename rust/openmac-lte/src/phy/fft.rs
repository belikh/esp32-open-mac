//! Radix-2 complex FFT/IFFT and LTE cyclic-prefix OFDM modulator/demodulator.
//!
//! Designed for `no_std` Xtensa ESP32-S3 builds:
//! - In-place power-of-two radix-2 DIT FFT (`128`, `256`, `512`, `1024`, `2048`, ...).
//! - Standard 3GPP TS 36.211 normal and extended CP lengths for `1.92 MS/s` (`N_FFT = 128`)
//!   through `30.72 MS/s` (`N_FFT = 2048`).
//! - LTE frequency mapping skips the DC subcarrier (`bin 0`).

use crate::phy::math::{sin_cos_f32, Complex32, TAU};
use crate::{Iq16, LteError, LteResult};

/// Number of subcarriers per physical resource block (3GPP TS 36.211 §6.2.3).
pub const N_SC_RB: usize = 12;

/// Cyclic prefix configuration (3GPP TS 36.211 §6.12).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CyclicPrefix {
    Normal,
    Extended,
}

impl CyclicPrefix {
    #[inline]
    pub const fn symbols_per_slot(self) -> usize {
        match self {
            Self::Normal => 7,
            Self::Extended => 6,
        }
    }

    #[inline]
    pub const fn symbols_per_subframe(self) -> usize {
        self.symbols_per_slot() * 2
    }

    /// Cyclic prefix length in samples for symbol index `sym_in_slot` at FFT size `n_fft`.
    ///
    /// Exact TS 36.211 Table 6.12-1 scaling (`160/144` for normal CP, `512` for extended CP
    /// at `n_fft = 2048`).
    pub const fn cp_len(self, n_fft: usize, sym_in_slot: usize) -> usize {
        match self {
            Self::Normal => {
                if sym_in_slot == 0 {
                    (160 * n_fft) / 2048
                } else {
                    (144 * n_fft) / 2048
                }
            }
            Self::Extended => (512 * n_fft) / 2048,
        }
    }

    /// Sample offset of `sym_in_slot` (`0..symbols_per_slot`) relative to the slot start.
    pub const fn symbol_offset_in_slot(self, n_fft: usize, sym_in_slot: usize) -> usize {
        let mut off = 0usize;
        let mut s = 0usize;
        while s < sym_in_slot {
            off += self.cp_len(n_fft, s) + n_fft;
            s += 1;
        }
        off
    }

    /// Total number of samples in one `0.5 ms` slot (`960` at `1.92 MS/s`).
    pub const fn slot_samples(self, n_fft: usize) -> usize {
        self.symbol_offset_in_slot(n_fft, self.symbols_per_slot())
    }

    /// Total number of samples in one `1.0 ms` subframe (`1920` at `1.92 MS/s`).
    pub const fn subframe_samples(self, n_fft: usize) -> usize {
        self.slot_samples(n_fft) * 2
    }

    /// Parameter `N_CP` used in CRS initialisation (TS 36.211 §6.10.1.1).
    #[inline]
    pub const fn n_cp(self) -> u32 {
        match self {
            Self::Normal => 1,
            Self::Extended => 0,
        }
    }
}

/// Validates power-of-two FFT length (`2..=4096`).
#[inline]
const fn is_valid_fft_len(n: usize) -> bool {
    n >= 2 && n <= 4096 && (n & (n - 1)) == 0
}

/// In-place iterative radix-2 DIT forward FFT (`inverse = false`) or inverse FFT (`inverse = true`).
///
/// The inverse FFT multiplies output bins by `1 / N`.
pub fn fft_radix2_inplace(buf: &mut [Complex32], inverse: bool) -> LteResult<()> {
    let n = buf.len();
    if !is_valid_fft_len(n) {
        return Err(LteError::InvalidArg);
    }

    // Bit-reversal permutation.
    let mut j = 0usize;
    for i in 1..n {
        let mut bit = n >> 1;
        while j & bit != 0 {
            j ^= bit;
            bit >>= 1;
        }
        j ^= bit;
        if i < j {
            buf.swap(i, j);
        }
    }

    // Cooley-Tukey butterflies.
    let sign = if inverse { 1.0f32 } else { -1.0f32 };
    let mut len = 2usize;
    while len <= n {
        let half = len >> 1;
        let angle_step = sign * TAU / (len as f32);
        let (s_step, c_step) = sin_cos_f32(angle_step);
        let w_len = Complex32::new(c_step, s_step);

        let mut base = 0usize;
        while base < n {
            let mut w = Complex32::ONE;
            for k in 0..half {
                let u = buf[base + k];
                let v = buf[base + k + half] * w;
                buf[base + k] = u + v;
                buf[base + k + half] = u - v;
                w = w * w_len;
            }
            base += len;
        }
        len <<= 1;
    }

    if inverse {
        let inv_n = 1.0 / (n as f32);
        for x in buf.iter_mut() {
            *x = x.scale(inv_n);
        }
    }

    Ok(())
}

/// Convenience in-place forward FFT for arbitrary power-of-two sizes (`128..=2048+`).
#[inline]
pub fn fft_inplace(buf: &mut [Complex32]) -> LteResult<()> {
    fft_radix2_inplace(buf, false)
}

/// Convenience in-place inverse FFT (normalised by `1 / N`).
#[inline]
pub fn ifft_inplace(buf: &mut [Complex32]) -> LteResult<()> {
    fft_radix2_inplace(buf, true)
}

/// Convenience `128`-point forward FFT in place (`1024 B` stack).
#[inline]
pub fn fft_128(buf: &mut [Complex32; 128]) {
    let _ = fft_radix2_inplace(buf, false);
}

/// Convenience `128`-point inverse FFT in place (`1024 B` stack).
#[inline]
pub fn ifft_128(buf: &mut [Complex32; 128]) {
    let _ = fft_radix2_inplace(buf, true);
}

/// Maps LTE active subcarrier index `k` (`0..n_rb_dl * 12`, excluding DC) to FFT bin `0..n_fft`.
///
/// Negative subcarriers wrap to `n_fft - half_sc .. n_fft` and positive subcarriers occupy
/// `1 ..= half_sc`.
#[inline]
pub const fn active_sc_to_fft_bin(k: usize, n_rb_dl: usize, n_fft: usize) -> usize {
    let half_sc = (n_rb_dl * N_SC_RB) / 2;
    if k < half_sc {
        n_fft - half_sc + k
    } else {
        k - half_sc + 1
    }
}

/// Recommended power-of-two FFT size for a given `n_rb_dl` (`6 -> 128`, `15 -> 256`, ..., `100 -> 2048`).
pub const fn fft_len_for_prb(n_rb_dl: usize) -> Option<usize> {
    match n_rb_dl {
        6 => Some(128),
        15 => Some(256),
        25 => Some(512),
        50 => Some(1024),
        75 | 100 => Some(2048),
        _ => None,
    }
}

/// Demodulates one cyclic-prefix OFDM symbol starting at `sym_samples[0]` (CP included)
/// and writes the active `n_rb_dl * 12` subcarriers (DC omitted) into `out_sc`.
///
/// `fft_work` must have length `n_fft` (power of two). Output is scaled by `1 / sqrt(n_fft)`
/// so unit-amplitude subcarriers keep unit variance through FFT/IFFT roundtrips.
pub fn ofdm_demod_symbol(
    sym_samples: &[Complex32],
    cp_len: usize,
    n_rb_dl: usize,
    fft_work: &mut [Complex32],
    out_sc: &mut [Complex32],
) -> LteResult<()> {
    let n_fft = fft_work.len();
    let n_sc = n_rb_dl * N_SC_RB;
    if !is_valid_fft_len(n_fft) || n_sc >= n_fft {
        return Err(LteError::InvalidArg);
    }
    if sym_samples.len() < cp_len + n_fft {
        return Err(LteError::BufferTooShort);
    }
    if out_sc.len() < n_sc {
        return Err(LteError::BufferTooSmall);
    }

    fft_work.copy_from_slice(&sym_samples[cp_len..cp_len + n_fft]);
    fft_inplace(fft_work)?;

    let scale = 1.0 / crate::phy::math::sqrt_f32(n_fft as f32);
    for (k, dst) in out_sc[..n_sc].iter_mut().enumerate() {
        let bin = active_sc_to_fft_bin(k, n_rb_dl, n_fft);
        *dst = fft_work[bin].scale(scale);
    }
    Ok(())
}

/// Demodulates one OFDM symbol directly from `Iq16` samples, applying CFO derotation
/// `exp(-j * 2 * pi * cfo_hz * (global_start + i) / sample_rate_hz)`.
#[allow(clippy::too_many_arguments)]
pub fn ofdm_demod_symbol_iq16(
    samples: &[Iq16],
    sym_start: usize,
    cp_len: usize,
    n_rb_dl: usize,
    cfo_hz: f32,
    sample_rate_hz: f32,
    fft_work: &mut [Complex32],
    out_sc: &mut [Complex32],
) -> LteResult<()> {
    let n_fft = fft_work.len();
    let n_sc = n_rb_dl * N_SC_RB;
    if !is_valid_fft_len(n_fft) || n_sc >= n_fft {
        return Err(LteError::InvalidArg);
    }
    let data_start = sym_start + cp_len;
    if samples.len() < data_start + n_fft {
        return Err(LteError::BufferTooShort);
    }
    if out_sc.len() < n_sc {
        return Err(LteError::BufferTooSmall);
    }

    crate::phy::math::apply_cfo_correction_slice(
        &samples[data_start..data_start + n_fft],
        data_start,
        sample_rate_hz,
        cfo_hz,
        fft_work,
    );
    fft_inplace(fft_work)?;

    let scale = 1.0 / crate::phy::math::sqrt_f32(n_fft as f32);
    for (k, dst) in out_sc[..n_sc].iter_mut().enumerate() {
        let bin = active_sc_to_fft_bin(k, n_rb_dl, n_fft);
        *dst = fft_work[bin].scale(scale);
    }
    Ok(())
}

/// Modulates active subcarriers `in_sc[0..n_rb_dl * 12]` into one CP-prepended OFDM symbol.
///
/// Output is scaled by `sqrt(n_fft)` to match [`ofdm_demod_symbol`]'s `1 / sqrt(n_fft)`.
pub fn ofdm_mod_symbol(
    in_sc: &[Complex32],
    cp_len: usize,
    n_rb_dl: usize,
    fft_work: &mut [Complex32],
    out_samples: &mut [Complex32],
) -> LteResult<()> {
    let n_fft = fft_work.len();
    let n_sc = n_rb_dl * N_SC_RB;
    if !is_valid_fft_len(n_fft) || n_sc >= n_fft {
        return Err(LteError::InvalidArg);
    }
    if in_sc.len() < n_sc {
        return Err(LteError::BufferTooShort);
    }
    if out_samples.len() < cp_len + n_fft {
        return Err(LteError::BufferTooSmall);
    }

    for x in fft_work.iter_mut() {
        *x = Complex32::ZERO;
    }
    for (k, &val) in in_sc[..n_sc].iter().enumerate() {
        let bin = active_sc_to_fft_bin(k, n_rb_dl, n_fft);
        fft_work[bin] = val;
    }
    ifft_inplace(fft_work)?;

    let scale = crate::phy::math::sqrt_f32(n_fft as f32);
    let tail_start = n_fft - cp_len;
    for i in 0..cp_len {
        out_samples[i] = fft_work[tail_start + i].scale(scale);
    }
    for i in 0..n_fft {
        out_samples[cp_len + i] = fft_work[i].scale(scale);
    }
    Ok(())
}

/// Demodulates an entire slot (`7` normal / `6` extended symbols) into row-major `out_grid`
/// of shape `[symbols_per_slot][n_rb_dl * 12]`.
pub fn ofdm_demod_slot(
    slot_samples: &[Complex32],
    cp: CyclicPrefix,
    n_rb_dl: usize,
    fft_work: &mut [Complex32],
    out_grid: &mut [Complex32],
) -> LteResult<()> {
    let n_fft = fft_work.len();
    let n_sc = n_rb_dl * N_SC_RB;
    let n_sym = cp.symbols_per_slot();
    if slot_samples.len() < cp.slot_samples(n_fft) {
        return Err(LteError::BufferTooShort);
    }
    if out_grid.len() < n_sym * n_sc {
        return Err(LteError::BufferTooSmall);
    }

    let mut off = 0usize;
    for sym in 0..n_sym {
        let cp_len = cp.cp_len(n_fft, sym);
        ofdm_demod_symbol(
            &slot_samples[off..],
            cp_len,
            n_rb_dl,
            fft_work,
            &mut out_grid[sym * n_sc..(sym + 1) * n_sc],
        )?;
        off += cp_len + n_fft;
    }
    Ok(())
}

/// Modulates an entire slot (`[symbols_per_slot][n_rb_dl * 12]`) into CP-prepended time samples.
pub fn ofdm_mod_slot(
    in_grid: &[Complex32],
    cp: CyclicPrefix,
    n_rb_dl: usize,
    fft_work: &mut [Complex32],
    out_samples: &mut [Complex32],
) -> LteResult<()> {
    let n_fft = fft_work.len();
    let n_sc = n_rb_dl * N_SC_RB;
    let n_sym = cp.symbols_per_slot();
    if in_grid.len() < n_sym * n_sc {
        return Err(LteError::BufferTooShort);
    }
    if out_samples.len() < cp.slot_samples(n_fft) {
        return Err(LteError::BufferTooSmall);
    }

    let mut off = 0usize;
    for sym in 0..n_sym {
        let cp_len = cp.cp_len(n_fft, sym);
        ofdm_mod_symbol(
            &in_grid[sym * n_sc..(sym + 1) * n_sc],
            cp_len,
            n_rb_dl,
            fft_work,
            &mut out_samples[off..],
        )?;
        off += cp_len + n_fft;
    }
    Ok(())
}

/// Precomputed 7-bit reversal permutation for `128`-point FFT/IFFT (internal DRAM on Xtensa).
#[cfg_attr(target_arch = "xtensa", link_section = ".dram0.data")]
static BITREV_128: [u8; 128] = [0, 64, 32, 96, 16, 80, 48, 112, 8, 72, 40, 104, 24, 88, 56, 120, 4, 68, 36, 100, 20, 84, 52, 116, 12, 76, 44, 108, 28, 92, 60, 124, 2, 66, 34, 98, 18, 82, 50, 114, 10, 74, 42, 106, 26, 90, 58, 122, 6, 70, 38, 102, 22, 86, 54, 118, 14, 78, 46, 110, 30, 94, 62, 126, 1, 65, 33, 97, 17, 81, 49, 113, 9, 73, 41, 105, 25, 89, 57, 121, 5, 69, 37, 101, 21, 85, 53, 117, 13, 77, 45, 109, 29, 93, 61, 125, 3, 67, 35, 99, 19, 83, 51, 115, 11, 75, 43, 107, 27, 91, 59, 123, 7, 71, 39, 103, 23, 87, 55, 119, 15, 79, 47, 111, 31, 95, 63, 127];

/// Precomputed Q15 twiddle factors `e^(+j 2 pi k / 128)` for `k = 0..64` (internal DRAM on Xtensa).
#[cfg_attr(target_arch = "xtensa", link_section = ".dram0.data")]
static TWIDDLE_128_Q15: [(i16, i16); 64] = [
    (32767, 0),
    (32728, 1608),
    (32609, 3212),
    (32412, 4808),
    (32137, 6393),
    (31785, 7962),
    (31356, 9512),
    (30852, 11039),
    (30273, 12539),
    (29621, 14010),
    (28898, 15446),
    (28105, 16846),
    (27245, 18204),
    (26319, 19519),
    (25329, 20787),
    (24279, 22005),
    (23170, 23170),
    (22005, 24279),
    (20787, 25329),
    (19519, 26319),
    (18204, 27245),
    (16846, 28105),
    (15446, 28898),
    (14010, 29621),
    (12539, 30273),
    (11039, 30852),
    (9512, 31356),
    (7962, 31785),
    (6393, 32137),
    (4808, 32412),
    (3212, 32609),
    (1608, 32728),
    (0, 32767),
    (-1608, 32728),
    (-3212, 32609),
    (-4808, 32412),
    (-6393, 32137),
    (-7962, 31785),
    (-9512, 31356),
    (-11039, 30852),
    (-12539, 30273),
    (-14010, 29621),
    (-15446, 28898),
    (-16846, 28105),
    (-18204, 27245),
    (-19519, 26319),
    (-20787, 25329),
    (-22005, 24279),
    (-23170, 23170),
    (-24279, 22005),
    (-25329, 20787),
    (-26319, 19519),
    (-27245, 18204),
    (-28105, 16846),
    (-28898, 15446),
    (-29621, 14010),
    (-30273, 12539),
    (-30852, 11039),
    (-31356, 9512),
    (-31785, 7962),
    (-32137, 6393),
    (-32412, 4808),
    (-32609, 3212),
    (-32728, 1608),
];

/// Fast fixed-point Q15 `128`-point inverse FFT in place (zero `f32`, zero trig calls, zero
/// bounds checks, internal DRAM LUTs, `.iram1.openmac` on Xtensa ESP32-S3, `HW-1`).
///
/// Stages 1 (`w = 1`) and 2 (`w in {1, +j}`) execute zero multiplications.
#[cfg_attr(target_arch = "xtensa", link_section = ".iram1.openmac")]
pub fn ifft_128_q15(buf: &mut [(i16, i16); 128]) {
    unsafe {
        let bp = buf.as_mut_ptr();
        let br = BITREV_128.as_ptr();
        let tw = TWIDDLE_128_Q15.as_ptr();

        // Bit-reversal swap using internal-DRAM LUT (zero bounds checks).
        let mut i = 0usize;
        while i < 128 {
            let j = *br.add(i) as usize;
            if i < j {
                let a = *bp.add(i);
                *bp.add(i) = *bp.add(j);
                *bp.add(j) = a;
            }
            i += 1;
        }

        // Stage 1: len = 2, half = 1, w = 1 (zero multiplies).
        let mut base = 0usize;
        while base < 128 {
            let u = *bp.add(base);
            let v = *bp.add(base + 1);
            let (ur, ui) = (u.0 as i32, u.1 as i32);
            let (vr, vi) = (v.0 as i32, v.1 as i32);
            *bp.add(base) = (((ur + vr) >> 1) as i16, ((ui + vi) >> 1) as i16);
            *bp.add(base + 1) = (((ur - vr) >> 1) as i16, ((ui - vi) >> 1) as i16);
            base += 2;
        }

        // Stage 2: len = 4, half = 2, w = {1, +j} (zero multiplies).
        let mut base = 0usize;
        while base < 128 {
            // k = 0: w = 1
            let u0 = *bp.add(base);
            let v0 = *bp.add(base + 2);
            let (ur, ui) = (u0.0 as i32, u0.1 as i32);
            let (vr, vi) = (v0.0 as i32, v0.1 as i32);
            *bp.add(base) = (((ur + vr) >> 1) as i16, ((ui + vi) >> 1) as i16);
            *bp.add(base + 2) = (((ur - vr) >> 1) as i16, ((ui - vi) >> 1) as i16);
            // k = 1: w = +j => v*w = (-vi, +vr)
            let u1 = *bp.add(base + 1);
            let v1 = *bp.add(base + 3);
            let (ur, ui) = (u1.0 as i32, u1.1 as i32);
            let (vr, vi) = (v1.0 as i32, v1.1 as i32);
            *bp.add(base + 1) = (((ur - vi) >> 1) as i16, ((ui + vr) >> 1) as i16);
            *bp.add(base + 3) = (((ur + vi) >> 1) as i16, ((ui - vr) >> 1) as i16);
            base += 4;
        }

        // Stages 3..=7: len = 8, 16, 32, 64, 128 (raw pointers, zero bounds checks).
        let mut len = 8usize;
        let mut step = 16usize;
        while len <= 128 {
            let half = len >> 1;
            let mut base = 0usize;
            while base < 128 {
                let mut u_ptr = bp.add(base);
                let mut v_ptr = u_ptr.add(half);
                let mut tw_ptr = tw;
                let mut k = 0usize;
                while k < half {
                    let w = *tw_ptr;
                    let wr = w.0 as i32;
                    let wi = w.1 as i32;
                    let u = *u_ptr;
                    let v = *v_ptr;
                    let ur = u.0 as i32;
                    let ui = u.1 as i32;
                    let vr = v.0 as i32;
                    let vi = v.1 as i32;
                    let tr = (vr * wr - vi * wi + (1 << 14)) >> 15;
                    let ti = (vr * wi + vi * wr + (1 << 14)) >> 15;
                    *u_ptr = (((ur + tr) >> 1) as i16, ((ui + ti) >> 1) as i16);
                    *v_ptr = (((ur - tr) >> 1) as i16, ((ui - ti) >> 1) as i16);
                    u_ptr = u_ptr.add(1);
                    v_ptr = v_ptr.add(1);
                    tw_ptr = tw_ptr.add(step);
                    k += 1;
                }
                base += len;
            }
            len <<= 1;
            step >>= 1;
        }
    }
}
