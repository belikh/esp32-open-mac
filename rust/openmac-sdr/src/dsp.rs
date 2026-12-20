//! Fixed-point Q15 DSP primitives for ESP32-S3 baseband captures:
//! - `C16` complex Q15 sample type with `const fn` integer trig (`sin_cos_q15`)
//! - In-place radix-2 iterative DIT FFT (`256 / 512 / 1024 / 2048` bins)
//! - Periodic Hann window, DC offset removal, and IQ imbalance estimation
//! - Magnitude-squared / `dBFS` power spectrum and in-band noise-floor estimator
//!   that avoids the 80 MS/s analogue filter-skirt median bias
//! - Multi-stage continuous decimation pipeline (`Decimator`: `64..=1024`) with
//!   optional `j^n` (`+fs/4`) shift and saturating 4/8/16-bit I/Q packing
//! - Pure-`core` IEEE/zlib CRC32 (`crc32_ieee`, `crc32_update`)
//!
//! Strictly `#![no_std]` compatible (`core` only) with zero heap allocation.

use crate::{IqSample, SdrError, SdrRate};

/// Full-scale Q15 amplitude (`2^15 - 1`).
pub const Q15_ONE: i32 = 32_767;

/// Full-scale Q15 complex power (`32767^2`).
pub const Q15_FULL_SCALE_SQ: u64 = (Q15_ONE as u64) * (Q15_ONE as u64);

/// Default minimum floor returned by `dBFS * 10` formatters.
pub const DBFS_FLOOR_X10: i16 = -1_200;

/// Supported FFT lengths.
pub const FFT_SIZES: [usize; 4] = [256, 512, 1024, 2048];

/// Supported continuous decimation ratios from 16 MS/s down to 15.625 kS/s.
pub const VALID_DECIMATIONS: [u16; 5] = [64, 128, 256, 512, 1024];

/// Fixed-point Q15 complex baseband sample.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct C16 {
    pub i: i16,
    pub q: i16,
}

impl C16 {
    /// Construct a Q15 complex sample.
    #[inline]
    pub const fn new(i: i16, q: i16) -> Self {
        Self { i, q }
    }

    /// Return the zero sample.
    #[inline]
    pub const fn zero() -> Self {
        Self { i: 0, q: 0 }
    }

    /// Convert a raw 10-bit `IqSample` (`-512..=511`) into Q15 range by scaling by 64.
    /// `-512 * 64` is clamped to `-32767` so negation and conjugation remain symmetric.
    #[inline]
    pub const fn from_iq_sample(s: IqSample) -> Self {
        let i = s.i as i32 * 64;
        let q = s.q as i32 * 64;
        Self {
            i: clamp_sym_i16(i),
            q: clamp_sym_i16(q),
        }
    }

    /// Complex conjugate with symmetric saturation.
    #[inline]
    pub const fn conj(self) -> Self {
        Self {
            i: self.i,
            q: if self.q == i16::MIN {
                i16::MAX
            } else {
                -self.q
            },
        }
    }

    /// Exact squared magnitude `i^2 + q^2` without overflow.
    #[inline]
    pub const fn mag_sq(self) -> u64 {
        let i = self.i as i64;
        let q = self.q as i64;
        (i * i + q * q) as u64
    }

    /// Fixed-point Q15 complex multiply with rounding and saturation.
    #[inline]
    pub const fn mul_q15(self, rhs: C16) -> Self {
        let ai = self.i as i32;
        let aq = self.q as i32;
        let bi = rhs.i as i32;
        let bq = rhs.q as i32;
        let re = round_shift_i32(ai * bi - aq * bq, 15);
        let im = round_shift_i32(ai * bq + aq * bi, 15);
        Self {
            i: clamp_i16(re),
            q: clamp_i16(im),
        }
    }
}

/// Estimated receiver I/Q gain and quadrature phase imbalance.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct IqImbalance {
    /// Gain imbalance `20 * log10(rms_q / rms_i)` in milli-dB (`1000` = `1.000 dB`).
    pub gain_err_mdb: i32,
    /// Quadrature phase error `phi` where `Q = g * sin(wt + phi)`, in decidegrees (`10` = `1.0 deg`).
    pub phase_err_ddeg: i32,
    /// Ratio `rms_q / rms_i` in unsigned Q15 (`32768` = `1.0`).
    pub gain_ratio_q15: i32,
    /// `sin(phi)` in Q15 (`-32767..=32767`).
    pub phase_sin_q15: i32,
}

/// Clamp an `i32` into full two's-complement `i16` range.
#[inline]
pub const fn clamp_i16(v: i32) -> i16 {
    if v < i16::MIN as i32 {
        i16::MIN
    } else if v > i16::MAX as i32 {
        i16::MAX
    } else {
        v as i16
    }
}

/// Clamp an `i32` into symmetric `-32767..=32767`.
#[inline]
const fn clamp_sym_i16(v: i32) -> i16 {
    if v < -Q15_ONE {
        -Q15_ONE as i16
    } else if v > Q15_ONE {
        Q15_ONE as i16
    } else {
        v as i16
    }
}

/// Symmetric round-half-away-from-zero right shift for `i32`.
#[inline]
pub const fn round_shift_i32(val: i32, shift: u8) -> i32 {
    if shift == 0 {
        return val;
    }
    if shift >= 31 {
        return 0;
    }
    let half = 1i32 << (shift - 1);
    if val >= 0 {
        (val.saturating_add(half)) >> shift
    } else {
        -((-val).saturating_add(half) >> shift)
    }
}

/// Integer square root for `u64`.
pub const fn isqrt_u64(mut n: u64) -> u64 {
    if n < 2 {
        return n;
    }
    let mut bit: u64 = 1u64 << 62;
    while bit > n {
        bit >>= 2;
    }
    let mut res: u64 = 0;
    while bit != 0 {
        if n >= res + bit {
            n -= res + bit;
            res = (res >> 1) + bit;
        } else {
            res >>= 1;
        }
        bit >>= 2;
    }
    res
}

/// Integer square root for `u128`.
pub const fn isqrt_u128(mut n: u128) -> u128 {
    if n < 2 {
        return n;
    }
    let mut bit: u128 = 1u128 << 126;
    while bit > n {
        bit >>= 2;
    }
    let mut res: u128 = 0;
    while bit != 0 {
        if n >= res + bit {
            n -= res + bit;
            res = (res >> 1) + bit;
        } else {
            res >>= 1;
        }
        bit >>= 2;
    }
    res
}

/// Compute `sin(t)` on `[0, pi/2]` in Q15 from `u in 0..=0x4000_0000` using an
/// 11th-order Taylor polynomial in `u128` fixed-point Q30 (error < 1 LSB in Q15).
const fn sin_q15_quadrant(u: u32) -> i16 {
    const HALF_PI_Q30: u128 = 1_686_629_713; // round((pi / 2) * 2^30)
    let t = ((u as u128) * HALF_PI_Q30) >> 30;
    let t2 = (t * t) >> 30;

    let c1 = t;
    let c3 = ((c1 * t2) >> 30) / 6;
    let c5 = ((c3 * t2) >> 30) / 20;
    let c7 = ((c5 * t2) >> 30) / 42;
    let c9 = ((c7 * t2) >> 30) / 72;
    let c11 = ((c9 * t2) >> 30) / 110;

    let pos = c1 + c5 + c9;
    let neg = c3 + c7 + c11;
    let s_q30 = if pos > neg { pos - neg } else { 0 };
    let s_q15 = (s_q30 + (1 << 14)) >> 15;
    if s_q15 > Q15_ONE as u128 {
        Q15_ONE as i16
    } else {
        s_q15 as i16
    }
}

/// Quarter-wave Q15 sine lookup table for exact zero-allocation FFT twiddles up to `N = 2048`.
const SIN_Q15_LUT: [i16; 513] = {
    let mut tbl = [0i16; 513];
    let mut i = 0usize;
    while i <= 512 {
        let u = ((i as u64) * 0x4000_0000u64 / 512u64) as u32;
        tbl[i] = sin_q15_quadrant(u);
        i += 1;
    }
    tbl
};

/// Pure integer `cos`/`sin` in Q15 for full-circle phase `0..=u32::MAX` (`[0, 2*pi)`).
/// Returns `C16 { i: cos(phase), q: sin(phase) }`.
#[inline]
pub const fn sin_cos_q15(phase: u32) -> C16 {
    let sin_val = sin_from_phase(phase);
    let cos_val = sin_from_phase(phase.wrapping_add(0x4000_0000));
    C16 {
        i: cos_val,
        q: sin_val,
    }
}

#[inline]
const fn sin_from_phase(phase: u32) -> i16 {
    let q = phase >> 30;
    let f = phase & 0x3fff_ffff;
    match q {
        0 => sin_q15_quadrant(f),
        1 => sin_q15_quadrant(0x4000_0000 - f),
        2 => -sin_q15_quadrant(f),
        _ => -sin_q15_quadrant(0x4000_0000 - f),
    }
}

/// Look up exact forward-FFT twiddle factor `W_N^k = exp(-j * 2 * pi * k / N)` in Q15
/// for power-of-two `n` in `2..=2048`.
#[inline]
pub const fn fft_twiddle_q15(k: usize, n: usize) -> C16 {
    let stride = 2048 / n;
    let idx = (k * stride) & 2047;
    let sin_pos = lut_sin_2048(idx);
    let cos_pos = lut_sin_2048((idx + 512) & 2047);
    C16 {
        i: cos_pos,
        q: -sin_pos,
    }
}

#[inline]
const fn lut_sin_2048(idx: usize) -> i16 {
    let q = idx >> 9;
    let f = idx & 511;
    match q {
        0 => SIN_Q15_LUT[f],
        1 => SIN_Q15_LUT[512 - f],
        2 => -SIN_Q15_LUT[f],
        _ => -SIN_Q15_LUT[512 - f],
    }
}

/// Return `true` when `n` is a supported FFT length (`256`, `512`, `1024`, or `2048`).
#[inline]
pub const fn is_valid_fft_size(n: usize) -> bool {
    matches!(n, 256 | 512 | 1024 | 2048)
}

/// Convert raw `IqSample` slice into scaled Q15 `C16` samples (no heap allocation).
/// Returns the number of samples converted.
pub fn unpack_iq_samples(src: &[IqSample], dst: &mut [C16]) -> usize {
    let count = if src.len() < dst.len() {
        src.len()
    } else {
        dst.len()
    };
    let mut i = 0;
    while i < count {
        dst[i] = C16::from_iq_sample(src[i]);
        i += 1;
    }
    count
}

/// Subtract the integer complex mean from `buf` in place and return the removed DC offset.
pub fn remove_dc_offset(buf: &mut [C16]) -> C16 {
    let n = buf.len();
    if n == 0 {
        return C16::zero();
    }
    let mut sum_i: i64 = 0;
    let mut sum_q: i64 = 0;
    for s in buf.iter() {
        sum_i += s.i as i64;
        sum_q += s.q as i64;
    }
    let ni = n as i64;
    let mean_i = rounded_div_i64(sum_i, ni) as i32;
    let mean_q = rounded_div_i64(sum_q, ni) as i32;
    for s in buf.iter_mut() {
        s.i = clamp_sym_i16(s.i as i32 - mean_i);
        s.q = clamp_sym_i16(s.q as i32 - mean_q);
    }
    C16::new(clamp_sym_i16(mean_i), clamp_sym_i16(mean_q))
}

#[inline]
const fn rounded_div_i64(num: i64, den: i64) -> i64 {
    if num >= 0 {
        (num + den / 2) / den
    } else {
        (num - den / 2) / den
    }
}

/// Apply a periodic Hann window `0.5 * (1 - cos(2 * pi * n / N))` in place.
pub fn apply_hann_window(buf: &mut [C16]) {
    let n = buf.len();
    if n < 2 {
        return;
    }
    let phase_step = ((1u64 << 32) / n as u64) as u32;
    let mut phase: u32 = 0;
    for s in buf.iter_mut() {
        let c = sin_cos_q15(phase).i as i32;
        let w = (Q15_ONE - c + 1) >> 1; // 0..=32767
        s.i = clamp_sym_i16(round_shift_i32((s.i as i32) * w, 15));
        s.q = clamp_sym_i16(round_shift_i32((s.q as i32) * w, 15));
        phase = phase.wrapping_add(phase_step);
    }
}

/// In-place radix-2 iterative decimation-in-time (DIT) forward FFT in Q15.
/// Applies `1/2` scaling per butterfly stage (`1/N` overall) to prevent fixed-point overflow.
/// Supports `256`, `512`, `1024`, and `2048` bins.
pub fn fft_q15(buf: &mut [C16]) -> Result<(), SdrError> {
    let n = buf.len();
    if !is_valid_fft_size(n) {
        return Err(SdrError::InvalidArg);
    }

    // Bit-reversal permutation.
    let mut j = 0usize;
    for i in 1..n {
        let mut bit = n >> 1;
        while (j & bit) != 0 {
            j ^= bit;
            bit >>= 1;
        }
        j ^= bit;
        if i < j {
            buf.swap(i, j);
        }
    }

    // Iterative Cooley-Tukey DIT butterfly stages.
    let mut len = 2usize;
    while len <= n {
        let half = len >> 1;
        let tw_step = n / len;
        let mut base = 0usize;
        while base < n {
            let mut k = 0usize;
            while k < half {
                let tw = fft_twiddle_q15(k * tw_step, n);
                let u = buf[base + k];
                let v = buf[base + k + half];

                let vi = v.i as i32;
                let vq = v.q as i32;
                let wi = tw.i as i32;
                let wq = tw.q as i32;

                let ti = round_shift_i32(vi * wi - vq * wq, 15);
                let tq = round_shift_i32(vi * wq + vq * wi, 15);
                let ui = u.i as i32;
                let uq = u.q as i32;

                buf[base + k] = C16 {
                    i: clamp_sym_i16(round_shift_i32(ui + ti, 1)),
                    q: clamp_sym_i16(round_shift_i32(uq + tq, 1)),
                };
                buf[base + k + half] = C16 {
                    i: clamp_sym_i16(round_shift_i32(ui - ti, 1)),
                    q: clamp_sym_i16(round_shift_i32(uq - tq, 1)),
                };
                k += 1;
            }
            base += len;
        }
        len <<= 1;
    }

    Ok(())
}

/// Convert natural FFT bin index to centred (`fftshift`) display index `[0..n)`.
#[inline]
pub const fn fft_shift_index(bin: usize, n: usize) -> usize {
    (bin + (n >> 1)) & (n - 1)
}

/// Compute signed frequency offset in Hz for a natural-order FFT bin.
#[inline]
pub const fn bin_freq_offset_hz(bin: usize, n: usize, rate_hz: u32) -> i32 {
    let signed_bin = if bin < (n >> 1) {
        bin as i64
    } else {
        bin as i64 - n as i64
    };
    (signed_bin * rate_hz as i64 / n as i64) as i32
}

/// Compute `10_000 * log10(num / den)` (power ratio in milli-dB) using pure `u128` binary log2.
/// Returns `i32::MIN / 2` when `num == 0` and `0` when `den == 0`.
pub fn power_ratio_mdb(num: u128, den: u128) -> i32 {
    if den == 0 {
        return 0;
    }
    if num == 0 {
        return -120_000;
    }
    if num == den {
        return 0;
    }
    let (a, b, sign) = if num > den {
        (num, den, 1i64)
    } else {
        (den, num, -1i64)
    };

    // Shift both operands so integer quotient lies safely in [1, 2^31).
    let mut exp: i64 = 0;
    let mut x = a;
    let mut y = b;
    while x >= (y << 1) {
        exp += 1;
        if y <= (u128::MAX >> 1) {
            y <<= 1;
        } else {
            x >>= 1;
        }
    }
    // Now y <= x < 2*y. Compute mantissa in Q30.
    let mut mant = if y <= (u128::MAX >> 30) {
        let mut num_s = x;
        let mut den_s = y;
        while num_s > (u128::MAX >> 30) {
            num_s >>= 1;
            den_s >>= 1;
        }
        if den_s == 0 {
            1u128 << 30
        } else {
            (num_s << 30) / den_s
        }
    } else {
        let shift = 30;
        let den_s = y >> shift;
        let num_s = x >> shift;
        if den_s == 0 {
            1u128 << 30
        } else {
            (num_s << 30) / den_s
        }
    };

    let mut frac_q16: i64 = 0;
    let mut bit = 0;
    while bit < 16 {
        mant = (mant * mant) >> 30;
        frac_q16 <<= 1;
        if mant >= (2u128 << 30) {
            mant >>= 1;
            frac_q16 |= 1;
        }
        bit += 1;
    }

    let log2_q16 = (exp << 16) + frac_q16;
    // 10_000 * log10(2) * 2^16 = 197_283_018.
    let mdb = (sign as i128) * (log2_q16 as i128) * 197_283_018i128;
    let rounded = if mdb >= 0 {
        (mdb + (1i128 << 31)) >> 32
    } else {
        -((-mdb + (1i128 << 31)) >> 32)
    };
    if rounded > i32::MAX as i128 {
        i32::MAX
    } else if rounded < i32::MIN as i128 {
        i32::MIN
    } else {
        rounded as i32
    }
}

/// Compute `10 * log10(num / den)` in tenths of a dB (`100` = `10.0 dB`).
#[inline]
pub fn power_ratio_db_x10(num: u128, den: u128) -> i16 {
    let mdb = power_ratio_mdb(num, den);
    let rounded = if mdb >= 0 {
        (mdb + 50) / 100
    } else {
        (mdb - 50) / 100
    };
    clamp_i16(rounded)
}

/// Approximate `atan2(y, x)` in decidegrees (`-1800..=1800`) using pure integer math
/// (error <= 0.1 deg across the full circle).
pub fn atan2_ddeg(y: i64, x: i64) -> i32 {
    if x == 0 && y == 0 {
        return 0;
    }
    let ax = x.unsigned_abs();
    let ay = y.unsigned_abs();
    let (min_v, max_v, swap) = if ay <= ax {
        (ay, ax, false)
    } else {
        (ax, ay, true)
    };
    // z = min/max in Q15 (0..=32768).
    let z = ((min_v as u128 * 32_768u128) / max_v as u128) as i64;
    // atan(z) ≈ z * (450 + 157.0 * (1 - z) ...) — use 3-term minimax in decidegrees:
    // For z in [0, 1]: atan(z) ≈ (pi/4)*z - z*(z - 1)*(0.2447 + 0.0663*z) (max err 0.08 deg).
    const ONE: i64 = 32_768;
    const QTR_TURN_DDEG: i64 = 450; // 45.0 deg
    let lin = (QTR_TURN_DDEG * z) / ONE;
    let factor_q15 = 8_018 + (2_173 * z) / ONE; // 0.2447 + 0.0663 * z in Q15
    // rad -> ddeg: 1800 / pi = 572.9578
    let corr_q30 = (z * (ONE - z)) * factor_q15 / ONE;
    let corr = (corr_q30 * 573) >> 30;
    let mut deg = lin + corr;
    if swap {
        deg = 900 - deg;
    }
    if x < 0 {
        deg = 1_800 - deg;
    }
    if y < 0 {
        -deg as i32
    } else {
        deg as i32
    }
}

/// Estimate I/Q gain and quadrature phase imbalance on a complex capture slice.
/// Computes centred second-order moments in `i128` without mutating `buf`.
pub fn estimate_iq_imbalance(buf: &[C16]) -> IqImbalance {
    let n = buf.len();
    if n < 2 {
        return IqImbalance::default();
    }
    let mut sum_i: i64 = 0;
    let mut sum_q: i64 = 0;
    for s in buf {
        sum_i += s.i as i64;
        sum_q += s.q as i64;
    }
    let ni = n as i64;
    let mi = rounded_div_i64(sum_i, ni);
    let mq = rounded_div_i64(sum_q, ni);

    let mut p_i: u128 = 0;
    let mut p_q: u128 = 0;
    let mut c_iq: i128 = 0;
    for s in buf {
        let di = s.i as i64 - mi;
        let dq = s.q as i64 - mq;
        p_i += (di * di) as u128;
        p_q += (dq * dq) as u128;
        c_iq += (di as i128) * (dq as i128);
    }
    if p_i == 0 || p_q == 0 {
        return IqImbalance::default();
    }

    let gain_err_mdb = power_ratio_mdb(p_q, p_i);
    let ratio_sq = if p_q <= (u128::MAX >> 30) {
        (p_q << 30) / p_i
    } else {
        p_q / (p_i >> 30).max(1)
    };
    let gain_ratio_q15 = isqrt_u128(ratio_sq).min(i32::MAX as u128) as i32;

    // sin(phi) = E[I*Q] / sqrt(E[I^2] * E[Q^2]).
    let rms_i = isqrt_u128(p_i);
    let rms_q = isqrt_u128(p_q);
    let denom = rms_i.saturating_mul(rms_q);
    let phase_sin_q15 = if denom == 0 {
        0
    } else {
        let num = c_iq.saturating_mul(Q15_ONE as i128);
        let s = num / (denom as i128);
        s.clamp(-(Q15_ONE as i128), Q15_ONE as i128) as i32
    };

    let s2 = (phase_sin_q15 as i64) * (phase_sin_q15 as i64);
    let full2 = (Q15_ONE as i64) * (Q15_ONE as i64);
    let cos_mag = isqrt_u64((full2 - s2).max(0) as u64) as i64;
    let phase_err_ddeg = atan2_ddeg(phase_sin_q15 as i64, cos_mag);

    IqImbalance {
        gain_err_mdb,
        phase_err_ddeg,
        gain_ratio_q15,
        phase_sin_q15,
    }
}

/// Format an FFT output buffer into linear magnitude-squared power values.
pub fn power_spectrum_mag_sq(fft_buf: &[C16], out: &mut [u64]) -> Result<(), SdrError> {
    if out.len() < fft_buf.len() {
        return Err(SdrError::InvalidArg);
    }
    for (dst, s) in out.iter_mut().zip(fft_buf.iter()) {
        *dst = s.mag_sq();
    }
    Ok(())
}

/// Convert a single magnitude-squared value into `dBFS * 10` clamped to `[DBFS_FLOOR_X10, 60]`.
#[inline]
pub fn mag_sq_to_dbfs_x10(mag_sq: u64, full_scale_sq: u64) -> i16 {
    if mag_sq == 0 || full_scale_sq == 0 {
        return DBFS_FLOOR_X10;
    }
    let db_x10 = power_ratio_db_x10(mag_sq as u128, full_scale_sq as u128);
    if db_x10 < DBFS_FLOOR_X10 {
        DBFS_FLOOR_X10
    } else if db_x10 > 60 {
        60
    } else {
        db_x10
    }
}

/// Format an FFT output buffer into `dBFS * 10` values referenced to `Q15_FULL_SCALE_SQ`.
pub fn power_spectrum_dbfs_x10(
    fft_buf: &[C16],
    out_dbfs_x10: &mut [i16],
) -> Result<(), SdrError> {
    if out_dbfs_x10.len() < fft_buf.len() {
        return Err(SdrError::InvalidArg);
    }
    for (dst, s) in out_dbfs_x10.iter_mut().zip(fft_buf.iter()) {
        *dst = mag_sq_to_dbfs_x10(s.mag_sq(), Q15_FULL_SCALE_SQ);
    }
    Ok(())
}

/// Compute the half-width in bins of the usable flat passband around DC.
/// At 80 MS/s, passing `inband_bw_hz == 0` selects the central 40 MHz (`±20 MHz`)
/// to exclude the analogue filter skirts that drop ~25 dB at the band edges.
pub const fn inband_half_bins(n: usize, rate: SdrRate, inband_bw_hz: u32) -> usize {
    if n == 0 {
        return 0;
    }
    let rate_hz = rate.hz();
    let bw = if inband_bw_hz == 0 {
        match rate {
            SdrRate::Msps80 => 40_000_000,
            SdrRate::Msps40 => 30_000_000,
            SdrRate::Msps16 => 12_800_000,
        }
    } else if inband_bw_hz > rate_hz {
        rate_hz
    } else {
        inband_bw_hz
    };
    let half = ((n as u64) * (bw as u64) / (2 * rate_hz as u64)) as usize;
    if half == 0 {
        1
    } else if half > n / 2 {
        n / 2
    } else {
        half
    }
}

/// Estimate an in-band `percentile` (`0..=100`, e.g. `50` for median or `35` for lower noise floor)
/// in `dBFS * 10` using a fixed two-pass histogram (~300 bytes of stack, O(N) time, zero heap).
/// Excludes out-of-band filter skirts and optionally skips the immediate DC notch (`±1` bin).
pub fn estimate_inband_percentile_dbfs_x10(
    spectrum_dbfs_x10: &[i16],
    rate: SdrRate,
    inband_bw_hz: u32,
    percentile: u8,
) -> i16 {
    let n = spectrum_dbfs_x10.len();
    if n == 0 {
        return DBFS_FLOOR_X10;
    }
    let half = inband_half_bins(n, rate, inband_bw_hz);
    let skip_dc = if half >= 8 { 2usize } else { 0usize };
    let pct = percentile.min(100) as usize;

    // Coarse 1 dB histogram spanning -120..=+6 dB (127 buckets).
    const MIN_DB: i32 = -120;
    const BUCKETS: usize = 127;
    let mut coarse = [0u32; BUCKETS];
    let mut total: u32 = 0;

    let mut visit = |v: i16| {
        let clamped = (v as i32).clamp(DBFS_FLOOR_X10 as i32, 60);
        let db = clamped.div_euclid(10);
        let idx = (db - MIN_DB).clamp(0, (BUCKETS - 1) as i32) as usize;
        coarse[idx] += 1;
        total += 1;
    };

    for i in skip_dc..half {
        visit(spectrum_dbfs_x10[i]);
    }
    let neg_start = n.saturating_sub(half);
    let neg_end = n.saturating_sub(skip_dc.saturating_sub(1));
    for i in neg_start..neg_end {
        if i >= half {
            visit(spectrum_dbfs_x10[i]);
        }
    }

    if total == 0 {
        return spectrum_dbfs_x10[0];
    }

    let target = (((total as u64 - 1) * pct as u64) / 100) as u32;
    let mut acc: u32 = 0;
    let mut win_idx: usize = 0;
    for (idx, &cnt) in coarse.iter().enumerate() {
        if acc + cnt > target {
            win_idx = idx;
            break;
        }
        acc += cnt;
    }

    // Fine 0.1 dB pass over the selected 1 dB bucket.
    let lo_x10 = (MIN_DB + win_idx as i32) * 10;
    let hi_x10 = lo_x10 + 9;
    let mut fine = [0u32; 10];
    let sub_target = target - acc;

    let mut visit_fine = |v: i16| {
        let clamped = (v as i32).clamp(DBFS_FLOOR_X10 as i32, 60);
        if clamped >= lo_x10 && clamped <= hi_x10 {
            fine[(clamped - lo_x10) as usize] += 1;
        }
    };
    for i in skip_dc..half {
        visit_fine(spectrum_dbfs_x10[i]);
    }
    for i in neg_start..neg_end {
        if i >= half {
            visit_fine(spectrum_dbfs_x10[i]);
        }
    }

    let mut fine_acc: u32 = 0;
    for (off, &cnt) in fine.iter().enumerate() {
        if fine_acc + cnt > sub_target {
            return (lo_x10 + off as i32) as i16;
        }
        fine_acc += cnt;
    }
    lo_x10 as i16
}

/// Estimate the in-band noise floor in `dBFS * 10` (median of the flat passband,
/// immune to the ~25 dB out-of-band filter-skirt roll-off at 80 MS/s).
#[inline]
pub fn estimate_noise_floor_dbfs_x10(
    spectrum_dbfs_x10: &[i16],
    rate: SdrRate,
    inband_bw_hz: u32,
) -> i16 {
    estimate_inband_percentile_dbfs_x10(spectrum_dbfs_x10, rate, inband_bw_hz, 50)
}

// ---------------------------------------------------------------------------
// Multi-stage continuous decimation pipeline (16 MS/s -> 250 .. 15.625 kS/s)
// ---------------------------------------------------------------------------

/// Stage 1 decimate-by-8 filter (32 taps): 8-sample boxcar² (triangle) convolved
/// with an 18-tap Kaiser (beta = 5.65) low-pass FIR. Double zeros at every
/// multiple of `fs / 8`; sum = `32_768`.
const STAGE1_TAPS: [i16; 32] = [
    0, -1, -1, 5, 28, 83, 190, 367, 623, 960, 1365, 1809, 2253, 2648, 2946, 3109, 3109, 2946, 2648,
    2253, 1809, 1365, 960, 623, 367, 190, 83, 28, 5, -1, -1, 0,
];

/// Intermediate decimate-by-4 filter (23 taps) for `decim = 256` and `512`:
/// 4-sample boxcar² convolved with a 17-tap Kaiser (beta = 5.65) low-pass FIR;
/// sum = `32_768`.
const MID4_TAPS: [i16; 23] = [
    1, 1, -15, -73, -163, -179, 110, 963, 2450, 4274, 5810, 6410, 5810, 4274, 2450, 963, 110, -179,
    -163, -73, -15, 1, 1,
];

/// Final decimate-by-8 Kaiser (beta = 5.65) low-pass FIR (128 taps):
/// passband `0.4 * fs_out` (-0.28 dB), stopband `>= 0.6 * fs_out` (-52.08 dB); sum = `32_768`.
const STAGE2_D8_TAPS: [i16; 128] = [
    -2, -4, -5, -6, -6, -5, -2, 3, 9, 15, 20, 22, 21, 16, 7, -7, -22, -37, -49, -55, -53, -41, -19,
    10, 43, 75, 100, 113, 110, 87, 46, -9, -73, -135, -185, -213, -210, -173, -101, -1, 115, 231,
    328, 387, 393, 335, 213, 35, -180, -406, -609, -751, -800, -725, -510, -151, 339, 933, 1590,
    2259, 2884, 3410, 3790, 3990, 3990, 3790, 3410, 2884, 2259, 1590, 933, 339, -151, -510, -725,
    -800, -751, -609, -406, -180, 35, 213, 335, 393, 387, 328, 231, 115, -1, -101, -173, -210,
    -213, -185, -135, -73, -9, 46, 87, 110, 113, 100, 75, 43, 10, -19, -41, -53, -55, -49, -37,
    -22, -7, 7, 16, 21, 22, 20, 15, 9, 3, -2, -5, -6, -6, -5, -4, -2,
];

/// Final decimate-by-16 Kaiser (beta = 5.65) low-pass FIR (256 taps):
/// passband `0.4 * fs_out` (-0.20 dB), stopband `>= 0.6 * fs_out` (-54.44 dB); sum = `32_768`.
const STAGE2_D16_TAPS: [i16; 256] = [
    -1, -1, -2, -2, -3, -3, -3, -3, -3, -3, -3, -2, -1, 0, 1, 2, 4, 5, 7, 8, 10, 11, 11, 12, 11,
    10, 9, 7, 5, 2, -2, -5, -9, -13, -17, -21, -24, -26, -27, -28, -27, -26, -23, -18, -13, -6, 1,
    9, 17, 26, 34, 41, 48, 53, 56, 58, 57, 53, 48, 40, 29, 17, 3, -12, -28, -45, -60, -75, -88,
    -98, -105, -108, -108, -103, -93, -79, -61, -39, -14, 14, 43, 73, 102, 129, 154, 174, 189, 197,
    199, 193, 178, 156, 125, 87, 42, -8, -62, -119, -176, -231, -281, -326, -362, -387, -399, -397,
    -378, -343, -289, -217, -127, -20, 103, 240, 389, 547, 711, 879, 1047, 1211, 1367, 1513, 1645,
    1760, 1855, 1929, 1979, 2002, 2002, 1979, 1929, 1855, 1760, 1645, 1513, 1367, 1211, 1047, 879,
    711, 547, 389, 240, 103, -20, -127, -217, -289, -343, -378, -397, -399, -387, -362, -326, -281,
    -231, -176, -119, -62, -8, 42, 87, 125, 156, 178, 193, 199, 197, 189, 174, 154, 129, 102, 73,
    43, 14, -14, -39, -61, -79, -93, -103, -108, -108, -105, -98, -88, -75, -60, -45, -28, -12, 3,
    17, 29, 40, 48, 53, 57, 58, 56, 53, 48, 41, 34, 26, 17, 9, 1, -6, -13, -18, -23, -26, -27, -28,
    -27, -26, -24, -21, -17, -13, -9, -5, -2, 2, 5, 7, 9, 10, 11, 12, 11, 11, 10, 8, 7, 5, 4, 2, 1,
    0, -1, -2, -3, -3, -3, -3, -3, -3, -3, -2, -2, -1, -1,
];

/// Return the default `IQS` rounding right shift for the requested bit width
/// (`15 - bits`, or `0` for 16-bit output).
#[inline]
pub const fn default_iqs_shift(bits: u8) -> Option<u8> {
    match bits {
        4 => Some(11),
        8 => Some(7),
        16 => Some(0),
        _ => None,
    }
}

/// Return `true` when `decim` is a supported power-of-two decimation factor (`64..=1024`).
#[inline]
pub const fn is_valid_decimation(decim: u16) -> bool {
    matches!(decim, 64 | 128 | 256 | 512 | 1024)
}

/// Zero-allocation fixed-point multi-stage decimator for continuous I/Q streaming.
///
/// Factorisation keeps > 52 dB stopband rejection and < 0.3 dB passband droop
/// across all five ratios:
/// - `64`   (`250.000 kS/s` @ 16 MS/s): `S1(/8)` -> `S2_D8(/8)`
/// - `128`  (`125.000 kS/s` @ 16 MS/s): `S1(/8)` -> `S2_D16(/16)`
/// - `256`  (` 62.500 kS/s` @ 16 MS/s): `S1(/8)` -> `MID4(/4)` -> `S2_D8(/8)`
/// - `512`  (` 31.250 kS/s` @ 16 MS/s): `S1(/8)` -> `MID4(/4)` -> `S2_D16(/16)`
/// - `1024` (` 15.625 kS/s` @ 16 MS/s): `S1(/8)` -> `S1(/8)` -> `S2_D16(/16)`
///
/// Output samples are scaled as `10-bit * 32` (`±16384` full scale), matching the
/// `IQS` `shift = 15 - bits` convention (`0` for 16-bit).
pub struct Decimator {
    decim: u16,
    shift_fs4: bool,
    mid_div: u8,
    s2_div: u8,
    rot_phase: u8,
    s1_i: [i16; 32],
    s1_q: [i16; 32],
    s1_pos: usize,
    s1_phase: u8,
    mid_i: [i16; 32],
    mid_q: [i16; 32],
    mid_pos: usize,
    mid_phase: u8,
    s2_i: [i16; 256],
    s2_q: [i16; 256],
    s2_pos: usize,
    s2_phase: u8,
}

impl Decimator {
    /// Construct a new decimator for `decim` in `{64, 128, 256, 512, 1024}`.
    /// When `shift_fs4` is `true` (`mode = 2`), input samples are multiplied by
    /// `j^n` (`+fs/4` shift) before Stage 1 to avoid zero-IF LO leakage.
    pub fn new(decim: u16, shift_fs4: bool) -> Result<Self, SdrError> {
        let (mid_div, s2_div) = match decim {
            64 => (1u8, 8u8),
            128 => (1, 16),
            256 => (4, 8),
            512 => (4, 16),
            1024 => (8, 16),
            _ => return Err(SdrError::InvalidArg),
        };
        Ok(Self {
            decim,
            shift_fs4,
            mid_div,
            s2_div,
            rot_phase: 0,
            s1_i: [0; 32],
            s1_q: [0; 32],
            s1_pos: 0,
            s1_phase: 0,
            mid_i: [0; 32],
            mid_q: [0; 32],
            mid_pos: 0,
            mid_phase: 0,
            s2_i: [0; 256],
            s2_q: [0; 256],
            s2_pos: 0,
            s2_phase: 0,
        })
    }

    /// Configured total decimation factor.
    #[inline]
    pub const fn decim(&self) -> u16 {
        self.decim
    }

    /// Whether the `+fs/4` (`j^n`) LO-leakage avoidance rotation is enabled.
    #[inline]
    pub const fn shift_fs4(&self) -> bool {
        self.shift_fs4
    }

    /// Clear all FIR delay lines and phase counters without reallocating.
    pub fn reset(&mut self) {
        self.rot_phase = 0;
        self.s1_i = [0; 32];
        self.s1_q = [0; 32];
        self.s1_pos = 0;
        self.s1_phase = 0;
        self.mid_i = [0; 32];
        self.mid_q = [0; 32];
        self.mid_pos = 0;
        self.mid_phase = 0;
        self.s2_i = [0; 256];
        self.s2_q = [0; 256];
        self.s2_pos = 0;
        self.s2_phase = 0;
    }

    /// Push one raw `IqSample` (`10-bit` signed I/Q) into the decimator.
    /// Returns `Some(C16)` scaled as `10-bit * 32` whenever an output sample is ready.
    #[inline]
    pub fn push_iq(&mut self, sample: IqSample) -> Option<C16> {
        let mut i_s = clamp_sym_i16(sample.i as i32 * 64);
        let mut q_s = clamp_sym_i16(sample.q as i32 * 64);

        if self.shift_fs4 {
            let (ri, rq) = match self.rot_phase & 3 {
                0 => (i_s, q_s),
                1 => (-q_s, i_s),
                2 => (-i_s, -q_s),
                _ => (q_s, -i_s),
            };
            i_s = ri;
            q_s = rq;
            self.rot_phase = (self.rot_phase + 1) & 3;
        }

        // Stage 1: decimate by 8 with double zeros at k * fs / 8.
        // Input scale: 10-bit * 64; output shift 16 yields 10-bit * 32 (6 dB headroom).
        self.s1_i[self.s1_pos] = i_s;
        self.s1_q[self.s1_pos] = q_s;
        self.s1_pos = (self.s1_pos + 1) & 31;
        self.s1_phase += 1;
        if self.s1_phase < 8 {
            return None;
        }
        self.s1_phase = 0;
        let (mut mid_in_i, mut mid_in_q) = convolve_ring_32(&self.s1_i, &self.s1_q, self.s1_pos, 16);

        // Optional intermediate stage (/4 for decim 256/512, /8 for decim 1024).
        if self.mid_div > 1 {
            self.mid_i[self.mid_pos] = mid_in_i;
            self.mid_q[self.mid_pos] = mid_in_q;
            self.mid_pos = (self.mid_pos + 1) & 31;
            self.mid_phase += 1;
            if self.mid_phase < self.mid_div {
                return None;
            }
            self.mid_phase = 0;
            if self.mid_div == 4 {
                (mid_in_i, mid_in_q) =
                    convolve_ring_taps_32(&self.mid_i, &self.mid_q, self.mid_pos, &MID4_TAPS, 15);
            } else {
                (mid_in_i, mid_in_q) = convolve_ring_32(&self.mid_i, &self.mid_q, self.mid_pos, 15);
            }
        }

        // Final Kaiser low-pass stage (/8 or /16).
        self.s2_i[self.s2_pos] = mid_in_i;
        self.s2_q[self.s2_pos] = mid_in_q;
        self.s2_pos = (self.s2_pos + 1) & 255;
        self.s2_phase += 1;
        if self.s2_phase < self.s2_div {
            return None;
        }
        self.s2_phase = 0;
        let (out_i, out_q) = if self.s2_div == 8 {
            convolve_ring_d8(&self.s2_i, &self.s2_q, self.s2_pos)
        } else {
            convolve_ring_d16(&self.s2_i, &self.s2_q, self.s2_pos)
        };
        Some(C16 { i: out_i, q: out_q })
    }

    /// Process a slice of `IqSample` inputs, writing produced `C16` outputs into `out`.
    /// Stops when either `input` is exhausted or `out` is full, returning `(consumed, produced)`.
    pub fn process(&mut self, input: &[IqSample], out: &mut [C16]) -> (usize, usize) {
        let mut consumed = 0usize;
        let mut produced = 0usize;
        while consumed < input.len() && produced < out.len() {
            let s = input[consumed];
            consumed += 1;
            if let Some(y) = self.push_iq(s) {
                out[produced] = y;
                produced += 1;
            }
        }
        (consumed, produced)
    }

    /// Process `IqSample` inputs and directly pack decimated outputs into `out_bytes`
    /// using rounding right-shift `shift` and saturating `bits` (`4`, `8`, or `16`).
    /// Returns `(consumed_samples, produced_samples, bytes_written)`.
    pub fn process_packed(
        &mut self,
        input: &[IqSample],
        bits: u8,
        shift: u8,
        out_bytes: &mut [u8],
    ) -> Result<(usize, usize, usize), SdrError> {
        let bpe = bytes_per_packed_sample(bits).ok_or(SdrError::InvalidArg)?;
        let max_samples = out_bytes.len() / bpe;
        let mut consumed = 0usize;
        let mut produced = 0usize;
        while consumed < input.len() && produced < max_samples {
            let s = input[consumed];
            consumed += 1;
            if let Some(y) = self.push_iq(s) {
                let off = produced * bpe;
                pack_one_sample(y, bits, shift, &mut out_bytes[off..off + bpe]);
                produced += 1;
            }
        }
        Ok((consumed, produced, produced * bpe))
    }
}

#[inline]
fn convolve_ring_32(buf_i: &[i16; 32], buf_q: &[i16; 32], pos: usize, shift: u8) -> (i16, i16) {
    convolve_ring_taps_32(buf_i, buf_q, pos, &STAGE1_TAPS, shift)
}

#[inline]
fn convolve_ring_taps_32(
    buf_i: &[i16; 32],
    buf_q: &[i16; 32],
    pos: usize,
    taps: &[i16],
    shift: u8,
) -> (i16, i16) {
    let mut acc_i: i32 = 0;
    let mut acc_q: i32 = 0;
    let mut k = 0usize;
    while k < taps.len() {
        let idx = pos.wrapping_sub(1 + k) & 31;
        let h = taps[k] as i32;
        acc_i += (buf_i[idx] as i32) * h;
        acc_q += (buf_q[idx] as i32) * h;
        k += 1;
    }
    (
        clamp_sym_i16(round_shift_i32(acc_i, shift)),
        clamp_sym_i16(round_shift_i32(acc_q, shift)),
    )
}

#[inline]
fn convolve_ring_d8(buf_i: &[i16; 256], buf_q: &[i16; 256], pos: usize) -> (i16, i16) {
    let mut acc_i: i32 = 0;
    let mut acc_q: i32 = 0;
    let mut k = 0usize;
    while k < STAGE2_D8_TAPS.len() {
        let idx = pos.wrapping_sub(1 + k) & 255;
        let h = STAGE2_D8_TAPS[k] as i32;
        acc_i += (buf_i[idx] as i32) * h;
        acc_q += (buf_q[idx] as i32) * h;
        k += 1;
    }
    (
        clamp_sym_i16(round_shift_i32(acc_i, 15)),
        clamp_sym_i16(round_shift_i32(acc_q, 15)),
    )
}

#[inline]
fn convolve_ring_d16(buf_i: &[i16; 256], buf_q: &[i16; 256], pos: usize) -> (i16, i16) {
    let mut acc_i: i32 = 0;
    let mut acc_q: i32 = 0;
    let mut k = 0usize;
    while k < STAGE2_D16_TAPS.len() {
        let idx = pos.wrapping_sub(1 + k) & 255;
        let h = STAGE2_D16_TAPS[k] as i32;
        acc_i += (buf_i[idx] as i32) * h;
        acc_q += (buf_q[idx] as i32) * h;
        k += 1;
    }
    (
        clamp_sym_i16(round_shift_i32(acc_i, 15)),
        clamp_sym_i16(round_shift_i32(acc_q, 15)),
    )
}

/// Number of packed bytes emitted per complex output sample for `bits` in `{4, 8, 16}`.
#[inline]
pub const fn bytes_per_packed_sample(bits: u8) -> Option<usize> {
    match bits {
        4 => Some(1),
        8 => Some(2),
        16 => Some(4),
        _ => None,
    }
}

#[inline]
fn pack_one_sample(s: C16, bits: u8, shift: u8, dst: &mut [u8]) {
    let i_val = round_shift_i32(s.i as i32, shift);
    let q_val = round_shift_i32(s.q as i32, shift);
    match bits {
        4 => {
            let i4 = i_val.clamp(-8, 7) as i8;
            let q4 = q_val.clamp(-8, 7) as i8;
            dst[0] = ((i4 as u8) & 0x0f) | (((q4 as u8) & 0x0f) << 4);
        }
        8 => {
            dst[0] = i_val.clamp(-128, 127) as i8 as u8;
            dst[1] = q_val.clamp(-128, 127) as i8 as u8;
        }
        16 => {
            let i16b = (i_val.clamp(i16::MIN as i32, i16::MAX as i32) as i16).to_le_bytes();
            let q16b = (q_val.clamp(i16::MIN as i32, i16::MAX as i32) as i16).to_le_bytes();
            dst[0] = i16b[0];
            dst[1] = i16b[1];
            dst[2] = q16b[0];
            dst[3] = q16b[1];
        }
        _ => {}
    }
}

/// Pack `C16` samples into 4-bit (I low nibble, Q high nibble), 8-bit, or 16-bit LE
/// interleaved I/Q bytes with rounding right-shift and saturation.
pub fn pack_iq_samples(
    samples: &[C16],
    bits: u8,
    shift: u8,
    out: &mut [u8],
) -> Result<usize, SdrError> {
    let bpe = bytes_per_packed_sample(bits).ok_or(SdrError::InvalidArg)?;
    let needed = samples.len().checked_mul(bpe).ok_or(SdrError::InvalidArg)?;
    if out.len() < needed {
        return Err(SdrError::InvalidArg);
    }
    for (idx, &s) in samples.iter().enumerate() {
        let off = idx * bpe;
        pack_one_sample(s, bits, shift, &mut out[off..off + bpe]);
    }
    Ok(needed)
}

// ---------------------------------------------------------------------------
// Standard IEEE / zlib CRC32 (pure core, reflected polynomial 0xEDB8_8320)
// ---------------------------------------------------------------------------

const CRC32_TABLE: [u32; 256] = {
    let mut table = [0u32; 256];
    let mut i = 0usize;
    while i < 256 {
        let mut c = i as u32;
        let mut j = 0;
        while j < 8 {
            if (c & 1) != 0 {
                c = 0xedb8_8320 ^ (c >> 1);
            } else {
                c >>= 1;
            }
            j += 1;
        }
        table[i] = c;
        i += 1;
    }
    table
};

/// Incrementally update a running IEEE/zlib CRC32 value (seed `0` for a new stream).
/// Satisfies `crc32_update(crc32_update(0, a), b) == crc32_ieee([a, b].concat())`.
pub const fn crc32_update(seed_crc: u32, data: &[u8]) -> u32 {
    let mut crc = !seed_crc;
    let mut i = 0usize;
    while i < data.len() {
        let idx = ((crc ^ (data[i] as u32)) & 0xff) as usize;
        crc = CRC32_TABLE[idx] ^ (crc >> 8);
        i += 1;
    }
    !crc
}

/// Compute the IEEE 802.3 / zlib CRC32 checksum of `data`.
/// Known vector: `crc32_ieee(b"123456789") == 0xCBF4_3926`.
#[inline]
pub const fn crc32_ieee(data: &[u8]) -> u32 {
    crc32_update(0, data)
}
