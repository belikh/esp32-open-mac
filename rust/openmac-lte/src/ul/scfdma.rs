//! LTE uplink SC-FDMA primitives (3GPP TS 36.211 §5.3.3, §5.5.1, §5.5.2.1, and §5.6).
//!
//! Includes:
//! - `7.5 kHz` half-subcarrier shift (forward and inverse).
//! - Non-recursive mixed-radix (`2, 3, 5`) DFT/IDFT supporting every requested
//!   `M_sc = 12 * N_RB` (`N_RB` in `{1, 2, 3, 4, 5, 6, 12, 15, 25, 50}`) as well as
//!   `128`/`256`/`512`/`1024`/`1536`-point transforms.
//! - Normal and extended cyclic prefix insertion/removal and SC-FDMA slot demod/mod.
//! - UL DM-RS base sequences (TS 36.211 §5.5.1.2 tables for `N_RB = 1, 2` and Zadoff-Chu
//!   extension for `N_RB >= 3`), cyclic shift `n_DMRS_1/2`, and group/sequence hopping.

use crate::phy::crs::GoldSeq;
use crate::phy::fft::{fft_inplace, CyclicPrefix, N_SC_RB};
#[cfg(any(test, feature = "tx-lab"))]
use crate::phy::fft::ifft_inplace;
use crate::phy::math::{sin_cos_f32, sqrt_f32, Complex32, PI, TAU};
#[cfg(any(test, feature = "tx-lab"))]
use crate::ul::TxPermitToken;
use crate::{Iq16, LteError, LteResult};

/// Supported uplink allocation sizes in PRBs for DFT-precoded SC-FDMA.
pub const SUPPORTED_UL_N_RB: [usize; 10] = [1, 2, 3, 4, 5, 6, 12, 15, 25, 50];

/// TS 36.211 Table 5.5.2.1.1-2 mapping of 3-bit `n_DMRS^(1)` to cyclic shift offset.
const N_DMRS_1_MAP: [u8; 8] = [0, 2, 3, 4, 6, 8, 9, 10];

/// TS 36.211 Table 5.5.2.1.1-1 mapping of 3-bit DCI `n_DMRS^(2)` field to cyclic shift offset.
pub const N_DMRS_2_MAP: [u8; 8] = [0, 6, 3, 4, 2, 8, 10, 9];

/// Maps a 3-bit DCI `n_DMRS^(2)` field (`0..=7`) to its cyclic shift offset per
/// 3GPP TS 36.211 Table 5.5.2.1.1-1.
#[inline]
pub const fn map_n_dmrs_2(dci_field: u8) -> u8 {
    N_DMRS_2_MAP[(dci_field & 7) as usize]
}

/// Maximum factor count for mixed-radix decomposition (`2^16 = 65_536`).
const MAX_RADIX_FACTORS: usize = 16;

/// TS 36.211 Table 5.5.1.2-1 phase indices `phi(n)` for `M_sc^RS = 12` (`N_RB = 1`), `u = 0..30`.
const PHI_12: [[i8; 12]; 30] = [
    [-1, 1, 3, -3, 3, 3, 1, 1, 3, 1, -3, 3],
    [1, 1, 3, 3, 3, -1, 1, -3, -3, 1, -3, 3],
    [1, 1, -3, -3, -3, -1, -3, -3, 1, -3, 1, -1],
    [-1, 1, 1, 1, 1, -1, -3, -3, 1, -3, 3, -1],
    [-1, 3, 1, -1, 1, -1, -3, -1, 1, -1, 1, 3],
    [1, -3, 3, -1, -1, 1, 1, -1, -1, 3, -3, 1],
    [-1, 3, -3, -3, -3, 3, 1, -1, 3, 3, -3, 1],
    [-3, -1, -1, -1, 1, -3, 3, -1, 1, -3, 3, 1],
    [1, -3, 3, 1, -1, -1, -1, 1, 1, 3, -1, 1],
    [1, -3, -1, 3, 3, -1, -3, 1, 1, 1, 1, 1],
    [-1, 3, -1, 1, 1, -3, -3, -1, -3, -3, 3, -1],
    [3, 1, -1, -1, 3, 3, -3, 1, 3, 1, 3, 3],
    [1, -3, 1, 1, -3, 1, 1, 1, -3, -3, -3, 1],
    [3, 3, -3, 3, -3, 1, 1, 3, -1, -3, 3, 3],
    [-3, 1, -1, -3, -1, 3, 1, 3, 3, 3, -1, 1],
    [3, -1, 1, -3, -1, -1, 1, 1, 3, 1, -1, -3],
    [1, 3, 1, -1, 1, 3, 3, 3, -1, -1, 3, -1],
    [-3, 1, 1, 3, -3, 3, -3, -3, 3, 1, 3, -1],
    [-3, 3, 1, 1, -3, 1, -3, -3, -1, -1, 1, -3],
    [-1, 3, 1, 3, 1, -1, -1, 3, -3, -1, -3, -1],
    [-1, -3, 1, 1, 1, 1, 3, 1, -1, 1, -3, -1],
    [-1, 3, -1, 1, -3, -3, -3, -3, -3, 1, -1, -3],
    [1, 1, -3, -3, -3, -3, -1, 3, -3, 1, -3, 3],
    [1, 1, -1, -3, -1, -3, 1, -1, 1, 3, -1, 1],
    [1, 1, 3, 1, 3, 3, -1, 1, -1, -3, -3, 1],
    [1, -3, 3, 3, 1, 3, 3, 1, -3, -1, -1, 3],
    [1, 3, -3, -3, 3, -3, 1, -1, -1, 3, -1, -3],
    [-3, -1, -3, -1, -3, 3, 1, -1, 1, 3, -3, -3],
    [-1, 3, -3, 3, -1, 3, 3, -3, 3, 3, -1, -1],
    [3, -3, -3, -1, -1, -3, -1, 3, -3, 3, 1, -1],
];

/// TS 36.211 Table 5.5.1.2-2 phase indices `phi(n)` for `M_sc^RS = 24` (`N_RB = 2`), `u = 0..30`.
///
/// Verified row-for-row against ETSI TS 136 211 V8.9.0 Table 5.5.1.2-2 (all 30 groups).
const PHI_24: [[i8; 24]; 30] = [
    [-1, 3, 1, -3, 3, -1, 1, 3, -3, 3, 1, 3, -3, 3, 1, 1, -1, 1, 3, -3, 3, -3, -1, -3],
    [-3, 3, -3, -3, -3, 1, -3, -3, 3, -1, 1, 1, 1, 3, 1, -1, 3, -3, -3, 1, 3, 1, 1, -3],
    [3, -1, 3, 3, 1, 1, -3, 3, 3, 3, 3, 1, -1, 3, -1, 1, 1, -1, -3, -1, -1, 1, 3, 3],
    [-1, -3, 1, 1, 3, -3, 1, 1, -3, -1, -1, 1, 3, 1, 3, 1, -1, 3, 1, 1, -3, -1, -3, -1],
    [-1, -1, -1, -3, -3, -1, 1, 1, 3, 3, -1, 3, -1, 1, -1, -3, 1, -1, -3, -3, 1, -3, -1, -1],
    [-3, 1, 1, 3, -1, 1, 3, 1, -3, 1, -3, 1, 1, -1, -1, 3, -1, -3, 3, -3, -3, -3, 1, 1],
    [1, 1, -1, -1, 3, -3, -3, 3, -3, 1, -1, -1, 1, -1, 1, 1, -1, -3, -1, 1, -1, 3, -1, -3],
    [-3, 3, 3, -1, -1, -3, -1, 3, 1, 3, 1, 3, 1, 1, -1, 3, 1, -1, 1, 3, -3, -1, -1, 1],
    [-3, 1, 3, -3, 1, -1, -3, 3, -3, 3, -1, -1, -1, -1, 1, -3, -3, -3, 1, -3, -3, -3, 1, -3],
    [1, 1, -3, 3, 3, -1, -3, -1, 3, -3, 3, 3, 3, -1, 1, 1, -3, 1, -1, 1, 1, -3, 1, 1],
    [-1, 1, -3, -3, 3, -1, 3, -1, -1, -3, -3, -3, -1, -3, -3, 1, -1, 1, 3, 3, -1, 1, -1, 3],
    [1, 3, 3, -3, -3, 1, 3, 1, -1, -3, -3, -3, 3, 3, -3, 3, 3, -1, -3, 3, -1, 1, -3, 1],
    [1, 3, 3, 1, 1, 1, -1, -1, 1, -3, 3, -1, 1, 1, -3, 3, 3, -1, -3, 3, -3, -1, -3, -1],
    [3, -1, -1, -1, -1, -3, -1, 3, 3, 1, -1, 1, 3, 3, 3, -1, 1, 1, -3, 1, 3, -1, -3, 3],
    [-3, -3, 3, 1, 3, 1, -3, 3, 1, 3, 1, 1, 3, 3, -1, -1, -3, 1, -3, -1, 3, 1, 1, 3],
    [-1, -1, 1, -3, 1, 3, -3, 1, -1, -3, -1, 3, 1, 3, 1, -1, -3, -3, -1, -1, -3, -3, -3, -1],
    [-1, -3, 3, -1, -1, -1, -1, 1, 1, -3, 3, 1, 3, 3, 1, -1, 1, -3, 1, -3, 1, 1, -3, -1],
    [1, 3, -1, 3, 3, -1, -3, 1, -1, -3, 3, 3, 3, -1, 1, 1, 3, -1, -3, -1, 3, -1, -1, -1],
    [1, 1, 1, 1, 1, -1, 3, -1, -3, 1, 1, 3, -3, 1, -3, -1, 1, 1, -3, -3, 3, 1, 1, -3],
    [1, 3, 3, 1, -1, -3, 3, -1, 3, 3, 3, -3, 1, -1, 1, -1, -3, -1, 1, 3, -1, 3, -3, -3],
    [-1, -3, 3, -3, -3, -3, -1, -1, -3, -1, -3, 3, 1, 3, -3, -1, 3, -1, 1, -1, 3, -3, 1, -1],
    [-3, -3, 1, 1, -1, 1, -1, 1, -1, 3, 1, -3, -1, 1, -1, 1, -1, -1, 3, 3, -3, -1, 1, -3],
    [-3, -1, -3, 3, 1, -1, -3, -1, -3, -3, 3, -3, 3, -3, -1, 1, 3, 1, -3, 1, 3, 3, -1, -3],
    [-1, -1, -1, -1, 3, 3, 3, 1, 3, 3, -3, 1, 3, -1, 3, -1, 3, 3, -3, 3, 1, -1, 3, 3],
    [1, -1, 3, 3, -1, -3, 3, -3, -1, -1, 3, -1, 3, -1, -1, 1, 1, 1, 1, -1, -1, -3, -1, 3],
    [1, -1, 1, -1, 3, -1, 3, 1, 1, -1, -1, -3, 1, 1, -3, 1, 3, -3, 1, 1, -3, -3, -1, -1],
    [-3, -1, 1, 3, 1, 1, -3, -1, -1, -3, 3, -3, 3, 1, -3, 3, -3, 1, -1, 1, -3, 1, 1, 1],
    [-1, -3, 3, 3, 1, 1, 3, -1, -3, -1, -1, -1, 3, 1, -3, -3, -1, 3, -3, -1, -3, -1, -3, -1],
    [-1, -3, -1, -1, 1, -3, -1, -1, 1, -1, -3, 1, 1, -3, 1, -3, -3, 3, 1, 1, -1, 3, -1, -1],
    [1, 1, -1, -1, -3, -1, 3, -1, 3, -1, 1, 3, 1, -1, 3, 1, 3, -3, -3, 1, -1, -1, 1, 3],
];

/// Returns `true` when `n_rb` is in the supported SC-FDMA allocation set.
#[inline]
pub const fn is_supported_ul_n_rb(n_rb: usize) -> bool {
    let mut i = 0usize;
    while i < SUPPORTED_UL_N_RB.len() {
        if SUPPORTED_UL_N_RB[i] == n_rb {
            return true;
        }
        i += 1;
    }
    false
}

/// Maps uplink active subcarrier index `k` (`0..n_rb_ul * 12`) to FFT bin `0..n_fft`.
///
/// Unlike downlink OFDM (which skips DC bin `0`), LTE uplink applies a `+7.5 kHz` half-subcarrier
/// shift so DC sits between subcarriers `-1` and `0`; bin `0` carries `k = half_sc`.
#[inline]
pub const fn ul_sc_to_fft_bin(k: usize, n_rb_ul: usize, n_fft: usize) -> usize {
    let half_sc = (n_rb_ul * N_SC_RB) / 2;
    if k < half_sc {
        n_fft - half_sc + k
    } else {
        k - half_sc
    }
}

/// Applies the 3GPP TS 36.211 §5.6 `7.5 kHz` half-subcarrier frequency shift to `samples`.
///
/// For sample index `n`, multiplies by `exp(sign * j * pi * (n - cp_len) / n_fft)` where
/// `sign = +1` for forward shift (`inverse = false`, TX) and `-1` for inverse (`inverse = true`, RX).
pub fn apply_half_sc_shift(
    samples: &mut [Complex32],
    n_fft: usize,
    cp_len: usize,
    inverse: bool,
) -> LteResult<()> {
    if n_fft == 0 {
        return Err(LteError::InvalidArg);
    }
    let sign = if inverse { -1.0f32 } else { 1.0f32 };
    let step = sign * PI / (n_fft as f32);
    let cp_i = cp_len as isize;
    for (n, s) in samples.iter_mut().enumerate() {
        let ph = step * ((n as isize - cp_i) as f32);
        let (sn, cs) = sin_cos_f32(ph);
        *s = *s * Complex32::new(cs, sn);
    }
    Ok(())
}

/// Removes the `+7.5 kHz` half-subcarrier shift from a CP-included symbol.
#[inline]
pub fn remove_half_sc_shift(
    samples: &mut [Complex32],
    n_fft: usize,
    cp_len: usize,
) -> LteResult<()> {
    apply_half_sc_shift(samples, n_fft, cp_len, true)
}

/// Applies (`inverse = false`) or removes (`inverse = true`) the `7.5 kHz` shift on an FFT window
/// starting directly at sample `0` (CP already removed).
#[inline]
pub fn apply_half_sc_shift_window(fft_buf: &mut [Complex32], inverse: bool) -> LteResult<()> {
    let n_fft = fft_buf.len();
    apply_half_sc_shift(fft_buf, n_fft, 0, inverse)
}

/// Factors `n` into radices `{2, 3, 5}`, returning the number of factors written into `factors`.
fn factor_235(mut n: usize, factors: &mut [u8; MAX_RADIX_FACTORS]) -> LteResult<usize> {
    if n == 0 {
        return Err(LteError::InvalidArg);
    }
    let mut count = 0usize;
    for &r in &[2usize, 3, 5] {
        while n % r == 0 {
            if count >= MAX_RADIX_FACTORS {
                return Err(LteError::Unsupported);
            }
            factors[count] = r as u8;
            count += 1;
            n /= r;
        }
    }
    if n != 1 {
        return Err(LteError::Unsupported);
    }
    Ok(count)
}

/// Non-recursive Stockham mixed-radix (`2, 3, 5`) DFT (`inverse = false`) or IDFT (`inverse = true`).
///
/// Inverse transform scales output by `1 / N`, matching `crate::phy::fft::fft_radix2_inplace`.
/// Caller supplies `work` of length `>= input.len()` so heap allocation is never required.
pub fn mixed_radix_dft(
    input: &[Complex32],
    output: &mut [Complex32],
    work: &mut [Complex32],
    inverse: bool,
) -> LteResult<()> {
    let n = input.len();
    if output.len() < n || work.len() < n {
        return Err(LteError::BufferTooSmall);
    }
    if n == 0 {
        return Err(LteError::InvalidArg);
    }
    if n == 1 {
        output[0] = input[0];
        return Ok(());
    }

    let mut factors = [0u8; MAX_RADIX_FACTORS];
    let n_factors = factor_235(n, &mut factors)?;

    // Place input so the final ping-pong stage lands directly in `output[..n]`.
    let mut write_to_out = n_factors % 2 == 1;
    if write_to_out {
        work[..n].copy_from_slice(input);
    } else {
        output[..n].copy_from_slice(input);
    }

    let sign = if inverse { 1.0f32 } else { -1.0f32 };
    let sin_60 = 0.866_025_4f32 * sign;
    let w5_1 = Complex32::from_polar(1.0, sign * TAU / 5.0);
    let w5_2 = w5_1 * w5_1;
    let w5_3 = w5_2 * w5_1;
    let w5_4 = w5_3 * w5_1;
    let w5_pow = [
        [Complex32::ONE, Complex32::ONE, Complex32::ONE, Complex32::ONE, Complex32::ONE],
        [Complex32::ONE, w5_1, w5_2, w5_3, w5_4],
        [Complex32::ONE, w5_2, w5_4, w5_1, w5_3],
        [Complex32::ONE, w5_3, w5_1, w5_4, w5_2],
        [Complex32::ONE, w5_4, w5_3, w5_2, w5_1],
    ];

    let mut s = 1usize;
    let mut m_rem = n;
    for &r_u8 in &factors[..n_factors] {
        let r = r_u8 as usize;
        let m_next = m_rem / r;
        let rs = r * s;
        let step_rad = sign * TAU / (rs as f32);

        let (src, dst): (&[Complex32], &mut [Complex32]) = if write_to_out {
            (&work[..n], &mut output[..n])
        } else {
            (&output[..n], &mut work[..n])
        };

        for k in 0..s {
            // Twiddle W_{rs}^{k * p} for p = 1..r.
            let mut tw = [Complex32::ONE; 5];
            if k != 0 {
                let w1 = Complex32::from_polar(1.0, step_rad * (k as f32));
                tw[1] = w1;
                for p in 2..r {
                    tw[p] = tw[p - 1] * w1;
                }
            }

            for q in 0..m_next {
                let dst_base = q * rs + k;
                match r {
                    2 => {
                        let v0 = src[q * s + k];
                        let v1 = src[(m_next + q) * s + k] * tw[1];
                        dst[dst_base] = v0 + v1;
                        dst[dst_base + s] = v0 - v1;
                    }
                    3 => {
                        let v0 = src[q * s + k];
                        let v1 = src[(m_next + q) * s + k] * tw[1];
                        let v2 = src[(2 * m_next + q) * s + k] * tw[2];
                        let t1 = v1 + v2;
                        let diff = v1 - v2;
                        let t2 = Complex32::new(-diff.im * sin_60, diff.re * sin_60);
                        let half_t1 = t1.scale(0.5);
                        dst[dst_base] = v0 + t1;
                        dst[dst_base + s] = v0 - half_t1 + t2;
                        dst[dst_base + 2 * s] = v0 - half_t1 - t2;
                    }
                    5 => {
                        let v = [
                            src[q * s + k],
                            src[(m_next + q) * s + k] * tw[1],
                            src[(2 * m_next + q) * s + k] * tw[2],
                            src[(3 * m_next + q) * s + k] * tw[3],
                            src[(4 * m_next + q) * s + k] * tw[4],
                        ];
                        for (f, w_row) in w5_pow.iter().enumerate() {
                            let acc = v[0]
                                + v[1] * w_row[1]
                                + v[2] * w_row[2]
                                + v[3] * w_row[3]
                                + v[4] * w_row[4];
                            dst[dst_base + f * s] = acc;
                        }
                    }
                    _ => return Err(LteError::Unsupported),
                }
            }
        }

        s = rs;
        m_rem = m_next;
        write_to_out = !write_to_out;
    }

    if inverse {
        let inv_n = 1.0 / (n as f32);
        for x in output[..n].iter_mut() {
            *x = x.scale(inv_n);
        }
    }
    Ok(())
}

/// Unitary SC-FDMA transform precoding (`1 / sqrt(M_sc)` DFT, TS 36.211 §5.3.3).
///
/// Strictly gated behind `tx-lab` / `cfg(test)` and requires [`TxPermitToken`].
#[cfg(any(test, feature = "tx-lab"))]
pub fn transform_precode(
    in_sym: &[Complex32],
    out_sc: &mut [Complex32],
    work: &mut [Complex32],
    _permit: &TxPermitToken,
) -> LteResult<()> {
    let m = in_sym.len();
    if m % N_SC_RB != 0 || !is_supported_ul_n_rb(m / N_SC_RB) {
        return Err(LteError::Unsupported);
    }
    mixed_radix_dft(in_sym, out_sc, work, false)?;
    let scale = 1.0 / sqrt_f32(m as f32);
    for x in out_sc[..m].iter_mut() {
        *x = x.scale(scale);
    }
    Ok(())
}

/// Unitary SC-FDMA transform deprecoding (`sqrt(M_sc)` * IDFT = `1 / sqrt(M_sc)` sum).
pub fn transform_deprecode(
    in_sc: &[Complex32],
    out_sym: &mut [Complex32],
    work: &mut [Complex32],
) -> LteResult<()> {
    let m = in_sc.len();
    if m % N_SC_RB != 0 || !is_supported_ul_n_rb(m / N_SC_RB) {
        return Err(LteError::Unsupported);
    }
    mixed_radix_dft(in_sc, out_sym, work, true)?;
    let scale = sqrt_f32(m as f32);
    for x in out_sym[..m].iter_mut() {
        *x = x.scale(scale);
    }
    Ok(())
}

/// Prepends a cyclic prefix of length `cp_len` to `time_sym`, writing `cp_len + n_fft` samples.
///
/// Strictly gated behind `tx-lab` / `cfg(test)` and requires [`TxPermitToken`].
#[cfg(any(test, feature = "tx-lab"))]
pub fn insert_cp(
    time_sym: &[Complex32],
    cp_len: usize,
    out: &mut [Complex32],
    _permit: &TxPermitToken,
) -> LteResult<usize> {
    let n_fft = time_sym.len();
    if cp_len > n_fft {
        return Err(LteError::InvalidArg);
    }
    let total = cp_len + n_fft;
    if out.len() < total {
        return Err(LteError::BufferTooSmall);
    }
    out[..cp_len].copy_from_slice(&time_sym[n_fft - cp_len..n_fft]);
    out[cp_len..total].copy_from_slice(time_sym);
    Ok(total)
}

/// Strips a cyclic prefix of length `cp_len` and copies `n_fft` useful samples into `out`.
pub fn remove_cp(
    sym_with_cp: &[Complex32],
    cp_len: usize,
    n_fft: usize,
    out: &mut [Complex32],
) -> LteResult<usize> {
    if sym_with_cp.len() < cp_len + n_fft {
        return Err(LteError::BufferTooShort);
    }
    if out.len() < n_fft {
        return Err(LteError::BufferTooSmall);
    }
    out[..n_fft].copy_from_slice(&sym_with_cp[cp_len..cp_len + n_fft]);
    Ok(n_fft)
}

/// Modulates active uplink subcarriers `in_sc[0..n_rb_ul * 12]` into one CP-prepended SC-FDMA
/// symbol including the TS 36.211 §5.6 `+7.5 kHz` half-subcarrier shift.
///
/// Strictly gated behind `tx-lab` / `cfg(test)` and requires [`TxPermitToken`].
#[cfg(any(test, feature = "tx-lab"))]
pub fn scfdma_mod_symbol(
    in_sc: &[Complex32],
    cp_len: usize,
    n_rb_ul: usize,
    fft_work: &mut [Complex32],
    out_samples: &mut [Complex32],
    permit: &TxPermitToken,
) -> LteResult<()> {
    let n_fft = fft_work.len();
    let n_sc = n_rb_ul * N_SC_RB;
    if n_fft < 2 || (n_fft & (n_fft - 1)) != 0 || n_sc > n_fft {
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
        fft_work[ul_sc_to_fft_bin(k, n_rb_ul, n_fft)] = val;
    }
    ifft_inplace(fft_work)?;

    let scale = sqrt_f32(n_fft as f32);
    for x in fft_work.iter_mut() {
        *x = x.scale(scale);
    }
    insert_cp(fft_work, cp_len, out_samples, permit)?;
    apply_half_sc_shift(&mut out_samples[..cp_len + n_fft], n_fft, cp_len, false)?;
    Ok(())
}

/// Demodulates one CP-prepended SC-FDMA symbol (removing CP and `+7.5 kHz` shift) into active
/// uplink subcarriers `out_sc[0..n_rb_ul * 12]`.
pub fn scfdma_demod_symbol(
    sym_samples: &[Complex32],
    cp_len: usize,
    n_rb_ul: usize,
    fft_work: &mut [Complex32],
    out_sc: &mut [Complex32],
) -> LteResult<()> {
    let n_fft = fft_work.len();
    let n_sc = n_rb_ul * N_SC_RB;
    if n_fft < 2 || (n_fft & (n_fft - 1)) != 0 || n_sc > n_fft {
        return Err(LteError::InvalidArg);
    }
    if out_sc.len() < n_sc {
        return Err(LteError::BufferTooSmall);
    }
    remove_cp(sym_samples, cp_len, n_fft, fft_work)?;
    apply_half_sc_shift_window(fft_work, true)?;
    fft_inplace(fft_work)?;

    let scale = 1.0 / sqrt_f32(n_fft as f32);
    for (k, dst) in out_sc[..n_sc].iter_mut().enumerate() {
        *dst = fft_work[ul_sc_to_fft_bin(k, n_rb_ul, n_fft)].scale(scale);
    }
    Ok(())
}

/// Demodulates one SC-FDMA symbol directly from `Iq16` samples with optional CFO derotation.
#[allow(clippy::too_many_arguments)]
pub fn scfdma_demod_symbol_iq16(
    samples: &[Iq16],
    sym_start: usize,
    cp_len: usize,
    n_rb_ul: usize,
    cfo_hz: f32,
    sample_rate_hz: f32,
    fft_work: &mut [Complex32],
    out_sc: &mut [Complex32],
) -> LteResult<()> {
    let n_fft = fft_work.len();
    let n_sc = n_rb_ul * N_SC_RB;
    if n_fft < 2 || (n_fft & (n_fft - 1)) != 0 || n_sc > n_fft {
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
    apply_half_sc_shift_window(fft_work, true)?;
    fft_inplace(fft_work)?;

    let scale = 1.0 / sqrt_f32(n_fft as f32);
    for (k, dst) in out_sc[..n_sc].iter_mut().enumerate() {
        *dst = fft_work[ul_sc_to_fft_bin(k, n_rb_ul, n_fft)].scale(scale);
    }
    Ok(())
}

/// Modulates an entire slot (`7` normal / `6` extended symbols) into CP-prepended SC-FDMA samples.
#[cfg(any(test, feature = "tx-lab"))]
pub fn scfdma_mod_slot(
    in_grid: &[Complex32],
    cp: CyclicPrefix,
    n_rb_ul: usize,
    fft_work: &mut [Complex32],
    out_samples: &mut [Complex32],
    permit: &TxPermitToken,
) -> LteResult<()> {
    let n_fft = fft_work.len();
    let n_sc = n_rb_ul * N_SC_RB;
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
        scfdma_mod_symbol(
            &in_grid[sym * n_sc..(sym + 1) * n_sc],
            cp_len,
            n_rb_ul,
            fft_work,
            &mut out_samples[off..],
            permit,
        )?;
        off += cp_len + n_fft;
    }
    Ok(())
}

/// Demodulates an entire slot (`7` normal / `6` extended symbols) into row-major `out_grid`.
pub fn scfdma_demod_slot(
    slot_samples: &[Complex32],
    cp: CyclicPrefix,
    n_rb_ul: usize,
    fft_work: &mut [Complex32],
    out_grid: &mut [Complex32],
) -> LteResult<()> {
    let n_fft = fft_work.len();
    let n_sc = n_rb_ul * N_SC_RB;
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
        scfdma_demod_symbol(
            &slot_samples[off..],
            cp_len,
            n_rb_ul,
            fft_work,
            &mut out_grid[sym * n_sc..(sym + 1) * n_sc],
        )?;
        off += cp_len + n_fft;
    }
    Ok(())
}

/// Returns the largest prime strictly less than `limit` (`limit >= 3`).
const fn largest_prime_below(limit: usize) -> usize {
    let mut cand = if limit % 2 == 0 { limit - 1 } else { limit - 2 };
    while cand >= 3 {
        let mut is_prime = true;
        let mut d = 3usize;
        while d * d <= cand {
            if cand % d == 0 {
                is_prime = false;
                break;
            }
            d += 2;
        }
        if is_prime {
            return cand;
        }
        cand -= 2;
    }
    2
}

/// Computes UL DM-RS sequence group `u` (`0..30`) and base sequence index `v` (`0..=1`)
/// per 3GPP TS 36.211 §5.5.1.3 and §5.5.1.4.
pub fn ul_dmrs_group_u_v(
    n_id_cell: u16,
    slot_idx: u8,
    delta_ss: u8,
    group_hopping: bool,
    seq_hopping: bool,
    n_rb: usize,
) -> (u8, u8) {
    let nid = n_id_cell as u32;
    let f_ss = (nid % 30 + (delta_ss as u32 % 30)) % 30;
    let f_gh = if group_hopping {
        let mut gold = GoldSeq::new(nid / 30);
        gold.skip(8 * (slot_idx as usize));
        let mut acc = 0u32;
        for i in 0..8 {
            acc |= (gold.next_bit() as u32) << i;
        }
        acc % 30
    } else {
        0
    };
    let u = ((f_gh + f_ss) % 30) as u8;
    let v = if seq_hopping && !group_hopping && n_rb >= 6 {
        let mut gold = GoldSeq::new((nid / 30) * 32 + f_ss);
        gold.skip(slot_idx as usize);
        gold.next_bit()
    } else {
        0
    };
    (u, v)
}

/// Computes cyclic shift angle `alpha` (radians) for UL DM-RS (TS 36.211 §5.5.2.1.1)
/// with explicit cyclic prefix length (`7` symbols/slot normal, `6` extended).
pub fn ul_dmrs_cyclic_shift_alpha_with_cp(
    n_dmrs_1: u8,
    n_dmrs_2: u8,
    n_id_cell: u16,
    slot_idx: u8,
    delta_ss: u8,
    cp: CyclicPrefix,
) -> f32 {
    let nid = n_id_cell as u32;
    let f_ss = (nid % 30 + (delta_ss as u32 % 30)) % 30;
    let mut gold = GoldSeq::new((nid / 30) * 32 + f_ss);
    gold.skip(8 * cp.symbols_per_slot() * (slot_idx as usize));
    let mut n_prs = 0u32;
    for i in 0..8 {
        n_prs |= (gold.next_bit() as u32) << i;
    }
    let cs1 = N_DMRS_1_MAP[(n_dmrs_1 & 7) as usize] as u32;
    let cs2 = map_n_dmrs_2(n_dmrs_2) as u32;
    let n_cs = (cs1 + cs2 + n_prs) % 12;
    TAU * (n_cs as f32) / 12.0
}

/// Computes cyclic shift angle `alpha` (radians) for UL DM-RS (TS 36.211 §5.5.2.1.1, normal CP).
pub fn ul_dmrs_cyclic_shift_alpha(
    n_dmrs_1: u8,
    n_dmrs_2: u8,
    n_id_cell: u16,
    slot_idx: u8,
    delta_ss: u8,
) -> f32 {
    ul_dmrs_cyclic_shift_alpha_with_cp(
        n_dmrs_1,
        n_dmrs_2,
        n_id_cell,
        slot_idx,
        delta_ss,
        CyclicPrefix::Normal,
    )
}

/// Generates the unshifted UL DM-RS base sequence `r_bar_{u,v}[0..n_rb * 12]`
/// (TS 36.211 §5.5.1.1 / §5.5.1.2).
pub fn ul_dmrs_base_seq(n_rb: usize, u: u8, v: u8, out: &mut [Complex32]) -> LteResult<()> {
    if n_rb == 0 || n_rb > 50 {
        return Err(LteError::InvalidArg);
    }
    let m_sc = n_rb * N_SC_RB;
    if out.len() < m_sc {
        return Err(LteError::BufferTooSmall);
    }
    let u_idx = (u % 30) as usize;
    match n_rb {
        1 => {
            for (n, dst) in out[..12].iter_mut().enumerate() {
                let ph = (PHI_12[u_idx][n] as f32) * (PI * 0.25);
                *dst = Complex32::from_polar(1.0, ph);
            }
        }
        2 => {
            for (n, dst) in out[..24].iter_mut().enumerate() {
                let ph = (PHI_24[u_idx][n] as f32) * (PI * 0.25);
                *dst = Complex32::from_polar(1.0, ph);
            }
        }
        _ => {
            let n_zc = largest_prime_below(m_sc);
            let q_bar = (n_zc as f32) * ((u_idx + 1) as f32) / 31.0;
            let q_round = (q_bar + 0.5) as i32;
            let parity = ((2.0 * q_bar) as i32) & 1;
            let v_term = (v & 1) as i32 * if parity == 0 { 1 } else { -1 };
            let q = q_round + v_term;
            let inv_nzc = -PI / (n_zc as f32);
            for (n, dst) in out[..m_sc].iter_mut().enumerate() {
                let m = n % n_zc;
                let prod = ((q as i64) * ((m * (m + 1)) as i64)) % (2 * n_zc as i64);
                let ph = inv_nzc * (prod as f32);
                *dst = Complex32::from_polar(1.0, ph);
            }
        }
    }
    Ok(())
}

/// Generates a cyclic-shifted UL DM-RS sequence `r(n) = exp(j * alpha * n) * r_bar_{u,v}(n)`
/// with explicit cyclic prefix length (`Normal` or `Extended`).
#[allow(clippy::too_many_arguments)]
pub fn ul_dmrs_sequence_with_cp(
    n_rb: usize,
    n_id_cell: u16,
    slot_idx: u8,
    n_dmrs_1: u8,
    n_dmrs_2: u8,
    delta_ss: u8,
    group_hopping: bool,
    seq_hopping: bool,
    cp: CyclicPrefix,
    out: &mut [Complex32],
) -> LteResult<()> {
    let m_sc = n_rb * N_SC_RB;
    let (u, v) = ul_dmrs_group_u_v(n_id_cell, slot_idx, delta_ss, group_hopping, seq_hopping, n_rb);
    ul_dmrs_base_seq(n_rb, u, v, out)?;
    let alpha =
        ul_dmrs_cyclic_shift_alpha_with_cp(n_dmrs_1, n_dmrs_2, n_id_cell, slot_idx, delta_ss, cp);
    for (n, dst) in out[..m_sc].iter_mut().enumerate() {
        let rot = Complex32::from_polar(1.0, alpha * (n as f32));
        *dst = *dst * rot;
    }
    Ok(())
}

/// Generates a cyclic-shifted UL DM-RS sequence `r(n) = exp(j * alpha * n) * r_bar_{u,v}(n)`
/// (normal CP).
#[allow(clippy::too_many_arguments)]
pub fn ul_dmrs_sequence(
    n_rb: usize,
    n_id_cell: u16,
    slot_idx: u8,
    n_dmrs_1: u8,
    n_dmrs_2: u8,
    delta_ss: u8,
    group_hopping: bool,
    seq_hopping: bool,
    out: &mut [Complex32],
) -> LteResult<()> {
    ul_dmrs_sequence_with_cp(
        n_rb,
        n_id_cell,
        slot_idx,
        n_dmrs_1,
        n_dmrs_2,
        delta_ss,
        group_hopping,
        seq_hopping,
        CyclicPrefix::Normal,
        out,
    )
}
