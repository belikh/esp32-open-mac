//! 3GPP TS 36.212 CRC-24A/B, QPP interleaver, rate-1/3 Turbo encoder,
//! circular-buffer rate matcher/de-matcher, and exact sliding-window Max-Log-MAP decoder.
//!
//! Soft-bit convention throughout `openmac-lte::phy`: positive LLR favours bit `0`,
//! negative LLR favours bit `1`.
//!
//! All large working arrays are passed via [`TurboScratch`] slices so the core decoder
//! stays `no_std`, heap-free, and within ESP32-S3's `< 3 KiB` per-function stack budget.

use crate::phy::math::{clamp_f32, max_f32};
use crate::{LteError, LteResult};

/// CRC-24A generator polynomial (`0x1864CFB`, TS 36.212 §5.1.1 — transport block CRC).
pub const CRC24A_POLY: u32 = 0x186_4cfb;

/// CRC-24B generator polynomial (`0x1800063`, TS 36.212 §5.1.1 — code block CRC).
pub const CRC24B_POLY: u32 = 0x180_0063;

/// Maximum LTE Turbo code block size (bits).
pub const TURBO_MAX_K: usize = 6144;

/// Number of columns in the Turbo sub-block interleaver matrix (TS 36.212 §5.1.4.1.1).
pub const TC_SUBBLOCK_COLS: usize = 32;

/// Checkpoint spacing for exact windowed Max-Log-MAP BCJR (keeps stack `< 1.2 KiB`).
pub const TURBO_WIN: usize = 32;

/// TS 36.212 Table 5.1.4-1 inter-column permutation pattern for Turbo codes.
pub const TC_INTERCOL_PERM: [u8; 32] = [
    0, 16, 8, 24, 4, 20, 12, 28, 2, 18, 10, 26, 6, 22, 14, 30, 1, 17, 9, 25, 5, 21, 13, 29, 3, 19,
    11, 27, 7, 23, 15, 31,
];

/// Complete 188-entry QPP internal interleaver parameters `(K, f1, f2)` from 3GPP TS 36.212
/// Table 5.1.3-3 (`K = 40..=6144`).
///
/// Every row satisfies Sun-Takeshita bijectivity on `0..K` (verified in `phy_dl.rs`).
pub const QPP_TABLE: &[(u16, u16, u16)] = &[
    (40, 3, 10), (48, 7, 12), (56, 19, 42), (64, 7, 16),
    (72, 7, 18), (80, 11, 20), (88, 5, 22), (96, 11, 24),
    (104, 7, 26), (112, 41, 84), (120, 103, 90), (128, 15, 32),
    (136, 9, 34), (144, 17, 108), (152, 9, 38), (160, 21, 120),
    (168, 101, 84), (176, 21, 44), (184, 57, 46), (192, 23, 48),
    (200, 13, 50), (208, 27, 52), (216, 11, 36), (224, 27, 56),
    (232, 85, 58), (240, 29, 60), (248, 33, 62), (256, 15, 32),
    (264, 17, 198), (272, 33, 68), (280, 103, 210), (288, 19, 36),
    (296, 19, 74), (304, 37, 76), (312, 19, 78), (320, 21, 120),
    (328, 21, 82), (336, 115, 84), (344, 193, 86), (352, 21, 44),
    (360, 133, 90), (368, 81, 46), (376, 45, 94), (384, 23, 48),
    (392, 243, 98), (400, 151, 40), (408, 155, 102), (416, 25, 52),
    (424, 51, 106), (432, 47, 72), (440, 91, 110), (448, 29, 168),
    (456, 29, 114), (464, 247, 58), (472, 29, 118), (480, 89, 180),
    (488, 91, 122), (496, 157, 62), (504, 55, 84), (512, 31, 64),
    (528, 17, 66), (544, 35, 68), (560, 227, 420), (576, 65, 96),
    (592, 19, 74), (608, 37, 76), (624, 41, 234), (640, 39, 80),
    (656, 185, 82), (672, 43, 252), (688, 21, 86), (704, 155, 44),
    (720, 79, 120), (736, 139, 92), (752, 23, 94), (768, 217, 48),
    (784, 25, 98), (800, 17, 80), (816, 127, 102), (832, 25, 52),
    (848, 239, 106), (864, 17, 48), (880, 137, 110), (896, 215, 112),
    (912, 29, 114), (928, 15, 58), (944, 147, 118), (960, 29, 60),
    (976, 59, 122), (992, 65, 124), (1008, 55, 84), (1024, 31, 64),
    (1056, 17, 66), (1088, 171, 204), (1120, 67, 140), (1152, 35, 72),
    (1184, 19, 74), (1216, 39, 76), (1248, 19, 78), (1280, 199, 240),
    (1312, 21, 82), (1344, 211, 252), (1376, 21, 86), (1408, 43, 88),
    (1440, 149, 60), (1472, 45, 92), (1504, 49, 846), (1536, 71, 48),
    (1568, 13, 28), (1600, 17, 80), (1632, 25, 102), (1664, 183, 104),
    (1696, 55, 954), (1728, 127, 96), (1760, 27, 110), (1792, 29, 112),
    (1824, 29, 114), (1856, 57, 116), (1888, 45, 354), (1920, 31, 120),
    (1952, 59, 610), (1984, 185, 124), (2016, 113, 420), (2048, 31, 64),
    (2112, 17, 66), (2176, 171, 136), (2240, 209, 420), (2304, 253, 216),
    (2368, 367, 444), (2432, 265, 456), (2496, 181, 468), (2560, 39, 80),
    (2624, 27, 164), (2688, 127, 504), (2752, 143, 172), (2816, 43, 88),
    (2880, 29, 300), (2944, 45, 92), (3008, 157, 188), (3072, 47, 96),
    (3136, 13, 28), (3200, 111, 240), (3264, 443, 204), (3328, 51, 104),
    (3392, 51, 212), (3456, 451, 192), (3520, 257, 220), (3584, 57, 336),
    (3648, 313, 228), (3712, 271, 232), (3776, 179, 236), (3840, 331, 120),
    (3904, 363, 244), (3968, 375, 248), (4032, 127, 168), (4096, 31, 64),
    (4160, 33, 130), (4224, 43, 264), (4288, 33, 134), (4352, 477, 408),
    (4416, 35, 138), (4480, 233, 280), (4544, 357, 142), (4608, 337, 480),
    (4672, 37, 146), (4736, 71, 444), (4800, 71, 120), (4864, 37, 152),
    (4928, 39, 462), (4992, 127, 234), (5056, 39, 158), (5120, 39, 80),
    (5184, 31, 96), (5248, 113, 902), (5312, 41, 166), (5376, 251, 336),
    (5440, 43, 170), (5504, 21, 86), (5568, 43, 174), (5632, 45, 176),
    (5696, 45, 178), (5760, 161, 120), (5824, 89, 182), (5888, 323, 184),
    (5952, 47, 186), (6016, 23, 94), (6080, 47, 190), (6144, 263, 480),
];

/// Looks up exact QPP parameters `(f1, f2)` for code block length `k`.
pub fn qpp_params(k: usize) -> Option<(usize, usize)> {
    let k_u16 = u16::try_from(k).ok()?;
    let idx = QPP_TABLE.binary_search_by_key(&k_u16, |&(tk, _, _)| tk).ok()?;
    let (_, f1, f2) = QPP_TABLE[idx];
    Some((f1 as usize, f2 as usize))
}

/// Selects the smallest code block size `K >= b` from [`QPP_TABLE`], returning `(k, num_filler)`.
pub fn select_code_block_size(b: usize) -> Option<(usize, usize)> {
    let b_u16 = u16::try_from(b).ok()?;
    let idx = match QPP_TABLE.binary_search_by_key(&b_u16, |&(tk, _, _)| tk) {
        Ok(i) | Err(i) => i,
    };
    let (tk, _, _) = *QPP_TABLE.get(idx)?;
    let k = tk as usize;
    Some((k, k - b))
}

/// Returns the largest code block size `K-` in [`QPP_TABLE`] strictly smaller than `k_plus`.
pub fn prev_code_block_size(k_plus: usize) -> Option<usize> {
    let k_u16 = u16::try_from(k_plus).ok()?;
    let idx = QPP_TABLE.binary_search_by_key(&k_u16, |&(tk, _, _)| tk).ok()?;
    if idx == 0 {
        return None;
    }
    Some(QPP_TABLE[idx - 1].0 as usize)
}

/// Computes `pi(i) = (f1 * i + f2 * i^2) mod K` without overflow for `K <= 6144`.
#[inline]
pub const fn qpp_interleave_index(i: usize, k: usize, f1: usize, f2: usize) -> usize {
    let iu = i as u64;
    let ku = k as u64;
    let t1 = ((f1 as u64) * iu) % ku;
    let i2 = (iu * iu) % ku;
    let t2 = ((f2 as u64) * i2) % ku;
    ((t1 + t2) % ku) as usize
}

/// Generic MSB-first CRC-24 over unpacked `{0, 1}` bits.
pub fn crc24_bits(bits: &[u8], poly: u32) -> u32 {
    let p = poly & 0x00ff_ffff;
    let mut reg = 0u32;
    for &b in bits {
        let bit = (b & 1) as u32;
        let top = (reg >> 23) & 1;
        reg = (reg << 1) & 0x00ff_ffff;
        if (top ^ bit) != 0 {
            reg ^= p;
        }
    }
    reg
}

/// Generic MSB-first CRC-24 over packed bytes.
pub fn crc24_bytes(bytes: &[u8], poly: u32) -> u32 {
    let p = poly & 0x00ff_ffff;
    let mut reg = 0u32;
    for &byte in bytes {
        for shift in (0..8).rev() {
            let bit = ((byte >> shift) & 1) as u32;
            let top = (reg >> 23) & 1;
            reg = (reg << 1) & 0x00ff_ffff;
            if (top ^ bit) != 0 {
                reg ^= p;
            }
        }
    }
    reg
}

/// Computes LTE CRC-24A (`0x1864CFB`) over unpacked bits.
#[inline]
pub fn crc24a_bits(bits: &[u8]) -> u32 {
    crc24_bits(bits, CRC24A_POLY)
}

/// Computes LTE CRC-24A (`0x1864CFB`) over packed bytes.
#[inline]
pub fn crc24a_bytes(bytes: &[u8]) -> u32 {
    crc24_bytes(bytes, CRC24A_POLY)
}

/// Computes LTE CRC-24B (`0x1800063`) over unpacked bits.
#[inline]
pub fn crc24b_bits(bits: &[u8]) -> u32 {
    crc24_bits(bits, CRC24B_POLY)
}

/// Computes LTE CRC-24B (`0x1800063`) over packed bytes.
#[inline]
pub fn crc24b_bytes(bytes: &[u8]) -> u32 {
    crc24_bytes(bytes, CRC24B_POLY)
}

/// Precomputed next-state and parity bit step for the 8-state LTE RSC encoder
/// (`g0 = 1 + D^2 + D^3`, `g1 = 1 + D + D^3`).
#[inline]
const fn rsc_step(state: usize, u: u8) -> (usize, u8) {
    let s0 = (state & 1) as u8;
    let s1 = ((state >> 1) & 1) as u8;
    let s2 = ((state >> 2) & 1) as u8;
    let fb = (u & 1) ^ s1 ^ s2;
    let parity = fb ^ s0 ^ s2;
    let next_s = ((state << 1) | (fb as usize)) & 7;
    (next_s, parity)
}

/// Returns the feedback tail bit `u_tail = s1 ^ s2` that forces `fb = 0`, plus its parity bit
/// and next state.
#[inline]
const fn rsc_tail_step(state: usize) -> (u8, u8, usize) {
    let s0 = (state & 1) as u8;
    let s1 = ((state >> 1) & 1) as u8;
    let s2 = ((state >> 2) & 1) as u8;
    let u_tail = s1 ^ s2;
    let parity = s0 ^ s2;
    let next_s = (state << 1) & 7;
    (u_tail, parity, next_s)
}

/// Encodes `input_bits` (length `K` in [`QPP_TABLE`]) into three streams `d0, d1, d2`
/// of length `D = K + 4` per TS 36.212 §5.1.3.2 (including trellis termination tail bits).
pub fn turbo_encode(
    input_bits: &[u8],
    d0: &mut [u8],
    d1: &mut [u8],
    d2: &mut [u8],
) -> LteResult<()> {
    let k = input_bits.len();
    let (f1, f2) = qpp_params(k).ok_or(LteError::Unsupported)?;
    let d_len = k + 4;
    if d0.len() < d_len || d1.len() < d_len || d2.len() < d_len {
        return Err(LteError::BufferTooSmall);
    }

    let mut s1 = 0usize;
    let mut s2 = 0usize;
    for i in 0..k {
        let u1 = input_bits[i] & 1;
        let (ns1, p1) = rsc_step(s1, u1);
        s1 = ns1;

        let pi = qpp_interleave_index(i, k, f1, f2);
        let u2 = input_bits[pi] & 1;
        let (ns2, p2) = rsc_step(s2, u2);
        s2 = ns2;

        d0[i] = u1;
        d1[i] = p1;
        d2[i] = p2;
    }

    // Trellis termination: 3 tail steps on RSC1 then 3 tail steps on RSC2.
    let (xk0, zk0, ns1) = rsc_tail_step(s1);
    let (xk1, zk1, ns1) = rsc_tail_step(ns1);
    let (xk2, zk2, _) = rsc_tail_step(ns1);

    let (xpk0, zpk0, ns2) = rsc_tail_step(s2);
    let (xpk1, zpk1, ns2) = rsc_tail_step(ns2);
    let (xpk2, zpk2, _) = rsc_tail_step(ns2);

    // Exact TS 36.212 §5.1.3.2.2 tail output mapping.
    d0[k] = xk0;
    d1[k] = zk0;
    d2[k] = xk1;

    d0[k + 1] = zk1;
    d1[k + 1] = xk2;
    d2[k + 1] = zk2;

    d0[k + 2] = xpk0;
    d1[k + 2] = zpk0;
    d2[k + 2] = xpk1;

    d0[k + 3] = zpk1;
    d1[k + 3] = xpk2;
    d2[k + 3] = zpk2;

    Ok(())
}

/// Computes the number of rows `R` for the TS 36.212 §5.1.4.1.1 Turbo sub-block interleaver.
#[inline]
pub const fn tc_subblock_rows(d_len: usize) -> usize {
    d_len.div_ceil(TC_SUBBLOCK_COLS)
}

/// Returns the sub-block interleaved source index in `0..D` (or `None` for `<NULL>` dummy/filler)
/// at circular buffer position `w_idx` (`0..3 * K_pi`), plus stream index (`0, 1, 2`).
#[inline]
fn circular_buf_source(
    w_idx: usize,
    k_pi: usize,
    r: usize,
    nd: usize,
    num_filler: usize,
) -> Option<(u8, usize)> {
    if w_idx < k_pi {
        let out_col = w_idx / r;
        let row = w_idx % r;
        let mat_idx = row * TC_SUBBLOCK_COLS + (TC_INTERCOL_PERM[out_col] as usize);
        if mat_idx < nd + num_filler {
            None
        } else {
            Some((0, mat_idx - nd))
        }
    } else {
        let rel = w_idx - k_pi;
        let k = rel >> 1;
        if (rel & 1) == 0 {
            let out_col = k / r;
            let row = k % r;
            let mat_idx = row * TC_SUBBLOCK_COLS + (TC_INTERCOL_PERM[out_col] as usize);
            if mat_idx < nd + num_filler {
                None
            } else {
                Some((1, mat_idx - nd))
            }
        } else {
            let out_col = k / r;
            let row = k % r;
            let pi = ((TC_INTERCOL_PERM[out_col] as usize) + TC_SUBBLOCK_COLS * row + 1) % k_pi;
            if pi < nd {
                None
            } else {
                Some((2, pi - nd))
            }
        }
    }
}

/// Computes circular-buffer start index `k_0` per TS 36.212 §5.1.4.1.2.
#[inline]
pub const fn turbo_rv_start(r: usize, n_cb: usize, rv_idx: u8) -> usize {
    let rv = (rv_idx & 3) as usize;
    let step = n_cb.div_ceil(8 * r);
    (r * (2 * step * rv + 2)) % n_cb
}

/// Circular-buffer rate matcher for Turbo codes (TS 36.212 §5.1.4.1).
///
/// Requires zero scratch buffer because virtual circular buffer indices are evaluated on the fly.
pub fn rate_match_turbo(
    d0: &[u8],
    d1: &[u8],
    d2: &[u8],
    num_filler: usize,
    rv_idx: u8,
    n_cb_override: Option<usize>,
    out: &mut [u8],
) -> LteResult<()> {
    let d_len = d0.len();
    if d_len < 44 || d1.len() < d_len || d2.len() < d_len {
        return Err(LteError::InvalidArg);
    }
    let r = tc_subblock_rows(d_len);
    let k_pi = r * TC_SUBBLOCK_COLS;
    let kw = 3 * k_pi;
    let nd = k_pi - d_len;
    let n_cb = n_cb_override.map_or(kw, |v| v.clamp(1, kw));
    let mut w_idx = turbo_rv_start(r, n_cb, rv_idx);

    let mut written = 0usize;
    let mut guard = 0usize;
    let max_guard = (out.len() + n_cb) * 4 + 64;
    while written < out.len() {
        if let Some((stream, src_idx)) = circular_buf_source(w_idx, k_pi, r, nd, num_filler) {
            out[written] = match stream {
                0 => d0[src_idx] & 1,
                1 => d1[src_idx] & 1,
                _ => d2[src_idx] & 1,
            };
            written += 1;
        }
        w_idx += 1;
        if w_idx == n_cb {
            w_idx = 0;
        }
        guard += 1;
        if guard > max_guard {
            return Err(LteError::InvalidArg);
        }
    }
    Ok(())
}

/// Circular-buffer rate de-matcher for Turbo codes (soft-combines repeated transmissions into `s0, s1, s2`).
///
/// Known filler bits (`0..num_filler`) are clamped to strong positive LLRs (`+100.0`) after combining.
#[allow(clippy::too_many_arguments)]
pub fn rate_dematch_turbo(
    rx_llrs: &[f32],
    k: usize,
    num_filler: usize,
    rv_idx: u8,
    n_cb_override: Option<usize>,
    s0: &mut [f32],
    s1: &mut [f32],
    s2: &mut [f32],
) -> LteResult<()> {
    let d_len = k + 4;
    if s0.len() < d_len || s1.len() < d_len || s2.len() < d_len {
        return Err(LteError::BufferTooSmall);
    }
    for i in 0..d_len {
        s0[i] = 0.0;
        s1[i] = 0.0;
        s2[i] = 0.0;
    }

    let r = tc_subblock_rows(d_len);
    let k_pi = r * TC_SUBBLOCK_COLS;
    let kw = 3 * k_pi;
    let nd = k_pi - d_len;
    let n_cb = n_cb_override.map_or(kw, |v| v.clamp(1, kw));
    let mut w_idx = turbo_rv_start(r, n_cb, rv_idx);

    for &llr in rx_llrs {
        let mut guard = 0usize;
        loop {
            let src = circular_buf_source(w_idx, k_pi, r, nd, num_filler);
            w_idx += 1;
            if w_idx == n_cb {
                w_idx = 0;
            }
            if let Some((stream, src_idx)) = src {
                match stream {
                    0 => s0[src_idx] += llr,
                    1 => s1[src_idx] += llr,
                    _ => s2[src_idx] += llr,
                }
                break;
            }
            guard += 1;
            if guard > n_cb + 4 {
                return Err(LteError::InvalidArg);
            }
        }
    }

    // Filler bits are always known `0`.
    let fill = num_filler.min(k);
    for i in 0..fill {
        s0[i] = 100.0;
        s1[i] = 100.0;
    }
    Ok(())
}

/// Caller-provided working buffers for [`turbo_decode`] (avoids heap and large stacks).
pub struct TurboScratch<'a> {
    /// Extrinsic buffer 1 (length `>= K`).
    pub ext: &'a mut [f32],
    /// Extrinsic buffer 2 (length `>= K`, prevents aliasing during interleaved RSC2 updates).
    pub ext_tmp: &'a mut [f32],
    /// Checkpointed forward state metrics (length `>= (K + TURBO_WIN - 1) / TURBO_WIN`).
    pub alpha_cp: &'a mut [[f32; 8]],
}

/// Decoder tuning options for [`turbo_decode`].
#[derive(Clone, Copy, Debug)]
pub struct TurboConfig {
    /// Number of full Turbo iterations (each runs RSC1 then RSC2). Default `6`–`8`.
    pub iterations: u8,
    /// Extrinsic LLR damping factor for Max-Log-MAP (typically `0.75`).
    pub extrinsic_scale: f32,
}

impl Default for TurboConfig {
    fn default() -> Self {
        Self {
            iterations: 7,
            extrinsic_scale: 0.75,
        }
    }
}

/// Decodes a rate-1/3 LTE Turbo code block (`s0, s1, s2` each length `>= K + 4`)
/// using iterative exact windowed Max-Log-MAP decoding and writes hard bits `{0, 1}` into
/// `out_bits[0..K]`.
///
/// Positive LLRs favour bit `0`, negative LLRs favour bit `1`.
pub fn turbo_decode(
    s0: &[f32],
    s1: &[f32],
    s2: &[f32],
    k: usize,
    cfg: TurboConfig,
    scratch: &mut TurboScratch<'_>,
    out_bits: &mut [u8],
) -> LteResult<()> {
    let (f1, f2) = qpp_params(k).ok_or(LteError::Unsupported)?;
    let d_len = k + 4;
    let n_win = k.div_ceil(TURBO_WIN);
    if s0.len() < d_len || s1.len() < d_len || s2.len() < d_len {
        return Err(LteError::BufferTooShort);
    }
    if scratch.ext.len() < k
        || scratch.ext_tmp.len() < k
        || scratch.alpha_cp.len() < n_win
        || out_bits.len() < k
    {
        return Err(LteError::BufferTooSmall);
    }

    // Exact tail LLRs from TS 36.212 §5.1.3.2.2 mapping.
    let tail1_sys = [s0[k], s2[k], s1[k + 1]];
    let tail1_par = [s1[k], s0[k + 1], s2[k + 1]];
    let tail2_sys = [s0[k + 2], s2[k + 2], s1[k + 3]];
    let tail2_par = [s1[k + 2], s0[k + 3], s2[k + 3]];

    // Start with zero extrinsic information.
    for x in scratch.ext[..k].iter_mut() {
        *x = 0.0;
    }

    let iters = cfg.iterations.max(1);
    let ext = &mut scratch.ext[..k];
    let ext_tmp = &mut scratch.ext_tmp[..k];
    let alpha_cp = &mut scratch.alpha_cp[..n_win];

    for iter in 0..iters {
        bcjr_siso_nat(
            k,
            s0,
            s1,
            tail1_sys,
            tail1_par,
            ext,
            ext_tmp,
            alpha_cp,
            cfg.extrinsic_scale,
        );

        let is_last = iter + 1 == iters;
        bcjr_siso_int(
            k,
            f1,
            f2,
            s0,
            s2,
            tail2_sys,
            tail2_par,
            ext_tmp,
            ext,
            alpha_cp,
            cfg.extrinsic_scale,
            is_last.then_some(&mut out_bits[..k]),
        );
    }

    Ok(())
}

/// Natural-order RSC1 pass reading `ext_in[0..k]` and writing `ext_out[0..k]`.
#[allow(clippy::too_many_arguments)]
fn bcjr_siso_nat(
    k: usize,
    s0: &[f32],
    s1: &[f32],
    tail_sys: [f32; 3],
    tail_par: [f32; 3],
    ext_in: &[f32],
    ext_out: &mut [f32],
    alpha_cp: &mut [[f32; 8]],
    extrinsic_scale: f32,
) {
    const NEG_INF: f32 = -1.0e20;
    let n_win = k.div_ceil(TURBO_WIN);

    let mut alpha = [NEG_INF; 8];
    alpha[0] = 0.0;
    for (w, cp_slot) in alpha_cp.iter_mut().enumerate().take(n_win) {
        *cp_slot = alpha;
        let start = w * TURBO_WIN;
        let end = (start + TURBO_WIN).min(k);
        for t in start..end {
            let l_sys = s0[t] + ext_in[t];
            let l_par = s1[t];
            let mut next = [NEG_INF; 8];
            for s in 0..8 {
                let a = alpha[s];
                for u in 0..2u8 {
                    let (ns, p) = rsc_step(s, u);
                    let g = (if u == 0 { 0.5 * l_sys } else { -0.5 * l_sys })
                        + (if p == 0 { 0.5 * l_par } else { -0.5 * l_par });
                    next[ns] = max_f32(next[ns], a + g);
                }
            }
            let norm = next[0];
            for x in next.iter_mut() {
                *x -= norm;
            }
            alpha = next;
        }
    }

    let mut beta = [NEG_INF; 8];
    beta[0] = 0.0;
    for t in (0..3).rev() {
        let l_sys = tail_sys[t];
        let l_par = tail_par[t];
        let mut prev = [NEG_INF; 8];
        for s in 0..8 {
            let mut best = NEG_INF;
            for u in 0..2u8 {
                let (ns, p) = rsc_step(s, u);
                let g = (if u == 0 { 0.5 * l_sys } else { -0.5 * l_sys })
                    + (if p == 0 { 0.5 * l_par } else { -0.5 * l_par });
                best = max_f32(best, g + beta[ns]);
            }
            prev[s] = best;
        }
        let norm = prev[0];
        for x in prev.iter_mut() {
            *x -= norm;
        }
        beta = prev;
    }

    let mut alpha_win = [[NEG_INF; 8]; TURBO_WIN];
    for w in (0..n_win).rev() {
        let start = w * TURBO_WIN;
        let len = (k - start).min(TURBO_WIN);
        let mut a_cur = alpha_cp[w];
        for off in 0..len {
            alpha_win[off] = a_cur;
            let t = start + off;
            let l_sys = s0[t] + ext_in[t];
            let l_par = s1[t];
            let mut next = [NEG_INF; 8];
            for s in 0..8 {
                let a = a_cur[s];
                for u in 0..2u8 {
                    let (ns, p) = rsc_step(s, u);
                    let g = (if u == 0 { 0.5 * l_sys } else { -0.5 * l_sys })
                        + (if p == 0 { 0.5 * l_par } else { -0.5 * l_par });
                    next[ns] = max_f32(next[ns], a + g);
                }
            }
            let norm = next[0];
            for x in next.iter_mut() {
                *x -= norm;
            }
            a_cur = next;
        }

        for off in (0..len).rev() {
            let t = start + off;
            let l_sys_ap = s0[t] + ext_in[t];
            let l_par = s1[t];
            let a_row = alpha_win[off];

            let mut max0 = NEG_INF;
            let mut max1 = NEG_INF;
            let mut prev_beta = [NEG_INF; 8];
            for s in 0..8 {
                let (ns0, p0) = rsc_step(s, 0);
                let g0 = 0.5 * l_sys_ap + (if p0 == 0 { 0.5 * l_par } else { -0.5 * l_par });
                max0 = max_f32(max0, a_row[s] + g0 + beta[ns0]);

                let (ns1, p1) = rsc_step(s, 1);
                let g1 = -0.5 * l_sys_ap + (if p1 == 0 { 0.5 * l_par } else { -0.5 * l_par });
                max1 = max_f32(max1, a_row[s] + g1 + beta[ns1]);

                prev_beta[s] = max_f32(g0 + beta[ns0], g1 + beta[ns1]);
            }

            let l_post = max0 - max1;
            ext_out[t] = clamp_f32((l_post - l_sys_ap) * extrinsic_scale, -50.0, 50.0);

            let norm = prev_beta[0];
            for x in prev_beta.iter_mut() {
                *x -= norm;
            }
            beta = prev_beta;
        }
    }
}

/// Interleaved-order RSC2 pass reading natural `ext_in[pi(t)]` and writing natural
/// `ext_out[pi(t)]` (plus final hard decisions on the last iteration).
#[allow(clippy::too_many_arguments)]
fn bcjr_siso_int(
    k: usize,
    f1: usize,
    f2: usize,
    s0: &[f32],
    s2: &[f32],
    tail_sys: [f32; 3],
    tail_par: [f32; 3],
    ext_in: &[f32],
    ext_out: &mut [f32],
    alpha_cp: &mut [[f32; 8]],
    extrinsic_scale: f32,
    mut out_bits: Option<&mut [u8]>,
) {
    const NEG_INF: f32 = -1.0e20;
    let n_win = k.div_ceil(TURBO_WIN);

    let mut alpha = [NEG_INF; 8];
    alpha[0] = 0.0;
    for (w, cp_slot) in alpha_cp.iter_mut().enumerate().take(n_win) {
        *cp_slot = alpha;
        let start = w * TURBO_WIN;
        let end = (start + TURBO_WIN).min(k);
        for t in start..end {
            let pi = qpp_interleave_index(t, k, f1, f2);
            let l_sys = s0[pi] + ext_in[pi];
            let l_par = s2[t];
            let mut next = [NEG_INF; 8];
            for s in 0..8 {
                let a = alpha[s];
                for u in 0..2u8 {
                    let (ns, p) = rsc_step(s, u);
                    let g = (if u == 0 { 0.5 * l_sys } else { -0.5 * l_sys })
                        + (if p == 0 { 0.5 * l_par } else { -0.5 * l_par });
                    next[ns] = max_f32(next[ns], a + g);
                }
            }
            let norm = next[0];
            for x in next.iter_mut() {
                *x -= norm;
            }
            alpha = next;
        }
    }

    let mut beta = [NEG_INF; 8];
    beta[0] = 0.0;
    for t in (0..3).rev() {
        let l_sys = tail_sys[t];
        let l_par = tail_par[t];
        let mut prev = [NEG_INF; 8];
        for s in 0..8 {
            let mut best = NEG_INF;
            for u in 0..2u8 {
                let (ns, p) = rsc_step(s, u);
                let g = (if u == 0 { 0.5 * l_sys } else { -0.5 * l_sys })
                    + (if p == 0 { 0.5 * l_par } else { -0.5 * l_par });
                best = max_f32(best, g + beta[ns]);
            }
            prev[s] = best;
        }
        let norm = prev[0];
        for x in prev.iter_mut() {
            *x -= norm;
        }
        beta = prev;
    }

    let mut alpha_win = [[NEG_INF; 8]; TURBO_WIN];
    for w in (0..n_win).rev() {
        let start = w * TURBO_WIN;
        let len = (k - start).min(TURBO_WIN);
        let mut a_cur = alpha_cp[w];
        for off in 0..len {
            alpha_win[off] = a_cur;
            let t = start + off;
            let pi = qpp_interleave_index(t, k, f1, f2);
            let l_sys = s0[pi] + ext_in[pi];
            let l_par = s2[t];
            let mut next = [NEG_INF; 8];
            for s in 0..8 {
                let a = a_cur[s];
                for u in 0..2u8 {
                    let (ns, p) = rsc_step(s, u);
                    let g = (if u == 0 { 0.5 * l_sys } else { -0.5 * l_sys })
                        + (if p == 0 { 0.5 * l_par } else { -0.5 * l_par });
                    next[ns] = max_f32(next[ns], a + g);
                }
            }
            let norm = next[0];
            for x in next.iter_mut() {
                *x -= norm;
            }
            a_cur = next;
        }

        for off in (0..len).rev() {
            let t = start + off;
            let pi = qpp_interleave_index(t, k, f1, f2);
            let l_sys_ap = s0[pi] + ext_in[pi];
            let l_par = s2[t];
            let a_row = alpha_win[off];

            let mut max0 = NEG_INF;
            let mut max1 = NEG_INF;
            let mut prev_beta = [NEG_INF; 8];
            for s in 0..8 {
                let (ns0, p0) = rsc_step(s, 0);
                let g0 = 0.5 * l_sys_ap + (if p0 == 0 { 0.5 * l_par } else { -0.5 * l_par });
                max0 = max_f32(max0, a_row[s] + g0 + beta[ns0]);

                let (ns1, p1) = rsc_step(s, 1);
                let g1 = -0.5 * l_sys_ap + (if p1 == 0 { 0.5 * l_par } else { -0.5 * l_par });
                max1 = max_f32(max1, a_row[s] + g1 + beta[ns1]);

                prev_beta[s] = max_f32(g0 + beta[ns0], g1 + beta[ns1]);
            }

            let l_post = max0 - max1;
            ext_out[pi] = clamp_f32((l_post - l_sys_ap) * extrinsic_scale, -50.0, 50.0);
            if let Some(ref mut bits) = out_bits {
                bits[pi] = if l_post >= 0.0 { 0 } else { 1 };
            }

            let norm = prev_beta[0];
            for x in prev_beta.iter_mut() {
                *x -= norm;
            }
            beta = prev_beta;
        }
    }
}
