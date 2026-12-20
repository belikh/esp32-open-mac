//! 3GPP TS 36.212 CRC-16, tail-biting convolutional code (`TBCC`, `K = 7`, octal `133, 171, 165`),
//! sub-block interleaver (§5.1.4.2.1), and circular-buffer rate matcher / de-matcher.
//!
//! Soft-bit convention throughout `openmac-lte::phy`: positive LLR favours bit `0`,
//! negative LLR favours bit `1`.

use crate::{LteError, LteResult};

/// CRC-16 generator polynomial (`0x11021`, TS 36.212 §5.1.1).
pub const CRC16_POLY: u32 = 0x1_1021;

/// Number of states in the `K = 7` convolutional trellis (`2^(K-1)`).
pub const TBCC_STATES: usize = 64;

/// Number of columns in the sub-block interleaver matrix (TS 36.212 §5.1.4.2.1).
pub const CC_SUBBLOCK_COLS: usize = 32;

/// TS 36.212 Table 5.1.4-2 inter-column permutation pattern for convolutional codes.
pub const CC_INTERCOL_PERM: [u8; 32] = [
    1, 17, 9, 25, 5, 21, 13, 29, 3, 19, 11, 27, 7, 23, 15, 31, 0, 16, 8, 24, 4, 20, 12, 28, 2, 18,
    10, 26, 6, 22, 14, 30,
];

/// Inverse of [`CC_INTERCOL_PERM`] mapping original column index to read order position.
const CC_INTERCOL_PERM_INV: [u8; 32] = [
    16, 0, 24, 8, 20, 4, 28, 12, 18, 2, 26, 10, 22, 6, 30, 14, 17, 1, 25, 9, 21, 5, 29, 13, 19, 3,
    27, 11, 23, 7, 31, 15,
];

/// Generator polynomials `G0 = 133_8`, `G1 = 171_8`, `G2 = 165_8` (TS 36.212 §5.1.3.1).
const G0: u8 = 0o133;
const G1: u8 = 0o171;
const G2: u8 = 0o165;

/// Computes LTE CRC-16 (`x^16 + x^12 + x^5 + 1`) over unpacked bits `{0, 1}` in MSB-first order.
pub fn crc16_bits(bits: &[u8]) -> u16 {
    let mut reg = 0u32;
    for &b in bits {
        let bit = (b & 1) as u32;
        let top = (reg >> 15) & 1;
        reg = (reg << 1) & 0xffff;
        if (top ^ bit) != 0 {
            reg ^= CRC16_POLY & 0xffff;
        }
    }
    reg as u16
}

/// Computes LTE CRC-16 over packed bytes (MSB first per byte).
pub fn crc16_bytes(bytes: &[u8]) -> u16 {
    let mut reg = 0u32;
    for &byte in bytes {
        for shift in (0..8).rev() {
            let bit = ((byte >> shift) & 1) as u32;
            let top = (reg >> 15) & 1;
            reg = (reg << 1) & 0xffff;
            if (top ^ bit) != 0 {
                reg ^= CRC16_POLY & 0xffff;
            }
        }
    }
    reg as u16
}

/// Computes the 3 output bits `(d0, d1, d2)` for trellis state `state` (`0..64`, MSB = newest past bit)
/// and input bit `in_bit` (`0..=1`).
#[inline]
const fn tbcc_outputs(state: u8, in_bit: u8) -> (u8, u8, u8) {
    // Shift register word: bit 6 = in_bit, bits 5..0 = state (oldest at bit 0).
    let reg = ((in_bit & 1) << 6) | (state & 0x3f);
    let d0 = ((reg & G0).count_ones() as u8) & 1;
    let d1 = ((reg & G1).count_ones() as u8) & 1;
    let d2 = ((reg & G2).count_ones() as u8) & 1;
    (d0, d1, d2)
}

/// Encodes `input_bits` (length `K`) with the rate-1/3 tail-biting convolutional code
/// into three streams `d0`, `d1`, `d2` (each of length `K`).
pub fn tbcc_encode(
    input_bits: &[u8],
    d0: &mut [u8],
    d1: &mut [u8],
    d2: &mut [u8],
) -> LteResult<()> {
    let k = input_bits.len();
    if k < 6 {
        return Err(LteError::InvalidArg);
    }
    if d0.len() < k || d1.len() < k || d2.len() < k {
        return Err(LteError::BufferTooSmall);
    }

    // TS 36.212 §5.1.3.1: initial state equals the last 6 information bits:
    // s0 = c_{K-1}, s1 = c_{K-2}, ..., s5 = c_{K-6}.
    let mut state = 0u8;
    for i in 0..6 {
        state = (state << 1) | (input_bits[k - 1 - i] & 1);
    }

    for i in 0..k {
        let bit = input_bits[i] & 1;
        let (o0, o1, o2) = tbcc_outputs(state, bit);
        d0[i] = o0;
        d1[i] = o1;
        d2[i] = o2;
        state = ((bit << 5) | (state >> 1)) & 0x3f;
    }

    Ok(())
}

/// Computes the number of rows `R` for the TS 36.212 §5.1.4.2.1 sub-block interleaver.
#[inline]
pub const fn cc_subblock_rows(k: usize) -> usize {
    (k + CC_SUBBLOCK_COLS - 1) / CC_SUBBLOCK_COLS
}

/// Sub-block interleaves one stream `input[0..K]` into `out[0..R*32]`, marking dummy positions
/// as `u8::MAX` (`<NULL>`).
pub fn subblock_interleave_cc(input: &[u8], out: &mut [u8]) -> LteResult<usize> {
    let k = input.len();
    let r = cc_subblock_rows(k);
    let k_pi = r * CC_SUBBLOCK_COLS;
    if out.len() < k_pi {
        return Err(LteError::BufferTooSmall);
    }
    let nd = k_pi - k;

    for (out_col_idx, &orig_col) in CC_INTERCOL_PERM.iter().enumerate() {
        let orig_c = orig_col as usize;
        for row in 0..r {
            let mat_idx = row * CC_SUBBLOCK_COLS + orig_c;
            let dst_idx = out_col_idx * r + row;
            if mat_idx < nd {
                out[dst_idx] = u8::MAX;
            } else {
                out[dst_idx] = input[mat_idx - nd] & 1;
            }
        }
    }
    Ok(k_pi)
}

/// Circular-buffer rate matcher for TBCC (TS 36.212 §5.1.4.2).
///
/// Writes `out_len` bits into `out` from the three encoded streams `d0, d1, d2` (length `K`).
/// `v_scratch` must have length `>= 3 * R * 32`.
pub fn rate_match_cc(
    d0: &[u8],
    d1: &[u8],
    d2: &[u8],
    v_scratch: &mut [u8],
    out: &mut [u8],
) -> LteResult<()> {
    let k = d0.len();
    if d1.len() < k || d2.len() < k {
        return Err(LteError::InvalidArg);
    }
    let r = cc_subblock_rows(k);
    let k_pi = r * CC_SUBBLOCK_COLS;
    let kw = 3 * k_pi;
    if v_scratch.len() < kw {
        return Err(LteError::BufferTooSmall);
    }

    subblock_interleave_cc(&d0[..k], &mut v_scratch[0..k_pi])?;
    subblock_interleave_cc(&d1[..k], &mut v_scratch[k_pi..2 * k_pi])?;
    subblock_interleave_cc(&d2[..k], &mut v_scratch[2 * k_pi..kw])?;

    let mut idx = 0usize;
    let mut written = 0usize;
    while written < out.len() {
        let bit = v_scratch[idx];
        if bit != u8::MAX {
            out[written] = bit;
            written += 1;
        }
        idx += 1;
        if idx == kw {
            idx = 0;
        }
    }
    Ok(())
}

/// Circular-buffer rate de-matcher and sub-block deinterleaver for TBCC (TS 36.212 §5.1.4.2).
///
/// Accumulates (soft-combines) repeated soft LLRs from `rx_llrs` directly into `s0`, `s1`, `s2`
/// (each length `K`) with zero intermediate `kw`-byte scratch buffer!
pub fn rate_dematch_cc(
    rx_llrs: &[f32],
    k: usize,
    s0: &mut [f32],
    s1: &mut [f32],
    s2: &mut [f32],
) -> LteResult<()> {
    if k == 0 {
        return Err(LteError::InvalidArg);
    }
    if s0.len() < k || s1.len() < k || s2.len() < k {
        return Err(LteError::BufferTooSmall);
    }
    for i in 0..k {
        s0[i] = 0.0;
        s1[i] = 0.0;
        s2[i] = 0.0;
    }

    let r = cc_subblock_rows(k);
    let k_pi = r * CC_SUBBLOCK_COLS;
    let nd = k_pi - k;
    let kw = 3 * k_pi;

    // Walk circular buffer indices directly, skipping `<NULL>` positions.
    let mut w_idx = 0usize;
    for &llr in rx_llrs {
        loop {
            let stream = w_idx / k_pi;
            let pos = w_idx % k_pi;
            let out_col = pos / r;
            let row = pos % r;
            let orig_col = CC_INTERCOL_PERM[out_col] as usize;
            let mat_idx = row * CC_SUBBLOCK_COLS + orig_col;
            w_idx += 1;
            if w_idx == kw {
                w_idx = 0;
            }
            if mat_idx >= nd {
                let bit_idx = mat_idx - nd;
                match stream {
                    0 => s0[bit_idx] += llr,
                    1 => s1[bit_idx] += llr,
                    _ => s2[bit_idx] += llr,
                }
                break;
            }
        }
    }
    Ok(())
}

/// Maps a single stream bit index `0..K` to its interleaved position in `0..R*32`.
#[inline]
pub const fn cc_interleave_index(bit_idx: usize, k: usize) -> usize {
    let r = cc_subblock_rows(k);
    let nd = r * CC_SUBBLOCK_COLS - k;
    let mat_idx = bit_idx + nd;
    let row = mat_idx / CC_SUBBLOCK_COLS;
    let orig_col = mat_idx % CC_SUBBLOCK_COLS;
    (CC_INTERCOL_PERM_INV[orig_col] as usize) * r + row
}

/// Two-pass wrap-around Viterbi decoder for the rate-1/3 `K = 7` TBCC (max `K <= 128`).
///
/// Uses bounded stack memory (`~1.5 KiB` for `K <= 96`, wait: traceback packed as `u64` per step
/// -> `K * 8` bytes, so `K = 128` is `1024 B`, well under ESP32-S3's 3 KiB stack budget!).
///
/// Soft-bit convention: positive LLR favours bit `0`, negative LLR favours bit `1`.
pub fn tbcc_decode_viterbi(
    s0: &[f32],
    s1: &[f32],
    s2: &[f32],
    out_bits: &mut [u8],
) -> LteResult<()> {
    let k = s0.len();
    if k < 6 || k > 128 {
        return Err(LteError::InvalidArg);
    }
    if s1.len() < k || s2.len() < k || out_bits.len() < k {
        return Err(LteError::BufferTooSmall);
    }

    let mut pm = [0.0f32; TBCC_STATES];
    let mut pm_next = [0.0f32; TBCC_STATES];
    // Bit `s` of `tb[t]` is 1 if state `s` at time `t+1` came from `prev_msb = 1`
    // (oldest shifted-out bit `c_{t-6}`).
    let mut tb = [0u64; 128];

    // Pass 1: warm up state metrics from uniform initialisation across the block.
    // Pass 2: decode and record traceback decisions using the converged wrapped metrics.
    for pass in 0..2 {
        for t in 0..k {
            let l0 = s0[t];
            let l1 = s1[t];
            let l2 = s2[t];
            let mut dec = 0u64;
            let mut max_m = -1.0e30f32;

            for next_s in 0..TBCC_STATES {
                // Incoming bit `in_bit` sits at bit 5 of `next_s`.
                let in_bit = ((next_s >> 5) & 1) as u8;
                let base_prev = (next_s << 1) & 0x3e;
                let prev0 = base_prev;
                let prev1 = base_prev | 1;

                let (a0, a1, a2) = tbcc_outputs(prev0 as u8, in_bit);
                let bm0 = (if a0 == 0 { l0 } else { -l0 })
                    + (if a1 == 0 { l1 } else { -l1 })
                    + (if a2 == 0 { l2 } else { -l2 });
                let m0 = pm[prev0] + bm0;

                let (b0, b1, b2) = tbcc_outputs(prev1 as u8, in_bit);
                let bm1 = (if b0 == 0 { l0 } else { -l0 })
                    + (if b1 == 0 { l1 } else { -l1 })
                    + (if b2 == 0 { l2 } else { -l2 });
                let m1 = pm[prev1] + bm1;

                if m1 > m0 {
                    pm_next[next_s] = m1;
                    dec |= 1u64 << next_s;
                    if m1 > max_m {
                        max_m = m1;
                    }
                } else {
                    pm_next[next_s] = m0;
                    if m0 > max_m {
                        max_m = m0;
                    }
                }
            }

            // Re-centre path metrics to prevent numeric drift.
            for s in 0..TBCC_STATES {
                pm[s] = pm_next[s] - max_m;
            }
            if pass == 1 {
                tb[t] = dec;
            }
        }
    }

    // Select the highest-metric ending state (tail-biting prefers a circularly consistent path).
    let mut best_s = 0usize;
    let mut best_m = pm[0];
    for s in 1..TBCC_STATES {
        if pm[s] > best_m {
            best_m = pm[s];
            best_s = s;
        }
    }

    let mut cur = best_s;
    for t in (0..k).rev() {
        let in_bit = ((cur >> 5) & 1) as u8;
        out_bits[t] = in_bit;
        let prev_lsb = ((tb[t] >> cur) & 1) as usize;
        cur = ((cur << 1) & 0x3e) | prev_lsb;
    }

    // If the best-metric path did not close circularly (`cur != best_s`), run one short
    // check preferring the highest-metric circularly closing path.
    if cur != best_s {
        let mut alt_best_s = best_s;
        let mut alt_best_m = -1.0e30f32;
        for cand in 0..TBCC_STATES {
            let mut c = cand;
            for t in (0..k).rev() {
                let prev_lsb = ((tb[t] >> c) & 1) as usize;
                c = ((c << 1) & 0x3e) | prev_lsb;
            }
            if c == cand && pm[cand] > alt_best_m {
                alt_best_m = pm[cand];
                alt_best_s = cand;
            }
        }
        if alt_best_m > -1.0e29 {
            let mut c = alt_best_s;
            for t in (0..k).rev() {
                out_bits[t] = ((c >> 5) & 1) as u8;
                let prev_lsb = ((tb[t] >> c) & 1) as usize;
                c = ((c << 1) & 0x3e) | prev_lsb;
            }
        }
    }

    Ok(())
}

/// Convenience helper: rate de-match `rx_llrs` and run wrap-around TBCC Viterbi decoding
/// for message size `k <= 128`.
pub fn rate_dematch_and_decode_tbcc(
    rx_llrs: &[f32],
    k: usize,
    out_bits: &mut [u8],
) -> LteResult<()> {
    if k == 0 || k > 128 {
        return Err(LteError::InvalidArg);
    }
    let mut s0 = [0.0f32; 128];
    let mut s1 = [0.0f32; 128];
    let mut s2 = [0.0f32; 128];
    rate_dematch_cc(rx_llrs, k, &mut s0[..k], &mut s1[..k], &mut s2[..k])?;
    tbcc_decode_viterbi(&s0[..k], &s1[..k], &s2[..k], out_bits)
}
