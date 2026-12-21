//! `K=7` rate-1/2 convolutional encoder with ETSI EN 300 744 puncturing and soft Viterbi decoder.
//!
//! Generator polynomials: `G1 = 0o171` (`X`), `G2 = 0o133` (`Y`), input bit enters MSB
//! (bit 6) and shifts right through the 6-bit state `D1..D6`.
//!
//! [`ViterbiDecoder`] keeps its traceback matrix as `[u64; 128]` (`1024` bytes) plus two
//! `64`-entry `i32` path-metric arrays (`512` bytes), totalling ~1.6 KiB — well under the
//! 3 KiB MCU stack budget.

use crate::band::CodeRate;
#[cfg(any(test, feature = "tx-lab"))]
use crate::{DvbtError, DvbtResult};

/// Number of trellis states (`2^(K-1) = 64`).
pub const CONV_STATES: usize = 64;

/// ETSI EN 300 744 generator polynomial `G1` (`X`, octal `171`).
pub const CONV_G1: u8 = 0o171;

/// ETSI EN 300 744 generator polynomial `G2` (`Y`, octal `133`).
pub const CONV_G2: u8 = 0o133;

/// Sliding traceback window depth in info bits (`128`, ample for punctured `7/8`).
pub const VITERBI_TRACEBACK_DEPTH: usize = 128;

/// Return ETSI EN 300 744 Table 2 puncturing pattern `(period, x_mask, y_mask)`.
///
/// Bit `i` (from `0..period`, where bit 0 is `X1`/`Y1`) is `1` when transmitted and `0` when
/// punctured. Transmission order emits `X_i` then `Y_i` for each `i` in `0..period`.
#[inline]
pub const fn puncture_pattern(rate: CodeRate) -> (usize, &'static [u8], &'static [u8]) {
    match rate {
        CodeRate::R1_2 => (1, &[1], &[1]),
        CodeRate::R2_3 => (2, &[1, 0], &[1, 1]),
        CodeRate::R3_4 => (3, &[1, 0, 1], &[1, 1, 0]),
        CodeRate::R5_6 => (5, &[1, 0, 1, 0, 1], &[1, 1, 0, 1, 0]),
        CodeRate::R7_8 => (7, &[1, 0, 0, 0, 1, 0, 1], &[1, 1, 1, 1, 0, 1, 0]),
    }
}

/// Compute `(x_bit, y_bit)` outputs for state `s` (`0..64`) and input bit `u` (`0` or `1`).
#[inline]
const fn trellis_output(state: u8, input_bit: u8) -> (u8, u8) {
    let reg = state | ((input_bit & 1) << 6);
    let x = (reg & CONV_G1).count_ones() as u8 & 1;
    let y = (reg & CONV_G2).count_ones() as u8 & 1;
    (x, y)
}

/// Encode unpacked input bits (`0`/`1`) with the `K=7` encoder and ETSI puncturing table.
///
/// Appends `tail_zeros` zero bits if requested (e.g. `6` for block termination, `0` for
/// continuous streaming) and returns the number of coded bits written to `out`.
///
/// Validates `*punc_pos` and checks that `out` has enough capacity BEFORE mutating
/// `*state`, `*punc_pos`, or `out`.
#[cfg(any(test, feature = "tx-lab"))]
pub fn conv_encode_punctured(
    rate: CodeRate,
    input_bits: &[u8],
    tail_zeros: usize,
    state: &mut u8,
    punc_pos: &mut usize,
    out: &mut [u8],
) -> DvbtResult<usize> {
    let (period, px, py) = puncture_pattern(rate);
    if *punc_pos >= period {
        return Err(DvbtError::InvalidArg);
    }

    let total = input_bits
        .len()
        .checked_add(tail_zeros)
        .ok_or(DvbtError::InvalidArg)?;

    // Pre-compute required output bits without mutating encoder state.
    let mut per_period = 0usize;
    let mut k = 0usize;
    while k < period {
        if px[k] != 0 {
            per_period += 1;
        }
        if py[k] != 0 {
            per_period += 1;
        }
        k += 1;
    }
    let full = total / period;
    let rem = total % period;
    let mut needed = full
        .checked_mul(per_period)
        .ok_or(DvbtError::InvalidArg)?;
    let mut p_scan = *punc_pos;
    let mut r = 0usize;
    while r < rem {
        if px[p_scan] != 0 {
            needed += 1;
        }
        if py[p_scan] != 0 {
            needed += 1;
        }
        p_scan = if p_scan + 1 == period { 0 } else { p_scan + 1 };
        r += 1;
    }
    if out.len() < needed {
        return Err(DvbtError::InvalidArg);
    }

    let mut written = 0usize;
    let mut idx = 0usize;
    while idx < total {
        let u = if idx < input_bits.len() { input_bits[idx] & 1 } else { 0 };
        let (x, y) = trellis_output(*state, u);
        *state = ((*state >> 1) | (u << 5)) & 0x3F;
        let p = *punc_pos;
        if px[p] != 0 {
            out[written] = x;
            written += 1;
        }
        if py[p] != 0 {
            out[written] = y;
            written += 1;
        }
        *punc_pos = if p + 1 == period { 0 } else { p + 1 };
        idx += 1;
    }
    Ok(written)
}

/// Streaming soft-decision punctured Viterbi decoder (`K=7`, `64` states, ~1.6 KiB footprint).
///
/// LLR sign convention: positive = bit `0`, negative = bit `1`, `0` = punctured/erasure.
pub struct ViterbiDecoder {
    rate: CodeRate,
    pm: [i32; CONV_STATES],
    tb_bits: [u64; VITERBI_TRACEBACK_DEPTH],
    tb_head: usize,
    steps: usize,
    punc_pos: usize,
    pending_x: Option<i16>,
    awaiting_y: bool,
}

impl ViterbiDecoder {
    /// Initialise a decoder for `rate`, starting from known state `0` when `known_zero_start`
    /// is true (or equal metrics across all 64 states for mid-stream acquisition).
    pub fn new(rate: CodeRate, known_zero_start: bool) -> Self {
        let mut pm = [0i32; CONV_STATES];
        if known_zero_start {
            pm.fill(-1_000_000);
            pm[0] = 0;
        }
        Self {
            rate,
            pm,
            tb_bits: [0u64; VITERBI_TRACEBACK_DEPTH],
            tb_head: 0,
            steps: 0,
            punc_pos: 0,
            pending_x: None,
            awaiting_y: false,
        }
    }

    /// Reset decoder metrics and traceback ring.
    pub fn reset(&mut self, known_zero_start: bool) {
        if known_zero_start {
            self.pm.fill(-1_000_000);
            self.pm[0] = 0;
        } else {
            self.pm.fill(0);
        }
        self.tb_bits = [0u64; VITERBI_TRACEBACK_DEPTH];
        self.tb_head = 0;
        self.steps = 0;
        self.punc_pos = 0;
        self.pending_x = None;
        self.awaiting_y = false;
    }

    /// Perform one ACS (add-compare-select) trellis step for soft branch `(sx, sy)`.
    ///
    /// Returns `Some(decoded_bit)` once the traceback window is full.
    pub fn step_branch(&mut self, sx: i16, sy: i16) -> Option<u8> {
        let sx = sx as i32;
        let sy = sy as i32;
        let mut next_pm = [0i32; CONV_STATES];
        let mut surv_mask = 0u64;

        // Destination state `next = ((prev >> 1) | (u << 5)) & 0x3F`.
        // Predecessors of `next`: `prev0 = (next << 1) & 0x3F` and `prev1 = prev0 | 1`.
        // Input bit is `u = (next >> 5) & 1`.
        let mut next = 0usize;
        while next < CONV_STATES {
            let u = ((next >> 5) & 1) as u8;
            let p0 = (next << 1) & 0x3F;
            let p1 = p0 | 1;

            let (x0, y0) = trellis_output(p0 as u8, u);
            let (x1, y1) = trellis_output(p1 as u8, u);

            let bm0 = (if x0 == 0 { sx } else { -sx }) + (if y0 == 0 { sy } else { -sy });
            let bm1 = (if x1 == 0 { sx } else { -sx }) + (if y1 == 0 { sy } else { -sy });

            let m0 = self.pm[p0].saturating_add(bm0);
            let m1 = self.pm[p1].saturating_add(bm1);

            if m1 > m0 {
                next_pm[next] = m1;
                surv_mask |= 1u64 << next;
            } else {
                next_pm[next] = m0;
            }
            next += 1;
        }

        // Periodic renormalisation prevents i32 overflow on continuous streams.
        let mut max_m = next_pm[0];
        let mut s = 1usize;
        while s < CONV_STATES {
            if next_pm[s] > max_m {
                max_m = next_pm[s];
            }
            s += 1;
        }
        if max_m > 100_000 || max_m < -100_000 {
            for m in next_pm.iter_mut() {
                *m -= max_m;
            }
        }
        self.pm = next_pm;

        self.tb_bits[self.tb_head] = surv_mask;
        self.tb_head += 1;
        if self.tb_head == VITERBI_TRACEBACK_DEPTH {
            self.tb_head = 0;
        }
        self.steps += 1;

        if self.steps >= VITERBI_TRACEBACK_DEPTH {
            let mut st = self.best_state();
            let mut idx = self.tb_head;
            let mut k = 0usize;
            while k < VITERBI_TRACEBACK_DEPTH - 1 {
                idx = if idx == 0 { VITERBI_TRACEBACK_DEPTH - 1 } else { idx - 1 };
                let lsb = ((self.tb_bits[idx] >> st) & 1) as usize;
                st = ((st << 1) & 0x3F) | lsb;
                k += 1;
            }
            // Input bit emitted at the tail step is bit 5 of `st`.
            Some(((st >> 5) & 1) as u8)
        } else {
            None
        }
    }

    /// Feed a slice of punctured soft LLRs (`i16`, positive = `0`, negative = `1`).
    ///
    /// Returns the number of decoded info bits appended to `out`.
    pub fn push_llrs(&mut self, llrs: &[i16], out: &mut [u8]) -> usize {
        let (period, px, py) = puncture_pattern(self.rate);
        let mut written = 0usize;
        let mut i = 0usize;
        while i < llrs.len() {
            let p = self.punc_pos;
            if !self.awaiting_y {
                if px[p] != 0 {
                    self.pending_x = Some(llrs[i]);
                    i += 1;
                } else {
                    self.pending_x = Some(0);
                }
                self.awaiting_y = true;
            }
            if self.awaiting_y {
                let sy = if py[p] != 0 {
                    if i >= llrs.len() {
                        break;
                    }
                    let v = llrs[i];
                    i += 1;
                    v
                } else {
                    0
                };
                let sx = self.pending_x.unwrap_or(0);
                self.pending_x = None;
                self.awaiting_y = false;
                self.punc_pos = if p + 1 == period { 0 } else { p + 1 };
                if let Some(bit) = self.step_branch(sx, sy) {
                    if written < out.len() {
                        out[written] = bit;
                        written += 1;
                    }
                }
            }
        }
        written
    }

    /// Drain remaining decoded bits from the traceback ring at end of a finite block.
    ///
    /// If `terminated_zero` is true, traces back from trellis state `0`; otherwise selects
    /// the highest-metric state. Returns the number of bits written to `out`.
    pub fn flush(&mut self, terminated_zero: bool, out: &mut [u8]) -> usize {
        let avail = if self.steps < VITERBI_TRACEBACK_DEPTH {
            self.steps
        } else {
            VITERBI_TRACEBACK_DEPTH - 1
        };
        if avail == 0 {
            return 0;
        }
        let end_state = if terminated_zero { 0 } else { self.best_state() };
        let mut st = end_state;
        let mut idx = self.tb_head;
        let mut k = 0usize;
        // Trace backward, storing in reverse order into `out[..count]`.
        let count = avail.min(out.len());
        while k < avail {
            idx = if idx == 0 { VITERBI_TRACEBACK_DEPTH - 1 } else { idx - 1 };
            let bit = ((st >> 5) & 1) as u8;
            if k < count {
                out[count - 1 - k] = bit;
            }
            let lsb = ((self.tb_bits[idx] >> st) & 1) as usize;
            st = ((st << 1) & 0x3F) | lsb;
            k += 1;
        }
        self.steps = 0;
        count
    }

    #[inline]
    fn best_state(&self) -> usize {
        let mut best_s = 0usize;
        let mut best_m = self.pm[0];
        let mut s = 1usize;
        while s < CONV_STATES {
            if self.pm[s] > best_m {
                best_m = self.pm[s];
                best_s = s;
            }
            s += 1;
        }
        best_s
    }
}

/// Convert normalised `f32` soft LLRs into clamped `i16` values suitable for [`ViterbiDecoder`].
#[inline]
pub fn quantise_llr(llr: f32, scale: f32) -> i16 {
    let v = llr * scale;
    if v > 255.0 {
        255
    } else if v < -255.0 {
        -255
    } else {
        v as i16
    }
}
