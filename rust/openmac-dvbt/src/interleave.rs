//! DVB-T outer Forney byte interleaver, inner bit interleaver, and `2K`/`8K` symbol interleaver.
//!
//! All state buffers are caller-supplied so this module performs zero heap allocation
//! and keeps stack usage well below 3 KiB even on ESP32-S3.

use crate::band::{Constellation, DvbtMode};
use crate::{DvbtError, DvbtResult};

/// Forney convolutional byte-interleaver branch count (`I = 12`).
pub const FORNEY_I: usize = 12;

/// Forney convolutional byte-interleaver depth increment (`M = 17`, `I * M = 204`).
pub const FORNEY_M: usize = 17;

/// Total delay-line bytes required for a Forney `(I=12, M=17)` interleaver or deinterleaver:
/// `sum_{j=0}^{11} j * 17 = 66 * 17 = 1122` bytes.
pub const FORNEY_BUF_LEN: usize = 1122;

/// End-to-end byte latency of the paired Forney interleaver + deinterleaver (`11 * 204 = 2244`).
pub const FORNEY_TOTAL_DELAY: usize = (FORNEY_I - 1) * FORNEY_M * FORNEY_I;

/// Inner bit-interleaver block length per sub-stream (`126` bits, ETSI EN 300 744 §4.3.4.1).
pub const BIT_INTERLEAVER_BLOCK: usize = 126;

/// Cyclic shifts `H_e(w) = (w + SHIFT[e]) mod 126` for inner bit interleavers `I_0..I_5`.
const BIT_INTERLEAVER_SHIFTS: [usize; 6] = [0, 63, 105, 42, 21, 84];

/// Starting byte offset of branch `j` (`0..12`) inside a `FORNEY_BUF_LEN` buffer.
#[inline]
const fn branch_offset(branch: usize, tx: bool) -> usize {
    // Branch delays: TX = j * M; RX = (11 - j) * M.
    let mut off = 0usize;
    let mut k = 0usize;
    while k < branch {
        let len = if tx { k * FORNEY_M } else { (FORNEY_I - 1 - k) * FORNEY_M };
        off += len;
        k += 1;
    }
    off
}

/// Branch delay length in bytes (`0, 17, ..., 187` for TX; `187, ..., 17, 0` for RX).
#[inline]
const fn branch_len(branch: usize, tx: bool) -> usize {
    if tx {
        branch * FORNEY_M
    } else {
        (FORNEY_I - 1 - branch) * FORNEY_M
    }
}

/// Convolutional Forney byte interleaver (`I = 12, M = 17`, ETSI EN 300 744 §4.3.1).
///
/// Uses a caller-supplied `&mut [u8; FORNEY_BUF_LEN]` (`1122` bytes) with zero heap usage.
#[cfg(any(test, feature = "tx-lab"))]
pub struct ForneyInterleaver<'a> {
    buf: &'a mut [u8; FORNEY_BUF_LEN],
    head: [usize; FORNEY_I],
    branch: usize,
}

#[cfg(any(test, feature = "tx-lab"))]
impl<'a> ForneyInterleaver<'a> {
    /// Wrap and zero-initialise a caller-supplied `1122`-byte delay buffer.
    pub fn new(buf: &'a mut [u8; FORNEY_BUF_LEN]) -> Self {
        buf.fill(0);
        Self {
            buf,
            head: [0; FORNEY_I],
            branch: 0,
        }
    }

    /// Clear delay lines and reset branch commutator to branch `0` (sync byte branch).
    pub fn reset(&mut self) {
        self.buf.fill(0);
        self.head = [0; FORNEY_I];
        self.branch = 0;
    }

    /// Push one byte into the interleaver and return the interleaved output byte.
    #[inline]
    pub fn push_byte(&mut self, input: u8) -> u8 {
        let j = self.branch;
        let len = branch_len(j, true);
        let out = if len == 0 {
            input
        } else {
            let base = branch_offset(j, true);
            let idx = base + self.head[j];
            let old = self.buf[idx];
            self.buf[idx] = input;
            let mut next = self.head[j] + 1;
            if next == len {
                next = 0;
            }
            self.head[j] = next;
            old
        };
        self.branch += 1;
        if self.branch == FORNEY_I {
            self.branch = 0;
        }
        out
    }

    /// Interleave a slice in place.
    pub fn process_in_place(&mut self, data: &mut [u8]) {
        for b in data.iter_mut() {
            *b = self.push_byte(*b);
        }
    }
}

/// Convolutional Forney byte deinterleaver (`I = 12, M = 17`, ETSI EN 300 744 §4.3.1).
///
/// Uses a caller-supplied `&mut [u8; FORNEY_BUF_LEN]` (`1122` bytes) with zero heap usage.
pub struct ForneyDeinterleaver<'a> {
    buf: &'a mut [u8; FORNEY_BUF_LEN],
    head: [usize; FORNEY_I],
    branch: usize,
}

impl<'a> ForneyDeinterleaver<'a> {
    /// Wrap and zero-initialise a caller-supplied `1122`-byte delay buffer.
    pub fn new(buf: &'a mut [u8; FORNEY_BUF_LEN]) -> Self {
        buf.fill(0);
        Self {
            buf,
            head: [0; FORNEY_I],
            branch: 0,
        }
    }

    /// Clear delay lines and reset branch commutator to branch `0`.
    pub fn reset(&mut self) {
        self.buf.fill(0);
        self.head = [0; FORNEY_I];
        self.branch = 0;
    }

    /// Re-synchronise the commutator so the next byte enters branch `0` (sync byte `0x47`/`0xB8`).
    #[inline]
    pub fn sync_to_branch0(&mut self) {
        self.branch = 0;
    }

    /// Current branch index (`0..12`).
    #[inline]
    pub const fn branch(&self) -> usize {
        self.branch
    }

    /// Push one interleaved byte and return the deinterleaved output byte.
    #[inline]
    pub fn push_byte(&mut self, input: u8) -> u8 {
        let j = self.branch;
        let len = branch_len(j, false);
        let out = if len == 0 {
            input
        } else {
            let base = branch_offset(j, false);
            let idx = base + self.head[j];
            let old = self.buf[idx];
            self.buf[idx] = input;
            let mut next = self.head[j] + 1;
            if next == len {
                next = 0;
            }
            self.head[j] = next;
            old
        };
        self.branch += 1;
        if self.branch == FORNEY_I {
            self.branch = 0;
        }
        out
    }

    /// Deinterleave a slice in place.
    pub fn process_in_place(&mut self, data: &mut [u8]) {
        for b in data.iter_mut() {
            *b = self.push_byte(*b);
        }
    }
}

/// Non-hierarchical inner demux mapping `m = di mod v` -> sub-stream `e` (ETSI EN 300 744 §4.3.4.1).
#[inline]
const fn demux_substream(v: usize, m: usize) -> usize {
    let half = v / 2;
    (m % half) * 2 + (m / half)
}

/// Inner bit interleaver (ETSI EN 300 744 §4.3.4.1) operating on complete `126 * v`-bit blocks.
///
/// Input and output hold unpacked bits (`0` or `1` per byte). Length must be a multiple of
/// `126 * constellation.bits_per_symbol()`.
#[cfg(any(test, feature = "tx-lab"))]
pub fn bit_interleave(
    constellation: Constellation,
    input: &[u8],
    output: &mut [u8],
) -> DvbtResult<()> {
    let v = constellation.bits_per_symbol();
    let block = BIT_INTERLEAVER_BLOCK * v;
    if input.len() != output.len() || input.len() % block != 0 {
        return Err(DvbtError::InvalidArg);
    }

    let mut base = 0;
    while base < input.len() {
        let mut w = 0;
        while w < BIT_INTERLEAVER_BLOCK {
            let mut m = 0;
            while m < v {
                let e = demux_substream(v, m);
                let src_t = (w + BIT_INTERLEAVER_SHIFTS[e]) % BIT_INTERLEAVER_BLOCK;
                // Find demux position m_src mapping to sub-stream e.
                let src_idx = base + src_t * v + m;
                output[base + w * v + e] = input[src_idx] & 1;
                m += 1;
            }
            w += 1;
        }
        base += block;
    }
    Ok(())
}

/// Inner bit deinterleaver for soft LLRs (exact inverse of [`bit_interleave`]).
///
/// Input holds symbol-deinterleaved LLRs grouped `v` bits per carrier (`y_0..y_{v-1}`).
/// Length must be a multiple of `126 * constellation.bits_per_symbol()`.
pub fn bit_deinterleave_llrs<T: Copy>(
    constellation: Constellation,
    input: &[T],
    output: &mut [T],
) -> DvbtResult<()> {
    let v = constellation.bits_per_symbol();
    let block = BIT_INTERLEAVER_BLOCK * v;
    if input.len() != output.len() || input.len() % block != 0 {
        return Err(DvbtError::InvalidArg);
    }

    let mut base = 0;
    while base < input.len() {
        let mut w = 0;
        while w < BIT_INTERLEAVER_BLOCK {
            let mut m = 0;
            while m < v {
                let e = demux_substream(v, m);
                let dst_t = (w + BIT_INTERLEAVER_SHIFTS[e]) % BIT_INTERLEAVER_BLOCK;
                output[base + dst_t * v + m] = input[base + w * v + e];
                m += 1;
            }
            w += 1;
        }
        base += block;
    }
    Ok(())
}

/// Zero-allocation iterator generating the ETSI EN 300 744 §4.3.4.2 symbol permutation `H(q)`.
///
/// Yields exactly `1512` unique values in `0..1512` for `2K` mode and `6048` unique values
/// in `0..6048` for `8K` mode.
#[derive(Debug, Clone, Copy)]
pub struct SymbolPermIter {
    mode: DvbtMode,
    i: usize,
    rp: u16,
}

impl SymbolPermIter {
    /// Start iterating `H(q)` from `q = 0` for the given transmission mode.
    #[inline]
    pub const fn new(mode: DvbtMode) -> Self {
        Self { mode, i: 0, rp: 0 }
    }
}

impl Iterator for SymbolPermIter {
    type Item = usize;

    fn next(&mut self) -> Option<Self::Item> {
        let (m_max, n_max, nr_minus_1) = match self.mode {
            DvbtMode::Mode2k => (2048usize, 1512usize, 10usize),
            DvbtMode::Mode8k => (8192usize, 6048usize, 12usize),
        };
        while self.i < m_max {
            let idx = self.i;
            self.i += 1;

            let rp = if idx <= 1 {
                0u16
            } else if idx == 2 {
                1u16
            } else {
                let prev = self.rp;
                let fb = match self.mode {
                    DvbtMode::Mode2k => ((prev >> 0) ^ (prev >> 3)) & 1,
                    DvbtMode::Mode8k => {
                        ((prev >> 0) ^ (prev >> 1) ^ (prev >> 4) ^ (prev >> 6)) & 1
                    }
                };
                (prev >> 1) | (fb << (nr_minus_1 - 1))
            };
            self.rp = rp;

            let ri = match self.mode {
                DvbtMode::Mode2k => permute_2k(rp),
                DvbtMode::Mode8k => permute_8k(rp),
            };
            let h = ((idx & 1) << nr_minus_1) | (ri as usize);
            if h < n_max {
                return Some(h);
            }
        }
        None
    }
}

/// 2K bit permutation table (ETSI EN 300 744 Table 3a): `R'_i` bit -> `R_i` bit.
#[inline]
const fn permute_2k(rp: u16) -> u16 {
    const MAP: [u8; 10] = [4, 3, 9, 6, 2, 8, 1, 5, 7, 0];
    let mut r = 0u16;
    let mut b = 0usize;
    while b < 10 {
        if ((rp >> b) & 1) != 0 {
            r |= 1 << MAP[b];
        }
        b += 1;
    }
    r
}

/// 8K bit permutation table (ETSI EN 300 744 Table 3b): `R'_i` bit -> `R_i` bit.
#[inline]
const fn permute_8k(rp: u16) -> u16 {
    const MAP: [u8; 12] = [7, 1, 4, 2, 9, 6, 8, 10, 0, 3, 11, 5];
    let mut r = 0u16;
    let mut b = 0usize;
    while b < 12 {
        if ((rp >> b) & 1) != 0 {
            r |= 1 << MAP[b];
        }
        b += 1;
    }
    r
}

/// Interleave one OFDM symbol of `N_max` data words (`1512` for 2K, `6048` for 8K).
///
/// Even symbols (`sym_idx & 1 == 0`): `output[H(q)] = input[q]`.
/// Odd symbols (`sym_idx & 1 == 1`): `output[q] = input[H(q)]`.
#[cfg(any(test, feature = "tx-lab"))]
pub fn symbol_interleave<T: Copy>(
    mode: DvbtMode,
    sym_idx: usize,
    input: &[T],
    output: &mut [T],
) -> DvbtResult<()> {
    let n = mode.data_carriers();
    if input.len() != n || output.len() != n {
        return Err(DvbtError::InvalidArg);
    }
    let odd = (sym_idx & 1) != 0;
    for (q, h) in SymbolPermIter::new(mode).enumerate() {
        if odd {
            output[q] = input[h];
        } else {
            output[h] = input[q];
        }
    }
    Ok(())
}

/// Deinterleave one OFDM symbol of `N_max` data words (or grouped LLR vectors).
///
/// Even symbols (`sym_idx & 1 == 0`): `output[q] = input[H(q)]`.
/// Odd symbols (`sym_idx & 1 == 1`): `output[H(q)] = input[q]`.
pub fn symbol_deinterleave<T: Copy>(
    mode: DvbtMode,
    sym_idx: usize,
    input: &[T],
    output: &mut [T],
) -> DvbtResult<()> {
    let n = mode.data_carriers();
    if input.len() != n || output.len() != n {
        return Err(DvbtError::InvalidArg);
    }
    let odd = (sym_idx & 1) != 0;
    for (q, h) in SymbolPermIter::new(mode).enumerate() {
        if odd {
            output[h] = input[q];
        } else {
            output[q] = input[h];
        }
    }
    Ok(())
}

/// Deinterleave flat carrier-grouped LLRs (`data_carriers * v` elements) across one OFDM symbol.
pub fn symbol_deinterleave_llrs<T: Copy>(
    mode: DvbtMode,
    constellation: Constellation,
    sym_idx: usize,
    input: &[T],
    output: &mut [T],
) -> DvbtResult<()> {
    let n = mode.data_carriers();
    let v = constellation.bits_per_symbol();
    if input.len() != n * v || output.len() != n * v {
        return Err(DvbtError::InvalidArg);
    }
    let odd = (sym_idx & 1) != 0;
    for (q, h) in SymbolPermIter::new(mode).enumerate() {
        let (src, dst) = if odd { (q * v, h * v) } else { (h * v, q * v) };
        output[dst..dst + v].copy_from_slice(&input[src..src + v]);
    }
    Ok(())
}
