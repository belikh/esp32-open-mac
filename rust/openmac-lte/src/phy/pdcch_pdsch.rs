//! 3GPP TS 36.211 / 36.212 / 36.213 downlink control and shared channels:
//! - `PCFICH` (`CFI = 1..=3`) encoder & decoder
//! - `PHICH` REG reservation helper
//! - `PDCCH` REG/CCE interleaver & blind decoder (`DCI 1A` and `DCI 1C`)
//! - `PDSCH` QPSK / 16QAM soft LLR demapper (1-port MRC, 2-port SFBC & 4-port SFBC-FSTD),
//!   PRB extractor, Turbo decoder, and CRC-24A verifier
//! - Test/loopback helpers [`encode_dl_sib_subframe`] and [`encode_dl_sib_subframe_ports`] for
//!   bit-exact full-IQ subframe roundtrips.

use crate::phy::crs::{
    atan2_f32, crs_c_init, crs_v_offset, estimate_subframe_channel, generate_crs_symbols,
    is_crs_re, ChannelMetrics, GoldSeq, N_RB_MAX_DL,
};
use crate::phy::fft::{ofdm_demod_symbol_iq16, ofdm_mod_symbol, CyclicPrefix, N_SC_RB};
use crate::phy::math::{
    abs_f32, clamp_f32, log10_f32, max_f32, sqrt_f32, Complex32, INV_SQRT2,
};
use crate::phy::pbch::Mib;
use crate::phy::turbo::{
    crc24a_bits, rate_dematch_turbo, rate_match_turbo, select_code_block_size, turbo_decode,
    turbo_encode, TurboConfig, TurboScratch,
};
use crate::phy::viterbi::{
    crc16_bits, rate_dematch_cc, rate_match_cc, tbcc_decode_viterbi, tbcc_encode, CC_INTERCOL_PERM,
    CC_SUBBLOCK_COLS,
};
use crate::{Iq16, LteError, LteResult};

/// System Information RNTI (3GPP TS 36.321 Table 7.1-1).
pub const SI_RNTI: u16 = 0xffff;
/// Paging RNTI.
pub const P_RNTI: u16 = 0xfffe;

/// TS 36.212 Table 5.3.4-1 32-bit CFI codewords (MSB-first).
pub const CFI_CODEWORDS: [u32; 3] = [0x6db6_db6d, 0xb6db_6db6, 0xdb6d_b6db];

/// TS 36.213 Table 7.1.7.2.3-1 Transport Block Sizes (bits) for DCI format 1C (`I_TBS = 0..=31`).
pub const DCI_1C_TBS_TABLE: [u16; 32] = [
    40, 56, 72, 120, 136, 144, 176, 208, 224, 256, 280, 296, 328, 336, 392, 488, 552, 600, 632,
    696, 776, 840, 904, 1000, 1064, 1128, 1224, 1288, 1384, 1480, 1608, 1736,
];

/// TS 36.213 Table 7.1.7.2.1-1 subset for `N_PRB = 6` (`I_TBS = 0..=10`, covering QPSK SIBs).
pub const TBS_NPRB6_TABLE: [u16; 11] = [152, 176, 208, 256, 328, 376, 440, 504, 568, 616, 680];

/// Ambiguous DCI payload lengths padded by 1 zero bit (TS 36.212 Table 5.3.3.1.2-1).
const AMBIGUOUS_DCI_SIZES: [usize; 10] = [12, 14, 16, 20, 24, 26, 32, 40, 44, 56];

/// Normalisation constant `1 / sqrt(10)` for 16QAM (TS 36.211 §7.1.3).
const INV_SQRT10: f32 = 0.316_227_76;

/// Supported downlink PDSCH modulation orders.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Modulation {
    Qpsk,
    Qam16,
}

impl Modulation {
    #[inline]
    pub const fn bits_per_symbol(self) -> usize {
        match self {
            Self::Qpsk => 2,
            Self::Qam16 => 4,
        }
    }
}

/// DCI format decoded from PDCCH blind search.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DciFormat {
    Format1A,
    Format1C,
}

/// Decoded Downlink Control Information (`DCI 1A` or `DCI 1C`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DciGrant {
    pub format: DciFormat,
    /// Matched RNTI (`SI_RNTI`, `RA-RNTI`, or `C-RNTI`).
    pub rnti: u16,
    /// Aggregation level (`1`, `2`, `4`, or `8` CCEs).
    pub aggregation: u8,
    /// First CCE index of the PDCCH candidate.
    pub cce_start: u8,
    /// Start PRB index (for localised `1A`) or start VRB index.
    pub prb_start: u8,
    /// Number of allocated PRBs/VRBs (`L_CRBs`).
    pub prb_len: u8,
    /// Distributed VRB flag (`true` for `DCI 1C` and distributed `DCI 1A`).
    pub distributed: bool,
    /// Modulation and Coding Scheme index (`I_MCS`, `0..=31`).
    pub mcs: u8,
    /// HARQ process number (`0..=7`, `0` for `DCI 1C`).
    pub harq_pid: u8,
    /// New Data Indicator (`false` for `DCI 1C`).
    pub ndi: bool,
    /// Redundancy Version (`0..=3`).
    pub rv_idx: u8,
    /// TPC command for PUCCH (`0..=3`, LSB selects `N_PRB = 2` vs `3` for `SI/RA-RNTI` 1A).
    pub tpc: u8,
    /// Gap index for `DCI 1C` on `>= 50 PRB` (`0` = gap 1, `1` = gap 2).
    pub gap_value: u8,
}

impl DciGrant {
    /// Returns the Transport Block Size in bits for `SI-RNTI` / `RA-RNTI` / `DCI 1C` grants.
    pub fn tbs_bits(&self) -> Option<usize> {
        match self.format {
            DciFormat::Format1C => DCI_1C_TBS_TABLE.get(self.mcs as usize).map(|&v| v as usize),
            DciFormat::Format1A => {
                if self.prb_len == 6 && (self.mcs as usize) < TBS_NPRB6_TABLE.len() {
                    Some(TBS_NPRB6_TABLE[self.mcs as usize] as usize)
                } else {
                    DCI_1C_TBS_TABLE.get(self.mcs as usize).map(|&v| v as usize)
                }
            }
        }
    }
}

/// Verified PDSCH transport block metadata returned alongside decoded payload bytes.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct TransportBlockMeta {
    /// Exact payload length in bits (excluding the 24-bit CRC-24A).
    pub bit_len: usize,
    /// Number of bytes written (`(bit_len + 7) / 8`).
    pub byte_len: usize,
    /// Matched RNTI.
    pub rnti: u16,
    /// Redundancy version decoded.
    pub rv_idx: u8,
    /// Modulation used for PDSCH demapping.
    pub modulation: Modulation,
    /// Estimated CRS SNR in dB across the subframe.
    pub snr_db: f32,
}

/// Minimal integer `ceil(log2(n))` for `n >= 1`.
#[inline]
pub const fn ceil_log2(n: usize) -> usize {
    if n <= 1 {
        return 0;
    }
    let mut v = n - 1;
    let mut bits = 0usize;
    while v > 0 {
        bits += 1;
        v >>= 1;
    }
    bits
}

/// Returns `true` if `bits` appears in TS 36.212 Table 5.3.3.1.2-1 ambiguous DCI sizes.
#[inline]
const fn is_ambiguous_dci_size(bits: usize) -> bool {
    let mut i = 0;
    while i < AMBIGUOUS_DCI_SIZES.len() {
        if AMBIGUOUS_DCI_SIZES[i] == bits {
            return true;
        }
        i += 1;
    }
    false
}

/// Returns the FDD DCI format `1A` payload bit length (before CRC-16) for `n_rb_dl`.
pub const fn dci_1a_len_fdd(n_rb_dl: usize) -> usize {
    let riv_bits = ceil_log2(n_rb_dl * (n_rb_dl + 1) / 2);
    let raw = 1 + 1 + riv_bits + 5 + 3 + 1 + 2 + 2;
    if is_ambiguous_dci_size(raw) {
        raw + 1
    } else {
        raw
    }
}

/// Returns the DCI format `1C` payload bit length (before CRC-16) for `n_rb_dl`.
pub const fn dci_1c_len(n_rb_dl: usize) -> usize {
    let n_rb_step = if n_rb_dl >= 50 { 4 } else { 2 };
    let n_vrb_gap = if n_rb_dl < 50 {
        match n_rb_dl {
            6 => 6,
            15 => 12,
            25 => 24,
            _ => (n_rb_dl / 2) * 2,
        }
    } else {
        match n_rb_dl {
            50 => 48,
            75 => 64,
            100 => 96,
            _ => (n_rb_dl / 4) * 4,
        }
    };
    let units = n_vrb_gap / n_rb_step;
    let gap_flag = if n_rb_dl >= 50 { 1 } else { 0 };
    let riv_bits = ceil_log2(units * (units + 1) / 2);
    let raw = gap_flag + riv_bits + 5;
    if is_ambiguous_dci_size(raw) {
        raw + 1
    } else {
        raw
    }
}

/// Encodes Resource Indication Value (`RIV`) per TS 36.213 §7.1.6.3 (`1 <= l_crbs <= n_rb_dl`).
pub const fn encode_riv(n_rb_dl: usize, rb_start: usize, l_crbs: usize) -> usize {
    if l_crbs - 1 <= n_rb_dl / 2 {
        n_rb_dl * (l_crbs - 1) + rb_start
    } else {
        n_rb_dl * (n_rb_dl - l_crbs + 1) + (n_rb_dl - 1 - rb_start)
    }
}

/// Decodes Resource Indication Value (`RIV`) into `(rb_start, l_crbs)`.
pub fn decode_riv(n_rb_dl: usize, riv: usize) -> LteResult<(usize, usize)> {
    if n_rb_dl == 0 {
        return Err(LteError::InvalidArg);
    }
    let max_riv = n_rb_dl * (n_rb_dl + 1) / 2;
    if riv >= max_riv {
        return Err(LteError::ParseError);
    }
    let q = riv / n_rb_dl;
    let r = riv % n_rb_dl;
    let (rb_start, l_crbs) = if q + r < n_rb_dl {
        (r, q + 1)
    } else {
        (n_rb_dl - 1 - r, n_rb_dl - q + 1)
    };
    if l_crbs == 0 || rb_start + l_crbs > n_rb_dl {
        return Err(LteError::ParseError);
    }
    Ok((rb_start, l_crbs))
}

/// Converts CFI (`1..=3`) to number of control OFDM symbols per TS 36.211 Table 6.7-1.
#[inline]
pub const fn cfi_to_ctrl_symbols(cfi: u8, n_rb_dl: usize) -> usize {
    if n_rb_dl <= 10 {
        (cfi as usize) + 1
    } else {
        cfi as usize
    }
}

/// Computes the 4 starting subcarriers of PCFICH REGs in symbol `0` (TS 36.211 §6.7.4).
pub fn pcfich_reg_starts(pci: u16, n_rb_dl: usize) -> [usize; 4] {
    let n_sc = n_rb_dl * N_SC_RB;
    let k_bar = (N_SC_RB / 2) * ((pci as usize) % (2 * n_rb_dl));
    let mut out = [0usize; 4];
    for (i, dst) in out.iter_mut().enumerate() {
        *dst = (k_bar + ((i * n_rb_dl) / 2) * (N_SC_RB / 2)) % n_sc;
    }
    out
}

/// Checks whether `(sym_in_slot0, k_start)` is one of the 4 PCFICH REGs.
#[inline]
fn is_pcfich_reg(pci: u16, n_rb_dl: usize, sym: usize, k_start: usize) -> bool {
    if sym != 0 {
        return false;
    }
    let regs = pcfich_reg_starts(pci, n_rb_dl);
    let mut i = 0;
    while i < 4 {
        if regs[i] == k_start {
            return true;
        }
        i += 1;
    }
    false
}

/// Computes `c_init` for PCFICH scrambling (TS 36.211 §6.7.1).
#[inline]
pub const fn pcfich_c_init(pci: u16, subframe_idx: u8) -> u32 {
    let slot_half = subframe_idx as u32;
    let nid = pci as u32;
    (slot_half + 1) * (2 * nid + 1) * 512 + nid
}

/// Encodes `cfi` (`1..=3`) into `16` QPSK modulation symbols for PCFICH.
pub fn encode_pcfich_symbols(
    cfi: u8,
    pci: u16,
    subframe_idx: u8,
    out_syms: &mut [Complex32; 16],
) -> LteResult<()> {
    if !(1..=3).contains(&cfi) {
        return Err(LteError::InvalidArg);
    }
    let cw = CFI_CODEWORDS[(cfi - 1) as usize];
    let mut gold = GoldSeq::new(pcfich_c_init(pci, subframe_idx));
    for (i, dst) in out_syms.iter_mut().enumerate() {
        let b0 = (((cw >> (31 - 2 * i)) & 1) as u8) ^ gold.next_bit();
        let b1 = (((cw >> (30 - 2 * i)) & 1) as u8) ^ gold.next_bit();
        *dst = Complex32::new(
            INV_SQRT2 * (1.0 - 2.0 * (b0 as f32)),
            INV_SQRT2 * (1.0 - 2.0 * (b1 as f32)),
        );
    }
    Ok(())
}

/// Coherence threshold matching `crs.rs` for timing-offset phase-slope compensation.
const TIMING_SLOPE_COHERENCE_MIN: f32 = 0.35;

/// FFT bin coordinate relative to DC (`bin 0`), skipping the null DC subcarrier.
#[inline]
const fn rel_fft_bin(k: usize, half_sc: usize) -> i32 {
    if k < half_sc {
        (k as i32) - (half_sc as i32)
    } else {
        (k as i32) - (half_sc as i32) + 1
    }
}

/// Estimates residual time-direction phase delta across `last_crs` symbols from `h0_sym0`
/// and `h0_last` (matches `pbch.rs::estimate_time_phase_delta` for arbitrary bandwidths).
fn estimate_time_phase_delta_slice(h_sym0: &[Complex32], h_last: &[Complex32]) -> f32 {
    let n_sc = h_sym0.len().min(h_last.len());
    if n_sc <= 6 {
        return 0.0;
    }
    let mut d_time = Complex32::ZERO;
    let mut p_time = 0.0f32;
    for k in 3..(n_sc - 3) {
        d_time += h_last[k] * h_sym0[k].conj();
        p_time += 0.5 * (h_sym0[k].norm_sq() + h_last[k].norm_sq());
    }
    let mag = d_time.norm();
    if p_time > 1.0e-12 && mag > TIMING_SLOPE_COHERENCE_MIN * p_time {
        atan2_f32(d_time.im, d_time.re)
    } else {
        0.0
    }
}

/// Combines per-port CRS [`ChannelMetrics`] using `weights` (e.g. `[2.0, 2.0, 1.0, 1.0]` for
/// 4-port LTE subframes where ports `0/1` carry twice as many CRS symbols as ports `2/3`).
fn combine_channel_metrics(metrics: &[ChannelMetrics], weights: &[f32]) -> ChannelMetrics {
    let mut r_acc = 0.0f32;
    let mut n_acc = 0.0f32;
    let mut w_sum = 0.0f32;
    for (m, &w) in metrics.iter().zip(weights.iter()) {
        r_acc += m.rsrp_lin * w;
        n_acc += m.noise_var * w;
        w_sum += w;
    }
    let inv_w = 1.0 / max_f32(w_sum, 1.0e-6);
    let rsrp_lin = max_f32(r_acc * inv_w, 1.0e-9);
    let noise_var = max_f32(n_acc * inv_w, 1.0e-7);
    ChannelMetrics {
        rsrp_lin,
        rsrp_db: 10.0 * log10_f32(rsrp_lin),
        noise_var,
        snr_db: 10.0 * log10_f32(rsrp_lin / noise_var),
    }
}

/// Streaming `O(1)`-stack least-squares CRS channel estimator for a single `(slot_idx, sym_in_slot, port)`.
///
/// Mirrors `crs.rs::estimate_symbol_channel_freq` and `estimate_crs_metrics_sym` (including
/// timing-offset phase-slope removal, DC-gap-aware linear interpolation, and flat edge hold)
/// without allocating an `N_SC`-element buffer on the stack.
#[derive(Clone, Copy)]
struct CrsSymEstimator {
    pci: u16,
    slot_idx: u8,
    sym_in_slot: u8,
    cp: CyclicPrefix,
    n_rb_dl: usize,
    k_off: usize,
    half_sc: usize,
    n_crs: usize,
    theta_bin: f32,
    use_slope: bool,
    metrics: ChannelMetrics,
    cur_m: usize,
    cur_h_derot: Complex32,
    next_h_derot: Complex32,
    gold: GoldSeq,
}

impl CrsSymEstimator {
    #[inline(never)]
    fn new(
        rx_sym: &[Complex32],
        pci: u16,
        slot_idx: u8,
        sym_in_slot: u8,
        port: u8,
        cp: CyclicPrefix,
        n_rb_dl: usize,
    ) -> LteResult<Self> {
        let v = crs_v_offset(port, slot_idx, sym_in_slot, cp).ok_or(LteError::InvalidArg)?;
        if n_rb_dl == 0 || n_rb_dl > N_RB_MAX_DL {
            return Err(LteError::InvalidArg);
        }
        let n_sc = n_rb_dl * N_SC_RB;
        if rx_sym.len() < n_sc {
            return Err(LteError::BufferTooShort);
        }
        let n_crs = 2 * n_rb_dl;
        let k_off = (v + (pci as usize % 6)) % 6;
        let half_sc = n_rb_dl * (N_SC_RB / 2);
        let c_init = crs_c_init(pci, slot_idx, sym_in_slot, cp);
        let skip_len = 2 * (N_RB_MAX_DL - n_rb_dl);

        // Pass 1: estimate raw power and common linear timing-offset phase slope.
        let mut gold = GoldSeq::new(c_init);
        gold.skip(skip_len);
        let mut rsrp_acc = 0.0f32;
        let mut d_sum = Complex32::ZERO;
        let mut pair_pwr = 0.0f32;
        let mut pair_cnt = 0usize;
        let mut prev_k = 0usize;
        let mut prev_h = Complex32::ZERO;
        for m in 0..n_crs {
            let c0 = gold.next_bit() as f32;
            let c1 = gold.next_bit() as f32;
            let r = Complex32::new(INV_SQRT2 * (1.0 - 2.0 * c0), INV_SQRT2 * (1.0 - 2.0 * c1));
            let k = 6 * m + k_off;
            let h_m = rx_sym[k] * r.conj();
            let p = h_m.norm_sq();
            rsrp_acc += p;
            if m > 0 && !(prev_k < half_sc && k >= half_sc) {
                d_sum += h_m * prev_h.conj();
                pair_pwr += 0.5 * (prev_h.norm_sq() + p);
                pair_cnt += 1;
            }
            prev_k = k;
            prev_h = h_m;
        }
        let raw_power = rsrp_acc / (n_crs as f32);
        let d_mag = d_sum.norm();
        let coherent = pair_pwr > 1.0e-12 && d_mag > TIMING_SLOPE_COHERENCE_MIN * pair_pwr;
        let r_step = if coherent {
            d_sum.scale(1.0 / d_mag)
        } else {
            Complex32::ONE
        };
        let theta_bin = if coherent {
            atan2_f32(d_sum.im, d_sum.re) / 6.0
        } else {
            0.0
        };
        let use_slope = abs_f32(theta_bin) >= 1.0e-3;

        // Pass 2: phase-slope-compensated adjacent CRS difference noise variance.
        let mut gold2 = GoldSeq::new(c_init);
        gold2.skip(skip_len);
        let mut diff_acc = 0.0f32;
        prev_k = 0;
        prev_h = Complex32::ZERO;
        for m in 0..n_crs {
            let c0 = gold2.next_bit() as f32;
            let c1 = gold2.next_bit() as f32;
            let r = Complex32::new(INV_SQRT2 * (1.0 - 2.0 * c0), INV_SQRT2 * (1.0 - 2.0 * c1));
            let k = 6 * m + k_off;
            let h_m = rx_sym[k] * r.conj();
            if m > 0 && !(prev_k < half_sc && k >= half_sc) {
                diff_acc += (h_m - prev_h * r_step).norm_sq();
            }
            prev_k = k;
            prev_h = h_m;
        }
        let noise_var = if pair_cnt > 0 {
            max_f32(0.5 * diff_acc / (pair_cnt as f32), 1.0e-7)
        } else {
            1.0e-7
        };
        let rsrp_lin = max_f32(raw_power - noise_var, max_f32(raw_power * 0.01, 1.0e-9));
        let metrics = ChannelMetrics {
            rsrp_lin,
            rsrp_db: 10.0 * log10_f32(rsrp_lin),
            noise_var,
            snr_db: 10.0 * log10_f32(rsrp_lin / noise_var),
        };

        let mut est = Self {
            pci,
            slot_idx,
            sym_in_slot,
            cp,
            n_rb_dl,
            k_off,
            half_sc,
            n_crs,
            theta_bin,
            use_slope,
            metrics,
            cur_m: 0,
            cur_h_derot: Complex32::ZERO,
            next_h_derot: Complex32::ZERO,
            gold: GoldSeq::new(c_init),
        };
        est.reset_cursor(rx_sym);
        Ok(est)
    }

    #[inline]
    fn pull_tone_derot(&mut self, rx_sym: &[Complex32], m: usize) -> Complex32 {
        let c0 = self.gold.next_bit() as f32;
        let c1 = self.gold.next_bit() as f32;
        let r = Complex32::new(INV_SQRT2 * (1.0 - 2.0 * c0), INV_SQRT2 * (1.0 - 2.0 * c1));
        let k = 6 * m + self.k_off;
        let h_raw = rx_sym[k] * r.conj();
        if self.use_slope {
            let bin = rel_fft_bin(k, self.half_sc);
            h_raw * Complex32::from_polar(1.0, -self.theta_bin * (bin as f32))
        } else {
            h_raw
        }
    }

    #[inline]
    fn reset_cursor(&mut self, rx_sym: &[Complex32]) {
        self.gold = GoldSeq::new(crs_c_init(self.pci, self.slot_idx, self.sym_in_slot, self.cp));
        self.gold.skip(2 * (N_RB_MAX_DL - self.n_rb_dl));
        self.cur_m = 0;
        self.cur_h_derot = self.pull_tone_derot(rx_sym, 0);
        self.next_h_derot = if self.n_crs > 1 {
            self.pull_tone_derot(rx_sym, 1)
        } else {
            self.cur_h_derot
        };
    }

    fn estimate_at(&mut self, rx_sym: &[Complex32], k: usize) -> Complex32 {
        if k < 6 * self.cur_m + self.k_off {
            self.reset_cursor(rx_sym);
        }
        let h_derot = if k <= self.k_off {
            self.cur_h_derot
        } else {
            while self.cur_m + 1 < self.n_crs && k >= 6 * (self.cur_m + 1) + self.k_off {
                self.cur_m += 1;
                self.cur_h_derot = self.next_h_derot;
                if self.cur_m + 1 < self.n_crs {
                    self.next_h_derot = self.pull_tone_derot(rx_sym, self.cur_m + 1);
                }
            }
            if self.cur_m + 1 >= self.n_crs {
                self.cur_h_derot
            } else {
                let k_lo = 6 * self.cur_m + self.k_off;
                let k_hi = k_lo + 6;
                let bin_lo = rel_fft_bin(k_lo, self.half_sc);
                let bin_hi = rel_fft_bin(k_hi, self.half_sc);
                let bin_k = rel_fft_bin(k, self.half_sc);
                let alpha = ((bin_k - bin_lo) as f32) / ((bin_hi - bin_lo) as f32);
                self.cur_h_derot + (self.next_h_derot - self.cur_h_derot).scale(alpha)
            }
        };
        if self.use_slope {
            let bin = rel_fft_bin(k, self.half_sc);
            h_derot * Complex32::from_polar(1.0, self.theta_bin * (bin as f32))
        } else {
            h_derot
        }
    }
}

/// Decodes `CFI` (`1..=3`) from `32` soft LLRs via PCFICH descrambling and correlation.
fn finish_pcfich_decode(mut llrs: [f32; 32], pci: u16, subframe_idx: u8) -> u8 {
    let mut gold = GoldSeq::new(pcfich_c_init(pci, subframe_idx));
    for x in llrs.iter_mut() {
        if gold.next_bit() == 1 {
            *x = -*x;
        }
    }

    let mut best_cfi = 1u8;
    let mut best_score = -1.0e30f32;
    for (idx, &cw) in CFI_CODEWORDS.iter().enumerate() {
        let mut score = 0.0f32;
        for (b, &llr) in llrs.iter().enumerate() {
            let bit = (cw >> (31 - b)) & 1;
            score += if bit == 0 { llr } else { -llr };
        }
        if score > best_score {
            best_score = score;
            best_cfi = (idx + 1) as u8;
        }
    }
    best_cfi
}

/// Decodes `CFI` (`1..=3`) from symbol `0` of a demodulated subframe using CRS channel estimates
/// (supports `1`-port MRC and `2`-port SFBC).
pub fn decode_pcfich(
    rx_sym0: &[Complex32],
    h0_sym0: &[Complex32],
    h1_sym0: Option<&[Complex32]>,
    pci: u16,
    subframe_idx: u8,
    n_rb_dl: usize,
    cp: CyclicPrefix,
) -> LteResult<u8> {
    let n_sc = n_rb_dl * N_SC_RB;
    if rx_sym0.len() < n_sc || h0_sym0.len() < n_sc {
        return Err(LteError::BufferTooShort);
    }
    let reg_starts = pcfich_reg_starts(pci, n_rb_dl);
    let mut llrs = [0.0f32; 32];
    let mut bit_idx = 0usize;

    for &k0 in &reg_starts {
        let mut prev_r = Complex32::ZERO;
        let mut prev_h0 = Complex32::ZERO;
        let mut prev_h1 = Complex32::ZERO;
        let mut have_prev = false;

        for off in 0..6usize {
            let k = (k0 + off) % n_sc;
            if is_crs_re(pci, subframe_idx * 2, 0, k, 2, cp) {
                continue;
            }
            if bit_idx >= 32 {
                break;
            }
            let r = rx_sym0[k];
            let h0 = h0_sym0[k];
            if let Some(h1_arr) = h1_sym0 {
                let h1 = h1_arr[k];
                if !have_prev {
                    prev_r = r;
                    prev_h0 = h0;
                    prev_h1 = h1;
                    have_prev = true;
                } else {
                    // TS 36.211 §6.3.4.3 2-port SFBC:
                    //   r0 = (h0*x0 - h1*x1*) / sqrt(2),  r1 = (h0*x1 + h1*x0*) / sqrt(2)
                    let x0 = prev_h0.conj() * prev_r + h1 * r.conj();
                    let x1 = h0.conj() * r - prev_h1 * prev_r.conj();
                    llrs[bit_idx - 2] = x0.re;
                    llrs[bit_idx - 1] = x0.im;
                    llrs[bit_idx] = x1.re;
                    llrs[bit_idx + 1] = x1.im;
                    have_prev = false;
                }
            } else {
                let eq = r * h0.conj();
                llrs[bit_idx] = eq.re;
                llrs[bit_idx + 1] = eq.im;
            }
            bit_idx += 2;
        }
    }

    Ok(finish_pcfich_decode(llrs, pci, subframe_idx))
}

/// Decodes `CFI` (`1..=3`) from symbol `0` using 4-port SFBC-FSTD (`TS 36.211 §6.3.4.3 / §6.7.3`)
/// with CRS estimates for ports `0, 1` on symbol `0` and ports `2, 3` estimated from `rx_sym1`
/// using `O(1)` stack.
#[allow(clippy::too_many_arguments)]
#[inline(never)]
pub fn decode_pcfich_4port(
    rx_sym0: &[Complex32],
    rx_sym1: &[Complex32],
    h0_sym0: &[Complex32],
    h1_sym0: &[Complex32],
    h0_last: Option<&[Complex32]>,
    pci: u16,
    subframe_idx: u8,
    n_rb_dl: usize,
    cp: CyclicPrefix,
) -> LteResult<u8> {
    let n_sc = n_rb_dl * N_SC_RB;
    if rx_sym0.len() < n_sc || rx_sym1.len() < n_sc || h0_sym0.len() < n_sc || h1_sym0.len() < n_sc
    {
        return Err(LteError::BufferTooShort);
    }
    let slot0 = subframe_idx * 2;
    let mut h2_est = CrsSymEstimator::new(rx_sym1, pci, slot0, 1, 2, cp, n_rb_dl)?;
    let mut h3_est = CrsSymEstimator::new(rx_sym1, pci, slot0, 1, 3, cp, n_rb_dl)?;

    let last_crs = cp.symbols_per_slot() - 3;
    let dphi = h0_last
        .map(|last| estimate_time_phase_delta_slice(&h0_sym0[..n_sc], last))
        .unwrap_or(0.0);
    let rot_from_sym1 = if abs_f32(dphi) >= 0.02 {
        Complex32::from_polar(1.0, -dphi / (last_crs as f32))
    } else {
        Complex32::ONE
    };

    let reg_starts = pcfich_reg_starts(pci, n_rb_dl);
    let mut llrs = [0.0f32; 32];
    let mut bit_idx = 0usize;

    for &k0 in &reg_starts {
        let mut prev_r = Complex32::ZERO;
        let mut prev_ha = Complex32::ZERO;
        let mut prev_hb = Complex32::ZERO;
        let mut have_prev = false;
        let mut pair_idx = 0usize;

        for off in 0..6usize {
            let k = (k0 + off) % n_sc;
            if is_crs_re(pci, slot0, 0, k, 4, cp) {
                continue;
            }
            if bit_idx >= 32 {
                break;
            }
            let r = rx_sym0[k];
            let (ha, hb) = if (pair_idx & 1) == 0 {
                (h0_sym0[k], h2_est.estimate_at(rx_sym1, k) * rot_from_sym1)
            } else {
                (h1_sym0[k], h3_est.estimate_at(rx_sym1, k) * rot_from_sym1)
            };
            if !have_prev {
                prev_r = r;
                prev_ha = ha;
                prev_hb = hb;
                have_prev = true;
            } else {
                // TS 36.211 §6.3.4.3 4-port SFBC-FSTD:
                //   r0 = (ha*x0 - hb*x1*) / sqrt(2),  r1 = (ha*x1 + hb*x0*) / sqrt(2)
                let x0 = prev_ha.conj() * prev_r + hb * r.conj();
                let x1 = ha.conj() * r - prev_hb * prev_r.conj();
                llrs[bit_idx - 2] = x0.re;
                llrs[bit_idx - 1] = x0.im;
                llrs[bit_idx] = x1.re;
                llrs[bit_idx + 1] = x1.im;
                have_prev = false;
                pair_idx += 1;
            }
            bit_idx += 2;
        }
    }

    Ok(finish_pcfich_decode(llrs, pci, subframe_idx))
}

/// Computes the number of PHICH groups `N_group_PHICH` (TS 36.211 §6.9).
pub fn num_phich_groups(mib: &Mib, n_rb_dl: usize, cp: CyclicPrefix) -> usize {
    let (num, den) = mib.phich_ng_ratio();
    let base = (num * n_rb_dl).div_ceil(den * 8);
    match cp {
        CyclicPrefix::Normal => base,
        CyclicPrefix::Extended => base * 2,
    }
}

/// REG coordinate `(sym, k_start)` in slot `0` control region.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RegCoord {
    pub sym: u8,
    pub k_start: u16,
}

/// Collects the free PDCCH REGs (excluding CRS, PCFICH, and PHICH REGs) in TS 36.211 §6.8.5 order
/// (frequency-first ascending `k`, then `sym` ascending) into `out_regs`.
///
/// Returns `(m_quad, m_cce)`.
fn collect_pdcch_regs(
    pci: u16,
    n_rb_dl: usize,
    num_ctrl_syms: usize,
    num_ant_ports: u8,
    phich_groups: usize,
    phich_extended: bool,
    out_regs: &mut [RegCoord],
) -> LteResult<(usize, usize)> {
    let n_sc = n_rb_dl * N_SC_RB;
    // Build symbol-0 free REG list (excluding PCFICH) to locate PHICH groups per TS 36.211 §6.9.3.
    let mut n0 = 0usize;
    for prb in 0..n_rb_dl {
        for half in 0..2usize {
            let k0 = prb * N_SC_RB + half * 6;
            if !is_pcfich_reg(pci, n_rb_dl, 0, k0) {
                n0 += 1;
            }
        }
    }
    let n1 = if num_ant_ports == 4 {
        2 * n_rb_dl
    } else {
        3 * n_rb_dl
    };
    let n2 = 3 * n_rb_dl;

    let is_phich_reg = |sym: usize, k_start: usize| -> bool {
        if phich_groups == 0 {
            return false;
        }
        // Compute local non-PCIFCH REG index within `sym`.
        let reg_idx_in_sym = if sym == 0 {
            let mut idx = 0usize;
            'sym0_scan: for prb in 0..n_rb_dl {
                for half in 0..2usize {
                    let k = prb * N_SC_RB + half * 6;
                    if is_pcfich_reg(pci, n_rb_dl, 0, k) {
                        continue;
                    }
                    if k == k_start {
                        break 'sym0_scan;
                    }
                    idx += 1;
                }
            }
            idx
        } else if sym == 1 && num_ant_ports == 4 {
            k_start / 6
        } else {
            k_start / 4
        };

        for m in 0..phich_groups {
            for i in 0..3usize {
                let l_i = if phich_extended { i } else { 0 };
                if l_i != sym {
                    continue;
                }
                let n_l = match l_i {
                    0 => n0,
                    1 => n1,
                    _ => n2,
                };
                if n_l == 0 {
                    continue;
                }
                let base_n = (pci as usize) * n_l / n0.max(1);
                let target = (base_n + m + (i * n_l) / 3) % n_l;
                if target == reg_idx_in_sym {
                    return true;
                }
            }
        }
        false
    };

    let mut count = 0usize;
    for k in 0..n_sc {
        for sym in 0..num_ctrl_syms {
            let step = if sym == 0 || (sym == 1 && num_ant_ports == 4) {
                6
            } else {
                4
            };
            if k % step != 0 {
                continue;
            }
            if is_pcfich_reg(pci, n_rb_dl, sym, k) || is_phich_reg(sym, k) {
                continue;
            }
            if count >= out_regs.len() {
                return Err(LteError::BufferTooSmall);
            }
            out_regs[count] = RegCoord {
                sym: sym as u8,
                k_start: k as u16,
            };
            count += 1;
        }
    }
    Ok((count, count / 9))
}

/// Applies the TS 36.211 §6.8.5 REG quadruplet permutation + cell-ID cyclic shift,
/// returning the physical REG index for logical quadruplet `q` (`0..m_quad`).
fn pdcch_quad_to_phys_reg(q: usize, m_quad: usize, pci: u16) -> usize {
    let r = m_quad.div_ceil(CC_SUBBLOCK_COLS);
    let k_pi = r * CC_SUBBLOCK_COLS;
    let nd = k_pi - m_quad;
    let target = (q + (pci as usize)) % m_quad;

    let mut valid_idx = 0usize;
    for &orig_col_u8 in &CC_INTERCOL_PERM {
        let orig_col = orig_col_u8 as usize;
        for row in 0..r {
            let mat_idx = row * CC_SUBBLOCK_COLS + orig_col;
            if mat_idx >= nd {
                if valid_idx == target {
                    return mat_idx - nd;
                }
                valid_idx += 1;
            }
        }
    }
    0
}

/// Encodes a `DciGrant` into unpacked payload bits (excluding 16-bit CRC).
pub fn encode_dci_bits(grant: &DciGrant, n_rb_dl: usize, out_bits: &mut [u8]) -> LteResult<usize> {
    match grant.format {
        DciFormat::Format1A => {
            let total = dci_1a_len_fdd(n_rb_dl);
            if out_bits.len() < total {
                return Err(LteError::BufferTooSmall);
            }
            for x in out_bits[..total].iter_mut() {
                *x = 0;
            }
            let riv_bits = ceil_log2(n_rb_dl * (n_rb_dl + 1) / 2);
            let riv = encode_riv(n_rb_dl, grant.prb_start as usize, grant.prb_len as usize);
            let mut p = 0usize;
            out_bits[p] = 1; // Format 1A selector
            p += 1;
            out_bits[p] = u8::from(grant.distributed);
            p += 1;
            write_bits_msb(&mut out_bits[p..p + riv_bits], riv);
            p += riv_bits;
            write_bits_msb(&mut out_bits[p..p + 5], grant.mcs as usize);
            p += 5;
            write_bits_msb(&mut out_bits[p..p + 3], grant.harq_pid as usize);
            p += 3;
            out_bits[p] = u8::from(grant.ndi);
            p += 1;
            write_bits_msb(&mut out_bits[p..p + 2], grant.rv_idx as usize);
            p += 2;
            write_bits_msb(&mut out_bits[p..p + 2], grant.tpc as usize);
            Ok(total)
        }
        DciFormat::Format1C => {
            let total = dci_1c_len(n_rb_dl);
            if out_bits.len() < total {
                return Err(LteError::BufferTooSmall);
            }
            for x in out_bits[..total].iter_mut() {
                *x = 0;
            }
            let n_rb_step = if n_rb_dl >= 50 { 4 } else { 2 };
            let n_vrb_gap = if n_rb_dl < 50 {
                match n_rb_dl {
                    6 => 6,
                    15 => 12,
                    25 => 24,
                    _ => (n_rb_dl / 2) * 2,
                }
            } else {
                match n_rb_dl {
                    50 => 48,
                    75 => 64,
                    100 => 96,
                    _ => (n_rb_dl / 4) * 4,
                }
            };
            let units = n_vrb_gap / n_rb_step;
            let riv_bits = ceil_log2(units * (units + 1) / 2);
            let start_u = (grant.prb_start as usize) / n_rb_step;
            let len_u = ((grant.prb_len as usize) / n_rb_step).max(1);
            let riv = encode_riv(units, start_u, len_u);
            let mut p = 0usize;
            if n_rb_dl >= 50 {
                out_bits[p] = grant.gap_value & 1;
                p += 1;
            }
            write_bits_msb(&mut out_bits[p..p + riv_bits], riv);
            p += riv_bits;
            write_bits_msb(&mut out_bits[p..p + 5], grant.mcs as usize);
            Ok(total)
        }
    }
}

/// Parses a `DciGrant` from decoded payload bits of format `DCI 1A` or `DCI 1C`.
pub fn parse_dci_bits(
    format: DciFormat,
    bits: &[u8],
    n_rb_dl: usize,
    rnti: u16,
    aggregation: u8,
    cce_start: u8,
) -> LteResult<DciGrant> {
    match format {
        DciFormat::Format1A => {
            let expected = dci_1a_len_fdd(n_rb_dl);
            if bits.len() < expected || bits[0] != 1 {
                return Err(LteError::ParseError);
            }
            let riv_bits = ceil_log2(n_rb_dl * (n_rb_dl + 1) / 2);
            let mut p = 1usize;
            let distributed = bits[p] != 0;
            p += 1;
            let riv = read_bits_msb(&bits[p..p + riv_bits]);
            p += riv_bits;
            let (rb_start, l_crbs) = decode_riv(n_rb_dl, riv)?;
            let mcs = read_bits_msb(&bits[p..p + 5]) as u8;
            p += 5;
            let harq_pid = read_bits_msb(&bits[p..p + 3]) as u8;
            p += 3;
            let ndi = bits[p] != 0;
            p += 1;
            let rv_idx = read_bits_msb(&bits[p..p + 2]) as u8;
            p += 2;
            let tpc = read_bits_msb(&bits[p..p + 2]) as u8;
            Ok(DciGrant {
                format,
                rnti,
                aggregation,
                cce_start,
                prb_start: rb_start as u8,
                prb_len: l_crbs as u8,
                distributed,
                mcs,
                harq_pid,
                ndi,
                rv_idx,
                tpc,
                gap_value: 0,
            })
        }
        DciFormat::Format1C => {
            let expected = dci_1c_len(n_rb_dl);
            if bits.len() < expected {
                return Err(LteError::ParseError);
            }
            let n_rb_step = if n_rb_dl >= 50 { 4 } else { 2 };
            let n_vrb_gap = if n_rb_dl < 50 {
                match n_rb_dl {
                    6 => 6,
                    15 => 12,
                    25 => 24,
                    _ => (n_rb_dl / 2) * 2,
                }
            } else {
                match n_rb_dl {
                    50 => 48,
                    75 => 64,
                    100 => 96,
                    _ => (n_rb_dl / 4) * 4,
                }
            };
            let units = n_vrb_gap / n_rb_step;
            let riv_bits = ceil_log2(units * (units + 1) / 2);
            let mut p = 0usize;
            let gap_value = if n_rb_dl >= 50 {
                let g = bits[p] & 1;
                p += 1;
                g
            } else {
                0
            };
            let riv = read_bits_msb(&bits[p..p + riv_bits]);
            p += riv_bits;
            let (start_u, len_u) = decode_riv(units, riv)?;
            let mcs = read_bits_msb(&bits[p..p + 5]) as u8;
            Ok(DciGrant {
                format,
                rnti,
                aggregation,
                cce_start,
                prb_start: (start_u * n_rb_step) as u8,
                prb_len: (len_u * n_rb_step) as u8,
                distributed: true,
                mcs,
                harq_pid: 0,
                ndi: false,
                rv_idx: 0,
                tpc: 0,
                gap_value,
            })
        }
    }
}

/// Blind-searches the demodulated PDCCH control region for `DCI 1A` or `DCI 1C` masked with
/// any RNTI in `target_rntis` (typically `[SI_RNTI]`, `[ra_rnti]`, or `[c_rnti]`).
///
/// `reg_scratch` must hold at least `num_ctrl_syms * 3 * n_rb_dl` entries (e.g. `72` for `6 PRB`).
#[allow(clippy::too_many_arguments)]
pub fn blind_decode_pdcch(
    rx_grid: &[Complex32],
    h0_grid: &[Complex32],
    h1_grid: Option<&[Complex32]>,
    pci: u16,
    subframe_idx: u8,
    n_rb_dl: usize,
    num_ctrl_syms: usize,
    phich_groups: usize,
    phich_extended: bool,
    cp: CyclicPrefix,
    target_rntis: &[u16],
) -> LteResult<DciGrant> {
    let n_sc = n_rb_dl * N_SC_RB;
    let num_ports: u8 = if h1_grid.is_some() { 2 } else { 1 };
    let max_regs = num_ctrl_syms * 3 * n_rb_dl;
    if max_regs > 1200 {
        return Err(LteError::Unsupported);
    }

    // Bounded fixed array fits 6 PRB (72 REGs = 288 B) and up to 100 PRB? Keep stack tiny:
    // use caller-provided slice via helper below for large bandwidths (`> 25 PRB`).
    let mut regs = [RegCoord { sym: 0, k_start: 0 }; 180];
    let limit = max_regs.min(regs.len());
    blind_decode_pdcch_with_regs(
        rx_grid,
        h0_grid,
        h1_grid,
        pci,
        subframe_idx,
        n_rb_dl,
        num_ctrl_syms,
        num_ports,
        phich_groups,
        phich_extended,
        cp,
        target_rntis,
        &mut regs[..limit],
    )
    .inspect(|_| {
        let _ = n_sc;
    })
}

/// Same as [`blind_decode_pdcch`] with caller-supplied REG workspace (supports up to `100 PRB`
/// and `num_ports` in `{1, 2, 4}`).
#[allow(clippy::too_many_arguments)]
pub fn blind_decode_pdcch_with_regs(
    rx_grid: &[Complex32],
    h0_grid: &[Complex32],
    h1_grid: Option<&[Complex32]>,
    pci: u16,
    subframe_idx: u8,
    n_rb_dl: usize,
    num_ctrl_syms: usize,
    num_ports: u8,
    phich_groups: usize,
    phich_extended: bool,
    cp: CyclicPrefix,
    target_rntis: &[u16],
    reg_scratch: &mut [RegCoord],
) -> LteResult<DciGrant> {
    if !matches!(num_ports, 1 | 2 | 4) {
        return Err(LteError::InvalidArg);
    }
    if num_ports >= 2 && h1_grid.is_none() {
        return Err(LteError::InvalidArg);
    }
    let n_sc = n_rb_dl * N_SC_RB;
    let slot0 = subframe_idx * 2;
    let last_crs = cp.symbols_per_slot() - 3;
    let mut est_4p = if num_ports == 4 {
        if rx_grid.len() < 2 * n_sc {
            return Err(LteError::BufferTooShort);
        }
        let rx_sym1 = &rx_grid[n_sc..2 * n_sc];
        let h2 = CrsSymEstimator::new(rx_sym1, pci, slot0, 1, 2, cp, n_rb_dl)?;
        let h3 = CrsSymEstimator::new(rx_sym1, pci, slot0, 1, 3, cp, n_rb_dl)?;
        let dphi = if h0_grid.len() >= (last_crs + 1) * n_sc {
            estimate_time_phase_delta_slice(
                &h0_grid[..n_sc],
                &h0_grid[last_crs * n_sc..(last_crs + 1) * n_sc],
            )
        } else {
            0.0
        };
        Some((h2, h3, dphi))
    } else {
        None
    };

    let (m_quad, m_cce) = collect_pdcch_regs(
        pci,
        n_rb_dl,
        num_ctrl_syms,
        num_ports,
        phich_groups,
        phich_extended,
        reg_scratch,
    )?;
    if m_cce == 0 {
        return Err(LteError::NotFound);
    }

    let c_init = (subframe_idx as u32) * 512 + (pci as u32);
    let len_1a = dci_1a_len_fdd(n_rb_dl);
    let len_1c = dci_1c_len(n_rb_dl);
    let formats = [
        (DciFormat::Format1A, len_1a),
        (DciFormat::Format1C, len_1c),
    ];

    let mut cce_llrs = [0.0f32; 8 * 72];
    let mut s0 = [0.0f32; 64];
    let mut s1 = [0.0f32; 64];
    let mut s2 = [0.0f32; 64];
    let mut decoded = [0u8; 64];
    let denom = last_crs as f32;
    let crs_excl = if num_ports == 4 { 4 } else { 2 };

    for &agg in &[1u8, 2, 4, 8] {
        let agg_us = agg as usize;
        if agg_us > m_cce {
            continue;
        }
        let mut cce_start = 0usize;
        while cce_start + agg_us <= m_cce {
            // Extract and descramble `agg * 72` soft LLRs for this candidate.
            let n_bits = agg_us * 72;
            let mut gold = GoldSeq::new(c_init);
            gold.skip(cce_start * 72);

            for q_rel in 0..(agg_us * 9) {
                let q = cce_start * 9 + q_rel;
                let phys_idx = pdcch_quad_to_phys_reg(q, m_quad, pci);
                let rc = reg_scratch[phys_idx];
                let sym = rc.sym as usize;
                let step = if sym == 0 || (sym == 1 && num_ports == 4) {
                    6
                } else {
                    4
                };
                let base_idx = sym * n_sc;
                let mut re_llrs = [0.0f32; 8];
                let mut r_idx = 0usize;
                let mut prev_r = Complex32::ZERO;
                let mut prev_ha = Complex32::ZERO;
                let mut prev_hb = Complex32::ZERO;
                let mut have_prev = false;
                let mut pair_idx = 0usize;

                for off in 0..step {
                    let k = (rc.k_start as usize) + off;
                    if is_crs_re(pci, slot0, sym as u8, k, crs_excl, cp) {
                        continue;
                    }
                    if r_idx >= 8 {
                        break;
                    }
                    let r = rx_grid[base_idx + k];
                    if let Some((ref mut h2_est, ref mut h3_est, dphi)) = est_4p {
                        let h1_arr = h1_grid.ok_or(LteError::InvalidArg)?;
                        let rx_sym1 = &rx_grid[n_sc..2 * n_sc];
                        let rot_from_sym1 = if abs_f32(dphi) >= 0.02 {
                            Complex32::from_polar(1.0, dphi * (((sym as f32) - 1.0) / denom))
                        } else {
                            Complex32::ONE
                        };
                        let (ha, hb) = if (pair_idx & 1) == 0 {
                            (h0_grid[base_idx + k], h2_est.estimate_at(rx_sym1, k) * rot_from_sym1)
                        } else {
                            (h1_arr[base_idx + k], h3_est.estimate_at(rx_sym1, k) * rot_from_sym1)
                        };
                        if !have_prev {
                            prev_r = r;
                            prev_ha = ha;
                            prev_hb = hb;
                            have_prev = true;
                        } else {
                            // TS 36.211 §6.3.4.3 4-port SFBC-FSTD:
                            //   r0 = (ha*x0 - hb*x1*) / sqrt(2),  r1 = (ha*x1 + hb*x0*) / sqrt(2)
                            let x0 = prev_ha.conj() * prev_r + hb * r.conj();
                            let x1 = ha.conj() * r - prev_hb * prev_r.conj();
                            re_llrs[r_idx - 2] = x0.re;
                            re_llrs[r_idx - 1] = x0.im;
                            re_llrs[r_idx] = x1.re;
                            re_llrs[r_idx + 1] = x1.im;
                            have_prev = false;
                            pair_idx += 1;
                        }
                    } else if num_ports == 2 {
                        let h1_arr = h1_grid.ok_or(LteError::InvalidArg)?;
                        let h0 = h0_grid[base_idx + k];
                        let h1 = h1_arr[base_idx + k];
                        if !have_prev {
                            prev_r = r;
                            prev_ha = h0;
                            prev_hb = h1;
                            have_prev = true;
                        } else {
                            // TS 36.211 §6.3.4.3 2-port SFBC:
                            //   r0 = (h0*x0 - h1*x1*) / sqrt(2),  r1 = (h0*x1 + h1*x0*) / sqrt(2)
                            let x0 = prev_ha.conj() * prev_r + h1 * r.conj();
                            let x1 = h0.conj() * r - prev_hb * prev_r.conj();
                            re_llrs[r_idx - 2] = x0.re;
                            re_llrs[r_idx - 1] = x0.im;
                            re_llrs[r_idx] = x1.re;
                            re_llrs[r_idx + 1] = x1.im;
                            have_prev = false;
                        }
                    } else {
                        let eq = r * h0_grid[base_idx + k].conj();
                        re_llrs[r_idx] = eq.re;
                        re_llrs[r_idx + 1] = eq.im;
                    }
                    r_idx += 2;
                }

                for b in 0..8usize {
                    let c = gold.next_bit();
                    cce_llrs[q_rel * 8 + b] = if c == 0 { re_llrs[b] } else { -re_llrs[b] };
                }
            }

            // Try DCI 1A and DCI 1C across all target RNTIs.
            for &(fmt, payload_len) in &formats {
                let k = payload_len + 16;
                if k > 64 {
                    continue;
                }
                rate_dematch_cc(
                    &cce_llrs[..n_bits],
                    k,
                    &mut s0[..k],
                    &mut s1[..k],
                    &mut s2[..k],
                )?;
                tbcc_decode_viterbi(&s0[..k], &s1[..k], &s2[..k], &mut decoded[..k])?;

                let calc_crc = crc16_bits(&decoded[..payload_len]);
                let mut rx_crc = 0u16;
                for i in 0..16 {
                    rx_crc = (rx_crc << 1) | ((decoded[payload_len + i] & 1) as u16);
                }
                let matched_rnti = calc_crc ^ rx_crc;
                if !target_rntis.contains(&matched_rnti) {
                    continue;
                }
                if let Ok(grant) = parse_dci_bits(
                    fmt,
                    &decoded[..payload_len],
                    n_rb_dl,
                    matched_rnti,
                    agg,
                    cce_start as u8,
                ) {
                    return Ok(grant);
                }
            }

            cce_start += agg_us;
        }
    }

    Err(LteError::NotFound)
}

/// Demaps a single QPSK symbol `y` with channel `h` and noise variance `noise_var` into 2 soft LLRs
/// (positive = bit `0`, negative = bit `1`).
#[inline]
pub fn demap_qpsk_soft(y: Complex32, h: Complex32, noise_var: f32) -> [f32; 2] {
    let eq = y * h.conj();
    let scale = (2.0 * INV_SQRT2) / max_f32(noise_var, 1.0e-7);
    [clamp_f32(eq.re * scale, -40.0, 40.0), clamp_f32(eq.im * scale, -40.0, 40.0)]
}

/// Demaps a single 16QAM symbol `y` with channel `h` and noise variance `noise_var` into 4 exact
/// max-log soft LLRs (positive = bit `0`, negative = bit `1`).
pub fn demap_16qam_soft(y: Complex32, h: Complex32, noise_var: f32) -> [f32; 4] {
    let h2 = max_f32(h.norm_sq(), 1.0e-8);
    let eq = y * h.conj();
    let z_re = eq.re / h2;
    let z_im = eq.im / h2;
    let g = h2 / max_f32(noise_var, 1.0e-7);
    let d = INV_SQRT10;

    let calc_axis = |z: f32| -> (f32, f32) {
        let l_msb = if z > 2.0 * d {
            8.0 * d * (z - d) * g
        } else if z < -2.0 * d {
            8.0 * d * (z + d) * g
        } else {
            4.0 * d * z * g
        };
        let l_lsb = 4.0 * d * (2.0 * d - abs_f32(z)) * g;
        (clamp_f32(l_msb, -40.0, 40.0), clamp_f32(l_lsb, -40.0, 40.0))
    };

    let (b0, b2) = calc_axis(z_re);
    let (b1, b3) = calc_axis(z_im);
    [b0, b1, b2, b3]
}

/// Returns `true` if PDSCH RE `(slot_idx, sym_in_slot, k)` must be skipped because it holds
/// CRS or PBCH/PSS/SSS (in subframe 0 or 5 central 6 PRBs).
#[inline]
#[allow(clippy::too_many_arguments)]
fn is_pdsch_excluded_re(
    pci: u16,
    slot_idx: u8,
    sym_in_slot: usize,
    k: usize,
    n_rb_dl: usize,
    num_ports: u8,
    cp: CyclicPrefix,
    skip_sync_pbch: bool,
) -> bool {
    if is_crs_re(pci, slot_idx, sym_in_slot as u8, k, num_ports, cp) {
        return true;
    }
    if skip_sync_pbch {
        let center_start = (n_rb_dl * N_SC_RB - 72) / 2;
        if k >= center_start && k < center_start + 72 {
            // PBCH in slot 1 symbols 0..=3.
            if slot_idx == 1 && sym_in_slot < 4 {
                return true;
            }
            // PSS/SSS in slot 0 and slot 10, last two symbols (normal: 5, 6; ext: 4, 5).
            let last = cp.symbols_per_slot();
            if (slot_idx == 0 || slot_idx == 10) && sym_in_slot + 2 >= last {
                return true;
            }
        }
    }
    false
}

/// Descramble `out_llrs[..written]` in place for PDSCH codeword `q = 0` (TS 36.211 §6.3.1).
#[inline]
fn descramble_pdsch_llrs(out_llrs: &mut [f32], rnti: u16, subframe_idx: u8, pci: u16) {
    let c_init = (rnti as u32) * 16_384 + (subframe_idx as u32) * 512 + (pci as u32);
    let mut gold = GoldSeq::new(c_init);
    for x in out_llrs.iter_mut() {
        if gold.next_bit() == 1 {
            *x = -*x;
        }
    }
}

/// Soft-demaps one SFBC pair `(prev_r, r)` with effective channels `(prev_ha, prev_hb)` and
/// `(ha, hb)` into `out_llrs[written..written + 2 * bps]`.
#[inline]
#[allow(clippy::too_many_arguments)]
fn demap_sfbc_pair(
    prev_r: Complex32,
    r: Complex32,
    prev_ha: Complex32,
    prev_hb: Complex32,
    ha: Complex32,
    hb: Complex32,
    noise_var: f32,
    modulation: Modulation,
    out_llrs: &mut [f32],
    written: usize,
) -> LteResult<usize> {
    let bps = modulation.bits_per_symbol();
    if written + 2 * bps > out_llrs.len() {
        return Err(LteError::BufferTooSmall);
    }
    // TS 36.211 §6.3.4.3 SFBC equalised symbols:
    //   r0 = (ha*x0 - hb*x1*) / sqrt(2),  r1 = (ha*x1 + hb*x0*) / sqrt(2)
    // Scale by sqrt(2 / g_eff) so `y_i = sqrt(g_eff) * x_i + w_i` with `Var(w_i) = 2 * noise_var`.
    let g_eff = max_f32(
        0.5 * (prev_ha.norm_sq() + hb.norm_sq() + prev_hb.norm_sq() + ha.norm_sq()),
        1.0e-8,
    );
    let sqrt_g = sqrt_f32(g_eff);
    let h_eq = Complex32::new(sqrt_g, 0.0);
    let y_scale = (2.0 * INV_SQRT2) / sqrt_g;
    let y0 = (prev_ha.conj() * prev_r + hb * r.conj()).scale(y_scale);
    let y1 = (ha.conj() * r - prev_hb * prev_r.conj()).scale(y_scale);
    let nv = noise_var * 2.0;

    match modulation {
        Modulation::Qpsk => {
            let l0 = demap_qpsk_soft(y0, h_eq, nv);
            let l1 = demap_qpsk_soft(y1, h_eq, nv);
            out_llrs[written..written + 2].copy_from_slice(&l0);
            out_llrs[written + 2..written + 4].copy_from_slice(&l1);
        }
        Modulation::Qam16 => {
            let l0 = demap_16qam_soft(y0, h_eq, nv);
            let l1 = demap_16qam_soft(y1, h_eq, nv);
            out_llrs[written..written + 4].copy_from_slice(&l0);
            out_llrs[written + 4..written + 8].copy_from_slice(&l1);
        }
    }
    Ok(written + 2 * bps)
}

/// Extracts and soft-demaps PDSCH LLRs (descrambled with `c_init` for `rnti`), returning
/// the number of LLRs written into `out_llrs` (`1`-port MRC and `2`-port SFBC).
#[allow(clippy::too_many_arguments)]
pub fn demap_pdsch_llrs(
    rx_grid: &[Complex32],
    h0_grid: &[Complex32],
    h1_grid: Option<&[Complex32]>,
    noise_var: f32,
    pci: u16,
    subframe_idx: u8,
    rnti: u16,
    n_rb_dl: usize,
    num_ctrl_syms: usize,
    prb_start: usize,
    prb_len: usize,
    modulation: Modulation,
    cp: CyclicPrefix,
    skip_sync_pbch: bool,
    out_llrs: &mut [f32],
) -> LteResult<usize> {
    if prb_start + prb_len > n_rb_dl {
        return Err(LteError::InvalidArg);
    }
    let n_sc = n_rb_dl * N_SC_RB;
    let n_sym_slot = cp.symbols_per_slot();
    let n_sym_sf = n_sym_slot * 2;
    let num_ports: u8 = if h1_grid.is_some() { 2 } else { 1 };
    let bps = modulation.bits_per_symbol();
    let k_start = prb_start * N_SC_RB;
    let k_end = (prb_start + prb_len) * N_SC_RB;

    let mut written = 0usize;
    for sym in num_ctrl_syms..n_sym_sf {
        let slot_idx = subframe_idx * 2 + (sym / n_sym_slot) as u8;
        let sym_in_slot = sym % n_sym_slot;
        let base = sym * n_sc;
        let mut prev_r = Complex32::ZERO;
        let mut prev_h0 = Complex32::ZERO;
        let mut prev_h1 = Complex32::ZERO;
        let mut have_prev = false;

        for k in k_start..k_end {
            if is_pdsch_excluded_re(
                pci,
                slot_idx,
                sym_in_slot,
                k,
                n_rb_dl,
                num_ports,
                cp,
                skip_sync_pbch,
            ) {
                continue;
            }
            let r = rx_grid[base + k];
            let h0 = h0_grid[base + k];

            if let Some(h1_arr) = h1_grid {
                let h1 = h1_arr[base + k];
                if !have_prev {
                    prev_r = r;
                    prev_h0 = h0;
                    prev_h1 = h1;
                    have_prev = true;
                } else {
                    written = demap_sfbc_pair(
                        prev_r, r, prev_h0, prev_h1, h0, h1, noise_var, modulation, out_llrs,
                        written,
                    )?;
                    have_prev = false;
                }
            } else {
                if written + bps > out_llrs.len() {
                    return Err(LteError::BufferTooSmall);
                }
                match modulation {
                    Modulation::Qpsk => {
                        let l = demap_qpsk_soft(r, h0, noise_var);
                        out_llrs[written..written + 2].copy_from_slice(&l);
                    }
                    Modulation::Qam16 => {
                        let l = demap_16qam_soft(r, h0, noise_var);
                        out_llrs[written..written + 4].copy_from_slice(&l);
                    }
                }
                written += bps;
            }
        }
    }

    descramble_pdsch_llrs(&mut out_llrs[..written], rnti, subframe_idx, pci);
    Ok(written)
}

/// Extracts and soft-demaps 4-port SFBC-FSTD PDSCH LLRs (`TS 36.211 §6.3.4.3`, ports
/// `(0, 2)` on even pairs and `(1, 3)` on odd pairs), skipping all 4-port CRS REs on symbols
/// `0, 1, 4, 7, 8, 11` (normal CP) and estimating ports `2, 3` with `O(1)` stack.
///
/// `noise_var` should be the `(2, 2, 1, 1)`-weighted per-RE noise variance across ports `0..=3`.
#[allow(clippy::too_many_arguments)]
#[inline(never)]
pub fn demap_pdsch_llrs_4port(
    rx_grid: &[Complex32],
    h0_grid: &[Complex32],
    h1_grid: &[Complex32],
    noise_var: f32,
    pci: u16,
    subframe_idx: u8,
    rnti: u16,
    n_rb_dl: usize,
    num_ctrl_syms: usize,
    prb_start: usize,
    prb_len: usize,
    modulation: Modulation,
    cp: CyclicPrefix,
    skip_sync_pbch: bool,
    out_llrs: &mut [f32],
) -> LteResult<usize> {
    if prb_start + prb_len > n_rb_dl {
        return Err(LteError::InvalidArg);
    }
    let n_sc = n_rb_dl * N_SC_RB;
    let n_sym_slot = cp.symbols_per_slot();
    let n_sym_sf = n_sym_slot * 2;
    if rx_grid.len() < n_sym_sf * n_sc
        || h0_grid.len() < n_sym_sf * n_sc
        || h1_grid.len() < n_sym_sf * n_sc
    {
        return Err(LteError::BufferTooShort);
    }

    let slot0 = subframe_idx * 2;
    let slot1 = slot0 + 1;
    let rx_s0_sym1 = &rx_grid[n_sc..2 * n_sc];
    let rx_s1_sym1 = &rx_grid[(n_sym_slot + 1) * n_sc..(n_sym_slot + 2) * n_sc];
    let mut h2_s0 = CrsSymEstimator::new(rx_s0_sym1, pci, slot0, 1, 2, cp, n_rb_dl)?;
    let mut h3_s0 = CrsSymEstimator::new(rx_s0_sym1, pci, slot0, 1, 3, cp, n_rb_dl)?;
    let mut h2_s1 = CrsSymEstimator::new(rx_s1_sym1, pci, slot1, 1, 2, cp, n_rb_dl)?;
    let mut h3_s1 = CrsSymEstimator::new(rx_s1_sym1, pci, slot1, 1, 3, cp, n_rb_dl)?;

    let last_crs = n_sym_slot - 3;
    let denom = last_crs as f32;
    let dphi_s0 = estimate_time_phase_delta_slice(
        &h0_grid[..n_sc],
        &h0_grid[last_crs * n_sc..(last_crs + 1) * n_sc],
    );
    let s1_base = n_sym_slot * n_sc;
    let dphi_s1 = estimate_time_phase_delta_slice(
        &h0_grid[s1_base..s1_base + n_sc],
        &h0_grid[s1_base + last_crs * n_sc..s1_base + (last_crs + 1) * n_sc],
    );

    let k_start = prb_start * N_SC_RB;
    let k_end = (prb_start + prb_len) * N_SC_RB;
    let mut written = 0usize;

    for sym in num_ctrl_syms..n_sym_sf {
        let in_slot1 = sym >= n_sym_slot;
        let slot_idx = if in_slot1 { slot1 } else { slot0 };
        let sym_in_slot = sym % n_sym_slot;
        let base = sym * n_sc;
        let dphi = if in_slot1 { dphi_s1 } else { dphi_s0 };
        let rot_from_sym1 = if abs_f32(dphi) >= 0.02 {
            Complex32::from_polar(1.0, dphi * (((sym_in_slot as f32) - 1.0) / denom))
        } else {
            Complex32::ONE
        };
        let (h2_est, h3_est, rx_sym1) = if in_slot1 {
            (&mut h2_s1, &mut h3_s1, rx_s1_sym1)
        } else {
            (&mut h2_s0, &mut h3_s0, rx_s0_sym1)
        };

        let mut prev_r = Complex32::ZERO;
        let mut prev_ha = Complex32::ZERO;
        let mut prev_hb = Complex32::ZERO;
        let mut have_prev = false;
        let mut pair_idx = 0usize;

        for k in k_start..k_end {
            if is_pdsch_excluded_re(
                pci,
                slot_idx,
                sym_in_slot,
                k,
                n_rb_dl,
                4,
                cp,
                skip_sync_pbch,
            ) {
                continue;
            }
            let r = rx_grid[base + k];
            let (ha, hb) = if (pair_idx & 1) == 0 {
                (h0_grid[base + k], h2_est.estimate_at(rx_sym1, k) * rot_from_sym1)
            } else {
                (h1_grid[base + k], h3_est.estimate_at(rx_sym1, k) * rot_from_sym1)
            };
            if !have_prev {
                prev_r = r;
                prev_ha = ha;
                prev_hb = hb;
                have_prev = true;
            } else {
                written = demap_sfbc_pair(
                    prev_r, r, prev_ha, prev_hb, ha, hb, noise_var, modulation, out_llrs, written,
                )?;
                have_prev = false;
                pair_idx += 1;
            }
        }
    }

    descramble_pdsch_llrs(&mut out_llrs[..written], rnti, subframe_idx, pci);
    Ok(written)
}

/// Decodes a PDSCH transport block from soft LLRs via rate de-matching, iterative Turbo decoding,
/// and CRC-24A verification, packing decoded bytes (MSB-first) into `out_tb_bytes`.
#[allow(clippy::too_many_arguments)]
pub fn decode_pdsch_from_llrs(
    llrs: &[f32],
    tbs_bits: usize,
    rv_idx: u8,
    turbo_cfg: TurboConfig,
    s0_buf: &mut [f32],
    s1_buf: &mut [f32],
    s2_buf: &mut [f32],
    scratch: &mut TurboScratch<'_>,
    bits_buf: &mut [u8],
    out_tb_bytes: &mut [u8],
) -> LteResult<usize> {
    let b_len = tbs_bits + 24;
    let (k, num_filler) = select_code_block_size(b_len).ok_or(LteError::Unsupported)?;
    let byte_len = tbs_bits.div_ceil(8);
    if out_tb_bytes.len() < byte_len || bits_buf.len() < k {
        return Err(LteError::BufferTooSmall);
    }

    rate_dematch_turbo(
        llrs,
        k,
        num_filler,
        rv_idx,
        None,
        s0_buf,
        s1_buf,
        s2_buf,
    )?;
    turbo_decode(
        s0_buf,
        s1_buf,
        s2_buf,
        k,
        turbo_cfg,
        scratch,
        &mut bits_buf[..k],
    )?;

    // Strip leading filler bits before checking CRC-24A.
    let tb_slice = &bits_buf[num_filler..num_filler + tbs_bits];
    let crc_slice = &bits_buf[num_filler + tbs_bits..num_filler + b_len];
    let calc_crc = crc24a_bits(tb_slice);
    let mut rx_crc = 0u32;
    for &bit in crc_slice {
        rx_crc = (rx_crc << 1) | ((bit & 1) as u32);
    }
    if calc_crc != rx_crc {
        return Err(LteError::CrcMismatch);
    }

    for b in out_tb_bytes[..byte_len].iter_mut() {
        *b = 0;
    }
    for (i, &bit) in tb_slice.iter().enumerate() {
        out_tb_bytes[i >> 3] |= (bit & 1) << (7 - (i & 7));
    }
    Ok(byte_len)
}

/// Complete downlink subframe decode pipeline:
/// OFDM demod -> CRS channel estimate -> PCFICH -> PDCCH blind DCI 1A/1C -> PDSCH Turbo -> CRC-24A.
///
/// Works for `6 PRB` (`1.92 MS/s`) up to `100 PRB` (`30.72 MS/s`) using caller-supplied buffers.
#[allow(clippy::too_many_arguments)]
pub fn decode_dl_subframe_tb(
    samples: &[Iq16],
    pci: u16,
    subframe_idx: u8,
    cfo_hz: f32,
    sample_rate_hz: f32,
    n_rb_dl: usize,
    n_fft: usize,
    cp: CyclicPrefix,
    mib: &Mib,
    target_rntis: &[u16],
    modulation: Modulation,
    skip_sync_pbch: bool,
    fft_work: &mut [Complex32],
    rx_grid: &mut [Complex32],
    h0_grid: &mut [Complex32],
    mut h1_grid: Option<&mut [Complex32]>,
    reg_scratch: &mut [RegCoord],
    llrs_buf: &mut [f32],
    s0_buf: &mut [f32],
    s1_buf: &mut [f32],
    s2_buf: &mut [f32],
    turbo_scratch: &mut TurboScratch<'_>,
    bits_buf: &mut [u8],
    out_tb_bytes: &mut [u8],
) -> LteResult<(DciGrant, TransportBlockMeta, ChannelMetrics)> {
    let n_sc = n_rb_dl * N_SC_RB;
    let n_sym_slot = cp.symbols_per_slot();
    let n_sym_sf = n_sym_slot * 2;
    let sf_samples = cp.subframe_samples(n_fft);
    if samples.len() < sf_samples {
        return Err(LteError::BufferTooShort);
    }

    // 1. Demodulate all OFDM symbols in the subframe.
    let slot_samples = cp.slot_samples(n_fft);
    for sym in 0..n_sym_sf {
        let slot = sym / n_sym_slot;
        let sym_in_slot = sym % n_sym_slot;
        let start = slot * slot_samples + cp.symbol_offset_in_slot(n_fft, sym_in_slot);
        ofdm_demod_symbol_iq16(
            samples,
            start,
            cp.cp_len(n_fft, sym_in_slot),
            n_rb_dl,
            cfo_hz,
            sample_rate_hz,
            fft_work,
            &mut rx_grid[sym * n_sc..(sym + 1) * n_sc],
        )?;
    }

    // 2. CRS channel estimation (honouring mib.num_ant_ports == 1 | 2 | 4).
    let num_ports = mib.num_ant_ports;
    if !matches!(num_ports, 1 | 2 | 4) {
        return Err(LteError::InvalidArg);
    }
    if num_ports >= 2 && h1_grid.is_none() {
        return Err(LteError::InvalidArg);
    }
    let m0 = estimate_subframe_channel(
        &rx_grid[..n_sym_sf * n_sc],
        pci,
        subframe_idx * 2,
        0,
        cp,
        n_rb_dl,
        &mut h0_grid[..n_sym_sf * n_sc],
    )?;
    let metrics = if num_ports >= 2 {
        let h1 = h1_grid.as_mut().ok_or(LteError::InvalidArg)?;
        let m1 = estimate_subframe_channel(
            &rx_grid[..n_sym_sf * n_sc],
            pci,
            subframe_idx * 2,
            1,
            cp,
            n_rb_dl,
            &mut h1[..n_sym_sf * n_sc],
        )?;
        if num_ports == 4 {
            let slot0 = subframe_idx * 2;
            let slot1 = slot0 + 1;
            let rx_s0_sym1 = &rx_grid[n_sc..2 * n_sc];
            let rx_s1_sym1 = &rx_grid[(n_sym_slot + 1) * n_sc..(n_sym_slot + 2) * n_sc];
            let m2_s0 = CrsSymEstimator::new(rx_s0_sym1, pci, slot0, 1, 2, cp, n_rb_dl)?.metrics;
            let m3_s0 = CrsSymEstimator::new(rx_s0_sym1, pci, slot0, 1, 3, cp, n_rb_dl)?.metrics;
            let m2_s1 = CrsSymEstimator::new(rx_s1_sym1, pci, slot1, 1, 2, cp, n_rb_dl)?.metrics;
            let m3_s1 = CrsSymEstimator::new(rx_s1_sym1, pci, slot1, 1, 3, cp, n_rb_dl)?.metrics;
            let m2 = combine_channel_metrics(&[m2_s0, m2_s1], &[1.0, 1.0]);
            let m3 = combine_channel_metrics(&[m3_s0, m3_s1], &[1.0, 1.0]);
            combine_channel_metrics(&[m0, m1, m2, m3], &[2.0, 2.0, 1.0, 1.0])
        } else {
            combine_channel_metrics(&[m0, m1], &[1.0, 1.0])
        }
    } else {
        m0
    };

    // 3. Decode PCFICH -> control region size.
    let h1_opt = if num_ports >= 2 {
        h1_grid.as_deref().map(|g| &g[..n_sym_sf * n_sc])
    } else {
        None
    };
    let cfi = if num_ports == 4 {
        let last_crs = n_sym_slot - 3;
        let h1_sym0 = h1_opt.ok_or(LteError::InvalidArg)?;
        decode_pcfich_4port(
            &rx_grid[..n_sc],
            &rx_grid[n_sc..2 * n_sc],
            &h0_grid[..n_sc],
            &h1_sym0[..n_sc],
            Some(&h0_grid[last_crs * n_sc..(last_crs + 1) * n_sc]),
            pci,
            subframe_idx,
            n_rb_dl,
            cp,
        )?
    } else {
        decode_pcfich(
            &rx_grid[..n_sc],
            &h0_grid[..n_sc],
            h1_opt.map(|g| &g[..n_sc]),
            pci,
            subframe_idx,
            n_rb_dl,
            cp,
        )?
    };
    let num_ctrl_syms = cfi_to_ctrl_symbols(cfi, n_rb_dl);
    let phich_groups = num_phich_groups(mib, n_rb_dl, cp);

    // 4. Blind-decode PDCCH for DCI 1A / 1C.
    let grant = blind_decode_pdcch_with_regs(
        &rx_grid[..n_sym_sf * n_sc],
        &h0_grid[..n_sym_sf * n_sc],
        h1_opt,
        pci,
        subframe_idx,
        n_rb_dl,
        num_ctrl_syms,
        num_ports,
        phich_groups,
        mib.phich_duration_extended,
        cp,
        target_rntis,
        reg_scratch,
    )?;

    let tbs_bits = grant.tbs_bits().ok_or(LteError::Unsupported)?;

    // 5. Demap PDSCH soft LLRs.
    let n_llrs = if num_ports == 4 {
        let h1_ref = h1_opt.ok_or(LteError::InvalidArg)?;
        demap_pdsch_llrs_4port(
            &rx_grid[..n_sym_sf * n_sc],
            &h0_grid[..n_sym_sf * n_sc],
            h1_ref,
            metrics.noise_var,
            pci,
            subframe_idx,
            grant.rnti,
            n_rb_dl,
            num_ctrl_syms,
            grant.prb_start as usize,
            grant.prb_len as usize,
            modulation,
            cp,
            skip_sync_pbch,
            llrs_buf,
        )?
    } else {
        demap_pdsch_llrs(
            &rx_grid[..n_sym_sf * n_sc],
            &h0_grid[..n_sym_sf * n_sc],
            h1_opt,
            metrics.noise_var,
            pci,
            subframe_idx,
            grant.rnti,
            n_rb_dl,
            num_ctrl_syms,
            grant.prb_start as usize,
            grant.prb_len as usize,
            modulation,
            cp,
            skip_sync_pbch,
            llrs_buf,
        )?
    };

    // 6. Turbo decode + CRC-24A check.
    let byte_len = decode_pdsch_from_llrs(
        &llrs_buf[..n_llrs],
        tbs_bits,
        grant.rv_idx,
        TurboConfig::default(),
        s0_buf,
        s1_buf,
        s2_buf,
        turbo_scratch,
        bits_buf,
        out_tb_bytes,
    )?;

    Ok((
        grant,
        TransportBlockMeta {
            bit_len: tbs_bits,
            byte_len,
            rnti: grant.rnti,
            rv_idx: grant.rv_idx,
            modulation,
            snr_db: metrics.snr_db,
        },
        metrics,
    ))
}

/// Writes a transmit-diversity symbol pair `(x0, x1)` across REs `(idx0, idx1)` on ports
/// `(pa, pb)` into `grids` (either per-port planes when `separate_ports` is `true`, or summed
/// directly into plane `0` when `false`).
#[inline]
#[allow(clippy::too_many_arguments)]
fn put_sfbc_pair(
    grids: &mut [Complex32],
    stride: usize,
    separate_ports: bool,
    pa: usize,
    pb: usize,
    idx0: usize,
    idx1: usize,
    x0: Complex32,
    x1: Complex32,
) {
    let base_a = if separate_ports { pa * stride } else { 0 };
    let base_b = if separate_ports { pb * stride } else { 0 };
    grids[base_a + idx0] += x0.scale(INV_SQRT2);
    grids[base_b + idx0] += (-x1.conj()).scale(INV_SQRT2);
    grids[base_a + idx1] += x1.scale(INV_SQRT2);
    grids[base_b + idx1] += x0.conj().scale(INV_SQRT2);
}

/// Shared subframe grid builder supporting `num_ant_ports` in `{1, 2, 4}` (1-port, 2-port SFBC,
/// and 4-port SFBC-FSTD per TS 36.211 §6.3.4.3 / §6.7.3 / §6.8.4 / §6.10.1.2).
#[allow(clippy::too_many_arguments)]
fn fill_dl_sib_subframe_grids(
    tb_bytes: &[u8],
    tbs_bits: usize,
    pci: u16,
    subframe_idx: u8,
    cfi: u8,
    mib: &Mib,
    grant: &DciGrant,
    modulation: Modulation,
    n_rb_dl: usize,
    cp: CyclicPrefix,
    skip_sync_pbch: bool,
    separate_ports: bool,
    grid_buf: &mut [Complex32],
    reg_scratch: &mut [RegCoord],
    bit_work_a: &mut [u8],
    bit_work_b: &mut [u8],
    bit_work_c: &mut [u8],
    bit_work_d: &mut [u8],
    e_buf: &mut [u8],
) -> LteResult<()> {
    let num_ports = mib.num_ant_ports;
    if !matches!(num_ports, 1 | 2 | 4) {
        return Err(LteError::InvalidArg);
    }
    let n_sc = n_rb_dl * N_SC_RB;
    let n_sym_slot = cp.symbols_per_slot();
    let n_sym_sf = n_sym_slot * 2;
    let stride = n_sym_sf * n_sc;
    let planes = if separate_ports {
        num_ports as usize
    } else {
        1
    };
    if grid_buf.len() < planes * stride {
        return Err(LteError::BufferTooSmall);
    }
    for x in grid_buf[..planes * stride].iter_mut() {
        *x = Complex32::ZERO;
    }

    // 1. Insert CRS for all active antenna ports (`0..num_ports`).
    let mut crs_buf = [Complex32::ZERO; 2 * 110];
    for sym in 0..n_sym_sf {
        let slot = subframe_idx * 2 + (sym / n_sym_slot) as u8;
        let sym_in_slot = (sym % n_sym_slot) as u8;
        for port in 0..num_ports {
            if let Some(v) = crs_v_offset(port, slot, sym_in_slot, cp) {
                generate_crs_symbols(
                    pci,
                    slot,
                    sym_in_slot,
                    cp,
                    n_rb_dl,
                    &mut crs_buf[..2 * n_rb_dl],
                )?;
                let k_off = (v + (pci as usize % 6)) % 6;
                let plane_off = if separate_ports {
                    (port as usize) * stride
                } else {
                    0
                };
                let base = plane_off + sym * n_sc;
                for m in 0..(2 * n_rb_dl) {
                    grid_buf[base + 6 * m + k_off] = crs_buf[m];
                }
            }
        }
    }

    // 2. Insert PCFICH into slot 0 symbol 0 (REGs skip ports 0/1 CRS, same as 4-port on symbol 0).
    let mut pcfich_syms = [Complex32::ZERO; 16];
    encode_pcfich_symbols(cfi, pci, subframe_idx, &mut pcfich_syms)?;
    let reg_starts = pcfich_reg_starts(pci, n_rb_dl);
    let slot0 = subframe_idx * 2;
    let crs_excl = if num_ports == 4 { 4 } else { 2 };
    let mut p_idx = 0usize;
    for &k0 in &reg_starts {
        let mut prev_k = 0usize;
        let mut prev_sym = Complex32::ZERO;
        let mut have_prev = false;
        let mut pair_idx = 0usize;
        for off in 0..6usize {
            let k = (k0 + off) % n_sc;
            if is_crs_re(pci, slot0, 0, k, crs_excl, cp) {
                continue;
            }
            if p_idx >= 16 {
                break;
            }
            let s = pcfich_syms[p_idx];
            p_idx += 1;
            if num_ports == 1 {
                grid_buf[k] = s;
            } else if !have_prev {
                prev_k = k;
                prev_sym = s;
                have_prev = true;
            } else {
                let (pa, pb) = if num_ports == 4 && (pair_idx & 1) == 1 {
                    (1, 3)
                } else if num_ports == 4 {
                    (0, 2)
                } else {
                    (0, 1)
                };
                put_sfbc_pair(grid_buf, stride, separate_ports, pa, pb, prev_k, k, prev_sym, s);
                have_prev = false;
                pair_idx += 1;
            }
        }
    }

    // 3. Insert PDCCH (DCI 1A or 1C).
    let num_ctrl_syms = cfi_to_ctrl_symbols(cfi, n_rb_dl);
    let phich_groups = num_phich_groups(mib, n_rb_dl, cp);
    let (m_quad, _m_cce) = collect_pdcch_regs(
        pci,
        n_rb_dl,
        num_ctrl_syms,
        num_ports,
        phich_groups,
        mib.phich_duration_extended,
        reg_scratch,
    )?;
    let mut dci_bits = [0u8; 64];
    let dci_len = encode_dci_bits(grant, n_rb_dl, &mut dci_bits)?;
    let crc16 = crc16_bits(&dci_bits[..dci_len]) ^ grant.rnti;
    for i in 0..16 {
        dci_bits[dci_len + i] = ((crc16 >> (15 - i)) & 1) as u8;
    }
    let k_dci = dci_len + 16;
    let mut d0 = [0u8; 64];
    let mut d1 = [0u8; 64];
    let mut d2 = [0u8; 64];
    tbcc_encode(&dci_bits[..k_dci], &mut d0[..k_dci], &mut d1[..k_dci], &mut d2[..k_dci])?;

    let agg = grant.aggregation as usize;
    let n_pdcch_bits = agg * 72;
    let mut v_scratch = [0u8; 3 * 64];
    let mut e_pdcch = [0u8; 8 * 72];
    rate_match_cc(
        &d0[..k_dci],
        &d1[..k_dci],
        &d2[..k_dci],
        &mut v_scratch,
        &mut e_pdcch[..n_pdcch_bits],
    )?;

    let mut pdcch_gold = GoldSeq::new((subframe_idx as u32) * 512 + (pci as u32));
    pdcch_gold.skip((grant.cce_start as usize) * 72);
    for b in e_pdcch[..n_pdcch_bits].iter_mut() {
        *b ^= pdcch_gold.next_bit();
    }

    for q_rel in 0..(agg * 9) {
        let q = (grant.cce_start as usize) * 9 + q_rel;
        let phys_idx = pdcch_quad_to_phys_reg(q, m_quad, pci);
        let rc = reg_scratch[phys_idx];
        let sym = rc.sym as usize;
        let step = if sym == 0 || (sym == 1 && num_ports == 4) {
            6
        } else {
            4
        };
        let base = sym * n_sc;
        let mut s_idx = 0usize;
        let mut prev_idx = 0usize;
        let mut prev_sym = Complex32::ZERO;
        let mut have_prev = false;
        let mut pair_idx = 0usize;
        for off in 0..step {
            let k = (rc.k_start as usize) + off;
            if is_crs_re(pci, slot0, sym as u8, k, crs_excl, cp) {
                continue;
            }
            if s_idx >= 4 {
                break;
            }
            let b0 = e_pdcch[q_rel * 8 + s_idx * 2] as f32;
            let b1 = e_pdcch[q_rel * 8 + s_idx * 2 + 1] as f32;
            let s = Complex32::new(
                INV_SQRT2 * (1.0 - 2.0 * b0),
                INV_SQRT2 * (1.0 - 2.0 * b1),
            );
            s_idx += 1;
            if num_ports == 1 {
                grid_buf[base + k] = s;
            } else if !have_prev {
                prev_idx = base + k;
                prev_sym = s;
                have_prev = true;
            } else {
                let (pa, pb) = if num_ports == 4 && (pair_idx & 1) == 1 {
                    (1, 3)
                } else if num_ports == 4 {
                    (0, 2)
                } else {
                    (0, 1)
                };
                put_sfbc_pair(
                    grid_buf,
                    stride,
                    separate_ports,
                    pa,
                    pb,
                    prev_idx,
                    base + k,
                    prev_sym,
                    s,
                );
                have_prev = false;
                pair_idx += 1;
            }
        }
    }

    // 4. Count available PDSCH bits in the granted PRBs.
    let k_start = (grant.prb_start as usize) * N_SC_RB;
    let k_end = ((grant.prb_start as usize) + (grant.prb_len as usize)) * N_SC_RB;
    let bps = modulation.bits_per_symbol();
    let mut n_pdsch_res = 0usize;
    for sym in num_ctrl_syms..n_sym_sf {
        let slot_idx = subframe_idx * 2 + (sym / n_sym_slot) as u8;
        let sym_in_slot = sym % n_sym_slot;
        for k in k_start..k_end {
            if !is_pdsch_excluded_re(
                pci,
                slot_idx,
                sym_in_slot,
                k,
                n_rb_dl,
                num_ports,
                cp,
                skip_sync_pbch,
            ) {
                n_pdsch_res += 1;
            }
        }
    }
    let e_len = n_pdsch_res * bps;
    if e_buf.len() < e_len {
        return Err(LteError::BufferTooSmall);
    }

    // 5. Turbo-encode TB + CRC-24A, rate match, scramble, modulate, and map.
    let b_len = tbs_bits + 24;
    let (k_cb, num_filler) = select_code_block_size(b_len).ok_or(LteError::Unsupported)?;
    let d_len = k_cb + 4;
    if bit_work_a.len() < k_cb
        || bit_work_b.len() < d_len
        || bit_work_c.len() < d_len
        || bit_work_d.len() < d_len
    {
        return Err(LteError::BufferTooSmall);
    }

    for b in bit_work_a[..num_filler].iter_mut() {
        *b = 0;
    }
    for i in 0..tbs_bits {
        let byte = tb_bytes.get(i >> 3).copied().unwrap_or(0);
        bit_work_a[num_filler + i] = (byte >> (7 - (i & 7))) & 1;
    }
    let crc24 = crc24a_bits(&bit_work_a[num_filler..num_filler + tbs_bits]);
    for i in 0..24 {
        bit_work_a[num_filler + tbs_bits + i] = ((crc24 >> (23 - i)) & 1) as u8;
    }

    turbo_encode(
        &bit_work_a[..k_cb],
        &mut bit_work_b[..d_len],
        &mut bit_work_c[..d_len],
        &mut bit_work_d[..d_len],
    )?;
    rate_match_turbo(
        &bit_work_b[..d_len],
        &bit_work_c[..d_len],
        &bit_work_d[..d_len],
        num_filler,
        grant.rv_idx,
        None,
        &mut e_buf[..e_len],
    )?;

    let c_init = (grant.rnti as u32) * 16_384 + (subframe_idx as u32) * 512 + (pci as u32);
    let mut pdsch_gold = GoldSeq::new(c_init);
    for b in e_buf[..e_len].iter_mut() {
        *b ^= pdsch_gold.next_bit();
    }

    let mut b_idx = 0usize;
    for sym in num_ctrl_syms..n_sym_sf {
        let slot_idx = subframe_idx * 2 + (sym / n_sym_slot) as u8;
        let sym_in_slot = sym % n_sym_slot;
        let base = sym * n_sc;
        let mut prev_idx = 0usize;
        let mut prev_sym = Complex32::ZERO;
        let mut have_prev = false;
        let mut pair_idx = 0usize;
        for k in k_start..k_end {
            if is_pdsch_excluded_re(
                pci,
                slot_idx,
                sym_in_slot,
                k,
                n_rb_dl,
                num_ports,
                cp,
                skip_sync_pbch,
            ) {
                continue;
            }
            let s = match modulation {
                Modulation::Qpsk => {
                    let b0 = e_buf[b_idx] as f32;
                    let b1 = e_buf[b_idx + 1] as f32;
                    Complex32::new(INV_SQRT2 * (1.0 - 2.0 * b0), INV_SQRT2 * (1.0 - 2.0 * b1))
                }
                Modulation::Qam16 => {
                    let b0 = e_buf[b_idx] as f32;
                    let b1 = e_buf[b_idx + 1] as f32;
                    let b2 = e_buf[b_idx + 2] as f32;
                    let b3 = e_buf[b_idx + 3] as f32;
                    Complex32::new(
                        INV_SQRT10 * (1.0 - 2.0 * b0) * (2.0 - (1.0 - 2.0 * b2)),
                        INV_SQRT10 * (1.0 - 2.0 * b1) * (2.0 - (1.0 - 2.0 * b3)),
                    )
                }
            };
            b_idx += bps;
            if num_ports == 1 {
                grid_buf[base + k] = s;
            } else if !have_prev {
                prev_idx = base + k;
                prev_sym = s;
                have_prev = true;
            } else {
                let (pa, pb) = if num_ports == 4 && (pair_idx & 1) == 1 {
                    (1, 3)
                } else if num_ports == 4 {
                    (0, 2)
                } else {
                    (0, 1)
                };
                put_sfbc_pair(
                    grid_buf,
                    stride,
                    separate_ports,
                    pa,
                    pb,
                    prev_idx,
                    base + k,
                    prev_sym,
                    s,
                );
                have_prev = false;
                pair_idx += 1;
            }
        }
    }

    Ok(())
}

/// Public helper for tests/loopback: synthesises a complete `1.0 ms` downlink subframe containing
/// CRS (`1`, `2`, or `4` ports per `mib.num_ant_ports`), PCFICH, PDCCH (`DCI 1A` or `DCI 1C`),
/// and Turbo-coded PDSCH (SIB transport block), summed into `out_iq` over a flat unity channel.
#[allow(clippy::too_many_arguments)]
pub fn encode_dl_sib_subframe(
    tb_bytes: &[u8],
    tbs_bits: usize,
    pci: u16,
    subframe_idx: u8,
    cfi: u8,
    mib: &Mib,
    grant: &DciGrant,
    modulation: Modulation,
    n_rb_dl: usize,
    n_fft: usize,
    cp: CyclicPrefix,
    skip_sync_pbch: bool,
    scale: f32,
    out_iq: &mut [Iq16],
    grid_buf: &mut [Complex32],
    fft_work: &mut [Complex32],
    reg_scratch: &mut [RegCoord],
    bit_work_a: &mut [u8],
    bit_work_b: &mut [u8],
    bit_work_c: &mut [u8],
    bit_work_d: &mut [u8],
    e_buf: &mut [u8],
) -> LteResult<()> {
    let n_sc = n_rb_dl * N_SC_RB;
    let n_sym_slot = cp.symbols_per_slot();
    let n_sym_sf = n_sym_slot * 2;
    let sf_samples = cp.subframe_samples(n_fft);
    if out_iq.len() < sf_samples || grid_buf.len() < n_sym_sf * n_sc {
        return Err(LteError::BufferTooSmall);
    }

    fill_dl_sib_subframe_grids(
        tb_bytes,
        tbs_bits,
        pci,
        subframe_idx,
        cfi,
        mib,
        grant,
        modulation,
        n_rb_dl,
        cp,
        skip_sync_pbch,
        false,
        grid_buf,
        reg_scratch,
        bit_work_a,
        bit_work_b,
        bit_work_c,
        bit_work_d,
        e_buf,
    )?;

    // OFDM modulate the superposed port grid into `Iq16`.
    let slot_samples = cp.slot_samples(n_fft);
    let mut td_sym = [Complex32::ZERO; 2208]; // max 2048 + 160 normal CP
    for sym in 0..n_sym_sf {
        let slot = sym / n_sym_slot;
        let sym_in_slot = sym % n_sym_slot;
        let cp_len = cp.cp_len(n_fft, sym_in_slot);
        let base = sym * n_sc;
        ofdm_mod_symbol(
            &grid_buf[base..base + n_sc],
            cp_len,
            n_rb_dl,
            fft_work,
            &mut td_sym[..cp_len + n_fft],
        )?;
        let out_off = slot * slot_samples + cp.symbol_offset_in_slot(n_fft, sym_in_slot);
        for i in 0..(cp_len + n_fft) {
            let re = clamp_f32(td_sym[i].re * scale, -32767.0, 32767.0);
            let im = clamp_f32(td_sym[i].im * scale, -32767.0, 32767.0);
            out_iq[out_off + i] = Iq16::new(re as i16, im as i16);
        }
    }

    Ok(())
}

/// Public helper for multi-antenna multipath tests: synthesises separate time-domain `Complex32`
/// subframe waveforms per antenna port (`1`, `2`, or `4` ports per `mib.num_ant_ports`).
///
/// `out_ports` must contain `mib.num_ant_ports` slices of length `>= cp.subframe_samples(n_fft)`,
/// and `grid_buf` must contain at least `mib.num_ant_ports * n_sym_sf * n_sc` entries.
#[allow(clippy::too_many_arguments)]
pub fn encode_dl_sib_subframe_ports(
    tb_bytes: &[u8],
    tbs_bits: usize,
    pci: u16,
    subframe_idx: u8,
    cfi: u8,
    mib: &Mib,
    grant: &DciGrant,
    modulation: Modulation,
    n_rb_dl: usize,
    n_fft: usize,
    cp: CyclicPrefix,
    skip_sync_pbch: bool,
    out_ports: &mut [&mut [Complex32]],
    grid_buf: &mut [Complex32],
    fft_work: &mut [Complex32],
    reg_scratch: &mut [RegCoord],
    bit_work_a: &mut [u8],
    bit_work_b: &mut [u8],
    bit_work_c: &mut [u8],
    bit_work_d: &mut [u8],
    e_buf: &mut [u8],
) -> LteResult<()> {
    let num_ports = mib.num_ant_ports as usize;
    let n_sc = n_rb_dl * N_SC_RB;
    let n_sym_slot = cp.symbols_per_slot();
    let n_sym_sf = n_sym_slot * 2;
    let stride = n_sym_sf * n_sc;
    let sf_samples = cp.subframe_samples(n_fft);
    if !matches!(num_ports, 1 | 2 | 4) || out_ports.len() != num_ports {
        return Err(LteError::InvalidArg);
    }
    for p in out_ports.iter() {
        if p.len() < sf_samples {
            return Err(LteError::BufferTooSmall);
        }
    }

    fill_dl_sib_subframe_grids(
        tb_bytes,
        tbs_bits,
        pci,
        subframe_idx,
        cfi,
        mib,
        grant,
        modulation,
        n_rb_dl,
        cp,
        skip_sync_pbch,
        true,
        grid_buf,
        reg_scratch,
        bit_work_a,
        bit_work_b,
        bit_work_c,
        bit_work_d,
        e_buf,
    )?;

    let slot_samples = cp.slot_samples(n_fft);
    for (p, out_td) in out_ports.iter_mut().enumerate() {
        let p_off = p * stride;
        for sym in 0..n_sym_sf {
            let slot = sym / n_sym_slot;
            let sym_in_slot = sym % n_sym_slot;
            let cp_len = cp.cp_len(n_fft, sym_in_slot);
            let out_off = slot * slot_samples + cp.symbol_offset_in_slot(n_fft, sym_in_slot);
            ofdm_mod_symbol(
                &grid_buf[p_off + sym * n_sc..p_off + (sym + 1) * n_sc],
                cp_len,
                n_rb_dl,
                fft_work,
                &mut out_td[out_off..out_off + cp_len + n_fft],
            )?;
        }
    }

    Ok(())
}

/// Public type alias for caller-allocated PDCCH REG workspace entries.
pub type PdcchRegCoord = RegCoord;

#[inline]
fn write_bits_msb(dst: &mut [u8], val: usize) {
    let n = dst.len();
    for (i, d) in dst.iter_mut().enumerate() {
        *d = ((val >> (n - 1 - i)) & 1) as u8;
    }
}

#[inline]
fn read_bits_msb(src: &[u8]) -> usize {
    let mut val = 0usize;
    for &b in src {
        val = (val << 1) | ((b & 1) as usize);
    }
    val
}
