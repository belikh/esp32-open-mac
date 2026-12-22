//! 3GPP TS 36.211 §5.4 / §5.5.2.2 and TS 36.212 §5.2.3.3 `PUCCH` Formats `1 / 1a / 1b` and `2`.
//!
//! - Format `1 / 1a / 1b`: Scheduling Request (`SR`) plus 1- or 2-bit HARQ `ACK`/`NACK`
//!   using length-12 base sequences, cyclic shifts, and `N_SF = 4` / `N_RS = 3` orthogonal cover codes.
//! - Format `2`: `(20, A)` Reed-Muller CQI block code (`A` in `1..=13`), Gold scrambling,
//!   QPSK modulation, and DM-RS symbols `[1, 5]`.
//!
//! All TX grid/subframe modulators are strictly gated behind `#[cfg(any(test, feature = "tx-lab"))]`
//! and require a [`TxPermitToken`].

use crate::phy::crs::GoldSeq;
use crate::phy::fft::{CyclicPrefix, N_SC_RB};
use crate::phy::math::{log10_f32, max_f32, Complex32, INV_SQRT2, TAU};
use crate::ul::scfdma::{scfdma_demod_slot, ul_dmrs_base_seq, ul_dmrs_group_u_v};
#[cfg(any(test, feature = "tx-lab"))]
use crate::ul::scfdma::scfdma_mod_slot;
#[cfg(any(test, feature = "tx-lab"))]
use crate::ul::TxPermitToken;
use crate::{LteError, LteResult};

/// Normal-CP data symbol indices within each `7`-symbol slot for PUCCH Format `1/1a/1b`.
pub const PUCCH_F1_DATA_SYMS_NORMAL: [usize; 4] = [0, 1, 5, 6];
/// PUCCH Format `1 / 1a / 1b` data symbol positions in the shortened second slot (`N_SF,1 = 3`,
/// symbol `6` of slot 1 / subframe symbol `13` omitted per 3GPP TS 36.211 §5.4.1).
pub const PUCCH_F1_DATA_SYMS_SHORTENED: [usize; 3] = [0, 1, 5];
/// Orthogonal sequences `w(m)` for `N_SF^PUCCH = 3` (3GPP TS 36.211 Table 5.4.1-3):
/// `[1, 1, 1]`, `[1, e^{j2pi/3}, e^{j4pi/3}]`, `[1, e^{j4pi/3}, e^{j2pi/3}]`.
pub const W_OC_3: [[Complex32; 3]; 3] = [
    [
        Complex32::new(1.0, 0.0),
        Complex32::new(1.0, 0.0),
        Complex32::new(1.0, 0.0),
    ],
    [
        Complex32::new(1.0, 0.0),
        Complex32::new(-0.5, 0.866_025_4),
        Complex32::new(-0.5, -0.866_025_4),
    ],
    [
        Complex32::new(1.0, 0.0),
        Complex32::new(-0.5, -0.866_025_4),
        Complex32::new(-0.5, 0.866_025_4),
    ],
];
/// Normal-CP DM-RS symbol indices within each `7`-symbol slot for PUCCH Format `1/1a/1b`.
pub const PUCCH_F1_DMRS_SYMS_NORMAL: [usize; 3] = [2, 3, 4];

/// Normal-CP data symbol indices within each `7`-symbol slot for PUCCH Format `2`.
pub const PUCCH_F2_DATA_SYMS_NORMAL: [usize; 5] = [0, 2, 3, 4, 6];
/// Normal-CP DM-RS symbol indices within each `7`-symbol slot for PUCCH Format `2`.
pub const PUCCH_F2_DMRS_SYMS_NORMAL: [usize; 2] = [1, 5];

/// TS 36.211 Table 5.4.1-2 orthogonal cover codes `w(m)` for `N_SF = 4`.
const W_OC_4: [[f32; 4]; 3] = [
    [1.0, 1.0, 1.0, 1.0],
    [1.0, -1.0, 1.0, -1.0],
    [1.0, -1.0, -1.0, 1.0],
];

/// TS 36.212 Table 5.2.3.3-1 `(20, A)` basis matrix `M_{i,n}` (`i = 0..20`, `n = 0..13`).
///
/// Row `i` is packed LSB-first: bit `n` holds `M_{i,n}`.
pub const PUCCH_RM20_BASIS: [u16; 20] = [
    0b0_1100_0000_0011, // i=0:  1 1 0 0 0 0 0 0 0 0 1 1 0
    0b0_1110_0000_0111, // i=1:  1 1 1 0 0 0 0 0 0 1 1 1 0
    0b1_1111_0100_1001, // i=2:  1 0 0 1 0 0 1 0 1 1 1 1 1
    0b1_1101_0000_1101, // i=3:  1 0 1 1 0 0 0 0 1 0 1 1 1
    0b1_1100_1000_1111, // i=4:  1 1 1 1 0 0 0 1 0 0 1 1 1
    0b1_1101_1101_0011, // i=5:  1 1 0 0 1 0 1 1 1 0 1 1 1
    0b1_1111_0101_0101, // i=6:  1 0 1 0 1 0 1 0 1 1 1 1 1
    0b1_1101_1001_1001, // i=7:  1 0 0 1 1 0 0 1 1 0 1 1 1
    0b1_1110_1001_1011, // i=8:  1 1 0 1 1 0 0 1 0 1 1 1 1
    0b1_1110_0101_1101, // i=9:  1 0 1 1 1 0 1 0 0 1 1 1 1
    0b1_1110_1110_0101, // i=10: 1 0 1 0 0 1 1 1 0 1 1 1 1
    0b1_1101_0110_0111, // i=11: 1 1 1 0 0 1 1 0 1 0 1 1 1
    0b1_1111_1010_1001, // i=12: 1 0 0 1 0 1 0 1 1 1 1 1 1
    0b1_1110_1010_1011, // i=13: 1 1 0 1 0 1 0 1 0 1 1 1 1
    0b1_0100_1011_0001, // i=14: 1 0 0 0 1 1 0 1 0 0 1 0 1
    0b1_0110_1111_0011, // i=15: 1 1 0 0 1 1 1 1 0 1 1 0 1
    0b1_1010_0111_0111, // i=16: 1 1 1 0 1 1 1 0 0 1 0 1 1
    0b1_1001_0011_1001, // i=17: 1 0 0 1 1 1 0 0 1 0 0 1 1
    0b0_0000_1111_1011, // i=18: 1 1 0 1 1 1 1 1 0 0 0 0 0
    0b0_0000_0110_0001, // i=19: 1 0 0 0 0 1 1 0 0 0 0 0 0
];

/// Supported PUCCH format selector.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PucchFormat {
    Format1,
    Format1a,
    Format1b,
    Format2,
}

/// Decoded or to-be-transmitted PUCCH payload.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PucchPayload {
    Format1 { sr: bool },
    Format1a { ack0: bool },
    Format1b { ack0: bool, ack1: bool },
    /// CQI bits packed LSB-first (`bit 0` = `a_0`), `len` in `1..=13`.
    Format2 { bits: u16, len: u8 },
}

/// Configuration for PUCCH Format `1 / 1a / 1b`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PucchFormat1Config {
    pub format: PucchFormat,
    pub n_id_cell: u16,
    pub subframe_idx: u8,
    /// Orthogonal cover sequence index `n_oc` (`0..=2`).
    pub n_oc: u8,
    /// Cyclic shift index `n_cs` (`0..=11`).
    pub n_cs: u8,
    pub delta_ss: u8,
    pub group_hopping: bool,
    pub seq_hopping: bool,
}

/// Configuration for PUCCH Format `2`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PucchFormat2Config {
    pub n_id_cell: u16,
    pub n_rnti: u16,
    pub subframe_idx: u8,
    /// Number of CQI payload bits `A` (`1..=13`).
    pub a_len: u8,
    /// Cyclic shift index `n_cs` (`0..=11`).
    pub n_cs: u8,
    pub delta_ss: u8,
    pub group_hopping: bool,
    pub seq_hopping: bool,
}

/// Result returned by PUCCH Format `1/1a/1b` and Format `2` detectors.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct PucchRxResult {
    pub payload: PucchPayload,
    pub snr_db: f32,
    pub metric: f32,
}

/// Returns the 3-element DFT orthogonal cover sequence `w_rs(0..3)` (TS 36.211 Table 5.5.2.2.1-2).
fn format1_dmrs_oc(n_oc: u8) -> [Complex32; 3] {
    match n_oc % 3 {
        0 => [Complex32::ONE, Complex32::ONE, Complex32::ONE],
        1 => [
            Complex32::ONE,
            Complex32::from_polar(1.0, TAU / 3.0),
            Complex32::from_polar(1.0, 2.0 * TAU / 3.0),
        ],
        _ => [
            Complex32::ONE,
            Complex32::from_polar(1.0, 2.0 * TAU / 3.0),
            Complex32::from_polar(1.0, TAU / 3.0),
        ],
    }
}

/// Computes `c_init` for PUCCH Format `2` bit scrambling (TS 36.211 §5.4.2).
#[inline]
pub const fn pucch2_c_init(n_id_cell: u16, n_rnti: u16, slot_idx: u8) -> u32 {
    (((slot_idx as u32) / 2) + 1) * (2 * (n_id_cell as u32) + 1) * (1 << 16) + (n_rnti as u32)
}

/// Encodes `a_len` (`1..=13`) CQI bits (LSB-first: bit `n` = `a_n`) into a 20-bit codeword
/// (bit `i` = `b_i`) per TS 36.212 §5.2.3.3.
pub fn encode_rm20(a: u16, a_len: u8) -> LteResult<u32> {
    if a_len == 0 || a_len > 13 {
        return Err(LteError::InvalidArg);
    }
    let mask = (1u16 << a_len) - 1;
    let masked = a & mask;
    let mut cw = 0u32;
    for (i, &basis_row) in PUCCH_RM20_BASIS.iter().enumerate() {
        let bit = ((masked & basis_row).count_ones() as u32) & 1;
        cw |= bit << i;
    }
    Ok(cw)
}

/// Optimal maximum-likelihood soft decoder for the TS 36.212 `(20, A)` Reed-Muller CQI code.
///
/// Positive LLR favours bit `0`, negative LLR favours bit `1`. Returns `(decoded_bits, margin)`.
pub fn decode_rm20_soft(llrs: &[f32; 20], a_len: u8) -> LteResult<(u16, f32)> {
    if a_len == 0 || a_len > 13 {
        return Err(LteError::InvalidArg);
    }
    let n_cand = 1u16 << a_len;
    let mut best_score = -1.0e30f32;
    let mut second_score = -1.0e30f32;
    let mut best_word = 0u16;

    for cand in 0..n_cand {
        let mut score = 0.0f32;
        for (i, &basis_row) in PUCCH_RM20_BASIS.iter().enumerate() {
            let bit = (cand & basis_row).count_ones() & 1;
            score += if bit == 0 { llrs[i] } else { -llrs[i] };
        }
        if score > best_score {
            second_score = best_score;
            best_score = score;
            best_word = cand;
        } else if score > second_score {
            second_score = score;
        }
    }
    Ok((best_word, best_score - second_score))
}

/// Computes cell-specific cyclic-shift hopping `n_cs^cell(n_s, l)` per 3GPP TS 36.211 §5.4.
pub fn pucch_n_cs_cell(n_id_cell: u16, slot_idx: u8, sym_in_slot: usize, cp: CyclicPrefix) -> u8 {
    let mut gold = GoldSeq::new(n_id_cell as u32);
    gold.skip(8 * (cp.symbols_per_slot() * (slot_idx as usize) + sym_in_slot));
    let mut val = 0u8;
    for i in 0..8 {
        val |= gold.next_bit() << i;
    }
    val
}

/// Computes per-symbol cyclic shift angle `alpha(n_s, l)` in radians for PUCCH (TS 36.211 §5.4).
#[inline]
fn pucch_symbol_alpha(n_id_cell: u16, slot_idx: u8, sym_in_slot: usize, n_cs: u8) -> f32 {
    let n_cs_cell = pucch_n_cs_cell(n_id_cell, slot_idx, sym_in_slot, CyclicPrefix::Normal) as u16;
    let total_cs = ((n_cs as u16) + n_cs_cell) % 12;
    TAU * (total_cs as f32) / 12.0
}

/// Returns the slot-dependent band-edge mirrored PRB index for PUCCH per TS 36.211 §5.4.3.
///
/// Slot `0` occupies `prb_idx` on one band edge; slot `1` mirrors to `n_rb_ul - 1 - prb_idx`.
#[inline]
pub const fn pucch_slot_prb(prb_idx: usize, slot_rel: usize, n_rb_ul: usize) -> usize {
    if (slot_rel & 1) == 0 {
        prb_idx
    } else {
        n_rb_ul - 1 - prb_idx
    }
}

/// Computes the 12-subcarrier Format `1/1a/1b` DM-RS sequence for one DM-RS symbol (`m = 0..3`).
///
/// Uses `delta_ss = 0` per TS 36.211 §5.5.1.3 (`f_ss^PUCCH = N_ID^cell mod 30`) and applies
/// per-symbol cell-specific cyclic-shift hopping `n_cs^cell(n_s, l)`.
pub fn pucch_format1_dmrs_seq(
    cfg: &PucchFormat1Config,
    slot_idx: u8,
    dmrs_m: usize,
    out: &mut [Complex32; N_SC_RB],
) -> LteResult<()> {
    if dmrs_m >= 3 {
        return Err(LteError::InvalidArg);
    }
    let (u, v) = ul_dmrs_group_u_v(
        cfg.n_id_cell,
        slot_idx,
        0,
        cfg.group_hopping,
        cfg.seq_hopping,
        1,
    );
    ul_dmrs_base_seq(1, u, v, out)?;
    let w = format1_dmrs_oc(cfg.n_oc)[dmrs_m];
    let sym_in_slot = PUCCH_F1_DMRS_SYMS_NORMAL[dmrs_m];
    let alpha = pucch_symbol_alpha(cfg.n_id_cell, slot_idx, sym_in_slot, cfg.n_cs);
    for (n, dst) in out.iter_mut().enumerate() {
        *dst = *dst * w * Complex32::from_polar(1.0, alpha * (n as f32));
    }
    Ok(())
}

/// Computes the 12-subcarrier Format `2` DM-RS sequence for DM-RS symbol `dmrs_m` (`0` -> sym 1,
/// `1` -> sym 5) with `delta_ss = 0` and per-symbol `n_cs^cell(n_s, l)` hopping.
pub fn pucch_format2_dmrs_seq_sym(
    cfg: &PucchFormat2Config,
    slot_idx: u8,
    dmrs_m: usize,
    out: &mut [Complex32; N_SC_RB],
) -> LteResult<()> {
    if dmrs_m >= 2 {
        return Err(LteError::InvalidArg);
    }
    let (u, v) = ul_dmrs_group_u_v(
        cfg.n_id_cell,
        slot_idx,
        0,
        cfg.group_hopping,
        cfg.seq_hopping,
        1,
    );
    ul_dmrs_base_seq(1, u, v, out)?;
    let sym_in_slot = PUCCH_F2_DMRS_SYMS_NORMAL[dmrs_m];
    let alpha = pucch_symbol_alpha(cfg.n_id_cell, slot_idx, sym_in_slot, cfg.n_cs);
    for (n, dst) in out.iter_mut().enumerate() {
        *dst = *dst * Complex32::from_polar(1.0, alpha * (n as f32));
    }
    Ok(())
}

/// Computes the 12-subcarrier Format `2` DM-RS sequence for the first DM-RS symbol (`m = 0`).
pub fn pucch_format2_dmrs_seq(
    cfg: &PucchFormat2Config,
    slot_idx: u8,
    out: &mut [Complex32; N_SC_RB],
) -> LteResult<()> {
    pucch_format2_dmrs_seq_sym(cfg, slot_idx, 0, out)
}

#[cfg(any(test, feature = "tx-lab"))]
fn format1_symbol_value(payload: PucchPayload) -> LteResult<Complex32> {
    match payload {
        PucchPayload::Format1 { sr } => Ok(if sr { Complex32::ONE } else { Complex32::ZERO }),
        PucchPayload::Format1a { ack0 } => {
            Ok(if ack0 { Complex32::new(-1.0, 0.0) } else { Complex32::ONE })
        }
        // TS 36.211 Table 5.4.1-1.
        PucchPayload::Format1b { ack0, ack1 } => Ok(match (ack0, ack1) {
            (false, false) => Complex32::ONE,
            (false, true) => Complex32::new(0.0, -1.0),
            (true, false) => Complex32::new(0.0, 1.0),
            (true, true) => Complex32::new(-1.0, 0.0),
        }),
        PucchPayload::Format2 { .. } => Err(LteError::InvalidArg),
    }
}

/// Writes one `1.0 ms` subframe (`[14][12]` normal-CP single-PRB grid) for PUCCH Format `1/1a/1b`.
///
/// For `PucchPayload::Format1 { sr: false }` (negative SR), outputs all zeros (true DTX,
/// suppressing DM-RS as well as data symbols per TS 36.213 §10.1.5).
///
/// Strictly gated behind `tx-lab` / `cfg(test)` and requires [`TxPermitToken`].
#[cfg(any(test, feature = "tx-lab"))]
pub fn modulate_pucch_format1_grid(
    cfg: &PucchFormat1Config,
    payload: PucchPayload,
    out_grid: &mut [Complex32; 14 * N_SC_RB],
    _permit: &TxPermitToken,
) -> LteResult<()> {
    let d0 = format1_symbol_value(payload)?;
    for x in out_grid.iter_mut() {
        *x = Complex32::ZERO;
    }
    if matches!(payload, PucchPayload::Format1 { sr: false }) {
        // Negative SR is true DTX: neither data symbols nor DM-RS are transmitted.
        return Ok(());
    }

    let w_data = W_OC_4[(cfg.n_oc % 3) as usize];
    for slot_rel in 0..2usize {
        let slot_idx = cfg.subframe_idx * 2 + slot_rel as u8;
        let sym_base = slot_rel * 7;
        let (u, v) = ul_dmrs_group_u_v(
            cfg.n_id_cell,
            slot_idx,
            0,
            cfg.group_hopping,
            cfg.seq_hopping,
            1,
        );
        let mut base = [Complex32::ZERO; N_SC_RB];
        ul_dmrs_base_seq(1, u, v, &mut base)?;

        for (m, &sym_in_slot) in PUCCH_F1_DATA_SYMS_NORMAL.iter().enumerate() {
            let alpha = pucch_symbol_alpha(cfg.n_id_cell, slot_idx, sym_in_slot, cfg.n_cs);
            let row = (sym_base + sym_in_slot) * N_SC_RB;
            for n in 0..N_SC_RB {
                let shifted = base[n] * Complex32::from_polar(1.0, alpha * (n as f32));
                out_grid[row + n] = shifted * d0.scale(w_data[m]);
            }
        }
        let w_rs = format1_dmrs_oc(cfg.n_oc);
        for (m, &sym_in_slot) in PUCCH_F1_DMRS_SYMS_NORMAL.iter().enumerate() {
            let alpha = pucch_symbol_alpha(cfg.n_id_cell, slot_idx, sym_in_slot, cfg.n_cs);
            let row = (sym_base + sym_in_slot) * N_SC_RB;
            for n in 0..N_SC_RB {
                let shifted = base[n] * Complex32::from_polar(1.0, alpha * (n as f32));
                out_grid[row + n] = shifted * w_rs[m];
            }
        }
    }
    Ok(())
}

/// Detects PUCCH Format `1`, `1a`, or `1b` from a demodulated `[14][12]` normal-CP single-PRB grid.
pub fn detect_pucch_format1(
    cfg: &PucchFormat1Config,
    rx_grid: &[Complex32; 14 * N_SC_RB],
    sr_threshold_db: f32,
) -> LteResult<PucchRxResult> {
    let w_data = W_OC_4[(cfg.n_oc % 3) as usize];
    let w_rs = format1_dmrs_oc(cfg.n_oc);

    let mut d_acc = Complex32::ZERO;
    let mut sig_power = 0.0f32;
    let mut noise_power = 0.0f32;
    let mut noise_count = 0usize;

    for slot_rel in 0..2usize {
        let slot_idx = cfg.subframe_idx * 2 + slot_rel as u8;
        let sym_base = slot_rel * 7;
        let (u, v) = ul_dmrs_group_u_v(
            cfg.n_id_cell,
            slot_idx,
            0,
            cfg.group_hopping,
            cfg.seq_hopping,
            1,
        );
        let mut base = [Complex32::ZERO; N_SC_RB];
        ul_dmrs_base_seq(1, u, v, &mut base)?;

        // Coherent channel estimate from the 3 DM-RS symbols (despreading with w_rs^*).
        let mut h_est = Complex32::ZERO;
        let mut rs_samples = [Complex32::ZERO; 3];
        for (m, &sym_in_slot) in PUCCH_F1_DMRS_SYMS_NORMAL.iter().enumerate() {
            let alpha = pucch_symbol_alpha(cfg.n_id_cell, slot_idx, sym_in_slot, cfg.n_cs);
            let row = (sym_base + sym_in_slot) * N_SC_RB;
            let mut corr = Complex32::ZERO;
            for n in 0..N_SC_RB {
                let shifted = base[n] * Complex32::from_polar(1.0, alpha * (n as f32));
                corr += rx_grid[row + n] * shifted.conj();
            }
            let despread = corr.scale(1.0 / (N_SC_RB as f32)) * w_rs[m].conj();
            rs_samples[m] = despread;
            h_est += despread;
        }
        h_est = h_est.scale(1.0 / 3.0);
        for &s in &rs_samples {
            noise_power += (s - h_est).norm_sq();
            noise_count += 1;
        }
        sig_power += h_est.norm_sq();

        // Despread the 4 data symbols using w_data.
        let mut data_est = Complex32::ZERO;
        for (m, &sym_in_slot) in PUCCH_F1_DATA_SYMS_NORMAL.iter().enumerate() {
            let alpha = pucch_symbol_alpha(cfg.n_id_cell, slot_idx, sym_in_slot, cfg.n_cs);
            let row = (sym_base + sym_in_slot) * N_SC_RB;
            let mut corr = Complex32::ZERO;
            for n in 0..N_SC_RB {
                let shifted = base[n] * Complex32::from_polar(1.0, alpha * (n as f32));
                corr += rx_grid[row + n] * shifted.conj();
            }
            data_est += corr.scale(w_data[m] / (N_SC_RB as f32));
        }
        data_est = data_est.scale(0.25);
        d_acc += data_est * h_est.conj();
    }

    let h_avg = max_f32(sig_power * 0.5, 1.0e-9);
    let n_var = max_f32(noise_power / (noise_count.max(1) as f32), 1.0e-9);
    let d_norm = d_acc.scale(0.5 / h_avg);
    let data_energy = d_norm.norm_sq();
    let snr_db = 10.0 * log10_f32(max_f32((h_avg * data_energy) / n_var, 1.0e-6));

    let payload = match cfg.format {
        PucchFormat::Format1 => PucchPayload::Format1 {
            sr: snr_db >= sr_threshold_db && d_norm.norm() > 0.25,
        },
        PucchFormat::Format1a => PucchPayload::Format1a {
            ack0: d_norm.re < 0.0,
        },
        PucchFormat::Format1b => {
            // Table 5.4.1-1: (0,0)->+1, (0,1)->-j, (1,0)->+j, (1,1)->-1.
            if d_norm.re.abs() >= d_norm.im.abs() {
                PucchPayload::Format1b {
                    ack0: d_norm.re < 0.0,
                    ack1: d_norm.re < 0.0,
                }
            } else {
                PucchPayload::Format1b {
                    ack0: d_norm.im >= 0.0,
                    ack1: d_norm.im < 0.0,
                }
            }
        }
        PucchFormat::Format2 => return Err(LteError::InvalidArg),
    };

    Ok(PucchRxResult {
        payload,
        snr_db,
        metric: data_energy,
    })
}

/// Writes one shortened `1.0 ms` subframe (`N_SF,0 = 4`, `N_SF,1 = 3`, symbol 13 blank) for
/// PUCCH Format `1/1a/1b` per 3GPP TS 36.211 §5.4.1 Table 5.4.1-3.
#[cfg(any(test, feature = "tx-lab"))]
pub fn modulate_pucch_format1_grid_shortened(
    cfg: &PucchFormat1Config,
    payload: PucchPayload,
    out_grid: &mut [Complex32; 14 * N_SC_RB],
    _permit: &TxPermitToken,
) -> LteResult<()> {
    let d0 = format1_symbol_value(payload)?;
    for x in out_grid.iter_mut() {
        *x = Complex32::ZERO;
    }
    if matches!(payload, PucchPayload::Format1 { sr: false }) {
        return Ok(());
    }

    let w_data_s0 = W_OC_4[(cfg.n_oc % 3) as usize];
    let w_data_s1 = W_OC_3[(cfg.n_oc % 3) as usize];
    let w_rs = format1_dmrs_oc(cfg.n_oc);

    for slot_rel in 0..2usize {
        let slot_idx = cfg.subframe_idx * 2 + slot_rel as u8;
        let sym_base = slot_rel * 7;
        let (u, v) = ul_dmrs_group_u_v(
            cfg.n_id_cell,
            slot_idx,
            0,
            cfg.group_hopping,
            cfg.seq_hopping,
            1,
        );
        let mut base = [Complex32::ZERO; N_SC_RB];
        ul_dmrs_base_seq(1, u, v, &mut base)?;

        if slot_rel == 0 {
            for (m, &sym_in_slot) in PUCCH_F1_DATA_SYMS_NORMAL.iter().enumerate() {
                let alpha = pucch_symbol_alpha(cfg.n_id_cell, slot_idx, sym_in_slot, cfg.n_cs);
                let row = (sym_base + sym_in_slot) * N_SC_RB;
                for n in 0..N_SC_RB {
                    let shifted = base[n] * Complex32::from_polar(1.0, alpha * (n as f32));
                    out_grid[row + n] = shifted * d0.scale(w_data_s0[m]);
                }
            }
        } else {
            for (m, &sym_in_slot) in PUCCH_F1_DATA_SYMS_SHORTENED.iter().enumerate() {
                let alpha = pucch_symbol_alpha(cfg.n_id_cell, slot_idx, sym_in_slot, cfg.n_cs);
                let row = (sym_base + sym_in_slot) * N_SC_RB;
                for n in 0..N_SC_RB {
                    let shifted = base[n] * Complex32::from_polar(1.0, alpha * (n as f32));
                    out_grid[row + n] = shifted * d0 * w_data_s1[m];
                }
            }
        }
        for (m, &sym_in_slot) in PUCCH_F1_DMRS_SYMS_NORMAL.iter().enumerate() {
            let alpha = pucch_symbol_alpha(cfg.n_id_cell, slot_idx, sym_in_slot, cfg.n_cs);
            let row = (sym_base + sym_in_slot) * N_SC_RB;
            for n in 0..N_SC_RB {
                let shifted = base[n] * Complex32::from_polar(1.0, alpha * (n as f32));
                out_grid[row + n] = shifted * w_rs[m];
            }
        }
    }
    Ok(())
}

/// Detects shortened PUCCH Format `1`, `1a`, or `1b` (`N_SF,0 = 4`, `N_SF,1 = 3`, symbol 13 blank).
pub fn detect_pucch_format1_shortened(
    cfg: &PucchFormat1Config,
    rx_grid: &[Complex32; 14 * N_SC_RB],
    sr_threshold_db: f32,
) -> LteResult<PucchRxResult> {
    let w_data_s0 = W_OC_4[(cfg.n_oc % 3) as usize];
    let w_data_s1 = W_OC_3[(cfg.n_oc % 3) as usize];
    let w_rs = format1_dmrs_oc(cfg.n_oc);

    let mut d_acc = Complex32::ZERO;
    let mut sig_power = 0.0f32;
    let mut noise_power = 0.0f32;
    let mut noise_count = 0usize;

    for slot_rel in 0..2usize {
        let slot_idx = cfg.subframe_idx * 2 + slot_rel as u8;
        let sym_base = slot_rel * 7;
        let (u, v) = ul_dmrs_group_u_v(
            cfg.n_id_cell,
            slot_idx,
            0,
            cfg.group_hopping,
            cfg.seq_hopping,
            1,
        );
        let mut base = [Complex32::ZERO; N_SC_RB];
        ul_dmrs_base_seq(1, u, v, &mut base)?;

        let mut h_est = Complex32::ZERO;
        let mut rs_samples = [Complex32::ZERO; 3];
        for (m, &sym_in_slot) in PUCCH_F1_DMRS_SYMS_NORMAL.iter().enumerate() {
            let alpha = pucch_symbol_alpha(cfg.n_id_cell, slot_idx, sym_in_slot, cfg.n_cs);
            let row = (sym_base + sym_in_slot) * N_SC_RB;
            let mut corr = Complex32::ZERO;
            for n in 0..N_SC_RB {
                let shifted = base[n] * Complex32::from_polar(1.0, alpha * (n as f32));
                corr += rx_grid[row + n] * shifted.conj();
            }
            let despread = corr.scale(1.0 / (N_SC_RB as f32)) * w_rs[m].conj();
            rs_samples[m] = despread;
            h_est += despread;
        }
        h_est = h_est.scale(1.0 / 3.0);
        for &s in &rs_samples {
            noise_power += (s - h_est).norm_sq();
            noise_count += 1;
        }
        sig_power += h_est.norm_sq();

        let mut data_est = Complex32::ZERO;
        if slot_rel == 0 {
            for (m, &sym_in_slot) in PUCCH_F1_DATA_SYMS_NORMAL.iter().enumerate() {
                let alpha = pucch_symbol_alpha(cfg.n_id_cell, slot_idx, sym_in_slot, cfg.n_cs);
                let row = (sym_base + sym_in_slot) * N_SC_RB;
                let mut corr = Complex32::ZERO;
                for n in 0..N_SC_RB {
                    let shifted = base[n] * Complex32::from_polar(1.0, alpha * (n as f32));
                    corr += rx_grid[row + n] * shifted.conj();
                }
                data_est += corr.scale(w_data_s0[m] / (N_SC_RB as f32));
            }
            data_est = data_est.scale(0.25);
        } else {
            for (m, &sym_in_slot) in PUCCH_F1_DATA_SYMS_SHORTENED.iter().enumerate() {
                let alpha = pucch_symbol_alpha(cfg.n_id_cell, slot_idx, sym_in_slot, cfg.n_cs);
                let row = (sym_base + sym_in_slot) * N_SC_RB;
                let mut corr = Complex32::ZERO;
                for n in 0..N_SC_RB {
                    let shifted = base[n] * Complex32::from_polar(1.0, alpha * (n as f32));
                    corr += rx_grid[row + n] * shifted.conj();
                }
                data_est += corr.scale(1.0 / (N_SC_RB as f32)) * w_data_s1[m].conj();
            }
            data_est = data_est.scale(1.0 / 3.0);
        }
        d_acc += data_est * h_est.conj();
    }

    let h_avg = max_f32(sig_power * 0.5, 1.0e-9);
    let n_var = max_f32(noise_power / (noise_count.max(1) as f32), 1.0e-9);
    let d_norm = d_acc.scale(0.5 / h_avg);
    let data_energy = d_norm.norm_sq();
    let snr_db = 10.0 * log10_f32(max_f32((h_avg * data_energy) / n_var, 1.0e-6));

    let payload = match cfg.format {
        PucchFormat::Format1 => PucchPayload::Format1 {
            sr: snr_db >= sr_threshold_db && d_norm.norm() > 0.25,
        },
        PucchFormat::Format1a => PucchPayload::Format1a {
            ack0: d_norm.re < 0.0,
        },
        PucchFormat::Format1b => {
            if d_norm.re.abs() >= d_norm.im.abs() {
                PucchPayload::Format1b {
                    ack0: d_norm.re < 0.0,
                    ack1: d_norm.re < 0.0,
                }
            } else {
                PucchPayload::Format1b {
                    ack0: d_norm.im >= 0.0,
                    ack1: d_norm.im < 0.0,
                }
            }
        }
        PucchFormat::Format2 => return Err(LteError::InvalidArg),
    };

    Ok(PucchRxResult {
        payload,
        snr_db,
        metric: data_energy,
    })
}

/// Writes one `1.0 ms` subframe (`[14][12]` normal-CP single-PRB grid) for PUCCH Format `2`.
///
/// Strictly gated behind `tx-lab` / `cfg(test)` and requires [`TxPermitToken`].
#[cfg(any(test, feature = "tx-lab"))]
pub fn modulate_pucch_format2_grid(
    cfg: &PucchFormat2Config,
    cqi_bits: u16,
    out_grid: &mut [Complex32; 14 * N_SC_RB],
    _permit: &TxPermitToken,
) -> LteResult<()> {
    let cw = encode_rm20(cqi_bits, cfg.a_len)?;
    let mut gold = GoldSeq::new(pucch2_c_init(cfg.n_id_cell, cfg.n_rnti, cfg.subframe_idx * 2));
    let mut syms = [Complex32::ZERO; 10];
    for (m, dst) in syms.iter_mut().enumerate() {
        let b0 = (((cw >> (2 * m)) & 1) as u8) ^ gold.next_bit();
        let b1 = (((cw >> (2 * m + 1)) & 1) as u8) ^ gold.next_bit();
        let re = if b0 == 0 { INV_SQRT2 } else { -INV_SQRT2 };
        let im = if b1 == 0 { INV_SQRT2 } else { -INV_SQRT2 };
        *dst = Complex32::new(re, im);
    }

    for x in out_grid.iter_mut() {
        *x = Complex32::ZERO;
    }

    for slot_rel in 0..2usize {
        let slot_idx = cfg.subframe_idx * 2 + slot_rel as u8;
        let sym_base = slot_rel * 7;
        let (u, v) = ul_dmrs_group_u_v(
            cfg.n_id_cell,
            slot_idx,
            0,
            cfg.group_hopping,
            cfg.seq_hopping,
            1,
        );
        let mut base = [Complex32::ZERO; N_SC_RB];
        ul_dmrs_base_seq(1, u, v, &mut base)?;

        for (m, &sym_in_slot) in PUCCH_F2_DATA_SYMS_NORMAL.iter().enumerate() {
            let alpha = pucch_symbol_alpha(cfg.n_id_cell, slot_idx, sym_in_slot, cfg.n_cs);
            let row = (sym_base + sym_in_slot) * N_SC_RB;
            let d = syms[slot_rel * 5 + m];
            for n in 0..N_SC_RB {
                let shifted = base[n] * Complex32::from_polar(1.0, alpha * (n as f32));
                out_grid[row + n] = shifted * d;
            }
        }
        for &sym_in_slot in &PUCCH_F2_DMRS_SYMS_NORMAL {
            let alpha = pucch_symbol_alpha(cfg.n_id_cell, slot_idx, sym_in_slot, cfg.n_cs);
            let row = (sym_base + sym_in_slot) * N_SC_RB;
            for n in 0..N_SC_RB {
                out_grid[row + n] = base[n] * Complex32::from_polar(1.0, alpha * (n as f32));
            }
        }
    }
    Ok(())
}

/// Decodes PUCCH Format `2` CQI bits from a demodulated `[14][12]` normal-CP single-PRB grid.
pub fn decode_pucch_format2(
    cfg: &PucchFormat2Config,
    rx_grid: &[Complex32; 14 * N_SC_RB],
) -> LteResult<PucchRxResult> {
    let mut gold = GoldSeq::new(pucch2_c_init(cfg.n_id_cell, cfg.n_rnti, cfg.subframe_idx * 2));
    let mut llrs = [0.0f32; 20];
    let mut sig_power = 0.0f32;
    let mut noise_power = 0.0f32;
    let mut noise_count = 0usize;

    for slot_rel in 0..2usize {
        let slot_idx = cfg.subframe_idx * 2 + slot_rel as u8;
        let sym_base = slot_rel * 7;
        let (u, v) = ul_dmrs_group_u_v(
            cfg.n_id_cell,
            slot_idx,
            0,
            cfg.group_hopping,
            cfg.seq_hopping,
            1,
        );
        let mut base = [Complex32::ZERO; N_SC_RB];
        ul_dmrs_base_seq(1, u, v, &mut base)?;

        let mut h_rs = [Complex32::ZERO; 2];
        for (m, &sym_in_slot) in PUCCH_F2_DMRS_SYMS_NORMAL.iter().enumerate() {
            let alpha = pucch_symbol_alpha(cfg.n_id_cell, slot_idx, sym_in_slot, cfg.n_cs);
            let row = (sym_base + sym_in_slot) * N_SC_RB;
            let mut acc = Complex32::ZERO;
            for n in 0..N_SC_RB {
                let shifted = base[n] * Complex32::from_polar(1.0, alpha * (n as f32));
                acc += rx_grid[row + n] * shifted.conj();
            }
            h_rs[m] = acc.scale(1.0 / (N_SC_RB as f32));
        }
        let h_est = (h_rs[0] + h_rs[1]).scale(0.5);
        sig_power += h_est.norm_sq();
        noise_power += (h_rs[0] - h_rs[1]).norm_sq() * 0.5;
        noise_count += 1;

        let n_var = max_f32((h_rs[0] - h_rs[1]).norm_sq() * 0.5, 1.0e-6);
        let scale = (2.0 * INV_SQRT2) / n_var;

        for (m, &sym_in_slot) in PUCCH_F2_DATA_SYMS_NORMAL.iter().enumerate() {
            let alpha = pucch_symbol_alpha(cfg.n_id_cell, slot_idx, sym_in_slot, cfg.n_cs);
            let row = (sym_base + sym_in_slot) * N_SC_RB;
            let mut acc = Complex32::ZERO;
            for n in 0..N_SC_RB {
                let shifted = base[n] * Complex32::from_polar(1.0, alpha * (n as f32));
                acc += rx_grid[row + n] * shifted.conj();
            }
            let d_hat = acc.scale(1.0 / (N_SC_RB as f32)) * h_est.conj();
            let c0 = gold.next_bit();
            let c1 = gold.next_bit();
            let l0 = d_hat.re * scale;
            let l1 = d_hat.im * scale;
            let idx = (slot_rel * 5 + m) * 2;
            llrs[idx] = if c0 == 0 { l0 } else { -l0 };
            llrs[idx + 1] = if c1 == 0 { l1 } else { -l1 };
        }
    }

    let (decoded, margin) = decode_rm20_soft(&llrs, cfg.a_len)?;
    let avg_sig = max_f32(sig_power * 0.5, 1.0e-9);
    let avg_noise = max_f32(noise_power / (noise_count.max(1) as f32), 1.0e-9);
    let snr_db = 10.0 * log10_f32(max_f32(avg_sig / avg_noise, 1.0e-6));

    Ok(PucchRxResult {
        payload: PucchPayload::Format2 {
            bits: decoded,
            len: cfg.a_len,
        },
        snr_db,
        metric: margin,
    })
}

/// Modulates a single-PRB `[14][12]` normal-CP PUCCH grid into a full `1.0 ms` SC-FDMA
/// time-domain subframe with TS 36.211 §5.4.3 slot-1 band-edge PRB mirroring
/// (`prb_idx` in slot 0, `n_rb_ul - 1 - prb_idx` in slot 1).
///
/// Rejects [`CyclicPrefix::Extended`] with [`LteError::Unsupported`] rather than silently
/// truncating symbol 6 of the 14-symbol grid.
///
/// Strictly gated behind `tx-lab` / `cfg(test)` and requires [`TxPermitToken`].
#[cfg(any(test, feature = "tx-lab"))]
pub fn modulate_pucch_subframe(
    prb_grid: &[Complex32; 14 * N_SC_RB],
    prb_idx: usize,
    n_rb_ul: usize,
    cp: CyclicPrefix,
    fft_work: &mut [Complex32],
    sym_sc_buf: &mut [Complex32],
    out_samples: &mut [Complex32],
    permit: &TxPermitToken,
) -> LteResult<()> {
    if cp != CyclicPrefix::Normal {
        return Err(LteError::Unsupported);
    }
    let n_fft = fft_work.len();
    let n_sc = n_rb_ul * N_SC_RB;
    if prb_idx >= n_rb_ul || sym_sc_buf.len() < 7 * n_sc {
        return Err(LteError::InvalidArg);
    }
    let slot_samples = cp.slot_samples(n_fft);
    if out_samples.len() < 2 * slot_samples {
        return Err(LteError::BufferTooSmall);
    }

    for slot_rel in 0..2usize {
        let slot_prb = pucch_slot_prb(prb_idx, slot_rel, n_rb_ul);
        for x in sym_sc_buf[..7 * n_sc].iter_mut() {
            *x = Complex32::ZERO;
        }
        for sym in 0..7usize {
            let src = ((slot_rel * 7) + sym) * N_SC_RB;
            let dst = sym * n_sc + slot_prb * N_SC_RB;
            sym_sc_buf[dst..dst + N_SC_RB].copy_from_slice(&prb_grid[src..src + N_SC_RB]);
        }
        scfdma_mod_slot(
            &sym_sc_buf[..7 * n_sc],
            cp,
            n_rb_ul,
            fft_work,
            &mut out_samples[slot_rel * slot_samples..(slot_rel + 1) * slot_samples],
            permit,
        )?;
    }
    Ok(())
}

/// Demodulates a `1.0 ms` normal-CP SC-FDMA subframe into a `[14][12]` single-PRB PUCCH grid,
/// reversing TS 36.211 §5.4.3 slot-1 band-edge PRB mirroring (`prb_idx` in slot 0,
/// `n_rb_ul - 1 - prb_idx` in slot 1).
pub fn demodulate_pucch_subframe(
    td_samples: &[Complex32],
    prb_idx: usize,
    n_rb_ul: usize,
    cp: CyclicPrefix,
    fft_work: &mut [Complex32],
    sym_sc_buf: &mut [Complex32],
    out_prb_grid: &mut [Complex32; 14 * N_SC_RB],
) -> LteResult<()> {
    if cp != CyclicPrefix::Normal {
        return Err(LteError::Unsupported);
    }
    let n_fft = fft_work.len();
    let n_sc = n_rb_ul * N_SC_RB;
    if prb_idx >= n_rb_ul || sym_sc_buf.len() < 7 * n_sc {
        return Err(LteError::InvalidArg);
    }
    let slot_samples = cp.slot_samples(n_fft);
    if td_samples.len() < 2 * slot_samples {
        return Err(LteError::BufferTooShort);
    }

    for slot_rel in 0..2usize {
        let slot_prb = pucch_slot_prb(prb_idx, slot_rel, n_rb_ul);
        scfdma_demod_slot(
            &td_samples[slot_rel * slot_samples..(slot_rel + 1) * slot_samples],
            cp,
            n_rb_ul,
            fft_work,
            &mut sym_sc_buf[..7 * n_sc],
        )?;
        for sym in 0..7usize {
            let src = sym * n_sc + slot_prb * N_SC_RB;
            let dst = (slot_rel * 7 + sym) * N_SC_RB;
            out_prb_grid[dst..dst + N_SC_RB].copy_from_slice(&sym_sc_buf[src..src + N_SC_RB]);
        }
    }
    Ok(())
}
