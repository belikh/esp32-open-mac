//! 3GPP TS 36.211 §5.3 / TS 36.212 §5.2.2 Physical Uplink Shared Channel (`PUSCH`).
//!
//! - Transmit chain (strictly gated behind `#[cfg(any(test, feature = "tx-lab"))]` + [`TxPermitToken`]):
//!   CRC-24A (plus multi-code-block CRC-24B segmentation when `A + 24 > 6144`) -> LTE Turbo encode
//!   (`crate::phy::turbo`) -> circular-buffer rate match -> Gold scrambling -> QPSK / 16QAM mapping
//!   -> DFT transform precoding -> SC-FDMA modulation with UL DM-RS.
//! - Receive chain (always enabled for host eNodeB loopback verification):
//!   SC-FDMA demodulation -> UL DM-RS LS channel estimation + linear slope-invariant noise estimate
//!   -> ZF or MMSE frequency-domain equalisation -> IDFT transform deprecoding -> exact max-log
//!   QPSK / 16QAM soft LLR demapping (`crate::phy::pdcch_pdsch`) -> descramble -> rate dematch
//!   -> Max-Log-MAP Turbo decode -> CRC-24B / CRC-24A check.

use crate::phy::crs::GoldSeq;
use crate::phy::fft::{CyclicPrefix, N_SC_RB};
use crate::phy::math::{log10_f32, max_f32, Complex32};
use crate::phy::pdcch_pdsch::{
    demap_16qam_soft, demap_64qam_soft, demap_qpsk_soft, Modulation,
};
#[cfg(any(test, feature = "tx-lab"))]
use crate::phy::pdcch_pdsch::map_64qam_symbol;
use crate::phy::turbo::{
    crc24b_bits, prev_code_block_size, rate_dematch_turbo, select_code_block_size, turbo_decode,
    TurboConfig, TurboScratch, TURBO_MAX_K,
};
#[cfg(any(test, feature = "tx-lab"))]
use crate::phy::turbo::{crc24a_bits, rate_match_turbo, turbo_encode};
use crate::ul::scfdma::{
    is_supported_ul_n_rb, scfdma_demod_symbol, transform_deprecode, ul_dmrs_sequence_with_cp,
};
#[cfg(any(test, feature = "tx-lab"))]
use crate::ul::scfdma::{scfdma_mod_symbol, transform_precode};
#[cfg(any(test, feature = "tx-lab"))]
use crate::ul::TxPermitToken;
use crate::{LteError, LteResult};

#[cfg(any(test, feature = "tx-lab"))]
use crate::phy::math::INV_SQRT2;
#[cfg(any(test, feature = "tx-lab"))]
const INV_SQRT10: f32 = 0.316_227_76;

/// Scrambling initialisation `c_init` for PUSCH (3GPP TS 36.211 §5.3.1):
/// `n_RNTI * 2^14 + q * 2^13 + floor(n_s / 2) * 2^9 + N_ID_cell`.
#[inline]
pub const fn pusch_c_init(n_rnti: u16, q: u8, slot_idx: u8, n_id_cell: u16) -> u32 {
    (n_rnti as u32) * (1 << 14)
        + ((q as u32) & 1) * (1 << 13)
        + ((slot_idx as u32) / 2) * (1 << 9)
        + (n_id_cell as u32)
}

/// Returns the two subframe symbol indices carrying PUSCH DM-RS (`[3, 10]` normal, `[2, 8]` ext).
#[inline]
pub const fn pusch_dmrs_symbols(cp: CyclicPrefix) -> [usize; 2] {
    match cp {
        CyclicPrefix::Normal => [3, 10],
        CyclicPrefix::Extended => [2, 8],
    }
}

/// Returns the number of data SC-FDMA symbols in one `1.0 ms` subframe (`12` normal, `10` ext).
#[inline]
pub const fn pusch_data_symbols_per_subframe(cp: CyclicPrefix) -> usize {
    cp.symbols_per_subframe() - 2
}

/// Returns `true` if PUSCH in `subframe` with allocation `[prb_start..prb_start + prb_len)` must
/// omit its last SC-FDMA symbol (`N_SRS = 1`, 3GPP TS 36.211 §5.3.4 / TS 36.212 §5.2.2.6).
///
/// Under `srs-SubframeConfig = sc2` (`2`, TS 36.211 Table 5.5.3.3-2), only normal UL subframes
/// `3` and `8` are cell-specific SRS subframes, and under `srs-BandwidthConfig = bw7` (`C_SRS = 7`,
/// Table 5.5.3.2-1 on `N_RB^UL = 6`), the cell-specific SRS region is `PRB 1..=4`.
#[inline]
pub const fn pusch_srs_shortened(
    subframe: u8,
    prb_start: usize,
    prb_len: usize,
    srs_subframe_cfg: u8,
) -> bool {
    srs_subframe_cfg == 2
        && (subframe == 3 || subframe == 8)
        && prb_len > 0
        && prb_start < 5
        && prb_start + prb_len > 1
}

/// Returns the number of data SC-FDMA symbols, subtracting 1 when SRS-shortened (`N_SRS = 1`).
#[inline]
pub const fn pusch_data_symbols_with_srs(cp: CyclicPrefix, shortened_srs: bool) -> usize {
    let base = pusch_data_symbols_per_subframe(cp);
    if shortened_srs { base - 1 } else { base }
}

/// Returns the number of Turbo code blocks `C` required for transport block length `tb_bit_len`.
#[inline]
pub const fn pusch_code_block_count(tb_bit_len: usize) -> usize {
    let b = tb_bit_len + 24;
    if b <= TURBO_MAX_K {
        1
    } else {
        b.div_ceil(TURBO_MAX_K - 24)
    }
}

/// Equaliser mode for PUSCH frequency-domain reception.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PuschEqualiser {
    /// Zero-forcing equaliser (`H* / |H|^2`).
    Zf,
    /// Minimum mean-square error equaliser (`H* / (|H|^2 + sigma^2)`).
    Mmse,
}

/// PUSCH subframe configuration shared by TX and RX paths.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PuschConfig {
    pub n_id_cell: u16,
    pub n_rnti: u16,
    pub subframe_idx: u8,
    pub n_rb_ul: usize,
    pub prb_start: usize,
    pub prb_len: usize,
    pub n_fft: usize,
    pub cp: CyclicPrefix,
    pub modulation: Modulation,
    pub rv_idx: u8,
    /// Transport block payload size in bits (excluding the 24-bit CRC-24A).
    pub tb_bit_len: usize,
    pub n_dmrs_1: u8,
    pub n_dmrs_2: u8,
    pub delta_ss: u8,
    pub group_hopping: bool,
    pub seq_hopping: bool,
}

impl PuschConfig {
    /// Validates basic allocation, FFT geometry, RV index, and buffer capacity.
    pub fn validate(&self) -> LteResult<()> {
        if self.subframe_idx > 9
            || self.prb_len == 0
            || !is_supported_ul_n_rb(self.prb_len)
            || self.prb_start + self.prb_len > self.n_rb_ul
            || self.n_fft < 2
            || !self.n_fft.is_power_of_two()
            || self.n_rb_ul * N_SC_RB > self.n_fft
            || self.rv_idx > 3
            || self.tb_bit_len == 0
            || self.tb_bit_len > self.coded_bit_len()
        {
            return Err(LteError::InvalidArg);
        }
        Ok(())
    }

    /// Total coded bits fitting into the allocated subframe REs.
    #[inline]
    pub const fn coded_bit_len(&self) -> usize {
        self.coded_bit_len_with_srs(false)
    }

    /// Total coded bits fitting into the allocated subframe REs, accounting for `N_SRS = 1`
    /// symbol-13 shortening (3GPP TS 36.211 §5.3.4).
    #[inline]
    pub const fn coded_bit_len_with_srs(&self, shortened_srs: bool) -> usize {
        pusch_data_symbols_with_srs(self.cp, shortened_srs)
            * (self.prb_len * N_SC_RB)
            * self.modulation.bits_per_symbol()
    }
}

/// Maps `(row, col)` of the 3GPP TS 36.212 §5.2.2.8 `(R_mux = M_sc, C_mux = N_symb^PUSCH)`
/// channel interleaver matrix to its pre-interleaving modulation symbol index `g_k`.
///
/// Symbols are written row-by-row (`r = 0..M_sc`, `c = 0..C_mux`) and read out column-by-column
/// (`c = 0..C_mux`, `r = 0..M_sc`) across SC-FDMA data symbols.
#[inline]
pub const fn pusch_interleave_sym_idx(row: usize, col: usize, c_mux: usize) -> usize {
    row * c_mux + col
}

/// Verified metadata emitted alongside a decoded PUSCH transport block.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct PuschRxResult {
    pub tb_bit_len: usize,
    pub tb_byte_len: usize,
    pub snr_db: f32,
    pub noise_var: f32,
    pub rv_idx: u8,
}

/// Caller-provided working buffers for zero-heap, `< 3 KiB`-stack PUSCH reception.
pub struct PuschScratch<'a> {
    pub fft_work: &'a mut [Complex32],
    pub dft_work: &'a mut [Complex32],
    pub full_sc: &'a mut [Complex32],
    pub sym_a: &'a mut [Complex32],
    pub sym_b: &'a mut [Complex32],
    pub h_slot0: &'a mut [Complex32],
    pub h_slot1: &'a mut [Complex32],
    pub llrs: &'a mut [f32],
    pub s0: &'a mut [f32],
    pub s1: &'a mut [f32],
    pub s2: &'a mut [f32],
    pub cb_bits: &'a mut [u8],
    pub turbo: TurboScratch<'a>,
}

/// Caller-provided working buffers for `tx-lab` / test PUSCH synthesis.
#[cfg(any(test, feature = "tx-lab"))]
pub struct PuschTxScratch<'a> {
    pub fft_work: &'a mut [Complex32],
    pub dft_work: &'a mut [Complex32],
    pub full_sc: &'a mut [Complex32],
    pub sym_a: &'a mut [Complex32],
    pub sym_b: &'a mut [Complex32],
    pub b_bits: &'a mut [u8],
    pub cb_in: &'a mut [u8],
    pub d0: &'a mut [u8],
    pub d1: &'a mut [u8],
    pub d2: &'a mut [u8],
    pub coded_bits: &'a mut [u8],
}

/// Maps 2 bits to a TS 36.211 §7.1.2 QPSK constellation symbol.
#[cfg(any(test, feature = "tx-lab"))]
#[inline]
pub fn map_qpsk_symbol(b0: u8, b1: u8) -> Complex32 {
    let re = if (b0 & 1) == 0 { INV_SQRT2 } else { -INV_SQRT2 };
    let im = if (b1 & 1) == 0 { INV_SQRT2 } else { -INV_SQRT2 };
    Complex32::new(re, im)
}

/// Maps 4 bits to a TS 36.211 §7.1.3 16QAM constellation symbol.
#[cfg(any(test, feature = "tx-lab"))]
#[inline]
pub fn map_16qam_symbol(b0: u8, b1: u8, b2: u8, b3: u8) -> Complex32 {
    let re_mag = if (b2 & 1) == 0 { INV_SQRT10 } else { 3.0 * INV_SQRT10 };
    let im_mag = if (b3 & 1) == 0 { INV_SQRT10 } else { 3.0 * INV_SQRT10 };
    let re = if (b0 & 1) == 0 { re_mag } else { -re_mag };
    let im = if (b1 & 1) == 0 { im_mag } else { -im_mag };
    Complex32::new(re, im)
}

#[cfg(any(test, feature = "tx-lab"))]
fn write_crc24_bits(out: &mut [u8], crc: u32) {
    for i in 0..24 {
        out[i] = ((crc >> (23 - i)) & 1) as u8;
    }
}

fn read_crc24_bits(bits: &[u8]) -> u32 {
    let mut reg = 0u32;
    for &b in &bits[..24] {
        reg = (reg << 1) | ((b & 1) as u32);
    }
    reg
}

#[cfg(any(test, feature = "tx-lab"))]
fn unpack_bytes_msb(bytes: &[u8], bit_len: usize, out: &mut [u8]) -> LteResult<()> {
    if bytes.len() < bit_len.div_ceil(8) || out.len() < bit_len {
        return Err(LteError::BufferTooShort);
    }
    for (i, dst) in out[..bit_len].iter_mut().enumerate() {
        *dst = (bytes[i / 8] >> (7 - (i % 8))) & 1;
    }
    Ok(())
}

/// Computes `(k_cb, num_filler, data_bits_in_cb)` for code block `cb_idx` in `0..num_cb`
/// per 3GPP TS 36.212 §5.1.2 (`C-`, `C+`, `K-`, `K+`, `F`).
///
/// Filler bits `F` are prepended strictly to code block `0`, followed by `C-` blocks of size `K-`
/// and `C+` blocks of size `K+`.
pub(crate) fn code_block_geometry(
    b_total: usize,
    num_cb: usize,
    cb_idx: usize,
) -> LteResult<(usize, usize, usize)> {
    if num_cb == 0 || cb_idx >= num_cb {
        return Err(LteError::InvalidArg);
    }
    if num_cb == 1 {
        let (k_plus, fill) = select_code_block_size(b_total).ok_or(LteError::Unsupported)?;
        return Ok((k_plus, fill, b_total));
    }
    let b_prime = b_total + num_cb * 24;
    let min_k = b_prime.div_ceil(num_cb);
    let (k_plus, _) = select_code_block_size(min_k).ok_or(LteError::Unsupported)?;
    let k_minus = prev_code_block_size(k_plus).ok_or(LteError::Unsupported)?;
    let delta_k = k_plus - k_minus;
    let c_minus = (num_cb * k_plus - b_prime) / delta_k;
    let c_plus = num_cb - c_minus;
    let total_filler = c_plus * k_plus + c_minus * k_minus - b_prime;

    let k_r = if cb_idx < c_minus { k_minus } else { k_plus };
    let fill_r = if cb_idx == 0 { total_filler } else { 0 };
    if k_r < fill_r + 24 {
        return Err(LteError::InvalidArg);
    }
    let data_len = k_r - fill_r - 24;
    Ok((k_r, fill_r, data_len))
}

/// Synthesises a complete `1.0 ms` baseband PUSCH subframe (`SC-FDMA` + `DM-RS` + `7.5 kHz` shift).
///
/// Strictly gated behind `tx-lab` / `cfg(test)` and requires [`TxPermitToken`].
#[cfg(any(test, feature = "tx-lab"))]
pub fn pusch_tx_subframe(
    cfg: &PuschConfig,
    tb_bytes: &[u8],
    scratch: &mut PuschTxScratch<'_>,
    out_samples: &mut [Complex32],
    permit: &TxPermitToken,
) -> LteResult<usize> {
    pusch_tx_subframe_inner(cfg, tb_bytes, false, scratch, out_samples, permit)
}

/// Synthesises an SRS-shortened PUSCH subframe (`N_SRS = 1`, omitting symbol 13, 11 data symbols
/// for Normal CP) per 3GPP TS 36.211 §5.3.4.
///
/// Strictly gated behind `tx-lab` / `cfg(test)` and requires [`TxPermitToken`].
#[cfg(any(test, feature = "tx-lab"))]
pub fn pusch_tx_subframe_shortened(
    cfg: &PuschConfig,
    tb_bytes: &[u8],
    scratch: &mut PuschTxScratch<'_>,
    out_samples: &mut [Complex32],
    permit: &TxPermitToken,
) -> LteResult<usize> {
    pusch_tx_subframe_inner(cfg, tb_bytes, true, scratch, out_samples, permit)
}

#[cfg(any(test, feature = "tx-lab"))]
fn pusch_tx_subframe_inner(
    cfg: &PuschConfig,
    tb_bytes: &[u8],
    shortened_srs: bool,
    scratch: &mut PuschTxScratch<'_>,
    out_samples: &mut [Complex32],
    permit: &TxPermitToken,
) -> LteResult<usize> {
    cfg.validate()?;
    let n_sc_full = cfg.n_rb_ul * N_SC_RB;
    let m_sc = cfg.prb_len * N_SC_RB;
    let n_sym_sf = cfg.cp.symbols_per_subframe();
    let total_samples = cfg.cp.subframe_samples(cfg.n_fft);
    let coded_len = cfg.coded_bit_len_with_srs(shortened_srs);
    let b_total = cfg.tb_bit_len + 24;

    if out_samples.len() < total_samples {
        return Err(LteError::BufferTooSmall);
    }
    if scratch.fft_work.len() < cfg.n_fft
        || scratch.dft_work.len() < m_sc
        || scratch.full_sc.len() < n_sc_full
        || scratch.sym_a.len() < m_sc
        || scratch.sym_b.len() < m_sc
        || scratch.b_bits.len() < b_total
        || scratch.coded_bits.len() < coded_len
    {
        return Err(LteError::BufferTooSmall);
    }

    // 1. Append CRC-24A to transport block bits.
    unpack_bytes_msb(tb_bytes, cfg.tb_bit_len, &mut scratch.b_bits[..cfg.tb_bit_len])?;
    let crc_a = crc24a_bits(&scratch.b_bits[..cfg.tb_bit_len]);
    write_crc24_bits(&mut scratch.b_bits[cfg.tb_bit_len..b_total], crc_a);

    // 2. Code-block segmentation (CRC-24B when C > 1), Turbo encode, and rate match.
    let num_cb = pusch_code_block_count(cfg.tb_bit_len);
    let q_mod = cfg.modulation.bits_per_symbol();
    let mut b_off = 0usize;
    let mut e_off = 0usize;
    let g_units = coded_len / q_mod;
    let gamma = g_units % num_cb;

    for cb_idx in 0..num_cb {
        let (k, fill, data_len) = code_block_geometry(b_total, num_cb, cb_idx)?;
        let e_cb = q_mod * (if cb_idx < num_cb - gamma { g_units / num_cb } else { g_units / num_cb + 1 });
        if scratch.cb_in.len() < k
            || scratch.d0.len() < k + 4
            || scratch.d1.len() < k + 4
            || scratch.d2.len() < k + 4
        {
            return Err(LteError::BufferTooSmall);
        }
        for x in scratch.cb_in[..fill].iter_mut() {
            *x = 0;
        }
        scratch.cb_in[fill..fill + data_len]
            .copy_from_slice(&scratch.b_bits[b_off..b_off + data_len]);
        b_off += data_len;
        if num_cb > 1 {
            let crc_b = crc24b_bits(&scratch.cb_in[fill..fill + data_len]);
            write_crc24_bits(&mut scratch.cb_in[fill + data_len..k], crc_b);
        }

        turbo_encode(
            &scratch.cb_in[..k],
            &mut scratch.d0[..k + 4],
            &mut scratch.d1[..k + 4],
            &mut scratch.d2[..k + 4],
        )?;
        rate_match_turbo(
            &scratch.d0[..k + 4],
            &scratch.d1[..k + 4],
            &scratch.d2[..k + 4],
            fill,
            cfg.rv_idx,
            None,
            &mut scratch.coded_bits[e_off..e_off + e_cb],
        )?;
        e_off += e_cb;
    }

    // 3 & 4. TS 36.212 §5.2.2.8 (R_mux = M_sc, C_mux = N_symb^PUSCH) channel interleaving,
    // Gold scrambling (TS 36.211 §5.3.1), QPSK/16QAM mapping, DFT transform precoding,
    // and SC-FDMA modulation (+ UL DM-RS).
    let mut gold = GoldSeq::new(pusch_c_init(cfg.n_rnti, 0, cfg.subframe_idx * 2, cfg.n_id_cell));
    let c_mux = pusch_data_symbols_with_srs(cfg.cp, shortened_srs);
    let active_syms = if shortened_srs { n_sym_sf - 1 } else { n_sym_sf };
    let dmrs_syms = pusch_dmrs_symbols(cfg.cp);
    let n_sym_slot = cfg.cp.symbols_per_slot();
    let k_start = cfg.prb_start * N_SC_RB;
    let mut data_col = 0usize;
    let mut sample_off = 0usize;

    for sym in 0..n_sym_sf {
        let slot_rel = sym / n_sym_slot;
        let sym_in_slot = sym % n_sym_slot;
        let cp_len = cfg.cp.cp_len(cfg.n_fft, sym_in_slot);

        if sym >= active_syms {
            for s in out_samples[sample_off..sample_off + cp_len + cfg.n_fft].iter_mut() {
                *s = Complex32::ZERO;
            }
            sample_off += cp_len + cfg.n_fft;
            continue;
        }

        for x in scratch.full_sc[..n_sc_full].iter_mut() {
            *x = Complex32::ZERO;
        }

        if sym == dmrs_syms[0] || sym == dmrs_syms[1] {
            let slot_idx = cfg.subframe_idx * 2 + slot_rel as u8;
            ul_dmrs_sequence_with_cp(
                cfg.prb_len,
                cfg.n_id_cell,
                slot_idx,
                cfg.n_dmrs_1,
                cfg.n_dmrs_2,
                cfg.delta_ss,
                cfg.group_hopping,
                cfg.seq_hopping,
                cfg.cp,
                &mut scratch.full_sc[k_start..k_start + m_sc],
            )?;
        } else {
            match cfg.modulation {
                Modulation::Qpsk => {
                    for (r, dst) in scratch.sym_a[..m_sc].iter_mut().enumerate() {
                        let g_bit = pusch_interleave_sym_idx(r, data_col, c_mux) * 2;
                        let b0 = scratch.coded_bits[g_bit] ^ gold.next_bit();
                        let b1 = scratch.coded_bits[g_bit + 1] ^ gold.next_bit();
                        *dst = map_qpsk_symbol(b0, b1);
                    }
                }
                Modulation::Qam16 => {
                    for (r, dst) in scratch.sym_a[..m_sc].iter_mut().enumerate() {
                        let g_bit = pusch_interleave_sym_idx(r, data_col, c_mux) * 4;
                        let b0 = scratch.coded_bits[g_bit] ^ gold.next_bit();
                        let b1 = scratch.coded_bits[g_bit + 1] ^ gold.next_bit();
                        let b2 = scratch.coded_bits[g_bit + 2] ^ gold.next_bit();
                        let b3 = scratch.coded_bits[g_bit + 3] ^ gold.next_bit();
                        *dst = map_16qam_symbol(b0, b1, b2, b3);
                    }
                }
                Modulation::Qam64 => {
                    for (r, dst) in scratch.sym_a[..m_sc].iter_mut().enumerate() {
                        let g_bit = pusch_interleave_sym_idx(r, data_col, c_mux) * 6;
                        let b0 = scratch.coded_bits[g_bit] ^ gold.next_bit();
                        let b1 = scratch.coded_bits[g_bit + 1] ^ gold.next_bit();
                        let b2 = scratch.coded_bits[g_bit + 2] ^ gold.next_bit();
                        let b3 = scratch.coded_bits[g_bit + 3] ^ gold.next_bit();
                        let b4 = scratch.coded_bits[g_bit + 4] ^ gold.next_bit();
                        let b5 = scratch.coded_bits[g_bit + 5] ^ gold.next_bit();
                        *dst = map_64qam_symbol(b0, b1, b2, b3, b4, b5);
                    }
                }
            }
            data_col += 1;
            transform_precode(
                &scratch.sym_a[..m_sc],
                &mut scratch.sym_b[..m_sc],
                &mut scratch.dft_work[..m_sc],
                permit,
            )?;
            scratch.full_sc[k_start..k_start + m_sc].copy_from_slice(&scratch.sym_b[..m_sc]);
        }

        scfdma_mod_symbol(
            &scratch.full_sc[..n_sc_full],
            cp_len,
            cfg.n_rb_ul,
            &mut scratch.fft_work[..cfg.n_fft],
            &mut out_samples[sample_off..],
            permit,
        )?;
        sample_off += cp_len + cfg.n_fft;
    }

    Ok(total_samples)
}

/// Estimates channel `H_ls[k]` at a DM-RS symbol and returns slope-invariant noise variance.
fn estimate_dmrs_channel(
    rx_sc: &[Complex32],
    ref_dmrs: &[Complex32],
    h_out: &mut [Complex32],
) -> f32 {
    let m_sc = rx_sc.len();
    for k in 0..m_sc {
        h_out[k] = rx_sc[k] * ref_dmrs[k].conj();
    }
    if m_sc < 3 {
        return 1.0e-6;
    }
    // Linear slope cancels identically in H[k] - 0.5 * (H[k-1] + H[k+1]); variance is 1.5 * sigma^2.
    let mut err_sum = 0.0f32;
    let mut count = 0usize;
    for k in 1..(m_sc - 1) {
        let interp = (h_out[k - 1] + h_out[k + 1]).scale(0.5);
        err_sum += (h_out[k] - interp).norm_sq();
        count += 1;
    }
    max_f32((err_sum / (count as f32)) / 1.5, 1.0e-6)
}

/// Demodulates a PUSCH subframe, performs DM-RS channel estimation, equalisation (`ZF` or `MMSE`),
/// IDFT deprecoding, soft LLR demapping, and descrambling into `scratch.llrs`.
///
/// Returns `(coded_bit_len, snr_db, noise_var)`.
pub fn pusch_rx_llrs(
    cfg: &PuschConfig,
    rx_samples: &[Complex32],
    equaliser: PuschEqualiser,
    scratch: &mut PuschScratch<'_>,
) -> LteResult<(usize, f32, f32)> {
    pusch_rx_llrs_inner(cfg, rx_samples, false, equaliser, scratch)
}

/// SRS-shortened variant of [`pusch_rx_llrs`] (`N_SRS = 1`, omitting symbol 13).
pub fn pusch_rx_llrs_shortened(
    cfg: &PuschConfig,
    rx_samples: &[Complex32],
    equaliser: PuschEqualiser,
    scratch: &mut PuschScratch<'_>,
) -> LteResult<(usize, f32, f32)> {
    pusch_rx_llrs_inner(cfg, rx_samples, true, equaliser, scratch)
}

fn pusch_rx_llrs_inner(
    cfg: &PuschConfig,
    rx_samples: &[Complex32],
    shortened_srs: bool,
    equaliser: PuschEqualiser,
    scratch: &mut PuschScratch<'_>,
) -> LteResult<(usize, f32, f32)> {
    cfg.validate()?;
    let n_sc_full = cfg.n_rb_ul * N_SC_RB;
    let m_sc = cfg.prb_len * N_SC_RB;
    let n_sym_sf = cfg.cp.symbols_per_subframe();
    let total_samples = if shortened_srs {
        let last_cp = cfg.cp.cp_len(cfg.n_fft, cfg.cp.symbols_per_slot() - 1);
        cfg.cp.subframe_samples(cfg.n_fft) - (last_cp + cfg.n_fft)
    } else {
        cfg.cp.subframe_samples(cfg.n_fft)
    };
    let coded_len = cfg.coded_bit_len_with_srs(shortened_srs);

    if rx_samples.len() < total_samples {
        return Err(LteError::BufferTooShort);
    }
    if scratch.fft_work.len() < cfg.n_fft
        || scratch.dft_work.len() < m_sc
        || scratch.full_sc.len() < n_sc_full
        || scratch.sym_a.len() < m_sc
        || scratch.sym_b.len() < m_sc
        || scratch.h_slot0.len() < m_sc
        || scratch.h_slot1.len() < m_sc
        || scratch.llrs.len() < coded_len
    {
        return Err(LteError::BufferTooSmall);
    }

    let dmrs_syms = pusch_dmrs_symbols(cfg.cp);
    let n_sym_slot = cfg.cp.symbols_per_slot();
    let k_start = cfg.prb_start * N_SC_RB;

    // Pass 1: estimate channel at both DM-RS symbols.
    let mut off_dmrs0 = 0usize;
    let mut off_dmrs1 = 0usize;
    let mut cursor = 0usize;
    for sym in 0..n_sym_sf {
        let cp_len = cfg.cp.cp_len(cfg.n_fft, sym % n_sym_slot);
        if sym == dmrs_syms[0] {
            off_dmrs0 = cursor;
        } else if sym == dmrs_syms[1] {
            off_dmrs1 = cursor;
        }
        cursor += cp_len + cfg.n_fft;
    }

    scfdma_demod_symbol(
        &rx_samples[off_dmrs0..],
        cfg.cp.cp_len(cfg.n_fft, dmrs_syms[0] % n_sym_slot),
        cfg.n_rb_ul,
        &mut scratch.fft_work[..cfg.n_fft],
        &mut scratch.full_sc[..n_sc_full],
    )?;
    ul_dmrs_sequence_with_cp(
        cfg.prb_len,
        cfg.n_id_cell,
        cfg.subframe_idx * 2,
        cfg.n_dmrs_1,
        cfg.n_dmrs_2,
        cfg.delta_ss,
        cfg.group_hopping,
        cfg.seq_hopping,
        cfg.cp,
        &mut scratch.sym_a[..m_sc],
    )?;
    let n0 = estimate_dmrs_channel(
        &scratch.full_sc[k_start..k_start + m_sc],
        &scratch.sym_a[..m_sc],
        &mut scratch.h_slot0[..m_sc],
    );

    scfdma_demod_symbol(
        &rx_samples[off_dmrs1..],
        cfg.cp.cp_len(cfg.n_fft, dmrs_syms[1] % n_sym_slot),
        cfg.n_rb_ul,
        &mut scratch.fft_work[..cfg.n_fft],
        &mut scratch.full_sc[..n_sc_full],
    )?;
    ul_dmrs_sequence_with_cp(
        cfg.prb_len,
        cfg.n_id_cell,
        cfg.subframe_idx * 2 + 1,
        cfg.n_dmrs_1,
        cfg.n_dmrs_2,
        cfg.delta_ss,
        cfg.group_hopping,
        cfg.seq_hopping,
        cfg.cp,
        &mut scratch.sym_a[..m_sc],
    )?;
    let n1 = estimate_dmrs_channel(
        &scratch.full_sc[k_start..k_start + m_sc],
        &scratch.sym_a[..m_sc],
        &mut scratch.h_slot1[..m_sc],
    );

    let noise_var = max_f32(0.5 * (n0 + n1), 1.0e-6);
    let mut sig_sum = 0.0f32;
    for k in 0..m_sc {
        sig_sum += 0.5 * (scratch.h_slot0[k].norm_sq() + scratch.h_slot1[k].norm_sq());
    }
    let avg_sig = max_f32(sig_sum / (m_sc as f32) - noise_var, 1.0e-9);
    let snr_db = 10.0 * log10_f32(max_f32(avg_sig / noise_var, 1.0e-6));

    // Pass 2: equalise, IDFT-deprecode, demap soft LLRs, descramble, and channel deinterleave.
    let mut gold = GoldSeq::new(pusch_c_init(cfg.n_rnti, 0, cfg.subframe_idx * 2, cfg.n_id_cell));
    let c_mux = pusch_data_symbols_with_srs(cfg.cp, shortened_srs);
    let active_syms = if shortened_srs { n_sym_sf - 1 } else { n_sym_sf };
    let span = (dmrs_syms[1] - dmrs_syms[0]) as f32;
    let mut sample_off = 0usize;
    let mut data_col = 0usize;

    for sym in 0..active_syms {
        let cp_len = cfg.cp.cp_len(cfg.n_fft, sym % n_sym_slot);
        if sym == dmrs_syms[0] || sym == dmrs_syms[1] {
            sample_off += cp_len + cfg.n_fft;
            continue;
        }

        scfdma_demod_symbol(
            &rx_samples[sample_off..],
            cp_len,
            cfg.n_rb_ul,
            &mut scratch.fft_work[..cfg.n_fft],
            &mut scratch.full_sc[..n_sc_full],
        )?;
        sample_off += cp_len + cfg.n_fft;

        // Clamped linear time interpolation between slot 0 and slot 1 DM-RS estimates.
        let t = if sym <= dmrs_syms[0] {
            0.0f32
        } else if sym >= dmrs_syms[1] {
            1.0f32
        } else {
            ((sym - dmrs_syms[0]) as f32) / span
        };

        let mut alpha_sum = 0.0f32;
        let mut w2_sum = 0.0f32;
        for k in 0..m_sc {
            let h = scratch.h_slot0[k].scale(1.0 - t) + scratch.h_slot1[k].scale(t);
            let h2 = h.norm_sq();
            let denom = match equaliser {
                PuschEqualiser::Zf => max_f32(h2, 1.0e-8),
                PuschEqualiser::Mmse => max_f32(h2 + noise_var, 1.0e-8),
            };
            let w = h.conj().scale(1.0 / denom);
            scratch.sym_a[k] = scratch.full_sc[k_start + k] * w;
            alpha_sum += (w * h).re;
            w2_sum += w.norm_sq();
        }

        transform_deprecode(
            &scratch.sym_a[..m_sc],
            &mut scratch.sym_b[..m_sc],
            &mut scratch.dft_work[..m_sc],
        )?;

        let eff_h = Complex32::new(max_f32(alpha_sum / (m_sc as f32), 1.0e-6), 0.0);
        let eff_noise = max_f32((noise_var * w2_sum) / (m_sc as f32), 1.0e-6);

        match cfg.modulation {
            Modulation::Qpsk => {
                for (r, &y) in scratch.sym_b[..m_sc].iter().enumerate() {
                    let l = demap_qpsk_soft(y, eff_h, eff_noise);
                    let g_bit = pusch_interleave_sym_idx(r, data_col, c_mux) * 2;
                    scratch.llrs[g_bit] = if gold.next_bit() == 0 { l[0] } else { -l[0] };
                    scratch.llrs[g_bit + 1] = if gold.next_bit() == 0 { l[1] } else { -l[1] };
                }
            }
            Modulation::Qam16 => {
                for (r, &y) in scratch.sym_b[..m_sc].iter().enumerate() {
                    let l = demap_16qam_soft(y, eff_h, eff_noise);
                    let g_bit = pusch_interleave_sym_idx(r, data_col, c_mux) * 4;
                    for (b_i, &lv) in l.iter().enumerate() {
                        scratch.llrs[g_bit + b_i] = if gold.next_bit() == 0 { lv } else { -lv };
                    }
                }
            }
            Modulation::Qam64 => {
                for (r, &y) in scratch.sym_b[..m_sc].iter().enumerate() {
                    let l = demap_64qam_soft(y, eff_h, eff_noise);
                    let g_bit = pusch_interleave_sym_idx(r, data_col, c_mux) * 6;
                    for (b_i, &lv) in l.iter().enumerate() {
                        scratch.llrs[g_bit + b_i] = if gold.next_bit() == 0 { lv } else { -lv };
                    }
                }
            }
        }
        data_col += 1;
    }

    Ok((coded_len, snr_db, noise_var))
}

/// Decodes a PUSCH transport block directly from caller-supplied descrambled soft LLRs
/// (suitable for HARQ Chase/IR soft-combining).
pub fn pusch_rx_subframe_soft(
    cfg: &PuschConfig,
    llrs: &[f32],
    turbo_cfg: TurboConfig,
    snr_db: f32,
    noise_var: f32,
    s0: &mut [f32],
    s1: &mut [f32],
    s2: &mut [f32],
    cb_bits: &mut [u8],
    turbo_scratch: &mut TurboScratch<'_>,
    out_tb_bytes: &mut [u8],
) -> LteResult<PuschRxResult> {
    pusch_rx_subframe_soft_inner(
        cfg,
        false,
        llrs,
        turbo_cfg,
        snr_db,
        noise_var,
        s0,
        s1,
        s2,
        cb_bits,
        turbo_scratch,
        out_tb_bytes,
    )
}

#[allow(clippy::too_many_arguments)]
fn pusch_rx_subframe_soft_inner(
    cfg: &PuschConfig,
    shortened_srs: bool,
    llrs: &[f32],
    turbo_cfg: TurboConfig,
    snr_db: f32,
    noise_var: f32,
    s0: &mut [f32],
    s1: &mut [f32],
    s2: &mut [f32],
    cb_bits: &mut [u8],
    turbo_scratch: &mut TurboScratch<'_>,
    out_tb_bytes: &mut [u8],
) -> LteResult<PuschRxResult> {
    cfg.validate()?;
    let coded_len = cfg.coded_bit_len_with_srs(shortened_srs);
    if llrs.len() < coded_len {
        return Err(LteError::BufferTooShort);
    }
    let b_total = cfg.tb_bit_len + 24;
    let num_cb = pusch_code_block_count(cfg.tb_bit_len);
    let q_mod = cfg.modulation.bits_per_symbol();
    let g_units = coded_len / q_mod;
    let gamma = g_units % num_cb;

    let mut e_off = 0usize;
    let mut tb_bit_pos = 0usize;
    let mut crc_a_reg = 0u32;
    let mut rx_crc_a = 0u32;
    let mut crc_a_read = 0usize;

    for cb_idx in 0..num_cb {
        let (k, fill, data_len) = code_block_geometry(b_total, num_cb, cb_idx)?;
        let e_cb = q_mod * (if cb_idx < num_cb - gamma { g_units / num_cb } else { g_units / num_cb + 1 });
        if cb_bits.len() < k || s0.len() < k + 4 || s1.len() < k + 4 || s2.len() < k + 4 {
            return Err(LteError::BufferTooSmall);
        }

        rate_dematch_turbo(
            &llrs[e_off..e_off + e_cb],
            k,
            fill,
            cfg.rv_idx,
            None,
            &mut s0[..k + 4],
            &mut s1[..k + 4],
            &mut s2[..k + 4],
        )?;
        e_off += e_cb;

        turbo_decode(
            &s0[..k + 4],
            &s1[..k + 4],
            &s2[..k + 4],
            k,
            turbo_cfg,
            turbo_scratch,
            &mut cb_bits[..k],
        )?;

        if num_cb > 1 {
            let expected = crc24b_bits(&cb_bits[fill..fill + data_len]);
            let got = read_crc24_bits(&cb_bits[fill + data_len..k]);
            if expected != got {
                return Err(LteError::CrcMismatch);
            }
        }

        // Stream decoded TB payload bits into `out_tb_bytes` and update CRC-24A incrementally.
        let out_bytes_needed = cfg.tb_bit_len.div_ceil(8);
        if cb_idx == 0 {
            if out_tb_bytes.len() < out_bytes_needed {
                return Err(LteError::BufferTooSmall);
            }
            for x in out_tb_bytes[..out_bytes_needed].iter_mut() {
                *x = 0;
            }
        }
        for &raw_bit in &cb_bits[fill..fill + data_len] {
            let bit = raw_bit & 1;
            if tb_bit_pos < cfg.tb_bit_len {
                if bit != 0 {
                    out_tb_bytes[tb_bit_pos / 8] |= 1 << (7 - (tb_bit_pos % 8));
                }
                let top = (crc_a_reg >> 23) & 1;
                crc_a_reg = (crc_a_reg << 1) & 0x00ff_ffff;
                if (top ^ (bit as u32)) != 0 {
                    crc_a_reg ^= crate::phy::turbo::CRC24A_POLY & 0x00ff_ffff;
                }
            } else if crc_a_read < 24 {
                rx_crc_a = (rx_crc_a << 1) | (bit as u32);
                crc_a_read += 1;
            }
            tb_bit_pos += 1;
        }
    }

    if crc_a_read != 24 || rx_crc_a != crc_a_reg {
        return Err(LteError::CrcMismatch);
    }

    Ok(PuschRxResult {
        tb_bit_len: cfg.tb_bit_len,
        tb_byte_len: cfg.tb_bit_len.div_ceil(8),
        snr_db,
        noise_var,
        rv_idx: cfg.rv_idx,
    })
}

/// Full end-to-end PUSCH subframe receiver (always enabled for host eNodeB loopback).
pub fn pusch_rx_subframe(
    cfg: &PuschConfig,
    rx_samples: &[Complex32],
    equaliser: PuschEqualiser,
    turbo_cfg: TurboConfig,
    scratch: &mut PuschScratch<'_>,
    out_tb_bytes: &mut [u8],
) -> LteResult<PuschRxResult> {
    let (coded_len, snr_db, noise_var) = pusch_rx_llrs(cfg, rx_samples, equaliser, scratch)?;
    pusch_rx_subframe_soft(
        cfg,
        &scratch.llrs[..coded_len],
        turbo_cfg,
        snr_db,
        noise_var,
        scratch.s0,
        scratch.s1,
        scratch.s2,
        scratch.cb_bits,
        &mut scratch.turbo,
        out_tb_bytes,
    )
}

/// Full end-to-end SRS-shortened PUSCH subframe receiver (`N_SRS = 1`, omitting symbol 13).
pub fn pusch_rx_subframe_shortened(
    cfg: &PuschConfig,
    rx_samples: &[Complex32],
    equaliser: PuschEqualiser,
    turbo_cfg: TurboConfig,
    scratch: &mut PuschScratch<'_>,
    out_tb_bytes: &mut [u8],
) -> LteResult<PuschRxResult> {
    let (coded_len, snr_db, noise_var) =
        pusch_rx_llrs_shortened(cfg, rx_samples, equaliser, scratch)?;
    pusch_rx_subframe_soft_inner(
        cfg,
        true,
        &scratch.llrs[..coded_len],
        turbo_cfg,
        snr_db,
        noise_var,
        scratch.s0,
        scratch.s1,
        scratch.s2,
        scratch.cb_bits,
        &mut scratch.turbo,
        out_tb_bytes,
    )
}
