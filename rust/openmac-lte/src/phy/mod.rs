//! Clean-room pure-Rust (`no_std`, zero external deps) LTE Release 8/9 downlink physical layer.
//!
//! Modules:
//! - [`math`]: `no_std` complex arithmetic and transcendental helpers (`sin/cos`, `sqrt`, `ln/log10`).
//! - [`fft`]: radix-2 complex FFT/IFFT (`128`..`2048`-pt) and cyclic-prefix OFDM mod/demod.
//! - [`crs`]: 3GPP TS 36.211 §7.2 Gold PRBS, §6.10.1 CRS (`0..=3`), LS channel estimation & SNR/RSRP.
//! - [`viterbi`]: CRC-16, rate-1/3 `TBCC` (`K = 7`), sub-block interleaver, circular rate matcher & Viterbi.
//! - [`turbo`]: CRC-24A/B, QPP interleaver, rate-1/3 Turbo encoder, windowed Max-Log-MAP decoder.
//! - [`pbch`]: `PBCH/MIB` encoder, direct `1.0 ms` subframe-0 decoder, and multi-ms stream scanner.
//! - [`pdcch_pdsch`]: `PCFICH`, `PHICH` REG avoidance, `PDCCH` (`DCI 0/1A/1C`, FDD & TDD),
//!   `PDSCH` QPSK/16QAM/64QAM multi-CB Turbo -> TB, TS 36.213 MCS/TBS tables, and TDD DwPTS.

pub mod crs;
pub mod fft;
pub mod math;
pub mod pbch;
pub mod pdcch_pdsch;
pub mod sync;
pub mod turbo;
pub mod viterbi;

pub use crs::{
    crs_c_init, crs_v_offset, estimate_slot_channel, estimate_subframe_channel,
    estimate_symbol_channel_freq, generate_crs_symbols, is_crs_re, is_crs_re_for_port,
    ChannelMetrics, GoldSeq, GOLD_NC, N_RB_MAX_DL,
};
pub use fft::{
    active_sc_to_fft_bin, fft_128, fft_inplace, fft_len_for_prb, fft_radix2_inplace, ifft_128,
    ifft_128_q15, ifft_inplace, ofdm_demod_slot, ofdm_demod_symbol, ofdm_demod_symbol_iq16,
    ofdm_mod_slot, ofdm_mod_symbol, CyclicPrefix, N_SC_RB,
};
pub use math::{
    abs_f32, apply_cfo_correction_slice, clamp_f32, llr_f32_to_i16, llr_f32_to_i8, ln_f32,
    log10_f32, max_f32, min_f32, sin_cos_f32, sqrt_f32, Complex32, INV_SQRT2, PI, TAU,
};
pub use pbch::{
    decode_mib_from_stream, decode_mib_from_subframe0, decode_pbch_llrs, encode_pbch_bits,
    encode_pbch_subframe0, Mib, PbchDecodeResult, PBCH_BITS_EXTENDED, PBCH_BITS_NORMAL,
    PBCH_MASK_1PORT, PBCH_MASK_2PORT, PBCH_MASK_4PORT, PBCH_PRB, PBCH_SC, SAMPLE_RATE_1P92M_HZ,
    SUBFRAME_SAMPLES_1P92M,
};
pub use pdcch_pdsch::{
    blind_decode_pdcch, blind_decode_pdcch_with_regs, ceil_log2, cfi_to_ctrl_symbols, dci_0_1a_len,
    dci_1a_len_fdd, dci_1c_len, decode_dci_0, decode_dl_data_subframe, decode_dl_subframe_tb,
    decode_pcfich, decode_pdcch_grants, decode_pdsch_from_llrs, decode_pdsch_tb, decode_riv,
    demap_16qam_soft, demap_64qam_soft, demap_pdsch_llrs, demap_pdsch_llrs_4port,
    demap_pdsch_llrs_4port_with_syms, demap_pdsch_llrs_4port_with_syms_duplex,
    demap_pdsch_llrs_with_syms, demap_pdsch_llrs_with_syms_duplex, demap_qpsk_soft,
    dl_code_block_geometry, encode_dci_0, encode_dci_1a_duplex, encode_dci_bits,
    encode_dl_data_subframe, encode_dl_sib_subframe, encode_pcfich_symbols, encode_pdcch_dci,
    encode_phich_into_grid, encode_riv, is_pdsch_excluded_re_duplex, lookup_tbs_bits,
    map_64qam_symbol, map_bits_to_symbols, mcs_to_mod_itbs_dl,
    mcs_to_mod_itbs_ul, num_phich_groups, parse_dci_1a_duplex, parse_dci_bits, pcfich_c_init,
    pcfich_reg_starts, tdd_subframe_kind, Dci0Grant, DciFormat, DciGrant, DecodedDci,
    DlCodeBlockGeometry, Modulation, PdcchRegCoord, PhichHi, TddSubframeKind, TransportBlockMeta,
    CFI_CODEWORDS, DCI_1C_TBS_TABLE, P_RNTI, SI_RNTI, TBS_NPRB6_TABLE,
    TDD_DWPTS_SYMBOLS_NORMAL_CP,
};
pub use sync::{
    encode_pbch_subframe0_duplex, encode_tdd_special_subframe, generate_pss_freq,
    generate_sss_freq, inject_tdd_sync_into_grid, sss_m0_m1, PSS_ROOTS, SYNC_ACTIVE_SCS,
};
pub use turbo::{
    crc24_bits, crc24_bytes, crc24a_bits, crc24a_bytes, crc24b_bits, crc24b_bytes,
    qpp_interleave_index, qpp_params, rate_dematch_turbo, rate_match_turbo, select_code_block_size,
    tc_subblock_rows, turbo_decode, turbo_encode, turbo_rv_start, TurboConfig, TurboScratch,
    CRC24A_POLY, CRC24B_POLY, QPP_TABLE, TC_INTERCOL_PERM, TC_SUBBLOCK_COLS, TURBO_MAX_K,
    TURBO_WIN,
};
pub use viterbi::{
    cc_interleave_index, cc_subblock_rows, crc16_bits, crc16_bytes, rate_dematch_and_decode_tbcc,
    rate_dematch_cc, rate_match_cc, subblock_interleave_cc, tbcc_decode_viterbi, tbcc_encode,
    CC_INTERCOL_PERM, CC_SUBBLOCK_COLS, CRC16_POLY, TBCC_STATES,
};
