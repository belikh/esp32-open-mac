//! Clean-room pure-Rust (`no_std`, zero external deps) LTE Release 8/9 uplink physical layer
//! and real-time `HARQ` / Timing Advance scheduler.
//!
//! All uplink transmit synthesis and modulator functions are strictly gated behind
//! `#[cfg(any(test, feature = "tx-lab"))]` and additionally require a [`TxPermitToken`],
//! leaving zero TX symbols in default firmware builds.
//!
//! Modules:
//! - [`bands`]: E-UTRA Bands `40`, `41`, `7`, `1`, and `3` with ESP32-S3 RFPLL compatibility
//!   and TDD UL/DL configurations `0..=6`.
//! - [`scfdma`]: `7.5 kHz` half-subcarrier shift, mixed-radix DFT/IDFT (`N_RB` in
//!   `{1, 2, 3, 4, 5, 6, 12, 15, 25, 50}`), cyclic prefix handling, and UL DM-RS sequences.
//! - [`prach`]: 3GPP TS 36.211 §5.7.2 Zadoff-Chu `PRACH` Formats `0..=4` synthesis (`tx-lab`)
//!   and preamble correlation detector.
//! - [`pucch`]: `PUCCH` Formats `1 / 1a / 1b` and `2` (`(20, A)` Reed-Muller CQI) TX (`tx-lab`)
//!   and coherent RX detector.
//! - [`pusch`]: `PUSCH` CRC-24A/B + Turbo + Gold scrambling + QPSK/16QAM SC-FDMA TX (`tx-lab`)
//!   and MMSE/ZF RX demodulator/decoder.
//! - [`harq`]: Real-time FDD (`4 ms`) and TDD (`0..=6`) `HARQ`, Timing Advance, and half-duplex
//!   FDD retune scheduler.

pub mod bands;
pub mod harq;
pub mod prach;
pub mod pucch;
pub mod pusch;
pub mod scfdma;

/// Zero-sized capability token required by all `tx-lab` / test uplink waveform synthesis APIs.
///
/// In default builds (without `tx-lab` and outside `#[cfg(test)]`), this type has no public
/// constructor and all functions accepting `&TxPermitToken` are compiled out completely.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TxPermitToken {
    _private: (),
}

/// Alias matching PRACH-specific call sites.
pub type PrachPermit = TxPermitToken;

#[cfg(any(test, feature = "tx-lab"))]
impl TxPermitToken {
    /// Issues a host-loopback / lab-only uplink synthesis permit token.
    ///
    /// Hardware RF transmission remains governed separately by `openmac-sdr/tx-lab`.
    #[inline]
    pub const fn issue_lab_permit() -> Self {
        Self { _private: () }
    }
}

pub use bands::{
    band_by_number, tdd_special_subframe_symbols, tdd_subframe_direction, tdd_switch_period_ms,
    tdd_ul_subframe_count, DuplexMode, LteBandSpec, SubframeDirection, BAND_1, BAND_3, BAND_38,
    BAND_40, BAND_41, BAND_7, ESP32S3_RFPLL_MAX_MHZ, ESP32S3_RFPLL_MIN_MHZ, SUPPORTED_BANDS,
    TDD_UL_DL_CONFIGS,
};
pub use harq::{
    scale_and_clip_to_dac10, tdd_harq_process_count, tdd_k_phich, tdd_k_pusch, RetunePlan,
    ScheduledUlTx, UlGrant, UlHarqProcess, UlHarqScheduler, UlPowerControl, FDD_HARQ_PROCESSES,
    FDD_K_PHICH, FDD_K_PUSCH, FDD_K_RAR, MAX_HARQ_PROCESSES, N_TA_MAX, N_TA_OFFSET_FDD,
    N_TA_OFFSET_TDD, RV_SEQUENCE, TA_CMD_NEUTRAL,
};
pub use prach::{
    cyclic_shift_c_v, detect_prach_preamble, logical_to_physical_root,
    logical_to_physical_root_format4, prach_freq_offset_bins, prach_generate_fd, prach_n_cs,
    prach_zc_root, ra_rnti_for_slot, tdd_prach_opportunity, PrachConfig, PrachDetection,
    PrachFormat, PrachRootSpec, TddPrachOpportunity, TddPrachQuad, TddPrachTableRow,
    N_CS_FORMAT4_139, N_CS_RESTRICTED_839, N_CS_UNRESTRICTED_839, PRACH_NUM_PREAMBLES,
    PRACH_N_ZC_LONG, PRACH_N_ZC_SHORT, TDD_PRACH_CONFIG_TABLE, TDD_PRACH_MAP_TABLE,
};
#[cfg(any(test, feature = "tx-lab"))]
pub use prach::synthesize_prach_tx;
pub use pucch::{
    decode_pucch_format2, decode_rm20_soft, demodulate_pucch_subframe, detect_pucch_format1,
    detect_pucch_format1_shortened, encode_rm20, pucch2_c_init, pucch_format1_dmrs_seq,
    pucch_format2_dmrs_seq, pucch_format2_dmrs_seq_sym, pucch_n_cs_cell, pucch_slot_prb,
    PucchFormat, PucchFormat1Config, PucchFormat2Config, PucchPayload, PucchRxResult,
    PUCCH_F1_DATA_SYMS_NORMAL, PUCCH_F1_DATA_SYMS_SHORTENED, PUCCH_F1_DMRS_SYMS_NORMAL,
    PUCCH_F2_DATA_SYMS_NORMAL, PUCCH_F2_DMRS_SYMS_NORMAL, PUCCH_RM20_BASIS, W_OC_3,
};
#[cfg(any(test, feature = "tx-lab"))]
pub use pucch::{
    modulate_pucch_format1_grid, modulate_pucch_format1_grid_shortened,
    modulate_pucch_format2_grid, modulate_pucch_subframe,
};
pub use pusch::{
    pusch_c_init, pusch_code_block_count, pusch_data_symbols_per_subframe,
    pusch_data_symbols_with_srs, pusch_dmrs_symbols, pusch_interleave_sym_idx, pusch_rx_llrs,
    pusch_rx_llrs_shortened, pusch_rx_subframe, pusch_rx_subframe_shortened,
    pusch_rx_subframe_soft, pusch_srs_shortened, PuschConfig, PuschEqualiser, PuschRxResult,
    PuschScratch,
};
#[cfg(any(test, feature = "tx-lab"))]
pub use pusch::{
    map_16qam_symbol, map_qpsk_symbol, pusch_tx_subframe, pusch_tx_subframe_shortened,
    PuschTxScratch,
};
pub use scfdma::{
    apply_half_sc_shift, apply_half_sc_shift_window, is_supported_ul_n_rb, map_n_dmrs_2,
    mixed_radix_dft, remove_cp, remove_half_sc_shift, scfdma_demod_slot, scfdma_demod_symbol,
    scfdma_demod_symbol_iq16, transform_deprecode, ul_dmrs_base_seq, ul_dmrs_cyclic_shift_alpha,
    ul_dmrs_cyclic_shift_alpha_with_cp, ul_dmrs_group_u_v, ul_dmrs_sequence,
    ul_dmrs_sequence_with_cp, ul_sc_to_fft_bin, N_DMRS_2_MAP, SUPPORTED_UL_N_RB,
};
#[cfg(any(test, feature = "tx-lab"))]
pub use scfdma::{
    insert_cp, scfdma_mod_slot, scfdma_mod_symbol, transform_precode,
};
