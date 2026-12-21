//! Clean-room pure-Rust `#![no_std]` zero-dependency MSS and 3GPP Rel-17 NTN crate.
//!
//! Hardware RF honesty:
//! - `n256` S-band downlink (`2170..=2200 MHz`) fits inside the ESP32-S3 `5/6` RFPLL divider
//!   (`2000..=2200 MHz`), so `dl_esp32s3_supported == true`.
//! - `n255` L-band, Iridium L-band, and Inmarsat/BGAN L-band are strictly host-IQ only
//!   (`dl_esp32s3_supported == false`).
//!
//! Reception is the default build mode. Transmit helpers (`modulate_ira_burst` and
//! `NtnLinkMonitor::precompensate_ul_iq`) are gated behind `#[cfg(any(test, feature = "tx-lab"))]`
//! and require an explicit [`TxPermitToken`].

#![no_std]

pub mod bands;
pub mod error;
pub mod math;
pub mod monitor;
pub mod mss_burst;
pub mod orbit;
pub mod sib19;

pub use bands::{
    band_spec, iridium_channel_freq_mhz, BandId, BandSpec, OrbitProfile, ALL_BANDS,
    BAND_INMARSAT_BGAN_L, BAND_IRIDIUM_L, BAND_N255_L, BAND_N256_S, ESP32S3_DIV56_MAX_MHZ,
    ESP32S3_DIV56_MIN_MHZ,
};
pub use error::{NtnError, NtnResult};
pub use monitor::NtnLinkMonitor;
pub use mss_burst::{
    bch31_21_decode, bch31_21_encode, demodulate_ira_burst, MssDemodResult, MssModemConfig,
    PreambleLen, RingAlertPayload, MSS_BCH_BLOCKS, MSS_BCH_GEN_POLY, MSS_BCH_K, MSS_BCH_N,
    MSS_BURST_DURATION_MS, MSS_CHANNEL_RASTER_HZ, MSS_FRAME_DURATION_MS, MSS_PAYLOAD_CODED_BITS,
    MSS_PAYLOAD_SYMS, MSS_SYMBOL_RATE_HZ, MSS_UW_BPSK, MSS_UW_SYMS,
};
#[cfg(any(test, feature = "tx-lab"))]
pub use mss_burst::modulate_ira_burst;
pub use orbit::{
    apply_doppler_ramp, apply_doppler_ramp_tx, compute_link_geometry, propagate_ecef_state,
    EcefState, GeodeticPos, KeplerOrbit, LinkGeometry, Vec3, LTE_TS_HZ, LTE_TS_S, MU_EARTH_M3_S2,
    NR_TC_HZ, OMEGA_EARTH_RAD_S, SPEED_OF_LIGHT_M_S, WGS84_A_M, WGS84_E2, WGS84_F,
};
pub use sib19::{
    EpochTime, Polarization, PolarizationInfo, Sib19, Sib19Ephemeris, UperReader, UperWriter,
    EPHEM_POS_MAX, EPHEM_POS_MIN, EPHEM_POS_STEP_M, EPHEM_VEL_MAX, EPHEM_VEL_MIN,
    EPHEM_VEL_STEP_M_S, K_MAC_MAX, K_MAC_MIN, K_OFFSET_MAX, K_OFFSET_MIN, TA_COMMON_MAX_RAW,
    TA_COMMON_STEP_US, TA_DRIFT_MAX_RAW, TA_DRIFT_MIN_RAW, TA_DRIFT_STEP_PPB_S,
    UL_SYNC_VALIDITY_SECONDS,
};

/// Complex signed 16-bit baseband I/Q sample (standard orientation `I + jQ`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Iq16 {
    pub i: i16,
    pub q: i16,
}

impl Iq16 {
    #[inline]
    pub const fn new(i: i16, q: i16) -> Self {
        Self { i, q }
    }
}

/// Non-copyable lab-only transmit capability token.
///
/// Only compiled when `feature = "tx-lab"` or `cfg(test)` is enabled. Default firmware builds
/// remain strictly receive-only.
#[cfg(any(test, feature = "tx-lab"))]
#[derive(Debug)]
pub struct TxPermitToken {
    _private: (),
}

#[cfg(any(test, feature = "tx-lab"))]
impl TxPermitToken {
    /// Mint a lab-only transmit token for synthetic loopback testing or shielded bench work.
    #[inline]
    pub fn lab_loopback() -> Self {
        Self { _private: () }
    }
}
