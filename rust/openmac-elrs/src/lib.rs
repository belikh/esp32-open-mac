//! Clean-room pure-Rust ExpressLRS (ELRS) 2.4 GHz (live-capable) and sub-GHz (host-only) PHY/MAC.
//!
//! Hardware honesty:
//! - [`BAND_2G4`] (`2400..=2483 MHz`, LoRa CSS and FLRC) sets `esp32s3_supported = true`.
//! - [`BAND_915`], [`BAND_868`], and [`BAND_433`] set `esp32s3_supported = false`: host IQ DSP and
//!   MAC codecs run in full, while hardware tuning checks return
//!   [`ElrsError::HardwareBandUnsupported`].
//!
//! Transmission gating:
//! - Default builds are strictly RX-only.
//! - Modulators and TX frame builders are compiled only under `#[cfg(any(test, feature = "tx-lab"))]`
//!   and require an explicit [`TxPermitToken`], whose constructor is likewise gated.

#![no_std]

pub mod band;
pub mod fhss;
pub mod flrc;
pub mod link;
pub mod lora;
pub mod math;
pub mod ota;

pub use band::{BandId, BandProfile, ModulationKind, BAND_2G4, BAND_433, BAND_868, BAND_915};
pub use fhss::FhssTable;
pub use flrc::{FlrcCodingRate, FlrcConfig, FlrcDemodulator, FlrcRxResult, FlrcWorkspace};
#[cfg(any(test, feature = "tx-lab"))]
pub use flrc::FlrcModulator;
pub use link::{ElrsLink, LinkEvent, LinkState};
pub use lora::{
    CodingRate, LoraConfig, LoraDemodulator, LoraRxResult, LoraWorkspace, LoraWorkspace2G4,
    LoraWorkspaceSubGhz,
};
#[cfg(any(test, feature = "tx-lab"))]
pub use lora::LoraModulator;
pub use math::{invert_q_inplace, invert_q_sample, Iq16};
pub use ota::{
    crc14, crc14_with_init, crc16_ccitt, crc8_dvb_s2, uid_crc_init, uid_hash3, MspChunk,
    MspReassembler, OtaPacket, RcData, SyncData, TelemetryStats, MSP_MAX_PAYLOAD,
    OTA_MSP_DATA_LEN, OTA_RC_10BIT_LEN, OTA_RC_11BIT_LEN, OTA_SYNC_LEN, OTA_TELEMETRY_LEN,
};
#[cfg(any(test, feature = "tx-lab"))]
pub use ota::MspChunkEncoder;

/// Errors returned by `openmac-elrs` PHY, FHSS, OTA, and link layers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ElrsError {
    /// Band cannot be tuned by native ESP32-S3 2.4 GHz RF hardware.
    HardwareBandUnsupported,
    /// Caller supplied an unsupported bandwidth, spreading factor, bit rate, or coding rate.
    UnsupportedConfig,
    /// Frequency or channel index lies outside the selected band profile.
    FrequencyOutOfRange,
    /// Caller supplied an invalid argument or out-of-range field value.
    InvalidArg,
    /// Input IQ or byte buffer is shorter than required.
    BufferTooShort,
    /// Output IQ or byte buffer cannot fit the encoded output.
    BufferTooSmall,
    /// Preamble, sync word, or SFD was not detected in the IQ capture.
    SyncNotFound,
    /// Header parity, CRC-8, CRC-14, or CRC-16 check failed.
    CrcMismatch,
    /// Uncorrectable Hamming or header error prevented decoding.
    FecFailure,
    /// Packet UID hash or CRC initialiser did not match the bound receiver UID.
    UidMismatch,
    /// Link state machine rejected an unexpected transition or incomplete transfer.
    InvalidState,
}

/// Convenience result alias for `openmac-elrs`.
pub type ElrsResult<T> = core::result::Result<T, ElrsError>;

/// Explicit guard token required by all lab/loopback TX framing and modulation APIs.
///
/// Outside unit tests and the `tx-lab` feature, no constructor exists, enforcing RX-only builds
/// at compile time.
#[derive(Debug)]
pub struct TxPermitToken {
    _private: (),
}

#[cfg(any(test, feature = "tx-lab"))]
impl TxPermitToken {
    /// Acquires a lab/loopback-only TX guard token.
    ///
    /// Hardware RF emission remains separately gated by `openmac-sdr/tx-lab` and hardware permits.
    #[inline]
    pub const fn acquire_lab_only() -> Self {
        Self { _private: () }
    }
}
