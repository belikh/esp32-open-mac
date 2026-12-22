#![no_std]

#[cfg(feature = "alloc")]
extern crate alloc;
#[cfg(any(test, feature = "std"))]
extern crate std;

pub mod aqci;
pub mod breathing;
pub mod features;
pub mod gesture;
pub(crate) mod math;
pub mod mqtt_room;
pub mod presence;

pub use aqci::{
    clean_subcarriers, AqciFrameView, CleanOptions, AQCI_BODY_FIXED_LEN, AQCI_DIRECTED_TRAILER_LEN,
    AQCI_FLAG_FIRST_WORD_INV, AQCI_FLAG_LOOP_CCW, AQCI_HEADER_LEN, AQCI_MAX_DATAGRAM_LEN,
    AQCI_MAX_DIRECTED_SC, AQCI_MSG_TYPE_CSI, AQCI_PREFIX_LEN, AQCI_SC_FORMAT_INT8_IQ,
    AQCI_WIRE_MAJOR, AQCI_WIRE_MINOR_DIRECTED,
};
pub use breathing::{select_top_snr_subcarrier, BreathingConfig, BreathingEstimator};
pub use features::{
    amplitude_variance, doppler_dft_energy, temporal_correlation, FeatureExtractor, FrameFeatures,
    DOPPLER_DFT_16, DOPPLER_DFT_32,
};
pub use gesture::{Gesture, GestureClassifier, GestureConfig};
pub use mqtt_room::format_mqtt_room_json;
#[cfg(feature = "alloc")]
pub use mqtt_room::format_mqtt_room_json_string;
pub use presence::{PresenceConfig, PresenceDetector, PresenceReport, PresenceState};

/// Default maximum subcarrier count for fixed-size analytics buffers.
pub const MAX_SUBCARRIERS: usize = 128;

/// Errors returned by AQCI parsing, cleaning, analytics, and JSON formatting.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SensingError {
    /// Input buffer is shorter than the minimum required wire length.
    Truncated,
    /// Header magic does not match `b"AQCI"`.
    BadMagic,
    /// Wire format version is not supported (expected v1.1).
    UnsupportedVersion { major: u8, minor: u8 },
    /// Message type byte is not CSI (`1`).
    UnsupportedMsgType(u8),
    /// Subcarrier sample format byte is not signed int8 I/Q (`1`).
    UnsupportedScFormat(u8),
    /// Subcarrier count is zero or exceeds `AQCI_MAX_DIRECTED_SC` (706).
    InvalidSubcarrierCount(u16),
    /// Header `payload_len` or frame length disagrees with `n_subcarriers`.
    PayloadLengthMismatch { expected: usize, actual: usize },
    /// Caller-supplied output slice is too small.
    BufferTooSmall { needed: usize, actual: usize },
    /// Invalid configuration or argument supplied by caller.
    InvalidArg,
}
