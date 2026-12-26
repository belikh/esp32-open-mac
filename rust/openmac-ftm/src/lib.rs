//! Clean-room `no_std` IEEE 802.11mc Fine Timing Measurement (FTM / Wi-Fi RTT)
//! foundations with IEEE 802.11az parameter hooks.
//!
//! All RX frame and TLV parsers are strictly bounds-checked and panic-free.

#![no_std]

#[cfg(feature = "alloc")]
extern crate alloc;
#[cfg(any(test, feature = "std"))]
extern crate std;

pub mod estimator;
pub mod frame;
pub mod fsm;
pub mod location;
pub mod params;
pub mod timestamp;

pub use estimator::{
    compute_rtt_100ps, isqrt_u128, rtt_100ps_to_distance_mm, OutlierFilterConfig, RangingSummary,
    RttEstimator, RttSample, MAX_RTT_SAMPLES,
};
pub use frame::{
    FtmActionFrame, FtmFrame, FtmRequestFrame, ACTION_CATEGORY_PUBLIC, ACTION_FTM,
    ACTION_FTM_REQUEST, FTM_ACTION_FIXED_LEN, FTM_REQUEST_FIXED_LEN,
};
pub use fsm::{
    InitiatorConfig, InitiatorFsm, InitiatorState, ResponderConfig, ResponderFsm, ResponderState,
};
pub use location::{
    encode_tlv, CivicReport, LciReport, MeasurementReportView, MeasurementRequestView,
    MeasurementType, Tlv, TlvIter, CIVIC_SUBELEM_ADDRESS, IE_ID_MEASUREMENT_REPORT,
    IE_ID_MEASUREMENT_REQUEST, LCI_BODY_LEN, LCI_SUBELEM_LCI, LCI_SUBELEM_USAGE_RULES,
    LCI_SUBELEM_Z, MEAS_IE_HEADER_LEN, MEAS_TYPE_LCI, MEAS_TYPE_LOCATION_CIVIC,
};
pub use params::{
    AzFormatBandwidth, AzRangingMode, BurstDuration, FormatAndBandwidth, FtmAzParams,
    FtmParameters, FtmStatus, AZ_PARAMS_PAYLOAD_LEN, EXT_IE_AZ_RANGING_PARAMS,
    FTM_PARAMS_IE_LEN, FTM_PARAMS_IE_WIRE_LEN, IE_ID_EXTENSION, IE_ID_FTM_PARAMETERS,
};
pub use timestamp::{
    add_48bit, decode_ts48, diff_48bit, encode_ts48, mask_48bit, TimestampError, TimestampReading,
    TimestampSource, TIMESTAMP_ERROR_WIRE_LEN, TIMESTAMP_HALF_48, TIMESTAMP_MASK_48,
    TIMESTAMP_MAX_48, TIMESTAMP_WIRE_LEN,
};

/// Errors returned by FTM frame codecs, TLV parsers, estimators, and FSMs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FtmError {
    /// Input buffer ended before the expected field or IE completed.
    Truncated,
    /// Caller-supplied output buffer is too small for the encoded frame or IE.
    BufferTooSmall { needed: usize, actual: usize },
    /// Public Action category byte did not match `0x04`.
    InvalidCategory(u8),
    /// Public Action code did not match FTM Request (`32`) or FTM (`33`).
    InvalidAction(u8),
    /// Information Element ID did not match what was expected.
    InvalidElementId { expected: u8, actual: u8 },
    /// Information Element or subelement length was invalid.
    InvalidLength { expected: usize, actual: usize },
    /// A wire bitfield held a reserved or disallowed value.
    InvalidField(&'static str),
    /// Operation is invalid in the current FSM state.
    InvalidState,
    /// Responder rejected the FTM Request with a non-successful status.
    Rejected(FtmStatus),
    /// Fixed-capacity sample buffer is full.
    CapacityExceeded,
    /// No valid RTT samples remained after outlier filtering.
    NoValidSamples,
    /// Ranging exchange timed out waiting for peer response.
    Timeout,
}
