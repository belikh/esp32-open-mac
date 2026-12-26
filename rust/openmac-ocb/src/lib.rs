//! Clean-room `no_std` IEEE 802.11p / OCB (Outside the Context of a BSS)
//! framing and validation foundations.
//!
//! Provides:
//! - Wildcard BSSID (`FF:FF:FF:FF:FF:FF`) helpers and constants.
//! - 802.11 Data / QoS Data OCB MAC header codec and LLC/SNAP helper.
//! - Timing Advertisement IE (ID 69) and WSMP-like EtherType `0x88DC` header codec.
//! - 5 / 10 / 20 MHz channel and bandwidth descriptors with 5.9 GHz ITS presets.
//! - Stateless TX and RX validation rules enforcing OCB invariants.
//!
//! All RX parsing routines are panic-free and reject malformed or truncated
//! frames cleanly via [`OcbError`].

#![no_std]

#[cfg(feature = "alloc")]
extern crate alloc;
#[cfg(any(test, feature = "std"))]
extern crate std;

pub mod channel;
pub mod header;
pub mod validation;
pub mod wsmp;

pub use channel::{
    channel_to_center_freq_mhz, is_its_59ghz_channel, Bandwidth, ChannelDescriptor,
    OP_CLASS_ITS_10MHZ, OP_CLASS_ITS_20MHZ,
};
pub use header::{
    encode_llc_snap, encode_ocb_header, parse_llc_snap, parse_ocb_header, OcbDataHeader,
    OcbFrameKind, FC_FROM_DS, FC_MORE_DATA, FC_MORE_FRAG, FC_ORDER, FC_PROTECTED, FC_PWR_MGT,
    FC_RETRY, FC_SUBTYPE_DATA, FC_SUBTYPE_QOS_DATA, FC_TO_DS, FC_TYPE_DATA, LLC_SNAP_HEADER_LEN,
    MAC_HEADER_DATA_LEN, MAC_HEADER_QOS_DATA_LEN,
};
pub use validation::{
    validate_rx_frame, validate_tx_frame, validate_wsmp_payload, OcbValidatedRx,
    OcbValidationPolicy,
};
pub use wsmp::{
    decode_psid, encode_psid, encode_timing_advertisement_ie, encode_wsmp,
    parse_timing_advertisement_ie, parse_wsmp, TimingAdvertisement, WsmpHeader,
    IE_TIME_ADVERTISEMENT, TIME_VALUE_UTC_TIME, WSMP_ETHERTYPE, WSMP_VERSION_DEFAULT,
};

/// 6-byte IEEE 802.11 MAC address.
pub type MacAddr = [u8; 6];

/// IEEE 802.11p / OCB wildcard BSSID (`FF:FF:FF:FF:FF:FF`).
pub const WILDCARD_BSSID: MacAddr = [0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF];

/// Returns `true` if `addr` equals the wildcard BSSID `FF:FF:FF:FF:FF:FF`.
#[inline]
pub const fn is_wildcard_bssid(addr: &MacAddr) -> bool {
    addr[0] == 0xFF
        && addr[1] == 0xFF
        && addr[2] == 0xFF
        && addr[3] == 0xFF
        && addr[4] == 0xFF
        && addr[5] == 0xFF
}

/// Errors returned by OCB frame parsing, encoding, channel validation, and
/// stateless TX/RX rule checks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OcbError {
    /// Input buffer ended before the declared header, IE, or payload length.
    Truncated,
    /// Caller-supplied output buffer is too small for the encoded output.
    BufferTooSmall,
    /// 802.11 frame type/subtype is not Data or QoS Data.
    UnsupportedFrameType,
    /// 802.11 BSSID field was not the wildcard `FF:FF:FF:FF:FF:FF`.
    NonWildcardBssid,
    /// `ToDS` or `FromDS` bits were set, which is forbidden in OCB mode.
    InvalidDsFlags,
    /// Frame had the Protected bit set when the policy forbids encryption.
    ProtectedFrameNotAllowed,
    /// Policy requires QoS Data frames, but a plain Data frame was supplied.
    QosRequired,
    /// Channel descriptor specifies an invalid or unsupported channel number.
    InvalidChannel,
    /// Channel centre frequency does not match the expected band mapping.
    InvalidFrequency,
    /// Bandwidth is disallowed by the active validation policy.
    InvalidBandwidth,
    /// MPDU or payload exceeds the configured maximum length.
    FrameTooLarge,
    /// LLC/SNAP header did not match `[AA, AA, 03, 00, 00, 00]`.
    InvalidLlcSnap,
    /// EtherType did not match the expected value (e.g. `0x88DC`).
    InvalidEtherType,
    /// WSMP version nibble is unsupported.
    UnsupportedWsmpVersion,
    /// Variable-length PSID encoding is malformed or exceeds 4 bytes.
    InvalidPsid,
    /// Declared payload length does not match remaining bytes.
    PayloadLengthMismatch,
    /// Timing Advertisement IE tag or field length is invalid.
    InvalidTimingAdvertisement,
    /// Extension element ID or length in a WSMP header is malformed.
    InvalidExtensionElement,
    /// TX power limit exceeds valid signed bounds.
    InvalidTxPower,
}
