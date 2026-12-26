//! Clean-room `no_std` implementation of core Apple Wireless Direct Link (AWDL)
//! protocol foundations:
//! - Vendor-specific 802.11 action frame header encoding and parsing
//! - Zero-panic, bounds-checked TLV codec
//! - Synchronisation, election, channel-sequence, data-path state, version, and
//!   service discovery / DNS-SD TLV types
//! - PSF/MIF master election state machine
//! - Channel-sequence stepping state machine
//! - Fixed-capacity peer table with expiry and bounds checks

#![no_std]

#[cfg(feature = "alloc")]
extern crate alloc;
#[cfg(any(test, feature = "std"))]
extern crate std;

pub mod chanseq;
pub mod election;
pub mod frame;
pub mod peer;
pub mod tlv;

pub use chanseq::{ChannelSequenceState, DEFAULT_AW_PERIOD_TU, DEFAULT_SLOT_DURATION_TU};
pub use election::{ElectionConfig, ElectionDecision, ElectionRole, ElectionState};
pub use frame::{
    encode_action_frame, parse_action_frame, AwdlFrameHeader, AwdlFrameRef, TlvEncoder, TlvIter,
    TlvRef, AWDL_ACTION_CATEGORY, AWDL_FRAME_HEADER_LEN, AWDL_OUI, AWDL_OUI_TYPE,
    AWDL_TLV_HEADER_LEN,
};
pub use peer::{PeerEntry, PeerTable, DEFAULT_PEER_TIMEOUT_US};
pub use tlv::{
    ChannelEntry, ChannelSequence, DataPathFlags, DataPathState, ElectionParams, ElectionParamsV2,
    ParsedTlv, ServiceParameters, ServiceRequest, ServiceResponse, SyncParams, TlvType,
    VersionInfo, MAX_CHAN_SEQ_LEN,
};

/// 48-bit IEEE 802.11 MAC address.
pub type MacAddr = [u8; 6];

/// AWDL protocol version encoded as `(major << 4) | minor`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct AwdlVersion(pub u8);

impl AwdlVersion {
    /// AWDL v1.0 wire value (`0x10`).
    pub const V1_0: Self = Self(0x10);

    /// Construct a version byte from major and minor nibbles (`0..=15`).
    #[inline]
    pub const fn new(major: u8, minor: u8) -> Self {
        Self(((major & 0x0F) << 4) | (minor & 0x0F))
    }

    /// Major version nibble.
    #[inline]
    pub const fn major(self) -> u8 {
        (self.0 >> 4) & 0x0F
    }

    /// Minor version nibble.
    #[inline]
    pub const fn minor(self) -> u8 {
        self.0 & 0x0F
    }
}

/// AWDL action frame subtype.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum FrameSubtype {
    /// Periodic Synchronisation Frame (PSF).
    Psf = 0x00,
    /// Master Indication Frame (MIF).
    Mif = 0x03,
}

impl FrameSubtype {
    /// Decode a wire subtype byte, returning `None` for unknown values.
    #[inline]
    pub const fn from_byte(value: u8) -> Option<Self> {
        match value {
            0x00 => Some(Self::Psf),
            0x03 => Some(Self::Mif),
            _ => None,
        }
    }
}

/// Errors returned by AWDL frame parsing, TLV encoding/decoding, and table operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AwdlError {
    /// Input buffer ended before the declared header or TLV length.
    Truncated,
    /// Caller-supplied output buffer is too small for the encoded data.
    BufferTooSmall,
    /// Action frame category was not `0x7F` (vendor-specific).
    InvalidCategory(u8),
    /// Vendor OUI did not match Apple's `00:17:F2`.
    InvalidOui([u8; 3]),
    /// Vendor OUI type was not `0x08` (AWDL).
    InvalidOuiType(u8),
    /// Action frame subtype was neither PSF (`0x00`) nor MIF (`0x03`).
    InvalidSubtype(u8),
    /// A TLV value had an invalid or unsupported length for its type.
    InvalidTlvLength { tlv_type: u8, length: usize },
    /// A TLV contained an unsupported encoding or invalid field value.
    InvalidValue,
    /// Channel sequence entry count exceeded [`MAX_CHAN_SEQ_LEN`] or was zero.
    InvalidChannelSequenceLen(usize),
    /// Channel sequence index or slot count was invalid (for example zero).
    InvalidSlotCount,
    /// Peer table is full and no expired or lower-priority slot could be evicted.
    PeerTableFull,
    /// A peer MAC address was invalid (for example all-zero or multicast).
    InvalidMacAddress,
    /// Arithmetic overflow occurred while computing timing or sequence values.
    Overflow,
}
