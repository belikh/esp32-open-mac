//! Clean-room `no_std` proprietary TDMA-over-802.11 protocol foundations.
//!
//! Provides:
//! - Vendor IE (`0xDD`) identification and zero-copy TLV parsing for
//!   Ubiquiti AirMAX-style and MikroTik Nstreme/NV2-style elements.
//! - Fixed-capacity superframe slot table (`SlotTable<const MAX_SLOTS: usize>`).
//! - Clean-room polling grant, report, sync, and cancel frame codec with
//!   CRC-16/CCITT-FALSE integrity checking.
//! - Integer propagation delay, RFC 3550-style jitter estimator, and
//!   guard-time calculation helpers.
//!
//! All RX parsing routines are panic-free and reject malformed or truncated
//! frames cleanly via [`TdmaError`].

#![no_std]

#[cfg(feature = "alloc")]
extern crate alloc;
#[cfg(any(test, feature = "std"))]
extern crate std;

pub mod ie;
pub mod poll;
pub mod slot;
pub mod timing;

pub use ie::{
    encode_tlv, encode_vendor_ie, parse_airmax_summary, parse_nstreme_summary, parse_vendor_ie,
    AirMaxSummary, AirMaxTag, AirMaxTlv, AirMaxTlvIter, NstremeSummary, NstremeTag, NstremeTlv,
    NstremeTlvIter, VendorIe, VendorIeIter, VendorProtocol, MIKROTIK_NSTREME_IE_TYPE,
    MIKROTIK_NV2_IE_TYPE, MIKROTIK_OUI, UBNT_AIRMAX_IE_TYPE, UBNT_OUI_ALT, UBNT_OUI_LEGACY,
    WIFI_IE_VENDOR_SPECIFIC,
};
pub use poll::{
    crc16_ccitt, encode_poll_frame, parse_poll_frame, PollCancel, PollFrame, PollFrameType,
    PollGrant, PollReport, PollSync, POLL_MAGIC, POLL_VERSION,
};
pub use slot::{SlotEntry, SlotRole, SlotState, SlotTable, SuperframeConfig};
pub use timing::{
    compute_guard_time_us, is_within_guard_window, propagation_delay_ns, round_trip_delay_ns,
    GuardTimeParams, JitterEstimator, SPEED_OF_LIGHT_M_PER_US,
};

/// 6-byte IEEE 802.11 MAC address.
pub type MacAddr = [u8; 6];

/// Errors returned by TDMA IE parsing, slot scheduling, poll framing, and timing calculations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TdmaError {
    /// Input buffer ended before the declared header, IE, or TLV length.
    Truncated,
    /// Caller-supplied output buffer is too small for the encoded output.
    BufferTooSmall,
    /// IE tag was not the vendor-specific element tag (`0xDD`).
    NotVendorIe,
    /// Vendor IE OUI/type did not match the expected protocol.
    UnexpectedVendorProtocol,
    /// TLV length did not match the field's fixed or minimum format.
    InvalidTlvLength,
    /// Poll frame magic bytes or version did not match expected values.
    InvalidPollHeader,
    /// Poll frame type byte is unknown.
    UnknownPollFrameType,
    /// CRC-16 checksum mismatch on a received poll frame.
    CrcMismatch,
    /// Superframe configuration parameters are inconsistent or zero.
    InvalidSuperframeConfig,
    /// Slot index is out of bounds for the slot table or superframe.
    SlotOutOfRange,
    /// Slot is already assigned or in an incompatible state.
    SlotBusy,
    /// Integer arithmetic overflowed while computing timing or guard intervals.
    ArithmeticOverflow,
}
