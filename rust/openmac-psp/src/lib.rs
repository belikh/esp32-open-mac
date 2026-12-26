//! Clean-room `no_std` Sony PSP Ad-Hoc Wi-Fi (802.11 IBSS) protocol crate.
//!
//! Provides:
//! - IEEE 802.11 IBSS framing helpers for Beacons, Probe Requests/Responses,
//!   and Ad-Hoc Data frames (`ToDS=0, FromDS=0`).
//! - PSP Ad-Hoc SSID parsing and encoding (`PSP_A` / `PSP_S` prefix, 9-byte
//!   product/game code, and bounded room name).
//! - Sony vendor-specific IE (`0xDD`, OUI `00:01:4A`) beacon/probe codec and
//!   panic-free tagged-parameter iterator.
//! - Fixed-capacity PSP Ad-Hoc peer table with timestamp-based expiry and
//!   bounds checks.
//!
//! All RX parsing routines are panic-free and reject malformed or truncated
//! frames cleanly via [`PspError`].

#![no_std]

#[cfg(feature = "alloc")]
extern crate alloc;
#[cfg(any(test, feature = "std"))]
extern crate std;

pub mod ibss;
pub mod ie;
pub mod peer_table;
pub mod ssid;

pub use ibss::{
    encode_ibss_beacon, encode_ibss_data_header, parse_ibss_beacon, parse_ibss_data_header,
    parse_wifi_header, IbssBeacon, WifiHeader, BEACON_FIXED_LEN, CAP_IBSS, CAP_PRIVACY,
    CAP_SHORT_PREAMBLE, FC_SUBTYPE_BEACON, FC_SUBTYPE_DATA, FC_SUBTYPE_PROBE_REQ,
    FC_SUBTYPE_PROBE_RESP, FC_TYPE_DATA, FC_TYPE_MGMT, WIFI_HEADER_LEN,
};
pub use ie::{
    encode_sony_ie, find_sony_ie, find_ssid_ie, parse_sony_ie, IeIter, PspIeFlags, PspIeType,
    PspVendorIe, SONY_OUI, WIFI_IE_SSID, WIFI_IE_VENDOR_SPECIFIC,
};
pub use peer_table::{PeerEntry, PeerTable, DEFAULT_MAX_PEERS};
pub use ssid::{
    ProductCode, PspMode, PspSsid, RoomName, MAX_ROOM_NAME_LEN, MAX_SSID_LEN, PRODUCT_CODE_LEN,
};

/// Errors returned by PSP Ad-Hoc frame parsing, encoding, and peer management.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PspError {
    /// Input buffer ended before the declared header, IE, or field length.
    Truncated,
    /// Caller-supplied output buffer is too small for the encoded output.
    BufferTooSmall,
    /// Frame did not match an expected IEEE 802.11 IBSS frame type or subtype.
    NotIbssFrame,
    /// IE or SSID did not carry the expected Sony OUI, type, or PSP prefix.
    NotPspFrame,
    /// Information element length field was invalid for its contents.
    InvalidIeLength,
    /// Product code was not 9 ASCII alphanumeric bytes.
    InvalidProductCode,
    /// Room name exceeded the maximum supported length or contained invalid bytes.
    InvalidRoomName,
    /// Channel number was outside the 2.4 GHz range (1..=14).
    InvalidChannel,
    /// A field value (such as peer count or max peers) was out of range.
    InvalidFieldValue,
    /// Fixed-capacity peer table is full.
    TableFull,
    /// Requested peer entry was not found.
    NotFound,
}
