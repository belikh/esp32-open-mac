//! Clean-room `no_std` Nintendo DS NiFi / PictoChat raw 802.11 framing crate.
//!
//! Provides:
//! - DS operating channel helpers for channels 1, 7, and 13.
//! - Nintendo vendor-specific beacon IE (`0xDD`, OUI `00:09:BF`) encoding and
//!   parsing, including game ID, stream code, flags, and 16-slot player bitmask.
//! - Standard 24-byte IEEE 802.11 header codec plus DS host/client Multi-Play
//!   (MP) and raw NiFi data frame codecs.
//! - Beacon TSF synchronisation tracker and fixed-capacity room and client
//!   tables with timestamp-based expiry.
//!
//! All RX parsing routines are panic-free and reject malformed or truncated
//! frames cleanly via [`DsWifiError`].

#![no_std]

#[cfg(feature = "alloc")]
extern crate alloc;
#[cfg(any(test, feature = "std"))]
extern crate std;

pub mod channel;
pub mod frame;
pub mod ie;
pub mod table;

pub use channel::{DsChannel, DS_CHANNELS};
pub use frame::{
    encode_client_reply_frame, encode_host_mp_frame, encode_wifi_header, parse_client_reply_frame,
    parse_host_mp_frame, parse_wifi_header, ClientReplyFrame, HostMpFrame, WifiFrameHeader,
    DS_CLIENT_REPLY_ADDR, DS_HOST_ACK_ADDR, DS_HOST_BROADCAST_ADDR, FC_TYPE_DATA, FC_TYPE_MGMT,
    FC_SUBTYPE_BEACON, FC_SUBTYPE_DATA, WIFI_HEADER_LEN,
};
pub use ie::{
    encode_nintendo_ie, find_nintendo_ie, parse_nintendo_ie, BeaconFlags, GameId, NintendoBeaconIe,
    PlayerSlots, MAX_HOST_NAME_LEN, MAX_PLAYERS, NINTENDO_IE_TYPE_MP, NINTENDO_OUI,
    WIFI_IE_VENDOR_SPECIFIC,
};
pub use table::{
    BeaconSync, ClientEntry, ClientTable, RoomEntry, RoomTable, DEFAULT_MAX_CLIENTS,
    DEFAULT_MAX_ROOMS,
};

/// Errors returned by DS Wi-Fi framing, IE parsing, and table management.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DsWifiError {
    /// Input buffer ended before the declared header, IE, or payload length.
    Truncated,
    /// Caller-supplied output buffer is too small for the encoded output.
    BufferTooSmall,
    /// Frame or IE did not carry the expected Nintendo OUI, type, or frame type.
    NotDsFrame,
    /// Channel number is not one of the Nintendo DS channels (1, 7, or 13).
    InvalidChannel,
    /// Information element length field was invalid for its contents.
    InvalidIeLength,
    /// A field value (such as AID, max players, or host name length) was out of range.
    InvalidFieldValue,
    /// Declared frame payload length exceeded the available buffer bytes.
    InvalidPayloadLength,
    /// Fixed-capacity room or client table is full.
    TableFull,
    /// Requested room, client, or association ID was not found.
    NotFound,
}
