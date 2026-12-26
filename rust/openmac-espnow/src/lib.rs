//! Clean-room `no_std`, zero-dependency ESP-NOW (`18:FE:34`, type `0x04`)
//! Vendor-Specific Action frame foundations.
//!
//! Provides:
//! - Vendor-Specific Action frame header codec (category `0x7F`, OUI `18:FE:34`,
//!   4-byte random value) and Vendor-Specific element (`0xDD`, type `0x04`,
//!   version `1` or `2`) codecs.
//! - Payload framing up to 250 bytes (v1, single element) and 1470 bytes (v2,
//!   fragmented across up to 6 consecutive `0xDD` elements).
//! - Fixed-capacity [`PeerTable`] with channel, encryption flag, LMK metadata,
//!   and strict bounds/validation checks.
//! - Broadcast and unicast TX/RX dispatch helpers.
//! - Optional [`EspNowCipher`] encryption-hook trait so CCMP/LMK offload can
//!   plug in later without ESP-IDF coupling.
//!
//! All RX parsing routines are panic-free and reject malformed, truncated, or
//! oversized frames cleanly via [`EspNowError`].

#![no_std]

#[cfg(feature = "alloc")]
extern crate alloc;
#[cfg(any(test, feature = "std"))]
extern crate std;

pub mod cipher;
pub mod dispatch;
pub mod frame;
pub mod peer;

pub use cipher::{EspNowCipher, NoCipher};
pub use dispatch::{
    build_tx_frame, dispatch_rx_frame, is_broadcast, RxInfo, RxPolicy, TxMode,
};
pub use frame::{
    encode_frame, encoded_len, parse_frame, parse_frame_into, EspNowActionHeader, EspNowElement,
    EspNowElementIter, EspNowFrame, EspNowVersion, ESPNOW_ACTION_HEADER_LEN,
    ESPNOW_BROADCAST_MAC, ESPNOW_CATEGORY_VENDOR_SPECIFIC, ESPNOW_ELEMENT_ID_VENDOR,
    ESPNOW_IE_FIXED_LEN, ESPNOW_IE_HEADER_LEN, ESPNOW_MAX_IE_PAYLOAD_LEN, ESPNOW_MAX_V1_FRAME_LEN,
    ESPNOW_MAX_V2_FRAME_LEN, ESPNOW_MAX_V2_IES, ESPNOW_MIN_FRAME_LEN, ESPNOW_OUI, ESPNOW_TYPE,
    ESPNOW_V1_MAX_DATA_LEN, ESPNOW_V2_MAX_DATA_LEN, ESPNOW_VERSION_V1, ESPNOW_VERSION_V2,
};
pub use peer::{validate_channel, EspNowPeer, PeerTable, ESPNOW_KEY_LEN};

/// Errors returned by ESP-NOW frame encoding/parsing, peer management, cipher
/// hooks, and TX/RX dispatch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EspNowError {
    /// Input buffer ended before the declared header or element length.
    Truncated,
    /// Caller-supplied output buffer is too small to hold the encoded or decoded data.
    BufferTooSmall,
    /// Frame did not carry the expected category (`0x7F`), element ID (`0xDD`),
    /// OUI (`18:FE:34`), or ESP-NOW type (`0x04`).
    NotEspNowFrame,
    /// Vendor-specific element length field was invalid (smaller than fixed header
    /// or inconsistent with remaining bytes).
    InvalidElementLength,
    /// Unexpected trailing bytes remained after the element sequence.
    TrailingBytes,
    /// ESP-NOW protocol version byte was neither v1 (`1`) nor v2 (`2`).
    UnsupportedVersion,
    /// Consecutive elements in a multi-element frame reported different versions.
    VersionMismatch,
    /// Payload exceeded the maximum length for the selected protocol version
    /// (250 bytes for v1, 1470 bytes for v2).
    PayloadTooLarge,
    /// Zero-copy single-element parser encountered a multi-element (v2) frame;
    /// use [`parse_frame_into`] or [`EspNowElementIter`] instead.
    MultiElementFrame,
    /// Broadcast peer cannot be configured with encryption enabled.
    BroadcastEncrypted,
    /// Channel number is outside valid ESP-NOW bounds.
    InvalidChannel,
    /// Fixed-capacity [`PeerTable`] has no free slots.
    TableFull,
    /// Peer with the given MAC address already exists in the table.
    DuplicatePeer,
    /// Requested peer was not found in the table.
    PeerNotFound,
    /// Operation required an [`EspNowCipher`] implementation for an encrypted peer.
    CipherRequired,
    /// Cipher encryption or decryption failed (for example, authentication tag mismatch).
    CipherError,
}
