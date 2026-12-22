//! Clean-room `#![no_std]` MeshCore-compatible multi-hop LoRa mesh (`G-10`).
//!
//! Includes:
//! - [`packet`]: MeshCore wire header, optional transport codes, path hops and payload codec.
//! - [`routing`]: immutable-field [`DuplicateTable`], LRU [`RouteCache`], non-evicting
//!   [`MeshDutyBudget`] with 25% local originate reserve, and [`MeshRouter`].
//! - [`crypto`]: [`MeshCipher`] trait (binding only immutable E2E header fields in AAD)
//!   and optional `crypto`-feature [`OpenmacMeshCrypto`] backed by `openmac-crypto`.
//! - [`companion`]: streaming `<` / `>` MeshCore companion serial framing and command codecs.
//!
//! Every transmit preparation path is gated behind `#[cfg(any(test, feature = "tx-lab"))]`
//! and requires `&TxPermitToken`.

#![no_std]
#[cfg(feature = "alloc")]
extern crate alloc;
#[cfg(any(test, feature = "std"))]
extern crate std;

pub mod companion;
pub mod crypto;
pub mod packet;
pub mod routing;

pub use companion::{CompanionCmd, CompanionDecoder, CompanionDir, CompanionEvent, CompanionFrame};
#[cfg(feature = "crypto")]
pub use crypto::OpenmacMeshCrypto;
pub use crypto::MeshCipher;
pub use packet::{
    MeshPacket, PayloadType, RouteType, MAX_MESH_PACKET_LEN, MAX_PATH_HOPS, MAX_PAYLOAD_LEN,
};
pub use routing::{
    estimate_lora_airtime_ms, DuplicateTable, MeshDutyBudget, MeshRouter, RouteCache,
    RouteEntry, RxAction,
};

/// Errors returned by the LoRa mesh stack.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MeshError {
    /// Input packet or frame was shorter than its declared structure.
    Truncated,
    /// Caller-supplied output buffer is too small.
    BufferTooSmall,
    /// Path hop count exceeded [`MAX_PATH_HOPS`].
    PathTooLong,
    /// Payload exceeded [`MAX_PAYLOAD_LEN`].
    PayloadTooLarge,
    /// Encoded packet exceeded [`MAX_MESH_PACKET_LEN`].
    PacketTooLarge,
    /// Payload type nibble is reserved or invalid (`0xA..=0xE`).
    InvalidPayloadType(u8),
    /// Payload version is not supported (only V1 = `0`).
    UnsupportedVersion(u8),
    /// Companion frame marker or length was invalid.
    InvalidFrame,
    /// Argument out of range.
    InvalidArg,
    /// Duty-cycle budget (or 75% relay ceiling) exceeded.
    DutyCycleExceeded {
        /// Milliseconds until enough budget becomes available.
        retry_after_ms: u32,
    },
    /// Packet already seen in the duplicate table.
    Duplicate,
    /// Self-loop detected on a flood packet.
    LoopDetected,
    /// Cryptographic authentication failed.
    AuthFailed,
    /// Underlying crypto backend failed.
    CryptoError,
}

/// Proof that the caller has opted in to laboratory transmission.
#[cfg(any(test, feature = "tx-lab"))]
#[derive(Debug)]
pub struct TxPermitToken {
    _priv: (),
}

#[cfg(any(test, feature = "tx-lab"))]
impl TxPermitToken {
    /// Acquires a permit for lab use only.
    #[inline]
    pub const fn acquire_lab_only() -> Self {
        Self { _priv: () }
    }
}
