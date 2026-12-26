//! Clean-room `no_std`, zero-dependency Wi-Fi Easy Connect (DPP — Device
//! Provisioning Protocol) wire framing and state-machine foundations.
//!
//! Provides:
//! - DPP Public Action frame codec (`0x04`/`0x09`, OUI `50:6F:9A`, type `0x1A`).
//! - Crypto-suite and DPP frame-type enumerations (Auth Req/Resp/Confirm, Peer
//!   Discovery Req/Resp, Presence Announcement, Config Result, Reconfig
//!   Announcement, and Reconfig Auth frames).
//! - Zero-copy DPP TLV attribute codec (Status, Initiator/Responder Bootstrapping
//!   Key Hash, Protocol Key, Wrapped Data, Nonces, Capabilities, Finite Cyclic
//!   Group, Channel, Config Request/Object, Connection Status).
//! - Alloc-free DPP URI bootstrapping parser (`DPP:...;;`).
//! - Initiator/Responder onboarding FSM decoupled via the [`DppCrypto`] trait so
//!   concrete P-256/ECDH/AEAD implementations can plug in without external
//!   dependencies.
//!
//! All RX parsing routines are panic-free and reject malformed or truncated
//! frames cleanly via [`DppError`].

#![no_std]

#[cfg(feature = "alloc")]
extern crate alloc;
#[cfg(any(test, feature = "std"))]
extern crate std;

pub mod attr;
pub mod frame;
pub mod fsm;
pub mod uri;

pub use attr::{
    encode_attr, encode_channel_attr, encode_group_attr, encode_status_attr, encode_u8_attr,
    parse_attr, AttrIter, DppAttr, DppCapabilities, DppChannel, DppStatus, RawAttr,
    DPP_ATTR_BOOTSTRAPPING_KEY, DPP_ATTR_CHANNEL, DPP_ATTR_CODE_IDENTIFIER, DPP_ATTR_CONFIG_OBJECT,
    DPP_ATTR_CONFIG_REQUEST, DPP_ATTR_CONNECTOR, DPP_ATTR_CONN_STATUS, DPP_ATTR_ENCRYPTED_KEY,
    DPP_ATTR_ENROLLEE_CAPABILITIES, DPP_ATTR_ENROLLEE_NONCE, DPP_ATTR_EXTENSION_SUPPORTED_FEATURES,
    DPP_ATTR_FINITE_CYCLIC_GROUP, DPP_ATTR_HEADER_LEN, DPP_ATTR_I_AUTH_TAG,
    DPP_ATTR_I_BOOTSTRAP_KEY_HASH, DPP_ATTR_I_CAPABILITIES, DPP_ATTR_I_NONCE,
    DPP_ATTR_I_PROTOCOL_KEY, DPP_ATTR_PROTOCOL_VERSION, DPP_ATTR_R_AUTH_TAG,
    DPP_ATTR_R_BOOTSTRAP_KEY_HASH, DPP_ATTR_R_CAPABILITIES, DPP_ATTR_R_NONCE,
    DPP_ATTR_R_PROTOCOL_KEY, DPP_ATTR_STATUS, DPP_ATTR_SUPPORTED_CURVES, DPP_ATTR_TRANSACTION_ID,
    DPP_ATTR_WRAPPED_DATA, DPP_GROUP_BRAINPOOL_P256R1, DPP_GROUP_BRAINPOOL_P384R1,
    DPP_GROUP_BRAINPOOL_P512R1, DPP_GROUP_P256, DPP_GROUP_P384, DPP_GROUP_P521,
};
pub use frame::{
    encode_dpp_action, is_dpp_action, parse_dpp_action, DppCryptoSuite, DppFrame, DppFrameType,
    DPP_ACTION_HEADER_LEN, DPP_OUI, DPP_OUI_TYPE, PUBLIC_ACTION_CATEGORY,
    PUBLIC_ACTION_VENDOR_SPECIFIC,
};
pub use fsm::{
    DppCrypto, DppFsm, DppFsmConfig, DppRole, DppState, DPP_AUTH_TAG_LEN,
    DPP_BOOTSTRAP_HASH_LEN, DPP_MAX_PROTO_KEY_LEN, DPP_MAX_SHARED_SECRET_LEN, DPP_NONCE_LEN,
};
pub use uri::{parse_dpp_uri, DppUri, DppUriChannel, MAX_URI_CHANNELS};

/// Errors returned by DPP frame, attribute, URI, and state-machine operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DppError {
    /// Input buffer ended before the declared header, attribute, or URI length.
    Truncated,
    /// Caller-supplied output buffer is too small to hold the encoded data.
    BufferTooSmall,
    /// Public Action category or action field did not match `0x04`/`0x09`.
    InvalidActionHeader,
    /// OUI or OUI type did not match Wi-Fi Easy Connect (`50:6F:9A`, `0x1A`).
    InvalidOui,
    /// DPP crypto-suite identifier is unrecognised.
    InvalidCryptoSuite(u8),
    /// DPP frame type is unrecognised.
    InvalidFrameType(u8),
    /// DPP attribute length does not match the attribute specification.
    InvalidAttributeLength { id: u16, len: u16 },
    /// DPP attribute value is out of range or structurally invalid.
    InvalidAttributeValue { id: u16 },
    /// Required DPP attribute was missing from the frame.
    MissingAttribute(u16),
    /// DPP bootstrapping URI syntax is invalid.
    InvalidUri,
    /// DPP bootstrapping URI exceeded the fixed-capacity channel list.
    TooManyChannels,
    /// FSM received an unexpected frame or call in its current state.
    InvalidState,
    /// FSM role does not permit the requested operation.
    InvalidRole,
    /// Cryptographic backend returned an error.
    CryptoError,
    /// Authentication tag verification failed.
    AuthFailure,
    /// Peer reported a non-OK DPP status code.
    PeerStatus(DppStatus),
    /// Bootstrapping key hash in a received frame did not match local state.
    BootstrapKeyMismatch,
}
