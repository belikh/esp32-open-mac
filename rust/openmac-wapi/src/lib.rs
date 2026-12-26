//! Clean-room `no_std` WAPI (GB 15629.11 / ISO/IEC 8802-11) wire framing and
//! authentication state-machine foundations.
//!
//! Provides:
//! - WAPI Information Element (`68` / `0x44`) codec covering version, AKM suites
//!   (`00-14-72-01` CERT, `00-14-72-02` PSK), pairwise/group SMS4 cipher suites,
//!   capabilities, and optional BKID lists.
//! - WAI EtherType `0x88B4` packet header and subtype payload codecs for
//!   Pre-Authentication, STAKey, Authentication Activation, Access
//!   Authentication Req/Resp, Certificate Authentication Req/Resp, Unicast Key
//!   Negotiation Req/Resp/Confirm, and Multicast Key Announcement/Resp.
//! - SMS4-OFB/CBC-MAC framing header/trailer codec, 128-bit replay `PN` helpers
//!   (parity and monotonic replay window checks), and a pluggable [`WapiCrypto`]
//!   trait with no built-in cryptographic implementation.
//! - Fixed-memory WAI authentication and rekey state machine ([`WaiFsm`]) for
//!   both ASUE (STA) and AE (AP) roles in PSK and CERT modes.
//!
//! All RX parsing routines are panic-free and reject malformed or truncated
//! frames cleanly via [`WapiError`].

#![no_std]

#[cfg(feature = "alloc")]
extern crate alloc;
#[cfg(any(test, feature = "std"))]
extern crate std;

pub mod fsm;
pub mod ie;
pub mod sms4;
pub mod wai;

pub use fsm::{WaiAction, WaiConfig, WaiEvent, WaiFsm, WaiRole, WaiState, WapiAuthMode};
pub use ie::{
    encode_wapi_ie, find_wapi_ie, parse_wapi_ie, AkmSuite, Bkid, BkidIter, CipherSuite, SuiteIter,
    WapiCapabilities, WapiIe, WapiIeBuilder, WAPI_BKID_LEN, WAPI_CAP_PRE_AUTH, WAPI_IE_ID,
    WAPI_IE_VERSION, WAPI_OUI, WAPI_SUITE_LEN,
};
pub use sms4::{
    constant_time_eq, encode_sms4_header, parse_sms4_header, split_sms4_frame, PacketNumber,
    ReplayWindow, Sms4Header, WapiCrypto, SMS4_HEADER_LEN, SMS4_KEY_LEN, SMS4_MIC_LEN,
    SMS4_PN_LEN,
};
pub use wai::{
    encode_eth_wai_frame, encode_wai_header, encode_wai_packet, parse_eth_wai_frame,
    parse_wai_header, parse_wai_packet, AccessAuthRequest, AccessAuthResponse, AuthActivation,
    CertAuthRequest, CertAuthResponse, EthWaiFrame, MulticastKeyAnnounce, MulticastKeyResponse,
    PreAuthStart, StaKeyRequest, UnicastKeyConfirm, UnicastKeyRequest, UnicastKeyResponse,
    WaiHeader, WaiPacket, WaiPayload, WaiSubtype, ETH_HEADER_LEN, WAI_ADDID_LEN, WAI_AUTH_ID_LEN,
    WAI_BKID_LEN, WAI_ETHERTYPE, WAI_HEADER_LEN, WAI_KAID_LEN, WAI_MIC_LEN, WAI_MORE_FRAG_BIT,
    WAI_NONCE_LEN, WAI_TYPE_WAI, WAI_VERSION,
};

/// Errors returned by WAPI IE parsing, WAI framing, SMS4 header/replay checks,
/// pluggable cryptography hooks, and WAI state-machine transitions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WapiError {
    /// Input buffer ended before the declared header, length prefix, or payload.
    Truncated,
    /// Caller-supplied output buffer is too small to hold the encoded data.
    BufferTooSmall,
    /// Element ID was not `68` (`0x44`) for WAPI IE parsing.
    NotWapiIe,
    /// Ethernet header did not carry WAI EtherType `0x88B4`.
    NotWaiFrame,
    /// WAPI IE or WAI protocol version was unsupported.
    UnsupportedVersion,
    /// WAI packet type byte was not `1` (WAI).
    InvalidWaiType,
    /// WAI packet subtype was reserved or unrecognised.
    InvalidSubtype,
    /// Length field inside an IE, header, or TLV was inconsistent or out of bounds.
    InvalidLength,
    /// A suite selector, capability, or control field held an invalid value.
    InvalidFieldValue,
    /// Received packet arrived with a replayed or out-of-order Packet Number.
    ReplayDetected,
    /// Unicast Packet Number did not match the expected sender parity.
    InvalidPnParity,
    /// Packet sequence number or fragment state did not match expectation.
    SequenceMismatch,
    /// Nonce, challenge, `ADDID`, `BKID`, or key index did not match the session.
    IdentityMismatch,
    /// MIC verification failed.
    MicMismatch,
    /// Received WAI message is invalid for the current role or FSM state.
    InvalidState,
    /// Authentication or key negotiation exceeded the configured retry limit.
    RetryLimitExceeded,
    /// Pluggable [`WapiCrypto`] backend reported an error.
    CryptoFailed,
    /// Optional cryptographic operation is not implemented by the backend.
    Unsupported,
}
