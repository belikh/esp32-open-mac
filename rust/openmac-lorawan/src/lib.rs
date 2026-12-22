//! Clean-room `#![no_std]` LoRaWAN 1.0.4 Class A MAC (`G-11`).
//!
//! Includes:
//! - [`crypto`]: clean-room FIPS-197 AES-128 block cipher, RFC 4493 AES-CMAC,
//!   [`SoftwareLorawanCrypto`], and optional `crypto`-feature [`OpenmacLorawanCrypto`]
//!   backed by `openmac-crypto`.
//! - [`frame`]: MHDR, FHDR, FPort validation (rejecting `FOptsLen > 0 && FPort == 0`
//!   and `FPort 225..=255`), and MAC command codecs.
//! - [`region`]: EU868, AU915 and US915 RP002-1.0.4 channel plans, CFList parsing,
//!   RX1/RX2 calculation and ETSI sub-band duty-cycle limits.
//! - [`mac`]: [`ClassAMac`] with OTAA/ABP, monotonic `DevNonce` guard, 32-bit
//!   `FCntDown` replay/rollover guard verified before mutating state, RX1/RX2 timing,
//!   and `tx-lab`-gated uplink builders requiring `&TxPermitToken`.

#![no_std]
#[cfg(feature = "alloc")]
extern crate alloc;
#[cfg(any(test, feature = "std"))]
extern crate std;

pub mod crypto;
pub mod frame;
pub mod mac;
pub mod region;

#[cfg(feature = "crypto")]
pub use crypto::OpenmacLorawanCrypto;
pub use crypto::{LorawanCrypto, SoftwareLorawanCrypto};
pub use frame::{
    DataFrame, Fctrl, MType, MacCommand, MAX_FOPTS_LEN, MAX_PHY_LEN,
};
pub use mac::{ClassAMac, MacConfig, RxWindowTiming, SessionKeys};
pub use region::{Eu868SubBand, RegionPlan, RegionState};

/// Errors produced by the LoRaWAN 1.0.4 stack.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LorawanError {
    /// Wire frame shorter than required.
    Truncated,
    /// Caller buffer too small.
    BufferTooSmall,
    /// Invalid or unsupported LoRaWAN major version (only 0).
    UnsupportedMajor(u8),
    /// Invalid or unsupported message type.
    InvalidMType(u8),
    /// `FPort` outside `0..=224` (`225..=255` reserved).
    InvalidFPort(u8),
    /// Both `FOptsLen > 0` and `FPort == 0` present (forbidden by TS001-1.0.4 §4.3.1.6).
    FOptsWithPortZero,
    /// `FOptsLen` exceeded 15 bytes.
    FOptsTooLong,
    /// Malformed MAC command or argument.
    InvalidMacCommand,
    /// Invalid argument or configuration.
    InvalidArg,
    /// Message integrity check failed.
    MicMismatch,
    /// Downlink frame counter was lower than expected.
    ReplayDetected,
    /// Uplink frame counter reached `u32::MAX`; re-join required.
    FcntExhausted,
    /// `DevNonce` reached `u16::MAX` and must not wrap.
    DevNonceExhausted,
    /// `JoinNonce` did not strictly increase.
    JoinNonceReplay,
    /// Session is not joined yet.
    NotJoined,
    /// Frequency or channel outside the active region plan.
    InvalidChannel,
    /// Duty-cycle budget exceeded.
    DutyCycleExceeded {
        /// Milliseconds until budget is available again.
        retry_after_ms: u32,
    },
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
