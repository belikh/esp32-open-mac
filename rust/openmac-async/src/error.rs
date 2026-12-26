//! Unified error types for `openmac-async`.

use core::fmt;

/// Result alias used throughout `openmac-async`.
pub type Result<T> = core::result::Result<T, Error>;

/// Errors returned by radio transports, async interfaces, and state machines.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// The radio transport failed to accept or deliver a frame.
    Radio(RadioError),
    /// An operation was requested from an incompatible interface state.
    InvalidState,
    /// Supplied configuration failed validation.
    InvalidConfig(ConfigError),
    /// A caller-supplied or internal fixed-capacity buffer was too small.
    BufferTooSmall,
    /// A bounded peer or client table has no free slot.
    PeerTableFull,
    /// The referenced peer or client was not found.
    PeerNotFound,
    /// A bounded forwarding/path table has no free slot.
    PathTableFull,
    /// A bounded event or frame queue is full.
    QueueFull,
    /// An async operation exceeded its deadline.
    Timeout,
    /// An async operation was cancelled before completion.
    Cancelled,
    /// Authentication, association, or peering was rejected.
    AuthFailed(u16),
    /// The requested feature or mode is not supported by the backend.
    Unsupported,
    /// Key installation, lookup, or hardware slot allocation failed.
    KeyError,
}

/// Low-level radio transport error detail.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RadioError {
    /// Hardware or bus error.
    Hardware,
    /// Transmitter queue is full; retry later.
    TxBusy,
    /// Frame was not acknowledged by the peer.
    NoAck,
    /// Channel or bandwidth is outside hardware support.
    InvalidChannel,
    /// Frame exceeded maximum supported length.
    FrameTooLarge,
    /// Radio is currently stopped or in sleep mode.
    NotReady,
    /// Frame failed integrity or decryption checks on receive.
    CryptoFailure,
}

/// Configuration validation failure detail.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfigError {
    /// SSID is empty or exceeds 32 octets.
    InvalidSsid,
    /// Passphrase length does not satisfy the selected auth mode.
    InvalidPassphrase,
    /// Channel number is zero or invalid for the band.
    InvalidChannel,
    /// Beacon interval is outside sensible bounds.
    InvalidBeaconInterval,
    /// Mesh ID is empty or exceeds 32 octets.
    InvalidMeshId,
    /// Maximum client or peer limit is zero or exceeds table capacity.
    InvalidPeerLimit,
    /// Service name or channel sequence is invalid.
    InvalidParam,
    /// Own or target MAC address is zero or multicast where unicast is required.
    InvalidMac,
}

impl From<RadioError> for Error {
    fn from(err: RadioError) -> Self {
        Self::Radio(err)
    }
}

impl From<ConfigError> for Error {
    fn from(err: ConfigError) -> Self {
        Self::InvalidConfig(err)
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Radio(e) => write!(f, "radio error: {e}"),
            Self::InvalidState => write!(f, "invalid interface state"),
            Self::InvalidConfig(e) => write!(f, "invalid configuration: {e}"),
            Self::BufferTooSmall => write!(f, "buffer too small"),
            Self::PeerTableFull => write!(f, "peer table full"),
            Self::PeerNotFound => write!(f, "peer not found"),
            Self::PathTableFull => write!(f, "path table full"),
            Self::QueueFull => write!(f, "queue full"),
            Self::Timeout => write!(f, "operation timed out"),
            Self::Cancelled => write!(f, "operation cancelled"),
            Self::AuthFailed(code) => write!(f, "authentication failed (reason {code})"),
            Self::Unsupported => write!(f, "operation not supported"),
            Self::KeyError => write!(f, "key operation failed"),
        }
    }
}

impl fmt::Display for RadioError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Hardware => write!(f, "hardware error"),
            Self::TxBusy => write!(f, "transmitter busy"),
            Self::NoAck => write!(f, "no acknowledgement"),
            Self::InvalidChannel => write!(f, "invalid channel"),
            Self::FrameTooLarge => write!(f, "frame too large"),
            Self::NotReady => write!(f, "radio not ready"),
            Self::CryptoFailure => write!(f, "crypto verification failed"),
        }
    }
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidSsid => write!(f, "invalid SSID"),
            Self::InvalidPassphrase => write!(f, "invalid passphrase"),
            Self::InvalidChannel => write!(f, "invalid channel"),
            Self::InvalidBeaconInterval => write!(f, "invalid beacon interval"),
            Self::InvalidMeshId => write!(f, "invalid mesh ID"),
            Self::InvalidPeerLimit => write!(f, "invalid peer limit"),
            Self::InvalidParam => write!(f, "invalid parameter"),
            Self::InvalidMac => write!(f, "invalid MAC address"),
        }
    }
}
