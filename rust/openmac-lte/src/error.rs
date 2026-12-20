//! Shared error type for `openmac-lte`.

/// Errors produced by `openmac-lte` PHY, SoftSIM, and protocol stack layers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LteError {
    /// Caller passed an invalid length, index, or parameter.
    InvalidArg,
    /// Input buffer was shorter than required for decoding/parsing.
    BufferTooShort,
    /// Output buffer was too small for encoded payload.
    BufferTooSmall,
    /// CRC-16 or CRC-24A/B check failed.
    CrcMismatch,
    /// MAC/EIA2 integrity verification failed.
    AuthFailed,
    /// USIM SQN out of range; caller should transmit `AUTS` resync.
    SqnSyncFailure,
    /// Unsupported configuration, bandwidth, modulation, or IE.
    Unsupported,
    /// Requested message or control channel was not decoded.
    NotFound,
    /// Protocol state machine rejected an unexpected event or message.
    InvalidState,
    /// Malformed ASN.1 UPER, hex string, or profile record.
    ParseError,
}

/// Convenience result alias for `openmac-lte`.
pub type LteResult<T> = core::result::Result<T, LteError>;
