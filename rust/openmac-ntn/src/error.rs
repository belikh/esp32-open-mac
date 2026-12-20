//! Error and result types for `openmac-ntn`.

/// Errors produced by `openmac-ntn` band checks, orbital propagation, SIB19 codecs,
/// and MSS burst modem operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NtnError {
    /// Band or frequency cannot be tuned on ESP32-S3 hardware (host IQ processing only).
    UnsupportedHardwareBand,
    /// Invalid modem, monitor, or codec configuration parameter.
    InvalidConfig,
    /// Invalid orbital elements or non-convergent Kepler solver input.
    InvalidOrbit,
    /// Invalid geodetic or geometric state (for example zero slant range or invalid latitude).
    InvalidGeometry,
    /// Malformed ASN.1 UPER payload or invalid `SIB19` field combination.
    InvalidSib19,
    /// Output slice is too small for the requested operation.
    BufferTooSmall,
    /// Unexpected end of input bit-stream or IQ buffer.
    BitStreamEof,
    /// Value lies outside the specification integer range.
    InvalidRange,
    /// Burst preamble or unique word synchronisation was not found.
    SyncNotFound,
    /// `BCH(31,21)` codeword contained more than two bit errors and could not be corrected.
    FecUncorrectable,
    /// Decoded burst payload violated structural bounds.
    InvalidBurst,
    /// `SIB19` uplink synchronisation validity duration (`T430`) has expired.
    ValidityExpired,
    /// Transmit operation attempted without a valid lab permit.
    TxNotPermitted,
}

/// Crate-wide result alias.
pub type NtnResult<T> = Result<T, NtnError>;
