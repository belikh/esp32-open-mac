//! Clean-room `no_std` utility-metering protocol codecs (G-26).
//!
//! Includes:
//! - [`wmbus`]: EN 13757-4 Wireless M-Bus (T1/C1/C2) 3-out-of-6 codec,
//!   block CRC-16 (`0x3D65`), Format A/B block verification, and L/C/M/A/CI
//!   header decoding with 3-character manufacturer codes.
//! - [`p1_dsmr`]: Dutch P1/DSMR v4/v5 ASCII telegram streaming parser
//!   (`/...!...CCCC`), CRC-16/ARC (`0xA001`), and fixed-point OBIS value
//!   extraction (`1-0:1.8.0`, `1-0:2.8.0`, `1-0:1.7.0`, `1-0:2.7.0`,
//!   `0-1:24.2.1`).
//!
//! The default build is pure `core` with no heap allocation and no `unsafe`.

#![no_std]
#![forbid(unsafe_code)]

#[cfg(feature = "alloc")]
extern crate alloc;
#[cfg(any(test, feature = "std"))]
extern crate std;

use core::fmt;

pub mod p1_dsmr;
pub mod wmbus;

/// Errors produced by utility-metering codecs and parsers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MeteringError {
    /// Input ended before the expected frame or block completed.
    Truncated,
    /// Provided output or internal buffer is too small.
    BufferTooSmall,
    /// CRC validation failed.
    CrcMismatch,
    /// An encoded 3-out-of-6 symbol was invalid (not in Table 5).
    InvalidSymbol,
    /// Frame length field is invalid for the selected format.
    InvalidLength,
    /// Manufacturer 3-character code contained an out-of-range character.
    InvalidManufacturer,
    /// BCD serial number contained a nibble greater than 9.
    InvalidBcd,
    /// Malformed ASCII telegram syntax or CRC hex digits.
    MalformedTelegram,
    /// Numeric field overflowed fixed-point representation.
    Overflow,
}

impl fmt::Display for MeteringError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Truncated => "frame truncated",
            Self::BufferTooSmall => "buffer too small",
            Self::CrcMismatch => "CRC mismatch",
            Self::InvalidSymbol => "invalid 3-out-of-6 symbol",
            Self::InvalidLength => "invalid frame length",
            Self::InvalidManufacturer => "invalid manufacturer code",
            Self::InvalidBcd => "invalid BCD digit",
            Self::MalformedTelegram => "malformed P1/DSMR telegram",
            Self::Overflow => "numeric overflow",
        })
    }
}

#[cfg(feature = "std")]
impl std::error::Error for MeteringError {}

/// Convenience result alias.
pub type Result<T> = core::result::Result<T, MeteringError>;
