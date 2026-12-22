//! Clean-room `no_std` building-automation RF codecs (G-27, G-32).
//!
//! Includes:
//! - [`somfy_rts`]: 56-bit Somfy RTS frame de-obfuscation, checksum verification,
//!   and field decoding (`obfuscate`/`encode` gated behind `tx-lab` + [`TxPermitToken`]).
//! - [`came_dooya`]: CAME 12/24-bit 433 MHz and Dooya 40-bit tubular-motor decoders
//!   (encoders gated behind `tx-lab` + [`TxPermitToken`]).
//! - [`enocean`]: EnOcean ESP3 / ERP1 serial packet codec (`0x55` sync, CRC-8H/CRC-8D
//!   `0x07`, RPS `0xF6`, 1BS `0xD5`, 4BS `0xA5`).
//! - [`enet`]: KNX-RF 1.1 / eNet frame header and FT3 block CRC-16 (`0x3D65`) decoder.
//!
//! The default build is receive-only, pure `core`, with no heap allocation and no `unsafe`.

#![no_std]
#![forbid(unsafe_code)]

#[cfg(feature = "alloc")]
extern crate alloc;
#[cfg(any(test, feature = "std"))]
extern crate std;

use core::fmt;

pub mod came_dooya;
pub mod enet;
pub mod enocean;
pub mod somfy_rts;

/// Proof that the caller has opted in to laboratory transmission / RF encoding.
#[cfg(any(test, feature = "tx-lab"))]
#[derive(Debug)]
pub struct TxPermitToken {
    _priv: (),
}

#[cfg(any(test, feature = "tx-lab"))]
impl TxPermitToken {
    /// Acquires a permit for laboratory use only.
    #[inline]
    pub const fn acquire_lab_only() -> Self {
        Self { _priv: () }
    }
}

/// Errors produced by building-automation RF codecs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BuildingRfError {
    /// Input ended before the expected frame or packet completed.
    Truncated,
    /// Provided output buffer is too small.
    BufferTooSmall,
    /// Frame checksum or CRC validation failed.
    ChecksumMismatch,
    /// Expected sync byte or preamble was missing.
    BadSync,
    /// Frame length field is invalid for the protocol.
    InvalidLength,
    /// Pulse duration or mark/space ordering fell outside tolerance.
    BadTiming,
    /// Field value is out of range for the protocol.
    InvalidArg,
    /// Unsupported EnOcean packet type or RORG telegram type.
    UnsupportedType,
}

impl fmt::Display for BuildingRfError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Truncated => "frame truncated",
            Self::BufferTooSmall => "output buffer too small",
            Self::ChecksumMismatch => "checksum or CRC mismatch",
            Self::BadSync => "bad sync byte or preamble",
            Self::InvalidLength => "invalid frame length",
            Self::BadTiming => "pulse timing outside tolerance",
            Self::InvalidArg => "argument out of range",
            Self::UnsupportedType => "unsupported packet or telegram type",
        })
    }
}

#[cfg(feature = "std")]
impl std::error::Error for BuildingRfError {}

/// Convenience result alias.
pub type Result<T> = core::result::Result<T, BuildingRfError>;

/// Returns `true` when `us` is within `tol_pct` percent of `target_us` (overflow-safe).
#[inline]
pub const fn within_tol(us: u32, target_us: u32, tol_pct: u32) -> bool {
    let diff = us.abs_diff(target_us) as u64;
    diff * 100 <= target_us as u64 * tol_pct as u64
}
