//! Clean-room `#![no_std]` ADS-B SBS-1/BaseStation client (`G-24`).
//!
//! - [`sbs`]: SBS-1/BaseStation CSV parser for `MSG,1..8`.
//! - [`table`]: fixed-slot zero-alloc aircraft table (`MAX_AIRCRAFT = 64`)
//!   with wrapping-safe staleness eviction and strictly escaped JSON output.

#![no_std]
#[cfg(feature = "alloc")]
extern crate alloc;
#[cfg(any(test, feature = "std"))]
extern crate std;

pub mod sbs;
pub mod table;

pub use sbs::{parse_sbs_line, SbsMessage};
pub use table::{wrapping_age_u32, wrapping_age_u64, AircraftEntry, AircraftTable, MAX_AIRCRAFT};

/// Errors returned by the SBS-1 parser and aircraft table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdsbError {
    /// Line did not start with `MSG` or had too few fields.
    InvalidFrame,
    /// Transmission type was outside `1..=8`.
    InvalidTransmissionType,
    /// 24-bit ICAO hex address was malformed.
    InvalidIcao,
    /// Numeric field failed to parse or overflowed.
    InvalidNumber,
    /// Latitude (`-90..=90`) or longitude (`-180..=180`) was out of range.
    InvalidCoordinate,
    /// Squawk code did not consist of 4 octal digits (`0..=7`).
    InvalidSquawk,
    /// Aircraft table has no free slots remaining.
    TableFull,
    /// Caller-supplied output buffer is too small.
    BufferTooSmall,
}
