//! Clean-room `#![no_std]` sub-GHz / 2.4 GHz SPI radio HAL (`G-16`).
//!
//! The ESP32-S3 has no native sub-GHz radio (see [`NATIVE_ESP32S3_SUBGHZ`]), so
//! LoRa, FSK and OOK work needs an external transceiver on an SPI bus. This crate
//! provides:
//!
//! - [`spi::SpiBus`], a transport trait, and [`spi::MockSpiBus`], a zero-heap host
//!   simulator of the SX127x, SX126x, SX1280 and CC1101 register interfaces.
//! - [`hal::RadioHal`], a chip-independent receive-first driver trait.
//! - [`sx127x::Sx127xDriver`] (SX1276/77/78/79), [`sx126x::Sx126xDriver`] (SX1262/68),
//!   [`sx1280::Sx1280Driver`] (2.4 GHz LoRa / FLRC / GFSK) and
//!   [`cc1101::Cc1101Driver`] (2-FSK / GFSK / ASK-OOK).
//! - [`ook::OokPulseSampler`], a raw OOK pulse deglitcher and framer.
//! - [`duty::DutyCycleLimiter`], a 64-slot, non-evicting airtime limiter.
//!
//! Every transmit path is compiled only under `#[cfg(any(test, feature = "tx-lab"))]`
//! and demands a `&TxPermitToken`. The default build is receive-only, uses no heap
//! and has no dependencies.

#![no_std]
#[cfg(feature = "alloc")]
extern crate alloc;
#[cfg(any(test, feature = "std"))]
extern crate std;

pub mod cc1101;
pub mod duty;
pub mod hal;
pub mod ook;
pub mod spi;
pub mod sx126x;
pub mod sx1280;
pub mod sx127x;

pub use cc1101::Cc1101Driver;
pub use duty::DutyCycleLimiter;
pub use hal::{GfskShaping, ModulationConfig, RadioHal, RadioState, RxPacketMeta};
pub use ook::{OokPulse, OokPulseSampler, SamplerStatus};
pub use spi::{MockChipKind, MockSpiBus, SpiBus};
pub use sx126x::{Sx126xDriver, Sx126xVariant};
pub use sx1280::Sx1280Driver;
pub use sx127x::{Sx127xDriver, Sx127xVariant};

#[cfg(any(test, feature = "tx-lab"))]
pub use ook::encode_ook_tx_pulses;

/// The ESP32-S3 has no sub-GHz radio. Sub-GHz work always needs an external SPI chip.
pub const NATIVE_ESP32S3_SUBGHZ: bool = false;

/// Errors raised by the radio HAL.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RadioError {
    /// The SPI transport failed or a transfer was malformed.
    SpiError,
    /// The chip identification register held an unexpected value.
    ChipNotFound(u8),
    /// The requested band is not supported by this chip.
    UnsupportedBand,
    /// The requested modulation or setting is not supported by this chip.
    UnsupportedMode,
    /// The carrier frequency lies outside the chip's tuning range.
    FrequencyOutOfRange,
    /// The requested bandwidth cannot be realised.
    BandwidthOutOfRange,
    /// The payload exceeds what the chip or mode can carry.
    PayloadTooLarge,
    /// The caller supplied buffer is too small.
    BufferTooSmall,
    /// An argument was invalid.
    InvalidArg,
    /// A bounded wait ran out of time.
    Timeout,
    /// A received packet failed its CRC.
    CrcMismatch,
    /// The chip is busy.
    Busy,
    /// The duty-cycle budget is exhausted; retry after the given delay.
    DutyCycleExceeded {
        /// Milliseconds until enough budget frees up (`u32::MAX` when never).
        retry_after_ms: u32,
    },
    /// Transmission was requested through a path that is not permitted.
    TxForbidden,
}

/// Proof that the caller has opted in to laboratory transmission.
///
/// The type exists only under `test` or the `tx-lab` feature, so default builds
/// cannot even name it. It does not authorise radiation on its own: the operator
/// remains responsible for licensing, band plans and duty-cycle rules.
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_native_subghz() {
        const { assert!(!NATIVE_ESP32S3_SUBGHZ) };
    }

    #[test]
    fn permit_exists_in_test() {
        let _ = TxPermitToken::acquire_lab_only();
    }
}
