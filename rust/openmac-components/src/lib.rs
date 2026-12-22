//! Clean-room `no_std` hardware component calculators (G-17).
//!
//! Includes:
//! - [`si5351`]: integer PLL/MultiSynth divider calculator (`PLLA`/`PLLB`
//!   600–900 MHz VCO, `a + b/c` fractional parameters, AN619 register array
//!   encoder, 25/27 MHz XTAL).
//! - [`ad9833`]: 28-bit DDS tuning-word calculator (`FREQ0`/`FREQ1`), 12-bit
//!   phase word, and control word builder (`Sine`/`Triangle`/`Square`,
//!   reset/sleep).
//! - [`servo`]: integer PWM duty and pulse-width calculator (`500..=2500 us`
//!   clamped, `0..=180 deg`, with G-22 DF servo mount bearing helper).
//!
//! All calculations use pure integer arithmetic with no heap allocation and no
//! `unsafe`.

#![no_std]
#![forbid(unsafe_code)]

#[cfg(feature = "alloc")]
extern crate alloc;
#[cfg(any(test, feature = "std"))]
extern crate std;

use core::fmt;

pub mod ad9833;
pub mod servo;
pub mod si5351;

/// Errors produced by component calculators and register encoders.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ComponentError {
    /// Requested frequency, angle, pulse width, or resolution is out of range.
    OutOfRange,
    /// Provided output slice is too small for the encoded register sequence.
    BufferTooSmall,
    /// Fractional denominator is zero or exceeds hardware limits.
    InvalidFraction,
}

impl fmt::Display for ComponentError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::OutOfRange => "parameter out of range",
            Self::BufferTooSmall => "output buffer too small",
            Self::InvalidFraction => "invalid fractional divider",
        })
    }
}

#[cfg(feature = "std")]
impl std::error::Error for ComponentError {}

/// Convenience result alias.
pub type Result<T> = core::result::Result<T, ComponentError>;
