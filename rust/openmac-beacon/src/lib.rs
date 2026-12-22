//! Clean-room `#![no_std]` weak-signal beacon suite (`G-14`).
//!
//! - [`wspr`]: Type-1 message packer, K=32 rate-1/2 convolutional encoder,
//!   bit-reversal interleaver and 162-symbol 4-FSK sync merge.
//! - [`ft8`]: 77-bit standard message packer, CRC-14 (`0x2757`), 7x7 Costas sync
//!   array and 79-symbol 8-FSK tone mapper.
//! - [`qrss`]: slow CW and DFCW symbol scheduler.
//! - [`synth`]: integer `FreqSynth` planning (`Si5351Plan`, `ApllDitherPlan`).
//!
//! All RF transmit and symbol-emission helpers require both `feature = "tx-lab"`
//! and a [`TxPermitToken`].

#![no_std]
#[cfg(feature = "alloc")]
extern crate alloc;
#[cfg(any(test, feature = "std"))]
extern crate std;

pub mod ft8;
pub mod qrss;
pub mod synth;
pub mod wspr;

pub use ft8::{
    assemble_ft8_codeword, crc14_ft8, map_codeword_to_tones, pack_standard_message,
    verify_crc14_ft8, Ft8Report, COSTAS_7X7, FT8_DATA_SYMBOLS, FT8_SYMBOL_COUNT,
    FT8_TONE_SPACING_MILLIHZ, GRAY_MAP_3BIT,
};
pub use qrss::{schedule_qrss, validate_beacon_text, QrssEvent, QrssMode, QrssTone};
pub use synth::{ApllDitherPlan, FreqSynth, Si5351Plan};
pub use wspr::{
    convolve_k32, encode_wspr_symbols, interleave_wspr, merge_wspr_sync, pack_type1, unpack_type1,
    WSPR_CONV_BITS, WSPR_MSG_BITS, WSPR_SYMBOL_COUNT, WSPR_SYNC, WSPR_TONE_SPACING_MILLIHZ,
};

/// Errors returned by beacon encoders, schedulers and synthesis planners.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BeaconError {
    /// Callsign does not match the protocol character/slot rules.
    InvalidCallsign,
    /// Maidenhead grid locator is invalid.
    InvalidGrid,
    /// Transmitter power in dBm is outside WSPR Type-1 limits.
    InvalidPower,
    /// Signal-to-noise ratio report is outside FT8 limits (`-30..=+99` dB).
    InvalidSnr,
    /// Message text contains unsupported characters or is empty.
    InvalidText,
    /// Timing parameter (such as dot duration) is zero or out of range.
    InvalidTiming,
    /// Frequency or divider parameter is zero or outside hardware bounds.
    InvalidFrequency,
    /// Caller-supplied output buffer is too small.
    BufferTooSmall,
    /// Tone index is outside the modulation alphabet.
    InvalidTone,
}

/// Authorisation to radiate; only constructible in lab builds.
#[cfg(any(test, feature = "tx-lab"))]
#[derive(Debug)]
pub struct TxPermitToken {
    _priv: (),
}

#[cfg(any(test, feature = "tx-lab"))]
impl TxPermitToken {
    /// Acquire a permit. Callers accept responsibility for local regulations.
    #[inline]
    pub const fn acquire_lab_only() -> Self {
        Self { _priv: () }
    }
}
