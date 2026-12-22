//! Clean-room `#![no_std]` pager suite (`G-33`).
//!
//! Implemented strictly from public wire descriptions; no third-party decoder
//! source was consulted or copied.
//!
//! - [`bch`]: BCH(31,21) plus even parity, repairing 1- and 2-bit errors and
//!   rejecting 3-bit errors.
//! - [`pocsag`]: POCSAG receive at 512/1200/2400 bit/s (frame-sync search with
//!   polarity auto-inversion, multi-batch assembly, multi-RIC filter).
//! - [`skyper`]: Skyper over-the-air time (RIC 2504).
//! - [`lbj`]: LBJ train-approach telemetry on 821.2375 MHz.
//! - `flex` (`tx-lab` only): FLEX 1600 bit/s Phase-A frame encoder.
//!
//! Default builds are receive/decode only, never allocate and never touch a
//! radio. Every transmit path needs the `tx-lab` feature **and** a
//! [`TxPermitToken`].

#![no_std]
#[cfg(feature = "alloc")]
extern crate alloc;
#[cfg(any(test, feature = "std"))]
extern crate std;

pub mod bch;
pub mod lbj;
pub mod pocsag;
pub mod skyper;

#[cfg(any(test, feature = "tx-lab"))]
pub mod flex;

pub use bch::{pocsag_encode_codeword, pocsag_repair_codeword};
pub use lbj::{parse_lbj, LbjRecord, LBJ_FREQ_HZ, LBJ_RIC_BASIC};
pub use pocsag::{
    FskBitSlicer, MessageKind, MultiRicFilter, PagerMessage, PocsagBaud, PocsagDecoder, FSC,
    FSC_INVERTED, POCSAG_IDLE,
};
pub use skyper::{parse_skyper_time, SkyperUtcTime, SKYPER_TIME_RIC};

/// Errors returned by this crate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PagerError {
    /// BCH(31,21) word has three or more bit errors.
    UncorrectableBch,
    /// The caller-supplied filter table is full.
    FilterFull,
    /// The caller-supplied output buffer is too small.
    BufferTooSmall,
    /// Argument outside the permitted range.
    InvalidArg,
    /// Calendar date or time of day is invalid.
    InvalidTime,
    /// Text did not match the expected syntax.
    Malformed,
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
