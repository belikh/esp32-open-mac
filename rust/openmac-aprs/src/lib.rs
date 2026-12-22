//! Clean-room `#![no_std]` APRS suite (`G-08`).
//!
//! - [`ax25`]: AX.25 v2.0 UI framing, FCS CRC-16/X-25 and HDLC bit stuffing.
//! - [`kiss`]: KISS serial/TCP codec (frame encoder and streaming decoder).
//! - [`digi`]: WIDEn-N digipeater decision engine with duplicate suppression.
//! - [`aprs`]: position, weather and object information-field codec.
//! - [`aprs_is`]: APRS-IS (TNC2) line parser/formatter and login helpers.
//!
//! Default builds decode and format only. Radiating a digipeated frame needs
//! the `tx-lab` feature **and** a [`TxPermitToken`].

#![no_std]
#[cfg(feature = "alloc")]
extern crate alloc;
#[cfg(any(test, feature = "std"))]
extern crate std;

pub mod aprs;
pub mod aprs_is;
pub mod ax25;
pub mod digi;
pub mod kiss;

pub use aprs::{
    encode_object, encode_position, parse_aprs, AprsPacket, Object, Position, Weather,
};
pub use aprs_is::{
    aprs_is_passcode, ax25_to_tnc2, format_login, format_tnc2, parse_tnc2, Tnc2Packet,
};
pub use ax25::{
    crc16_x25, decode_ax25_raw, decode_hdlc_bits, encode_ax25_raw, encode_hdlc_bits, Ax25Frame,
    Callsign, HdlcDeframer, MAX_DIGIS, MAX_INFO,
};
pub use digi::{DigiDecision, DigiDropReason, Digipeater};
pub use kiss::{encode_kiss_frame, KissDecoder, KissFrame, FEND, FESC, TFEND, TFESC};

/// Errors returned by this crate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AprsError {
    /// Caller-supplied output buffer is too small.
    BufferTooSmall,
    /// Callsign syntax is invalid.
    InvalidCallsign,
    /// SSID is outside `0..=15`.
    InvalidSsid,
    /// More than eight digipeaters.
    TooManyDigis,
    /// Address field is malformed or its extension bit never terminates.
    BadAddress,
    /// Frame is shorter than the minimum.
    FrameTooShort,
    /// Frame is not an unnumbered-information frame with PID `0xF0`.
    NotUi,
    /// Information field exceeds 256 bytes.
    InfoTooLong,
    /// Frame check sequence mismatch.
    BadFcs,
    /// HDLC abort (seven or more consecutive ones).
    HdlcAbort,
    /// HDLC frame is not a whole number of bytes.
    BadBitCount,
    /// Frame is longer than the decoder buffer.
    FrameTooLong,
    /// No complete HDLC frame in the supplied bits.
    NoFrame,
    /// KISS escape sequence is invalid or truncated.
    KissBadEscape,
    /// KISS port number exceeds 15.
    KissInvalidPort,
    /// Text does not match the expected syntax.
    Malformed,
    /// A field contains a CR, LF or NUL that would inject a line.
    Injection,
    /// Latitude or longitude is out of range.
    InvalidPosition,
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
