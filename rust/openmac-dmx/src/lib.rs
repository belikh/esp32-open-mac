//! Clean-room `no_std` lighting-control codecs (G-28).
//!
//! - [`dmx512`]: ANSI E1.11 (DMX512-A) break / mark-after-break timing checks, start codes, slot
//!   frame encode/decode and a receive framer.
//! - [`sacn`]: ANSI E1.31-2018 (sACN) multicast addressing, packet codec and a source arbitrator
//!   (highest priority wins, per-slot highest-takes-precedence on ties).
//! - [`artnet`]: Art-Net 4 over UDP port 6454: `ArtDmx`, `ArtPoll` and `ArtPollReply`.
//!
//! The default build is pure `core`: no heap, no `unsafe`, no dependencies. Every encoder writes
//! into a caller-supplied `&mut [u8]`. The `alloc` feature adds `Vec` convenience wrappers and
//! `std` adds [`std::error::Error`] for [`DmxError`].
//!
//! This crate only builds and parses packets. It opens no sockets and drives no hardware.

#![no_std]
#![forbid(unsafe_code)]

#[cfg(feature = "alloc")]
extern crate alloc;
#[cfg(any(test, feature = "std"))]
extern crate std;

pub mod artnet;
pub mod dmx512;
pub mod sacn;

use core::fmt;

/// Errors from the DMX, sACN and Art-Net codecs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DmxError {
    /// The output buffer cannot hold the encoded packet.
    BufferTooSmall,
    /// The input ended before the packet did.
    Truncated,
    /// Slot count outside `1..=512` (or `1..=513` including the start code).
    InvalidSlotCount,
    /// DMX break shorter than the receive minimum.
    BreakTooShort,
    /// DMX mark-after-break shorter than the minimum.
    MabTooShort,
    /// DMX mark-after-break longer than one second.
    MabTooLong,
    /// A byte arrived outside a break-delimited frame.
    NoFrame,
    /// Universe is zero or above 63999 (discovery excepted where allowed).
    InvalidUniverse,
    /// sACN priority above 200.
    InvalidPriority,
    /// A fixed preamble, identifier or magic did not match.
    BadMagic,
    /// A layer vector or fixed field held an unexpected value.
    BadVector,
    /// A PDU flags-and-length field disagrees with the packet size.
    BadLength,
    /// Art-Net protocol version below 14.
    BadVersion,
    /// Art-Net opcode not handled by the requested decoder.
    BadOpcode(u16),
    /// Art-Net port-address above `0x7FFF`.
    InvalidPortAddress,
    /// The arbitrator has no free source slot.
    SourceTableFull,
}

impl fmt::Display for DmxError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BufferTooSmall => f.write_str("output buffer too small"),
            Self::Truncated => f.write_str("packet truncated"),
            Self::InvalidSlotCount => f.write_str("invalid slot count"),
            Self::BreakTooShort => f.write_str("DMX break too short"),
            Self::MabTooShort => f.write_str("DMX mark-after-break too short"),
            Self::MabTooLong => f.write_str("DMX mark-after-break too long"),
            Self::NoFrame => f.write_str("data outside a DMX frame"),
            Self::InvalidUniverse => f.write_str("invalid universe"),
            Self::InvalidPriority => f.write_str("invalid priority"),
            Self::BadMagic => f.write_str("bad packet identifier"),
            Self::BadVector => f.write_str("unexpected vector or fixed field"),
            Self::BadLength => f.write_str("inconsistent length field"),
            Self::BadVersion => f.write_str("unsupported protocol version"),
            Self::BadOpcode(op) => write!(f, "unexpected Art-Net opcode {op:#06x}"),
            Self::InvalidPortAddress => f.write_str("invalid Art-Net port-address"),
            Self::SourceTableFull => f.write_str("no free source slot"),
        }
    }
}

#[cfg(feature = "std")]
impl std::error::Error for DmxError {}

/// Convenience result alias.
pub type Result<T> = core::result::Result<T, DmxError>;
