//! Clean-room `no_std` universal infrared pulse-train codec (G-29).
//!
//! An IR signal is a list of alternating [`IrSpan`]s: carrier-on "marks" and carrier-off
//! "spaces", with durations in microseconds. [`protocols`] decodes and encodes seven protocol
//! families from that representation and [`nvs`] stores a decoded code or a raw capture in a
//! compact, CRC-protected record suitable for non-volatile storage.
//!
//! | Protocol | Carrier | Notes |
//! |---|---|---|
//! | NEC | 38 kHz | 8-bit address and command, each followed by its complement; repeat frame |
//! | NEC extended | 38 kHz | 16-bit address, 8-bit command |
//! | RC5 / RC5X | 36 kHz | 5-bit address, 7-bit command, toggle bit; Manchester |
//! | RC6 mode 0 | 36 kHz | 8-bit control, 8-bit information, double-width toggle bit |
//! | Sony SIRC | 40 kHz | 12, 15 or 20 bits, pulse width coded |
//! | Samsung32 | 38 kHz | 16-bit address, 8-bit command with complement |
//! | Sharp | 38 kHz | 5-bit address, 9-bit command, inverted second frame |
//!
//! The crate is receive/decode and encode only in the sense of producing span lists; it never
//! drives hardware. The default build is pure `core` with no heap and no `unsafe`.

#![no_std]
#![forbid(unsafe_code)]

#[cfg(feature = "alloc")]
extern crate alloc;
#[cfg(any(test, feature = "std"))]
extern crate std;

use core::fmt;

pub mod nvs;
pub mod protocols;

pub use protocols::{
    decode_any, decode_nec, decode_nec_ext, decode_rc5, decode_rc6, decode_samsung, decode_sharp,
    decode_sirc, encode, encode_nec, encode_nec_ext, encode_rc5, encode_rc6, encode_samsung,
    encode_sharp, encode_sirc,
};

/// Default timing tolerance in percent.
pub const DEFAULT_TOL_PCT: u32 = 25;
/// Span capacity that fits every frame this crate can encode.
pub const MAX_SPANS: usize = 80;

/// One interval of an IR signal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IrSpan {
    /// `true` while the carrier is on.
    pub mark: bool,
    /// Duration in microseconds.
    pub us: u32,
}

impl IrSpan {
    pub const fn mark(us: u32) -> Self {
        Self { mark: true, us }
    }

    pub const fn space(us: u32) -> Self {
        Self { mark: false, us }
    }
}

/// `true` when `us` is within `tol_pct` percent of `target_us`. Uses 64-bit arithmetic so no
/// input can overflow.
pub const fn within_tol(us: u32, target_us: u32, tol_pct: u32) -> bool {
    let diff = us.abs_diff(target_us) as u64;
    diff * 100 <= target_us as u64 * tol_pct as u64
}

/// The supported protocol families. The discriminant is the `kind` byte used by [`nvs`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Protocol {
    Nec = 1,
    NecExt = 2,
    Rc5 = 3,
    Rc6 = 4,
    Sirc = 5,
    Samsung = 6,
    Sharp = 7,
}

impl Protocol {
    pub const fn kind(self) -> u8 {
        self as u8
    }

    pub const fn from_kind(kind: u8) -> Option<Self> {
        match kind {
            1 => Some(Self::Nec),
            2 => Some(Self::NecExt),
            3 => Some(Self::Rc5),
            4 => Some(Self::Rc6),
            5 => Some(Self::Sirc),
            6 => Some(Self::Samsung),
            7 => Some(Self::Sharp),
            _ => None,
        }
    }

    /// Nominal carrier frequency in hertz.
    pub const fn carrier_hz(self) -> u32 {
        match self {
            Self::Nec | Self::NecExt | Self::Samsung | Self::Sharp => 38_000,
            Self::Rc5 | Self::Rc6 => 36_000,
            Self::Sirc => 40_000,
        }
    }

    /// Canonical frame length in bits (SIRC defaults to its 12-bit form).
    pub const fn default_bits(self) -> u8 {
        match self {
            Self::Nec | Self::NecExt | Self::Samsung => 32,
            Self::Rc5 => 14,
            Self::Rc6 => 21,
            Self::Sirc => 12,
            Self::Sharp => 15,
        }
    }
}

/// A decoded (or to-be-encoded) IR command.
///
/// Field ranges by protocol:
///
/// | Protocol | `address` | `command` |
/// |---|---|---|
/// | NEC | 8 bits | 8 bits |
/// | NEC extended | 16 bits, not a byte and its complement | 8 bits |
/// | RC5 / RC5X | 5 bits | 7 bits (`>= 64` selects RC5X) |
/// | RC6 | 8-bit control | 8-bit information |
/// | SIRC | 5, 8 or 13 bits for 12, 15 or 20 bit frames | 7 bits |
/// | Samsung | 16 bits | 8 bits |
/// | Sharp | 5 bits | 9 bits (8 bit command plus expansion bit) |
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IrCode {
    pub protocol: Protocol,
    pub address: u16,
    pub command: u16,
    /// Frame length in bits. Only SIRC uses this when encoding (`12`, `15` or `20`).
    pub bits: u8,
    /// RC5 and RC6 toggle bit.
    pub toggle: bool,
    /// NEC repeat frame (address and command are zero).
    pub repeat: bool,
}

impl IrCode {
    /// A code with the protocol's canonical length, no toggle and no repeat.
    pub const fn new(protocol: Protocol, address: u16, command: u16) -> Self {
        Self {
            protocol,
            address,
            command,
            bits: protocol.default_bits(),
            toggle: false,
            repeat: false,
        }
    }
}

/// Errors from the IR codecs and the NVS record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IrError {
    /// The signal is not this protocol (leader mismatch); try another decoder.
    NotThisProtocol,
    /// The signal ended before the frame did.
    Truncated,
    /// A span fell outside its tolerance window, or marks and spaces did not alternate.
    BadTiming,
    /// A complement, check or inverted-frame test failed.
    ParityMismatch,
    /// A recognised protocol variant that is not supported (for example RC6 mode 6).
    UnsupportedVariant,
    /// No decoder recognised the signal.
    NoMatch,
    /// A field value does not fit the protocol.
    InvalidArg,
    /// The output buffer is too small.
    BufferTooSmall,
    /// NVS record: bad `IR` magic.
    BadMagic,
    /// NVS record: unknown format version.
    BadVersion,
    /// NVS record: unknown kind.
    BadKind,
    /// NVS record: length fields disagree with the buffer or the kind.
    BadLength,
    /// NVS record: CRC16 mismatch.
    CrcMismatch,
    /// NVS record: reserved payload bits set.
    BadPayload,
}

impl fmt::Display for IrError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::NotThisProtocol => "signal is not this protocol",
            Self::Truncated => "signal truncated",
            Self::BadTiming => "span outside tolerance",
            Self::ParityMismatch => "parity or complement check failed",
            Self::UnsupportedVariant => "unsupported protocol variant",
            Self::NoMatch => "no protocol matched",
            Self::InvalidArg => "field out of range",
            Self::BufferTooSmall => "output buffer too small",
            Self::BadMagic => "bad record magic",
            Self::BadVersion => "unsupported record version",
            Self::BadKind => "unknown record kind",
            Self::BadLength => "inconsistent record length",
            Self::CrcMismatch => "record CRC mismatch",
            Self::BadPayload => "malformed record payload",
        })
    }
}

#[cfg(feature = "std")]
impl std::error::Error for IrError {}

/// Convenience result alias.
pub type Result<T> = core::result::Result<T, IrError>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tolerance_is_symmetric_and_overflow_safe() {
        assert!(within_tol(560, 560, 25));
        assert!(within_tol(700, 560, 25));
        assert!(!within_tol(701, 560, 25));
        assert!(within_tol(420, 560, 25));
        assert!(!within_tol(419, 560, 25));
        assert!(within_tol(0, 0, 0));
        assert!(!within_tol(1, 0, 25));
        // Extremes do not overflow.
        assert!(!within_tol(u32::MAX, 1, 25));
        assert!(!within_tol(0, u32::MAX, 25));
        assert!(within_tol(u32::MAX, u32::MAX, 0));
        assert!(within_tol(0, u32::MAX, 100));
        assert!(!within_tol(u32::MAX, 1, u32::MAX));
        assert!(within_tol(101, 1, u32::MAX));
    }

    #[test]
    fn protocol_kinds_round_trip() {
        for k in 0..=255u8 {
            match Protocol::from_kind(k) {
                Some(p) => assert_eq!(p.kind(), k),
                None => assert!(k == 0 || k > 7),
            }
        }
    }
}
