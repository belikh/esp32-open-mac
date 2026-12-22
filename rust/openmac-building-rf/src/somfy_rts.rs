//! Somfy RTS 56-bit (7-byte) frame codec.
//!
//! Wire layout (after de-obfuscation):
//! - Byte `0`: encryption key (typically `0xA0..=0xAF`).
//! - Byte `1`: high nibble = command, low nibble = 4-bit XOR checksum.
//! - Bytes `2..4`: 16-bit big-endian rolling code.
//! - Bytes `4..7`: 24-bit little-endian remote address.
//!
//! Decoding and checksum verification are always available. Obfuscation and
//! frame encoding are gated behind `tx-lab` (or `test`) and require a
//! `&TxPermitToken`.

use crate::{BuildingRfError, Result};

/// Length of a Somfy RTS frame in bytes (56 bits).
pub const SOMFY_FRAME_LEN: usize = 7;

/// Somfy RTS 4-bit command nibble.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SomfyCommand {
    /// Stop / go to favourite "My" position (`0x1`).
    My,
    /// Raise / open (`0x2`).
    Up,
    /// My + Up (`0x3`).
    MyUp,
    /// Lower / close (`0x4`).
    Down,
    /// My + Down (`0x5`).
    MyDown,
    /// Up + Down (`0x6`).
    UpDown,
    /// Pair / programme (`0x8`).
    Prog,
    /// Sun and wind detector flag (`0x9`).
    SunFlag,
    /// Flag command (`0xA`).
    Flag,
    /// Any other 4-bit command value.
    Unknown(u8),
}

impl SomfyCommand {
    /// Converts a 4-bit command nibble to a [`SomfyCommand`].
    pub const fn from_nibble(n: u8) -> Self {
        match n & 0x0F {
            0x1 => Self::My,
            0x2 => Self::Up,
            0x3 => Self::MyUp,
            0x4 => Self::Down,
            0x5 => Self::MyDown,
            0x6 => Self::UpDown,
            0x8 => Self::Prog,
            0x9 => Self::SunFlag,
            0xA => Self::Flag,
            other => Self::Unknown(other),
        }
    }

    /// Converts this command back to its 4-bit nibble.
    pub const fn to_nibble(self) -> u8 {
        match self {
            Self::My => 0x1,
            Self::Up => 0x2,
            Self::MyUp => 0x3,
            Self::Down => 0x4,
            Self::MyDown => 0x5,
            Self::UpDown => 0x6,
            Self::Prog => 0x8,
            Self::SunFlag => 0x9,
            Self::Flag => 0xA,
            Self::Unknown(n) => n & 0x0F,
        }
    }
}

/// Decoded Somfy RTS 56-bit frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SomfyFrame {
    /// Byte 0 key (usually `0xA0..=0xAF`).
    pub key: u8,
    /// 4-bit command nibble.
    pub command: SomfyCommand,
    /// Verified 4-bit checksum nibble.
    pub checksum: u8,
    /// 16-bit big-endian rolling code.
    pub rolling_code: u16,
    /// 24-bit remote address (decoded from little-endian bytes `4..7`).
    pub address: u32,
}

/// De-obfuscates a 7-byte over-the-air Somfy RTS frame.
pub const fn deobfuscate(obfuscated: [u8; SOMFY_FRAME_LEN]) -> [u8; SOMFY_FRAME_LEN] {
    let mut plain = [0u8; SOMFY_FRAME_LEN];
    plain[0] = obfuscated[0];
    let mut i = 1;
    while i < SOMFY_FRAME_LEN {
        plain[i] = obfuscated[i] ^ obfuscated[i - 1];
        i += 1;
    }
    plain
}

/// Computes the XOR across all 14 nibbles of a de-obfuscated frame.
///
/// For a valid frame this returns `0`; when byte `1`'s low nibble is zeroed it
/// returns the checksum nibble that must be placed there.
pub const fn checksum_nibble(plain: &[u8; SOMFY_FRAME_LEN]) -> u8 {
    let mut cks = 0u8;
    let mut i = 0;
    while i < SOMFY_FRAME_LEN {
        let b = plain[i];
        cks ^= b ^ (b >> 4);
        i += 1;
    }
    cks & 0x0F
}

/// De-obfuscates, validates the checksum nibble, and decodes a 56-bit Somfy RTS frame.
pub fn decode(obfuscated: [u8; SOMFY_FRAME_LEN]) -> Result<SomfyFrame> {
    let plain = deobfuscate(obfuscated);
    if checksum_nibble(&plain) != 0 {
        return Err(BuildingRfError::ChecksumMismatch);
    }

    let key = plain[0];
    let command = SomfyCommand::from_nibble(plain[1] >> 4);
    let checksum = plain[1] & 0x0F;
    let rolling_code = u16::from_be_bytes([plain[2], plain[3]]);
    let address = (plain[4] as u32) | ((plain[5] as u32) << 8) | ((plain[6] as u32) << 16);

    Ok(SomfyFrame {
        key,
        command,
        checksum,
        rolling_code,
        address,
    })
}

/// Obfuscates a 7-byte de-obfuscated Somfy RTS frame for laboratory transmission.
#[cfg(any(test, feature = "tx-lab"))]
pub const fn obfuscate(
    plain: [u8; SOMFY_FRAME_LEN],
    _permit: &crate::TxPermitToken,
) -> [u8; SOMFY_FRAME_LEN] {
    let mut obf = [0u8; SOMFY_FRAME_LEN];
    obf[0] = plain[0];
    let mut i = 1;
    while i < SOMFY_FRAME_LEN {
        obf[i] = obf[i - 1] ^ plain[i];
        i += 1;
    }
    obf
}

/// Encodes and obfuscates a [`SomfyFrame`] (computing the checksum nibble) for laboratory use.
///
/// The `frame.checksum` field is ignored and recomputed from the other fields.
#[cfg(any(test, feature = "tx-lab"))]
pub fn encode(
    frame: &SomfyFrame,
    permit: &crate::TxPermitToken,
) -> Result<[u8; SOMFY_FRAME_LEN]> {
    if frame.address > 0x00FF_FFFF {
        return Err(BuildingRfError::InvalidArg);
    }
    let rc = frame.rolling_code.to_be_bytes();
    let mut plain = [
        frame.key,
        frame.command.to_nibble() << 4,
        rc[0],
        rc[1],
        (frame.address & 0xFF) as u8,
        ((frame.address >> 8) & 0xFF) as u8,
        ((frame.address >> 16) & 0xFF) as u8,
    ];
    plain[1] |= checksum_nibble(&plain);
    Ok(obfuscate(plain, permit))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::TxPermitToken;

    #[test]
    fn encode_decode_round_trips_and_verifies_checksum() {
        let permit = TxPermitToken::acquire_lab_only();
        let frame = SomfyFrame {
            key: 0xA7,
            command: SomfyCommand::Up,
            checksum: 0,
            rolling_code: 0x0123,
            address: 0xAB_CD_EF,
        };
        let wire = encode(&frame, &permit).unwrap();
        let decoded = decode(wire).unwrap();
        assert_eq!(decoded.key, frame.key);
        assert_eq!(decoded.command, SomfyCommand::Up);
        assert_eq!(decoded.rolling_code, 0x0123);
        assert_eq!(decoded.address, 0xAB_CD_EF);
        // Checksum of de-obfuscated frame must verify to 0.
        assert_eq!(checksum_nibble(&deobfuscate(wire)), 0);
    }

    #[test]
    fn rejects_corrupted_frame_and_oversized_address() {
        let permit = TxPermitToken::acquire_lab_only();
        let frame = SomfyFrame {
            key: 0xA1,
            command: SomfyCommand::Down,
            checksum: 0,
            rolling_code: 0x4242,
            address: 0x12_34_56,
        };
        let mut wire = encode(&frame, &permit).unwrap();
        wire[6] ^= 0x01;
        assert_eq!(decode(wire), Err(BuildingRfError::ChecksumMismatch));

        let bad = SomfyFrame {
            address: 0x01_00_00_00,
            ..frame
        };
        assert_eq!(encode(&bad, &permit), Err(BuildingRfError::InvalidArg));
    }
}
