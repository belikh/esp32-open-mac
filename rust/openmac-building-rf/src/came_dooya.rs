//! CAME 12/24-bit (433 MHz OOK) and Dooya 40-bit tubular-motor frame codecs.
//!
//! Receive/decode paths are always enabled. All transmit/encode paths are gated
//! behind `tx-lab` (or `test`) and require a `&TxPermitToken`.

use crate::{within_tol, BuildingRfError, Result};

/// Default pulse timing tolerance in percent.
pub const DEFAULT_TOL_PCT: u32 = 25;

/// CAME base pulse unit `T` in microseconds.
pub const CAME_TE_US: u32 = 320;
/// CAME pilot space duration (`36 * T`).
pub const CAME_PILOT_SPACE_US: u32 = 36 * CAME_TE_US;

/// Dooya sync mark duration in microseconds.
pub const DOOYA_SYNC_MARK_US: u32 = 4800;
/// Dooya sync space duration in microseconds.
pub const DOOYA_SYNC_SPACE_US: u32 = 1500;
/// Dooya short pulse duration in microseconds.
pub const DOOYA_SHORT_US: u32 = 350;
/// Dooya long pulse duration in microseconds.
pub const DOOYA_LONG_US: u32 = 700;

/// One OOK level interval (`mark = true` for RF carrier on).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Pulse {
    pub mark: bool,
    pub us: u32,
}

impl Pulse {
    pub const fn mark(us: u32) -> Self {
        Self { mark: true, us }
    }

    pub const fn space(us: u32) -> Self {
        Self { mark: false, us }
    }
}

/// Supported CAME code lengths.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum CameBitLen {
    Bits12 = 12,
    Bits24 = 24,
}

impl CameBitLen {
    pub const fn bit_count(self) -> usize {
        self as usize
    }

    pub const fn mask(self) -> u32 {
        match self {
            Self::Bits12 => 0x0FFF,
            Self::Bits24 => 0x00FF_FFFF,
        }
    }
}

/// Decoded CAME 12-bit or 24-bit fixed-code frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CameFrame {
    pub bits: CameBitLen,
    pub code: u32,
}

/// Validates a packed CAME code value against its declared bit length.
pub const fn decode_came_bits(code: u32, bits: CameBitLen) -> Result<CameFrame> {
    if (code & !bits.mask()) != 0 {
        return Err(BuildingRfError::InvalidArg);
    }
    Ok(CameFrame { bits, code })
}

/// Decodes a CAME 12-bit or 24-bit pulse stream.
///
/// Convention:
/// - Pilot: `space(36T)` followed by `mark(1T)`.
/// - Each bit (MSB first):
///   - `0`: `space(1T)` + `mark(2T)`
///   - `1`: `space(2T)` + `mark(1T)`
pub fn decode_came_pulses(pulses: &[Pulse], tol_pct: u32) -> Result<CameFrame> {
    if pulses.len() < 2 + 12 * 2 {
        return Err(BuildingRfError::Truncated);
    }
    if pulses[0].mark
        || !within_tol(pulses[0].us, CAME_PILOT_SPACE_US, tol_pct)
        || !pulses[1].mark
        || !within_tol(pulses[1].us, CAME_TE_US, tol_pct)
    {
        return Err(BuildingRfError::BadSync);
    }

    let data = &pulses[2..];
    let pair_count = data.len() / 2;
    let bits = if pair_count >= 24 {
        CameBitLen::Bits24
    } else if pair_count >= 12 {
        CameBitLen::Bits12
    } else {
        return Err(BuildingRfError::Truncated);
    };

    let mut code = 0u32;
    for i in 0..bits.bit_count() {
        let sp = data[i * 2];
        let mk = data[i * 2 + 1];
        if sp.mark || !mk.mark {
            return Err(BuildingRfError::BadTiming);
        }
        let bit = if within_tol(sp.us, CAME_TE_US, tol_pct)
            && within_tol(mk.us, 2 * CAME_TE_US, tol_pct)
        {
            0u32
        } else if within_tol(sp.us, 2 * CAME_TE_US, tol_pct)
            && within_tol(mk.us, CAME_TE_US, tol_pct)
        {
            1u32
        } else {
            return Err(BuildingRfError::BadTiming);
        };
        code = (code << 1) | bit;
    }

    Ok(CameFrame { bits, code })
}

/// Encodes a CAME 12-bit or 24-bit frame into OOK pulses for laboratory use.
#[cfg(any(test, feature = "tx-lab"))]
pub fn encode_came_pulses(
    frame: &CameFrame,
    out: &mut [Pulse],
    _permit: &crate::TxPermitToken,
) -> Result<usize> {
    if (frame.code & !frame.bits.mask()) != 0 {
        return Err(BuildingRfError::InvalidArg);
    }
    let count = frame.bits.bit_count();
    let needed = 2 + count * 2;
    if out.len() < needed {
        return Err(BuildingRfError::BufferTooSmall);
    }

    out[0] = Pulse::space(CAME_PILOT_SPACE_US);
    out[1] = Pulse::mark(CAME_TE_US);
    let mut idx = 2;
    for i in (0..count).rev() {
        let bit = (frame.code >> i) & 1;
        if bit == 0 {
            out[idx] = Pulse::space(CAME_TE_US);
            out[idx + 1] = Pulse::mark(2 * CAME_TE_US);
        } else {
            out[idx] = Pulse::space(2 * CAME_TE_US);
            out[idx + 1] = Pulse::mark(CAME_TE_US);
        }
        idx += 2;
    }
    Ok(needed)
}

/// Dooya 40-bit tubular-motor command byte (byte 4 of the 5-byte frame).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DooyaCommand {
    /// Raise / open (`0x11`).
    Up,
    /// Step up (`0x1E`).
    UpStep,
    /// Lower / close (`0x33`).
    Down,
    /// Step down (`0x3C`).
    DownStep,
    /// Stop (`0x55`).
    Stop,
    /// Pair / confirm (`0xCC`).
    Pair,
    /// Any other raw command byte.
    Other(u8),
}

impl DooyaCommand {
    pub const fn from_byte(b: u8) -> Self {
        match b {
            0x11 => Self::Up,
            0x1E => Self::UpStep,
            0x33 => Self::Down,
            0x3C => Self::DownStep,
            0x55 => Self::Stop,
            0xCC => Self::Pair,
            other => Self::Other(other),
        }
    }

    pub const fn to_byte(self) -> u8 {
        match self {
            Self::Up => 0x11,
            Self::UpStep => 0x1E,
            Self::Down => 0x33,
            Self::DownStep => 0x3C,
            Self::Stop => 0x55,
            Self::Pair => 0xCC,
            Self::Other(b) => b,
        }
    }
}

/// Decoded Dooya 40-bit (5-byte) tubular-motor frame.
///
/// Layout (MSB first):
/// - Bits `0..28`: 28-bit remote ID.
/// - Bits `28..32`: 4-bit channel (`0..=15`).
/// - Bits `32..40`: 8-bit command byte (see [`DooyaCommand`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DooyaFrame {
    pub remote_id: u32,
    pub channel: u8,
    pub command: DooyaCommand,
}

/// Decodes a raw 5-byte (40-bit) Dooya frame.
pub const fn decode_dooya_bytes(raw: [u8; 5]) -> DooyaFrame {
    let remote_id = ((raw[0] as u32) << 20)
        | ((raw[1] as u32) << 12)
        | ((raw[2] as u32) << 4)
        | ((raw[3] >> 4) as u32);
    let channel = raw[3] & 0x0F;
    let command = DooyaCommand::from_byte(raw[4]);
    DooyaFrame {
        remote_id,
        channel,
        command,
    }
}

/// Decodes a Dooya 40-bit OOK pulse stream.
///
/// Convention:
/// - Sync: `mark(4800 us)` + `space(1500 us)`.
/// - 40 bits MSB-first:
///   - `0`: `mark(350 us)` + `space(700 us)`
///   - `1`: `mark(700 us)` + `space(350 us)`
pub fn decode_dooya_pulses(pulses: &[Pulse], tol_pct: u32) -> Result<DooyaFrame> {
    const NEEDED: usize = 2 + 40 * 2;
    if pulses.len() < NEEDED {
        return Err(BuildingRfError::Truncated);
    }
    if !pulses[0].mark
        || !within_tol(pulses[0].us, DOOYA_SYNC_MARK_US, tol_pct)
        || pulses[1].mark
        || !within_tol(pulses[1].us, DOOYA_SYNC_SPACE_US, tol_pct)
    {
        return Err(BuildingRfError::BadSync);
    }

    let mut raw = [0u8; 5];
    for bit_idx in 0..40usize {
        let mk = pulses[2 + bit_idx * 2];
        let sp = pulses[2 + bit_idx * 2 + 1];
        if !mk.mark || sp.mark {
            return Err(BuildingRfError::BadTiming);
        }
        let bit = if within_tol(mk.us, DOOYA_SHORT_US, tol_pct)
            && within_tol(sp.us, DOOYA_LONG_US, tol_pct)
        {
            0u8
        } else if within_tol(mk.us, DOOYA_LONG_US, tol_pct)
            && within_tol(sp.us, DOOYA_SHORT_US, tol_pct)
        {
            1u8
        } else {
            return Err(BuildingRfError::BadTiming);
        };
        raw[bit_idx / 8] |= bit << (7 - (bit_idx % 8));
    }

    Ok(decode_dooya_bytes(raw))
}

/// Encodes a Dooya 40-bit frame into 5 raw bytes for laboratory use.
#[cfg(any(test, feature = "tx-lab"))]
pub const fn encode_dooya_bytes(
    frame: &DooyaFrame,
    _permit: &crate::TxPermitToken,
) -> Result<[u8; 5]> {
    if frame.remote_id > 0x0FFF_FFFF || frame.channel > 0x0F {
        return Err(BuildingRfError::InvalidArg);
    }
    Ok([
        ((frame.remote_id >> 20) & 0xFF) as u8,
        ((frame.remote_id >> 12) & 0xFF) as u8,
        ((frame.remote_id >> 4) & 0xFF) as u8,
        (((frame.remote_id & 0x0F) as u8) << 4) | frame.channel,
        frame.command.to_byte(),
    ])
}

/// Encodes a Dooya 40-bit frame into OOK pulses for laboratory use.
#[cfg(any(test, feature = "tx-lab"))]
pub fn encode_dooya_pulses(
    frame: &DooyaFrame,
    out: &mut [Pulse],
    permit: &crate::TxPermitToken,
) -> Result<usize> {
    const NEEDED: usize = 2 + 40 * 2;
    if out.len() < NEEDED {
        return Err(BuildingRfError::BufferTooSmall);
    }
    let raw = encode_dooya_bytes(frame, permit)?;
    out[0] = Pulse::mark(DOOYA_SYNC_MARK_US);
    out[1] = Pulse::space(DOOYA_SYNC_SPACE_US);
    for bit_idx in 0..40usize {
        let bit = (raw[bit_idx / 8] >> (7 - (bit_idx % 8))) & 1;
        let (m, s) = if bit == 0 {
            (DOOYA_SHORT_US, DOOYA_LONG_US)
        } else {
            (DOOYA_LONG_US, DOOYA_SHORT_US)
        };
        out[2 + bit_idx * 2] = Pulse::mark(m);
        out[2 + bit_idx * 2 + 1] = Pulse::space(s);
    }
    Ok(NEEDED)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::TxPermitToken;

    #[test]
    fn came_12_and_24_bit_round_trip() {
        let permit = TxPermitToken::acquire_lab_only();
        let mut buf = [Pulse::space(0); 64];

        let f12 = CameFrame {
            bits: CameBitLen::Bits12,
            code: 0x0A5C,
        };
        let n12 = encode_came_pulses(&f12, &mut buf, &permit).unwrap();
        assert_eq!(n12, 2 + 24);
        assert_eq!(decode_came_pulses(&buf[..n12], DEFAULT_TOL_PCT).unwrap(), f12);

        let f24 = CameFrame {
            bits: CameBitLen::Bits24,
            code: 0x5A_C3_0F,
        };
        let n24 = encode_came_pulses(&f24, &mut buf, &permit).unwrap();
        assert_eq!(n24, 2 + 48);
        assert_eq!(decode_came_pulses(&buf[..n24], DEFAULT_TOL_PCT).unwrap(), f24);
    }

    #[test]
    fn came_rejects_bad_sync_and_out_of_range_code() {
        let permit = TxPermitToken::acquire_lab_only();
        let mut buf = [Pulse::space(0); 64];
        let bad = CameFrame {
            bits: CameBitLen::Bits12,
            code: 0x1000,
        };
        assert_eq!(
            encode_came_pulses(&bad, &mut buf, &permit),
            Err(BuildingRfError::InvalidArg)
        );
        assert_eq!(
            decode_came_bits(0x1000, CameBitLen::Bits12),
            Err(BuildingRfError::InvalidArg)
        );

        let good = CameFrame {
            bits: CameBitLen::Bits12,
            code: 0x0123,
        };
        let n = encode_came_pulses(&good, &mut buf, &permit).unwrap();
        buf[0].us = 1000;
        assert_eq!(
            decode_came_pulses(&buf[..n], DEFAULT_TOL_PCT),
            Err(BuildingRfError::BadSync)
        );
    }

    #[test]
    fn dooya_40_bit_round_trip_and_validation() {
        let permit = TxPermitToken::acquire_lab_only();
        let frame = DooyaFrame {
            remote_id: 0x00A1_B2C3,
            channel: 0x05,
            command: DooyaCommand::Stop,
        };
        let mut buf = [Pulse::space(0); 96];
        let n = encode_dooya_pulses(&frame, &mut buf, &permit).unwrap();
        assert_eq!(n, 82);
        assert_eq!(
            decode_dooya_pulses(&buf[..n], DEFAULT_TOL_PCT).unwrap(),
            frame
        );

        let raw = encode_dooya_bytes(&frame, &permit).unwrap();
        assert_eq!(decode_dooya_bytes(raw), frame);

        let bad = DooyaFrame {
            remote_id: 0x1000_0000,
            ..frame
        };
        assert_eq!(
            encode_dooya_bytes(&bad, &permit),
            Err(BuildingRfError::InvalidArg)
        );

        buf[10].us = 2000;
        assert_eq!(
            decode_dooya_pulses(&buf[..n], DEFAULT_TOL_PCT),
            Err(BuildingRfError::BadTiming)
        );
    }
}
