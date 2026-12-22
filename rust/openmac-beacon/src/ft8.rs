//! FT8 77-bit standard message packer, CRC-14 (`0x2757`), 7x7 Costas sync
//! arrays and 79-symbol 8-FSK tone mapper.

use crate::BeaconError;

/// Total FT8 channel symbols per transmission.
pub const FT8_SYMBOL_COUNT: usize = 79;
/// Number of payload symbols (excluding three 7-symbol Costas arrays).
pub const FT8_DATA_SYMBOLS: usize = 58;
/// Number of channel bits represented by the 58 8-FSK data symbols.
pub const FT8_CODEWORD_BITS: usize = 174;
/// Nominal FT8 tone spacing in millihertz (`6.25 Hz`).
pub const FT8_TONE_SPACING_MILLIHZ: u64 = 6_250;
/// FT8 CRC-14 generator polynomial.
pub const FT8_CRC14_POLY: u16 = 0x2757;
/// FT8 7-symbol Costas sync array placed at symbols `0..7`, `36..43` and `72..79`.
pub const COSTAS_7X7: [u8; 7] = [3, 1, 4, 0, 6, 5, 2];
/// FT8 3-bit Gray-code symbol map (`index = 3-bit value`, `output = tone 0..=7`).
pub const GRAY_MAP_3BIT: [u8; 8] = [0, 1, 3, 2, 5, 6, 4, 7];

/// Special 28-bit callsign encodings used by standard FT8 messages.
pub const NTOKEN_DE: u32 = 0;
pub const NTOKEN_QRZ: u32 = 1;
pub const NTOKEN_CQ: u32 = 2;
/// Offset where standard alphanumeric callsigns begin.
pub const MAXTOKENS: u32 = 2_063_592;
/// Upper bound on 4-char Maidenhead grid integers (`180 * 180`).
pub const MAXGRID4: u16 = 32_400;

/// Grid or report field packed into the 15-bit `g15` slot of a Type-1 FT8 message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ft8Report {
    /// No grid/report field.
    None,
    /// 4-character Maidenhead locator (for example `QG62`).
    Grid4([u8; 4]),
    /// Signal report in dB (`-30..=+99`, matching WSJT-X `MAXGRID4 + 35 + snr`).
    Snr(i8),
    /// Acknowledgement report (`R-12`, `R+03`, `-30..=+99`).
    AckSnr(i8),
    /// `RRR`.
    Rrr,
    /// `RR73`.
    Rr73,
    /// `73`.
    End73,
}

fn upper_ascii(b: u8) -> u8 {
    if b.is_ascii_lowercase() {
        b - 32
    } else {
        b
    }
}

fn i_pos0(c: u8) -> Option<u32> {
    match c {
        b' ' => Some(0),
        b'0'..=b'9' => Some((c - b'0' + 1) as u32),
        b'A'..=b'Z' => Some((c - b'A' + 11) as u32),
        _ => None,
    }
}

fn i_pos1(c: u8) -> Option<u32> {
    match c {
        b'0'..=b'9' => Some((c - b'0') as u32),
        b'A'..=b'Z' => Some((c - b'A' + 10) as u32),
        _ => None,
    }
}

fn i_pos2(c: u8) -> Option<u32> {
    match c {
        b'0'..=b'9' => Some((c - b'0') as u32),
        _ => None,
    }
}

fn i_pos3_5(c: u8) -> Option<u32> {
    match c {
        b' ' => Some(0),
        b'A'..=b'Z' => Some((c - b'A' + 1) as u32),
        _ => None,
    }
}

/// Pack a standard FT8 callsign token (`DE`, `QRZ`, `CQ`, or standard callsign) into 28 bits.
pub fn pack_callsign28(callsign: &[u8]) -> Result<u32, BeaconError> {
    let mut upper = [b' '; 6];
    if callsign.is_empty() || callsign.len() > 6 {
        return Err(BeaconError::InvalidCallsign);
    }
    for (i, &b) in callsign.iter().enumerate() {
        upper[i] = upper_ascii(b);
    }
    let mut len = 6;
    while len > 0 && upper[len - 1] == b' ' {
        len -= 1;
    }
    match &upper[..len] {
        b"DE" => return Ok(NTOKEN_DE),
        b"QRZ" => return Ok(NTOKEN_QRZ),
        b"CQ" => return Ok(NTOKEN_CQ),
        _ => {}
    }
    let mut slot = [b' '; 6];
    if len >= 2 && upper[1].is_ascii_digit() {
        if len > 5 {
            return Err(BeaconError::InvalidCallsign);
        }
        slot[1..1 + len].copy_from_slice(&upper[..len]);
    } else if len >= 3 && upper[2].is_ascii_digit() {
        slot[..len].copy_from_slice(&upper[..len]);
    } else {
        return Err(BeaconError::InvalidCallsign);
    }
    let i0 = i_pos0(slot[0]).ok_or(BeaconError::InvalidCallsign)?;
    let i1 = i_pos1(slot[1]).ok_or(BeaconError::InvalidCallsign)?;
    let i2 = i_pos2(slot[2]).ok_or(BeaconError::InvalidCallsign)?;
    let i3 = i_pos3_5(slot[3]).ok_or(BeaconError::InvalidCallsign)?;
    let i4 = i_pos3_5(slot[4]).ok_or(BeaconError::InvalidCallsign)?;
    let i5 = i_pos3_5(slot[5]).ok_or(BeaconError::InvalidCallsign)?;
    let n = i0 * 36 * 10 * 27 * 27 * 27
        + i1 * 10 * 27 * 27 * 27
        + i2 * 27 * 27 * 27
        + i3 * 27 * 27
        + i4 * 27
        + i5;
    let c28 = n + MAXTOKENS;
    if c28 >= (1 << 28) {
        return Err(BeaconError::InvalidCallsign);
    }
    Ok(c28)
}

/// Pack a 4-character Maidenhead grid or SNR report into 15 bits (plus `ir` flag bit).
pub fn pack_report15(report: Ft8Report) -> Result<(u16, u8), BeaconError> {
    match report {
        Ft8Report::None => Ok((MAXGRID4 + 1, 0)),
        Ft8Report::Grid4(grid) => {
            let g0 = upper_ascii(grid[0]);
            let g1 = upper_ascii(grid[1]);
            let g2 = grid[2];
            let g3 = grid[3];
            if !matches!(g0, b'A'..=b'R')
                || !matches!(g1, b'A'..=b'R')
                || !g2.is_ascii_digit()
                || !g3.is_ascii_digit()
            {
                return Err(BeaconError::InvalidGrid);
            }
            let val = (g0 - b'A') as u16 * 1800
                + (g1 - b'A') as u16 * 100
                + (g2 - b'0') as u16 * 10
                + (g3 - b'0') as u16;
            Ok((val, 0))
        }
        Ft8Report::Rrr => Ok((MAXGRID4 + 2, 0)),
        Ft8Report::Rr73 => Ok((MAXGRID4 + 3, 0)),
        Ft8Report::End73 => Ok((MAXGRID4 + 4, 0)),
        Ft8Report::Snr(snr) => {
            if !(-30..=99).contains(&snr) {
                return Err(BeaconError::InvalidSnr);
            }
            let encoded = (MAXGRID4 as i32 + 35 + snr as i32) as u16;
            Ok((encoded, 0))
        }
        Ft8Report::AckSnr(snr) => {
            if !(-30..=99).contains(&snr) {
                return Err(BeaconError::InvalidSnr);
            }
            let encoded = (MAXGRID4 as i32 + 35 + snr as i32) as u16;
            Ok((encoded, 1))
        }
    }
}

fn write_bits(dst: &mut [u8; 10], start: usize, len: usize, val: u32) {
    for i in 0..len {
        let bit = ((val >> (len - 1 - i)) & 1) as u8;
        let pos = start + i;
        if bit != 0 {
            dst[pos / 8] |= 1 << (7 - (pos % 8));
        }
    }
}

/// Pack a Type-1 (`i3 = 1`) 77-bit standard FT8 message into 10 bytes
/// (lower 3 bits of byte 9 are zero).
pub fn pack_standard_message(
    call1: &[u8],
    call2: &[u8],
    report: Ft8Report,
    rover1: bool,
    rover2: bool,
) -> Result<[u8; 10], BeaconError> {
    let n28a = pack_callsign28(call1)?;
    let n28b = pack_callsign28(call2)?;
    let (g15, ir) = pack_report15(report)?;
    let mut out = [0u8; 10];
    // Bit layout: n28a(28) | r1(1) | n28b(28) | r2(1) | R(1) | g15(15) | i3(3) = 77 bits.
    write_bits(&mut out, 0, 28, n28a);
    write_bits(&mut out, 28, 1, rover1 as u32);
    write_bits(&mut out, 29, 28, n28b);
    write_bits(&mut out, 57, 1, rover2 as u32);
    write_bits(&mut out, 58, 1, ir as u32);
    write_bits(&mut out, 59, 15, g15 as u32);
    write_bits(&mut out, 74, 3, 1);
    Ok(out)
}

/// Compute the FT8 CRC-14 (polynomial `0x2757`) over a 77-bit message
/// zero-extended to 82 bits as defined by WSJT-X.
pub fn crc14_ft8(msg77: &[u8; 10]) -> u16 {
    let mut rem = 0u16;
    for i in 0..82 {
        let bit = if i < 77 {
            ((msg77[i / 8] >> (7 - (i % 8))) & 1) as u16
        } else {
            0
        };
        let top = (rem >> 13) & 1;
        rem = ((rem << 1) | bit) & 0x3FFF;
        if top != 0 {
            rem ^= FT8_CRC14_POLY;
        }
    }
    // Flush the 14-bit register.
    for _ in 0..14 {
        let top = (rem >> 13) & 1;
        rem = (rem << 1) & 0x3FFF;
        if top != 0 {
            rem ^= FT8_CRC14_POLY;
        }
    }
    rem & 0x3FFF
}

/// Verify an FT8 CRC-14 against a 77-bit message.
pub fn verify_crc14_ft8(msg77: &[u8; 10], expected_crc14: u16) -> bool {
    crc14_ft8(msg77) == (expected_crc14 & 0x3FFF)
}

/// Assemble a 174-bit codeword from a 77-bit message, its CRC-14, and
/// caller-supplied 83-bit LDPC parity vector.
///
/// NOTE: this crate intentionally does not embed a proprietary or synthetic
/// LDPC generator matrix; pass the 83 parity bits from an external LDPC(174,91)
/// encoder when transmitting real on-air frames.
pub fn assemble_ft8_codeword(msg77: &[u8; 10], parity83: &[u8; 11]) -> [u8; FT8_CODEWORD_BITS] {
    let crc = crc14_ft8(msg77);
    let mut bits = [0u8; FT8_CODEWORD_BITS];
    for (i, slot) in bits[..77].iter_mut().enumerate() {
        *slot = (msg77[i / 8] >> (7 - (i % 8))) & 1;
    }
    for i in 0..14 {
        bits[77 + i] = ((crc >> (13 - i)) & 1) as u8;
    }
    for i in 0..83 {
        bits[91 + i] = (parity83[i / 8] >> (7 - (i % 8))) & 1;
    }
    bits
}

/// Map a 174-bit codeword onto 79 8-FSK tones (`0..=7`), inserting the three
/// 7-symbol Costas sync arrays at positions `0..7`, `36..43` and `72..79`.
pub fn map_codeword_to_tones(codeword: &[u8; FT8_CODEWORD_BITS]) -> [u8; FT8_SYMBOL_COUNT] {
    let mut tones = [0u8; FT8_SYMBOL_COUNT];
    tones[0..7].copy_from_slice(&COSTAS_7X7);
    tones[36..43].copy_from_slice(&COSTAS_7X7);
    tones[72..79].copy_from_slice(&COSTAS_7X7);

    let mut data_idx = 0usize;
    for (sym, tone) in tones.iter_mut().enumerate() {
        let is_sync = sym < 7 || (36..43).contains(&sym) || sym >= 72;
        if is_sync {
            continue;
        }
        let b0 = codeword[data_idx * 3] & 1;
        let b1 = codeword[data_idx * 3 + 1] & 1;
        let b2 = codeword[data_idx * 3 + 2] & 1;
        let val = ((b0 << 2) | (b1 << 1) | b2) as usize;
        *tone = GRAY_MAP_3BIT[val];
        data_idx += 1;
    }
    tones
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pack_standard_cq_and_crc14_round_trip() {
        let msg = pack_standard_message(b"CQ", b"VK4JUP", Ft8Report::Grid4(*b"QG62"), false, false)
            .unwrap();
        // Lower 3 bits of byte 9 must be zero.
        assert_eq!(msg[9] & 0x07, 0);
        // Message type i3 = 1 at bits 74..77.
        let i3 = (msg[9] >> 3) & 0x07;
        assert_eq!(i3, 1);

        let crc = crc14_ft8(&msg);
        assert!(crc < (1 << 14));
        assert!(verify_crc14_ft8(&msg, crc));
        assert!(!verify_crc14_ft8(&msg, crc ^ 1));
    }

    #[test]
    fn crc14_changes_on_single_bit_flip() {
        let msg = pack_standard_message(b"K1ABC", b"W9XYZ", Ft8Report::Snr(-12), false, false)
            .unwrap();
        let base = crc14_ft8(&msg);
        for bit in 0..77 {
            let mut flipped = msg;
            flipped[bit / 8] ^= 1 << (7 - (bit % 8));
            assert_ne!(crc14_ft8(&flipped), base, "bit {bit} did not alter CRC-14");
        }
    }

    #[test]
    fn rejects_bad_callsign_grid_and_snr() {
        assert_eq!(
            pack_standard_message(b"BAD!1", b"VK4JUP", Ft8Report::None, false, false),
            Err(BeaconError::InvalidCallsign)
        );
        assert_eq!(
            pack_standard_message(b"CQ", b"VK4JUP", Ft8Report::Grid4(*b"ZZ00"), false, false),
            Err(BeaconError::InvalidGrid)
        );
        assert_eq!(
            pack_standard_message(b"CQ", b"VK4JUP", Ft8Report::Snr(-31), false, false),
            Err(BeaconError::InvalidSnr)
        );
        assert_eq!(
            pack_standard_message(b"CQ", b"VK4JUP", Ft8Report::AckSnr(100), false, false),
            Err(BeaconError::InvalidSnr)
        );
        // Verify SNR encodings are strictly disjoint from None/RRR/RR73/73 (32401..=32404).
        let (none_g, _) = pack_report15(Ft8Report::None).unwrap();
        let (rrr_g, _) = pack_report15(Ft8Report::Rrr).unwrap();
        let (rr73_g, _) = pack_report15(Ft8Report::Rr73).unwrap();
        let (e73_g, _) = pack_report15(Ft8Report::End73).unwrap();
        assert_eq!((none_g, rrr_g, rr73_g, e73_g), (32_401, 32_402, 32_403, 32_404));
        assert_eq!(pack_report15(Ft8Report::Snr(-30)).unwrap(), (MAXGRID4 + 5, 0));
        assert_eq!(pack_report15(Ft8Report::Snr(0)).unwrap(), (MAXGRID4 + 35, 0));
        assert_eq!(pack_report15(Ft8Report::AckSnr(99)).unwrap(), (MAXGRID4 + 134, 1));
    }

    #[test]
    fn tone_mapper_places_costas_and_valid_tones() {
        let msg = pack_standard_message(b"CQ", b"VK4JUP", Ft8Report::Grid4(*b"QG62"), false, false)
            .unwrap();
        let cw = assemble_ft8_codeword(&msg, &[0xA5; 11]);
        let tones = map_codeword_to_tones(&cw);
        assert_eq!(&tones[0..7], &COSTAS_7X7);
        assert_eq!(&tones[36..43], &COSTAS_7X7);
        assert_eq!(&tones[72..79], &COSTAS_7X7);
        assert!(tones.iter().all(|&t| t <= 7));
    }

    #[test]
    fn all_zero_codeword_maps_data_to_zero() {
        let cw = [0u8; FT8_CODEWORD_BITS];
        let tones = map_codeword_to_tones(&cw);
        for (i, &t) in tones.iter().enumerate() {
            if i < 7 || (36..43).contains(&i) || i >= 72 {
                assert_eq!(t, COSTAS_7X7[if i < 7 { i } else if i < 43 { i - 36 } else { i - 72 }]);
            } else {
                assert_eq!(t, 0);
            }
        }
    }
}
