//! EN 13757-4 Wireless M-Bus (T1/C1/C2) framing, 3-out-of-6 coding, CRC-16,
//! and header decoding.

use crate::{MeteringError, Result};

/// EN 13757-4 CRC-16 generator polynomial (MSB-first, init `0x0000`, xorout `0xFFFF`).
pub const WMBUS_CRC_POLY: u16 = 0x3D65;

/// C-mode preamble/sync word for Frame Format A.
pub const C_MODE_SYNC_FORMAT_A: u16 = 0x543D;
/// C-mode preamble/sync word for Frame Format B.
pub const C_MODE_SYNC_FORMAT_B: u16 = 0x54CD;

/// Block 1 payload length in bytes (L + C + M[2] + A[6]).
pub const BLOCK1_DATA_LEN: usize = 10;
/// Subsequent block payload length in Format A.
pub const BLOCK_DATA_LEN: usize = 16;
/// CRC size appended to each EN 13757-4 block.
pub const BLOCK_CRC_LEN: usize = 2;

/// EN 13757-4 Table 5: 3-out-of-6 encoding lookup (nibble -> 6-bit symbol).
const ENC_3OF6: [u8; 16] = [
    0x16, // 0: 010110
    0x0D, // 1: 001101
    0x0E, // 2: 001110
    0x0B, // 3: 001011
    0x1C, // 4: 011100
    0x19, // 5: 011001
    0x1A, // 6: 011010
    0x13, // 7: 010011
    0x2C, // 8: 101100
    0x25, // 9: 100101
    0x26, // A: 100110
    0x23, // B: 100011
    0x34, // C: 110100
    0x31, // D: 110001
    0x32, // E: 110010
    0x29, // F: 101001
];

/// Reverse table mapping a 6-bit symbol (`0..64`) to its 4-bit nibble.
const DEC_3OF6: [i8; 64] = {
    let mut table = [-1i8; 64];
    let mut i = 0;
    while i < 16 {
        table[ENC_3OF6[i] as usize] = i as i8;
        i += 1;
    }
    table
};

/// Wireless M-Bus operating mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WmbusMode {
    /// T1 (868.95 MHz, frequent transmit, 3-out-of-6, Format A).
    T1,
    /// C1 (868.95 MHz, compact transmit, NRZ, Format A or B).
    C1,
    /// C2 (868.95 MHz, compact bidirectional, NRZ, Format A or B).
    C2,
}

/// Wireless M-Bus link-layer frame format.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FrameFormat {
    /// Format A: CRC after block 1 (10 B) and every subsequent 16 B block.
    A,
    /// Format B: L includes CRCs; max 2 blocks (block 1 up to 126 data B + 2 B CRC).
    B,
}

/// Decoded W-MBus link-layer header (L, C, M, A, and optional CI field).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WmbusHeader {
    /// L field (length byte as transmitted on the wire).
    pub length: u8,
    /// C field (control byte, e.g. `0x44` SND-NR).
    pub control: u8,
    /// Raw little-endian M field.
    pub manufacturer_raw: u16,
    /// Decoded 3-letter uppercase ASCII manufacturer code.
    pub manufacturer: [u8; 3],
    /// Raw 4-byte meter ID (little-endian BCD).
    pub id_raw: [u8; 4],
    /// Decoded 8-digit BCD meter ID (if valid BCD).
    pub id_bcd: Option<u32>,
    /// Meter version byte (A field byte 4).
    pub version: u8,
    /// Device type byte (A field byte 5).
    pub device_type: u8,
    /// Control information byte (first byte after header, if present).
    pub ci: Option<u8>,
}

/// Computes the EN 13757-4 CRC-16 (`0x3D65`, init `0x0000`, xorout `0xFFFF`, MSB-first).
pub fn crc16_en13757(data: &[u8]) -> u16 {
    let mut crc = 0u16;
    for &byte in data {
        crc ^= (byte as u16) << 8;
        for _ in 0..8 {
            if (crc & 0x8000) != 0 {
                crc = (crc << 1) ^ WMBUS_CRC_POLY;
            } else {
                crc <<= 1;
            }
        }
    }
    !crc
}

/// Encodes a single 4-bit nibble using EN 13757-4 3-out-of-6 coding.
#[inline]
pub const fn encode_nibble_3of6(nibble: u8) -> u8 {
    ENC_3OF6[(nibble & 0x0F) as usize]
}

/// Decodes a single 6-bit symbol into a 4-bit nibble.
#[inline]
pub const fn decode_symbol_3of6(symbol: u8) -> Result<u8> {
    if symbol >= 64 {
        return Err(MeteringError::InvalidSymbol);
    }
    let val = DEC_3OF6[symbol as usize];
    if val < 0 {
        Err(MeteringError::InvalidSymbol)
    } else {
        Ok(val as u8)
    }
}

/// Returns the encoded byte length for `plain_len` bytes using 3-out-of-6 coding.
///
/// Each input byte produces 12 bits; odd lengths are padded with 4 zero bits in
/// the final byte.
#[inline]
pub const fn encoded_3of6_len(plain_len: usize) -> usize {
    (plain_len * 3).div_ceil(2)
}

/// Encodes `src` into `dst` using EN 13757-4 3-out-of-6 bit packing (MSB-first).
///
/// Returns the number of bytes written to `dst`.
pub fn encode_3of6_bytes(src: &[u8], dst: &mut [u8]) -> Result<usize> {
    let needed = encoded_3of6_len(src.len());
    if dst.len() < needed {
        return Err(MeteringError::BufferTooSmall);
    }

    let mut bit_buf = 0u32;
    let mut bit_cnt = 0u32;
    let mut out_idx = 0usize;

    for &byte in src {
        for shift in [4u8, 0u8] {
            let sym = encode_nibble_3of6((byte >> shift) & 0x0F) as u32;
            bit_buf = (bit_buf << 6) | sym;
            bit_cnt += 6;
            while bit_cnt >= 8 {
                bit_cnt -= 8;
                dst[out_idx] = (bit_buf >> bit_cnt) as u8;
                out_idx += 1;
            }
        }
    }

    if bit_cnt > 0 {
        dst[out_idx] = (bit_buf << (8 - bit_cnt)) as u8;
        out_idx += 1;
    }

    Ok(out_idx)
}

/// Decodes 3-out-of-6 packed bytes from `src` into `dst`, writing `expected_len` bytes.
///
/// Each decoded byte consumes 12 bits (two 6-bit symbols). Passing the exact
/// expected length distinguishes odd-length payloads from 4 trailing pad bits.
pub fn decode_3of6_bytes(src: &[u8], dst: &mut [u8], expected_len: usize) -> Result<usize> {
    let needed_src = encoded_3of6_len(expected_len);
    if src.len() < needed_src {
        return Err(MeteringError::Truncated);
    }
    if dst.len() < expected_len {
        return Err(MeteringError::BufferTooSmall);
    }

    let mut bit_buf = 0u32;
    let mut bit_cnt = 0u32;
    let mut src_idx = 0usize;

    for out_byte in dst.iter_mut().take(expected_len) {
        let mut nibbles = [0u8; 2];
        for nib in &mut nibbles {
            while bit_cnt < 6 {
                bit_buf = (bit_buf << 8) | src[src_idx] as u32;
                src_idx += 1;
                bit_cnt += 8;
            }
            bit_cnt -= 6;
            let sym = ((bit_buf >> bit_cnt) & 0x3F) as u8;
            *nib = decode_symbol_3of6(sym)?;
        }
        *out_byte = (nibbles[0] << 4) | nibbles[1];
    }

    Ok(expected_len)
}

/// Decodes a 16-bit EN 13757-4 manufacturer ID into 3 uppercase ASCII letters.
pub const fn decode_manufacturer(raw: u16) -> Result<[u8; 3]> {
    if (raw & 0x8000) != 0 {
        return Err(MeteringError::InvalidManufacturer);
    }
    let c0 = ((raw >> 10) & 0x1F) as u8;
    let c1 = ((raw >> 5) & 0x1F) as u8;
    let c2 = (raw & 0x1F) as u8;
    if c0 < 1 || c0 > 26 || c1 < 1 || c1 > 26 || c2 < 1 || c2 > 26 {
        return Err(MeteringError::InvalidManufacturer);
    }
    Ok([c0 + 64, c1 + 64, c2 + 64])
}

/// Encodes 3 uppercase ASCII letters into a 16-bit EN 13757-4 manufacturer ID.
pub const fn encode_manufacturer(code: [u8; 3]) -> Result<u16> {
    let mut i = 0;
    let mut vals = [0u16; 3];
    while i < 3 {
        let ch = code[i];
        if ch < b'A' || ch > b'Z' {
            return Err(MeteringError::InvalidManufacturer);
        }
        vals[i] = (ch - 64) as u16;
        i += 1;
    }
    Ok((vals[0] << 10) | (vals[1] << 5) | vals[2])
}

/// Decodes a 4-byte little-endian BCD meter ID into a `u32`.
pub fn decode_bcd_u32(bytes: [u8; 4]) -> Result<u32> {
    let mut value = 0u32;
    for &b in bytes.iter().rev() {
        let hi = (b >> 4) & 0x0F;
        let lo = b & 0x0F;
        if hi > 9 || lo > 9 {
            return Err(MeteringError::InvalidBcd);
        }
        value = value * 100 + hi as u32 * 10 + lo as u32;
    }
    Ok(value)
}

/// Verifies EN 13757-4 Format A block CRCs and copies CRC-stripped bytes into `out`.
///
/// Format A defines `L` as the number of frame bytes following `L`, excluding all
/// CRC bytes. Block 1 has 10 data bytes + 2 CRC bytes; every subsequent block has
/// up to 16 data bytes + 2 CRC bytes.
pub fn verify_and_strip_format_a(raw: &[u8], out: &mut [u8]) -> Result<usize> {
    if raw.is_empty() {
        return Err(MeteringError::Truncated);
    }
    let l_field = raw[0] as usize;
    let total_data = l_field.checked_add(1).ok_or(MeteringError::InvalidLength)?;
    if total_data < BLOCK1_DATA_LEN {
        return Err(MeteringError::InvalidLength);
    }
    if out.len() < total_data {
        return Err(MeteringError::BufferTooSmall);
    }

    let mut raw_pos = 0usize;
    let mut out_pos = 0usize;
    let mut first = true;

    while out_pos < total_data {
        let remaining = total_data - out_pos;
        let max_block = if first {
            BLOCK1_DATA_LEN
        } else {
            BLOCK_DATA_LEN
        };
        let data_len = remaining.min(max_block);
        let block_end = raw_pos
            .checked_add(data_len)
            .and_then(|v| v.checked_add(BLOCK_CRC_LEN))
            .ok_or(MeteringError::InvalidLength)?;
        if raw.len() < block_end {
            return Err(MeteringError::Truncated);
        }

        let block_data = &raw[raw_pos..raw_pos + data_len];
        let expected_crc = u16::from_be_bytes([raw[raw_pos + data_len], raw[raw_pos + data_len + 1]]);
        if crc16_en13757(block_data) != expected_crc {
            return Err(MeteringError::CrcMismatch);
        }

        out[out_pos..out_pos + data_len].copy_from_slice(block_data);
        out_pos += data_len;
        raw_pos = block_end;
        first = false;
    }

    Ok(out_pos)
}

/// Verifies EN 13757-4 Format B block CRCs and copies CRC-stripped bytes into `out`.
///
/// Format B defines `L` as the number of bytes following `L`, including CRCs.
/// Frames up to 128 bytes carry one trailing CRC; longer frames carry a CRC after
/// byte 126 (128 bytes total for block 1) and another at the end of block 2.
pub fn verify_and_strip_format_b(raw: &[u8], out: &mut [u8]) -> Result<usize> {
    if raw.is_empty() {
        return Err(MeteringError::Truncated);
    }
    let l_field = raw[0] as usize;
    let total_raw = l_field.checked_add(1).ok_or(MeteringError::InvalidLength)?;
    if total_raw < BLOCK1_DATA_LEN + BLOCK_CRC_LEN {
        return Err(MeteringError::InvalidLength);
    }
    if raw.len() < total_raw {
        return Err(MeteringError::Truncated);
    }

    if total_raw <= 128 {
        let data_len = total_raw - BLOCK_CRC_LEN;
        if out.len() < data_len {
            return Err(MeteringError::BufferTooSmall);
        }
        let expected = u16::from_be_bytes([raw[data_len], raw[data_len + 1]]);
        if crc16_en13757(&raw[..data_len]) != expected {
            return Err(MeteringError::CrcMismatch);
        }
        out[..data_len].copy_from_slice(&raw[..data_len]);
        Ok(data_len)
    } else {
        // Block 1: 126 data bytes + 2 CRC bytes. Block 2: remainder >= 1 data byte + 2 CRC bytes.
        let b1_data = 126usize;
        let b1_end = b1_data + BLOCK_CRC_LEN;
        if total_raw < b1_end + 1 + BLOCK_CRC_LEN {
            return Err(MeteringError::InvalidLength);
        }
        let b2_data = total_raw - b1_end - BLOCK_CRC_LEN;
        let out_total = b1_data + b2_data;
        if out.len() < out_total {
            return Err(MeteringError::BufferTooSmall);
        }

        let crc1 = u16::from_be_bytes([raw[b1_data], raw[b1_data + 1]]);
        if crc16_en13757(&raw[..b1_data]) != crc1 {
            return Err(MeteringError::CrcMismatch);
        }
        let b2_slice = &raw[b1_end..b1_end + b2_data];
        let crc2 = u16::from_be_bytes([raw[b1_end + b2_data], raw[b1_end + b2_data + 1]]);
        if crc16_en13757(b2_slice) != crc2 {
            return Err(MeteringError::CrcMismatch);
        }

        out[..b1_data].copy_from_slice(&raw[..b1_data]);
        out[b1_data..out_total].copy_from_slice(b2_slice);
        Ok(out_total)
    }
}

/// Parses a CRC-stripped W-MBus link-layer header.
pub fn parse_header(stripped: &[u8]) -> Result<WmbusHeader> {
    if stripped.len() < BLOCK1_DATA_LEN {
        return Err(MeteringError::Truncated);
    }
    let manufacturer_raw = u16::from_le_bytes([stripped[2], stripped[3]]);
    let manufacturer = decode_manufacturer(manufacturer_raw)?;
    let id_raw = [stripped[4], stripped[5], stripped[6], stripped[7]];
    let id_bcd = decode_bcd_u32(id_raw).ok();
    let ci = stripped.get(10).copied();

    Ok(WmbusHeader {
        length: stripped[0],
        control: stripped[1],
        manufacturer_raw,
        manufacturer,
        id_raw,
        id_bcd,
        version: stripped[8],
        device_type: stripped[9],
        ci,
    })
}

/// Wraps CRC-stripped Format A payload bytes with EN 13757-4 block CRCs.
///
/// Useful for constructing test vectors and loopback frames.
pub fn append_format_a_crcs(data: &[u8], out: &mut [u8]) -> Result<usize> {
    if data.len() < BLOCK1_DATA_LEN {
        return Err(MeteringError::InvalidLength);
    }
    let mut in_pos = 0usize;
    let mut out_pos = 0usize;
    let mut first = true;

    while in_pos < data.len() {
        let max_block = if first {
            BLOCK1_DATA_LEN
        } else {
            BLOCK_DATA_LEN
        };
        let chunk_len = (data.len() - in_pos).min(max_block);
        let needed = out_pos + chunk_len + BLOCK_CRC_LEN;
        if out.len() < needed {
            return Err(MeteringError::BufferTooSmall);
        }
        let chunk = &data[in_pos..in_pos + chunk_len];
        let crc = crc16_en13757(chunk).to_be_bytes();
        out[out_pos..out_pos + chunk_len].copy_from_slice(chunk);
        out[out_pos + chunk_len..out_pos + chunk_len + 2].copy_from_slice(&crc);
        in_pos += chunk_len;
        out_pos = needed;
        first = false;
    }

    Ok(out_pos)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn table_5_3of6_is_balanced_and_bijective() {
        let mut seen = [false; 64];
        for n in 0..16u8 {
            let sym = encode_nibble_3of6(n);
            assert!(sym < 64);
            assert_eq!(sym.count_ones(), 3, "symbol for {n:#x} must have 3 ones");
            assert!(!seen[sym as usize]);
            seen[sym as usize] = true;
            assert_eq!(decode_symbol_3of6(sym).unwrap(), n);
        }
        assert_eq!(decode_symbol_3of6(0x00), Err(MeteringError::InvalidSymbol));
        assert_eq!(decode_symbol_3of6(0x3F), Err(MeteringError::InvalidSymbol));
        assert_eq!(decode_symbol_3of6(0x40), Err(MeteringError::InvalidSymbol));
    }

    #[test]
    fn codec_3of6_round_trips_even_and_odd_lengths() {
        let input = [0x1E, 0x44, 0x2D, 0x2C, 0x78, 0x56, 0x34, 0x12, 0x05];
        for len in 1..=input.len() {
            let mut enc = [0u8; 32];
            let mut dec = [0u8; 32];
            let elen = encode_3of6_bytes(&input[..len], &mut enc).unwrap();
            assert_eq!(elen, encoded_3of6_len(len));
            let dlen = decode_3of6_bytes(&enc[..elen], &mut dec, len).unwrap();
            assert_eq!(dlen, len);
            assert_eq!(&dec[..len], &input[..len]);
        }
    }

    #[test]
    fn codec_3of6_rejects_corrupted_symbol() {
        let mut enc = [0u8; 3];
        encode_3of6_bytes(&[0xAB, 0xCD], &mut enc).unwrap();
        // Force first 6-bit symbol to 0b000000 (invalid).
        enc[0] &= 0x03;
        let mut dec = [0u8; 2];
        assert_eq!(
            decode_3of6_bytes(&enc, &mut dec, 2),
            Err(MeteringError::InvalidSymbol)
        );
    }

    #[test]
    fn manufacturer_and_bcd_round_trip() {
        let m = encode_manufacturer(*b"KAM").unwrap();
        assert_eq!(m, 0x2C2D);
        assert_eq!(decode_manufacturer(m).unwrap(), *b"KAM");
        assert_eq!(
            decode_manufacturer(0x0000),
            Err(MeteringError::InvalidManufacturer)
        );
        assert_eq!(
            decode_manufacturer(m | 0x8000),
            Err(MeteringError::InvalidManufacturer)
        );
        assert_eq!(
            encode_manufacturer(*b"kam"),
            Err(MeteringError::InvalidManufacturer)
        );

        assert_eq!(decode_bcd_u32([0x78, 0x56, 0x34, 0x12]).unwrap(), 12345678);
        assert_eq!(
            decode_bcd_u32([0x7A, 0x56, 0x34, 0x12]),
            Err(MeteringError::InvalidBcd)
        );
    }

    #[test]
    fn crc16_en13757_matches_standard_check_vector() {
        // EN 13757-4 CRC-16 check value for ASCII "123456789" is 0xC2B7.
        assert_eq!(crc16_en13757(b"123456789"), 0xC2B7);
    }

    #[test]
    fn format_a_strips_and_parses_header() {
        // 10-byte block 1 + 16-byte block 2 + 3-byte block 3 = 29 bytes total (L = 28).
        let mut plain = [0u8; 29];
        plain[0] = 28; // L
        plain[1] = 0x44; // C = SND-NR
        plain[2] = 0x2D; // M low ('KAM')
        plain[3] = 0x2C; // M high
        plain[4..8].copy_from_slice(&[0x78, 0x56, 0x34, 0x12]); // BCD 12345678
        plain[8] = 0x1B; // version
        plain[9] = 0x07; // water meter
        plain[10] = 0x7A; // CI short header

        let mut wire = [0u8; 64];
        let wlen = append_format_a_crcs(&plain, &mut wire).unwrap();
        // 3 blocks -> 3 * 2 = 6 CRC bytes.
        assert_eq!(wlen, 29 + 6);

        let mut out = [0u8; 32];
        let dlen = verify_and_strip_format_a(&wire[..wlen], &mut out).unwrap();
        assert_eq!(dlen, 29);
        assert_eq!(&out[..dlen], &plain);

        let hdr = parse_header(&out[..dlen]).unwrap();
        assert_eq!(hdr.length, 28);
        assert_eq!(hdr.control, 0x44);
        assert_eq!(hdr.manufacturer, *b"KAM");
        assert_eq!(hdr.id_bcd, Some(12345678));
        assert_eq!(hdr.version, 0x1B);
        assert_eq!(hdr.device_type, 0x07);
        assert_eq!(hdr.ci, Some(0x7A));

        // Flip a bit in block 2 CRC.
        wire[wlen - 1] ^= 0x01;
        assert_eq!(
            verify_and_strip_format_a(&wire[..wlen], &mut out),
            Err(MeteringError::CrcMismatch)
        );
    }

    #[test]
    fn format_b_single_and_two_block_frames() {
        // Single block (<= 128 bytes): 15 data bytes + 2 CRC = 17 raw bytes (L = 16).
        let mut raw = [0u8; 17];
        raw[0] = 16;
        raw[1] = 0x44;
        raw[2] = 0x2D;
        raw[3] = 0x2C;
        raw[4..8].copy_from_slice(&[0x01, 0x00, 0x00, 0x00]);
        raw[10] = 0x72;
        let crc = crc16_en13757(&raw[..15]).to_be_bytes();
        raw[15..17].copy_from_slice(&crc);

        let mut out = [0u8; 160];
        let n = verify_and_strip_format_b(&raw, &mut out).unwrap();
        assert_eq!(n, 15);
        assert_eq!(parse_header(&out[..n]).unwrap().ci, Some(0x72));

        // Two-block Format B frame: 126 + 2 CRC + 10 + 2 CRC = 140 bytes (L = 139).
        let mut raw2 = [0u8; 140];
        raw2[0] = 139;
        raw2[1] = 0x44;
        let c1 = crc16_en13757(&raw2[..126]).to_be_bytes();
        raw2[126..128].copy_from_slice(&c1);
        raw2[128] = 0xAA;
        let c2 = crc16_en13757(&raw2[128..138]).to_be_bytes();
        raw2[138..140].copy_from_slice(&c2);

        let n2 = verify_and_strip_format_b(&raw2, &mut out).unwrap();
        assert_eq!(n2, 136);
        assert_eq!(out[126], 0xAA);

        raw2[139] ^= 0x80;
        assert_eq!(
            verify_and_strip_format_b(&raw2, &mut out),
            Err(MeteringError::CrcMismatch)
        );
    }

    #[test]
    fn format_a_rejects_short_or_bad_length() {
        let mut out = [0u8; 32];
        assert_eq!(
            verify_and_strip_format_a(&[], &mut out),
            Err(MeteringError::Truncated)
        );
        assert_eq!(
            verify_and_strip_format_a(&[8, 0, 0, 0], &mut out),
            Err(MeteringError::InvalidLength)
        );
        assert_eq!(
            verify_and_strip_format_a(&[9, 0x44, 0x2D], &mut out),
            Err(MeteringError::Truncated)
        );
    }
}
