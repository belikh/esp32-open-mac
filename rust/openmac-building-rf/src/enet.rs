//! KNX-RF 1.1 / eNet frame header and FT3 block CRC-16 (`0x3D65`) decoder.
//!
//! Block framing follows FT3 / EN 13757-4 Format A:
//! - Block 1: 10 header bytes + 2-byte big-endian CRC-16 (`0x3D65`, init `0x0000`, xorout `0xFFFF`).
//! - Subsequent blocks: up to 16 data bytes + 2-byte CRC-16 each.
//! - The `L` byte counts all bytes after `L`, excluding CRC bytes.

use crate::{BuildingRfError, Result};

/// FT3 / EN 13757-4 CRC-16 polynomial (MSB-first, init `0x0000`, xorout `0xFFFF`).
pub const FT3_CRC_POLY: u16 = 0x3D65;

/// Standard KNX-RF 1.1 block 1 data length.
pub const FT3_BLOCK1_DATA_LEN: usize = 10;
/// Subsequent FT3 block maximum data length.
pub const FT3_BLOCK_DATA_LEN: usize = 16;
/// CRC size appended to each FT3 block.
pub const FT3_CRC_LEN: usize = 2;

/// KNX-RF 1.1 manufacturer/type marker byte.
pub const KNX_RF_MANUF_BYTE: u8 = 0xFF;

/// Decoded KNX-RF 1.1 / eNet frame header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KnxRfHeader {
    /// Length field `L` (data bytes after `L`, excluding CRCs).
    pub length: u8,
    /// Control field `C` (e.g. `0x44`).
    pub control: u8,
    /// Byte 2 (`0xFF` for standard KNX-RF 1.1).
    pub marker: u8,
    /// Byte 3 extended info / frame format flags.
    pub ext_info: u8,
    /// Bytes `4..10`: 6-byte KNX serial number or domain address.
    pub serial_or_doa: [u8; 6],
    /// Optional KNX-RF L-Data control byte (`stripped[10]`).
    pub knx_ctrl: Option<u8>,
    /// Optional 16-bit source individual address (big-endian).
    pub src_addr: Option<u16>,
    /// Optional 16-bit destination address (big-endian).
    pub dst_addr: Option<u16>,
    /// `true` when the destination address is a group address (when present).
    pub is_group_addr: bool,
}

/// Computes the FT3 CRC-16 (`0x3D65`, init `0x0000`, xorout `0xFFFF`, MSB-first).
pub fn crc16_ft3(data: &[u8]) -> u16 {
    let mut crc = 0u16;
    for &byte in data {
        crc ^= (byte as u16) << 8;
        for _ in 0..8 {
            if (crc & 0x8000) != 0 {
                crc = (crc << 1) ^ FT3_CRC_POLY;
            } else {
                crc <<= 1;
            }
        }
    }
    !crc
}

/// Verifies FT3 block CRCs and copies CRC-stripped bytes into `out`.
pub fn strip_ft3_blocks(raw: &[u8], out: &mut [u8]) -> Result<usize> {
    if raw.is_empty() {
        return Err(BuildingRfError::Truncated);
    }
    let total_data = (raw[0] as usize)
        .checked_add(1)
        .ok_or(BuildingRfError::InvalidLength)?;
    if total_data < FT3_BLOCK1_DATA_LEN {
        return Err(BuildingRfError::InvalidLength);
    }
    if out.len() < total_data {
        return Err(BuildingRfError::BufferTooSmall);
    }

    let mut raw_pos = 0usize;
    let mut out_pos = 0usize;
    let mut first = true;

    while out_pos < total_data {
        let max_block = if first {
            FT3_BLOCK1_DATA_LEN
        } else {
            FT3_BLOCK_DATA_LEN
        };
        let chunk_len = (total_data - out_pos).min(max_block);
        let block_end = raw_pos
            .checked_add(chunk_len)
            .and_then(|v| v.checked_add(FT3_CRC_LEN))
            .ok_or(BuildingRfError::InvalidLength)?;
        if raw.len() < block_end {
            return Err(BuildingRfError::Truncated);
        }

        let chunk = &raw[raw_pos..raw_pos + chunk_len];
        let expected = u16::from_be_bytes([raw[raw_pos + chunk_len], raw[raw_pos + chunk_len + 1]]);
        if crc16_ft3(chunk) != expected {
            return Err(BuildingRfError::ChecksumMismatch);
        }

        out[out_pos..out_pos + chunk_len].copy_from_slice(chunk);
        out_pos += chunk_len;
        raw_pos = block_end;
        first = false;
    }

    Ok(out_pos)
}

/// Wraps CRC-stripped FT3 payload bytes with block CRCs (useful for test vectors).
pub fn append_ft3_crcs(data: &[u8], out: &mut [u8]) -> Result<usize> {
    if data.len() < FT3_BLOCK1_DATA_LEN {
        return Err(BuildingRfError::InvalidLength);
    }
    let mut in_pos = 0usize;
    let mut out_pos = 0usize;
    let mut first = true;

    while in_pos < data.len() {
        let max_block = if first {
            FT3_BLOCK1_DATA_LEN
        } else {
            FT3_BLOCK_DATA_LEN
        };
        let chunk_len = (data.len() - in_pos).min(max_block);
        let next_pos = out_pos + chunk_len + FT3_CRC_LEN;
        if out.len() < next_pos {
            return Err(BuildingRfError::BufferTooSmall);
        }
        let chunk = &data[in_pos..in_pos + chunk_len];
        let crc = crc16_ft3(chunk).to_be_bytes();
        out[out_pos..out_pos + chunk_len].copy_from_slice(chunk);
        out[out_pos + chunk_len..out_pos + chunk_len + 2].copy_from_slice(&crc);
        in_pos += chunk_len;
        out_pos = next_pos;
        first = false;
    }

    Ok(out_pos)
}

/// Strips FT3 block CRCs and decodes the KNX-RF 1.1 / eNet header.
///
/// Writes the CRC-stripped bytes into `stripped_out` and returns `(header, stripped_len)`.
pub fn decode_knx_rf_frame(raw: &[u8], stripped_out: &mut [u8]) -> Result<(KnxRfHeader, usize)> {
    let len = strip_ft3_blocks(raw, stripped_out)?;
    let s = &stripped_out[..len];

    let mut serial_or_doa = [0u8; 6];
    serial_or_doa.copy_from_slice(&s[4..10]);

    let (knx_ctrl, src_addr, dst_addr, is_group_addr) = if len >= 16 {
        let ctrl = s[10];
        let src = u16::from_be_bytes([s[11], s[12]]);
        let dst = u16::from_be_bytes([s[13], s[14]]);
        let group = (s[15] & 0x80) != 0;
        (Some(ctrl), Some(src), Some(dst), group)
    } else if len >= 11 {
        (Some(s[10]), None, None, false)
    } else {
        (None, None, None, false)
    };

    let header = KnxRfHeader {
        length: s[0],
        control: s[1],
        marker: s[2],
        ext_info: s[3],
        serial_or_doa,
        knx_ctrl,
        src_addr,
        dst_addr,
        is_group_addr,
    };

    Ok((header, len))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crc16_ft3_matches_en13757_check_vector() {
        assert_eq!(crc16_ft3(b"123456789"), 0xC2B7);
    }

    #[test]
    fn decode_valid_knx_rf_multi_block_frame() {
        let plain: [u8; 18] = [
            17,                 // L = 18 - 1
            0x44,               // C = SND-NR
            KNX_RF_MANUF_BYTE,  // 0xFF
            0x00,               // ext info
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, // serial/DoA
            0x2E,               // KNX ctrl
            0x11, 0x01,         // src 1.1.1
            0x09, 0x02,         // dst 1/1/2
            0x81,               // AT=1 (group), hop=0, len=1
            0x00, 0x81,         // APCI write=1
        ];
        let mut wire = [0u8; 32];
        let wlen = append_ft3_crcs(&plain, &mut wire).unwrap();
        assert_eq!(wlen, 22); // 18 data + 2 CRCs

        let mut stripped = [0u8; 32];
        let (hdr, slen) = decode_knx_rf_frame(&wire[..wlen], &mut stripped).unwrap();
        assert_eq!(slen, 18);
        assert_eq!(hdr.control, 0x44);
        assert_eq!(hdr.marker, 0xFF);
        assert_eq!(hdr.serial_or_doa, [0x00, 0x01, 0x02, 0x03, 0x04, 0x05]);
        assert_eq!(hdr.src_addr, Some(0x1101));
        assert_eq!(hdr.dst_addr, Some(0x0902));
        assert!(hdr.is_group_addr);

        wire[11] ^= 0x01;
        assert_eq!(
            decode_knx_rf_frame(&wire[..wlen], &mut stripped),
            Err(BuildingRfError::ChecksumMismatch)
        );
    }

    #[test]
    fn rejects_short_or_truncated_ft3() {
        let mut stripped = [0u8; 32];
        assert_eq!(
            strip_ft3_blocks(&[], &mut stripped),
            Err(BuildingRfError::Truncated)
        );
        assert_eq!(
            strip_ft3_blocks(&[5, 0x44, 0xFF], &mut stripped),
            Err(BuildingRfError::InvalidLength)
        );
        assert_eq!(
            strip_ft3_blocks(&[9, 0x44, 0xFF, 0x00], &mut stripped),
            Err(BuildingRfError::Truncated)
        );
    }
}
