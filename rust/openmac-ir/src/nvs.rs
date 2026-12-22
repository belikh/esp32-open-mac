//! Compact binary record format for storing IR codes or raw captures in NVS.
//!
//! Record layout (all multi-byte fields little endian):
//!
//! | Offset | Size | Field |
//! |---|---|---|
//! | 0 | 2 | magic `b"IR"` |
//! | 2 | 1 | version `0x01` |
//! | 3 | 1 | kind (`0x00` = `Raw10us`, `0x01..=0x07` = [`Protocol::kind`]) |
//! | 4 | 2 | `carrier_hz / 100` |
//! | 6 | 2 | payload length in bytes |
//! | 8 | n | payload |
//! | 8 + n | 2 | CRC-16/CCITT-FALSE (`poly = 0x1021`, `init = 0xFFFF`) over bytes `0..8+n` |
//!
//! Parametric protocol records carry a 4-byte payload, giving a **14-byte** total record.
//! `Raw10us` records store one `u16` per span: bit 15 is `mark`, bits 14:0 are `(us + 5) / 10`.

use crate::{IrCode, IrError, IrSpan, Protocol, Result};

/// Record header length in bytes.
pub const RECORD_HEADER_LEN: usize = 8;
/// Trailing CRC length in bytes.
pub const RECORD_CRC_LEN: usize = 2;
/// Format version emitted and accepted.
pub const RECORD_VERSION: u8 = 0x01;
/// `kind` byte for raw 10 us quantised span captures.
pub const KIND_RAW_10US: u8 = 0x00;
/// Payload length of every parametric protocol record.
pub const PARAM_PAYLOAD_LEN: usize = 4;
/// Total length of every parametric protocol record (8 + 4 + 2).
pub const PARAM_RECORD_LEN: usize = RECORD_HEADER_LEN + PARAM_PAYLOAD_LEN + RECORD_CRC_LEN;
/// Maximum spans allowed in a `Raw10us` record.
pub const MAX_RAW_SPANS: usize = 512;

/// CRC-16/CCITT-FALSE (`poly = 0x1021`, `init = 0xFFFF`, unreflected, no final XOR).
pub fn crc16_ccitt(data: &[u8]) -> u16 {
    let mut crc = 0xFFFFu16;
    for &b in data {
        crc ^= (b as u16) << 8;
        for _ in 0..8 {
            if crc & 0x8000 != 0 {
                crc = (crc << 1) ^ 0x1021;
            } else {
                crc <<= 1;
            }
        }
    }
    crc
}

/// Decoded header view of a validated NVS record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DecodedRecord {
    Code(IrCode),
    Raw10us { carrier_hz: u32, span_count: usize },
}

fn sirc_bits_to_flag(bits: u8) -> Result<u8> {
    match bits {
        12 => Ok(0),
        15 => Ok(1),
        20 => Ok(2),
        _ => Err(IrError::InvalidArg),
    }
}

fn flag_to_sirc_bits(code: u8) -> Result<u8> {
    match code {
        0 => Ok(12),
        1 => Ok(15),
        2 => Ok(20),
        _ => Err(IrError::BadPayload),
    }
}

fn write_envelope(kind: u8, carrier_hz: u32, payload_len: usize, out: &mut [u8]) -> Result<usize> {
    let total = RECORD_HEADER_LEN + payload_len + RECORD_CRC_LEN;
    if out.len() < total {
        return Err(IrError::BufferTooSmall);
    }
    let carrier_div100 = (carrier_hz / 100).min(u16::MAX as u32) as u16;
    out[0] = b'I';
    out[1] = b'R';
    out[2] = RECORD_VERSION;
    out[3] = kind;
    out[4..6].copy_from_slice(&carrier_div100.to_le_bytes());
    out[6..8].copy_from_slice(&(payload_len as u16).to_le_bytes());
    Ok(total)
}

fn finish_crc(total: usize, out: &mut [u8]) -> usize {
    let crc_at = total - RECORD_CRC_LEN;
    let crc = crc16_ccitt(&out[..crc_at]);
    out[crc_at..total].copy_from_slice(&crc.to_le_bytes());
    total
}

/// Encode a parametric [`IrCode`] into a 14-byte NVS record.
pub fn encode_code(code: &IrCode, out: &mut [u8]) -> Result<usize> {
    let p = code.protocol;
    match p {
        Protocol::Nec => {
            if !code.repeat && (code.address > 0xFF || code.command > 0xFF) {
                return Err(IrError::InvalidArg);
            }
        }
        Protocol::NecExt | Protocol::Samsung => {
            if code.command > 0xFF {
                return Err(IrError::InvalidArg);
            }
        }
        Protocol::Rc5 => {
            if code.address > 0x1F || code.command > 0x7F {
                return Err(IrError::InvalidArg);
            }
        }
        Protocol::Rc6 => {
            if code.address > 0xFF || code.command > 0xFF {
                return Err(IrError::InvalidArg);
            }
        }
        Protocol::Sirc => {
            if code.command > 0x7F {
                return Err(IrError::InvalidArg);
            }
            let addr_bits = match code.bits {
                12 => 5,
                15 => 8,
                20 => 13,
                _ => return Err(IrError::InvalidArg),
            };
            if code.address >= (1u16 << addr_bits) {
                return Err(IrError::InvalidArg);
            }
        }
        Protocol::Sharp => {
            if code.address > 0x1F || code.command > 0x1FF {
                return Err(IrError::InvalidArg);
            }
        }
    }
    let mut flags = ((code.command >> 8) as u8) & 0x01;
    if code.toggle && matches!(p, Protocol::Rc5 | Protocol::Rc6) {
        flags |= 0x02;
    }
    if code.repeat && p == Protocol::Nec {
        flags |= 0x04;
    }
    if p == Protocol::Sirc {
        flags |= sirc_bits_to_flag(code.bits)? << 3;
    }

    let total = write_envelope(p.kind(), p.carrier_hz(), PARAM_PAYLOAD_LEN, out)?;
    let addr = if code.repeat && p == Protocol::Nec {
        0
    } else {
        code.address
    };
    let cmd_lo = if code.repeat && p == Protocol::Nec {
        0
    } else {
        code.command as u8
    };
    out[8..10].copy_from_slice(&addr.to_le_bytes());
    out[10] = cmd_lo;
    out[11] = flags;
    Ok(finish_crc(total, out))
}

/// Encode raw spans into a `Raw10us` NVS record. Returns the total bytes written.
pub fn encode_raw(carrier_hz: u32, spans: &[IrSpan], out: &mut [u8]) -> Result<usize> {
    if spans.is_empty() || spans.len() > MAX_RAW_SPANS {
        return Err(IrError::InvalidArg);
    }
    let payload_len = spans.len() * 2;
    let total = write_envelope(KIND_RAW_10US, carrier_hz, payload_len, out)?;
    for (i, s) in spans.iter().enumerate() {
        let ticks = (s.us.saturating_add(5) / 10).min(0x7FFF) as u16;
        let word = ticks | if s.mark { 0x8000 } else { 0 };
        let at = RECORD_HEADER_LEN + i * 2;
        out[at..at + 2].copy_from_slice(&word.to_le_bytes());
    }
    Ok(finish_crc(total, out))
}

fn validate_envelope(buf: &[u8]) -> Result<(u8, u32, &[u8])> {
    if buf.len() < RECORD_HEADER_LEN + RECORD_CRC_LEN {
        return Err(IrError::BadLength);
    }
    if buf[0] != b'I' || buf[1] != b'R' {
        return Err(IrError::BadMagic);
    }
    if buf[2] != RECORD_VERSION {
        return Err(IrError::BadVersion);
    }
    let kind = buf[3];
    let carrier_hz = u16::from_le_bytes([buf[4], buf[5]]) as u32 * 100;
    let payload_len = u16::from_le_bytes([buf[6], buf[7]]) as usize;
    let expected_total = RECORD_HEADER_LEN + payload_len + RECORD_CRC_LEN;
    if buf.len() != expected_total {
        return Err(IrError::BadLength);
    }
    let crc_at = RECORD_HEADER_LEN + payload_len;
    let stored = u16::from_le_bytes([buf[crc_at], buf[crc_at + 1]]);
    if crc16_ccitt(&buf[..crc_at]) != stored {
        return Err(IrError::CrcMismatch);
    }
    Ok((kind, carrier_hz, &buf[RECORD_HEADER_LEN..crc_at]))
}

/// Validate and decode an NVS record. If it is `Raw10us`, decoded spans are written into `raw_out`
/// (which must be large enough, otherwise [`IrError::BufferTooSmall`] is returned).
pub fn decode_record(buf: &[u8], raw_out: &mut [IrSpan]) -> Result<DecodedRecord> {
    let (kind, carrier_hz, payload) = validate_envelope(buf)?;
    if kind == KIND_RAW_10US {
        if payload.is_empty() || payload.len() & 1 != 0 {
            return Err(IrError::BadLength);
        }
        let count = payload.len() / 2;
        if count > MAX_RAW_SPANS {
            return Err(IrError::BadLength);
        }
        if raw_out.len() < count {
            return Err(IrError::BufferTooSmall);
        }
        for i in 0..count {
            let word = u16::from_le_bytes([payload[i * 2], payload[i * 2 + 1]]);
            raw_out[i] = IrSpan {
                mark: word & 0x8000 != 0,
                us: (word & 0x7FFF) as u32 * 10,
            };
        }
        return Ok(DecodedRecord::Raw10us {
            carrier_hz,
            span_count: count,
        });
    }
    let protocol = Protocol::from_kind(kind).ok_or(IrError::BadKind)?;
    if payload.len() != PARAM_PAYLOAD_LEN {
        return Err(IrError::BadLength);
    }
    let address = u16::from_le_bytes([payload[0], payload[1]]);
    let cmd_lo = payload[2] as u16;
    let flags = payload[3];
    if flags & 0xE0 != 0 {
        return Err(IrError::BadPayload);
    }
    let cmd_hi = (flags & 0x01) as u16;
    if cmd_hi != 0 && protocol != Protocol::Sharp {
        return Err(IrError::BadPayload);
    }
    let toggle = flags & 0x02 != 0;
    if toggle && !matches!(protocol, Protocol::Rc5 | Protocol::Rc6) {
        return Err(IrError::BadPayload);
    }
    let repeat = flags & 0x04 != 0;
    if repeat && protocol != Protocol::Nec {
        return Err(IrError::BadPayload);
    }
    let sirc_flag = (flags >> 3) & 0x03;
    let bits = if protocol == Protocol::Sirc {
        flag_to_sirc_bits(sirc_flag)?
    } else {
        if sirc_flag != 0 {
            return Err(IrError::BadPayload);
        }
        protocol.default_bits()
    };
    let mut code = IrCode::new(protocol, address, cmd_lo | (cmd_hi << 8));
    code.bits = bits;
    code.toggle = toggle;
    code.repeat = repeat;
    Ok(DecodedRecord::Code(code))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crc16_matches_standard_check_value() {
        assert_eq!(crc16_ccitt(b"123456789"), 0x29B1);
    }

    #[test]
    fn parametric_records_are_14_bytes_and_roundtrip() {
        let cases = [
            IrCode::new(Protocol::Nec, 0x04, 0x08),
            {
                let mut c = IrCode::new(Protocol::Nec, 0, 0);
                c.repeat = true;
                c
            },
            IrCode::new(Protocol::NecExt, 0x1234, 0xAB),
            {
                let mut c = IrCode::new(Protocol::Rc5, 0x12, 0x77);
                c.toggle = true;
                c
            },
            {
                let mut c = IrCode::new(Protocol::Rc6, 0x80, 0x5C);
                c.toggle = true;
                c
            },
            {
                let mut c = IrCode::new(Protocol::Sirc, 0x1A3B, 0x33);
                c.bits = 20;
                c
            },
            IrCode::new(Protocol::Samsung, 0x0707, 0x02),
            IrCode::new(Protocol::Sharp, 0x01, 0x12A),
        ];
        let mut buf = [0u8; 32];
        let mut raw = [IrSpan::mark(0); 4];
        for c in cases {
            let n = encode_code(&c, &mut buf).unwrap();
            assert_eq!(n, PARAM_RECORD_LEN);
            assert_eq!(&buf[0..2], b"IR");
            assert_eq!(buf[2], RECORD_VERSION);
            assert_eq!(
                decode_record(&buf[..n], &mut raw),
                Ok(DecodedRecord::Code(c))
            );
        }
    }

    #[test]
    fn crc_flip_and_header_errors_rejected() {
        let c = IrCode::new(Protocol::Nec, 0x04, 0x08);
        let mut buf = [0u8; 14];
        encode_code(&c, &mut buf).unwrap();
        let mut raw = [IrSpan::mark(0); 4];

        // Flip every single bit in the 14-byte record.
        for byte in 0..14 {
            for bit in 0..8 {
                let mut bad = buf;
                bad[byte] ^= 1 << bit;
                let res = decode_record(&bad, &mut raw);
                assert!(res.is_err(), "byte {byte} bit {bit} accepted");
            }
        }
        // Specific CRC flip.
        let mut bad_crc = buf;
        bad_crc[13] ^= 1;
        assert_eq!(decode_record(&bad_crc, &mut raw), Err(IrError::CrcMismatch));
        // Short buffer / wrong magic / wrong version.
        assert_eq!(decode_record(&buf[..13], &mut raw), Err(IrError::BadLength));
        let mut bad_magic = buf;
        bad_magic[0] = b'X';
        assert_eq!(decode_record(&bad_magic, &mut raw), Err(IrError::BadMagic));
        let mut bad_ver = buf;
        bad_ver[2] = 2;
        assert_eq!(decode_record(&bad_ver, &mut raw), Err(IrError::BadVersion));
    }

    #[test]
    fn raw10us_roundtrip_and_truncated_rejection() {
        let spans = [
            IrSpan::mark(9_000),
            IrSpan::space(4_500),
            IrSpan::mark(564),
            IrSpan::space(555),
        ];
        let mut buf = [0u8; 32];
        let n = encode_raw(38_000, &spans, &mut buf).unwrap();
        assert_eq!(n, 8 + 8 + 2);
        let mut out = [IrSpan::mark(0); 4];
        assert_eq!(
            decode_record(&buf[..n], &mut out),
            Ok(DecodedRecord::Raw10us {
                carrier_hz: 38_000,
                span_count: 4
            })
        );
        assert_eq!(out[0], IrSpan::mark(9_000));
        assert_eq!(out[1], IrSpan::space(4_500));
        assert_eq!(out[2], IrSpan::mark(560));
        assert_eq!(out[3], IrSpan::space(560));

        // Truncated raw record rejected.
        assert_eq!(
            decode_record(&buf[..n - 1], &mut out),
            Err(IrError::BadLength)
        );
        // Odd raw payload length rejected (with valid CRC).
        let mut odd = [0u8; 13];
        odd[0..2].copy_from_slice(b"IR");
        odd[2] = RECORD_VERSION;
        odd[3] = KIND_RAW_10US;
        odd[4..6].copy_from_slice(&380u16.to_le_bytes());
        odd[6..8].copy_from_slice(&3u16.to_le_bytes());
        finish_crc(13, &mut odd);
        assert_eq!(decode_record(&odd, &mut out), Err(IrError::BadLength));
        // Too-small output slice.
        assert_eq!(
            decode_record(&buf[..n], &mut out[..3]),
            Err(IrError::BufferTooSmall)
        );
        // Empty span list rejected.
        assert_eq!(encode_raw(38_000, &[], &mut buf), Err(IrError::InvalidArg));
    }

    #[test]
    fn reserved_flags_and_unknown_kind_rejected() {
        let mut buf = [0u8; 14];
        let mut raw = [IrSpan::mark(0); 2];
        // Unknown kind = 9 with valid CRC.
        buf[0..2].copy_from_slice(b"IR");
        buf[2] = RECORD_VERSION;
        buf[3] = 9;
        buf[4..6].copy_from_slice(&380u16.to_le_bytes());
        buf[6..8].copy_from_slice(&4u16.to_le_bytes());
        finish_crc(14, &mut buf);
        assert_eq!(decode_record(&buf, &mut raw), Err(IrError::BadKind));
        // Reserved flag bit on NEC.
        buf[3] = Protocol::Nec.kind();
        buf[11] = 0x20;
        finish_crc(14, &mut buf);
        assert_eq!(decode_record(&buf, &mut raw), Err(IrError::BadPayload));
    }
}
