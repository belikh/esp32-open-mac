//! EnOcean ESP3 / ERP1 serial packet codec.
//!
//! Wire format:
//! - Byte `0`: sync byte `0x55`.
//! - Bytes `1..3`: `data_len` (big-endian `u16`).
//! - Byte `3`: `optional_len` (`u8`).
//! - Byte `4`: `packet_type` (`0x01` = Radio ERP1).
//! - Byte `5`: `CRC-8H` (polynomial `0x07`) over bytes `1..5`.
//! - `data_len` data bytes + `optional_len` optional bytes.
//! - Final byte: `CRC-8D` (polynomial `0x07`) over data + optional bytes.

use crate::{BuildingRfError, Result};

/// EnOcean ESP3 frame sync byte.
pub const ESP3_SYNC: u8 = 0x55;
/// EnOcean CRC-8 polynomial (`x^8 + x^2 + x + 1`).
pub const ENOCEAN_CRC8_POLY: u8 = 0x07;
/// ESP3 header length including sync and CRC-8H.
pub const ESP3_HEADER_LEN: usize = 6;

/// ESP3 packet type for Radio ERP1.
pub const PACKET_TYPE_RADIO_ERP1: u8 = 0x01;

/// ERP1 RORG for Repeated Switch Communication (RPS).
pub const RORG_RPS: u8 = 0xF6;
/// ERP1 RORG for 1-Byte Communication (1BS).
pub const RORG_1BS: u8 = 0xD5;
/// ERP1 RORG for 4-Byte Communication (4BS).
pub const RORG_4BS: u8 = 0xA5;

/// Computes CRC-8 with polynomial `0x07`, init `0x00`, non-reflected, xorout `0x00`.
pub fn crc8(data: &[u8]) -> u8 {
    let mut crc = 0u8;
    for &byte in data {
        crc ^= byte;
        for _ in 0..8 {
            if (crc & 0x80) != 0 {
                crc = (crc << 1) ^ ENOCEAN_CRC8_POLY;
            } else {
                crc <<= 1;
            }
        }
    }
    crc
}

/// Zero-copy view of a validated ESP3 serial packet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Esp3Packet<'a> {
    pub packet_type: u8,
    pub data: &'a [u8],
    pub optional: &'a [u8],
}

/// Decodes and CRC-validates an ESP3 serial packet from `raw`.
///
/// Returns `(packet, total_bytes_consumed)` so callers can advance through a stream.
pub fn decode_esp3_packet(raw: &[u8]) -> Result<(Esp3Packet<'_>, usize)> {
    if raw.len() < ESP3_HEADER_LEN + 1 {
        return Err(BuildingRfError::Truncated);
    }
    if raw[0] != ESP3_SYNC {
        return Err(BuildingRfError::BadSync);
    }
    if crc8(&raw[1..5]) != raw[5] {
        return Err(BuildingRfError::ChecksumMismatch);
    }

    let data_len = u16::from_be_bytes([raw[1], raw[2]]) as usize;
    let optional_len = raw[3] as usize;
    let packet_type = raw[4];

    let payload_len = data_len
        .checked_add(optional_len)
        .ok_or(BuildingRfError::InvalidLength)?;
    let total_len = ESP3_HEADER_LEN
        .checked_add(payload_len)
        .and_then(|v| v.checked_add(1))
        .ok_or(BuildingRfError::InvalidLength)?;
    if raw.len() < total_len {
        return Err(BuildingRfError::Truncated);
    }

    let payload = &raw[ESP3_HEADER_LEN..ESP3_HEADER_LEN + payload_len];
    let crc_d = raw[total_len - 1];
    if crc8(payload) != crc_d {
        return Err(BuildingRfError::ChecksumMismatch);
    }

    Ok((
        Esp3Packet {
            packet_type,
            data: &payload[..data_len],
            optional: &payload[data_len..],
        },
        total_len,
    ))
}

/// Encodes an ESP3 serial packet into `out`, returning bytes written.
pub fn encode_esp3_packet(
    packet_type: u8,
    data: &[u8],
    optional: &[u8],
    out: &mut [u8],
) -> Result<usize> {
    let data_len = u16::try_from(data.len()).map_err(|_| BuildingRfError::InvalidLength)?;
    let opt_len = u8::try_from(optional.len()).map_err(|_| BuildingRfError::InvalidLength)?;
    let total_len = ESP3_HEADER_LEN
        .checked_add(data.len())
        .and_then(|v| v.checked_add(optional.len()))
        .and_then(|v| v.checked_add(1))
        .ok_or(BuildingRfError::InvalidLength)?;
    if out.len() < total_len {
        return Err(BuildingRfError::BufferTooSmall);
    }

    let dl = data_len.to_be_bytes();
    out[0] = ESP3_SYNC;
    out[1] = dl[0];
    out[2] = dl[1];
    out[3] = opt_len;
    out[4] = packet_type;
    out[5] = crc8(&out[1..5]);

    let d_end = ESP3_HEADER_LEN + data.len();
    let p_end = d_end + optional.len();
    out[ESP3_HEADER_LEN..d_end].copy_from_slice(data);
    out[d_end..p_end].copy_from_slice(optional);
    out[p_end] = crc8(&out[ESP3_HEADER_LEN..p_end]);

    Ok(total_len)
}

/// Parsed ERP1 radio optional metadata (7 bytes when present).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Erp1Optional {
    pub sub_tel_num: u8,
    pub destination_id: u32,
    pub rssi_dbm_neg: u8,
    pub security_level: u8,
}

impl Erp1Optional {
    /// Decodes the standard 7-byte ERP1 optional data block.
    pub fn parse(optional: &[u8]) -> Result<Self> {
        if optional.len() < 7 {
            return Err(BuildingRfError::Truncated);
        }
        Ok(Self {
            sub_tel_num: optional[0],
            destination_id: u32::from_be_bytes([
                optional[1],
                optional[2],
                optional[3],
                optional[4],
            ]),
            rssi_dbm_neg: optional[5],
            security_level: optional[6],
        })
    }
}

/// Decoded payload for supported EnOcean ERP1 RORG types.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Erp1Payload {
    /// RPS (`0xF6`): 1 data byte (`T21`/`NU` encoded in `status`).
    Rps { data: u8 },
    /// 1BS (`0xD5`): 1 data byte (`learn_bit = (data & 0x08) == 0`).
    OneBs { data: u8, learn: bool },
    /// 4BS (`0xA5`): 4 data bytes `[DB3, DB2, DB1, DB0]` (`learn = (DB0 & 0x08) == 0`).
    FourBs { data: [u8; 4], learn: bool },
}

/// Decoded EnOcean ERP1 telegram.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Erp1Telegram {
    pub rorg: u8,
    pub payload: Erp1Payload,
    pub sender_id: u32,
    pub status: u8,
}

/// Decodes an ERP1 radio data payload (`RPS`, `1BS`, or `4BS`).
pub fn decode_erp1(data: &[u8]) -> Result<Erp1Telegram> {
    let Some(&rorg) = data.first() else {
        return Err(BuildingRfError::Truncated);
    };

    match rorg {
        RORG_RPS => {
            if data.len() != 7 {
                return Err(BuildingRfError::InvalidLength);
            }
            Ok(Erp1Telegram {
                rorg,
                payload: Erp1Payload::Rps { data: data[1] },
                sender_id: u32::from_be_bytes([data[2], data[3], data[4], data[5]]),
                status: data[6],
            })
        }
        RORG_1BS => {
            if data.len() != 7 {
                return Err(BuildingRfError::InvalidLength);
            }
            let d = data[1];
            Ok(Erp1Telegram {
                rorg,
                payload: Erp1Payload::OneBs {
                    data: d,
                    learn: (d & 0x08) == 0,
                },
                sender_id: u32::from_be_bytes([data[2], data[3], data[4], data[5]]),
                status: data[6],
            })
        }
        RORG_4BS => {
            if data.len() != 10 {
                return Err(BuildingRfError::InvalidLength);
            }
            let db = [data[1], data[2], data[3], data[4]];
            Ok(Erp1Telegram {
                rorg,
                payload: Erp1Payload::FourBs {
                    data: db,
                    learn: (db[3] & 0x08) == 0,
                },
                sender_id: u32::from_be_bytes([data[5], data[6], data[7], data[8]]),
                status: data[9],
            })
        }
        _ => Err(BuildingRfError::UnsupportedType),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crc8_matches_standard_check_vector() {
        // CRC-8/SMBUS (poly 0x07, init 0x00) for "123456789" is 0xF4.
        assert_eq!(crc8(b"123456789"), 0xF4);
    }

    #[test]
    fn esp3_round_trip_and_erp1_rps_1bs_4bs() {
        let mut buf = [0u8; 32];
        let opt = [0x01, 0xFF, 0xFF, 0xFF, 0xFF, 0x45, 0x00];

        // RPS
        let rps = [RORG_RPS, 0x50, 0x00, 0x11, 0x22, 0x33, 0x30];
        let n = encode_esp3_packet(PACKET_TYPE_RADIO_ERP1, &rps, &opt, &mut buf).unwrap();
        let (pkt, consumed) = decode_esp3_packet(&buf[..n]).unwrap();
        assert_eq!(consumed, n);
        assert_eq!(pkt.packet_type, PACKET_TYPE_RADIO_ERP1);
        let parsed = decode_erp1(pkt.data).unwrap();
        assert_eq!(parsed.payload, Erp1Payload::Rps { data: 0x50 });
        assert_eq!(parsed.sender_id, 0x0011_2233);
        assert_eq!(parsed.status, 0x30);
        let meta = Erp1Optional::parse(pkt.optional).unwrap();
        assert_eq!(meta.destination_id, 0xFFFF_FFFF);
        assert_eq!(meta.rssi_dbm_neg, 0x45);

        // 1BS (normal data, learn bit = 1 -> learn = false)
        let onebs = [RORG_1BS, 0x09, 0x01, 0x02, 0x03, 0x04, 0x00];
        let t1 = decode_erp1(&onebs).unwrap();
        assert_eq!(
            t1.payload,
            Erp1Payload::OneBs {
                data: 0x09,
                learn: false
            }
        );

        // 4BS (learn telegram, DB0 bit 3 = 0 -> learn = true)
        let fourbs = [
            RORG_4BS, 0x00, 0x00, 0x7F, 0x00, 0xAA, 0xBB, 0xCC, 0xDD, 0x00,
        ];
        let t4 = decode_erp1(&fourbs).unwrap();
        assert_eq!(
            t4.payload,
            Erp1Payload::FourBs {
                data: [0x00, 0x00, 0x7F, 0x00],
                learn: true,
            }
        );
        assert_eq!(t4.sender_id, 0xAABB_CCDD);
    }

    #[test]
    fn rejects_bad_sync_crc_and_unknown_rorg() {
        let mut buf = [0u8; 32];
        let rps = [RORG_RPS, 0x10, 0x00, 0x00, 0x00, 0x01, 0x20];
        let n = encode_esp3_packet(PACKET_TYPE_RADIO_ERP1, &rps, &[], &mut buf).unwrap();

        buf[0] = 0xAA;
        assert_eq!(decode_esp3_packet(&buf[..n]), Err(BuildingRfError::BadSync));
        buf[0] = ESP3_SYNC;

        buf[5] ^= 0x01;
        assert_eq!(
            decode_esp3_packet(&buf[..n]),
            Err(BuildingRfError::ChecksumMismatch)
        );
        buf[5] ^= 0x01;

        buf[n - 1] ^= 0x80;
        assert_eq!(
            decode_esp3_packet(&buf[..n]),
            Err(BuildingRfError::ChecksumMismatch)
        );

        assert_eq!(
            decode_erp1(&[0xD2, 0x00, 0x01]),
            Err(BuildingRfError::UnsupportedType)
        );
    }
}
