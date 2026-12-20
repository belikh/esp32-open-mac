//! Clean-room ELRS-style Over-The-Air (OTA) packet codecs and CRC verification.
//!
//! Frame layouts:
//! - Byte 0 holds `(crc14_hi << 2) | (packet_type & 0x03)` (6 upper CRC-14 bits + 2-bit type).
//! - Final byte holds `crc14_lo` (8 lower CRC-14 bits).
//! - `CRC-14` (`0x2E57` polynomial, seeded by UID-derived initialiser) covers the 2-bit type
//!   (masked `0x03`) plus all payload bytes.
//! - `Telemetry` and reassembled `MspData` payloads are additionally verified with DVB-S2 `CRC-8`
//!   (`0xD5` polynomial).

use crate::{ElrsError, ElrsResult};

/// Wire length of a 10-bit packed `RcData` OTA frame.
pub const OTA_RC_10BIT_LEN: usize = 8;
/// Wire length of an 11-bit packed `RcData` OTA frame.
pub const OTA_RC_11BIT_LEN: usize = 9;
/// Wire length of a `Sync` OTA frame.
pub const OTA_SYNC_LEN: usize = 8;
/// Wire length of a chunked `MspData` OTA frame.
pub const OTA_MSP_DATA_LEN: usize = 8;
/// Wire length of a `Telemetry` link-stats OTA frame (includes inner CRC-8).
pub const OTA_TELEMETRY_LEN: usize = 11;
/// Maximum reassembled MSP payload size (bytes, excluding trailing CRC-8).
pub const MSP_MAX_PAYLOAD: usize = 60;

const PKT_TYPE_RC: u8 = 0b00;
const PKT_TYPE_SYNC: u8 = 0b01;
const PKT_TYPE_MSP: u8 = 0b10;
const PKT_TYPE_TLM: u8 = 0b11;

const CRC14_POLY: u16 = 0x2E57;
const CRC8_POLY: u8 = 0xD5;
const CRC16_POLY: u16 = 0x1021;

/// Packed 4-channel primary stick data plus switch bits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RcData {
    /// Channels 0..=3: `0..=1023` when `high_res == false`, `0..=2047` when `high_res == true`.
    pub ch: [u16; 4],
    /// Eight switch / auxiliary bits (bit 0 conventionally represents arming state).
    pub switch_bits: u8,
    /// `false` selects 4×10-bit packing (8 bytes); `true` selects 4×11-bit packing (9 bytes).
    pub high_res: bool,
}

/// Synchronisation packet advertising UID hash, FHSS slot, nonce, and rate index.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SyncData {
    pub fhss_index: u8,
    pub nonce: u8,
    pub rate_index: u8,
    pub uid_hash: [u8; 3],
}

/// Single chunk of an MSP transfer (up to 5 payload bytes per OTA frame).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MspChunk {
    pub package_index: u8,
    pub is_last: bool,
    pub valid_len: u8,
    pub data: [u8; 5],
}

/// Downlink/uplink RF link statistics telemetry payload.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TelemetryStats {
    pub uplink_rssi_dbm: i8,
    pub uplink_lq: u8,
    pub uplink_snr_db: i8,
    pub downlink_rssi_dbm: i8,
    pub downlink_lq: u8,
    pub downlink_snr_db: i8,
    pub tx_power_mw: u16,
}

/// Decoded or encodable ELRS-style OTA packet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OtaPacket {
    RcData(RcData),
    Sync(SyncData),
    MspData(MspChunk),
    Telemetry(TelemetryStats),
}

/// Computes ELRS-style 14-bit CRC using polynomial `0x2E57` (initial value `0`).
#[inline]
pub fn crc14(data: &[u8]) -> u16 {
    crc14_with_init(data, 0)
}

/// Computes 14-bit CRC (`0x2E57`) seeded with `init & 0x3FFF` (UID-bound verification).
pub fn crc14_with_init(data: &[u8], init: u16) -> u16 {
    let mut crc = init & 0x3FFF;
    for &byte in data {
        crc ^= (byte as u16) << 6;
        for _ in 0..8 {
            if crc & 0x2000 != 0 {
                crc = ((crc << 1) ^ CRC14_POLY) & 0x3FFF;
            } else {
                crc = (crc << 1) & 0x3FFF;
            }
        }
    }
    crc & 0x3FFF
}

/// Computes DVB-S2 8-bit CRC using polynomial `0xD5`.
pub fn crc8_dvb_s2(data: &[u8]) -> u8 {
    let mut crc = 0u8;
    for &byte in data {
        crc ^= byte;
        for _ in 0..8 {
            if crc & 0x80 != 0 {
                crc = (crc << 1) ^ CRC8_POLY;
            } else {
                crc <<= 1;
            }
        }
    }
    crc
}

/// Computes CCITT CRC-16 (`0x1021`, initial value `0x0000`) for PHY payload integrity.
pub fn crc16_ccitt(data: &[u8]) -> u16 {
    let mut crc = 0u16;
    for &byte in data {
        crc ^= (byte as u16) << 8;
        for _ in 0..8 {
            if crc & 0x8000 != 0 {
                crc = (crc << 1) ^ CRC16_POLY;
            } else {
                crc <<= 1;
            }
        }
    }
    crc
}

/// Derives a deterministic 14-bit CRC initialiser from a 6-byte binding UID.
pub fn uid_crc_init(uid: &[u8; 6]) -> u16 {
    crc14_with_init(uid, 0x1A5B)
}

/// Derives a compact 3-byte hash of a 6-byte binding UID for `Sync` verification.
pub fn uid_hash3(uid: &[u8; 6]) -> [u8; 3] {
    let c16 = crc16_ccitt(uid);
    let c8 = crc8_dvb_s2(uid);
    [(c16 >> 8) as u8, c16 as u8, c8]
}

impl OtaPacket {
    /// Returns the encoded wire length in bytes for this packet.
    pub const fn encoded_len(&self) -> usize {
        match self {
            Self::RcData(rc) => {
                if rc.high_res {
                    OTA_RC_11BIT_LEN
                } else {
                    OTA_RC_10BIT_LEN
                }
            }
            Self::Sync(_) => OTA_SYNC_LEN,
            Self::MspData(_) => OTA_MSP_DATA_LEN,
            Self::Telemetry(_) => OTA_TELEMETRY_LEN,
        }
    }

    /// Encodes this packet into `out` protected by UID-seeded `CRC-14` (and `CRC-8` on telemetry).
    pub fn encode(&self, uid_crc: u16, out: &mut [u8]) -> ElrsResult<usize> {
        let len = self.encoded_len();
        if out.len() < len {
            return Err(ElrsError::BufferTooSmall);
        }
        let pkt_type = match *self {
            Self::RcData(rc) => {
                if rc.high_res {
                    for ch in rc.ch {
                        if ch > 2047 {
                            return Err(ElrsError::InvalidArg);
                        }
                    }
                    out[0] = PKT_TYPE_RC;
                    let packed: u64 = (rc.ch[0] as u64)
                        | ((rc.ch[1] as u64) << 11)
                        | ((rc.ch[2] as u64) << 22)
                        | ((rc.ch[3] as u64) << 33)
                        | ((rc.switch_bits as u64) << 44);
                    let bytes = packed.to_le_bytes();
                    out[1..8].copy_from_slice(&bytes[..7]);
                } else {
                    for ch in rc.ch {
                        if ch > 1023 {
                            return Err(ElrsError::InvalidArg);
                        }
                    }
                    out[0] = PKT_TYPE_RC;
                    let packed: u64 = (rc.ch[0] as u64)
                        | ((rc.ch[1] as u64) << 10)
                        | ((rc.ch[2] as u64) << 20)
                        | ((rc.ch[3] as u64) << 30)
                        | ((rc.switch_bits as u64) << 40);
                    let bytes = packed.to_le_bytes();
                    out[1..7].copy_from_slice(&bytes[..6]);
                }
                PKT_TYPE_RC
            }
            Self::Sync(sync) => {
                out[0] = PKT_TYPE_SYNC;
                out[1] = sync.fhss_index;
                out[2] = sync.nonce;
                out[3] = sync.rate_index;
                out[4..7].copy_from_slice(&sync.uid_hash);
                PKT_TYPE_SYNC
            }
            Self::MspData(msp) => {
                if msp.package_index > 0x0F || msp.valid_len > 5 {
                    return Err(ElrsError::InvalidArg);
                }
                out[0] = PKT_TYPE_MSP;
                out[1] = ((msp.is_last as u8) << 7)
                    | ((msp.valid_len & 0x07) << 4)
                    | (msp.package_index & 0x0F);
                out[2..7].copy_from_slice(&msp.data);
                PKT_TYPE_MSP
            }
            Self::Telemetry(tlm) => {
                out[0] = PKT_TYPE_TLM;
                out[1] = tlm.uplink_rssi_dbm as u8;
                out[2] = tlm.uplink_lq;
                out[3] = tlm.uplink_snr_db as u8;
                out[4] = tlm.downlink_rssi_dbm as u8;
                out[5] = tlm.downlink_lq;
                out[6] = tlm.downlink_snr_db as u8;
                let pwr = tlm.tx_power_mw.to_le_bytes();
                out[7] = pwr[0];
                out[8] = pwr[1];
                out[9] = crc8_dvb_s2(&out[1..9]);
                PKT_TYPE_TLM
            }
        };

        let crc = crc14_with_init(&out[..len - 1], uid_crc);
        out[0] = pkt_type | (((crc >> 8) as u8 & 0x3F) << 2);
        out[len - 1] = crc as u8;
        Ok(len)
    }

    /// Decodes an OTA frame from `buf`, verifying `CRC-14` (`0x2E57`) and inner `CRC-8` (`0xD5`).
    pub fn decode(buf: &[u8], uid_crc: u16) -> ElrsResult<Self> {
        if buf.len() < 8 {
            return Err(ElrsError::BufferTooShort);
        }
        let pkt_type = buf[0] & 0x03;
        let expected_len = match pkt_type {
            PKT_TYPE_RC => {
                if buf.len() == OTA_RC_10BIT_LEN || buf.len() == OTA_RC_11BIT_LEN {
                    buf.len()
                } else {
                    return Err(ElrsError::InvalidArg);
                }
            }
            PKT_TYPE_SYNC => OTA_SYNC_LEN,
            PKT_TYPE_MSP => OTA_MSP_DATA_LEN,
            PKT_TYPE_TLM => OTA_TELEMETRY_LEN,
            _ => return Err(ElrsError::InvalidArg),
        };
        if buf.len() != expected_len {
            return Err(ElrsError::BufferTooShort);
        }

        let rx_crc = (((buf[0] >> 2) as u16) << 8) | (buf[expected_len - 1] as u16);
        let mut check_buf = [0u8; OTA_TELEMETRY_LEN];
        check_buf[0] = pkt_type;
        check_buf[1..expected_len - 1].copy_from_slice(&buf[1..expected_len - 1]);
        let calc_crc = crc14_with_init(&check_buf[..expected_len - 1], uid_crc);
        if calc_crc != rx_crc {
            return Err(ElrsError::CrcMismatch);
        }

        match pkt_type {
            PKT_TYPE_RC => {
                if expected_len == OTA_RC_10BIT_LEN {
                    let mut raw = [0u8; 8];
                    raw[..6].copy_from_slice(&buf[1..7]);
                    let packed = u64::from_le_bytes(raw);
                    Ok(Self::RcData(RcData {
                        ch: [
                            (packed & 0x03FF) as u16,
                            ((packed >> 10) & 0x03FF) as u16,
                            ((packed >> 20) & 0x03FF) as u16,
                            ((packed >> 30) & 0x03FF) as u16,
                        ],
                        switch_bits: ((packed >> 40) & 0xFF) as u8,
                        high_res: false,
                    }))
                } else {
                    let mut raw = [0u8; 8];
                    raw[..7].copy_from_slice(&buf[1..8]);
                    let packed = u64::from_le_bytes(raw);
                    Ok(Self::RcData(RcData {
                        ch: [
                            (packed & 0x07FF) as u16,
                            ((packed >> 11) & 0x07FF) as u16,
                            ((packed >> 22) & 0x07FF) as u16,
                            ((packed >> 33) & 0x07FF) as u16,
                        ],
                        switch_bits: ((packed >> 44) & 0xFF) as u8,
                        high_res: true,
                    }))
                }
            }
            PKT_TYPE_SYNC => Ok(Self::Sync(SyncData {
                fhss_index: buf[1],
                nonce: buf[2],
                rate_index: buf[3],
                uid_hash: [buf[4], buf[5], buf[6]],
            })),
            PKT_TYPE_MSP => {
                let hdr = buf[1];
                let valid_len = (hdr >> 4) & 0x07;
                if valid_len > 5 {
                    return Err(ElrsError::InvalidArg);
                }
                Ok(Self::MspData(MspChunk {
                    package_index: hdr & 0x0F,
                    is_last: (hdr & 0x80) != 0,
                    valid_len,
                    data: [buf[2], buf[3], buf[4], buf[5], buf[6]],
                }))
            }
            PKT_TYPE_TLM => {
                if crc8_dvb_s2(&buf[1..9]) != buf[9] {
                    return Err(ElrsError::CrcMismatch);
                }
                Ok(Self::Telemetry(TelemetryStats {
                    uplink_rssi_dbm: buf[1] as i8,
                    uplink_lq: buf[2],
                    uplink_snr_db: buf[3] as i8,
                    downlink_rssi_dbm: buf[4] as i8,
                    downlink_lq: buf[5],
                    downlink_snr_db: buf[6] as i8,
                    tx_power_mw: u16::from_le_bytes([buf[7], buf[8]]),
                }))
            }
            _ => unreachable!(),
        }
    }
}

/// Fixed-capacity reassembler for chunked `MspData` payloads protected by trailing `CRC-8`.
#[derive(Clone, Debug)]
pub struct MspReassembler {
    buf: [u8; MSP_MAX_PAYLOAD + 1],
    len: usize,
    next_index: u8,
    active: bool,
}

impl Default for MspReassembler {
    fn default() -> Self {
        Self::new()
    }
}

impl MspReassembler {
    pub const fn new() -> Self {
        Self {
            buf: [0; MSP_MAX_PAYLOAD + 1],
            len: 0,
            next_index: 0,
            active: false,
        }
    }

    /// Clears any in-progress MSP transfer.
    pub fn reset(&mut self) {
        self.len = 0;
        self.next_index = 0;
        self.active = false;
    }

    /// Feeds one [`MspChunk`]. Returns `Ok(Some(len))` when a complete CRC-8-verified message
    /// arrives; read its bytes via [`Self::payload`].
    pub fn push(&mut self, chunk: &MspChunk) -> ElrsResult<Option<usize>> {
        if chunk.valid_len > 5 {
            self.reset();
            return Err(ElrsError::InvalidArg);
        }
        if chunk.package_index == 0 {
            self.reset();
            self.active = true;
        } else if !self.active || chunk.package_index != self.next_index {
            self.reset();
            return Err(ElrsError::InvalidState);
        }
        let n = chunk.valid_len as usize;
        if self.len + n > self.buf.len() {
            self.reset();
            return Err(ElrsError::BufferTooSmall);
        }
        self.buf[self.len..self.len + n].copy_from_slice(&chunk.data[..n]);
        self.len += n;
        self.next_index = self.next_index.wrapping_add(1);

        if chunk.is_last {
            self.active = false;
            if self.len == 0 {
                return Err(ElrsError::BufferTooShort);
            }
            let payload_len = self.len - 1;
            let calc = crc8_dvb_s2(&self.buf[..payload_len]);
            if calc != self.buf[payload_len] {
                self.reset();
                return Err(ElrsError::CrcMismatch);
            }
            self.len = payload_len;
            return Ok(Some(payload_len));
        }
        Ok(None)
    }

    /// Returns the last completed MSP payload (without trailing CRC-8).
    #[inline]
    pub fn payload(&self) -> &[u8] {
        &self.buf[..self.len]
    }
}

/// Splits an MSP message (plus trailing DVB-S2 `CRC-8`) into 5-byte [`MspChunk`] packets.
#[cfg(any(test, feature = "tx-lab"))]
pub struct MspChunkEncoder;

#[cfg(any(test, feature = "tx-lab"))]
impl MspChunkEncoder {
    /// Encodes `payload` + trailing `CRC-8` into `out_chunks`, returning chunk count.
    pub fn split(payload: &[u8], out_chunks: &mut [MspChunk]) -> ElrsResult<usize> {
        if payload.len() > MSP_MAX_PAYLOAD {
            return Err(ElrsError::BufferTooSmall);
        }
        let mut raw = [0u8; MSP_MAX_PAYLOAD + 1];
        raw[..payload.len()].copy_from_slice(payload);
        raw[payload.len()] = crc8_dvb_s2(payload);
        let total = payload.len() + 1;
        let num_chunks = (total + 4) / 5;
        if num_chunks > 16 || out_chunks.len() < num_chunks {
            return Err(ElrsError::BufferTooSmall);
        }

        for idx in 0..num_chunks {
            let start = idx * 5;
            let n = (total - start).min(5);
            let mut data = [0u8; 5];
            data[..n].copy_from_slice(&raw[start..start + n]);
            out_chunks[idx] = MspChunk {
                package_index: idx as u8,
                is_last: idx + 1 == num_chunks,
                valid_len: n as u8,
                data,
            };
        }
        Ok(num_chunks)
    }
}
