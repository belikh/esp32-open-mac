//! Clean-room polling grant, report, sync, and cancel frame codec with CRC-16/CCITT-FALSE.

use crate::{MacAddr, TdmaError};

/// 2-byte magic header prefix (`"TD"`).
pub const POLL_MAGIC: [u8; 2] = [0x54, 0x44];
/// Wire format version byte.
pub const POLL_VERSION: u8 = 0x01;

const HEADER_LEN: usize = 4; // magic (2) + version (1) + frame_type (1)
const CRC_LEN: usize = 2;

const GRANT_BODY_LEN: usize = 25;
const REPORT_BODY_LEN: usize = 27;
const SYNC_BODY_LEN: usize = 28;
const CANCEL_BODY_LEN: usize = 15;

/// Poll frame subtype identifier.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PollFrameType {
    Grant = 0x01,
    Report = 0x02,
    Sync = 0x03,
    Cancel = 0x04,
}

impl PollFrameType {
    #[inline]
    pub const fn from_byte(b: u8) -> Option<Self> {
        match b {
            0x01 => Some(PollFrameType::Grant),
            0x02 => Some(PollFrameType::Report),
            0x03 => Some(PollFrameType::Sync),
            0x04 => Some(PollFrameType::Cancel),
            _ => None,
        }
    }
}

/// AP-to-station transmit opportunity grant.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PollGrant {
    pub seq: u16,
    pub superframe_id: u32,
    pub slot_index: u16,
    pub target_mac: MacAddr,
    pub start_offset_us: u32,
    pub tx_duration_us: u32,
    pub max_bytes: u16,
    pub flags: u8,
}

/// Station-to-AP queue depth and link telemetry report.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PollReport {
    pub seq: u16,
    pub superframe_id: u32,
    pub slot_index: u16,
    pub station_mac: MacAddr,
    pub queue_depth_bytes: u32,
    pub queue_packets: u16,
    pub rssi_dbm: i8,
    pub snr_db: i8,
    pub last_rx_delta_us: i32,
    pub flags: u8,
}

/// Superframe timing synchronisation announcement from the polling coordinator.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PollSync {
    pub seq: u16,
    pub superframe_id: u32,
    pub ap_timestamp_us: u64,
    pub superframe_duration_us: u32,
    pub slot_duration_us: u32,
    pub guard_time_us: u32,
    pub num_slots: u16,
}

/// Explicit revocation of a previously granted slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PollCancel {
    pub seq: u16,
    pub superframe_id: u32,
    pub slot_index: u16,
    pub target_mac: MacAddr,
    pub reason: u8,
}

/// Decoded TDMA poll control frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PollFrame {
    Grant(PollGrant),
    Report(PollReport),
    Sync(PollSync),
    Cancel(PollCancel),
}

/// Compute CRC-16/CCITT-FALSE (poly `0x1021`, init `0xFFFF`, no reflection, xorout `0x0000`).
pub fn crc16_ccitt(data: &[u8]) -> u16 {
    let mut crc: u16 = 0xFFFF;
    for &b in data {
        crc ^= (b as u16) << 8;
        for _ in 0..8 {
            if (crc & 0x8000) != 0 {
                crc = (crc << 1) ^ 0x1021;
            } else {
                crc <<= 1;
            }
        }
    }
    crc
}

/// Encode a [`PollFrame`] into `out` with big-endian fields and trailing CRC-16.
pub fn encode_poll_frame(frame: &PollFrame, out: &mut [u8]) -> Result<usize, TdmaError> {
    let (ftype, body_len) = match frame {
        PollFrame::Grant(_) => (PollFrameType::Grant, GRANT_BODY_LEN),
        PollFrame::Report(_) => (PollFrameType::Report, REPORT_BODY_LEN),
        PollFrame::Sync(_) => (PollFrameType::Sync, SYNC_BODY_LEN),
        PollFrame::Cancel(_) => (PollFrameType::Cancel, CANCEL_BODY_LEN),
    };
    let total = HEADER_LEN + body_len + CRC_LEN;
    let dst = out.get_mut(0..total).ok_or(TdmaError::BufferTooSmall)?;

    dst[0..2].copy_from_slice(&POLL_MAGIC);
    dst[2] = POLL_VERSION;
    dst[3] = ftype as u8;

    let body = &mut dst[HEADER_LEN..HEADER_LEN + body_len];
    match frame {
        PollFrame::Grant(g) => {
            body[0..2].copy_from_slice(&g.seq.to_be_bytes());
            body[2..6].copy_from_slice(&g.superframe_id.to_be_bytes());
            body[6..8].copy_from_slice(&g.slot_index.to_be_bytes());
            body[8..14].copy_from_slice(&g.target_mac);
            body[14..18].copy_from_slice(&g.start_offset_us.to_be_bytes());
            body[18..22].copy_from_slice(&g.tx_duration_us.to_be_bytes());
            body[22..24].copy_from_slice(&g.max_bytes.to_be_bytes());
            body[24] = g.flags;
        }
        PollFrame::Report(r) => {
            body[0..2].copy_from_slice(&r.seq.to_be_bytes());
            body[2..6].copy_from_slice(&r.superframe_id.to_be_bytes());
            body[6..8].copy_from_slice(&r.slot_index.to_be_bytes());
            body[8..14].copy_from_slice(&r.station_mac);
            body[14..18].copy_from_slice(&r.queue_depth_bytes.to_be_bytes());
            body[18..20].copy_from_slice(&r.queue_packets.to_be_bytes());
            body[20] = r.rssi_dbm as u8;
            body[21] = r.snr_db as u8;
            body[22..26].copy_from_slice(&r.last_rx_delta_us.to_be_bytes());
            body[26] = r.flags;
        }
        PollFrame::Sync(s) => {
            body[0..2].copy_from_slice(&s.seq.to_be_bytes());
            body[2..6].copy_from_slice(&s.superframe_id.to_be_bytes());
            body[6..14].copy_from_slice(&s.ap_timestamp_us.to_be_bytes());
            body[14..18].copy_from_slice(&s.superframe_duration_us.to_be_bytes());
            body[18..22].copy_from_slice(&s.slot_duration_us.to_be_bytes());
            body[22..26].copy_from_slice(&s.guard_time_us.to_be_bytes());
            body[26..28].copy_from_slice(&s.num_slots.to_be_bytes());
        }
        PollFrame::Cancel(c) => {
            body[0..2].copy_from_slice(&c.seq.to_be_bytes());
            body[2..6].copy_from_slice(&c.superframe_id.to_be_bytes());
            body[6..8].copy_from_slice(&c.slot_index.to_be_bytes());
            body[8..14].copy_from_slice(&c.target_mac);
            body[14] = c.reason;
        }
    }

    let crc = crc16_ccitt(&dst[0..HEADER_LEN + body_len]);
    dst[HEADER_LEN + body_len..total].copy_from_slice(&crc.to_be_bytes());
    Ok(total)
}

/// Parse and CRC-verify a [`PollFrame`] from raw bytes.
pub fn parse_poll_frame(bytes: &[u8]) -> Result<PollFrame, TdmaError> {
    let hdr = bytes.get(0..HEADER_LEN).ok_or(TdmaError::Truncated)?;
    if hdr[0..2] != POLL_MAGIC || hdr[2] != POLL_VERSION {
        return Err(TdmaError::InvalidPollHeader);
    }
    let ftype = PollFrameType::from_byte(hdr[3]).ok_or(TdmaError::UnknownPollFrameType)?;
    let body_len = match ftype {
        PollFrameType::Grant => GRANT_BODY_LEN,
        PollFrameType::Report => REPORT_BODY_LEN,
        PollFrameType::Sync => SYNC_BODY_LEN,
        PollFrameType::Cancel => CANCEL_BODY_LEN,
    };
    let expected_total = HEADER_LEN + body_len + CRC_LEN;
    let frame_bytes = bytes.get(0..expected_total).ok_or(TdmaError::Truncated)?;
    let crc_offset = HEADER_LEN + body_len;
    let expected_crc = u16::from_be_bytes([frame_bytes[crc_offset], frame_bytes[crc_offset + 1]]);
    let computed_crc = crc16_ccitt(&frame_bytes[0..crc_offset]);
    if expected_crc != computed_crc {
        return Err(TdmaError::CrcMismatch);
    }

    let body = &frame_bytes[HEADER_LEN..crc_offset];
    match ftype {
        PollFrameType::Grant => {
            let mut target_mac = [0u8; 6];
            target_mac.copy_from_slice(&body[8..14]);
            Ok(PollFrame::Grant(PollGrant {
                seq: u16::from_be_bytes([body[0], body[1]]),
                superframe_id: u32::from_be_bytes([body[2], body[3], body[4], body[5]]),
                slot_index: u16::from_be_bytes([body[6], body[7]]),
                target_mac,
                start_offset_us: u32::from_be_bytes([body[14], body[15], body[16], body[17]]),
                tx_duration_us: u32::from_be_bytes([body[18], body[19], body[20], body[21]]),
                max_bytes: u16::from_be_bytes([body[22], body[23]]),
                flags: body[24],
            }))
        }
        PollFrameType::Report => {
            let mut station_mac = [0u8; 6];
            station_mac.copy_from_slice(&body[8..14]);
            Ok(PollFrame::Report(PollReport {
                seq: u16::from_be_bytes([body[0], body[1]]),
                superframe_id: u32::from_be_bytes([body[2], body[3], body[4], body[5]]),
                slot_index: u16::from_be_bytes([body[6], body[7]]),
                station_mac,
                queue_depth_bytes: u32::from_be_bytes([body[14], body[15], body[16], body[17]]),
                queue_packets: u16::from_be_bytes([body[18], body[19]]),
                rssi_dbm: body[20] as i8,
                snr_db: body[21] as i8,
                last_rx_delta_us: i32::from_be_bytes([body[22], body[23], body[24], body[25]]),
                flags: body[26],
            }))
        }
        PollFrameType::Sync => Ok(PollFrame::Sync(PollSync {
            seq: u16::from_be_bytes([body[0], body[1]]),
            superframe_id: u32::from_be_bytes([body[2], body[3], body[4], body[5]]),
            ap_timestamp_us: u64::from_be_bytes([
                body[6], body[7], body[8], body[9], body[10], body[11], body[12], body[13],
            ]),
            superframe_duration_us: u32::from_be_bytes([body[14], body[15], body[16], body[17]]),
            slot_duration_us: u32::from_be_bytes([body[18], body[19], body[20], body[21]]),
            guard_time_us: u32::from_be_bytes([body[22], body[23], body[24], body[25]]),
            num_slots: u16::from_be_bytes([body[26], body[27]]),
        })),
        PollFrameType::Cancel => {
            let mut target_mac = [0u8; 6];
            target_mac.copy_from_slice(&body[8..14]);
            Ok(PollFrame::Cancel(PollCancel {
                seq: u16::from_be_bytes([body[0], body[1]]),
                superframe_id: u32::from_be_bytes([body[2], body[3], body[4], body[5]]),
                slot_index: u16::from_be_bytes([body[6], body[7]]),
                target_mac,
                reason: body[14],
            }))
        }
    }
}
