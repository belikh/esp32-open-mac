//! ASTM F3411-22a OpenDroneID message parsers (`0x0..=0xF`) and multi-page `AuthAssembler`.

#[cfg(feature = "alloc")]
use alloc::vec::Vec;

use crate::{
    DroneIdError, ODID_AUTH_PAGE0_DATA_SIZE, ODID_AUTH_PAGE_DATA_SIZE, ODID_MAX_AUTH_DATA_SIZE,
    ODID_MAX_AUTH_PAGES, ODID_MAX_PACK_MESSAGES, ODID_MESSAGE_SIZE,
};

pub const MSG_TYPE_BASIC_ID: u8 = 0x0;
pub const MSG_TYPE_LOCATION: u8 = 0x1;
pub const MSG_TYPE_AUTH: u8 = 0x2;
pub const MSG_TYPE_SELF_ID: u8 = 0x3;
pub const MSG_TYPE_SYSTEM: u8 = 0x4;
pub const MSG_TYPE_OPERATOR_ID: u8 = 0x5;
pub const MSG_TYPE_MESSAGE_PACK: u8 = 0xF;

#[inline]
fn read_u16_le(b: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([b[off], b[off + 1]])
}

#[inline]
fn read_i32_le(b: &[u8], off: usize) -> i32 {
    i32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

#[inline]
fn read_u32_le(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

/// Basic ID message (`0x0`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BasicIdMessage {
    pub proto_version: u8,
    pub id_type: u8,
    pub ua_type: u8,
    pub uas_id: [u8; 20],
}

/// Location / Vector message (`0x1`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LocationMessage {
    pub proto_version: u8,
    pub status: u8,
    pub height_type: u8,
    pub ew_dir: u8,
    pub speed_mult: u8,
    pub track_direction_raw: u8,
    pub speed_raw: u8,
    pub vert_speed_raw: i8,
    pub lat_e7: i32,
    pub lon_e7: i32,
    pub pressure_alt_raw: u16,
    pub geodetic_alt_raw: u16,
    pub height_raw: u16,
    pub horiz_accuracy: u8,
    pub vert_accuracy: u8,
    pub baro_accuracy: u8,
    pub speed_accuracy: u8,
    pub timestamp_raw: u16,
    pub timestamp_accuracy: u8,
}

impl LocationMessage {
    #[inline]
    pub fn pressure_alt_m(&self) -> f32 {
        (self.pressure_alt_raw as f32) * 0.5 - 1000.0
    }

    #[inline]
    pub fn geodetic_alt_m(&self) -> f32 {
        (self.geodetic_alt_raw as f32) * 0.5 - 1000.0
    }

    #[inline]
    pub fn height_m(&self) -> f32 {
        (self.height_raw as f32) * 0.5 - 1000.0
    }

    #[inline]
    pub fn track_deg(&self) -> u16 {
        self.track_direction_raw as u16 + if self.ew_dir != 0 { 180 } else { 0 }
    }

    #[inline]
    pub fn speed_mps(&self) -> f32 {
        if self.speed_mult == 0 {
            (self.speed_raw as f32) * 0.25
        } else {
            (self.speed_raw as f32) * 0.75 + 255.0 * 0.25
        }
    }

    #[inline]
    pub fn vert_speed_mps(&self) -> f32 {
        (self.vert_speed_raw as f32) * 0.5
    }

    /// Timestamp in seconds past the hour (`0.1 s` resolution), or `None` when marked invalid.
    #[inline]
    pub fn timestamp_s(&self) -> Option<f32> {
        if self.timestamp_raw == 0xFFFF {
            None
        } else {
            Some((self.timestamp_raw as f32) * 0.1)
        }
    }
}

/// Authentication message page payload (`0x2`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuthPageData {
    Page0 {
        last_page_index: u8,
        length: u8,
        timestamp: u32,
        data: [u8; ODID_AUTH_PAGE0_DATA_SIZE],
    },
    Continuation {
        data: [u8; ODID_AUTH_PAGE_DATA_SIZE],
    },
}

/// Authentication message (`0x2`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AuthMessage {
    pub proto_version: u8,
    pub auth_type: u8,
    pub page_number: u8,
    pub page: AuthPageData,
}

/// Self-ID message (`0x3`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SelfIdMessage {
    pub proto_version: u8,
    pub description_type: u8,
    pub description: [u8; 23],
}

/// System message (`0x4`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SystemMessage {
    pub proto_version: u8,
    pub operator_location_type: u8,
    pub classification_type: u8,
    pub operator_lat_e7: i32,
    pub operator_lon_e7: i32,
    pub area_count: u16,
    pub area_radius_m: u16,
    pub area_ceiling_raw: u16,
    pub area_floor_raw: u16,
    pub category_eu: u8,
    pub class_eu: u8,
    pub operator_alt_geo_raw: u16,
    pub timestamp: u32,
}

impl SystemMessage {
    #[inline]
    pub fn area_ceiling_m(&self) -> f32 {
        (self.area_ceiling_raw as f32) * 0.5 - 1000.0
    }

    #[inline]
    pub fn area_floor_m(&self) -> f32 {
        (self.area_floor_raw as f32) * 0.5 - 1000.0
    }

    #[inline]
    pub fn operator_alt_geo_m(&self) -> f32 {
        (self.operator_alt_geo_raw as f32) * 0.5 - 1000.0
    }
}

/// Operator ID message (`0x5`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OperatorIdMessage {
    pub proto_version: u8,
    pub operator_id_type: u8,
    pub operator_id: [u8; 20],
}

/// Parsed single 25-byte OpenDroneID message (never `0xF`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OdidMessage {
    BasicId(BasicIdMessage),
    Location(LocationMessage),
    Auth(AuthMessage),
    SelfId(SelfIdMessage),
    System(SystemMessage),
    OperatorId(OperatorIdMessage),
    Reserved { msg_type: u8, raw: [u8; 24] },
}

/// Parse a single 25-byte ASTM F3411-22a message.
///
/// Explicitly rejects `0xF` (MessagePack) with `DroneIdError::NestedMessagePack` so
/// MessagePack decoding can never recurse.
pub fn parse_single_message(buf: &[u8]) -> Result<OdidMessage, DroneIdError> {
    if buf.len() < ODID_MESSAGE_SIZE {
        return Err(DroneIdError::Truncated);
    }
    let b = &buf[..ODID_MESSAGE_SIZE];
    let msg_type = b[0] >> 4;
    let proto_version = b[0] & 0x0F;

    match msg_type {
        MSG_TYPE_BASIC_ID => {
            let mut uas_id = [0u8; 20];
            uas_id.copy_from_slice(&b[2..22]);
            Ok(OdidMessage::BasicId(BasicIdMessage {
                proto_version,
                id_type: b[1] >> 4,
                ua_type: b[1] & 0x0F,
                uas_id,
            }))
        }
        MSG_TYPE_LOCATION => Ok(OdidMessage::Location(LocationMessage {
            proto_version,
            status: b[1] >> 4,
            height_type: (b[1] >> 2) & 0x01,
            ew_dir: (b[1] >> 1) & 0x01,
            speed_mult: b[1] & 0x01,
            track_direction_raw: b[2],
            speed_raw: b[3],
            vert_speed_raw: b[4] as i8,
            lat_e7: read_i32_le(b, 5),
            lon_e7: read_i32_le(b, 9),
            pressure_alt_raw: read_u16_le(b, 13),
            geodetic_alt_raw: read_u16_le(b, 15),
            height_raw: read_u16_le(b, 17),
            horiz_accuracy: b[19] & 0x0F,
            vert_accuracy: b[19] >> 4,
            speed_accuracy: b[20] & 0x0F,
            baro_accuracy: b[20] >> 4,
            timestamp_raw: read_u16_le(b, 21),
            timestamp_accuracy: b[23] & 0x0F,
        })),
        MSG_TYPE_AUTH => {
            let auth_type = b[1] >> 4;
            let page_number = b[1] & 0x0F;
            let page = if page_number == 0 {
                let mut data = [0u8; ODID_AUTH_PAGE0_DATA_SIZE];
                data.copy_from_slice(&b[8..25]);
                AuthPageData::Page0 {
                    last_page_index: b[2],
                    length: b[3],
                    timestamp: read_u32_le(b, 4),
                    data,
                }
            } else {
                let mut data = [0u8; ODID_AUTH_PAGE_DATA_SIZE];
                data.copy_from_slice(&b[2..25]);
                AuthPageData::Continuation { data }
            };
            Ok(OdidMessage::Auth(AuthMessage {
                proto_version,
                auth_type,
                page_number,
                page,
            }))
        }
        MSG_TYPE_SELF_ID => {
            let mut description = [0u8; 23];
            description.copy_from_slice(&b[2..25]);
            Ok(OdidMessage::SelfId(SelfIdMessage {
                proto_version,
                description_type: b[1],
                description,
            }))
        }
        MSG_TYPE_SYSTEM => Ok(OdidMessage::System(SystemMessage {
            proto_version,
            operator_location_type: b[1] & 0x03,
            classification_type: (b[1] >> 2) & 0x07,
            operator_lat_e7: read_i32_le(b, 2),
            operator_lon_e7: read_i32_le(b, 6),
            area_count: read_u16_le(b, 10),
            area_radius_m: (b[12] as u16) * 10,
            area_ceiling_raw: read_u16_le(b, 13),
            area_floor_raw: read_u16_le(b, 15),
            category_eu: b[17] >> 4,
            class_eu: b[17] & 0x0F,
            operator_alt_geo_raw: read_u16_le(b, 18),
            timestamp: read_u32_le(b, 20),
        })),
        MSG_TYPE_OPERATOR_ID => {
            let mut operator_id = [0u8; 20];
            operator_id.copy_from_slice(&b[2..22]);
            Ok(OdidMessage::OperatorId(OperatorIdMessage {
                proto_version,
                operator_id_type: b[1],
                operator_id,
            }))
        }
        0x6..=0xE => {
            let mut raw = [0u8; 24];
            raw.copy_from_slice(&b[1..25]);
            Ok(OdidMessage::Reserved { msg_type, raw })
        }
        MSG_TYPE_MESSAGE_PACK => Err(DroneIdError::NestedMessagePack),
        other => Err(DroneIdError::InvalidMessageType(other)),
    }
}

/// Parse an ASTM F3411-22a MessagePack (`0xF`) into caller-supplied slice `out`.
///
/// Enforces `single_msg_size == 25`, `1 <= count <= 10`, exact bounds, and rejects any
/// nested `0xF` inside the pack with zero recursion.
pub fn parse_message_pack(buf: &[u8], out: &mut [OdidMessage]) -> Result<usize, DroneIdError> {
    if buf.len() < 3 {
        return Err(DroneIdError::Truncated);
    }
    let msg_type = buf[0] >> 4;
    if msg_type != MSG_TYPE_MESSAGE_PACK {
        return Err(DroneIdError::InvalidMessageType(msg_type));
    }
    let single_size = buf[1];
    if single_size as usize != ODID_MESSAGE_SIZE {
        return Err(DroneIdError::InvalidMessageSize(single_size));
    }
    let count = buf[2];
    if count == 0 || count as usize > ODID_MAX_PACK_MESSAGES {
        return Err(DroneIdError::InvalidPackCount(count));
    }
    let count_usize = count as usize;
    let needed = 3 + count_usize * ODID_MESSAGE_SIZE;
    if buf.len() < needed {
        return Err(DroneIdError::Truncated);
    }
    if out.len() < count_usize {
        return Err(DroneIdError::BufferTooSmall);
    }

    for (i, dst) in out.iter_mut().enumerate().take(count_usize) {
        let start = 3 + i * ODID_MESSAGE_SIZE;
        *dst = parse_single_message(&buf[start..start + ODID_MESSAGE_SIZE])?;
    }
    Ok(count_usize)
}

/// Parse either a MessagePack (`0xF`) or a single 25-byte ODID message into `out`.
pub fn parse_frame(buf: &[u8], out: &mut [OdidMessage]) -> Result<usize, DroneIdError> {
    if buf.is_empty() {
        return Err(DroneIdError::Truncated);
    }
    if (buf[0] >> 4) == MSG_TYPE_MESSAGE_PACK {
        parse_message_pack(buf, out)
    } else {
        if out.is_empty() {
            return Err(DroneIdError::BufferTooSmall);
        }
        out[0] = parse_single_message(buf)?;
        Ok(1)
    }
}

/// Allocating wrapper around [`parse_message_pack`].
#[cfg(feature = "alloc")]
pub fn parse_message_pack_vec(buf: &[u8]) -> Result<Vec<OdidMessage>, DroneIdError> {
    let mut tmp = [OdidMessage::Reserved {
        msg_type: 0,
        raw: [0; 24],
    }; ODID_MAX_PACK_MESSAGES];
    let n = parse_message_pack(buf, &mut tmp)?;
    Ok(tmp[..n].to_vec())
}

/// Zero-allocation reassembler for multi-page ASTM F3411-22a Authentication messages (`0..=15`).
#[derive(Clone, Copy, Debug)]
pub struct AuthAssembler {
    auth_type: Option<u8>,
    last_page_index: Option<u8>,
    declared_len: usize,
    timestamp: u32,
    seen_mask: u16,
    data: [u8; ODID_MAX_AUTH_DATA_SIZE],
}

impl Default for AuthAssembler {
    fn default() -> Self {
        Self::new()
    }
}

impl AuthAssembler {
    pub const fn new() -> Self {
        Self {
            auth_type: None,
            last_page_index: None,
            declared_len: 0,
            timestamp: 0,
            seen_mask: 0,
            data: [0; ODID_MAX_AUTH_DATA_SIZE],
        }
    }

    pub fn reset(&mut self) {
        *self = Self::new();
    }

    pub const fn auth_type(&self) -> Option<u8> {
        self.auth_type
    }

    pub const fn timestamp(&self) -> u32 {
        self.timestamp
    }

    /// Push an [`AuthMessage`] page in any order (pages `0..=15`).
    pub fn push(&mut self, msg: &AuthMessage) -> Result<(), DroneIdError> {
        let p = msg.page_number as usize;
        if p >= ODID_MAX_AUTH_PAGES {
            return Err(DroneIdError::InvalidAuthPage(msg.page_number));
        }

        if let AuthPageData::Page0 {
            last_page_index,
            length,
            timestamp,
            data,
        } = msg.page
        {
            if last_page_index as usize >= ODID_MAX_AUTH_PAGES {
                return Err(DroneIdError::InvalidAuthPage(last_page_index));
            }
            let max_for_pages = ODID_AUTH_PAGE0_DATA_SIZE
                + (last_page_index as usize) * ODID_AUTH_PAGE_DATA_SIZE;
            if (length as usize) > max_for_pages || (length as usize) > ODID_MAX_AUTH_DATA_SIZE {
                return Err(DroneIdError::AuthLengthOverflow);
            }

            // Start a fresh sequence when a new Page 0 arrives after a completed sequence,
            // or when timestamp, last_page_index, or auth_type changes from an earlier Page 0.
            let starting_new_seq = self.is_complete()
                || (self.last_page_index.is_some()
                    && (self.timestamp != timestamp
                        || self.last_page_index != Some(last_page_index)
                        || self.auth_type != Some(msg.auth_type)));

            if starting_new_seq {
                self.reset();
            } else {
                if let Some(existing_type) = self.auth_type {
                    if existing_type != msg.auth_type {
                        return Err(DroneIdError::InvalidAuthPage(msg.page_number));
                    }
                }
                // Reject if an out-of-order page beyond `last_page_index` was already recorded.
                let allowed_mask = if last_page_index == 15 {
                    u16::MAX
                } else {
                    (1u16 << (last_page_index + 1)) - 1
                };
                if (self.seen_mask & !allowed_mask) != 0 {
                    return Err(DroneIdError::InvalidAuthPage(last_page_index));
                }
            }

            self.auth_type = Some(msg.auth_type);
            self.last_page_index = Some(last_page_index);
            self.declared_len = length as usize;
            self.timestamp = timestamp;
            self.data[..ODID_AUTH_PAGE0_DATA_SIZE].copy_from_slice(&data);
            self.seen_mask |= 1u16;
            return Ok(());
        }

        if let Some(last) = self.last_page_index {
            if msg.page_number > last {
                return Err(DroneIdError::InvalidAuthPage(msg.page_number));
            }
        }

        if let Some(existing_type) = self.auth_type {
            if existing_type != msg.auth_type {
                return Err(DroneIdError::InvalidAuthPage(msg.page_number));
            }
        }

        if let AuthPageData::Continuation { data } = msg.page {
            if p == 0 {
                return Err(DroneIdError::InvalidAuthPage(0));
            }
            let start = ODID_AUTH_PAGE0_DATA_SIZE + (p - 1) * ODID_AUTH_PAGE_DATA_SIZE;
            let end = start + ODID_AUTH_PAGE_DATA_SIZE;
            self.data[start..end].copy_from_slice(&data);
            self.auth_type = Some(msg.auth_type);
            self.seen_mask |= 1u16 << p;
        }
        Ok(())
    }

    /// Return `true` when page 0 and all pages `1..=last_page_index` have been received.
    pub fn is_complete(&self) -> bool {
        let Some(last) = self.last_page_index else {
            return false;
        };
        let expected_mask = if last == 15 {
            u16::MAX
        } else {
            (1u16 << (last + 1)) - 1
        };
        (self.seen_mask & expected_mask) == expected_mask
    }

    /// Borrow the reassembled authentication payload once all declared pages have arrived.
    pub fn assembled_data(&self) -> Result<&[u8], DroneIdError> {
        if !self.is_complete() {
            return Err(DroneIdError::AuthIncomplete);
        }
        Ok(&self.data[..self.declared_len])
    }
}
