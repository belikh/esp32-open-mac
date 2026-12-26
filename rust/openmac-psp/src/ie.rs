//! Panic-free 802.11 IE iterator and Sony vendor-specific IE (`0xDD`, `00:01:4A`) codec.

use crate::ssid::{ProductCode, RoomName, PRODUCT_CODE_LEN};
use crate::PspError;

/// IEEE 802.11 SSID Information Element tag ID.
pub const WIFI_IE_SSID: u8 = 0x00;

/// IEEE 802.11 Vendor-Specific Information Element tag ID.
pub const WIFI_IE_VENDOR_SPECIFIC: u8 = 0xDD;

/// Sony Corporation OUI used for PSP Ad-Hoc vendor-specific IEs.
pub const SONY_OUI: [u8; 3] = [0x00, 0x01, 0x4A];

/// Minimum Sony IE payload length (excluding tag + length header):
/// OUI(3) + type(1) + version(1) + flags(1) + channel(1) + product_code(9)
/// + peer_count(1) + max_peers(1) = 18 bytes.
pub const SONY_IE_MIN_PAYLOAD_LEN: usize = 18;

/// PSP vendor IE subtype values.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum PspIeType {
    /// Ad-Hoc beacon metadata IE.
    Beacon = 0x01,
    /// Ad-Hoc probe request/response metadata IE.
    Probe = 0x02,
}

impl PspIeType {
    /// Parse a raw IE type byte.
    pub const fn from_u8(val: u8) -> Result<Self, PspError> {
        match val {
            0x01 => Ok(Self::Beacon),
            0x02 => Ok(Self::Probe),
            _ => Err(PspError::NotPspFrame),
        }
    }

    /// Return the raw IE type byte.
    pub const fn as_u8(self) -> u8 {
        self as u8
    }
}

/// Flags carried in a Sony PSP vendor IE.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PspIeFlags(pub u8);

impl PspIeFlags {
    /// Peer is acting as the Ad-Hoc room creator/host.
    pub const HOSTING: u8 = 1 << 0;
    /// Room is locked and not accepting additional peers.
    pub const LOCKED: u8 = 1 << 1;
    /// Session is currently in active gameplay.
    pub const IN_GAME: u8 = 1 << 2;

    /// Return `true` if the peer advertises as room host.
    pub const fn is_hosting(self) -> bool {
        (self.0 & Self::HOSTING) != 0
    }

    /// Return `true` if the room is locked.
    pub const fn is_locked(self) -> bool {
        (self.0 & Self::LOCKED) != 0
    }

    /// Return `true` if the room is in active gameplay.
    pub const fn in_game(self) -> bool {
        (self.0 & Self::IN_GAME) != 0
    }
}

/// Parsed Sony PSP Ad-Hoc vendor-specific IE.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PspVendorIe {
    /// Beacon or Probe metadata subtype.
    pub ie_type: PspIeType,
    /// Protocol version byte.
    pub version: u8,
    /// Room/peer flags.
    pub flags: PspIeFlags,
    /// Operating 2.4 GHz channel (1..=14).
    pub channel: u8,
    /// Nine-byte PSP game/product code.
    pub product_code: ProductCode,
    /// Current number of peers in the room.
    pub peer_count: u8,
    /// Maximum number of peers allowed in the room.
    pub max_peers: u8,
    /// Optional room/group name (up to 18 printable ASCII bytes).
    pub room_name: RoomName,
}

impl PspVendorIe {
    /// Return the encoded IE length including the 2-byte tag and length header.
    pub const fn encoded_len(&self) -> usize {
        2 + SONY_IE_MIN_PAYLOAD_LEN + self.room_name.len()
    }
}

/// Zero-copy iterator over IEEE 802.11 tagged parameters (`tag`, `value`).
///
/// Yields `Err(PspError::Truncated)` or `Err(PspError::InvalidIeLength)` on
/// malformed input and never panics.
pub struct IeIter<'a> {
    buf: &'a [u8],
    offset: usize,
    done: bool,
}

impl<'a> IeIter<'a> {
    /// Create a new iterator over tagged parameter bytes.
    pub const fn new(buf: &'a [u8]) -> Self {
        Self {
            buf,
            offset: 0,
            done: false,
        }
    }
}

impl<'a> Iterator for IeIter<'a> {
    type Item = Result<(u8, &'a [u8]), PspError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.done || self.offset >= self.buf.len() {
            return None;
        }
        let Some(&tag) = self.buf.get(self.offset) else {
            self.done = true;
            return Some(Err(PspError::Truncated));
        };
        let Some(&len) = self.buf.get(self.offset + 1) else {
            self.done = true;
            return Some(Err(PspError::Truncated));
        };
        let val_start = match self.offset.checked_add(2) {
            Some(v) => v,
            None => {
                self.done = true;
                return Some(Err(PspError::InvalidIeLength));
            }
        };
        let val_end = match val_start.checked_add(len as usize) {
            Some(v) => v,
            None => {
                self.done = true;
                return Some(Err(PspError::InvalidIeLength));
            }
        };
        let Some(value) = self.buf.get(val_start..val_end) else {
            self.done = true;
            return Some(Err(PspError::Truncated));
        };
        self.offset = val_end;
        Some(Ok((tag, value)))
    }
}

/// Parse a single Sony PSP vendor-specific IE starting at tag `0xDD`.
pub fn parse_sony_ie(buf: &[u8]) -> Result<PspVendorIe, PspError> {
    if buf.len() < 2 {
        return Err(PspError::Truncated);
    }
    let tag = *buf.first().ok_or(PspError::Truncated)?;
    let ie_len = *buf.get(1).ok_or(PspError::Truncated)? as usize;
    if tag != WIFI_IE_VENDOR_SPECIFIC {
        return Err(PspError::NotPspFrame);
    }
    let end = 2usize.checked_add(ie_len).ok_or(PspError::InvalidIeLength)?;
    let payload = buf.get(2..end).ok_or(PspError::Truncated)?;
    if payload.len() < SONY_IE_MIN_PAYLOAD_LEN {
        return Err(PspError::InvalidIeLength);
    }
    if payload.get(0..3) != Some(&SONY_OUI[..]) {
        return Err(PspError::NotPspFrame);
    }
    let ie_type = PspIeType::from_u8(*payload.get(3).ok_or(PspError::Truncated)?)?;
    let version = *payload.get(4).ok_or(PspError::Truncated)?;
    let flags = PspIeFlags(*payload.get(5).ok_or(PspError::Truncated)?);
    let channel = *payload.get(6).ok_or(PspError::Truncated)?;
    if !(1..=14).contains(&channel) {
        return Err(PspError::InvalidChannel);
    }
    let code_slice = payload
        .get(7..7 + PRODUCT_CODE_LEN)
        .ok_or(PspError::Truncated)?;
    let product_code = ProductCode::parse(code_slice)?;
    let peer_count = *payload.get(16).ok_or(PspError::Truncated)?;
    let max_peers = *payload.get(17).ok_or(PspError::Truncated)?;
    if max_peers == 0 || peer_count > max_peers {
        return Err(PspError::InvalidFieldValue);
    }
    let room_slice = payload.get(18..).ok_or(PspError::Truncated)?;
    let room_name = RoomName::parse(room_slice)?;

    Ok(PspVendorIe {
        ie_type,
        version,
        flags,
        channel,
        product_code,
        peer_count,
        max_peers,
        room_name,
    })
}

/// Encode a [`PspVendorIe`] into `out`, returning the number of bytes written.
pub fn encode_sony_ie(ie: &PspVendorIe, out: &mut [u8]) -> Result<usize, PspError> {
    if !(1..=14).contains(&ie.channel) {
        return Err(PspError::InvalidChannel);
    }
    if ie.max_peers == 0 || ie.peer_count > ie.max_peers {
        return Err(PspError::InvalidFieldValue);
    }
    let payload_len = SONY_IE_MIN_PAYLOAD_LEN + ie.room_name.len();
    if payload_len > u8::MAX as usize {
        return Err(PspError::InvalidIeLength);
    }
    let total = 2 + payload_len;
    let dst = out.get_mut(..total).ok_or(PspError::BufferTooSmall)?;

    dst[0] = WIFI_IE_VENDOR_SPECIFIC;
    dst[1] = payload_len as u8;
    dst[2..5].copy_from_slice(&SONY_OUI);
    dst[5] = ie.ie_type.as_u8();
    dst[6] = ie.version;
    dst[7] = ie.flags.0;
    dst[8] = ie.channel;
    dst[9..9 + PRODUCT_CODE_LEN].copy_from_slice(ie.product_code.as_bytes());
    dst[18] = ie.peer_count;
    dst[19] = ie.max_peers;
    if !ie.room_name.is_empty() {
        dst[20..total].copy_from_slice(ie.room_name.as_bytes());
    }
    Ok(total)
}

/// Find the raw SSID IE value slice within tagged parameters.
pub fn find_ssid_ie(tagged_params: &[u8]) -> Result<&[u8], PspError> {
    for item in IeIter::new(tagged_params) {
        let (tag, value) = item?;
        if tag == WIFI_IE_SSID {
            return Ok(value);
        }
    }
    Err(PspError::NotPspFrame)
}

/// Find and parse the first Sony PSP vendor IE within tagged parameters.
pub fn find_sony_ie(tagged_params: &[u8]) -> Result<PspVendorIe, PspError> {
    let mut offset = 0usize;
    for item in IeIter::new(tagged_params) {
        let (tag, value) = item?;
        let element_len = 2 + value.len();
        if tag == WIFI_IE_VENDOR_SPECIFIC {
            let elem = tagged_params
                .get(offset..offset + element_len)
                .ok_or(PspError::Truncated)?;
            if let Ok(parsed) = parse_sony_ie(elem) {
                return Ok(parsed);
            }
        }
        offset += element_len;
    }
    Err(PspError::NotPspFrame)
}
