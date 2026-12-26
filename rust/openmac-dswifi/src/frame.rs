//! IEEE 802.11 header and Nintendo DS host/client raw data frame codecs.

use crate::DsWifiError;

/// Standard 3-address IEEE 802.11 MAC header length (bytes).
pub const WIFI_HEADER_LEN: usize = 24;

/// IEEE 802.11 management frame type value.
pub const FC_TYPE_MGMT: u8 = 0;

/// IEEE 802.11 data frame type value.
pub const FC_TYPE_DATA: u8 = 2;

/// IEEE 802.11 beacon subtype value.
pub const FC_SUBTYPE_BEACON: u8 = 8;

/// IEEE 802.11 plain data subtype value.
pub const FC_SUBTYPE_DATA: u8 = 0;

/// DS multicast destination address for host-to-client broadcast frames.
pub const DS_HOST_BROADCAST_ADDR: [u8; 6] = [0x03, 0x09, 0xBF, 0x00, 0x00, 0x00];

/// DS multicast destination address for host-to-client MP reply poll/ACK triggers.
pub const DS_HOST_ACK_ADDR: [u8; 6] = [0x03, 0x09, 0xBF, 0x00, 0x00, 0x03];

/// DS multicast destination address for client-to-host MP reply frames.
pub const DS_CLIENT_REPLY_ADDR: [u8; 6] = [0x03, 0x09, 0xBF, 0x00, 0x00, 0x10];

/// DS host Multi-Play header length immediately following the 802.11 header.
pub const HOST_MP_HEADER_LEN: usize = 7;

/// DS client MP reply header length immediately following the 802.11 header.
pub const CLIENT_REPLY_HEADER_LEN: usize = 4;

/// Parsed 24-byte IEEE 802.11 MAC header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WifiFrameHeader {
    /// Raw little-endian Frame Control field.
    pub frame_control: u16,
    /// Duration / ID field in microseconds.
    pub duration_us: u16,
    /// Address 1 (receiver / destination).
    pub addr1: [u8; 6],
    /// Address 2 (transmitter / source).
    pub addr2: [u8; 6],
    /// Address 3 (BSSID).
    pub addr3: [u8; 6],
    /// Sequence Control field.
    pub seq_ctrl: u16,
}

impl WifiFrameHeader {
    /// Build a Frame Control value from type, subtype, and raw upper flags byte.
    pub const fn make_frame_control(frame_type: u8, subtype: u8, flags: u8) -> u16 {
        let low = ((frame_type & 0x03) << 2) | ((subtype & 0x0F) << 4);
        u16::from_le_bytes([low, flags])
    }

    /// Return the 2-bit IEEE 802.11 frame type field.
    pub const fn frame_type(&self) -> u8 {
        ((self.frame_control & 0x000C) >> 2) as u8
    }

    /// Return the 4-bit IEEE 802.11 frame subtype field.
    pub const fn subtype(&self) -> u8 {
        ((self.frame_control & 0x00F0) >> 4) as u8
    }

    /// Return `true` when the header represents a plain data frame.
    pub const fn is_data(&self) -> bool {
        self.frame_type() == FC_TYPE_DATA && self.subtype() == FC_SUBTYPE_DATA
    }

    /// Return `true` when the header represents a beacon management frame.
    pub const fn is_beacon(&self) -> bool {
        self.frame_type() == FC_TYPE_MGMT && self.subtype() == FC_SUBTYPE_BEACON
    }
}

/// Parse a 24-byte IEEE 802.11 header and return `(header, remaining_body)`.
pub fn parse_wifi_header(buf: &[u8]) -> Result<(WifiFrameHeader, &[u8]), DsWifiError> {
    if buf.len() < WIFI_HEADER_LEN {
        return Err(DsWifiError::Truncated);
    }
    let header = WifiFrameHeader {
        frame_control: read_u16_le(buf, 0)?,
        duration_us: read_u16_le(buf, 2)?,
        addr1: read_mac(buf, 4)?,
        addr2: read_mac(buf, 10)?,
        addr3: read_mac(buf, 16)?,
        seq_ctrl: read_u16_le(buf, 22)?,
    };
    let body = buf.get(WIFI_HEADER_LEN..).ok_or(DsWifiError::Truncated)?;
    Ok((header, body))
}

/// Encode a 24-byte IEEE 802.11 header into `out`.
pub fn encode_wifi_header(hdr: &WifiFrameHeader, out: &mut [u8]) -> Result<usize, DsWifiError> {
    let dst = out
        .get_mut(..WIFI_HEADER_LEN)
        .ok_or(DsWifiError::BufferTooSmall)?;
    dst[0..2].copy_from_slice(&hdr.frame_control.to_le_bytes());
    dst[2..4].copy_from_slice(&hdr.duration_us.to_le_bytes());
    dst[4..10].copy_from_slice(&hdr.addr1);
    dst[10..16].copy_from_slice(&hdr.addr2);
    dst[16..22].copy_from_slice(&hdr.addr3);
    dst[22..24].copy_from_slice(&hdr.seq_ctrl.to_le_bytes());
    Ok(WIFI_HEADER_LEN)
}

/// Parsed DS host-to-client Multi-Play raw data frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HostMpFrame<'a> {
    /// Outer IEEE 802.11 header.
    pub header: WifiFrameHeader,
    /// Host command flags / retry counter byte.
    pub flags: u8,
    /// Bitmask of client AIDs polled to reply.
    pub aid_mask: u16,
    /// Host sequence or frame-timing identifier.
    pub seq_id: u16,
    /// Command payload slice.
    pub payload: &'a [u8],
}

/// Parse a DS host-to-client Multi-Play data frame.
pub fn parse_host_mp_frame(buf: &[u8]) -> Result<HostMpFrame<'_>, DsWifiError> {
    let (header, body) = parse_wifi_header(buf)?;
    if !header.is_data() {
        return Err(DsWifiError::NotDsFrame);
    }
    if header.addr1 != DS_HOST_BROADCAST_ADDR && header.addr1 != DS_HOST_ACK_ADDR {
        return Err(DsWifiError::NotDsFrame);
    }
    if body.len() < HOST_MP_HEADER_LEN {
        return Err(DsWifiError::Truncated);
    }
    let flags = *body.first().ok_or(DsWifiError::Truncated)?;
    let aid_mask = read_u16_le(body, 1)?;
    let seq_id = read_u16_le(body, 3)?;
    let cmd_len = read_u16_le(body, 5)? as usize;
    let payload_end = HOST_MP_HEADER_LEN
        .checked_add(cmd_len)
        .ok_or(DsWifiError::InvalidPayloadLength)?;
    if payload_end != body.len() {
        return Err(DsWifiError::InvalidPayloadLength);
    }
    let payload = body
        .get(HOST_MP_HEADER_LEN..payload_end)
        .ok_or(DsWifiError::InvalidPayloadLength)?;

    Ok(HostMpFrame {
        header,
        flags,
        aid_mask,
        seq_id,
        payload,
    })
}

/// Encode a DS host-to-client Multi-Play data frame into `out`.
pub fn encode_host_mp_frame(
    frame: &HostMpFrame<'_>,
    out: &mut [u8],
) -> Result<usize, DsWifiError> {
    if !frame.header.is_data() {
        return Err(DsWifiError::NotDsFrame);
    }
    if frame.header.addr1 != DS_HOST_BROADCAST_ADDR && frame.header.addr1 != DS_HOST_ACK_ADDR {
        return Err(DsWifiError::NotDsFrame);
    }
    let cmd_len = u16::try_from(frame.payload.len()).map_err(|_| DsWifiError::InvalidPayloadLength)?;
    let total = WIFI_HEADER_LEN
        .checked_add(HOST_MP_HEADER_LEN)
        .and_then(|v| v.checked_add(frame.payload.len()))
        .ok_or(DsWifiError::InvalidPayloadLength)?;
    if out.len() < total {
        return Err(DsWifiError::BufferTooSmall);
    }

    encode_wifi_header(&frame.header, out)?;
    let body = out
        .get_mut(WIFI_HEADER_LEN..total)
        .ok_or(DsWifiError::BufferTooSmall)?;
    body[0] = frame.flags;
    body[1..3].copy_from_slice(&frame.aid_mask.to_le_bytes());
    body[3..5].copy_from_slice(&frame.seq_id.to_le_bytes());
    body[5..7].copy_from_slice(&cmd_len.to_le_bytes());
    if !frame.payload.is_empty() {
        body[HOST_MP_HEADER_LEN..].copy_from_slice(frame.payload);
    }
    Ok(total)
}

/// Parsed DS client-to-host MP reply raw data frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClientReplyFrame<'a> {
    /// Outer IEEE 802.11 header.
    pub header: WifiFrameHeader,
    /// Client status / flags byte.
    pub flags: u8,
    /// Client Association ID (1..=15).
    pub aid: u8,
    /// Reply payload slice.
    pub payload: &'a [u8],
}

/// Parse a DS client-to-host MP reply frame.
pub fn parse_client_reply_frame(buf: &[u8]) -> Result<ClientReplyFrame<'_>, DsWifiError> {
    let (header, body) = parse_wifi_header(buf)?;
    if !header.is_data() || header.addr1 != DS_CLIENT_REPLY_ADDR {
        return Err(DsWifiError::NotDsFrame);
    }
    if body.len() < CLIENT_REPLY_HEADER_LEN {
        return Err(DsWifiError::Truncated);
    }
    let flags = *body.first().ok_or(DsWifiError::Truncated)?;
    let aid = *body.get(1).ok_or(DsWifiError::Truncated)?;
    if aid == 0 || aid >= crate::ie::MAX_PLAYERS {
        return Err(DsWifiError::InvalidFieldValue);
    }
    let payload_len = read_u16_le(body, 2)? as usize;
    let payload_end = CLIENT_REPLY_HEADER_LEN
        .checked_add(payload_len)
        .ok_or(DsWifiError::InvalidPayloadLength)?;
    if payload_end != body.len() {
        return Err(DsWifiError::InvalidPayloadLength);
    }
    let payload = body
        .get(CLIENT_REPLY_HEADER_LEN..payload_end)
        .ok_or(DsWifiError::InvalidPayloadLength)?;

    Ok(ClientReplyFrame {
        header,
        flags,
        aid,
        payload,
    })
}

/// Encode a DS client-to-host MP reply frame into `out`.
pub fn encode_client_reply_frame(
    frame: &ClientReplyFrame<'_>,
    out: &mut [u8],
) -> Result<usize, DsWifiError> {
    if !frame.header.is_data() || frame.header.addr1 != DS_CLIENT_REPLY_ADDR {
        return Err(DsWifiError::NotDsFrame);
    }
    if frame.aid == 0 || frame.aid >= crate::ie::MAX_PLAYERS {
        return Err(DsWifiError::InvalidFieldValue);
    }
    let payload_len =
        u16::try_from(frame.payload.len()).map_err(|_| DsWifiError::InvalidPayloadLength)?;
    let total = WIFI_HEADER_LEN
        .checked_add(CLIENT_REPLY_HEADER_LEN)
        .and_then(|v| v.checked_add(frame.payload.len()))
        .ok_or(DsWifiError::InvalidPayloadLength)?;
    if out.len() < total {
        return Err(DsWifiError::BufferTooSmall);
    }

    encode_wifi_header(&frame.header, out)?;
    let body = out
        .get_mut(WIFI_HEADER_LEN..total)
        .ok_or(DsWifiError::BufferTooSmall)?;
    body[0] = frame.flags;
    body[1] = frame.aid;
    body[2..4].copy_from_slice(&payload_len.to_le_bytes());
    if !frame.payload.is_empty() {
        body[CLIENT_REPLY_HEADER_LEN..].copy_from_slice(frame.payload);
    }
    Ok(total)
}

fn read_u16_le(buf: &[u8], offset: usize) -> Result<u16, DsWifiError> {
    let b0 = *buf.get(offset).ok_or(DsWifiError::Truncated)?;
    let b1 = *buf.get(offset + 1).ok_or(DsWifiError::Truncated)?;
    Ok(u16::from_le_bytes([b0, b1]))
}

fn read_mac(buf: &[u8], offset: usize) -> Result<[u8; 6], DsWifiError> {
    let slice = buf.get(offset..offset + 6).ok_or(DsWifiError::Truncated)?;
    Ok([slice[0], slice[1], slice[2], slice[3], slice[4], slice[5]])
}
