//! IEEE 802.11p Timing Advertisement IE (element ID 69) and WSMP-like
//! (EtherType `0x88DC`) header codecs.

use crate::OcbError;

/// EtherType for WAVE Short Message Protocol (WSMP).
pub const WSMP_ETHERTYPE: u16 = 0x88DC;
/// Default WSMP version nibble (IEEE 1609.3-2016 / v3).
pub const WSMP_VERSION_DEFAULT: u8 = 0x03;

/// IEEE 802.11 Time Advertisement element ID (69 / `0x45`).
pub const IE_TIME_ADVERTISEMENT: u8 = 69;
/// Timing capability value indicating UTC time (seconds since epoch, TSF-derived).
pub const TIME_VALUE_UTC_TIME: u8 = 2;

/// WSMP header extension element IDs.
pub const WSMP_EXT_TX_POWER_USED: u8 = 0x04;
pub const WSMP_EXT_CHANNEL_NUMBER: u8 = 0x0F;
pub const WSMP_EXT_DATA_RATE: u8 = 0x10;

/// Decoded IEEE 802.11p Time Advertisement information element (ID 69).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TimingAdvertisement {
    /// Timing capability field (e.g. `0` = no time value, `2` = UTC time).
    pub timing_capabilities: u8,
    /// Optional 10-byte Time Value field (8-byte timestamp/TSF + 2-byte reserved/year-offset).
    pub time_value: Option<[u8; 10]>,
    /// Optional 5-byte Time Error field.
    pub time_error: Option<[u8; 5]>,
    /// Optional Time Update Counter byte.
    pub time_update_counter: Option<u8>,
}

/// Parse an IEEE 802.11 Time Advertisement IE (`[69, len, ...]`).
pub fn parse_timing_advertisement_ie(bytes: &[u8]) -> Result<(TimingAdvertisement, &[u8]), OcbError> {
    let hdr = bytes.get(0..2).ok_or(OcbError::Truncated)?;
    if hdr[0] != IE_TIME_ADVERTISEMENT {
        return Err(OcbError::InvalidTimingAdvertisement);
    }
    let ie_len = hdr[1] as usize;
    if ie_len < 1 {
        return Err(OcbError::InvalidTimingAdvertisement);
    }
    let body_end = 2usize
        .checked_add(ie_len)
        .ok_or(OcbError::InvalidTimingAdvertisement)?;
    let body = bytes.get(2..body_end).ok_or(OcbError::Truncated)?;
    let rest = bytes.get(body_end..).ok_or(OcbError::Truncated)?;

    let timing_capabilities = body[0];
    let (time_value, time_error, time_update_counter) = if ie_len == 1 {
        (None, None, None)
    } else if ie_len == 17 {
        let mut tv = [0u8; 10];
        let mut te = [0u8; 5];
        tv.copy_from_slice(&body[1..11]);
        te.copy_from_slice(&body[11..16]);
        (Some(tv), Some(te), Some(body[16]))
    } else {
        return Err(OcbError::InvalidTimingAdvertisement);
    };

    Ok((
        TimingAdvertisement {
            timing_capabilities,
            time_value,
            time_error,
            time_update_counter,
        },
        rest,
    ))
}

/// Encode an IEEE 802.11 Time Advertisement IE into `out`.
pub fn encode_timing_advertisement_ie(
    ta: &TimingAdvertisement,
    out: &mut [u8],
) -> Result<usize, OcbError> {
    match (ta.time_value, ta.time_error, ta.time_update_counter) {
        (None, None, None) => {
            let dst = out.get_mut(0..3).ok_or(OcbError::BufferTooSmall)?;
            dst[0] = IE_TIME_ADVERTISEMENT;
            dst[1] = 1;
            dst[2] = ta.timing_capabilities;
            Ok(3)
        }
        (Some(tv), Some(te), Some(cnt)) => {
            let dst = out.get_mut(0..19).ok_or(OcbError::BufferTooSmall)?;
            dst[0] = IE_TIME_ADVERTISEMENT;
            dst[1] = 17;
            dst[2] = ta.timing_capabilities;
            dst[3..13].copy_from_slice(&tv);
            dst[13..18].copy_from_slice(&te);
            dst[18] = cnt;
            Ok(19)
        }
        _ => Err(OcbError::InvalidTimingAdvertisement),
    }
}

/// Decoded WSMP-like header (carried over LLC/SNAP EtherType `0x88DC`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WsmpHeader {
    /// WSMP version (lower 3 bits of the N-header control byte; typically `3`).
    pub version: u8,
    /// WSMP subtype (upper 4 bits of the N-header control byte).
    pub subtype: u8,
    /// Transport protocol ID (TPID; typically `0x00` for PSID addressing).
    pub tpid: u8,
    /// Optional channel number extension (`WSMP_EXT_CHANNEL_NUMBER`).
    pub channel_number: Option<u8>,
    /// Optional data rate extension in 500 kbps units (`WSMP_EXT_DATA_RATE`).
    pub data_rate_500kbps: Option<u8>,
    /// Optional transmit power used extension in dBm (`WSMP_EXT_TX_POWER_USED`).
    pub tx_power_dbm: Option<i8>,
    /// Provider Service Identifier (PSID), p-encoded as 1..=4 bytes.
    pub psid: u32,
}

impl WsmpHeader {
    /// Construct a minimal WSMP v3 header with the given PSID.
    #[inline]
    pub const fn new(psid: u32) -> Self {
        Self {
            version: WSMP_VERSION_DEFAULT,
            subtype: 0,
            tpid: 0,
            channel_number: None,
            data_rate_500kbps: None,
            tx_power_dbm: None,
            psid,
        }
    }
}

/// Decode a p-encoded Provider Service Identifier (PSID) of 1..=4 bytes.
///
/// Follows the prefix-length encoding:
/// - `0xxxxxxx`: 1 byte (0x00..=0x7F)
/// - `10xxxxxx xxxxxxxx`: 2 bytes
/// - `110xxxxx ...`: 3 bytes
/// - `1110xxxx ...`: 4 bytes
pub fn decode_psid(bytes: &[u8]) -> Result<(u32, usize), OcbError> {
    let first = *bytes.first().ok_or(OcbError::Truncated)?;
    let len = if (first & 0x80) == 0 {
        1
    } else if (first & 0xC0) == 0x80 {
        2
    } else if (first & 0xE0) == 0xC0 {
        3
    } else if (first & 0xF0) == 0xE0 {
        4
    } else {
        return Err(OcbError::InvalidPsid);
    };

    let slice = bytes.get(0..len).ok_or(OcbError::Truncated)?;
    let mut val = 0u32;
    for &b in slice {
        val = (val << 8) | (b as u32);
    }
    Ok((val, len))
}

/// Encode a p-encoded PSID (1..=4 bytes) into `out`.
pub fn encode_psid(psid: u32, out: &mut [u8]) -> Result<usize, OcbError> {
    let (len, valid) = if psid <= 0x7F {
        (1, true)
    } else if (0x8000..=0xBFFF).contains(&psid) {
        (2, true)
    } else if (0xC0_0000..=0xDF_FFFF).contains(&psid) {
        (3, true)
    } else if (0xE000_0000..=0xEFFF_FFFF).contains(&psid) {
        (4, true)
    } else {
        (0, false)
    };
    if !valid {
        return Err(OcbError::InvalidPsid);
    }

    let dst = out.get_mut(0..len).ok_or(OcbError::BufferTooSmall)?;
    for (i, slot) in dst.iter_mut().enumerate() {
        let shift = (len - 1 - i) * 8;
        *slot = ((psid >> shift) & 0xFF) as u8;
    }
    Ok(len)
}

/// Parse a WSMP-like frame body (immediately after the `0x88DC` LLC/SNAP header).
///
/// Layout:
/// - Byte 0: `(subtype << 4) | (ext_present << 3) | (version & 0x07)`
/// - Optional extensions (if `ext_present != 0`):
///   - `ext_count: u8`
///   - `ext_count` x `(ext_id: u8, ext_len: u8, value: [u8; ext_len])`
/// - `tpid: u8`
/// - `psid`: p-encoded 1..=4 bytes
/// - `payload_len: u16` (big-endian)
/// - `payload: [u8; payload_len]`
pub fn parse_wsmp(bytes: &[u8]) -> Result<(WsmpHeader, &[u8]), OcbError> {
    let ctrl = *bytes.first().ok_or(OcbError::Truncated)?;
    let version = ctrl & 0x07;
    if version != WSMP_VERSION_DEFAULT {
        return Err(OcbError::UnsupportedWsmpVersion);
    }
    let subtype = (ctrl >> 4) & 0x0F;
    let ext_present = (ctrl & 0x08) != 0;
    let mut cursor = 1usize;

    let mut channel_number = None;
    let mut data_rate_500kbps = None;
    let mut tx_power_dbm = None;

    if ext_present {
        let ext_count = *bytes.get(cursor).ok_or(OcbError::Truncated)?;
        cursor += 1;
        for _ in 0..ext_count {
            let ext_id = *bytes.get(cursor).ok_or(OcbError::Truncated)?;
            let ext_len = *bytes.get(cursor + 1).ok_or(OcbError::Truncated)? as usize;
            cursor += 2;
            let val_end = cursor
                .checked_add(ext_len)
                .ok_or(OcbError::InvalidExtensionElement)?;
            let val = bytes.get(cursor..val_end).ok_or(OcbError::Truncated)?;
            cursor = val_end;

            match ext_id {
                WSMP_EXT_CHANNEL_NUMBER => {
                    if ext_len != 1 {
                        return Err(OcbError::InvalidExtensionElement);
                    }
                    channel_number = Some(val[0]);
                }
                WSMP_EXT_DATA_RATE => {
                    if ext_len != 1 {
                        return Err(OcbError::InvalidExtensionElement);
                    }
                    data_rate_500kbps = Some(val[0]);
                }
                WSMP_EXT_TX_POWER_USED => {
                    if ext_len != 1 {
                        return Err(OcbError::InvalidExtensionElement);
                    }
                    tx_power_dbm = Some(val[0] as i8);
                }
                _ => {
                    // Ignore unknown extension elements safely.
                }
            }
        }
    }

    let tpid = *bytes.get(cursor).ok_or(OcbError::Truncated)?;
    cursor += 1;

    let psid_slice = bytes.get(cursor..).ok_or(OcbError::Truncated)?;
    let (psid, psid_len) = decode_psid(psid_slice)?;
    cursor = cursor
        .checked_add(psid_len)
        .ok_or(OcbError::Truncated)?;

    let len_bytes = bytes.get(cursor..cursor + 2).ok_or(OcbError::Truncated)?;
    let payload_len = u16::from_be_bytes([len_bytes[0], len_bytes[1]]) as usize;
    cursor += 2;

    let payload_end = cursor
        .checked_add(payload_len)
        .ok_or(OcbError::PayloadLengthMismatch)?;
    let payload = bytes
        .get(cursor..payload_end)
        .ok_or(OcbError::Truncated)?;
    if payload_end != bytes.len() {
        return Err(OcbError::PayloadLengthMismatch);
    }

    Ok((
        WsmpHeader {
            version,
            subtype,
            tpid,
            channel_number,
            data_rate_500kbps,
            tx_power_dbm,
            psid,
        },
        payload,
    ))
}

/// Encode a WSMP-like header and payload into `out`.
pub fn encode_wsmp(
    header: &WsmpHeader,
    payload: &[u8],
    out: &mut [u8],
) -> Result<usize, OcbError> {
    if header.version != WSMP_VERSION_DEFAULT {
        return Err(OcbError::UnsupportedWsmpVersion);
    }
    let payload_len = u16::try_from(payload.len()).map_err(|_| OcbError::FrameTooLarge)?;

    let ext_count = header.channel_number.is_some() as u8
        + header.data_rate_500kbps.is_some() as u8
        + header.tx_power_dbm.is_some() as u8;
    let ext_present = ext_count > 0;
    let ctrl = ((header.subtype & 0x0F) << 4)
        | if ext_present { 0x08 } else { 0x00 }
        | (header.version & 0x07);

    let mut cursor = 0usize;
    *out.get_mut(cursor).ok_or(OcbError::BufferTooSmall)? = ctrl;
    cursor += 1;

    if ext_present {
        *out.get_mut(cursor).ok_or(OcbError::BufferTooSmall)? = ext_count;
        cursor += 1;

        if let Some(ch) = header.channel_number {
            let slot = out
                .get_mut(cursor..cursor + 3)
                .ok_or(OcbError::BufferTooSmall)?;
            slot[0] = WSMP_EXT_CHANNEL_NUMBER;
            slot[1] = 1;
            slot[2] = ch;
            cursor += 3;
        }
        if let Some(rate) = header.data_rate_500kbps {
            let slot = out
                .get_mut(cursor..cursor + 3)
                .ok_or(OcbError::BufferTooSmall)?;
            slot[0] = WSMP_EXT_DATA_RATE;
            slot[1] = 1;
            slot[2] = rate;
            cursor += 3;
        }
        if let Some(pwr) = header.tx_power_dbm {
            let slot = out
                .get_mut(cursor..cursor + 3)
                .ok_or(OcbError::BufferTooSmall)?;
            slot[0] = WSMP_EXT_TX_POWER_USED;
            slot[1] = 1;
            slot[2] = pwr as u8;
            cursor += 3;
        }
    }

    *out.get_mut(cursor).ok_or(OcbError::BufferTooSmall)? = header.tpid;
    cursor += 1;

    let psid_out = out.get_mut(cursor..).ok_or(OcbError::BufferTooSmall)?;
    let psid_len = encode_psid(header.psid, psid_out)?;
    cursor += psid_len;

    let len_slot = out
        .get_mut(cursor..cursor + 2)
        .ok_or(OcbError::BufferTooSmall)?;
    len_slot.copy_from_slice(&payload_len.to_be_bytes());
    cursor += 2;

    let payload_end = cursor
        .checked_add(payload.len())
        .ok_or(OcbError::BufferTooSmall)?;
    let payload_dst = out
        .get_mut(cursor..payload_end)
        .ok_or(OcbError::BufferTooSmall)?;
    payload_dst.copy_from_slice(payload);

    Ok(payload_end)
}
