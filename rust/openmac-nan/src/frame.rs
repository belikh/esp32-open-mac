//! NAN Sync Beacon Vendor IE (`0xDD`, `50:6F:9A:13`) and Service Discovery
//! Frame (SDF) Public Action (`0x04, 0x09, 50:6F:9A:13`) codecs.

use crate::attr::AttrIter;
use crate::cluster::ClusterId;
use crate::NanError;

/// 802.11 Vendor-Specific Information Element ID.
pub const WIFI_IE_VENDOR_SPECIFIC: u8 = 0xDD;
/// 802.11 Public Action category.
pub const NAN_PUBLIC_ACTION_CATEGORY: u8 = 0x04;
/// 802.11 Vendor-Specific Public Action subtype.
pub const NAN_PUBLIC_ACTION_VENDOR: u8 = 0x09;
/// Wi-Fi Alliance NAN OUI (`50:6F:9A`).
pub const NAN_OUI: [u8; 3] = [0x50, 0x6F, 0x9A];
/// OUI Type for NAN Vendor-Specific IE inside Sync/Discovery Beacons.
pub const NAN_OUI_TYPE_IE: u8 = 0x13;
/// OUI Type for NAN Service Discovery Frame (SDF) Public Action body.
pub const NAN_OUI_TYPE_SDF: u8 = 0x13;

/// Default 2.4 GHz NAN social channel.
pub const NAN_DEFAULT_CHANNEL_2G: u8 = 6;
/// Default 5 GHz lower NAN social channel.
pub const NAN_DEFAULT_CHANNEL_5G_LOW: u8 = 44;
/// Default 5 GHz upper NAN social channel.
pub const NAN_DEFAULT_CHANNEL_5G_HIGH: u8 = 149;

/// Discovery Window interval in Time Units (TUs; 512 TU = 524.288 ms).
pub const NAN_DW_INTERVAL_TU: u16 = 512;
/// Discovery Window duration in Time Units (TUs; 16 TU = 16.384 ms).
pub const NAN_DW_DURATION_TU: u16 = 16;

/// Length of the 802.11 Beacon fixed parameters (timestamp + interval + capability).
const BEACON_FIXED_LEN: usize = 12;
/// Length of the SDF Public Action header (`category + action + OUI + OUI type`).
const SDF_HEADER_LEN: usize = 6;
/// Minimum length of the NAN Vendor IE payload (`OUI + OUI type`).
const NAN_IE_HEADER_LEN: usize = 4;

/// Parsed NAN Sync Beacon header and borrowed NAN attribute payload.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SyncBeacon<'a> {
    pub cluster_id: ClusterId,
    pub timestamp_us: u64,
    pub beacon_interval_tu: u16,
    pub capability: u16,
    /// Raw NAN attribute TLVs extracted from the beacon's NAN Vendor IE.
    pub attrs: &'a [u8],
}

impl<'a> SyncBeacon<'a> {
    /// Return a zero-copy iterator over the NAN attributes in this beacon.
    pub fn attr_iter(&self) -> AttrIter<'a> {
        AttrIter::new(self.attrs)
    }

    /// Encode a Sync Beacon fixed parameter block (12 bytes) followed by a NAN Vendor IE
    /// containing `attrs`.
    ///
    /// Returns the total number of bytes written to `out`.
    pub fn encode_body(&self, attrs: &[u8], out: &mut [u8]) -> Result<usize, NanError> {
        let ie_len = NAN_IE_HEADER_LEN
            .checked_add(attrs.len())
            .ok_or(NanError::BufferTooSmall)?;
        if ie_len > u8::MAX as usize {
            return Err(NanError::BufferTooSmall);
        }
        let total = BEACON_FIXED_LEN
            .checked_add(2)
            .and_then(|n| n.checked_add(ie_len))
            .ok_or(NanError::BufferTooSmall)?;
        if out.len() < total {
            return Err(NanError::BufferTooSmall);
        }

        out[0..8].copy_from_slice(&self.timestamp_us.to_le_bytes());
        out[8..10].copy_from_slice(&self.beacon_interval_tu.to_le_bytes());
        out[10..12].copy_from_slice(&self.capability.to_le_bytes());
        let written = encode_nan_ie(attrs, &mut out[BEACON_FIXED_LEN..])?;
        Ok(BEACON_FIXED_LEN + written)
    }
}

/// Parse a single NAN Vendor-Specific IE (`[0xDD, len, 0x50, 0x6F, 0x9A, 0x13, attrs...]`).
///
/// Returns the borrowed NAN attribute payload slice.
pub fn parse_nan_ie(ie: &[u8]) -> Result<&[u8], NanError> {
    if ie.len() < 2 {
        return Err(NanError::Truncated);
    }
    if ie[0] != WIFI_IE_VENDOR_SPECIFIC {
        return Err(NanError::NotNanFrame);
    }
    let len = ie[1] as usize;
    let end = 2usize.checked_add(len).ok_or(NanError::Truncated)?;
    if end > ie.len() {
        return Err(NanError::Truncated);
    }
    if len < NAN_IE_HEADER_LEN {
        return Err(NanError::Truncated);
    }
    let body = &ie[2..end];
    if body[0..3] != NAN_OUI || body[3] != NAN_OUI_TYPE_IE {
        return Err(NanError::NotNanFrame);
    }
    Ok(&body[NAN_IE_HEADER_LEN..])
}

/// Walk a sequence of 802.11 Information Elements and return the first NAN Vendor IE payload.
pub fn find_nan_ie(ies: &[u8]) -> Result<&[u8], NanError> {
    let mut pos = 0usize;
    while pos < ies.len() {
        let id = *ies.get(pos).ok_or(NanError::Truncated)?;
        let len = *ies.get(pos + 1).ok_or(NanError::Truncated)? as usize;
        let body_start = pos.checked_add(2).ok_or(NanError::Truncated)?;
        let end = body_start.checked_add(len).ok_or(NanError::Truncated)?;
        if end > ies.len() {
            return Err(NanError::Truncated);
        }
        if id == WIFI_IE_VENDOR_SPECIFIC && len >= NAN_IE_HEADER_LEN {
            let body = &ies[body_start..end];
            if body[0..3] == NAN_OUI && body[3] == NAN_OUI_TYPE_IE {
                return Ok(&body[NAN_IE_HEADER_LEN..]);
            }
        }
        pos = end;
    }
    Err(NanError::NotNanFrame)
}

/// Encode a NAN Vendor-Specific IE wrapping `attrs` into `out`.
///
/// Layout: `[0xDD, 4 + attrs.len(), 0x50, 0x6F, 0x9A, 0x13, attrs...]`.
pub fn encode_nan_ie(attrs: &[u8], out: &mut [u8]) -> Result<usize, NanError> {
    let payload_len = NAN_IE_HEADER_LEN
        .checked_add(attrs.len())
        .ok_or(NanError::BufferTooSmall)?;
    if payload_len > u8::MAX as usize {
        return Err(NanError::BufferTooSmall);
    }
    let total = 2usize
        .checked_add(payload_len)
        .ok_or(NanError::BufferTooSmall)?;
    if out.len() < total {
        return Err(NanError::BufferTooSmall);
    }
    out[0] = WIFI_IE_VENDOR_SPECIFIC;
    out[1] = payload_len as u8;
    out[2..5].copy_from_slice(&NAN_OUI);
    out[5] = NAN_OUI_TYPE_IE;
    out[6..total].copy_from_slice(attrs);
    Ok(total)
}

/// Parse a NAN Sync Beacon body (starting at the 12-byte 802.11 fixed parameters) given its BSSID.
///
/// Rejects beacons whose BSSID is not a valid NAN Cluster ID (`50:6F:9A:01:xx:yy`) or whose
/// IE list does not contain a NAN Vendor IE.
pub fn parse_sync_beacon<'a>(bssid: [u8; 6], body: &'a [u8]) -> Result<SyncBeacon<'a>, NanError> {
    let cluster_id = ClusterId::from_bytes(bssid)?;
    if body.len() < BEACON_FIXED_LEN {
        return Err(NanError::Truncated);
    }
    let timestamp_us = u64::from_le_bytes([
        body[0], body[1], body[2], body[3], body[4], body[5], body[6], body[7],
    ]);
    let beacon_interval_tu = u16::from_le_bytes([body[8], body[9]]);
    let capability = u16::from_le_bytes([body[10], body[11]]);
    let attrs = find_nan_ie(&body[BEACON_FIXED_LEN..])?;

    Ok(SyncBeacon {
        cluster_id,
        timestamp_us,
        beacon_interval_tu,
        capability,
        attrs,
    })
}

/// Parse a NAN Service Discovery Frame (SDF) Public Action body.
///
/// Expected prefix: `[0x04, 0x09, 0x50, 0x6F, 0x9A, 0x13]`.
/// Returns the borrowed NAN attribute payload slice following the 6-byte header.
pub fn parse_sdf_action(frame: &[u8]) -> Result<&[u8], NanError> {
    if frame.len() < SDF_HEADER_LEN {
        return Err(NanError::Truncated);
    }
    if frame[0] != NAN_PUBLIC_ACTION_CATEGORY
        || frame[1] != NAN_PUBLIC_ACTION_VENDOR
        || frame[2..5] != NAN_OUI
        || frame[5] != NAN_OUI_TYPE_SDF
    {
        return Err(NanError::NotNanFrame);
    }
    Ok(&frame[SDF_HEADER_LEN..])
}

/// Encode a NAN Service Discovery Frame (SDF) Public Action body wrapping `attrs` into `out`.
///
/// Layout: `[0x04, 0x09, 0x50, 0x6F, 0x9A, 0x13, attrs...]`.
pub fn encode_sdf_action(attrs: &[u8], out: &mut [u8]) -> Result<usize, NanError> {
    let total = SDF_HEADER_LEN
        .checked_add(attrs.len())
        .ok_or(NanError::BufferTooSmall)?;
    if out.len() < total {
        return Err(NanError::BufferTooSmall);
    }
    out[0] = NAN_PUBLIC_ACTION_CATEGORY;
    out[1] = NAN_PUBLIC_ACTION_VENDOR;
    out[2..5].copy_from_slice(&NAN_OUI);
    out[5] = NAN_OUI_TYPE_SDF;
    out[SDF_HEADER_LEN..total].copy_from_slice(attrs);
    Ok(total)
}
