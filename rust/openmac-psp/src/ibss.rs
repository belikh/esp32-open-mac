//! IEEE 802.11 IBSS framing codecs for Sony PSP Ad-Hoc Beacons and Data frames.

use crate::ie::{encode_sony_ie, find_sony_ie, find_ssid_ie, PspVendorIe, WIFI_IE_SSID};
use crate::ssid::PspSsid;
use crate::PspError;

/// Standard 3-address IEEE 802.11 MAC header length (bytes).
pub const WIFI_HEADER_LEN: usize = 24;

/// Fixed parameters length in IEEE 802.11 Beacon / Probe Response frames:
/// timestamp(8) + beacon_interval(2) + capability_info(2) = 12 bytes.
pub const BEACON_FIXED_LEN: usize = 12;

/// Frame Control type for Management frames.
pub const FC_TYPE_MGMT: u8 = 0;

/// Frame Control type for Data frames.
pub const FC_TYPE_DATA: u8 = 2;

/// Management subtype for Probe Request.
pub const FC_SUBTYPE_PROBE_REQ: u8 = 4;

/// Management subtype for Probe Response.
pub const FC_SUBTYPE_PROBE_RESP: u8 = 5;

/// Management subtype for Beacon.
pub const FC_SUBTYPE_BEACON: u8 = 8;

/// Data subtype for plain Data.
pub const FC_SUBTYPE_DATA: u8 = 0;

/// Capability Info bit indicating an IBSS (Ad-Hoc) network.
pub const CAP_IBSS: u16 = 1 << 1;

/// Capability Info bit indicating Privacy (WEP/encryption).
pub const CAP_PRIVACY: u16 = 1 << 4;

/// Capability Info bit indicating Short Preamble support.
pub const CAP_SHORT_PREAMBLE: u16 = 1 << 5;

/// Parsed 24-byte IEEE 802.11 MAC header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WifiHeader {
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

impl WifiHeader {
    /// Build a Frame Control value from type, subtype, and raw flags byte.
    pub const fn make_frame_control(frame_type: u8, subtype: u8, flags: u8) -> u16 {
        let low = ((frame_type & 0x03) << 2) | ((subtype & 0x0F) << 4);
        u16::from_le_bytes([low, flags])
    }

    /// Return the 2-bit Frame Control type field.
    pub const fn frame_type(&self) -> u8 {
        ((self.frame_control & 0x000C) >> 2) as u8
    }

    /// Return the 4-bit Frame Control subtype field.
    pub const fn subtype(&self) -> u8 {
        ((self.frame_control & 0x00F0) >> 4) as u8
    }

    /// Return the `ToDS` flag bit.
    pub const fn to_ds(&self) -> bool {
        (self.frame_control & (1 << 8)) != 0
    }

    /// Return the `FromDS` flag bit.
    pub const fn from_ds(&self) -> bool {
        (self.frame_control & (1 << 9)) != 0
    }

    /// Return `true` for IBSS distribution-system-free frames (`ToDS=0, FromDS=0`).
    pub const fn is_ibss_ds_flags(&self) -> bool {
        !self.to_ds() && !self.from_ds()
    }
}

/// Parse a 24-byte IEEE 802.11 header and return `(header, body)`.
pub fn parse_wifi_header(buf: &[u8]) -> Result<(WifiHeader, &[u8]), PspError> {
    if buf.len() < WIFI_HEADER_LEN {
        return Err(PspError::Truncated);
    }
    let header = WifiHeader {
        frame_control: read_u16_le(buf, 0)?,
        duration_us: read_u16_le(buf, 2)?,
        addr1: read_mac(buf, 4)?,
        addr2: read_mac(buf, 10)?,
        addr3: read_mac(buf, 16)?,
        seq_ctrl: read_u16_le(buf, 22)?,
    };
    let body = buf.get(WIFI_HEADER_LEN..).ok_or(PspError::Truncated)?;
    Ok((header, body))
}

/// Encode a 24-byte IEEE 802.11 header into `out`.
pub fn encode_wifi_header(hdr: &WifiHeader, out: &mut [u8]) -> Result<usize, PspError> {
    let dst = out
        .get_mut(..WIFI_HEADER_LEN)
        .ok_or(PspError::BufferTooSmall)?;
    dst[0..2].copy_from_slice(&hdr.frame_control.to_le_bytes());
    dst[2..4].copy_from_slice(&hdr.duration_us.to_le_bytes());
    dst[4..10].copy_from_slice(&hdr.addr1);
    dst[10..16].copy_from_slice(&hdr.addr2);
    dst[16..22].copy_from_slice(&hdr.addr3);
    dst[22..24].copy_from_slice(&hdr.seq_ctrl.to_le_bytes());
    Ok(WIFI_HEADER_LEN)
}

/// Parse an IBSS Data frame header (`ToDS=0, FromDS=0`, type=Data, subtype=Data).
pub fn parse_ibss_data_header(buf: &[u8]) -> Result<(WifiHeader, &[u8]), PspError> {
    let (hdr, body) = parse_wifi_header(buf)?;
    if hdr.frame_type() != FC_TYPE_DATA
        || hdr.subtype() != FC_SUBTYPE_DATA
        || !hdr.is_ibss_ds_flags()
    {
        return Err(PspError::NotIbssFrame);
    }
    Ok((hdr, body))
}

/// Encode an IBSS Data frame header (`ToDS=0, FromDS=0`) into `out`.
pub fn encode_ibss_data_header(
    dst_mac: [u8; 6],
    src_mac: [u8; 6],
    bssid: [u8; 6],
    seq_ctrl: u16,
    duration_us: u16,
    out: &mut [u8],
) -> Result<usize, PspError> {
    let hdr = WifiHeader {
        frame_control: WifiHeader::make_frame_control(FC_TYPE_DATA, FC_SUBTYPE_DATA, 0x00),
        duration_us,
        addr1: dst_mac,
        addr2: src_mac,
        addr3: bssid,
        seq_ctrl,
    };
    encode_wifi_header(&hdr, out)
}

/// Parsed Sony PSP Ad-Hoc IBSS Beacon or Probe Response frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IbssBeacon {
    /// Outer IEEE 802.11 MAC header.
    pub header: WifiHeader,
    /// TSF timestamp in microseconds.
    pub timestamp_us: u64,
    /// Beacon interval in Time Units (1 TU = 1024 us).
    pub beacon_interval_tu: u16,
    /// IEEE 802.11 capability info bitfield (must include [`CAP_IBSS`]).
    pub capability: u16,
    /// Parsed PSP Ad-Hoc SSID.
    pub ssid: PspSsid,
    /// Parsed Sony PSP vendor IE, if present.
    pub vendor_ie: Option<PspVendorIe>,
}

/// Parse an IEEE 802.11 IBSS Beacon or Probe Response frame carrying a PSP SSID.
pub fn parse_ibss_beacon(buf: &[u8]) -> Result<IbssBeacon, PspError> {
    let (header, body) = parse_wifi_header(buf)?;
    let is_beacon_or_probe = header.frame_type() == FC_TYPE_MGMT
        && (header.subtype() == FC_SUBTYPE_BEACON || header.subtype() == FC_SUBTYPE_PROBE_RESP);
    if !is_beacon_or_probe {
        return Err(PspError::NotIbssFrame);
    }
    if body.len() < BEACON_FIXED_LEN {
        return Err(PspError::Truncated);
    }
    let timestamp_us = read_u64_le(body, 0)?;
    let beacon_interval_tu = read_u16_le(body, 8)?;
    let capability = read_u16_le(body, 10)?;
    if (capability & CAP_IBSS) == 0 {
        return Err(PspError::NotIbssFrame);
    }
    let tagged = body.get(BEACON_FIXED_LEN..).ok_or(PspError::Truncated)?;
    let raw_ssid = find_ssid_ie(tagged)?;
    let ssid = PspSsid::parse(raw_ssid)?;
    let vendor_ie = match find_sony_ie(tagged) {
        Ok(ie) => Some(ie),
        Err(PspError::NotPspFrame) => None,
        Err(err) => return Err(err),
    };

    Ok(IbssBeacon {
        header,
        timestamp_us,
        beacon_interval_tu,
        capability,
        ssid,
        vendor_ie,
    })
}

/// Encode a Sony PSP Ad-Hoc IBSS Beacon frame into `out`.
pub fn encode_ibss_beacon(beacon: &IbssBeacon, out: &mut [u8]) -> Result<usize, PspError> {
    if (beacon.capability & CAP_IBSS) == 0 {
        return Err(PspError::NotIbssFrame);
    }
    let mut offset = encode_wifi_header(&beacon.header, out)?;

    let fixed = out
        .get_mut(offset..offset + BEACON_FIXED_LEN)
        .ok_or(PspError::BufferTooSmall)?;
    fixed[0..8].copy_from_slice(&beacon.timestamp_us.to_le_bytes());
    fixed[8..10].copy_from_slice(&beacon.beacon_interval_tu.to_le_bytes());
    fixed[10..12].copy_from_slice(&beacon.capability.to_le_bytes());
    offset += BEACON_FIXED_LEN;

    // Encode SSID IE.
    let mut ssid_buf = [0u8; crate::ssid::MAX_SSID_LEN];
    let ssid_len = beacon.ssid.encode(&mut ssid_buf)?;
    let ssid_ie_dst = out
        .get_mut(offset..offset + 2 + ssid_len)
        .ok_or(PspError::BufferTooSmall)?;
    ssid_ie_dst[0] = WIFI_IE_SSID;
    ssid_ie_dst[1] = ssid_len as u8;
    ssid_ie_dst[2..2 + ssid_len].copy_from_slice(&ssid_buf[..ssid_len]);
    offset += 2 + ssid_len;

    // Encode optional Sony vendor IE.
    if let Some(ref vendor) = beacon.vendor_ie {
        let written = encode_sony_ie(vendor, out.get_mut(offset..).ok_or(PspError::BufferTooSmall)?)?;
        offset += written;
    }

    Ok(offset)
}

fn read_u16_le(buf: &[u8], offset: usize) -> Result<u16, PspError> {
    let b0 = *buf.get(offset).ok_or(PspError::Truncated)?;
    let b1 = *buf.get(offset + 1).ok_or(PspError::Truncated)?;
    Ok(u16::from_le_bytes([b0, b1]))
}

fn read_u64_le(buf: &[u8], offset: usize) -> Result<u64, PspError> {
    let s = buf.get(offset..offset + 8).ok_or(PspError::Truncated)?;
    Ok(u64::from_le_bytes([
        s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
    ]))
}

fn read_mac(buf: &[u8], offset: usize) -> Result<[u8; 6], PspError> {
    let s = buf.get(offset..offset + 6).ok_or(PspError::Truncated)?;
    Ok([s[0], s[1], s[2], s[3], s[4], s[5]])
}
