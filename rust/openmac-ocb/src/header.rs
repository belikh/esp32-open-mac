//! IEEE 802.11 Data / QoS Data MAC header and LLC/SNAP codecs for OCB mode.

use crate::{is_wildcard_bssid, MacAddr, OcbError, WILDCARD_BSSID};

/// Standard 3-address 802.11 Data header length in bytes.
pub const MAC_HEADER_DATA_LEN: usize = 24;
/// Standard 3-address 802.11 QoS Data header length in bytes.
pub const MAC_HEADER_QOS_DATA_LEN: usize = 26;
/// LLC/SNAP header length in bytes (`AA AA 03 00 00 00 <ethertype>`).
pub const LLC_SNAP_HEADER_LEN: usize = 8;

/// Frame Control Type field value for Data frames.
pub const FC_TYPE_DATA: u16 = 0b10;
/// Frame Control Subtype field value for plain Data frames.
pub const FC_SUBTYPE_DATA: u16 = 0b0000;
/// Frame Control Subtype field value for QoS Data frames.
pub const FC_SUBTYPE_QOS_DATA: u16 = 0b1000;

/// Frame Control `To DS` bit (bit 8).
pub const FC_TO_DS: u16 = 1 << 8;
/// Frame Control `From DS` bit (bit 9).
pub const FC_FROM_DS: u16 = 1 << 9;
/// Frame Control `More Fragments` bit (bit 10).
pub const FC_MORE_FRAG: u16 = 1 << 10;
/// Frame Control `Retry` bit (bit 11).
pub const FC_RETRY: u16 = 1 << 11;
/// Frame Control `Power Management` bit (bit 12).
pub const FC_PWR_MGT: u16 = 1 << 12;
/// Frame Control `More Data` bit (bit 13).
pub const FC_MORE_DATA: u16 = 1 << 13;
/// Frame Control `Protected Frame` bit (bit 14).
pub const FC_PROTECTED: u16 = 1 << 14;
/// Frame Control `Order` / `+HTC` bit (bit 15).
pub const FC_ORDER: u16 = 1 << 15;

const LLC_SNAP_PREFIX: [u8; 6] = [0xAA, 0xAA, 0x03, 0x00, 0x00, 0x00];

/// Frame kind supported by OCB Data framing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OcbFrameKind {
    /// Non-QoS Data frame (24-byte MAC header).
    Data,
    /// QoS Data frame (26-byte MAC header with QoS Control field).
    QoSData,
}

/// Decoded 3-address IEEE 802.11 Data or QoS Data MAC header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OcbDataHeader {
    /// Raw 16-bit Frame Control field.
    pub frame_control: u16,
    /// 16-bit Duration/ID field.
    pub duration_id: u16,
    /// Address 1 (Destination Address / RA).
    pub addr1: MacAddr,
    /// Address 2 (Source Address / TA).
    pub addr2: MacAddr,
    /// Address 3 (BSSID — `FF:FF:FF:FF:FF:FF` in OCB mode).
    pub addr3: MacAddr,
    /// 16-bit Sequence Control field (4-bit fragment, 12-bit sequence number).
    pub seq_ctrl: u16,
    /// Optional 16-bit QoS Control field (present when subtype is QoS Data).
    pub qos_ctrl: Option<u16>,
}

impl OcbDataHeader {
    /// Construct a plain 802.11 OCB Data header with wildcard BSSID and DS flags cleared.
    #[inline]
    pub const fn new_data(da: MacAddr, sa: MacAddr, seq_num: u16) -> Self {
        Self {
            frame_control: (FC_SUBTYPE_DATA << 4) | (FC_TYPE_DATA << 2),
            duration_id: 0,
            addr1: da,
            addr2: sa,
            addr3: WILDCARD_BSSID,
            seq_ctrl: (seq_num & 0x0FFF) << 4,
            qos_ctrl: None,
        }
    }

    /// Construct an 802.11 OCB QoS Data header with wildcard BSSID, DS flags cleared, and TID.
    #[inline]
    pub const fn new_qos_data(da: MacAddr, sa: MacAddr, seq_num: u16, tid: u8) -> Self {
        Self {
            frame_control: (FC_SUBTYPE_QOS_DATA << 4) | (FC_TYPE_DATA << 2),
            duration_id: 0,
            addr1: da,
            addr2: sa,
            addr3: WILDCARD_BSSID,
            seq_ctrl: (seq_num & 0x0FFF) << 4,
            qos_ctrl: Some((tid as u16) & 0x000F),
        }
    }

    /// Returns the frame kind (Data or QoS Data), or `None` if Frame Control is invalid.
    #[inline]
    pub const fn kind(&self) -> Option<OcbFrameKind> {
        let ftype = (self.frame_control >> 2) & 0x03;
        let subtype = (self.frame_control >> 4) & 0x0F;
        if ftype != FC_TYPE_DATA {
            return None;
        }
        match subtype {
            FC_SUBTYPE_DATA => Some(OcbFrameKind::Data),
            FC_SUBTYPE_QOS_DATA => Some(OcbFrameKind::QoSData),
            _ => None,
        }
    }

    /// Returns the encoded MAC header length in bytes (24 or 26).
    #[inline]
    pub const fn header_len(&self) -> usize {
        if self.qos_ctrl.is_some() {
            MAC_HEADER_QOS_DATA_LEN
        } else {
            MAC_HEADER_DATA_LEN
        }
    }

    /// 12-bit sequence number from `seq_ctrl`.
    #[inline]
    pub const fn sequence_number(&self) -> u16 {
        (self.seq_ctrl >> 4) & 0x0FFF
    }

    /// 4-bit fragment number from `seq_ctrl`.
    #[inline]
    pub const fn fragment_number(&self) -> u8 {
        (self.seq_ctrl & 0x000F) as u8
    }

    /// 4-bit Traffic Identifier (TID) from `qos_ctrl`, if present.
    #[inline]
    pub const fn tid(&self) -> Option<u8> {
        match self.qos_ctrl {
            Some(q) => Some((q & 0x000F) as u8),
            None => None,
        }
    }

    /// 2-bit Ack Policy field (bits 5..=6) from `qos_ctrl`, if present.
    #[inline]
    pub const fn ack_policy(&self) -> Option<u8> {
        match self.qos_ctrl {
            Some(q) => Some(((q >> 5) & 0x03) as u8),
            None => None,
        }
    }

    /// Returns `true` if `To DS` is set.
    #[inline]
    pub const fn to_ds(&self) -> bool {
        (self.frame_control & FC_TO_DS) != 0
    }

    /// Returns `true` if `From DS` is set.
    #[inline]
    pub const fn from_ds(&self) -> bool {
        (self.frame_control & FC_FROM_DS) != 0
    }

    /// Returns `true` if the `Protected Frame` bit is set.
    #[inline]
    pub const fn is_protected(&self) -> bool {
        (self.frame_control & FC_PROTECTED) != 0
    }

    /// Returns `true` if Address 3 is the wildcard BSSID (`FF:FF:FF:FF:FF:FF`).
    #[inline]
    pub const fn has_wildcard_bssid(&self) -> bool {
        is_wildcard_bssid(&self.addr3)
    }

    /// Returns `true` if Address 1 is the broadcast address (`FF:FF:FF:FF:FF:FF`).
    #[inline]
    pub const fn is_broadcast_da(&self) -> bool {
        is_wildcard_bssid(&self.addr1)
    }

    /// Returns `true` if the multicast (I/G) bit is set in Address 1.
    #[inline]
    pub const fn is_multicast_da(&self) -> bool {
        (self.addr1[0] & 0x01) != 0
    }
}

/// Parse an 802.11 Data or QoS Data MAC header without validating OCB policy rules.
///
/// Returns the decoded header and the remaining frame body slice.
pub fn parse_ocb_header(bytes: &[u8]) -> Result<(OcbDataHeader, &[u8]), OcbError> {
    let fc_bytes = bytes.get(0..2).ok_or(OcbError::Truncated)?;
    let dur_bytes = bytes.get(2..4).ok_or(OcbError::Truncated)?;
    let a1 = bytes.get(4..10).ok_or(OcbError::Truncated)?;
    let a2 = bytes.get(10..16).ok_or(OcbError::Truncated)?;
    let a3 = bytes.get(16..22).ok_or(OcbError::Truncated)?;
    let seq_bytes = bytes.get(22..24).ok_or(OcbError::Truncated)?;

    let frame_control = u16::from_le_bytes([fc_bytes[0], fc_bytes[1]]);
    let ftype = (frame_control >> 2) & 0x03;
    let subtype = (frame_control >> 4) & 0x0F;
    if ftype != FC_TYPE_DATA {
        return Err(OcbError::UnsupportedFrameType);
    }

    let (qos_ctrl, body_offset) = match subtype {
        FC_SUBTYPE_DATA => (None, MAC_HEADER_DATA_LEN),
        FC_SUBTYPE_QOS_DATA => {
            let qos_bytes = bytes.get(24..26).ok_or(OcbError::Truncated)?;
            (
                Some(u16::from_le_bytes([qos_bytes[0], qos_bytes[1]])),
                MAC_HEADER_QOS_DATA_LEN,
            )
        }
        _ => return Err(OcbError::UnsupportedFrameType),
    };

    let duration_id = u16::from_le_bytes([dur_bytes[0], dur_bytes[1]]);
    let seq_ctrl = u16::from_le_bytes([seq_bytes[0], seq_bytes[1]]);

    let mut addr1 = [0u8; 6];
    let mut addr2 = [0u8; 6];
    let mut addr3 = [0u8; 6];
    addr1.copy_from_slice(a1);
    addr2.copy_from_slice(a2);
    addr3.copy_from_slice(a3);

    let header = OcbDataHeader {
        frame_control,
        duration_id,
        addr1,
        addr2,
        addr3,
        seq_ctrl,
        qos_ctrl,
    };

    let rest = bytes.get(body_offset..).ok_or(OcbError::Truncated)?;
    Ok((header, rest))
}

/// Encode an 802.11 Data or QoS Data MAC header into `out`.
///
/// Ensures `qos_ctrl` matches the Frame Control subtype before writing.
pub fn encode_ocb_header(header: &OcbDataHeader, out: &mut [u8]) -> Result<usize, OcbError> {
    let kind = header.kind().ok_or(OcbError::UnsupportedFrameType)?;
    let expected_len = match (kind, header.qos_ctrl) {
        (OcbFrameKind::Data, None) => MAC_HEADER_DATA_LEN,
        (OcbFrameKind::QoSData, Some(_)) => MAC_HEADER_QOS_DATA_LEN,
        _ => return Err(OcbError::UnsupportedFrameType),
    };

    let dst = out.get_mut(0..expected_len).ok_or(OcbError::BufferTooSmall)?;
    dst[0..2].copy_from_slice(&header.frame_control.to_le_bytes());
    dst[2..4].copy_from_slice(&header.duration_id.to_le_bytes());
    dst[4..10].copy_from_slice(&header.addr1);
    dst[10..16].copy_from_slice(&header.addr2);
    dst[16..22].copy_from_slice(&header.addr3);
    dst[22..24].copy_from_slice(&header.seq_ctrl.to_le_bytes());
    if let Some(qos) = header.qos_ctrl {
        dst[24..26].copy_from_slice(&qos.to_le_bytes());
    }
    Ok(expected_len)
}

/// Parse an 8-byte IEEE 802.2 LLC/SNAP header (`AA AA 03 00 00 00 <ethertype>`).
pub fn parse_llc_snap(bytes: &[u8]) -> Result<(u16, &[u8]), OcbError> {
    let hdr = bytes
        .get(0..LLC_SNAP_HEADER_LEN)
        .ok_or(OcbError::Truncated)?;
    if hdr[0..6] != LLC_SNAP_PREFIX {
        return Err(OcbError::InvalidLlcSnap);
    }
    let ethertype = u16::from_be_bytes([hdr[6], hdr[7]]);
    let rest = bytes
        .get(LLC_SNAP_HEADER_LEN..)
        .ok_or(OcbError::Truncated)?;
    Ok((ethertype, rest))
}

/// Encode an 8-byte IEEE 802.2 LLC/SNAP header for the given big-endian `ethertype`.
pub fn encode_llc_snap(ethertype: u16, out: &mut [u8]) -> Result<usize, OcbError> {
    let dst = out
        .get_mut(0..LLC_SNAP_HEADER_LEN)
        .ok_or(OcbError::BufferTooSmall)?;
    dst[0..6].copy_from_slice(&LLC_SNAP_PREFIX);
    dst[6..8].copy_from_slice(&ethertype.to_be_bytes());
    Ok(LLC_SNAP_HEADER_LEN)
}
