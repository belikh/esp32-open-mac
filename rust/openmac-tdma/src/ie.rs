//! Vendor-specific IE (`0xDD`) identification and TLV parsing for
//! Ubiquiti AirMAX-style and MikroTik Nstreme-style TDMA elements.

use crate::TdmaError;

/// Standard IEEE 802.11 Vendor Specific element ID.
pub const WIFI_IE_VENDOR_SPECIFIC: u8 = 0xDD;

/// Ubiquiti Networks legacy OUI (`00:15:6D`).
pub const UBNT_OUI_LEGACY: [u8; 3] = [0x00, 0x15, 0x6D];
/// Ubiquiti Networks alternate OUI (`00:27:22`).
pub const UBNT_OUI_ALT: [u8; 3] = [0x00, 0x27, 0x22];
/// Vendor IE type byte for AirMAX-style TDMA metadata.
pub const UBNT_AIRMAX_IE_TYPE: u8 = 0x01;

/// MikroTikls SIA OUI (`00:0C:42`).
pub const MIKROTIK_OUI: [u8; 3] = [0x00, 0x0C, 0x42];
/// Vendor IE type byte for Nstreme-style polling metadata.
pub const MIKROTIK_NSTREME_IE_TYPE: u8 = 0x01;
/// Vendor IE type byte for NV2-style TDMA metadata.
pub const MIKROTIK_NV2_IE_TYPE: u8 = 0x02;

/// Identified proprietary TDMA vendor IE protocol.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VendorProtocol {
    /// Ubiquiti AirMAX-style TDMA element.
    UbiquitiAirMax,
    /// MikroTik Nstreme-style polling element.
    MikroTikNstreme,
    /// MikroTik NV2-style TDMA element.
    MikroTikNv2,
    /// Unrecognised OUI.
    Unknown([u8; 3]),
}

/// Zero-copy view of a parsed Vendor Specific IE (`0xDD`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VendorIe<'a> {
    /// 3-byte organisationally unique identifier.
    pub oui: [u8; 3],
    /// Vendor-specific OUI type byte.
    pub oui_type: u8,
    /// Classified vendor protocol.
    pub protocol: VendorProtocol,
    /// Payload immediately following `OUI + OUI type`.
    pub payload: &'a [u8],
}

impl<'a> VendorIe<'a> {
    /// Classify a `(oui, oui_type)` pair into a [`VendorProtocol`].
    #[inline]
    pub const fn classify(oui: [u8; 3], oui_type: u8) -> VendorProtocol {
        if (oui[0] == UBNT_OUI_LEGACY[0]
            && oui[1] == UBNT_OUI_LEGACY[1]
            && oui[2] == UBNT_OUI_LEGACY[2])
            || (oui[0] == UBNT_OUI_ALT[0]
                && oui[1] == UBNT_OUI_ALT[1]
                && oui[2] == UBNT_OUI_ALT[2])
        {
            if oui_type == UBNT_AIRMAX_IE_TYPE {
                VendorProtocol::UbiquitiAirMax
            } else {
                VendorProtocol::Unknown(oui)
            }
        } else if oui[0] == MIKROTIK_OUI[0]
            && oui[1] == MIKROTIK_OUI[1]
            && oui[2] == MIKROTIK_OUI[2]
        {
            match oui_type {
                MIKROTIK_NSTREME_IE_TYPE => VendorProtocol::MikroTikNstreme,
                MIKROTIK_NV2_IE_TYPE => VendorProtocol::MikroTikNv2,
                _ => VendorProtocol::Unknown(oui),
            }
        } else {
            VendorProtocol::Unknown(oui)
        }
    }
}

/// Parse a single Vendor Specific IE (`[0xDD, len, oui0, oui1, oui2, type, payload...]`).
pub fn parse_vendor_ie(bytes: &[u8]) -> Result<(VendorIe<'_>, &[u8]), TdmaError> {
    let hdr = bytes.get(0..2).ok_or(TdmaError::Truncated)?;
    if hdr[0] != WIFI_IE_VENDOR_SPECIFIC {
        return Err(TdmaError::NotVendorIe);
    }
    let ie_len = hdr[1] as usize;
    if ie_len < 4 {
        return Err(TdmaError::Truncated);
    }
    let end = 2usize.checked_add(ie_len).ok_or(TdmaError::Truncated)?;
    let body = bytes.get(2..end).ok_or(TdmaError::Truncated)?;
    let rest = bytes.get(end..).ok_or(TdmaError::Truncated)?;

    let oui = [body[0], body[1], body[2]];
    let oui_type = body[3];
    let payload = &body[4..];
    let protocol = VendorIe::classify(oui, oui_type);

    Ok((
        VendorIe {
            oui,
            oui_type,
            protocol,
            payload,
        },
        rest,
    ))
}

/// Encode a Vendor Specific IE into `out`.
pub fn encode_vendor_ie(
    oui: [u8; 3],
    oui_type: u8,
    payload: &[u8],
    out: &mut [u8],
) -> Result<usize, TdmaError> {
    let ie_len = 4usize
        .checked_add(payload.len())
        .ok_or(TdmaError::BufferTooSmall)?;
    if ie_len > u8::MAX as usize {
        return Err(TdmaError::BufferTooSmall);
    }
    let total = 2 + ie_len;
    let dst = out.get_mut(0..total).ok_or(TdmaError::BufferTooSmall)?;
    dst[0] = WIFI_IE_VENDOR_SPECIFIC;
    dst[1] = ie_len as u8;
    dst[2..5].copy_from_slice(&oui);
    dst[5] = oui_type;
    dst[6..total].copy_from_slice(payload);
    Ok(total)
}

/// Iterator that walks an 802.11 IE buffer and yields decoded [`VendorIe`] items.
///
/// Stops cleanly if a trailing IE is truncated.
pub struct VendorIeIter<'a> {
    remaining: &'a [u8],
}

impl<'a> VendorIeIter<'a> {
    /// Create a new iterator over a raw sequence of 802.11 information elements.
    #[inline]
    pub const fn new(ies: &'a [u8]) -> Self {
        Self { remaining: ies }
    }
}

impl<'a> Iterator for VendorIeIter<'a> {
    type Item = VendorIe<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        while self.remaining.len() >= 2 {
            let id = self.remaining[0];
            let len = self.remaining[1] as usize;
            let end = 2usize.checked_add(len)?;
            let slice = self.remaining.get(0..end)?;
            self.remaining = self.remaining.get(end..)?;

            if id == WIFI_IE_VENDOR_SPECIFIC && len >= 4 {
                if let Ok((ie, _)) = parse_vendor_ie(slice) {
                    return Some(ie);
                }
            }
        }
        None
    }
}

/// Encode a single `(tag: u8, len: u8, value: &[u8])` TLV into `out`.
pub fn encode_tlv(tag: u8, value: &[u8], out: &mut [u8]) -> Result<usize, TdmaError> {
    if value.len() > u8::MAX as usize {
        return Err(TdmaError::InvalidTlvLength);
    }
    let total = 2 + value.len();
    let dst = out.get_mut(0..total).ok_or(TdmaError::BufferTooSmall)?;
    dst[0] = tag;
    dst[1] = value.len() as u8;
    dst[2..total].copy_from_slice(value);
    Ok(total)
}

/// AirMAX-style vendor IE TLV tag identifiers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AirMaxTag {
    /// Protocol version (`u8`).
    Version,
    /// AirMAX operating mode (`u8`: 0=off, 1=polling, 2=TDMA).
    Mode,
    /// Slot duration in microseconds (`u32`, big-endian).
    SlotDurationUs,
    /// Number of slots per superframe (`u16`, big-endian).
    SuperframeSlots,
    /// Connected station count (`u16`, big-endian).
    StationCount,
    /// Polling enabled flag (`u8`: 0 or 1).
    PollingEnabled,
    /// Maximum aggregate frame size in bytes (`u16`, big-endian).
    MaxAggregateBytes,
    /// Unknown or vendor-extended tag.
    Raw(u8),
}

impl AirMaxTag {
    /// Convert a wire tag byte to [`AirMaxTag`].
    #[inline]
    pub const fn from_byte(b: u8) -> Self {
        match b {
            0x01 => AirMaxTag::Version,
            0x02 => AirMaxTag::Mode,
            0x03 => AirMaxTag::SlotDurationUs,
            0x04 => AirMaxTag::SuperframeSlots,
            0x05 => AirMaxTag::StationCount,
            0x06 => AirMaxTag::PollingEnabled,
            0x07 => AirMaxTag::MaxAggregateBytes,
            other => AirMaxTag::Raw(other),
        }
    }

    /// Convert [`AirMaxTag`] to its wire tag byte.
    #[inline]
    pub const fn to_byte(self) -> u8 {
        match self {
            AirMaxTag::Version => 0x01,
            AirMaxTag::Mode => 0x02,
            AirMaxTag::SlotDurationUs => 0x03,
            AirMaxTag::SuperframeSlots => 0x04,
            AirMaxTag::StationCount => 0x05,
            AirMaxTag::PollingEnabled => 0x06,
            AirMaxTag::MaxAggregateBytes => 0x07,
            AirMaxTag::Raw(b) => b,
        }
    }
}

/// Zero-copy AirMAX-style TLV entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AirMaxTlv<'a> {
    pub tag: AirMaxTag,
    pub value: &'a [u8],
}

/// Zero-copy iterator over AirMAX-style TLVs inside a vendor IE payload.
pub struct AirMaxTlvIter<'a> {
    remaining: &'a [u8],
}

impl<'a> AirMaxTlvIter<'a> {
    #[inline]
    pub const fn new(payload: &'a [u8]) -> Self {
        Self { remaining: payload }
    }
}

impl<'a> Iterator for AirMaxTlvIter<'a> {
    type Item = Result<AirMaxTlv<'a>, TdmaError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.remaining.is_empty() {
            return None;
        }
        if self.remaining.len() < 2 {
            self.remaining = &[];
            return Some(Err(TdmaError::Truncated));
        }
        let tag = AirMaxTag::from_byte(self.remaining[0]);
        let len = self.remaining[1] as usize;
        let end = match 2usize.checked_add(len) {
            Some(e) => e,
            None => {
                self.remaining = &[];
                return Some(Err(TdmaError::Truncated));
            }
        };
        let value = match self.remaining.get(2..end) {
            Some(v) => v,
            None => {
                self.remaining = &[];
                return Some(Err(TdmaError::Truncated));
            }
        };
        self.remaining = &self.remaining[end..];
        Some(Ok(AirMaxTlv { tag, value }))
    }
}

/// Summarised fields extracted from an AirMAX-style vendor IE payload.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AirMaxSummary {
    pub version: Option<u8>,
    pub mode: Option<u8>,
    pub slot_duration_us: Option<u32>,
    pub superframe_slots: Option<u16>,
    pub station_count: Option<u16>,
    pub polling_enabled: Option<bool>,
    pub max_aggregate_bytes: Option<u16>,
}

/// Parse an AirMAX-style vendor IE payload into an [`AirMaxSummary`].
pub fn parse_airmax_summary(payload: &[u8]) -> Result<AirMaxSummary, TdmaError> {
    let mut summary = AirMaxSummary::default();
    for item in AirMaxTlvIter::new(payload) {
        let tlv = item?;
        match tlv.tag {
            AirMaxTag::Version => {
                if tlv.value.len() != 1 {
                    return Err(TdmaError::InvalidTlvLength);
                }
                summary.version = Some(tlv.value[0]);
            }
            AirMaxTag::Mode => {
                if tlv.value.len() != 1 {
                    return Err(TdmaError::InvalidTlvLength);
                }
                summary.mode = Some(tlv.value[0]);
            }
            AirMaxTag::SlotDurationUs => {
                if tlv.value.len() != 4 {
                    return Err(TdmaError::InvalidTlvLength);
                }
                summary.slot_duration_us = Some(u32::from_be_bytes([
                    tlv.value[0],
                    tlv.value[1],
                    tlv.value[2],
                    tlv.value[3],
                ]));
            }
            AirMaxTag::SuperframeSlots => {
                if tlv.value.len() != 2 {
                    return Err(TdmaError::InvalidTlvLength);
                }
                summary.superframe_slots = Some(u16::from_be_bytes([tlv.value[0], tlv.value[1]]));
            }
            AirMaxTag::StationCount => {
                if tlv.value.len() != 2 {
                    return Err(TdmaError::InvalidTlvLength);
                }
                summary.station_count = Some(u16::from_be_bytes([tlv.value[0], tlv.value[1]]));
            }
            AirMaxTag::PollingEnabled => {
                if tlv.value.len() != 1 {
                    return Err(TdmaError::InvalidTlvLength);
                }
                summary.polling_enabled = Some(tlv.value[0] != 0);
            }
            AirMaxTag::MaxAggregateBytes => {
                if tlv.value.len() != 2 {
                    return Err(TdmaError::InvalidTlvLength);
                }
                summary.max_aggregate_bytes =
                    Some(u16::from_be_bytes([tlv.value[0], tlv.value[1]]));
            }
            AirMaxTag::Raw(_) => {}
        }
    }
    Ok(summary)
}

/// MikroTik Nstreme/NV2-style vendor IE TLV tag identifiers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NstremeTag {
    /// Protocol version (`u8`).
    Version,
    /// Feature flags bitmask (`u16`, big-endian).
    Flags,
    /// Framing policy (`u8`: 0=none, 1=best-fit, 2=exact-size, 3=dynamic-size).
    FramingPolicy,
    /// Framing limit in bytes (`u16`, big-endian).
    FramingLimit,
    /// TDMA period length in microseconds (`u32`, big-endian).
    TdmaPeriodUs,
    /// Configured cell radius in km (`u16`, big-endian).
    CellRadiusKm,
    /// Polling priority (`u8`).
    PollingPriority,
    /// Unknown or vendor-extended tag.
    Raw(u8),
}

impl NstremeTag {
    #[inline]
    pub const fn from_byte(b: u8) -> Self {
        match b {
            0x01 => NstremeTag::Version,
            0x02 => NstremeTag::Flags,
            0x03 => NstremeTag::FramingPolicy,
            0x04 => NstremeTag::FramingLimit,
            0x05 => NstremeTag::TdmaPeriodUs,
            0x06 => NstremeTag::CellRadiusKm,
            0x07 => NstremeTag::PollingPriority,
            other => NstremeTag::Raw(other),
        }
    }

    #[inline]
    pub const fn to_byte(self) -> u8 {
        match self {
            NstremeTag::Version => 0x01,
            NstremeTag::Flags => 0x02,
            NstremeTag::FramingPolicy => 0x03,
            NstremeTag::FramingLimit => 0x04,
            NstremeTag::TdmaPeriodUs => 0x05,
            NstremeTag::CellRadiusKm => 0x06,
            NstremeTag::PollingPriority => 0x07,
            NstremeTag::Raw(b) => b,
        }
    }
}

/// Zero-copy Nstreme-style TLV entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NstremeTlv<'a> {
    pub tag: NstremeTag,
    pub value: &'a [u8],
}

/// Zero-copy iterator over Nstreme-style TLVs inside a vendor IE payload.
pub struct NstremeTlvIter<'a> {
    remaining: &'a [u8],
}

impl<'a> NstremeTlvIter<'a> {
    #[inline]
    pub const fn new(payload: &'a [u8]) -> Self {
        Self { remaining: payload }
    }
}

impl<'a> Iterator for NstremeTlvIter<'a> {
    type Item = Result<NstremeTlv<'a>, TdmaError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.remaining.is_empty() {
            return None;
        }
        if self.remaining.len() < 2 {
            self.remaining = &[];
            return Some(Err(TdmaError::Truncated));
        }
        let tag = NstremeTag::from_byte(self.remaining[0]);
        let len = self.remaining[1] as usize;
        let end = match 2usize.checked_add(len) {
            Some(e) => e,
            None => {
                self.remaining = &[];
                return Some(Err(TdmaError::Truncated));
            }
        };
        let value = match self.remaining.get(2..end) {
            Some(v) => v,
            None => {
                self.remaining = &[];
                return Some(Err(TdmaError::Truncated));
            }
        };
        self.remaining = &self.remaining[end..];
        Some(Ok(NstremeTlv { tag, value }))
    }
}

/// Summarised fields extracted from an Nstreme-style vendor IE payload.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NstremeSummary {
    pub version: Option<u8>,
    pub flags: Option<u16>,
    pub framing_policy: Option<u8>,
    pub framing_limit: Option<u16>,
    pub tdma_period_us: Option<u32>,
    pub cell_radius_km: Option<u16>,
    pub polling_priority: Option<u8>,
}

/// Parse an Nstreme-style vendor IE payload into an [`NstremeSummary`].
pub fn parse_nstreme_summary(payload: &[u8]) -> Result<NstremeSummary, TdmaError> {
    let mut summary = NstremeSummary::default();
    for item in NstremeTlvIter::new(payload) {
        let tlv = item?;
        match tlv.tag {
            NstremeTag::Version => {
                if tlv.value.len() != 1 {
                    return Err(TdmaError::InvalidTlvLength);
                }
                summary.version = Some(tlv.value[0]);
            }
            NstremeTag::Flags => {
                if tlv.value.len() != 2 {
                    return Err(TdmaError::InvalidTlvLength);
                }
                summary.flags = Some(u16::from_be_bytes([tlv.value[0], tlv.value[1]]));
            }
            NstremeTag::FramingPolicy => {
                if tlv.value.len() != 1 {
                    return Err(TdmaError::InvalidTlvLength);
                }
                summary.framing_policy = Some(tlv.value[0]);
            }
            NstremeTag::FramingLimit => {
                if tlv.value.len() != 2 {
                    return Err(TdmaError::InvalidTlvLength);
                }
                summary.framing_limit = Some(u16::from_be_bytes([tlv.value[0], tlv.value[1]]));
            }
            NstremeTag::TdmaPeriodUs => {
                if tlv.value.len() != 4 {
                    return Err(TdmaError::InvalidTlvLength);
                }
                summary.tdma_period_us = Some(u32::from_be_bytes([
                    tlv.value[0],
                    tlv.value[1],
                    tlv.value[2],
                    tlv.value[3],
                ]));
            }
            NstremeTag::CellRadiusKm => {
                if tlv.value.len() != 2 {
                    return Err(TdmaError::InvalidTlvLength);
                }
                summary.cell_radius_km = Some(u16::from_be_bytes([tlv.value[0], tlv.value[1]]));
            }
            NstremeTag::PollingPriority => {
                if tlv.value.len() != 1 {
                    return Err(TdmaError::InvalidTlvLength);
                }
                summary.polling_priority = Some(tlv.value[0]);
            }
            NstremeTag::Raw(_) => {}
        }
    }
    Ok(summary)
}
