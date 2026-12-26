//! IEEE 802.11u and Hotspot 2.0 Information Element (IE) parsers and encoders.

use crate::AnqpError;

/// IEEE 802.11u Interworking element ID (`107`).
pub const IE_INTERWORKING: u8 = 107;
/// IEEE 802.11u Advertisement Protocol element ID (`108`).
pub const IE_ADVERTISEMENT_PROTOCOL: u8 = 108;
/// IEEE 802.11u Roaming Consortium element ID (`111`).
pub const IE_ROAMING_CONSORTIUM: u8 = 111;
/// IEEE 802.11 Vendor Specific element ID (`221`).
pub const IE_VENDOR_SPECIFIC: u8 = 221;

/// Wi-Fi Alliance OUI (`50:6F:9A`).
pub const WFA_OUI: [u8; 3] = [0x50, 0x6F, 0x9A];
/// HS 2.0 Indication Vendor IE OUI type (`0x10`).
pub const HS20_INDICATION_OUI_TYPE: u8 = 0x10;

/// Raw IEEE 802.11 TLV Information Element.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RawIe<'a> {
    pub id: u8,
    pub body: &'a [u8],
}

/// Zero-copy iterator over tagged IEEE 802.11 Information Elements.
#[derive(Clone, Copy, Debug)]
pub struct IeIter<'a> {
    bytes: &'a [u8],
    failed: bool,
}

impl<'a> IeIter<'a> {
    pub const fn new(bytes: &'a [u8]) -> Self {
        Self {
            bytes,
            failed: false,
        }
    }

    pub const fn remaining(&self) -> &'a [u8] {
        self.bytes
    }
}

impl<'a> Iterator for IeIter<'a> {
    type Item = Result<RawIe<'a>, AnqpError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.failed || self.bytes.is_empty() {
            return None;
        }
        if self.bytes.len() < 2 {
            self.failed = true;
            return Some(Err(AnqpError::Truncated));
        }
        let id = self.bytes[0];
        let len = self.bytes[1] as usize;
        let end = match 2usize.checked_add(len) {
            Some(e) if e <= self.bytes.len() => e,
            _ => {
                self.failed = true;
                return Some(Err(AnqpError::Truncated));
            }
        };
        let body = &self.bytes[2..end];
        self.bytes = &self.bytes[end..];
        Some(Ok(RawIe { id, body }))
    }
}

/// Finds the first IE body matching `elem_id` in a raw IE buffer.
pub fn find_ie(ies: &[u8], elem_id: u8) -> Option<&[u8]> {
    for item in IeIter::new(ies) {
        let ie = item.ok()?;
        if ie.id == elem_id {
            return Some(ie.body);
        }
    }
    None
}

/// Finds and parses the first HS 2.0 Indication Vendor IE (`50:6F:9A:10`).
pub fn find_hs20_indication(ies: &[u8]) -> Option<Result<Hs20IndicationIe, AnqpError>> {
    for item in IeIter::new(ies) {
        let ie = match item {
            Ok(ie) => ie,
            Err(e) => return Some(Err(e)),
        };
        if ie.id == IE_VENDOR_SPECIFIC
            && ie.body.len() >= 4
            && ie.body[..3] == WFA_OUI
            && ie.body[3] == HS20_INDICATION_OUI_TYPE
        {
            return Some(Hs20IndicationIe::parse_body(ie.body));
        }
    }
    None
}

/// IEEE 802.11u Access Network Type (4 bits).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AccessNetworkType {
    Private,
    PrivateWithGuest,
    ChargeablePublic,
    FreePublic,
    PersonalDevice,
    EmergencyServicesOnly,
    TestOrExperimental,
    Wildcard,
    Reserved(u8),
}

impl AccessNetworkType {
    pub const fn from_raw(value: u8) -> Self {
        match value & 0x0F {
            0 => Self::Private,
            1 => Self::PrivateWithGuest,
            2 => Self::ChargeablePublic,
            3 => Self::FreePublic,
            4 => Self::PersonalDevice,
            5 => Self::EmergencyServicesOnly,
            14 => Self::TestOrExperimental,
            15 => Self::Wildcard,
            other => Self::Reserved(other),
        }
    }

    pub const fn to_raw(self) -> u8 {
        match self {
            Self::Private => 0,
            Self::PrivateWithGuest => 1,
            Self::ChargeablePublic => 2,
            Self::FreePublic => 3,
            Self::PersonalDevice => 4,
            Self::EmergencyServicesOnly => 5,
            Self::TestOrExperimental => 14,
            Self::Wildcard => 15,
            Self::Reserved(v) => v & 0x0F,
        }
    }
}

/// Venue Group and Venue Type pair inside the Interworking IE or Venue Name ANQP element.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VenueInfo {
    pub group: u8,
    pub type_code: u8,
}

/// Parsed IEEE 802.11u Interworking IE (`107`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InterworkingIe {
    pub access_network_type: AccessNetworkType,
    pub internet: bool,
    pub asra: bool,
    pub esr: bool,
    pub uesa: bool,
    pub venue_info: Option<VenueInfo>,
    pub hessid: Option<[u8; 6]>,
}

impl InterworkingIe {
    /// Parses the body bytes of an Interworking IE (without the ID and length header).
    pub fn parse_body(body: &[u8]) -> Result<Self, AnqpError> {
        let opts = *body.first().ok_or(AnqpError::Truncated)?;
        let access_network_type = AccessNetworkType::from_raw(opts & 0x0F);
        let internet = (opts & (1 << 4)) != 0;
        let asra = (opts & (1 << 5)) != 0;
        let esr = (opts & (1 << 6)) != 0;
        let uesa = (opts & (1 << 7)) != 0;

        let (venue_info, hessid) = match body.len() {
            1 => (None, None),
            3 => (
                Some(VenueInfo {
                    group: body[1],
                    type_code: body[2],
                }),
                None,
            ),
            7 => {
                let mut mac = [0u8; 6];
                mac.copy_from_slice(&body[1..7]);
                (None, Some(mac))
            }
            9 => {
                let mut mac = [0u8; 6];
                mac.copy_from_slice(&body[3..9]);
                (
                    Some(VenueInfo {
                        group: body[1],
                        type_code: body[2],
                    }),
                    Some(mac),
                )
            }
            _ => return Err(AnqpError::InvalidLength),
        };

        Ok(Self {
            access_network_type,
            internet,
            asra,
            esr,
            uesa,
            venue_info,
            hessid,
        })
    }

    /// Parses a full TLV Interworking IE starting with element ID `107`.
    pub fn parse_ie(bytes: &[u8]) -> Result<Self, AnqpError> {
        let body = expect_tlv(bytes, IE_INTERWORKING)?;
        Self::parse_body(body)
    }

    /// Encodes the full TLV Interworking IE (including ID and length) into `out`.
    pub fn encode_ie(&self, out: &mut [u8]) -> Result<usize, AnqpError> {
        let mut body_len = 1usize;
        if self.venue_info.is_some() {
            body_len += 2;
        }
        if self.hessid.is_some() {
            body_len += 6;
        }
        let total = 2 + body_len;
        if out.len() < total {
            return Err(AnqpError::BufferTooSmall);
        }
        let mut opts = self.access_network_type.to_raw() & 0x0F;
        if self.internet {
            opts |= 1 << 4;
        }
        if self.asra {
            opts |= 1 << 5;
        }
        if self.esr {
            opts |= 1 << 6;
        }
        if self.uesa {
            opts |= 1 << 7;
        }
        out[0] = IE_INTERWORKING;
        out[1] = body_len as u8;
        out[2] = opts;
        let mut idx = 3;
        if let Some(venue) = self.venue_info {
            out[idx] = venue.group;
            out[idx + 1] = venue.type_code;
            idx += 2;
        }
        if let Some(mac) = self.hessid {
            out[idx..idx + 6].copy_from_slice(&mac);
            idx += 6;
        }
        Ok(idx)
    }
}

/// Advertisement Protocol ID values (IEEE 802.11 Table 9-269).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AdvertisementProtocolId {
    Anqp,
    MihInformationService,
    MihCommandAndEventService,
    EmergencyAlertSystem,
    VendorSpecific,
    Other(u8),
}

impl AdvertisementProtocolId {
    pub const fn from_raw(value: u8) -> Self {
        match value {
            0 => Self::Anqp,
            1 => Self::MihInformationService,
            2 => Self::MihCommandAndEventService,
            3 => Self::EmergencyAlertSystem,
            221 => Self::VendorSpecific,
            other => Self::Other(other),
        }
    }

    pub const fn to_raw(self) -> u8 {
        match self {
            Self::Anqp => 0,
            Self::MihInformationService => 1,
            Self::MihCommandAndEventService => 2,
            Self::EmergencyAlertSystem => 3,
            Self::VendorSpecific => 221,
            Self::Other(v) => v,
        }
    }
}

/// A single Advertisement Protocol tuple from IE `108`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AdvertisementProtocolTuple<'a> {
    pub query_response_length_limit: u8,
    pub pame_bi: bool,
    pub protocol_id: AdvertisementProtocolId,
    /// Optional vendor-specific element body (when `protocol_id == VendorSpecific`).
    pub vendor_body: &'a [u8],
}

impl<'a> AdvertisementProtocolTuple<'a> {
    /// Parses a single tuple from the front of `bytes`, returning `(tuple, consumed)`.
    pub fn parse_prefix(bytes: &'a [u8]) -> Result<(Self, usize), AnqpError> {
        if bytes.len() < 2 {
            return Err(AnqpError::Truncated);
        }
        let info = bytes[0];
        let query_response_length_limit = info & 0x7F;
        let pame_bi = (info & 0x80) != 0;
        let protocol_id = AdvertisementProtocolId::from_raw(bytes[1]);
        if protocol_id == AdvertisementProtocolId::VendorSpecific {
            if bytes.len() < 4 || bytes[2] != IE_VENDOR_SPECIFIC {
                return Err(AnqpError::InvalidValue);
            }
            let vlen = bytes[3] as usize;
            let end = 4usize.checked_add(vlen).ok_or(AnqpError::Truncated)?;
            if end > bytes.len() {
                return Err(AnqpError::Truncated);
            }
            Ok((
                Self {
                    query_response_length_limit,
                    pame_bi,
                    protocol_id,
                    vendor_body: &bytes[4..end],
                },
                end,
            ))
        } else {
            Ok((
                Self {
                    query_response_length_limit,
                    pame_bi,
                    protocol_id,
                    vendor_body: &[],
                },
                2,
            ))
        }
    }

    /// Encodes a single tuple into `out`, returning bytes written.
    pub fn encode(&self, out: &mut [u8]) -> Result<usize, AnqpError> {
        let info = (self.query_response_length_limit & 0x7F) | if self.pame_bi { 0x80 } else { 0 };
        if self.protocol_id == AdvertisementProtocolId::VendorSpecific {
            if self.vendor_body.len() > u8::MAX as usize {
                return Err(AnqpError::InvalidLength);
            }
            let total = 4 + self.vendor_body.len();
            if out.len() < total {
                return Err(AnqpError::BufferTooSmall);
            }
            out[0] = info;
            out[1] = IE_VENDOR_SPECIFIC;
            out[2] = IE_VENDOR_SPECIFIC;
            out[3] = self.vendor_body.len() as u8;
            out[4..total].copy_from_slice(self.vendor_body);
            Ok(total)
        } else {
            if out.len() < 2 {
                return Err(AnqpError::BufferTooSmall);
            }
            out[0] = info;
            out[1] = self.protocol_id.to_raw();
            Ok(2)
        }
    }
}

/// Zero-copy view over an IEEE 802.11u Advertisement Protocol IE (`108`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AdvertisementProtocolIe<'a> {
    body: &'a [u8],
}

impl<'a> AdvertisementProtocolIe<'a> {
    pub fn parse_body(body: &'a [u8]) -> Result<Self, AnqpError> {
        if body.is_empty() {
            return Err(AnqpError::InvalidLength);
        }
        // Validate every tuple upfront so iteration is well-formed.
        let mut rest = body;
        while !rest.is_empty() {
            let (_, consumed) = AdvertisementProtocolTuple::parse_prefix(rest)?;
            rest = &rest[consumed..];
        }
        Ok(Self { body })
    }

    pub fn parse_ie(bytes: &'a [u8]) -> Result<Self, AnqpError> {
        let body = expect_tlv(bytes, IE_ADVERTISEMENT_PROTOCOL)?;
        Self::parse_body(body)
    }

    pub const fn tuples(&self) -> AdvertisementProtocolTupleIter<'a> {
        AdvertisementProtocolTupleIter {
            bytes: self.body,
            failed: false,
        }
    }

    pub fn supports_anqp(&self) -> bool {
        self.tuples()
            .any(|t| matches!(t, Ok(tuple) if tuple.protocol_id == AdvertisementProtocolId::Anqp))
    }

    pub fn encode_ie(
        tuples: &[AdvertisementProtocolTuple<'_>],
        out: &mut [u8],
    ) -> Result<usize, AnqpError> {
        if tuples.is_empty() || out.len() < 2 {
            return Err(if tuples.is_empty() {
                AnqpError::InvalidLength
            } else {
                AnqpError::BufferTooSmall
            });
        }
        let mut idx = 2usize;
        for tuple in tuples {
            let written = tuple.encode(&mut out[idx..])?;
            idx = idx.checked_add(written).ok_or(AnqpError::InvalidLength)?;
        }
        let body_len = idx - 2;
        if body_len > u8::MAX as usize {
            return Err(AnqpError::InvalidLength);
        }
        out[0] = IE_ADVERTISEMENT_PROTOCOL;
        out[1] = body_len as u8;
        Ok(idx)
    }
}

/// Iterator over tuples inside an [`AdvertisementProtocolIe`].
#[derive(Clone, Copy, Debug)]
pub struct AdvertisementProtocolTupleIter<'a> {
    bytes: &'a [u8],
    failed: bool,
}

impl<'a> Iterator for AdvertisementProtocolTupleIter<'a> {
    type Item = Result<AdvertisementProtocolTuple<'a>, AnqpError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.failed || self.bytes.is_empty() {
            return None;
        }
        match AdvertisementProtocolTuple::parse_prefix(self.bytes) {
            Ok((tuple, consumed)) => {
                self.bytes = &self.bytes[consumed..];
                Some(Ok(tuple))
            }
            Err(e) => {
                self.failed = true;
                Some(Err(e))
            }
        }
    }
}

/// Parsed IEEE 802.11u Roaming Consortium IE (`111`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RoamingConsortiumIe<'a> {
    pub num_anqp_ois: u8,
    pub ois: [Option<&'a [u8]>; 3],
    pub oi_count: usize,
}

impl<'a> RoamingConsortiumIe<'a> {
    pub fn parse_body(body: &'a [u8]) -> Result<Self, AnqpError> {
        if body.len() < 2 {
            return Err(AnqpError::Truncated);
        }
        let num_anqp_ois = body[0];
        let lengths = body[1];
        let len1 = (lengths & 0x0F) as usize;
        let len2 = ((lengths >> 4) & 0x0F) as usize;
        let rest = &body[2..];

        let mut ois = [None, None, None];
        let mut count = 0usize;
        let mut offset = 0usize;

        if len1 > 0 {
            let end = offset.checked_add(len1).ok_or(AnqpError::Truncated)?;
            if end > rest.len() {
                return Err(AnqpError::Truncated);
            }
            ois[count] = Some(&rest[offset..end]);
            count += 1;
            offset = end;
        }

        if len2 > 0 {
            if len1 == 0 {
                return Err(AnqpError::InvalidValue);
            }
            let end = offset.checked_add(len2).ok_or(AnqpError::Truncated)?;
            if end > rest.len() {
                return Err(AnqpError::Truncated);
            }
            ois[count] = Some(&rest[offset..end]);
            count += 1;
            offset = end;
        }

        if offset < rest.len() {
            if count < 2 {
                // OI #3 is only valid when OI #1 and OI #2 are present.
                return Err(AnqpError::InvalidLength);
            }
            let oi3 = &rest[offset..];
            if oi3.len() > 15 {
                return Err(AnqpError::InvalidOiLength(oi3.len() as u8));
            }
            ois[count] = Some(oi3);
            count += 1;
        }

        Ok(Self {
            num_anqp_ois,
            ois,
            oi_count: count,
        })
    }

    pub fn parse_ie(bytes: &'a [u8]) -> Result<Self, AnqpError> {
        let body = expect_tlv(bytes, IE_ROAMING_CONSORTIUM)?;
        Self::parse_body(body)
    }

    /// Iterates over the present OI slices (0..=3 items).
    pub fn iter_ois(&self) -> impl Iterator<Item = &'a [u8]> + '_ {
        self.ois.iter().take(self.oi_count).filter_map(|o| *o)
    }

    /// Encodes a full TLV Roaming Consortium IE (`111`) into `out`.
    pub fn encode_ie(
        num_anqp_ois: u8,
        ois: &[&[u8]],
        out: &mut [u8],
    ) -> Result<usize, AnqpError> {
        if ois.len() > 3 {
            return Err(AnqpError::InvalidLength);
        }
        let mut total_oi_bytes = 0usize;
        for oi in ois {
            if oi.is_empty() || oi.len() > 15 {
                return Err(AnqpError::InvalidOiLength(oi.len() as u8));
            }
            total_oi_bytes += oi.len();
        }
        let body_len = 2 + total_oi_bytes;
        if body_len > u8::MAX as usize {
            return Err(AnqpError::InvalidLength);
        }
        let total = 2 + body_len;
        if out.len() < total {
            return Err(AnqpError::BufferTooSmall);
        }
        let len1 = ois.first().map_or(0, |o| o.len() as u8);
        let len2 = ois.get(1).map_or(0, |o| o.len() as u8);
        out[0] = IE_ROAMING_CONSORTIUM;
        out[1] = body_len as u8;
        out[2] = num_anqp_ois;
        out[3] = (len1 & 0x0F) | ((len2 & 0x0F) << 4);
        let mut idx = 4;
        for oi in ois {
            out[idx..idx + oi.len()].copy_from_slice(oi);
            idx += oi.len();
        }
        Ok(idx)
    }
}

/// Parsed WFA Hotspot 2.0 Indication Vendor IE (`221`, OUI `50:6F:9A`, type `0x10`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Hs20IndicationIe {
    pub hotspot_config: u8,
    pub dgaf_disabled: bool,
    pub release_number: u8,
    pub pps_mo_id: Option<u16>,
    pub anqp_domain_id: Option<u16>,
}

impl Hs20IndicationIe {
    pub fn parse_body(body: &[u8]) -> Result<Self, AnqpError> {
        if body.len() < 5 {
            return Err(AnqpError::Truncated);
        }
        if body[..3] != WFA_OUI || body[3] != HS20_INDICATION_OUI_TYPE {
            return Err(AnqpError::InvalidOui);
        }
        let hotspot_config = body[4];
        let dgaf_disabled = (hotspot_config & 0x01) != 0;
        let pps_present = (hotspot_config & 0x02) != 0;
        let domain_present = (hotspot_config & 0x04) != 0;
        let release_number = (hotspot_config >> 4) & 0x0F;

        let mut idx = 5usize;
        let pps_mo_id = if pps_present {
            if body.len() < idx + 2 {
                return Err(AnqpError::Truncated);
            }
            let val = u16::from_le_bytes([body[idx], body[idx + 1]]);
            idx += 2;
            Some(val)
        } else {
            None
        };
        let anqp_domain_id = if domain_present {
            if body.len() < idx + 2 {
                return Err(AnqpError::Truncated);
            }
            let val = u16::from_le_bytes([body[idx], body[idx + 1]]);
            idx += 2;
            Some(val)
        } else {
            None
        };
        if idx != body.len() {
            return Err(AnqpError::TrailingBytes);
        }

        Ok(Self {
            hotspot_config,
            dgaf_disabled,
            release_number,
            pps_mo_id,
            anqp_domain_id,
        })
    }

    pub fn parse_ie(bytes: &[u8]) -> Result<Self, AnqpError> {
        let body = expect_tlv(bytes, IE_VENDOR_SPECIFIC)?;
        Self::parse_body(body)
    }

    pub fn encode_ie(&self, out: &mut [u8]) -> Result<usize, AnqpError> {
        let mut body_len = 5usize;
        if self.pps_mo_id.is_some() {
            body_len += 2;
        }
        if self.anqp_domain_id.is_some() {
            body_len += 2;
        }
        let total = 2 + body_len;
        if out.len() < total {
            return Err(AnqpError::BufferTooSmall);
        }
        let mut cfg = (self.hotspot_config & 0x08) | ((self.release_number & 0x0F) << 4);
        if self.dgaf_disabled {
            cfg |= 0x01;
        }
        if self.pps_mo_id.is_some() {
            cfg |= 0x02;
        }
        if self.anqp_domain_id.is_some() {
            cfg |= 0x04;
        }
        out[0] = IE_VENDOR_SPECIFIC;
        out[1] = body_len as u8;
        out[2..5].copy_from_slice(&WFA_OUI);
        out[5] = HS20_INDICATION_OUI_TYPE;
        out[6] = cfg;
        let mut idx = 7;
        if let Some(pps) = self.pps_mo_id {
            out[idx..idx + 2].copy_from_slice(&pps.to_le_bytes());
            idx += 2;
        }
        if let Some(domain_id) = self.anqp_domain_id {
            out[idx..idx + 2].copy_from_slice(&domain_id.to_le_bytes());
            idx += 2;
        }
        Ok(idx)
    }
}

pub(crate) fn expect_tlv(bytes: &[u8], expected_id: u8) -> Result<&[u8], AnqpError> {
    if bytes.len() < 2 {
        return Err(AnqpError::Truncated);
    }
    if bytes[0] != expected_id {
        return Err(AnqpError::InvalidElementId(bytes[0]));
    }
    let len = bytes[1] as usize;
    let end = 2usize.checked_add(len).ok_or(AnqpError::Truncated)?;
    if end > bytes.len() {
        return Err(AnqpError::Truncated);
    }
    if end != bytes.len() {
        return Err(AnqpError::TrailingBytes);
    }
    Ok(&bytes[2..end])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn interworking_roundtrip_all_variants() {
        let cases = [
            InterworkingIe {
                access_network_type: AccessNetworkType::FreePublic,
                internet: true,
                asra: false,
                esr: false,
                uesa: false,
                venue_info: None,
                hessid: None,
            },
            InterworkingIe {
                access_network_type: AccessNetworkType::ChargeablePublic,
                internet: true,
                asra: true,
                esr: false,
                uesa: true,
                venue_info: Some(VenueInfo {
                    group: 2,
                    type_code: 8,
                }),
                hessid: None,
            },
            InterworkingIe {
                access_network_type: AccessNetworkType::Private,
                internet: false,
                asra: false,
                esr: true,
                uesa: false,
                venue_info: None,
                hessid: Some([0x50, 0x6F, 0x9A, 0x01, 0x02, 0x03]),
            },
            InterworkingIe {
                access_network_type: AccessNetworkType::Wildcard,
                internet: true,
                asra: true,
                esr: true,
                uesa: true,
                venue_info: Some(VenueInfo {
                    group: 10,
                    type_code: 1,
                }),
                hessid: Some([0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF]),
            },
        ];

        for case in cases {
            let mut buf = [0u8; 32];
            let n = case.encode_ie(&mut buf).unwrap();
            let parsed = InterworkingIe::parse_ie(&buf[..n]).unwrap();
            assert_eq!(parsed, case);
        }

        // Invalid length (2, 4, 5, 6, 8, 10)
        assert_eq!(
            InterworkingIe::parse_body(&[0x03, 0x01]),
            Err(AnqpError::InvalidLength)
        );
        assert_eq!(
            InterworkingIe::parse_body(&[]),
            Err(AnqpError::Truncated)
        );
    }

    #[test]
    fn advertisement_protocol_roundtrip_and_vendor() {
        let tuples = [
            AdvertisementProtocolTuple {
                query_response_length_limit: 0x7F,
                pame_bi: false,
                protocol_id: AdvertisementProtocolId::Anqp,
                vendor_body: &[],
            },
            AdvertisementProtocolTuple {
                query_response_length_limit: 12,
                pame_bi: true,
                protocol_id: AdvertisementProtocolId::VendorSpecific,
                vendor_body: &[0x50, 0x6F, 0x9A, 0x01],
            },
        ];
        let mut buf = [0u8; 32];
        let n = AdvertisementProtocolIe::encode_ie(&tuples, &mut buf).unwrap();
        let ie = AdvertisementProtocolIe::parse_ie(&buf[..n]).unwrap();
        assert!(ie.supports_anqp());
        let mut it = ie.tuples();
        assert_eq!(it.next(), Some(Ok(tuples[0])));
        assert_eq!(it.next(), Some(Ok(tuples[1])));
        assert_eq!(it.next(), None);

        // Truncated vendor tuple
        assert_eq!(
            AdvertisementProtocolIe::parse_body(&[0x7F, 221, 221, 5, 1, 2]),
            Err(AnqpError::Truncated)
        );
    }

    #[test]
    fn roaming_consortium_roundtrip_and_bounds() {
        let ois: [&[u8]; 3] = [
            &[0x5A, 0x03, 0xBA],
            &[0x00, 0x1B, 0xC5, 0x04, 0xBD],
            &[0xF4, 0xF5, 0xE8, 0xF5, 0xF4],
        ];
        let mut buf = [0u8; 32];
        let n = RoamingConsortiumIe::encode_ie(4, &ois, &mut buf).unwrap();
        let parsed = RoamingConsortiumIe::parse_ie(&buf[..n]).unwrap();
        assert_eq!(parsed.num_anqp_ois, 4);
        assert_eq!(parsed.oi_count, 3);
        assert_eq!(parsed.ois[0], Some(ois[0]));
        assert_eq!(parsed.ois[1], Some(ois[1]));
        assert_eq!(parsed.ois[2], Some(ois[2]));

        // Truncated OI1
        assert_eq!(
            RoamingConsortiumIe::parse_body(&[1, 0x05, 0x01, 0x02]),
            Err(AnqpError::Truncated)
        );
        // OI2 length set while OI1 length is 0
        assert_eq!(
            RoamingConsortiumIe::parse_body(&[1, 0x30, 0x01, 0x02, 0x03]),
            Err(AnqpError::InvalidValue)
        );
    }

    #[test]
    fn hs20_indication_roundtrip_and_find() {
        let ie = Hs20IndicationIe {
            hotspot_config: 0,
            dgaf_disabled: true,
            release_number: 2,
            pps_mo_id: Some(0x1234),
            anqp_domain_id: Some(0x5678),
        };
        let mut buf = [0u8; 64];
        // Prepend a dummy SSID IE
        buf[0] = 0;
        buf[1] = 2;
        buf[2] = b'H';
        buf[3] = b'S';
        let n = ie.encode_ie(&mut buf[4..]).unwrap();
        let found = find_hs20_indication(&buf[..4 + n]).unwrap().unwrap();
        assert!(found.dgaf_disabled);
        assert_eq!(found.release_number, 2);
        assert_eq!(found.pps_mo_id, Some(0x1234));
        assert_eq!(found.anqp_domain_id, Some(0x5678));

        assert_eq!(find_ie(&buf[..4 + n], 0), Some(&b"HS"[..]));
        assert_eq!(find_ie(&buf[..4 + n], IE_INTERWORKING), None);
    }
}
