//! ANQP (Access Network Query Protocol) and Hotspot 2.0 ANQP element codecs.

use crate::ie::WFA_OUI;
use crate::AnqpError;

/// Standard IEEE 802.11u ANQP Info IDs.
pub const ANQP_QUERY_LIST: u16 = 256;
pub const ANQP_CAPABILITY_LIST: u16 = 257;
pub const ANQP_VENUE_NAME: u16 = 258;
pub const ANQP_NETWORK_AUTH_TYPE: u16 = 260;
pub const ANQP_ROAMING_CONSORTIUM: u16 = 261;
pub const ANQP_IP_ADDR_TYPE_AVAILABILITY: u16 = 262;
pub const ANQP_NAI_REALM: u16 = 263;
pub const ANQP_3GPP_CELLULAR_NETWORK: u16 = 264;
pub const ANQP_DOMAIN_NAME: u16 = 268;
pub const ANQP_VENDOR_SPECIFIC: u16 = 56797;

/// WFA HS 2.0 ANQP Vendor-Specific OUI Type (`0x11`).
pub const HS20_ANQP_OUI_TYPE: u8 = 0x11;

/// WFA HS 2.0 ANQP Subtypes.
pub const HS20_QUERY_LIST: u8 = 1;
pub const HS20_CAPABILITY_LIST: u8 = 2;
pub const HS20_OPERATOR_FRIENDLY_NAME: u8 = 3;
pub const HS20_WAN_METRICS: u8 = 4;
pub const HS20_CONNECTION_CAPABILITY: u8 = 5;

/// Generic ANQP element TLV (`Info ID (u16 LE) | Length (u16 LE) | Payload`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AnqpElement<'a> {
    pub info_id: u16,
    pub payload: &'a [u8],
}

/// Zero-copy iterator over concatenated ANQP elements inside a GAS query/response payload.
#[derive(Clone, Copy, Debug)]
pub struct AnqpElementIter<'a> {
    bytes: &'a [u8],
    failed: bool,
}

impl<'a> AnqpElementIter<'a> {
    pub const fn new(bytes: &'a [u8]) -> Self {
        Self {
            bytes,
            failed: false,
        }
    }
}

impl<'a> Iterator for AnqpElementIter<'a> {
    type Item = Result<AnqpElement<'a>, AnqpError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.failed || self.bytes.is_empty() {
            return None;
        }
        if self.bytes.len() < 4 {
            self.failed = true;
            return Some(Err(AnqpError::Truncated));
        }
        let info_id = u16::from_le_bytes([self.bytes[0], self.bytes[1]]);
        let len = u16::from_le_bytes([self.bytes[2], self.bytes[3]]) as usize;
        let end = match 4usize.checked_add(len) {
            Some(e) if e <= self.bytes.len() => e,
            _ => {
                self.failed = true;
                return Some(Err(AnqpError::Truncated));
            }
        };
        let payload = &self.bytes[4..end];
        self.bytes = &self.bytes[end..];
        Some(Ok(AnqpElement { info_id, payload }))
    }
}

/// Returns an iterator over ANQP elements in a raw GAS query/response slice.
pub const fn decode_anqp_payload(payload: &[u8]) -> AnqpElementIter<'_> {
    AnqpElementIter::new(payload)
}

/// Encodes a generic ANQP element header + payload into `out`.
pub fn encode_anqp_element(info_id: u16, payload: &[u8], out: &mut [u8]) -> Result<usize, AnqpError> {
    let len = u16::try_from(payload.len()).map_err(|_| AnqpError::InvalidLength)?;
    let total = 4usize
        .checked_add(payload.len())
        .ok_or(AnqpError::InvalidLength)?;
    if out.len() < total {
        return Err(AnqpError::BufferTooSmall);
    }
    out[0..2].copy_from_slice(&info_id.to_le_bytes());
    out[2..4].copy_from_slice(&len.to_le_bytes());
    out[4..total].copy_from_slice(payload);
    Ok(total)
}

/// Parsed typed view over a single ANQP element.
#[derive(Clone, Copy, Debug)]
pub enum ParsedAnqpElement<'a> {
    QueryList(QueryListIter<'a>),
    VenueName(VenueName<'a>),
    NetworkAuthType(NetworkAuthTypeIter<'a>),
    RoamingConsortium(OiIter<'a>),
    IpAddrTypeAvailability(IpAddrTypeAvailability),
    NaiRealm(NaiRealmIter<'a>),
    Cellular3gpp(PlmnIter<'a>),
    DomainName(DomainNameIter<'a>),
    Hs20OperatorFriendlyName(DupleIter<'a>),
    Hs20WanMetrics(Hs20WanMetrics),
    Hs20ConnectionCapability(ConnCapIter<'a>),
    Hs20VendorOther(Hs20AnqpHeader<'a>),
    Unknown { info_id: u16, payload: &'a [u8] },
}

/// Parses an [`AnqpElement`] into its typed representation.
pub fn parse_anqp_element(elem: AnqpElement<'_>) -> Result<ParsedAnqpElement<'_>, AnqpError> {
    match elem.info_id {
        ANQP_QUERY_LIST => Ok(ParsedAnqpElement::QueryList(QueryListIter::new(
            elem.payload,
        )?)),
        ANQP_VENUE_NAME => Ok(ParsedAnqpElement::VenueName(VenueName::parse(
            elem.payload,
        )?)),
        ANQP_NETWORK_AUTH_TYPE => Ok(ParsedAnqpElement::NetworkAuthType(
            NetworkAuthTypeIter::new(elem.payload),
        )),
        ANQP_ROAMING_CONSORTIUM => Ok(ParsedAnqpElement::RoamingConsortium(OiIter::new(
            elem.payload,
        ))),
        ANQP_IP_ADDR_TYPE_AVAILABILITY => Ok(ParsedAnqpElement::IpAddrTypeAvailability(
            IpAddrTypeAvailability::parse(elem.payload)?,
        )),
        ANQP_NAI_REALM => Ok(ParsedAnqpElement::NaiRealm(NaiRealmIter::parse(
            elem.payload,
        )?)),
        ANQP_3GPP_CELLULAR_NETWORK => Ok(ParsedAnqpElement::Cellular3gpp(PlmnIter::parse(
            elem.payload,
        )?)),
        ANQP_DOMAIN_NAME => Ok(ParsedAnqpElement::DomainName(DomainNameIter::new(
            elem.payload,
        ))),
        ANQP_VENDOR_SPECIFIC => {
            let hdr = parse_hs20_anqp(elem.payload)?;
            match hdr.subtype {
                HS20_OPERATOR_FRIENDLY_NAME => Ok(ParsedAnqpElement::Hs20OperatorFriendlyName(
                    DupleIter::new(hdr.payload),
                )),
                HS20_WAN_METRICS => Ok(ParsedAnqpElement::Hs20WanMetrics(Hs20WanMetrics::parse(
                    hdr.payload,
                )?)),
                HS20_CONNECTION_CAPABILITY => Ok(ParsedAnqpElement::Hs20ConnectionCapability(
                    ConnCapIter::new(hdr.payload)?,
                )),
                _ => Ok(ParsedAnqpElement::Hs20VendorOther(hdr)),
            }
        }
        info_id => Ok(ParsedAnqpElement::Unknown {
            info_id,
            payload: elem.payload,
        }),
    }
}

// --- 1. Query List (256) ---

/// Iterator over little-endian `u16` Info IDs in an ANQP Query List element.
#[derive(Clone, Copy, Debug)]
pub struct QueryListIter<'a> {
    bytes: &'a [u8],
}

impl<'a> QueryListIter<'a> {
    pub fn new(bytes: &'a [u8]) -> Result<Self, AnqpError> {
        if !bytes.len().is_multiple_of(2) {
            return Err(AnqpError::UnalignedLength);
        }
        Ok(Self { bytes })
    }
}

impl Iterator for QueryListIter<'_> {
    type Item = u16;

    fn next(&mut self) -> Option<Self::Item> {
        if self.bytes.len() < 2 {
            return None;
        }
        let id = u16::from_le_bytes([self.bytes[0], self.bytes[1]]);
        self.bytes = &self.bytes[2..];
        Some(id)
    }
}

/// Encodes an ANQP Query List element (`256`) into `out`.
pub fn encode_query_list(info_ids: &[u16], out: &mut [u8]) -> Result<usize, AnqpError> {
    let payload_len = info_ids
        .len()
        .checked_mul(2)
        .ok_or(AnqpError::InvalidLength)?;
    let total = 4usize.checked_add(payload_len).ok_or(AnqpError::InvalidLength)?;
    let len_u16 = u16::try_from(payload_len).map_err(|_| AnqpError::InvalidLength)?;
    if out.len() < total {
        return Err(AnqpError::BufferTooSmall);
    }
    out[0..2].copy_from_slice(&ANQP_QUERY_LIST.to_le_bytes());
    out[2..4].copy_from_slice(&len_u16.to_le_bytes());
    for (i, id) in info_ids.iter().enumerate() {
        let pos = 4 + i * 2;
        out[pos..pos + 2].copy_from_slice(&id.to_le_bytes());
    }
    Ok(total)
}

// --- Shared Duple (Language + Name) used by Venue Name & Operator Friendly Name ---

/// A localized string duple (`length | lang[3] | text`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Duple<'a> {
    pub language: [u8; 3],
    pub text: &'a [u8],
}

/// Zero-copy iterator over localized string duples.
#[derive(Clone, Copy, Debug)]
pub struct DupleIter<'a> {
    bytes: &'a [u8],
    failed: bool,
}

impl<'a> DupleIter<'a> {
    pub const fn new(bytes: &'a [u8]) -> Self {
        Self {
            bytes,
            failed: false,
        }
    }
}

impl<'a> Iterator for DupleIter<'a> {
    type Item = Result<Duple<'a>, AnqpError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.failed || self.bytes.is_empty() {
            return None;
        }
        let duple_len = self.bytes[0] as usize;
        if duple_len < 3 {
            self.failed = true;
            return Some(Err(AnqpError::InvalidLength));
        }
        let end = match 1usize.checked_add(duple_len) {
            Some(e) if e <= self.bytes.len() => e,
            _ => {
                self.failed = true;
                return Some(Err(AnqpError::Truncated));
            }
        };
        let language = [self.bytes[1], self.bytes[2], self.bytes[3]];
        let text = &self.bytes[4..end];
        self.bytes = &self.bytes[end..];
        Some(Ok(Duple { language, text }))
    }
}

fn encode_duples(duples: &[([u8; 3], &[u8])], out: &mut [u8]) -> Result<usize, AnqpError> {
    let mut idx = 0usize;
    for (lang, text) in duples {
        let dlen = 3usize.checked_add(text.len()).ok_or(AnqpError::InvalidLength)?;
        if dlen > u8::MAX as usize {
            return Err(AnqpError::InvalidLength);
        }
        let end = idx.checked_add(1 + dlen).ok_or(AnqpError::InvalidLength)?;
        if out.len() < end {
            return Err(AnqpError::BufferTooSmall);
        }
        out[idx] = dlen as u8;
        out[idx + 1..idx + 4].copy_from_slice(lang);
        out[idx + 4..end].copy_from_slice(text);
        idx = end;
    }
    Ok(idx)
}

// --- 2. Venue Name (258) ---

/// Parsed ANQP Venue Name element (`258`).
#[derive(Clone, Copy, Debug)]
pub struct VenueName<'a> {
    pub venue_group: u8,
    pub venue_type: u8,
    pub names: DupleIter<'a>,
}

impl<'a> VenueName<'a> {
    pub fn parse(payload: &'a [u8]) -> Result<Self, AnqpError> {
        if payload.len() < 2 {
            return Err(AnqpError::Truncated);
        }
        Ok(Self {
            venue_group: payload[0],
            venue_type: payload[1],
            names: DupleIter::new(&payload[2..]),
        })
    }
}

/// Encodes an ANQP Venue Name element (`258`) into `out`.
pub fn encode_venue_name(
    venue_group: u8,
    venue_type: u8,
    duples: &[([u8; 3], &[u8])],
    out: &mut [u8],
) -> Result<usize, AnqpError> {
    if out.len() < 6 {
        return Err(AnqpError::BufferTooSmall);
    }
    out[4] = venue_group;
    out[5] = venue_type;
    let dbytes = encode_duples(duples, &mut out[6..])?;
    let payload_len = 2usize.checked_add(dbytes).ok_or(AnqpError::InvalidLength)?;
    let len_u16 = u16::try_from(payload_len).map_err(|_| AnqpError::InvalidLength)?;
    out[0..2].copy_from_slice(&ANQP_VENUE_NAME.to_le_bytes());
    out[2..4].copy_from_slice(&len_u16.to_le_bytes());
    Ok(4 + payload_len)
}

// --- 3. Network Auth Type (260) ---

/// IEEE 802.11u Network Authentication Type Indicator values.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NetworkAuthType {
    AcceptanceOfTerms,
    OnlineEnrollment,
    HttpHttpsRedirection,
    DnsRedirection,
    Unknown(u8),
}

impl NetworkAuthType {
    pub const fn from_raw(v: u8) -> Self {
        match v {
            0 => Self::AcceptanceOfTerms,
            1 => Self::OnlineEnrollment,
            2 => Self::HttpHttpsRedirection,
            3 => Self::DnsRedirection,
            other => Self::Unknown(other),
        }
    }

    pub const fn to_raw(self) -> u8 {
        match self {
            Self::AcceptanceOfTerms => 0,
            Self::OnlineEnrollment => 1,
            Self::HttpHttpsRedirection => 2,
            Self::DnsRedirection => 3,
            Self::Unknown(v) => v,
        }
    }
}

/// A single entry in an ANQP Network Authentication Type element.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NetworkAuthTypeEntry<'a> {
    pub auth_type: NetworkAuthType,
    pub redirect_url: &'a [u8],
}

/// Zero-copy iterator over Network Auth Type entries.
#[derive(Clone, Copy, Debug)]
pub struct NetworkAuthTypeIter<'a> {
    bytes: &'a [u8],
    failed: bool,
}

impl<'a> NetworkAuthTypeIter<'a> {
    pub const fn new(bytes: &'a [u8]) -> Self {
        Self {
            bytes,
            failed: false,
        }
    }
}

impl<'a> Iterator for NetworkAuthTypeIter<'a> {
    type Item = Result<NetworkAuthTypeEntry<'a>, AnqpError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.failed || self.bytes.is_empty() {
            return None;
        }
        if self.bytes.len() < 3 {
            self.failed = true;
            return Some(Err(AnqpError::Truncated));
        }
        let auth_type = NetworkAuthType::from_raw(self.bytes[0]);
        let url_len = u16::from_le_bytes([self.bytes[1], self.bytes[2]]) as usize;
        let end = match 3usize.checked_add(url_len) {
            Some(e) if e <= self.bytes.len() => e,
            _ => {
                self.failed = true;
                return Some(Err(AnqpError::Truncated));
            }
        };
        let redirect_url = &self.bytes[3..end];
        self.bytes = &self.bytes[end..];
        Some(Ok(NetworkAuthTypeEntry {
            auth_type,
            redirect_url,
        }))
    }
}

/// Encodes an ANQP Network Authentication Type element (`260`) into `out`.
pub fn encode_network_auth_type(
    entries: &[(NetworkAuthType, &[u8])],
    out: &mut [u8],
) -> Result<usize, AnqpError> {
    if out.len() < 4 {
        return Err(AnqpError::BufferTooSmall);
    }
    let mut idx = 4usize;
    for (auth_type, url) in entries {
        let ulen = u16::try_from(url.len()).map_err(|_| AnqpError::InvalidLength)?;
        let end = idx
            .checked_add(3 + url.len())
            .ok_or(AnqpError::InvalidLength)?;
        if out.len() < end {
            return Err(AnqpError::BufferTooSmall);
        }
        out[idx] = auth_type.to_raw();
        out[idx + 1..idx + 3].copy_from_slice(&ulen.to_le_bytes());
        out[idx + 3..end].copy_from_slice(url);
        idx = end;
    }
    let payload_len = u16::try_from(idx - 4).map_err(|_| AnqpError::InvalidLength)?;
    out[0..2].copy_from_slice(&ANQP_NETWORK_AUTH_TYPE.to_le_bytes());
    out[2..4].copy_from_slice(&payload_len.to_le_bytes());
    Ok(idx)
}

// --- 4. Roaming Consortium (261) ---

/// Zero-copy iterator over length-prefixed Organization Identifiers (OIs).
#[derive(Clone, Copy, Debug)]
pub struct OiIter<'a> {
    bytes: &'a [u8],
    failed: bool,
}

impl<'a> OiIter<'a> {
    pub const fn new(bytes: &'a [u8]) -> Self {
        Self {
            bytes,
            failed: false,
        }
    }
}

impl<'a> Iterator for OiIter<'a> {
    type Item = Result<&'a [u8], AnqpError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.failed || self.bytes.is_empty() {
            return None;
        }
        let len = self.bytes[0] as usize;
        if len == 0 || len > 15 {
            self.failed = true;
            return Some(Err(AnqpError::InvalidOiLength(len as u8)));
        }
        let end = match 1usize.checked_add(len) {
            Some(e) if e <= self.bytes.len() => e,
            _ => {
                self.failed = true;
                return Some(Err(AnqpError::Truncated));
            }
        };
        let oi = &self.bytes[1..end];
        self.bytes = &self.bytes[end..];
        Some(Ok(oi))
    }
}

/// Encodes an ANQP Roaming Consortium element (`261`) into `out`.
pub fn encode_roaming_consortium(ois: &[&[u8]], out: &mut [u8]) -> Result<usize, AnqpError> {
    if out.len() < 4 {
        return Err(AnqpError::BufferTooSmall);
    }
    let mut idx = 4usize;
    for oi in ois {
        if oi.is_empty() || oi.len() > 15 {
            return Err(AnqpError::InvalidOiLength(oi.len() as u8));
        }
        let end = idx.checked_add(1 + oi.len()).ok_or(AnqpError::InvalidLength)?;
        if out.len() < end {
            return Err(AnqpError::BufferTooSmall);
        }
        out[idx] = oi.len() as u8;
        out[idx + 1..end].copy_from_slice(oi);
        idx = end;
    }
    let payload_len = u16::try_from(idx - 4).map_err(|_| AnqpError::InvalidLength)?;
    out[0..2].copy_from_slice(&ANQP_ROAMING_CONSORTIUM.to_le_bytes());
    out[2..4].copy_from_slice(&payload_len.to_le_bytes());
    Ok(idx)
}

// --- 5. IP Address Type Availability (262) ---

/// IPv6 address availability (bits 0..=1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ipv6Availability {
    NotAvailable = 0,
    Available = 1,
    Unknown = 2,
    Reserved = 3,
}

impl Ipv6Availability {
    pub const fn from_raw(v: u8) -> Self {
        match v & 0x03 {
            0 => Self::NotAvailable,
            1 => Self::Available,
            2 => Self::Unknown,
            _ => Self::Reserved,
        }
    }
}

/// IPv4 address availability (bits 2..=7).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ipv4Availability {
    NotAvailable,
    Public,
    PortRestricted,
    SingleNatedPrivate,
    DoubleNatedPrivate,
    PortRestrictedAndSingleNated,
    PortRestrictedAndDoubleNated,
    Unknown,
    Reserved(u8),
}

impl Ipv4Availability {
    pub const fn from_raw(v: u8) -> Self {
        match v & 0x3F {
            0 => Self::NotAvailable,
            1 => Self::Public,
            2 => Self::PortRestricted,
            3 => Self::SingleNatedPrivate,
            4 => Self::DoubleNatedPrivate,
            5 => Self::PortRestrictedAndSingleNated,
            6 => Self::PortRestrictedAndDoubleNated,
            7 => Self::Unknown,
            other => Self::Reserved(other),
        }
    }

    pub const fn to_raw(self) -> u8 {
        match self {
            Self::NotAvailable => 0,
            Self::Public => 1,
            Self::PortRestricted => 2,
            Self::SingleNatedPrivate => 3,
            Self::DoubleNatedPrivate => 4,
            Self::PortRestrictedAndSingleNated => 5,
            Self::PortRestrictedAndDoubleNated => 6,
            Self::Unknown => 7,
            Self::Reserved(v) => v & 0x3F,
        }
    }
}

/// Parsed ANQP IP Address Type Availability element (`262`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IpAddrTypeAvailability {
    pub ipv6: Ipv6Availability,
    pub ipv4: Ipv4Availability,
}

impl IpAddrTypeAvailability {
    pub fn parse(payload: &[u8]) -> Result<Self, AnqpError> {
        if payload.len() != 1 {
            return Err(AnqpError::InvalidLength);
        }
        let b = payload[0];
        Ok(Self {
            ipv6: Ipv6Availability::from_raw(b & 0x03),
            ipv4: Ipv4Availability::from_raw((b >> 2) & 0x3F),
        })
    }

    pub const fn to_byte(self) -> u8 {
        (self.ipv6 as u8 & 0x03) | ((self.ipv4.to_raw() & 0x3F) << 2)
    }
}

/// Encodes an ANQP IP Address Type Availability element (`262`) into `out`.
pub fn encode_ip_addr_type_availability(
    avail: IpAddrTypeAvailability,
    out: &mut [u8],
) -> Result<usize, AnqpError> {
    encode_anqp_element(ANQP_IP_ADDR_TYPE_AVAILABILITY, &[avail.to_byte()], out)
}

// --- 6. NAI Realm (263) ---

/// Authentication parameter inside an EAP method tuple.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AuthParam<'a> {
    pub id: u8,
    pub value: &'a [u8],
}

/// Zero-copy iterator over authentication parameters in an EAP method.
#[derive(Clone, Copy, Debug)]
pub struct AuthParamIter<'a> {
    bytes: &'a [u8],
    remaining: u8,
    failed: bool,
}

impl<'a> Iterator for AuthParamIter<'a> {
    type Item = Result<AuthParam<'a>, AnqpError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.failed || self.remaining == 0 {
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
        let value = &self.bytes[2..end];
        self.bytes = &self.bytes[end..];
        self.remaining -= 1;
        Some(Ok(AuthParam { id, value }))
    }
}

/// An EAP method descriptor inside an NAI Realm entry.
#[derive(Clone, Copy, Debug)]
pub struct EapMethod<'a> {
    pub method: u8,
    pub auth_params: AuthParamIter<'a>,
}

/// Zero-copy iterator over EAP methods inside an NAI Realm entry.
#[derive(Clone, Copy, Debug)]
pub struct EapMethodIter<'a> {
    bytes: &'a [u8],
    remaining: u8,
    failed: bool,
}

impl<'a> Iterator for EapMethodIter<'a> {
    type Item = Result<EapMethod<'a>, AnqpError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.failed || self.remaining == 0 {
            return None;
        }
        if self.bytes.len() < 3 {
            self.failed = true;
            return Some(Err(AnqpError::Truncated));
        }
        let entry_len = self.bytes[0] as usize;
        if entry_len < 2 {
            self.failed = true;
            return Some(Err(AnqpError::InvalidLength));
        }
        let end = match 1usize.checked_add(entry_len) {
            Some(e) if e <= self.bytes.len() => e,
            _ => {
                self.failed = true;
                return Some(Err(AnqpError::Truncated));
            }
        };
        let method = self.bytes[1];
        let param_count = self.bytes[2];
        let param_bytes = &self.bytes[3..end];
        self.bytes = &self.bytes[end..];
        self.remaining -= 1;
        Some(Ok(EapMethod {
            method,
            auth_params: AuthParamIter {
                bytes: param_bytes,
                remaining: param_count,
                failed: false,
            },
        }))
    }
}

/// A parsed NAI Realm entry.
#[derive(Clone, Copy, Debug)]
pub struct NaiRealmEntry<'a> {
    pub encoding: u8,
    pub realm: &'a [u8],
    pub eap_methods: EapMethodIter<'a>,
}

/// Zero-copy iterator over NAI Realm entries inside ANQP element `263`.
#[derive(Clone, Copy, Debug)]
pub struct NaiRealmIter<'a> {
    bytes: &'a [u8],
    remaining: u16,
    failed: bool,
}

impl<'a> NaiRealmIter<'a> {
    pub fn parse(payload: &'a [u8]) -> Result<Self, AnqpError> {
        if payload.len() < 2 {
            return Err(AnqpError::Truncated);
        }
        let count = u16::from_le_bytes([payload[0], payload[1]]);
        Ok(Self {
            bytes: &payload[2..],
            remaining: count,
            failed: false,
        })
    }
}

impl<'a> Iterator for NaiRealmIter<'a> {
    type Item = Result<NaiRealmEntry<'a>, AnqpError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.failed || self.remaining == 0 {
            return None;
        }
        if self.bytes.len() < 5 {
            self.failed = true;
            return Some(Err(AnqpError::Truncated));
        }
        let data_len = u16::from_le_bytes([self.bytes[0], self.bytes[1]]) as usize;
        let end = match 2usize.checked_add(data_len) {
            Some(e) if e <= self.bytes.len() => e,
            _ => {
                self.failed = true;
                return Some(Err(AnqpError::Truncated));
            }
        };
        let body = &self.bytes[2..end];
        if body.len() < 3 {
            self.failed = true;
            return Some(Err(AnqpError::Truncated));
        }
        let encoding = body[0];
        let realm_len = body[1] as usize;
        let realm_end = match 2usize.checked_add(realm_len) {
            Some(e) if e < body.len() => e,
            _ => {
                self.failed = true;
                return Some(Err(AnqpError::Truncated));
            }
        };
        let realm = &body[2..realm_end];
        let eap_count = body[realm_end];
        let eap_bytes = &body[realm_end + 1..];

        self.bytes = &self.bytes[end..];
        self.remaining -= 1;

        Some(Ok(NaiRealmEntry {
            encoding,
            realm,
            eap_methods: EapMethodIter {
                bytes: eap_bytes,
                remaining: eap_count,
                failed: false,
            },
        }))
    }
}

/// Encodes an ANQP NAI Realm List element (`263`) into `out`.
///
/// Each tuple is `(encoding, realm_bytes, eap_method_ids)`.
pub fn encode_nai_realm_list(
    realms: &[(u8, &[u8], &[u8])],
    out: &mut [u8],
) -> Result<usize, AnqpError> {
    if out.len() < 6 {
        return Err(AnqpError::BufferTooSmall);
    }
    let count = u16::try_from(realms.len()).map_err(|_| AnqpError::InvalidLength)?;
    out[4..6].copy_from_slice(&count.to_le_bytes());
    let mut idx = 6usize;

    for (encoding, realm, eap_methods) in realms {
        let rlen = u8::try_from(realm.len()).map_err(|_| AnqpError::InvalidLength)?;
        let eap_count = u8::try_from(eap_methods.len()).map_err(|_| AnqpError::InvalidLength)?;
        // Each EAP method encoded with 0 auth params: [len=2, method, param_count=0]
        let eap_bytes_len = eap_methods
            .len()
            .checked_mul(3)
            .ok_or(AnqpError::InvalidLength)?;
        let data_len = 1usize
            .checked_add(1)
            .and_then(|v| v.checked_add(realm.len()))
            .and_then(|v| v.checked_add(1))
            .and_then(|v| v.checked_add(eap_bytes_len))
            .ok_or(AnqpError::InvalidLength)?;
        let data_len_u16 = u16::try_from(data_len).map_err(|_| AnqpError::InvalidLength)?;
        let end = idx.checked_add(2 + data_len).ok_or(AnqpError::InvalidLength)?;
        if out.len() < end {
            return Err(AnqpError::BufferTooSmall);
        }
        out[idx..idx + 2].copy_from_slice(&data_len_u16.to_le_bytes());
        out[idx + 2] = *encoding;
        out[idx + 3] = rlen;
        let mut pos = idx + 4;
        out[pos..pos + realm.len()].copy_from_slice(realm);
        pos += realm.len();
        out[pos] = eap_count;
        pos += 1;
        for method in *eap_methods {
            out[pos] = 2;
            out[pos + 1] = *method;
            out[pos + 2] = 0;
            pos += 3;
        }
        idx = pos;
    }

    let payload_len = u16::try_from(idx - 4).map_err(|_| AnqpError::InvalidLength)?;
    out[0..2].copy_from_slice(&ANQP_NAI_REALM.to_le_bytes());
    out[2..4].copy_from_slice(&payload_len.to_le_bytes());
    Ok(idx)
}

// --- 7. 3GPP Cellular Network (264) ---

/// Decoded 3GPP PLMN (Mobile Country Code + Mobile Network Code).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Plmn {
    pub mcc: u16,
    pub mnc: u16,
    /// Number of MNC digits (`2` or `3`).
    pub mnc_digits: u8,
}

impl Plmn {
    /// Returns `true` if both PLMNs represent the exact same MCC/MNC (including 2- vs 3-digit MNC).
    pub const fn matches(&self, other: &Self) -> bool {
        self.mcc == other.mcc && self.mnc == other.mnc && self.mnc_digits == other.mnc_digits
    }

    /// Decodes a 3-byte BCD-encoded PLMN tuple.
    pub fn decode_bcd(bytes: [u8; 3]) -> Result<Self, AnqpError> {
        let mcc1 = bcd_digit(bytes[0] & 0x0F)?;
        let mcc2 = bcd_digit((bytes[0] >> 4) & 0x0F)?;
        let mcc3 = bcd_digit(bytes[1] & 0x0F)?;
        let mnc3_nibble = (bytes[1] >> 4) & 0x0F;
        let mnc1 = bcd_digit(bytes[2] & 0x0F)?;
        let mnc2 = bcd_digit((bytes[2] >> 4) & 0x0F)?;

        let mcc = (mcc1 as u16) * 100 + (mcc2 as u16) * 10 + (mcc3 as u16);
        let (mnc, mnc_digits) = if mnc3_nibble == 0x0F {
            ((mnc1 as u16) * 10 + (mnc2 as u16), 2)
        } else {
            let mnc3 = bcd_digit(mnc3_nibble)?;
            (
                (mnc1 as u16) * 100 + (mnc2 as u16) * 10 + (mnc3 as u16),
                3,
            )
        };
        Ok(Self {
            mcc,
            mnc,
            mnc_digits,
        })
    }

    /// Encodes a PLMN into its 3-byte BCD representation.
    pub fn encode_bcd(&self) -> Result<[u8; 3], AnqpError> {
        if self.mcc > 999 {
            return Err(AnqpError::InvalidValue);
        }
        let mcc1 = (self.mcc / 100) as u8;
        let mcc2 = ((self.mcc / 10) % 10) as u8;
        let mcc3 = (self.mcc % 10) as u8;
        let (mnc1, mnc2, mnc3) = match self.mnc_digits {
            2 => {
                if self.mnc > 99 {
                    return Err(AnqpError::InvalidValue);
                }
                ((self.mnc / 10) as u8, (self.mnc % 10) as u8, 0x0F)
            }
            3 => {
                if self.mnc > 999 {
                    return Err(AnqpError::InvalidValue);
                }
                (
                    (self.mnc / 100) as u8,
                    ((self.mnc / 10) % 10) as u8,
                    (self.mnc % 10) as u8,
                )
            }
            _ => return Err(AnqpError::InvalidValue),
        };
        Ok([
            (mcc2 << 4) | mcc1,
            (mnc3 << 4) | mcc3,
            (mnc2 << 4) | mnc1,
        ])
    }
}

fn bcd_digit(n: u8) -> Result<u8, AnqpError> {
    if n <= 9 {
        Ok(n)
    } else {
        Err(AnqpError::InvalidBcdDigit)
    }
}

/// Zero-copy iterator over PLMNs inside ANQP element `264` (3GPP Cellular Network).
#[derive(Clone, Copy, Debug)]
pub struct PlmnIter<'a> {
    bytes: &'a [u8],
    remaining: u8,
    failed: bool,
}

impl<'a> PlmnIter<'a> {
    pub fn parse(payload: &'a [u8]) -> Result<Self, AnqpError> {
        if payload.len() < 4 {
            return Err(AnqpError::Truncated);
        }
        let gud_version = payload[0];
        let iei = payload[1];
        let ie_len = payload[2] as usize;
        if gud_version != 0 || iei != 0 {
            return Err(AnqpError::InvalidValue);
        }
        let end = 3usize.checked_add(ie_len).ok_or(AnqpError::Truncated)?;
        if end > payload.len() || ie_len < 1 {
            return Err(AnqpError::Truncated);
        }
        let count = payload[3];
        let expected_data_len = 1usize
            .checked_add((count as usize) * 3)
            .ok_or(AnqpError::InvalidLength)?;
        if expected_data_len > ie_len {
            return Err(AnqpError::Truncated);
        }
        Ok(Self {
            bytes: &payload[4..4 + (count as usize) * 3],
            remaining: count,
            failed: false,
        })
    }
}

impl Iterator for PlmnIter<'_> {
    type Item = Result<Plmn, AnqpError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.failed || self.remaining == 0 {
            return None;
        }
        if self.bytes.len() < 3 {
            self.failed = true;
            return Some(Err(AnqpError::Truncated));
        }
        let bcd = [self.bytes[0], self.bytes[1], self.bytes[2]];
        self.bytes = &self.bytes[3..];
        self.remaining -= 1;
        match Plmn::decode_bcd(bcd) {
            Ok(p) => Some(Ok(p)),
            Err(e) => {
                self.failed = true;
                Some(Err(e))
            }
        }
    }
}

/// Encodes an ANQP 3GPP Cellular Network element (`264`) into `out`.
pub fn encode_3gpp_cellular_network(plmns: &[Plmn], out: &mut [u8]) -> Result<usize, AnqpError> {
    let count = u8::try_from(plmns.len()).map_err(|_| AnqpError::InvalidLength)?;
    let ie_len = u8::try_from(1 + plmns.len() * 3).map_err(|_| AnqpError::InvalidLength)?;
    let payload_len = 3 + ie_len as usize;
    let total = 4 + payload_len;
    if out.len() < total {
        return Err(AnqpError::BufferTooSmall);
    }
    out[0..2].copy_from_slice(&ANQP_3GPP_CELLULAR_NETWORK.to_le_bytes());
    out[2..4].copy_from_slice(&(payload_len as u16).to_le_bytes());
    out[4] = 0; // GUD version
    out[5] = 0; // IEI = PLMN List
    out[6] = ie_len;
    out[7] = count;
    for (i, plmn) in plmns.iter().enumerate() {
        let pos = 8 + i * 3;
        out[pos..pos + 3].copy_from_slice(&plmn.encode_bcd()?);
    }
    Ok(total)
}

// --- 8. Domain Name (268) ---

/// Zero-copy iterator over length-prefixed domain names in ANQP element `268`.
#[derive(Clone, Copy, Debug)]
pub struct DomainNameIter<'a> {
    bytes: &'a [u8],
    failed: bool,
}

impl<'a> DomainNameIter<'a> {
    pub const fn new(bytes: &'a [u8]) -> Self {
        Self {
            bytes,
            failed: false,
        }
    }
}

impl<'a> Iterator for DomainNameIter<'a> {
    type Item = Result<&'a [u8], AnqpError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.failed || self.bytes.is_empty() {
            return None;
        }
        let len = self.bytes[0] as usize;
        if len == 0 {
            self.failed = true;
            return Some(Err(AnqpError::InvalidLength));
        }
        let end = match 1usize.checked_add(len) {
            Some(e) if e <= self.bytes.len() => e,
            _ => {
                self.failed = true;
                return Some(Err(AnqpError::Truncated));
            }
        };
        let domain = &self.bytes[1..end];
        self.bytes = &self.bytes[end..];
        Some(Ok(domain))
    }
}

/// Encodes an ANQP Domain Name List element (`268`) into `out`.
pub fn encode_domain_name_list(domains: &[&[u8]], out: &mut [u8]) -> Result<usize, AnqpError> {
    if out.len() < 4 {
        return Err(AnqpError::BufferTooSmall);
    }
    let mut idx = 4usize;
    for domain in domains {
        if domain.is_empty() || domain.len() > u8::MAX as usize {
            return Err(AnqpError::InvalidLength);
        }
        let end = idx
            .checked_add(1 + domain.len())
            .ok_or(AnqpError::InvalidLength)?;
        if out.len() < end {
            return Err(AnqpError::BufferTooSmall);
        }
        out[idx] = domain.len() as u8;
        out[idx + 1..end].copy_from_slice(domain);
        idx = end;
    }
    let payload_len = u16::try_from(idx - 4).map_err(|_| AnqpError::InvalidLength)?;
    out[0..2].copy_from_slice(&ANQP_DOMAIN_NAME.to_le_bytes());
    out[2..4].copy_from_slice(&payload_len.to_le_bytes());
    Ok(idx)
}

// --- HS 2.0 Vendor-Specific ANQP header ---

/// Parsed header of a WFA HS 2.0 Vendor-Specific ANQP element (`56797`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Hs20AnqpHeader<'a> {
    pub subtype: u8,
    pub reserved: u8,
    pub payload: &'a [u8],
}

/// Parses the payload of an `ANQP_VENDOR_SPECIFIC` (`56797`) element as HS 2.0 ANQP.
pub fn parse_hs20_anqp(payload: &[u8]) -> Result<Hs20AnqpHeader<'_>, AnqpError> {
    if payload.len() < 6 {
        return Err(AnqpError::Truncated);
    }
    if payload[..3] != WFA_OUI || payload[3] != HS20_ANQP_OUI_TYPE {
        return Err(AnqpError::InvalidOui);
    }
    Ok(Hs20AnqpHeader {
        subtype: payload[4],
        reserved: payload[5],
        payload: &payload[6..],
    })
}

/// Encodes a WFA HS 2.0 Vendor-Specific ANQP element into `out`.
pub fn encode_hs20_anqp(
    subtype: u8,
    reserved: u8,
    body: &[u8],
    out: &mut [u8],
) -> Result<usize, AnqpError> {
    let payload_len = 6usize.checked_add(body.len()).ok_or(AnqpError::InvalidLength)?;
    let payload_len_u16 = u16::try_from(payload_len).map_err(|_| AnqpError::InvalidLength)?;
    let total = 4usize
        .checked_add(payload_len)
        .ok_or(AnqpError::InvalidLength)?;
    if out.len() < total {
        return Err(AnqpError::BufferTooSmall);
    }
    out[0..2].copy_from_slice(&ANQP_VENDOR_SPECIFIC.to_le_bytes());
    out[2..4].copy_from_slice(&payload_len_u16.to_le_bytes());
    out[4..7].copy_from_slice(&WFA_OUI);
    out[7] = HS20_ANQP_OUI_TYPE;
    out[8] = subtype;
    out[9] = reserved;
    out[10..total].copy_from_slice(body);
    Ok(total)
}

// --- 9. HS 2.0 Operator Friendly Name (subtype 3) ---

/// Encodes an HS 2.0 Operator Friendly Name ANQP element into `out`.
pub fn encode_hs20_operator_friendly_name(
    duples: &[([u8; 3], &[u8])],
    out: &mut [u8],
) -> Result<usize, AnqpError> {
    if out.len() < 10 {
        return Err(AnqpError::BufferTooSmall);
    }
    let body_len = encode_duples(duples, &mut out[10..])?;
    let payload_len = 6usize.checked_add(body_len).ok_or(AnqpError::InvalidLength)?;
    let payload_len_u16 = u16::try_from(payload_len).map_err(|_| AnqpError::InvalidLength)?;
    out[0..2].copy_from_slice(&ANQP_VENDOR_SPECIFIC.to_le_bytes());
    out[2..4].copy_from_slice(&payload_len_u16.to_le_bytes());
    out[4..7].copy_from_slice(&WFA_OUI);
    out[7] = HS20_ANQP_OUI_TYPE;
    out[8] = HS20_OPERATOR_FRIENDLY_NAME;
    out[9] = 0;
    Ok(10 + body_len)
}

// --- 10. HS 2.0 WAN Metrics (subtype 4) ---

/// WAN Link Status (bits 0..=1 of WAN Info).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LinkStatus {
    Reserved = 0,
    LinkUp = 1,
    LinkDown = 2,
    LinkInTestState = 3,
}

impl LinkStatus {
    pub const fn from_raw(v: u8) -> Self {
        match v & 0x03 {
            1 => Self::LinkUp,
            2 => Self::LinkDown,
            3 => Self::LinkInTestState,
            _ => Self::Reserved,
        }
    }
}

/// Parsed HS 2.0 WAN Metrics element (13 bytes).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Hs20WanMetrics {
    pub link_status: LinkStatus,
    pub symmetric_link: bool,
    pub at_capacity: bool,
    pub downlink_speed_kbps: u32,
    pub uplink_speed_kbps: u32,
    pub downlink_load: u8,
    pub uplink_load: u8,
    pub lmd_tenths_sec: u16,
}

impl Hs20WanMetrics {
    pub fn parse(body: &[u8]) -> Result<Self, AnqpError> {
        if body.len() != 13 {
            return Err(AnqpError::InvalidLength);
        }
        let info = body[0];
        Ok(Self {
            link_status: LinkStatus::from_raw(info & 0x03),
            symmetric_link: (info & 0x04) != 0,
            at_capacity: (info & 0x08) != 0,
            downlink_speed_kbps: u32::from_le_bytes([body[1], body[2], body[3], body[4]]),
            uplink_speed_kbps: u32::from_le_bytes([body[5], body[6], body[7], body[8]]),
            downlink_load: body[9],
            uplink_load: body[10],
            lmd_tenths_sec: u16::from_le_bytes([body[11], body[12]]),
        })
    }

    pub fn encode_body(&self) -> [u8; 13] {
        let mut info = self.link_status as u8 & 0x03;
        if self.symmetric_link {
            info |= 0x04;
        }
        if self.at_capacity {
            info |= 0x08;
        }
        let mut b = [0u8; 13];
        b[0] = info;
        b[1..5].copy_from_slice(&self.downlink_speed_kbps.to_le_bytes());
        b[5..9].copy_from_slice(&self.uplink_speed_kbps.to_le_bytes());
        b[9] = self.downlink_load;
        b[10] = self.uplink_load;
        b[11..13].copy_from_slice(&self.lmd_tenths_sec.to_le_bytes());
        b
    }
}

/// Encodes an HS 2.0 WAN Metrics ANQP element into `out`.
pub fn encode_hs20_wan_metrics(metrics: &Hs20WanMetrics, out: &mut [u8]) -> Result<usize, AnqpError> {
    encode_hs20_anqp(HS20_WAN_METRICS, 0, &metrics.encode_body(), out)
}

// --- 11. HS 2.0 Connection Capability (subtype 5) ---

/// Port status in an HS 2.0 Connection Capability entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PortStatus {
    Closed,
    Open,
    Unknown,
    Reserved(u8),
}

impl PortStatus {
    pub const fn from_raw(v: u8) -> Self {
        match v {
            0 => Self::Closed,
            1 => Self::Open,
            2 => Self::Unknown,
            other => Self::Reserved(other),
        }
    }

    pub const fn to_raw(self) -> u8 {
        match self {
            Self::Closed => 0,
            Self::Open => 1,
            Self::Unknown => 2,
            Self::Reserved(v) => v,
        }
    }
}

/// A single HS 2.0 Connection Capability tuple.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConnectionCapability {
    pub ip_protocol: u8,
    pub port: u16,
    pub status: PortStatus,
}

/// Zero-copy iterator over 4-byte Connection Capability entries.
#[derive(Clone, Copy, Debug)]
pub struct ConnCapIter<'a> {
    bytes: &'a [u8],
}

impl<'a> ConnCapIter<'a> {
    pub fn new(bytes: &'a [u8]) -> Result<Self, AnqpError> {
        if !bytes.len().is_multiple_of(4) {
            return Err(AnqpError::UnalignedLength);
        }
        Ok(Self { bytes })
    }
}

impl Iterator for ConnCapIter<'_> {
    type Item = ConnectionCapability;

    fn next(&mut self) -> Option<Self::Item> {
        if self.bytes.len() < 4 {
            return None;
        }
        let item = ConnectionCapability {
            ip_protocol: self.bytes[0],
            port: u16::from_le_bytes([self.bytes[1], self.bytes[2]]),
            status: PortStatus::from_raw(self.bytes[3]),
        };
        self.bytes = &self.bytes[4..];
        Some(item)
    }
}

/// Encodes an HS 2.0 Connection Capability ANQP element into `out`.
pub fn encode_hs20_connection_capability(
    entries: &[ConnectionCapability],
    out: &mut [u8],
) -> Result<usize, AnqpError> {
    let body_len = entries
        .len()
        .checked_mul(4)
        .ok_or(AnqpError::InvalidLength)?;
    let payload_len = 6usize.checked_add(body_len).ok_or(AnqpError::InvalidLength)?;
    let payload_len_u16 = u16::try_from(payload_len).map_err(|_| AnqpError::InvalidLength)?;
    let total = 4usize
        .checked_add(payload_len)
        .ok_or(AnqpError::InvalidLength)?;
    if out.len() < total {
        return Err(AnqpError::BufferTooSmall);
    }
    out[0..2].copy_from_slice(&ANQP_VENDOR_SPECIFIC.to_le_bytes());
    out[2..4].copy_from_slice(&payload_len_u16.to_le_bytes());
    out[4..7].copy_from_slice(&WFA_OUI);
    out[7] = HS20_ANQP_OUI_TYPE;
    out[8] = HS20_CONNECTION_CAPABILITY;
    out[9] = 0;
    for (i, e) in entries.iter().enumerate() {
        let pos = 10 + i * 4;
        out[pos] = e.ip_protocol;
        out[pos + 1..pos + 3].copy_from_slice(&e.port.to_le_bytes());
        out[pos + 3] = e.status.to_raw();
    }
    Ok(total)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn query_list_roundtrip() {
        let ids = [
            ANQP_VENUE_NAME,
            ANQP_NAI_REALM,
            ANQP_3GPP_CELLULAR_NETWORK,
            ANQP_DOMAIN_NAME,
        ];
        let mut buf = [0u8; 32];
        let n = encode_query_list(&ids, &mut buf).unwrap();
        let elem = decode_anqp_payload(&buf[..n]).next().unwrap().unwrap();
        match parse_anqp_element(elem).unwrap() {
            ParsedAnqpElement::QueryList(it) => {
                let got: [u16; 4] = [
                    it.clone().next().unwrap(),
                    it.clone().nth(1).unwrap(),
                    it.clone().nth(2).unwrap(),
                    it.clone().nth(3).unwrap(),
                ];
                assert_eq!(got, ids);
            }
            _ => panic!("unexpected element"),
        }
        assert!(QueryListIter::new(&[1, 2, 3]).is_err());
    }

    #[test]
    fn venue_name_and_operator_friendly_name_roundtrip() {
        let mut buf = [0u8; 128];
        let n = encode_venue_name(
            2,
            8,
            &[(*b"eng", b"Central Station"), (*b"fra", b"Gare Centrale")],
            &mut buf,
        )
        .unwrap();
        let elem = decode_anqp_payload(&buf[..n]).next().unwrap().unwrap();
        match parse_anqp_element(elem).unwrap() {
            ParsedAnqpElement::VenueName(mut v) => {
                assert_eq!(v.venue_group, 2);
                assert_eq!(v.venue_type, 8);
                assert_eq!(
                    v.names.next(),
                    Some(Ok(Duple {
                        language: *b"eng",
                        text: b"Central Station"
                    }))
                );
                assert_eq!(
                    v.names.next(),
                    Some(Ok(Duple {
                        language: *b"fra",
                        text: b"Gare Centrale"
                    }))
                );
                assert_eq!(v.names.next(), None);
            }
            _ => panic!("unexpected element"),
        }

        let n = encode_hs20_operator_friendly_name(&[(*b"eng", b"Jupiter Wi-Fi")], &mut buf)
            .unwrap();
        let elem = decode_anqp_payload(&buf[..n]).next().unwrap().unwrap();
        match parse_anqp_element(elem).unwrap() {
            ParsedAnqpElement::Hs20OperatorFriendlyName(mut it) => {
                assert_eq!(
                    it.next(),
                    Some(Ok(Duple {
                        language: *b"eng",
                        text: b"Jupiter Wi-Fi"
                    }))
                );
                assert_eq!(it.next(), None);
            }
            _ => panic!("unexpected element"),
        }
    }

    #[test]
    fn auth_type_rc_ip_domain_roundtrip() {
        let mut buf = [0u8; 128];

        let n = encode_network_auth_type(
            &[(NetworkAuthType::HttpHttpsRedirection, b"https://auth.example")],
            &mut buf,
        )
        .unwrap();
        let elem = decode_anqp_payload(&buf[..n]).next().unwrap().unwrap();
        match parse_anqp_element(elem).unwrap() {
            ParsedAnqpElement::NetworkAuthType(mut it) => {
                assert_eq!(
                    it.next(),
                    Some(Ok(NetworkAuthTypeEntry {
                        auth_type: NetworkAuthType::HttpHttpsRedirection,
                        redirect_url: b"https://auth.example"
                    }))
                );
            }
            _ => panic!("unexpected"),
        }

        let ois: [&[u8]; 2] = [&[0x5A, 0x03, 0xBA], &[0x00, 0x1B, 0xC5, 0x04, 0xBD]];
        let n = encode_roaming_consortium(&ois, &mut buf).unwrap();
        let elem = decode_anqp_payload(&buf[..n]).next().unwrap().unwrap();
        match parse_anqp_element(elem).unwrap() {
            ParsedAnqpElement::RoamingConsortium(mut it) => {
                assert_eq!(it.next(), Some(Ok(ois[0])));
                assert_eq!(it.next(), Some(Ok(ois[1])));
                assert_eq!(it.next(), None);
            }
            _ => panic!("unexpected"),
        }

        let ip = IpAddrTypeAvailability {
            ipv6: Ipv6Availability::Available,
            ipv4: Ipv4Availability::SingleNatedPrivate,
        };
        let n = encode_ip_addr_type_availability(ip, &mut buf).unwrap();
        let elem = decode_anqp_payload(&buf[..n]).next().unwrap().unwrap();
        match parse_anqp_element(elem).unwrap() {
            ParsedAnqpElement::IpAddrTypeAvailability(parsed) => assert_eq!(parsed, ip),
            _ => panic!("unexpected"),
        }

        let domains: [&[u8]; 2] = [b"jupiter.au", b"wlan.example.org"];
        let n = encode_domain_name_list(&domains, &mut buf).unwrap();
        let elem = decode_anqp_payload(&buf[..n]).next().unwrap().unwrap();
        match parse_anqp_element(elem).unwrap() {
            ParsedAnqpElement::DomainName(mut it) => {
                assert_eq!(it.next(), Some(Ok(domains[0])));
                assert_eq!(it.next(), Some(Ok(domains[1])));
                assert_eq!(it.next(), None);
            }
            _ => panic!("unexpected"),
        }
    }

    #[test]
    fn nai_realm_and_3gpp_plmn_roundtrip() {
        let mut buf = [0u8; 128];
        let eap = [21u8, 23u8]; // TTLS, AKA
        let n = encode_nai_realm_list(&[(0, b"example.com;jupiter.au", &eap)], &mut buf).unwrap();
        let elem = decode_anqp_payload(&buf[..n]).next().unwrap().unwrap();
        match parse_anqp_element(elem).unwrap() {
            ParsedAnqpElement::NaiRealm(mut it) => {
                let mut entry = it.next().unwrap().unwrap();
                assert_eq!(entry.encoding, 0);
                assert_eq!(entry.realm, b"example.com;jupiter.au");
                assert_eq!(entry.eap_methods.next().unwrap().unwrap().method, 21);
                assert_eq!(entry.eap_methods.next().unwrap().unwrap().method, 23);
                assert!(entry.eap_methods.next().is_none());
            }
            _ => panic!("unexpected"),
        }

        let plmns = [
            Plmn {
                mcc: 505,
                mnc: 1,
                mnc_digits: 2,
            },
            Plmn {
                mcc: 310,
                mnc: 410,
                mnc_digits: 3,
            },
        ];
        let n = encode_3gpp_cellular_network(&plmns, &mut buf).unwrap();
        let elem = decode_anqp_payload(&buf[..n]).next().unwrap().unwrap();
        match parse_anqp_element(elem).unwrap() {
            ParsedAnqpElement::Cellular3gpp(mut it) => {
                assert_eq!(it.next(), Some(Ok(plmns[0])));
                assert_eq!(it.next(), Some(Ok(plmns[1])));
                assert_eq!(it.next(), None);
            }
            _ => panic!("unexpected"),
        }
    }

    #[test]
    fn hs20_wan_metrics_and_conn_cap_roundtrip() {
        let mut buf = [0u8; 64];
        let wm = Hs20WanMetrics {
            link_status: LinkStatus::LinkUp,
            symmetric_link: true,
            at_capacity: false,
            downlink_speed_kbps: 100_000,
            uplink_speed_kbps: 50_000,
            downlink_load: 12,
            uplink_load: 8,
            lmd_tenths_sec: 15,
        };
        let n = encode_hs20_wan_metrics(&wm, &mut buf).unwrap();
        let elem = decode_anqp_payload(&buf[..n]).next().unwrap().unwrap();
        match parse_anqp_element(elem).unwrap() {
            ParsedAnqpElement::Hs20WanMetrics(parsed) => assert_eq!(parsed, wm),
            _ => panic!("unexpected"),
        }

        let caps = [
            ConnectionCapability {
                ip_protocol: 6,
                port: 443,
                status: PortStatus::Open,
            },
            ConnectionCapability {
                ip_protocol: 17,
                port: 500,
                status: PortStatus::Closed,
            },
        ];
        let n = encode_hs20_connection_capability(&caps, &mut buf).unwrap();
        let elem = decode_anqp_payload(&buf[..n]).next().unwrap().unwrap();
        match parse_anqp_element(elem).unwrap() {
            ParsedAnqpElement::Hs20ConnectionCapability(mut it) => {
                assert_eq!(it.next(), Some(caps[0]));
                assert_eq!(it.next(), Some(caps[1]));
                assert_eq!(it.next(), None);
            }
            _ => panic!("unexpected"),
        }
    }
}
