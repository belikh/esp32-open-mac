//! WAI (WAPI Authentication Infrastructure) EtherType `0x88B4` header and
//! subtype payload codecs per GB 15629.11 / ISO/IEC 8802-11.
//!
//! All multi-byte fields in the WAI header and length prefixes are big-endian.
//! Parsing is zero-copy and strictly panic-free.

use crate::WapiError;

/// IEEE EtherType assigned to WAI (`0x88B4`).
pub const WAI_ETHERTYPE: u16 = 0x88B4;

/// Length of an Ethernet II header (`DA[6] + SA[6] + EtherType[2]`).
pub const ETH_HEADER_LEN: usize = 14;

/// WAI protocol version (`1`).
pub const WAI_VERSION: u16 = 1;

/// WAI packet type value (`1` = WAI).
pub const WAI_TYPE_WAI: u8 = 1;

/// Length in bytes of the fixed WAI packet header.
pub const WAI_HEADER_LEN: usize = 12;

/// Flag bit inside `more_fragments` indicating additional fragments follow.
pub const WAI_MORE_FRAG_BIT: u8 = 0x01;

/// Length of the Authentication Identifier (`AuthID`) / nonce / challenge fields.
pub const WAI_AUTH_ID_LEN: usize = 32;

/// Length of WAI nonces and key-negotiation challenges.
pub const WAI_NONCE_LEN: usize = 32;

/// Length of `ADDID` (`AE_MAC[6] || ASUE_MAC[6]`).
pub const WAI_ADDID_LEN: usize = 12;

/// Length of a Base Key Identifier (`BKID`).
pub const WAI_BKID_LEN: usize = 16;

/// Length of a WAI HMAC-SHA256-160 MIC field (truncated to 20 bytes on wire).
pub const WAI_MIC_LEN: usize = 20;

/// Length of a WAPI Key Announcement Identifier (`KAID` / `PN`).
pub const WAI_KAID_LEN: usize = 16;

/// WAI packet subtype codes per GB 15629.11.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum WaiSubtype {
    /// Subtype 1: Pre-Authentication Start.
    PreAuthStart = 1,
    /// Subtype 2: STAKey Request.
    StaKeyRequest = 2,
    /// Subtype 3: Authentication Activation.
    AuthActivation = 3,
    /// Subtype 4: Access Authentication Request.
    AccessAuthRequest = 4,
    /// Subtype 5: Access Authentication Response.
    AccessAuthResponse = 5,
    /// Subtype 6: Certificate Authentication Request.
    CertAuthRequest = 6,
    /// Subtype 7: Certificate Authentication Response.
    CertAuthResponse = 7,
    /// Subtype 8: Unicast Key Negotiation Request.
    UnicastKeyRequest = 8,
    /// Subtype 9: Unicast Key Negotiation Response.
    UnicastKeyResponse = 9,
    /// Subtype 10: Unicast Key Negotiation Confirmation.
    UnicastKeyConfirm = 10,
    /// Subtype 11: Multicast Key / STAKey Announcement.
    MulticastKeyAnnounce = 11,
    /// Subtype 12: Multicast Key / STAKey Announcement Response.
    MulticastKeyResponse = 12,
}

impl WaiSubtype {
    /// Decode a wire subtype byte, rejecting reserved/unknown values.
    pub const fn from_u8(val: u8) -> Result<Self, WapiError> {
        match val {
            1 => Ok(Self::PreAuthStart),
            2 => Ok(Self::StaKeyRequest),
            3 => Ok(Self::AuthActivation),
            4 => Ok(Self::AccessAuthRequest),
            5 => Ok(Self::AccessAuthResponse),
            6 => Ok(Self::CertAuthRequest),
            7 => Ok(Self::CertAuthResponse),
            8 => Ok(Self::UnicastKeyRequest),
            9 => Ok(Self::UnicastKeyResponse),
            10 => Ok(Self::UnicastKeyConfirm),
            11 => Ok(Self::MulticastKeyAnnounce),
            12 => Ok(Self::MulticastKeyResponse),
            _ => Err(WapiError::InvalidSubtype),
        }
    }

    /// Encode this subtype to its wire byte.
    pub const fn to_u8(self) -> u8 {
        self as u8
    }
}

/// 12-byte WAI packet header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WaiHeader {
    /// Protocol version (`1`).
    pub version: u16,
    /// Packet type (`1` = WAI).
    pub packet_type: u8,
    /// Packet subtype.
    pub subtype: WaiSubtype,
    /// Reserved 16-bit field (normally `0`).
    pub reserved: u16,
    /// Total WAI packet length including this 12-byte header.
    pub length: u16,
    /// Packet sequence number.
    pub packet_seq: u16,
    /// Fragment sequence number (0-indexed).
    pub fragment_seq: u8,
    /// More-fragments byte (bit 0 = [`WAI_MORE_FRAG_BIT`]).
    pub more_fragments: u8,
}

impl WaiHeader {
    /// Create a standard unfragmented WAI header with `length` computed by the encoder.
    pub const fn new(subtype: WaiSubtype, packet_seq: u16, length: u16) -> Self {
        Self {
            version: WAI_VERSION,
            packet_type: WAI_TYPE_WAI,
            subtype,
            reserved: 0,
            length,
            packet_seq,
            fragment_seq: 0,
            more_fragments: 0,
        }
    }

    /// Whether the More Fragments bit is set.
    pub const fn has_more_fragments(&self) -> bool {
        (self.more_fragments & WAI_MORE_FRAG_BIT) != 0
    }
}

/// Subtype 1: Pre-Authentication Start payload.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PreAuthStart<'a> {
    pub flag: u8,
    pub data: &'a [u8],
}

/// Subtype 2: STAKey Request payload.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StaKeyRequest<'a> {
    pub flag: u8,
    pub peer_mac: [u8; 6],
    pub nonce: [u8; WAI_NONCE_LEN],
    pub key_data: &'a [u8],
}

/// Subtype 3: Authentication Activation payload (AE -> ASUE).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AuthActivation<'a> {
    pub flag: u8,
    pub auth_id: [u8; WAI_AUTH_ID_LEN],
    pub local_asu_id: &'a [u8],
    pub ae_id: &'a [u8],
    pub ecdh_param: &'a [u8],
}

/// Subtype 4: Access Authentication Request payload (ASUE -> AE).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AccessAuthRequest<'a> {
    pub flag: u8,
    pub auth_id: [u8; WAI_AUTH_ID_LEN],
    pub asue_nonce: [u8; WAI_NONCE_LEN],
    pub key_data: &'a [u8],
    pub asue_id: &'a [u8],
    pub ae_id: &'a [u8],
    pub asue_cert: &'a [u8],
    pub ecdh_param: &'a [u8],
    pub signature: &'a [u8],
}

/// Subtype 5: Access Authentication Response payload (AE -> ASUE).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AccessAuthResponse<'a> {
    pub flag: u8,
    pub asue_nonce: [u8; WAI_NONCE_LEN],
    pub ae_nonce: [u8; WAI_NONCE_LEN],
    pub access_result: u8,
    pub asue_key_data: &'a [u8],
    pub ae_key_data: &'a [u8],
    pub ae_id: &'a [u8],
    pub asue_id: &'a [u8],
    pub cert_result: &'a [u8],
    pub signature: &'a [u8],
}

/// Subtype 6: Certificate Authentication Request payload (AE -> ASU).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CertAuthRequest<'a> {
    pub addid: [u8; WAI_ADDID_LEN],
    pub ae_nonce: [u8; WAI_NONCE_LEN],
    pub asue_nonce: [u8; WAI_NONCE_LEN],
    pub asue_cert: &'a [u8],
    pub ae_cert: &'a [u8],
    pub trusted_asu_list: &'a [u8],
    pub signature: &'a [u8],
}

/// Subtype 7: Certificate Authentication Response payload (ASU -> AE).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CertAuthResponse<'a> {
    pub addid: [u8; WAI_ADDID_LEN],
    pub ae_nonce: [u8; WAI_NONCE_LEN],
    pub asue_nonce: [u8; WAI_NONCE_LEN],
    pub cert_result: u8,
    pub asu_signature: &'a [u8],
    pub ae_signature: &'a [u8],
}

/// Subtype 8: Unicast Key Negotiation Request payload (AE -> ASUE).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UnicastKeyRequest {
    pub flag: u8,
    pub bkid: [u8; WAI_BKID_LEN],
    pub uskid: u8,
    pub addid: [u8; WAI_ADDID_LEN],
    pub ae_challenge: [u8; WAI_NONCE_LEN],
}

/// Subtype 9: Unicast Key Negotiation Response payload (ASUE -> AE).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UnicastKeyResponse<'a> {
    pub flag: u8,
    pub bkid: [u8; WAI_BKID_LEN],
    pub uskid: u8,
    pub addid: [u8; WAI_ADDID_LEN],
    pub asue_challenge: [u8; WAI_NONCE_LEN],
    pub ae_challenge: [u8; WAI_NONCE_LEN],
    pub wapi_ie: &'a [u8],
    pub mic: [u8; WAI_MIC_LEN],
}

/// Subtype 10: Unicast Key Negotiation Confirmation payload (AE -> ASUE).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UnicastKeyConfirm<'a> {
    pub flag: u8,
    pub bkid: [u8; WAI_BKID_LEN],
    pub uskid: u8,
    pub addid: [u8; WAI_ADDID_LEN],
    pub asue_challenge: [u8; WAI_NONCE_LEN],
    pub wapi_ie: &'a [u8],
    pub mic: [u8; WAI_MIC_LEN],
}

/// Subtype 11: Multicast Key / STAKey Announcement payload (AE -> ASUE).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MulticastKeyAnnounce<'a> {
    pub flag: u8,
    pub msk_id: u8,
    pub uskid: u8,
    pub addid: [u8; WAI_ADDID_LEN],
    pub data_pn: [u8; WAI_KAID_LEN],
    pub key_announcement_id: [u8; WAI_KAID_LEN],
    pub encrypted_key: &'a [u8],
    pub mic: [u8; WAI_MIC_LEN],
}

/// Subtype 12: Multicast Key / STAKey Announcement Response payload (ASUE -> AE).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MulticastKeyResponse {
    pub flag: u8,
    pub msk_id: u8,
    pub uskid: u8,
    pub addid: [u8; WAI_ADDID_LEN],
    pub key_announcement_id: [u8; WAI_KAID_LEN],
    pub mic: [u8; WAI_MIC_LEN],
}

/// Typed zero-copy WAI packet payload dispatched by [`WaiSubtype`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WaiPayload<'a> {
    PreAuthStart(PreAuthStart<'a>),
    StaKeyRequest(StaKeyRequest<'a>),
    AuthActivation(AuthActivation<'a>),
    AccessAuthRequest(AccessAuthRequest<'a>),
    AccessAuthResponse(AccessAuthResponse<'a>),
    CertAuthRequest(CertAuthRequest<'a>),
    CertAuthResponse(CertAuthResponse<'a>),
    UnicastKeyRequest(UnicastKeyRequest),
    UnicastKeyResponse(UnicastKeyResponse<'a>),
    UnicastKeyConfirm(UnicastKeyConfirm<'a>),
    MulticastKeyAnnounce(MulticastKeyAnnounce<'a>),
    MulticastKeyResponse(MulticastKeyResponse),
}

impl WaiPayload<'_> {
    /// Return the [`WaiSubtype`] corresponding to this payload variant.
    pub const fn subtype(&self) -> WaiSubtype {
        match self {
            Self::PreAuthStart(_) => WaiSubtype::PreAuthStart,
            Self::StaKeyRequest(_) => WaiSubtype::StaKeyRequest,
            Self::AuthActivation(_) => WaiSubtype::AuthActivation,
            Self::AccessAuthRequest(_) => WaiSubtype::AccessAuthRequest,
            Self::AccessAuthResponse(_) => WaiSubtype::AccessAuthResponse,
            Self::CertAuthRequest(_) => WaiSubtype::CertAuthRequest,
            Self::CertAuthResponse(_) => WaiSubtype::CertAuthResponse,
            Self::UnicastKeyRequest(_) => WaiSubtype::UnicastKeyRequest,
            Self::UnicastKeyResponse(_) => WaiSubtype::UnicastKeyResponse,
            Self::UnicastKeyConfirm(_) => WaiSubtype::UnicastKeyConfirm,
            Self::MulticastKeyAnnounce(_) => WaiSubtype::MulticastKeyAnnounce,
            Self::MulticastKeyResponse(_) => WaiSubtype::MulticastKeyResponse,
        }
    }
}

/// Complete parsed WAI packet (header + typed payload).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WaiPacket<'a> {
    pub header: WaiHeader,
    pub payload: WaiPayload<'a>,
}

struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    const fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn read_u8(&mut self) -> Result<u8, WapiError> {
        let b = *self.buf.get(self.pos).ok_or(WapiError::Truncated)?;
        self.pos += 1;
        Ok(b)
    }

    fn read_u16_be(&mut self) -> Result<u16, WapiError> {
        let arr: [u8; 2] = self.read_array()?;
        Ok(u16::from_be_bytes(arr))
    }

    fn read_array<const N: usize>(&mut self) -> Result<[u8; N], WapiError> {
        let end = self.pos.checked_add(N).ok_or(WapiError::InvalidLength)?;
        let slice = self.buf.get(self.pos..end).ok_or(WapiError::Truncated)?;
        self.pos = end;
        slice.try_into().map_err(|_| WapiError::Truncated)
    }

    fn read_slice(&mut self, len: usize) -> Result<&'a [u8], WapiError> {
        let end = self.pos.checked_add(len).ok_or(WapiError::InvalidLength)?;
        let slice = self.buf.get(self.pos..end).ok_or(WapiError::Truncated)?;
        self.pos = end;
        Ok(slice)
    }

    fn read_len_prefixed_u16(&mut self) -> Result<&'a [u8], WapiError> {
        let len = self.read_u16_be()? as usize;
        self.read_slice(len)
    }

    fn read_len_prefixed_u8(&mut self) -> Result<&'a [u8], WapiError> {
        let len = self.read_u8()? as usize;
        self.read_slice(len)
    }

    fn read_rest(&mut self) -> &'a [u8] {
        let rest = self.buf.get(self.pos..).unwrap_or(&[]);
        self.pos = self.buf.len();
        rest
    }

    fn ensure_exhausted(&self) -> Result<(), WapiError> {
        if self.pos == self.buf.len() {
            Ok(())
        } else {
            Err(WapiError::InvalidLength)
        }
    }
}

struct Writer<'a> {
    buf: &'a mut [u8],
    pos: usize,
}

impl<'a> Writer<'a> {
    fn new(buf: &'a mut [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn write_u8(&mut self, val: u8) -> Result<(), WapiError> {
        let slot = self.buf.get_mut(self.pos).ok_or(WapiError::BufferTooSmall)?;
        *slot = val;
        self.pos += 1;
        Ok(())
    }

    fn write_u16_be(&mut self, val: u16) -> Result<(), WapiError> {
        self.write_bytes(&val.to_be_bytes())
    }

    fn write_bytes(&mut self, data: &[u8]) -> Result<(), WapiError> {
        let end = self
            .pos
            .checked_add(data.len())
            .ok_or(WapiError::InvalidLength)?;
        let slot = self
            .buf
            .get_mut(self.pos..end)
            .ok_or(WapiError::BufferTooSmall)?;
        slot.copy_from_slice(data);
        self.pos = end;
        Ok(())
    }

    fn write_len_prefixed_u16(&mut self, data: &[u8]) -> Result<(), WapiError> {
        let len = u16::try_from(data.len()).map_err(|_| WapiError::InvalidLength)?;
        self.write_u16_be(len)?;
        self.write_bytes(data)
    }

    fn write_len_prefixed_u8(&mut self, data: &[u8]) -> Result<(), WapiError> {
        let len = u8::try_from(data.len()).map_err(|_| WapiError::InvalidLength)?;
        self.write_u8(len)?;
        self.write_bytes(data)
    }
}

/// Parsed Ethernet II frame carrying a WAI EtherType `0x88B4` payload.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EthWaiFrame<'a> {
    pub dst_mac: [u8; 6],
    pub src_mac: [u8; 6],
    pub wai_bytes: &'a [u8],
}

/// Parse an Ethernet II frame carrying WAI EtherType `0x88B4`.
pub fn parse_eth_wai_frame(frame: &[u8]) -> Result<EthWaiFrame<'_>, WapiError> {
    let hdr = frame.get(..ETH_HEADER_LEN).ok_or(WapiError::Truncated)?;
    let ethertype = u16::from_be_bytes([hdr[12], hdr[13]]);
    if ethertype != WAI_ETHERTYPE {
        return Err(WapiError::NotWaiFrame);
    }
    let dst_mac: [u8; 6] = hdr[0..6].try_into().map_err(|_| WapiError::Truncated)?;
    let src_mac: [u8; 6] = hdr[6..12].try_into().map_err(|_| WapiError::Truncated)?;
    let wai_bytes = frame.get(ETH_HEADER_LEN..).ok_or(WapiError::Truncated)?;
    Ok(EthWaiFrame {
        dst_mac,
        src_mac,
        wai_bytes,
    })
}

/// Wrap an already-encoded WAI packet in an Ethernet II frame with EtherType `0x88B4`.
pub fn encode_eth_wai_frame(
    dst_mac: [u8; 6],
    src_mac: [u8; 6],
    wai_bytes: &[u8],
    out: &mut [u8],
) -> Result<usize, WapiError> {
    let total = ETH_HEADER_LEN
        .checked_add(wai_bytes.len())
        .ok_or(WapiError::InvalidLength)?;
    if out.len() < total {
        return Err(WapiError::BufferTooSmall);
    }
    out[0..6].copy_from_slice(&dst_mac);
    out[6..12].copy_from_slice(&src_mac);
    out[12..14].copy_from_slice(&WAI_ETHERTYPE.to_be_bytes());
    out[ETH_HEADER_LEN..total].copy_from_slice(wai_bytes);
    Ok(total)
}

/// Parse the 12-byte WAI header and return `(header, payload_slice)`.
///
/// Enforces `version == 1`, `packet_type == 1`, valid [`WaiSubtype`],
/// `length >= WAI_HEADER_LEN`, and `buf.len() >= length`.
pub fn parse_wai_header(buf: &[u8]) -> Result<(WaiHeader, &[u8]), WapiError> {
    if buf.len() < WAI_HEADER_LEN {
        return Err(WapiError::Truncated);
    }
    let mut r = Reader::new(buf);
    let version = r.read_u16_be()?;
    if version != WAI_VERSION {
        return Err(WapiError::UnsupportedVersion);
    }
    let packet_type = r.read_u8()?;
    if packet_type != WAI_TYPE_WAI {
        return Err(WapiError::InvalidWaiType);
    }
    let subtype = WaiSubtype::from_u8(r.read_u8()?)?;
    let reserved = r.read_u16_be()?;
    let length = r.read_u16_be()?;
    let packet_seq = r.read_u16_be()?;
    let fragment_seq = r.read_u8()?;
    let more_fragments = r.read_u8()?;

    let total_len = length as usize;
    if total_len < WAI_HEADER_LEN {
        return Err(WapiError::InvalidLength);
    }
    let payload = buf
        .get(WAI_HEADER_LEN..total_len)
        .ok_or(WapiError::Truncated)?;

    Ok((
        WaiHeader {
            version,
            packet_type,
            subtype,
            reserved,
            length,
            packet_seq,
            fragment_seq,
            more_fragments,
        },
        payload,
    ))
}

/// Encode a 12-byte WAI header into `out`.
pub fn encode_wai_header(header: &WaiHeader, out: &mut [u8]) -> Result<usize, WapiError> {
    if header.version != WAI_VERSION {
        return Err(WapiError::UnsupportedVersion);
    }
    if header.packet_type != WAI_TYPE_WAI {
        return Err(WapiError::InvalidWaiType);
    }
    if (header.length as usize) < WAI_HEADER_LEN {
        return Err(WapiError::InvalidLength);
    }
    let mut w = Writer::new(out);
    w.write_u16_be(header.version)?;
    w.write_u8(header.packet_type)?;
    w.write_u8(header.subtype.to_u8())?;
    w.write_u16_be(header.reserved)?;
    w.write_u16_be(header.length)?;
    w.write_u16_be(header.packet_seq)?;
    w.write_u8(header.fragment_seq)?;
    w.write_u8(header.more_fragments)?;
    Ok(w.pos)
}

/// Parse a complete WAI packet (header + typed payload).
pub fn parse_wai_packet(buf: &[u8]) -> Result<WaiPacket<'_>, WapiError> {
    let (header, body) = parse_wai_header(buf)?;
    let mut r = Reader::new(body);
    let payload = match header.subtype {
        WaiSubtype::PreAuthStart => {
            let flag = r.read_u8()?;
            let data = r.read_rest();
            WaiPayload::PreAuthStart(PreAuthStart { flag, data })
        }
        WaiSubtype::StaKeyRequest => {
            let flag = r.read_u8()?;
            let peer_mac = r.read_array::<6>()?;
            let nonce = r.read_array::<WAI_NONCE_LEN>()?;
            let key_data = r.read_len_prefixed_u16()?;
            r.ensure_exhausted()?;
            WaiPayload::StaKeyRequest(StaKeyRequest {
                flag,
                peer_mac,
                nonce,
                key_data,
            })
        }
        WaiSubtype::AuthActivation => {
            let flag = r.read_u8()?;
            let auth_id = r.read_array::<WAI_AUTH_ID_LEN>()?;
            let local_asu_id = r.read_len_prefixed_u16()?;
            let ae_id = r.read_len_prefixed_u16()?;
            let ecdh_param = r.read_len_prefixed_u16()?;
            r.ensure_exhausted()?;
            WaiPayload::AuthActivation(AuthActivation {
                flag,
                auth_id,
                local_asu_id,
                ae_id,
                ecdh_param,
            })
        }
        WaiSubtype::AccessAuthRequest => {
            let flag = r.read_u8()?;
            let auth_id = r.read_array::<WAI_AUTH_ID_LEN>()?;
            let asue_nonce = r.read_array::<WAI_NONCE_LEN>()?;
            let key_data = r.read_len_prefixed_u8()?;
            let asue_id = r.read_len_prefixed_u16()?;
            let ae_id = r.read_len_prefixed_u16()?;
            let asue_cert = r.read_len_prefixed_u16()?;
            let ecdh_param = r.read_len_prefixed_u16()?;
            let signature = r.read_len_prefixed_u16()?;
            r.ensure_exhausted()?;
            WaiPayload::AccessAuthRequest(AccessAuthRequest {
                flag,
                auth_id,
                asue_nonce,
                key_data,
                asue_id,
                ae_id,
                asue_cert,
                ecdh_param,
                signature,
            })
        }
        WaiSubtype::AccessAuthResponse => {
            let flag = r.read_u8()?;
            let asue_nonce = r.read_array::<WAI_NONCE_LEN>()?;
            let ae_nonce = r.read_array::<WAI_NONCE_LEN>()?;
            let access_result = r.read_u8()?;
            let asue_key_data = r.read_len_prefixed_u8()?;
            let ae_key_data = r.read_len_prefixed_u8()?;
            let ae_id = r.read_len_prefixed_u16()?;
            let asue_id = r.read_len_prefixed_u16()?;
            let cert_result = r.read_len_prefixed_u16()?;
            let signature = r.read_len_prefixed_u16()?;
            r.ensure_exhausted()?;
            WaiPayload::AccessAuthResponse(AccessAuthResponse {
                flag,
                asue_nonce,
                ae_nonce,
                access_result,
                asue_key_data,
                ae_key_data,
                ae_id,
                asue_id,
                cert_result,
                signature,
            })
        }
        WaiSubtype::CertAuthRequest => {
            let addid = r.read_array::<WAI_ADDID_LEN>()?;
            let ae_nonce = r.read_array::<WAI_NONCE_LEN>()?;
            let asue_nonce = r.read_array::<WAI_NONCE_LEN>()?;
            let asue_cert = r.read_len_prefixed_u16()?;
            let ae_cert = r.read_len_prefixed_u16()?;
            let trusted_asu_list = r.read_len_prefixed_u16()?;
            let signature = r.read_len_prefixed_u16()?;
            r.ensure_exhausted()?;
            WaiPayload::CertAuthRequest(CertAuthRequest {
                addid,
                ae_nonce,
                asue_nonce,
                asue_cert,
                ae_cert,
                trusted_asu_list,
                signature,
            })
        }
        WaiSubtype::CertAuthResponse => {
            let addid = r.read_array::<WAI_ADDID_LEN>()?;
            let ae_nonce = r.read_array::<WAI_NONCE_LEN>()?;
            let asue_nonce = r.read_array::<WAI_NONCE_LEN>()?;
            let cert_result = r.read_u8()?;
            let asu_signature = r.read_len_prefixed_u16()?;
            let ae_signature = r.read_len_prefixed_u16()?;
            r.ensure_exhausted()?;
            WaiPayload::CertAuthResponse(CertAuthResponse {
                addid,
                ae_nonce,
                asue_nonce,
                cert_result,
                asu_signature,
                ae_signature,
            })
        }
        WaiSubtype::UnicastKeyRequest => {
            let flag = r.read_u8()?;
            let bkid = r.read_array::<WAI_BKID_LEN>()?;
            let uskid = r.read_u8()?;
            let addid = r.read_array::<WAI_ADDID_LEN>()?;
            let ae_challenge = r.read_array::<WAI_NONCE_LEN>()?;
            r.ensure_exhausted()?;
            WaiPayload::UnicastKeyRequest(UnicastKeyRequest {
                flag,
                bkid,
                uskid,
                addid,
                ae_challenge,
            })
        }
        WaiSubtype::UnicastKeyResponse => {
            let flag = r.read_u8()?;
            let bkid = r.read_array::<WAI_BKID_LEN>()?;
            let uskid = r.read_u8()?;
            let addid = r.read_array::<WAI_ADDID_LEN>()?;
            let asue_challenge = r.read_array::<WAI_NONCE_LEN>()?;
            let ae_challenge = r.read_array::<WAI_NONCE_LEN>()?;
            let wapi_ie = r.read_len_prefixed_u8()?;
            let mic = r.read_array::<WAI_MIC_LEN>()?;
            r.ensure_exhausted()?;
            WaiPayload::UnicastKeyResponse(UnicastKeyResponse {
                flag,
                bkid,
                uskid,
                addid,
                asue_challenge,
                ae_challenge,
                wapi_ie,
                mic,
            })
        }
        WaiSubtype::UnicastKeyConfirm => {
            let flag = r.read_u8()?;
            let bkid = r.read_array::<WAI_BKID_LEN>()?;
            let uskid = r.read_u8()?;
            let addid = r.read_array::<WAI_ADDID_LEN>()?;
            let asue_challenge = r.read_array::<WAI_NONCE_LEN>()?;
            let wapi_ie = r.read_len_prefixed_u8()?;
            let mic = r.read_array::<WAI_MIC_LEN>()?;
            r.ensure_exhausted()?;
            WaiPayload::UnicastKeyConfirm(UnicastKeyConfirm {
                flag,
                bkid,
                uskid,
                addid,
                asue_challenge,
                wapi_ie,
                mic,
            })
        }
        WaiSubtype::MulticastKeyAnnounce => {
            let flag = r.read_u8()?;
            let msk_id = r.read_u8()?;
            let uskid = r.read_u8()?;
            let addid = r.read_array::<WAI_ADDID_LEN>()?;
            let data_pn = r.read_array::<WAI_KAID_LEN>()?;
            let key_announcement_id = r.read_array::<WAI_KAID_LEN>()?;
            let encrypted_key = r.read_len_prefixed_u8()?;
            let mic = r.read_array::<WAI_MIC_LEN>()?;
            r.ensure_exhausted()?;
            WaiPayload::MulticastKeyAnnounce(MulticastKeyAnnounce {
                flag,
                msk_id,
                uskid,
                addid,
                data_pn,
                key_announcement_id,
                encrypted_key,
                mic,
            })
        }
        WaiSubtype::MulticastKeyResponse => {
            let flag = r.read_u8()?;
            let msk_id = r.read_u8()?;
            let uskid = r.read_u8()?;
            let addid = r.read_array::<WAI_ADDID_LEN>()?;
            let key_announcement_id = r.read_array::<WAI_KAID_LEN>()?;
            let mic = r.read_array::<WAI_MIC_LEN>()?;
            r.ensure_exhausted()?;
            WaiPayload::MulticastKeyResponse(MulticastKeyResponse {
                flag,
                msk_id,
                uskid,
                addid,
                key_announcement_id,
                mic,
            })
        }
    };
    Ok(WaiPacket { header, payload })
}

/// Encode a complete WAI packet (header + payload) into `out`, automatically
/// filling the header's `subtype` and `length` fields.
pub fn encode_wai_packet(
    packet_seq: u16,
    fragment_seq: u8,
    more_fragments: u8,
    payload: &WaiPayload<'_>,
    out: &mut [u8],
) -> Result<usize, WapiError> {
    if out.len() < WAI_HEADER_LEN {
        return Err(WapiError::BufferTooSmall);
    }
    let body_buf = out
        .get_mut(WAI_HEADER_LEN..)
        .ok_or(WapiError::BufferTooSmall)?;
    let mut w = Writer::new(body_buf);

    match payload {
        WaiPayload::PreAuthStart(p) => {
            w.write_u8(p.flag)?;
            w.write_bytes(p.data)?;
        }
        WaiPayload::StaKeyRequest(p) => {
            w.write_u8(p.flag)?;
            w.write_bytes(&p.peer_mac)?;
            w.write_bytes(&p.nonce)?;
            w.write_len_prefixed_u16(p.key_data)?;
        }
        WaiPayload::AuthActivation(p) => {
            w.write_u8(p.flag)?;
            w.write_bytes(&p.auth_id)?;
            w.write_len_prefixed_u16(p.local_asu_id)?;
            w.write_len_prefixed_u16(p.ae_id)?;
            w.write_len_prefixed_u16(p.ecdh_param)?;
        }
        WaiPayload::AccessAuthRequest(p) => {
            w.write_u8(p.flag)?;
            w.write_bytes(&p.auth_id)?;
            w.write_bytes(&p.asue_nonce)?;
            w.write_len_prefixed_u8(p.key_data)?;
            w.write_len_prefixed_u16(p.asue_id)?;
            w.write_len_prefixed_u16(p.ae_id)?;
            w.write_len_prefixed_u16(p.asue_cert)?;
            w.write_len_prefixed_u16(p.ecdh_param)?;
            w.write_len_prefixed_u16(p.signature)?;
        }
        WaiPayload::AccessAuthResponse(p) => {
            w.write_u8(p.flag)?;
            w.write_bytes(&p.asue_nonce)?;
            w.write_bytes(&p.ae_nonce)?;
            w.write_u8(p.access_result)?;
            w.write_len_prefixed_u8(p.asue_key_data)?;
            w.write_len_prefixed_u8(p.ae_key_data)?;
            w.write_len_prefixed_u16(p.ae_id)?;
            w.write_len_prefixed_u16(p.asue_id)?;
            w.write_len_prefixed_u16(p.cert_result)?;
            w.write_len_prefixed_u16(p.signature)?;
        }
        WaiPayload::CertAuthRequest(p) => {
            w.write_bytes(&p.addid)?;
            w.write_bytes(&p.ae_nonce)?;
            w.write_bytes(&p.asue_nonce)?;
            w.write_len_prefixed_u16(p.asue_cert)?;
            w.write_len_prefixed_u16(p.ae_cert)?;
            w.write_len_prefixed_u16(p.trusted_asu_list)?;
            w.write_len_prefixed_u16(p.signature)?;
        }
        WaiPayload::CertAuthResponse(p) => {
            w.write_bytes(&p.addid)?;
            w.write_bytes(&p.ae_nonce)?;
            w.write_bytes(&p.asue_nonce)?;
            w.write_u8(p.cert_result)?;
            w.write_len_prefixed_u16(p.asu_signature)?;
            w.write_len_prefixed_u16(p.ae_signature)?;
        }
        WaiPayload::UnicastKeyRequest(p) => {
            w.write_u8(p.flag)?;
            w.write_bytes(&p.bkid)?;
            w.write_u8(p.uskid)?;
            w.write_bytes(&p.addid)?;
            w.write_bytes(&p.ae_challenge)?;
        }
        WaiPayload::UnicastKeyResponse(p) => {
            w.write_u8(p.flag)?;
            w.write_bytes(&p.bkid)?;
            w.write_u8(p.uskid)?;
            w.write_bytes(&p.addid)?;
            w.write_bytes(&p.asue_challenge)?;
            w.write_bytes(&p.ae_challenge)?;
            w.write_len_prefixed_u8(p.wapi_ie)?;
            w.write_bytes(&p.mic)?;
        }
        WaiPayload::UnicastKeyConfirm(p) => {
            w.write_u8(p.flag)?;
            w.write_bytes(&p.bkid)?;
            w.write_u8(p.uskid)?;
            w.write_bytes(&p.addid)?;
            w.write_bytes(&p.asue_challenge)?;
            w.write_len_prefixed_u8(p.wapi_ie)?;
            w.write_bytes(&p.mic)?;
        }
        WaiPayload::MulticastKeyAnnounce(p) => {
            w.write_u8(p.flag)?;
            w.write_u8(p.msk_id)?;
            w.write_u8(p.uskid)?;
            w.write_bytes(&p.addid)?;
            w.write_bytes(&p.data_pn)?;
            w.write_bytes(&p.key_announcement_id)?;
            w.write_len_prefixed_u8(p.encrypted_key)?;
            w.write_bytes(&p.mic)?;
        }
        WaiPayload::MulticastKeyResponse(p) => {
            w.write_u8(p.flag)?;
            w.write_u8(p.msk_id)?;
            w.write_u8(p.uskid)?;
            w.write_bytes(&p.addid)?;
            w.write_bytes(&p.key_announcement_id)?;
            w.write_bytes(&p.mic)?;
        }
    }

    let total_len = WAI_HEADER_LEN
        .checked_add(w.pos)
        .ok_or(WapiError::InvalidLength)?;
    let total_u16 = u16::try_from(total_len).map_err(|_| WapiError::InvalidLength)?;
    let header = WaiHeader {
        version: WAI_VERSION,
        packet_type: WAI_TYPE_WAI,
        subtype: payload.subtype(),
        reserved: 0,
        length: total_u16,
        packet_seq,
        fragment_seq,
        more_fragments,
    };
    encode_wai_header(&header, out)?;
    Ok(total_len)
}
