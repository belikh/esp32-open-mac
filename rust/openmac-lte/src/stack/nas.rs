//! 3GPP TS 24.301 NAS EMM/ESM message codecs and security-protected wrapper.

use crate::stack::traits::{
    BearerInfo, CipherAlgo, Direction, IntegrityAlgo, NasSecurity, PlmnId,
};
use crate::{LteError, LteResult};

/// Protocol discriminator for EPS Session Management (ESM).
pub const PD_ESM: u8 = 0x02;
/// Protocol discriminator for EPS Mobility Management (EMM).
pub const PD_EMM: u8 = 0x07;

/// Security header types (TS 24.301 §9.3.1).
pub const SHT_PLAIN: u8 = 0x00;
pub const SHT_INTEGRITY_PROTECTED: u8 = 0x01;
pub const SHT_INTEGRITY_AND_CIPHERED: u8 = 0x02;
pub const SHT_INTEGRITY_NEW_EPS_CTX: u8 = 0x03;
pub const SHT_INTEGRITY_CIPHERED_NEW_EPS_CTX: u8 = 0x04;

/// EMM message types (TS 24.301 Table 9.8.1).
pub const MSG_ATTACH_REQUEST: u8 = 0x41;
pub const MSG_ATTACH_ACCEPT: u8 = 0x42;
pub const MSG_ATTACH_COMPLETE: u8 = 0x43;
pub const MSG_DETACH_REQUEST: u8 = 0x45;
pub const MSG_AUTHENTICATION_REQUEST: u8 = 0x52;
pub const MSG_AUTHENTICATION_RESPONSE: u8 = 0x53;
pub const MSG_AUTHENTICATION_FAILURE: u8 = 0x5C;
pub const MSG_SECURITY_MODE_COMMAND: u8 = 0x5D;
pub const MSG_SECURITY_MODE_COMPLETE: u8 = 0x5E;

/// ESM message types (TS 24.301 Table 9.8.2).
pub const MSG_ACTIVATE_DEFAULT_BEARER_REQ: u8 = 0xC1;
pub const MSG_ACTIVATE_DEFAULT_BEARER_ACCEPT: u8 = 0xC2;
pub const MSG_PDN_CONNECTIVITY_REQUEST: u8 = 0xD0;

/// EMM Cause values (TS 24.301 §9.9.3.9).
pub const EMM_CAUSE_MAC_FAILURE: u8 = 20;
pub const EMM_CAUSE_SYNCH_FAILURE: u8 = 21;

/// Maximum APN length stored in fixed buffers.
pub const MAX_APN_LEN: usize = 64;
/// Maximum embedded ESM container bytes.
pub const MAX_ESM_LEN: usize = 160;
/// Maximum plaintext NAS payload handled by stack security wrapper.
const NAS_WORK_MAX: usize = 260;

/// Globally Unique Temporary UE Identity (`GUTI`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Guti {
    pub plmn: PlmnId,
    pub mme_group_id: u16,
    pub mme_code: u8,
    pub m_tmsi: u32,
}

impl Guti {
    pub fn encode_eps_id(&self, out: &mut [u8]) -> LteResult<usize> {
        if out.len() < 11 {
            return Err(LteError::BufferTooSmall);
        }
        let plmn = self.plmn.encode_tbcd()?;
        // Type of identity = GUTI (110), odd/even = 0 -> 0xF6 per TS 24.301 §9.9.3.12
        out[0] = 0xF6;
        out[1..4].copy_from_slice(&plmn);
        out[4..6].copy_from_slice(&self.mme_group_id.to_be_bytes());
        out[6] = self.mme_code;
        out[7..11].copy_from_slice(&self.m_tmsi.to_be_bytes());
        Ok(11)
    }

    pub fn decode_eps_id(src: &[u8]) -> LteResult<Self> {
        if src.len() != 11 || (src[0] & 0x07) != 0x06 {
            return Err(LteError::ParseError);
        }
        let plmn = PlmnId::decode_tbcd([src[1], src[2], src[3]])?;
        Ok(Self {
            plmn,
            mme_group_id: u16::from_be_bytes([src[4], src[5]]),
            mme_code: src[6],
            m_tmsi: u32::from_be_bytes([src[7], src[8], src[9], src[10]]),
        })
    }
}

/// Encodes an ASCII digit IMSI (`6..=15` digits) into TS 24.301 EPS mobile identity octets.
pub fn encode_imsi_eps_id(imsi: &[u8], out: &mut [u8]) -> LteResult<usize> {
    if imsi.len() < 6 || imsi.len() > 15 {
        return Err(LteError::InvalidArg);
    }
    let digits_len = imsi.len();
    let encoded_len = 1 + (digits_len - 1).div_ceil(2);
    if out.len() < encoded_len {
        return Err(LteError::BufferTooSmall);
    }
    for &c in imsi {
        if !c.is_ascii_digit() {
            return Err(LteError::InvalidArg);
        }
    }
    let odd = (digits_len & 1) == 1;
    // Byte 0: [digit1 (or F if even) | odd_bit(1) | id_type=001(3)]
    let d0 = imsi[0] - b'0';
    out[0] = (d0 << 4) | (if odd { 0x08 } else { 0x00 }) | 0x01;
    let mut idx = 1usize;
    let mut out_idx = 1usize;
    while idx < digits_len {
        let low = imsi[idx] - b'0';
        let high = if idx + 1 < digits_len {
            imsi[idx + 1] - b'0'
        } else {
            0x0F
        };
        out[out_idx] = (high << 4) | low;
        idx += 2;
        out_idx += 1;
    }
    Ok(encoded_len)
}

/// Decodes TS 24.301 EPS mobile identity octets into ASCII IMSI digits.
pub fn decode_imsi_eps_id(src: &[u8], out: &mut [u8; 15]) -> LteResult<usize> {
    if src.len() < 4 || (src[0] & 0x07) != 0x01 {
        return Err(LteError::ParseError);
    }
    let odd = (src[0] & 0x08) != 0;
    let mut len = 0usize;
    let d0 = (src[0] >> 4) & 0x0F;
    if d0 > 9 {
        return Err(LteError::ParseError);
    }
    out[len] = b'0' + d0;
    len += 1;
    for (i, &byte) in src[1..].iter().enumerate() {
        let low = byte & 0x0F;
        let high = (byte >> 4) & 0x0F;
        if low > 9 || len >= 15 {
            return Err(LteError::ParseError);
        }
        out[len] = b'0' + low;
        len += 1;
        let is_last = i + 2 == src.len();
        if is_last && !odd {
            if high != 0x0F {
                return Err(LteError::ParseError);
            }
        } else {
            if high > 9 || len >= 15 {
                return Err(LteError::ParseError);
            }
            out[len] = b'0' + high;
            len += 1;
        }
    }
    if !(6..=15).contains(&len) {
        return Err(LteError::ParseError);
    }
    Ok(len)
}

/// Wraps a plaintext NAS message with a TS 24.301 security header, 4-byte `MAC`, and 1-byte `SQN`.
pub fn wrap_nas_security<N: NasSecurity>(
    sht: u8,
    cipher_algo: CipherAlgo,
    integrity_algo: IntegrityAlgo,
    count: u32,
    direction: Direction,
    k_nas_enc: &[u8; 16],
    k_nas_int: &[u8; 16],
    plain_nas: &[u8],
    sec: &N,
    out: &mut [u8],
) -> LteResult<usize> {
    if sht == SHT_PLAIN || sht > 0x0F {
        return Err(LteError::InvalidArg);
    }
    let total = 6 + plain_nas.len();
    if out.len() < total {
        return Err(LteError::BufferTooSmall);
    }
    out[0] = (sht << 4) | PD_EMM;
    out[5] = (count & 0xFF) as u8;
    out[6..total].copy_from_slice(plain_nas);
    // MAC covers [SQN, plaintext NAS message].
    let mac = sec.mac_nas(integrity_algo, count, 0, direction, k_nas_int, &out[5..total])?;
    out[1..5].copy_from_slice(&mac);
    let ciphered = matches!(
        sht,
        SHT_INTEGRITY_AND_CIPHERED | SHT_INTEGRITY_CIPHERED_NEW_EPS_CTX
    );
    if ciphered {
        sec.crypt_nas(cipher_algo, count, 0, direction, k_nas_enc, &mut out[6..total])?;
    }
    Ok(total)
}

/// Unwraps and verifies a security-protected NAS PDU, rejecting bad `MAC` with `LteError::AuthFailed`.
/// Returns `(security_header_type, next_count, plain_len)`.
pub fn unwrap_nas_security<N: NasSecurity>(
    cipher_algo: CipherAlgo,
    integrity_algo: IntegrityAlgo,
    expected_count: u32,
    direction: Direction,
    k_nas_enc: &[u8; 16],
    k_nas_int: &[u8; 16],
    protected: &[u8],
    sec: &N,
    out_plain: &mut [u8],
) -> LteResult<(u8, u32, usize)> {
    if protected.len() < 7 {
        return Err(LteError::BufferTooShort);
    }
    let sht = protected[0] >> 4;
    let pd = protected[0] & 0x0F;
    if pd != PD_EMM || sht == SHT_PLAIN {
        return Err(LteError::ParseError);
    }
    let plain_len = protected.len() - 6;
    if plain_len > out_plain.len() || 1 + plain_len > NAS_WORK_MAX {
        return Err(LteError::BufferTooSmall);
    }
    let recv_mac = &protected[1..5];
    let sqn = protected[5];
    // Reconstruct 32-bit COUNT handling 8-bit SQN wraparound.
    let mut overflow = expected_count >> 8;
    let exp_sqn = (expected_count & 0xFF) as u8;
    if sqn < exp_sqn && exp_sqn.wrapping_sub(sqn) >= 128 {
        overflow = (overflow + 1) & 0x00FF_FFFF;
    } else if sqn > exp_sqn && sqn.wrapping_sub(exp_sqn) > 128 && overflow > 0 {
        overflow -= 1;
    }
    let count = (overflow << 8) | (sqn as u32);

    let mut work = [0u8; NAS_WORK_MAX];
    work[0] = sqn;
    work[1..1 + plain_len].copy_from_slice(&protected[6..]);
    let ciphered = matches!(
        sht,
        SHT_INTEGRITY_AND_CIPHERED | SHT_INTEGRITY_CIPHERED_NEW_EPS_CTX
    );
    if ciphered {
        sec.crypt_nas(
            cipher_algo,
            count,
            0,
            direction,
            k_nas_enc,
            &mut work[1..1 + plain_len],
        )?;
    }
    let expected_mac = sec.mac_nas(
        integrity_algo,
        count,
        0,
        direction,
        k_nas_int,
        &work[..1 + plain_len],
    )?;
    let mut diff = 0u8;
    for i in 0..4 {
        diff |= expected_mac[i] ^ recv_mac[i];
    }
    if diff != 0 {
        return Err(LteError::AuthFailed);
    }
    out_plain[..plain_len].copy_from_slice(&work[1..1 + plain_len]);
    Ok((sht, count.wrapping_add(1), plain_len))
}

/// Embedded ESM `PDN Connectivity Request` (TS 24.301 §8.3.20).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PdnConnectivityRequest {
    pub eps_bearer_id: u8,
    pub pti: u8,
    /// `1` = IPv4, `2` = IPv6, `3` = IPv4v6.
    pub pdn_type: u8,
    /// `1` = initial request, `2` = handover.
    pub request_type: u8,
    pub apn: [u8; MAX_APN_LEN],
    pub apn_len: u8,
}

impl Default for PdnConnectivityRequest {
    fn default() -> Self {
        Self {
            eps_bearer_id: 0,
            pti: 1,
            pdn_type: 1,
            request_type: 1,
            apn: [0u8; MAX_APN_LEN],
            apn_len: 0,
        }
    }
}

impl PdnConnectivityRequest {
    pub fn with_apn(apn: &[u8]) -> LteResult<Self> {
        if apn.len() > MAX_APN_LEN {
            return Err(LteError::InvalidArg);
        }
        let mut req = Self::default();
        req.apn[..apn.len()].copy_from_slice(apn);
        req.apn_len = apn.len() as u8;
        Ok(req)
    }

    pub fn encode(&self, out: &mut [u8]) -> LteResult<usize> {
        if self.apn_len as usize > MAX_APN_LEN {
            return Err(LteError::InvalidArg);
        }
        let apn_part = if self.apn_len > 0 {
            2 + self.apn_len as usize
        } else {
            0
        };
        let total = 4 + apn_part;
        if out.len() < total {
            return Err(LteError::BufferTooSmall);
        }
        out[0] = ((self.eps_bearer_id & 0x0F) << 4) | PD_ESM;
        out[1] = self.pti;
        out[2] = MSG_PDN_CONNECTIVITY_REQUEST;
        out[3] = ((self.pdn_type & 0x0F) << 4) | (self.request_type & 0x0F);
        if self.apn_len > 0 {
            out[4] = 0x28; // APN IEI
            out[5] = self.apn_len;
            out[6..6 + self.apn_len as usize].copy_from_slice(&self.apn[..self.apn_len as usize]);
        }
        Ok(total)
    }

    pub fn decode(bytes: &[u8]) -> LteResult<Self> {
        if bytes.len() < 4 || (bytes[0] & 0x0F) != PD_ESM || bytes[2] != MSG_PDN_CONNECTIVITY_REQUEST
        {
            return Err(LteError::ParseError);
        }
        let mut req = Self {
            eps_bearer_id: bytes[0] >> 4,
            pti: bytes[1],
            pdn_type: bytes[3] >> 4,
            request_type: bytes[3] & 0x0F,
            apn: [0u8; MAX_APN_LEN],
            apn_len: 0,
        };
        if bytes.len() > 4 {
            if bytes.len() < 6 || bytes[4] != 0x28 {
                return Err(LteError::ParseError);
            }
            let len = bytes[5] as usize;
            if len > MAX_APN_LEN || 6 + len > bytes.len() {
                return Err(LteError::ParseError);
            }
            req.apn[..len].copy_from_slice(&bytes[6..6 + len]);
            req.apn_len = len as u8;
        }
        Ok(req)
    }
}

/// Embedded ESM `Activate Default EPS Bearer Context Request` (TS 24.301 §8.3.6).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ActivateDefaultEpsBearerContextRequest {
    pub eps_bearer_id: u8,
    pub pti: u8,
    pub apn: [u8; MAX_APN_LEN],
    pub apn_len: u8,
    pub bearer: BearerInfo,
}

impl ActivateDefaultEpsBearerContextRequest {
    pub fn encode(&self, out: &mut [u8]) -> LteResult<usize> {
        if self.apn_len as usize > MAX_APN_LEN {
            return Err(LteError::InvalidArg);
        }
        // Header(3) + QoS(1) + APN(1+len) + PDN address(1+5) + PCO(IEI 0x27 + len + 0x80 + 3 options)
        let needed = 3 + 1 + (1 + self.apn_len as usize) + 6 + (2 + 1 + 7 + 7 + 5);
        if out.len() < needed {
            return Err(LteError::BufferTooSmall);
        }
        let mut p = 0usize;
        out[p] = ((self.eps_bearer_id & 0x0F) << 4) | PD_ESM;
        out[p + 1] = self.pti;
        out[p + 2] = MSG_ACTIVATE_DEFAULT_BEARER_REQ;
        out[p + 3] = 0x09; // Default QCI 9
        p += 4;
        out[p] = self.apn_len;
        p += 1;
        out[p..p + self.apn_len as usize].copy_from_slice(&self.apn[..self.apn_len as usize]);
        p += self.apn_len as usize;
        // PDN address IE (length 5, type=1 IPv4, 4-byte address)
        out[p] = 5;
        out[p + 1] = 0x01;
        out[p + 2..p + 6].copy_from_slice(&self.bearer.ipv4);
        p += 6;
        // Protocol Configuration Options (IEI 0x27): DNS1 (0x000D), GW (0x000A), MTU (0x0010)
        out[p] = 0x27;
        out[p + 1] = 1 + 7 + 7 + 5;
        out[p + 2] = 0x80; // ext=1, PPP IP configuration
        p += 3;
        // DNS1 container
        out[p..p + 2].copy_from_slice(&0x000Du16.to_be_bytes());
        out[p + 2] = 4;
        out[p + 3..p + 7].copy_from_slice(&self.bearer.dns1);
        p += 7;
        // Gateway container (clean IPv4 router option carrying GW)
        out[p..p + 2].copy_from_slice(&0x000Au16.to_be_bytes());
        out[p + 2] = 4;
        out[p + 3..p + 7].copy_from_slice(&self.bearer.gw);
        p += 7;
        // IPv4 Link MTU container (0x0010)
        out[p..p + 2].copy_from_slice(&0x0010u16.to_be_bytes());
        out[p + 2] = 2;
        out[p + 3..p + 5].copy_from_slice(&self.bearer.mtu.to_be_bytes());
        p += 5;
        Ok(p)
    }

    pub fn decode(bytes: &[u8]) -> LteResult<Self> {
        if bytes.len() < 11
            || (bytes[0] & 0x0F) != PD_ESM
            || bytes[2] != MSG_ACTIVATE_DEFAULT_BEARER_REQ
        {
            return Err(LteError::ParseError);
        }
        let eps_bearer_id = bytes[0] >> 4;
        let pti = bytes[1];
        let mut p = 4usize; // skip QCI
        let apn_len = bytes[p] as usize;
        p += 1;
        if apn_len > MAX_APN_LEN || p + apn_len >= bytes.len() {
            return Err(LteError::ParseError);
        }
        let mut apn = [0u8; MAX_APN_LEN];
        apn[..apn_len].copy_from_slice(&bytes[p..p + apn_len]);
        p += apn_len;
        if p + 6 > bytes.len() || bytes[p] != 5 || (bytes[p + 1] & 0x07) != 1 {
            return Err(LteError::ParseError);
        }
        let mut bearer = BearerInfo {
            ipv4: [bytes[p + 2], bytes[p + 3], bytes[p + 4], bytes[p + 5]],
            dns1: [0u8; 4],
            gw: [0u8; 4],
            mtu: 1500,
            eps_bearer_id,
        };
        p += 6;
        if p < bytes.len() && bytes[p] == 0x27 {
            if p + 3 > bytes.len() {
                return Err(LteError::ParseError);
            }
            let pco_len = bytes[p + 1] as usize;
            p += 2;
            let pco_end = p + pco_len;
            if pco_end > bytes.len() || pco_len < 1 {
                return Err(LteError::ParseError);
            }
            p += 1; // skip config protocol byte
            while p + 3 <= pco_end {
                let id = u16::from_be_bytes([bytes[p], bytes[p + 1]]);
                let clen = bytes[p + 2] as usize;
                p += 3;
                if p + clen > pco_end {
                    return Err(LteError::ParseError);
                }
                match (id, clen) {
                    (0x000D, 4) => bearer.dns1.copy_from_slice(&bytes[p..p + 4]),
                    (0x000A, 4) => bearer.gw.copy_from_slice(&bytes[p..p + 4]),
                    (0x0010, 2) => bearer.mtu = u16::from_be_bytes([bytes[p], bytes[p + 1]]),
                    _ => {}
                }
                p += clen;
            }
        }
        Ok(Self {
            eps_bearer_id,
            pti,
            apn,
            apn_len: apn_len as u8,
            bearer,
        })
    }
}

/// Embedded ESM `Activate Default EPS Bearer Context Accept`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ActivateDefaultEpsBearerContextAccept {
    pub eps_bearer_id: u8,
    pub pti: u8,
}

impl ActivateDefaultEpsBearerContextAccept {
    pub fn encode(&self, out: &mut [u8]) -> LteResult<usize> {
        if out.len() < 3 {
            return Err(LteError::BufferTooSmall);
        }
        out[0] = ((self.eps_bearer_id & 0x0F) << 4) | PD_ESM;
        out[1] = self.pti;
        out[2] = MSG_ACTIVATE_DEFAULT_BEARER_ACCEPT;
        Ok(3)
    }

    pub fn decode(bytes: &[u8]) -> LteResult<Self> {
        if bytes.len() < 3
            || (bytes[0] & 0x0F) != PD_ESM
            || bytes[2] != MSG_ACTIVATE_DEFAULT_BEARER_ACCEPT
        {
            return Err(LteError::ParseError);
        }
        Ok(Self {
            eps_bearer_id: bytes[0] >> 4,
            pti: bytes[1],
        })
    }
}

/// EMM `Attach Request` (TS 24.301 §8.2.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AttachRequest {
    pub ksi: u8,
    /// `1` = EPS attach, `2` = combined EPS/IMSI attach.
    pub attach_type: u8,
    pub imsi: [u8; 15],
    pub imsi_len: u8,
    pub ue_net_cap: [u8; 4],
    pub ue_net_cap_len: u8,
    pub esm_pdn_req: PdnConnectivityRequest,
}

/// EMM `Authentication Request` (TS 24.301 §8.2.7).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AuthenticationRequest {
    pub ksi: u8,
    pub rand: [u8; 16],
    pub autn: [u8; 16],
}

/// EMM `Authentication Response` (TS 24.301 §8.2.8).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AuthenticationResponse {
    pub res: [u8; 16],
    pub res_len: u8,
}

/// EMM `Authentication Failure` (TS 24.301 §8.2.5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AuthenticationFailure {
    pub emm_cause: u8,
    pub auts: Option<[u8; 14]>,
}

/// EMM `Security Mode Command` (TS 24.301 §8.2.20).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NasSecurityModeCommand {
    pub cipher_algo: CipherAlgo,
    pub integrity_algo: IntegrityAlgo,
    pub ksi: u8,
    pub replayed_ue_net_cap: [u8; 4],
    pub replayed_ue_net_cap_len: u8,
}

/// EMM `Attach Accept` (TS 24.301 §8.2.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AttachAccept {
    pub guti: Guti,
    pub tai_plmn: PlmnId,
    pub tai_tac: u16,
    pub t3412: u8,
    pub esm_activate_bearer: ActivateDefaultEpsBearerContextRequest,
}

/// EMM `Attach Complete` (TS 24.301 §8.2.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AttachComplete {
    pub esm_accept: ActivateDefaultEpsBearerContextAccept,
}

/// EMM `Detach Request` (TS 24.301 §8.2.11).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DetachRequest {
    pub switch_off: bool,
    pub detach_type: u8,
    pub guti: Option<Guti>,
}

/// Top-level plaintext NAS EMM message enum.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NasMessage {
    AttachRequest(AttachRequest),
    AuthenticationRequest(AuthenticationRequest),
    AuthenticationResponse(AuthenticationResponse),
    AuthenticationFailure(AuthenticationFailure),
    SecurityModeCommand(NasSecurityModeCommand),
    SecurityModeComplete,
    AttachAccept(AttachAccept),
    AttachComplete(AttachComplete),
    DetachRequest(DetachRequest),
}

impl NasMessage {
    pub fn encode(&self, out: &mut [u8]) -> LteResult<usize> {
        if out.len() < 2 {
            return Err(LteError::BufferTooSmall);
        }
        out[0] = (SHT_PLAIN << 4) | PD_EMM;
        match self {
            Self::AttachRequest(m) => {
                out[1] = MSG_ATTACH_REQUEST;
                if out.len() < 6 {
                    return Err(LteError::BufferTooSmall);
                }
                let mut p = 2usize;
                out[p] = ((m.ksi & 0x07) << 4) | (m.attach_type & 0x07);
                p += 1;
                let mut id_buf = [0u8; 9];
                let id_len = encode_imsi_eps_id(&m.imsi[..m.imsi_len as usize], &mut id_buf)?;
                if p + 1 + id_len > out.len() {
                    return Err(LteError::BufferTooSmall);
                }
                out[p] = id_len as u8;
                out[p + 1..p + 1 + id_len].copy_from_slice(&id_buf[..id_len]);
                p += 1 + id_len;
                let cap_len = m.ue_net_cap_len as usize;
                if cap_len > 4 || p + 1 + cap_len + 2 > out.len() {
                    return Err(LteError::BufferTooSmall);
                }
                out[p] = cap_len as u8;
                out[p + 1..p + 1 + cap_len].copy_from_slice(&m.ue_net_cap[..cap_len]);
                p += 1 + cap_len;
                let mut esm = [0u8; MAX_ESM_LEN];
                let esm_len = m.esm_pdn_req.encode(&mut esm)?;
                if p + 2 + esm_len > out.len() {
                    return Err(LteError::BufferTooSmall);
                }
                out[p..p + 2].copy_from_slice(&(esm_len as u16).to_be_bytes());
                out[p + 2..p + 2 + esm_len].copy_from_slice(&esm[..esm_len]);
                Ok(p + 2 + esm_len)
            }
            Self::AuthenticationRequest(m) => {
                if out.len() < 36 {
                    return Err(LteError::BufferTooSmall);
                }
                out[1] = MSG_AUTHENTICATION_REQUEST;
                out[2] = m.ksi & 0x07;
                out[3..19].copy_from_slice(&m.rand);
                out[19] = 16; // AUTN LV length
                out[20..36].copy_from_slice(&m.autn);
                Ok(36)
            }
            Self::AuthenticationResponse(m) => {
                let rlen = m.res_len as usize;
                if rlen == 0 || rlen > 16 || out.len() < 3 + rlen {
                    return Err(LteError::InvalidArg);
                }
                out[1] = MSG_AUTHENTICATION_RESPONSE;
                out[2] = rlen as u8;
                out[3..3 + rlen].copy_from_slice(&m.res[..rlen]);
                Ok(3 + rlen)
            }
            Self::AuthenticationFailure(m) => {
                let extra = if m.auts.is_some() { 16 } else { 0 };
                if out.len() < 3 + extra {
                    return Err(LteError::BufferTooSmall);
                }
                out[1] = MSG_AUTHENTICATION_FAILURE;
                out[2] = m.emm_cause;
                if let Some(auts) = &m.auts {
                    out[3] = 0x30; // Authentication failure parameter IEI
                    out[4] = 14;
                    out[5..19].copy_from_slice(auts);
                }
                Ok(3 + extra)
            }
            Self::SecurityModeCommand(m) => {
                let cap_len = m.replayed_ue_net_cap_len as usize;
                if cap_len > 4 || out.len() < 5 + cap_len {
                    return Err(LteError::BufferTooSmall);
                }
                out[1] = MSG_SECURITY_MODE_COMMAND;
                out[2] = ((m.cipher_algo as u8) << 4) | (m.integrity_algo as u8);
                out[3] = m.ksi & 0x07;
                out[4] = cap_len as u8;
                out[5..5 + cap_len].copy_from_slice(&m.replayed_ue_net_cap[..cap_len]);
                Ok(5 + cap_len)
            }
            Self::SecurityModeComplete => {
                out[1] = MSG_SECURITY_MODE_COMPLETE;
                Ok(2)
            }
            Self::AttachAccept(m) => {
                let mut p = 2usize;
                let tai_tbcd = m.tai_plmn.encode_tbcd()?;
                let mut guti_buf = [0u8; 11];
                let guti_len = m.guti.encode_eps_id(&mut guti_buf)?;
                let mut esm = [0u8; MAX_ESM_LEN];
                let esm_len = m.esm_activate_bearer.encode(&mut esm)?;
                let needed = 2 + 1 + 1 + 5 + (1 + guti_len) + 2 + esm_len;
                if out.len() < needed {
                    return Err(LteError::BufferTooSmall);
                }
                out[1] = MSG_ATTACH_ACCEPT;
                out[p] = 0x01; // EPS attach result = EPS only
                out[p + 1] = m.t3412;
                p += 2;
                out[p..p + 3].copy_from_slice(&tai_tbcd);
                out[p + 3..p + 5].copy_from_slice(&m.tai_tac.to_be_bytes());
                p += 5;
                out[p] = guti_len as u8;
                out[p + 1..p + 1 + guti_len].copy_from_slice(&guti_buf[..guti_len]);
                p += 1 + guti_len;
                out[p..p + 2].copy_from_slice(&(esm_len as u16).to_be_bytes());
                out[p + 2..p + 2 + esm_len].copy_from_slice(&esm[..esm_len]);
                Ok(p + 2 + esm_len)
            }
            Self::AttachComplete(m) => {
                if out.len() < 7 {
                    return Err(LteError::BufferTooSmall);
                }
                out[1] = MSG_ATTACH_COMPLETE;
                let mut esm = [0u8; 8];
                let esm_len = m.esm_accept.encode(&mut esm)?;
                out[2..4].copy_from_slice(&(esm_len as u16).to_be_bytes());
                out[4..4 + esm_len].copy_from_slice(&esm[..esm_len]);
                Ok(4 + esm_len)
            }
            Self::DetachRequest(m) => {
                let extra = if m.guti.is_some() { 12 } else { 0 };
                if out.len() < 3 + extra {
                    return Err(LteError::BufferTooSmall);
                }
                out[1] = MSG_DETACH_REQUEST;
                out[2] = (if m.switch_off { 0x08 } else { 0x00 }) | (m.detach_type & 0x07);
                if let Some(guti) = &m.guti {
                    let mut gbuf = [0u8; 11];
                    guti.encode_eps_id(&mut gbuf)?;
                    out[3] = 11;
                    out[4..15].copy_from_slice(&gbuf);
                }
                Ok(3 + extra)
            }
        }
    }

    pub fn decode(bytes: &[u8]) -> LteResult<Self> {
        if bytes.len() < 2 || (bytes[0] & 0x0F) != PD_EMM {
            return Err(LteError::ParseError);
        }
        match bytes[1] {
            MSG_ATTACH_REQUEST => {
                if bytes.len() < 7 {
                    return Err(LteError::BufferTooShort);
                }
                let ksi = (bytes[2] >> 4) & 0x07;
                let attach_type = bytes[2] & 0x07;
                let mut p = 3usize;
                let id_len = bytes[p] as usize;
                p += 1;
                if p + id_len >= bytes.len() {
                    return Err(LteError::ParseError);
                }
                let mut imsi = [0u8; 15];
                let imsi_len = decode_imsi_eps_id(&bytes[p..p + id_len], &mut imsi)? as u8;
                p += id_len;
                let cap_len = bytes[p] as usize;
                p += 1;
                if cap_len > 4 || p + cap_len + 2 > bytes.len() {
                    return Err(LteError::ParseError);
                }
                let mut ue_net_cap = [0u8; 4];
                ue_net_cap[..cap_len].copy_from_slice(&bytes[p..p + cap_len]);
                p += cap_len;
                let esm_len = u16::from_be_bytes([bytes[p], bytes[p + 1]]) as usize;
                p += 2;
                if p + esm_len > bytes.len() {
                    return Err(LteError::ParseError);
                }
                let esm_pdn_req = PdnConnectivityRequest::decode(&bytes[p..p + esm_len])?;
                Ok(Self::AttachRequest(AttachRequest {
                    ksi,
                    attach_type,
                    imsi,
                    imsi_len,
                    ue_net_cap,
                    ue_net_cap_len: cap_len as u8,
                    esm_pdn_req,
                }))
            }
            MSG_AUTHENTICATION_REQUEST => {
                if bytes.len() < 36 || bytes[19] != 16 {
                    return Err(LteError::ParseError);
                }
                let mut rand = [0u8; 16];
                let mut autn = [0u8; 16];
                rand.copy_from_slice(&bytes[3..19]);
                autn.copy_from_slice(&bytes[20..36]);
                Ok(Self::AuthenticationRequest(AuthenticationRequest {
                    ksi: bytes[2] & 0x07,
                    rand,
                    autn,
                }))
            }
            MSG_AUTHENTICATION_RESPONSE => {
                if bytes.len() < 4 {
                    return Err(LteError::BufferTooShort);
                }
                let rlen = bytes[2] as usize;
                if rlen == 0 || rlen > 16 || 3 + rlen > bytes.len() {
                    return Err(LteError::ParseError);
                }
                let mut res = [0u8; 16];
                res[..rlen].copy_from_slice(&bytes[3..3 + rlen]);
                Ok(Self::AuthenticationResponse(AuthenticationResponse {
                    res,
                    res_len: rlen as u8,
                }))
            }
            MSG_AUTHENTICATION_FAILURE => {
                if bytes.len() < 3 {
                    return Err(LteError::BufferTooShort);
                }
                let emm_cause = bytes[2];
                let auts = if bytes.len() >= 19 && bytes[3] == 0x30 && bytes[4] == 14 {
                    let mut buf = [0u8; 14];
                    buf.copy_from_slice(&bytes[5..19]);
                    Some(buf)
                } else {
                    None
                };
                Ok(Self::AuthenticationFailure(AuthenticationFailure {
                    emm_cause,
                    auts,
                }))
            }
            MSG_SECURITY_MODE_COMMAND => {
                if bytes.len() < 5 {
                    return Err(LteError::BufferTooShort);
                }
                let cipher_algo = CipherAlgo::from_u8(bytes[2] >> 4).ok_or(LteError::ParseError)?;
                let integrity_algo =
                    IntegrityAlgo::from_u8(bytes[2] & 0x0F).ok_or(LteError::ParseError)?;
                let ksi = bytes[3] & 0x07;
                let cap_len = bytes[4] as usize;
                if cap_len > 4 || 5 + cap_len > bytes.len() {
                    return Err(LteError::ParseError);
                }
                let mut replayed_ue_net_cap = [0u8; 4];
                replayed_ue_net_cap[..cap_len].copy_from_slice(&bytes[5..5 + cap_len]);
                Ok(Self::SecurityModeCommand(NasSecurityModeCommand {
                    cipher_algo,
                    integrity_algo,
                    ksi,
                    replayed_ue_net_cap,
                    replayed_ue_net_cap_len: cap_len as u8,
                }))
            }
            MSG_SECURITY_MODE_COMPLETE => Ok(Self::SecurityModeComplete),
            MSG_ATTACH_ACCEPT => {
                if bytes.len() < 23 {
                    return Err(LteError::BufferTooShort);
                }
                let t3412 = bytes[3];
                let tai_plmn = PlmnId::decode_tbcd([bytes[4], bytes[5], bytes[6]])?;
                let tai_tac = u16::from_be_bytes([bytes[7], bytes[8]]);
                let mut p = 9usize;
                let guti_len = bytes[p] as usize;
                p += 1;
                if guti_len != 11 || p + guti_len + 2 > bytes.len() {
                    return Err(LteError::ParseError);
                }
                let guti = Guti::decode_eps_id(&bytes[p..p + guti_len])?;
                p += guti_len;
                let esm_len = u16::from_be_bytes([bytes[p], bytes[p + 1]]) as usize;
                p += 2;
                if p + esm_len > bytes.len() {
                    return Err(LteError::ParseError);
                }
                let esm_activate_bearer =
                    ActivateDefaultEpsBearerContextRequest::decode(&bytes[p..p + esm_len])?;
                Ok(Self::AttachAccept(AttachAccept {
                    guti,
                    tai_plmn,
                    tai_tac,
                    t3412,
                    esm_activate_bearer,
                }))
            }
            MSG_ATTACH_COMPLETE => {
                if bytes.len() < 7 {
                    return Err(LteError::BufferTooShort);
                }
                let esm_len = u16::from_be_bytes([bytes[2], bytes[3]]) as usize;
                if 4 + esm_len > bytes.len() {
                    return Err(LteError::ParseError);
                }
                let esm_accept =
                    ActivateDefaultEpsBearerContextAccept::decode(&bytes[4..4 + esm_len])?;
                Ok(Self::AttachComplete(AttachComplete { esm_accept }))
            }
            MSG_DETACH_REQUEST => {
                if bytes.len() < 3 {
                    return Err(LteError::BufferTooShort);
                }
                let switch_off = (bytes[2] & 0x08) != 0;
                let detach_type = bytes[2] & 0x07;
                let guti = if bytes.len() >= 15 && bytes[3] == 11 {
                    Some(Guti::decode_eps_id(&bytes[4..15])?)
                } else {
                    None
                };
                Ok(Self::DetachRequest(DetachRequest {
                    switch_off,
                    detach_type,
                    guti,
                }))
            }
            _ => Err(LteError::Unsupported),
        }
    }
}
