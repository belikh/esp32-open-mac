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
pub const MSG_ATTACH_REJECT: u8 = 0x44;
pub const MSG_DETACH_REQUEST: u8 = 0x45;
pub const MSG_DETACH_ACCEPT: u8 = 0x46;
pub const MSG_TAU_REQUEST: u8 = 0x48;
pub const MSG_TAU_ACCEPT: u8 = 0x49;
pub const MSG_TAU_COMPLETE: u8 = 0x4A;
pub const MSG_AUTHENTICATION_REQUEST: u8 = 0x52;
pub const MSG_AUTHENTICATION_RESPONSE: u8 = 0x53;
pub const MSG_AUTHENTICATION_REJECT: u8 = 0x54;
pub const MSG_IDENTITY_REQUEST: u8 = 0x55;
pub const MSG_IDENTITY_RESPONSE: u8 = 0x56;
pub const MSG_AUTHENTICATION_FAILURE: u8 = 0x5C;
pub const MSG_SECURITY_MODE_COMMAND: u8 = 0x5D;
pub const MSG_SECURITY_MODE_COMPLETE: u8 = 0x5E;
pub const MSG_EMM_STATUS: u8 = 0x60;
pub const MSG_EMM_INFORMATION: u8 = 0x61;

/// ESM message types (TS 24.301 Table 9.8.2).
pub const MSG_ACTIVATE_DEFAULT_BEARER_REQ: u8 = 0xC1;
pub const MSG_ACTIVATE_DEFAULT_BEARER_ACCEPT: u8 = 0xC2;
pub const MSG_PDN_CONNECTIVITY_REQUEST: u8 = 0xD0;

/// EMM Cause values (TS 24.301 §9.9.3.9).
pub const EMM_CAUSE_IMSI_UNKNOWN_IN_HSS: u8 = 2;
pub const EMM_CAUSE_ILLEGAL_UE: u8 = 3;
pub const EMM_CAUSE_EPS_SERVICES_NOT_ALLOWED: u8 = 7;
pub const EMM_CAUSE_UE_ID_CANNOT_BE_DERIVED: u8 = 9;
pub const EMM_CAUSE_MAC_FAILURE: u8 = 20;
pub const EMM_CAUSE_SYNCH_FAILURE: u8 = 21;

/// Maximum APN length stored in fixed buffers.
pub const MAX_APN_LEN: usize = 64;
/// Maximum embedded ESM container bytes.
pub const MAX_ESM_LEN: usize = 160;
/// Maximum decoded network name length in UTF-8 bytes (`EMM Information`).
pub const MAX_NETWORK_NAME_LEN: usize = 64;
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

/// Encodes BCD mobile identity digits (IMSI/IMEI/IMEISV, TS 24.008 §10.5.1.4).
pub fn encode_bcd_mobile_id(id_type: u8, digits: &[u8], out: &mut [u8]) -> LteResult<usize> {
    if !(1..=3).contains(&id_type) || digits.len() < 6 || digits.len() > 16 {
        return Err(LteError::InvalidArg);
    }
    let digits_len = digits.len();
    let encoded_len = 1 + (digits_len - 1).div_ceil(2);
    if out.len() < encoded_len {
        return Err(LteError::BufferTooSmall);
    }
    for &c in digits {
        if !c.is_ascii_digit() {
            return Err(LteError::InvalidArg);
        }
    }
    let odd = (digits_len & 1) == 1;
    let d0 = digits[0] - b'0';
    out[0] = (d0 << 4) | (if odd { 0x08 } else { 0x00 }) | (id_type & 0x07);
    let mut idx = 1usize;
    let mut out_idx = 1usize;
    while idx < digits_len {
        let low = digits[idx] - b'0';
        let high = if idx + 1 < digits_len {
            digits[idx + 1] - b'0'
        } else {
            0x0F
        };
        out[out_idx] = (high << 4) | low;
        idx += 2;
        out_idx += 1;
    }
    Ok(encoded_len)
}

/// Decodes BCD mobile identity octets (IMSI/IMEI/IMEISV) into ASCII digits.
/// Returns `(id_type, digit_len)`.
pub fn decode_bcd_mobile_id(src: &[u8], out: &mut [u8; 16]) -> LteResult<(u8, usize)> {
    if src.len() < 4 {
        return Err(LteError::ParseError);
    }
    let id_type = src[0] & 0x07;
    if !(1..=3).contains(&id_type) {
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
        if low > 9 || len >= 16 {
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
            if high > 9 || len >= 16 {
                return Err(LteError::ParseError);
            }
            out[len] = b'0' + high;
            len += 1;
        }
    }
    if !(6..=16).contains(&len) {
        return Err(LteError::ParseError);
    }
    Ok((id_type, len))
}

/// Encodes an ASCII digit IMSI (`6..=15` digits) into TS 24.301 EPS mobile identity octets.
pub fn encode_imsi_eps_id(imsi: &[u8], out: &mut [u8]) -> LteResult<usize> {
    if imsi.len() > 15 {
        return Err(LteError::InvalidArg);
    }
    encode_bcd_mobile_id(0x01, imsi, out)
}

/// Decodes TS 24.301 EPS mobile identity octets into ASCII IMSI digits.
pub fn decode_imsi_eps_id(src: &[u8], out: &mut [u8; 15]) -> LteResult<usize> {
    let mut tmp = [0u8; 16];
    let (id_type, len) = decode_bcd_mobile_id(src, &mut tmp)?;
    if id_type != 0x01 || len > 15 {
        return Err(LteError::ParseError);
    }
    out[..len].copy_from_slice(&tmp[..len]);
    Ok(len)
}

/// 3GPP TS 23.038 §6.2.1 GSM 7-bit default alphabet basic character set.
const GSM7_BASIC_TABLE: [char; 128] = [
    '@', '£', '$', '¥', 'è', 'é', 'ù', 'ì', 'ò', 'Ç', '\n', 'Ø', 'ø', '\r', 'Å', 'å',
    'Δ', '_', 'Φ', 'Γ', 'Λ', 'Ω', 'Π', 'Ψ', 'Σ', 'Θ', 'Ξ', '\x1B', 'Æ', 'æ', 'ß', 'É',
    ' ', '!', '"', '#', '¤', '%', '&', '\'', '(', ')', '*', '+', ',', '-', '.', '/',
    '0', '1', '2', '3', '4', '5', '6', '7', '8', '9', ':', ';', '<', '=', '>', '?',
    '¡', 'A', 'B', 'C', 'D', 'E', 'F', 'G', 'H', 'I', 'J', 'K', 'L', 'M', 'N', 'O',
    'P', 'Q', 'R', 'S', 'T', 'U', 'V', 'W', 'X', 'Y', 'Z', 'Ä', 'Ö', 'Ñ', 'Ü', '§',
    '¿', 'a', 'b', 'c', 'd', 'e', 'f', 'g', 'h', 'i', 'j', 'k', 'l', 'm', 'n', 'o',
    'p', 'q', 'r', 's', 't', 'u', 'v', 'w', 'x', 'y', 'z', 'ä', 'ö', 'ñ', 'ü', 'à',
];

fn gsm7_ext_to_char(code: u8) -> Option<char> {
    match code {
        0x0A => Some('\x0C'),
        0x14 => Some('^'),
        0x28 => Some('{'),
        0x29 => Some('}'),
        0x2F => Some('\\'),
        0x3C => Some('['),
        0x3D => Some('~'),
        0x3E => Some(']'),
        0x40 => Some('|'),
        0x65 => Some('€'),
        _ => None,
    }
}

fn char_to_gsm7_ext(ch: char) -> Option<u8> {
    match ch {
        '\x0C' => Some(0x0A),
        '^' => Some(0x14),
        '{' => Some(0x28),
        '}' => Some(0x29),
        '\\' => Some(0x2F),
        '[' => Some(0x3C),
        '~' => Some(0x3D),
        ']' => Some(0x3E),
        '|' => Some(0x40),
        '€' => Some(0x65),
        _ => None,
    }
}

fn char_to_gsm7_basic(ch: char) -> Option<u8> {
    for (i, &c) in GSM7_BASIC_TABLE.iter().enumerate() {
        if i != 0x1B && c == ch {
            return Some(i as u8);
        }
    }
    None
}

/// Packs UTF-8 text into 3GPP TS 23.038 §6.1.2.2.1 GSM 7-bit packed octets.
/// Returns `(packed_byte_len, spare_bits)`.
pub fn encode_gsm7_packed(text: &str, out: &mut [u8]) -> LteResult<(usize, u8)> {
    let mut septets = [0u8; MAX_NETWORK_NAME_LEN * 2];
    let mut n_septets = 0usize;
    for ch in text.chars() {
        if let Some(code) = char_to_gsm7_basic(ch) {
            if n_septets >= septets.len() {
                return Err(LteError::BufferTooSmall);
            }
            septets[n_septets] = code;
            n_septets += 1;
        } else if let Some(ext) = char_to_gsm7_ext(ch) {
            if n_septets + 2 > septets.len() {
                return Err(LteError::BufferTooSmall);
            }
            septets[n_septets] = 0x1B;
            septets[n_septets + 1] = ext;
            n_septets += 2;
        } else {
            return Err(LteError::InvalidArg);
        }
    }
    let total_bits = n_septets * 7;
    let packed_len = total_bits.div_ceil(8);
    if out.len() < packed_len {
        return Err(LteError::BufferTooSmall);
    }
    for slot in out.iter_mut().take(packed_len) {
        *slot = 0;
    }
    for (i, &s) in septets.iter().take(n_septets).enumerate() {
        let bit_off = i * 7;
        let byte_idx = bit_off / 8;
        let bit_in_byte = bit_off % 8;
        out[byte_idx] |= (s & 0x7F) << bit_in_byte;
        if bit_in_byte > 1 {
            out[byte_idx + 1] |= (s & 0x7F) >> (8 - bit_in_byte);
        }
    }
    let spare_bits = ((8 - (total_bits % 8)) % 8) as u8;
    Ok((packed_len, spare_bits))
}

/// Unpacks 3GPP TS 23.038 GSM 7-bit packed octets (with `spare_bits` in `0..=7`) into UTF-8 bytes.
pub fn decode_gsm7_packed(packed: &[u8], spare_bits: u8, out: &mut [u8]) -> LteResult<usize> {
    if spare_bits > 7 {
        return Err(LteError::ParseError);
    }
    let total_bits = packed
        .len()
        .saturating_mul(8)
        .saturating_sub(spare_bits as usize);
    let n_septets = total_bits / 7;
    let mut pos = 0usize;
    let mut escaped = false;
    let mut utf8_tmp = [0u8; 4];
    for i in 0..n_septets {
        let bit_off = i * 7;
        let byte_idx = bit_off / 8;
        let bit_in_byte = bit_off % 8;
        let mut septet = (packed[byte_idx] >> bit_in_byte) & 0x7F;
        if bit_in_byte > 1 && byte_idx + 1 < packed.len() {
            septet |= (packed[byte_idx + 1] << (8 - bit_in_byte)) & 0x7F;
        }
        if escaped {
            escaped = false;
            let ch = gsm7_ext_to_char(septet).unwrap_or(' ');
            let enc = ch.encode_utf8(&mut utf8_tmp).as_bytes();
            if pos + enc.len() > out.len() {
                return Err(LteError::BufferTooSmall);
            }
            out[pos..pos + enc.len()].copy_from_slice(enc);
            pos += enc.len();
        } else if septet == 0x1B {
            escaped = true;
        } else {
            let ch = GSM7_BASIC_TABLE[septet as usize];
            let enc = ch.encode_utf8(&mut utf8_tmp).as_bytes();
            if pos + enc.len() > out.len() {
                return Err(LteError::BufferTooSmall);
            }
            out[pos..pos + enc.len()].copy_from_slice(enc);
            pos += enc.len();
        }
    }
    Ok(pos)
}

/// Decodes a TS 24.008 §10.5.3.5a Network Name IE value (GSM 7-bit default alphabet or UCS-2).
pub fn decode_network_name_ie(val: &[u8], out: &mut [u8]) -> LteResult<usize> {
    if val.is_empty() {
        return Err(LteError::ParseError);
    }
    let coding_scheme = (val[0] >> 4) & 0x07;
    let spare_bits = val[0] & 0x07;
    let payload = &val[1..];
    match coding_scheme {
        0 => decode_gsm7_packed(payload, spare_bits, out),
        1 => {
            // UCS-2 (UTF-16BE BMP code units)
            let mut pos = 0usize;
            let mut utf8_tmp = [0u8; 4];
            let mut i = 0usize;
            while i + 1 < payload.len() {
                let code_unit = u16::from_be_bytes([payload[i], payload[i + 1]]);
                i += 2;
                if let Some(ch) = char::from_u32(code_unit as u32) {
                    let enc = ch.encode_utf8(&mut utf8_tmp).as_bytes();
                    if pos + enc.len() > out.len() {
                        return Err(LteError::BufferTooSmall);
                    }
                    out[pos..pos + enc.len()].copy_from_slice(enc);
                    pos += enc.len();
                }
            }
            Ok(pos)
        }
        _ => Err(LteError::Unsupported),
    }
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

/// Encodes a dot-separated ASCII APN (e.g. `b"internet"` or `b"ims.mnc001.mcc001.gprs"`) into
/// 3GPP TS 23.003 §9.1 DNS length-prefixed labels (`b"\x08internet"`).
pub fn encode_apn_dns_labels(apn: &[u8], out: &mut [u8]) -> LteResult<usize> {
    if apn.is_empty() {
        return Ok(0);
    }
    if apn.len() > MAX_APN_LEN {
        return Err(LteError::InvalidArg);
    }
    let mut pos = 0usize;
    for label in apn.split(|&b| b == b'.') {
        if label.is_empty() || label.len() > 63 {
            return Err(LteError::InvalidArg);
        }
        if pos + 1 + label.len() > out.len() {
            return Err(LteError::BufferTooSmall);
        }
        out[pos] = label.len() as u8;
        out[pos + 1..pos + 1 + label.len()].copy_from_slice(label);
        pos += 1 + label.len();
    }
    Ok(pos)
}

/// Decodes 3GPP TS 23.003 §9.1 DNS length-prefixed APN labels back into dot-separated ASCII.
pub fn decode_apn_dns_labels(encoded: &[u8], out: &mut [u8]) -> LteResult<usize> {
    if encoded.is_empty() {
        return Ok(0);
    }
    let mut src_pos = 0usize;
    let mut dst_pos = 0usize;
    let mut first = true;
    while src_pos < encoded.len() {
        let label_len = encoded[src_pos] as usize;
        src_pos += 1;
        if label_len == 0 || label_len > 63 || src_pos + label_len > encoded.len() {
            return Err(LteError::ParseError);
        }
        let extra = usize::from(!first);
        if dst_pos + extra + label_len > out.len() {
            return Err(LteError::ParseError);
        }
        if !first {
            out[dst_pos] = b'.';
            dst_pos += 1;
        }
        out[dst_pos..dst_pos + label_len].copy_from_slice(&encoded[src_pos..src_pos + label_len]);
        dst_pos += label_len;
        src_pos += label_len;
        first = false;
    }
    Ok(dst_pos)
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
        let mut apn_wire = [0u8; MAX_APN_LEN + 1];
        let apn_wire_len = if self.apn_len > 0 {
            encode_apn_dns_labels(&self.apn[..self.apn_len as usize], &mut apn_wire)?
        } else {
            0
        };
        let apn_part = if apn_wire_len > 0 {
            2 + apn_wire_len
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
        if apn_wire_len > 0 {
            out[4] = 0x28; // APN IEI
            out[5] = apn_wire_len as u8;
            out[6..6 + apn_wire_len].copy_from_slice(&apn_wire[..apn_wire_len]);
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
            let wire_len = bytes[5] as usize;
            if wire_len == 0 || 6 + wire_len > bytes.len() {
                return Err(LteError::ParseError);
            }
            let decoded_len = decode_apn_dns_labels(&bytes[6..6 + wire_len], &mut req.apn)?;
            req.apn_len = decoded_len as u8;
        }
        Ok(req)
    }
}

/// Embedded ESM `Activate Default EPS Bearer Context Request` (exact TS 24.301 §8.3.6 layout).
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
        let mut apn_wire = [0u8; MAX_APN_LEN + 1];
        let apn_wire_len = if self.apn_len > 0 {
            encode_apn_dns_labels(&self.apn[..self.apn_len as usize], &mut apn_wire)?
        } else {
            0
        };
        // Header(3) + EPS QoS LV(2: len=1, QCI=9) + APN LV(1+wire_len) + PDN address LV(6)
        // + PCO TLV(2 + 1 + 7 + 7 + 5)
        let needed = 3 + 2 + (1 + apn_wire_len) + 6 + (2 + 1 + 7 + 7 + 5);
        if out.len() < needed {
            return Err(LteError::BufferTooSmall);
        }
        let mut p = 0usize;
        out[p] = ((self.eps_bearer_id & 0x0F) << 4) | PD_ESM;
        out[p + 1] = self.pti;
        out[p + 2] = MSG_ACTIVATE_DEFAULT_BEARER_REQ;
        p += 3;
        // EPS QoS LV (TS 24.301 §9.9.4.3): length=1, QCI=9
        out[p] = 1;
        out[p + 1] = 0x09;
        p += 2;
        // Access Point Name LV (DNS labels per TS 23.003 §9.1)
        out[p] = apn_wire_len as u8;
        p += 1;
        out[p..p + apn_wire_len].copy_from_slice(&apn_wire[..apn_wire_len]);
        p += apn_wire_len;
        // PDN address LV (length=5, type=1 IPv4, 4-byte address)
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
        // Gateway container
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
        if bytes.len() < 12
            || (bytes[0] & 0x0F) != PD_ESM
            || bytes[2] != MSG_ACTIVATE_DEFAULT_BEARER_REQ
        {
            return Err(LteError::ParseError);
        }
        let eps_bearer_id = bytes[0] >> 4;
        let pti = bytes[1];
        let mut p = 3usize;
        // EPS QoS LV (length >= 1)
        let qos_len = bytes[p] as usize;
        p += 1;
        if qos_len == 0 || p + qos_len >= bytes.len() {
            return Err(LteError::ParseError);
        }
        p += qos_len;
        // APN LV (DNS-label encoded)
        let apn_wire_len = bytes[p] as usize;
        p += 1;
        if p + apn_wire_len >= bytes.len() {
            return Err(LteError::ParseError);
        }
        let mut apn = [0u8; MAX_APN_LEN];
        let apn_len = if apn_wire_len > 0 {
            decode_apn_dns_labels(&bytes[p..p + apn_wire_len], &mut apn)?
        } else {
            0
        };
        p += apn_wire_len;
        // PDN address LV
        if p + 1 > bytes.len() {
            return Err(LteError::ParseError);
        }
        let pdn_len = bytes[p] as usize;
        p += 1;
        if pdn_len < 5 || p + pdn_len > bytes.len() {
            return Err(LteError::ParseError);
        }
        let pdn_type = bytes[p] & 0x07;
        let ipv4 = match (pdn_type, pdn_len) {
            (1, 5) => [bytes[p + 1], bytes[p + 2], bytes[p + 3], bytes[p + 4]],
            (2, 9) => [0u8; 4],
            (3, 13) => [bytes[p + 9], bytes[p + 10], bytes[p + 11], bytes[p + 12]],
            _ => return Err(LteError::ParseError),
        };
        let mut bearer = BearerInfo {
            ipv4,
            dns1: [0u8; 4],
            gw: [0u8; 4],
            mtu: 1500,
            eps_bearer_id,
        };
        p += pdn_len;

        // Optional IEs loop (TS 24.301 Table 8.3.6.1)
        while p < bytes.len() {
            let iei = bytes[p];
            match iei {
                0x27 => {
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
                            (0x0010, 2) => {
                                bearer.mtu = u16::from_be_bytes([bytes[p], bytes[p + 1]])
                            }
                            _ => {}
                        }
                        p += clen;
                    }
                }
                // Standard 1-byte-length TLV optional IEs in Table 8.3.6.1
                0x5D | 0x30 | 0x34 | 0x5E | 0x37 => {
                    if p + 2 > bytes.len() {
                        break;
                    }
                    let l = bytes[p + 1] as usize;
                    if p + 2 + l > bytes.len() {
                        break;
                    }
                    p += 2 + l;
                }
                // Extended PCO (TLV-E, 2-byte length)
                0x7B => {
                    if p + 3 > bytes.len() {
                        break;
                    }
                    let l = u16::from_be_bytes([bytes[p + 1], bytes[p + 2]]) as usize;
                    if p + 3 + l > bytes.len() {
                        break;
                    }
                    p += 3 + l;
                }
                // 2-byte TV optional IEs (Negotiated LLC SAPI, ESM cause)
                0x32 | 0x58 => {
                    if p + 2 > bytes.len() {
                        break;
                    }
                    p += 2;
                }
                // 1-byte TV half-octet IEIs (Radio priority 0x8-, Connectivity type 0xB-, WLAN offload 0xC-)
                0x80..=0x8F | 0xB0..=0xBF | 0xC0..=0xCF => {
                    p += 1;
                }
                _ => break,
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

/// EMM `Attach Accept` (exact TS 24.301 §8.2.1 wire layout).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AttachAccept {
    /// Optional GUTI assigned by MME (IEI `0x50`, TLV).
    pub guti: Option<Guti>,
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

/// EMM `Attach Reject` (TS 24.301 §8.2.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AttachReject {
    pub emm_cause: u8,
}

/// EMM `Detach Request` (TS 24.301 §8.2.11).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DetachRequest {
    pub switch_off: bool,
    pub detach_type: u8,
    pub guti: Option<Guti>,
}

/// EMM `Identity Request` (TS 24.301 §8.2.18).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IdentityRequest {
    /// `1` = IMSI, `2` = IMEI, `3` = IMEISV, `4` = TMSI.
    pub id_type: u8,
}

/// EMM `Identity Response` (TS 24.301 §8.2.19).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IdentityResponse {
    /// `1` = IMSI, `2` = IMEI, `3` = IMEISV.
    pub id_type: u8,
    /// ASCII digits (`'0'..='9'`), length `6..=16`.
    pub digits: [u8; 16],
    pub digits_len: u8,
}

impl IdentityResponse {
    pub fn from_digits(id_type: u8, digits: &[u8]) -> LteResult<Self> {
        if !(1..=3).contains(&id_type) || digits.len() < 6 || digits.len() > 16 {
            return Err(LteError::InvalidArg);
        }
        let mut buf = [0u8; 16];
        buf[..digits.len()].copy_from_slice(digits);
        Ok(Self {
            id_type,
            digits: buf,
            digits_len: digits.len() as u8,
        })
    }

    pub fn digits_slice(&self) -> &[u8] {
        &self.digits[..(self.digits_len as usize).min(16)]
    }
}

/// EMM `Tracking Area Update Request` (TS 24.301 §8.2.29).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TauRequest {
    pub ksi: u8,
    /// Low 4 bits: `[active_flag(1b) | eps_update_type(3b)]`.
    pub update_type: u8,
    pub old_guti: Guti,
}

/// EMM `Tracking Area Update Accept` (TS 24.301 §8.2.26).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TauAccept {
    pub eps_update_result: u8,
    pub t3412: Option<u8>,
    pub guti: Option<Guti>,
    pub tai_plmn: Option<PlmnId>,
    pub tai_tac: Option<u16>,
}

/// EMM `EMM Status` (TS 24.301 §8.2.14).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EmmStatus {
    pub emm_cause: u8,
}

/// EMM `EMM Information` (TS 24.301 §8.2.13) carrying decoded carrier full/short names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EmmInformation {
    pub full_name: [u8; MAX_NETWORK_NAME_LEN],
    pub full_name_len: u8,
    pub short_name: [u8; MAX_NETWORK_NAME_LEN],
    pub short_name_len: u8,
    pub local_time_zone: Option<u8>,
}

impl Default for EmmInformation {
    fn default() -> Self {
        Self {
            full_name: [0u8; MAX_NETWORK_NAME_LEN],
            full_name_len: 0,
            short_name: [0u8; MAX_NETWORK_NAME_LEN],
            short_name_len: 0,
            local_time_zone: None,
        }
    }
}

impl EmmInformation {
    pub fn from_names(full: &str, short: &str) -> LteResult<Self> {
        let fb = full.as_bytes();
        let sb = short.as_bytes();
        if fb.len() > MAX_NETWORK_NAME_LEN || sb.len() > MAX_NETWORK_NAME_LEN {
            return Err(LteError::InvalidArg);
        }
        let mut info = Self::default();
        info.full_name[..fb.len()].copy_from_slice(fb);
        info.full_name_len = fb.len() as u8;
        info.short_name[..sb.len()].copy_from_slice(sb);
        info.short_name_len = sb.len() as u8;
        Ok(info)
    }

    pub fn full_name_str(&self) -> Option<&str> {
        core::str::from_utf8(&self.full_name[..(self.full_name_len as usize).min(MAX_NETWORK_NAME_LEN)]).ok()
    }

    pub fn short_name_str(&self) -> Option<&str> {
        core::str::from_utf8(&self.short_name[..(self.short_name_len as usize).min(MAX_NETWORK_NAME_LEN)]).ok()
    }
}

/// EMM `Attach Request` carrying a `GUTI` instead of `IMSI` (TS 24.301 §8.2.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AttachRequestGuti {
    pub ksi: u8,
    /// `1` = EPS attach, `2` = combined EPS/IMSI attach.
    pub attach_type: u8,
    pub guti: Guti,
    pub ue_net_cap: [u8; 4],
    pub ue_net_cap_len: u8,
    pub esm_pdn_req: PdnConnectivityRequest,
}

/// Top-level plaintext NAS EMM message enum (TS 24.301).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NasMessage {
    AttachRequest(AttachRequest),
    AttachRequestGuti(AttachRequestGuti),
    AuthenticationRequest(AuthenticationRequest),
    AuthenticationResponse(AuthenticationResponse),
    AuthenticationFailure(AuthenticationFailure),
    AuthenticationReject,
    SecurityModeCommand(NasSecurityModeCommand),
    SecurityModeComplete,
    AttachAccept(AttachAccept),
    AttachComplete(AttachComplete),
    AttachReject(AttachReject),
    DetachRequest(DetachRequest),
    DetachAccept,
    IdentityRequest(IdentityRequest),
    IdentityResponse(IdentityResponse),
    TauRequest(TauRequest),
    TauAccept(TauAccept),
    TauComplete,
    EmmStatus(EmmStatus),
    EmmInformation(EmmInformation),
}

fn decode_tai_list_first(tai_val: &[u8]) -> LteResult<(PlmnId, u16)> {
    if tai_val.len() < 6 {
        return Err(LteError::ParseError);
    }
    let list_type = (tai_val[0] >> 5) & 0x03;
    if list_type > 2 {
        return Err(LteError::ParseError);
    }
    let plmn = PlmnId::decode_tbcd([tai_val[1], tai_val[2], tai_val[3]])?;
    let tac = u16::from_be_bytes([tai_val[4], tai_val[5]]);
    Ok((plmn, tac))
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
            Self::AttachRequestGuti(m) => {
                out[1] = MSG_ATTACH_REQUEST;
                let mut p = 2usize;
                if out.len() < 16 {
                    return Err(LteError::BufferTooSmall);
                }
                out[p] = ((m.ksi & 0x07) << 4) | (m.attach_type & 0x07);
                p += 1;
                let mut gbuf = [0u8; 11];
                m.guti.encode_eps_id(&mut gbuf)?;
                out[p] = 11;
                p += 1;
                out[p..p + 11].copy_from_slice(&gbuf);
                p += 11;
                let cap_len = m.ue_net_cap_len as usize;
                if cap_len > 4 || p + 1 + cap_len + 2 > out.len() {
                    return Err(LteError::BufferTooSmall);
                }
                out[p] = cap_len as u8;
                p += 1;
                out[p..p + cap_len].copy_from_slice(&m.ue_net_cap[..cap_len]);
                p += cap_len;
                let mut esm = [0u8; MAX_ESM_LEN];
                let esm_len = m.esm_pdn_req.encode(&mut esm)?;
                if p + 2 + esm_len > out.len() {
                    return Err(LteError::BufferTooSmall);
                }
                out[p..p + 2].copy_from_slice(&(esm_len as u16).to_be_bytes());
                p += 2;
                out[p..p + esm_len].copy_from_slice(&esm[..esm_len]);
                Ok(p + esm_len)
            }
            Self::AuthenticationReject => {
                out[1] = MSG_AUTHENTICATION_REJECT;
                Ok(2)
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
                let tai_tbcd = m.tai_plmn.encode_tbcd()?;
                let mut esm = [0u8; MAX_ESM_LEN];
                let esm_len = m.esm_activate_bearer.encode(&mut esm)?;
                let guti_extra = if m.guti.is_some() { 13 } else { 0 };
                // Header(2) + attach_result(1) + T3412(1) + TAI list LV(7) + ESM LV-E(2+esm_len) + optional GUTI TLV(13)
                let needed = 2 + 1 + 1 + 7 + 2 + esm_len + guti_extra;
                if out.len() < needed {
                    return Err(LteError::BufferTooSmall);
                }
                let mut p = 2usize;
                out[1] = MSG_ATTACH_ACCEPT;
                out[p] = 0x01; // EPS attach result = EPS only
                out[p + 1] = m.t3412;
                p += 2;
                // TAI list LV (TS 24.301 §9.9.3.33): len=6, type=00/count=1 (0x00), PLMN(3), TAC(2)
                out[p] = 6;
                out[p + 1] = 0x00;
                out[p + 2..p + 5].copy_from_slice(&tai_tbcd);
                out[p + 5..p + 7].copy_from_slice(&m.tai_tac.to_be_bytes());
                p += 7;
                // ESM message container LV-E
                out[p..p + 2].copy_from_slice(&(esm_len as u16).to_be_bytes());
                out[p + 2..p + 2 + esm_len].copy_from_slice(&esm[..esm_len]);
                p += 2 + esm_len;
                // Optional GUTI TLV (IEI 0x50)
                if let Some(guti) = &m.guti {
                    let mut guti_buf = [0u8; 11];
                    let guti_len = guti.encode_eps_id(&mut guti_buf)?;
                    out[p] = 0x50;
                    out[p + 1] = guti_len as u8;
                    out[p + 2..p + 2 + guti_len].copy_from_slice(&guti_buf[..guti_len]);
                    p += 2 + guti_len;
                }
                Ok(p)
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
            Self::AttachReject(m) => {
                if out.len() < 3 {
                    return Err(LteError::BufferTooSmall);
                }
                out[1] = MSG_ATTACH_REJECT;
                out[2] = m.emm_cause;
                Ok(3)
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
            Self::DetachAccept => {
                out[1] = MSG_DETACH_ACCEPT;
                Ok(2)
            }
            Self::IdentityRequest(m) => {
                if out.len() < 3 {
                    return Err(LteError::BufferTooSmall);
                }
                out[1] = MSG_IDENTITY_REQUEST;
                out[2] = m.id_type & 0x07;
                Ok(3)
            }
            Self::IdentityResponse(m) => {
                let dlen = m.digits_len as usize;
                if dlen < 6 || dlen > 16 {
                    return Err(LteError::InvalidArg);
                }
                let mut id_buf = [0u8; 9];
                let id_len = encode_bcd_mobile_id(m.id_type, &m.digits[..dlen], &mut id_buf)?;
                if out.len() < 3 + id_len {
                    return Err(LteError::BufferTooSmall);
                }
                out[1] = MSG_IDENTITY_RESPONSE;
                out[2] = id_len as u8;
                out[3..3 + id_len].copy_from_slice(&id_buf[..id_len]);
                Ok(3 + id_len)
            }
            Self::TauRequest(m) => {
                if out.len() < 15 {
                    return Err(LteError::BufferTooSmall);
                }
                out[1] = MSG_TAU_REQUEST;
                out[2] = ((m.ksi & 0x07) << 4) | (m.update_type & 0x0F);
                let mut gbuf = [0u8; 11];
                m.old_guti.encode_eps_id(&mut gbuf)?;
                out[3] = 11;
                out[4..15].copy_from_slice(&gbuf);
                Ok(15)
            }
            Self::TauAccept(m) => {
                let mut p = 3usize;
                if out.len() < p {
                    return Err(LteError::BufferTooSmall);
                }
                out[1] = MSG_TAU_ACCEPT;
                out[2] = m.eps_update_result & 0x07;
                if let Some(t3412) = m.t3412 {
                    if p + 2 > out.len() {
                        return Err(LteError::BufferTooSmall);
                    }
                    out[p] = 0x5A;
                    out[p + 1] = t3412;
                    p += 2;
                }
                if let Some(guti) = &m.guti {
                    if p + 13 > out.len() {
                        return Err(LteError::BufferTooSmall);
                    }
                    let mut gbuf = [0u8; 11];
                    guti.encode_eps_id(&mut gbuf)?;
                    out[p] = 0x50;
                    out[p + 1] = 11;
                    out[p + 2..p + 13].copy_from_slice(&gbuf);
                    p += 13;
                }
                if let (Some(plmn), Some(tac)) = (m.tai_plmn, m.tai_tac) {
                    if p + 8 > out.len() {
                        return Err(LteError::BufferTooSmall);
                    }
                    let tbcd = plmn.encode_tbcd()?;
                    out[p] = 0x54;
                    out[p + 1] = 6;
                    out[p + 2] = 0x00;
                    out[p + 3..p + 6].copy_from_slice(&tbcd);
                    out[p + 6..p + 8].copy_from_slice(&tac.to_be_bytes());
                    p += 8;
                }
                Ok(p)
            }
            Self::TauComplete => {
                out[1] = MSG_TAU_COMPLETE;
                Ok(2)
            }
            Self::EmmStatus(m) => {
                if out.len() < 3 {
                    return Err(LteError::BufferTooSmall);
                }
                out[1] = MSG_EMM_STATUS;
                out[2] = m.emm_cause;
                Ok(3)
            }
            Self::EmmInformation(m) => {
                out[1] = MSG_EMM_INFORMATION;
                let mut p = 2usize;
                if m.full_name_len > 0 {
                    let s = m.full_name_str().ok_or(LteError::InvalidArg)?;
                    let mut packed = [0u8; MAX_NETWORK_NAME_LEN * 2];
                    let (plen, spare) = encode_gsm7_packed(s, &mut packed)?;
                    if p + 3 + plen > out.len() {
                        return Err(LteError::BufferTooSmall);
                    }
                    out[p] = 0x43; // Full name for network IEI
                    out[p + 1] = (1 + plen) as u8;
                    out[p + 2] = 0x80 | (spare & 0x07); // ext=1, GSM7(000), addCI=0, spare
                    out[p + 3..p + 3 + plen].copy_from_slice(&packed[..plen]);
                    p += 3 + plen;
                }
                if m.short_name_len > 0 {
                    let s = m.short_name_str().ok_or(LteError::InvalidArg)?;
                    let mut packed = [0u8; MAX_NETWORK_NAME_LEN * 2];
                    let (plen, spare) = encode_gsm7_packed(s, &mut packed)?;
                    if p + 3 + plen > out.len() {
                        return Err(LteError::BufferTooSmall);
                    }
                    out[p] = 0x45; // Short name for network IEI
                    out[p + 1] = (1 + plen) as u8;
                    out[p + 2] = 0x80 | (spare & 0x07);
                    out[p + 3..p + 3 + plen].copy_from_slice(&packed[..plen]);
                    p += 3 + plen;
                }
                if let Some(tz) = m.local_time_zone {
                    if p + 2 > out.len() {
                        return Err(LteError::BufferTooSmall);
                    }
                    out[p] = 0x46;
                    out[p + 1] = tz;
                    p += 2;
                }
                Ok(p)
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
                if id_len == 0 || p + id_len >= bytes.len() {
                    return Err(LteError::ParseError);
                }
                let id_bytes = &bytes[p..p + id_len];
                let id_type = id_bytes[0] & 0x07;
                p += id_len;
                let (imsi_opt, guti_opt) = if id_type == 6 {
                    if id_len != 11 {
                        return Err(LteError::ParseError);
                    }
                    (None, Some(Guti::decode_eps_id(id_bytes)?))
                } else {
                    let mut imsi = [0u8; 15];
                    let imsi_len = decode_imsi_eps_id(id_bytes, &mut imsi)? as u8;
                    (Some((imsi, imsi_len)), None)
                };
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
                if let Some(guti) = guti_opt {
                    Ok(Self::AttachRequestGuti(AttachRequestGuti {
                        ksi,
                        attach_type,
                        guti,
                        ue_net_cap,
                        ue_net_cap_len: cap_len as u8,
                        esm_pdn_req,
                    }))
                } else {
                    let (imsi, imsi_len) = imsi_opt.ok_or(LteError::ParseError)?;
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
            }
            MSG_AUTHENTICATION_REJECT => Ok(Self::AuthenticationReject),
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
                if bytes.len() < 14 {
                    return Err(LteError::BufferTooShort);
                }
                let attach_result = bytes[2] & 0x07;
                if attach_result != 1 && attach_result != 2 {
                    return Err(LteError::ParseError);
                }
                let t3412 = bytes[3];
                let tai_len = bytes[4] as usize;
                if tai_len < 6 || 5 + tai_len + 2 > bytes.len() {
                    return Err(LteError::ParseError);
                }
                let (tai_plmn, tai_tac) = decode_tai_list_first(&bytes[5..5 + tai_len])?;
                let mut p = 5 + tai_len;
                let esm_len = u16::from_be_bytes([bytes[p], bytes[p + 1]]) as usize;
                p += 2;
                if p + esm_len > bytes.len() {
                    return Err(LteError::ParseError);
                }
                let esm_activate_bearer =
                    ActivateDefaultEpsBearerContextRequest::decode(&bytes[p..p + esm_len])?;
                p += esm_len;

                // Optional IEs loop (TS 24.301 Table 8.2.1.1)
                let mut guti = None;
                while p < bytes.len() {
                    let iei = bytes[p];
                    match iei {
                        0x50 => {
                            if p + 2 > bytes.len() {
                                return Err(LteError::ParseError);
                            }
                            let l = bytes[p + 1] as usize;
                            if p + 2 + l > bytes.len() {
                                return Err(LteError::ParseError);
                            }
                            if l == 11 {
                                guti = Some(Guti::decode_eps_id(&bytes[p + 2..p + 2 + l])?);
                            }
                            p += 2 + l;
                        }
                        // Location Area Identification (TV: 1B IEI + 5B value)
                        0x13 => {
                            if p + 6 > bytes.len() {
                                break;
                            }
                            p += 6;
                        }
                        // 2-byte TV optional IEs: EMM cause (0x53), T3402 (0x17), T3423 (0x59)
                        0x53 | 0x17 | 0x59 => {
                            if p + 2 > bytes.len() {
                                break;
                            }
                            p += 2;
                        }
                        // T3412 extended value (0x5E, TLV per §9.9.3.16A)
                        0x5E => {
                            if p + 2 <= bytes.len() {
                                let l = bytes[p + 1] as usize;
                                if p + 2 + l <= bytes.len() {
                                    p += 2 + l;
                                } else {
                                    break;
                                }
                            } else {
                                break;
                            }
                        }
                        // 1-byte-length TLV optional IEs: MS ID, Eq PLMNs, Emergency list,
                        // EPS NW feature support, T3324, Extended DRX
                        0x23 | 0x4A | 0x34 | 0x64 | 0x6A | 0x6E => {
                            if p + 2 > bytes.len() {
                                break;
                            }
                            let l = bytes[p + 1] as usize;
                            if p + 2 + l > bytes.len() {
                                break;
                            }
                            p += 2 + l;
                        }
                        // 1-byte TV half-octet IEIs: Additional update result (0xF-), SMS status (0xD-)
                        0xF0..=0xFF | 0xD0..=0xDF => {
                            p += 1;
                        }
                        _ => break,
                    }
                }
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
            MSG_ATTACH_REJECT => {
                if bytes.len() < 3 {
                    return Err(LteError::BufferTooShort);
                }
                Ok(Self::AttachReject(AttachReject {
                    emm_cause: bytes[2],
                }))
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
            MSG_DETACH_ACCEPT => Ok(Self::DetachAccept),
            MSG_IDENTITY_REQUEST => {
                if bytes.len() < 3 {
                    return Err(LteError::BufferTooShort);
                }
                Ok(Self::IdentityRequest(IdentityRequest {
                    id_type: bytes[2] & 0x07,
                }))
            }
            MSG_IDENTITY_RESPONSE => {
                if bytes.len() < 7 {
                    return Err(LteError::BufferTooShort);
                }
                let id_len = bytes[2] as usize;
                if id_len < 4 || 3 + id_len > bytes.len() {
                    return Err(LteError::ParseError);
                }
                let mut digits = [0u8; 16];
                let (id_type, digits_len) = decode_bcd_mobile_id(&bytes[3..3 + id_len], &mut digits)?;
                Ok(Self::IdentityResponse(IdentityResponse {
                    id_type,
                    digits,
                    digits_len: digits_len as u8,
                }))
            }
            MSG_TAU_REQUEST => {
                if bytes.len() < 15 || bytes[3] != 11 {
                    return Err(LteError::ParseError);
                }
                let ksi = (bytes[2] >> 4) & 0x07;
                let update_type = bytes[2] & 0x0F;
                let old_guti = Guti::decode_eps_id(&bytes[4..15])?;
                Ok(Self::TauRequest(TauRequest {
                    ksi,
                    update_type,
                    old_guti,
                }))
            }
            MSG_TAU_ACCEPT => {
                if bytes.len() < 3 {
                    return Err(LteError::BufferTooShort);
                }
                let eps_update_result = bytes[2] & 0x07;
                let mut t3412 = None;
                let mut guti = None;
                let mut tai_plmn = None;
                let mut tai_tac = None;
                let mut p = 3usize;
                while p < bytes.len() {
                    match bytes[p] {
                        0x5A => {
                            if p + 2 > bytes.len() {
                                break;
                            }
                            t3412 = Some(bytes[p + 1]);
                            p += 2;
                        }
                        0x50 => {
                            if p + 2 > bytes.len() {
                                return Err(LteError::ParseError);
                            }
                            let l = bytes[p + 1] as usize;
                            if p + 2 + l > bytes.len() {
                                return Err(LteError::ParseError);
                            }
                            if l == 11 {
                                guti = Some(Guti::decode_eps_id(&bytes[p + 2..p + 2 + l])?);
                            }
                            p += 2 + l;
                        }
                        0x54 => {
                            if p + 2 > bytes.len() {
                                return Err(LteError::ParseError);
                            }
                            let l = bytes[p + 1] as usize;
                            if p + 2 + l > bytes.len() {
                                return Err(LteError::ParseError);
                            }
                            let (plmn, tac) = decode_tai_list_first(&bytes[p + 2..p + 2 + l])?;
                            tai_plmn = Some(plmn);
                            tai_tac = Some(tac);
                            p += 2 + l;
                        }
                        0x13 => {
                            if p + 6 > bytes.len() {
                                break;
                            }
                            p += 6;
                        }
                        0x53 | 0x17 | 0x59 => {
                            if p + 2 > bytes.len() {
                                break;
                            }
                            p += 2;
                        }
                        0x57 | 0x23 | 0x4A | 0x34 | 0x64 | 0x5E | 0x6A | 0x6E => {
                            if p + 2 > bytes.len() {
                                break;
                            }
                            let l = bytes[p + 1] as usize;
                            if p + 2 + l > bytes.len() {
                                break;
                            }
                            p += 2 + l;
                        }
                        0xF0..=0xFF | 0xD0..=0xDF => {
                            p += 1;
                        }
                        _ => break,
                    }
                }
                Ok(Self::TauAccept(TauAccept {
                    eps_update_result,
                    t3412,
                    guti,
                    tai_plmn,
                    tai_tac,
                }))
            }
            MSG_TAU_COMPLETE => Ok(Self::TauComplete),
            MSG_EMM_STATUS => {
                if bytes.len() < 3 {
                    return Err(LteError::BufferTooShort);
                }
                Ok(Self::EmmStatus(EmmStatus {
                    emm_cause: bytes[2],
                }))
            }
            MSG_EMM_INFORMATION => {
                let mut info = EmmInformation::default();
                let mut p = 2usize;
                while p < bytes.len() {
                    match bytes[p] {
                        0x43 => {
                            if p + 2 > bytes.len() {
                                return Err(LteError::ParseError);
                            }
                            let l = bytes[p + 1] as usize;
                            if l == 0 || p + 2 + l > bytes.len() {
                                return Err(LteError::ParseError);
                            }
                            let n =
                                decode_network_name_ie(&bytes[p + 2..p + 2 + l], &mut info.full_name)?;
                            info.full_name_len = n as u8;
                            p += 2 + l;
                        }
                        0x45 => {
                            if p + 2 > bytes.len() {
                                return Err(LteError::ParseError);
                            }
                            let l = bytes[p + 1] as usize;
                            if l == 0 || p + 2 + l > bytes.len() {
                                return Err(LteError::ParseError);
                            }
                            let n = decode_network_name_ie(
                                &bytes[p + 2..p + 2 + l],
                                &mut info.short_name,
                            )?;
                            info.short_name_len = n as u8;
                            p += 2 + l;
                        }
                        0x46 => {
                            if p + 2 > bytes.len() {
                                break;
                            }
                            info.local_time_zone = Some(bytes[p + 1]);
                            p += 2;
                        }
                        0x47 => {
                            // Universal time and local time zone (TV: 1B IEI + 7B value)
                            if p + 8 > bytes.len() {
                                break;
                            }
                            p += 8;
                        }
                        0x49 => {
                            // Network daylight saving time (TLV)
                            if p + 2 > bytes.len() {
                                break;
                            }
                            let l = bytes[p + 1] as usize;
                            if p + 2 + l > bytes.len() {
                                break;
                            }
                            p += 2 + l;
                        }
                        _ => break,
                    }
                }
                Ok(Self::EmmInformation(info))
            }
            _ => Err(LteError::Unsupported),
        }
    }
}
