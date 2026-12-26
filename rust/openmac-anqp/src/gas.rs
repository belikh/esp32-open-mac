//! IEEE 802.11u Generic Advertisement Service (GAS) Public Action frame codec.

use crate::ie::{AdvertisementProtocolTuple, IE_ADVERTISEMENT_PROTOCOL};
use crate::AnqpError;

/// IEEE 802.11 Action Category: Public Action (`0x04`).
pub const PUBLIC_ACTION_CATEGORY: u8 = 0x04;

/// GAS Initial Request Public Action code (`10`).
pub const GAS_INITIAL_REQUEST: u8 = 10;
/// GAS Initial Response Public Action code (`11`).
pub const GAS_INITIAL_RESPONSE: u8 = 11;
/// GAS Comeback Request Public Action code (`12`).
pub const GAS_COMEBACK_REQUEST: u8 = 12;
/// GAS Comeback Response Public Action code (`13`).
pub const GAS_COMEBACK_RESPONSE: u8 = 13;

/// Common IEEE 802.11u GAS status codes.
pub const STATUS_SUCCESS: u16 = 0;
pub const STATUS_ADV_SERVER_NOT_REACHABLE: u16 = 59;
pub const STATUS_ADV_RESPONSE_TIMEOUT: u16 = 60;
pub const STATUS_QUERY_RESPONSE_TOO_LARGE: u16 = 62;
pub const STATUS_TRANSMISSION_FAILURE: u16 = 79;

/// Decoded GAS Public Action frame (starting at the Action Category byte).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GasFrame<'a> {
    InitialRequest(GasInitialRequest<'a>),
    InitialResponse(GasInitialResponse<'a>),
    ComebackRequest(GasComebackRequest),
    ComebackResponse(GasComebackResponse<'a>),
}

/// GAS Initial Request (`0x04, 0x0A`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GasInitialRequest<'a> {
    pub dialog_token: u8,
    pub advertisement_protocol: AdvertisementProtocolTuple<'a>,
    pub query_request: &'a [u8],
}

/// GAS Initial Response (`0x04, 0x0B`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GasInitialResponse<'a> {
    pub dialog_token: u8,
    pub status_code: u16,
    /// Comeback delay in Time Units (1 TU = 1024 us).
    pub comeback_delay: u16,
    pub advertisement_protocol: AdvertisementProtocolTuple<'a>,
    pub query_response: &'a [u8],
}

/// GAS Comeback Request (`0x04, 0x0C`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GasComebackRequest {
    pub dialog_token: u8,
}

/// GAS Comeback Response (`0x04, 0x0D`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GasComebackResponse<'a> {
    pub dialog_token: u8,
    pub status_code: u16,
    pub fragment_id: u8,
    pub more_fragments: bool,
    pub comeback_delay: u16,
    pub advertisement_protocol: AdvertisementProtocolTuple<'a>,
    pub query_response: &'a [u8],
}

/// Parses a GAS Public Action frame starting at the Category byte (`0x04`).
pub fn parse_gas_frame(bytes: &[u8]) -> Result<GasFrame<'_>, AnqpError> {
    if bytes.len() < 3 {
        return Err(AnqpError::Truncated);
    }
    if bytes[0] != PUBLIC_ACTION_CATEGORY {
        return Err(AnqpError::InvalidActionCategory(bytes[0]));
    }
    let action = bytes[1];
    let dialog_token = bytes[2];
    let rest = &bytes[3..];

    match action {
        GAS_INITIAL_REQUEST => {
            let (adv, consumed) = parse_embedded_adv_proto(rest)?;
            let after_adv = &rest[consumed..];
            let query_request = parse_u16_len_payload(after_adv)?;
            Ok(GasFrame::InitialRequest(GasInitialRequest {
                dialog_token,
                advertisement_protocol: adv,
                query_request,
            }))
        }
        GAS_INITIAL_RESPONSE => {
            if rest.len() < 4 {
                return Err(AnqpError::Truncated);
            }
            let status_code = u16::from_le_bytes([rest[0], rest[1]]);
            let comeback_delay = u16::from_le_bytes([rest[2], rest[3]]);
            let (adv, consumed) = parse_embedded_adv_proto(&rest[4..])?;
            let after_adv = &rest[4 + consumed..];
            let query_response = parse_u16_len_payload(after_adv)?;
            Ok(GasFrame::InitialResponse(GasInitialResponse {
                dialog_token,
                status_code,
                comeback_delay,
                advertisement_protocol: adv,
                query_response,
            }))
        }
        GAS_COMEBACK_REQUEST => {
            if !rest.is_empty() {
                return Err(AnqpError::TrailingBytes);
            }
            Ok(GasFrame::ComebackRequest(GasComebackRequest {
                dialog_token,
            }))
        }
        GAS_COMEBACK_RESPONSE => {
            if rest.len() < 5 {
                return Err(AnqpError::Truncated);
            }
            let status_code = u16::from_le_bytes([rest[0], rest[1]]);
            let frag_byte = rest[2];
            let fragment_id = frag_byte & 0x7F;
            let more_fragments = (frag_byte & 0x80) != 0;
            let comeback_delay = u16::from_le_bytes([rest[3], rest[4]]);
            let (adv, consumed) = parse_embedded_adv_proto(&rest[5..])?;
            let after_adv = &rest[5 + consumed..];
            let query_response = parse_u16_len_payload(after_adv)?;
            Ok(GasFrame::ComebackResponse(GasComebackResponse {
                dialog_token,
                status_code,
                fragment_id,
                more_fragments,
                comeback_delay,
                advertisement_protocol: adv,
                query_response,
            }))
        }
        other => Err(AnqpError::InvalidActionCode(other)),
    }
}

/// Encodes a GAS Initial Request frame into `out`.
pub fn encode_gas_initial_request(
    req: &GasInitialRequest<'_>,
    out: &mut [u8],
) -> Result<usize, AnqpError> {
    let query_len = u16::try_from(req.query_request.len()).map_err(|_| AnqpError::InvalidLength)?;
    if out.len() < 3 {
        return Err(AnqpError::BufferTooSmall);
    }
    out[0] = PUBLIC_ACTION_CATEGORY;
    out[1] = GAS_INITIAL_REQUEST;
    out[2] = req.dialog_token;
    let adv_len = encode_embedded_adv_proto(&req.advertisement_protocol, &mut out[3..])?;
    let mut idx = 3 + adv_len;
    let end = idx
        .checked_add(2 + req.query_request.len())
        .ok_or(AnqpError::InvalidLength)?;
    if out.len() < end {
        return Err(AnqpError::BufferTooSmall);
    }
    out[idx..idx + 2].copy_from_slice(&query_len.to_le_bytes());
    idx += 2;
    out[idx..end].copy_from_slice(req.query_request);
    Ok(end)
}

/// Encodes a GAS Initial Response frame into `out`.
pub fn encode_gas_initial_response(
    resp: &GasInitialResponse<'_>,
    out: &mut [u8],
) -> Result<usize, AnqpError> {
    let query_len =
        u16::try_from(resp.query_response.len()).map_err(|_| AnqpError::InvalidLength)?;
    if out.len() < 7 {
        return Err(AnqpError::BufferTooSmall);
    }
    out[0] = PUBLIC_ACTION_CATEGORY;
    out[1] = GAS_INITIAL_RESPONSE;
    out[2] = resp.dialog_token;
    out[3..5].copy_from_slice(&resp.status_code.to_le_bytes());
    out[5..7].copy_from_slice(&resp.comeback_delay.to_le_bytes());
    let adv_len = encode_embedded_adv_proto(&resp.advertisement_protocol, &mut out[7..])?;
    let mut idx = 7 + adv_len;
    let end = idx
        .checked_add(2 + resp.query_response.len())
        .ok_or(AnqpError::InvalidLength)?;
    if out.len() < end {
        return Err(AnqpError::BufferTooSmall);
    }
    out[idx..idx + 2].copy_from_slice(&query_len.to_le_bytes());
    idx += 2;
    out[idx..end].copy_from_slice(resp.query_response);
    Ok(end)
}

/// Encodes a GAS Comeback Request frame into `out`.
pub fn encode_gas_comeback_request(
    req: &GasComebackRequest,
    out: &mut [u8],
) -> Result<usize, AnqpError> {
    if out.len() < 3 {
        return Err(AnqpError::BufferTooSmall);
    }
    out[0] = PUBLIC_ACTION_CATEGORY;
    out[1] = GAS_COMEBACK_REQUEST;
    out[2] = req.dialog_token;
    Ok(3)
}

/// Encodes a GAS Comeback Response frame into `out`.
pub fn encode_gas_comeback_response(
    resp: &GasComebackResponse<'_>,
    out: &mut [u8],
) -> Result<usize, AnqpError> {
    let query_len =
        u16::try_from(resp.query_response.len()).map_err(|_| AnqpError::InvalidLength)?;
    if out.len() < 8 {
        return Err(AnqpError::BufferTooSmall);
    }
    out[0] = PUBLIC_ACTION_CATEGORY;
    out[1] = GAS_COMEBACK_RESPONSE;
    out[2] = resp.dialog_token;
    out[3..5].copy_from_slice(&resp.status_code.to_le_bytes());
    out[5] = (resp.fragment_id & 0x7F) | if resp.more_fragments { 0x80 } else { 0 };
    out[6..8].copy_from_slice(&resp.comeback_delay.to_le_bytes());
    let adv_len = encode_embedded_adv_proto(&resp.advertisement_protocol, &mut out[8..])?;
    let mut idx = 8 + adv_len;
    let end = idx
        .checked_add(2 + resp.query_response.len())
        .ok_or(AnqpError::InvalidLength)?;
    if out.len() < end {
        return Err(AnqpError::BufferTooSmall);
    }
    out[idx..idx + 2].copy_from_slice(&query_len.to_le_bytes());
    idx += 2;
    out[idx..end].copy_from_slice(resp.query_response);
    Ok(end)
}

fn parse_embedded_adv_proto(
    bytes: &[u8],
) -> Result<(AdvertisementProtocolTuple<'_>, usize), AnqpError> {
    if bytes.len() < 2 {
        return Err(AnqpError::Truncated);
    }
    if bytes[0] != IE_ADVERTISEMENT_PROTOCOL {
        return Err(AnqpError::InvalidElementId(bytes[0]));
    }
    let body_len = bytes[1] as usize;
    let total = 2usize.checked_add(body_len).ok_or(AnqpError::Truncated)?;
    if total > bytes.len() {
        return Err(AnqpError::Truncated);
    }
    let body = &bytes[2..total];
    let (tuple, consumed) = AdvertisementProtocolTuple::parse_prefix(body)?;
    if consumed != body.len() {
        return Err(AnqpError::InvalidLength);
    }
    Ok((tuple, total))
}

fn encode_embedded_adv_proto(
    tuple: &AdvertisementProtocolTuple<'_>,
    out: &mut [u8],
) -> Result<usize, AnqpError> {
    if out.len() < 2 {
        return Err(AnqpError::BufferTooSmall);
    }
    let body_len = tuple.encode(&mut out[2..])?;
    if body_len > u8::MAX as usize {
        return Err(AnqpError::InvalidLength);
    }
    out[0] = IE_ADVERTISEMENT_PROTOCOL;
    out[1] = body_len as u8;
    Ok(2 + body_len)
}

fn parse_u16_len_payload(bytes: &[u8]) -> Result<&[u8], AnqpError> {
    if bytes.len() < 2 {
        return Err(AnqpError::Truncated);
    }
    let len = u16::from_le_bytes([bytes[0], bytes[1]]) as usize;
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
    use crate::ie::AdvertisementProtocolId;

    fn anqp_tuple() -> AdvertisementProtocolTuple<'static> {
        AdvertisementProtocolTuple {
            query_response_length_limit: 0x7F,
            pame_bi: false,
            protocol_id: AdvertisementProtocolId::Anqp,
            vendor_body: &[],
        }
    }

    #[test]
    fn gas_initial_request_response_roundtrip() {
        let req = GasInitialRequest {
            dialog_token: 7,
            advertisement_protocol: anqp_tuple(),
            query_request: &[0x00, 0x01, 0x02, 0x00, 0x06, 0x01],
        };
        let mut buf = [0u8; 64];
        let n = encode_gas_initial_request(&req, &mut buf).unwrap();
        assert_eq!(parse_gas_frame(&buf[..n]), Ok(GasFrame::InitialRequest(req)));

        let resp = GasInitialResponse {
            dialog_token: 7,
            status_code: STATUS_SUCCESS,
            comeback_delay: 0,
            advertisement_protocol: anqp_tuple(),
            query_response: &[0xAA, 0xBB, 0xCC],
        };
        let n = encode_gas_initial_response(&resp, &mut buf).unwrap();
        assert_eq!(
            parse_gas_frame(&buf[..n]),
            Ok(GasFrame::InitialResponse(resp))
        );
    }

    #[test]
    fn gas_comeback_request_response_roundtrip() {
        let req = GasComebackRequest { dialog_token: 0x42 };
        let mut buf = [0u8; 64];
        let n = encode_gas_comeback_request(&req, &mut buf).unwrap();
        assert_eq!(
            parse_gas_frame(&buf[..n]),
            Ok(GasFrame::ComebackRequest(req))
        );

        let resp = GasComebackResponse {
            dialog_token: 0x42,
            status_code: STATUS_SUCCESS,
            fragment_id: 3,
            more_fragments: true,
            comeback_delay: 100,
            advertisement_protocol: anqp_tuple(),
            query_response: &[1, 2, 3, 4],
        };
        let n = encode_gas_comeback_response(&resp, &mut buf).unwrap();
        assert_eq!(
            parse_gas_frame(&buf[..n]),
            Ok(GasFrame::ComebackResponse(resp))
        );
    }

    #[test]
    fn gas_rejects_malformed_frames() {
        assert_eq!(parse_gas_frame(&[]), Err(AnqpError::Truncated));
        assert_eq!(
            parse_gas_frame(&[0x00, 10, 1]),
            Err(AnqpError::InvalidActionCategory(0x00))
        );
        assert_eq!(
            parse_gas_frame(&[0x04, 99, 1]),
            Err(AnqpError::InvalidActionCode(99))
        );
        assert_eq!(
            parse_gas_frame(&[0x04, 12, 1, 0xFF]),
            Err(AnqpError::TrailingBytes)
        );
        // Wrong embedded IE ID
        assert_eq!(
            parse_gas_frame(&[0x04, 10, 1, 107, 2, 0x7F, 0, 0, 0]),
            Err(AnqpError::InvalidElementId(107))
        );
        // Declared query length larger than buffer
        assert_eq!(
            parse_gas_frame(&[0x04, 10, 1, 108, 2, 0x7F, 0, 5, 0, 1, 2]),
            Err(AnqpError::Truncated)
        );
    }
}
