use crate::ie::{encode_p2p_ies, reassemble_p2p_ies, P2P_OUI, P2P_OUI_TYPE};
use crate::P2pError;

/// IEEE 802.11 Public Action Category.
pub const PUBLIC_ACTION_CATEGORY: u8 = 0x04;
/// IEEE 802.11 Vendor Specific Public Action field.
pub const PUBLIC_ACTION_VENDOR_SPECIFIC: u8 = 0x09;
/// Fixed header length: Category(1) + Action(1) + OUI(3) + OUI Type(1) + Subtype(1) + Dialog Token(1).
pub const P2P_ACTION_HEADER_LEN: usize = 8;

/// P2P Public Action frame OUI subtypes (Wi-Fi P2P Technical Specification, Table 52).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum P2pActionSubtype {
    GoNegotiationRequest,
    GoNegotiationResponse,
    GoNegotiationConfirmation,
    InvitationRequest,
    InvitationResponse,
    DeviceDiscoverabilityRequest,
    DeviceDiscoverabilityResponse,
    ProvisionDiscoveryRequest,
    ProvisionDiscoveryResponse,
}

impl P2pActionSubtype {
    pub fn from_u8(val: u8) -> Result<Self, P2pError> {
        match val {
            0 => Ok(Self::GoNegotiationRequest),
            1 => Ok(Self::GoNegotiationResponse),
            2 => Ok(Self::GoNegotiationConfirmation),
            3 => Ok(Self::InvitationRequest),
            4 => Ok(Self::InvitationResponse),
            5 => Ok(Self::DeviceDiscoverabilityRequest),
            6 => Ok(Self::DeviceDiscoverabilityResponse),
            7 => Ok(Self::ProvisionDiscoveryRequest),
            8 => Ok(Self::ProvisionDiscoveryResponse),
            other => Err(P2pError::InvalidSubtype(other)),
        }
    }

    pub fn to_u8(self) -> u8 {
        match self {
            Self::GoNegotiationRequest => 0,
            Self::GoNegotiationResponse => 1,
            Self::GoNegotiationConfirmation => 2,
            Self::InvitationRequest => 3,
            Self::InvitationResponse => 4,
            Self::DeviceDiscoverabilityRequest => 5,
            Self::DeviceDiscoverabilityResponse => 6,
            Self::ProvisionDiscoveryRequest => 7,
            Self::ProvisionDiscoveryResponse => 8,
        }
    }
}

/// Parsed view of a P2P Public Action frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct P2pActionFrame<'a> {
    pub subtype: P2pActionSubtype,
    pub dialog_token: u8,
    /// Raw trailing Information Elements (may include P2P Vendor IE(s) and WPS IE).
    pub elements: &'a [u8],
}

/// Parse the fixed header of a P2P Public Action frame without copying.
pub fn parse_p2p_action(frame: &[u8]) -> Result<P2pActionFrame<'_>, P2pError> {
    let hdr = frame
        .get(..P2P_ACTION_HEADER_LEN)
        .ok_or(P2pError::Truncated)?;
    if hdr[0] != PUBLIC_ACTION_CATEGORY || hdr[1] != PUBLIC_ACTION_VENDOR_SPECIFIC {
        return Err(P2pError::InvalidActionHeader);
    }
    if hdr[2..5] != P2P_OUI || hdr[5] != P2P_OUI_TYPE {
        return Err(P2pError::InvalidOui);
    }
    let subtype = P2pActionSubtype::from_u8(hdr[6])?;
    let dialog_token = hdr[7];
    let elements = frame
        .get(P2P_ACTION_HEADER_LEN..)
        .ok_or(P2pError::Truncated)?;
    Ok(P2pActionFrame {
        subtype,
        dialog_token,
        elements,
    })
}

/// Parse a P2P Public Action frame and reassemble its P2P Vendor IE attribute bytes into `attrs_out`.
///
/// Returns `(subtype, dialog_token, attrs_len)`.
pub fn parse_p2p_action_reassembled(
    frame: &[u8],
    attrs_out: &mut [u8],
) -> Result<(P2pActionSubtype, u8, usize), P2pError> {
    let parsed = parse_p2p_action(frame)?;
    let n = reassemble_p2p_ies(parsed.elements, attrs_out)?;
    Ok((parsed.subtype, parsed.dialog_token, n))
}

/// Encode a P2P Public Action frame, wrapping `attrs` in one or more P2P Vendor IEs.
pub fn encode_p2p_action(
    subtype: P2pActionSubtype,
    dialog_token: u8,
    attrs: &[u8],
    out: &mut [u8],
) -> Result<usize, P2pError> {
    let hdr = out
        .get_mut(..P2P_ACTION_HEADER_LEN)
        .ok_or(P2pError::BufferTooSmall)?;
    hdr[0] = PUBLIC_ACTION_CATEGORY;
    hdr[1] = PUBLIC_ACTION_VENDOR_SPECIFIC;
    hdr[2..5].copy_from_slice(&P2P_OUI);
    hdr[5] = P2P_OUI_TYPE;
    hdr[6] = subtype.to_u8();
    hdr[7] = dialog_token;
    let body_out = out
        .get_mut(P2P_ACTION_HEADER_LEN..)
        .ok_or(P2pError::BufferTooSmall)?;
    let body_len = encode_p2p_ies(attrs, body_out)?;
    P2P_ACTION_HEADER_LEN
        .checked_add(body_len)
        .ok_or(P2pError::BufferTooSmall)
}
