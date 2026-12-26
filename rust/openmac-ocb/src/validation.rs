//! Stateless TX and RX validation rules for IEEE 802.11p / OCB mode.

use crate::channel::ChannelDescriptor;
use crate::header::{parse_ocb_header, OcbDataHeader, OcbFrameKind};
use crate::wsmp::{WsmpHeader, WSMP_VERSION_DEFAULT};
use crate::OcbError;

/// Policy controlling stateless OCB TX/RX frame validation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OcbValidationPolicy {
    /// Enforce wildcard BSSID (`FF:FF:FF:FF:FF:FF`) in Address 3.
    pub require_wildcard_bssid: bool,
    /// Enforce `To DS == 0` and `From DS == 0`.
    pub reject_to_from_ds: bool,
    /// Reject frames with the `Protected Frame` bit set.
    pub reject_protected: bool,
    /// Require QoS Data frames (e.g. for EDCA traffic classes).
    pub require_qos: bool,
    /// Allowed bandwidth mask indexed by `[5 MHz, 10 MHz, 20 MHz]`.
    pub allowed_bandwidths: [bool; 3],
    /// Maximum allowed 802.11 MPDU length (excluding FCS) in bytes.
    pub max_mpdu_len: usize,
    /// Maximum allowed WSMP payload length in bytes.
    pub max_wsmp_payload_len: usize,
}

impl OcbValidationPolicy {
    /// Strict IEEE 802.11p / ITS-G5 policy (10 MHz only, wildcard BSSID, no DS flags, unencrypted).
    #[inline]
    pub const fn strict_its() -> Self {
        Self {
            require_wildcard_bssid: true,
            reject_to_from_ds: true,
            reject_protected: true,
            require_qos: false,
            allowed_bandwidths: [false, true, false],
            max_mpdu_len: 2304 + 26,
            max_wsmp_payload_len: 1400,
        }
    }

    /// Permissive lab/experimental policy allowing 5, 10, and 20 MHz while keeping core OCB checks.
    #[inline]
    pub const fn all_bandwidths() -> Self {
        Self {
            require_wildcard_bssid: true,
            reject_to_from_ds: true,
            reject_protected: false,
            require_qos: false,
            allowed_bandwidths: [true, true, true],
            max_mpdu_len: 2304 + 26,
            max_wsmp_payload_len: 2048,
        }
    }
}

/// Result of validating a raw received OCB MPDU.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OcbValidatedRx<'a> {
    /// Validated 802.11 Data or QoS Data MAC header.
    pub header: OcbDataHeader,
    /// Frame body slice immediately following the MAC header.
    pub body: &'a [u8],
}

fn validate_channel_and_policy(
    channel: &ChannelDescriptor,
    policy: &OcbValidationPolicy,
) -> Result<(), OcbError> {
    channel.validate()?;
    if !policy.allowed_bandwidths[channel.bandwidth.policy_index()] {
        return Err(OcbError::InvalidBandwidth);
    }
    Ok(())
}

fn validate_header_rules(
    header: &OcbDataHeader,
    policy: &OcbValidationPolicy,
) -> Result<(), OcbError> {
    let kind = header.kind().ok_or(OcbError::UnsupportedFrameType)?;
    if policy.require_qos && kind != OcbFrameKind::QoSData {
        return Err(OcbError::QosRequired);
    }
    if policy.reject_to_from_ds && (header.to_ds() || header.from_ds()) {
        return Err(OcbError::InvalidDsFlags);
    }
    if policy.reject_protected && header.is_protected() {
        return Err(OcbError::ProtectedFrameNotAllowed);
    }
    if policy.require_wildcard_bssid && !header.has_wildcard_bssid() {
        return Err(OcbError::NonWildcardBssid);
    }
    Ok(())
}

/// Statelessly validate an outbound OCB frame header, channel descriptor, and body length.
pub fn validate_tx_frame(
    header: &OcbDataHeader,
    channel: &ChannelDescriptor,
    body_len: usize,
    policy: &OcbValidationPolicy,
) -> Result<(), OcbError> {
    validate_channel_and_policy(channel, policy)?;
    validate_header_rules(header, policy)?;
    let total_len = header
        .header_len()
        .checked_add(body_len)
        .ok_or(OcbError::FrameTooLarge)?;
    if total_len > policy.max_mpdu_len {
        return Err(OcbError::FrameTooLarge);
    }
    Ok(())
}

/// Statelessly parse and validate a raw received OCB MPDU (excluding FCS).
pub fn validate_rx_frame<'a>(
    raw: &'a [u8],
    channel: &ChannelDescriptor,
    policy: &OcbValidationPolicy,
) -> Result<OcbValidatedRx<'a>, OcbError> {
    validate_channel_and_policy(channel, policy)?;
    if raw.len() > policy.max_mpdu_len {
        return Err(OcbError::FrameTooLarge);
    }
    let (header, body) = parse_ocb_header(raw)?;
    validate_header_rules(&header, policy)?;
    Ok(OcbValidatedRx { header, body })
}

/// Validate a decoded WSMP header and payload against the active policy.
pub fn validate_wsmp_payload(
    wsmp: &WsmpHeader,
    payload: &[u8],
    policy: &OcbValidationPolicy,
) -> Result<(), OcbError> {
    if wsmp.version != WSMP_VERSION_DEFAULT {
        return Err(OcbError::UnsupportedWsmpVersion);
    }
    if payload.len() > policy.max_wsmp_payload_len {
        return Err(OcbError::FrameTooLarge);
    }
    Ok(())
}
