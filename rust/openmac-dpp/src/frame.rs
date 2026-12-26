//! DPP Public Action frame codec (`0x04`/`0x09`, OUI `50:6F:9A`, type `0x1A`).

use crate::DppError;

/// IEEE 802.11 Public Action category byte (`0x04`).
pub const PUBLIC_ACTION_CATEGORY: u8 = 0x04;
/// IEEE 802.11 Vendor Specific Public Action field (`0x09`).
pub const PUBLIC_ACTION_VENDOR_SPECIFIC: u8 = 0x09;
/// Wi-Fi Alliance OUI (`50:6F:9A`).
pub const DPP_OUI: [u8; 3] = [0x50, 0x6F, 0x9A];
/// Wi-Fi Easy Connect (DPP) OUI type (`0x1A`).
pub const DPP_OUI_TYPE: u8 = 0x1A;
/// Total length of the DPP Public Action header in bytes:
/// Category (1) + Action (1) + OUI (3) + OUI Type (1) + Crypto Suite (1) + Frame Type (1).
pub const DPP_ACTION_HEADER_LEN: usize = 8;

/// DPP cryptographic suite identifier.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum DppCryptoSuite {
    /// NIST P-256, SHA-256, AES-128-SIV.
    P256Sha256 = 0x01,
    /// NIST P-384, SHA-384, AES-256-SIV.
    P384Sha384 = 0x02,
    /// NIST P-521, SHA-512, AES-256-SIV.
    P521Sha512 = 0x03,
    /// BrainpoolP256r1, SHA-256, AES-128-SIV.
    BrainpoolP256r1Sha256 = 0x04,
    /// BrainpoolP384r1, SHA-384, AES-256-SIV.
    BrainpoolP384r1Sha384 = 0x05,
    /// BrainpoolP512r1, SHA-512, AES-256-SIV.
    BrainpoolP512r1Sha512 = 0x06,
}

impl DppCryptoSuite {
    /// Parse a wire-format crypto-suite byte.
    pub const fn from_u8(val: u8) -> Result<Self, DppError> {
        match val {
            0x01 => Ok(Self::P256Sha256),
            0x02 => Ok(Self::P384Sha384),
            0x03 => Ok(Self::P521Sha512),
            0x04 => Ok(Self::BrainpoolP256r1Sha256),
            0x05 => Ok(Self::BrainpoolP384r1Sha384),
            0x06 => Ok(Self::BrainpoolP512r1Sha512),
            other => Err(DppError::InvalidCryptoSuite(other)),
        }
    }

    /// Return the wire-format byte for this crypto suite.
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    /// Return the default finite cyclic group (IANA/IKE number) for this suite.
    pub const fn finite_cyclic_group(self) -> u16 {
        match self {
            Self::P256Sha256 => crate::attr::DPP_GROUP_P256,
            Self::P384Sha384 => crate::attr::DPP_GROUP_P384,
            Self::P521Sha512 => crate::attr::DPP_GROUP_P521,
            Self::BrainpoolP256r1Sha256 => crate::attr::DPP_GROUP_BRAINPOOL_P256R1,
            Self::BrainpoolP384r1Sha384 => crate::attr::DPP_GROUP_BRAINPOOL_P384R1,
            Self::BrainpoolP512r1Sha512 => crate::attr::DPP_GROUP_BRAINPOOL_P512R1,
        }
    }
}

/// DPP Public Action frame type.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum DppFrameType {
    /// Authentication Request (`0x00`).
    AuthRequest = 0x00,
    /// Authentication Response (`0x01`).
    AuthResponse = 0x01,
    /// Authentication Confirm (`0x02`).
    AuthConfirm = 0x02,
    /// Peer Discovery Request (`0x05`).
    PeerDiscoveryRequest = 0x05,
    /// Peer Discovery Response (`0x06`).
    PeerDiscoveryResponse = 0x06,
    /// Configuration Result (`0x0B`).
    ConfigResult = 0x0B,
    /// Connection Status Result (`0x0C`).
    ConnectionStatusResult = 0x0C,
    /// Presence Announcement (`0x0D`).
    PresenceAnnouncement = 0x0D,
    /// Reconfiguration Announcement (`0x0E`).
    ReconfigAnnouncement = 0x0E,
    /// Reconfiguration Authentication Request (`0x0F`).
    ReconfigAuthRequest = 0x0F,
    /// Reconfiguration Authentication Response (`0x10`).
    ReconfigAuthResponse = 0x10,
    /// Reconfiguration Authentication Confirm (`0x11`).
    ReconfigAuthConfirm = 0x11,
}

impl DppFrameType {
    /// Parse a wire-format DPP frame-type byte.
    pub const fn from_u8(val: u8) -> Result<Self, DppError> {
        match val {
            0x00 => Ok(Self::AuthRequest),
            0x01 => Ok(Self::AuthResponse),
            0x02 => Ok(Self::AuthConfirm),
            0x05 => Ok(Self::PeerDiscoveryRequest),
            0x06 => Ok(Self::PeerDiscoveryResponse),
            0x0B => Ok(Self::ConfigResult),
            0x0C => Ok(Self::ConnectionStatusResult),
            0x0D => Ok(Self::PresenceAnnouncement),
            0x0E => Ok(Self::ReconfigAnnouncement),
            0x0F => Ok(Self::ReconfigAuthRequest),
            0x10 => Ok(Self::ReconfigAuthResponse),
            0x11 => Ok(Self::ReconfigAuthConfirm),
            other => Err(DppError::InvalidFrameType(other)),
        }
    }

    /// Return the wire-format byte for this frame type.
    pub const fn as_u8(self) -> u8 {
        self as u8
    }
}

/// Decoded zero-copy view of a DPP Public Action frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DppFrame<'a> {
    pub crypto_suite: DppCryptoSuite,
    pub frame_type: DppFrameType,
    /// Raw trailing DPP TLV attribute bytes.
    pub attrs: &'a [u8],
}

/// Quickly check whether `buf` begins with the DPP Public Action prefix
/// (`0x04`, `0x09`, `50:6F:9A`, `0x1A`).
pub fn is_dpp_action(buf: &[u8]) -> bool {
    matches!(
        buf.get(..6),
        Some([PUBLIC_ACTION_CATEGORY, PUBLIC_ACTION_VENDOR_SPECIFIC, 0x50, 0x6F, 0x9A, DPP_OUI_TYPE])
    )
}

/// Parse a DPP Public Action frame from `buf` without panicking or allocating.
pub fn parse_dpp_action(buf: &[u8]) -> Result<DppFrame<'_>, DppError> {
    let header = buf.get(..DPP_ACTION_HEADER_LEN).ok_or(DppError::Truncated)?;
    let attrs = buf.get(DPP_ACTION_HEADER_LEN..).ok_or(DppError::Truncated)?;

    let cat = header.first().copied().ok_or(DppError::Truncated)?;
    let act = header.get(1).copied().ok_or(DppError::Truncated)?;
    if cat != PUBLIC_ACTION_CATEGORY || act != PUBLIC_ACTION_VENDOR_SPECIFIC {
        return Err(DppError::InvalidActionHeader);
    }

    let oui = header.get(2..5).ok_or(DppError::Truncated)?;
    let oui_type = header.get(5).copied().ok_or(DppError::Truncated)?;
    if oui != DPP_OUI || oui_type != DPP_OUI_TYPE {
        return Err(DppError::InvalidOui);
    }

    let suite_byte = header.get(6).copied().ok_or(DppError::Truncated)?;
    let type_byte = header.get(7).copied().ok_or(DppError::Truncated)?;

    Ok(DppFrame {
        crypto_suite: DppCryptoSuite::from_u8(suite_byte)?,
        frame_type: DppFrameType::from_u8(type_byte)?,
        attrs,
    })
}

/// Encode a DPP Public Action frame into `out`, returning the total byte length written.
pub fn encode_dpp_action(
    crypto_suite: DppCryptoSuite,
    frame_type: DppFrameType,
    attrs: &[u8],
    out: &mut [u8],
) -> Result<usize, DppError> {
    let total = DPP_ACTION_HEADER_LEN
        .checked_add(attrs.len())
        .ok_or(DppError::BufferTooSmall)?;
    let dst = out.get_mut(..total).ok_or(DppError::BufferTooSmall)?;
    let (hdr, body) = dst.split_at_mut(DPP_ACTION_HEADER_LEN);
    hdr.copy_from_slice(&[
        PUBLIC_ACTION_CATEGORY,
        PUBLIC_ACTION_VENDOR_SPECIFIC,
        DPP_OUI[0],
        DPP_OUI[1],
        DPP_OUI[2],
        DPP_OUI_TYPE,
        crypto_suite.as_u8(),
        frame_type.as_u8(),
    ]);
    body.copy_from_slice(attrs);
    Ok(total)
}
