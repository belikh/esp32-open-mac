//! Zero-copy DPP TLV attribute codec (little-endian 16-bit ID and length).

use crate::DppError;

/// Length of a DPP TLV header: Attribute ID (2 bytes LE) + Length (2 bytes LE).
pub const DPP_ATTR_HEADER_LEN: usize = 4;

// Standard WFA Wi-Fi Easy Connect (DPP) attribute identifiers.
pub const DPP_ATTR_STATUS: u16 = 0x1000;
pub const DPP_ATTR_I_BOOTSTRAP_KEY_HASH: u16 = 0x1001;
pub const DPP_ATTR_R_BOOTSTRAP_KEY_HASH: u16 = 0x1002;
pub const DPP_ATTR_I_PROTOCOL_KEY: u16 = 0x1003;
pub const DPP_ATTR_WRAPPED_DATA: u16 = 0x1004;
pub const DPP_ATTR_I_NONCE: u16 = 0x1005;
pub const DPP_ATTR_I_CAPABILITIES: u16 = 0x1006;
pub const DPP_ATTR_R_NONCE: u16 = 0x1007;
pub const DPP_ATTR_R_CAPABILITIES: u16 = 0x1008;
pub const DPP_ATTR_R_PROTOCOL_KEY: u16 = 0x1009;
pub const DPP_ATTR_I_AUTH_TAG: u16 = 0x100A;
pub const DPP_ATTR_R_AUTH_TAG: u16 = 0x100B;
pub const DPP_ATTR_CONFIG_OBJECT: u16 = 0x100C;
pub const DPP_ATTR_CONNECTOR: u16 = 0x100D;
pub const DPP_ATTR_CONFIG_REQUEST: u16 = 0x100E;
pub const DPP_ATTR_BOOTSTRAPPING_KEY: u16 = 0x100F;
pub const DPP_ATTR_FINITE_CYCLIC_GROUP: u16 = 0x1012;
pub const DPP_ATTR_ENCRYPTED_KEY: u16 = 0x1013;
pub const DPP_ATTR_ENROLLEE_NONCE: u16 = 0x1014;
pub const DPP_ATTR_CODE_IDENTIFIER: u16 = 0x1015;
pub const DPP_ATTR_TRANSACTION_ID: u16 = 0x1016;
pub const DPP_ATTR_PROTOCOL_VERSION: u16 = 0x1019;
pub const DPP_ATTR_CHANNEL: u16 = 0x1018;
pub const DPP_ATTR_ENROLLEE_CAPABILITIES: u16 = 0x101A;
pub const DPP_ATTR_SUPPORTED_CURVES: u16 = 0x101B;
pub const DPP_ATTR_EXTENSION_SUPPORTED_FEATURES: u16 = 0x101C;
pub const DPP_ATTR_CONN_STATUS: u16 = 0x101D;

// IANA / IKE finite cyclic group identifiers used by DPP.
pub const DPP_GROUP_P256: u16 = 19;
pub const DPP_GROUP_P384: u16 = 20;
pub const DPP_GROUP_P521: u16 = 21;
pub const DPP_GROUP_BRAINPOOL_P256R1: u16 = 28;
pub const DPP_GROUP_BRAINPOOL_P384R1: u16 = 29;
pub const DPP_GROUP_BRAINPOOL_P512R1: u16 = 30;

/// DPP status codes carried in [`DPP_ATTR_STATUS`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum DppStatus {
    Ok = 0,
    NotCompatible = 1,
    AuthFailure = 2,
    UnwrapFailure = 3,
    BadGroup = 4,
    ConfigureFailure = 5,
    ResponsePending = 6,
    InvalidConnector = 7,
    NoMatch = 8,
    ConfigRejected = 9,
    NoAp = 10,
    ConfigurePending = 11,
    CsrNeeded = 12,
    CsrBad = 13,
    NewKeyNeeded = 14,
}

impl DppStatus {
    /// Parse a wire-format DPP status byte.
    pub const fn from_u8(val: u8) -> Result<Self, DppError> {
        match val {
            0 => Ok(Self::Ok),
            1 => Ok(Self::NotCompatible),
            2 => Ok(Self::AuthFailure),
            3 => Ok(Self::UnwrapFailure),
            4 => Ok(Self::BadGroup),
            5 => Ok(Self::ConfigureFailure),
            6 => Ok(Self::ResponsePending),
            7 => Ok(Self::InvalidConnector),
            8 => Ok(Self::NoMatch),
            9 => Ok(Self::ConfigRejected),
            10 => Ok(Self::NoAp),
            11 => Ok(Self::ConfigurePending),
            12 => Ok(Self::CsrNeeded),
            13 => Ok(Self::CsrBad),
            14 => Ok(Self::NewKeyNeeded),
            _ => Err(DppError::InvalidAttributeValue {
                id: DPP_ATTR_STATUS,
            }),
        }
    }

    /// Return the wire-format byte for this status code.
    pub const fn as_u8(self) -> u8 {
        self as u8
    }
}

/// DPP device capabilities bitmask carried in `I_CAPABILITIES` / `R_CAPABILITIES`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DppCapabilities(pub u8);

impl DppCapabilities {
    pub const ENROLLEE: u8 = 0x01;
    pub const CONFIGURATOR: u8 = 0x02;

    pub const fn new(raw: u8) -> Self {
        Self(raw)
    }

    pub const fn enrollee() -> Self {
        Self(Self::ENROLLEE)
    }

    pub const fn configurator() -> Self {
        Self(Self::CONFIGURATOR)
    }

    pub const fn is_enrollee(self) -> bool {
        (self.0 & Self::ENROLLEE) != 0
    }

    pub const fn is_configurator(self) -> bool {
        (self.0 & Self::CONFIGURATOR) != 0
    }

    pub const fn raw(self) -> u8 {
        self.0
    }
}

/// Operating class and channel pair carried in [`DPP_ATTR_CHANNEL`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DppChannel {
    pub operating_class: u8,
    pub channel: u8,
}

/// Raw unparsed DPP TLV attribute.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RawAttr<'a> {
    pub id: u16,
    pub value: &'a [u8],
}

/// Typed zero-copy view of a parsed DPP TLV attribute.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DppAttr<'a> {
    Status(DppStatus),
    InitiatorBootstrapKeyHash(&'a [u8]),
    ResponderBootstrapKeyHash(&'a [u8]),
    InitiatorProtocolKey(&'a [u8]),
    ResponderProtocolKey(&'a [u8]),
    WrappedData(&'a [u8]),
    InitiatorNonce(&'a [u8]),
    ResponderNonce(&'a [u8]),
    InitiatorCapabilities(DppCapabilities),
    ResponderCapabilities(DppCapabilities),
    InitiatorAuthTag(&'a [u8]),
    ResponderAuthTag(&'a [u8]),
    ConfigObject(&'a [u8]),
    ConfigRequest(&'a [u8]),
    Connector(&'a [u8]),
    BootstrappingKey(&'a [u8]),
    FiniteCyclicGroup(u16),
    EncryptedKey(&'a [u8]),
    EnrolleeNonce(&'a [u8]),
    Channel(DppChannel),
    ConnectionStatus(&'a [u8]),
    Unknown(RawAttr<'a>),
}

/// Parse a single DPP TLV from the start of `buf`, returning `(raw_attr, remainder)`.
pub fn parse_raw_attr(buf: &[u8]) -> Result<(RawAttr<'_>, &[u8]), DppError> {
    let hdr = buf.get(..DPP_ATTR_HEADER_LEN).ok_or(DppError::Truncated)?;
    let id = u16::from_le_bytes([
        hdr.first().copied().ok_or(DppError::Truncated)?,
        hdr.get(1).copied().ok_or(DppError::Truncated)?,
    ]);
    let len = u16::from_le_bytes([
        hdr.get(2).copied().ok_or(DppError::Truncated)?,
        hdr.get(3).copied().ok_or(DppError::Truncated)?,
    ]);
    let end = DPP_ATTR_HEADER_LEN
        .checked_add(usize::from(len))
        .ok_or(DppError::Truncated)?;
    let value = buf
        .get(DPP_ATTR_HEADER_LEN..end)
        .ok_or(DppError::Truncated)?;
    let rest = buf.get(end..).ok_or(DppError::Truncated)?;
    Ok((RawAttr { id, value }, rest))
}

/// Interpret a [`RawAttr`] into a typed [`DppAttr`], validating fixed lengths.
pub fn parse_attr(raw: RawAttr<'_>) -> Result<DppAttr<'_>, DppError> {
    let len_u16 = u16::try_from(raw.value.len()).map_err(|_| DppError::Truncated)?;
    match raw.id {
        DPP_ATTR_STATUS => {
            let b = raw.value.first().copied().ok_or(DppError::InvalidAttributeLength {
                id: raw.id,
                len: len_u16,
            })?;
            if raw.value.len() != 1 {
                return Err(DppError::InvalidAttributeLength {
                    id: raw.id,
                    len: len_u16,
                });
            }
            Ok(DppAttr::Status(DppStatus::from_u8(b)?))
        }
        DPP_ATTR_I_BOOTSTRAP_KEY_HASH => Ok(DppAttr::InitiatorBootstrapKeyHash(raw.value)),
        DPP_ATTR_R_BOOTSTRAP_KEY_HASH => Ok(DppAttr::ResponderBootstrapKeyHash(raw.value)),
        DPP_ATTR_I_PROTOCOL_KEY => Ok(DppAttr::InitiatorProtocolKey(raw.value)),
        DPP_ATTR_R_PROTOCOL_KEY => Ok(DppAttr::ResponderProtocolKey(raw.value)),
        DPP_ATTR_WRAPPED_DATA => Ok(DppAttr::WrappedData(raw.value)),
        DPP_ATTR_I_NONCE => Ok(DppAttr::InitiatorNonce(raw.value)),
        DPP_ATTR_R_NONCE => Ok(DppAttr::ResponderNonce(raw.value)),
        DPP_ATTR_I_CAPABILITIES => {
            let b = raw.value.first().copied().ok_or(DppError::InvalidAttributeLength {
                id: raw.id,
                len: len_u16,
            })?;
            if raw.value.len() != 1 {
                return Err(DppError::InvalidAttributeLength {
                    id: raw.id,
                    len: len_u16,
                });
            }
            Ok(DppAttr::InitiatorCapabilities(DppCapabilities::new(b)))
        }
        DPP_ATTR_R_CAPABILITIES => {
            let b = raw.value.first().copied().ok_or(DppError::InvalidAttributeLength {
                id: raw.id,
                len: len_u16,
            })?;
            if raw.value.len() != 1 {
                return Err(DppError::InvalidAttributeLength {
                    id: raw.id,
                    len: len_u16,
                });
            }
            Ok(DppAttr::ResponderCapabilities(DppCapabilities::new(b)))
        }
        DPP_ATTR_I_AUTH_TAG => Ok(DppAttr::InitiatorAuthTag(raw.value)),
        DPP_ATTR_R_AUTH_TAG => Ok(DppAttr::ResponderAuthTag(raw.value)),
        DPP_ATTR_CONFIG_OBJECT => Ok(DppAttr::ConfigObject(raw.value)),
        DPP_ATTR_CONFIG_REQUEST => Ok(DppAttr::ConfigRequest(raw.value)),
        DPP_ATTR_CONNECTOR => Ok(DppAttr::Connector(raw.value)),
        DPP_ATTR_BOOTSTRAPPING_KEY => Ok(DppAttr::BootstrappingKey(raw.value)),
        DPP_ATTR_FINITE_CYCLIC_GROUP => {
            let b0 = raw.value.first().copied().ok_or(DppError::InvalidAttributeLength {
                id: raw.id,
                len: len_u16,
            })?;
            let b1 = raw.value.get(1).copied().ok_or(DppError::InvalidAttributeLength {
                id: raw.id,
                len: len_u16,
            })?;
            if raw.value.len() != 2 {
                return Err(DppError::InvalidAttributeLength {
                    id: raw.id,
                    len: len_u16,
                });
            }
            Ok(DppAttr::FiniteCyclicGroup(u16::from_le_bytes([b0, b1])))
        }
        DPP_ATTR_ENCRYPTED_KEY => Ok(DppAttr::EncryptedKey(raw.value)),
        DPP_ATTR_ENROLLEE_NONCE => Ok(DppAttr::EnrolleeNonce(raw.value)),
        DPP_ATTR_CHANNEL => {
            let operating_class =
                raw.value.first().copied().ok_or(DppError::InvalidAttributeLength {
                    id: raw.id,
                    len: len_u16,
                })?;
            let channel = raw.value.get(1).copied().ok_or(DppError::InvalidAttributeLength {
                id: raw.id,
                len: len_u16,
            })?;
            if raw.value.len() != 2 {
                return Err(DppError::InvalidAttributeLength {
                    id: raw.id,
                    len: len_u16,
                });
            }
            Ok(DppAttr::Channel(DppChannel {
                operating_class,
                channel,
            }))
        }
        DPP_ATTR_CONN_STATUS => Ok(DppAttr::ConnectionStatus(raw.value)),
        _ => Ok(DppAttr::Unknown(raw)),
    }
}

/// Zero-copy iterator over DPP TLV attributes inside a frame payload.
#[derive(Clone, Copy, Debug)]
pub struct AttrIter<'a> {
    rest: &'a [u8],
    done: bool,
}

impl<'a> AttrIter<'a> {
    /// Create a new iterator over `attrs`.
    pub const fn new(attrs: &'a [u8]) -> Self {
        Self {
            rest: attrs,
            done: false,
        }
    }
}

impl<'a> Iterator for AttrIter<'a> {
    type Item = Result<DppAttr<'a>, DppError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.done || self.rest.is_empty() {
            return None;
        }
        match parse_raw_attr(self.rest) {
            Ok((raw, rem)) => {
                self.rest = rem;
                match parse_attr(raw) {
                    Ok(attr) => Some(Ok(attr)),
                    Err(e) => {
                        self.done = true;
                        Some(Err(e))
                    }
                }
            }
            Err(e) => {
                self.done = true;
                Some(Err(e))
            }
        }
    }
}

/// Encode a raw DPP TLV attribute into `out`, returning the total byte length written.
pub fn encode_attr(id: u16, value: &[u8], out: &mut [u8]) -> Result<usize, DppError> {
    let len_u16 = u16::try_from(value.len()).map_err(|_| DppError::BufferTooSmall)?;
    let total = DPP_ATTR_HEADER_LEN
        .checked_add(value.len())
        .ok_or(DppError::BufferTooSmall)?;
    let dst = out.get_mut(..total).ok_or(DppError::BufferTooSmall)?;
    let (hdr, body) = dst.split_at_mut(DPP_ATTR_HEADER_LEN);
    let id_bytes = id.to_le_bytes();
    let len_bytes = len_u16.to_le_bytes();
    hdr.copy_from_slice(&[id_bytes[0], id_bytes[1], len_bytes[0], len_bytes[1]]);
    body.copy_from_slice(value);
    Ok(total)
}

/// Encode a single-byte DPP attribute (such as capabilities or status).
pub fn encode_u8_attr(id: u16, value: u8, out: &mut [u8]) -> Result<usize, DppError> {
    encode_attr(id, &[value], out)
}

/// Encode a [`DPP_ATTR_STATUS`] attribute.
pub fn encode_status_attr(status: DppStatus, out: &mut [u8]) -> Result<usize, DppError> {
    encode_u8_attr(DPP_ATTR_STATUS, status.as_u8(), out)
}

/// Encode a [`DPP_ATTR_FINITE_CYCLIC_GROUP`] attribute.
pub fn encode_group_attr(group: u16, out: &mut [u8]) -> Result<usize, DppError> {
    encode_attr(DPP_ATTR_FINITE_CYCLIC_GROUP, &group.to_le_bytes(), out)
}

/// Encode a [`DPP_ATTR_CHANNEL`] attribute.
pub fn encode_channel_attr(ch: DppChannel, out: &mut [u8]) -> Result<usize, DppError> {
    encode_attr(DPP_ATTR_CHANNEL, &[ch.operating_class, ch.channel], out)
}
