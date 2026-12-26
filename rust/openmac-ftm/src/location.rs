//! Measurement Request / Report IEs and LCI / Location Civic TLV parsing.
//!
//! Covers IEEE 802.11mc Measurement Request (IE 38) and Measurement Report
//! (IE 39) envelopes carrying Location Configuration Information (LCI, type 8)
//! and Location Civic (type 11) payloads, with zero-panic TLV subelement
//! iteration.

use crate::FtmError;

/// Element ID for Measurement Request IE.
pub const IE_ID_MEASUREMENT_REQUEST: u8 = 38;

/// Element ID for Measurement Report IE.
pub const IE_ID_MEASUREMENT_REPORT: u8 = 39;

/// Measurement Type for Location Configuration Information (LCI).
pub const MEAS_TYPE_LCI: u8 = 8;

/// Measurement Type for Location Civic.
pub const MEAS_TYPE_LOCATION_CIVIC: u8 = 11;

/// Minimum payload length of a Measurement Request or Report IE (token + mode + type).
pub const MEAS_IE_HEADER_LEN: usize = 3;

/// Fixed length of an RFC 6225 / IEEE 802.11mc LCI report subelement body.
pub const LCI_BODY_LEN: usize = 16;

/// LCI subelement ID for the core LCI data.
pub const LCI_SUBELEM_LCI: u8 = 0;

/// LCI subelement ID for Z-axis / floor info.
pub const LCI_SUBELEM_Z: u8 = 4;

/// LCI subelement ID for usage rules/policy.
pub const LCI_SUBELEM_USAGE_RULES: u8 = 6;

/// Civic subelement ID for the civic address payload.
pub const CIVIC_SUBELEM_ADDRESS: u8 = 0;

/// Known Measurement Request / Report types relevant to FTM.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MeasurementType {
    /// Location Configuration Information (type 8).
    Lci,
    /// Location Civic (type 11).
    LocationCivic,
    /// Any other IEEE 802.11 measurement type.
    Other(u8),
}

impl MeasurementType {
    /// Convert from the wire byte.
    #[inline]
    pub const fn from_byte(b: u8) -> Self {
        match b {
            MEAS_TYPE_LCI => Self::Lci,
            MEAS_TYPE_LOCATION_CIVIC => Self::LocationCivic,
            other => Self::Other(other),
        }
    }

    /// Convert to the wire byte.
    #[inline]
    pub const fn to_byte(self) -> u8 {
        match self {
            Self::Lci => MEAS_TYPE_LCI,
            Self::LocationCivic => MEAS_TYPE_LOCATION_CIVIC,
            Self::Other(v) => v,
        }
    }
}

/// Zero-copy TLV subelement `(id, value)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Tlv<'a> {
    /// Subelement ID byte.
    pub id: u8,
    /// Subelement payload slice.
    pub value: &'a [u8],
}

/// Zero-panic iterator over `(id: u8, len: u8, value: [u8; len])` subelement TLVs.
#[derive(Clone, Debug)]
pub struct TlvIter<'a> {
    rest: &'a [u8],
    failed: bool,
}

impl<'a> TlvIter<'a> {
    /// Create a new iterator over a TLV byte slice.
    #[inline]
    pub const fn new(bytes: &'a [u8]) -> Self {
        Self {
            rest: bytes,
            failed: false,
        }
    }

    /// Remaining unparsed bytes.
    #[inline]
    pub const fn remaining(&self) -> &'a [u8] {
        self.rest
    }

    /// Parse the next TLV, returning `Ok(None)` at clean EOF or `Err(Truncated)`
    /// if a trailing header or payload is cut short.
    pub fn next_tlv(&mut self) -> Result<Option<Tlv<'a>>, FtmError> {
        if self.failed {
            return Err(FtmError::Truncated);
        }
        if self.rest.is_empty() {
            return Ok(None);
        }
        if self.rest.len() < 2 {
            self.failed = true;
            return Err(FtmError::Truncated);
        }
        let id = self.rest[0];
        let len = self.rest[1] as usize;
        let payload = &self.rest[2..];
        if payload.len() < len {
            self.failed = true;
            return Err(FtmError::Truncated);
        }
        let (value, tail) = payload.split_at(len);
        self.rest = tail;
        Ok(Some(Tlv { id, value }))
    }
}

impl<'a> Iterator for TlvIter<'a> {
    type Item = Result<Tlv<'a>, FtmError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.failed {
            return None;
        }
        match self.next_tlv() {
            Ok(Some(tlv)) => Some(Ok(tlv)),
            Ok(None) => None,
            Err(e) => {
                // Ensure subsequent calls terminate cleanly instead of looping.
                self.rest = &[];
                Some(Err(e))
            }
        }
    }
}

/// Decoded Measurement Request IE (Element ID 38).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MeasurementRequestView<'a> {
    /// Measurement token.
    pub token: u8,
    /// Measurement request mode bitfield.
    pub mode: u8,
    /// Measurement type (`Lci`, `LocationCivic`, or `Other`).
    pub meas_type: MeasurementType,
    /// Raw subelements / request body following the 3-byte header.
    pub body: &'a [u8],
}

impl<'a> MeasurementRequestView<'a> {
    /// Parse a full Measurement Request IE starting at Element ID (`38`).
    pub fn decode_ie(bytes: &'a [u8]) -> Result<(Self, usize), FtmError> {
        let (token, mode, meas_type, body, consumed) =
            decode_meas_ie(bytes, IE_ID_MEASUREMENT_REQUEST)?;
        Ok((
            Self {
                token,
                mode,
                meas_type,
                body,
            },
            consumed,
        ))
    }

    /// Encode this Measurement Request IE into `out`.
    pub fn encode_ie(&self, out: &mut [u8]) -> Result<usize, FtmError> {
        encode_meas_ie(
            IE_ID_MEASUREMENT_REQUEST,
            self.token,
            self.mode,
            self.meas_type,
            self.body,
            out,
        )
    }

    /// Iterate over subelement TLVs in the request body.
    #[inline]
    pub const fn tlvs(&self) -> TlvIter<'a> {
        TlvIter::new(self.body)
    }
}

/// Decoded Measurement Report IE (Element ID 39).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MeasurementReportView<'a> {
    /// Measurement token matching the request.
    pub token: u8,
    /// Measurement report mode bitfield (bits: Late, Incapable, Refused).
    pub mode: u8,
    /// Measurement type (`Lci`, `LocationCivic`, or `Other`).
    pub meas_type: MeasurementType,
    /// Raw subelements / report body following the 3-byte header.
    pub body: &'a [u8],
}

impl<'a> MeasurementReportView<'a> {
    /// Parse a full Measurement Report IE starting at Element ID (`39`).
    pub fn decode_ie(bytes: &'a [u8]) -> Result<(Self, usize), FtmError> {
        let (token, mode, meas_type, body, consumed) =
            decode_meas_ie(bytes, IE_ID_MEASUREMENT_REPORT)?;
        Ok((
            Self {
                token,
                mode,
                meas_type,
                body,
            },
            consumed,
        ))
    }

    /// Encode this Measurement Report IE into `out`.
    pub fn encode_ie(&self, out: &mut [u8]) -> Result<usize, FtmError> {
        encode_meas_ie(
            IE_ID_MEASUREMENT_REPORT,
            self.token,
            self.mode,
            self.meas_type,
            self.body,
            out,
        )
    }

    /// Iterate over subelement TLVs in the report body.
    #[inline]
    pub const fn tlvs(&self) -> TlvIter<'a> {
        TlvIter::new(self.body)
    }

    /// Extract the 16-byte raw LCI subelement if this is an LCI report.
    pub fn lci_report(&self) -> Result<Option<LciReport<'a>>, FtmError> {
        if self.meas_type != MeasurementType::Lci {
            return Ok(None);
        }
        let mut lci_bytes = None;
        let mut z_subelem = None;
        let mut usage_rules = None;
        let mut iter = self.tlvs();
        while let Some(tlv) = iter.next_tlv()? {
            match tlv.id {
                LCI_SUBELEM_LCI => {
                    if tlv.value.len() != LCI_BODY_LEN {
                        return Err(FtmError::InvalidLength {
                            expected: LCI_BODY_LEN,
                            actual: tlv.value.len(),
                        });
                    }
                    let mut buf = [0u8; LCI_BODY_LEN];
                    buf.copy_from_slice(tlv.value);
                    lci_bytes = Some(buf);
                }
                LCI_SUBELEM_Z => z_subelem = Some(tlv.value),
                LCI_SUBELEM_USAGE_RULES => usage_rules = Some(tlv.value),
                _ => {}
            }
        }
        Ok(lci_bytes.map(|raw| LciReport {
            raw,
            z_subelem,
            usage_rules,
        }))
    }

    /// Extract the Location Civic address subelement if this is a Civic report.
    pub fn civic_report(&self) -> Result<Option<CivicReport<'a>>, FtmError> {
        if self.meas_type != MeasurementType::LocationCivic {
            return Ok(None);
        }
        let mut iter = self.tlvs();
        while let Some(tlv) = iter.next_tlv()? {
            if tlv.id == CIVIC_SUBELEM_ADDRESS {
                return CivicReport::parse(tlv.value).map(Some);
            }
        }
        Ok(None)
    }
}

/// Parsed LCI report container (RFC 6225 16-byte LCI + optional subelements).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LciReport<'a> {
    /// Raw 16-byte LCI subelement payload (lat/lon/alt + uncertainties + datum).
    pub raw: [u8; LCI_BODY_LEN],
    /// Optional Z-axis / floor subelement bytes.
    pub z_subelem: Option<&'a [u8]>,
    /// Optional usage rules/policy subelement bytes.
    pub usage_rules: Option<&'a [u8]>,
}

/// Parsed RFC 4776 / IEEE 802.11mc Location Civic address subelement.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CivicReport<'a> {
    /// Two-byte ISO 3166-1 alpha-2 country code.
    pub country_code: [u8; 2],
    /// Remaining CAtype/CAlength/CAvalue TLV entries.
    pub elements_raw: &'a [u8],
}

impl<'a> CivicReport<'a> {
    /// Parse a civic address subelement value (minimum 2-byte country code).
    pub fn parse(value: &'a [u8]) -> Result<Self, FtmError> {
        if value.len() < 2 {
            return Err(FtmError::Truncated);
        }
        Ok(Self {
            country_code: [value[0], value[1]],
            elements_raw: &value[2..],
        })
    }

    /// Iterate over civic address CA-type TLVs.
    #[inline]
    pub const fn ca_elements(&self) -> TlvIter<'a> {
        TlvIter::new(self.elements_raw)
    }
}

/// Encode a single `(id, len, value)` subelement TLV into `out`.
pub fn encode_tlv(id: u8, value: &[u8], out: &mut [u8]) -> Result<usize, FtmError> {
    if value.len() > u8::MAX as usize {
        return Err(FtmError::InvalidLength {
            expected: u8::MAX as usize,
            actual: value.len(),
        });
    }
    let total = 2 + value.len();
    if out.len() < total {
        return Err(FtmError::BufferTooSmall {
            needed: total,
            actual: out.len(),
        });
    }
    out[0] = id;
    out[1] = value.len() as u8;
    out[2..total].copy_from_slice(value);
    Ok(total)
}

fn decode_meas_ie(
    bytes: &[u8],
    expected_id: u8,
) -> Result<(u8, u8, MeasurementType, &[u8], usize), FtmError> {
    if bytes.len() < 2 {
        return Err(FtmError::Truncated);
    }
    if bytes[0] != expected_id {
        return Err(FtmError::InvalidElementId {
            expected: expected_id,
            actual: bytes[0],
        });
    }
    let len = bytes[1] as usize;
    if len < MEAS_IE_HEADER_LEN {
        return Err(FtmError::InvalidLength {
            expected: MEAS_IE_HEADER_LEN,
            actual: len,
        });
    }
    let total = 2 + len;
    if bytes.len() < total {
        return Err(FtmError::Truncated);
    }
    let token = bytes[2];
    let mode = bytes[3];
    let meas_type = MeasurementType::from_byte(bytes[4]);
    let body = &bytes[5..total];
    Ok((token, mode, meas_type, body, total))
}

fn encode_meas_ie(
    id: u8,
    token: u8,
    mode: u8,
    meas_type: MeasurementType,
    body: &[u8],
    out: &mut [u8],
) -> Result<usize, FtmError> {
    let ie_len = MEAS_IE_HEADER_LEN
        .checked_add(body.len())
        .ok_or(FtmError::InvalidLength {
            expected: u8::MAX as usize,
            actual: usize::MAX,
        })?;
    if ie_len > u8::MAX as usize {
        return Err(FtmError::InvalidLength {
            expected: u8::MAX as usize,
            actual: ie_len,
        });
    }
    let total = 2 + ie_len;
    if out.len() < total {
        return Err(FtmError::BufferTooSmall {
            needed: total,
            actual: out.len(),
        });
    }
    out[0] = id;
    out[1] = ie_len as u8;
    out[2] = token;
    out[3] = mode;
    out[4] = meas_type.to_byte();
    out[5..total].copy_from_slice(body);
    Ok(total)
}
