//! IEEE 802.11mc Public Action frame codec for FTM Request and FTM Action frames.
//!
//! All parsing is zero-panic and strictly bounds-checked. Malformed or
//! truncated frames return `Err(FtmError)`.

use crate::location::{
    MeasurementReportView, MeasurementRequestView, IE_ID_MEASUREMENT_REPORT,
    IE_ID_MEASUREMENT_REQUEST,
};
use crate::params::{FtmAzParams, FtmParameters, EXT_IE_AZ_RANGING_PARAMS, IE_ID_EXTENSION, IE_ID_FTM_PARAMETERS};
use crate::timestamp::{
    decode_ts48, encode_ts48, TimestampError, TIMESTAMP_ERROR_WIRE_LEN, TIMESTAMP_WIRE_LEN,
};
use crate::FtmError;

/// IEEE 802.11 Action Category: Public Action.
pub const ACTION_CATEGORY_PUBLIC: u8 = 0x04;

/// Public Action value: Fine Timing Measurement Request (IEEE 802.11mc §9.6.8.32).
pub const ACTION_FTM_REQUEST: u8 = 32;

/// Public Action value: Fine Timing Measurement (IEEE 802.11mc §9.6.8.33).
pub const ACTION_FTM: u8 = 33;

/// Fixed header length of an FTM Request Action frame body:
/// Category (1) + Action (1) + Trigger (1).
pub const FTM_REQUEST_FIXED_LEN: usize = 3;

/// Fixed header length of an FTM Action frame body:
/// Category (1) + Action (1) + DialogToken (1) + FollowUpDialogToken (1) +
/// ToD (6) + ToA (6) + ToD Error (2) + ToA Error (2).
pub const FTM_ACTION_FIXED_LEN: usize =
    2 + 2 + TIMESTAMP_WIRE_LEN * 2 + TIMESTAMP_ERROR_WIRE_LEN * 2;

/// Decoded Fine Timing Measurement Request frame (Action 32).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FtmRequestFrame<'a> {
    /// Trigger byte: `1` starts/requests FTM, `0` stops an active session.
    pub trigger: bool,
    /// Optional LCI Measurement Request IE view.
    pub lci_request: Option<MeasurementRequestView<'a>>,
    /// Optional Location Civic Measurement Request IE view.
    pub civic_request: Option<MeasurementRequestView<'a>>,
    /// Optional FTM Parameters IE (ID 206).
    pub params: Option<FtmParameters>,
    /// Optional IEEE 802.11az parameter hook (Extension IE 255 / 0x5A).
    pub az_params: Option<FtmAzParams>,
}

impl<'a> FtmRequestFrame<'a> {
    /// Parse an FTM Request Public Action frame body from `bytes`.
    pub fn decode(bytes: &'a [u8]) -> Result<Self, FtmError> {
        if bytes.len() < FTM_REQUEST_FIXED_LEN {
            return Err(FtmError::Truncated);
        }
        if bytes[0] != ACTION_CATEGORY_PUBLIC {
            return Err(FtmError::InvalidCategory(bytes[0]));
        }
        if bytes[1] != ACTION_FTM_REQUEST {
            return Err(FtmError::InvalidAction(bytes[1]));
        }
        let trigger_raw = bytes[2];
        if trigger_raw > 1 {
            return Err(FtmError::InvalidField("trigger"));
        }

        let mut frame = Self {
            trigger: trigger_raw == 1,
            lci_request: None,
            civic_request: None,
            params: None,
            az_params: None,
        };

        let mut cursor = FTM_REQUEST_FIXED_LEN;
        while cursor < bytes.len() {
            let rem = &bytes[cursor..];
            if rem.len() < 2 {
                return Err(FtmError::Truncated);
            }
            let ie_id = rem[0];
            let ie_len = rem[1] as usize;
            let total_ie = 2usize.checked_add(ie_len).ok_or(FtmError::Truncated)?;
            if rem.len() < total_ie {
                return Err(FtmError::Truncated);
            }
            let ie_slice = &rem[..total_ie];
            match ie_id {
                IE_ID_FTM_PARAMETERS => {
                    frame.params = Some(FtmParameters::decode_ie(ie_slice)?);
                }
                IE_ID_MEASUREMENT_REQUEST => {
                    let (req, _) = MeasurementRequestView::decode_ie(ie_slice)?;
                    match req.meas_type {
                        crate::location::MeasurementType::Lci => frame.lci_request = Some(req),
                        crate::location::MeasurementType::LocationCivic => {
                            frame.civic_request = Some(req)
                        }
                        crate::location::MeasurementType::Other(_) => {}
                    }
                }
                IE_ID_EXTENSION if ie_len >= 1 && rem[2] == EXT_IE_AZ_RANGING_PARAMS => {
                    frame.az_params = Some(FtmAzParams::decode_ext_ie(ie_slice)?);
                }
                _ => {
                    // Skip unrecognised IEs safely after bounds check.
                }
            }
            cursor += total_ie;
        }

        Ok(frame)
    }

    /// Encode this FTM Request Public Action frame body into `out`.
    pub fn encode(&self, out: &mut [u8]) -> Result<usize, FtmError> {
        if out.len() < FTM_REQUEST_FIXED_LEN {
            return Err(FtmError::BufferTooSmall {
                needed: FTM_REQUEST_FIXED_LEN,
                actual: out.len(),
            });
        }
        out[0] = ACTION_CATEGORY_PUBLIC;
        out[1] = ACTION_FTM_REQUEST;
        out[2] = u8::from(self.trigger);
        let mut cursor = FTM_REQUEST_FIXED_LEN;

        if let Some(ref lci) = self.lci_request {
            cursor += lci.encode_ie(&mut out[cursor..])?;
        }
        if let Some(ref civic) = self.civic_request {
            cursor += civic.encode_ie(&mut out[cursor..])?;
        }
        if let Some(params) = self.params {
            cursor += params.encode_ie(&mut out[cursor..])?;
        }
        if let Some(az) = self.az_params {
            cursor += az.encode_ext_ie(&mut out[cursor..])?;
        }
        Ok(cursor)
    }
}

/// Decoded Fine Timing Measurement Action frame (Action 33).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FtmActionFrame<'a> {
    /// Dialog token for the current measurement exchange (`0` marks final frame).
    pub dialog_token: u8,
    /// Follow-up dialog token identifying which previous frame `t1`/`t4` belong to.
    pub follow_up_dialog_token: u8,
    /// Time of Departure `t1` (48-bit, units of 0.1 ns).
    pub tod_t1: u64,
    /// Time of Arrival `t4` (48-bit, units of 0.1 ns).
    pub toa_t4: u64,
    /// ToD error field for `t1`.
    pub tod_error: TimestampError,
    /// ToA error field for `t4`.
    pub toa_error: TimestampError,
    /// Optional LCI Measurement Report IE view.
    pub lci_report: Option<MeasurementReportView<'a>>,
    /// Optional Location Civic Measurement Report IE view.
    pub civic_report: Option<MeasurementReportView<'a>>,
    /// Optional FTM Parameters IE (ID 206).
    pub params: Option<FtmParameters>,
    /// Optional IEEE 802.11az parameter hook (Extension IE 255 / 0x5A).
    pub az_params: Option<FtmAzParams>,
}

impl<'a> FtmActionFrame<'a> {
    /// Parse an FTM Public Action frame body from `bytes`.
    pub fn decode(bytes: &'a [u8]) -> Result<Self, FtmError> {
        if bytes.len() < FTM_ACTION_FIXED_LEN {
            return Err(FtmError::Truncated);
        }
        if bytes[0] != ACTION_CATEGORY_PUBLIC {
            return Err(FtmError::InvalidCategory(bytes[0]));
        }
        if bytes[1] != ACTION_FTM {
            return Err(FtmError::InvalidAction(bytes[1]));
        }

        let dialog_token = bytes[2];
        let follow_up_dialog_token = bytes[3];
        let tod_t1 = decode_ts48([bytes[4], bytes[5], bytes[6], bytes[7], bytes[8], bytes[9]]);
        let toa_t4 = decode_ts48([
            bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15],
        ]);
        let tod_error = TimestampError::from_le_bytes([bytes[16], bytes[17]]);
        let toa_error = TimestampError::from_le_bytes([bytes[18], bytes[19]]);

        let mut frame = Self {
            dialog_token,
            follow_up_dialog_token,
            tod_t1,
            toa_t4,
            tod_error,
            toa_error,
            lci_report: None,
            civic_report: None,
            params: None,
            az_params: None,
        };

        let mut cursor = FTM_ACTION_FIXED_LEN;
        while cursor < bytes.len() {
            let rem = &bytes[cursor..];
            if rem.len() < 2 {
                return Err(FtmError::Truncated);
            }
            let ie_id = rem[0];
            let ie_len = rem[1] as usize;
            let total_ie = 2usize.checked_add(ie_len).ok_or(FtmError::Truncated)?;
            if rem.len() < total_ie {
                return Err(FtmError::Truncated);
            }
            let ie_slice = &rem[..total_ie];
            match ie_id {
                IE_ID_FTM_PARAMETERS => {
                    frame.params = Some(FtmParameters::decode_ie(ie_slice)?);
                }
                IE_ID_MEASUREMENT_REPORT => {
                    let (rep, _) = MeasurementReportView::decode_ie(ie_slice)?;
                    match rep.meas_type {
                        crate::location::MeasurementType::Lci => frame.lci_report = Some(rep),
                        crate::location::MeasurementType::LocationCivic => {
                            frame.civic_report = Some(rep)
                        }
                        crate::location::MeasurementType::Other(_) => {}
                    }
                }
                IE_ID_EXTENSION if ie_len >= 1 && rem[2] == EXT_IE_AZ_RANGING_PARAMS => {
                    frame.az_params = Some(FtmAzParams::decode_ext_ie(ie_slice)?);
                }
                _ => {
                    // Skip unrecognised IEs safely after bounds check.
                }
            }
            cursor += total_ie;
        }

        Ok(frame)
    }

    /// Encode this FTM Public Action frame body into `out`.
    pub fn encode(&self, out: &mut [u8]) -> Result<usize, FtmError> {
        if out.len() < FTM_ACTION_FIXED_LEN {
            return Err(FtmError::BufferTooSmall {
                needed: FTM_ACTION_FIXED_LEN,
                actual: out.len(),
            });
        }
        out[0] = ACTION_CATEGORY_PUBLIC;
        out[1] = ACTION_FTM;
        out[2] = self.dialog_token;
        out[3] = self.follow_up_dialog_token;
        let t1 = encode_ts48(self.tod_t1);
        let t4 = encode_ts48(self.toa_t4);
        out[4..10].copy_from_slice(&t1);
        out[10..16].copy_from_slice(&t4);
        out[16..18].copy_from_slice(&self.tod_error.to_le_bytes());
        out[18..20].copy_from_slice(&self.toa_error.to_le_bytes());
        let mut cursor = FTM_ACTION_FIXED_LEN;

        if let Some(ref lci) = self.lci_report {
            cursor += lci.encode_ie(&mut out[cursor..])?;
        }
        if let Some(ref civic) = self.civic_report {
            cursor += civic.encode_ie(&mut out[cursor..])?;
        }
        if let Some(params) = self.params {
            cursor += params.encode_ie(&mut out[cursor..])?;
        }
        if let Some(az) = self.az_params {
            cursor += az.encode_ext_ie(&mut out[cursor..])?;
        }
        Ok(cursor)
    }
}

/// Convenience decoder dispatching either FTM Request (32) or FTM Action (33).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FtmFrame<'a> {
    /// FTM Request frame (Action 32).
    Request(FtmRequestFrame<'a>),
    /// FTM Measurement frame (Action 33).
    Action(FtmActionFrame<'a>),
}

impl<'a> FtmFrame<'a> {
    /// Decode any supported FTM Public Action frame body.
    pub fn decode(bytes: &'a [u8]) -> Result<Self, FtmError> {
        if bytes.len() < 2 {
            return Err(FtmError::Truncated);
        }
        if bytes[0] != ACTION_CATEGORY_PUBLIC {
            return Err(FtmError::InvalidCategory(bytes[0]));
        }
        match bytes[1] {
            ACTION_FTM_REQUEST => FtmRequestFrame::decode(bytes).map(Self::Request),
            ACTION_FTM => FtmActionFrame::decode(bytes).map(Self::Action),
            other => Err(FtmError::InvalidAction(other)),
        }
    }
}
