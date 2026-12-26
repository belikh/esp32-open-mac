//! FTM Parameters Information Element (ID 206) and IEEE 802.11az parameter hooks.

use crate::FtmError;

/// IEEE 802.11 Information Element ID for Fine Timing Measurement Parameters.
pub const IE_ID_FTM_PARAMETERS: u8 = 206;

/// Payload length (excluding IE ID and Length bytes) of the FTM Parameters IE.
pub const FTM_PARAMS_IE_LEN: usize = 9;

/// Total wire length of the FTM Parameters IE including ID and Length bytes.
pub const FTM_PARAMS_IE_WIRE_LEN: usize = 2 + FTM_PARAMS_IE_LEN;

/// IEEE 802.11 Extension Element ID placeholder for 802.11az Ranging Parameters.
pub const IE_ID_EXTENSION: u8 = 255;

/// Extension element sub-ID for 802.11az / NGP ranging parameters hook.
pub const EXT_IE_AZ_RANGING_PARAMS: u8 = 0x5A;

/// Wire length of the 802.11az parameter hook payload (excluding IE header).
pub const AZ_PARAMS_PAYLOAD_LEN: usize = 6;

/// Status Indication field in the FTM Parameters IE (bits `0..=1` of byte 0).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(u8)]
pub enum FtmStatus {
    /// Reserved (value 0).
    #[default]
    Reserved = 0,
    /// Request accepted / successful (value 1).
    Successful = 1,
    /// Responder is incapable of fulfilling the request (value 2).
    RequestIncapable = 2,
    /// Request failed (value 3).
    RequestFailed = 3,
}

impl FtmStatus {
    /// Decode from the 2-bit wire field.
    #[inline]
    pub const fn from_bits(bits: u8) -> Self {
        match bits & 0x03 {
            1 => Self::Successful,
            2 => Self::RequestIncapable,
            3 => Self::RequestFailed,
            _ => Self::Reserved,
        }
    }
}

/// Burst Duration encoding (IEEE 802.11mc Table 9-257).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(u8)]
pub enum BurstDuration {
    /// 250 microseconds.
    Us250 = 2,
    /// 500 microseconds.
    Us500 = 3,
    /// 1 millisecond.
    Ms1 = 4,
    /// 2 milliseconds.
    Ms2 = 5,
    /// 4 milliseconds.
    Ms4 = 6,
    /// 8 milliseconds.
    Ms8 = 7,
    /// 16 milliseconds.
    Ms16 = 8,
    /// 32 milliseconds.
    Ms32 = 9,
    /// 64 milliseconds.
    Ms64 = 10,
    /// 128 milliseconds.
    Ms128 = 11,
    /// No preference (value 15).
    #[default]
    NoPreference = 15,
}

impl BurstDuration {
    /// Decode from the 4-bit wire field. Unknown/reserved codes map to an error.
    #[inline]
    pub const fn from_bits(bits: u8) -> Result<Self, FtmError> {
        match bits & 0x0F {
            2 => Ok(Self::Us250),
            3 => Ok(Self::Us500),
            4 => Ok(Self::Ms1),
            5 => Ok(Self::Ms2),
            6 => Ok(Self::Ms4),
            7 => Ok(Self::Ms8),
            8 => Ok(Self::Ms16),
            9 => Ok(Self::Ms32),
            10 => Ok(Self::Ms64),
            11 => Ok(Self::Ms128),
            15 => Ok(Self::NoPreference),
            _ => Err(FtmError::InvalidField("burst_duration")),
        }
    }

    /// Return the duration in microseconds, or `None` for `NoPreference`.
    #[inline]
    pub const fn as_micros(self) -> Option<u32> {
        match self {
            Self::Us250 => Some(250),
            Self::Us500 => Some(500),
            Self::Ms1 => Some(1_000),
            Self::Ms2 => Some(2_000),
            Self::Ms4 => Some(4_000),
            Self::Ms8 => Some(8_000),
            Self::Ms16 => Some(16_000),
            Self::Ms32 => Some(32_000),
            Self::Ms64 => Some(64_000),
            Self::Ms128 => Some(128_000),
            Self::NoPreference => None,
        }
    }
}

/// Format and Bandwidth encoding (IEEE 802.11mc Table 9-258, 6-bit field).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(u8)]
pub enum FormatAndBandwidth {
    /// No preference (value 0).
    #[default]
    NoPreference = 0,
    /// Non-HT 5 MHz (value 4).
    NonHt5Mhz = 4,
    /// Non-HT 10 MHz (value 6).
    NonHt10Mhz = 6,
    /// Non-HT 20 MHz (value 8).
    NonHt20Mhz = 8,
    /// HT Mixed 20 MHz (value 9).
    Ht20Mhz = 9,
    /// VHT 20 MHz (value 10).
    Vht20Mhz = 10,
    /// HT Mixed 40 MHz (value 11).
    Ht40Mhz = 11,
    /// VHT 40 MHz (value 12).
    Vht40Mhz = 12,
    /// VHT 80 MHz (value 13).
    Vht80Mhz = 13,
    /// VHT 80+80 MHz (value 14).
    Vht80Plus80Mhz = 14,
    /// VHT 160 MHz (value 15).
    Vht160Mhz = 15,
    /// Reserved / unknown 6-bit code preserved as raw value.
    Unknown(u8),
}

impl FormatAndBandwidth {
    /// Decode from the 6-bit wire field.
    #[inline]
    pub const fn from_bits(bits: u8) -> Self {
        match bits & 0x3F {
            0 => Self::NoPreference,
            4 => Self::NonHt5Mhz,
            6 => Self::NonHt10Mhz,
            8 => Self::NonHt20Mhz,
            9 => Self::Ht20Mhz,
            10 => Self::Vht20Mhz,
            11 => Self::Ht40Mhz,
            12 => Self::Vht40Mhz,
            13 => Self::Vht80Mhz,
            14 => Self::Vht80Plus80Mhz,
            15 => Self::Vht160Mhz,
            other => Self::Unknown(other),
        }
    }

    /// Encode into the 6-bit wire field.
    #[inline]
    pub const fn to_bits(self) -> u8 {
        match self {
            Self::NoPreference => 0,
            Self::NonHt5Mhz => 4,
            Self::NonHt10Mhz => 6,
            Self::NonHt20Mhz => 8,
            Self::Ht20Mhz => 9,
            Self::Vht20Mhz => 10,
            Self::Ht40Mhz => 11,
            Self::Vht40Mhz => 12,
            Self::Vht80Mhz => 13,
            Self::Vht80Plus80Mhz => 14,
            Self::Vht160Mhz => 15,
            Self::Unknown(v) => v & 0x3F,
        }
    }

    /// Nominal channel bandwidth in MHz, if known.
    #[inline]
    pub const fn bandwidth_mhz(self) -> Option<u16> {
        match self {
            Self::NonHt5Mhz => Some(5),
            Self::NonHt10Mhz => Some(10),
            Self::NonHt20Mhz | Self::Ht20Mhz | Self::Vht20Mhz => Some(20),
            Self::Ht40Mhz | Self::Vht40Mhz => Some(40),
            Self::Vht80Mhz => Some(80),
            Self::Vht80Plus80Mhz | Self::Vht160Mhz => Some(160),
            Self::NoPreference | Self::Unknown(_) => None,
        }
    }
}

/// Decoded IEEE 802.11mc Fine Timing Measurement Parameters IE (ID 206).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FtmParameters {
    /// Request/response status indication.
    pub status: FtmStatus,
    /// Status value field (5 bits; e.g. retry delay or failure reason).
    pub status_value: u8,
    /// Exponent for number of bursts (`num_bursts = 1 << exp`; `15` = no preference).
    pub num_bursts_exp: u8,
    /// Duration of each burst instance.
    pub burst_duration: BurstDuration,
    /// Minimum time between consecutive FTM frames in units of 100 µs.
    pub min_delta_ftm_100us: u8,
    /// Partial TSF timer value (bits `10..=25` of TSF, in 1024 µs units).
    pub partial_tsf_timer: u16,
    /// Initiator has no preference for Partial TSF timer.
    pub partial_tsf_no_pref: bool,
    /// Responder supports ASAP (As Soon As Possible) ranging.
    pub asap_capable: bool,
    /// Initiator requests ASAP ranging (first burst starts immediately).
    pub asap: bool,
    /// Number of FTM frames per burst (`0` = no preference, `2..=31`).
    pub ftms_per_burst: u8,
    /// Requested/selected PHY format and bandwidth.
    pub format_and_bw: FormatAndBandwidth,
    /// Interval between consecutive bursts in units of 100 ms.
    pub burst_period_100ms: u16,
}

impl Default for FtmParameters {
    fn default() -> Self {
        Self {
            status: FtmStatus::Successful,
            status_value: 0,
            num_bursts_exp: 0, // 1 burst
            burst_duration: BurstDuration::Ms16,
            min_delta_ftm_100us: 10, // 1 ms
            partial_tsf_timer: 0,
            partial_tsf_no_pref: true,
            asap_capable: true,
            asap: true,
            ftms_per_burst: 8,
            format_and_bw: FormatAndBandwidth::Ht20Mhz,
            burst_period_100ms: 0,
        }
    }
}

impl FtmParameters {
    /// Return the resolved number of burst instances, or `None` for no preference (`15`).
    #[inline]
    pub const fn num_bursts(&self) -> Option<u16> {
        if self.num_bursts_exp >= 15 {
            None
        } else {
            Some(1u16 << (self.num_bursts_exp & 0x0F))
        }
    }

    /// Encode the 9-byte IE payload (without ID/Length header).
    pub fn encode_payload(&self, out: &mut [u8]) -> Result<usize, FtmError> {
        if out.len() < FTM_PARAMS_IE_LEN {
            return Err(FtmError::BufferTooSmall {
                needed: FTM_PARAMS_IE_LEN,
                actual: out.len(),
            });
        }
        let b0 = (self.status as u8 & 0x03) | ((self.status_value & 0x1F) << 2);
        let b1 = (self.num_bursts_exp & 0x0F) | ((self.burst_duration as u8 & 0x0F) << 4);
        let b2 = self.min_delta_ftm_100us;
        let tsf = self.partial_tsf_timer.to_le_bytes();
        let b5 = (self.partial_tsf_no_pref as u8)
            | ((self.asap_capable as u8) << 1)
            | ((self.asap as u8) << 2)
            | ((self.ftms_per_burst & 0x1F) << 3);
        let b6 = (self.format_and_bw.to_bits() & 0x3F) << 2;
        let bp = self.burst_period_100ms.to_le_bytes();

        out[0] = b0;
        out[1] = b1;
        out[2] = b2;
        out[3] = tsf[0];
        out[4] = tsf[1];
        out[5] = b5;
        out[6] = b6;
        out[7] = bp[0];
        out[8] = bp[1];
        Ok(FTM_PARAMS_IE_LEN)
    }

    /// Encode the full IE including Element ID (`206`) and Length (`9`).
    pub fn encode_ie(&self, out: &mut [u8]) -> Result<usize, FtmError> {
        if out.len() < FTM_PARAMS_IE_WIRE_LEN {
            return Err(FtmError::BufferTooSmall {
                needed: FTM_PARAMS_IE_WIRE_LEN,
                actual: out.len(),
            });
        }
        out[0] = IE_ID_FTM_PARAMETERS;
        out[1] = FTM_PARAMS_IE_LEN as u8;
        self.encode_payload(&mut out[2..])?;
        Ok(FTM_PARAMS_IE_WIRE_LEN)
    }

    /// Decode from a 9-byte IE payload (without ID/Length header).
    pub fn decode_payload(payload: &[u8]) -> Result<Self, FtmError> {
        if payload.len() < FTM_PARAMS_IE_LEN {
            return Err(FtmError::Truncated);
        }
        let b0 = payload[0];
        let b1 = payload[1];
        let b2 = payload[2];
        let partial_tsf_timer = u16::from_le_bytes([payload[3], payload[4]]);
        let b5 = payload[5];
        let b6 = payload[6];
        let burst_period_100ms = u16::from_le_bytes([payload[7], payload[8]]);

        let burst_duration = BurstDuration::from_bits(b1 >> 4)?;
        let ftms_per_burst = (b5 >> 3) & 0x1F;
        if ftms_per_burst == 1 {
            return Err(FtmError::InvalidField("ftms_per_burst"));
        }

        Ok(Self {
            status: FtmStatus::from_bits(b0),
            status_value: (b0 >> 2) & 0x1F,
            num_bursts_exp: b1 & 0x0F,
            burst_duration,
            min_delta_ftm_100us: b2,
            partial_tsf_timer,
            partial_tsf_no_pref: (b5 & 0x01) != 0,
            asap_capable: (b5 & 0x02) != 0,
            asap: (b5 & 0x04) != 0,
            ftms_per_burst,
            format_and_bw: FormatAndBandwidth::from_bits(b6 >> 2),
            burst_period_100ms,
        })
    }

    /// Decode a full IE starting at Element ID (`206`).
    pub fn decode_ie(bytes: &[u8]) -> Result<Self, FtmError> {
        if bytes.len() < FTM_PARAMS_IE_WIRE_LEN {
            return Err(FtmError::Truncated);
        }
        if bytes[0] != IE_ID_FTM_PARAMETERS {
            return Err(FtmError::InvalidElementId {
                expected: IE_ID_FTM_PARAMETERS,
                actual: bytes[0],
            });
        }
        let len = bytes[1] as usize;
        if len < FTM_PARAMS_IE_LEN {
            return Err(FtmError::InvalidLength {
                expected: FTM_PARAMS_IE_LEN,
                actual: len,
            });
        }
        if bytes.len() < 2 + len {
            return Err(FtmError::Truncated);
        }
        Self::decode_payload(&bytes[2..2 + FTM_PARAMS_IE_LEN])
    }
}

/// IEEE 802.11az ranging negotiation mode hook.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(u8)]
pub enum AzRangingMode {
    /// Non-trigger-based (NTB) ranging between initiator and responder.
    #[default]
    NonTriggerBased = 0,
    /// Trigger-based (TB) multi-user ranging coordinated by the responder.
    TriggerBased = 1,
}

/// IEEE 802.11az HE/EHT ranging format and bandwidth hook.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(u8)]
pub enum AzFormatBandwidth {
    /// HE 20 MHz.
    #[default]
    He20Mhz = 0,
    /// HE 40 MHz.
    He40Mhz = 1,
    /// HE 80 MHz.
    He80Mhz = 2,
    /// HE 160 / 80+80 MHz.
    He160Mhz = 3,
    /// EHT 320 MHz (Wi-Fi 7 hook).
    Eht320Mhz = 4,
}

/// IEEE 802.11az (Next-Generation Positioning) parameter hook.
///
/// Captures the negotiated security, LTF, and HE/EHT ranging parameters so
/// higher layers can upgrade seamlessly from IEEE 802.11mc to 802.11az when
/// hardware supports HE/EHT ranging NDP frames.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FtmAzParams {
    /// Trigger-based or non-trigger-based ranging mode.
    pub mode: AzRangingMode,
    /// Enable protected FTM action frames (PASN / PMF).
    pub protected_ftm: bool,
    /// Enable secure LTF (Long Training Field) sequence randomisation.
    pub secure_ltf: bool,
    /// Immediate ranging measurement mode (I2R/R2I).
    pub immediate_ranging: bool,
    /// Number of I2R (Initiator-to-Responder) LTF repetitions.
    pub i2r_ltf_repetitions: u8,
    /// Number of R2I (Responder-to-Initiator) LTF repetitions.
    pub r2i_ltf_repetitions: u8,
    /// HE/EHT format and bandwidth selection.
    pub format_and_bw: AzFormatBandwidth,
    /// Maximum supported spatial streams (1..=8).
    pub max_spatial_streams: u8,
    /// Minimum time between measurement instances (units of 100 µs).
    pub min_time_between_measurements_100us: u16,
}

impl FtmAzParams {
    /// Encode the 802.11az parameter hook into a compact 6-byte payload.
    pub fn encode_payload(&self, out: &mut [u8]) -> Result<usize, FtmError> {
        if out.len() < AZ_PARAMS_PAYLOAD_LEN {
            return Err(FtmError::BufferTooSmall {
                needed: AZ_PARAMS_PAYLOAD_LEN,
                actual: out.len(),
            });
        }
        let flags = (self.mode as u8 & 0x01)
            | ((self.protected_ftm as u8) << 1)
            | ((self.secure_ltf as u8) << 2)
            | ((self.immediate_ranging as u8) << 3)
            | ((self.format_and_bw as u8 & 0x07) << 4);
        let reps = (self.i2r_ltf_repetitions & 0x0F) | ((self.r2i_ltf_repetitions & 0x0F) << 4);
        let nss = self.max_spatial_streams & 0x0F;
        let min_t = self.min_time_between_measurements_100us.to_le_bytes();

        out[0] = flags;
        out[1] = reps;
        out[2] = nss;
        out[3] = 0; // reserved
        out[4] = min_t[0];
        out[5] = min_t[1];
        Ok(AZ_PARAMS_PAYLOAD_LEN)
    }

    /// Decode the 802.11az parameter hook from a 6-byte payload.
    pub fn decode_payload(payload: &[u8]) -> Result<Self, FtmError> {
        if payload.len() < AZ_PARAMS_PAYLOAD_LEN {
            return Err(FtmError::Truncated);
        }
        let flags = payload[0];
        let mode = if (flags & 0x01) != 0 {
            AzRangingMode::TriggerBased
        } else {
            AzRangingMode::NonTriggerBased
        };
        let format_and_bw = match (flags >> 4) & 0x07 {
            0 => AzFormatBandwidth::He20Mhz,
            1 => AzFormatBandwidth::He40Mhz,
            2 => AzFormatBandwidth::He80Mhz,
            3 => AzFormatBandwidth::He160Mhz,
            4 => AzFormatBandwidth::Eht320Mhz,
            _ => return Err(FtmError::InvalidField("az_format_and_bw")),
        };
        let reps = payload[1];
        let min_t = u16::from_le_bytes([payload[4], payload[5]]);
        Ok(Self {
            mode,
            protected_ftm: (flags & 0x02) != 0,
            secure_ltf: (flags & 0x04) != 0,
            immediate_ranging: (flags & 0x08) != 0,
            i2r_ltf_repetitions: reps & 0x0F,
            r2i_ltf_repetitions: (reps >> 4) & 0x0F,
            format_and_bw,
            max_spatial_streams: payload[2] & 0x0F,
            min_time_between_measurements_100us: min_t,
        })
    }

    /// Encode as an IEEE 802.11 Extension IE (`255`, length `7`, ext-id `0x5A`).
    pub fn encode_ext_ie(&self, out: &mut [u8]) -> Result<usize, FtmError> {
        let total = 3 + AZ_PARAMS_PAYLOAD_LEN;
        if out.len() < total {
            return Err(FtmError::BufferTooSmall {
                needed: total,
                actual: out.len(),
            });
        }
        out[0] = IE_ID_EXTENSION;
        out[1] = (1 + AZ_PARAMS_PAYLOAD_LEN) as u8;
        out[2] = EXT_IE_AZ_RANGING_PARAMS;
        self.encode_payload(&mut out[3..])?;
        Ok(total)
    }

    /// Decode from an IEEE 802.11 Extension IE carrying `EXT_IE_AZ_RANGING_PARAMS`.
    pub fn decode_ext_ie(bytes: &[u8]) -> Result<Self, FtmError> {
        if bytes.len() < 3 {
            return Err(FtmError::Truncated);
        }
        if bytes[0] != IE_ID_EXTENSION {
            return Err(FtmError::InvalidElementId {
                expected: IE_ID_EXTENSION,
                actual: bytes[0],
            });
        }
        let len = bytes[1] as usize;
        if len < 1 + AZ_PARAMS_PAYLOAD_LEN {
            return Err(FtmError::InvalidLength {
                expected: 1 + AZ_PARAMS_PAYLOAD_LEN,
                actual: len,
            });
        }
        if bytes.len() < 2 + len {
            return Err(FtmError::Truncated);
        }
        if bytes[2] != EXT_IE_AZ_RANGING_PARAMS {
            return Err(FtmError::InvalidElementId {
                expected: EXT_IE_AZ_RANGING_PARAMS,
                actual: bytes[2],
            });
        }
        Self::decode_payload(&bytes[3..3 + AZ_PARAMS_PAYLOAD_LEN])
    }
}
