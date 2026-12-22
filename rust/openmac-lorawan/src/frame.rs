//! LoRaWAN 1.0.4 MHDR, FHDR, FPort and MAC command codecs.

use crate::LorawanError;

/// Maximum LoRaWAN PHYPayload length.
pub const MAX_PHY_LEN: usize = 255;
/// Maximum `FOpts` length in bytes.
pub const MAX_FOPTS_LEN: usize = 15;

/// Message type stored in `MHDR` bits `[7:5]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum MType {
    /// Join-request (uplink).
    JoinRequest = 0,
    /// Join-accept (downlink).
    JoinAccept = 1,
    /// Unconfirmed data up.
    UnconfirmedDataUp = 2,
    /// Unconfirmed data down.
    UnconfirmedDataDown = 3,
    /// Confirmed data up.
    ConfirmedDataUp = 4,
    /// Confirmed data down.
    ConfirmedDataDown = 5,
}

impl MType {
    /// Parses the 3-bit `MType` field.
    pub const fn from_bits(bits: u8) -> Result<Self, LorawanError> {
        match bits & 0x07 {
            0 => Ok(Self::JoinRequest),
            1 => Ok(Self::JoinAccept),
            2 => Ok(Self::UnconfirmedDataUp),
            3 => Ok(Self::UnconfirmedDataDown),
            4 => Ok(Self::ConfirmedDataUp),
            5 => Ok(Self::ConfirmedDataDown),
            other => Err(LorawanError::InvalidMType(other)),
        }
    }

    /// True for uplink message types.
    pub const fn is_uplink(self) -> bool {
        matches!(self, Self::JoinRequest | Self::UnconfirmedDataUp | Self::ConfirmedDataUp)
    }

    /// True for data message types.
    pub const fn is_data(self) -> bool {
        !matches!(self, Self::JoinRequest | Self::JoinAccept)
    }
}

/// Parses and validates an `MHDR` byte (`Major == 0` required).
pub fn parse_mhdr(b: u8) -> Result<MType, LorawanError> {
    let major = b & 0x03;
    if major != 0 {
        return Err(LorawanError::UnsupportedMajor(major));
    }
    MType::from_bits(b >> 5)
}

/// Encodes an `MHDR` byte (`Major = 0`).
pub const fn encode_mhdr(mtype: MType) -> u8 {
    (mtype as u8) << 5
}

/// `FCtrl` byte.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Fctrl {
    /// ADR bit (`0x80`).
    pub adr: bool,
    /// ADRACKReq (UL) or RFU (DL) (`0x40`).
    pub adr_ack_req: bool,
    /// ACK bit (`0x20`).
    pub ack: bool,
    /// ClassB (UL) or FPending (DL) (`0x10`).
    pub fpending_or_class_b: bool,
    /// `FOpts` byte length (`0..=15`).
    pub fopts_len: u8,
}

impl Fctrl {
    /// Parses a wire `FCtrl` byte.
    pub const fn from_byte(b: u8) -> Self {
        Self {
            adr: b & 0x80 != 0,
            adr_ack_req: b & 0x40 != 0,
            ack: b & 0x20 != 0,
            fpending_or_class_b: b & 0x10 != 0,
            fopts_len: b & 0x0F,
        }
    }

    /// Encodes `FCtrl` as a byte.
    pub const fn to_byte(self) -> u8 {
        ((self.adr as u8) << 7)
            | ((self.adr_ack_req as u8) << 6)
            | ((self.ack as u8) << 5)
            | ((self.fpending_or_class_b as u8) << 4)
            | (self.fopts_len & 0x0F)
    }
}

/// Parsed LoRaWAN data MACPayload (excluding the trailing 4-byte MIC).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DataFrame<'a> {
    /// Message type (data up/down).
    pub mtype: MType,
    /// Device address (little-endian on wire).
    pub dev_addr: u32,
    /// Frame control flags.
    pub fctrl: Fctrl,
    /// Lower 16 bits of the frame counter.
    pub fcnt16: u16,
    /// Piggybacked MAC commands.
    pub fopts: &'a [u8],
    /// Optional port (`0..=224`).
    pub fport: Option<u8>,
    /// Encrypted `FRMPayload`.
    pub frm_payload: &'a [u8],
}

impl<'a> DataFrame<'a> {
    /// Parses `msg` (PHYPayload without the 4-byte MIC).
    pub fn parse(msg: &'a [u8]) -> Result<Self, LorawanError> {
        if msg.len() < 8 {
            return Err(LorawanError::Truncated);
        }
        let mtype = parse_mhdr(msg[0])?;
        if !mtype.is_data() {
            return Err(LorawanError::InvalidMType(mtype as u8));
        }
        let dev_addr = u32::from_le_bytes([msg[1], msg[2], msg[3], msg[4]]);
        let fctrl = Fctrl::from_byte(msg[5]);
        let fcnt16 = u16::from_le_bytes([msg[6], msg[7]]);
        let flen = usize::from(fctrl.fopts_len);
        if flen > MAX_FOPTS_LEN {
            return Err(LorawanError::FOptsTooLong);
        }
        if msg.len() < 8 + flen {
            return Err(LorawanError::Truncated);
        }
        let fopts = &msg[8..8 + flen];
        let rest = &msg[8 + flen..];
        let (fport, frm_payload) = if rest.is_empty() {
            (None, &[][..])
        } else {
            let port = rest[0];
            if port > 224 {
                return Err(LorawanError::InvalidFPort(port));
            }
            if port == 0 && !fopts.is_empty() {
                return Err(LorawanError::FOptsWithPortZero);
            }
            (Some(port), &rest[1..])
        };
        Ok(Self {
            mtype,
            dev_addr,
            fctrl,
            fcnt16,
            fopts,
            fport,
            frm_payload,
        })
    }
}

/// Validates and serialises a data frame header + encrypted payload into `out`
/// (without MIC). Returns bytes written.
#[allow(clippy::too_many_arguments)]
pub fn encode_data_body(
    mtype: MType,
    dev_addr: u32,
    mut fctrl: Fctrl,
    fcnt16: u16,
    fopts: &[u8],
    fport: Option<u8>,
    frm_payload: &[u8],
    out: &mut [u8],
) -> Result<usize, LorawanError> {
    if !mtype.is_data() {
        return Err(LorawanError::InvalidMType(mtype as u8));
    }
    if fopts.len() > MAX_FOPTS_LEN {
        return Err(LorawanError::FOptsTooLong);
    }
    if let Some(p) = fport {
        if p > 224 {
            return Err(LorawanError::InvalidFPort(p));
        }
        if p == 0 && !fopts.is_empty() {
            return Err(LorawanError::FOptsWithPortZero);
        }
    } else if !frm_payload.is_empty() {
        return Err(LorawanError::InvalidArg);
    }
    let total = 8 + fopts.len() + usize::from(fport.is_some()) + frm_payload.len();
    if total + 4 > MAX_PHY_LEN || out.len() < total {
        return Err(LorawanError::BufferTooSmall);
    }
    fctrl.fopts_len = fopts.len() as u8;
    out[0] = encode_mhdr(mtype);
    out[1..5].copy_from_slice(&dev_addr.to_le_bytes());
    out[5] = fctrl.to_byte();
    out[6..8].copy_from_slice(&fcnt16.to_le_bytes());
    let mut pos = 8;
    out[pos..pos + fopts.len()].copy_from_slice(fopts);
    pos += fopts.len();
    if let Some(p) = fport {
        out[pos] = p;
        pos += 1;
    }
    out[pos..pos + frm_payload.len()].copy_from_slice(frm_payload);
    pos += frm_payload.len();
    Ok(pos)
}

/// LoRaWAN 1.0.4 MAC commands (core Class A set).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MacCommand {
    /// CID `0x02` (UL).
    LinkCheckReq,
    /// CID `0x02` (DL).
    LinkCheckAns {
        /// Demodulation margin in dB.
        margin: u8,
        /// Gateway count.
        gw_cnt: u8,
    },
    /// CID `0x03` (DL).
    LinkAdrReq {
        /// Data rate (upper nibble) and TX power (lower nibble).
        data_rate_tx_power: u8,
        /// 16-bit channel mask.
        ch_mask: u16,
        /// Redundancy byte (`ChMaskCntl` + `NbTrans`).
        redundancy: u8,
    },
    /// CID `0x03` (UL).
    LinkAdrAns {
        /// Bit 2 power ACK, bit 1 data-rate ACK, bit 0 channel-mask ACK.
        status: u8,
    },
    /// CID `0x04` (DL). Max duty cycle is `1 / 2^max_dcycle`.
    DutyCycleReq {
        /// Lower 4 bits (`0..=15`).
        max_dcycle: u8,
    },
    /// CID `0x04` (UL).
    DutyCycleAns,
    /// CID `0x05` (DL).
    RxParamSetupReq {
        /// `RX1DROffset` `[6:4]` and `RX2DataRate` `[3:0]`.
        dl_settings: u8,
        /// RX2 frequency in 100 Hz units.
        freq_100hz: u32,
    },
    /// CID `0x05` (UL).
    RxParamSetupAns {
        /// Bit 2 RX1DROffset ACK, bit 1 RX2DataRate ACK, bit 0 channel ACK.
        status: u8,
    },
    /// CID `0x06` (DL).
    DevStatusReq,
    /// CID `0x06` (UL).
    DevStatusAns {
        /// Battery level (`0` external, `1..=254` level, `255` unknown).
        battery: u8,
        /// Signed 6-bit SNR margin.
        margin: i8,
    },
    /// CID `0x07` (DL).
    NewChannelReq {
        /// Channel index.
        ch_index: u8,
        /// Frequency in 100 Hz units.
        freq_100hz: u32,
        /// MaxDR `[7:4]` and MinDR `[3:0]`.
        dr_range: u8,
    },
    /// CID `0x07` (UL).
    NewChannelAns {
        /// Bit 1 data-rate range OK, bit 0 channel freq OK.
        status: u8,
    },
    /// CID `0x08` (DL).
    RxTimingSetupReq {
        /// Lower 4 bits (`0` = 1 s, `1..=15` s).
        delay: u8,
    },
    /// CID `0x08` (UL).
    RxTimingSetupAns,
}

impl MacCommand {
    /// Decodes one downlink MAC command from `buf`, returning `(cmd, bytes_consumed)`.
    pub fn decode_downlink(buf: &[u8]) -> Result<(Self, usize), LorawanError> {
        let Some((&cid, rest)) = buf.split_first() else {
            return Err(LorawanError::Truncated);
        };
        match cid {
            0x02 => {
                if rest.len() < 2 {
                    return Err(LorawanError::Truncated);
                }
                Ok((
                    Self::LinkCheckAns {
                        margin: rest[0],
                        gw_cnt: rest[1],
                    },
                    3,
                ))
            }
            0x03 => {
                if rest.len() < 4 {
                    return Err(LorawanError::Truncated);
                }
                Ok((
                    Self::LinkAdrReq {
                        data_rate_tx_power: rest[0],
                        ch_mask: u16::from_le_bytes([rest[1], rest[2]]),
                        redundancy: rest[3],
                    },
                    5,
                ))
            }
            0x04 => {
                if rest.is_empty() {
                    return Err(LorawanError::Truncated);
                }
                Ok((
                    Self::DutyCycleReq {
                        max_dcycle: rest[0] & 0x0F,
                    },
                    2,
                ))
            }
            0x05 => {
                if rest.len() < 4 {
                    return Err(LorawanError::Truncated);
                }
                let freq = u32::from_le_bytes([rest[1], rest[2], rest[3], 0]);
                Ok((
                    Self::RxParamSetupReq {
                        dl_settings: rest[0],
                        freq_100hz: freq,
                    },
                    5,
                ))
            }
            0x06 => Ok((Self::DevStatusReq, 1)),
            0x07 => {
                if rest.len() < 5 {
                    return Err(LorawanError::Truncated);
                }
                let freq = u32::from_le_bytes([rest[1], rest[2], rest[3], 0]);
                Ok((
                    Self::NewChannelReq {
                        ch_index: rest[0],
                        freq_100hz: freq,
                        dr_range: rest[4],
                    },
                    6,
                ))
            }
            0x08 => {
                if rest.is_empty() {
                    return Err(LorawanError::Truncated);
                }
                Ok((
                    Self::RxTimingSetupReq {
                        delay: rest[0] & 0x0F,
                    },
                    2,
                ))
            }
            _ => Err(LorawanError::InvalidMacCommand),
        }
    }

    /// Encodes a MAC command into `out`, returning bytes written.
    pub fn encode(&self, out: &mut [u8]) -> Result<usize, LorawanError> {
        match *self {
            Self::LinkCheckReq => put(out, &[0x02]),
            Self::LinkCheckAns { margin, gw_cnt } => put(out, &[0x02, margin, gw_cnt]),
            Self::LinkAdrReq {
                data_rate_tx_power,
                ch_mask,
                redundancy,
            } => {
                let m = ch_mask.to_le_bytes();
                put(out, &[0x03, data_rate_tx_power, m[0], m[1], redundancy])
            }
            Self::LinkAdrAns { status } => put(out, &[0x03, status & 0x07]),
            Self::DutyCycleReq { max_dcycle } => put(out, &[0x04, max_dcycle & 0x0F]),
            Self::DutyCycleAns => put(out, &[0x04]),
            Self::RxParamSetupReq {
                dl_settings,
                freq_100hz,
            } => {
                let f = freq_100hz.to_le_bytes();
                put(out, &[0x05, dl_settings, f[0], f[1], f[2]])
            }
            Self::RxParamSetupAns { status } => put(out, &[0x05, status & 0x07]),
            Self::DevStatusReq => put(out, &[0x06]),
            Self::DevStatusAns { battery, margin } => {
                put(out, &[0x06, battery, (margin as u8) & 0x3F])
            }
            Self::NewChannelReq {
                ch_index,
                freq_100hz,
                dr_range,
            } => {
                let f = freq_100hz.to_le_bytes();
                put(out, &[0x07, ch_index, f[0], f[1], f[2], dr_range])
            }
            Self::NewChannelAns { status } => put(out, &[0x07, status & 0x03]),
            Self::RxTimingSetupReq { delay } => put(out, &[0x08, delay & 0x0F]),
            Self::RxTimingSetupAns => put(out, &[0x08]),
        }
    }
}

fn put(out: &mut [u8], src: &[u8]) -> Result<usize, LorawanError> {
    if out.len() < src.len() {
        return Err(LorawanError::BufferTooSmall);
    }
    out[..src.len()].copy_from_slice(src);
    Ok(src.len())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_fopts_with_port_zero_and_reserved_ports() {
        let mut buf = [0u8; 64];
        assert_eq!(
            encode_data_body(
                MType::UnconfirmedDataUp,
                0x0102_0304,
                Fctrl::default(),
                1,
                &[0x02],
                Some(0),
                &[0xAA],
                &mut buf
            ),
            Err(LorawanError::FOptsWithPortZero)
        );
        // Raw wire decode must also reject FOptsLen > 0 && FPort == 0.
        let raw = [0x40, 4, 3, 2, 1, 0x01, 1, 0, 0x02, 0x00, 0xAA];
        assert_eq!(DataFrame::parse(&raw), Err(LorawanError::FOptsWithPortZero));
        for port in [225u8, 240, 255] {
            let raw_p = [0x40, 4, 3, 2, 1, 0x00, 1, 0, port, 0xAA];
            assert_eq!(DataFrame::parse(&raw_p), Err(LorawanError::InvalidFPort(port)));
        }
    }

    #[test]
    fn mac_command_roundtrip() {
        let cmds = [
            MacCommand::LinkCheckAns { margin: 12, gw_cnt: 3 },
            MacCommand::LinkAdrReq {
                data_rate_tx_power: 0x50,
                ch_mask: 0x00FF,
                redundancy: 0x01,
            },
            MacCommand::DutyCycleReq { max_dcycle: 7 },
            MacCommand::RxParamSetupReq {
                dl_settings: 0x12,
                freq_100hz: 8_695_250,
            },
            MacCommand::DevStatusReq,
            MacCommand::NewChannelReq {
                ch_index: 3,
                freq_100hz: 8_671_000,
                dr_range: 0x50,
            },
            MacCommand::RxTimingSetupReq { delay: 2 },
        ];
        let mut buf = [0u8; 16];
        for c in cmds {
            let n = c.encode(&mut buf).unwrap();
            let (d, used) = MacCommand::decode_downlink(&buf[..n]).unwrap();
            assert_eq!(used, n);
            assert_eq!(d, c);
        }
    }
}
