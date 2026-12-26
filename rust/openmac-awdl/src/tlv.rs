//! Typed AWDL TLV payloads and encode/decode helpers.

use crate::frame::{TlvEncoder, TlvRef};
use crate::{AwdlError, AwdlVersion, MacAddr};

/// Maximum number of entries supported in a fixed-size [`ChannelSequence`].
pub const MAX_CHAN_SEQ_LEN: usize = 16;

/// Fixed wire size of [`SyncParams`].
pub const SYNC_PARAMS_LEN: usize = 27;
/// Fixed wire size of [`ElectionParams`] (v1).
pub const ELECTION_PARAMS_LEN: usize = 21;
/// Fixed wire size of [`ElectionParamsV2`].
pub const ELECTION_PARAMS_V2_LEN: usize = 24;
/// Fixed wire size of [`VersionInfo`].
pub const VERSION_INFO_LEN: usize = 2;

/// Known AWDL TLV type identifiers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum TlvType {
    /// Synchronisation state request (legacy / unused).
    SstRequest = 0x00,
    /// Synchronisation state response.
    SstResponse = 0x01,
    /// DNS-SD service discovery request stub.
    ServiceRequest = 0x02,
    /// DNS-SD service discovery response stub.
    ServiceResponse = 0x03,
    /// Synchronisation parameters.
    SynchronizationParameters = 0x04,
    /// Election parameters (v1).
    ElectionParameters = 0x05,
    /// Service parameters stub.
    ServiceParameters = 0x06,
    /// Data path state.
    DataPathState = 0x0C,
    /// Channel sequence.
    ChannelSequence = 0x0F,
    /// Protocol version and device class.
    Version = 0x11,
    /// Election parameters (v2).
    ElectionParametersV2 = 0x18,
}

impl TlvType {
    /// Map a wire byte to a known TLV type, if recognised.
    #[inline]
    pub const fn from_byte(value: u8) -> Option<Self> {
        match value {
            0x00 => Some(Self::SstRequest),
            0x01 => Some(Self::SstResponse),
            0x02 => Some(Self::ServiceRequest),
            0x03 => Some(Self::ServiceResponse),
            0x04 => Some(Self::SynchronizationParameters),
            0x05 => Some(Self::ElectionParameters),
            0x06 => Some(Self::ServiceParameters),
            0x0C => Some(Self::DataPathState),
            0x0F => Some(Self::ChannelSequence),
            0x11 => Some(Self::Version),
            0x18 => Some(Self::ElectionParametersV2),
            _ => None,
        }
    }
}

/// AWDL Synchronisation Parameters TLV (`0x04`, 27 bytes).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SyncParams {
    pub next_aw_channel: u8,
    pub tx_down_counter: u16,
    pub master_channel: u8,
    pub guard_time: u8,
    pub aw_period: u16,
    pub af_period: u16,
    pub flags: u16,
    pub aw_ext_length: u16,
    pub aw_common_length: u16,
    pub remaining_aw_length: u16,
    pub min_ext_count: u8,
    pub max_ext_count_unicast: u8,
    pub max_ext_count_multicast: u8,
    pub max_ext_count_af: u8,
    pub master_address: MacAddr,
}

impl SyncParams {
    /// Parse from a TLV value slice. Trailing extension bytes, if any, are ignored.
    pub fn decode(value: &[u8]) -> Result<Self, AwdlError> {
        let b = value.get(..SYNC_PARAMS_LEN).ok_or(AwdlError::InvalidTlvLength {
            tlv_type: TlvType::SynchronizationParameters as u8,
            length: value.len(),
        })?;
        let mut master_address = [0u8; 6];
        master_address.copy_from_slice(&b[21..27]);
        Ok(Self {
            next_aw_channel: b[0],
            tx_down_counter: u16::from_le_bytes([b[1], b[2]]),
            master_channel: b[3],
            guard_time: b[4],
            aw_period: u16::from_le_bytes([b[5], b[6]]),
            af_period: u16::from_le_bytes([b[7], b[8]]),
            flags: u16::from_le_bytes([b[9], b[10]]),
            aw_ext_length: u16::from_le_bytes([b[11], b[12]]),
            aw_common_length: u16::from_le_bytes([b[13], b[14]]),
            remaining_aw_length: u16::from_le_bytes([b[15], b[16]]),
            min_ext_count: b[17],
            max_ext_count_unicast: b[18],
            max_ext_count_multicast: b[19],
            max_ext_count_af: b[20],
            master_address,
        })
    }

    /// Encode this TLV value into a 27-byte array.
    pub fn encode_value(&self) -> [u8; SYNC_PARAMS_LEN] {
        let mut out = [0u8; SYNC_PARAMS_LEN];
        out[0] = self.next_aw_channel;
        out[1..3].copy_from_slice(&self.tx_down_counter.to_le_bytes());
        out[3] = self.master_channel;
        out[4] = self.guard_time;
        out[5..7].copy_from_slice(&self.aw_period.to_le_bytes());
        out[7..9].copy_from_slice(&self.af_period.to_le_bytes());
        out[9..11].copy_from_slice(&self.flags.to_le_bytes());
        out[11..13].copy_from_slice(&self.aw_ext_length.to_le_bytes());
        out[13..15].copy_from_slice(&self.aw_common_length.to_le_bytes());
        out[15..17].copy_from_slice(&self.remaining_aw_length.to_le_bytes());
        out[17] = self.min_ext_count;
        out[18] = self.max_ext_count_unicast;
        out[19] = self.max_ext_count_multicast;
        out[20] = self.max_ext_count_af;
        out[21..27].copy_from_slice(&self.master_address);
        out
    }

    /// Write as a framed TLV into `enc`.
    #[inline]
    pub fn encode(&self, enc: &mut TlvEncoder<'_>) -> Result<(), AwdlError> {
        let bytes = self.encode_value();
        enc.write_raw(TlvType::SynchronizationParameters as u8, &bytes)
    }
}

/// AWDL Election Parameters TLV v1 (`0x05`, 21 bytes).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ElectionParams {
    pub flags: u8,
    pub id: u16,
    pub distance_to_master: u8,
    pub reserved: u8,
    pub top_master_addr: MacAddr,
    pub top_master_metric: u32,
    pub self_metric: u32,
    pub pad: u16,
}

impl ElectionParams {
    /// Parse from a TLV value slice.
    pub fn decode(value: &[u8]) -> Result<Self, AwdlError> {
        let b = value
            .get(..ELECTION_PARAMS_LEN)
            .ok_or(AwdlError::InvalidTlvLength {
                tlv_type: TlvType::ElectionParameters as u8,
                length: value.len(),
            })?;
        let mut top_master_addr = [0u8; 6];
        top_master_addr.copy_from_slice(&b[5..11]);
        Ok(Self {
            flags: b[0],
            id: u16::from_le_bytes([b[1], b[2]]),
            distance_to_master: b[3],
            reserved: b[4],
            top_master_addr,
            top_master_metric: u32::from_le_bytes([b[11], b[12], b[13], b[14]]),
            self_metric: u32::from_le_bytes([b[15], b[16], b[17], b[18]]),
            pad: u16::from_le_bytes([b[19], b[20]]),
        })
    }

    /// Encode this TLV value into a 21-byte array.
    pub fn encode_value(&self) -> [u8; ELECTION_PARAMS_LEN] {
        let mut out = [0u8; ELECTION_PARAMS_LEN];
        out[0] = self.flags;
        out[1..3].copy_from_slice(&self.id.to_le_bytes());
        out[3] = self.distance_to_master;
        out[4] = self.reserved;
        out[5..11].copy_from_slice(&self.top_master_addr);
        out[11..15].copy_from_slice(&self.top_master_metric.to_le_bytes());
        out[15..19].copy_from_slice(&self.self_metric.to_le_bytes());
        out[19..21].copy_from_slice(&self.pad.to_le_bytes());
        out
    }

    /// Write as a framed TLV into `enc`.
    #[inline]
    pub fn encode(&self, enc: &mut TlvEncoder<'_>) -> Result<(), AwdlError> {
        let bytes = self.encode_value();
        enc.write_raw(TlvType::ElectionParameters as u8, &bytes)
    }
}

/// AWDL Election Parameters TLV v2 (`0x18`, 24 bytes).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ElectionParamsV2 {
    pub master_addr: MacAddr,
    pub sync_addr: MacAddr,
    pub top_master_counter: u32,
    pub distance_to_master: u32,
    pub master_metric: u32,
    pub self_metric: u32,
}

impl ElectionParamsV2 {
    /// Parse from a TLV value slice.
    pub fn decode(value: &[u8]) -> Result<Self, AwdlError> {
        let b = value
            .get(..ELECTION_PARAMS_V2_LEN)
            .ok_or(AwdlError::InvalidTlvLength {
                tlv_type: TlvType::ElectionParametersV2 as u8,
                length: value.len(),
            })?;
        let mut master_addr = [0u8; 6];
        master_addr.copy_from_slice(&b[0..6]);
        let mut sync_addr = [0u8; 6];
        sync_addr.copy_from_slice(&b[6..12]);
        Ok(Self {
            master_addr,
            sync_addr,
            top_master_counter: u32::from_le_bytes([b[12], b[13], b[14], b[15]]),
            distance_to_master: u32::from_le_bytes([b[16], b[17], b[18], b[19]]),
            master_metric: u32::from_le_bytes([b[20], b[21], b[22], b[23]]),
            // In compact 24-byte layout, self_metric is carried in v1 or optional extension bytes.
            self_metric: value
                .get(24..28)
                .map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
                .unwrap_or(0),
        })
    }

    /// Encode this TLV value into a 28-byte buffer (24-byte base + 4-byte `self_metric`).
    pub fn encode_value(&self) -> [u8; 28] {
        let mut out = [0u8; 28];
        out[0..6].copy_from_slice(&self.master_addr);
        out[6..12].copy_from_slice(&self.sync_addr);
        out[12..16].copy_from_slice(&self.top_master_counter.to_le_bytes());
        out[16..20].copy_from_slice(&self.distance_to_master.to_le_bytes());
        out[20..24].copy_from_slice(&self.master_metric.to_le_bytes());
        out[24..28].copy_from_slice(&self.self_metric.to_le_bytes());
        out
    }

    /// Write as a framed TLV into `enc`.
    #[inline]
    pub fn encode(&self, enc: &mut TlvEncoder<'_>) -> Result<(), AwdlError> {
        let bytes = self.encode_value();
        enc.write_raw(TlvType::ElectionParametersV2 as u8, &bytes)
    }
}

/// Single entry inside an AWDL [`ChannelSequence`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ChannelEntry {
    /// Operating class or flags byte (`0` for simple 1-byte encoding).
    pub op_class: u8,
    /// IEEE 802.11 channel number (`0` indicates no active slot / off-channel).
    pub channel: u8,
}

/// AWDL Channel Sequence TLV (`0x0F`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChannelSequence {
    /// Encoding format (`0` = 1-byte channel, `1` = 2-byte `(op_class, channel)`).
    pub encoding: u8,
    /// Duplicate count per slot.
    pub duplicate_count: u8,
    /// Number of steps per slot.
    pub step_count: u8,
    /// Fill channel value (little-endian `u16`).
    pub fill_channel: u16,
    /// Number of valid entries in `entries` (`1..=MAX_CHAN_SEQ_LEN`).
    pub len: u8,
    /// Channel entries (only `entries[..len as usize]` are valid).
    pub entries: [ChannelEntry; MAX_CHAN_SEQ_LEN],
}

impl ChannelSequence {
    /// Create a simple (encoding `0`) channel sequence from a slice of channel numbers.
    pub fn from_simple_channels(channels: &[u8]) -> Result<Self, AwdlError> {
        if channels.is_empty() || channels.len() > MAX_CHAN_SEQ_LEN {
            return Err(AwdlError::InvalidChannelSequenceLen(channels.len()));
        }
        let mut entries = [ChannelEntry::default(); MAX_CHAN_SEQ_LEN];
        for (dst, &ch) in entries.iter_mut().zip(channels.iter()) {
            *dst = ChannelEntry {
                op_class: 0,
                channel: ch,
            };
        }
        Ok(Self {
            encoding: 0,
            duplicate_count: 0,
            step_count: 3,
            fill_channel: 0,
            len: channels.len() as u8,
            entries,
        })
    }

    /// Borrow the active entries slice.
    #[inline]
    pub fn active_entries(&self) -> &[ChannelEntry] {
        let count = (self.len as usize).min(MAX_CHAN_SEQ_LEN);
        &self.entries[..count]
    }

    /// Parse from a TLV value slice.
    pub fn decode(value: &[u8]) -> Result<Self, AwdlError> {
        let header = value.get(..6).ok_or(AwdlError::InvalidTlvLength {
            tlv_type: TlvType::ChannelSequence as u8,
            length: value.len(),
        })?;
        let count = (header[0] as usize)
            .checked_add(1)
            .ok_or(AwdlError::InvalidChannelSequenceLen(usize::MAX))?;
        if count > MAX_CHAN_SEQ_LEN {
            return Err(AwdlError::InvalidChannelSequenceLen(count));
        }
        let encoding = header[1];
        let entry_size: usize = match encoding {
            0 => 1,
            1 => 2,
            _ => return Err(AwdlError::InvalidValue),
        };
        let payload_len = count.checked_mul(entry_size).ok_or(AwdlError::Overflow)?;
        let expected = 6usize.checked_add(payload_len).ok_or(AwdlError::Overflow)?;
        let body = value.get(6..expected).ok_or(AwdlError::InvalidTlvLength {
            tlv_type: TlvType::ChannelSequence as u8,
            length: value.len(),
        })?;

        let mut entries = [ChannelEntry::default(); MAX_CHAN_SEQ_LEN];
        for (i, slot) in entries.iter_mut().enumerate().take(count) {
            let offset = i * entry_size;
            if encoding == 0 {
                *slot = ChannelEntry {
                    op_class: 0,
                    channel: body[offset],
                };
            } else {
                *slot = ChannelEntry {
                    op_class: body[offset],
                    channel: body[offset + 1],
                };
            }
        }

        Ok(Self {
            encoding,
            duplicate_count: header[2],
            step_count: header[3],
            fill_channel: u16::from_le_bytes([header[4], header[5]]),
            len: count as u8,
            entries,
        })
    }

    /// Write as a framed TLV into `enc`.
    pub fn encode(&self, enc: &mut TlvEncoder<'_>) -> Result<(), AwdlError> {
        let count = self.len as usize;
        if count == 0 || count > MAX_CHAN_SEQ_LEN {
            return Err(AwdlError::InvalidChannelSequenceLen(count));
        }
        match self.encoding {
            0 | 1 => {}
            _ => return Err(AwdlError::InvalidValue),
        }
        let mut buf = [0u8; 6 + MAX_CHAN_SEQ_LEN * 2];
        buf[0] = (count - 1) as u8;
        buf[1] = self.encoding;
        buf[2] = self.duplicate_count;
        buf[3] = self.step_count;
        buf[4..6].copy_from_slice(&self.fill_channel.to_le_bytes());

        let mut pos = 6;
        for entry in &self.entries[..count] {
            if self.encoding == 0 {
                buf[pos] = entry.channel;
                pos += 1;
            } else {
                buf[pos] = entry.op_class;
                buf[pos + 1] = entry.channel;
                pos += 2;
            }
        }
        enc.write_raw(TlvType::ChannelSequence as u8, &buf[..pos])
    }
}

/// Bitflag helpers for [`DataPathState`].
pub struct DataPathFlags;

impl DataPathFlags {
    pub const COUNTRY_CODE: u16 = 1 << 0;
    pub const SOCIAL_CHANNELS: u16 = 1 << 1;
    pub const INFRA_BSSID: u16 = 1 << 2;
    pub const INFRA_CHANNEL: u16 = 1 << 3;
    pub const P2P_ADDRESS: u16 = 1 << 4;
}

/// AWDL Data Path State TLV (`0x0C`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DataPathState {
    pub flags: u16,
    pub country_code: Option<[u8; 2]>,
    pub social_channels: Option<u16>,
    pub infra_bssid: Option<MacAddr>,
    pub infra_channel: Option<u16>,
    pub p2p_address: Option<MacAddr>,
}

impl DataPathState {
    /// Parse from a TLV value slice, validating each optional field indicated by `flags`.
    pub fn decode(value: &[u8]) -> Result<Self, AwdlError> {
        let mut pos = 0usize;
        let flag_bytes = value.get(pos..pos + 2).ok_or(AwdlError::InvalidTlvLength {
            tlv_type: TlvType::DataPathState as u8,
            length: value.len(),
        })?;
        let flags = u16::from_le_bytes([flag_bytes[0], flag_bytes[1]]);
        pos += 2;

        let country_code = if flags & DataPathFlags::COUNTRY_CODE != 0 {
            let s = value.get(pos..pos + 2).ok_or(AwdlError::Truncated)?;
            pos += 2;
            Some([s[0], s[1]])
        } else {
            None
        };

        let social_channels = if flags & DataPathFlags::SOCIAL_CHANNELS != 0 {
            let s = value.get(pos..pos + 2).ok_or(AwdlError::Truncated)?;
            pos += 2;
            Some(u16::from_le_bytes([s[0], s[1]]))
        } else {
            None
        };

        let infra_bssid = if flags & DataPathFlags::INFRA_BSSID != 0 {
            let s = value.get(pos..pos + 6).ok_or(AwdlError::Truncated)?;
            pos += 6;
            let mut mac = [0u8; 6];
            mac.copy_from_slice(s);
            Some(mac)
        } else {
            None
        };

        let infra_channel = if flags & DataPathFlags::INFRA_CHANNEL != 0 {
            let s = value.get(pos..pos + 2).ok_or(AwdlError::Truncated)?;
            pos += 2;
            Some(u16::from_le_bytes([s[0], s[1]]))
        } else {
            None
        };

        let p2p_address = if flags & DataPathFlags::P2P_ADDRESS != 0 {
            let s = value.get(pos..pos + 6).ok_or(AwdlError::Truncated)?;
            let mut mac = [0u8; 6];
            mac.copy_from_slice(s);
            Some(mac)
        } else {
            None
        };

        Ok(Self {
            flags,
            country_code,
            social_channels,
            infra_bssid,
            infra_channel,
            p2p_address,
        })
    }

    /// Write as a framed TLV into `enc`.
    pub fn encode(&self, enc: &mut TlvEncoder<'_>) -> Result<(), AwdlError> {
        let mut buf = [0u8; 2 + 2 + 2 + 6 + 2 + 6];
        let mut flags = self.flags;
        let mut pos = 2;

        if let Some(cc) = self.country_code {
            flags |= DataPathFlags::COUNTRY_CODE;
            buf[pos..pos + 2].copy_from_slice(&cc);
            pos += 2;
        }
        if let Some(sc) = self.social_channels {
            flags |= DataPathFlags::SOCIAL_CHANNELS;
            buf[pos..pos + 2].copy_from_slice(&sc.to_le_bytes());
            pos += 2;
        }
        if let Some(bssid) = self.infra_bssid {
            flags |= DataPathFlags::INFRA_BSSID;
            buf[pos..pos + 6].copy_from_slice(&bssid);
            pos += 6;
        }
        if let Some(ch) = self.infra_channel {
            flags |= DataPathFlags::INFRA_CHANNEL;
            buf[pos..pos + 2].copy_from_slice(&ch.to_le_bytes());
            pos += 2;
        }
        if let Some(addr) = self.p2p_address {
            flags |= DataPathFlags::P2P_ADDRESS;
            buf[pos..pos + 6].copy_from_slice(&addr);
            pos += 6;
        }
        buf[0..2].copy_from_slice(&flags.to_le_bytes());
        enc.write_raw(TlvType::DataPathState as u8, &buf[..pos])
    }
}

/// AWDL Version TLV (`0x11`, 2 bytes).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VersionInfo {
    /// Protocol version byte.
    pub version: AwdlVersion,
    /// Sender device class identifier.
    pub device_class: u8,
}

impl VersionInfo {
    /// Parse from a TLV value slice.
    pub fn decode(value: &[u8]) -> Result<Self, AwdlError> {
        let b = value
            .get(..VERSION_INFO_LEN)
            .ok_or(AwdlError::InvalidTlvLength {
                tlv_type: TlvType::Version as u8,
                length: value.len(),
            })?;
        Ok(Self {
            version: AwdlVersion(b[0]),
            device_class: b[1],
        })
    }

    /// Write as a framed TLV into `enc`.
    #[inline]
    pub fn encode(&self, enc: &mut TlvEncoder<'_>) -> Result<(), AwdlError> {
        let bytes = [self.version.0, self.device_class];
        enc.write_raw(TlvType::Version as u8, &bytes)
    }
}

/// DNS-SD / Service Discovery Request TLV stub (`0x02`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ServiceRequest<'a> {
    pub record_type: u8,
    pub service_id: u16,
    pub query: &'a [u8],
}

impl<'a> ServiceRequest<'a> {
    /// Parse from a TLV value slice.
    pub fn decode(value: &'a [u8]) -> Result<Self, AwdlError> {
        let hdr = value.get(..3).ok_or(AwdlError::InvalidTlvLength {
            tlv_type: TlvType::ServiceRequest as u8,
            length: value.len(),
        })?;
        let query = value.get(3..).unwrap_or(&[]);
        Ok(Self {
            record_type: hdr[0],
            service_id: u16::from_le_bytes([hdr[1], hdr[2]]),
            query,
        })
    }

    /// Write as a framed TLV into `enc`.
    pub fn encode(&self, enc: &mut TlvEncoder<'_>) -> Result<(), AwdlError> {
        let mut buf = [0u8; 256];
        let total = 3usize
            .checked_add(self.query.len())
            .ok_or(AwdlError::Overflow)?;
        if total > buf.len() {
            return Err(AwdlError::BufferTooSmall);
        }
        buf[0] = self.record_type;
        buf[1..3].copy_from_slice(&self.service_id.to_le_bytes());
        buf[3..total].copy_from_slice(self.query);
        enc.write_raw(TlvType::ServiceRequest as u8, &buf[..total])
    }
}

/// DNS-SD / Service Discovery Response TLV stub (`0x03`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ServiceResponse<'a> {
    pub instance_name: &'a [u8],
    pub record_type: u8,
    pub service_id: u16,
    pub data: &'a [u8],
}

impl<'a> ServiceResponse<'a> {
    /// Parse from a TLV value slice with strict bounds validation on `instance_length`.
    pub fn decode(value: &'a [u8]) -> Result<Self, AwdlError> {
        let len_bytes = value.get(..2).ok_or(AwdlError::InvalidTlvLength {
            tlv_type: TlvType::ServiceResponse as u8,
            length: value.len(),
        })?;
        let name_len = u16::from_le_bytes([len_bytes[0], len_bytes[1]]) as usize;
        let name_end = 2usize.checked_add(name_len).ok_or(AwdlError::Overflow)?;
        let meta_end = name_end.checked_add(3).ok_or(AwdlError::Overflow)?;
        let instance_name = value.get(2..name_end).ok_or(AwdlError::Truncated)?;
        let meta = value.get(name_end..meta_end).ok_or(AwdlError::Truncated)?;
        let data = value.get(meta_end..).unwrap_or(&[]);
        Ok(Self {
            instance_name,
            record_type: meta[0],
            service_id: u16::from_le_bytes([meta[1], meta[2]]),
            data,
        })
    }

    /// Write as a framed TLV into `enc`.
    pub fn encode(&self, enc: &mut TlvEncoder<'_>) -> Result<(), AwdlError> {
        let name_len = u16::try_from(self.instance_name.len()).map_err(|_| AwdlError::Overflow)?;
        let name_end = 2usize
            .checked_add(self.instance_name.len())
            .ok_or(AwdlError::Overflow)?;
        let meta_end = name_end.checked_add(3).ok_or(AwdlError::Overflow)?;
        let total = meta_end
            .checked_add(self.data.len())
            .ok_or(AwdlError::Overflow)?;
        let mut buf = [0u8; 512];
        if total > buf.len() {
            return Err(AwdlError::BufferTooSmall);
        }
        buf[0..2].copy_from_slice(&name_len.to_le_bytes());
        buf[2..name_end].copy_from_slice(self.instance_name);
        buf[name_end] = self.record_type;
        buf[name_end + 1..meta_end].copy_from_slice(&self.service_id.to_le_bytes());
        buf[meta_end..total].copy_from_slice(self.data);
        enc.write_raw(TlvType::ServiceResponse as u8, &buf[..total])
    }
}

/// Service Parameters TLV stub (`0x06`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ServiceParameters<'a> {
    /// Service Update Indicator.
    pub sui: u16,
    /// Opaque trailing parameters payload.
    pub raw: &'a [u8],
}

impl<'a> ServiceParameters<'a> {
    /// Parse from a TLV value slice.
    pub fn decode(value: &'a [u8]) -> Result<Self, AwdlError> {
        let sui_bytes = value.get(..2).ok_or(AwdlError::InvalidTlvLength {
            tlv_type: TlvType::ServiceParameters as u8,
            length: value.len(),
        })?;
        let raw = value.get(2..).unwrap_or(&[]);
        Ok(Self {
            sui: u16::from_le_bytes([sui_bytes[0], sui_bytes[1]]),
            raw,
        })
    }

    /// Write as a framed TLV into `enc`.
    pub fn encode(&self, enc: &mut TlvEncoder<'_>) -> Result<(), AwdlError> {
        let mut buf = [0u8; 256];
        let total = 2usize
            .checked_add(self.raw.len())
            .ok_or(AwdlError::Overflow)?;
        if total > buf.len() {
            return Err(AwdlError::BufferTooSmall);
        }
        buf[0..2].copy_from_slice(&self.sui.to_le_bytes());
        buf[2..total].copy_from_slice(self.raw);
        enc.write_raw(TlvType::ServiceParameters as u8, &buf[..total])
    }
}

/// Decoded typed TLV variant.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ParsedTlv<'a> {
    SynchronizationParameters(SyncParams),
    ElectionParameters(ElectionParams),
    ElectionParametersV2(ElectionParamsV2),
    ChannelSequence(ChannelSequence),
    DataPathState(DataPathState),
    Version(VersionInfo),
    ServiceRequest(ServiceRequest<'a>),
    ServiceResponse(ServiceResponse<'a>),
    ServiceParameters(ServiceParameters<'a>),
    /// Unrecognised or opaque TLV preserved without error.
    Unknown { tlv_type: u8, value: &'a [u8] },
}

impl<'a> ParsedTlv<'a> {
    /// Decode a raw [`TlvRef`] into a typed [`ParsedTlv`].
    pub fn decode(raw: TlvRef<'a>) -> Result<Self, AwdlError> {
        match TlvType::from_byte(raw.tlv_type) {
            Some(TlvType::SynchronizationParameters) => {
                Ok(Self::SynchronizationParameters(SyncParams::decode(raw.value)?))
            }
            Some(TlvType::ElectionParameters) => {
                Ok(Self::ElectionParameters(ElectionParams::decode(raw.value)?))
            }
            Some(TlvType::ElectionParametersV2) => {
                Ok(Self::ElectionParametersV2(ElectionParamsV2::decode(raw.value)?))
            }
            Some(TlvType::ChannelSequence) => {
                Ok(Self::ChannelSequence(ChannelSequence::decode(raw.value)?))
            }
            Some(TlvType::DataPathState) => {
                Ok(Self::DataPathState(DataPathState::decode(raw.value)?))
            }
            Some(TlvType::Version) => Ok(Self::Version(VersionInfo::decode(raw.value)?)),
            Some(TlvType::ServiceRequest) => {
                Ok(Self::ServiceRequest(ServiceRequest::decode(raw.value)?))
            }
            Some(TlvType::ServiceResponse) => {
                Ok(Self::ServiceResponse(ServiceResponse::decode(raw.value)?))
            }
            Some(TlvType::ServiceParameters) => {
                Ok(Self::ServiceParameters(ServiceParameters::decode(raw.value)?))
            }
            _ => Ok(Self::Unknown {
                tlv_type: raw.tlv_type,
                value: raw.value,
            }),
        }
    }
}
