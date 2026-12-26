//! Zero-copy NAN attribute (TLV) parsing and encoding.
//!
//! Wire format for each attribute:
//! - `attr_id: u8`
//! - `length: u16` (little-endian)
//! - `value: [u8; length]`

use crate::discovery::ServiceId;
use crate::NanError;

pub const ATTR_ID_MASTER_INDICATION: u8 = 0x00;
pub const ATTR_ID_CLUSTER: u8 = 0x01;
pub const ATTR_ID_SERVICE_ID_LIST: u8 = 0x02;
pub const ATTR_ID_SDA: u8 = 0x03;
pub const ATTR_ID_SDEA: u8 = 0x0E;
pub const ATTR_ID_DEVICE_CAPABILITY: u8 = 0x0F;
pub const ATTR_ID_NDP: u8 = 0x10;
pub const ATTR_ID_AVAILABILITY: u8 = 0x12;

/// Parsed NAN attribute borrowing directly from the RX frame buffer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NanAttr<'a> {
    MasterIndication(MasterIndicationAttr),
    Cluster(ClusterAttr),
    ServiceIdList(ServiceIdListAttr<'a>),
    Sda(SdaAttr<'a>),
    Sdea(SdeaAttr<'a>),
    DeviceCapability(DeviceCapabilityAttr),
    Ndp(NdpAttr<'a>),
    Availability(AvailabilityAttr<'a>),
    /// Unrecognised or vendor-extension attribute preserved verbatim.
    Unknown { id: u8, data: &'a [u8] },
}

/// Write a single TLV header (`id`, `len` LE) and body into `out`.
fn write_tlv(id: u8, body_len: usize, out: &mut [u8]) -> Result<usize, NanError> {
    if body_len > u16::MAX as usize {
        return Err(NanError::BufferTooSmall);
    }
    let total = 3usize
        .checked_add(body_len)
        .ok_or(NanError::BufferTooSmall)?;
    if out.len() < total {
        return Err(NanError::BufferTooSmall);
    }
    out[0] = id;
    let len_bytes = (body_len as u16).to_le_bytes();
    out[1] = len_bytes[0];
    out[2] = len_bytes[1];
    Ok(total)
}

/// Zero-copy iterator over raw NAN attribute TLVs.
///
/// Any truncated TLV header or length extending past the buffer yields `Some(Err(NanError::Truncated))`
/// and terminates iteration cleanly.
#[derive(Clone, Copy, Debug)]
pub struct AttrIter<'a> {
    buf: &'a [u8],
    pos: usize,
    done: bool,
}

impl<'a> AttrIter<'a> {
    pub const fn new(buf: &'a [u8]) -> Self {
        Self {
            buf,
            pos: 0,
            done: false,
        }
    }
}

impl<'a> Iterator for AttrIter<'a> {
    type Item = Result<NanAttr<'a>, NanError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.done || self.pos >= self.buf.len() {
            return None;
        }
        let id = match self.buf.get(self.pos) {
            Some(&b) => b,
            None => {
                self.done = true;
                return Some(Err(NanError::Truncated));
            }
        };
        let len_lo = match self.buf.get(self.pos + 1) {
            Some(&b) => b,
            None => {
                self.done = true;
                return Some(Err(NanError::Truncated));
            }
        };
        let len_hi = match self.buf.get(self.pos + 2) {
            Some(&b) => b,
            None => {
                self.done = true;
                return Some(Err(NanError::Truncated));
            }
        };
        let len = u16::from_le_bytes([len_lo, len_hi]) as usize;
        let start = match self.pos.checked_add(3) {
            Some(s) => s,
            None => {
                self.done = true;
                return Some(Err(NanError::Truncated));
            }
        };
        let end = match start.checked_add(len) {
            Some(e) if e <= self.buf.len() => e,
            _ => {
                self.done = true;
                return Some(Err(NanError::Truncated));
            }
        };
        let body = &self.buf[start..end];
        self.pos = end;

        let parsed = parse_attr(id, body);
        if parsed.is_err() {
            self.done = true;
        }
        Some(parsed)
    }
}

/// Parse a single NAN attribute body given its attribute ID.
pub fn parse_attr<'a>(id: u8, body: &'a [u8]) -> Result<NanAttr<'a>, NanError> {
    match id {
        ATTR_ID_MASTER_INDICATION => Ok(NanAttr::MasterIndication(MasterIndicationAttr::parse(
            body,
        )?)),
        ATTR_ID_CLUSTER => Ok(NanAttr::Cluster(ClusterAttr::parse(body)?)),
        ATTR_ID_SERVICE_ID_LIST => Ok(NanAttr::ServiceIdList(ServiceIdListAttr::parse(body)?)),
        ATTR_ID_SDA => Ok(NanAttr::Sda(SdaAttr::parse(body)?)),
        ATTR_ID_SDEA => Ok(NanAttr::Sdea(SdeaAttr::parse(body)?)),
        ATTR_ID_DEVICE_CAPABILITY => Ok(NanAttr::DeviceCapability(DeviceCapabilityAttr::parse(
            body,
        )?)),
        ATTR_ID_NDP => Ok(NanAttr::Ndp(NdpAttr::parse(body)?)),
        ATTR_ID_AVAILABILITY => Ok(NanAttr::Availability(AvailabilityAttr::parse(body)?)),
        _ => Ok(NanAttr::Unknown { id, data: body }),
    }
}

/// Master Indication Attribute (`0x00`, 2 bytes).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MasterIndicationAttr {
    pub master_preference: u8,
    pub random_factor: u8,
}

impl MasterIndicationAttr {
    pub const BODY_LEN: usize = 2;

    pub fn parse(body: &[u8]) -> Result<Self, NanError> {
        if body.len() != Self::BODY_LEN {
            return Err(NanError::InvalidAttributeLength);
        }
        Ok(Self {
            master_preference: body[0],
            random_factor: body[1],
        })
    }

    pub fn encode_tlv(&self, out: &mut [u8]) -> Result<usize, NanError> {
        let total = write_tlv(ATTR_ID_MASTER_INDICATION, Self::BODY_LEN, out)?;
        out[3] = self.master_preference;
        out[4] = self.random_factor;
        Ok(total)
    }
}

/// Cluster Attribute (`0x01`, 13 bytes).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClusterAttr {
    /// Anchor Master Rank in MSB-first numeric ordering:
    /// `[master_preference (1B), random_factor (1B), mac (6B)]`.
    pub anchor_master_rank: u64,
    pub hop_count: u8,
    /// Anchor Master Beacon Transmission Time (AMBTT) in Time Units (TUs).
    pub anchor_master_beacon_tx_time: u32,
}

impl ClusterAttr {
    pub const BODY_LEN: usize = 13;

    pub fn parse(body: &[u8]) -> Result<Self, NanError> {
        if body.len() != Self::BODY_LEN {
            return Err(NanError::InvalidAttributeLength);
        }
        let anchor_master_rank = u64::from_be_bytes([
            body[0], body[1], body[2], body[3], body[4], body[5], body[6], body[7],
        ]);
        let hop_count = body[8];
        let anchor_master_beacon_tx_time =
            u32::from_le_bytes([body[9], body[10], body[11], body[12]]);
        Ok(Self {
            anchor_master_rank,
            hop_count,
            anchor_master_beacon_tx_time,
        })
    }

    pub fn encode_tlv(&self, out: &mut [u8]) -> Result<usize, NanError> {
        let total = write_tlv(ATTR_ID_CLUSTER, Self::BODY_LEN, out)?;
        out[3..11].copy_from_slice(&self.anchor_master_rank.to_be_bytes());
        out[11] = self.hop_count;
        out[12..16].copy_from_slice(&self.anchor_master_beacon_tx_time.to_le_bytes());
        Ok(total)
    }
}

/// Service ID List Attribute (`0x02`, multiple of 6 bytes).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ServiceIdListAttr<'a> {
    raw: &'a [u8],
}

impl<'a> ServiceIdListAttr<'a> {
    pub fn parse(body: &'a [u8]) -> Result<Self, NanError> {
        if !body.len().is_multiple_of(6) {
            return Err(NanError::InvalidServiceIdListLength);
        }
        Ok(Self { raw: body })
    }

    pub fn len(&self) -> usize {
        self.raw.len() / 6
    }

    pub fn is_empty(&self) -> bool {
        self.raw.is_empty()
    }

    pub fn iter(&self) -> ServiceIdIter<'a> {
        ServiceIdIter {
            raw: self.raw,
            pos: 0,
        }
    }

    pub fn encode_tlv(ids: &[ServiceId], out: &mut [u8]) -> Result<usize, NanError> {
        let body_len = ids
            .len()
            .checked_mul(6)
            .ok_or(NanError::BufferTooSmall)?;
        let total = write_tlv(ATTR_ID_SERVICE_ID_LIST, body_len, out)?;
        for (idx, id) in ids.iter().enumerate() {
            let offset = 3 + idx * 6;
            out[offset..offset + 6].copy_from_slice(id.as_bytes());
        }
        Ok(total)
    }
}

/// Iterator over 6-byte service IDs in a [`ServiceIdListAttr`].
#[derive(Clone, Copy, Debug)]
pub struct ServiceIdIter<'a> {
    raw: &'a [u8],
    pos: usize,
}

impl<'a> Iterator for ServiceIdIter<'a> {
    type Item = ServiceId;

    fn next(&mut self) -> Option<Self::Item> {
        let end = self.pos.checked_add(6)?;
        let slice = self.raw.get(self.pos..end)?;
        self.pos = end;
        let mut bytes = [0u8; 6];
        bytes.copy_from_slice(slice);
        Some(ServiceId(bytes))
    }
}

/// Service Control Type field in [`ServiceControl`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ServiceControlType {
    Publish,
    Subscribe,
    FollowUp,
}

/// Decoded Service Control bitfield byte in an SDA attribute.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ServiceControl(pub u8);

impl ServiceControl {
    pub fn from_flags(
        control_type: ServiceControlType,
        matching_filter_present: bool,
        service_response_filter_present: bool,
        service_info_present: bool,
        discovery_range_limited: bool,
        binding_bitmap_present: bool,
    ) -> Self {
        let mut v = match control_type {
            ServiceControlType::Publish => 0x00,
            ServiceControlType::Subscribe => 0x01,
            ServiceControlType::FollowUp => 0x02,
        };
        if matching_filter_present {
            v |= 1 << 2;
        }
        if service_response_filter_present {
            v |= 1 << 3;
        }
        if service_info_present {
            v |= 1 << 4;
        }
        if discovery_range_limited {
            v |= 1 << 5;
        }
        if binding_bitmap_present {
            v |= 1 << 6;
        }
        Self(v)
    }

    pub fn control_type(self) -> Result<ServiceControlType, NanError> {
        match self.0 & 0x03 {
            0x00 => Ok(ServiceControlType::Publish),
            0x01 => Ok(ServiceControlType::Subscribe),
            0x02 => Ok(ServiceControlType::FollowUp),
            _ => Err(NanError::InvalidFieldValue),
        }
    }

    pub const fn matching_filter_present(self) -> bool {
        (self.0 & (1 << 2)) != 0
    }

    pub const fn service_response_filter_present(self) -> bool {
        (self.0 & (1 << 3)) != 0
    }

    pub const fn service_info_present(self) -> bool {
        (self.0 & (1 << 4)) != 0
    }

    pub const fn discovery_range_limited(self) -> bool {
        (self.0 & (1 << 5)) != 0
    }

    pub const fn binding_bitmap_present(self) -> bool {
        (self.0 & (1 << 6)) != 0
    }
}

/// Service Descriptor Attribute (`0x03`, SDA).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SdaAttr<'a> {
    pub service_id: ServiceId,
    pub instance_id: u8,
    pub requestor_instance_id: u8,
    pub service_control: ServiceControl,
    pub binding_bitmap: Option<u16>,
    pub matching_filter: Option<&'a [u8]>,
    pub service_response_filter: Option<&'a [u8]>,
    pub service_info: Option<&'a [u8]>,
}

impl<'a> SdaAttr<'a> {
    pub fn parse(body: &'a [u8]) -> Result<Self, NanError> {
        if body.len() < 9 {
            return Err(NanError::InvalidAttributeLength);
        }
        let mut sid = [0u8; 6];
        sid.copy_from_slice(&body[0..6]);
        let instance_id = body[6];
        let requestor_instance_id = body[7];
        let service_control = ServiceControl(body[8]);
        // Validate control type nibble early.
        let _ = service_control.control_type()?;

        let mut cur = 9usize;
        let binding_bitmap = if service_control.binding_bitmap_present() {
            let lo = *body.get(cur).ok_or(NanError::Truncated)?;
            let hi = *body.get(cur + 1).ok_or(NanError::Truncated)?;
            cur = cur.checked_add(2).ok_or(NanError::Truncated)?;
            Some(u16::from_le_bytes([lo, hi]))
        } else {
            None
        };

        let matching_filter = if service_control.matching_filter_present() {
            let len = *body.get(cur).ok_or(NanError::Truncated)? as usize;
            let start = cur.checked_add(1).ok_or(NanError::Truncated)?;
            let end = start.checked_add(len).ok_or(NanError::Truncated)?;
            let slice = body.get(start..end).ok_or(NanError::Truncated)?;
            cur = end;
            Some(slice)
        } else {
            None
        };

        let service_response_filter = if service_control.service_response_filter_present() {
            let len = *body.get(cur).ok_or(NanError::Truncated)? as usize;
            let start = cur.checked_add(1).ok_or(NanError::Truncated)?;
            let end = start.checked_add(len).ok_or(NanError::Truncated)?;
            let slice = body.get(start..end).ok_or(NanError::Truncated)?;
            cur = end;
            Some(slice)
        } else {
            None
        };

        let service_info = if service_control.service_info_present() {
            let len = *body.get(cur).ok_or(NanError::Truncated)? as usize;
            let start = cur.checked_add(1).ok_or(NanError::Truncated)?;
            let end = start.checked_add(len).ok_or(NanError::Truncated)?;
            let slice = body.get(start..end).ok_or(NanError::Truncated)?;
            Some(slice)
        } else {
            None
        };

        Ok(Self {
            service_id: ServiceId(sid),
            instance_id,
            requestor_instance_id,
            service_control,
            binding_bitmap,
            matching_filter,
            service_response_filter,
            service_info,
        })
    }

    pub fn encode_tlv(&self, out: &mut [u8]) -> Result<usize, NanError> {
        let ctrl_type = self.service_control.control_type()?;
        let ctrl = ServiceControl::from_flags(
            ctrl_type,
            self.matching_filter.is_some(),
            self.service_response_filter.is_some(),
            self.service_info.is_some(),
            self.service_control.discovery_range_limited(),
            self.binding_bitmap.is_some(),
        );

        let mut body_len = 9usize;
        if self.binding_bitmap.is_some() {
            body_len = body_len.checked_add(2).ok_or(NanError::BufferTooSmall)?;
        }
        if let Some(mf) = self.matching_filter {
            if mf.len() > u8::MAX as usize {
                return Err(NanError::BufferTooSmall);
            }
            body_len = body_len
                .checked_add(1 + mf.len())
                .ok_or(NanError::BufferTooSmall)?;
        }
        if let Some(srf) = self.service_response_filter {
            if srf.len() > u8::MAX as usize {
                return Err(NanError::BufferTooSmall);
            }
            body_len = body_len
                .checked_add(1 + srf.len())
                .ok_or(NanError::BufferTooSmall)?;
        }
        if let Some(si) = self.service_info {
            if si.len() > u8::MAX as usize {
                return Err(NanError::BufferTooSmall);
            }
            body_len = body_len
                .checked_add(1 + si.len())
                .ok_or(NanError::BufferTooSmall)?;
        }

        let total = write_tlv(ATTR_ID_SDA, body_len, out)?;
        out[3..9].copy_from_slice(self.service_id.as_bytes());
        out[9] = self.instance_id;
        out[10] = self.requestor_instance_id;
        out[11] = ctrl.0;
        let mut cur = 12usize;

        if let Some(bm) = self.binding_bitmap {
            out[cur..cur + 2].copy_from_slice(&bm.to_le_bytes());
            cur += 2;
        }
        if let Some(mf) = self.matching_filter {
            out[cur] = mf.len() as u8;
            cur += 1;
            out[cur..cur + mf.len()].copy_from_slice(mf);
            cur += mf.len();
        }
        if let Some(srf) = self.service_response_filter {
            out[cur] = srf.len() as u8;
            cur += 1;
            out[cur..cur + srf.len()].copy_from_slice(srf);
            cur += srf.len();
        }
        if let Some(si) = self.service_info {
            out[cur] = si.len() as u8;
            cur += 1;
            out[cur..cur + si.len()].copy_from_slice(si);
        }
        Ok(total)
    }
}

/// Control bitfield for [`SdeaAttr`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SdeaControl(pub u16);

impl SdeaControl {
    pub const FSD_REQUIRED: u16 = 1 << 0;
    pub const FSD_WITH_GAS: u16 = 1 << 1;
    pub const DATA_PATH_REQUIRED: u16 = 1 << 2;
    pub const DATA_PATH_MULTICAST: u16 = 1 << 3;
    pub const QOS_REQUIRED: u16 = 1 << 5;
    pub const SECURITY_REQUIRED: u16 = 1 << 6;
    pub const RANGING_REQUIRED: u16 = 1 << 7;
    pub const RANGE_LIMIT_PRESENT: u16 = 1 << 8;
    pub const SERVICE_UPDATE_INDICATOR_PRESENT: u16 = 1 << 9;

    pub const fn fsd_required(self) -> bool {
        (self.0 & Self::FSD_REQUIRED) != 0
    }
    pub const fn fsd_with_gas(self) -> bool {
        (self.0 & Self::FSD_WITH_GAS) != 0
    }
    pub const fn data_path_required(self) -> bool {
        (self.0 & Self::DATA_PATH_REQUIRED) != 0
    }
    pub const fn data_path_multicast(self) -> bool {
        (self.0 & Self::DATA_PATH_MULTICAST) != 0
    }
    pub const fn qos_required(self) -> bool {
        (self.0 & Self::QOS_REQUIRED) != 0
    }
    pub const fn security_required(self) -> bool {
        (self.0 & Self::SECURITY_REQUIRED) != 0
    }
    pub const fn ranging_required(self) -> bool {
        (self.0 & Self::RANGING_REQUIRED) != 0
    }
    pub const fn range_limit_present(self) -> bool {
        (self.0 & Self::RANGE_LIMIT_PRESENT) != 0
    }
    pub const fn service_update_indicator_present(self) -> bool {
        (self.0 & Self::SERVICE_UPDATE_INDICATOR_PRESENT) != 0
    }
}

/// Service Descriptor Extension Attribute (`0x0E`, SDEA).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SdeaAttr<'a> {
    pub instance_id: u8,
    pub control: SdeaControl,
    /// Optional `(ingress_range_limit, egress_range_limit)`.
    pub range_limit: Option<(u16, u16)>,
    pub service_update_indicator: Option<u8>,
    pub service_info: Option<&'a [u8]>,
}

impl<'a> SdeaAttr<'a> {
    pub fn parse(body: &'a [u8]) -> Result<Self, NanError> {
        if body.len() < 3 {
            return Err(NanError::InvalidAttributeLength);
        }
        let instance_id = body[0];
        let control = SdeaControl(u16::from_le_bytes([body[1], body[2]]));
        let mut cur = 3usize;

        let range_limit = if control.range_limit_present() {
            let end = cur.checked_add(4).ok_or(NanError::Truncated)?;
            let slice = body.get(cur..end).ok_or(NanError::Truncated)?;
            cur = end;
            let ingress = u16::from_le_bytes([slice[0], slice[1]]);
            let egress = u16::from_le_bytes([slice[2], slice[3]]);
            Some((ingress, egress))
        } else {
            None
        };

        let service_update_indicator = if control.service_update_indicator_present() {
            let v = *body.get(cur).ok_or(NanError::Truncated)?;
            cur = cur.checked_add(1).ok_or(NanError::Truncated)?;
            Some(v)
        } else {
            None
        };

        let service_info = if cur < body.len() {
            let lo = *body.get(cur).ok_or(NanError::Truncated)?;
            let hi = *body.get(cur + 1).ok_or(NanError::Truncated)?;
            let len = u16::from_le_bytes([lo, hi]) as usize;
            let start = cur.checked_add(2).ok_or(NanError::Truncated)?;
            let end = start.checked_add(len).ok_or(NanError::Truncated)?;
            Some(body.get(start..end).ok_or(NanError::Truncated)?)
        } else {
            None
        };

        Ok(Self {
            instance_id,
            control,
            range_limit,
            service_update_indicator,
            service_info,
        })
    }

    pub fn encode_tlv(&self, out: &mut [u8]) -> Result<usize, NanError> {
        let mut ctrl = self.control.0
            & !(SdeaControl::RANGE_LIMIT_PRESENT | SdeaControl::SERVICE_UPDATE_INDICATOR_PRESENT);
        let mut body_len = 3usize;
        if self.range_limit.is_some() {
            ctrl |= SdeaControl::RANGE_LIMIT_PRESENT;
            body_len = body_len.checked_add(4).ok_or(NanError::BufferTooSmall)?;
        }
        if self.service_update_indicator.is_some() {
            ctrl |= SdeaControl::SERVICE_UPDATE_INDICATOR_PRESENT;
            body_len = body_len.checked_add(1).ok_or(NanError::BufferTooSmall)?;
        }
        if let Some(si) = self.service_info {
            if si.len() > u16::MAX as usize {
                return Err(NanError::BufferTooSmall);
            }
            body_len = body_len
                .checked_add(2 + si.len())
                .ok_or(NanError::BufferTooSmall)?;
        }

        let total = write_tlv(ATTR_ID_SDEA, body_len, out)?;
        out[3] = self.instance_id;
        out[4..6].copy_from_slice(&ctrl.to_le_bytes());
        let mut cur = 6usize;

        if let Some((ingress, egress)) = self.range_limit {
            out[cur..cur + 2].copy_from_slice(&ingress.to_le_bytes());
            out[cur + 2..cur + 4].copy_from_slice(&egress.to_le_bytes());
            cur += 4;
        }
        if let Some(sui) = self.service_update_indicator {
            out[cur] = sui;
            cur += 1;
        }
        if let Some(si) = self.service_info {
            out[cur..cur + 2].copy_from_slice(&(si.len() as u16).to_le_bytes());
            cur += 2;
            out[cur..cur + si.len()].copy_from_slice(si);
        }
        Ok(total)
    }
}

/// Device Capability Attribute (`0x0F`, 9 bytes).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeviceCapabilityAttr {
    pub map_id: u8,
    pub committed_dw_info: u16,
    pub supported_bands: u8,
    pub operation_mode: u8,
    pub num_antennas: u8,
    pub max_channel_switch_time: u16,
    pub capabilities: u8,
}

impl DeviceCapabilityAttr {
    pub const BODY_LEN: usize = 9;

    pub fn parse(body: &[u8]) -> Result<Self, NanError> {
        if body.len() != Self::BODY_LEN {
            return Err(NanError::InvalidAttributeLength);
        }
        Ok(Self {
            map_id: body[0],
            committed_dw_info: u16::from_le_bytes([body[1], body[2]]),
            supported_bands: body[3],
            operation_mode: body[4],
            num_antennas: body[5],
            max_channel_switch_time: u16::from_le_bytes([body[6], body[7]]),
            capabilities: body[8],
        })
    }

    pub fn encode_tlv(&self, out: &mut [u8]) -> Result<usize, NanError> {
        let total = write_tlv(ATTR_ID_DEVICE_CAPABILITY, Self::BODY_LEN, out)?;
        out[3] = self.map_id;
        out[4..6].copy_from_slice(&self.committed_dw_info.to_le_bytes());
        out[6] = self.supported_bands;
        out[7] = self.operation_mode;
        out[8] = self.num_antennas;
        out[9..11].copy_from_slice(&self.max_channel_switch_time.to_le_bytes());
        out[11] = self.capabilities;
        Ok(total)
    }
}

/// NDP message type (lower nibble of `type_and_status`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NdpType {
    Request = 0,
    Response = 1,
    Confirm = 2,
    SecurityInstall = 3,
    Terminate = 4,
}

impl NdpType {
    pub fn from_nibble(v: u8) -> Result<Self, NanError> {
        match v & 0x0F {
            0 => Ok(Self::Request),
            1 => Ok(Self::Response),
            2 => Ok(Self::Confirm),
            3 => Ok(Self::SecurityInstall),
            4 => Ok(Self::Terminate),
            _ => Err(NanError::InvalidFieldValue),
        }
    }
}

/// NDP status code (upper nibble of `type_and_status`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NdpStatus {
    Continued = 0,
    Accepted = 1,
    Rejected = 2,
}

impl NdpStatus {
    pub fn from_nibble(v: u8) -> Result<Self, NanError> {
        match v & 0x0F {
            0 => Ok(Self::Continued),
            1 => Ok(Self::Accepted),
            2 => Ok(Self::Rejected),
            _ => Err(NanError::InvalidFieldValue),
        }
    }
}

/// NDP (NAN Data Path) Attribute (`0x10`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NdpAttr<'a> {
    pub dialog_token: u8,
    pub ndp_type: NdpType,
    pub status: NdpStatus,
    pub reason_code: u8,
    pub initiator_ndi: [u8; 6],
    pub ndp_id: u8,
    pub ndp_control: u8,
    pub publish_id: Option<u8>,
    pub responder_ndi: Option<[u8; 6]>,
    pub ndp_specific_info: Option<&'a [u8]>,
}

impl<'a> NdpAttr<'a> {
    pub const CTRL_CONFIRM_REQUIRED: u8 = 1 << 0;
    pub const CTRL_SECURITY_PRESENT: u8 = 1 << 2;
    pub const CTRL_PUBLISH_ID_PRESENT: u8 = 1 << 3;
    pub const CTRL_RESPONDER_NDI_PRESENT: u8 = 1 << 4;
    pub const CTRL_SPECIFIC_INFO_PRESENT: u8 = 1 << 5;

    pub fn parse(body: &'a [u8]) -> Result<Self, NanError> {
        // Minimum: dialog_token(1) + type_status(1) + reason(1) + initiator_ndi(6) + ndp_id(1) + ctrl(1) = 11.
        if body.len() < 11 {
            return Err(NanError::InvalidAttributeLength);
        }
        let dialog_token = body[0];
        let ndp_type = NdpType::from_nibble(body[1] & 0x0F)?;
        let status = NdpStatus::from_nibble(body[1] >> 4)?;
        let reason_code = body[2];
        let mut initiator_ndi = [0u8; 6];
        initiator_ndi.copy_from_slice(&body[3..9]);
        let ndp_id = body[9];
        let ndp_control = body[10];
        let mut cur = 11usize;

        let publish_id = if (ndp_control & Self::CTRL_PUBLISH_ID_PRESENT) != 0 {
            let v = *body.get(cur).ok_or(NanError::Truncated)?;
            cur = cur.checked_add(1).ok_or(NanError::Truncated)?;
            Some(v)
        } else {
            None
        };

        let responder_ndi = if (ndp_control & Self::CTRL_RESPONDER_NDI_PRESENT) != 0 {
            let end = cur.checked_add(6).ok_or(NanError::Truncated)?;
            let slice = body.get(cur..end).ok_or(NanError::Truncated)?;
            cur = end;
            let mut ndi = [0u8; 6];
            ndi.copy_from_slice(slice);
            Some(ndi)
        } else {
            None
        };

        let ndp_specific_info = if (ndp_control & Self::CTRL_SPECIFIC_INFO_PRESENT) != 0 {
            let slice = body.get(cur..).ok_or(NanError::Truncated)?;
            Some(slice)
        } else {
            None
        };

        Ok(Self {
            dialog_token,
            ndp_type,
            status,
            reason_code,
            initiator_ndi,
            ndp_id,
            ndp_control,
            publish_id,
            responder_ndi,
            ndp_specific_info,
        })
    }

    pub fn encode_tlv(&self, out: &mut [u8]) -> Result<usize, NanError> {
        let mut ctrl = self.ndp_control
            & !(Self::CTRL_PUBLISH_ID_PRESENT
                | Self::CTRL_RESPONDER_NDI_PRESENT
                | Self::CTRL_SPECIFIC_INFO_PRESENT);
        let mut body_len = 11usize;
        if self.publish_id.is_some() {
            ctrl |= Self::CTRL_PUBLISH_ID_PRESENT;
            body_len = body_len.checked_add(1).ok_or(NanError::BufferTooSmall)?;
        }
        if self.responder_ndi.is_some() {
            ctrl |= Self::CTRL_RESPONDER_NDI_PRESENT;
            body_len = body_len.checked_add(6).ok_or(NanError::BufferTooSmall)?;
        }
        if let Some(info) = self.ndp_specific_info {
            ctrl |= Self::CTRL_SPECIFIC_INFO_PRESENT;
            body_len = body_len
                .checked_add(info.len())
                .ok_or(NanError::BufferTooSmall)?;
        }

        let total = write_tlv(ATTR_ID_NDP, body_len, out)?;
        out[3] = self.dialog_token;
        out[4] = (self.ndp_type as u8) | ((self.status as u8) << 4);
        out[5] = self.reason_code;
        out[6..12].copy_from_slice(&self.initiator_ndi);
        out[12] = self.ndp_id;
        out[13] = ctrl;
        let mut cur = 14usize;

        if let Some(pid) = self.publish_id {
            out[cur] = pid;
            cur += 1;
        }
        if let Some(ndi) = self.responder_ndi {
            out[cur..cur + 6].copy_from_slice(&ndi);
            cur += 6;
        }
        if let Some(info) = self.ndp_specific_info {
            out[cur..cur + info.len()].copy_from_slice(info);
        }
        Ok(total)
    }
}

/// Availability Attribute (`0x12`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AvailabilityAttr<'a> {
    pub sequence_id: u8,
    pub attribute_control: u16,
    pub raw_entries: &'a [u8],
}

impl<'a> AvailabilityAttr<'a> {
    pub fn parse(body: &'a [u8]) -> Result<Self, NanError> {
        if body.len() < 3 {
            return Err(NanError::InvalidAttributeLength);
        }
        let sequence_id = body[0];
        let attribute_control = u16::from_le_bytes([body[1], body[2]]);
        Ok(Self {
            sequence_id,
            attribute_control,
            raw_entries: &body[3..],
        })
    }

    pub fn map_id(&self) -> u8 {
        (self.attribute_control & 0x000F) as u8
    }

    pub fn entries(&self) -> AvailabilityEntryIter<'a> {
        AvailabilityEntryIter {
            buf: self.raw_entries,
            pos: 0,
            done: false,
        }
    }

    pub fn encode_tlv(&self, out: &mut [u8]) -> Result<usize, NanError> {
        let body_len = 3usize
            .checked_add(self.raw_entries.len())
            .ok_or(NanError::BufferTooSmall)?;
        let total = write_tlv(ATTR_ID_AVAILABILITY, body_len, out)?;
        out[3] = self.sequence_id;
        out[4..6].copy_from_slice(&self.attribute_control.to_le_bytes());
        out[6..total].copy_from_slice(self.raw_entries);
        Ok(total)
    }
}

/// A single entry inside an [`AvailabilityAttr`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AvailabilityEntry<'a> {
    pub entry_control: u16,
    pub body: &'a [u8],
}

/// Zero-copy iterator over entries inside an [`AvailabilityAttr`].
#[derive(Clone, Copy, Debug)]
pub struct AvailabilityEntryIter<'a> {
    buf: &'a [u8],
    pos: usize,
    done: bool,
}

impl<'a> Iterator for AvailabilityEntryIter<'a> {
    type Item = Result<AvailabilityEntry<'a>, NanError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.done || self.pos >= self.buf.len() {
            return None;
        }
        let len_lo = match self.buf.get(self.pos) {
            Some(&b) => b,
            None => {
                self.done = true;
                return Some(Err(NanError::Truncated));
            }
        };
        let len_hi = match self.buf.get(self.pos + 1) {
            Some(&b) => b,
            None => {
                self.done = true;
                return Some(Err(NanError::Truncated));
            }
        };
        let entry_len = u16::from_le_bytes([len_lo, len_hi]) as usize;
        if entry_len < 2 {
            self.done = true;
            return Some(Err(NanError::InvalidAttributeLength));
        }
        let start = match self.pos.checked_add(2) {
            Some(s) => s,
            None => {
                self.done = true;
                return Some(Err(NanError::Truncated));
            }
        };
        let end = match start.checked_add(entry_len) {
            Some(e) if e <= self.buf.len() => e,
            _ => {
                self.done = true;
                return Some(Err(NanError::Truncated));
            }
        };
        let entry_control = u16::from_le_bytes([self.buf[start], self.buf[start + 1]]);
        let body = &self.buf[start + 2..end];
        self.pos = end;
        Some(Ok(AvailabilityEntry {
            entry_control,
            body,
        }))
    }
}
