use crate::P2pError;

pub const P2P_ATTR_STATUS: u8 = 0;
pub const P2P_ATTR_MINOR_REASON_CODE: u8 = 1;
pub const P2P_ATTR_CAPABILITY: u8 = 2;
pub const P2P_ATTR_DEVICE_ID: u8 = 3;
pub const P2P_ATTR_GROUP_OWNER_INTENT: u8 = 4;
pub const P2P_ATTR_CONFIG_TIMEOUT: u8 = 5;
pub const P2P_ATTR_LISTEN_CHANNEL: u8 = 6;
pub const P2P_ATTR_INTENDED_INTERFACE_ADDR: u8 = 9;
pub const P2P_ATTR_CHANNEL_LIST: u8 = 11;
pub const P2P_ATTR_DEVICE_INFO: u8 = 13;
pub const P2P_ATTR_GROUP_INFO: u8 = 14;
pub const P2P_ATTR_GROUP_ID: u8 = 15;
pub const P2P_ATTR_OPERATING_CHANNEL: u8 = 17;

/// WPS attribute type for Device Name inside P2P Device Info / Client Info descriptors.
const WPS_ATTR_DEVICE_NAME: u16 = 0x1011;

pub const MAX_CHANNEL_ENTRIES: usize = 8;
pub const MAX_CHANNELS_PER_ENTRY: usize = 16;
pub const MAX_SECONDARY_DEV_TYPES: usize = 4;
pub const MAX_DEVICE_NAME_LEN: usize = 32;
pub const MAX_SSID_LEN: usize = 32;
pub const MAX_GROUP_CLIENTS: usize = 8;

/// P2P Status codes (Wi-Fi P2P Technical Specification, Table 28).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum P2pStatus {
    Success,
    FailInfoUnavailable,
    FailIncompatibleParams,
    FailLimitReached,
    FailInvalidParams,
    FailUnableToAccommodate,
    FailPreviousProtocolError,
    FailNoCommonChannels,
    FailUnknownP2pGroup,
    FailBothIntent15,
    FailIncompatibleProvisioning,
    FailRejectedByUser,
    Unknown(u8),
}

impl P2pStatus {
    pub fn from_u8(val: u8) -> Self {
        match val {
            0 => Self::Success,
            1 => Self::FailInfoUnavailable,
            2 => Self::FailIncompatibleParams,
            3 => Self::FailLimitReached,
            4 => Self::FailInvalidParams,
            5 => Self::FailUnableToAccommodate,
            6 => Self::FailPreviousProtocolError,
            7 => Self::FailNoCommonChannels,
            8 => Self::FailUnknownP2pGroup,
            9 => Self::FailBothIntent15,
            10 => Self::FailIncompatibleProvisioning,
            11 => Self::FailRejectedByUser,
            other => Self::Unknown(other),
        }
    }

    pub fn to_u8(self) -> u8 {
        match self {
            Self::Success => 0,
            Self::FailInfoUnavailable => 1,
            Self::FailIncompatibleParams => 2,
            Self::FailLimitReached => 3,
            Self::FailInvalidParams => 4,
            Self::FailUnableToAccommodate => 5,
            Self::FailPreviousProtocolError => 6,
            Self::FailNoCommonChannels => 7,
            Self::FailUnknownP2pGroup => 8,
            Self::FailBothIntent15 => 9,
            Self::FailIncompatibleProvisioning => 10,
            Self::FailRejectedByUser => 11,
            Self::Unknown(v) => v,
        }
    }
}

/// P2P Device and Group Capability bitmaps.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct P2pCapability {
    pub device_caps: u8,
    pub group_caps: u8,
}

impl P2pCapability {
    pub const DEV_CAP_SERVICE_DISCOVERY: u8 = 1 << 0;
    pub const DEV_CAP_CLIENT_DISCOVERABILITY: u8 = 1 << 1;
    pub const DEV_CAP_CONCURRENT_OP: u8 = 1 << 2;
    pub const DEV_CAP_INFRA_MANAGED: u8 = 1 << 3;
    pub const DEV_CAP_DEVICE_LIMIT: u8 = 1 << 4;
    pub const DEV_CAP_INVITATION_PROC: u8 = 1 << 5;

    pub const GROUP_CAP_GROUP_OWNER: u8 = 1 << 0;
    pub const GROUP_CAP_PERSISTENT_GROUP: u8 = 1 << 1;
    pub const GROUP_CAP_GROUP_LIMIT: u8 = 1 << 2;
    pub const GROUP_CAP_INTRA_BSS_DIST: u8 = 1 << 3;
    pub const GROUP_CAP_CROSS_CONN: u8 = 1 << 4;
    pub const GROUP_CAP_PERSISTENT_RECONN: u8 = 1 << 5;
    pub const GROUP_CAP_GROUP_FORMATION: u8 = 1 << 6;
}

/// Group Owner Intent (0..=15) and tie-breaker bit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GroupOwnerIntent {
    pub intent: u8,
    pub tie_breaker: bool,
}

impl GroupOwnerIntent {
    pub fn new(intent: u8, tie_breaker: bool) -> Result<Self, P2pError> {
        if intent > 15 {
            return Err(P2pError::InvalidGoIntent(intent));
        }
        Ok(Self {
            intent,
            tie_breaker,
        })
    }

    pub fn to_byte(self) -> u8 {
        ((self.intent & 0x0F) << 1) | u8::from(self.tie_breaker)
    }

    pub fn from_byte(byte: u8) -> Result<Self, P2pError> {
        let intent = byte >> 1;
        if intent > 15 {
            return Err(P2pError::InvalidGoIntent(intent));
        }
        Ok(Self {
            intent,
            tie_breaker: (byte & 0x01) != 0,
        })
    }
}

/// Configuration Timeout attribute (in units of 10 ms).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct P2pConfigTimeout {
    pub go_config_timeout: u8,
    pub client_config_timeout: u8,
}

/// Listen Channel attribute.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ListenChannel {
    pub country: [u8; 3],
    pub operating_class: u8,
    pub channel: u8,
}

/// Operating Channel attribute.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OperatingChannel {
    pub country: [u8; 3],
    pub operating_class: u8,
    pub channel: u8,
}

/// One operating-class entry inside a P2P Channel List attribute.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChannelEntry {
    pub operating_class: u8,
    pub channels: [u8; MAX_CHANNELS_PER_ENTRY],
    pub len: u8,
}

impl Default for ChannelEntry {
    fn default() -> Self {
        Self {
            operating_class: 0,
            channels: [0u8; MAX_CHANNELS_PER_ENTRY],
            len: 0,
        }
    }
}

impl ChannelEntry {
    pub fn channels(&self) -> &[u8] {
        let n = (self.len as usize).min(MAX_CHANNELS_PER_ENTRY);
        &self.channels[..n]
    }
}

/// P2P Channel List attribute with bounded fixed-size storage.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChannelList {
    pub country: [u8; 3],
    pub entries: [ChannelEntry; MAX_CHANNEL_ENTRIES],
    pub entry_count: u8,
}

impl Default for ChannelList {
    fn default() -> Self {
        Self {
            country: [b'X', b'X', 0x04],
            entries: [ChannelEntry::default(); MAX_CHANNEL_ENTRIES],
            entry_count: 0,
        }
    }
}

impl ChannelList {
    pub fn entries(&self) -> &[ChannelEntry] {
        let n = (self.entry_count as usize).min(MAX_CHANNEL_ENTRIES);
        &self.entries[..n]
    }

    pub fn push_entry(&mut self, operating_class: u8, channels: &[u8]) -> Result<(), P2pError> {
        let idx = self.entry_count as usize;
        if idx >= MAX_CHANNEL_ENTRIES || channels.len() > MAX_CHANNELS_PER_ENTRY {
            return Err(P2pError::TableFull);
        }
        let mut entry = ChannelEntry {
            operating_class,
            channels: [0u8; MAX_CHANNELS_PER_ENTRY],
            len: channels.len() as u8,
        };
        entry.channels[..channels.len()].copy_from_slice(channels);
        self.entries[idx] = entry;
        self.entry_count += 1;
        Ok(())
    }
}

/// 8-octet Primary/Secondary Device Type field (big-endian category/subcategory).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct DeviceType {
    pub category: u16,
    pub oui: [u8; 4],
    pub sub_category: u16,
}

impl DeviceType {
    pub fn encode(&self, out: &mut [u8]) -> Result<usize, P2pError> {
        let dst = out.get_mut(..8).ok_or(P2pError::BufferTooSmall)?;
        dst[0..2].copy_from_slice(&self.category.to_be_bytes());
        dst[2..6].copy_from_slice(&self.oui);
        dst[6..8].copy_from_slice(&self.sub_category.to_be_bytes());
        Ok(8)
    }

    pub fn decode(input: &[u8]) -> Result<Self, P2pError> {
        let src = input.get(..8).ok_or(P2pError::Truncated)?;
        Ok(Self {
            category: u16::from_be_bytes([src[0], src[1]]),
            oui: [src[2], src[3], src[4], src[5]],
            sub_category: u16::from_be_bytes([src[6], src[7]]),
        })
    }
}

/// P2P Device Info attribute.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeviceInfo {
    pub device_addr: [u8; 6],
    pub config_methods: u16,
    pub primary_device_type: DeviceType,
    pub secondary_device_types: [DeviceType; MAX_SECONDARY_DEV_TYPES],
    pub secondary_count: u8,
    pub device_name: [u8; MAX_DEVICE_NAME_LEN],
    pub device_name_len: u8,
}

impl Default for DeviceInfo {
    fn default() -> Self {
        Self {
            device_addr: [0u8; 6],
            config_methods: 0,
            primary_device_type: DeviceType::default(),
            secondary_device_types: [DeviceType::default(); MAX_SECONDARY_DEV_TYPES],
            secondary_count: 0,
            device_name: [0u8; MAX_DEVICE_NAME_LEN],
            device_name_len: 0,
        }
    }
}

impl DeviceInfo {
    pub fn device_name(&self) -> &[u8] {
        let n = (self.device_name_len as usize).min(MAX_DEVICE_NAME_LEN);
        &self.device_name[..n]
    }

    pub fn set_device_name(&mut self, name: &[u8]) -> Result<(), P2pError> {
        if name.len() > MAX_DEVICE_NAME_LEN {
            return Err(P2pError::InvalidDeviceNameLength(name.len()));
        }
        self.device_name = [0u8; MAX_DEVICE_NAME_LEN];
        self.device_name[..name.len()].copy_from_slice(name);
        self.device_name_len = name.len() as u8;
        Ok(())
    }

    pub fn secondary_device_types(&self) -> &[DeviceType] {
        let n = (self.secondary_count as usize).min(MAX_SECONDARY_DEV_TYPES);
        &self.secondary_device_types[..n]
    }
}

/// P2P Group ID attribute (GO device address + SSID).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GroupId {
    pub device_addr: [u8; 6],
    pub ssid: [u8; MAX_SSID_LEN],
    pub ssid_len: u8,
}

impl Default for GroupId {
    fn default() -> Self {
        Self {
            device_addr: [0u8; 6],
            ssid: [0u8; MAX_SSID_LEN],
            ssid_len: 0,
        }
    }
}

impl GroupId {
    pub fn new(device_addr: [u8; 6], ssid: &[u8]) -> Result<Self, P2pError> {
        if ssid.len() > MAX_SSID_LEN {
            return Err(P2pError::InvalidSsidLength(ssid.len()));
        }
        let mut buf = [0u8; MAX_SSID_LEN];
        buf[..ssid.len()].copy_from_slice(ssid);
        Ok(Self {
            device_addr,
            ssid: buf,
            ssid_len: ssid.len() as u8,
        })
    }

    pub fn ssid(&self) -> &[u8] {
        let n = (self.ssid_len as usize).min(MAX_SSID_LEN);
        &self.ssid[..n]
    }
}

/// Single P2P Client Info Descriptor inside a Group Info attribute.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct P2pClientInfoDescriptor {
    pub device_addr: [u8; 6],
    pub interface_addr: [u8; 6],
    pub device_caps: u8,
    pub config_methods: u16,
    pub primary_device_type: DeviceType,
    pub secondary_device_types: [DeviceType; MAX_SECONDARY_DEV_TYPES],
    pub secondary_count: u8,
    pub device_name: [u8; MAX_DEVICE_NAME_LEN],
    pub device_name_len: u8,
}

impl Default for P2pClientInfoDescriptor {
    fn default() -> Self {
        Self {
            device_addr: [0u8; 6],
            interface_addr: [0u8; 6],
            device_caps: 0,
            config_methods: 0,
            primary_device_type: DeviceType::default(),
            secondary_device_types: [DeviceType::default(); MAX_SECONDARY_DEV_TYPES],
            secondary_count: 0,
            device_name: [0u8; MAX_DEVICE_NAME_LEN],
            device_name_len: 0,
        }
    }
}

impl P2pClientInfoDescriptor {
    pub fn device_name(&self) -> &[u8] {
        let n = (self.device_name_len as usize).min(MAX_DEVICE_NAME_LEN);
        &self.device_name[..n]
    }

    pub fn set_device_name(&mut self, name: &[u8]) -> Result<(), P2pError> {
        if name.len() > MAX_DEVICE_NAME_LEN {
            return Err(P2pError::InvalidDeviceNameLength(name.len()));
        }
        self.device_name = [0u8; MAX_DEVICE_NAME_LEN];
        self.device_name[..name.len()].copy_from_slice(name);
        self.device_name_len = name.len() as u8;
        Ok(())
    }
}

/// P2P Group Info attribute containing bounded client descriptors.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GroupInfo {
    pub clients: [P2pClientInfoDescriptor; MAX_GROUP_CLIENTS],
    pub client_count: u8,
}

impl Default for GroupInfo {
    fn default() -> Self {
        Self {
            clients: [P2pClientInfoDescriptor::default(); MAX_GROUP_CLIENTS],
            client_count: 0,
        }
    }
}

impl GroupInfo {
    pub fn clients(&self) -> &[P2pClientInfoDescriptor] {
        let n = (self.client_count as usize).min(MAX_GROUP_CLIENTS);
        &self.clients[..n]
    }

    pub fn push_client(&mut self, client: P2pClientInfoDescriptor) -> Result<(), P2pError> {
        let idx = self.client_count as usize;
        if idx >= MAX_GROUP_CLIENTS {
            return Err(P2pError::TableFull);
        }
        self.clients[idx] = client;
        self.client_count += 1;
        Ok(())
    }
}

/// Unparsed raw P2P attribute view.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RawAttr<'a> {
    pub id: u8,
    pub value: &'a [u8],
}

/// Typed P2P attribute representation.
///
/// Kept inline (without heap boxing) so parsing remains strictly `no_std` and alloc-free.
#[allow(clippy::large_enum_variant)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum P2pAttr {
    Status(P2pStatus),
    MinorReasonCode(u8),
    Capability(P2pCapability),
    DeviceId([u8; 6]),
    GroupOwnerIntent(GroupOwnerIntent),
    ConfigurationTimeout(P2pConfigTimeout),
    ListenChannel(ListenChannel),
    IntendedInterfaceAddress([u8; 6]),
    ChannelList(ChannelList),
    DeviceInfo(DeviceInfo),
    GroupInfo(GroupInfo),
    GroupId(GroupId),
    OperatingChannel(OperatingChannel),
    Unknown { id: u8, len: u16 },
}

/// Zero-allocation iterator over a P2P attribute TLV stream (`id: u8`, `len: u16 LE`, `value`).
pub struct AttrIter<'a> {
    rest: &'a [u8],
}

impl<'a> AttrIter<'a> {
    pub fn new(buf: &'a [u8]) -> Self {
        Self { rest: buf }
    }
}

impl<'a> Iterator for AttrIter<'a> {
    type Item = Result<RawAttr<'a>, P2pError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.rest.is_empty() {
            return None;
        }
        let header = match self.rest.get(..3) {
            Some(h) => h,
            None => {
                self.rest = &[];
                return Some(Err(P2pError::Truncated));
            }
        };
        let id = header[0];
        let len = u16::from_le_bytes([header[1], header[2]]) as usize;
        let end = match 3usize.checked_add(len) {
            Some(e) => e,
            None => {
                self.rest = &[];
                return Some(Err(P2pError::Truncated));
            }
        };
        let value = match self.rest.get(3..end) {
            Some(v) => v,
            None => {
                self.rest = &[];
                return Some(Err(P2pError::Truncated));
            }
        };
        self.rest = match self.rest.get(end..) {
            Some(rem) => rem,
            None => &[],
        };
        Some(Ok(RawAttr { id, value }))
    }
}

fn decode_wps_device_name(input: &[u8]) -> Result<([u8; MAX_DEVICE_NAME_LEN], u8), P2pError> {
    let hdr = input.get(..4).ok_or(P2pError::InvalidWpsTlv)?;
    let wps_type = u16::from_be_bytes([hdr[0], hdr[1]]);
    let wps_len = u16::from_be_bytes([hdr[2], hdr[3]]) as usize;
    if wps_type != WPS_ATTR_DEVICE_NAME {
        return Err(P2pError::InvalidWpsTlv);
    }
    let end = 4usize.checked_add(wps_len).ok_or(P2pError::InvalidWpsTlv)?;
    if end != input.len() {
        return Err(P2pError::InvalidWpsTlv);
    }
    if wps_len > MAX_DEVICE_NAME_LEN {
        return Err(P2pError::InvalidDeviceNameLength(wps_len));
    }
    let name_slice = input.get(4..end).ok_or(P2pError::InvalidWpsTlv)?;
    let mut name = [0u8; MAX_DEVICE_NAME_LEN];
    name[..wps_len].copy_from_slice(name_slice);
    Ok((name, wps_len as u8))
}

fn encode_wps_device_name(name: &[u8], out: &mut [u8]) -> Result<usize, P2pError> {
    if name.len() > MAX_DEVICE_NAME_LEN {
        return Err(P2pError::InvalidDeviceNameLength(name.len()));
    }
    let total = 4usize.checked_add(name.len()).ok_or(P2pError::BufferTooSmall)?;
    let dst = out.get_mut(..total).ok_or(P2pError::BufferTooSmall)?;
    dst[0..2].copy_from_slice(&WPS_ATTR_DEVICE_NAME.to_be_bytes());
    dst[2..4].copy_from_slice(&(name.len() as u16).to_be_bytes());
    dst[4..total].copy_from_slice(name);
    Ok(total)
}

fn parse_mac(value: &[u8], id: u8) -> Result<[u8; 6], P2pError> {
    let slice = value
        .get(..6)
        .ok_or(P2pError::InvalidAttributeLength {
            id,
            len: value.len() as u16,
        })?;
    if value.len() != 6 {
        return Err(P2pError::InvalidAttributeLength {
            id,
            len: value.len() as u16,
        });
    }
    Ok([slice[0], slice[1], slice[2], slice[3], slice[4], slice[5]])
}

/// Parse a raw P2P attribute TLV into a typed `P2pAttr`.
pub fn parse_attr(raw: RawAttr<'_>) -> Result<P2pAttr, P2pError> {
    let id = raw.id;
    let v = raw.value;
    let len_u16 = u16::try_from(v.len()).map_err(|_| P2pError::InvalidAttributeLength {
        id,
        len: u16::MAX,
    })?;
    match id {
        P2P_ATTR_STATUS => {
            if v.len() != 1 {
                return Err(P2pError::InvalidAttributeLength { id, len: len_u16 });
            }
            Ok(P2pAttr::Status(P2pStatus::from_u8(v[0])))
        }
        P2P_ATTR_MINOR_REASON_CODE => {
            if v.len() != 1 {
                return Err(P2pError::InvalidAttributeLength { id, len: len_u16 });
            }
            Ok(P2pAttr::MinorReasonCode(v[0]))
        }
        P2P_ATTR_CAPABILITY => {
            if v.len() != 2 {
                return Err(P2pError::InvalidAttributeLength { id, len: len_u16 });
            }
            Ok(P2pAttr::Capability(P2pCapability {
                device_caps: v[0],
                group_caps: v[1],
            }))
        }
        P2P_ATTR_DEVICE_ID => Ok(P2pAttr::DeviceId(parse_mac(v, id)?)),
        P2P_ATTR_GROUP_OWNER_INTENT => {
            if v.len() != 1 {
                return Err(P2pError::InvalidAttributeLength { id, len: len_u16 });
            }
            Ok(P2pAttr::GroupOwnerIntent(GroupOwnerIntent::from_byte(
                v[0],
            )?))
        }
        P2P_ATTR_CONFIG_TIMEOUT => {
            if v.len() != 2 {
                return Err(P2pError::InvalidAttributeLength { id, len: len_u16 });
            }
            Ok(P2pAttr::ConfigurationTimeout(P2pConfigTimeout {
                go_config_timeout: v[0],
                client_config_timeout: v[1],
            }))
        }
        P2P_ATTR_LISTEN_CHANNEL => {
            if v.len() != 5 {
                return Err(P2pError::InvalidAttributeLength { id, len: len_u16 });
            }
            Ok(P2pAttr::ListenChannel(ListenChannel {
                country: [v[0], v[1], v[2]],
                operating_class: v[3],
                channel: v[4],
            }))
        }
        P2P_ATTR_OPERATING_CHANNEL => {
            if v.len() != 5 {
                return Err(P2pError::InvalidAttributeLength { id, len: len_u16 });
            }
            Ok(P2pAttr::OperatingChannel(OperatingChannel {
                country: [v[0], v[1], v[2]],
                operating_class: v[3],
                channel: v[4],
            }))
        }
        P2P_ATTR_INTENDED_INTERFACE_ADDR => {
            Ok(P2pAttr::IntendedInterfaceAddress(parse_mac(v, id)?))
        }
        P2P_ATTR_CHANNEL_LIST => {
            let country_slice = v
                .get(..3)
                .ok_or(P2pError::InvalidAttributeLength { id, len: len_u16 })?;
            let mut list = ChannelList {
                country: [country_slice[0], country_slice[1], country_slice[2]],
                entries: [ChannelEntry::default(); MAX_CHANNEL_ENTRIES],
                entry_count: 0,
            };
            let mut off = 3usize;
            while off < v.len() {
                let hdr = v.get(off..off + 2).ok_or(P2pError::Truncated)?;
                let op_class = hdr[0];
                let num_ch = hdr[1] as usize;
                off = off.checked_add(2).ok_or(P2pError::Truncated)?;
                let end = off.checked_add(num_ch).ok_or(P2pError::Truncated)?;
                let ch_slice = v.get(off..end).ok_or(P2pError::Truncated)?;
                list.push_entry(op_class, ch_slice)?;
                off = end;
            }
            Ok(P2pAttr::ChannelList(list))
        }
        P2P_ATTR_DEVICE_INFO => {
            let base = v
                .get(..17)
                .ok_or(P2pError::InvalidAttributeLength { id, len: len_u16 })?;
            let mut info = DeviceInfo {
                device_addr: [base[0], base[1], base[2], base[3], base[4], base[5]],
                config_methods: u16::from_be_bytes([base[6], base[7]]),
                primary_device_type: DeviceType::decode(&base[8..16])?,
                ..DeviceInfo::default()
            };
            let num_sec = base[16] as usize;
            if num_sec > MAX_SECONDARY_DEV_TYPES {
                return Err(P2pError::InvalidAttributeValue { id });
            }
            let mut off = 17usize;
            for slot in info.secondary_device_types.iter_mut().take(num_sec) {
                let end = off.checked_add(8).ok_or(P2pError::Truncated)?;
                let dt_slice = v.get(off..end).ok_or(P2pError::Truncated)?;
                *slot = DeviceType::decode(dt_slice)?;
                off = end;
            }
            info.secondary_count = num_sec as u8;
            let name_tlv = v.get(off..).ok_or(P2pError::Truncated)?;
            let (name, name_len) = decode_wps_device_name(name_tlv)?;
            info.device_name = name;
            info.device_name_len = name_len;
            Ok(P2pAttr::DeviceInfo(info))
        }
        P2P_ATTR_GROUP_ID => {
            let mac_slice = v
                .get(..6)
                .ok_or(P2pError::InvalidAttributeLength { id, len: len_u16 })?;
            let ssid = v.get(6..).ok_or(P2pError::Truncated)?;
            let gid = GroupId::new(
                [
                    mac_slice[0],
                    mac_slice[1],
                    mac_slice[2],
                    mac_slice[3],
                    mac_slice[4],
                    mac_slice[5],
                ],
                ssid,
            )?;
            Ok(P2pAttr::GroupId(gid))
        }
        P2P_ATTR_GROUP_INFO => {
            let mut group = GroupInfo::default();
            let mut off = 0usize;
            while off < v.len() {
                let desc_len = *v.get(off).ok_or(P2pError::Truncated)? as usize;
                off = off.checked_add(1).ok_or(P2pError::Truncated)?;
                let desc_end = off.checked_add(desc_len).ok_or(P2pError::Truncated)?;
                let desc = v.get(off..desc_end).ok_or(P2pError::Truncated)?;
                let base = desc.get(..24).ok_or(P2pError::InvalidAttributeLength {
                    id,
                    len: desc_len as u16,
                })?;
                let mut client = P2pClientInfoDescriptor {
                    device_addr: [base[0], base[1], base[2], base[3], base[4], base[5]],
                    interface_addr: [base[6], base[7], base[8], base[9], base[10], base[11]],
                    device_caps: base[12],
                    config_methods: u16::from_be_bytes([base[13], base[14]]),
                    primary_device_type: DeviceType::decode(&base[15..23])?,
                    ..P2pClientInfoDescriptor::default()
                };
                let num_sec = base[23] as usize;
                if num_sec > MAX_SECONDARY_DEV_TYPES {
                    return Err(P2pError::InvalidAttributeValue { id });
                }
                let mut coff = 24usize;
                for slot in client.secondary_device_types.iter_mut().take(num_sec) {
                    let end = coff.checked_add(8).ok_or(P2pError::Truncated)?;
                    let dt_slice = desc.get(coff..end).ok_or(P2pError::Truncated)?;
                    *slot = DeviceType::decode(dt_slice)?;
                    coff = end;
                }
                client.secondary_count = num_sec as u8;
                let name_tlv = desc.get(coff..).ok_or(P2pError::Truncated)?;
                let (name, name_len) = decode_wps_device_name(name_tlv)?;
                client.device_name = name;
                client.device_name_len = name_len;
                group.push_client(client)?;
                off = desc_end;
            }
            Ok(P2pAttr::GroupInfo(group))
        }
        other => Ok(P2pAttr::Unknown {
            id: other,
            len: len_u16,
        }),
    }
}

fn write_tlv_header(out: &mut [u8], id: u8, payload_len: usize) -> Result<usize, P2pError> {
    let len_u16 = u16::try_from(payload_len).map_err(|_| P2pError::BufferTooSmall)?;
    let total = 3usize
        .checked_add(payload_len)
        .ok_or(P2pError::BufferTooSmall)?;
    if out.len() < total {
        return Err(P2pError::BufferTooSmall);
    }
    let hdr = out.get_mut(..3).ok_or(P2pError::BufferTooSmall)?;
    hdr[0] = id;
    hdr[1..3].copy_from_slice(&len_u16.to_le_bytes());
    Ok(total)
}

/// Encode a typed `P2pAttr` into `out` and return the number of bytes written.
pub fn encode_attr(attr: &P2pAttr, out: &mut [u8]) -> Result<usize, P2pError> {
    match attr {
        P2pAttr::Status(status) => {
            let total = write_tlv_header(out, P2P_ATTR_STATUS, 1)?;
            out[3] = status.to_u8();
            Ok(total)
        }
        P2pAttr::MinorReasonCode(code) => {
            let total = write_tlv_header(out, P2P_ATTR_MINOR_REASON_CODE, 1)?;
            out[3] = *code;
            Ok(total)
        }
        P2pAttr::Capability(cap) => {
            let total = write_tlv_header(out, P2P_ATTR_CAPABILITY, 2)?;
            out[3] = cap.device_caps;
            out[4] = cap.group_caps;
            Ok(total)
        }
        P2pAttr::DeviceId(mac) => {
            let total = write_tlv_header(out, P2P_ATTR_DEVICE_ID, 6)?;
            out[3..9].copy_from_slice(mac);
            Ok(total)
        }
        P2pAttr::GroupOwnerIntent(goi) => {
            if goi.intent > 15 {
                return Err(P2pError::InvalidGoIntent(goi.intent));
            }
            let total = write_tlv_header(out, P2P_ATTR_GROUP_OWNER_INTENT, 1)?;
            out[3] = goi.to_byte();
            Ok(total)
        }
        P2pAttr::ConfigurationTimeout(ct) => {
            let total = write_tlv_header(out, P2P_ATTR_CONFIG_TIMEOUT, 2)?;
            out[3] = ct.go_config_timeout;
            out[4] = ct.client_config_timeout;
            Ok(total)
        }
        P2pAttr::ListenChannel(lc) => {
            let total = write_tlv_header(out, P2P_ATTR_LISTEN_CHANNEL, 5)?;
            out[3..6].copy_from_slice(&lc.country);
            out[6] = lc.operating_class;
            out[7] = lc.channel;
            Ok(total)
        }
        P2pAttr::OperatingChannel(oc) => {
            let total = write_tlv_header(out, P2P_ATTR_OPERATING_CHANNEL, 5)?;
            out[3..6].copy_from_slice(&oc.country);
            out[6] = oc.operating_class;
            out[7] = oc.channel;
            Ok(total)
        }
        P2pAttr::IntendedInterfaceAddress(mac) => {
            let total = write_tlv_header(out, P2P_ATTR_INTENDED_INTERFACE_ADDR, 6)?;
            out[3..9].copy_from_slice(mac);
            Ok(total)
        }
        P2pAttr::ChannelList(list) => {
            let mut payload_len = 3usize;
            for entry in list.entries() {
                payload_len = payload_len
                    .checked_add(2 + entry.channels().len())
                    .ok_or(P2pError::BufferTooSmall)?;
            }
            let total = write_tlv_header(out, P2P_ATTR_CHANNEL_LIST, payload_len)?;
            out[3..6].copy_from_slice(&list.country);
            let mut off = 6usize;
            for entry in list.entries() {
                let chs = entry.channels();
                out[off] = entry.operating_class;
                out[off + 1] = chs.len() as u8;
                off += 2;
                out[off..off + chs.len()].copy_from_slice(chs);
                off += chs.len();
            }
            Ok(total)
        }
        P2pAttr::DeviceInfo(info) => {
            let sec = info.secondary_device_types();
            let name = info.device_name();
            let payload_len = 17usize
                .checked_add(sec.len() * 8)
                .and_then(|n| n.checked_add(4 + name.len()))
                .ok_or(P2pError::BufferTooSmall)?;
            let total = write_tlv_header(out, P2P_ATTR_DEVICE_INFO, payload_len)?;
            out[3..9].copy_from_slice(&info.device_addr);
            out[9..11].copy_from_slice(&info.config_methods.to_be_bytes());
            info.primary_device_type.encode(&mut out[11..19])?;
            out[19] = sec.len() as u8;
            let mut off = 20usize;
            for dt in sec {
                dt.encode(&mut out[off..off + 8])?;
                off += 8;
            }
            let n = encode_wps_device_name(name, &mut out[off..])?;
            debug_assert_eq!(off + n, total);
            Ok(total)
        }
        P2pAttr::GroupId(gid) => {
            let ssid = gid.ssid();
            let payload_len = 6usize
                .checked_add(ssid.len())
                .ok_or(P2pError::BufferTooSmall)?;
            let total = write_tlv_header(out, P2P_ATTR_GROUP_ID, payload_len)?;
            out[3..9].copy_from_slice(&gid.device_addr);
            out[9..9 + ssid.len()].copy_from_slice(ssid);
            Ok(total)
        }
        P2pAttr::GroupInfo(group) => {
            let mut payload_len = 0usize;
            for c in group.clients() {
                let sec_len = (c.secondary_count as usize).min(MAX_SECONDARY_DEV_TYPES) * 8;
                let name_len = (c.device_name_len as usize).min(MAX_DEVICE_NAME_LEN);
                let desc_len = 24usize
                    .checked_add(sec_len)
                    .and_then(|n| n.checked_add(4 + name_len))
                    .ok_or(P2pError::BufferTooSmall)?;
                if desc_len > u8::MAX as usize {
                    return Err(P2pError::InvalidAttributeValue {
                        id: P2P_ATTR_GROUP_INFO,
                    });
                }
                payload_len = payload_len
                    .checked_add(1 + desc_len)
                    .ok_or(P2pError::BufferTooSmall)?;
            }
            let total = write_tlv_header(out, P2P_ATTR_GROUP_INFO, payload_len)?;
            let mut off = 3usize;
            for c in group.clients() {
                let sec_n = (c.secondary_count as usize).min(MAX_SECONDARY_DEV_TYPES);
                let name = c.device_name();
                let desc_len = 24 + sec_n * 8 + 4 + name.len();
                out[off] = desc_len as u8;
                off += 1;
                out[off..off + 6].copy_from_slice(&c.device_addr);
                out[off + 6..off + 12].copy_from_slice(&c.interface_addr);
                out[off + 12] = c.device_caps;
                out[off + 13..off + 15].copy_from_slice(&c.config_methods.to_be_bytes());
                c.primary_device_type.encode(&mut out[off + 15..off + 23])?;
                out[off + 23] = sec_n as u8;
                off += 24;
                for dt in &c.secondary_device_types[..sec_n] {
                    dt.encode(&mut out[off..off + 8])?;
                    off += 8;
                }
                let n = encode_wps_device_name(name, &mut out[off..])?;
                off += n;
            }
            debug_assert_eq!(off, total);
            Ok(total)
        }
        P2pAttr::Unknown { id, .. } => Err(P2pError::InvalidAttributeValue { id: *id }),
    }
}
