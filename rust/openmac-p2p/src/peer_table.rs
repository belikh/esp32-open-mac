use crate::attrs::{
    DeviceType, GroupId, ListenChannel, OperatingChannel, MAX_DEVICE_NAME_LEN,
};
use crate::P2pError;

/// Observed role of a discovered P2P peer.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum PeerRole {
    #[default]
    Device,
    GroupOwner,
    GroupClient,
}

/// Entry in a bounded P2P peer table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PeerEntry {
    pub device_addr: [u8; 6],
    pub intended_interface_addr: Option<[u8; 6]>,
    pub device_caps: u8,
    pub group_caps: u8,
    pub config_methods: u16,
    pub listen_channel: Option<ListenChannel>,
    pub operating_channel: Option<OperatingChannel>,
    pub primary_device_type: Option<DeviceType>,
    pub device_name: [u8; MAX_DEVICE_NAME_LEN],
    pub device_name_len: u8,
    pub role: PeerRole,
    pub rssi: i8,
    pub last_seen_ms: u64,
}

impl PeerEntry {
    pub fn new(device_addr: [u8; 6], now_ms: u64) -> Self {
        Self {
            device_addr,
            intended_interface_addr: None,
            device_caps: 0,
            group_caps: 0,
            config_methods: 0,
            listen_channel: None,
            operating_channel: None,
            primary_device_type: None,
            device_name: [0u8; MAX_DEVICE_NAME_LEN],
            device_name_len: 0,
            role: PeerRole::Device,
            rssi: 0,
            last_seen_ms: now_ms,
        }
    }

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

/// Fixed-capacity P2P peer table with expiry and bounds checking.
pub struct PeerTable<const N: usize> {
    slots: [Option<PeerEntry>; N],
}

impl<const N: usize> Default for PeerTable<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> PeerTable<N> {
    pub const fn new() -> Self {
        Self { slots: [None; N] }
    }

    pub fn len(&self) -> usize {
        self.slots.iter().filter(|s| s.is_some()).count()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn capacity(&self) -> usize {
        N
    }

    pub fn get(&self, device_addr: &[u8; 6]) -> Option<&PeerEntry> {
        self.slots
            .iter()
            .filter_map(|s| s.as_ref())
            .find(|e| &e.device_addr == device_addr)
    }

    pub fn get_mut(&mut self, device_addr: &[u8; 6]) -> Option<&mut PeerEntry> {
        self.slots
            .iter_mut()
            .filter_map(|s| s.as_mut())
            .find(|e| &e.device_addr == device_addr)
    }

    /// Insert or update a peer entry. Returns `Err(P2pError::TableFull)` if full.
    pub fn upsert(&mut self, entry: PeerEntry) -> Result<(), P2pError> {
        if let Some(existing) = self.get_mut(&entry.device_addr) {
            *existing = entry;
            return Ok(());
        }
        if let Some(slot) = self.slots.iter_mut().find(|s| s.is_none()) {
            *slot = Some(entry);
            return Ok(());
        }
        Err(P2pError::TableFull)
    }

    pub fn remove(&mut self, device_addr: &[u8; 6]) -> Option<PeerEntry> {
        for slot in &mut self.slots {
            if let Some(entry) = slot {
                if &entry.device_addr == device_addr {
                    return slot.take();
                }
            }
        }
        None
    }

    /// Remove all peers whose age `now_ms.saturating_sub(last_seen_ms) >= max_age_ms`.
    pub fn prune_expired(&mut self, now_ms: u64, max_age_ms: u64) -> usize {
        let mut removed = 0usize;
        for slot in &mut self.slots {
            if let Some(entry) = slot {
                if now_ms.saturating_sub(entry.last_seen_ms) >= max_age_ms {
                    *slot = None;
                    removed += 1;
                }
            }
        }
        removed
    }

    pub fn iter(&self) -> impl Iterator<Item = &PeerEntry> {
        self.slots.iter().filter_map(|s| s.as_ref())
    }
}

/// Active or discovered P2P Group entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GroupEntry<const C: usize> {
    pub group_id: GroupId,
    pub go_interface_addr: [u8; 6],
    pub operating_channel: OperatingChannel,
    pub clients: [Option<[u8; 6]>; C],
    pub last_seen_ms: u64,
}

impl<const C: usize> GroupEntry<C> {
    pub fn new(
        group_id: GroupId,
        go_interface_addr: [u8; 6],
        operating_channel: OperatingChannel,
        now_ms: u64,
    ) -> Self {
        Self {
            group_id,
            go_interface_addr,
            operating_channel,
            clients: [None; C],
            last_seen_ms: now_ms,
        }
    }

    pub fn client_count(&self) -> usize {
        self.clients.iter().filter(|c| c.is_some()).count()
    }

    pub fn add_client(&mut self, mac: [u8; 6]) -> Result<(), P2pError> {
        if self.clients.iter().any(|c| c.as_ref() == Some(&mac)) {
            return Ok(());
        }
        if let Some(slot) = self.clients.iter_mut().find(|c| c.is_none()) {
            *slot = Some(mac);
            return Ok(());
        }
        Err(P2pError::TableFull)
    }

    pub fn remove_client(&mut self, mac: &[u8; 6]) -> bool {
        for slot in &mut self.clients {
            if slot.as_ref() == Some(mac) {
                *slot = None;
                return true;
            }
        }
        false
    }
}

/// Fixed-capacity P2P group table with expiry and bounds checking.
pub struct GroupTable<const G: usize, const C: usize> {
    slots: [Option<GroupEntry<C>>; G],
}

impl<const G: usize, const C: usize> Default for GroupTable<G, C> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const G: usize, const C: usize> GroupTable<G, C> {
    pub const fn new() -> Self {
        Self { slots: [None; G] }
    }

    pub fn len(&self) -> usize {
        self.slots.iter().filter(|s| s.is_some()).count()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn capacity(&self) -> usize {
        G
    }

    pub fn get(&self, group_id: &GroupId) -> Option<&GroupEntry<C>> {
        self.slots
            .iter()
            .filter_map(|s| s.as_ref())
            .find(|e| e.group_id == *group_id)
    }

    pub fn get_mut(&mut self, group_id: &GroupId) -> Option<&mut GroupEntry<C>> {
        self.slots
            .iter_mut()
            .filter_map(|s| s.as_mut())
            .find(|e| e.group_id == *group_id)
    }

    pub fn upsert(&mut self, entry: GroupEntry<C>) -> Result<(), P2pError> {
        if let Some(existing) = self.get_mut(&entry.group_id) {
            *existing = entry;
            return Ok(());
        }
        if let Some(slot) = self.slots.iter_mut().find(|s| s.is_none()) {
            *slot = Some(entry);
            return Ok(());
        }
        Err(P2pError::TableFull)
    }

    pub fn remove(&mut self, group_id: &GroupId) -> Option<GroupEntry<C>> {
        for slot in &mut self.slots {
            if let Some(entry) = slot {
                if entry.group_id == *group_id {
                    return slot.take();
                }
            }
        }
        None
    }

    pub fn prune_expired(&mut self, now_ms: u64, max_age_ms: u64) -> usize {
        let mut removed = 0usize;
        for slot in &mut self.slots {
            if let Some(entry) = slot {
                if now_ms.saturating_sub(entry.last_seen_ms) >= max_age_ms {
                    *slot = None;
                    removed += 1;
                }
            }
        }
        removed
    }
}
