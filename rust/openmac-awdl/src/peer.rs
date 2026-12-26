//! Fixed-capacity AWDL peer table with expiry and bounds checks.

use crate::tlv::{ElectionParams, SyncParams, VersionInfo};
use crate::{AwdlError, MacAddr};

/// Default peer expiry timeout (5 seconds in microseconds).
pub const DEFAULT_PEER_TIMEOUT_US: u64 = 5_000_000;

/// Single tracked AWDL neighbour entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PeerEntry {
    /// Neighbour MAC address.
    pub addr: MacAddr,
    /// Last received signal strength indication in dBm.
    pub rssi: i8,
    /// Timestamp (microseconds) of the last valid frame from this peer.
    pub last_seen_us: u64,
    /// Last advertised protocol version and device class.
    pub version: Option<VersionInfo>,
    /// Last advertised synchronisation parameters.
    pub sync: Option<SyncParams>,
    /// Last advertised election parameters.
    pub election: Option<ElectionParams>,
    /// Current master MAC reported by this peer.
    pub top_master: Option<MacAddr>,
    /// Number of valid AWDL frames observed from this peer.
    pub rx_count: u32,
}

impl PeerEntry {
    /// Create a minimal peer entry.
    pub const fn new(addr: MacAddr, rssi: i8, now_us: u64) -> Self {
        Self {
            addr,
            rssi,
            last_seen_us: now_us,
            version: None,
            sync: None,
            election: None,
            top_master: None,
            rx_count: 1,
        }
    }
}

/// Fixed-capacity table storing up to `N` AWDL peers without heap allocation.
pub struct PeerTable<const N: usize> {
    slots: [Option<PeerEntry>; N],
    timeout_us: u64,
}

impl<const N: usize> PeerTable<N> {
    /// Create an empty peer table with the given expiry timeout in microseconds.
    pub const fn new(timeout_us: u64) -> Self {
        Self {
            slots: [None; N],
            timeout_us,
        }
    }

    /// Check whether a MAC address is valid for insertion (non-zero, unicast).
    #[inline]
    pub const fn is_valid_unicast(addr: MacAddr) -> bool {
        let all_zero = addr[0] == 0
            && addr[1] == 0
            && addr[2] == 0
            && addr[3] == 0
            && addr[4] == 0
            && addr[5] == 0;
        !all_zero && (addr[0] & 0x01) == 0
    }

    /// Number of currently occupied peer slots.
    pub fn len(&self) -> usize {
        self.slots.iter().filter(|s| s.is_some()).count()
    }

    /// Whether the peer table contains no active entries.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Maximum number of peers this table can store.
    #[inline]
    pub const fn capacity(&self) -> usize {
        N
    }

    /// Look up a peer by MAC address.
    pub fn get(&self, addr: MacAddr) -> Option<&PeerEntry> {
        self.slots
            .iter()
            .filter_map(|s| s.as_ref())
            .find(|p| p.addr == addr)
    }

    /// Insert or update a peer entry.
    ///
    /// If the table is full, expired entries relative to `now_us` are reclaimed
    /// first. If no expired entry exists, returns [`AwdlError::PeerTableFull`].
    pub fn upsert(
        &mut self,
        addr: MacAddr,
        rssi: i8,
        now_us: u64,
        version: Option<VersionInfo>,
        sync: Option<SyncParams>,
        election: Option<ElectionParams>,
    ) -> Result<&PeerEntry, AwdlError> {
        if !Self::is_valid_unicast(addr) {
            return Err(AwdlError::InvalidMacAddress);
        }

        // Update existing entry if present.
        if let Some(pos) = self
            .slots
            .iter()
            .position(|s| matches!(s, Some(p) if p.addr == addr))
        {
            if let Some(Some(entry)) = self.slots.get_mut(pos) {
                entry.rssi = rssi;
                entry.last_seen_us = now_us;
                entry.rx_count = entry.rx_count.saturating_add(1);
                if version.is_some() {
                    entry.version = version;
                }
                if sync.is_some() {
                    entry.sync = sync;
                }
                if let Some(el) = election {
                    entry.top_master = Some(el.top_master_addr);
                    entry.election = Some(el);
                }
                return Ok(entry);
            }
        }

        // Find a free slot, reclaiming expired entries if necessary.
        let mut target_idx = self.slots.iter().position(|s| s.is_none());
        if target_idx.is_none() {
            let _ = self.expire(now_us);
            target_idx = self.slots.iter().position(|s| s.is_none());
        }

        let idx = target_idx.ok_or(AwdlError::PeerTableFull)?;
        let mut entry = PeerEntry::new(addr, rssi, now_us);
        entry.version = version;
        entry.sync = sync;
        if let Some(el) = election {
            entry.top_master = Some(el.top_master_addr);
            entry.election = Some(el);
        }
        self.slots[idx] = Some(entry);
        match self.slots.get(idx).and_then(|s| s.as_ref()) {
            Some(p) => Ok(p),
            None => Err(AwdlError::PeerTableFull),
        }
    }

    /// Remove a peer by MAC address, returning the removed entry if present.
    pub fn remove(&mut self, addr: MacAddr) -> Option<PeerEntry> {
        let pos = self
            .slots
            .iter()
            .position(|s| matches!(s, Some(p) if p.addr == addr))?;
        self.slots.get_mut(pos).and_then(Option::take)
    }

    /// Evict all peers whose `last_seen_us` is at least `timeout_us` behind `now_us`.
    ///
    /// Returns the number of evicted peers.
    pub fn expire(&mut self, now_us: u64) -> usize {
        let mut removed = 0usize;
        for slot in self.slots.iter_mut() {
            if let Some(entry) = slot.as_ref() {
                if now_us.saturating_sub(entry.last_seen_us) >= self.timeout_us {
                    *slot = None;
                    removed += 1;
                }
            }
        }
        removed
    }

    /// Iterate over active peer entries.
    pub fn iter(&self) -> impl Iterator<Item = &PeerEntry> {
        self.slots.iter().filter_map(|s| s.as_ref())
    }
}
