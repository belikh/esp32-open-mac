//! Fixed-capacity Sony PSP Ad-Hoc peer table with expiry and bounds checks.

use crate::ie::PspIeFlags;
use crate::ssid::{ProductCode, RoomName};
use crate::PspError;

/// Default maximum number of tracked PSP Ad-Hoc peers.
pub const DEFAULT_MAX_PEERS: usize = 16;

/// Single discovered Sony PSP Ad-Hoc peer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PeerEntry {
    /// Peer station MAC address.
    pub mac: [u8; 6],
    /// IBSS BSSID advertised by the peer.
    pub bssid: [u8; 6],
    /// Nine-byte PSP game/product code.
    pub product_code: ProductCode,
    /// Room/group name.
    pub room_name: RoomName,
    /// Operating 2.4 GHz channel (1..=14).
    pub channel: u8,
    /// Last observed RSSI in dBm.
    pub rssi_dbm: i8,
    /// Flags advertised by the peer's Sony vendor IE.
    pub flags: PspIeFlags,
    /// Timestamp (in milliseconds) of the most recent frame from this peer.
    pub last_seen_ms: u64,
}

/// Fixed-capacity table of discovered PSP Ad-Hoc peers with timestamp expiry.
pub struct PeerTable<const MAX_PEERS: usize = DEFAULT_MAX_PEERS> {
    entries: [Option<PeerEntry>; MAX_PEERS],
}

impl<const MAX_PEERS: usize> Default for PeerTable<MAX_PEERS> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const MAX_PEERS: usize> PeerTable<MAX_PEERS> {
    /// Create an empty [`PeerTable`].
    pub const fn new() -> Self {
        Self {
            entries: [None; MAX_PEERS],
        }
    }

    /// Insert a new peer or update an existing peer matched by MAC address.
    pub fn upsert(&mut self, entry: PeerEntry) -> Result<(), PspError> {
        if !(1..=14).contains(&entry.channel) {
            return Err(PspError::InvalidChannel);
        }
        let mut free_idx = None;
        for (idx, slot) in self.entries.iter_mut().enumerate() {
            match slot {
                Some(existing) if existing.mac == entry.mac => {
                    *existing = entry;
                    return Ok(());
                }
                None if free_idx.is_none() => {
                    free_idx = Some(idx);
                }
                _ => {}
            }
        }
        let idx = free_idx.ok_or(PspError::TableFull)?;
        self.entries[idx] = Some(entry);
        Ok(())
    }

    /// Look up a peer by MAC address.
    pub fn find(&self, mac: &[u8; 6]) -> Option<&PeerEntry> {
        self.entries
            .iter()
            .filter_map(|e| e.as_ref())
            .find(|e| &e.mac == mac)
    }

    /// Remove a peer by MAC address, returning `true` if it was present.
    pub fn remove(&mut self, mac: &[u8; 6]) -> bool {
        for slot in &mut self.entries {
            if let Some(existing) = slot {
                if &existing.mac == mac {
                    *slot = None;
                    return true;
                }
            }
        }
        false
    }

    /// Count active peers matching a specific product code and room name.
    pub fn count_in_room(&self, product_code: ProductCode, room_name: RoomName) -> usize {
        self.entries
            .iter()
            .filter_map(|e| e.as_ref())
            .filter(|e| e.product_code == product_code && e.room_name == room_name)
            .count()
    }

    /// Remove peers whose age exceeds `timeout_ms` and return the count removed.
    pub fn expire(&mut self, now_ms: u64, timeout_ms: u64) -> usize {
        let mut removed = 0usize;
        for slot in &mut self.entries {
            if let Some(entry) = slot {
                if now_ms.saturating_sub(entry.last_seen_ms) > timeout_ms {
                    *slot = None;
                    removed += 1;
                }
            }
        }
        removed
    }

    /// Return the number of active peers stored.
    pub fn len(&self) -> usize {
        self.entries.iter().filter(|e| e.is_some()).count()
    }

    /// Return `true` if no peers are stored.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}
