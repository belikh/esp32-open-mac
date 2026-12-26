//! Beacon TSF synchronisation and fixed-capacity room/client tables with expiry.

use crate::channel::DsChannel;
use crate::ie::{BeaconFlags, GameId, NintendoBeaconIe, PlayerSlots, MAX_PLAYERS};
use crate::DsWifiError;

/// Default maximum number of discovered DS rooms stored by [`RoomTable`].
pub const DEFAULT_MAX_ROOMS: usize = 16;

/// Default maximum number of connected DS clients stored by [`ClientTable`].
pub const DEFAULT_MAX_CLIENTS: usize = 15;

/// Tracks host beacon TSF timestamps and estimates clock offset and beacon loss.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BeaconSync {
    synced: bool,
    host_bssid: [u8; 6],
    beacon_interval_us: u64,
    last_host_tsf_us: u64,
    last_local_rx_us: u64,
    offset_us: i64,
}

impl BeaconSync {
    /// Create an unsynchronised [`BeaconSync`] tracker.
    pub const fn new() -> Self {
        Self {
            synced: false,
            host_bssid: [0u8; 6],
            beacon_interval_us: 0,
            last_host_tsf_us: 0,
            last_local_rx_us: 0,
            offset_us: 0,
        }
    }

    /// Update synchronisation state from a received host beacon.
    ///
    /// `beacon_interval_tu` is expressed in IEEE 802.11 Time Units (1 TU = 1024 us).
    pub fn on_beacon(
        &mut self,
        bssid: [u8; 6],
        host_tsf_us: u64,
        local_rx_us: u64,
        beacon_interval_tu: u16,
    ) {
        self.synced = true;
        self.host_bssid = bssid;
        self.beacon_interval_us = (beacon_interval_tu as u64).saturating_mul(1024);
        self.last_host_tsf_us = host_tsf_us;
        self.last_local_rx_us = local_rx_us;
        self.offset_us = (host_tsf_us.wrapping_sub(local_rx_us)) as i64;
    }

    /// Return `true` if at least one beacon has been locked onto.
    pub const fn is_synced(&self) -> bool {
        self.synced
    }

    /// Return the currently tracked host BSSID.
    pub const fn host_bssid(&self) -> [u8; 6] {
        self.host_bssid
    }

    /// Return the estimated signed clock offset (`host_tsf - local_rx`) in microseconds.
    pub const fn offset_us(&self) -> i64 {
        self.offset_us
    }

    /// Estimate the host TSF corresponding to a local timestamp.
    pub const fn estimate_host_tsf_us(&self, local_us: u64) -> Option<u64> {
        if !self.synced {
            return None;
        }
        Some(local_us.wrapping_add(self.offset_us as u64))
    }

    /// Return `true` if more than `max_missed` beacon intervals have elapsed.
    pub fn is_beacon_lost(&self, now_local_us: u64, max_missed: u32) -> bool {
        if !self.synced || self.beacon_interval_us == 0 {
            return false;
        }
        let elapsed = now_local_us.saturating_sub(self.last_local_rx_us);
        let threshold = self.beacon_interval_us.saturating_mul(max_missed as u64);
        elapsed > threshold
    }

    /// Clear synchronisation state.
    pub fn reset(&mut self) {
        *self = Self::new();
    }
}

/// Discovered Nintendo DS host/room entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RoomEntry {
    /// Host BSSID (MAC address).
    pub bssid: [u8; 6],
    /// Operating DS channel.
    pub channel: DsChannel,
    /// Four-byte game or application identifier.
    pub game_id: GameId,
    /// Stream/session discriminator.
    pub stream_code: u16,
    /// Beacon flags.
    pub flags: BeaconFlags,
    /// Maximum players supported by the room.
    pub max_players: u8,
    /// Currently occupied player slot bitmask.
    pub player_slots: PlayerSlots,
    /// Last observed RSSI in dBm.
    pub rssi_dbm: i8,
    /// Local timestamp (in milliseconds) of the most recent beacon.
    pub last_seen_ms: u64,
}

/// Fixed-capacity table of discovered DS rooms with expiry.
pub struct RoomTable<const MAX_ROOMS: usize = DEFAULT_MAX_ROOMS> {
    entries: [Option<RoomEntry>; MAX_ROOMS],
}

impl<const MAX_ROOMS: usize> Default for RoomTable<MAX_ROOMS> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const MAX_ROOMS: usize> RoomTable<MAX_ROOMS> {
    /// Create an empty [`RoomTable`].
    pub const fn new() -> Self {
        Self {
            entries: [None; MAX_ROOMS],
        }
    }

    /// Insert or refresh a room entry from a parsed beacon IE.
    pub fn upsert(
        &mut self,
        bssid: [u8; 6],
        channel: DsChannel,
        ie: &NintendoBeaconIe<'_>,
        rssi_dbm: i8,
        now_ms: u64,
    ) -> Result<(), DsWifiError> {
        let entry = RoomEntry {
            bssid,
            channel,
            game_id: ie.game_id,
            stream_code: ie.stream_code,
            flags: ie.flags,
            max_players: ie.max_players,
            player_slots: ie.player_slots,
            rssi_dbm,
            last_seen_ms: now_ms,
        };

        let mut free_idx = None;
        for (idx, slot) in self.entries.iter_mut().enumerate() {
            match slot {
                Some(existing) if existing.bssid == bssid => {
                    *existing = entry;
                    return Ok(());
                }
                None if free_idx.is_none() => {
                    free_idx = Some(idx);
                }
                _ => {}
            }
        }

        let idx = free_idx.ok_or(DsWifiError::TableFull)?;
        self.entries[idx] = Some(entry);
        Ok(())
    }

    /// Look up a room entry by host BSSID.
    pub fn find(&self, bssid: &[u8; 6]) -> Option<&RoomEntry> {
        self.entries
            .iter()
            .filter_map(|e| e.as_ref())
            .find(|e| &e.bssid == bssid)
    }

    /// Remove a room entry by host BSSID.
    pub fn remove(&mut self, bssid: &[u8; 6]) -> bool {
        for slot in &mut self.entries {
            if let Some(existing) = slot {
                if &existing.bssid == bssid {
                    *slot = None;
                    return true;
                }
            }
        }
        false
    }

    /// Remove all room entries whose age exceeds `timeout_ms` and return the count removed.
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

    /// Return the number of active room entries.
    pub fn len(&self) -> usize {
        self.entries.iter().filter(|e| e.is_some()).count()
    }

    /// Return `true` if no room entries are stored.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Count active rooms matching a specific [`GameId`].
    pub fn count_by_game(&self, game_id: GameId) -> usize {
        self.entries
            .iter()
            .filter_map(|e| e.as_ref())
            .filter(|e| e.game_id == game_id)
            .count()
    }
}

/// Connected DS client entry tracked by a host.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClientEntry {
    /// Client MAC address.
    pub mac: [u8; 6],
    /// Assigned Association ID (1..=15).
    pub aid: u8,
    /// Last observed RSSI in dBm.
    pub rssi_dbm: i8,
    /// Local timestamp (in milliseconds) of the most recent frame from this client.
    pub last_seen_ms: u64,
}

/// Host-side fixed-capacity table of connected DS clients with AID allocation and expiry.
pub struct ClientTable<const MAX_CLIENTS: usize = DEFAULT_MAX_CLIENTS> {
    entries: [Option<ClientEntry>; MAX_CLIENTS],
    slots: PlayerSlots,
    max_players: u8,
}

impl<const MAX_CLIENTS: usize> ClientTable<MAX_CLIENTS> {
    /// Create a new [`ClientTable`] allowing up to `max_players` total players including host (slot 0).
    pub fn new(max_players: u8) -> Result<Self, DsWifiError> {
        if !(2..=MAX_PLAYERS).contains(&max_players) {
            return Err(DsWifiError::InvalidFieldValue);
        }
        let mut slots = PlayerSlots::EMPTY;
        slots.set(0)?; // Host occupies slot 0.
        Ok(Self {
            entries: [None; MAX_CLIENTS],
            slots,
            max_players,
        })
    }

    /// Add a new client or refresh an existing client's RSSI and timestamp, returning its AID.
    pub fn join_or_refresh(
        &mut self,
        mac: [u8; 6],
        rssi_dbm: i8,
        now_ms: u64,
    ) -> Result<u8, DsWifiError> {
        let mut free_idx = None;
        for (idx, slot) in self.entries.iter_mut().enumerate() {
            match slot {
                Some(existing) if existing.mac == mac => {
                    existing.rssi_dbm = rssi_dbm;
                    existing.last_seen_ms = now_ms;
                    return Ok(existing.aid);
                }
                None if free_idx.is_none() => {
                    free_idx = Some(idx);
                }
                _ => {}
            }
        }

        let idx = free_idx.ok_or(DsWifiError::TableFull)?;
        let aid = self
            .slots
            .first_free_client_slot(self.max_players)
            .ok_or(DsWifiError::TableFull)?;
        self.slots.set(aid)?;
        self.entries[idx] = Some(ClientEntry {
            mac,
            aid,
            rssi_dbm,
            last_seen_ms: now_ms,
        });
        Ok(aid)
    }

    /// Remove a client by MAC address and release its AID slot.
    pub fn remove_by_mac(&mut self, mac: &[u8; 6]) -> bool {
        for slot in &mut self.entries {
            if let Some(existing) = slot {
                if &existing.mac == mac {
                    let _ = self.slots.clear(existing.aid);
                    *slot = None;
                    return true;
                }
            }
        }
        false
    }

    /// Look up a client by AID.
    pub fn find_by_aid(&self, aid: u8) -> Option<&ClientEntry> {
        self.entries
            .iter()
            .filter_map(|e| e.as_ref())
            .find(|e| e.aid == aid)
    }

    /// Return the current occupied player slot bitmask (bit 0 is host).
    pub const fn player_slots(&self) -> PlayerSlots {
        self.slots
    }

    /// Return the poll bitmask containing only connected client AIDs (bits 1..=15).
    pub const fn client_poll_mask(&self) -> u16 {
        self.slots.bits() & !1u16
    }

    /// Remove clients whose age exceeds `timeout_ms` and return the count removed.
    pub fn expire(&mut self, now_ms: u64, timeout_ms: u64) -> usize {
        let mut removed = 0usize;
        for slot in &mut self.entries {
            if let Some(entry) = slot {
                if now_ms.saturating_sub(entry.last_seen_ms) > timeout_ms {
                    let _ = self.slots.clear(entry.aid);
                    *slot = None;
                    removed += 1;
                }
            }
        }
        removed
    }

    /// Return the number of connected clients (excluding the host).
    pub fn len(&self) -> usize {
        self.entries.iter().filter(|e| e.is_some()).count()
    }

    /// Return `true` if no clients are connected.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}
