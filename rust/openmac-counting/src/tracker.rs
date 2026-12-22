//! Zero-allocation fixed-slot (`MAX_SLOTS = 256`) people-counting window tracker.

use crate::classify::{classify_ble_mac, classify_wifi_mac};
use crate::privacy::Pseudonymiser;
use crate::RadioKind;

/// Fixed slot capacity bounding RAM usage even under Sybil randomised-MAC floods.
pub const MAX_SLOTS: usize = 256;

/// One observed radio frame header handed to [`PaxTracker::observe`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Observation {
    pub radio: RadioKind,
    pub mac: [u8; 6],
    pub ble_addr_random: bool,
    pub rssi_dbm: i8,
    pub channel: u8,
    pub ts_ms: u64,
}

/// Action taken by [`PaxTracker::observe`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ObserveOutcome {
    /// Multicast or reserved address ignored before pseudonymisation.
    DroppedMulticast,
    /// Existing pseudonym slot refreshed.
    Updated,
    /// Unseen randomised address coalesced into an active nearby probe burst.
    Coalesced,
    /// New slot allocated (possibly after expiring or LRU-evicting an old slot).
    Inserted,
}

/// Configuration for rolling window and burst coalescing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TrackerConfig {
    /// Rolling unique-count window length in milliseconds.
    pub window_ms: u64,
    /// Maximum inter-packet gap for coalescing randomised probe bursts.
    pub coalesce_window_ms: u64,
    /// Maximum absolute RSSI delta (dB) for coalescing randomised probe bursts.
    pub coalesce_rssi_delta_db: u8,
    /// Maximum channel distance for coalescing randomised probe bursts.
    pub coalesce_max_channel_delta: u8,
}

impl Default for TrackerConfig {
    fn default() -> Self {
        Self {
            window_ms: 300_000,
            coalesce_window_ms: 2_500,
            coalesce_rssi_delta_db: 6,
            coalesce_max_channel_delta: 1,
        }
    }
}

/// Dwell-time histogram buckets across active devices.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DwellBuckets {
    /// Strictly less than 60 seconds.
    pub under_1m: u32,
    /// 60..=299 seconds (1 to 5 minutes).
    pub from_1_to_5m: u32,
    /// 300..=899 seconds (5 to 15 minutes).
    pub from_5_to_15m: u32,
    /// 900 seconds or longer (> 15 minutes).
    pub over_15m: u32,
}

/// Privacy-safe aggregate snapshot (never contains raw MACs, salts, or tokens).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PaxSnapshot {
    pub epoch: u32,
    pub window_s: u32,
    pub ts_ms: u64,
    pub wifi_unique: u32,
    pub ble_unique: u32,
    pub total_unique: u32,
    pub randomised_coalesced: u64,
    pub multicast_dropped: u64,
    pub table_evictions: u64,
    pub dwell_mean_s: u32,
    pub dwell_median_s: u32,
    pub dwell_buckets: DwellBuckets,
    pub saturated: bool,
}

#[derive(Clone, Copy, Debug)]
struct Slot {
    active: bool,
    token: u64,
    radio: RadioKind,
    randomised: bool,
    first_seen_ms: u64,
    last_seen_ms: u64,
    last_rssi_dbm: i8,
    last_channel: u8,
    seen_count: u32,
}

impl Slot {
    const fn empty() -> Self {
        Self {
            active: false,
            token: 0,
            radio: RadioKind::Wifi,
            randomised: false,
            first_seen_ms: 0,
            last_seen_ms: 0,
            last_rssi_dbm: -127,
            last_channel: 0,
            seen_count: 0,
        }
    }
}

/// Fixed-slot privacy-safe people counter using SipHash-2-4 epoch pseudonyms.
pub struct PaxTracker {
    cfg: TrackerConfig,
    pseudo: Pseudonymiser,
    slots: [Slot; MAX_SLOTS],
    now_ms: u64,
    randomised_coalesced: u64,
    multicast_dropped: u64,
    table_evictions: u64,
}

impl PaxTracker {
    pub const fn new(cfg: TrackerConfig, salt: [u8; 16], epoch: u32) -> Self {
        Self {
            cfg,
            pseudo: Pseudonymiser::new(salt, epoch),
            slots: [Slot::empty(); MAX_SLOTS],
            now_ms: 0,
            randomised_coalesced: 0,
            multicast_dropped: 0,
            table_evictions: 0,
        }
    }

    pub const fn epoch(&self) -> u32 {
        self.pseudo.epoch()
    }

    /// Rotate pseudonymiser salt and clear all active slots so epochs are unlinkable.
    pub fn rotate_epoch(&mut self, new_salt: [u8; 16], new_epoch: u32) {
        self.pseudo.rotate_epoch(new_salt, new_epoch);
        for slot in &mut self.slots {
            *slot = Slot::empty();
        }
    }

    /// Expire slots older than `window_ms` relative to `self.now_ms`.
    fn expire_stale(&mut self) {
        let now = self.now_ms;
        let win = self.cfg.window_ms;
        for slot in &mut self.slots {
            if slot.active && now.saturating_sub(slot.last_seen_ms) > win {
                slot.active = false;
            }
        }
    }

    /// Process a single observation. Raw MAC bytes are discarded immediately after hashing.
    pub fn observe(&mut self, obs: &Observation) -> ObserveOutcome {
        let class = match obs.radio {
            RadioKind::Wifi => classify_wifi_mac(obs.mac),
            RadioKind::Ble => classify_ble_mac(obs.mac, obs.ble_addr_random),
        };
        if !class.is_countable() {
            self.multicast_dropped = self.multicast_dropped.saturating_add(1);
            return ObserveOutcome::DroppedMulticast;
        }

        // Clamp backwards timestamps monotonically to prevent u64 underflow.
        let ts = obs.ts_ms.max(self.now_ms);
        self.now_ms = ts;
        self.expire_stale();

        let token = self.pseudo.pseudonymise(obs.radio, obs.mac);
        let randomised = class.is_randomised();

        // 1. Exact pseudonym match.
        for slot in &mut self.slots {
            if slot.active && slot.token == token && slot.radio == obs.radio {
                slot.last_seen_ms = ts;
                slot.last_rssi_dbm = obs.rssi_dbm;
                slot.last_channel = obs.channel;
                slot.seen_count = slot.seen_count.saturating_add(1);
                return ObserveOutcome::Updated;
            }
        }

        // 2. Randomised probe burst coalescing (time + RSSI delta + channel cluster).
        if randomised {
            let mut best_idx = None;
            let mut best_rssi_diff = u8::MAX;
            for (idx, slot) in self.slots.iter().enumerate() {
                if !slot.active || !slot.randomised || slot.radio != obs.radio {
                    continue;
                }
                let dt = ts.saturating_sub(slot.last_seen_ms);
                if dt > self.cfg.coalesce_window_ms {
                    continue;
                }
                let rssi_diff = (obs.rssi_dbm as i16 - slot.last_rssi_dbm as i16).unsigned_abs() as u8;
                let ch_diff = obs.channel.abs_diff(slot.last_channel);
                if rssi_diff <= self.cfg.coalesce_rssi_delta_db
                    && ch_diff <= self.cfg.coalesce_max_channel_delta
                    && rssi_diff < best_rssi_diff
                {
                    best_rssi_diff = rssi_diff;
                    best_idx = Some(idx);
                }
            }
            if let Some(idx) = best_idx {
                let slot = &mut self.slots[idx];
                slot.last_seen_ms = ts;
                slot.last_rssi_dbm = obs.rssi_dbm;
                slot.last_channel = obs.channel;
                slot.seen_count = slot.seen_count.saturating_add(1);
                self.randomised_coalesced = self.randomised_coalesced.saturating_add(1);
                return ObserveOutcome::Coalesced;
            }
        }

        // 3. Allocate free slot, or LRU-evict oldest slot if saturated (bounded memory).
        let mut target_idx = None;
        let mut oldest_idx = 0usize;
        let mut oldest_ts = u64::MAX;
        for (idx, slot) in self.slots.iter().enumerate() {
            if !slot.active {
                target_idx = Some(idx);
                break;
            }
            if slot.last_seen_ms < oldest_ts {
                oldest_ts = slot.last_seen_ms;
                oldest_idx = idx;
            }
        }

        let idx = match target_idx {
            Some(free) => free,
            None => {
                self.table_evictions = self.table_evictions.saturating_add(1);
                oldest_idx
            }
        };

        self.slots[idx] = Slot {
            active: true,
            token,
            radio: obs.radio,
            randomised,
            first_seen_ms: ts,
            last_seen_ms: ts,
            last_rssi_dbm: obs.rssi_dbm,
            last_channel: obs.channel,
            seen_count: 1,
        };
        ObserveOutcome::Inserted
    }

    /// Produce a privacy-safe rolling snapshot at `ts_ms` (clamped monotonically).
    pub fn snapshot(&mut self, ts_ms: u64) -> PaxSnapshot {
        self.now_ms = ts_ms.max(self.now_ms);
        self.expire_stale();

        let mut wifi_unique = 0u32;
        let mut ble_unique = 0u32;
        let mut buckets = DwellBuckets::default();
        let mut dwells = [0u32; MAX_SLOTS];
        let mut dwell_len = 0usize;
        let mut dwell_sum = 0u64;

        for slot in &self.slots {
            if !slot.active {
                continue;
            }
            match slot.radio {
                RadioKind::Wifi => wifi_unique += 1,
                RadioKind::Ble => ble_unique += 1,
            }
            let dwell_s = (slot.last_seen_ms.saturating_sub(slot.first_seen_ms) / 1000) as u32;
            dwells[dwell_len] = dwell_s;
            dwell_len += 1;
            dwell_sum += dwell_s as u64;

            if dwell_s < 60 {
                buckets.under_1m += 1;
            } else if dwell_s < 300 {
                buckets.from_1_to_5m += 1;
            } else if dwell_s < 900 {
                buckets.from_5_to_15m += 1;
            } else {
                buckets.over_15m += 1;
            }
        }

        let total_unique = wifi_unique + ble_unique;
        let dwell_mean_s = if dwell_len > 0 {
            (dwell_sum / dwell_len as u64) as u32
        } else {
            0
        };

        // Insertion sort on <= 256 u32 values (zero heap, minimal stack).
        let active_dwells = &mut dwells[..dwell_len];
        for i in 1..active_dwells.len() {
            let key = active_dwells[i];
            let mut j = i;
            while j > 0 && active_dwells[j - 1] > key {
                active_dwells[j] = active_dwells[j - 1];
                j -= 1;
            }
            active_dwells[j] = key;
        }
        let dwell_median_s = if dwell_len == 0 {
            0
        } else if dwell_len % 2 == 1 {
            active_dwells[dwell_len / 2]
        } else {
            let a = active_dwells[dwell_len / 2 - 1] as u64;
            let b = active_dwells[dwell_len / 2] as u64;
            ((a + b) / 2) as u32
        };

        PaxSnapshot {
            epoch: self.pseudo.epoch(),
            window_s: (self.cfg.window_ms / 1000) as u32,
            ts_ms: self.now_ms,
            wifi_unique,
            ble_unique,
            total_unique,
            randomised_coalesced: self.randomised_coalesced,
            multicast_dropped: self.multicast_dropped,
            table_evictions: self.table_evictions,
            dwell_mean_s,
            dwell_median_s,
            dwell_buckets: buckets,
            saturated: dwell_len == MAX_SLOTS,
        }
    }
}
