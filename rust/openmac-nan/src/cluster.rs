//! NAN Cluster ID, Master Rank, and Anchor Master election state machine.

use crate::attr::{ClusterAttr, MasterIndicationAttr};
use crate::NanError;

/// Prefix shared by all valid NAN Cluster IDs (`50:6F:9A:01`).
pub const NAN_CLUSTER_ID_PREFIX: [u8; 4] = [0x50, 0x6F, 0x9A, 0x01];

/// 6-byte NAN Cluster ID (`50:6F:9A:01:xx:yy`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ClusterId(pub [u8; 6]);

impl ClusterId {
    /// Construct a Cluster ID from its 16-bit suffix.
    pub const fn from_suffix(suffix: u16) -> Self {
        let bytes = suffix.to_be_bytes();
        Self([0x50, 0x6F, 0x9A, 0x01, bytes[0], bytes[1]])
    }

    /// Validate and wrap a raw 6-byte BSSID as a NAN Cluster ID.
    pub fn from_bytes(bytes: [u8; 6]) -> Result<Self, NanError> {
        if bytes[0..4] != NAN_CLUSTER_ID_PREFIX {
            return Err(NanError::InvalidClusterId);
        }
        Ok(Self(bytes))
    }

    pub const fn as_bytes(&self) -> &[u8; 6] {
        &self.0
    }

    pub const fn suffix(&self) -> u16 {
        u16::from_be_bytes([self.0[4], self.0[5]])
    }
}

/// 64-bit NAN Master Rank ordering key:
/// MSB `master_preference`, then `random_factor`, then 6-byte `mac`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MasterRank {
    pub master_preference: u8,
    pub random_factor: u8,
    pub mac: [u8; 6],
}

impl MasterRank {
    pub const fn new(master_preference: u8, random_factor: u8, mac: [u8; 6]) -> Self {
        Self {
            master_preference,
            random_factor,
            mac,
        }
    }

    /// Encode as a `u64` whose numeric order matches the NAN Master Rank order.
    pub const fn to_u64(self) -> u64 {
        u64::from_be_bytes([
            self.master_preference,
            self.random_factor,
            self.mac[0],
            self.mac[1],
            self.mac[2],
            self.mac[3],
            self.mac[4],
            self.mac[5],
        ])
    }

    pub const fn from_u64(value: u64) -> Self {
        let b = value.to_be_bytes();
        Self {
            master_preference: b[0],
            random_factor: b[1],
            mac: [b[2], b[3], b[4], b[5], b[6], b[7]],
        }
    }
}

impl PartialOrd for MasterRank {
    fn partial_cmp(&self, other: &Self) -> Option<core::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for MasterRank {
    fn cmp(&self, other: &Self) -> core::cmp::Ordering {
        self.to_u64().cmp(&other.to_u64())
    }
}

/// Operational role of a device inside a NAN cluster.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NanRole {
    AnchorMaster,
    Master,
    NonMasterSync,
    NonMasterNonSync,
}

/// Outcome emitted by [`ClusterElectionFsm`] after processing a Sync Beacon or tick.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ElectionEvent {
    NoChange,
    /// Updated Anchor Master metadata or hop count within the current cluster.
    Updated,
    /// Merged into a higher-ranked neighbouring cluster.
    ClusterMerged { new_cluster: ClusterId },
    /// Local device promoted itself to Anchor Master (e.g. after timeout).
    PromotedToAnchorMaster,
}

/// Cluster ID / Anchor Master election state machine.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClusterElectionFsm {
    local_rank: MasterRank,
    cluster_id: ClusterId,
    anchor_master_rank: MasterRank,
    hop_count: u8,
    ambtt: u32,
    role: NanRole,
    last_am_update_tu: u32,
    am_timeout_tu: u32,
}

impl ClusterElectionFsm {
    /// Default Anchor Master inactivity timeout: 3 Discovery Windows (`3 * 512 TU`).
    pub const DEFAULT_AM_TIMEOUT_TU: u32 = 3 * 512;

    pub fn new(local_rank: MasterRank, cluster_id: ClusterId, now_tu: u32) -> Self {
        Self {
            local_rank,
            cluster_id,
            anchor_master_rank: local_rank,
            hop_count: 0,
            ambtt: now_tu,
            role: NanRole::AnchorMaster,
            last_am_update_tu: now_tu,
            am_timeout_tu: Self::DEFAULT_AM_TIMEOUT_TU,
        }
    }

    pub const fn cluster_id(&self) -> ClusterId {
        self.cluster_id
    }

    pub const fn local_rank(&self) -> MasterRank {
        self.local_rank
    }

    pub const fn anchor_master_rank(&self) -> MasterRank {
        self.anchor_master_rank
    }

    pub const fn hop_count(&self) -> u8 {
        self.hop_count
    }

    pub const fn ambtt(&self) -> u32 {
        self.ambtt
    }

    pub const fn role(&self) -> NanRole {
        self.role
    }

    pub fn set_am_timeout_tu(&mut self, timeout_tu: u32) {
        self.am_timeout_tu = timeout_tu;
    }

    /// Process a received Sync Beacon's Cluster and Master Indication attributes.
    pub fn on_sync_beacon(
        &mut self,
        beacon_cluster: ClusterId,
        cluster_attr: &ClusterAttr,
        master_ind: &MasterIndicationAttr,
        sender_mac: [u8; 6],
        now_tu: u32,
    ) -> ElectionEvent {
        let beacon_am_rank = MasterRank::from_u64(cluster_attr.anchor_master_rank);
        let sender_rank = MasterRank::new(
            master_ind.master_preference,
            master_ind.random_factor,
            sender_mac,
        );
        let next_hop = cluster_attr.hop_count.saturating_add(1);

        if beacon_cluster != self.cluster_id {
            // Cluster merge: adopt the neighbour cluster only if its Anchor Master rank is strictly higher.
            if beacon_am_rank > self.anchor_master_rank {
                self.cluster_id = beacon_cluster;
                self.anchor_master_rank = beacon_am_rank;
                self.hop_count = next_hop;
                self.ambtt = cluster_attr.anchor_master_beacon_tx_time;
                self.last_am_update_tu = now_tu;
                self.role = if sender_rank < self.local_rank && self.local_rank.master_preference > 0
                {
                    NanRole::Master
                } else {
                    NanRole::NonMasterSync
                };
                return ElectionEvent::ClusterMerged {
                    new_cluster: beacon_cluster,
                };
            }
            return ElectionEvent::NoChange;
        }

        // Same cluster: compare Anchor Master ranks.
        if beacon_am_rank > self.anchor_master_rank {
            self.anchor_master_rank = beacon_am_rank;
            self.hop_count = next_hop;
            self.ambtt = cluster_attr.anchor_master_beacon_tx_time;
            self.last_am_update_tu = now_tu;
            self.role = if self.local_rank.master_preference > 0 && self.local_rank >= sender_rank {
                NanRole::Master
            } else {
                NanRole::NonMasterSync
            };
            return ElectionEvent::Updated;
        }

        if beacon_am_rank == self.anchor_master_rank {
            // Refresh Anchor Master timestamp when heard at an equal or better hop count.
            if next_hop <= self.hop_count || self.role != NanRole::AnchorMaster {
                self.hop_count = self.hop_count.min(next_hop);
                self.ambtt = cluster_attr.anchor_master_beacon_tx_time;
                self.last_am_update_tu = now_tu;
                return ElectionEvent::Updated;
            }
        }

        ElectionEvent::NoChange
    }

    /// Advance the election timer; promotes the local device to Anchor Master if the
    /// current Anchor Master has timed out (wraparound-safe TU subtraction).
    pub fn tick(&mut self, now_tu: u32) -> ElectionEvent {
        if self.role == NanRole::AnchorMaster {
            self.ambtt = now_tu;
            self.last_am_update_tu = now_tu;
            return ElectionEvent::NoChange;
        }
        let elapsed = now_tu.wrapping_sub(self.last_am_update_tu);
        if elapsed >= self.am_timeout_tu {
            self.anchor_master_rank = self.local_rank;
            self.hop_count = 0;
            self.ambtt = now_tu;
            self.last_am_update_tu = now_tu;
            self.role = NanRole::AnchorMaster;
            return ElectionEvent::PromotedToAnchorMaster;
        }
        ElectionEvent::NoChange
    }

    /// Build a [`ClusterAttr`] reflecting the current election state.
    pub fn to_cluster_attr(&self) -> ClusterAttr {
        ClusterAttr {
            anchor_master_rank: self.anchor_master_rank.to_u64(),
            hop_count: self.hop_count,
            anchor_master_beacon_tx_time: self.ambtt,
        }
    }

    /// Build a [`MasterIndicationAttr`] reflecting the local device rank.
    pub fn to_master_indication(&self) -> MasterIndicationAttr {
        MasterIndicationAttr {
            master_preference: self.local_rank.master_preference,
            random_factor: self.local_rank.random_factor,
        }
    }
}
