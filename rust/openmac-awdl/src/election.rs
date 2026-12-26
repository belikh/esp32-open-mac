//! PSF/MIF master election state machine.
//!
//! Nodes elect a common top master by comparing `(metric, address)` pairs,
//! selecting the higher metric (or lexicographically higher MAC address on a
//! tie). Non-master nodes track their sync master and hop distance.

use core::cmp::Ordering;

use crate::tlv::ElectionParams;
use crate::{FrameSubtype, MacAddr};

/// Current node role in the AWDL synchronisation tree.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ElectionRole {
    /// Node is its own top master (transmits PSF and MIF as root).
    TopMaster,
    /// Node relays synchronisation from a top master (transmits PSF/MIF).
    Master,
    /// Leaf node synchronised to a master (no MIF root election claim).
    NonMaster,
}

/// Result of processing a peer election advertisement or timeout.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ElectionDecision {
    /// Election state did not change.
    Unchanged,
    /// Node adopted a new top master and/or sync master.
    MasterChanged {
        top_master: MacAddr,
        sync_master: MacAddr,
        distance: u8,
    },
    /// Node promoted itself back to top master after master expiry.
    SelfPromoted,
}

/// Static configuration for a local node's election state machine.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ElectionConfig {
    /// Local interface MAC address.
    pub self_addr: MacAddr,
    /// Local election metric (higher wins).
    pub self_metric: u32,
    /// Election identifier (`0x0412` is commonly used in AWDL v1).
    pub election_id: u16,
    /// Maximum hop distance accepted before ignoring a relay advertisement.
    pub max_distance: u8,
}

impl ElectionConfig {
    /// Create a default configuration with `max_distance = 15`.
    #[inline]
    pub const fn new(self_addr: MacAddr, self_metric: u32) -> Self {
        Self {
            self_addr,
            self_metric,
            election_id: 0x0412,
            max_distance: 15,
        }
    }
}

/// Compare two `(metric, addr)` candidates.
///
/// Returns `Ordering::Greater` if candidate `a` beats `b`.
#[inline]
pub fn compare_candidate(a_metric: u32, a_addr: MacAddr, b_metric: u32, b_addr: MacAddr) -> Ordering {
    match a_metric.cmp(&b_metric) {
        Ordering::Equal => a_addr.cmp(&b_addr),
        ord => ord,
    }
}

/// Mutable PSF/MIF election state machine.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ElectionState {
    config: ElectionConfig,
    top_master: MacAddr,
    top_master_metric: u32,
    sync_master: MacAddr,
    distance_to_master: u8,
    last_master_rx_us: u64,
    role: ElectionRole,
}

impl ElectionState {
    /// Initialise the state machine with this node acting as its own top master.
    pub const fn new(config: ElectionConfig, now_us: u64) -> Self {
        Self {
            top_master: config.self_addr,
            top_master_metric: config.self_metric,
            sync_master: config.self_addr,
            distance_to_master: 0,
            last_master_rx_us: now_us,
            role: ElectionRole::TopMaster,
            config,
        }
    }

    /// Current role in the synchronisation tree.
    #[inline]
    pub const fn role(&self) -> ElectionRole {
        self.role
    }

    /// Currently elected top master MAC address.
    #[inline]
    pub const fn top_master(&self) -> MacAddr {
        self.top_master
    }

    /// Currently elected top master metric.
    #[inline]
    pub const fn top_master_metric(&self) -> u32 {
        self.top_master_metric
    }

    /// Direct neighbour MAC address used for synchronisation.
    #[inline]
    pub const fn sync_master(&self) -> MacAddr {
        self.sync_master
    }

    /// Hop distance to the top master (`0` when self is top master).
    #[inline]
    pub const fn distance_to_master(&self) -> u8 {
        self.distance_to_master
    }

    /// Determine which frame subtype this node should transmit for a sync tick.
    #[inline]
    pub const fn next_tx_subtype(&self) -> FrameSubtype {
        match self.role {
            ElectionRole::TopMaster | ElectionRole::Master => FrameSubtype::Mif,
            ElectionRole::NonMaster => FrameSubtype::Psf,
        }
    }

    /// Export current state as an [`ElectionParams`] TLV payload.
    pub const fn to_tlv(&self) -> ElectionParams {
        ElectionParams {
            flags: 0,
            id: self.config.election_id,
            distance_to_master: self.distance_to_master,
            reserved: 0,
            top_master_addr: self.top_master,
            top_master_metric: self.top_master_metric,
            self_metric: self.config.self_metric,
            pad: 0,
        }
    }

    /// Process an incoming election advertisement from `sender`.
    pub fn observe_peer(
        &mut self,
        sender: MacAddr,
        params: &ElectionParams,
        now_us: u64,
    ) -> ElectionDecision {
        // Ignore self-originated frames or advertisements beyond max hop distance.
        if sender == self.config.self_addr {
            return ElectionDecision::Unchanged;
        }
        let next_distance = match params.distance_to_master.checked_add(1) {
            Some(d) if d <= self.config.max_distance => d,
            _ => return ElectionDecision::Unchanged,
        };

        // Refresh liveness timestamp if this came from our current sync master.
        if sender == self.sync_master && params.top_master_addr == self.top_master {
            self.last_master_rx_us = now_us;
            let metric_changed = self.top_master_metric != params.top_master_metric;
            let dist_changed = self.distance_to_master != next_distance;
            self.top_master_metric = params.top_master_metric;
            self.distance_to_master = next_distance;
            if metric_changed || dist_changed {
                return ElectionDecision::MasterChanged {
                    top_master: self.top_master,
                    sync_master: self.sync_master,
                    distance: self.distance_to_master,
                };
            }
            return ElectionDecision::Unchanged;
        }

        // Compare candidate top master against our current top master.
        let cmp = compare_candidate(
            params.top_master_metric,
            params.top_master_addr,
            self.top_master_metric,
            self.top_master,
        );

        let should_adopt = match cmp {
            Ordering::Greater => true,
            Ordering::Equal => next_distance < self.distance_to_master,
            Ordering::Less => false,
        };

        if should_adopt {
            // Never adopt ourselves through a third party.
            if params.top_master_addr == self.config.self_addr {
                return ElectionDecision::Unchanged;
            }
            self.top_master = params.top_master_addr;
            self.top_master_metric = params.top_master_metric;
            self.sync_master = sender;
            self.distance_to_master = next_distance;
            self.last_master_rx_us = now_us;
            self.role = if next_distance == 1 {
                ElectionRole::Master
            } else {
                ElectionRole::NonMaster
            };
            return ElectionDecision::MasterChanged {
                top_master: self.top_master,
                sync_master: self.sync_master,
                distance: self.distance_to_master,
            };
        }

        ElectionDecision::Unchanged
    }

    /// Check whether the current master has expired and promote self if needed.
    pub fn tick(&mut self, now_us: u64, master_timeout_us: u64) -> ElectionDecision {
        if self.role == ElectionRole::TopMaster {
            self.last_master_rx_us = now_us;
            return ElectionDecision::Unchanged;
        }
        if now_us.saturating_sub(self.last_master_rx_us) >= master_timeout_us {
            self.top_master = self.config.self_addr;
            self.top_master_metric = self.config.self_metric;
            self.sync_master = self.config.self_addr;
            self.distance_to_master = 0;
            self.last_master_rx_us = now_us;
            self.role = ElectionRole::TopMaster;
            return ElectionDecision::SelfPromoted;
        }
        ElectionDecision::Unchanged
    }
}
