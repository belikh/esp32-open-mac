//! Apple Wireless Direct Link (AWDL) async interface trait and state-machine facade.

use core::future::Future;

use crate::error::{ConfigError, Error, Result};
use crate::types::{BoundedBytes, MacAddr};

/// Number of channel slots in a standard AWDL channel sequence.
pub const AWDL_CHANNEL_SEQ_LEN: usize = 16;

/// Default maximum peers tracked by [`AwdlPeerTable`].
pub const DEFAULT_MAX_AWDL_PEERS: usize = 8;

/// Maximum length of an advertised AWDL service name.
pub const MAX_SERVICE_NAME_LEN: usize = 32;

/// Fixed-capacity AWDL service discovery name.
pub type ServiceName = BoundedBytes<MAX_SERVICE_NAME_LEN>;

/// AWDL channel sequence (typically 16 availability windows).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AwdlChannelSequence {
    /// Channel numbers per availability window (0 indicates unavailable slot).
    pub slots: [u8; AWDL_CHANNEL_SEQ_LEN],
    /// Duration of each availability window in Time Units (default 16 TU).
    pub slot_duration_tu: u16,
}

impl AwdlChannelSequence {
    /// Creates a sequence dwelling on a single social channel (e.g. channel 6).
    #[inline]
    pub const fn single_channel(channel: u8) -> Self {
        Self {
            slots: [channel; AWDL_CHANNEL_SEQ_LEN],
            slot_duration_tu: 16,
        }
    }

    /// Returns the channel scheduled for `slot_index` (wrapped modulo 16).
    #[inline]
    pub const fn channel_at(&self, slot_index: usize) -> u8 {
        self.slots[slot_index % AWDL_CHANNEL_SEQ_LEN]
    }

    /// Validates that at least one slot has a non-zero channel and duration is non-zero.
    pub fn validate(&self) -> Result<()> {
        if self.slot_duration_tu == 0 || !self.slots.iter().any(|&c| c != 0) {
            return Err(ConfigError::InvalidChannel.into());
        }
        Ok(())
    }
}

impl Default for AwdlChannelSequence {
    fn default() -> Self {
        Self::single_channel(6)
    }
}

/// AWDL synchronisation election parameters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AwdlElectionParams {
    /// Node metric (higher metric wins master election).
    pub metric: u32,
    /// Number of hops from the current top master.
    pub distance_to_master: u8,
    /// Current election counter.
    pub election_counter: u32,
    /// Top master MAC address known to this node.
    pub top_master: MacAddr,
}

impl Default for AwdlElectionParams {
    fn default() -> Self {
        Self {
            metric: 100,
            distance_to_master: 0,
            election_counter: 0,
            top_master: [0; 6],
        }
    }
}

/// AWDL data-path state advertised in action frames.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AwdlDataPathState {
    /// Data path is idle.
    #[default]
    Idle,
    /// Data path established and ready for peer traffic.
    Active,
    /// Data path is tearing down.
    Closing,
}

/// Configuration for an AWDL interface.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AwdlConfig {
    /// Primary social channel (e.g. 6 for 2.4 GHz, 44/149 for 5 GHz).
    pub social_channel: u8,
    /// Availability window channel sequence.
    pub channel_seq: AwdlChannelSequence,
    /// Periodic synchronisation frame interval in TU.
    pub sync_interval_tu: u16,
    /// Initial election metric for this node.
    pub metric: u32,
}

impl AwdlConfig {
    /// Validates the AWDL configuration.
    pub fn validate(&self) -> Result<()> {
        if self.social_channel == 0 {
            return Err(ConfigError::InvalidChannel.into());
        }
        self.channel_seq.validate()?;
        if self.sync_interval_tu == 0 {
            return Err(ConfigError::InvalidBeaconInterval.into());
        }
        Ok(())
    }
}

impl Default for AwdlConfig {
    fn default() -> Self {
        Self {
            social_channel: 6,
            channel_seq: AwdlChannelSequence::single_channel(6),
            sync_interval_tu: 16,
            metric: 100,
        }
    }
}

/// Lifecycle state of the AWDL interface.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AwdlState {
    /// AWDL is disabled.
    #[default]
    Stopped,
    /// Listening and transmitting PSF/MIF action frames to discover peers.
    Discovering,
    /// Synchronised to a top master (or acting as top master).
    Synchronised,
    /// Data path active with at least one peer.
    DataPathActive,
}

/// Tracked AWDL peer record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AwdlPeer {
    /// Peer MAC address.
    pub mac: MacAddr,
    /// Peer election metric.
    pub metric: u32,
    /// Peer distance to top master.
    pub distance_to_master: u8,
    /// Last measured RSSI in dBm.
    pub rssi: i8,
    /// Last seen timestamp in microseconds.
    pub last_seen_us: u64,
    /// Peer data path state.
    pub data_path: AwdlDataPathState,
}

/// Fixed-capacity AWDL peer table.
#[derive(Debug, Clone)]
pub struct AwdlPeerTable<const N: usize = DEFAULT_MAX_AWDL_PEERS> {
    slots: [Option<AwdlPeer>; N],
}

impl<const N: usize> AwdlPeerTable<N> {
    /// Creates an empty peer table.
    #[inline]
    pub const fn new() -> Self {
        Self {
            slots: [const { None }; N],
        }
    }

    /// Returns the number of tracked peers.
    pub fn len(&self) -> usize {
        self.slots.iter().filter(|s| s.is_some()).count()
    }

    /// Returns `true` if no peers are present.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Inserts or updates a peer entry.
    pub fn upsert(&mut self, peer: AwdlPeer) -> Result<()> {
        if let Some(existing) = self.slots.iter_mut().flatten().find(|p| p.mac == peer.mac) {
            *existing = peer;
            return Ok(());
        }
        let slot = self
            .slots
            .iter_mut()
            .find(|s| s.is_none())
            .ok_or(Error::PeerTableFull)?;
        *slot = Some(peer);
        Ok(())
    }

    /// Looks up a peer by MAC address.
    pub fn get(&self, mac: &MacAddr) -> Option<&AwdlPeer> {
        self.slots.iter().flatten().find(|p| &p.mac == mac)
    }

    /// Removes a peer by MAC address.
    pub fn remove(&mut self, mac: &MacAddr) -> Option<AwdlPeer> {
        for slot in &mut self.slots {
            if let Some(p) = slot {
                if &p.mac == mac {
                    return slot.take();
                }
            }
        }
        None
    }

    /// Removes peers whose last activity exceeds `timeout_us`.
    pub fn expire_stale(&mut self, now_us: u64, timeout_us: u64) -> usize {
        let mut removed = 0;
        for slot in &mut self.slots {
            if let Some(p) = slot {
                if now_us.saturating_sub(p.last_seen_us) >= timeout_us {
                    *slot = None;
                    removed += 1;
                }
            }
        }
        removed
    }

    /// Returns the peer with the highest election metric (tie-broken by MAC).
    pub fn best_master(&self) -> Option<&AwdlPeer> {
        self.slots
            .iter()
            .flatten()
            .max_by(|a, b| a.metric.cmp(&b.metric).then_with(|| a.mac.cmp(&b.mac)))
    }

    /// Clears all peers.
    pub fn clear(&mut self) {
        self.slots.fill(None);
    }
}

impl<const N: usize> Default for AwdlPeerTable<N> {
    fn default() -> Self {
        Self::new()
    }
}

/// Asynchronous events emitted by the AWDL interface.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AwdlEvent {
    /// AWDL discovery started on `social_channel`.
    Started { social_channel: u8 },
    /// AWDL stopped.
    Stopped,
    /// Elected top master changed.
    MasterChanged { top_master: MacAddr, metric: u32 },
    /// New peer discovered.
    PeerDiscovered { mac: MacAddr },
    /// Peer expired or left.
    PeerLost { mac: MacAddr },
    /// Data path state changed for a peer.
    DataPathChanged {
        mac: MacAddr,
        state: AwdlDataPathState,
    },
}

/// Deterministic AWDL state-machine facade.
#[derive(Debug, Clone)]
pub struct AwdlMachine<const N: usize = DEFAULT_MAX_AWDL_PEERS> {
    state: AwdlState,
    own_mac: MacAddr,
    election: AwdlElectionParams,
    channel_seq: AwdlChannelSequence,
    current_slot: usize,
    peers: AwdlPeerTable<N>,
}

impl<const N: usize> AwdlMachine<N> {
    /// Creates a new stopped AWDL state machine owned by `own_mac`.
    #[inline]
    pub const fn new(own_mac: MacAddr) -> Self {
        Self {
            state: AwdlState::Stopped,
            own_mac,
            election: AwdlElectionParams {
                metric: 0,
                distance_to_master: 0,
                election_counter: 0,
                top_master: own_mac,
            },
            channel_seq: AwdlChannelSequence::single_channel(6),
            current_slot: 0,
            peers: AwdlPeerTable::new(),
        }
    }

    /// Returns the current [`AwdlState`].
    #[inline]
    pub const fn state(&self) -> AwdlState {
        self.state
    }

    /// Returns the current election parameters.
    #[inline]
    pub const fn election(&self) -> &AwdlElectionParams {
        &self.election
    }

    /// Returns the active channel for the current availability slot.
    #[inline]
    pub const fn current_channel(&self) -> u8 {
        self.channel_seq.channel_at(self.current_slot)
    }

    /// Returns a reference to the peer table.
    #[inline]
    pub const fn peers(&self) -> &AwdlPeerTable<N> {
        &self.peers
    }

    /// Starts AWDL discovery using `config`.
    pub fn start(&mut self, config: &AwdlConfig) -> Result<AwdlEvent> {
        if self.state != AwdlState::Stopped {
            return Err(Error::InvalidState);
        }
        config.validate()?;
        self.channel_seq = config.channel_seq;
        self.current_slot = 0;
        self.election = AwdlElectionParams {
            metric: config.metric,
            distance_to_master: 0,
            election_counter: 0,
            top_master: self.own_mac,
        };
        self.state = AwdlState::Discovering;
        Ok(AwdlEvent::Started {
            social_channel: config.social_channel,
        })
    }

    /// Advances the channel sequence to the next availability window slot.
    pub fn advance_slot(&mut self) -> u8 {
        self.current_slot = (self.current_slot + 1) % AWDL_CHANNEL_SEQ_LEN;
        self.current_channel()
    }

    /// Ingests an observed peer PSF/MIF frame and updates master election state.
    pub fn observe_peer(&mut self, peer: AwdlPeer) -> Result<Option<AwdlEvent>> {
        if self.state == AwdlState::Stopped {
            return Err(Error::InvalidState);
        }
        let is_new = self.peers.get(&peer.mac).is_none();
        self.peers.upsert(peer)?;

        let prev_master = self.election.top_master;
        self.recompute_master();

        if self.election.top_master != prev_master {
            self.state = if self.has_active_data_path() {
                AwdlState::DataPathActive
            } else {
                AwdlState::Synchronised
            };
            return Ok(Some(AwdlEvent::MasterChanged {
                top_master: self.election.top_master,
                metric: self.election.metric,
            }));
        }

        if is_new {
            if self.state == AwdlState::Discovering {
                self.state = AwdlState::Synchronised;
            }
            return Ok(Some(AwdlEvent::PeerDiscovered { mac: peer.mac }));
        }

        Ok(None)
    }

    /// Updates a peer's data path state.
    pub fn set_peer_data_path(
        &mut self,
        mac: MacAddr,
        data_path: AwdlDataPathState,
    ) -> Result<AwdlEvent> {
        if self.state == AwdlState::Stopped {
            return Err(Error::InvalidState);
        }
        let mut peer = *self.peers.get(&mac).ok_or(Error::PeerNotFound)?;
        peer.data_path = data_path;
        self.peers.upsert(peer)?;
        self.state = if self.has_active_data_path() {
            AwdlState::DataPathActive
        } else if !self.peers.is_empty() {
            AwdlState::Synchronised
        } else {
            AwdlState::Discovering
        };
        Ok(AwdlEvent::DataPathChanged { mac, state: data_path })
    }

    /// Stops AWDL and clears peer state.
    pub fn stop(&mut self) -> Result<AwdlEvent> {
        if self.state == AwdlState::Stopped {
            return Err(Error::InvalidState);
        }
        self.peers.clear();
        self.state = AwdlState::Stopped;
        self.current_slot = 0;
        Ok(AwdlEvent::Stopped)
    }

    fn has_active_data_path(&self) -> bool {
        self.peers
            .slots
            .iter()
            .flatten()
            .any(|p| p.data_path == AwdlDataPathState::Active)
    }

    fn recompute_master(&mut self) {
        if let Some(best) = self.peers.best_master() {
            let best_wins = best.metric > self.election.metric
                || (best.metric == self.election.metric && best.mac > self.own_mac);
            if best_wins {
                self.election.top_master = best.mac;
                self.election.distance_to_master = best.distance_to_master.saturating_add(1);
                return;
            }
        }
        self.election.top_master = self.own_mac;
        self.election.distance_to_master = 0;
    }
}

/// High-level async AWDL interface trait for Embassy / `esp-hal` callers.
pub trait AwdlInterface {
    /// Returns the current AWDL lifecycle state.
    fn state(&self) -> AwdlState;

    /// Starts AWDL discovery and synchronisation.
    fn start(&mut self, config: &AwdlConfig) -> impl Future<Output = Result<()>>;

    /// Stops AWDL and clears peers.
    fn stop(&mut self) -> impl Future<Output = Result<()>>;

    /// Advertises a local service discovery record.
    fn advertise_service(&mut self, name: &ServiceName) -> impl Future<Output = Result<()>>;

    /// Awaits the next asynchronous AWDL event.
    fn next_event(&mut self) -> impl Future<Output = AwdlEvent>;
}
