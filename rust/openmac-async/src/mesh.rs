//! IEEE 802.11s mesh async interface trait and state-machine facade.

use core::future::Future;

use crate::error::{ConfigError, Error, Result};
use crate::types::{ChannelConfig, MacAddr, MeshId, Passphrase};

/// Default capacity of [`MeshPeerTable`].
pub const DEFAULT_MAX_MESH_PEERS: usize = 8;

/// Default capacity of [`MeshPathTable`].
pub const DEFAULT_MAX_MESH_PATHS: usize = 16;

/// Mesh security mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum MeshSecurityMode {
    /// Unencrypted mesh peering.
    #[default]
    Open,
    /// WPA3-SAE authentication with AMPE + CCMP-128.
    Sae,
}

/// IEEE 802.11s mesh node configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MeshConfig {
    /// Mesh network identifier (1..=32 octets).
    pub mesh_id: MeshId,
    /// Fixed operating channel shared by mesh peers.
    pub channel: ChannelConfig,
    /// Security mode.
    pub security: MeshSecurityMode,
    /// Pre-shared passphrase when `security` is [`MeshSecurityMode::Sae`].
    pub passphrase: Passphrase,
    /// Maximum simultaneous mesh peer links.
    pub max_peers: usize,
    /// Enable HWMP forwarding through this node.
    pub forwarding_enabled: bool,
    /// Default mesh TTL for originated frames.
    pub default_ttl: u8,
}

impl MeshConfig {
    /// Validates the mesh configuration.
    pub fn validate(&self) -> Result<()> {
        if self.mesh_id.is_empty() {
            return Err(ConfigError::InvalidMeshId.into());
        }
        self.channel.validate()?;
        if self.max_peers == 0 || self.max_peers > DEFAULT_MAX_MESH_PEERS {
            return Err(ConfigError::InvalidPeerLimit.into());
        }
        if self.security == MeshSecurityMode::Sae && self.passphrase.is_empty() {
            return Err(ConfigError::InvalidPassphrase.into());
        }
        if self.default_ttl == 0 {
            return Err(ConfigError::InvalidParam.into());
        }
        Ok(())
    }
}

/// Lifecycle state of the local mesh interface.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum MeshState {
    /// Mesh interface is inactive.
    #[default]
    Stopped,
    /// Radio configured and beaconing mesh beacons.
    Active,
    /// Shutting down peer links.
    Stopping,
}

/// MPM peering state for an individual mesh neighbour (IEEE 802.11s).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum MeshPeerState {
    /// No active peering.
    #[default]
    Idle,
    /// Peering Open sent, awaiting Confirm.
    OpenSent,
    /// Peering Open received.
    OpenReceived,
    /// Peering Confirm sent, awaiting peer Confirm.
    ConfirmSent,
    /// Peering Confirm received, awaiting Open.
    ConfirmReceived,
    /// Link established and eligible for forwarding.
    Established,
    /// Closing link.
    Holding,
}

/// Tracked mesh neighbour entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MeshPeer {
    /// Neighbour MAC address.
    pub mac: MacAddr,
    /// Current MPM peering state.
    pub state: MeshPeerState,
    /// Local link ID.
    pub local_link_id: u16,
    /// Peer link ID (0 if unknown).
    pub peer_link_id: u16,
    /// Last measured RSSI in dBm.
    pub rssi: i8,
    /// Timestamp of last activity in microseconds.
    pub last_seen_us: u64,
}

/// Bounded table of mesh neighbours.
#[derive(Debug, Clone)]
pub struct MeshPeerTable<const N: usize = DEFAULT_MAX_MESH_PEERS> {
    slots: [Option<MeshPeer>; N],
}

impl<const N: usize> MeshPeerTable<N> {
    /// Creates an empty mesh peer table.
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

    /// Returns `true` if no peers are tracked.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Counts peers in [`MeshPeerState::Established`].
    pub fn established_count(&self) -> usize {
        self.slots
            .iter()
            .flatten()
            .filter(|p| p.state == MeshPeerState::Established)
            .count()
    }

    /// Inserts or updates a peer entry.
    pub fn upsert(&mut self, peer: MeshPeer) -> Result<()> {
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

    /// Returns a reference to the peer with `mac`.
    pub fn get(&self, mac: &MacAddr) -> Option<&MeshPeer> {
        self.slots.iter().flatten().find(|p| &p.mac == mac)
    }

    /// Returns a mutable reference to the peer with `mac`.
    pub fn get_mut(&mut self, mac: &MacAddr) -> Option<&mut MeshPeer> {
        self.slots.iter_mut().flatten().find(|p| &p.mac == mac)
    }

    /// Removes a peer by MAC address.
    pub fn remove(&mut self, mac: &MacAddr) -> Option<MeshPeer> {
        for slot in &mut self.slots {
            if let Some(p) = slot {
                if &p.mac == mac {
                    return slot.take();
                }
            }
        }
        None
    }

    /// Expires peers whose `last_seen_us` is older than `timeout_us` relative to `now_us`.
    /// Returns the number of expired entries removed.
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

    /// Clears all peers.
    pub fn clear(&mut self) {
        self.slots.fill(None);
    }
}

impl<const N: usize> Default for MeshPeerTable<N> {
    fn default() -> Self {
        Self::new()
    }
}

/// HWMP forwarding path entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MeshPath {
    /// Destination mesh station MAC address.
    pub dest: MacAddr,
    /// Immediate next-hop neighbour MAC address.
    pub next_hop: MacAddr,
    /// Destination sequence number.
    pub seq_num: u32,
    /// Cumulative airtime link metric (lower is better).
    pub metric: u32,
    /// Remaining hop count.
    pub hops: u8,
}

/// Bounded HWMP path table.
#[derive(Debug, Clone)]
pub struct MeshPathTable<const N: usize = DEFAULT_MAX_MESH_PATHS> {
    slots: [Option<MeshPath>; N],
}

impl<const N: usize> MeshPathTable<N> {
    /// Creates an empty path table.
    #[inline]
    pub const fn new() -> Self {
        Self {
            slots: [const { None }; N],
        }
    }

    /// Returns the number of active paths.
    pub fn len(&self) -> usize {
        self.slots.iter().filter(|s| s.is_some()).count()
    }

    /// Returns `true` if no paths are stored.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Inserts or replaces a path if the incoming sequence number is newer, or
    /// equal with a strictly better metric.
    pub fn update(&mut self, path: MeshPath) -> Result<bool> {
        if let Some(existing) = self
            .slots
            .iter_mut()
            .flatten()
            .find(|p| p.dest == path.dest)
        {
            let newer_seq = path.seq_num > existing.seq_num;
            let better_metric = path.seq_num == existing.seq_num && path.metric < existing.metric;
            if newer_seq || better_metric {
                *existing = path;
                return Ok(true);
            }
            return Ok(false);
        }
        let slot = self
            .slots
            .iter_mut()
            .find(|s| s.is_none())
            .ok_or(Error::PathTableFull)?;
        *slot = Some(path);
        Ok(true)
    }

    /// Looks up the path for `dest`.
    pub fn lookup(&self, dest: &MacAddr) -> Option<&MeshPath> {
        self.slots.iter().flatten().find(|p| &p.dest == dest)
    }

    /// Removes all paths whose next hop equals `next_hop`. Returns count removed.
    pub fn invalidate_next_hop(&mut self, next_hop: &MacAddr) -> usize {
        let mut removed = 0;
        for slot in &mut self.slots {
            if let Some(p) = slot {
                if &p.next_hop == next_hop {
                    *slot = None;
                    removed += 1;
                }
            }
        }
        removed
    }

    /// Clears all paths.
    pub fn clear(&mut self) {
        self.slots.fill(None);
    }
}

impl<const N: usize> Default for MeshPathTable<N> {
    fn default() -> Self {
        Self::new()
    }
}

/// Asynchronous events emitted by the mesh interface.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MeshEvent {
    /// Mesh node started on `channel`.
    Started { channel: u8 },
    /// Mesh node stopped.
    Stopped,
    /// Peer link transitioned to established.
    PeerEstablished { mac: MacAddr },
    /// Peer link closed or expired.
    PeerLost { mac: MacAddr },
    /// Forwarding path to `dest` updated.
    PathUpdated { dest: MacAddr, next_hop: MacAddr },
}

/// Deterministic 802.11s mesh state-machine facade.
#[derive(Debug, Clone)]
pub struct MeshMachine<
    const P: usize = DEFAULT_MAX_MESH_PEERS,
    const R: usize = DEFAULT_MAX_MESH_PATHS,
> {
    state: MeshState,
    channel: u8,
    peers: MeshPeerTable<P>,
    paths: MeshPathTable<R>,
}

impl<const P: usize, const R: usize> MeshMachine<P, R> {
    /// Creates a new stopped mesh state machine.
    #[inline]
    pub const fn new() -> Self {
        Self {
            state: MeshState::Stopped,
            channel: 0,
            peers: MeshPeerTable::new(),
            paths: MeshPathTable::new(),
        }
    }

    /// Returns the current [`MeshState`].
    #[inline]
    pub const fn state(&self) -> MeshState {
        self.state
    }

    /// Returns a reference to the peer table.
    #[inline]
    pub const fn peers(&self) -> &MeshPeerTable<P> {
        &self.peers
    }

    /// Returns a reference to the path table.
    #[inline]
    pub const fn paths(&self) -> &MeshPathTable<R> {
        &self.paths
    }

    /// Starts the mesh state machine after validating `config`.
    pub fn start(&mut self, config: &MeshConfig) -> Result<MeshEvent> {
        if self.state != MeshState::Stopped {
            return Err(Error::InvalidState);
        }
        config.validate()?;
        self.channel = config.channel.primary;
        self.state = MeshState::Active;
        Ok(MeshEvent::Started {
            channel: self.channel,
        })
    }

    /// Records or updates a mesh peer link transition.
    pub fn set_peer_state(
        &mut self,
        mac: MacAddr,
        new_state: MeshPeerState,
        local_link_id: u16,
        peer_link_id: u16,
        rssi: i8,
        now_us: u64,
    ) -> Result<Option<MeshEvent>> {
        if self.state != MeshState::Active {
            return Err(Error::InvalidState);
        }
        let was_established = self
            .peers
            .get(&mac)
            .map(|p| p.state == MeshPeerState::Established)
            .unwrap_or(false);

        if new_state == MeshPeerState::Idle {
            let _ = self.peers.remove(&mac);
            let _ = self.paths.invalidate_next_hop(&mac);
            return Ok(if was_established {
                Some(MeshEvent::PeerLost { mac })
            } else {
                None
            });
        }

        self.peers.upsert(MeshPeer {
            mac,
            state: new_state,
            local_link_id,
            peer_link_id,
            rssi,
            last_seen_us: now_us,
        })?;

        if !was_established && new_state == MeshPeerState::Established {
            Ok(Some(MeshEvent::PeerEstablished { mac }))
        } else if was_established && new_state == MeshPeerState::Holding {
            let _ = self.paths.invalidate_next_hop(&mac);
            Ok(Some(MeshEvent::PeerLost { mac }))
        } else {
            Ok(None)
        }
    }

    /// Updates an HWMP path entry while active.
    pub fn update_path(&mut self, path: MeshPath) -> Result<Option<MeshEvent>> {
        if self.state != MeshState::Active {
            return Err(Error::InvalidState);
        }
        if self.paths.update(path)? {
            Ok(Some(MeshEvent::PathUpdated {
                dest: path.dest,
                next_hop: path.next_hop,
            }))
        } else {
            Ok(None)
        }
    }

    /// Stops the mesh state machine and clears peer/path tables.
    pub fn stop(&mut self) -> Result<MeshEvent> {
        if self.state != MeshState::Active && self.state != MeshState::Stopping {
            return Err(Error::InvalidState);
        }
        self.peers.clear();
        self.paths.clear();
        self.channel = 0;
        self.state = MeshState::Stopped;
        Ok(MeshEvent::Stopped)
    }
}

impl<const P: usize, const R: usize> Default for MeshMachine<P, R> {
    fn default() -> Self {
        Self::new()
    }
}

/// High-level async 802.11s mesh interface trait for Embassy / `esp-hal` callers.
pub trait MeshInterface {
    /// Returns the current mesh lifecycle state.
    fn state(&self) -> MeshState;

    /// Starts mesh beaconing and peering with `config`.
    fn start(&mut self, config: &MeshConfig) -> impl Future<Output = Result<()>>;

    /// Stops the mesh node and tears down active peer links.
    fn stop(&mut self) -> impl Future<Output = Result<()>>;

    /// Sends a mesh data payload to `dest` (or broadcast).
    fn send(&mut self, dest: MacAddr, payload: &[u8]) -> impl Future<Output = Result<()>>;

    /// Awaits the next asynchronous mesh event.
    fn next_event(&mut self) -> impl Future<Output = MeshEvent>;
}
