//! Access Point (SoftAP) async interface trait and state-machine facade.

use core::future::Future;

use crate::error::{ConfigError, Error, Result};
use crate::types::{AuthMode, ChannelConfig, MacAddr, Passphrase, Ssid};

/// Default maximum associated clients supported by [`ClientTable`].
pub const DEFAULT_MAX_CLIENTS: usize = 8;

/// SoftAP configuration parameters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApConfig {
    /// Network SSID to advertise.
    pub ssid: Ssid,
    /// Operating channel.
    pub channel: ChannelConfig,
    /// Beacon interval in Time Units (1 TU = 1024 µs).
    pub beacon_interval_tu: u16,
    /// Authentication mode.
    pub auth_mode: AuthMode,
    /// Passphrase (ignored for [`AuthMode::Open`]).
    pub passphrase: Passphrase,
    /// Maximum simultaneous clients permitted.
    pub max_clients: usize,
    /// Omit SSID from beacon frames when `true`.
    pub hidden: bool,
}

impl ApConfig {
    /// Validates the SoftAP configuration before starting.
    pub fn validate(&self) -> Result<()> {
        if self.ssid.is_empty() {
            return Err(ConfigError::InvalidSsid.into());
        }
        self.channel.validate()?;
        if self.beacon_interval_tu < 20 || self.beacon_interval_tu > 1000 {
            return Err(ConfigError::InvalidBeaconInterval.into());
        }
        if self.max_clients == 0 || self.max_clients > DEFAULT_MAX_CLIENTS {
            return Err(ConfigError::InvalidPeerLimit.into());
        }
        match self.auth_mode {
            AuthMode::Open => {}
            AuthMode::Wpa2Psk | AuthMode::Wpa2Wpa3Psk => {
                if self.passphrase.len() < 8 {
                    return Err(ConfigError::InvalidPassphrase.into());
                }
            }
            AuthMode::Wpa3Sae => {
                if self.passphrase.is_empty() {
                    return Err(ConfigError::InvalidPassphrase.into());
                }
            }
        }
        Ok(())
    }
}

/// Access point lifecycle state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ApState {
    /// SoftAP is stopped.
    #[default]
    Stopped,
    /// Starting beacons and configuring radio filters.
    Starting,
    /// Beaconing and accepting client associations.
    Running,
    /// Disassociating clients and halting beacons.
    Stopping,
}

/// Associated client record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClientInfo {
    /// Client MAC address.
    pub mac: MacAddr,
    /// Assigned Association ID (1..=2007).
    pub aid: u16,
    /// Whether the client has completed RSNA authentication (or is open).
    pub authorized: bool,
    /// Last observed RSSI in dBm.
    pub rssi: i8,
}

/// Fixed-capacity table tracking associated SoftAP clients.
#[derive(Debug, Clone)]
pub struct ClientTable<const N: usize = DEFAULT_MAX_CLIENTS> {
    slots: [Option<ClientInfo>; N],
    next_aid: u16,
}

impl<const N: usize> ClientTable<N> {
    /// Creates an empty client table.
    #[inline]
    pub const fn new() -> Self {
        Self {
            slots: [const { None }; N],
            next_aid: 1,
        }
    }

    /// Returns the number of currently tracked clients.
    pub fn len(&self) -> usize {
        self.slots.iter().filter(|s| s.is_some()).count()
    }

    /// Returns `true` if no clients are associated.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Inserts or updates a client, assigning a unique AID on first insertion.
    pub fn insert(&mut self, mac: MacAddr, rssi: i8, authorized: bool) -> Result<ClientInfo> {
        if let Some(existing) = self.slots.iter_mut().flatten().find(|c| c.mac == mac) {
            existing.rssi = rssi;
            existing.authorized = authorized;
            return Ok(*existing);
        }
        let slot = self
            .slots
            .iter_mut()
            .find(|s| s.is_none())
            .ok_or(Error::PeerTableFull)?;
        let aid = self.next_aid;
        self.next_aid = if self.next_aid >= 2007 {
            1
        } else {
            self.next_aid + 1
        };
        let info = ClientInfo {
            mac,
            aid,
            authorized,
            rssi,
        };
        *slot = Some(info);
        Ok(info)
    }

    /// Looks up a client by MAC address.
    pub fn get(&self, mac: &MacAddr) -> Option<&ClientInfo> {
        self.slots.iter().flatten().find(|c| &c.mac == mac)
    }

    /// Marks an associated client as authorised.
    pub fn set_authorized(&mut self, mac: &MacAddr, authorized: bool) -> Result<()> {
        let client = self
            .slots
            .iter_mut()
            .flatten()
            .find(|c| &c.mac == mac)
            .ok_or(Error::PeerNotFound)?;
        client.authorized = authorized;
        Ok(())
    }

    /// Removes a client by MAC address.
    pub fn remove(&mut self, mac: &MacAddr) -> Option<ClientInfo> {
        for slot in &mut self.slots {
            if let Some(info) = slot {
                if &info.mac == mac {
                    return slot.take();
                }
            }
        }
        None
    }

    /// Removes all clients.
    pub fn clear(&mut self) {
        self.slots.fill(None);
    }
}

impl<const N: usize> Default for ClientTable<N> {
    fn default() -> Self {
        Self::new()
    }
}

/// Asynchronous events emitted by a SoftAP interface.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApEvent {
    /// SoftAP started beaconing on `channel`.
    Started { channel: u8 },
    /// SoftAP stopped.
    Stopped,
    /// A client associated.
    ClientConnected { mac: MacAddr, aid: u16 },
    /// A client completed authentication/key setup.
    ClientAuthorized { mac: MacAddr },
    /// A client left or was kicked.
    ClientDisconnected { mac: MacAddr, reason: u16 },
}

/// Deterministic SoftAP state-machine facade.
#[derive(Debug, Clone)]
pub struct ApMachine<const N: usize = DEFAULT_MAX_CLIENTS> {
    state: ApState,
    channel: u8,
    max_clients: usize,
    clients: ClientTable<N>,
}

impl<const N: usize> ApMachine<N> {
    /// Creates a new stopped SoftAP state machine.
    #[inline]
    pub const fn new() -> Self {
        Self {
            state: ApState::Stopped,
            channel: 0,
            max_clients: N,
            clients: ClientTable::new(),
        }
    }

    /// Returns the current [`ApState`].
    #[inline]
    pub const fn state(&self) -> ApState {
        self.state
    }

    /// Returns the active operating channel, or 0 if stopped.
    #[inline]
    pub const fn channel(&self) -> u8 {
        self.channel
    }

    /// Returns a reference to the client table.
    #[inline]
    pub const fn clients(&self) -> &ClientTable<N> {
        &self.clients
    }

    /// Begins starting the SoftAP with the provided configuration.
    pub fn begin_start(&mut self, config: &ApConfig) -> Result<()> {
        if self.state != ApState::Stopped {
            return Err(Error::InvalidState);
        }
        config.validate()?;
        if config.max_clients > N {
            return Err(ConfigError::InvalidPeerLimit.into());
        }
        self.channel = config.channel.primary;
        self.max_clients = config.max_clients;
        self.state = ApState::Starting;
        Ok(())
    }

    /// Completes SoftAP startup once radio configuration succeeds.
    pub fn finish_start(&mut self) -> Result<ApEvent> {
        if self.state != ApState::Starting {
            return Err(Error::InvalidState);
        }
        self.state = ApState::Running;
        Ok(ApEvent::Started {
            channel: self.channel,
        })
    }

    /// Records a newly associated client.
    pub fn on_client_assoc(
        &mut self,
        mac: MacAddr,
        rssi: i8,
        authorized: bool,
    ) -> Result<ApEvent> {
        if self.state != ApState::Running {
            return Err(Error::InvalidState);
        }
        if self.clients.get(&mac).is_none() && self.clients.len() >= self.max_clients {
            return Err(Error::PeerTableFull);
        }
        let info = self.clients.insert(mac, rssi, authorized)?;
        Ok(ApEvent::ClientConnected {
            mac: info.mac,
            aid: info.aid,
        })
    }

    /// Marks an associated client as authorised.
    pub fn on_client_authorized(&mut self, mac: MacAddr) -> Result<ApEvent> {
        if self.state != ApState::Running {
            return Err(Error::InvalidState);
        }
        self.clients.set_authorized(&mac, true)?;
        Ok(ApEvent::ClientAuthorized { mac })
    }

    /// Removes a client upon disassociation or kick.
    pub fn on_client_disassoc(&mut self, mac: MacAddr, reason: u16) -> Result<ApEvent> {
        if self.state != ApState::Running && self.state != ApState::Stopping {
            return Err(Error::InvalidState);
        }
        let _ = self.clients.remove(&mac).ok_or(Error::PeerNotFound)?;
        Ok(ApEvent::ClientDisconnected { mac, reason })
    }

    /// Begins stopping the SoftAP.
    pub fn begin_stop(&mut self) -> Result<()> {
        if self.state != ApState::Running && self.state != ApState::Starting {
            return Err(Error::InvalidState);
        }
        self.state = ApState::Stopping;
        Ok(())
    }

    /// Finishes stopping the SoftAP and clears all associated clients.
    pub fn finish_stop(&mut self) -> Result<ApEvent> {
        if self.state != ApState::Stopping {
            return Err(Error::InvalidState);
        }
        self.clients.clear();
        self.channel = 0;
        self.state = ApState::Stopped;
        Ok(ApEvent::Stopped)
    }
}

impl<const N: usize> Default for ApMachine<N> {
    fn default() -> Self {
        Self::new()
    }
}

/// High-level async SoftAP interface trait for Embassy / `esp-hal` callers.
pub trait ApInterface {
    /// Returns the current SoftAP lifecycle state.
    fn state(&self) -> ApState;

    /// Starts beaconing and accepting client associations.
    fn start(&mut self, config: &ApConfig) -> impl Future<Output = Result<()>>;

    /// Stops the SoftAP and disconnects all clients.
    fn stop(&mut self) -> impl Future<Output = Result<()>>;

    /// Deauthenticates and removes a specific client.
    fn kick_client(&mut self, mac: MacAddr, reason: u16) -> impl Future<Output = Result<()>>;

    /// Awaits the next asynchronous SoftAP event.
    fn next_event(&mut self) -> impl Future<Output = ApEvent>;
}
