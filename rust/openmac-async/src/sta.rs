//! Station (STA / client) async interface trait and state-machine facade.

use core::future::Future;

use crate::error::{ConfigError, Error, Result};
use crate::types::{AuthMode, ChannelConfig, MacAddr, Passphrase, Ssid};

/// Configuration for scanning nearby access points.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanConfig {
    /// Optional SSID filter; empty means wildcard scan.
    pub ssid: Option<Ssid>,
    /// Optional specific channel; `None` scans all supported channels.
    pub channel: Option<u8>,
    /// Use active probe requests rather than passive beacon listening.
    pub active: bool,
    /// Per-channel dwell duration in milliseconds.
    pub dwell_ms: u16,
}

impl Default for ScanConfig {
    fn default() -> Self {
        Self {
            ssid: None,
            channel: None,
            active: true,
            dwell_ms: 120,
        }
    }
}

/// Summary of a discovered Basic Service Set (BSS).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BssInfo {
    /// Access point BSSID.
    pub bssid: MacAddr,
    /// Advertised SSID.
    pub ssid: Ssid,
    /// Operating channel.
    pub channel: ChannelConfig,
    /// Measured signal strength in dBm.
    pub rssi: i8,
    /// Advertised authentication mode.
    pub auth_mode: AuthMode,
}

/// Configuration required to associate with an access point.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StaConfig {
    /// Target network SSID.
    pub ssid: Ssid,
    /// Optional pinned BSSID.
    pub bssid: Option<MacAddr>,
    /// Authentication mode.
    pub auth_mode: AuthMode,
    /// Passphrase (ignored for [`AuthMode::Open`]).
    pub passphrase: Passphrase,
    /// Optional preferred channel.
    pub channel: Option<ChannelConfig>,
}

impl StaConfig {
    /// Validates the station configuration before starting a connection.
    pub fn validate(&self) -> Result<()> {
        if self.ssid.is_empty() {
            return Err(ConfigError::InvalidSsid.into());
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
        if let Some(ch) = &self.channel {
            ch.validate()?;
        }
        Ok(())
    }
}

/// Connection lifecycle state of a station interface.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum StaState {
    /// Interface is stopped and inactive.
    #[default]
    Idle,
    /// Scanning channels for access points.
    Scanning,
    /// Performing 802.11 authentication.
    Authenticating,
    /// Performing 802.11 association.
    Associating,
    /// Performing RSNA 4-way handshake.
    Handshaking,
    /// Associated and ready to pass data frames.
    Connected,
    /// Disconnecting from the access point.
    Disconnecting,
}

/// Asynchronous events emitted by the STA interface.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StaEvent {
    /// A scan completed and returned `count` BSS entries.
    ScanComplete { count: usize },
    /// Successfully associated (and authenticated if encrypted).
    Connected { bssid: MacAddr, channel: u8 },
    /// Disconnected from the access point.
    Disconnected { reason: u16 },
    /// Beacon loss threshold exceeded.
    BeaconLost,
    /// Connection attempt failed.
    ConnectFailed { reason: u16 },
}

/// Inputs driving [`StaMachine`] state transitions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StaInput {
    /// Begin an active or passive scan.
    StartScan,
    /// Scan completed.
    ScanDone,
    /// Begin authenticating to a target AP.
    StartConnect {
        /// Whether the target AP requires RSNA 4-way handshake.
        encrypted: bool,
    },
    /// 802.11 authentication frame succeeded.
    AuthOk,
    /// 802.11 association response succeeded.
    AssocOk,
    /// RSNA 4-way handshake completed.
    HandshakeOk,
    /// Request graceful disconnect.
    Disconnect,
    /// Disassociation or authentication failure occurred.
    LinkLost { reason: u16 },
}

/// Pure, deterministic STA state-machine facade.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StaMachine {
    state: StaState,
    encrypted: bool,
    bssid: Option<MacAddr>,
    channel: u8,
}

impl StaMachine {
    /// Creates a new idle station state machine.
    #[inline]
    pub const fn new() -> Self {
        Self {
            state: StaState::Idle,
            encrypted: false,
            bssid: None,
            channel: 0,
        }
    }

    /// Returns the current [`StaState`].
    #[inline]
    pub const fn state(&self) -> StaState {
        self.state
    }

    /// Returns the currently associated BSSID, if connected.
    #[inline]
    pub const fn bssid(&self) -> Option<MacAddr> {
        self.bssid
    }

    /// Returns the current operating channel, or 0 if unset.
    #[inline]
    pub const fn channel(&self) -> u8 {
        self.channel
    }

    /// Sets the target BSS context once known.
    pub fn set_target(&mut self, bssid: MacAddr, channel: u8) {
        self.bssid = Some(bssid);
        self.channel = channel;
    }

    /// Applies an input event, returning an optional [`StaEvent`] or [`Error::InvalidState`].
    pub fn step(&mut self, input: StaInput) -> Result<Option<StaEvent>> {
        match (self.state, input) {
            (StaState::Idle, StaInput::StartScan) => {
                self.state = StaState::Scanning;
                Ok(None)
            }
            (StaState::Scanning, StaInput::ScanDone) => {
                self.state = StaState::Idle;
                Ok(Some(StaEvent::ScanComplete { count: 0 }))
            }
            (StaState::Idle | StaState::Scanning, StaInput::StartConnect { encrypted }) => {
                self.encrypted = encrypted;
                self.state = StaState::Authenticating;
                Ok(None)
            }
            (StaState::Authenticating, StaInput::AuthOk) => {
                self.state = StaState::Associating;
                Ok(None)
            }
            (StaState::Associating, StaInput::AssocOk) => {
                if self.encrypted {
                    self.state = StaState::Handshaking;
                    Ok(None)
                } else {
                    self.state = StaState::Connected;
                    Ok(Some(StaEvent::Connected {
                        bssid: self.bssid.unwrap_or([0; 6]),
                        channel: self.channel,
                    }))
                }
            }
            (StaState::Handshaking, StaInput::HandshakeOk) => {
                self.state = StaState::Connected;
                Ok(Some(StaEvent::Connected {
                    bssid: self.bssid.unwrap_or([0; 6]),
                    channel: self.channel,
                }))
            }
            (StaState::Connected, StaInput::Disconnect) => {
                self.state = StaState::Disconnecting;
                Ok(None)
            }
            (StaState::Disconnecting, StaInput::LinkLost { reason }) => {
                self.state = StaState::Idle;
                self.bssid = None;
                self.channel = 0;
                Ok(Some(StaEvent::Disconnected { reason }))
            }
            (
                StaState::Authenticating
                | StaState::Associating
                | StaState::Handshaking,
                StaInput::LinkLost { reason },
            ) => {
                self.state = StaState::Idle;
                self.bssid = None;
                self.channel = 0;
                Ok(Some(StaEvent::ConnectFailed { reason }))
            }
            (StaState::Connected, StaInput::LinkLost { reason }) => {
                self.state = StaState::Idle;
                self.bssid = None;
                self.channel = 0;
                Ok(Some(StaEvent::Disconnected { reason }))
            }
            (StaState::Scanning, StaInput::Disconnect) => {
                self.state = StaState::Idle;
                Ok(None)
            }
            _ => Err(Error::InvalidState),
        }
    }

    /// Forces the machine back to [`StaState::Idle`] without error.
    pub fn reset(&mut self) {
        self.state = StaState::Idle;
        self.encrypted = false;
        self.bssid = None;
        self.channel = 0;
    }
}

impl Default for StaMachine {
    fn default() -> Self {
        Self::new()
    }
}

/// High-level async station interface trait for Embassy / `esp-hal` callers.
pub trait StaInterface {
    /// Returns the current station lifecycle state.
    fn state(&self) -> StaState;

    /// Scans for access points into caller-provided `out`, returning the number stored.
    fn scan(
        &mut self,
        config: &ScanConfig,
        out: &mut [BssInfo],
    ) -> impl Future<Output = Result<usize>>;

    /// Connects to an access point matching `config`.
    fn connect(&mut self, config: &StaConfig) -> impl Future<Output = Result<BssInfo>>;

    /// Disconnects from the current access point.
    fn disconnect(&mut self) -> impl Future<Output = Result<()>>;

    /// Awaits the next asynchronous station event.
    fn next_event(&mut self) -> impl Future<Output = StaEvent>;
}
