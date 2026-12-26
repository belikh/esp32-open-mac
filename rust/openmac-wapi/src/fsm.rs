//! WAI authentication and key-negotiation state machine ([`WaiFsm`]).
//!
//! Models both ASUE (supplicant / STA) and AE (authenticator / AP) roles across:
//! - Certificate-based authentication (WAPI-CERT):
//!   `AuthActivation` -> `AccessAuthRequest` -> `CertAuthRequest` /
//!   `CertAuthResponse` -> `AccessAuthResponse`.
//! - Pre-shared key authentication (WAPI-PSK): Base Key derived via
//!   [`WaiFsm::derive_base_key`] using the pluggable [`WapiCrypto`] backend.
//! - Unicast key negotiation (`UnicastKeyRequest` / `Response` / `Confirm`).
//! - Multicast key announcement (`MulticastKeyAnnounce` / `Response`).
//! - Unicast and multicast rekeying from [`WaiState::Authenticated`].
//!
//! The FSM allocates no heap memory, never panics, verifies `ADDID`/`BKID`/nonce
//! continuity, checks MICs in constant time via [`WapiCrypto::verify_mic`], and
//! enforces a bounded retry budget on timeouts.

use crate::sms4::{WapiCrypto, SMS4_KEY_LEN};
use crate::wai::{
    WaiPacket, WaiPayload, WAI_ADDID_LEN, WAI_AUTH_ID_LEN, WAI_BKID_LEN, WAI_KAID_LEN, WAI_MIC_LEN,
    WAI_NONCE_LEN,
};
use crate::WapiError;

/// Default maximum number of consecutive timeouts before entering [`WaiState::Failed`].
pub const DEFAULT_MAX_RETRIES: u8 = 3;

/// Role of the local station in the WAI exchange.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WaiRole {
    /// Supplicant / non-AP STA (Authentication Supplicant Entity).
    Asue,
    /// Authenticator / AP (Authentication Entity).
    Ae,
}

/// WAPI authentication mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WapiAuthMode {
    /// Pre-Shared Key (`00-14-72-02`).
    Psk,
    /// Certificate-based authentication with ASU (`00-14-72-01`).
    Cert,
}

/// States of the WAI authentication and key-negotiation FSM.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WaiState {
    /// Initial state before authentication begins.
    Idle,
    /// AE has sent `AuthActivation` and is awaiting `AccessAuthRequest`.
    AuthActivated,
    /// ASUE has sent `AccessAuthRequest` and is awaiting `AccessAuthResponse`.
    AccessAuthPending,
    /// AE has forwarded `CertAuthRequest` to the ASU and is awaiting `CertAuthResponse`.
    CertAuthPending,
    /// Base Key (BK) and BKID are established; ready for unicast key negotiation.
    BaseKeyReady,
    /// AE has sent `UnicastKeyRequest` and is awaiting `UnicastKeyResponse`.
    UnicastKeyPending,
    /// ASUE has sent `UnicastKeyResponse` and is awaiting `UnicastKeyConfirm`.
    UnicastKeyConfirming,
    /// Unicast key negotiation finished; ready to complete multicast key announcement.
    MulticastKeyPending,
    /// Both unicast and multicast keys are established.
    Authenticated,
    /// Unicast rekeying is in progress.
    RekeyingUnicast,
    /// Multicast key announcement/rekeying is in progress.
    RekeyingMulticast,
    /// Authentication or key negotiation failed permanently (call [`WaiFsm::reset`]).
    Failed,
}

/// Configuration for a [`WaiFsm`] instance.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WaiConfig {
    /// Local role (`Asue` or `Ae`).
    pub role: WaiRole,
    /// Authentication mode (`Psk` or `Cert`).
    pub auth_mode: WapiAuthMode,
    /// `ADDID` (`AE_MAC[6] || ASUE_MAC[6]`).
    pub addid: [u8; WAI_ADDID_LEN],
    /// Maximum retries allowed per exchange before failing.
    pub max_retries: u8,
}

impl WaiConfig {
    /// Build a standard configuration using [`DEFAULT_MAX_RETRIES`].
    pub const fn new(role: WaiRole, auth_mode: WapiAuthMode, addid: [u8; WAI_ADDID_LEN]) -> Self {
        Self {
            role,
            auth_mode,
            addid,
            max_retries: DEFAULT_MAX_RETRIES,
        }
    }
}

/// Input event fed to [`WaiFsm::step`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WaiEvent<'a> {
    /// Begin the next phase appropriate for the current state and role.
    Start,
    /// Received and parsed WAI packet.
    RxPacket(WaiPacket<'a>),
    /// Request a unicast key rekey from [`WaiState::Authenticated`].
    TriggerUnicastRekey,
    /// Request a multicast key rekey from [`WaiState::Authenticated`].
    TriggerMulticastRekey,
    /// Current exchange timed out without a valid response.
    Timeout,
    /// Reset the FSM back to [`WaiState::Idle`].
    Reset,
}

/// Action returned by [`WaiFsm::step`] telling the caller what frame to transmit
/// or key operation to apply.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WaiAction {
    /// No external action required.
    None,
    /// Transmit `AuthActivation` (subtype 3).
    SendAuthActivation,
    /// Transmit `AccessAuthRequest` (subtype 4).
    SendAccessAuthRequest,
    /// Transmit `CertAuthRequest` (subtype 6) to the ASU.
    SendCertAuthRequest,
    /// Transmit `AccessAuthResponse` (subtype 5).
    SendAccessAuthResponse,
    /// Transmit `UnicastKeyRequest` (subtype 8).
    SendUnicastKeyRequest,
    /// Transmit `UnicastKeyResponse` (subtype 9).
    SendUnicastKeyResponse,
    /// Transmit `UnicastKeyConfirm` (subtype 10).
    SendUnicastKeyConfirm,
    /// Transmit `MulticastKeyAnnounce` (subtype 11).
    SendMulticastKeyAnnounce,
    /// Transmit `MulticastKeyResponse` (subtype 12).
    SendMulticastKeyResponse,
    /// Install the negotiated unicast key (`uskid`) into the data plane.
    InstallUnicastKey { uskid: u8 },
    /// Install the announced multicast key (`msk_id`) into the data plane.
    InstallMulticastKey { msk_id: u8 },
    /// Authentication or key negotiation failed with an unrecoverable error.
    AuthFailed(WapiError),
}

/// Fixed-memory WAI authentication and key-negotiation state machine.
#[derive(Clone, Copy, Debug)]
pub struct WaiFsm {
    config: WaiConfig,
    state: WaiState,
    packet_seq: u16,
    retries: u8,
    uskid: u8,
    msk_id: u8,
    bk: [u8; SMS4_KEY_LEN],
    bkid: [u8; WAI_BKID_LEN],
    auth_id: [u8; WAI_AUTH_ID_LEN],
    asue_nonce: [u8; WAI_NONCE_LEN],
    ae_nonce: [u8; WAI_NONCE_LEN],
    key_announcement_id: [u8; WAI_KAID_LEN],
    expected_mic: [u8; WAI_MIC_LEN],
    mic_armed: bool,
    last_unicast_req_seq: Option<u16>,
}

impl WaiFsm {
    /// Construct a new FSM in [`WaiState::Idle`].
    pub const fn new(config: WaiConfig) -> Self {
        Self {
            config,
            state: WaiState::Idle,
            packet_seq: 0,
            retries: 0,
            uskid: 0,
            msk_id: 0,
            bk: [0u8; SMS4_KEY_LEN],
            bkid: [0u8; WAI_BKID_LEN],
            auth_id: [0u8; WAI_AUTH_ID_LEN],
            asue_nonce: [0u8; WAI_NONCE_LEN],
            ae_nonce: [0u8; WAI_NONCE_LEN],
            key_announcement_id: [0u8; WAI_KAID_LEN],
            expected_mic: [0u8; WAI_MIC_LEN],
            mic_armed: false,
            last_unicast_req_seq: None,
        }
    }

    /// Current FSM state.
    pub const fn state(&self) -> WaiState {
        self.state
    }

    /// Local station role.
    pub const fn role(&self) -> WaiRole {
        self.config.role
    }

    /// Configured authentication mode.
    pub const fn auth_mode(&self) -> WapiAuthMode {
        self.config.auth_mode
    }

    /// Session `ADDID` (`AE_MAC || ASUE_MAC`).
    pub const fn addid(&self) -> &[u8; WAI_ADDID_LEN] {
        &self.config.addid
    }

    /// Active Base Key Identifier (`BKID`).
    pub const fn bkid(&self) -> &[u8; WAI_BKID_LEN] {
        &self.bkid
    }

    /// Current unicast key index (`0` or `1`).
    pub const fn uskid(&self) -> u8 {
        self.uskid
    }

    /// Current multicast key index (`0` or `1`).
    pub const fn msk_id(&self) -> u8 {
        self.msk_id
    }

    /// Current WAI packet sequence counter.
    pub const fn packet_seq(&self) -> u16 {
        self.packet_seq
    }

    /// Current `AuthID`.
    pub const fn auth_id(&self) -> &[u8; WAI_AUTH_ID_LEN] {
        &self.auth_id
    }

    /// Current ASUE nonce/challenge.
    pub const fn asue_nonce(&self) -> &[u8; WAI_NONCE_LEN] {
        &self.asue_nonce
    }

    /// Current AE nonce/challenge.
    pub const fn ae_nonce(&self) -> &[u8; WAI_NONCE_LEN] {
        &self.ae_nonce
    }

    /// Current Key Announcement ID (`KAID`).
    pub const fn key_announcement_id(&self) -> &[u8; WAI_KAID_LEN] {
        &self.key_announcement_id
    }

    /// Number of consecutive timeouts recorded for the active exchange.
    pub const fn retries(&self) -> u8 {
        self.retries
    }

    /// Arm the expected 20-byte MIC for the next MIC-bearing RX frame.
    ///
    /// Callers that compute the exact wire-transcript HMAC externally may arm it
    /// here before feeding `RxPacket` to [`WaiFsm::step`].
    pub fn set_expected_mic(&mut self, mic: [u8; WAI_MIC_LEN]) {
        self.expected_mic = mic;
        self.mic_armed = true;
    }

    /// Reset all session state back to [`WaiState::Idle`].
    pub fn reset(&mut self) {
        self.state = WaiState::Idle;
        self.packet_seq = 0;
        self.retries = 0;
        self.uskid = 0;
        self.msk_id = 0;
        self.bk = [0u8; SMS4_KEY_LEN];
        self.bkid = [0u8; WAI_BKID_LEN];
        self.auth_id = [0u8; WAI_AUTH_ID_LEN];
        self.asue_nonce = [0u8; WAI_NONCE_LEN];
        self.ae_nonce = [0u8; WAI_NONCE_LEN];
        self.key_announcement_id = [0u8; WAI_KAID_LEN];
        self.expected_mic = [0u8; WAI_MIC_LEN];
        self.mic_armed = false;
        self.last_unicast_req_seq = None;
    }

    /// Derive the Base Key (BK) and `BKID` from a PSK using `crypto` and advance
    /// the FSM from [`WaiState::Idle`] to [`WaiState::BaseKeyReady`].
    pub fn derive_base_key<C: WapiCrypto>(
        &mut self,
        crypto: &mut C,
        psk: &[u8],
    ) -> Result<(), WapiError> {
        if self.config.auth_mode != WapiAuthMode::Psk {
            return Err(WapiError::InvalidState);
        }
        if self.state != WaiState::Idle {
            return Err(WapiError::InvalidState);
        }
        crypto.derive_bk_from_psk(psk, &self.config.addid, &mut self.bk)?;
        crypto.kdf(
            &self.bk,
            b"BKID derivation",
            &self.config.addid,
            &mut self.bkid,
        )?;
        self.retries = 0;
        self.state = WaiState::BaseKeyReady;
        Ok(())
    }

    /// Advance the state machine with an event and pluggable [`WapiCrypto`] backend.
    pub fn step<C: WapiCrypto>(
        &mut self,
        event: WaiEvent<'_>,
        crypto: &mut C,
    ) -> Result<WaiAction, WapiError> {
        match event {
            WaiEvent::Reset => {
                self.reset();
                Ok(WaiAction::None)
            }
            WaiEvent::Timeout => Ok(self.handle_timeout()),
            WaiEvent::Start => self.handle_start(crypto),
            WaiEvent::TriggerUnicastRekey => self.handle_unicast_rekey(crypto),
            WaiEvent::TriggerMulticastRekey => self.handle_multicast_rekey(crypto),
            WaiEvent::RxPacket(packet) => self.handle_rx(packet, crypto),
        }
    }

    fn bump_seq(&mut self) {
        self.packet_seq = self.packet_seq.wrapping_add(1);
    }

    fn check_mic<C: WapiCrypto>(&mut self, received: &[u8; WAI_MIC_LEN], crypto: &C) -> Result<(), WapiError> {
        if !self.mic_armed {
            return Err(WapiError::MicMismatch);
        }
        let ok = crypto.verify_mic(&self.expected_mic, received);
        self.mic_armed = false;
        if ok {
            Ok(())
        } else {
            Err(WapiError::MicMismatch)
        }
    }

    fn handle_timeout(&mut self) -> WaiAction {
        if matches!(
            self.state,
            WaiState::Idle | WaiState::Authenticated | WaiState::Failed
        ) {
            return WaiAction::None;
        }
        self.retries = self.retries.saturating_add(1);
        if self.retries > self.config.max_retries {
            self.state = WaiState::Failed;
            return WaiAction::AuthFailed(WapiError::RetryLimitExceeded);
        }
        match self.state {
            WaiState::AuthActivated => WaiAction::SendAuthActivation,
            WaiState::AccessAuthPending => WaiAction::SendAccessAuthRequest,
            WaiState::CertAuthPending => WaiAction::SendCertAuthRequest,
            WaiState::UnicastKeyPending | WaiState::RekeyingUnicast => {
                if self.config.role == WaiRole::Ae {
                    WaiAction::SendUnicastKeyRequest
                } else {
                    WaiAction::None
                }
            }
            WaiState::UnicastKeyConfirming => WaiAction::SendUnicastKeyResponse,
            WaiState::MulticastKeyPending | WaiState::RekeyingMulticast => {
                if self.config.role == WaiRole::Ae {
                    WaiAction::SendMulticastKeyAnnounce
                } else {
                    WaiAction::None
                }
            }
            WaiState::Idle | WaiState::BaseKeyReady | WaiState::Authenticated | WaiState::Failed => {
                WaiAction::None
            }
        }
    }

    fn handle_start<C: WapiCrypto>(&mut self, crypto: &mut C) -> Result<WaiAction, WapiError> {
        match (self.config.role, self.config.auth_mode, self.state) {
            (WaiRole::Ae, WapiAuthMode::Cert, WaiState::Idle) => {
                crypto.fill_random(&mut self.auth_id)?;
                self.retries = 0;
                self.bump_seq();
                self.state = WaiState::AuthActivated;
                Ok(WaiAction::SendAuthActivation)
            }
            (WaiRole::Ae, _, WaiState::BaseKeyReady) => {
                crypto.fill_random(&mut self.ae_nonce)?;
                self.retries = 0;
                self.bump_seq();
                self.state = WaiState::UnicastKeyPending;
                Ok(WaiAction::SendUnicastKeyRequest)
            }
            (WaiRole::Ae, _, WaiState::MulticastKeyPending) => {
                crypto.fill_random(&mut self.key_announcement_id)?;
                self.retries = 0;
                self.bump_seq();
                self.state = WaiState::RekeyingMulticast;
                Ok(WaiAction::SendMulticastKeyAnnounce)
            }
            _ => Err(WapiError::InvalidState),
        }
    }

    fn handle_unicast_rekey<C: WapiCrypto>(
        &mut self,
        crypto: &mut C,
    ) -> Result<WaiAction, WapiError> {
        if self.config.role != WaiRole::Ae || self.state != WaiState::Authenticated {
            return Err(WapiError::InvalidState);
        }
        crypto.fill_random(&mut self.ae_nonce)?;
        self.uskid ^= 1;
        self.retries = 0;
        self.bump_seq();
        self.state = WaiState::RekeyingUnicast;
        Ok(WaiAction::SendUnicastKeyRequest)
    }

    fn handle_multicast_rekey<C: WapiCrypto>(
        &mut self,
        crypto: &mut C,
    ) -> Result<WaiAction, WapiError> {
        if self.config.role != WaiRole::Ae || self.state != WaiState::Authenticated {
            return Err(WapiError::InvalidState);
        }
        crypto.fill_random(&mut self.key_announcement_id)?;
        self.msk_id ^= 1;
        self.retries = 0;
        self.bump_seq();
        self.state = WaiState::RekeyingMulticast;
        Ok(WaiAction::SendMulticastKeyAnnounce)
    }

    fn handle_rx<C: WapiCrypto>(
        &mut self,
        packet: WaiPacket<'_>,
        crypto: &mut C,
    ) -> Result<WaiAction, WapiError> {
        match (self.config.role, self.state, packet.payload) {
            // --- WAPI-CERT Phase ---
            (WaiRole::Asue, WaiState::Idle, WaiPayload::AuthActivation(p))
                if self.config.auth_mode == WapiAuthMode::Cert =>
            {
                self.auth_id = p.auth_id;
                crypto.fill_random(&mut self.asue_nonce)?;
                self.retries = 0;
                self.packet_seq = packet.header.packet_seq.wrapping_add(1);
                self.state = WaiState::AccessAuthPending;
                Ok(WaiAction::SendAccessAuthRequest)
            }
            (WaiRole::Ae, WaiState::AuthActivated, WaiPayload::AccessAuthRequest(p)) => {
                if p.auth_id != self.auth_id {
                    return Err(WapiError::IdentityMismatch);
                }
                self.asue_nonce = p.asue_nonce;
                self.retries = 0;
                self.packet_seq = packet.header.packet_seq.wrapping_add(1);
                self.state = WaiState::CertAuthPending;
                Ok(WaiAction::SendCertAuthRequest)
            }
            (WaiRole::Ae, WaiState::CertAuthPending, WaiPayload::CertAuthResponse(p)) => {
                if p.addid != self.config.addid || p.asue_nonce != self.asue_nonce {
                    return Err(WapiError::IdentityMismatch);
                }
                self.ae_nonce = p.ae_nonce;
                if p.cert_result != 0 {
                    self.state = WaiState::Failed;
                    return Ok(WaiAction::AuthFailed(WapiError::CryptoFailed));
                }
                self.derive_cert_bk(crypto)?;
                self.retries = 0;
                self.bump_seq();
                self.state = WaiState::BaseKeyReady;
                Ok(WaiAction::SendAccessAuthResponse)
            }
            (WaiRole::Asue, WaiState::AccessAuthPending, WaiPayload::AccessAuthResponse(p)) => {
                if p.asue_nonce != self.asue_nonce {
                    return Err(WapiError::IdentityMismatch);
                }
                self.ae_nonce = p.ae_nonce;
                if p.access_result != 0 {
                    self.state = WaiState::Failed;
                    return Ok(WaiAction::AuthFailed(WapiError::CryptoFailed));
                }
                self.derive_cert_bk(crypto)?;
                self.retries = 0;
                self.state = WaiState::BaseKeyReady;
                Ok(WaiAction::None)
            }

            // --- Unicast Key Negotiation (Initial & Rekey) ---
            (
                WaiRole::Asue,
                WaiState::BaseKeyReady | WaiState::Authenticated,
                WaiPayload::UnicastKeyRequest(p),
            ) => {
                if p.addid != self.config.addid || p.bkid != self.bkid {
                    return Err(WapiError::IdentityMismatch);
                }
                if self.state == WaiState::Authenticated {
                    if let Some(last) = self.last_unicast_req_seq {
                        let delta = packet.header.packet_seq.wrapping_sub(last);
                        if delta == 0 || delta >= 0x8000 {
                            return Err(WapiError::ReplayDetected);
                        }
                    }
                }
                self.last_unicast_req_seq = Some(packet.header.packet_seq);
                self.uskid = p.uskid;
                self.ae_nonce = p.ae_challenge;
                crypto.fill_random(&mut self.asue_nonce)?;
                self.retries = 0;
                self.packet_seq = packet.header.packet_seq.wrapping_add(1);
                self.state = if self.state == WaiState::Authenticated {
                    WaiState::RekeyingUnicast
                } else {
                    WaiState::UnicastKeyConfirming
                };
                Ok(WaiAction::SendUnicastKeyResponse)
            }
            (
                WaiRole::Ae,
                WaiState::UnicastKeyPending | WaiState::RekeyingUnicast,
                WaiPayload::UnicastKeyResponse(p),
            ) => {
                if p.addid != self.config.addid
                    || p.bkid != self.bkid
                    || p.uskid != self.uskid
                    || p.ae_challenge != self.ae_nonce
                {
                    return Err(WapiError::IdentityMismatch);
                }
                self.check_mic(&p.mic, crypto)?;
                self.asue_nonce = p.asue_challenge;
                self.retries = 0;
                self.bump_seq();
                self.state = if self.state == WaiState::RekeyingUnicast {
                    WaiState::Authenticated
                } else {
                    WaiState::MulticastKeyPending
                };
                Ok(WaiAction::SendUnicastKeyConfirm)
            }
            (
                WaiRole::Asue,
                WaiState::UnicastKeyConfirming | WaiState::RekeyingUnicast,
                WaiPayload::UnicastKeyConfirm(p),
            ) => {
                if p.addid != self.config.addid
                    || p.bkid != self.bkid
                    || p.uskid != self.uskid
                    || p.asue_challenge != self.asue_nonce
                {
                    return Err(WapiError::IdentityMismatch);
                }
                self.check_mic(&p.mic, crypto)?;
                self.retries = 0;
                self.state = if self.state == WaiState::RekeyingUnicast {
                    WaiState::Authenticated
                } else {
                    WaiState::MulticastKeyPending
                };
                Ok(WaiAction::InstallUnicastKey { uskid: self.uskid })
            }

            // --- Multicast Key Announcement (Initial & Rekey) ---
            (
                WaiRole::Asue,
                WaiState::MulticastKeyPending | WaiState::Authenticated,
                WaiPayload::MulticastKeyAnnounce(p),
            ) => {
                if p.addid != self.config.addid || p.uskid != self.uskid {
                    return Err(WapiError::IdentityMismatch);
                }
                self.check_mic(&p.mic, crypto)?;
                self.msk_id = p.msk_id;
                self.key_announcement_id = p.key_announcement_id;
                self.retries = 0;
                self.packet_seq = packet.header.packet_seq.wrapping_add(1);
                self.state = WaiState::Authenticated;
                Ok(WaiAction::SendMulticastKeyResponse)
            }
            (
                WaiRole::Ae,
                WaiState::RekeyingMulticast,
                WaiPayload::MulticastKeyResponse(p),
            ) => {
                if p.addid != self.config.addid
                    || p.uskid != self.uskid
                    || p.msk_id != self.msk_id
                    || p.key_announcement_id != self.key_announcement_id
                {
                    return Err(WapiError::IdentityMismatch);
                }
                self.check_mic(&p.mic, crypto)?;
                self.retries = 0;
                self.state = WaiState::Authenticated;
                Ok(WaiAction::InstallMulticastKey { msk_id: self.msk_id })
            }

            _ => Err(WapiError::InvalidState),
        }
    }

    fn derive_cert_bk<C: WapiCrypto>(&mut self, crypto: &mut C) -> Result<(), WapiError> {
        let mut nonces = [0u8; WAI_NONCE_LEN * 2];
        nonces[..WAI_NONCE_LEN].copy_from_slice(&self.ae_nonce);
        nonces[WAI_NONCE_LEN..].copy_from_slice(&self.asue_nonce);
        crypto.kdf(&nonces, b"base key expansion", &self.config.addid, &mut self.bk)?;
        crypto.kdf(&self.bk, b"BKID derivation", &self.config.addid, &mut self.bkid)?;
        Ok(())
    }
}
