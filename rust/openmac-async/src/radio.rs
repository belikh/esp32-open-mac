//! Hardware-independent async radio transport trait for `openmac-async`.
//!
//! Backends such as `esp-hal` / Embassy radio drivers or host test harnesses
//! implement [`RadioTransport`] without depending on ESP-IDF or FreeRTOS.

use core::future::Future;

use crate::error::Result;
use crate::types::{ChannelConfig, KeyCipher, MacAddr, OperatingMode};

/// Hardware capability descriptor advertised by a [`RadioTransport`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct RadioCapabilities {
    /// Maximum supported PHY frame length in octets.
    pub max_frame_len: usize,
    /// Supports hardware 40 MHz channels.
    pub supports_ht40: bool,
    /// Supports hardware AES-128 CCMP encryption/decryption offload.
    pub supports_hw_ccmp: bool,
    /// Number of hardware key slots available (0 if software-only).
    pub hw_key_slots: u8,
    /// Supports concurrent STA + AP operation.
    pub supports_apsta: bool,
    /// Supports IEEE 802.11s mesh filtering/forwarding.
    pub supports_mesh: bool,
    /// Supports AWDL action frame TX/RX and rapid channel switching.
    pub supports_awdl: bool,
}

/// Hardware decryption status reported for a received frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RxCryptoStatus {
    /// Frame was not processed by hardware crypto.
    #[default]
    None,
    /// Hardware decryption and integrity check succeeded.
    HwOk,
    /// No matching key slot was found; caller may try software decryption.
    HwKeyMiss,
    /// Hardware MIC verification failed.
    HwMicError,
}

/// Metadata accompanying a received 802.11 frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct RxMeta {
    /// Received signal strength indicator in dBm.
    pub rssi: i8,
    /// Noise floor estimate in dBm.
    pub noise_floor: i8,
    /// Primary channel on which the frame was received.
    pub channel: u8,
    /// Hardware timestamp in microseconds.
    pub timestamp_us: u64,
    /// Hardware crypto status.
    pub crypto_status: RxCryptoStatus,
}

/// Transmission parameters for an outbound 802.11 frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TxParams {
    /// Optional PHY rate index (backend-defined if `None`).
    pub rate: Option<u8>,
    /// Number of hardware retry attempts allowed.
    pub max_retries: u8,
    /// Request hardware acknowledgement tracking.
    pub wait_for_ack: bool,
    /// Optional hardware key slot index for TX CCMP offload.
    pub hw_key_slot: Option<u8>,
    /// Caller-opaque correlation token echoed in [`TxStatus`].
    pub token: u32,
}

impl Default for TxParams {
    fn default() -> Self {
        Self {
            rate: None,
            max_retries: 4,
            wait_for_ack: true,
            hw_key_slot: None,
            token: 0,
        }
    }
}

/// Outcome of a transmitted frame reported by the radio transport.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct TxStatus {
    /// Whether the frame was acknowledged by the recipient.
    pub acked: bool,
    /// Number of retry attempts performed.
    pub retries: u8,
    /// Actual PHY rate used (backend-defined).
    pub rate: u8,
    /// Echoed correlation token from [`TxParams`].
    pub token: u32,
}

/// Hardware key slot configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeySlotConfig {
    /// Hardware key slot index.
    pub slot: u8,
    /// Peer or group MAC address associated with this key.
    pub mac: MacAddr,
    /// Cipher suite for this key.
    pub cipher: KeyCipher,
    /// `true` for pairwise (PTK), `false` for group (GTK/IGTK).
    pub is_pairwise: bool,
    /// Raw 128-bit key material.
    pub key: [u8; 16],
}

/// Async hardware radio transport trait.
///
/// All methods are designed to be cancellation-safe where possible and avoid
/// heap allocation by accepting caller-owned frame slices.
pub trait RadioTransport {
    /// Returns the static capabilities of this radio driver.
    fn capabilities(&self) -> RadioCapabilities;

    /// Returns the local MAC address assigned to this radio interface.
    fn mac_addr(&self) -> MacAddr;

    /// Configures the radio operating mode and frame filters.
    fn set_mode(&mut self, mode: OperatingMode) -> impl Future<Output = Result<()>>;

    /// Switches the radio to the requested channel and bandwidth.
    fn set_channel(&mut self, channel: ChannelConfig) -> impl Future<Output = Result<()>>;

    /// Transmits a raw 802.11 frame and awaits its TX outcome.
    fn transmit(&mut self, frame: &[u8], params: TxParams)
        -> impl Future<Output = Result<TxStatus>>;

    /// Receives the next 802.11 frame into `buf`, returning `(len, metadata)`.
    fn receive(&mut self, buf: &mut [u8]) -> impl Future<Output = Result<(usize, RxMeta)>>;

    /// Installs a cryptographic key into a hardware slot.
    fn set_key(&mut self, config: &KeySlotConfig) -> impl Future<Output = Result<()>>;

    /// Clears a previously installed hardware key slot.
    fn clear_key(&mut self, slot: u8) -> impl Future<Output = Result<()>>;

    /// Returns a monotonic microsecond timestamp for protocol timers.
    fn now_us(&self) -> u64;
}
