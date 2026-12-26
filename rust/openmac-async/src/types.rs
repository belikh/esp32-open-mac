//! Shared fixed-capacity, `no_std` types for `openmac-async`.

use core::fmt;
use core::ptr;

use crate::error::{ConfigError, Result};

/// IEEE 802.11 MAC address.
pub type MacAddr = [u8; 6];

/// All-zero MAC address.
pub const ZERO_MAC: MacAddr = [0x00; 6];

/// Broadcast MAC address.
pub const BROADCAST_MAC: MacAddr = [0xFF; 6];

/// Maximum IEEE 802.11 SSID length in octets.
pub const MAX_SSID_LEN: usize = 32;

/// Maximum IEEE 802.11 mesh ID length in octets.
pub const MAX_MESH_ID_LEN: usize = 32;

/// Maximum WPA2/WPA3 passphrase length in octets.
pub const MAX_PASSPHRASE_LEN: usize = 64;

/// Returns `true` if `mac` is all zeroes.
#[inline]
pub fn is_zero_mac(mac: &MacAddr) -> bool {
    *mac == ZERO_MAC
}

/// Returns `true` if `mac` has the IEEE 802 group (multicast/broadcast) bit set.
#[inline]
pub fn is_multicast_mac(mac: &MacAddr) -> bool {
    (mac[0] & 0x01) != 0
}

/// Returns `true` if `mac` is non-zero and unicast.
#[inline]
pub fn is_valid_unicast_mac(mac: &MacAddr) -> bool {
    !is_zero_mac(mac) && !is_multicast_mac(mac)
}

/// Operating mode of a virtual wireless interface.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OperatingMode {
    /// IEEE 802.11 station (client).
    Sta,
    /// IEEE 802.11 access point (SoftAP).
    Ap,
    /// Concurrent STA + AP.
    ApSta,
    /// IEEE 802.11s mesh point.
    Mesh,
    /// Apple Wireless Direct Link (AWDL).
    Awdl,
}

/// Channel bandwidth configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ChannelBandwidth {
    /// 20 MHz channel width.
    #[default]
    Bw20,
    /// 40 MHz channel width with secondary channel above primary.
    Bw40Above,
    /// 40 MHz channel width with secondary channel below primary.
    Bw40Below,
}

/// Wireless channel specification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChannelConfig {
    /// Primary channel number (e.g. 1..=14 for 2.4 GHz, 36..=165 for 5 GHz).
    pub primary: u8,
    /// Channel bandwidth.
    pub bandwidth: ChannelBandwidth,
}

impl ChannelConfig {
    /// Creates a new 20 MHz channel configuration.
    #[inline]
    pub const fn new_20(primary: u8) -> Self {
        Self {
            primary,
            bandwidth: ChannelBandwidth::Bw20,
        }
    }

    /// Validates that the primary channel number is non-zero.
    #[inline]
    pub fn validate(&self) -> Result<()> {
        if self.primary == 0 {
            return Err(ConfigError::InvalidChannel.into());
        }
        Ok(())
    }
}

impl Default for ChannelConfig {
    fn default() -> Self {
        Self::new_20(1)
    }
}

/// Authentication mode for STA/AP links.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AuthMode {
    /// Open (unencrypted) network.
    #[default]
    Open,
    /// WPA2-Personal (CCMP-128).
    Wpa2Psk,
    /// WPA3-Personal (SAE).
    Wpa3Sae,
    /// WPA2/WPA3 transition mode.
    Wpa2Wpa3Psk,
}

/// Cipher suite identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum KeyCipher {
    /// No encryption.
    #[default]
    None,
    /// AES-128 CCMP.
    Ccmp128,
    /// TKIP (legacy compatibility).
    Tkip,
    /// AES-128 CMAC BIP (management frame protection).
    BipCmac128,
}

/// Bounded, stack-allocated byte buffer for identifiers such as SSIDs and mesh IDs.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct BoundedBytes<const N: usize> {
    buf: [u8; N],
    len: usize,
}

impl<const N: usize> BoundedBytes<N> {
    /// Creates an empty buffer.
    #[inline]
    pub const fn empty() -> Self {
        Self {
            buf: [0u8; N],
            len: 0,
        }
    }

    /// Copies `src` into a new bounded buffer if it fits within `N` octets.
    pub fn from_slice(src: &[u8]) -> Option<Self> {
        if src.len() > N {
            return None;
        }
        let mut buf = [0u8; N];
        buf[..src.len()].copy_from_slice(src);
        Some(Self {
            buf,
            len: src.len(),
        })
    }

    /// Copies a UTF-8 string slice into a new bounded buffer if it fits.
    #[inline]
    pub fn from_str_bytes(s: &str) -> Option<Self> {
        Self::from_slice(s.as_bytes())
    }

    /// Returns the occupied byte slice.
    #[inline]
    pub fn as_slice(&self) -> &[u8] {
        &self.buf[..self.len]
    }

    /// Returns the occupied length in octets.
    #[inline]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` if no bytes are stored.
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Clears the buffer contents.
    #[inline]
    pub fn clear(&mut self) {
        self.buf[..self.len].fill(0);
        self.len = 0;
    }
}

impl<const N: usize> Default for BoundedBytes<N> {
    fn default() -> Self {
        Self::empty()
    }
}

impl<const N: usize> fmt::Debug for BoundedBytes<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match core::str::from_utf8(self.as_slice()) {
            Ok(s) => write!(f, "{s:?}"),
            Err(_) => write!(f, "{:02x?}", self.as_slice()),
        }
    }
}

/// Fixed-capacity IEEE 802.11 SSID (up to 32 octets).
pub type Ssid = BoundedBytes<MAX_SSID_LEN>;

/// Fixed-capacity IEEE 802.11s mesh ID (up to 32 octets).
pub type MeshId = BoundedBytes<MAX_MESH_ID_LEN>;

/// Secret passphrase buffer that zeroes its backing memory on drop.
#[derive(Clone)]
pub struct Passphrase {
    buf: [u8; MAX_PASSPHRASE_LEN],
    len: usize,
}

impl Passphrase {
    /// Creates an empty passphrase.
    #[inline]
    pub const fn empty() -> Self {
        Self {
            buf: [0u8; MAX_PASSPHRASE_LEN],
            len: 0,
        }
    }

    /// Constructs a passphrase from UTF-8 bytes if within [`MAX_PASSPHRASE_LEN`].
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() > MAX_PASSPHRASE_LEN {
            return None;
        }
        let mut buf = [0u8; MAX_PASSPHRASE_LEN];
        buf[..bytes.len()].copy_from_slice(bytes);
        Some(Self {
            buf,
            len: bytes.len(),
        })
    }

    /// Returns the passphrase bytes.
    #[inline]
    pub fn as_bytes(&self) -> &[u8] {
        &self.buf[..self.len]
    }

    /// Returns the passphrase length in octets.
    #[inline]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` if empty.
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Zeroises the backing buffer using volatile writes.
    pub fn zeroise(&mut self) {
        for byte in &mut self.buf {
            // SAFETY: `byte` is a valid, aligned mutable reference to a `u8`.
            unsafe {
                ptr::write_volatile(byte, 0);
            }
        }
        core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
        self.len = 0;
    }
}

impl Default for Passphrase {
    fn default() -> Self {
        Self::empty()
    }
}

impl Drop for Passphrase {
    fn drop(&mut self) {
        self.zeroise();
    }
}

impl PartialEq for Passphrase {
    fn eq(&self, other: &Self) -> bool {
        if self.len != other.len {
            return false;
        }
        let mut diff = 0u8;
        for i in 0..self.len {
            diff |= self.buf[i] ^ other.buf[i];
        }
        diff == 0
    }
}

impl Eq for Passphrase {}

impl fmt::Debug for Passphrase {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "<redacted len={}>", self.len)
    }
}

/// Fixed-capacity frame buffer suitable for zero-alloc `no_std` RX/TX paths.
#[derive(Clone)]
pub struct FrameBuf<const MAX: usize> {
    data: [u8; MAX],
    len: usize,
}

impl<const MAX: usize> FrameBuf<MAX> {
    /// Creates an empty frame buffer.
    #[inline]
    pub const fn new() -> Self {
        Self {
            data: [0u8; MAX],
            len: 0,
        }
    }

    /// Copies `src` into the buffer, returning `Err(Error::BufferTooSmall)` if too large.
    pub fn copy_from_slice(&mut self, src: &[u8]) -> Result<()> {
        if src.len() > MAX {
            return Err(crate::error::Error::BufferTooSmall);
        }
        self.data[..src.len()].copy_from_slice(src);
        self.len = src.len();
        Ok(())
    }

    /// Returns the valid frame bytes.
    #[inline]
    pub fn as_slice(&self) -> &[u8] {
        &self.data[..self.len]
    }

    /// Returns the valid frame bytes mutably.
    #[inline]
    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        &mut self.data[..self.len]
    }

    /// Returns the valid frame length in octets.
    #[inline]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` if the buffer is empty.
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Clears the logical length to zero.
    #[inline]
    pub fn clear(&mut self) {
        self.len = 0;
    }
}

impl<const MAX: usize> Default for FrameBuf<MAX> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const MAX: usize> fmt::Debug for FrameBuf<MAX> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FrameBuf")
            .field("len", &self.len)
            .field("cap", &MAX)
            .finish()
    }
}
