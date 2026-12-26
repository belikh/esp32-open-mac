//! Clean-room `no_std`, zero-dependency length-encoded 802.11 pairing decoders.
//!
//! Provides:
//! - [`esptouch`]: Espressif SmartConfig / ESPTouch v1 decoder (guide code
//!   lock, 3-word datum length decoding, CRC-8 + XOR validation, and
//!   SSID/password/BSSID-CRC/phone-IP reassembly FSM).
//! - [`airkiss`]: WeChat AirKiss decoder (guide code lock, magic/prefix/sequence
//!   CRC-8 decoding, and password/random-byte/SSID reassembly FSM).
//! - [`ezconnect`]: Generic Tuya EZ-Connect-style length-sequence lock,
//!   relative offset decoding, fixed-capacity out-of-order chunk reassembler,
//!   and pairing decoder.
//! - [`crc`]: Maxim/Dallas CRC-8 (`0x8C` reflected, init `0x00`).
//!
//! All RX decoders are panic-free and reject malformed/out-of-range lengths,
//! CRC mismatches, and channel-lock timeouts cleanly via [`SmartConfigError`].

#![no_std]
#![forbid(unsafe_code)]

#[cfg(feature = "alloc")]
extern crate alloc;
#[cfg(any(test, feature = "std"))]
extern crate std;

pub mod airkiss;
pub mod crc;
pub mod esptouch;
pub mod ezconnect;

pub use airkiss::{
    encode_airkiss, AirKissDecoder, AirKissState, AIRKISS_GUIDE_CODE, AIRKISS_GUIDE_DELTAS,
    AIRKISS_MAX_WORD, AIRKISS_SEQ_BYTES,
};
pub use crc::{crc8, crc8_update, crc8_update_byte};
pub use esptouch::{
    encode_esptouch_v1, EspTouchDecoder, EspTouchState, ESPTOUCH_DATA_OFFSET,
    ESPTOUCH_FIXED_HEADER_LEN, ESPTOUCH_GUIDE_CODE, ESPTOUCH_GUIDE_DELTAS, ESPTOUCH_MAX_WORD,
};
pub use ezconnect::{
    decode_relative_length, encode_ezconnect, ChunkReassembler, EzConnectDecoder, EzConnectState,
    LengthSequenceLock, LockStatus, EZCONNECT_DATA_BASE, EZCONNECT_GUIDE_ANCHOR,
    EZCONNECT_GUIDE_DELTAS, EZCONNECT_HEADER_TAG, EZCONNECT_MIN_PAYLOAD,
};

/// Maximum IEEE 802.11 SSID length in bytes.
pub const MAX_SSID_LEN: usize = 32;
/// Maximum WPA2/WPA3 passphrase length in bytes.
pub const MAX_PASSWORD_LEN: usize = 64;
/// Maximum reassembled pairing payload length in bytes.
pub const MAX_CREDENTIALS_PAYLOAD: usize = 192;

/// Errors returned by length-encoded pairing decoders and encoders.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SmartConfigError {
    /// Observed or encoded length fell outside the valid protocol range.
    LengthOutOfRange,
    /// CRC-8 or XOR integrity check failed.
    CrcMismatch,
    /// Channel lock or reassembly exceeded the configured timeout.
    Timeout,
    /// Caller-supplied output buffer is too small for the encoded frames.
    BufferTooSmall,
    /// SSID exceeded [`MAX_SSID_LEN`] or password exceeded [`MAX_PASSWORD_LEN`].
    CredentialTooLong,
    /// Decoder encountered an invalid internal state transition.
    InvalidState,
}

/// Fixed-capacity `no_std` pairing credentials decoded from a SmartConfig burst.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Credentials {
    ssid: [u8; MAX_SSID_LEN],
    ssid_len: usize,
    password: [u8; MAX_PASSWORD_LEN],
    password_len: usize,
    bssid: Option<[u8; 6]>,
    phone_ip: Option<[u8; 4]>,
    random_byte: Option<u8>,
}

impl Credentials {
    /// Constructs validated credentials from raw SSID/password slices and
    /// optional protocol metadata.
    pub fn from_parts(
        ssid: &[u8],
        password: &[u8],
        bssid: Option<[u8; 6]>,
        phone_ip: Option<[u8; 4]>,
        random_byte: Option<u8>,
    ) -> Result<Self, SmartConfigError> {
        if ssid.len() > MAX_SSID_LEN || password.len() > MAX_PASSWORD_LEN {
            return Err(SmartConfigError::CredentialTooLong);
        }
        let mut ssid_buf = [0u8; MAX_SSID_LEN];
        let mut pwd_buf = [0u8; MAX_PASSWORD_LEN];
        ssid_buf[..ssid.len()].copy_from_slice(ssid);
        pwd_buf[..password.len()].copy_from_slice(password);

        Ok(Self {
            ssid: ssid_buf,
            ssid_len: ssid.len(),
            password: pwd_buf,
            password_len: password.len(),
            bssid,
            phone_ip,
            random_byte,
        })
    }

    /// Returns the decoded SSID bytes.
    #[inline]
    pub fn ssid(&self) -> &[u8] {
        &self.ssid[..self.ssid_len]
    }

    /// Returns the decoded password bytes.
    #[inline]
    pub fn password(&self) -> &[u8] {
        &self.password[..self.password_len]
    }

    /// Returns the decoded AP BSSID, if present.
    #[inline]
    pub const fn bssid(&self) -> Option<[u8; 6]> {
        self.bssid
    }

    /// Returns the commissioning phone's IPv4 address, if present (ESPTouch).
    #[inline]
    pub const fn phone_ip(&self) -> Option<[u8; 4]> {
        self.phone_ip
    }

    /// Returns the AirKiss random reply byte, if present.
    #[inline]
    pub const fn random_byte(&self) -> Option<u8> {
        self.random_byte
    }
}
