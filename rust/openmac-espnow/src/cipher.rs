//! Optional encryption hook trait so CCMP/LMK offload plugs in without
//! ESP-IDF coupling.

use crate::peer::ESPNOW_KEY_LEN;
use crate::EspNowError;

/// Pluggable cipher interface for encrypted ESP-NOW unicast frames.
///
/// Implementations may delegate to software AES-CCMP (`openmac-crypto`) or
/// hardware crypto accelerators while keeping `openmac-espnow` free of
/// platform dependencies.
pub trait EspNowCipher {
    /// Additional bytes added during encryption (for example, nonce + MIC tag).
    fn overhead_bytes(&self) -> usize {
        0
    }

    /// Encrypt `plaintext` using the peer's 16-byte `lmk` and `peer_mac`,
    /// writing the resulting ciphertext into `out`.
    ///
    /// Returns the number of bytes written to `out`.
    fn encrypt(
        &mut self,
        lmk: &[u8; ESPNOW_KEY_LEN],
        peer_mac: &[u8; 6],
        plaintext: &[u8],
        out: &mut [u8],
    ) -> Result<usize, EspNowError>;

    /// Decrypt `ciphertext` using the peer's 16-byte `lmk` and `peer_mac`,
    /// writing the resulting plaintext into `out`.
    ///
    /// Returns the number of bytes written to `out`.
    fn decrypt(
        &mut self,
        lmk: &[u8; ESPNOW_KEY_LEN],
        peer_mac: &[u8; 6],
        ciphertext: &[u8],
        out: &mut [u8],
    ) -> Result<usize, EspNowError>;
}

/// Pass-through cipher stub that always refuses encryption/decryption.
///
/// Useful when instantiating generic TX/RX dispatch helpers in plaintext-only
/// deployments without providing a real cipher backend.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoCipher;

impl EspNowCipher for NoCipher {
    fn encrypt(
        &mut self,
        _lmk: &[u8; ESPNOW_KEY_LEN],
        _peer_mac: &[u8; 6],
        _plaintext: &[u8],
        _out: &mut [u8],
    ) -> Result<usize, EspNowError> {
        Err(EspNowError::CipherRequired)
    }

    fn decrypt(
        &mut self,
        _lmk: &[u8; ESPNOW_KEY_LEN],
        _peer_mac: &[u8; 6],
        _ciphertext: &[u8],
        _out: &mut [u8],
    ) -> Result<usize, EspNowError> {
        Err(EspNowError::CipherRequired)
    }
}
