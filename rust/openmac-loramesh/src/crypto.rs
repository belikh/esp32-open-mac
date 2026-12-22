//! Mesh payload encryption trait and optional `openmac-crypto` CCM backend.
//!
//! Callers pass [`MeshPacket::immutable_aad`](crate::MeshPacket::immutable_aad)
//! as `aad` so intermediate relays mutating `route_type`, `transport_codes` or
//! `path` do not invalidate the end-to-end CCM authentication tag.

use crate::MeshError;

/// CCM authentication tag length in bytes.
pub const MESH_TAG_LEN: usize = 4;

/// Trait implemented by software or hardware AES-CCM / SHA-256 backends.
pub trait MeshCipher {
    /// Returns the 1-byte channel hash derived from `key` (first byte of SHA-256).
    fn channel_hash(&self, key: &[u8; 16]) -> Result<u8, MeshError>;

    /// Encrypts `plain` with a 13-byte nonce and immutable `aad`, appending a
    /// 4-byte CCM tag into `out`. Returns `plain.len() + MESH_TAG_LEN`.
    fn seal(
        &self,
        key: &[u8; 16],
        nonce: &[u8; 13],
        aad: &[u8],
        plain: &[u8],
        out: &mut [u8],
    ) -> Result<usize, MeshError>;

    /// Authenticates and decrypts `cipher_and_tag` (payload || 4-byte tag) into `out`.
    /// Returns the plaintext length on success or [`MeshError::AuthFailed`] on bad tag.
    fn open(
        &self,
        key: &[u8; 16],
        nonce: &[u8; 13],
        aad: &[u8],
        cipher_and_tag: &[u8],
        out: &mut [u8],
    ) -> Result<usize, MeshError>;
}

/// Hardware/MbedTLS-backed cipher delegating to `openmac-crypto`.
#[cfg(feature = "crypto")]
#[derive(Debug, Default, Clone, Copy)]
pub struct OpenmacMeshCrypto;

#[cfg(feature = "crypto")]
impl MeshCipher for OpenmacMeshCrypto {
    fn channel_hash(&self, key: &[u8; 16]) -> Result<u8, MeshError> {
        let mut digest = [0u8; 32];
        let ptrs = [key.as_ptr()];
        let lens = [key.len()];
        // SAFETY: `ptrs` and `lens` have length 1 referencing live `key`, and `digest` holds 32 bytes.
        let rc = unsafe {
            openmac_crypto::rs_crypto_sha256_vec(1, ptrs.as_ptr(), lens.as_ptr(), digest.as_mut_ptr())
        };
        let first = digest[0];
        // SAFETY: `digest` is a live mutable stack array of 32 bytes.
        unsafe {
            openmac_crypto::rs_crypto_zeroize(digest.as_mut_ptr().cast(), digest.len());
        }
        if rc != 0 {
            return Err(MeshError::CryptoError);
        }
        Ok(first)
    }

    fn seal(
        &self,
        key: &[u8; 16],
        nonce: &[u8; 13],
        aad: &[u8],
        plain: &[u8],
        out: &mut [u8],
    ) -> Result<usize, MeshError> {
        let total = plain.len().checked_add(MESH_TAG_LEN).ok_or(MeshError::PayloadTooLarge)?;
        if out.len() < total {
            return Err(MeshError::BufferTooSmall);
        }
        let mut tag = [0u8; MESH_TAG_LEN];
        // SAFETY: all pointers reference live slices with matching lengths; `out` has room for `plain.len() + MESH_TAG_LEN`.
        let rc = unsafe {
            openmac_crypto::rs_crypto_aes_ccm_encrypt(
                key.as_ptr(),
                nonce.as_ptr(),
                nonce.len(),
                aad.as_ptr(),
                aad.len(),
                plain.as_ptr(),
                plain.len(),
                out.as_mut_ptr(),
                tag.as_mut_ptr(),
                MESH_TAG_LEN,
            )
        };
        if rc != 0 {
            return Err(MeshError::CryptoError);
        }
        out[plain.len()..total].copy_from_slice(&tag);
        Ok(total)
    }

    fn open(
        &self,
        key: &[u8; 16],
        nonce: &[u8; 13],
        aad: &[u8],
        cipher_and_tag: &[u8],
        out: &mut [u8],
    ) -> Result<usize, MeshError> {
        if cipher_and_tag.len() < MESH_TAG_LEN {
            return Err(MeshError::Truncated);
        }
        let clen = cipher_and_tag.len() - MESH_TAG_LEN;
        if out.len() < clen {
            return Err(MeshError::BufferTooSmall);
        }
        let (cipher, tag) = cipher_and_tag.split_at(clen);
        // SAFETY: all pointers reference live slices with matching lengths; `out` has room for `clen` bytes.
        let rc = unsafe {
            openmac_crypto::rs_crypto_aes_ccm_decrypt(
                key.as_ptr(),
                nonce.as_ptr(),
                nonce.len(),
                aad.as_ptr(),
                aad.len(),
                cipher.as_ptr(),
                clen,
                tag.as_ptr(),
                MESH_TAG_LEN,
                out.as_mut_ptr(),
            )
        };
        match rc {
            0 => Ok(clen),
            -3 => Err(MeshError::AuthFailed),
            _ => Err(MeshError::CryptoError),
        }
    }
}

#[cfg(all(test, feature = "crypto"))]
mod tests {
    use super::*;
    use crate::packet::{MeshPacket, PayloadType, RouteType};

    #[test]
    fn openmac_ccm_survives_path_mutation_and_rejects_tampering() {
        let crypto = OpenmacMeshCrypto;
        let key = [0x42u8; 16];
        let nonce = [0x01u8; 13];
        let _hash = crypto.channel_hash(&key).unwrap();

        let p1 = MeshPacket::new(RouteType::Flood, PayloadType::GrpTxt, None, &[0xAA], b"").unwrap();
        let mut sealed = [0u8; 64];
        let n = crypto
            .seal(&key, &nonce, &p1.immutable_aad(), b"mesh secret", &mut sealed)
            .unwrap();
        assert_eq!(n, 11 + MESH_TAG_LEN);

        // Relay changes route type, adds transport codes, and appends hop bytes.
        let p2 = MeshPacket::new(
            RouteType::TransportDirect,
            PayloadType::GrpTxt,
            Some([1, 2]),
            &[0xAA, 0xBB, 0xCC],
            &sealed[..n],
        )
        .unwrap();
        let mut plain = [0u8; 64];
        let m = crypto
            .open(&key, &nonce, &p2.immutable_aad(), p2.payload(), &mut plain)
            .unwrap();
        assert_eq!(&plain[..m], b"mesh secret");

        // Changing payload type (immutable AAD) must fail authentication.
        let p3 = MeshPacket::new(RouteType::Flood, PayloadType::TxtMsg, None, &[0xAA], &sealed[..n])
            .unwrap();
        assert_eq!(
            crypto.open(&key, &nonce, &p3.immutable_aad(), p3.payload(), &mut plain),
            Err(MeshError::AuthFailed)
        );
    }
}
