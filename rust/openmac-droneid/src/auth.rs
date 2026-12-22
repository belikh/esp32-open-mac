//! OpenDroneID authentication verifier trait and optional `openmac-crypto` ECDSA-P256 backend.

use crate::DroneIdError;

/// NIST P-256 (secp256r1) group order `n` in big-endian bytes.
pub const P256_N: [u8; 32] = [
    0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xBC, 0xE6, 0xFA, 0xAD, 0xA7, 0x17, 0x9E, 0x84, 0xF3, 0xB9, 0xCA, 0xC2, 0xFC, 0x63, 0x25, 0x51,
];

/// `n - 2` in big-endian bytes (Fermat inversion exponent mod `P256_N`).
#[cfg(feature = "crypto")]
const P256_N_MINUS_2: [u8; 32] = [
    0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xBC, 0xE6, 0xFA, 0xAD, 0xA7, 0x17, 0x9E, 0x84, 0xF3, 0xB9, 0xCA, 0xC2, 0xFC, 0x63, 0x25, 0x4F,
];

/// Trait implemented by cryptographic backends verifying ASTM F3411-22a ECDSA-P256 signatures.
pub trait DroneAuthVerifier {
    /// Verify a raw `r || s` ECDSA-P256 signature over `SHA-256(msg)` against uncompressed
    /// public key coordinates `x || y`.
    fn verify_ecdsa_p256(
        &self,
        msg: &[u8],
        sig_rs: &[u8; 64],
        pubkey_xy: &[u8; 64],
    ) -> Result<bool, DroneIdError>;
}

/// Return `true` if `s` is all zero bytes.
#[inline]
pub fn is_zero_32(s: &[u8; 32]) -> bool {
    let mut acc = 0u8;
    for &b in s {
        acc |= b;
    }
    acc == 0
}

/// Compare two 256-bit big-endian unsigned integers (`a.cmp(b)`).
pub fn cmp_be32(a: &[u8; 32], b: &[u8; 32]) -> core::cmp::Ordering {
    for i in 0..32 {
        if a[i] != b[i] {
            return a[i].cmp(&b[i]);
        }
    }
    core::cmp::Ordering::Equal
}

/// Return `true` iff `1 <= s < P256_N`.
pub fn is_valid_scalar_p256_n(s: &[u8; 32]) -> bool {
    !is_zero_32(s) && cmp_be32(s, &P256_N) == core::cmp::Ordering::Less
}

/// Reduce a 256-bit big-endian value modulo `P256_N` (at most one subtraction for P-256).
#[cfg(feature = "crypto")]
fn reduce_mod_n(x: &[u8; 32]) -> [u8; 32] {
    if cmp_be32(x, &P256_N) == core::cmp::Ordering::Less {
        return *x;
    }
    let mut out = [0u8; 32];
    let mut borrow = 0u16;
    for i in (0..32).rev() {
        let diff = (x[i] as i16) - (P256_N[i] as i16) - (borrow as i16);
        if diff < 0 {
            out[i] = (diff + 256) as u8;
            borrow = 1;
        } else {
            out[i] = diff as u8;
            borrow = 0;
        }
    }
    out
}

#[cfg(feature = "crypto")]
fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

#[cfg(feature = "crypto")]
fn mod_mul_n(a: &[u8; 32], b: &[u8; 32]) -> Result<[u8; 32], DroneIdError> {
    let mut out = [0u8; 32];
    let rc = unsafe {
        openmac_crypto::rs_crypto_mod_mul(a.as_ptr(), b.as_ptr(), P256_N.as_ptr(), out.as_mut_ptr())
    };
    if rc != 0 {
        return Err(DroneIdError::CryptoError(rc));
    }
    Ok(out)
}

/// Compute `s^-1 mod P256_N` via Fermat's Little Theorem (`s^(n-2) mod n`).
#[cfg(feature = "crypto")]
pub fn mod_inv_p256_n(s: &[u8; 32]) -> Result<[u8; 32], DroneIdError> {
    if !is_valid_scalar_p256_n(s) {
        return Err(DroneIdError::InvalidSignature);
    }
    let mut result = [0u8; 32];
    result[31] = 1;
    let mut base = *s;

    // Scan exponent bits from LSB to MSB.
    for &byte in P256_N_MINUS_2.iter().rev() {
        for bit in 0..8 {
            if (byte >> bit) & 1 != 0 {
                result = mod_mul_n(&result, &base)?;
            }
            base = mod_mul_n(&base, &base)?;
        }
    }
    Ok(result)
}

/// ECDSA-P256 verifier backed by `openmac-crypto` (mbedTLS).
#[cfg(feature = "crypto")]
#[derive(Clone, Copy, Debug, Default)]
pub struct OpenmacCryptoVerifier;

#[cfg(feature = "crypto")]
impl DroneAuthVerifier for OpenmacCryptoVerifier {
    fn verify_ecdsa_p256(
        &self,
        msg: &[u8],
        sig_rs: &[u8; 64],
        pubkey_xy: &[u8; 64],
    ) -> Result<bool, DroneIdError> {
        let mut r = [0u8; 32];
        let mut s = [0u8; 32];
        r.copy_from_slice(&sig_rs[..32]);
        s.copy_from_slice(&sig_rs[32..64]);

        if !is_valid_scalar_p256_n(&r) || !is_valid_scalar_p256_n(&s) {
            return Err(DroneIdError::InvalidSignature);
        }

        let on_curve = unsafe { openmac_crypto::rs_crypto_p256_point_is_on_curve(pubkey_xy.as_ptr()) };
        if !on_curve {
            return Err(DroneIdError::InvalidPublicKey);
        }

        let mut hash = [0u8; 32];
        let addrs = [msg.as_ptr()];
        let lens = [msg.len()];
        let rc = unsafe {
            openmac_crypto::rs_crypto_sha256_vec(1, addrs.as_ptr(), lens.as_ptr(), hash.as_mut_ptr())
        };
        if rc != 0 {
            return Err(DroneIdError::CryptoError(rc));
        }

        let z = reduce_mod_n(&hash);
        let w = mod_inv_p256_n(&s)?;
        let u1 = mod_mul_n(&z, &w)?;
        let u2 = mod_mul_n(&r, &w)?;

        let mut r_pt = [0u8; 64];
        let u1_zero = is_zero_32(&u1);
        let u2_zero = is_zero_32(&u2);

        if u1_zero && u2_zero {
            return Ok(false);
        } else if u1_zero {
            let rc2 = unsafe {
                openmac_crypto::rs_crypto_p256_scalar_mul(
                    u2.as_ptr(),
                    pubkey_xy.as_ptr(),
                    r_pt.as_mut_ptr(),
                )
            };
            if rc2 != 0 {
                return Err(DroneIdError::CryptoError(rc2));
            }
        } else if u2_zero {
            let rc1 = unsafe {
                openmac_crypto::rs_crypto_p256_scalar_mul(
                    u1.as_ptr(),
                    core::ptr::null(),
                    r_pt.as_mut_ptr(),
                )
            };
            if rc1 != 0 {
                return Err(DroneIdError::CryptoError(rc1));
            }
        } else {
            let mut p1 = [0u8; 64];
            let mut p2 = [0u8; 64];
            let rc1 = unsafe {
                openmac_crypto::rs_crypto_p256_scalar_mul(
                    u1.as_ptr(),
                    core::ptr::null(),
                    p1.as_mut_ptr(),
                )
            };
            if rc1 != 0 {
                return Err(DroneIdError::CryptoError(rc1));
            }
            let rc2 = unsafe {
                openmac_crypto::rs_crypto_p256_scalar_mul(
                    u2.as_ptr(),
                    pubkey_xy.as_ptr(),
                    p2.as_mut_ptr(),
                )
            };
            if rc2 != 0 {
                return Err(DroneIdError::CryptoError(rc2));
            }
            let rc3 = unsafe {
                openmac_crypto::rs_crypto_p256_point_add(
                    p1.as_ptr(),
                    p2.as_ptr(),
                    r_pt.as_mut_ptr(),
                )
            };
            if rc3 != 0 {
                // Point at infinity (p1 == -p2) fails verification rather than crashing.
                return Ok(false);
            }
        }

        let mut x = [0u8; 32];
        x.copy_from_slice(&r_pt[..32]);
        let x_mod_n = reduce_mod_n(&x);
        Ok(ct_eq_32(&x_mod_n, &r))
    }
}
