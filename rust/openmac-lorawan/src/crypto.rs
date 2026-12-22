//! Clean-room FIPS-197 AES-128 block cipher, RFC 4493 AES-CMAC, TS001-1.0.4
//! key/MIC/CTR helpers, and optional `openmac-crypto` CMAC backend.

use crate::LorawanError;

/// Constant-time comparison of two 4-byte MIC values.
#[inline]
pub fn mic_eq_ct(a: &[u8; 4], b: &[u8; 4]) -> bool {
    let diff = (a[0] ^ b[0]) | (a[1] ^ b[1]) | (a[2] ^ b[2]) | (a[3] ^ b[3]);
    diff == 0
}

/// Cryptographic operations required by LoRaWAN 1.0.4.
pub trait LorawanCrypto {
    /// Computes AES-128-CMAC over the concatenation of `parts`.
    fn aes128_cmac(&self, key: &[u8; 16], parts: &[&[u8]]) -> Result<[u8; 16], LorawanError>;
    /// Encrypts a single 16-byte block with AES-128-ECB.
    fn aes128_encrypt(&self, key: &[u8; 16], block: &[u8; 16]) -> Result<[u8; 16], LorawanError>;
    /// Zeroises sensitive stack material.
    fn zeroize(&self, buf: &mut [u8]) {
        for b in buf {
            // Volatile write prevents dead-store elimination.
            unsafe { core::ptr::write_volatile(b, 0) };
        }
    }
}

/// Pure-`core` AES-128 and AES-CMAC backend (used when `crypto` feature is off).
#[derive(Debug, Default, Clone, Copy)]
pub struct SoftwareLorawanCrypto;

impl LorawanCrypto for SoftwareLorawanCrypto {
    fn aes128_cmac(&self, key: &[u8; 16], parts: &[&[u8]]) -> Result<[u8; 16], LorawanError> {
        Ok(aes128_cmac_parts(key, parts))
    }

    fn aes128_encrypt(&self, key: &[u8; 16], block: &[u8; 16]) -> Result<[u8; 16], LorawanError> {
        Ok(aes128_encrypt_block(key, block))
    }
}

/// `openmac-crypto`-backed CMAC backend (delegates CMAC and zeroisation to MbedTLS).
#[cfg(feature = "crypto")]
#[derive(Debug, Default, Clone, Copy)]
pub struct OpenmacLorawanCrypto;

#[cfg(feature = "crypto")]
impl LorawanCrypto for OpenmacLorawanCrypto {
    fn aes128_cmac(&self, key: &[u8; 16], parts: &[&[u8]]) -> Result<[u8; 16], LorawanError> {
        // Bound stack arrays for the scatter-gather vector without heap allocation.
        if parts.len() > 8 {
            return Err(LorawanError::InvalidArg);
        }
        let mut addrs = [core::ptr::null::<u8>(); 8];
        let mut lens = [0usize; 8];
        for (i, p) in parts.iter().enumerate() {
            addrs[i] = p.as_ptr();
            lens[i] = p.len();
        }
        let mut mac = [0u8; 16];
        // SAFETY: `addrs`/`lens` have `parts.len()` valid entries and `mac` holds 16 bytes.
        let rc = unsafe {
            openmac_crypto::rs_crypto_aes_cmac_128_vec(
                key.as_ptr(),
                parts.len(),
                addrs.as_ptr(),
                lens.as_ptr(),
                mac.as_mut_ptr(),
            )
        };
        if rc != 0 {
            return Err(LorawanError::CryptoError);
        }
        Ok(mac)
    }

    fn aes128_encrypt(&self, key: &[u8; 16], block: &[u8; 16]) -> Result<[u8; 16], LorawanError> {
        // `openmac-crypto` exports CMAC/CCM only; use the clean-room FIPS-197 block primitive.
        Ok(aes128_encrypt_block(key, block))
    }

    fn zeroize(&self, buf: &mut [u8]) {
        if !buf.is_empty() {
            // SAFETY: `buf` is a live mutable slice.
            unsafe {
                openmac_crypto::rs_crypto_zeroize(buf.as_mut_ptr().cast(), buf.len());
            }
        }
    }
}

/// Computes the 4-byte JoinRequest MIC: `cmac(AppKey, msg)[0..4]`.
pub fn join_request_mic<C: LorawanCrypto>(
    crypto: &C,
    app_key: &[u8; 16],
    msg_no_mic: &[u8],
) -> Result<[u8; 4], LorawanError> {
    let mac = crypto.aes128_cmac(app_key, &[msg_no_mic])?;
    Ok([mac[0], mac[1], mac[2], mac[3]])
}

/// Decrypts a JoinAccept payload (16 B without CFList, or 32 B with 16 B CFList)
/// using AES-128 **encrypt** per TS001-1.0.4 §6.2.5.
pub fn decrypt_join_accept<C: LorawanCrypto>(
    crypto: &C,
    app_key: &[u8; 16],
    enc: &[u8],
    out: &mut [u8],
) -> Result<usize, LorawanError> {
    if enc.len() != 16 && enc.len() != 32 {
        return Err(LorawanError::Truncated);
    }
    if out.len() < enc.len() {
        return Err(LorawanError::BufferTooSmall);
    }
    let mut off = 0;
    while off < enc.len() {
        let mut blk = [0u8; 16];
        blk.copy_from_slice(&enc[off..off + 16]);
        let dec = crypto.aes128_encrypt(app_key, &blk)?;
        out[off..off + 16].copy_from_slice(&dec);
        off += 16;
    }
    Ok(enc.len())
}

/// Derives `(NwkSKey, AppSKey)` for LoRaWAN 1.0.4 OTAA.
pub fn derive_session_keys<C: LorawanCrypto>(
    crypto: &C,
    app_key: &[u8; 16],
    join_nonce: &[u8; 3],
    net_id: &[u8; 3],
    dev_nonce: u16,
) -> Result<([u8; 16], [u8; 16]), LorawanError> {
    let dn = dev_nonce.to_le_bytes();
    let mut blk = [0u8; 16];
    blk[0] = 0x01;
    blk[1..4].copy_from_slice(join_nonce);
    blk[4..7].copy_from_slice(net_id);
    blk[7..9].copy_from_slice(&dn);
    let nwk_s_key = crypto.aes128_encrypt(app_key, &blk)?;
    blk[0] = 0x02;
    let app_s_key = crypto.aes128_encrypt(app_key, &blk)?;
    crypto.zeroize(&mut blk);
    Ok((nwk_s_key, app_s_key))
}

/// Encrypts or decrypts `FRMPayload` using LoRaWAN 1.0.4 CTR keystream.
pub fn apply_frm_payload_cipher<C: LorawanCrypto>(
    crypto: &C,
    key: &[u8; 16],
    dir: u8,
    dev_addr: u32,
    fcnt32: u32,
    data: &mut [u8],
) -> Result<(), LorawanError> {
    let addr = dev_addr.to_le_bytes();
    let cnt = fcnt32.to_le_bytes();
    let mut a = [0u8; 16];
    a[0] = 0x01;
    a[5] = dir & 1;
    a[6..10].copy_from_slice(&addr);
    a[10..14].copy_from_slice(&cnt);
    let mut i: u8 = 1;
    let mut off = 0usize;
    while off < data.len() {
        a[15] = i;
        let mut s = crypto.aes128_encrypt(key, &a)?;
        let chunk = (data.len() - off).min(16);
        for k in 0..chunk {
            data[off + k] ^= s[k];
        }
        crypto.zeroize(&mut s);
        off += chunk;
        i = i.wrapping_add(1);
    }
    crypto.zeroize(&mut a);
    Ok(())
}

/// Computes the 4-byte data frame MIC (`B_0 || msg`).
pub fn data_frame_mic<C: LorawanCrypto>(
    crypto: &C,
    nwk_s_key: &[u8; 16],
    dir: u8,
    dev_addr: u32,
    fcnt32: u32,
    msg_no_mic: &[u8],
) -> Result<[u8; 4], LorawanError> {
    let mut b0 = [0u8; 16];
    b0[0] = 0x49;
    b0[5] = dir & 1;
    b0[6..10].copy_from_slice(&dev_addr.to_le_bytes());
    b0[10..14].copy_from_slice(&fcnt32.to_le_bytes());
    b0[15] = msg_no_mic.len() as u8;
    let mac = crypto.aes128_cmac(nwk_s_key, &[&b0, msg_no_mic])?;
    Ok([mac[0], mac[1], mac[2], mac[3]])
}

// ---------------------------------------------------------------------------
// Clean-room FIPS-197 AES-128 & RFC 4493 AES-CMAC
// ---------------------------------------------------------------------------

const SBOX: [u8; 256] = [
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
];

const RCON: [u8; 10] = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36];

#[inline]
fn xtime(x: u8) -> u8 {
    (x << 1) ^ if x & 0x80 != 0 { 0x1B } else { 0 }
}

fn key_expansion(key: &[u8; 16]) -> [[u8; 16]; 11] {
    let mut rk = [[0u8; 16]; 11];
    rk[0] = *key;
    for r in 1..=10 {
        let prev = rk[r - 1];
        let mut cur = [0u8; 16];
        // RotWord + SubWord + Rcon on the last word of `prev`.
        cur[0] = prev[0] ^ SBOX[usize::from(prev[13])] ^ RCON[r - 1];
        cur[1] = prev[1] ^ SBOX[usize::from(prev[14])];
        cur[2] = prev[2] ^ SBOX[usize::from(prev[15])];
        cur[3] = prev[3] ^ SBOX[usize::from(prev[12])];
        for i in 4..16 {
            cur[i] = cur[i - 4] ^ prev[i];
        }
        rk[r] = cur;
    }
    rk
}

/// Encrypts one 16-byte block with AES-128 (FIPS-197).
pub fn aes128_encrypt_block(key: &[u8; 16], block: &[u8; 16]) -> [u8; 16] {
    let rk = key_expansion(key);
    let mut s = *block;
    for i in 0..16 {
        s[i] ^= rk[0][i];
    }
    for (round, round_key) in rk.iter().enumerate().skip(1) {
        for b in &mut s {
            *b = SBOX[usize::from(*b)];
        }
        // ShiftRows (column-major layout).
        let t = s;
        s[1] = t[5];
        s[5] = t[9];
        s[9] = t[13];
        s[13] = t[1];
        s[2] = t[10];
        s[6] = t[14];
        s[10] = t[2];
        s[14] = t[6];
        s[3] = t[15];
        s[7] = t[3];
        s[11] = t[7];
        s[15] = t[11];
        if round != 10 {
            // MixColumns.
            for c in 0..4 {
                let i = c * 4;
                let (a0, a1, a2, a3) = (s[i], s[i + 1], s[i + 2], s[i + 3]);
                let all = a0 ^ a1 ^ a2 ^ a3;
                s[i] ^= all ^ xtime(a0 ^ a1);
                s[i + 1] ^= all ^ xtime(a1 ^ a2);
                s[i + 2] ^= all ^ xtime(a2 ^ a3);
                s[i + 3] ^= all ^ xtime(a3 ^ a0);
            }
        }
        for i in 0..16 {
            s[i] ^= round_key[i];
        }
    }
    s
}

fn left_shift_one(src: &[u8; 16]) -> [u8; 16] {
    let mut out = [0u8; 16];
    let mut carry = 0u8;
    for i in (0..16).rev() {
        out[i] = (src[i] << 1) | carry;
        carry = (src[i] & 0x80) >> 7;
    }
    out
}

fn cmac_subkeys(key: &[u8; 16]) -> ([u8; 16], [u8; 16]) {
    let l = aes128_encrypt_block(key, &[0u8; 16]);
    let mut k1 = left_shift_one(&l);
    if l[0] & 0x80 != 0 {
        k1[15] ^= 0x87;
    }
    let mut k2 = left_shift_one(&k1);
    if k1[0] & 0x80 != 0 {
        k2[15] ^= 0x87;
    }
    (k1, k2)
}

/// Computes RFC 4493 AES-128-CMAC over the concatenation of `parts` without heap allocation.
pub fn aes128_cmac_parts(key: &[u8; 16], parts: &[&[u8]]) -> [u8; 16] {
    let (k1, k2) = cmac_subkeys(key);
    let total: usize = parts.iter().map(|p| p.len()).sum();
    let mut state = [0u8; 16];
    let mut blk = [0u8; 16];
    let mut pos = 0usize;
    let mut rem = total;

    for part in parts {
        for &b in *part {
            blk[pos] = b;
            pos += 1;
            rem -= 1;
            if pos == 16 && rem > 0 {
                for i in 0..16 {
                    state[i] ^= blk[i];
                }
                state = aes128_encrypt_block(key, &state);
                pos = 0;
            }
        }
    }

    if total > 0 && pos == 16 {
        for i in 0..16 {
            state[i] ^= blk[i] ^ k1[i];
        }
    } else {
        blk[pos] = 0x80;
        for b in &mut blk[pos + 1..] {
            *b = 0;
        }
        for i in 0..16 {
            state[i] ^= blk[i] ^ k2[i];
        }
    }
    aes128_encrypt_block(key, &state)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fips197_aes128_vector() {
        let key = [
            0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6, 0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf,
            0x4f, 0x3c,
        ];
        let pt = [
            0x32, 0x43, 0xf6, 0xa8, 0x88, 0x5a, 0x30, 0x8d, 0x31, 0x31, 0x98, 0xa2, 0xe0, 0x37,
            0x07, 0x34,
        ];
        let expected = [
            0x39, 0x25, 0x84, 0x1d, 0x02, 0xdc, 0x09, 0xfb, 0xdc, 0x11, 0x85, 0x97, 0x19, 0x6a,
            0x0b, 0x32,
        ];
        assert_eq!(aes128_encrypt_block(&key, &pt), expected);
    }

    #[test]
    fn rfc4493_cmac_vectors() {
        let key = [
            0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6, 0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf,
            0x4f, 0x3c,
        ];
        let empty = [
            0xbb, 0x1d, 0x69, 0x29, 0xe9, 0x59, 0x37, 0x28, 0x7f, 0xa3, 0x7d, 0x12, 0x9b, 0x75,
            0x67, 0x46,
        ];
        assert_eq!(aes128_cmac_parts(&key, &[]), empty);

        let m16 = [
            0x6b, 0xc1, 0xbe, 0xe2, 0x2e, 0x40, 0x9f, 0x96, 0xe9, 0x3d, 0x7e, 0x11, 0x73, 0x93,
            0x17, 0x2a,
        ];
        let t16 = [
            0x07, 0x0a, 0x16, 0xb4, 0x6b, 0x4d, 0x41, 0x44, 0xf7, 0x9b, 0xdd, 0x9d, 0xd0, 0x4a,
            0x28, 0x7c,
        ];
        assert_eq!(aes128_cmac_parts(&key, &[&m16[..5], &m16[5..]]), t16);
    }

    #[cfg(feature = "crypto")]
    #[test]
    fn openmac_crypto_matches_software_cmac() {
        let key = [0x11u8; 16];
        let msg = b"lorawan-1.0.4-cmac-check";
        let sw = SoftwareLorawanCrypto.aes128_cmac(&key, &[&msg[..7], &msg[7..]]).unwrap();
        let hw = OpenmacLorawanCrypto.aes128_cmac(&key, &[&msg[..7], &msg[7..]]).unwrap();
        assert_eq!(sw, hw);
    }
}
