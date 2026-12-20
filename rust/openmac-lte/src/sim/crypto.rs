//! Pure-Rust (`no_std`, zero-dependency, zero-heap) cryptographic primitives
//! for SoftSIM USIM authentication, EPS ciphering/integrity, and 3GPP KDF.
//!
//! Covers:
//! - Constant-time equality (`ct_eq`) and volatile memory zeroisation (`zeroize`).
//! - FIPS 197 AES-128 block encryption with compile-time GF(2^8) S-box generation.
//! - RFC 4493 AES-128-CMAC (streaming, zero-allocation).
//! - FIPS 180-4 SHA-256 and RFC 2104 / RFC 4231 HMAC-SHA256.
//! - 3GPP TS 33.401 Annex B `128-EEA2` (AES-128-CTR) and `128-EIA2` (AES-128-CMAC).
//! - 3GPP TS 33.401 Annex A `KDF` (`K_ASME`, `K_eNB`, `K_NASenc`, `K_NASint`,
//!   `K_RRCenc`, `K_RRCint`, `K_UPenc`, `K_UPint`).

use core::ptr::write_volatile;
use core::sync::atomic::{compiler_fence, Ordering};

use crate::{LteError, LteResult};

/// EPS ciphering algorithm identifier: null ciphering (`EEA0`).
pub const EEA0: u8 = 0;
/// EPS ciphering algorithm identifier: SNOW 3G (`128-EEA1`).
pub const EEA1: u8 = 1;
/// EPS ciphering algorithm identifier: AES-128-CTR (`128-EEA2`).
pub const EEA2: u8 = 2;

/// EPS integrity algorithm identifier: null integrity (`EIA0`).
pub const EIA0: u8 = 0;
/// EPS integrity algorithm identifier: SNOW 3G (`128-EIA1`).
pub const EIA1: u8 = 1;
/// EPS integrity algorithm identifier: AES-128-CMAC (`128-EIA2`).
pub const EIA2: u8 = 2;

/// TS 33.401 Table A.7-1 algorithm type distinguisher for NAS encryption.
pub const ALG_TYPE_NAS_ENC: u8 = 0x01;
/// TS 33.401 Table A.7-1 algorithm type distinguisher for NAS integrity.
pub const ALG_TYPE_NAS_INT: u8 = 0x02;
/// TS 33.401 Table A.7-1 algorithm type distinguisher for RRC encryption.
pub const ALG_TYPE_RRC_ENC: u8 = 0x03;
/// TS 33.401 Table A.7-1 algorithm type distinguisher for RRC integrity.
pub const ALG_TYPE_RRC_INT: u8 = 0x04;
/// TS 33.401 Table A.7-1 algorithm type distinguisher for user-plane encryption.
pub const ALG_TYPE_UP_ENC: u8 = 0x05;
/// TS 33.401 Table A.7-1 algorithm type distinguisher for user-plane integrity.
pub const ALG_TYPE_UP_INT: u8 = 0x06;

/// Constant-time byte slice equality comparison.
///
/// Always compares every byte when lengths match so execution time does not
/// leak the position of the first differing byte.
#[inline(never)]
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff: u8 = 0;
    let mut i = 0;
    while i < a.len() {
        diff |= a[i] ^ b[i];
        i += 1;
    }
    // Use a compiler fence to discourage short-circuit optimisation.
    compiler_fence(Ordering::SeqCst);
    diff == 0
}

/// Overwrites every byte in `buf` with zero using volatile writes and a
/// compiler fence so the optimiser cannot elide clearing secret material.
#[inline(never)]
pub fn zeroize(buf: &mut [u8]) {
    let mut i = 0;
    while i < buf.len() {
        // SAFETY: `i < buf.len()`, so the pointer is valid, aligned for `u8`,
        // and uniquely borrowed via `&mut [u8]`.
        unsafe {
            write_volatile(buf.as_mut_ptr().add(i), 0u8);
        }
        i += 1;
    }
    compiler_fence(Ordering::SeqCst);
}

// ---------------------------------------------------------------------------
// AES-128 (FIPS 197) with compile-time GF(2^8) S-box generation
// ---------------------------------------------------------------------------

/// Multiplies `a` by `x` (`0x02`) in `GF(2^8)` modulo `x^8 + x^4 + x^3 + x + 1`.
#[inline(always)]
const fn xtime(a: u8) -> u8 {
    let hi = (a >> 7) & 1;
    (a << 1) ^ (hi.wrapping_neg() & 0x1b)
}

/// Multiplies `a` and `b` in `GF(2^8)` without lookup tables or data-dependent branches.
const fn gf_mul(mut a: u8, mut b: u8) -> u8 {
    let mut prod: u8 = 0;
    let mut i = 0;
    while i < 8 {
        let mask = (b & 1).wrapping_neg();
        prod ^= a & mask;
        a = xtime(a);
        b >>= 1;
        i += 1;
    }
    prod
}

/// Computes the multiplicative inverse in `GF(2^8)` via Fermat's identity `x^254`
/// (mapping `0` to `0`).
const fn gf_inv(x: u8) -> u8 {
    // 254 = 0b1111_1110
    let mut base = x;
    let mut acc: u8 = 1;
    let mut exp: u8 = 254;
    while exp != 0 {
        if (exp & 1) != 0 {
            acc = gf_mul(acc, base);
        }
        base = gf_mul(base, base);
        exp >>= 1;
    }
    acc
}

/// Generates the 256-byte FIPS 197 forward S-box at compile time.
const fn build_sbox() -> [u8; 256] {
    let mut table = [0u8; 256];
    let mut x = 0usize;
    while x < 256 {
        let s = gf_inv(x as u8);
        table[x] = s
            ^ s.rotate_left(1)
            ^ s.rotate_left(2)
            ^ s.rotate_left(3)
            ^ s.rotate_left(4)
            ^ 0x63;
        x += 1;
    }
    table
}

/// Forward AES S-box stored in `.rodata` (256 B, zero static RAM).
const SBOX: [u8; 256] = build_sbox();

/// Round constants `Rcon[1..=10]` for AES-128 key expansion.
const RCON: [u8; 10] = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36];

/// Expanded AES-128 encryption key schedule (zeroised automatically on drop).
pub struct Aes128 {
    round_keys: [[u8; 16]; 11],
}

impl Aes128 {
    /// Expands a 128-bit cipher key into 11 round keys per FIPS 197 §5.2.
    pub fn new(key: &[u8; 16]) -> Self {
        let mut round_keys = [[0u8; 16]; 11];
        round_keys[0] = *key;

        let mut r = 1usize;
        while r <= 10 {
            let prev = round_keys[r - 1];
            let mut next = [0u8; 16];

            // RotWord + SubWord + Rcon on the final 4-byte word of the previous round key.
            next[0] = prev[0] ^ SBOX[prev[13] as usize] ^ RCON[r - 1];
            next[1] = prev[1] ^ SBOX[prev[14] as usize];
            next[2] = prev[2] ^ SBOX[prev[15] as usize];
            next[3] = prev[3] ^ SBOX[prev[12] as usize];

            let mut i = 4usize;
            while i < 16 {
                next[i] = prev[i] ^ next[i - 4];
                i += 1;
            }
            round_keys[r] = next;
            r += 1;
        }

        Self { round_keys }
    }

    /// Encrypts a single 16-byte block in place using AES-128.
    pub fn encrypt_block(&self, block: &mut [u8; 16]) {
        // Initial AddRoundKey.
        add_round_key(block, &self.round_keys[0]);

        let mut r = 1usize;
        while r < 10 {
            sub_bytes(block);
            shift_rows(block);
            mix_columns(block);
            add_round_key(block, &self.round_keys[r]);
            r += 1;
        }

        // Final round omits MixColumns.
        sub_bytes(block);
        shift_rows(block);
        add_round_key(block, &self.round_keys[10]);
    }

    /// Encrypts a single 16-byte block and returns the ciphertext block.
    #[inline]
    pub fn encrypt_block_copy(&self, input: &[u8; 16]) -> [u8; 16] {
        let mut out = *input;
        self.encrypt_block(&mut out);
        out
    }
}

impl Drop for Aes128 {
    fn drop(&mut self) {
        let mut r = 0usize;
        while r < 11 {
            zeroize(&mut self.round_keys[r]);
            r += 1;
        }
    }
}

#[inline(always)]
fn add_round_key(state: &mut [u8; 16], rk: &[u8; 16]) {
    let mut i = 0;
    while i < 16 {
        state[i] ^= rk[i];
        i += 1;
    }
}

#[inline(always)]
fn sub_bytes(state: &mut [u8; 16]) {
    let mut i = 0;
    while i < 16 {
        state[i] = SBOX[state[i] as usize];
        i += 1;
    }
}

#[inline(always)]
fn shift_rows(state: &mut [u8; 16]) {
    // Row 1: left shift by 1 (indices 1, 5, 9, 13).
    let t1 = state[1];
    state[1] = state[5];
    state[5] = state[9];
    state[9] = state[13];
    state[13] = t1;

    // Row 2: left shift by 2 (indices 2, 6, 10, 14).
    let t2 = state[2];
    let t6 = state[6];
    state[2] = state[10];
    state[6] = state[14];
    state[10] = t2;
    state[14] = t6;

    // Row 3: left shift by 3 (indices 3, 7, 11, 15).
    let t15 = state[15];
    state[15] = state[11];
    state[11] = state[7];
    state[7] = state[3];
    state[3] = t15;
}

#[inline(always)]
fn mix_columns(state: &mut [u8; 16]) {
    let mut c = 0usize;
    while c < 4 {
        let idx = c * 4;
        let s0 = state[idx];
        let s1 = state[idx + 1];
        let s2 = state[idx + 2];
        let s3 = state[idx + 3];
        let t = s0 ^ s1 ^ s2 ^ s3;
        state[idx] ^= t ^ xtime(s0 ^ s1);
        state[idx + 1] ^= t ^ xtime(s1 ^ s2);
        state[idx + 2] ^= t ^ xtime(s2 ^ s3);
        state[idx + 3] ^= t ^ xtime(s3 ^ s0);
        c += 1;
    }
}

/// Convenience one-shot AES-128 block encryption.
pub fn aes128_encrypt_block(key: &[u8; 16], block: &[u8; 16]) -> [u8; 16] {
    let cipher = Aes128::new(key);
    cipher.encrypt_block_copy(block)
}

// ---------------------------------------------------------------------------
// AES-128-CMAC (RFC 4493)
// ---------------------------------------------------------------------------

/// Doubles a 128-bit big-endian block in `GF(2^128)` modulo `x^128 + x^7 + x^2 + x + 1`.
fn cmac_double(input: &[u8; 16]) -> [u8; 16] {
    let mut out = [0u8; 16];
    let msb = (input[0] >> 7) & 1;
    let mut i = 0usize;
    while i < 15 {
        out[i] = (input[i] << 1) | (input[i + 1] >> 7);
        i += 1;
    }
    out[15] = (input[15] << 1) ^ (msb.wrapping_neg() & 0x87);
    out
}

/// Streaming RFC 4493 AES-128-CMAC authenticator (zero heap allocation).
pub struct Aes128Cmac {
    cipher: Aes128,
    k1: [u8; 16],
    k2: [u8; 16],
    state: [u8; 16],
    buf: [u8; 16],
    buf_len: usize,
}

impl Aes128Cmac {
    /// Creates a new AES-128-CMAC context and derives subkeys `K1` and `K2`.
    pub fn new(key: &[u8; 16]) -> Self {
        let cipher = Aes128::new(key);
        let mut l = cipher.encrypt_block_copy(&[0u8; 16]);
        let k1 = cmac_double(&l);
        let k2 = cmac_double(&k1);
        zeroize(&mut l);
        Self {
            cipher,
            k1,
            k2,
            state: [0u8; 16],
            buf: [0u8; 16],
            buf_len: 0,
        }
    }

    /// Feeds additional message bytes into the MAC state.
    pub fn update(&mut self, data: &[u8]) {
        let mut offset = 0usize;
        while offset < data.len() {
            // Only flush a full buffered block when at least one more byte arrives,
            // so `finalize` can distinguish exact block multiples from empty messages.
            if self.buf_len == 16 {
                let mut i = 0;
                while i < 16 {
                    self.state[i] ^= self.buf[i];
                    i += 1;
                }
                self.cipher.encrypt_block(&mut self.state);
                self.buf_len = 0;
            }
            let take = (16 - self.buf_len).min(data.len() - offset);
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[offset..offset + take]);
            self.buf_len += take;
            offset += take;
        }
    }

    /// Finalises the CMAC calculation and returns the 128-bit tag.
    pub fn finalize(mut self) -> [u8; 16] {
        let subkey = if self.buf_len == 16 {
            &self.k1
        } else {
            self.buf[self.buf_len] = 0x80;
            let mut i = self.buf_len + 1;
            while i < 16 {
                self.buf[i] = 0;
                i += 1;
            }
            &self.k2
        };

        let mut i = 0;
        while i < 16 {
            self.state[i] ^= self.buf[i] ^ subkey[i];
            i += 1;
        }
        self.cipher.encrypt_block(&mut self.state);
        self.state
    }
}

impl Drop for Aes128Cmac {
    fn drop(&mut self) {
        zeroize(&mut self.k1);
        zeroize(&mut self.k2);
        zeroize(&mut self.state);
        zeroize(&mut self.buf);
    }
}

/// Computes the 128-bit RFC 4493 AES-128-CMAC tag over `msg`.
pub fn aes128_cmac(key: &[u8; 16], msg: &[u8]) -> [u8; 16] {
    let mut cmac = Aes128Cmac::new(key);
    cmac.update(msg);
    cmac.finalize()
}

// ---------------------------------------------------------------------------
// SHA-256 (FIPS 180-4) and HMAC-SHA256 (RFC 2104 / RFC 4231)
// ---------------------------------------------------------------------------

const SHA256_INIT: [u32; 8] = [
    0x6a09_e667,
    0xbb67_ae85,
    0x3c6e_f372,
    0xa54f_f53a,
    0x510e_527f,
    0x9b05_688c,
    0x1f83_d9ab,
    0x5be0_cd19,
];

const SHA256_K: [u32; 64] = [
    0x428a_2f98, 0x7137_4491, 0xb5c0_fbcf, 0xe9b5_dba5, 0x3956_c25b, 0x59f1_11f1, 0x923f_82a4,
    0xab1c_5ed5, 0xd807_aa98, 0x1283_5b01, 0x2431_85be, 0x550c_7dc3, 0x72be_5d74, 0x80de_b1fe,
    0x9bdc_06a7, 0xc19b_f174, 0xe49b_69c1, 0xefbe_4786, 0x0fc1_9dc6, 0x240c_a1cc, 0x2de9_2c6f,
    0x4a74_84aa, 0x5cb0_a9dc, 0x76f9_88da, 0x983e_5152, 0xa831_c66d, 0xb003_27c8, 0xbf59_7fc7,
    0xc6e0_0bf3, 0xd5a7_9147, 0x06ca_6351, 0x1429_2967, 0x27b7_0a85, 0x2e1b_2138, 0x4d2c_6dfc,
    0x5338_0d13, 0x650a_7354, 0x766a_0abb, 0x81c2_c92e, 0x9272_2c85, 0xa2bf_e8a1, 0xa81a_664b,
    0xc24b_8b70, 0xc76c_51a3, 0xd192_e819, 0xd699_0624, 0xf40e_3585, 0x106a_a070, 0x19a4_c116,
    0x1e37_6c08, 0x2748_774c, 0x34b0_bcb5, 0x391c_0cb3, 0x4ed8_aa4a, 0x5b9c_ca4f, 0x682e_6ff3,
    0x748f_82ee, 0x78a5_636f, 0x84c8_7814, 0x8cc7_0208, 0x90be_fffa, 0xa450_6ceb, 0xbef9_a3f7,
    0xc671_78f2,
];

/// Streaming FIPS 180-4 SHA-256 hasher (zero heap allocation).
#[derive(Clone)]
pub struct Sha256 {
    state: [u32; 8],
    buf: [u8; 64],
    buf_len: usize,
    total_len: u64,
}

impl Sha256 {
    /// Creates a new SHA-256 hasher initialised with the standard IV.
    pub const fn new() -> Self {
        Self {
            state: SHA256_INIT,
            buf: [0u8; 64],
            buf_len: 0,
            total_len: 0,
        }
    }

    fn compress(state: &mut [u32; 8], block: &[u8; 64]) {
        let mut w = [0u32; 64];
        let mut i = 0usize;
        while i < 16 {
            w[i] = u32::from_be_bytes([
                block[i * 4],
                block[i * 4 + 1],
                block[i * 4 + 2],
                block[i * 4 + 3],
            ]);
            i += 1;
        }
        while i < 64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
            i += 1;
        }

        let mut a = state[0];
        let mut b = state[1];
        let mut c = state[2];
        let mut d = state[3];
        let mut e = state[4];
        let mut f = state[5];
        let mut g = state[6];
        let mut h = state[7];

        i = 0;
        while i < 64 {
            let big_s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = h
                .wrapping_add(big_s1)
                .wrapping_add(ch)
                .wrapping_add(SHA256_K[i])
                .wrapping_add(w[i]);
            let big_s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = big_s0.wrapping_add(maj);

            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
            i += 1;
        }

        state[0] = state[0].wrapping_add(a);
        state[1] = state[1].wrapping_add(b);
        state[2] = state[2].wrapping_add(c);
        state[3] = state[3].wrapping_add(d);
        state[4] = state[4].wrapping_add(e);
        state[5] = state[5].wrapping_add(f);
        state[6] = state[6].wrapping_add(g);
        state[7] = state[7].wrapping_add(h);

        // Clear expanded message schedule words (may carry key material in HMAC).
        let mut j = 0usize;
        while j < 64 {
            unsafe {
                write_volatile(&mut w[j], 0u32);
            }
            j += 1;
        }
        compiler_fence(Ordering::SeqCst);
    }

    /// Absorbs `data` into the SHA-256 state.
    pub fn update(&mut self, data: &[u8]) {
        self.total_len = self.total_len.wrapping_add(data.len() as u64);
        let mut offset = 0usize;

        if self.buf_len > 0 {
            let take = (64 - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            offset += take;
            if self.buf_len == 64 {
                let block = self.buf;
                Self::compress(&mut self.state, &block);
                self.buf_len = 0;
            }
        }

        while offset + 64 <= data.len() {
            let mut block = [0u8; 64];
            block.copy_from_slice(&data[offset..offset + 64]);
            Self::compress(&mut self.state, &block);
            offset += 64;
        }

        if offset < data.len() {
            let rem = data.len() - offset;
            self.buf[..rem].copy_from_slice(&data[offset..]);
            self.buf_len = rem;
        }
    }

    /// Finalises the hash and returns the 32-byte digest.
    pub fn finalize(mut self) -> [u8; 32] {
        let bit_len = self.total_len.wrapping_mul(8);
        self.buf[self.buf_len] = 0x80;
        self.buf_len += 1;

        if self.buf_len > 56 {
            let mut i = self.buf_len;
            while i < 64 {
                self.buf[i] = 0;
                i += 1;
            }
            let block = self.buf;
            Self::compress(&mut self.state, &block);
            self.buf_len = 0;
        }

        let mut i = self.buf_len;
        while i < 56 {
            self.buf[i] = 0;
            i += 1;
        }
        self.buf[56..64].copy_from_slice(&bit_len.to_be_bytes());
        let block = self.buf;
        Self::compress(&mut self.state, &block);

        let mut out = [0u8; 32];
        let mut w = 0usize;
        while w < 8 {
            out[w * 4..w * 4 + 4].copy_from_slice(&self.state[w].to_be_bytes());
            w += 1;
        }
        out
    }
}

impl Default for Sha256 {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for Sha256 {
    fn drop(&mut self) {
        zeroize(&mut self.buf);
        let mut i = 0usize;
        while i < 8 {
            unsafe {
                write_volatile(&mut self.state[i], 0u32);
            }
            i += 1;
        }
        compiler_fence(Ordering::SeqCst);
    }
}

/// Computes the one-shot FIPS 180-4 SHA-256 digest of `data`.
pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(data);
    h.finalize()
}

/// Streaming RFC 2104 / RFC 4231 HMAC-SHA256 authenticator (zero heap allocation).
pub struct HmacSha256 {
    inner: Sha256,
    outer: Sha256,
}

impl HmacSha256 {
    /// Initialises an HMAC-SHA256 state for an arbitrary-length `key`.
    pub fn new(key: &[u8]) -> Self {
        let mut k_block = [0u8; 64];
        if key.len() > 64 {
            let mut hashed = sha256(key);
            k_block[..32].copy_from_slice(&hashed);
            zeroize(&mut hashed);
        } else {
            k_block[..key.len()].copy_from_slice(key);
        }

        let mut ipad = [0u8; 64];
        let mut opad = [0u8; 64];
        let mut i = 0usize;
        while i < 64 {
            ipad[i] = k_block[i] ^ 0x36;
            opad[i] = k_block[i] ^ 0x5c;
            i += 1;
        }

        let mut inner = Sha256::new();
        inner.update(&ipad);
        let mut outer = Sha256::new();
        outer.update(&opad);

        zeroize(&mut k_block);
        zeroize(&mut ipad);
        zeroize(&mut opad);

        Self { inner, outer }
    }

    /// Feeds additional message bytes into the HMAC state.
    pub fn update(&mut self, data: &[u8]) {
        self.inner.update(data);
    }

    /// Finalises HMAC-SHA256 and returns the 32-byte tag.
    pub fn finalize(mut self) -> [u8; 32] {
        let mut inner_digest = self.inner.finalize();
        self.outer.update(&inner_digest);
        zeroize(&mut inner_digest);
        self.outer.finalize()
    }
}

/// Computes the one-shot RFC 2104 / RFC 4231 HMAC-SHA256 tag over `msg`.
pub fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    let mut mac = HmacSha256::new(key);
    mac.update(msg);
    mac.finalize()
}

// ---------------------------------------------------------------------------
// 3GPP TS 33.401 Annex B: 128-EEA2 and 128-EIA2
// ---------------------------------------------------------------------------

/// Validates common EPS algorithm inputs (`bearer` is 5-bit, `direction` is 1-bit).
#[inline]
fn validate_eps_params(bearer: u8, direction: u8) -> LteResult<()> {
    if bearer > 31 || direction > 1 {
        return Err(LteError::InvalidArg);
    }
    Ok(())
}

/// Builds the 8-byte `COUNT || BEARER || DIRECTION || 0^26` prefix used by
/// both `128-EEA2` (TS 33.401 B.1.3) and `128-EIA2` (TS 33.401 B.2.3).
#[inline]
fn eps_header(count: u32, bearer: u8, direction: u8) -> [u8; 8] {
    let c = count.to_be_bytes();
    [
        c[0],
        c[1],
        c[2],
        c[3],
        ((bearer & 0x1f) << 3) | ((direction & 0x01) << 2),
        0,
        0,
        0,
    ]
}

/// Applies 3GPP TS 33.401 B.1.3 `128-EEA2` (AES-128-CTR) ciphering in place.
///
/// `bearer` must be `0..=31`; `direction` must be `0` (uplink) or `1` (downlink).
pub fn eea2(
    count: u32,
    bearer: u8,
    direction: u8,
    key: &[u8; 16],
    buf: &mut [u8],
) -> LteResult<()> {
    validate_eps_params(bearer, direction)?;

    let cipher = Aes128::new(key);
    let mut ctr = [0u8; 16];
    let hdr = eps_header(count, bearer, direction);
    ctr[..8].copy_from_slice(&hdr);

    let mut ks = [0u8; 16];
    let mut offset = 0usize;
    let mut block_idx: u64 = 0;
    while offset < buf.len() {
        ctr[8..16].copy_from_slice(&block_idx.to_be_bytes());
        ks = cipher.encrypt_block_copy(&ctr);
        let take = 16.min(buf.len() - offset);
        let mut i = 0usize;
        while i < take {
            buf[offset + i] ^= ks[i];
            i += 1;
        }
        offset += take;
        block_idx = block_idx.wrapping_add(1);
    }

    zeroize(&mut ks);
    zeroize(&mut ctr);
    Ok(())
}

/// Computes the 32-bit 3GPP TS 33.401 B.2.3 `128-EIA2` (AES-128-CMAC) integrity tag.
///
/// `bearer` must be `0..=31`; `direction` must be `0` (uplink) or `1` (downlink).
/// Returns the 32 most significant bits (`MAC-T[0..31]`) of the 128-bit CMAC output.
pub fn eia2(
    count: u32,
    bearer: u8,
    direction: u8,
    key: &[u8; 16],
    msg: &[u8],
) -> LteResult<[u8; 4]> {
    validate_eps_params(bearer, direction)?;

    let hdr = eps_header(count, bearer, direction);
    let mut cmac = Aes128Cmac::new(key);
    cmac.update(&hdr);
    cmac.update(msg);
    let mut tag = cmac.finalize();
    let mac = [tag[0], tag[1], tag[2], tag[3]];
    zeroize(&mut tag);
    Ok(mac)
}

// ---------------------------------------------------------------------------
// 3GPP TS 33.401 Annex A Key Derivation Function (KDF)
// ---------------------------------------------------------------------------

/// Evaluates the generic 3GPP TS 33.220 / TS 33.401 Annex A `KDF(key, S)` where
/// `S = FC || P0 || L0 || P1 || L1 || ...` using `HMAC-SHA256`.
pub fn kdf(key: &[u8], fc: u8, params: &[&[u8]]) -> LteResult<[u8; 32]> {
    let mut mac = HmacSha256::new(key);
    mac.update(&[fc]);
    for &param in params {
        if param.len() > u16::MAX as usize {
            return Err(LteError::InvalidArg);
        }
        mac.update(param);
        mac.update(&(param.len() as u16).to_be_bytes());
    }
    Ok(mac.finalize())
}

/// Derives the 256-bit `K_ASME` key per 3GPP TS 33.401 Annex A.2 (`FC = 0x10`).
///
/// `sn_id` is the 3-octet BCD-encoded Serving Network ID (Figure A.2-1) and
/// `sqn_xor_ak` is the 6-octet `SQN ^ AK` field from `AUTN`.
pub fn derive_k_asme(
    ck: &[u8; 16],
    ik: &[u8; 16],
    sn_id: &[u8; 3],
    sqn_xor_ak: &[u8; 6],
) -> [u8; 32] {
    let mut key = [0u8; 32];
    key[..16].copy_from_slice(ck);
    key[16..32].copy_from_slice(ik);

    let mut mac = HmacSha256::new(&key);
    mac.update(&[0x10]);
    mac.update(sn_id);
    mac.update(&3u16.to_be_bytes());
    mac.update(sqn_xor_ak);
    mac.update(&6u16.to_be_bytes());
    let out = mac.finalize();

    zeroize(&mut key);
    out
}

/// Derives the 256-bit `K_eNB` key per 3GPP TS 33.401 Annex A.3 (`FC = 0x11`).
pub fn derive_k_enb(k_asme: &[u8; 32], ul_nas_count: u32) -> [u8; 32] {
    let count_be = ul_nas_count.to_be_bytes();
    let mut mac = HmacSha256::new(k_asme);
    mac.update(&[0x11]);
    mac.update(&count_be);
    mac.update(&4u16.to_be_bytes());
    mac.finalize()
}

/// Derives a 128-bit algorithm key per 3GPP TS 33.401 Annex A.7 (`FC = 0x15`).
///
/// `alg_type` must be one of `ALG_TYPE_*` (`0x01..=0x06`) and `alg_id` must fit
/// in the four least significant bits (`0x00..=0x0f`). Returns the 128 least
/// significant bits (`out[16..32]`) of the 256-bit KDF output.
pub fn derive_alg_key(parent_key: &[u8; 32], alg_type: u8, alg_id: u8) -> LteResult<[u8; 16]> {
    if !(ALG_TYPE_NAS_ENC..=ALG_TYPE_UP_INT).contains(&alg_type) || alg_id > 0x0f {
        return Err(LteError::InvalidArg);
    }

    let mut mac = HmacSha256::new(parent_key);
    mac.update(&[0x15]);
    mac.update(&[alg_type]);
    mac.update(&1u16.to_be_bytes());
    mac.update(&[alg_id]);
    mac.update(&1u16.to_be_bytes());
    let mut full = mac.finalize();

    let mut key = [0u8; 16];
    key.copy_from_slice(&full[16..32]);
    zeroize(&mut full);
    Ok(key)
}

/// Derives the 128-bit NAS encryption key `K_NASenc` from `K_ASME` (TS 33.401 A.7).
pub fn derive_k_nas_enc(k_asme: &[u8; 32], eea_id: u8) -> LteResult<[u8; 16]> {
    derive_alg_key(k_asme, ALG_TYPE_NAS_ENC, eea_id)
}

/// Derives the 128-bit NAS integrity key `K_NASint` from `K_ASME` (TS 33.401 A.7).
pub fn derive_k_nas_int(k_asme: &[u8; 32], eia_id: u8) -> LteResult<[u8; 16]> {
    derive_alg_key(k_asme, ALG_TYPE_NAS_INT, eia_id)
}

/// Derives the 128-bit RRC encryption key `K_RRCenc` from `K_eNB` (TS 33.401 A.7).
pub fn derive_k_rrc_enc(k_enb: &[u8; 32], eea_id: u8) -> LteResult<[u8; 16]> {
    derive_alg_key(k_enb, ALG_TYPE_RRC_ENC, eea_id)
}

/// Derives the 128-bit RRC integrity key `K_RRCint` from `K_eNB` (TS 33.401 A.7).
pub fn derive_k_rrc_int(k_enb: &[u8; 32], eia_id: u8) -> LteResult<[u8; 16]> {
    derive_alg_key(k_enb, ALG_TYPE_RRC_INT, eia_id)
}

/// Derives the 128-bit user-plane encryption key `K_UPenc` from `K_eNB` (TS 33.401 A.7).
pub fn derive_k_up_enc(k_enb: &[u8; 32], eea_id: u8) -> LteResult<[u8; 16]> {
    derive_alg_key(k_enb, ALG_TYPE_UP_ENC, eea_id)
}

/// Derives the 128-bit user-plane integrity key `K_UPint` from `K_eNB` (TS 33.401 A.7).
pub fn derive_k_up_int(k_enb: &[u8; 32], eia_id: u8) -> LteResult<[u8; 16]> {
    derive_alg_key(k_enb, ALG_TYPE_UP_INT, eia_id)
}
