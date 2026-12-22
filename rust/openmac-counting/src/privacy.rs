//! Keyed SipHash-2-4 epoch-salted pseudonymiser (raw MAC bytes are never retained).

use core::ptr;
use core::sync::atomic::{compiler_fence, Ordering};

use crate::RadioKind;

#[inline]
fn sipround(v0: &mut u64, v1: &mut u64, v2: &mut u64, v3: &mut u64) {
    *v0 = v0.wrapping_add(*v1);
    *v1 = v1.rotate_left(13);
    *v1 ^= *v0;
    *v0 = v0.rotate_left(32);

    *v2 = v2.wrapping_add(*v3);
    *v3 = v3.rotate_left(16);
    *v3 ^= *v2;

    *v0 = v0.wrapping_add(*v3);
    *v3 = v3.rotate_left(21);
    *v3 ^= *v0;

    *v2 = v2.wrapping_add(*v1);
    *v1 = v1.rotate_left(17);
    *v1 ^= *v2;
    *v2 = v2.rotate_left(32);
}

/// Standard 64-bit SipHash-2-4 PRF (Aumasson & Bernstein).
pub fn siphash_2_4(key: [u8; 16], msg: &[u8]) -> u64 {
    let k0 = u64::from_le_bytes([
        key[0], key[1], key[2], key[3], key[4], key[5], key[6], key[7],
    ]);
    let k1 = u64::from_le_bytes([
        key[8], key[9], key[10], key[11], key[12], key[13], key[14], key[15],
    ]);

    let mut v0 = k0 ^ 0x736f_6d65_7073_6575;
    let mut v1 = k1 ^ 0x646f_7261_6e64_6f6d;
    let mut v2 = k0 ^ 0x6c79_6765_6e65_7261;
    let mut v3 = k1 ^ 0x7465_6462_7974_6573;

    let (chunks, rem) = msg.as_chunks::<8>();
    for chunk in chunks {
        let m = u64::from_le_bytes(*chunk);
        v3 ^= m;
        sipround(&mut v0, &mut v1, &mut v2, &mut v3);
        sipround(&mut v0, &mut v1, &mut v2, &mut v3);
        v0 ^= m;
    }

    let mut b = (msg.len() as u64) << 56;
    for (i, &byte) in rem.iter().enumerate() {
        b |= (byte as u64) << (i * 8);
    }

    v3 ^= b;
    sipround(&mut v0, &mut v1, &mut v2, &mut v3);
    sipround(&mut v0, &mut v1, &mut v2, &mut v3);
    v0 ^= b;

    v2 ^= 0xFF;
    sipround(&mut v0, &mut v1, &mut v2, &mut v3);
    sipround(&mut v0, &mut v1, &mut v2, &mut v3);
    sipround(&mut v0, &mut v1, &mut v2, &mut v3);
    sipround(&mut v0, &mut v1, &mut v2, &mut v3);

    v0 ^ v1 ^ v2 ^ v3
}

/// Epoch-salted SipHash-2-4 pseudonymiser that zeroises its key on rotation and drop.
pub struct Pseudonymiser {
    salt: [u8; 16],
    epoch: u32,
}

impl Pseudonymiser {
    pub const fn new(salt: [u8; 16], epoch: u32) -> Self {
        Self { salt, epoch }
    }

    pub const fn epoch(&self) -> u32 {
        self.epoch
    }

    /// Replace the epoch salt and zeroise the previous key material in memory.
    pub fn rotate_epoch(&mut self, new_salt: [u8; 16], new_epoch: u32) {
        self.zeroise();
        self.salt = new_salt;
        self.epoch = new_epoch;
    }

    /// Derive a 64-bit unlinkable pseudonym for `(radio, mac)` within the current epoch.
    pub fn pseudonymise(&self, radio: RadioKind, mac: [u8; 6]) -> u64 {
        let radio_tag = match radio {
            RadioKind::Wifi => 1u8,
            RadioKind::Ble => 2u8,
        };
        let ep = self.epoch.to_le_bytes();
        let input = [
            radio_tag, mac[0], mac[1], mac[2], mac[3], mac[4], mac[5], ep[0], ep[1], ep[2], ep[3],
        ];
        siphash_2_4(self.salt, &input)
    }

    fn zeroise(&mut self) {
        for b in &mut self.salt {
            unsafe {
                ptr::write_volatile(b, 0);
            }
        }
        compiler_fence(Ordering::SeqCst);
    }
}

impl Drop for Pseudonymiser {
    fn drop(&mut self) {
        self.zeroise();
    }
}
