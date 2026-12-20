//! 3GPP TS 35.206 Milenage authentication and key generation functions
//! (`f1`, `f1*`, `f2`, `f3`, `f4`, `f5`, `f5*`) plus 3GPP TS 33.102 Annex C
//! `IND`/`SEQ` sequence-number freshness checking and `AUTS` resynchronisation.

use crate::sim::crypto::{ct_eq, zeroize, Aes128};
use crate::{LteError, LteResult};

/// Maximum valid 48-bit sequence number (`2^48 - 1`).
pub const SQN_MAX: u64 = 0x0000_FFFF_FFFF_FFFF;

/// Number of `IND` bits in the default TS 33.102 Annex C.3.4 profile (`a = 32`).
pub const SQN_IND_BITS: u32 = 5;

/// Number of tracked `IND` slots (`2^5 = 32`).
pub const SQN_IND_SLOTS: usize = 32;

/// Bit mask selecting the `IND` portion of `SQN`.
pub const SQN_IND_MASK: u64 = (SQN_IND_SLOTS as u64) - 1;

/// Maximum forward jump in `SEQ` accepted without resynchronisation (`2^28`,
/// per 3GPP TS 33.102 Annex C.3.4).
pub const SQN_DELTA: u64 = 1u64 << 28;

/// Maximum backward offset in `SEQ` permitted for out-of-order vectors on a
/// different `IND` slot (per 3GPP TS 33.102 Annex C.3.4).
pub const SQN_LIMIT_L: u64 = 32;

/// Dummy `AMF* = 0x0000` mandated by 3GPP TS 33.102 §6.3.3 when computing `MAC-S`
/// for `AUTS` resynchronisation.
pub const RESYNC_AMF: [u8; 2] = [0x00, 0x00];

/// Output tuple of Milenage functions `f2`, `f3`, `f4`, and `f5`.
pub struct MilenageF2345 {
    /// 64-bit signed response `RES = f2(K, RAND)`.
    pub res: [u8; 8],
    /// 128-bit confidentiality key `CK = f3(K, RAND)`.
    pub ck: [u8; 16],
    /// 128-bit integrity key `IK = f4(K, RAND)`.
    pub ik: [u8; 16],
    /// 48-bit anonymity key `AK = f5(K, RAND)`.
    pub ak: [u8; 6],
}

impl Drop for MilenageF2345 {
    fn drop(&mut self) {
        zeroize(&mut self.res);
        zeroize(&mut self.ck);
        zeroize(&mut self.ik);
        zeroize(&mut self.ak);
    }
}

/// Result of verifying an EPS/UMTS AKA `RAND` + `AUTN` challenge.
pub enum MilenageResult {
    /// Network authenticated and `SQN` accepted.
    AuthSuccess {
        res: [u8; 8],
        ck: [u8; 16],
        ik: [u8; 16],
        new_sqn: u64,
    },
    /// `MAC-A` matched, but `SQN` failed freshness/anti-replay checks;
    /// transmit `auts = [SQN_MS ^ AK*, MAC-S]` in an Authentication Failure (cause 21).
    SqnSyncFailure { auts: [u8; 14] },
}

impl Drop for MilenageResult {
    fn drop(&mut self) {
        match self {
            Self::AuthSuccess { res, ck, ik, .. } => {
                zeroize(res);
                zeroize(ck);
                zeroize(ik);
            }
            Self::SqnSyncFailure { auts } => {
                zeroize(auts);
            }
        }
    }
}

/// Sliding `IND`/`SEQ` anti-replay window per 3GPP TS 33.102 Annex C.2.2 / C.3.4.
///
/// Tracks the highest accepted 43-bit `SEQ` for each of the 32 `IND` slots plus a
/// `seen_mask` so an untouched slot can accept `SEQ = 0` while still rejecting a
/// replay of `SEQ = 0`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SqnWindow {
    slots: [u64; SQN_IND_SLOTS],
    seen_mask: u32,
    max_sqn: u64,
    any_seen: bool,
    delta: u64,
    limit_l: u64,
}

impl Default for SqnWindow {
    fn default() -> Self {
        Self::new()
    }
}

impl SqnWindow {
    /// Creates an empty sequence-number window with default `DELTA = 2^28` and `L = 32`.
    pub const fn new() -> Self {
        Self {
            slots: [0u64; SQN_IND_SLOTS],
            seen_mask: 0,
            max_sqn: 0,
            any_seen: false,
            delta: SQN_DELTA,
            limit_l: SQN_LIMIT_L,
        }
    }

    /// Initialises the window from a persisted 48-bit `sqn_ms` value.
    pub fn from_sqn(sqn_ms: u64) -> Self {
        let masked = sqn_ms & SQN_MAX;
        let mut w = Self::new();
        if masked != 0 {
            let ind = (masked & SQN_IND_MASK) as usize;
            let seq = masked >> SQN_IND_BITS;
            w.slots[ind] = seq;
            w.seen_mask = 1u32 << ind;
            w.max_sqn = masked;
            w.any_seen = true;
        }
        w
    }

    /// Returns the highest 48-bit `SQN` accepted so far (suitable for `AUTS`).
    #[inline]
    pub const fn max_sqn(&self) -> u64 {
        self.max_sqn
    }

    /// Returns `true` if `sqn` is fresh within the `IND`/`SEQ` window.
    pub fn is_fresh(&self, sqn: u64) -> bool {
        if sqn > SQN_MAX {
            return false;
        }
        let ind = (sqn & SQN_IND_MASK) as usize;
        let seq = sqn >> SQN_IND_BITS;

        // Per-IND anti-replay check.
        if (self.seen_mask & (1u32 << ind)) != 0 && seq <= self.slots[ind] {
            return false;
        }

        if !self.any_seen {
            return seq <= self.delta;
        }

        let seq_max = self.max_sqn >> SQN_IND_BITS;
        if seq > seq_max {
            seq - seq_max <= self.delta
        } else {
            seq_max - seq <= self.limit_l
        }
    }

    /// Records `sqn` as accepted if it is fresh, returning the updated `max_sqn`.
    pub fn accept(&mut self, sqn: u64) -> bool {
        if !self.is_fresh(sqn) {
            return false;
        }
        let ind = (sqn & SQN_IND_MASK) as usize;
        let seq = sqn >> SQN_IND_BITS;
        self.slots[ind] = seq;
        self.seen_mask |= 1u32 << ind;
        if !self.any_seen || sqn > self.max_sqn {
            self.max_sqn = sqn;
            self.any_seen = true;
        }
        true
    }
}

/// 3GPP TS 35.206 Milenage USIM context holding the expanded subscriber key `K`
/// and precomputed `OPc`. Secret material is zeroised on drop.
pub struct Milenage {
    cipher: Aes128,
    opc: [u8; 16],
}

impl Milenage {
    /// Creates a new Milenage context from subscriber key `K` and precomputed `OPc`.
    pub fn new(k: &[u8; 16], opc: &[u8; 16]) -> Self {
        Self {
            cipher: Aes128::new(k),
            opc: *opc,
        }
    }

    /// Creates a new Milenage context by deriving `OPc = OP ^ E[OP]_K`.
    pub fn from_op(k: &[u8; 16], op: &[u8; 16]) -> Self {
        let opc = Self::compute_opc(k, op);
        Self::new(k, &opc)
    }

    /// Computes `OPc = OP ^ E[OP]_K` per 3GPP TS 35.206 §4.1.
    pub fn compute_opc(k: &[u8; 16], op: &[u8; 16]) -> [u8; 16] {
        let cipher = Aes128::new(k);
        let mut out = cipher.encrypt_block_copy(op);
        let mut i = 0usize;
        while i < 16 {
            out[i] ^= op[i];
            i += 1;
        }
        out
    }

    /// Computes `TEMP = E[RAND ^ OPc]_K`.
    fn compute_temp(&self, rand: &[u8; 16]) -> [u8; 16] {
        let mut inp = xor16(rand, &self.opc);
        self.cipher.encrypt_block(&mut inp);
        inp
    }

    /// Computes `OUT1` shared by `f1` and `f1*`.
    fn compute_out1(&self, rand: &[u8; 16], sqn: &[u8; 6], amf: &[u8; 2]) -> [u8; 16] {
        let mut temp = self.compute_temp(rand);
        let mut in1 = [0u8; 16];
        in1[0..6].copy_from_slice(sqn);
        in1[6..8].copy_from_slice(amf);
        in1[8..14].copy_from_slice(sqn);
        in1[14..16].copy_from_slice(amf);

        let mut xored = xor16(&in1, &self.opc);
        // r1 = 64 bits = 8 bytes left rotation, c1 = 0.
        let mut rotated = rotate_left_bytes(&xored, 8);
        let mut block = xor16(&temp, &rotated);
        self.cipher.encrypt_block(&mut block);
        let out1 = xor16(&block, &self.opc);

        zeroize(&mut temp);
        zeroize(&mut in1);
        zeroize(&mut xored);
        zeroize(&mut rotated);
        zeroize(&mut block);
        out1
    }

    /// Computes `f1` (network authentication code `MAC-A`) per TS 35.206 §4.1.
    pub fn f1(&self, rand: &[u8; 16], sqn: &[u8; 6], amf: &[u8; 2]) -> [u8; 8] {
        let mut out1 = self.compute_out1(rand, sqn, amf);
        let mut mac_a = [0u8; 8];
        mac_a.copy_from_slice(&out1[0..8]);
        zeroize(&mut out1);
        mac_a
    }

    /// Computes `f1*` (resynchronisation MAC `MAC-S`) per TS 35.206 §4.1.
    pub fn f1_star(&self, rand: &[u8; 16], sqn_ms: &[u8; 6], amf: &[u8; 2]) -> [u8; 8] {
        let mut out1 = self.compute_out1(rand, sqn_ms, amf);
        let mut mac_s = [0u8; 8];
        mac_s.copy_from_slice(&out1[8..16]);
        zeroize(&mut out1);
        mac_s
    }

    /// Computes `f2` (`RES`), `f3` (`CK`), `f4` (`IK`), and `f5` (`AK`) per TS 35.206 §4.1.
    pub fn f2345(&self, rand: &[u8; 16]) -> MilenageF2345 {
        let mut temp = self.compute_temp(rand);
        let mut temp_opc = xor16(&temp, &self.opc);

        // OUT2: r2 = 0 bytes, c2[15] = 0x01 -> AK = OUT2[0..6], RES = OUT2[8..16].
        let mut b2 = temp_opc;
        b2[15] ^= 0x01;
        self.cipher.encrypt_block(&mut b2);
        let mut out2 = xor16(&b2, &self.opc);

        // OUT3: r3 = 32 bits = 4 bytes left rotation, c3[15] = 0x02 -> CK.
        let mut b3 = rotate_left_bytes(&temp_opc, 4);
        b3[15] ^= 0x02;
        self.cipher.encrypt_block(&mut b3);
        let ck = xor16(&b3, &self.opc);

        // OUT4: r4 = 64 bits = 8 bytes left rotation, c4[15] = 0x04 -> IK.
        let mut b4 = rotate_left_bytes(&temp_opc, 8);
        b4[15] ^= 0x04;
        self.cipher.encrypt_block(&mut b4);
        let ik = xor16(&b4, &self.opc);

        let mut ak = [0u8; 6];
        ak.copy_from_slice(&out2[0..6]);
        let mut res = [0u8; 8];
        res.copy_from_slice(&out2[8..16]);

        zeroize(&mut temp);
        zeroize(&mut temp_opc);
        zeroize(&mut b2);
        zeroize(&mut out2);
        zeroize(&mut b3);
        zeroize(&mut b4);

        MilenageF2345 { res, ck, ik, ak }
    }

    /// Computes `f5*` (resynchronisation anonymity key `AK*`) per TS 35.206 §4.1.
    pub fn f5_star(&self, rand: &[u8; 16]) -> [u8; 6] {
        let mut temp = self.compute_temp(rand);
        let mut temp_opc = xor16(&temp, &self.opc);

        // OUT5: r5 = 96 bits = 12 bytes left rotation, c5[15] = 0x08 -> AK* = OUT5[0..6].
        let mut b5 = rotate_left_bytes(&temp_opc, 12);
        b5[15] ^= 0x08;
        self.cipher.encrypt_block(&mut b5);
        let mut out5 = xor16(&b5, &self.opc);

        let mut ak_star = [0u8; 6];
        ak_star.copy_from_slice(&out5[0..6]);

        zeroize(&mut temp);
        zeroize(&mut temp_opc);
        zeroize(&mut b5);
        zeroize(&mut out5);
        ak_star
    }

    /// Builds the 14-octet `AUTS = [SQN_MS ^ AK*, MAC-S]` token per TS 33.102 §6.3.3
    /// using the mandatory dummy `AMF* = 0x0000`.
    pub fn build_auts(&self, rand: &[u8; 16], sqn_ms: u64) -> [u8; 14] {
        let sqn_bytes = sqn_to_bytes(sqn_ms);
        let mut ak_star = self.f5_star(rand);
        let mut mac_s = self.f1_star(rand, &sqn_bytes, &RESYNC_AMF);

        let mut auts = [0u8; 14];
        let mut i = 0usize;
        while i < 6 {
            auts[i] = sqn_bytes[i] ^ ak_star[i];
            i += 1;
        }
        auts[6..14].copy_from_slice(&mac_s);

        zeroize(&mut ak_star);
        zeroize(&mut mac_s);
        auts
    }

    /// Authenticates an `AUTN = [SQN ^ AK (6), AMF (2), MAC-A (8)]` challenge against
    /// a scalar `sqn_ms` anti-replay watermark.
    ///
    /// Rejects invalid `MAC-A` with `Err(LteError::AuthFailed)` using a constant-time
    /// comparison. If `MAC-A` is valid but `SQN` is out of range (stale/replayed or
    /// `SEQ` jumped beyond `SQN_DELTA`), returns `Ok(MilenageResult::SqnSyncFailure { auts })`.
    pub fn authenticate(
        &self,
        rand: &[u8; 16],
        autn: &[u8; 16],
        sqn_ms: u64,
    ) -> LteResult<MilenageResult> {
        if sqn_ms > SQN_MAX {
            return Err(LteError::InvalidArg);
        }

        let keys = self.f2345(rand);
        let mut sqn_bytes = [0u8; 6];
        let mut i = 0usize;
        while i < 6 {
            sqn_bytes[i] = autn[i] ^ keys.ak[i];
            i += 1;
        }
        let amf = [autn[6], autn[7]];
        let mac_a = &autn[8..16];
        let mut xmac_a = self.f1(rand, &sqn_bytes, &amf);

        let mac_ok = ct_eq(&xmac_a, mac_a);
        zeroize(&mut xmac_a);
        if !mac_ok {
            zeroize(&mut sqn_bytes);
            return Err(LteError::AuthFailed);
        }

        let sqn_he = sqn_from_bytes(&sqn_bytes);
        zeroize(&mut sqn_bytes);

        let seq_he = sqn_he >> SQN_IND_BITS;
        let seq_ms = sqn_ms >> SQN_IND_BITS;
        let fresh = sqn_he > sqn_ms && (seq_he - seq_ms) <= SQN_DELTA;
        if !fresh {
            return Ok(MilenageResult::SqnSyncFailure {
                auts: self.build_auts(rand, sqn_ms),
            });
        }

        Ok(MilenageResult::AuthSuccess {
            res: keys.res,
            ck: keys.ck,
            ik: keys.ik,
            new_sqn: sqn_he,
        })
    }

    /// Authenticates an `AUTN` challenge using the full TS 33.102 Annex C 32-slot
    /// `IND`/`SEQ` sliding window, updating `window` only when both `MAC-A` and
    /// freshness checks pass.
    pub fn authenticate_with_window(
        &self,
        rand: &[u8; 16],
        autn: &[u8; 16],
        window: &mut SqnWindow,
    ) -> LteResult<MilenageResult> {
        let keys = self.f2345(rand);
        let mut sqn_bytes = [0u8; 6];
        let mut i = 0usize;
        while i < 6 {
            sqn_bytes[i] = autn[i] ^ keys.ak[i];
            i += 1;
        }
        let amf = [autn[6], autn[7]];
        let mac_a = &autn[8..16];
        let mut xmac_a = self.f1(rand, &sqn_bytes, &amf);

        let mac_ok = ct_eq(&xmac_a, mac_a);
        zeroize(&mut xmac_a);
        if !mac_ok {
            zeroize(&mut sqn_bytes);
            return Err(LteError::AuthFailed);
        }

        let sqn_he = sqn_from_bytes(&sqn_bytes);
        zeroize(&mut sqn_bytes);

        if !window.accept(sqn_he) {
            return Ok(MilenageResult::SqnSyncFailure {
                auts: self.build_auts(rand, window.max_sqn()),
            });
        }

        Ok(MilenageResult::AuthSuccess {
            res: keys.res,
            ck: keys.ck,
            ik: keys.ik,
            new_sqn: window.max_sqn(),
        })
    }

    /// Like [`Self::authenticate`], and additionally enforces the EPS AKA AMF
    /// separation bit (`AMF[0] & 0x80 != 0`) mandated by 3GPP TS 33.401 §6.1.1.
    pub fn authenticate_eps(
        &self,
        rand: &[u8; 16],
        autn: &[u8; 16],
        sqn_ms: u64,
    ) -> LteResult<MilenageResult> {
        if (autn[6] & 0x80) == 0 {
            return Err(LteError::AuthFailed);
        }
        self.authenticate(rand, autn, sqn_ms)
    }
}

impl Drop for Milenage {
    fn drop(&mut self) {
        zeroize(&mut self.opc);
    }
}

/// Encodes a 48-bit `SQN` into 6 big-endian bytes.
#[inline]
pub fn sqn_to_bytes(sqn: u64) -> [u8; 6] {
    let be = (sqn & SQN_MAX).to_be_bytes();
    [be[2], be[3], be[4], be[5], be[6], be[7]]
}

/// Decodes 6 big-endian bytes into a 48-bit `SQN`.
#[inline]
pub fn sqn_from_bytes(bytes: &[u8; 6]) -> u64 {
    u64::from_be_bytes([0, 0, bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5]])
}

#[inline(always)]
fn xor16(a: &[u8; 16], b: &[u8; 16]) -> [u8; 16] {
    let mut out = [0u8; 16];
    let mut i = 0usize;
    while i < 16 {
        out[i] = a[i] ^ b[i];
        i += 1;
    }
    out
}

#[inline(always)]
fn rotate_left_bytes(inp: &[u8; 16], shift: usize) -> [u8; 16] {
    let mut out = [0u8; 16];
    let mut i = 0usize;
    while i < 16 {
        out[i] = inp[(i + shift) & 15];
        i += 1;
    }
    out
}
