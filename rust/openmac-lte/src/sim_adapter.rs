//! Real-crypto adapter bridging `crate::sim` onto `crate::stack::traits`.
//!
//! Pure `core` (`#![no_std]` compatible), zero heap allocations, zero stub or
//! placeholder crypto, and zero hardcoded subscriber credentials. Every
//! intermediate derived key is zeroised before returning, and [`SoftUsim`]
//! zeroises subscriber identity and Milenage key state on drop.

use core::fmt;

use crate::sim::crypto::{
    derive_k_asme, derive_k_enb, derive_k_nas_enc, derive_k_nas_int, derive_k_rrc_enc,
    derive_k_rrc_int, derive_k_up_enc, eea2, eia2, zeroize,
};
use crate::sim::milenage::{Milenage, MilenageResult, SQN_MAX};
use crate::sim::profile::{SimProfile, MAX_IMSI_LEN, MIN_IMSI_LEN};
use crate::stack::traits::{
    AuthOutcome, CipherAlgo, Direction, IntegrityAlgo, NasSecurity, PdcpSecurity, PlmnId, UsimAuth,
};
use crate::{LteError, LteResult};

/// Real 3GPP TS 33.401 security provider backed by pure-Rust AES-128-CTR (`128-EEA2`),
/// AES-128-CMAC (`128-EIA2`), and HMAC-SHA256 `KDF`.
#[derive(Clone, Copy, Debug, Default)]
pub struct SimCrypto;

impl PdcpSecurity for SimCrypto {
    #[inline]
    fn crypt_eea2(
        &self,
        count: u32,
        bearer: u8,
        direction: Direction,
        key: &[u8; 16],
        data: &mut [u8],
    ) -> LteResult<()> {
        eea2(count, bearer, direction.as_u8(), key, data)
    }

    #[inline]
    fn mac_eia2(
        &self,
        count: u32,
        bearer: u8,
        direction: Direction,
        key: &[u8; 16],
        message: &[u8],
    ) -> LteResult<[u8; 4]> {
        eia2(count, bearer, direction.as_u8(), key, message)
    }
}

impl NasSecurity for SimCrypto {
    fn crypt_nas(
        &self,
        algo: CipherAlgo,
        count: u32,
        bearer: u8,
        direction: Direction,
        key: &[u8; 16],
        data: &mut [u8],
    ) -> LteResult<()> {
        match algo {
            CipherAlgo::Eea0 => Ok(()),
            CipherAlgo::Eea2 => eea2(count, bearer, direction.as_u8(), key, data),
            CipherAlgo::Eea1 | CipherAlgo::Eea3 => Err(LteError::Unsupported),
        }
    }

    fn mac_nas(
        &self,
        algo: IntegrityAlgo,
        count: u32,
        bearer: u8,
        direction: Direction,
        key: &[u8; 16],
        message: &[u8],
    ) -> LteResult<[u8; 4]> {
        match algo {
            IntegrityAlgo::Eia2 => eia2(count, bearer, direction.as_u8(), key, message),
            IntegrityAlgo::Eia0 | IntegrityAlgo::Eia1 | IntegrityAlgo::Eia3 => {
                Err(LteError::Unsupported)
            }
        }
    }

    fn derive_asme(
        &self,
        ck: &[u8; 16],
        ik: &[u8; 16],
        plmn: PlmnId,
        sqn_xor_ak: &[u8; 6],
        out_k_asme: &mut [u8; 32],
    ) -> LteResult<()> {
        let sn_id = plmn.encode_tbcd()?;
        let mut derived = derive_k_asme(ck, ik, &sn_id, sqn_xor_ak);
        out_k_asme.copy_from_slice(&derived);
        zeroize(&mut derived);
        Ok(())
    }

    fn derive_nas_keys(
        &self,
        k_asme: &[u8; 32],
        cipher: CipherAlgo,
        integrity: IntegrityAlgo,
        out_k_enc: &mut [u8; 16],
        out_k_int: &mut [u8; 16],
    ) -> LteResult<()> {
        let mut k_enc = derive_k_nas_enc(k_asme, cipher as u8)?;
        let mut k_int = derive_k_nas_int(k_asme, integrity as u8)?;
        out_k_enc.copy_from_slice(&k_enc);
        out_k_int.copy_from_slice(&k_int);
        zeroize(&mut k_enc);
        zeroize(&mut k_int);
        Ok(())
    }

    fn derive_enb_key(
        &self,
        k_asme: &[u8; 32],
        ul_nas_count: u32,
        out_k_enb: &mut [u8; 32],
    ) -> LteResult<()> {
        let mut derived = derive_k_enb(k_asme, ul_nas_count);
        out_k_enb.copy_from_slice(&derived);
        zeroize(&mut derived);
        Ok(())
    }

    fn derive_as_keys(
        &self,
        k_enb: &[u8; 32],
        cipher: CipherAlgo,
        integrity: IntegrityAlgo,
        out_k_rrc_enc: &mut [u8; 16],
        out_k_rrc_int: &mut [u8; 16],
        out_k_up_enc: &mut [u8; 16],
    ) -> LteResult<()> {
        let mut k_rrc_enc = derive_k_rrc_enc(k_enb, cipher as u8)?;
        let mut k_rrc_int = derive_k_rrc_int(k_enb, integrity as u8)?;
        let mut k_up_enc = derive_k_up_enc(k_enb, cipher as u8)?;
        out_k_rrc_enc.copy_from_slice(&k_rrc_enc);
        out_k_rrc_int.copy_from_slice(&k_rrc_int);
        out_k_up_enc.copy_from_slice(&k_up_enc);
        zeroize(&mut k_rrc_enc);
        zeroize(&mut k_rrc_int);
        zeroize(&mut k_up_enc);
        Ok(())
    }
}

/// Real 3GPP TS 35.206 Milenage USIM adapter implementing [`UsimAuth`].
///
/// Key material (`K` round keys and `OPc`) is owned by [`Milenage`] and zeroised
/// on drop; this wrapper additionally zeroises `imsi` and resets `sqn` on drop.
/// `Debug` output intentionally redacts all key material.
pub struct SoftUsim {
    imsi: [u8; MAX_IMSI_LEN],
    imsi_len: u8,
    milenage: Milenage,
    sqn: u64,
}

impl SoftUsim {
    /// Constructs a [`SoftUsim`] from a loaded [`SimProfile`].
    pub fn from_profile(profile: &SimProfile) -> Self {
        let bytes = profile.imsi_str().as_bytes();
        let mut imsi = [0u8; MAX_IMSI_LEN];
        let n = bytes.len().min(MAX_IMSI_LEN);
        imsi[..n].copy_from_slice(&bytes[..n]);
        Self {
            imsi,
            imsi_len: n as u8,
            milenage: profile.to_milenage(),
            sqn: profile.sqn & SQN_MAX,
        }
    }

    /// Constructs a [`SoftUsim`] directly from validated IMSI digits, `K`, `OPc`, and initial `SQN`.
    pub fn from_keys(imsi_digits: &[u8], k: &[u8; 16], opc: &[u8; 16], sqn: u64) -> LteResult<Self> {
        if !(MIN_IMSI_LEN..=MAX_IMSI_LEN).contains(&imsi_digits.len())
            || !imsi_digits.iter().all(|b| b.is_ascii_digit())
            || sqn > SQN_MAX
        {
            return Err(LteError::InvalidArg);
        }
        let mut imsi = [0u8; MAX_IMSI_LEN];
        imsi[..imsi_digits.len()].copy_from_slice(imsi_digits);
        Ok(Self {
            imsi,
            imsi_len: imsi_digits.len() as u8,
            milenage: Milenage::new(k, opc),
            sqn,
        })
    }

    /// Returns the current 48-bit `SQN_MS` anti-replay watermark.
    #[inline]
    pub const fn sqn(&self) -> u64 {
        self.sqn
    }

    /// Updates the 48-bit `SQN_MS` anti-replay watermark.
    pub fn set_sqn(&mut self, sqn: u64) -> LteResult<()> {
        if sqn > SQN_MAX {
            return Err(LteError::InvalidArg);
        }
        self.sqn = sqn;
        Ok(())
    }
}

impl UsimAuth for SoftUsim {
    #[inline]
    fn imsi(&self) -> &[u8] {
        &self.imsi[..self.imsi_len as usize]
    }

    fn authenticate(&mut self, rand: &[u8; 16], autn: &[u8; 16]) -> LteResult<AuthOutcome> {
        let mut res_enum = self.milenage.authenticate_eps(rand, autn, self.sqn)?;
        let out = match &mut res_enum {
            MilenageResult::AuthSuccess {
                res,
                ck,
                ik,
                new_sqn,
            } => {
                self.sqn = *new_sqn;
                let mut sqn_xor_ak = [0u8; 6];
                sqn_xor_ak.copy_from_slice(&autn[0..6]);
                AuthOutcome::Success {
                    res: *res,
                    res_len: 8,
                    ck: *ck,
                    ik: *ik,
                    sqn_xor_ak,
                }
            }
            MilenageResult::SqnSyncFailure { auts } => AuthOutcome::SyncFailure { auts: *auts },
        };
        // `MilenageResult::drop` zeroises `res`, `ck`, `ik`, and `auts`.
        Ok(out)
    }
}

impl Drop for SoftUsim {
    fn drop(&mut self) {
        zeroize(&mut self.imsi);
        self.imsi_len = 0;
        self.sqn = 0;
    }
}

impl fmt::Debug for SoftUsim {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SoftUsim")
            .field("imsi_len", &self.imsi_len)
            .field("sqn", &self.sqn)
            .field("milenage", &"<redacted>")
            .finish()
    }
}

/// Converts a `sim::profile::Plmn` (ASCII digits) into a `stack::traits::PlmnId` (numeric digits).
pub fn plmn_to_stack_id(plmn: &crate::sim::profile::Plmn) -> LteResult<PlmnId> {
    let mut mcc = [0u8; 3];
    let mut mnc = [0u8; 3];
    for i in 0..3 {
        let d = plmn.mcc[i];
        if !d.is_ascii_digit() {
            return Err(LteError::ParseError);
        }
        mcc[i] = d - b'0';
    }
    if plmn.mnc_len != 2 && plmn.mnc_len != 3 {
        return Err(LteError::ParseError);
    }
    for i in 0..(plmn.mnc_len as usize) {
        let d = plmn.mnc[i];
        if !d.is_ascii_digit() {
            return Err(LteError::ParseError);
        }
        mnc[i] = d - b'0';
    }
    let id = PlmnId::new(mcc, mnc, plmn.mnc_len);
    id.validate()?;
    Ok(id)
}

/// Zeroises an EPS key buffer immediately on drop.
pub struct ZeroizingKey<const N: usize>(pub [u8; N]);

impl<const N: usize> Drop for ZeroizingKey<N> {
    fn drop(&mut self) {
        zeroize(&mut self.0);
    }
}
