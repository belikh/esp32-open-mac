//! Narrow security, USIM, and IP data-plane traits for `openmac-lte::stack`.
//!
//! Keeping these boundaries as small traits lets the protocol stack compile
//! independently of `crate::sim` and allows host tests to plug in deterministic
//! no-secret adapters while firmware integration wires real AES/CMAC/Milenage/KDF.

use crate::LteResult;

/// 3GPP packet direction flag used in `EEA2`, `EIA2`, and NAS protection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Direction {
    /// UE to network (uplink).
    Uplink = 0,
    /// Network to UE (downlink).
    Downlink = 1,
}

impl Direction {
    #[inline]
    pub const fn as_u8(self) -> u8 {
        self as u8
    }
}

/// 3GPP TS 33.401 EPS encryption algorithm identifier (`EEA`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum CipherAlgo {
    /// Null ciphering (`EEA0`).
    Eea0 = 0,
    /// SNOW 3G (`EEA1`).
    Eea1 = 1,
    /// AES-128-CTR (`EEA2`).
    Eea2 = 2,
    /// ZUC (`EEA3`).
    Eea3 = 3,
}

impl CipherAlgo {
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v & 0x07 {
            0 => Some(Self::Eea0),
            1 => Some(Self::Eea1),
            2 => Some(Self::Eea2),
            3 => Some(Self::Eea3),
            _ => None,
        }
    }
}

/// 3GPP TS 33.401 EPS integrity algorithm identifier (`EIA`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum IntegrityAlgo {
    /// Null integrity (`EIA0`, emergency attach only).
    Eia0 = 0,
    /// SNOW 3G (`EIA1`).
    Eia1 = 1,
    /// AES-128-CMAC (`EIA2`).
    Eia2 = 2,
    /// ZUC (`EIA3`).
    Eia3 = 3,
}

impl IntegrityAlgo {
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v & 0x07 {
            0 => Some(Self::Eia0),
            1 => Some(Self::Eia1),
            2 => Some(Self::Eia2),
            3 => Some(Self::Eia3),
            _ => None,
        }
    }
}

/// Public Land Mobile Network identifier (MCC + 2- or 3-digit MNC).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PlmnId {
    /// Decimal digits `0..=9` for MCC.
    pub mcc: [u8; 3],
    /// Decimal digits `0..=9` for MNC (`mnc[2]` unused when `mnc_len == 2`).
    pub mnc: [u8; 3],
    /// Number of MNC digits (`2` or `3`).
    pub mnc_len: u8,
}

impl PlmnId {
    pub const fn new(mcc: [u8; 3], mnc: [u8; 3], mnc_len: u8) -> Self {
        Self { mcc, mnc, mnc_len }
    }

    pub fn validate(&self) -> LteResult<()> {
        if self.mnc_len != 2 && self.mnc_len != 3 {
            return Err(crate::LteError::InvalidArg);
        }
        for &d in &self.mcc {
            if d > 9 {
                return Err(crate::LteError::InvalidArg);
            }
        }
        for i in 0..(self.mnc_len as usize) {
            if self.mnc[i] > 9 {
                return Err(crate::LteError::InvalidArg);
            }
        }
        Ok(())
    }

    /// Encodes the PLMN in 3GPP TS 24.008 TBCD 3-octet representation.
    pub fn encode_tbcd(&self) -> LteResult<[u8; 3]> {
        self.validate()?;
        let mnc3 = if self.mnc_len == 2 { 0x0F } else { self.mnc[2] };
        Ok([
            (self.mcc[1] << 4) | self.mcc[0],
            (mnc3 << 4) | self.mcc[2],
            (self.mnc[1] << 4) | self.mnc[0],
        ])
    }

    /// Decodes a 3GPP TS 24.008 TBCD 3-octet PLMN.
    pub fn decode_tbcd(bytes: [u8; 3]) -> LteResult<Self> {
        let mcc0 = bytes[0] & 0x0F;
        let mcc1 = (bytes[0] >> 4) & 0x0F;
        let mcc2 = bytes[1] & 0x0F;
        let mnc3 = (bytes[1] >> 4) & 0x0F;
        let mnc0 = bytes[2] & 0x0F;
        let mnc1 = (bytes[2] >> 4) & 0x0F;
        let (mnc2, mnc_len) = if mnc3 == 0x0F { (0, 2) } else { (mnc3, 3) };
        let plmn = Self {
            mcc: [mcc0, mcc1, mcc2],
            mnc: [mnc0, mnc1, mnc2],
            mnc_len,
        };
        plmn.validate()?;
        Ok(plmn)
    }
}

/// Decoded Master Information Block summary handed from L1 (`phy::pbch`) to `LteUe`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MibInfo {
    /// Downlink system bandwidth in PRBs (`6`, `15`, `25`, `50`, `75`, or `100`).
    pub dl_bw_prb: u8,
    /// System Frame Number (`0..=1023`).
    pub sfn: u16,
    /// Number of CRS antenna ports (`1`, `2`, or `4`).
    pub num_ant_ports: u8,
}

/// Active default EPS bearer IPv4 parameters extracted from `AttachAccept`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BearerInfo {
    pub ipv4: [u8; 4],
    pub dns1: [u8; 4],
    pub gw: [u8; 4],
    pub mtu: u16,
    pub eps_bearer_id: u8,
}

/// Active RRC radio-bearer and security configuration on the UE.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RrcConfig {
    pub c_rnti: u16,
    pub drb_id: u8,
    pub eps_bearer_id: u8,
    pub drb_pdcp_sn_12bit: bool,
    pub srb1_configured: bool,
    pub srb2_configured: bool,
    pub drb1_configured: bool,
    pub cipher_algo: CipherAlgo,
    pub integrity_algo: IntegrityAlgo,
}

impl Default for RrcConfig {
    fn default() -> Self {
        Self {
            c_rnti: 0,
            drb_id: 1,
            eps_bearer_id: 5,
            drb_pdcp_sn_12bit: true,
            srb1_configured: false,
            srb2_configured: false,
            drb1_configured: false,
            cipher_algo: CipherAlgo::Eea0,
            integrity_algo: IntegrityAlgo::Eia0,
        }
    }
}

/// Outcome of a USIM Milenage authentication challenge.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuthOutcome {
    /// `MAC-A` and `SQN` accepted; caller computes `K_ASME` from `ck`, `ik`, `sqn_xor_ak`.
    Success {
        res: [u8; 8],
        res_len: u8,
        ck: [u8; 16],
        ik: [u8; 16],
        sqn_xor_ak: [u8; 6],
    },
    /// `SQN` out of window; caller replies with `AuthenticationFailure` cause 21 + `auts`.
    SyncFailure { auts: [u8; 14] },
}

/// PDCP ciphering (`EEA2`) and integrity (`EIA2`) crypto boundary.
pub trait PdcpSecurity {
    /// Applies `EEA2` (AES-128-CTR) stream cipher in place.
    fn crypt_eea2(
        &self,
        count: u32,
        bearer: u8,
        direction: Direction,
        key: &[u8; 16],
        data: &mut [u8],
    ) -> LteResult<()>;

    /// Computes a 32-bit `EIA2` (AES-128-CMAC) integrity tag over `message`.
    fn mac_eia2(
        &self,
        count: u32,
        bearer: u8,
        direction: Direction,
        key: &[u8; 16],
        message: &[u8],
    ) -> LteResult<[u8; 4]>;
}

/// NAS ciphering, integrity protection, and 3GPP TS 33.401 key-derivation boundary.
pub trait NasSecurity {
    /// Applies the negotiated NAS encryption algorithm in place.
    fn crypt_nas(
        &self,
        algo: CipherAlgo,
        count: u32,
        bearer: u8,
        direction: Direction,
        key: &[u8; 16],
        data: &mut [u8],
    ) -> LteResult<()>;

    /// Computes a 32-bit NAS integrity tag (`MAC`).
    fn mac_nas(
        &self,
        algo: IntegrityAlgo,
        count: u32,
        bearer: u8,
        direction: Direction,
        key: &[u8; 16],
        message: &[u8],
    ) -> LteResult<[u8; 4]>;

    /// Derives `K_ASME` (32 bytes) from `(CK, IK, PLMN, SQN ^ AK)`.
    fn derive_asme(
        &self,
        ck: &[u8; 16],
        ik: &[u8; 16],
        plmn: PlmnId,
        sqn_xor_ak: &[u8; 6],
        out_k_asme: &mut [u8; 32],
    ) -> LteResult<()>;

    /// Derives `K_NASenc` and `K_NASint` from `K_ASME` and selected NAS algorithms.
    fn derive_nas_keys(
        &self,
        k_asme: &[u8; 32],
        cipher: CipherAlgo,
        integrity: IntegrityAlgo,
        out_k_enc: &mut [u8; 16],
        out_k_int: &mut [u8; 16],
    ) -> LteResult<()>;

    /// Derives `K_eNB` from `K_ASME` and the uplink NAS `COUNT`.
    fn derive_enb_key(
        &self,
        k_asme: &[u8; 32],
        ul_nas_count: u32,
        out_k_enb: &mut [u8; 32],
    ) -> LteResult<()>;

    /// Derives `K_RRCenc`, `K_RRCint`, and `K_UPenc` from `K_eNB` and AS algorithms.
    fn derive_as_keys(
        &self,
        k_enb: &[u8; 32],
        cipher: CipherAlgo,
        integrity: IntegrityAlgo,
        out_k_rrc_enc: &mut [u8; 16],
        out_k_rrc_int: &mut [u8; 16],
        out_k_up_enc: &mut [u8; 16],
    ) -> LteResult<()>;
}

/// USIM identity and authentication challenge boundary.
pub trait UsimAuth {
    /// Returns the subscriber IMSI as ASCII digits (`'0'..='9'`, length 6..=15).
    fn imsi(&self) -> &[u8];

    /// Processes a network `RAND`/`AUTN` challenge.
    fn authenticate(&mut self, rand: &[u8; 16], autn: &[u8; 16]) -> LteResult<AuthOutcome>;
}

/// Raw IPv4 packet sink/source attached to the active DRB1 bearer.
pub trait IpSink {
    /// Delivers a decrypted downlink IPv4 packet received over DRB1.
    fn on_dl_ipv4(&mut self, packet: &[u8]) -> LteResult<()>;

    /// Pulls the next pending uplink IPv4 packet into `out`, returning its length.
    fn poll_ul_ipv4(&mut self, out: &mut [u8]) -> LteResult<Option<usize>>;
}

/// Overwrites sensitive key material with volatile stores and a compiler fence.
#[inline]
pub fn zeroize_bytes(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        // SAFETY: `b` is a valid exclusive mutable reference to initialised memory.
        unsafe { core::ptr::write_volatile(b, 0) };
    }
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}
