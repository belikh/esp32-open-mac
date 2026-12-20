//! SoftSIM profile loader compatible with downloadable commercial profiles
//! (for example `onomondo-uicc` style KV/TLV parameters).
//!
//! Contains zero hardcoded subscriber credentials. Secret fields (`k`, `opc`) are
//! zeroised on drop and are never emitted by `Display` or `Debug`.

use core::fmt;

use crate::sim::crypto::{ct_eq, zeroize};
use crate::sim::milenage::{Milenage, SQN_MAX};
use crate::{LteError, LteResult};

/// Maximum APN length stored in a fixed-capacity [`SimProfile`].
pub const MAX_APN_LEN: usize = 64;
/// Minimum valid IMSI length in ASCII digits.
pub const MIN_IMSI_LEN: usize = 6;
/// Maximum valid IMSI length in ASCII digits.
pub const MAX_IMSI_LEN: usize = 15;
/// Minimum valid ICCID length in ASCII digits.
pub const MIN_ICCID_LEN: usize = 18;
/// Maximum valid ICCID length in ASCII digits.
pub const MAX_ICCID_LEN: usize = 22;
/// Default EPS AKA authentication management field (`AMF`) with separation bit set.
pub const DEFAULT_AMF: [u8; 2] = [0x80, 0x00];

/// Binary TLV tag identifiers accepted by [`SimProfile::parse_tlv`] and
/// [`SimProfile::parse_tlv_hex`].
pub mod tlv_tag {
    pub const ICCID: u8 = 0x01;
    pub const IMSI: u8 = 0x02;
    pub const PLMN: u8 = 0x03;
    pub const K: u8 = 0x04;
    pub const OPC: u8 = 0x05;
    pub const OP: u8 = 0x06;
    pub const AMF: u8 = 0x07;
    pub const SQN: u8 = 0x08;
    pub const APN: u8 = 0x09;
}

/// Public Land Mobile Network identity (`MCC` + 2- or 3-digit `MNC`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Plmn {
    /// ASCII digits of the 3-digit Mobile Country Code.
    pub mcc: [u8; 3],
    /// ASCII digits of the Mobile Network Code (only `..mnc_len` are significant).
    pub mnc: [u8; 3],
    /// Number of MNC digits (`2` or `3`).
    pub mnc_len: u8,
}

impl Plmn {
    /// Constructs a validated `Plmn` from ASCII digit slices.
    pub fn from_digits(mcc: &[u8], mnc: &[u8]) -> LteResult<Self> {
        if mcc.len() != 3 || !(mnc.len() == 2 || mnc.len() == 3) {
            return Err(LteError::ParseError);
        }
        if !all_ascii_digits(mcc) || !all_ascii_digits(mnc) {
            return Err(LteError::ParseError);
        }
        let mut mcc_arr = [0u8; 3];
        mcc_arr.copy_from_slice(mcc);
        let mut mnc_arr = [b'0'; 3];
        mnc_arr[..mnc.len()].copy_from_slice(mnc);
        Ok(Self {
            mcc: mcc_arr,
            mnc: mnc_arr,
            mnc_len: mnc.len() as u8,
        })
    }

    /// Parses `MCC-MNC` (e.g. `505-01`) or concatenated `MCCMNC` (e.g. `50501`).
    pub fn parse(s: &str) -> LteResult<Self> {
        let s = s.trim();
        if let Some((mcc, mnc)) = s.split_once('-') {
            return Self::from_digits(mcc.as_bytes(), mnc.as_bytes());
        }
        let bytes = s.as_bytes();
        if bytes.len() == 5 || bytes.len() == 6 {
            return Self::from_digits(&bytes[..3], &bytes[3..]);
        }
        Err(LteError::ParseError)
    }

    /// Encodes the PLMN as the 3-octet BCD `SN id` per 3GPP TS 33.401 Figure A.2-1.
    pub fn to_sn_id(&self) -> [u8; 3] {
        let mcc1 = self.mcc[0] - b'0';
        let mcc2 = self.mcc[1] - b'0';
        let mcc3 = self.mcc[2] - b'0';
        let mnc1 = self.mnc[0] - b'0';
        let mnc2 = self.mnc[1] - b'0';
        let mnc3 = if self.mnc_len == 2 {
            0x0f
        } else {
            self.mnc[2] - b'0'
        };
        [(mcc2 << 4) | mcc1, (mnc3 << 4) | mcc3, (mnc2 << 4) | mnc1]
    }

    /// Decodes a 3-octet BCD `SN id` per 3GPP TS 33.401 Figure A.2-1.
    pub fn from_sn_id(sn_id: &[u8; 3]) -> LteResult<Self> {
        let mcc1 = sn_id[0] & 0x0f;
        let mcc2 = (sn_id[0] >> 4) & 0x0f;
        let mcc3 = sn_id[1] & 0x0f;
        let mnc3 = (sn_id[1] >> 4) & 0x0f;
        let mnc1 = sn_id[2] & 0x0f;
        let mnc2 = (sn_id[2] >> 4) & 0x0f;

        if mcc1 > 9 || mcc2 > 9 || mcc3 > 9 || mnc1 > 9 || mnc2 > 9 {
            return Err(LteError::ParseError);
        }
        let (mnc_len, mnc_d3) = if mnc3 == 0x0f {
            (2u8, b'0')
        } else if mnc3 <= 9 {
            (3u8, b'0' + mnc3)
        } else {
            return Err(LteError::ParseError);
        };

        Ok(Self {
            mcc: [b'0' + mcc1, b'0' + mcc2, b'0' + mcc3],
            mnc: [b'0' + mnc1, b'0' + mnc2, mnc_d3],
            mnc_len,
        })
    }

    /// Returns the MCC as a 3-character UTF-8 string.
    #[inline]
    pub fn mcc_str(&self) -> &str {
        // SAFETY: validated to contain only ASCII digits `'0'..='9'`.
        unsafe { core::str::from_utf8_unchecked(&self.mcc) }
    }

    /// Returns the MNC as a 2- or 3-character UTF-8 string.
    #[inline]
    pub fn mnc_str(&self) -> &str {
        // SAFETY: validated to contain only ASCII digits `'0'..='9'`.
        unsafe { core::str::from_utf8_unchecked(&self.mnc[..self.mnc_len as usize]) }
    }
}

impl fmt::Display for Plmn {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}-{}", self.mcc_str(), self.mnc_str())
    }
}

/// Fixed-capacity SoftSIM profile with secret zeroisation on drop and redacted
/// `Display` / `Debug` output.
pub struct SimProfile {
    iccid: [u8; MAX_ICCID_LEN],
    iccid_len: u8,
    imsi: [u8; MAX_IMSI_LEN],
    imsi_len: u8,
    pub plmn: Plmn,
    pub k: [u8; 16],
    pub opc: [u8; 16],
    pub amf: [u8; 2],
    pub sqn: u64,
    apn: [u8; MAX_APN_LEN],
    apn_len: u8,
}

impl SimProfile {
    /// Returns the ICCID digits (empty if not supplied in the profile).
    #[inline]
    pub fn iccid_str(&self) -> &str {
        // SAFETY: validated to contain only ASCII digits.
        unsafe { core::str::from_utf8_unchecked(&self.iccid[..self.iccid_len as usize]) }
    }

    /// Returns the IMSI digits (6..=15 ASCII digits).
    #[inline]
    pub fn imsi_str(&self) -> &str {
        // SAFETY: validated to contain only ASCII digits.
        unsafe { core::str::from_utf8_unchecked(&self.imsi[..self.imsi_len as usize]) }
    }

    /// Returns the configured APN string (empty if not supplied).
    #[inline]
    pub fn apn_str(&self) -> &str {
        // SAFETY: validated to contain only printable non-whitespace ASCII.
        unsafe { core::str::from_utf8_unchecked(&self.apn[..self.apn_len as usize]) }
    }

    /// Builds a [`Milenage`] authentication context from this profile's `k` and `opc`.
    pub fn to_milenage(&self) -> Milenage {
        Milenage::new(&self.k, &self.opc)
    }

    /// Parses a `key=value` SoftSIM profile (one entry per line).
    ///
    /// Blank lines and lines beginning with `#` or `;` are ignored. Keys are
    /// matched ASCII case-insensitively:
    /// - Required: `imsi`, `k` (or alias `ki`), `opc` or `op`, and either `plmn`
    ///   (`MCC-MNC` / `MCCMNC`) or both `mcc` and `mnc`.
    /// - Optional: `iccid` (18–22 digits), `amf` (2 B hex, defaults to `8000`),
    ///   `sqn` (48-bit integer: `0x...` hex, 12-char hex, or decimal; defaults to `0`),
    ///   `apn` (max 64 printable ASCII bytes).
    ///
    /// If `op` is supplied without `opc`, `opc` is computed automatically via
    /// [`Milenage::compute_opc`]. If both `op` and `opc` are supplied, they are
    /// verified against each other in constant time.
    pub fn parse_kv(text: &str) -> LteResult<Self> {
        let mut builder = ProfileBuilder::new();

        for raw_line in text.lines() {
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
                continue;
            }
            let (raw_key, raw_val) = line.split_once('=').ok_or(LteError::ParseError)?;
            let key = raw_key.trim();
            let val = raw_val.trim();
            if key.is_empty() || val.is_empty() {
                return Err(LteError::ParseError);
            }

            if eq_ignore_ascii_case(key, "iccid") {
                builder.set_iccid(val.as_bytes())?;
            } else if eq_ignore_ascii_case(key, "imsi") {
                builder.set_imsi(val.as_bytes())?;
            } else if eq_ignore_ascii_case(key, "plmn") {
                builder.set_plmn(Plmn::parse(val)?)?;
            } else if eq_ignore_ascii_case(key, "mcc") {
                builder.set_mcc(val.as_bytes())?;
            } else if eq_ignore_ascii_case(key, "mnc") {
                builder.set_mnc(val.as_bytes())?;
            } else if eq_ignore_ascii_case(key, "k") || eq_ignore_ascii_case(key, "ki") {
                let mut k = [0u8; 16];
                decode_hex_exact(val, &mut k)?;
                let res = builder.set_k(&k);
                zeroize(&mut k);
                res?;
            } else if eq_ignore_ascii_case(key, "opc") {
                let mut opc = [0u8; 16];
                decode_hex_exact(val, &mut opc)?;
                let res = builder.set_opc(&opc);
                zeroize(&mut opc);
                res?;
            } else if eq_ignore_ascii_case(key, "op") {
                let mut op = [0u8; 16];
                decode_hex_exact(val, &mut op)?;
                let res = builder.set_op(&op);
                zeroize(&mut op);
                res?;
            } else if eq_ignore_ascii_case(key, "amf") {
                let mut amf = [0u8; 2];
                decode_hex_exact(val, &mut amf)?;
                builder.set_amf(amf)?;
            } else if eq_ignore_ascii_case(key, "sqn") {
                builder.set_sqn(parse_sqn(val)?)?;
            } else if eq_ignore_ascii_case(key, "apn") {
                builder.set_apn(val.as_bytes())?;
            } else {
                return Err(LteError::ParseError);
            }
        }

        builder.finish()
    }

    /// Parses a binary `[tag: u8, len: u8, value: [u8; len]]*` SoftSIM TLV buffer.
    pub fn parse_tlv(data: &[u8]) -> LteResult<Self> {
        let mut builder = ProfileBuilder::new();
        let mut off = 0usize;
        while off < data.len() {
            if off + 2 > data.len() {
                return Err(LteError::ParseError);
            }
            let tag = data[off];
            let len = data[off + 1] as usize;
            off += 2;
            if off + len > data.len() {
                return Err(LteError::ParseError);
            }
            let val = &data[off..off + len];
            off += len;

            match tag {
                tlv_tag::ICCID => builder.set_iccid(val)?,
                tlv_tag::IMSI => builder.set_imsi(val)?,
                tlv_tag::PLMN => {
                    if val.len() != 3 {
                        return Err(LteError::ParseError);
                    }
                    let arr = [val[0], val[1], val[2]];
                    builder.set_plmn(Plmn::from_sn_id(&arr)?)?;
                }
                tlv_tag::K => {
                    if val.len() != 16 {
                        return Err(LteError::ParseError);
                    }
                    let mut k = [0u8; 16];
                    k.copy_from_slice(val);
                    let res = builder.set_k(&k);
                    zeroize(&mut k);
                    res?;
                }
                tlv_tag::OPC => {
                    if val.len() != 16 {
                        return Err(LteError::ParseError);
                    }
                    let mut opc = [0u8; 16];
                    opc.copy_from_slice(val);
                    let res = builder.set_opc(&opc);
                    zeroize(&mut opc);
                    res?;
                }
                tlv_tag::OP => {
                    if val.len() != 16 {
                        return Err(LteError::ParseError);
                    }
                    let mut op = [0u8; 16];
                    op.copy_from_slice(val);
                    let res = builder.set_op(&op);
                    zeroize(&mut op);
                    res?;
                }
                tlv_tag::AMF => {
                    if val.len() != 2 {
                        return Err(LteError::ParseError);
                    }
                    builder.set_amf([val[0], val[1]])?;
                }
                tlv_tag::SQN => {
                    if val.len() != 6 {
                        return Err(LteError::ParseError);
                    }
                    let sqn = u64::from_be_bytes([
                        0, 0, val[0], val[1], val[2], val[3], val[4], val[5],
                    ]);
                    builder.set_sqn(sqn)?;
                }
                tlv_tag::APN => builder.set_apn(val)?,
                _ => return Err(LteError::ParseError),
            }
        }

        builder.finish()
    }

    /// Parses a hex-encoded TLV SoftSIM record without heap allocation (max 256 B decoded).
    pub fn parse_tlv_hex(hex_text: &str) -> LteResult<Self> {
        let mut raw = [0u8; 256];
        let len = decode_hex_into(hex_text, &mut raw)?;
        let res = Self::parse_tlv(&raw[..len]);
        zeroize(&mut raw);
        res
    }

    /// Writes a redacted summary containing only non-secret profile identifiers.
    pub fn fmt_summary(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "imsi={} iccid={} plmn={} apn={} sqn=0x{:012x}",
            self.imsi_str(),
            self.iccid_str(),
            self.plmn,
            self.apn_str(),
            self.sqn
        )
    }
}

impl Drop for SimProfile {
    fn drop(&mut self) {
        zeroize(&mut self.k);
        zeroize(&mut self.opc);
    }
}

impl fmt::Display for SimProfile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.fmt_summary(f)
    }
}

impl fmt::Debug for SimProfile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        struct PlmnDebug<'a>(&'a Plmn);
        impl fmt::Debug for PlmnDebug<'_> {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                fmt::Display::fmt(self.0, f)
            }
        }
        f.debug_struct("SimProfile")
            .field("imsi", &self.imsi_str())
            .field("iccid", &self.iccid_str())
            .field("plmn", &PlmnDebug(&self.plmn))
            .field("apn", &self.apn_str())
            .field("sqn", &self.sqn)
            .field("amf", &self.amf)
            .field("k", &"<redacted>")
            .field("opc", &"<redacted>")
            .finish()
    }
}

/// Internal builder that accumulates profile fields and zeroises secret staging
/// buffers on drop (including early error returns).
struct ProfileBuilder {
    iccid: [u8; MAX_ICCID_LEN],
    iccid_len: u8,
    has_iccid: bool,
    imsi: [u8; MAX_IMSI_LEN],
    imsi_len: u8,
    has_imsi: bool,
    plmn: Option<Plmn>,
    mcc: Option<[u8; 3]>,
    mnc: Option<([u8; 3], u8)>,
    k: [u8; 16],
    has_k: bool,
    opc: [u8; 16],
    has_opc: bool,
    op: [u8; 16],
    has_op: bool,
    amf: [u8; 2],
    has_amf: bool,
    sqn: u64,
    has_sqn: bool,
    apn: [u8; MAX_APN_LEN],
    apn_len: u8,
    has_apn: bool,
}

impl ProfileBuilder {
    const fn new() -> Self {
        Self {
            iccid: [0u8; MAX_ICCID_LEN],
            iccid_len: 0,
            has_iccid: false,
            imsi: [0u8; MAX_IMSI_LEN],
            imsi_len: 0,
            has_imsi: false,
            plmn: None,
            mcc: None,
            mnc: None,
            k: [0u8; 16],
            has_k: false,
            opc: [0u8; 16],
            has_opc: false,
            op: [0u8; 16],
            has_op: false,
            amf: DEFAULT_AMF,
            has_amf: false,
            sqn: 0,
            has_sqn: false,
            apn: [0u8; MAX_APN_LEN],
            apn_len: 0,
            has_apn: false,
        }
    }

    fn set_iccid(&mut self, bytes: &[u8]) -> LteResult<()> {
        if self.has_iccid
            || bytes.len() < MIN_ICCID_LEN
            || bytes.len() > MAX_ICCID_LEN
            || !all_ascii_digits(bytes)
        {
            return Err(LteError::ParseError);
        }
        self.iccid[..bytes.len()].copy_from_slice(bytes);
        self.iccid_len = bytes.len() as u8;
        self.has_iccid = true;
        Ok(())
    }

    fn set_imsi(&mut self, bytes: &[u8]) -> LteResult<()> {
        if self.has_imsi
            || bytes.len() < MIN_IMSI_LEN
            || bytes.len() > MAX_IMSI_LEN
            || !all_ascii_digits(bytes)
        {
            return Err(LteError::ParseError);
        }
        self.imsi[..bytes.len()].copy_from_slice(bytes);
        self.imsi_len = bytes.len() as u8;
        self.has_imsi = true;
        Ok(())
    }

    fn set_plmn(&mut self, plmn: Plmn) -> LteResult<()> {
        if self.plmn.is_some() || self.mcc.is_some() || self.mnc.is_some() {
            return Err(LteError::ParseError);
        }
        self.plmn = Some(plmn);
        Ok(())
    }

    fn set_mcc(&mut self, bytes: &[u8]) -> LteResult<()> {
        if self.plmn.is_some() || self.mcc.is_some() || bytes.len() != 3 || !all_ascii_digits(bytes)
        {
            return Err(LteError::ParseError);
        }
        self.mcc = Some([bytes[0], bytes[1], bytes[2]]);
        Ok(())
    }

    fn set_mnc(&mut self, bytes: &[u8]) -> LteResult<()> {
        if self.plmn.is_some()
            || self.mnc.is_some()
            || !(bytes.len() == 2 || bytes.len() == 3)
            || !all_ascii_digits(bytes)
        {
            return Err(LteError::ParseError);
        }
        let mut arr = [b'0'; 3];
        arr[..bytes.len()].copy_from_slice(bytes);
        self.mnc = Some((arr, bytes.len() as u8));
        Ok(())
    }

    fn set_k(&mut self, k: &[u8; 16]) -> LteResult<()> {
        if self.has_k {
            return Err(LteError::ParseError);
        }
        self.k = *k;
        self.has_k = true;
        Ok(())
    }

    fn set_opc(&mut self, opc: &[u8; 16]) -> LteResult<()> {
        if self.has_opc {
            return Err(LteError::ParseError);
        }
        self.opc = *opc;
        self.has_opc = true;
        Ok(())
    }

    fn set_op(&mut self, op: &[u8; 16]) -> LteResult<()> {
        if self.has_op {
            return Err(LteError::ParseError);
        }
        self.op = *op;
        self.has_op = true;
        Ok(())
    }

    fn set_amf(&mut self, amf: [u8; 2]) -> LteResult<()> {
        if self.has_amf {
            return Err(LteError::ParseError);
        }
        self.amf = amf;
        self.has_amf = true;
        Ok(())
    }

    fn set_sqn(&mut self, sqn: u64) -> LteResult<()> {
        if self.has_sqn || sqn > SQN_MAX {
            return Err(LteError::ParseError);
        }
        self.sqn = sqn;
        self.has_sqn = true;
        Ok(())
    }

    fn set_apn(&mut self, bytes: &[u8]) -> LteResult<()> {
        if self.has_apn || bytes.is_empty() || bytes.len() > MAX_APN_LEN {
            return Err(LteError::ParseError);
        }
        let mut i = 0usize;
        while i < bytes.len() {
            if !(0x21..=0x7e).contains(&bytes[i]) {
                return Err(LteError::ParseError);
            }
            i += 1;
        }
        self.apn[..bytes.len()].copy_from_slice(bytes);
        self.apn_len = bytes.len() as u8;
        self.has_apn = true;
        Ok(())
    }

    fn finish(self) -> LteResult<SimProfile> {
        if !self.has_imsi || !self.has_k || (!self.has_opc && !self.has_op) {
            return Err(LteError::ParseError);
        }

        let plmn = match (self.plmn, self.mcc, self.mnc) {
            (Some(p), None, None) => p,
            (None, Some(mcc), Some((mnc, mnc_len))) => Plmn::from_digits(&mcc, &mnc[..mnc_len as usize])?,
            _ => return Err(LteError::ParseError),
        };

        let mut opc = if self.has_op {
            let mut computed = Milenage::compute_opc(&self.k, &self.op);
            if self.has_opc && !ct_eq(&computed, &self.opc) {
                zeroize(&mut computed);
                return Err(LteError::ParseError);
            }
            computed
        } else {
            self.opc
        };

        let profile = SimProfile {
            iccid: self.iccid,
            iccid_len: self.iccid_len,
            imsi: self.imsi,
            imsi_len: self.imsi_len,
            plmn,
            k: self.k,
            opc,
            amf: self.amf,
            sqn: self.sqn,
            apn: self.apn,
            apn_len: self.apn_len,
        };
        zeroize(&mut opc);
        // `self` is dropped here, zeroising staging `k`, `opc`, and `op`.
        Ok(profile)
    }
}

impl Drop for ProfileBuilder {
    fn drop(&mut self) {
        zeroize(&mut self.k);
        zeroize(&mut self.opc);
        zeroize(&mut self.op);
    }
}

#[inline]
fn all_ascii_digits(bytes: &[u8]) -> bool {
    let mut i = 0usize;
    while i < bytes.len() {
        if !bytes[i].is_ascii_digit() {
            return false;
        }
        i += 1;
    }
    true
}

#[inline]
fn eq_ignore_ascii_case(a: &str, b: &str) -> bool {
    a.eq_ignore_ascii_case(b)
}

#[inline]
fn hex_nibble(b: u8) -> LteResult<u8> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(LteError::ParseError),
    }
}

/// Decodes a hex string (optional `0x` prefix; spaces/tabs skipped) into `out`,
/// requiring the decoded length to match `out.len()` exactly.
fn decode_hex_exact(text: &str, out: &mut [u8]) -> LteResult<()> {
    let written = decode_hex_into(text, out)?;
    if written != out.len() {
        zeroize(out);
        return Err(LteError::ParseError);
    }
    Ok(())
}

/// Decodes a hex string (optional `0x` prefix; spaces/tabs skipped) into `out`,
/// returning the number of bytes written.
fn decode_hex_into(text: &str, out: &mut [u8]) -> LteResult<usize> {
    let trimmed = text.trim();
    let stripped = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);

    let mut written = 0usize;
    let mut high: Option<u8> = None;

    for &b in stripped.as_bytes() {
        if b == b' ' || b == b'\t' {
            continue;
        }
        let nib = match hex_nibble(b) {
            Ok(v) => v,
            Err(e) => {
                zeroize(out);
                return Err(e);
            }
        };
        if let Some(hi) = high.take() {
            if written >= out.len() {
                zeroize(out);
                return Err(LteError::ParseError);
            }
            out[written] = (hi << 4) | nib;
            written += 1;
        } else {
            high = Some(nib);
        }
    }

    if high.is_some() || written == 0 {
        zeroize(out);
        return Err(LteError::ParseError);
    }
    Ok(written)
}

/// Parses a 48-bit `SQN` from `0x...` hex, 12-digit hex, or decimal integer.
fn parse_sqn(text: &str) -> LteResult<u64> {
    let s = text.trim();
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        if hex.is_empty() || hex.len() > 12 {
            return Err(LteError::ParseError);
        }
        let mut val = 0u64;
        for &b in hex.as_bytes() {
            val = (val << 4) | (hex_nibble(b)? as u64);
        }
        return Ok(val);
    }

    if s.len() == 12 && s.as_bytes().iter().all(|b| b.is_ascii_hexdigit()) {
        let mut val = 0u64;
        for &b in s.as_bytes() {
            val = (val << 4) | (hex_nibble(b)? as u64);
        }
        return Ok(val);
    }

    if s.is_empty() || !all_ascii_digits(s.as_bytes()) {
        return Err(LteError::ParseError);
    }
    let val = s.parse::<u64>().map_err(|_| LteError::ParseError)?;
    if val > SQN_MAX {
        return Err(LteError::ParseError);
    }
    Ok(val)
}
