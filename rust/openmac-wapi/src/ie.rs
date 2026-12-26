//! WAPI Information Element (`68` / `0x44`) codec per GB 15629.11 /
//! ISO/IEC 8802-11.
//!
//! Wire layout (little-endian multi-byte integers):
//! - Element ID: `u8` (`68` / `0x44`)
//! - Length: `u8` (length of body bytes following this field)
//! - Version: `u16` (`1`)
//! - AKM Suite Count: `u16` (`m`)
//! - AKM Suite List: `m * 4` bytes (`00-14-72-01` CERT, `00-14-72-02` PSK)
//! - Unicast Cipher Suite Count: `u16` (`n`)
//! - Unicast Cipher Suite List: `n * 4` bytes (`00-14-72-01` SMS4)
//! - Multicast Cipher Suite: `4` bytes (`00-14-72-01` SMS4)
//! - WAPI Capabilities: `u16` (bit 0 = Pre-Authentication)
//! - Optional BKID Count: `u16` (`k`)
//! - Optional BKID List: `k * 16` bytes

use crate::WapiError;

/// WAPI Information Element ID (`68` decimal, `0x44` hexadecimal).
pub const WAPI_IE_ID: u8 = 68;

/// Standard WAPI IE version.
pub const WAPI_IE_VERSION: u16 = 1;

/// WAPI OUI (`00-14-72`).
pub const WAPI_OUI: [u8; 3] = [0x00, 0x14, 0x72];

/// Length in bytes of an AKM or cipher suite selector.
pub const WAPI_SUITE_LEN: usize = 4;

/// Length in bytes of a Base Key Identifier (BKID).
pub const WAPI_BKID_LEN: usize = 16;

/// Capability bit 0: Pre-Authentication supported.
pub const WAPI_CAP_PRE_AUTH: u16 = 1 << 0;

/// Fixed 16-byte Base Key Identifier (BKID).
pub type Bkid = [u8; WAPI_BKID_LEN];

/// WAPI Authentication and Key Management (AKM) suite selector.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AkmSuite {
    /// `00-14-72-01`: Certificate-based authentication (WAPI-CERT / ASU).
    Cert,
    /// `00-14-72-02`: Pre-Shared Key authentication (WAPI-PSK).
    Psk,
    /// Unrecognised or vendor-specific 4-byte AKM selector preserved verbatim.
    Unknown([u8; WAPI_SUITE_LEN]),
}

impl AkmSuite {
    /// Raw wire bytes for `AkmSuite::Cert`.
    pub const CERT_BYTES: [u8; WAPI_SUITE_LEN] = [0x00, 0x14, 0x72, 0x01];
    /// Raw wire bytes for `AkmSuite::Psk`.
    pub const PSK_BYTES: [u8; WAPI_SUITE_LEN] = [0x00, 0x14, 0x72, 0x02];

    /// Decode a 4-byte AKM suite selector.
    pub const fn from_bytes(bytes: [u8; WAPI_SUITE_LEN]) -> Self {
        match bytes {
            Self::CERT_BYTES => Self::Cert,
            Self::PSK_BYTES => Self::Psk,
            other => Self::Unknown(other),
        }
    }

    /// Encode this AKM suite selector to its 4-byte wire representation.
    pub const fn to_bytes(self) -> [u8; WAPI_SUITE_LEN] {
        match self {
            Self::Cert => Self::CERT_BYTES,
            Self::Psk => Self::PSK_BYTES,
            Self::Unknown(raw) => raw,
        }
    }
}

/// WAPI pairwise (unicast) or group (multicast) cipher suite selector.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CipherSuite {
    /// `00-14-72-01`: SMS4-OFB/CBC-MAC cipher suite.
    Sms4,
    /// Unrecognised or vendor-specific 4-byte cipher selector preserved verbatim.
    Unknown([u8; WAPI_SUITE_LEN]),
}

impl CipherSuite {
    /// Raw wire bytes for `CipherSuite::Sms4`.
    pub const SMS4_BYTES: [u8; WAPI_SUITE_LEN] = [0x00, 0x14, 0x72, 0x01];

    /// Decode a 4-byte cipher suite selector.
    pub const fn from_bytes(bytes: [u8; WAPI_SUITE_LEN]) -> Self {
        match bytes {
            Self::SMS4_BYTES => Self::Sms4,
            other => Self::Unknown(other),
        }
    }

    /// Encode this cipher suite selector to its 4-byte wire representation.
    pub const fn to_bytes(self) -> [u8; WAPI_SUITE_LEN] {
        match self {
            Self::Sms4 => Self::SMS4_BYTES,
            Self::Unknown(raw) => raw,
        }
    }
}

/// WAPI capabilities bitfield (16-bit little-endian).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct WapiCapabilities(pub u16);

impl WapiCapabilities {
    /// Create a capabilities value from raw wire bits.
    pub const fn from_bits(bits: u16) -> Self {
        Self(bits)
    }

    /// Return the raw wire bits.
    pub const fn bits(self) -> u16 {
        self.0
    }

    /// Whether Pre-Authentication (bit 0) is advertised.
    pub const fn pre_auth(self) -> bool {
        (self.0 & WAPI_CAP_PRE_AUTH) != 0
    }

    /// Return a copy with the Pre-Authentication bit set or cleared.
    pub const fn with_pre_auth(self, enabled: bool) -> Self {
        if enabled {
            Self(self.0 | WAPI_CAP_PRE_AUTH)
        } else {
            Self(self.0 & !WAPI_CAP_PRE_AUTH)
        }
    }
}

/// Zero-copy iterator over 4-byte suite selectors.
#[derive(Clone, Copy, Debug)]
pub struct SuiteIter<'a> {
    bytes: &'a [u8],
}

impl<'a> SuiteIter<'a> {
    const fn new(bytes: &'a [u8]) -> Self {
        Self { bytes }
    }

    /// Number of remaining 4-byte suite selectors.
    pub const fn remaining(&self) -> usize {
        self.bytes.len() / WAPI_SUITE_LEN
    }
}

impl Iterator for SuiteIter<'_> {
    type Item = [u8; WAPI_SUITE_LEN];

    fn next(&mut self) -> Option<Self::Item> {
        let (head, tail) = self.bytes.split_first_chunk::<WAPI_SUITE_LEN>()?;
        self.bytes = tail;
        Some(*head)
    }
}

/// Zero-copy iterator over 16-byte BKID entries.
#[derive(Clone, Copy, Debug)]
pub struct BkidIter<'a> {
    bytes: &'a [u8],
}

impl<'a> BkidIter<'a> {
    const fn new(bytes: &'a [u8]) -> Self {
        Self { bytes }
    }

    /// Number of remaining 16-byte BKIDs.
    pub const fn remaining(&self) -> usize {
        self.bytes.len() / WAPI_BKID_LEN
    }
}

impl Iterator for BkidIter<'_> {
    type Item = Bkid;

    fn next(&mut self) -> Option<Self::Item> {
        let (head, tail) = self.bytes.split_first_chunk::<WAPI_BKID_LEN>()?;
        self.bytes = tail;
        Some(*head)
    }
}

/// Zero-copy parsed view of a WAPI Information Element (`68`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WapiIe<'a> {
    /// Protocol version (standard value `1`).
    pub version: u16,
    /// Raw AKM suite selector bytes (guaranteed multiple of 4).
    akm_bytes: &'a [u8],
    /// Raw unicast cipher suite selector bytes (guaranteed multiple of 4).
    unicast_bytes: &'a [u8],
    /// Multicast (group) cipher suite selector.
    pub multicast_cipher: CipherSuite,
    /// WAPI capabilities bitfield.
    pub capabilities: WapiCapabilities,
    /// Raw optional BKID list bytes (guaranteed multiple of 16).
    bkid_bytes: &'a [u8],
    /// Whether the optional BKID count field was present on the wire.
    pub has_bkid_field: bool,
}

impl<'a> WapiIe<'a> {
    /// Number of AKM suites encoded in the IE.
    pub const fn akm_count(&self) -> usize {
        self.akm_bytes.len() / WAPI_SUITE_LEN
    }

    /// Iterate over parsed [`AkmSuite`] entries.
    pub fn akm_suites(&self) -> impl Iterator<Item = AkmSuite> + 'a {
        SuiteIter::new(self.akm_bytes).map(AkmSuite::from_bytes)
    }

    /// Check whether a specific [`AkmSuite`] is listed.
    pub fn supports_akm(&self, target: AkmSuite) -> bool {
        self.akm_suites().any(|s| s == target)
    }

    /// Number of unicast (pairwise) cipher suites encoded in the IE.
    pub const fn unicast_cipher_count(&self) -> usize {
        self.unicast_bytes.len() / WAPI_SUITE_LEN
    }

    /// Iterate over parsed unicast [`CipherSuite`] entries.
    pub fn unicast_ciphers(&self) -> impl Iterator<Item = CipherSuite> + 'a {
        SuiteIter::new(self.unicast_bytes).map(CipherSuite::from_bytes)
    }

    /// Check whether a specific unicast [`CipherSuite`] is listed.
    pub fn supports_unicast_cipher(&self, target: CipherSuite) -> bool {
        self.unicast_ciphers().any(|c| c == target)
    }

    /// Number of BKIDs encoded in the optional BKID list.
    pub const fn bkid_count(&self) -> usize {
        self.bkid_bytes.len() / WAPI_BKID_LEN
    }

    /// Iterate over the optional 16-byte BKID entries.
    pub const fn bkids(&self) -> BkidIter<'a> {
        BkidIter::new(self.bkid_bytes)
    }
}

/// Parameters for encoding a WAPI Information Element into a caller-supplied buffer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WapiIeBuilder<'a> {
    /// Protocol version (defaults to [`WAPI_IE_VERSION`]).
    pub version: u16,
    /// AKM suite selectors to advertise.
    pub akm_suites: &'a [AkmSuite],
    /// Unicast cipher suite selectors to advertise.
    pub unicast_ciphers: &'a [CipherSuite],
    /// Multicast cipher suite selector.
    pub multicast_cipher: CipherSuite,
    /// Capabilities bitfield.
    pub capabilities: WapiCapabilities,
    /// Optional BKID list (`None` omits the count field entirely).
    pub bkids: Option<&'a [Bkid]>,
}

impl<'a> WapiIeBuilder<'a> {
    /// Construct a standard WAPI IE builder advertising SMS4 unicast/multicast.
    pub const fn new(akm_suites: &'a [AkmSuite]) -> Self {
        Self {
            version: WAPI_IE_VERSION,
            akm_suites,
            unicast_ciphers: &[CipherSuite::Sms4],
            multicast_cipher: CipherSuite::Sms4,
            capabilities: WapiCapabilities(0),
            bkids: None,
        }
    }
}

fn read_u16_le(buf: &[u8], offset: usize) -> Result<u16, WapiError> {
    let end = offset.checked_add(2).ok_or(WapiError::InvalidLength)?;
    let slice = buf.get(offset..end).ok_or(WapiError::Truncated)?;
    let arr: [u8; 2] = slice.try_into().map_err(|_| WapiError::Truncated)?;
    Ok(u16::from_le_bytes(arr))
}

/// Parse a single WAPI Information Element (`68`) from the start of `buf`.
///
/// Trailing bytes beyond the declared IE length are ignored so callers can
/// parse directly from an IE stream. Returns the parsed IE and total bytes
/// consumed (`2 + length`).
pub fn parse_wapi_ie<'a>(buf: &'a [u8]) -> Result<(WapiIe<'a>, usize), WapiError> {
    let id = *buf.first().ok_or(WapiError::Truncated)?;
    if id != WAPI_IE_ID {
        return Err(WapiError::NotWapiIe);
    }
    let body_len = *buf.get(1).ok_or(WapiError::Truncated)? as usize;
    let total_len = 2usize
        .checked_add(body_len)
        .ok_or(WapiError::InvalidLength)?;
    let body = buf.get(2..total_len).ok_or(WapiError::Truncated)?;

    let mut pos = 0usize;
    let version = read_u16_le(body, pos)?;
    if version != WAPI_IE_VERSION {
        return Err(WapiError::UnsupportedVersion);
    }
    pos += 2;

    let akm_count = read_u16_le(body, pos)? as usize;
    pos += 2;
    let akm_len = akm_count
        .checked_mul(WAPI_SUITE_LEN)
        .ok_or(WapiError::InvalidLength)?;
    let akm_end = pos.checked_add(akm_len).ok_or(WapiError::InvalidLength)?;
    let akm_bytes = body.get(pos..akm_end).ok_or(WapiError::Truncated)?;
    pos = akm_end;

    let unicast_count = read_u16_le(body, pos)? as usize;
    pos += 2;
    let unicast_len = unicast_count
        .checked_mul(WAPI_SUITE_LEN)
        .ok_or(WapiError::InvalidLength)?;
    let unicast_end = pos
        .checked_add(unicast_len)
        .ok_or(WapiError::InvalidLength)?;
    let unicast_bytes = body.get(pos..unicast_end).ok_or(WapiError::Truncated)?;
    pos = unicast_end;

    let mcast_end = pos
        .checked_add(WAPI_SUITE_LEN)
        .ok_or(WapiError::InvalidLength)?;
    let mcast_slice = body.get(pos..mcast_end).ok_or(WapiError::Truncated)?;
    let mcast_arr: [u8; WAPI_SUITE_LEN] = mcast_slice
        .try_into()
        .map_err(|_| WapiError::Truncated)?;
    let multicast_cipher = CipherSuite::from_bytes(mcast_arr);
    pos = mcast_end;

    let capabilities = WapiCapabilities::from_bits(read_u16_le(body, pos)?);
    pos += 2;

    let remaining = body.len().saturating_sub(pos);
    let (bkid_bytes, has_bkid_field) = if remaining == 0 {
        (&[][..], false)
    } else {
        let bkid_count = read_u16_le(body, pos)? as usize;
        pos += 2;
        let bkid_len = bkid_count
            .checked_mul(WAPI_BKID_LEN)
            .ok_or(WapiError::InvalidLength)?;
        let bkid_end = pos.checked_add(bkid_len).ok_or(WapiError::InvalidLength)?;
        if bkid_end != body.len() {
            return Err(WapiError::InvalidLength);
        }
        let slice = body.get(pos..bkid_end).ok_or(WapiError::Truncated)?;
        (slice, true)
    };

    Ok((
        WapiIe {
            version,
            akm_bytes,
            unicast_bytes,
            multicast_cipher,
            capabilities,
            bkid_bytes,
            has_bkid_field,
        },
        total_len,
    ))
}

/// Encode a WAPI Information Element into `out`, returning the total bytes written.
pub fn encode_wapi_ie(ie: &WapiIeBuilder<'_>, out: &mut [u8]) -> Result<usize, WapiError> {
    if ie.version != WAPI_IE_VERSION {
        return Err(WapiError::UnsupportedVersion);
    }
    let akm_count = u16::try_from(ie.akm_suites.len()).map_err(|_| WapiError::InvalidLength)?;
    let unicast_count =
        u16::try_from(ie.unicast_ciphers.len()).map_err(|_| WapiError::InvalidLength)?;

    let akm_len = ie
        .akm_suites
        .len()
        .checked_mul(WAPI_SUITE_LEN)
        .ok_or(WapiError::InvalidLength)?;
    let unicast_len = ie
        .unicast_ciphers
        .len()
        .checked_mul(WAPI_SUITE_LEN)
        .ok_or(WapiError::InvalidLength)?;

    let bkid_total = match ie.bkids {
        Some(list) => {
            let _ = u16::try_from(list.len()).map_err(|_| WapiError::InvalidLength)?;
            2usize
                .checked_add(
                    list.len()
                        .checked_mul(WAPI_BKID_LEN)
                        .ok_or(WapiError::InvalidLength)?,
                )
                .ok_or(WapiError::InvalidLength)?
        }
        None => 0,
    };

    // version(2) + akm_count(2) + akm + unicast_count(2) + unicast + mcast(4) + caps(2) + optional bkid
    let body_len = 12usize
        .checked_add(akm_len)
        .and_then(|v| v.checked_add(unicast_len))
        .and_then(|v| v.checked_add(bkid_total))
        .ok_or(WapiError::InvalidLength)?;
    let body_len_u8 = u8::try_from(body_len).map_err(|_| WapiError::InvalidLength)?;
    let total_len = 2usize
        .checked_add(body_len)
        .ok_or(WapiError::InvalidLength)?;

    if out.len() < total_len {
        return Err(WapiError::BufferTooSmall);
    }

    let mut pos = 0usize;
    out[pos] = WAPI_IE_ID;
    out[pos + 1] = body_len_u8;
    pos += 2;

    out[pos..pos + 2].copy_from_slice(&ie.version.to_le_bytes());
    pos += 2;

    out[pos..pos + 2].copy_from_slice(&akm_count.to_le_bytes());
    pos += 2;
    for suite in ie.akm_suites {
        out[pos..pos + WAPI_SUITE_LEN].copy_from_slice(&suite.to_bytes());
        pos += WAPI_SUITE_LEN;
    }

    out[pos..pos + 2].copy_from_slice(&unicast_count.to_le_bytes());
    pos += 2;
    for cipher in ie.unicast_ciphers {
        out[pos..pos + WAPI_SUITE_LEN].copy_from_slice(&cipher.to_bytes());
        pos += WAPI_SUITE_LEN;
    }

    out[pos..pos + WAPI_SUITE_LEN].copy_from_slice(&ie.multicast_cipher.to_bytes());
    pos += WAPI_SUITE_LEN;

    out[pos..pos + 2].copy_from_slice(&ie.capabilities.bits().to_le_bytes());
    pos += 2;

    if let Some(list) = ie.bkids {
        let count = u16::try_from(list.len()).map_err(|_| WapiError::InvalidLength)?;
        out[pos..pos + 2].copy_from_slice(&count.to_le_bytes());
        pos += 2;
        for bkid in list {
            out[pos..pos + WAPI_BKID_LEN].copy_from_slice(bkid);
            pos += WAPI_BKID_LEN;
        }
    }

    Ok(total_len)
}

/// Scan an 802.11 Information Element stream and return the first valid WAPI IE (`68`).
///
/// Stops cleanly on truncated TLV streams without panicking.
pub fn find_wapi_ie<'a>(ies: &'a [u8]) -> Option<WapiIe<'a>> {
    let mut pos = 0usize;
    while pos < ies.len() {
        let id = *ies.get(pos)?;
        let len = *ies.get(pos.checked_add(1)?)? as usize;
        let next = pos.checked_add(2)?.checked_add(len)?;
        if next > ies.len() {
            return None;
        }
        if id == WAPI_IE_ID {
            let slice = ies.get(pos..next)?;
            if let Ok((ie, _)) = parse_wapi_ie(slice) {
                return Some(ie);
            }
        }
        pos = next;
    }
    None
}
