//! SMS4-OFB/CBC-MAC framing header/trailer codec, 128-bit replay `PN` helpers,
//! and the pluggable [`WapiCrypto`] trait.
//!
//! No cryptographic primitive is implemented in this crate. Callers must supply
//! a vetted SMS4 / HMAC-SHA256 / PKI backend implementing [`WapiCrypto`].
//!
//! MPDU security framing per GB 15629.11:
//! - Header (18 bytes): Key Index (`u8`, bit 0), Reserved (`u8`, `0x00`),
//!   Packet Number `PN` (16 bytes, little-endian `u128`).
//! - Encrypted body (MPDU payload + trailer MIC).
//! - MIC trailer (16 bytes, SMS4-CBC-MAC tag).

use crate::WapiError;

/// Length in bytes of an SMS4 key (128-bit).
pub const SMS4_KEY_LEN: usize = 16;

/// Length in bytes of a WAPI Packet Number (`PN`, 128-bit little-endian).
pub const SMS4_PN_LEN: usize = 16;

/// Length in bytes of the SMS4-OFB/CBC-MAC MPDU header (`key_idx + reserved + pn`).
pub const SMS4_HEADER_LEN: usize = 18;

/// Length in bytes of the SMS4-CBC-MAC trailer attached to each protected MPDU.
pub const SMS4_MIC_LEN: usize = 16;

/// Mask selecting the valid 1-bit key index inside the header byte.
const KEY_INDEX_MASK: u8 = 0x01;

/// 128-bit WAPI Packet Number (`PN`), stored in little-endian wire byte order.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PacketNumber(pub [u8; SMS4_PN_LEN]);

impl PacketNumber {
    /// Zero Packet Number.
    pub const ZERO: Self = Self([0u8; SMS4_PN_LEN]);

    /// Construct from little-endian wire bytes.
    pub const fn from_le_bytes(bytes: [u8; SMS4_PN_LEN]) -> Self {
        Self(bytes)
    }

    /// Return the little-endian wire bytes.
    pub const fn to_le_bytes(self) -> [u8; SMS4_PN_LEN] {
        self.0
    }

    /// Construct from a `u128`.
    pub const fn from_u128(val: u128) -> Self {
        Self(val.to_le_bytes())
    }

    /// Convert to a `u128`.
    pub const fn to_u128(self) -> u128 {
        u128::from_le_bytes(self.0)
    }

    /// Whether the least-significant bit indicates an odd PN.
    pub const fn is_odd(self) -> bool {
        (self.0[0] & 0x01) != 0
    }

    /// Check whether this PN has the expected parity for unicast frames.
    pub const fn matches_parity(self, expect_odd: bool) -> bool {
        self.is_odd() == expect_odd
    }

    /// Advance this PN by `step`, returning `None` on 128-bit overflow.
    pub const fn checked_add(self, step: u128) -> Option<Self> {
        match self.to_u128().checked_add(step) {
            Some(next) => Some(Self::from_u128(next)),
            None => None,
        }
    }

    /// Advance a unicast PN by `2` (preserving sender parity per GB 15629.11).
    pub const fn next_unicast(self) -> Option<Self> {
        self.checked_add(2)
    }

    /// Advance a multicast PN by `1`.
    pub const fn next_multicast(self) -> Option<Self> {
        self.checked_add(1)
    }

    /// Strictly monotonic comparison against the last accepted RX PN.
    pub const fn is_newer_than(self, last_rx: Self) -> bool {
        self.to_u128() > last_rx.to_u128()
    }
}

impl PartialOrd for PacketNumber {
    fn partial_cmp(&self, other: &Self) -> Option<core::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for PacketNumber {
    fn cmp(&self, other: &Self) -> core::cmp::Ordering {
        self.to_u128().cmp(&other.to_u128())
    }
}

/// Strictly monotonic replay-protection tracker for WAPI Packet Numbers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReplayWindow {
    last_rx: Option<PacketNumber>,
    expected_odd: Option<bool>,
}

impl ReplayWindow {
    /// Create a replay window with optional unicast parity enforcement.
    ///
    /// Pass `Some(true)` for odd-only RX PNs, `Some(false)` for even-only RX
    /// PNs, or `None` for multicast/unchecked parity.
    pub const fn new(expected_odd: Option<bool>) -> Self {
        Self {
            last_rx: None,
            expected_odd,
        }
    }

    /// Create a replay window pre-seeded with the initial PN from key negotiation.
    ///
    /// `initial` is treated as already consumed: frames with `pn <= initial`
    /// are rejected with [`WapiError::ReplayDetected`], so the first accepted
    /// frame must have a strictly greater Packet Number.
    pub const fn with_initial_pn(initial: PacketNumber, expected_odd: Option<bool>) -> Self {
        Self {
            last_rx: Some(initial),
            expected_odd,
        }
    }

    /// Validate a received PN without updating window state.
    pub fn check(&self, pn: PacketNumber) -> Result<(), WapiError> {
        if let Some(expect_odd) = self.expected_odd {
            if !pn.matches_parity(expect_odd) {
                return Err(WapiError::InvalidPnParity);
            }
        }
        if let Some(last) = self.last_rx {
            if !pn.is_newer_than(last) {
                return Err(WapiError::ReplayDetected);
            }
        }
        Ok(())
    }

    /// Validate a received PN and advance the watermark if accepted.
    pub fn check_and_accept(&mut self, pn: PacketNumber) -> Result<(), WapiError> {
        self.check(pn)?;
        self.last_rx = Some(pn);
        Ok(())
    }

    /// Return the highest accepted PN, if any frame has been accepted.
    pub const fn last_rx(&self) -> Option<PacketNumber> {
        self.last_rx
    }

    /// Reset the watermark (for example, after installing a fresh key).
    pub fn reset(&mut self, initial: Option<PacketNumber>) {
        self.last_rx = initial;
    }
}

/// Parsed SMS4-OFB/CBC-MAC 18-byte MPDU security header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Sms4Header {
    /// 1-bit key index (`0` or `1`).
    pub key_index: u8,
    /// Reserved byte (must be `0x00` on standard frames).
    pub reserved: u8,
    /// 128-bit little-endian Packet Number.
    pub pn: PacketNumber,
}

impl Sms4Header {
    /// Construct a standard SMS4 header with `reserved = 0`.
    pub const fn new(key_index: u8, pn: PacketNumber) -> Self {
        Self {
            key_index: key_index & KEY_INDEX_MASK,
            reserved: 0,
            pn,
        }
    }
}

/// Parse an 18-byte SMS4 security header from the start of `buf`.
///
/// Rejects truncated buffers, reserved/out-of-range key indices (`> 1`), and
/// non-zero `reserved` bytes.
pub fn parse_sms4_header(buf: &[u8]) -> Result<Sms4Header, WapiError> {
    let slice = buf.get(..SMS4_HEADER_LEN).ok_or(WapiError::Truncated)?;
    let key_index = slice[0];
    if key_index > KEY_INDEX_MASK {
        return Err(WapiError::InvalidFieldValue);
    }
    let reserved = slice[1];
    if reserved != 0 {
        return Err(WapiError::InvalidFieldValue);
    }
    let pn_arr: [u8; SMS4_PN_LEN] = slice[2..SMS4_HEADER_LEN]
        .try_into()
        .map_err(|_| WapiError::Truncated)?;
    Ok(Sms4Header {
        key_index,
        reserved,
        pn: PacketNumber::from_le_bytes(pn_arr),
    })
}

/// Encode an 18-byte SMS4 security header into `out`.
pub fn encode_sms4_header(header: &Sms4Header, out: &mut [u8]) -> Result<usize, WapiError> {
    if header.key_index > KEY_INDEX_MASK {
        return Err(WapiError::InvalidFieldValue);
    }
    if out.len() < SMS4_HEADER_LEN {
        return Err(WapiError::BufferTooSmall);
    }
    out[0] = header.key_index;
    out[1] = header.reserved;
    out[2..SMS4_HEADER_LEN].copy_from_slice(&header.pn.to_le_bytes());
    Ok(SMS4_HEADER_LEN)
}

/// Split a protected SMS4 MPDU body into `(header, payload, mic)`.
///
/// The input buffer must contain at least `SMS4_HEADER_LEN + SMS4_MIC_LEN` bytes.
pub fn split_sms4_frame(buf: &[u8]) -> Result<(Sms4Header, &[u8], [u8; SMS4_MIC_LEN]), WapiError> {
    let min_len = SMS4_HEADER_LEN + SMS4_MIC_LEN;
    if buf.len() < min_len {
        return Err(WapiError::Truncated);
    }
    let header = parse_sms4_header(buf)?;
    let mic_start = buf.len() - SMS4_MIC_LEN;
    let payload = buf
        .get(SMS4_HEADER_LEN..mic_start)
        .ok_or(WapiError::Truncated)?;
    let mic: [u8; SMS4_MIC_LEN] = buf
        .get(mic_start..)
        .ok_or(WapiError::Truncated)?
        .try_into()
        .map_err(|_| WapiError::Truncated)?;
    Ok((header, payload, mic))
}

/// Constant-time slice equality helper for MIC and signature verification.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Pluggable cryptographic backend for WAPI (SMS4-OFB/CBC-MAC, HMAC-SHA256,
/// KD-HMAC-SHA256, and optional certificate/signature operations).
///
/// `openmac-wapi` deliberately provides no built-in cipher or MAC
/// implementation so integrators bind to a vetted hardware or software backend.
pub trait WapiCrypto {
    /// Apply SMS4-OFB encryption or decryption in place to `data`.
    fn sms4_ofb_crypt(
        &mut self,
        key: &[u8; SMS4_KEY_LEN],
        iv: &[u8; SMS4_PN_LEN],
        data: &mut [u8],
    ) -> Result<(), WapiError>;

    /// Compute a 16-byte SMS4-CBC-MAC authentication tag over `header` and `payload`.
    fn sms4_cbc_mac(
        &mut self,
        key: &[u8; SMS4_KEY_LEN],
        header: &[u8],
        payload: &[u8],
        out_mic: &mut [u8; SMS4_MIC_LEN],
    ) -> Result<(), WapiError>;

    /// Compute HMAC-SHA256 over `data` under `key`.
    fn hmac_sha256(
        &mut self,
        key: &[u8],
        data: &[u8],
        out: &mut [u8; 32],
    ) -> Result<(), WapiError>;

    /// Derive key material using WAPI KD-HMAC-SHA256.
    fn kdf(
        &mut self,
        key: &[u8],
        label: &[u8],
        context: &[u8],
        out: &mut [u8],
    ) -> Result<(), WapiError>;

    /// Derive the 16-byte Base Key (BK) from a PSK and 12-byte `ADDID` (`AE_MAC || ASUE_MAC`).
    fn derive_bk_from_psk(
        &mut self,
        psk: &[u8],
        addid: &[u8; 12],
        out_bk: &mut [u8; SMS4_KEY_LEN],
    ) -> Result<(), WapiError>;

    /// Fill `out` with cryptographically strong random bytes for nonces and challenges.
    fn fill_random(&mut self, out: &mut [u8]) -> Result<(), WapiError>;

    /// Verify a WAI or SMS4 MIC in constant time.
    fn verify_mic(&self, expected: &[u8], actual: &[u8]) -> bool {
        constant_time_eq(expected, actual)
    }

    /// Optional: verify a peer X.509/GB certificate chain during WAPI-CERT authentication.
    fn verify_certificate(&mut self, _cert: &[u8], _issuer_id: &[u8]) -> Result<(), WapiError> {
        Err(WapiError::Unsupported)
    }

    /// Optional: sign a WAI authentication transcript (ECDSA-192 / SM2 depending on profile).
    fn sign(&mut self, _message: &[u8], _out_sig: &mut [u8]) -> Result<usize, WapiError> {
        Err(WapiError::Unsupported)
    }

    /// Optional: verify a peer WAI authentication signature.
    fn verify_signature(
        &mut self,
        _cert: &[u8],
        _message: &[u8],
        _sig: &[u8],
    ) -> Result<(), WapiError> {
        Err(WapiError::Unsupported)
    }
}
