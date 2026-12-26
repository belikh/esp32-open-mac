//! Clean-room Espressif SmartConfig / ESPTouch v1 length-encoded decoder.
//!
//! Wire format overview (logical lengths before `base_offset` calibration):
//! - **Guide code**: 4 consecutive frames `[515, 514, 513, 512]`.
//! - **Datum code**: each byte `data` at 0-based `index` is transmitted as a
//!   3-word triplet offset by [`ESPTOUCH_DATA_OFFSET`] (`40`):
//!   1. `((crc_hi << 4) | data_hi) + 40` (range `40..=295`)
//!   2. `(0x0100 | index) + 40` (range `296..=551`)
//!   3. `((crc_lo << 4) | data_lo) + 40` (range `40..=295`)
//!
//!   where `crc = crc8(&[data, index])`.
//! - **Payload layout**:
//!   - `0`: `total_len` (`9 + password.len() + ssid.len()`)
//!   - `1`: `password_len`
//!   - `2`: `ssid_crc8`
//!   - `3`: `bssid_crc8`
//!   - `4`: `total_xor` (XOR of all other bytes in the payload)
//!   - `5..9`: `phone_ip` (IPv4)
//!   - `9..9 + password_len`: `password`
//!   - `9 + password_len..total_len`: `ssid`

use crate::crc::crc8;
use crate::ezconnect::{decode_relative_length, ChunkReassembler, LengthSequenceLock, LockStatus};
use crate::{Credentials, SmartConfigError, MAX_CREDENTIALS_PAYLOAD};

/// ESPTouch v1 guide code frame lengths.
pub const ESPTOUCH_GUIDE_CODE: [u16; 4] = [515, 514, 513, 512];
/// Relative deltas for the ESPTouch v1 guide code.
pub const ESPTOUCH_GUIDE_DELTAS: [i32; 4] = [0, -1, -2, -3];
/// Constant offset added to each ESPTouch v1 9-bit data/sequence word.
pub const ESPTOUCH_DATA_OFFSET: u16 = 40;
/// Maximum logical 9-bit word before `base_offset` is added.
pub const ESPTOUCH_MAX_WORD: u16 = 0x01FF + ESPTOUCH_DATA_OFFSET;
/// Fixed header size of the ESPTouch v1 datum payload (5 header bytes + 4-byte IPv4).
pub const ESPTOUCH_FIXED_HEADER_LEN: usize = 9;

/// Current state of [`EspTouchDecoder`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EspTouchState {
    /// Waiting for the `[515, 514, 513, 512]` guide code to lock onto the channel.
    Searching,
    /// Locked onto the sender; decoding 3-word datum triplets.
    Receiving,
    /// Full payload received and passed CRC-8 and XOR verification.
    Complete,
    /// Channel lock or datum reassembly timed out.
    TimedOut,
}

/// Clean-room ESPTouch v1 pairing decoder.
#[derive(Clone, Debug)]
pub struct EspTouchDecoder {
    lock: LengthSequenceLock<4>,
    state: EspTouchState,
    timeout_ms: u64,
    last_activity_ms: Option<u64>,
    pending_high: Option<u8>,
    pending_seq: Option<(u8, u8)>, // (index, high_byte)
    reassembler: ChunkReassembler<MAX_CREDENTIALS_PAYLOAD, 3>,
    expected_bssid_crc: Option<u8>,
}

impl EspTouchDecoder {
    /// Creates a new ESPTouch v1 decoder with the specified timeout in ms.
    pub const fn new(timeout_ms: u64) -> Self {
        Self {
            lock: LengthSequenceLock::new(
                ESPTOUCH_GUIDE_DELTAS,
                ESPTOUCH_GUIDE_CODE[0],
                timeout_ms,
                ESPTOUCH_GUIDE_CODE[3],
                1600,
            ),
            state: EspTouchState::Searching,
            timeout_ms,
            last_activity_ms: None,
            pending_high: None,
            pending_seq: None,
            reassembler: ChunkReassembler::new(),
            expected_bssid_crc: None,
        }
    }

    /// Resets the decoder to [`EspTouchState::Searching`].
    pub fn reset(&mut self) {
        self.lock.reset();
        self.state = EspTouchState::Searching;
        self.last_activity_ms = None;
        self.pending_high = None;
        self.pending_seq = None;
        self.reassembler.reset();
        self.expected_bssid_crc = None;
    }

    /// Returns the current FSM state.
    #[inline]
    pub const fn state(&self) -> EspTouchState {
        self.state
    }

    /// Returns the calibrated base header offset once channel lock succeeds.
    #[inline]
    pub const fn base_offset(&self) -> Option<u16> {
        self.lock.base_offset()
    }

    /// Returns the BSSID CRC-8 received in the completed payload, if any.
    #[inline]
    pub const fn bssid_crc(&self) -> Option<u8> {
        self.expected_bssid_crc
    }

    /// Checks whether a candidate AP BSSID matches the received `bssid_crc8`.
    #[inline]
    pub fn verify_bssid(&self, bssid: &[u8; 6]) -> bool {
        match self.expected_bssid_crc {
            Some(expected) => crc8(bssid) == expected,
            None => false,
        }
    }

    /// Feeds one observed 802.11 frame length (with timestamp `now_ms`).
    ///
    /// Returns `Ok(Some(credentials))` once all datum bytes are reassembled
    /// and verified.
    pub fn feed(
        &mut self,
        raw_len: u16,
        now_ms: u64,
    ) -> Result<Option<Credentials>, SmartConfigError> {
        match self.state {
            EspTouchState::Complete => return Ok(None),
            EspTouchState::TimedOut => return Err(SmartConfigError::Timeout),
            EspTouchState::Searching => {
                return match self.lock.feed(raw_len, now_ms)? {
                    LockStatus::Searching => Ok(None),
                    LockStatus::Locked { .. } => {
                        self.state = EspTouchState::Receiving;
                        self.last_activity_ms = Some(now_ms);
                        Ok(None)
                    }
                    LockStatus::TimedOut => {
                        self.state = EspTouchState::TimedOut;
                        Err(SmartConfigError::Timeout)
                    }
                };
            }
            EspTouchState::Receiving => {}
        }

        if let Some(last) = self.last_activity_ms {
            if self.timeout_ms > 0 && now_ms.saturating_sub(last) >= self.timeout_ms {
                self.state = EspTouchState::TimedOut;
                return Err(SmartConfigError::Timeout);
            }
        }
        self.last_activity_ms = Some(now_ms);

        let base = match self.lock.base_offset() {
            Some(b) => b,
            None => return Err(SmartConfigError::InvalidState),
        };

        // Ignore repeated guide-code frames during reception.
        if let Ok(rel) = decode_relative_length(raw_len, base, ESPTOUCH_MAX_WORD) {
            if ESPTOUCH_GUIDE_CODE.contains(&rel) {
                self.pending_high = None;
                self.pending_seq = None;
                return Ok(None);
            }
        }

        let offset_word = match decode_relative_length(raw_len, base, ESPTOUCH_MAX_WORD) {
            Ok(v) => v,
            Err(_) => return Ok(None),
        };
        let Some(word) = offset_word.checked_sub(ESPTOUCH_DATA_OFFSET) else {
            return Ok(None);
        };

        if word > 0x01FF {
            return Ok(None);
        }

        // Sequence word: bit 8 set (0x0100 | index).
        if (word & 0x0100) != 0 {
            let index = (word & 0x00FF) as u8;
            if let Some(hi) = self.pending_high.take() {
                self.pending_seq = Some((index, hi));
            } else {
                self.pending_seq = None;
            }
            return Ok(None);
        }

        // Data/CRC nibble word (0x00..=0xFF).
        let byte_word = (word & 0x00FF) as u8;
        if let Some((index, hi)) = self.pending_seq.take() {
            let lo = byte_word;
            let data = ((hi & 0x0F) << 4) | (lo & 0x0F);
            let received_crc = (hi & 0xF0) | ((lo & 0xF0) >> 4);
            let expected_crc = crc8(&[data, index]);
            if received_crc != expected_crc {
                return Err(SmartConfigError::CrcMismatch);
            }

            if index == 0 {
                let total_len = usize::from(data);
                if !(ESPTOUCH_FIXED_HEADER_LEN..=MAX_CREDENTIALS_PAYLOAD).contains(&total_len) {
                    return Err(SmartConfigError::LengthOutOfRange);
                }
                self.reassembler.set_expected_len(total_len)?;
            }

            let _ = self.reassembler.insert_byte(usize::from(index), data)?;

            if let Some(payload) = self.reassembler.as_slice() {
                let (creds, bssid_crc) = parse_esptouch_payload(payload)?;
                self.expected_bssid_crc = Some(bssid_crc);
                self.state = EspTouchState::Complete;
                return Ok(Some(creds));
            }
            Ok(None)
        } else {
            self.pending_high = Some(byte_word);
            Ok(None)
        }
    }
}

fn parse_esptouch_payload(payload: &[u8]) -> Result<(Credentials, u8), SmartConfigError> {
    if payload.len() < ESPTOUCH_FIXED_HEADER_LEN {
        return Err(SmartConfigError::LengthOutOfRange);
    }

    let total_len = usize::from(payload[0]);
    let pwd_len = usize::from(payload[1]);
    let ssid_crc = payload[2];
    let bssid_crc = payload[3];
    let total_xor = payload[4];

    if total_len != payload.len() {
        return Err(SmartConfigError::LengthOutOfRange);
    }

    let mut calc_xor = 0u8;
    for (i, &b) in payload.iter().enumerate() {
        if i != 4 {
            calc_xor ^= b;
        }
    }
    if calc_xor != total_xor {
        return Err(SmartConfigError::CrcMismatch);
    }

    let phone_ip = [payload[5], payload[6], payload[7], payload[8]];
    let pwd_end = ESPTOUCH_FIXED_HEADER_LEN
        .checked_add(pwd_len)
        .ok_or(SmartConfigError::LengthOutOfRange)?;
    if pwd_end > total_len {
        return Err(SmartConfigError::LengthOutOfRange);
    }

    let pwd = payload
        .get(ESPTOUCH_FIXED_HEADER_LEN..pwd_end)
        .ok_or(SmartConfigError::LengthOutOfRange)?;
    let ssid = payload
        .get(pwd_end..total_len)
        .ok_or(SmartConfigError::LengthOutOfRange)?;

    if crc8(ssid) != ssid_crc {
        return Err(SmartConfigError::CrcMismatch);
    }

    let creds = Credentials::from_parts(ssid, pwd, None, Some(phone_ip), None)?;
    Ok((creds, bssid_crc))
}

/// Encodes an ESPTouch v1 provisioning burst (guide code + 3-word datum triplets).
///
/// Writes raw frame lengths (with `base_offset` added) into `out` and returns
/// the number of frames written.
pub fn encode_esptouch_v1(
    ssid: &[u8],
    password: &[u8],
    bssid: &[u8; 6],
    phone_ip: [u8; 4],
    base_offset: u16,
    out: &mut [u16],
) -> Result<usize, SmartConfigError> {
    let total_len = ESPTOUCH_FIXED_HEADER_LEN
        .checked_add(password.len())
        .and_then(|v| v.checked_add(ssid.len()))
        .ok_or(SmartConfigError::LengthOutOfRange)?;
    if total_len > MAX_CREDENTIALS_PAYLOAD || total_len > usize::from(u8::MAX) {
        return Err(SmartConfigError::LengthOutOfRange);
    }

    let needed = 4usize
        .checked_add(
            total_len
                .checked_mul(3)
                .ok_or(SmartConfigError::LengthOutOfRange)?,
        )
        .ok_or(SmartConfigError::LengthOutOfRange)?;
    if out.len() < needed {
        return Err(SmartConfigError::BufferTooSmall);
    }

    let mut payload = [0u8; MAX_CREDENTIALS_PAYLOAD];
    payload[0] = total_len as u8;
    payload[1] = password.len() as u8;
    payload[2] = crc8(ssid);
    payload[3] = crc8(bssid);
    payload[5..9].copy_from_slice(&phone_ip);
    payload[ESPTOUCH_FIXED_HEADER_LEN..ESPTOUCH_FIXED_HEADER_LEN + password.len()]
        .copy_from_slice(password);
    let ssid_start = ESPTOUCH_FIXED_HEADER_LEN + password.len();
    payload[ssid_start..total_len].copy_from_slice(ssid);

    let mut xor = 0u8;
    for (i, &b) in payload.iter().take(total_len).enumerate() {
        if i != 4 {
            xor ^= b;
        }
    }
    payload[4] = xor;

    let mut pos = 0usize;
    for &g in &ESPTOUCH_GUIDE_CODE {
        out[pos] = base_offset
            .checked_add(g)
            .ok_or(SmartConfigError::LengthOutOfRange)?;
        pos += 1;
    }

    for (index, &data) in payload.iter().take(total_len).enumerate() {
        let idx = index as u8;
        let crc = crc8(&[data, idx]);
        let hi = (crc & 0xF0) | ((data >> 4) & 0x0F);
        let lo = ((crc & 0x0F) << 4) | (data & 0x0F);

        out[pos] = base_offset
            .checked_add(ESPTOUCH_DATA_OFFSET + u16::from(hi))
            .ok_or(SmartConfigError::LengthOutOfRange)?;
        out[pos + 1] = base_offset
            .checked_add(ESPTOUCH_DATA_OFFSET + (0x0100 | u16::from(idx)))
            .ok_or(SmartConfigError::LengthOutOfRange)?;
        out[pos + 2] = base_offset
            .checked_add(ESPTOUCH_DATA_OFFSET + u16::from(lo))
            .ok_or(SmartConfigError::LengthOutOfRange)?;
        pos += 3;
    }

    Ok(pos)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn esptouch_roundtrip_with_bssid_and_phone_ip() {
        let bssid = [0xAA, 0xBB, 0xCC, 0x11, 0x22, 0x33];
        let phone_ip = [192, 168, 4, 2];
        let mut frames = [0u16; 512];
        let count = encode_esptouch_v1(
            b"JupiterWiFi",
            b"correcthorse",
            &bssid,
            phone_ip,
            56,
            &mut frames,
        )
        .unwrap();

        let mut dec = EspTouchDecoder::new(5000);
        let mut decoded = None;
        for (t, &len) in frames[..count].iter().enumerate() {
            if let Some(creds) = dec.feed(len, (t as u64) * 4).unwrap() {
                decoded = Some(creds);
            }
        }

        let creds = decoded.expect("should decode ESPTouch v1 credentials");
        assert_eq!(creds.ssid(), b"JupiterWiFi");
        assert_eq!(creds.password(), b"correcthorse");
        assert_eq!(creds.phone_ip(), Some(phone_ip));
        assert!(dec.verify_bssid(&bssid));
        assert!(!dec.verify_bssid(&[0x00, 0x11, 0x22, 0x33, 0x44, 0x55]));
        assert_eq!(dec.base_offset(), Some(56));
        assert_eq!(dec.state(), EspTouchState::Complete);
    }

    #[test]
    fn esptouch_out_of_order_triplets_and_duplicates() {
        let bssid = [0xDE, 0xAD, 0xBE, 0xEF, 0x01, 0x02];
        let phone_ip = [10, 0, 0, 5];
        let mut frames = [0u16; 512];
        let count = encode_esptouch_v1(b"MeshAP", b"pass123", &bssid, phone_ip, 24, &mut frames)
            .unwrap();

        let num_triplets = (count - 4) / 3;
        let mut shuffled = [0u16; 512];
        shuffled[..4].copy_from_slice(&frames[..4]);
        for i in 0..num_triplets {
            let src = 4 + (num_triplets - 1 - i) * 3;
            let dst = 4 + i * 3;
            shuffled[dst..dst + 3].copy_from_slice(&frames[src..src + 3]);
        }

        let mut dec = EspTouchDecoder::new(5000);
        let mut decoded = None;
        for (t, &len) in shuffled[..count].iter().enumerate() {
            if let Some(creds) = dec.feed(len, (t as u64) * 3).unwrap() {
                decoded = Some(creds);
            }
        }
        let creds = decoded.expect("should reassemble out-of-order triplets");
        assert_eq!(creds.ssid(), b"MeshAP");
        assert_eq!(creds.password(), b"pass123");
    }

    #[test]
    fn esptouch_rejects_crc_mismatch_and_out_of_range() {
        let bssid = [1, 2, 3, 4, 5, 6];
        let mut frames = [0u16; 512];
        let count =
            encode_esptouch_v1(b"Test", b"1234", &bssid, [192, 0, 2, 1], 40, &mut frames).unwrap();

        // Corrupt a single datum nibble word.
        frames[4] ^= 0x0001;

        let mut dec = EspTouchDecoder::new(5000);
        let mut saw_crc = false;
        for (t, &len) in frames[..count].iter().enumerate() {
            if let Err(SmartConfigError::CrcMismatch) = dec.feed(len, t as u64) {
                saw_crc = true;
            }
        }
        assert!(saw_crc);

        // Reject out-of-range raw frame length before locking.
        let mut dec2 = EspTouchDecoder::new(5000);
        assert_eq!(dec2.feed(10, 0), Err(SmartConfigError::LengthOutOfRange));
    }

    #[test]
    fn esptouch_channel_lock_timeout() {
        let mut dec = EspTouchDecoder::new(100);
        assert_eq!(dec.feed(555, 0), Ok(None));
        assert_eq!(dec.feed(554, 120), Err(SmartConfigError::Timeout));
        assert_eq!(dec.state(), EspTouchState::TimedOut);
    }

    #[test]
    fn esptouch_ignores_off_protocol_noise_during_receiving() {
        let bssid = [0xAA, 0xBB, 0xCC, 0x11, 0x22, 0x33];
        let phone_ip = [192, 168, 4, 2];
        let base = 56u16;
        let mut frames = [0u16; 512];
        let count = encode_esptouch_v1(b"NoiseAP", b"secret", &bssid, phone_ip, base, &mut frames)
            .unwrap();

        let mut dec = EspTouchDecoder::new(5000);
        let mut decoded = None;
        for (t, &len) in frames[..count].iter().enumerate() {
            let now = (t as u64) * 4;
            if t == 6 {
                // Inject frames both below `base + ESPTOUCH_DATA_OFFSET` and above
                // `base + ESPTOUCH_MAX_WORD`; neither should abort pairing.
                assert_eq!(dec.feed(10, now), Ok(None));
                assert_eq!(dec.feed(base + 5, now), Ok(None));
                assert_eq!(dec.feed(base + ESPTOUCH_MAX_WORD + 50, now), Ok(None));
                assert_eq!(dec.state(), EspTouchState::Receiving);
            }
            if let Some(creds) = dec.feed(len, now).unwrap() {
                decoded = Some(creds);
            }
        }

        let creds = decoded.expect("noise must not abort pairing");
        assert_eq!(creds.ssid(), b"NoiseAP");
        assert_eq!(creds.password(), b"secret");
    }
}
