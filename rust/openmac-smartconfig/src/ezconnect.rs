//! Generic Tuya EZ-Connect-style length-sequence lock and decode helpers.
//!
//! Provides reusable `no_std` building blocks for length-encoded 802.11
//! pairing protocols:
//! - [`LengthSequenceLock`]: detects a known relative delta pattern to lock
//!   onto a sender's channel and calibrate the constant header `base_offset`.
//! - [`decode_relative_length`]: bounds-checked offset subtraction.
//! - [`ChunkReassembler`]: fixed-capacity, out-of-order byte chunk reassembler
//!   with duplicate suppression and expiry tracking.
//! - [`EzConnectDecoder`]: compact length-sequence decoder combining guide
//!   lock, header validation (total length + CRC-8), and chunked reassembly.

use crate::crc::{crc8, crc8_update_byte};
use crate::{Credentials, SmartConfigError, MAX_CREDENTIALS_PAYLOAD};

/// Result returned when feeding a frame length into [`LengthSequenceLock`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LockStatus {
    /// Still searching for the configured delta pattern.
    Searching,
    /// Pattern matched; contains the calibrated base offset (subtracted from
    /// future raw frame lengths).
    Locked { base_offset: u16 },
    /// Lock attempt timed out before matching the pattern.
    TimedOut,
}

/// Sliding-window relative delta detector for channel locking.
///
/// Tracks the last `N` observed frame lengths and matches consecutive
/// differences against `expected_deltas`. When matched, the base offset is
/// computed as `window[0] - anchor_value`, allowing callers to absorb arbitrary
/// 802.11/LLC/UDP header overhead.
#[derive(Clone, Debug)]
pub struct LengthSequenceLock<const N: usize> {
    expected_deltas: [i32; N],
    anchor_value: u16,
    window: [u16; N],
    count: usize,
    start_ms: Option<u64>,
    timeout_ms: u64,
    locked_offset: Option<u16>,
    min_raw_len: u16,
    max_raw_len: u16,
}

impl<const N: usize> LengthSequenceLock<N> {
    /// Creates a new detector matching `expected_deltas` (where
    /// `expected_deltas[i]` is the difference from the first guide frame
    /// `frame[i] - frame[0]`, so `expected_deltas[0]` is normally `0`).
    ///
    /// `anchor_value` is the logical protocol value of the first guide frame
    /// (for example `515` for ESPTouch v1 or `1` for AirKiss).
    pub const fn new(
        expected_deltas: [i32; N],
        anchor_value: u16,
        timeout_ms: u64,
        min_raw_len: u16,
        max_raw_len: u16,
    ) -> Self {
        Self {
            expected_deltas,
            anchor_value,
            window: [0; N],
            count: 0,
            start_ms: None,
            timeout_ms,
            locked_offset: None,
            min_raw_len,
            max_raw_len,
        }
    }

    /// Resets the detector to its initial unlocked state.
    pub fn reset(&mut self) {
        self.window = [0; N];
        self.count = 0;
        self.start_ms = None;
        self.locked_offset = None;
    }

    /// Returns the calibrated base offset if currently locked.
    #[inline]
    pub const fn base_offset(&self) -> Option<u16> {
        self.locked_offset
    }

    /// Feeds an observed 802.11 frame length (with timestamp `now_ms`).
    pub fn feed(&mut self, raw_len: u16, now_ms: u64) -> Result<LockStatus, SmartConfigError> {
        if let Some(offset) = self.locked_offset {
            return Ok(LockStatus::Locked {
                base_offset: offset,
            });
        }

        if raw_len < self.min_raw_len || raw_len > self.max_raw_len {
            return Err(SmartConfigError::LengthOutOfRange);
        }

        let start = match self.start_ms {
            Some(t) => t,
            None => {
                self.start_ms = Some(now_ms);
                now_ms
            }
        };

        if self.timeout_ms > 0 && now_ms.saturating_sub(start) >= self.timeout_ms {
            self.reset();
            return Ok(LockStatus::TimedOut);
        }

        if N == 0 {
            return Err(SmartConfigError::InvalidState);
        }

        if self.count < N {
            self.window[self.count] = raw_len;
            self.count += 1;
        } else {
            self.window.rotate_left(1);
            self.window[N - 1] = raw_len;
        }

        if self.count < N {
            return Ok(LockStatus::Searching);
        }

        let first = i32::from(self.window[0]);
        for i in 0..N {
            let delta = i32::from(self.window[i]) - first;
            if delta != self.expected_deltas[i] {
                return Ok(LockStatus::Searching);
            }
        }

        let base_offset = match self.window[0].checked_sub(self.anchor_value) {
            Some(offset) => offset,
            None => return Ok(LockStatus::Searching),
        };

        self.locked_offset = Some(base_offset);
        Ok(LockStatus::Locked { base_offset })
    }
}

/// Safely subtracts `base_offset` from `raw_len` and verifies the result does
/// not exceed `max_val`.
#[inline]
pub const fn decode_relative_length(
    raw_len: u16,
    base_offset: u16,
    max_val: u16,
) -> Result<u16, SmartConfigError> {
    let value = match raw_len.checked_sub(base_offset) {
        Some(v) => v,
        None => return Err(SmartConfigError::LengthOutOfRange),
    };
    if value > max_val {
        return Err(SmartConfigError::LengthOutOfRange);
    }
    Ok(value)
}

/// Fixed-capacity byte reassembler supporting out-of-order writes and
/// duplicate suppression.
///
/// Tracks received byte positions using a compact bitset of `WORDS` 64-bit
/// words (covering up to `WORDS * 64` bytes).
#[derive(Clone, Debug)]
pub struct ChunkReassembler<const MAX_LEN: usize, const WORDS: usize> {
    buf: [u8; MAX_LEN],
    received: [u64; WORDS],
    expected_len: Option<usize>,
    unique_count: usize,
}

impl<const MAX_LEN: usize, const WORDS: usize> Default for ChunkReassembler<MAX_LEN, WORDS> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const MAX_LEN: usize, const WORDS: usize> ChunkReassembler<MAX_LEN, WORDS> {
    /// Creates an empty reassembler.
    pub const fn new() -> Self {
        Self {
            buf: [0; MAX_LEN],
            received: [0; WORDS],
            expected_len: None,
            unique_count: 0,
        }
    }

    /// Resets the buffer and clears all received markers.
    pub fn reset(&mut self) {
        self.buf = [0; MAX_LEN];
        self.received = [0; WORDS];
        self.expected_len = None;
        self.unique_count = 0;
    }

    /// Sets the expected total payload length.
    ///
    /// Fails if `len` exceeds `MAX_LEN` or the bitset capacity `WORDS * 64`.
    pub fn set_expected_len(&mut self, len: usize) -> Result<(), SmartConfigError> {
        if len > MAX_LEN || len > WORDS.saturating_mul(64) {
            return Err(SmartConfigError::LengthOutOfRange);
        }
        self.expected_len = Some(len);
        Ok(())
    }

    /// Returns the expected length if set.
    #[inline]
    pub const fn expected_len(&self) -> Option<usize> {
        self.expected_len
    }

    /// Returns how many unique valid bytes have been stored so far.
    #[inline]
    pub const fn received_count(&self) -> usize {
        self.unique_count
    }

    /// Returns `true` if `index` has already been written.
    #[inline]
    pub fn has_byte(&self, index: usize) -> bool {
        let word = index / 64;
        let bit = index % 64;
        if word >= WORDS {
            return false;
        }
        (self.received[word] & (1u64 << bit)) != 0
    }

    /// Stores a single byte at `index` if within bounds.
    ///
    /// Returns `Ok(true)` if the byte was newly inserted, `Ok(false)` if it
    /// was already present.
    pub fn insert_byte(&mut self, index: usize, value: u8) -> Result<bool, SmartConfigError> {
        let limit = self.expected_len.unwrap_or(MAX_LEN);
        if index >= limit || index >= MAX_LEN || index >= WORDS.saturating_mul(64) {
            return Err(SmartConfigError::LengthOutOfRange);
        }
        let word = index / 64;
        let bit = index % 64;
        let mask = 1u64 << bit;
        if (self.received[word] & mask) != 0 {
            return Ok(false);
        }
        self.buf[index] = value;
        self.received[word] |= mask;
        self.unique_count += 1;
        Ok(true)
    }

    /// Returns `true` when `expected_len` is set and every byte in
    /// `0..expected_len` has been received.
    #[inline]
    pub fn is_complete(&self) -> bool {
        match self.expected_len {
            Some(expected) => self.unique_count == expected,
            None => false,
        }
    }

    /// Returns the reassembled slice when complete, or `None` otherwise.
    #[inline]
    pub fn as_slice(&self) -> Option<&[u8]> {
        if !self.is_complete() {
            return None;
        }
        let len = self.expected_len?;
        self.buf.get(..len)
    }
}

/// Default Tuya EZ-Connect-style guide code deltas (`[1, 3, 6, 10]`).
pub const EZCONNECT_GUIDE_DELTAS: [i32; 4] = [0, 2, 5, 9];
/// Default anchor value of the first EZ-Connect guide frame.
pub const EZCONNECT_GUIDE_ANCHOR: u16 = 1;
/// Tag bit offset distinguishing header words from data words.
pub const EZCONNECT_HEADER_TAG: u16 = 0x0080;
/// Tag bit offset distinguishing indexed data words (`0x0100 | (index << 0)`).
pub const EZCONNECT_DATA_BASE: u16 = 0x0100;
/// Base offset added to length-encoded EZ-Connect payload frames.
pub const EZCONNECT_MIN_PAYLOAD: usize = 3; // [total_len, pwd_len, crc8]

/// Current state of [`EzConnectDecoder`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EzConnectState {
    /// Searching for the guide-code length sequence.
    Searching,
    /// Locked onto the sender; accumulating length-encoded bytes.
    Receiving,
    /// All bytes received and verified.
    Complete,
    /// Channel lock or reassembly timed out.
    TimedOut,
}

/// Generic Tuya EZ-Connect-style length-sequence pairing decoder.
///
/// Wire format (relative to the calibrated `base_offset`):
/// - Guide code: 4 frames with logical lengths `[1, 3, 6, 10]`.
/// - Each payload byte at `index` is sent as a 3-word triplet:
///   1. `0x0080 | (crc8(&[index, byte]) & 0x7F)` (header/CRC7)
///   2. `0x0100 | index` (sequence index)
///   3. `0x0200 | byte` (data byte)
/// - Payload bytes: `[total_len, pwd_len, body_crc8, password..., ssid...]`,
///   where `body_crc8 = crc8(&[pwd_len, password..., ssid...])` and
///   `total_len = 3 + pwd_len + ssid_len`.
#[derive(Clone, Debug)]
pub struct EzConnectDecoder {
    lock: LengthSequenceLock<4>,
    state: EzConnectState,
    timeout_ms: u64,
    last_activity_ms: Option<u64>,
    pending_crc7: Option<u8>,
    pending_index: Option<u8>,
    reassembler: ChunkReassembler<MAX_CREDENTIALS_PAYLOAD, 3>,
}

impl EzConnectDecoder {
    /// Creates a new decoder with the given channel-lock / receive timeout.
    pub const fn new(timeout_ms: u64) -> Self {
        Self {
            lock: LengthSequenceLock::new(
                EZCONNECT_GUIDE_DELTAS,
                EZCONNECT_GUIDE_ANCHOR,
                timeout_ms,
                1,
                1600,
            ),
            state: EzConnectState::Searching,
            timeout_ms,
            last_activity_ms: None,
            pending_crc7: None,
            pending_index: None,
            reassembler: ChunkReassembler::new(),
        }
    }

    /// Resets the decoder to [`EzConnectState::Searching`].
    pub fn reset(&mut self) {
        self.lock.reset();
        self.state = EzConnectState::Searching;
        self.last_activity_ms = None;
        self.pending_crc7 = None;
        self.pending_index = None;
        self.reassembler.reset();
    }

    /// Returns the current FSM state.
    #[inline]
    pub const fn state(&self) -> EzConnectState {
        self.state
    }

    /// Returns the calibrated base offset once locked.
    #[inline]
    pub const fn base_offset(&self) -> Option<u16> {
        self.lock.base_offset()
    }

    /// Feeds one observed frame length with timestamp `now_ms`.
    ///
    /// Returns `Ok(Some(credentials))` when all payload bytes pass CRC-8
    /// verification and credential extraction succeeds.
    pub fn feed(
        &mut self,
        raw_len: u16,
        now_ms: u64,
    ) -> Result<Option<Credentials>, SmartConfigError> {
        match self.state {
            EzConnectState::Complete => return Ok(None),
            EzConnectState::TimedOut => return Err(SmartConfigError::Timeout),
            EzConnectState::Searching => {
                return match self.lock.feed(raw_len, now_ms)? {
                    LockStatus::Searching => Ok(None),
                    LockStatus::Locked { .. } => {
                        self.state = EzConnectState::Receiving;
                        self.last_activity_ms = Some(now_ms);
                        Ok(None)
                    }
                    LockStatus::TimedOut => {
                        self.state = EzConnectState::TimedOut;
                        Err(SmartConfigError::Timeout)
                    }
                };
            }
            EzConnectState::Receiving => {}
        }

        if let Some(last) = self.last_activity_ms {
            if self.timeout_ms > 0 && now_ms.saturating_sub(last) >= self.timeout_ms {
                self.state = EzConnectState::TimedOut;
                return Err(SmartConfigError::Timeout);
            }
        }
        self.last_activity_ms = Some(now_ms);

        let base = match self.lock.base_offset() {
            Some(b) => b,
            None => return Err(SmartConfigError::InvalidState),
        };

        let word = decode_relative_length(raw_len, base, 0x02FF)?;

        if (0x0080..=0x00FF).contains(&word) {
            self.pending_crc7 = Some((word & 0x7F) as u8);
            self.pending_index = None;
            return Ok(None);
        }

        if (0x0100..=0x01FF).contains(&word) {
            if self.pending_crc7.is_some() {
                self.pending_index = Some((word & 0xFF) as u8);
            }
            return Ok(None);
        }

        if (0x0200..=0x02FF).contains(&word) {
            let (crc7, index) = match (self.pending_crc7.take(), self.pending_index.take()) {
                (Some(c), Some(i)) => (c, i),
                _ => return Ok(None),
            };
            let byte = (word & 0xFF) as u8;
            let expected_crc7 = crc8(&[index, byte]) & 0x7F;
            if crc7 != expected_crc7 {
                return Err(SmartConfigError::CrcMismatch);
            }

            if index == 0 {
                let total_len = usize::from(byte);
                if !(EZCONNECT_MIN_PAYLOAD..=MAX_CREDENTIALS_PAYLOAD).contains(&total_len) {
                    return Err(SmartConfigError::LengthOutOfRange);
                }
                self.reassembler.set_expected_len(total_len)?;
            }

            let _ = self.reassembler.insert_byte(usize::from(index), byte)?;

            if let Some(payload) = self.reassembler.as_slice() {
                let creds = parse_ezconnect_payload(payload)?;
                self.state = EzConnectState::Complete;
                return Ok(Some(creds));
            }
            return Ok(None);
        }

        Err(SmartConfigError::LengthOutOfRange)
    }
}

fn parse_ezconnect_payload(payload: &[u8]) -> Result<Credentials, SmartConfigError> {
    if payload.len() < EZCONNECT_MIN_PAYLOAD {
        return Err(SmartConfigError::LengthOutOfRange);
    }
    let total_len = usize::from(payload[0]);
    let pwd_len = usize::from(payload[1]);
    let body_crc = payload[2];

    if total_len != payload.len() {
        return Err(SmartConfigError::LengthOutOfRange);
    }
    let body = payload
        .get(EZCONNECT_MIN_PAYLOAD..)
        .ok_or(SmartConfigError::LengthOutOfRange)?;
    if pwd_len > body.len() {
        return Err(SmartConfigError::LengthOutOfRange);
    }

    let mut calc = crc8_update_byte(0x00, payload[1]);
    for &b in body {
        calc = crc8_update_byte(calc, b);
    }
    if calc != body_crc {
        return Err(SmartConfigError::CrcMismatch);
    }

    let pwd = body
        .get(..pwd_len)
        .ok_or(SmartConfigError::LengthOutOfRange)?;
    let ssid = body
        .get(pwd_len..)
        .ok_or(SmartConfigError::LengthOutOfRange)?;

    Credentials::from_parts(ssid, pwd, None, None, None)
}

/// Encodes an SSID/password pair into EZ-Connect length-encoded frames.
///
/// Writes raw frame lengths (with `base_offset` added) into `out` and returns
/// the number of frames written.
pub fn encode_ezconnect(
    ssid: &[u8],
    password: &[u8],
    base_offset: u16,
    out: &mut [u16],
) -> Result<usize, SmartConfigError> {
    let total_len = EZCONNECT_MIN_PAYLOAD
        .checked_add(password.len())
        .and_then(|v| v.checked_add(ssid.len()))
        .ok_or(SmartConfigError::LengthOutOfRange)?;
    if total_len > MAX_CREDENTIALS_PAYLOAD || total_len > usize::from(u8::MAX) {
        return Err(SmartConfigError::LengthOutOfRange);
    }

    let needed = 4usize
        .checked_add(total_len.checked_mul(3).ok_or(SmartConfigError::LengthOutOfRange)?)
        .ok_or(SmartConfigError::LengthOutOfRange)?;
    if out.len() < needed {
        return Err(SmartConfigError::BufferTooSmall);
    }

    let mut payload = [0u8; MAX_CREDENTIALS_PAYLOAD];
    payload[0] = total_len as u8;
    payload[1] = password.len() as u8;

    let mut calc = crc8_update_byte(0x00, payload[1]);
    for (i, &b) in password.iter().enumerate() {
        payload[EZCONNECT_MIN_PAYLOAD + i] = b;
        calc = crc8_update_byte(calc, b);
    }
    let ssid_start = EZCONNECT_MIN_PAYLOAD + password.len();
    for (i, &b) in ssid.iter().enumerate() {
        payload[ssid_start + i] = b;
        calc = crc8_update_byte(calc, b);
    }
    payload[2] = calc;

    let mut pos = 0usize;
    for &delta in &EZCONNECT_GUIDE_DELTAS {
        let logical = (i32::from(EZCONNECT_GUIDE_ANCHOR) + delta) as u16;
        out[pos] = base_offset
            .checked_add(logical)
            .ok_or(SmartConfigError::LengthOutOfRange)?;
        pos += 1;
    }

    for (index, &byte) in payload.iter().take(total_len).enumerate() {
        let idx = index as u8;
        let crc7 = crc8(&[idx, byte]) & 0x7F;
        out[pos] = base_offset
            .checked_add(EZCONNECT_HEADER_TAG | u16::from(crc7))
            .ok_or(SmartConfigError::LengthOutOfRange)?;
        out[pos + 1] = base_offset
            .checked_add(EZCONNECT_DATA_BASE | u16::from(idx))
            .ok_or(SmartConfigError::LengthOutOfRange)?;
        out[pos + 2] = base_offset
            .checked_add(0x0200 | u16::from(byte))
            .ok_or(SmartConfigError::LengthOutOfRange)?;
        pos += 3;
    }

    Ok(pos)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn length_sequence_lock_detects_offset_and_timeout() {
        let mut lock = LengthSequenceLock::new([0, 1, 2, 3], 1, 100, 1, 1600);
        assert_eq!(lock.feed(100, 0).unwrap(), LockStatus::Searching);
        assert_eq!(lock.feed(41, 10).unwrap(), LockStatus::Searching);
        assert_eq!(lock.feed(42, 20).unwrap(), LockStatus::Searching);
        assert_eq!(lock.feed(43, 30).unwrap(), LockStatus::Searching);
        assert_eq!(
            lock.feed(44, 40).unwrap(),
            LockStatus::Locked { base_offset: 40 }
        );

        lock.reset();
        assert_eq!(lock.feed(10, 0).unwrap(), LockStatus::Searching);
        assert_eq!(lock.feed(11, 150).unwrap(), LockStatus::TimedOut);
    }

    #[test]
    fn ezconnect_roundtrip_and_out_of_order() {
        let mut frames = [0u16; 256];
        let count = encode_ezconnect(b"HomeNet", b"hunter2!", 64, &mut frames).unwrap();

        // Reverse the 3-word payload triplets to verify out-of-order reassembly.
        let mut reordered = [0u16; 256];
        reordered[..4].copy_from_slice(&frames[..4]);
        let payload_len = (count - 4) / 3;
        for i in 0..payload_len {
            let src = 4 + (payload_len - 1 - i) * 3;
            let dst = 4 + i * 3;
            reordered[dst..dst + 3].copy_from_slice(&frames[src..src + 3]);
        }

        let mut dec = EzConnectDecoder::new(5000);
        let mut result = None;
        for (t, &len) in reordered[..count].iter().enumerate() {
            if let Some(creds) = dec.feed(len, (t as u64) * 5).unwrap() {
                result = Some(creds);
            }
        }
        let creds = result.expect("should decode credentials");
        assert_eq!(creds.ssid(), b"HomeNet");
        assert_eq!(creds.password(), b"hunter2!");
        assert_eq!(dec.state(), EzConnectState::Complete);
    }

    #[test]
    fn ezconnect_rejects_crc_error_and_timeout() {
        let mut frames = [0u16; 256];
        let count = encode_ezconnect(b"Lab", b"secret", 32, &mut frames).unwrap();
        // Corrupt a data byte word.
        frames[6] ^= 0x0001;

        let mut dec = EzConnectDecoder::new(100);
        let mut saw_crc_err = false;
        for (t, &len) in frames[..count].iter().enumerate() {
            if let Err(SmartConfigError::CrcMismatch) = dec.feed(len, (t as u64) * 2) {
                saw_crc_err = true;
            }
        }
        assert!(saw_crc_err);

        // Trigger timeout during receive.
        let mut dec2 = EzConnectDecoder::new(50);
        for (t, &len) in frames[..4].iter().enumerate() {
            let _ = dec2.feed(len, t as u64);
        }
        assert_eq!(dec2.state(), EzConnectState::Receiving);
        assert_eq!(dec2.feed(frames[4], 200), Err(SmartConfigError::Timeout));
    }
}
