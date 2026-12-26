//! Clean-room WeChat AirKiss length-encoded pairing decoder.
//!
//! Wire format overview (logical lengths before `base_offset` calibration):
//! - **Guide code**: 4 consecutive frames `[1, 2, 3, 4]`.
//! - **Magic code** (4 words, bits `[7:4]` = `0x0..=0x3`, bit 8 = `0`):
//!   - `0x00 | (total_len >> 4)`
//!   - `0x10 | (total_len & 0x0F)`
//!   - `0x20 | (ssid_crc8 >> 4)`
//!   - `0x30 | (ssid_crc8 & 0x0F)`
//! - **Prefix code** (4 words, bits `[7:4]` = `0x4..=0x7`, bit 8 = `0`):
//!   - `0x40 | (pwd_len >> 4)`
//!   - `0x50 | (pwd_len & 0x0F)`
//!   - `0x60 | (pwd_len_crc8 >> 4)`
//!   - `0x70 | (pwd_len_crc8 & 0x0F)`
//! - **Sequence chunks** (2 header words + 1..=4 data words per chunk):
//!   - Header 0: `0x0080 | (crc8(&[seq_index, d0..dk]) & 0x7F)`
//!   - Header 1: `0x0080 | (seq_index & 0x7F)`
//!   - Data bytes: `0x0100 | byte`
//! - **Payload layout**: `[password..., random_byte, ssid...]`.

use crate::crc::{crc8, crc8_update_byte};
use crate::ezconnect::{decode_relative_length, ChunkReassembler, LengthSequenceLock, LockStatus};
use crate::{Credentials, SmartConfigError, MAX_CREDENTIALS_PAYLOAD};

/// AirKiss guide code frame lengths.
pub const AIRKISS_GUIDE_CODE: [u16; 4] = [1, 2, 3, 4];
/// Relative deltas for the AirKiss guide code.
pub const AIRKISS_GUIDE_DELTAS: [i32; 4] = [0, 1, 2, 3];
/// Maximum logical 9-bit word before `base_offset` is added.
pub const AIRKISS_MAX_WORD: u16 = 0x01FF;
/// Number of payload bytes carried per AirKiss sequence chunk.
pub const AIRKISS_SEQ_BYTES: usize = 4;

/// Current state of [`AirKissDecoder`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AirKissState {
    /// Searching for the `[1, 2, 3, 4]` guide code.
    Searching,
    /// Locked onto the channel; receiving magic, prefix, and sequence words.
    Receiving,
    /// All bytes reassembled and CRC-8 verified.
    Complete,
    /// Channel lock or reassembly timed out.
    TimedOut,
}

/// Clean-room WeChat AirKiss pairing decoder.
#[derive(Clone, Debug)]
pub struct AirKissDecoder {
    lock: LengthSequenceLock<4>,
    state: AirKissState,
    timeout_ms: u64,
    last_activity_ms: Option<u64>,
    magic_nibbles: [Option<u8>; 4],
    prefix_nibbles: [Option<u8>; 4],
    total_len: Option<usize>,
    ssid_crc8: Option<u8>,
    pwd_len: Option<usize>,
    // Sequence chunk staging state.
    seq_hdr_0: Option<u8>,
    seq_index: Option<u8>,
    seq_data: [u8; AIRKISS_SEQ_BYTES],
    seq_data_len: usize,
    reassembler: ChunkReassembler<MAX_CREDENTIALS_PAYLOAD, 3>,
}

impl AirKissDecoder {
    /// Creates a new AirKiss decoder with the specified timeout in ms.
    pub const fn new(timeout_ms: u64) -> Self {
        Self {
            lock: LengthSequenceLock::new(
                AIRKISS_GUIDE_DELTAS,
                AIRKISS_GUIDE_CODE[0],
                timeout_ms,
                AIRKISS_GUIDE_CODE[0],
                1600,
            ),
            state: AirKissState::Searching,
            timeout_ms,
            last_activity_ms: None,
            magic_nibbles: [None; 4],
            prefix_nibbles: [None; 4],
            total_len: None,
            ssid_crc8: None,
            pwd_len: None,
            seq_hdr_0: None,
            seq_index: None,
            seq_data: [0; AIRKISS_SEQ_BYTES],
            seq_data_len: 0,
            reassembler: ChunkReassembler::new(),
        }
    }

    /// Resets the decoder to [`AirKissState::Searching`].
    pub fn reset(&mut self) {
        self.lock.reset();
        self.state = AirKissState::Searching;
        self.last_activity_ms = None;
        self.magic_nibbles = [None; 4];
        self.prefix_nibbles = [None; 4];
        self.total_len = None;
        self.ssid_crc8 = None;
        self.pwd_len = None;
        self.seq_hdr_0 = None;
        self.seq_index = None;
        self.seq_data = [0; AIRKISS_SEQ_BYTES];
        self.seq_data_len = 0;
        self.reassembler.reset();
    }

    /// Returns the current FSM state.
    #[inline]
    pub const fn state(&self) -> AirKissState {
        self.state
    }

    /// Returns the calibrated base header offset once channel lock succeeds.
    #[inline]
    pub const fn base_offset(&self) -> Option<u16> {
        self.lock.base_offset()
    }

    /// Feeds one observed 802.11 frame length (with timestamp `now_ms`).
    ///
    /// Returns `Ok(Some(credentials))` when magic, prefix, and all sequence
    /// chunks have been received and verified.
    pub fn feed(
        &mut self,
        raw_len: u16,
        now_ms: u64,
    ) -> Result<Option<Credentials>, SmartConfigError> {
        match self.state {
            AirKissState::Complete => return Ok(None),
            AirKissState::TimedOut => return Err(SmartConfigError::Timeout),
            AirKissState::Searching => {
                return match self.lock.feed(raw_len, now_ms)? {
                    LockStatus::Searching => Ok(None),
                    LockStatus::Locked { .. } => {
                        self.state = AirKissState::Receiving;
                        self.last_activity_ms = Some(now_ms);
                        Ok(None)
                    }
                    LockStatus::TimedOut => {
                        self.state = AirKissState::TimedOut;
                        Err(SmartConfigError::Timeout)
                    }
                };
            }
            AirKissState::Receiving => {}
        }

        if let Some(last) = self.last_activity_ms {
            if self.timeout_ms > 0 && now_ms.saturating_sub(last) >= self.timeout_ms {
                self.state = AirKissState::TimedOut;
                return Err(SmartConfigError::Timeout);
            }
        }
        self.last_activity_ms = Some(now_ms);

        let base = match self.lock.base_offset() {
            Some(b) => b,
            None => return Err(SmartConfigError::InvalidState),
        };

        let word = decode_relative_length(raw_len, base, AIRKISS_MAX_WORD)?;

        // Data byte word: bit 8 set (0x0100 | byte).
        if (word & 0x0100) != 0 {
            if self.seq_hdr_0.is_some() && self.seq_index.is_some() {
                if self.seq_data_len < AIRKISS_SEQ_BYTES {
                    self.seq_data[self.seq_data_len] = (word & 0xFF) as u8;
                    self.seq_data_len += 1;
                }
                if let Some(creds) = self.try_commit_seq_chunk()? {
                    return Ok(Some(creds));
                }
            }
            return Ok(None);
        }

        // Sequence header word: 0x0080..=0x00FF.
        if (word & 0x0080) != 0 {
            let val = (word & 0x7F) as u8;
            if self.seq_hdr_0.is_some() && self.seq_index.is_none() {
                self.seq_index = Some(val);
                self.seq_data_len = 0;
            } else {
                // Flush any partial trailing chunk if a new header starts.
                if let Some(creds) = self.try_commit_partial_chunk()? {
                    return Ok(Some(creds));
                }
                self.seq_hdr_0 = Some(val);
                self.seq_index = None;
                self.seq_data_len = 0;
            }
            return Ok(None);
        }

        // Magic code (0x00..=0x3F) or prefix code (0x40..=0x7F).
        let tag = ((word >> 4) & 0x07) as usize;
        let nibble = (word & 0x0F) as u8;
        if tag < 4 {
            self.magic_nibbles[tag] = Some(nibble);
            self.try_finish_magic()?;
        } else {
            self.prefix_nibbles[tag - 4] = Some(nibble);
            self.try_finish_prefix()?;
        }

        Ok(None)
    }

    fn try_finish_magic(&mut self) -> Result<(), SmartConfigError> {
        let [Some(t_hi), Some(t_lo), Some(c_hi), Some(c_lo)] = self.magic_nibbles else {
            return Ok(());
        };
        let total_len = usize::from((t_hi << 4) | t_lo);
        let ssid_crc = (c_hi << 4) | c_lo;
        if total_len == 0 || total_len > MAX_CREDENTIALS_PAYLOAD {
            self.magic_nibbles = [None; 4];
            return Err(SmartConfigError::LengthOutOfRange);
        }
        self.total_len = Some(total_len);
        self.ssid_crc8 = Some(ssid_crc);
        self.reassembler.set_expected_len(total_len)?;
        Ok(())
    }

    fn try_finish_prefix(&mut self) -> Result<(), SmartConfigError> {
        let [Some(p_hi), Some(p_lo), Some(c_hi), Some(c_lo)] = self.prefix_nibbles else {
            return Ok(());
        };
        let pwd_len = (p_hi << 4) | p_lo;
        let pwd_crc = (c_hi << 4) | c_lo;
        if crc8(&[pwd_len]) != pwd_crc {
            self.prefix_nibbles = [None; 4];
            return Err(SmartConfigError::CrcMismatch);
        }
        self.pwd_len = Some(usize::from(pwd_len));
        Ok(())
    }

    fn expected_chunk_len(&self, seq_index: usize) -> Option<usize> {
        let total = self.total_len?;
        let offset = seq_index.checked_mul(AIRKISS_SEQ_BYTES)?;
        if offset >= total {
            return None;
        }
        let rem = total - offset;
        Some(rem.min(AIRKISS_SEQ_BYTES))
    }

    fn try_commit_seq_chunk(&mut self) -> Result<Option<Credentials>, SmartConfigError> {
        let (Some(crc7), Some(seq_idx)) = (self.seq_hdr_0, self.seq_index) else {
            return Ok(None);
        };
        let expected_len = self
            .expected_chunk_len(usize::from(seq_idx))
            .unwrap_or(AIRKISS_SEQ_BYTES);
        if self.seq_data_len < expected_len {
            return Ok(None);
        }

        self.commit_chunk(crc7, seq_idx, expected_len)
    }

    fn try_commit_partial_chunk(&mut self) -> Result<Option<Credentials>, SmartConfigError> {
        let (Some(crc7), Some(seq_idx)) = (self.seq_hdr_0, self.seq_index) else {
            return Ok(None);
        };
        if self.seq_data_len == 0 {
            return Ok(None);
        }
        self.commit_chunk(crc7, seq_idx, self.seq_data_len)
    }

    fn commit_chunk(
        &mut self,
        crc7: u8,
        seq_idx: u8,
        len: usize,
    ) -> Result<Option<Credentials>, SmartConfigError> {
        self.seq_hdr_0 = None;
        self.seq_index = None;
        self.seq_data_len = 0;

        let data = self
            .seq_data
            .get(..len)
            .ok_or(SmartConfigError::LengthOutOfRange)?;

        let mut calc = crc8_update_byte(0x00, seq_idx);
        for &b in data {
            calc = crc8_update_byte(calc, b);
        }
        if (calc & 0x7F) != crc7 {
            return Err(SmartConfigError::CrcMismatch);
        }

        let base_idx = usize::from(seq_idx)
            .checked_mul(AIRKISS_SEQ_BYTES)
            .ok_or(SmartConfigError::LengthOutOfRange)?;
        for (i, &b) in data.iter().enumerate() {
            let _ = self.reassembler.insert_byte(base_idx + i, b)?;
        }

        self.try_finalize()
    }

    fn try_finalize(&mut self) -> Result<Option<Credentials>, SmartConfigError> {
        let (Some(total_len), Some(ssid_crc), Some(pwd_len)) =
            (self.total_len, self.ssid_crc8, self.pwd_len)
        else {
            return Ok(None);
        };

        let Some(payload) = self.reassembler.as_slice() else {
            return Ok(None);
        };

        if payload.len() != total_len {
            return Err(SmartConfigError::LengthOutOfRange);
        }

        // Payload layout: [password..., random (1 byte), ssid...].
        let random_idx = pwd_len;
        let ssid_start = pwd_len
            .checked_add(1)
            .ok_or(SmartConfigError::LengthOutOfRange)?;
        if ssid_start > total_len {
            return Err(SmartConfigError::LengthOutOfRange);
        }

        let pwd = payload
            .get(..random_idx)
            .ok_or(SmartConfigError::LengthOutOfRange)?;
        let random = payload
            .get(random_idx)
            .copied()
            .ok_or(SmartConfigError::LengthOutOfRange)?;
        let ssid = payload
            .get(ssid_start..total_len)
            .ok_or(SmartConfigError::LengthOutOfRange)?;

        if crc8(ssid) != ssid_crc {
            return Err(SmartConfigError::CrcMismatch);
        }

        let creds = Credentials::from_parts(ssid, pwd, None, None, Some(random))?;
        self.state = AirKissState::Complete;
        Ok(Some(creds))
    }
}

/// Encodes an AirKiss provisioning burst (guide, magic, prefix, and sequence chunks).
///
/// Writes raw frame lengths (with `base_offset` added) into `out` and returns
/// the number of frames written.
pub fn encode_airkiss(
    ssid: &[u8],
    password: &[u8],
    random: u8,
    base_offset: u16,
    out: &mut [u16],
) -> Result<usize, SmartConfigError> {
    let total_len = password
        .len()
        .checked_add(1)
        .and_then(|v| v.checked_add(ssid.len()))
        .ok_or(SmartConfigError::LengthOutOfRange)?;
    if total_len > MAX_CREDENTIALS_PAYLOAD || total_len > usize::from(u8::MAX) {
        return Err(SmartConfigError::LengthOutOfRange);
    }

    let num_chunks = total_len.div_ceil(AIRKISS_SEQ_BYTES);
    // 4 guide + 4 magic + 4 prefix + (2 header bytes per chunk + total_len data bytes)
    let needed = 12usize
        .checked_add(
            num_chunks
                .checked_mul(2)
                .ok_or(SmartConfigError::LengthOutOfRange)?,
        )
        .and_then(|v| v.checked_add(total_len))
        .ok_or(SmartConfigError::LengthOutOfRange)?;
    if out.len() < needed {
        return Err(SmartConfigError::BufferTooSmall);
    }

    let mut payload = [0u8; MAX_CREDENTIALS_PAYLOAD];
    payload[..password.len()].copy_from_slice(password);
    payload[password.len()] = random;
    payload[password.len() + 1..total_len].copy_from_slice(ssid);

    let mut pos = 0usize;
    let push = |out: &mut [u16], pos: &mut usize, word: u16| -> Result<(), SmartConfigError> {
        out[*pos] = base_offset
            .checked_add(word)
            .ok_or(SmartConfigError::LengthOutOfRange)?;
        *pos += 1;
        Ok(())
    };

    // Guide code.
    for &g in &AIRKISS_GUIDE_CODE {
        push(out, &mut pos, g)?;
    }

    // Magic code.
    let ssid_crc = crc8(ssid);
    let total_u8 = total_len as u8;
    push(out, &mut pos, u16::from(total_u8 >> 4))?;
    push(out, &mut pos, 0x10 | u16::from(total_u8 & 0x0F))?;
    push(out, &mut pos, 0x20 | u16::from(ssid_crc >> 4))?;
    push(out, &mut pos, 0x30 | u16::from(ssid_crc & 0x0F))?;

    // Prefix code.
    let pwd_len_u8 = password.len() as u8;
    let pwd_crc = crc8(&[pwd_len_u8]);
    push(out, &mut pos, 0x40 | u16::from(pwd_len_u8 >> 4))?;
    push(out, &mut pos, 0x50 | u16::from(pwd_len_u8 & 0x0F))?;
    push(out, &mut pos, 0x60 | u16::from(pwd_crc >> 4))?;
    push(out, &mut pos, 0x70 | u16::from(pwd_crc & 0x0F))?;

    // Sequence chunks.
    for seq_idx in 0..num_chunks {
        let start = seq_idx * AIRKISS_SEQ_BYTES;
        let end = (start + AIRKISS_SEQ_BYTES).min(total_len);
        let chunk = &payload[start..end];
        let idx_u8 = seq_idx as u8;

        let mut calc = crc8_update_byte(0x00, idx_u8);
        for &b in chunk {
            calc = crc8_update_byte(calc, b);
        }
        push(out, &mut pos, 0x0080 | u16::from(calc & 0x7F))?;
        push(out, &mut pos, 0x0080 | u16::from(idx_u8 & 0x7F))?;
        for &b in chunk {
            push(out, &mut pos, 0x0100 | u16::from(b))?;
        }
    }

    Ok(pos)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn airkiss_roundtrip_with_random_byte() {
        let mut frames = [0u16; 256];
        let count = encode_airkiss(b"WeChatNet", b"mysecretpw", 0x5A, 48, &mut frames).unwrap();

        let mut dec = AirKissDecoder::new(5000);
        let mut decoded = None;
        for (t, &len) in frames[..count].iter().enumerate() {
            if let Some(creds) = dec.feed(len, (t as u64) * 5).unwrap() {
                decoded = Some(creds);
            }
        }

        let creds = decoded.expect("should decode AirKiss credentials");
        assert_eq!(creds.ssid(), b"WeChatNet");
        assert_eq!(creds.password(), b"mysecretpw");
        assert_eq!(creds.random_byte(), Some(0x5A));
        assert_eq!(dec.base_offset(), Some(48));
        assert_eq!(dec.state(), AirKissState::Complete);
    }

    #[test]
    fn airkiss_out_of_order_chunks() {
        let mut frames = [0u16; 256];
        let count = encode_airkiss(b"Office5G", b"pw987654321", 0x33, 20, &mut frames).unwrap();

        // Feed guide + magic + prefix, then replay sequence chunks in reverse order.
        let mut dec = AirKissDecoder::new(5000);
        for (t, &len) in frames[..12].iter().enumerate() {
            assert_eq!(dec.feed(len, t as u64).unwrap(), None);
        }

        // Split remaining frames into chunk slices starting at header pairs.
        let seq_frames = &frames[12..count];
        let mut chunks: std::vec::Vec<&[u16]> = std::vec::Vec::new();
        let mut i = 0;
        while i < seq_frames.len() {
            let mut j = i + 2;
            while j < seq_frames.len() && (seq_frames[j] - 20) >= 0x0100 {
                j += 1;
            }
            chunks.push(&seq_frames[i..j]);
            i = j;
        }

        let mut decoded = None;
        let mut t = 20u64;
        for chunk in chunks.into_iter().rev() {
            for &len in chunk {
                if let Some(creds) = dec.feed(len, t).unwrap() {
                    decoded = Some(creds);
                }
                t += 2;
            }
        }

        let creds = decoded.expect("should reassemble out-of-order AirKiss chunks");
        assert_eq!(creds.ssid(), b"Office5G");
        assert_eq!(creds.password(), b"pw987654321");
        assert_eq!(creds.random_byte(), Some(0x33));
    }

    #[test]
    fn airkiss_rejects_bad_prefix_and_seq_crc() {
        let mut frames = [0u16; 256];
        let count = encode_airkiss(b"Net", b"abcd", 0x7F, 30, &mut frames).unwrap();

        // Corrupt prefix code CRC nibble (frame index 11).
        let mut bad_prefix = frames;
        bad_prefix[11] ^= 0x0001;
        let mut dec = AirKissDecoder::new(5000);
        let mut saw_err = false;
        for (t, &len) in bad_prefix[..12].iter().enumerate() {
            if let Err(SmartConfigError::CrcMismatch) = dec.feed(len, t as u64) {
                saw_err = true;
            }
        }
        assert!(saw_err);

        // Corrupt a sequence data byte.
        let mut bad_seq = frames;
        bad_seq[15] ^= 0x0001;
        let mut dec2 = AirKissDecoder::new(5000);
        let mut saw_seq_err = false;
        for (t, &len) in bad_seq[..count].iter().enumerate() {
            if let Err(SmartConfigError::CrcMismatch) = dec2.feed(len, t as u64) {
                saw_seq_err = true;
            }
        }
        assert!(saw_seq_err);
    }

    #[test]
    fn airkiss_timeout_and_out_of_range_length() {
        let mut dec = AirKissDecoder::new(80);
        assert_eq!(dec.feed(101, 0), Ok(None));
        assert_eq!(dec.feed(102, 100), Err(SmartConfigError::Timeout));
        assert_eq!(dec.state(), AirKissState::TimedOut);

        let mut dec2 = AirKissDecoder::new(5000);
        assert_eq!(dec2.feed(0, 0), Err(SmartConfigError::LengthOutOfRange));
        assert_eq!(dec2.feed(2000, 1), Err(SmartConfigError::LengthOutOfRange));
    }
}
