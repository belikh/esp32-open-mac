//! `rtl_tcp`-compatible server framing, even-pair-safe ring buffer, and streaming
//! 5-byte big-endian control command parser.
//!
//! Strictly `#![no_std]` compatible (`core` only) with zero heap allocation.

use crate::lo::{FREQ_MAX_MHZ, FREQ_MIN_MHZ, MAX_CORR_PPB};
use crate::{IqSample, SdrError, SdrRate};

/// Exact ASCII magic prefix of the 12-byte `rtl_tcp` dongle info header.
pub const RTL_TCP_MAGIC: [u8; 4] = *b"RTL0";
/// Length of the `rtl_tcp` handshake header in bytes.
pub const RTL_TCP_HEADER_LEN: usize = 12;
/// Length of one `rtl_tcp` control command frame in bytes (`1B opcode + 4B BE arg`).
pub const RTL_TCP_CMD_LEN: usize = 5;

/// Standard `rtl_tcp` tuner type identifiers.
pub const TUNER_UNKNOWN: u32 = 0;
pub const TUNER_E4000: u32 = 1;
pub const TUNER_FC0012: u32 = 2;
pub const TUNER_FC0013: u32 = 3;
pub const TUNER_FC2580: u32 = 4;
pub const TUNER_R820T: u32 = 5;
pub const TUNER_R828D: u32 = 6;

/// `rtl_tcp` command opcodes supported by this module.
pub const CMD_SET_FREQ: u8 = 0x01;
pub const CMD_SET_SAMPLE_RATE: u8 = 0x02;
pub const CMD_SET_GAIN_MODE: u8 = 0x03;
pub const CMD_SET_GAIN: u8 = 0x04;
pub const CMD_SET_FREQ_CORRECTION: u8 = 0x05;
pub const CMD_SET_AGC_MODE: u8 = 0x08;
pub const CMD_SET_GAIN_INDEX: u8 = 0x0D;

/// Minimum accepted sample rate (Hz), matching `16 MS/s / 1024` decimation.
pub const MIN_SAMPLE_RATE_HZ: u32 = 15_625;
/// Maximum accepted sample rate (Hz), matching native 80 MS/s dump engine.
pub const MAX_SAMPLE_RATE_HZ: u32 = 80_000_000;
/// Minimum accepted RF centre frequency (Hz).
pub const MIN_FREQ_HZ: u32 = FREQ_MIN_MHZ * 1_000_000;
/// Maximum RF centre frequency allowed by `lo` in Hz (`6_000_000_000`).
pub const MAX_FREQ_HZ_U64: u64 = (FREQ_MAX_MHZ as u64) * 1_000_000;
/// Maximum accepted RF centre frequency representable in the 32-bit `rtl_tcp` wire field.
pub const MAX_FREQ_HZ: u32 = if MAX_FREQ_HZ_U64 > u32::MAX as u64 {
    u32::MAX
} else {
    MAX_FREQ_HZ_U64 as u32
};
/// Maximum absolute crystal frequency correction in ppm derived from `lo::MAX_CORR_PPB`.
pub const MAX_CORR_PPM: i32 = MAX_CORR_PPB / 1_000;
/// Accepted manual gain bounds in tenths of a dB.
pub const MIN_GAIN_DTX: i32 = -200;
pub const MAX_GAIN_DTX: i32 = 1_000;

/// 12-byte big-endian `rtl_tcp` connection header (`"RTL0"`, tuner type, gain count).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RtlTcpHeader {
    pub tuner_type: u32,
    pub gain_count: u32,
}

impl Default for RtlTcpHeader {
    fn default() -> Self {
        Self {
            tuner_type: TUNER_R820T,
            gain_count: 29,
        }
    }
}

impl RtlTcpHeader {
    /// Construct a header with default `R820T` tuner type and specified gain count.
    #[inline]
    pub const fn new_r820t(gain_count: u32) -> Self {
        Self {
            tuner_type: TUNER_R820T,
            gain_count,
        }
    }

    /// Encode this header into a 12-byte big-endian wire buffer.
    #[inline]
    pub fn encode(&self, out: &mut [u8; RTL_TCP_HEADER_LEN]) {
        out[0..4].copy_from_slice(&RTL_TCP_MAGIC);
        out[4..8].copy_from_slice(&self.tuner_type.to_be_bytes());
        out[8..12].copy_from_slice(&self.gain_count.to_be_bytes());
    }

    /// Decode and validate a 12-byte big-endian `rtl_tcp` header.
    pub fn decode(bytes: &[u8]) -> Result<Self, SdrError> {
        if bytes.len() < RTL_TCP_HEADER_LEN {
            return Err(SdrError::ParseError);
        }
        if bytes[0..4] != RTL_TCP_MAGIC {
            return Err(SdrError::ParseError);
        }
        let tuner_type = u32::from_be_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
        let gain_count = u32::from_be_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        Ok(Self {
            tuner_type,
            gain_count,
        })
    }
}

/// Convert a signed 10-bit baseband component (`-512..=511`, clamped) into
/// `rtl_tcp` offset-binary `u8` (`0x80` = zero, `0x00` = `-512`, `0xFF` = `+511`).
#[inline]
pub const fn i10_to_offset_u8(val: i16) -> u8 {
    let clamped = if val < -512 {
        -512
    } else if val > 511 {
        511
    } else {
        val
    };
    let s8 = (clamped >> 2) as i8;
    (s8 as i16 + 128) as u8
}

/// Convert an `IqSample` into interleaved offset-binary `(I, Q)` `u8` bytes.
#[inline]
pub const fn iq_to_offset_u8(sample: IqSample) -> (u8, u8) {
    (i10_to_offset_u8(sample.i), i10_to_offset_u8(sample.q))
}

/// Encode `src` samples into interleaved offset-binary `u8` pairs in `dst`.
/// Never writes a partial pair; returns the number of bytes written (always even).
pub fn encode_iq_u8(src: &[IqSample], dst: &mut [u8]) -> usize {
    let max_pairs = dst.len() / 2;
    let count = if src.len() < max_pairs {
        src.len()
    } else {
        max_pairs
    };
    for (idx, &sample) in src[..count].iter().enumerate() {
        let (i_b, q_b) = iq_to_offset_u8(sample);
        dst[idx * 2] = i_b;
        dst[idx * 2 + 1] = q_b;
    }
    count * 2
}

/// Map an exact hardware dump-engine sample rate in Hz to `SdrRate`.
#[inline]
pub const fn exact_sdr_rate(rate_hz: u32) -> Option<SdrRate> {
    match rate_hz {
        80_000_000 => Some(SdrRate::Msps80),
        40_000_000 => Some(SdrRate::Msps40),
        16_000_000 => Some(SdrRate::Msps16),
        _ => None,
    }
}

/// Streaming telemetry counters maintained by [`IqStreamRing`] and command handling.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct StreamStats {
    pub pushed_bytes: u64,
    pub popped_bytes: u64,
    pub dropped_bytes: u64,
    pub drop_events: u64,
    pub high_watermark: usize,
    pub cmd_ok: u64,
    pub cmd_err: u64,
}

impl StreamStats {
    /// Record the outcome of one parsed `rtl_tcp` control command.
    #[inline]
    pub fn record_cmd(&mut self, result: &Result<RtlTcpCmd, SdrError>) {
        match result {
            Ok(RtlTcpCmd::Unknown { .. }) | Err(_) => {
                self.cmd_err = self.cmd_err.saturating_add(1);
            }
            Ok(_) => {
                self.cmd_ok = self.cmd_ok.saturating_add(1);
            }
        }
    }
}

/// Zero-allocation, drop-oldest ring buffer for interleaved `u8` `(I, Q)` pairs.
///
/// Both capacity and every index/drop/push/pop step are strictly rounded down to
/// even byte boundaries so an `(I, Q)` pair can never be split or swapped across
/// wrap-around or overflow.
pub struct IqStreamRing<'a> {
    buf: &'a mut [u8],
    cap: usize,
    head: usize,
    len: usize,
    dropped_since_poll: bool,
    stats: StreamStats,
}

impl<'a> IqStreamRing<'a> {
    /// Construct a ring buffer over caller-supplied storage.
    /// Odd trailing storage byte (if any) is left unused so `capacity()` is always even.
    /// Returns `Err(SdrError::InvalidArg)` when `buf.len() < 2`.
    pub fn new(buf: &'a mut [u8]) -> Result<Self, SdrError> {
        let cap = buf.len() & !1;
        if cap < 2 {
            return Err(SdrError::InvalidArg);
        }
        Ok(Self {
            buf,
            cap,
            head: 0,
            len: 0,
            dropped_since_poll: false,
            stats: StreamStats::default(),
        })
    }

    /// Usable even byte capacity.
    #[inline]
    pub const fn capacity(&self) -> usize {
        self.cap
    }

    /// Current buffered byte count (always even).
    #[inline]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Return `true` when no pairs are buffered.
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Return `true` when the ring is at full even capacity.
    #[inline]
    pub const fn is_full(&self) -> bool {
        self.len == self.cap
    }

    /// Return a snapshot of stream statistics.
    #[inline]
    pub const fn stats(&self) -> StreamStats {
        self.stats
    }

    /// Record a parsed command outcome into this ring's telemetry.
    #[inline]
    pub fn record_cmd(&mut self, result: &Result<RtlTcpCmd, SdrError>) {
        self.stats.record_cmd(result);
    }

    /// Read and clear whether any drop occurred since the previous poll.
    #[inline]
    pub fn take_dropped_flag(&mut self) -> bool {
        let flag = self.dropped_since_poll;
        self.dropped_since_poll = false;
        flag
    }

    /// Discard buffered bytes without resetting cumulative counters.
    pub fn clear(&mut self) {
        self.head = 0;
        self.len = 0;
    }

    /// Push one complete `(I, Q)` pair, dropping the oldest pair if full.
    pub fn push_pair(&mut self, i_byte: u8, q_byte: u8) {
        if self.len == self.cap {
            self.buf[self.head] = i_byte;
            self.buf[self.head + 1] = q_byte;
            self.head = (self.head + 2) % self.cap;
            self.stats.dropped_bytes = self.stats.dropped_bytes.saturating_add(2);
            self.stats.drop_events = self.stats.drop_events.saturating_add(1);
            self.dropped_since_poll = true;
        } else {
            let tail = (self.head + self.len) % self.cap;
            self.buf[tail] = i_byte;
            self.buf[tail + 1] = q_byte;
            self.len += 2;
            if self.len > self.stats.high_watermark {
                self.stats.high_watermark = self.len;
            }
        }
        self.stats.pushed_bytes = self.stats.pushed_bytes.saturating_add(2);
    }

    /// Push interleaved `(I, Q)` bytes with even-pair drop-oldest semantics.
    /// A trailing odd byte (if `src.len()` is odd) is ignored so pairs never split.
    /// Returns the number of accepted bytes (`src.len() & !1`), maintaining the
    /// invariant `pushed_bytes == popped_bytes + dropped_bytes + len`.
    pub fn push_bytes(&mut self, src: &[u8]) -> usize {
        let even_len = src.len() & !1;
        if even_len == 0 {
            return 0;
        }

        let mut drop_occurred = false;
        let mut idx = 0usize;
        // Fast-skip prefix when a single push exceeds the whole ring capacity.
        if even_len > self.cap {
            let skip_from_src = even_len - self.cap;
            let total_dropped = self.len + skip_from_src;
            self.stats.pushed_bytes = self.stats.pushed_bytes.saturating_add(even_len as u64);
            self.stats.dropped_bytes = self.stats.dropped_bytes.saturating_add(total_dropped as u64);
            self.stats.drop_events = self.stats.drop_events.saturating_add(1);
            self.dropped_since_poll = true;

            self.head = 0;
            self.len = self.cap;
            self.buf[..self.cap].copy_from_slice(&src[skip_from_src..even_len]);
            self.stats.high_watermark = self.cap;
            return even_len;
        }

        let overflow = (self.len + even_len).saturating_sub(self.cap);
        if overflow > 0 {
            self.head = (self.head + overflow) % self.cap;
            self.len -= overflow;
            self.stats.dropped_bytes = self.stats.dropped_bytes.saturating_add(overflow as u64);
            self.stats.drop_events = self.stats.drop_events.saturating_add(1);
            drop_occurred = true;
        }

        let tail = (self.head + self.len) % self.cap;
        let first = (self.cap - tail).min(even_len);
        self.buf[tail..tail + first].copy_from_slice(&src[..first]);
        idx += first;
        if idx < even_len {
            let rem = even_len - idx;
            self.buf[..rem].copy_from_slice(&src[idx..even_len]);
        }

        self.len += even_len;
        self.stats.pushed_bytes = self.stats.pushed_bytes.saturating_add(even_len as u64);
        if self.len > self.stats.high_watermark {
            self.stats.high_watermark = self.len;
        }
        if drop_occurred {
            self.dropped_since_poll = true;
        }
        even_len
    }

    /// Encode and push `IqSample` values as offset-binary `(I, Q)` pairs.
    /// Returns the number of samples pushed.
    pub fn push_iq(&mut self, samples: &[IqSample]) -> usize {
        for &s in samples {
            let (i_b, q_b) = iq_to_offset_u8(s);
            self.push_pair(i_b, q_b);
        }
        samples.len()
    }

    /// Pop one complete `(I, Q)` pair if available.
    #[inline]
    pub fn pop_pair(&mut self) -> Option<(u8, u8)> {
        if self.len < 2 {
            return None;
        }
        let i_b = self.buf[self.head];
        let q_b = self.buf[self.head + 1];
        self.head = (self.head + 2) % self.cap;
        self.len -= 2;
        self.stats.popped_bytes = self.stats.popped_bytes.saturating_add(2);
        Some((i_b, q_b))
    }

    /// Pop complete `(I, Q)` byte pairs into `dst`.
    /// Rounds the transfer down to an even byte count so pairs never split.
    /// Returns the number of bytes copied into `dst`.
    pub fn pop_bytes(&mut self, dst: &mut [u8]) -> usize {
        let max_even = dst.len() & !1;
        let to_copy = self.len.min(max_even);
        if to_copy == 0 {
            return 0;
        }

        let first = (self.cap - self.head).min(to_copy);
        dst[..first].copy_from_slice(&self.buf[self.head..self.head + first]);
        if first < to_copy {
            let rem = to_copy - first;
            dst[first..to_copy].copy_from_slice(&self.buf[..rem]);
        }

        self.head = (self.head + to_copy) % self.cap;
        self.len -= to_copy;
        self.stats.popped_bytes = self.stats.popped_bytes.saturating_add(to_copy as u64);
        to_copy
    }
}

/// Parsed 5-byte big-endian `rtl_tcp` control command.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RtlTcpCmd {
    /// Opcode `0x01`: set LO centre frequency in Hz.
    SetFreq { freq_hz: u32 },
    /// Opcode `0x02`: set sample rate in Hz.
    SetSampleRate { rate_hz: u32 },
    /// Opcode `0x03`: gain mode (`false` = auto, `true` = manual).
    SetGainMode { manual: bool },
    /// Opcode `0x04`: manual gain in tenths of a dB.
    SetGainTenthsDb { gain_dtx: i32 },
    /// Opcode `0x05`: crystal frequency correction in ppm.
    SetFreqCorrectionPpm { ppm: i32 },
    /// Opcode `0x08`: RTL digital AGC mode.
    SetAgcMode { enabled: bool },
    /// Opcode `0x0D`: direct tuner gain index.
    SetGainIndex { idx: u8 },
    /// Any unsupported opcode; preserved so the stream stays framed.
    Unknown { opcode: u8, arg: u32 },
}

/// Parse one complete 5-byte big-endian `rtl_tcp` command frame.
pub fn parse_cmd_frame(frame: &[u8; RTL_TCP_CMD_LEN]) -> Result<RtlTcpCmd, SdrError> {
    let opcode = frame[0];
    let arg = u32::from_be_bytes([frame[1], frame[2], frame[3], frame[4]]);
    match opcode {
        CMD_SET_FREQ => {
            if !(MIN_FREQ_HZ..=MAX_FREQ_HZ).contains(&arg) {
                return Err(SdrError::InvalidArg);
            }
            Ok(RtlTcpCmd::SetFreq { freq_hz: arg })
        }
        CMD_SET_SAMPLE_RATE => {
            if !(MIN_SAMPLE_RATE_HZ..=MAX_SAMPLE_RATE_HZ).contains(&arg) {
                return Err(SdrError::InvalidArg);
            }
            Ok(RtlTcpCmd::SetSampleRate { rate_hz: arg })
        }
        CMD_SET_GAIN_MODE => match arg {
            0 => Ok(RtlTcpCmd::SetGainMode { manual: false }),
            1 => Ok(RtlTcpCmd::SetGainMode { manual: true }),
            _ => Err(SdrError::InvalidArg),
        },
        CMD_SET_GAIN => {
            let gain_dtx = arg as i32;
            if !(MIN_GAIN_DTX..=MAX_GAIN_DTX).contains(&gain_dtx) {
                return Err(SdrError::InvalidArg);
            }
            Ok(RtlTcpCmd::SetGainTenthsDb { gain_dtx })
        }
        CMD_SET_FREQ_CORRECTION => {
            let ppm = arg as i32;
            if !(-MAX_CORR_PPM..=MAX_CORR_PPM).contains(&ppm) {
                return Err(SdrError::InvalidArg);
            }
            Ok(RtlTcpCmd::SetFreqCorrectionPpm { ppm })
        }
        CMD_SET_AGC_MODE => match arg {
            0 => Ok(RtlTcpCmd::SetAgcMode { enabled: false }),
            1 => Ok(RtlTcpCmd::SetAgcMode { enabled: true }),
            _ => Err(SdrError::InvalidArg),
        },
        CMD_SET_GAIN_INDEX => {
            if arg > u8::MAX as u32 {
                return Err(SdrError::InvalidArg);
            }
            Ok(RtlTcpCmd::SetGainIndex { idx: arg as u8 })
        }
        _ => Ok(RtlTcpCmd::Unknown { opcode, arg }),
    }
}

/// Encode an `RtlTcpCmd` into its 5-byte big-endian wire representation.
pub fn encode_cmd_frame(cmd: RtlTcpCmd, out: &mut [u8; RTL_TCP_CMD_LEN]) {
    let (opcode, arg) = match cmd {
        RtlTcpCmd::SetFreq { freq_hz } => (CMD_SET_FREQ, freq_hz),
        RtlTcpCmd::SetSampleRate { rate_hz } => (CMD_SET_SAMPLE_RATE, rate_hz),
        RtlTcpCmd::SetGainMode { manual } => (CMD_SET_GAIN_MODE, if manual { 1 } else { 0 }),
        RtlTcpCmd::SetGainTenthsDb { gain_dtx } => (CMD_SET_GAIN, gain_dtx as u32),
        RtlTcpCmd::SetFreqCorrectionPpm { ppm } => (CMD_SET_FREQ_CORRECTION, ppm as u32),
        RtlTcpCmd::SetAgcMode { enabled } => (CMD_SET_AGC_MODE, if enabled { 1 } else { 0 }),
        RtlTcpCmd::SetGainIndex { idx } => (CMD_SET_GAIN_INDEX, idx as u32),
        RtlTcpCmd::Unknown { opcode, arg } => (opcode, arg),
    };
    out[0] = opcode;
    out[1..5].copy_from_slice(&arg.to_be_bytes());
}

/// Stateful streaming parser for fragmented 5-byte big-endian `rtl_tcp` commands.
#[derive(Debug, Clone, Copy, Default)]
pub struct RtlTcpCmdParser {
    buf: [u8; RTL_TCP_CMD_LEN],
    filled: usize,
}

impl RtlTcpCmdParser {
    /// Construct an empty command parser.
    #[inline]
    pub const fn new() -> Self {
        Self {
            buf: [0u8; RTL_TCP_CMD_LEN],
            filled: 0,
        }
    }

    /// Number of partial command bytes currently buffered (`0..=4`).
    #[inline]
    pub const fn pending_len(&self) -> usize {
        self.filled
    }

    /// Discard any partial frame bytes.
    #[inline]
    pub fn reset(&mut self) {
        self.filled = 0;
    }

    /// Feed a single byte. Returns `Some(result)` whenever a 5-byte frame completes.
    #[inline]
    pub fn push_byte(&mut self, byte: u8) -> Option<Result<RtlTcpCmd, SdrError>> {
        self.buf[self.filled] = byte;
        self.filled += 1;
        if self.filled == RTL_TCP_CMD_LEN {
            let frame = self.buf;
            self.filled = 0;
            Some(parse_cmd_frame(&frame))
        } else {
            None
        }
    }

    /// Feed an arbitrary chunk of TCP bytes, invoking `on_cmd` for every completed frame.
    pub fn parse_chunk<F>(&mut self, chunk: &[u8], mut on_cmd: F)
    where
        F: FnMut(Result<RtlTcpCmd, SdrError>),
    {
        for &b in chunk {
            if let Some(res) = self.push_byte(b) {
                on_cmd(res);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn header_round_trip_and_bad_magic() {
        let hdr = RtlTcpHeader::new_r820t(29);
        let mut wire = [0u8; RTL_TCP_HEADER_LEN];
        hdr.encode(&mut wire);
        assert_eq!(&wire[0..4], b"RTL0");
        assert_eq!(&wire[4..8], &5u32.to_be_bytes());
        assert_eq!(&wire[8..12], &29u32.to_be_bytes());
        assert_eq!(RtlTcpHeader::decode(&wire), Ok(hdr));

        wire[3] = b'1';
        assert_eq!(RtlTcpHeader::decode(&wire), Err(SdrError::ParseError));
        assert_eq!(RtlTcpHeader::decode(&wire[..11]), Err(SdrError::ParseError));
    }

    #[test]
    fn offset_binary_saturation_extremes() {
        assert_eq!(i10_to_offset_u8(-600), 0x00);
        assert_eq!(i10_to_offset_u8(-512), 0x00);
        assert_eq!(i10_to_offset_u8(0), 0x80);
        assert_eq!(i10_to_offset_u8(511), 0xFF);
        assert_eq!(i10_to_offset_u8(700), 0xFF);

        let samples = [
            IqSample {
                i: -512,
                q: 511,
                gain: 10,
            },
            IqSample { i: 0, q: 0, gain: 0 },
        ];
        let mut out = [0u8; 5]; // Odd output buffer must leave trailing byte untouched.
        out[4] = 0xAA;
        assert_eq!(encode_iq_u8(&samples, &mut out), 4);
        assert_eq!(out, [0x00, 0xFF, 0x80, 0x80, 0xAA]);
    }

    #[test]
    fn ring_even_pair_safety_and_invariant() {
        let mut storage = [0u8; 9]; // Odd storage -> usable cap = 8 bytes (4 pairs).
        let mut ring = IqStreamRing::new(&mut storage).unwrap();
        assert_eq!(ring.capacity(), 8);

        // Odd-length push ignores trailing unpaired byte.
        assert_eq!(ring.push_bytes(&[10, 20, 30, 40, 99]), 4);
        assert_eq!(ring.len(), 4);

        // Fill to cap then push past wrap-around.
        assert_eq!(ring.push_bytes(&[50, 60, 70, 80, 90, 100]), 6);
        assert_eq!(ring.len(), 8);
        assert!(ring.take_dropped_flag());
        assert!(!ring.take_dropped_flag());

        let mut popped = [0u8; 5]; // Odd pop buffer only reads 4 bytes.
        assert_eq!(ring.pop_bytes(&mut popped), 4);
        assert_eq!(&popped[..4], &[30, 40, 50, 60]);
        assert_eq!(ring.len(), 4);

        // Push bigger than capacity drops oldest and keeps last cap bytes.
        assert_eq!(
            ring.push_bytes(&[1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12]),
            12
        );
        let mut all = [0u8; 8];
        assert_eq!(ring.pop_bytes(&mut all), 8);
        assert_eq!(all, [5, 6, 7, 8, 9, 10, 11, 12]);

        let st = ring.stats();
        assert_eq!(
            st.pushed_bytes,
            st.popped_bytes + st.dropped_bytes + ring.len() as u64
        );
        assert!(st.drop_events >= 2);
        assert_eq!(st.high_watermark, 8);
    }

    #[test]
    fn fragmented_cmd_parser_and_unknown_opcode_sync() {
        let cmds = [
            RtlTcpCmd::SetFreq {
                freq_hz: 2_437_000_000,
            },
            RtlTcpCmd::Unknown {
                opcode: 0xFF,
                arg: 0x1234_5678,
            },
            RtlTcpCmd::SetSampleRate {
                rate_hz: 16_000_000,
            },
            RtlTcpCmd::SetGainMode { manual: true },
            RtlTcpCmd::SetGainTenthsDb { gain_dtx: 320 },
            RtlTcpCmd::SetFreqCorrectionPpm { ppm: -12 },
            RtlTcpCmd::SetAgcMode { enabled: false },
            RtlTcpCmd::SetGainIndex { idx: 18 },
        ];

        let mut wire = [0u8; 5 * 8];
        for (i, &c) in cmds.iter().enumerate() {
            let slot: &mut [u8; 5] = (&mut wire[i * 5..(i + 1) * 5]).try_into().unwrap();
            encode_cmd_frame(c, slot);
        }

        // Feed 1 byte at a time.
        let mut parser = RtlTcpCmdParser::new();
        let mut decoded = std::vec::Vec::new();
        for &b in &wire {
            if let Some(res) = parser.push_byte(b) {
                decoded.push(res.unwrap());
            }
        }
        assert_eq!(parser.pending_len(), 0);
        assert_eq!(decoded.as_slice(), &cmds);

        // Out-of-range frequency and rate rejected without desync.
        let mut bad_freq = [0u8; 5];
        encode_cmd_frame(RtlTcpCmd::SetFreq { freq_hz: 50_000_000 }, &mut bad_freq);
        assert_eq!(parse_cmd_frame(&bad_freq), Err(SdrError::InvalidArg));

        let mut bad_rate = [0u8; 5];
        encode_cmd_frame(
            RtlTcpCmd::SetSampleRate {
                rate_hz: 120_000_000,
            },
            &mut bad_rate,
        );
        assert_eq!(parse_cmd_frame(&bad_rate), Err(SdrError::InvalidArg));

        let mut zero_rate = [0u8; 5];
        encode_cmd_frame(RtlTcpCmd::SetSampleRate { rate_hz: 0 }, &mut zero_rate);
        assert_eq!(parse_cmd_frame(&zero_rate), Err(SdrError::InvalidArg));
    }

    #[test]
    fn ring_rejects_tiny_buffer_and_handles_stats() {
        let mut tiny = [0u8; 1];
        assert!(IqStreamRing::new(&mut tiny).is_err());

        let mut storage = [0u8; 4];
        let mut ring = IqStreamRing::new(&mut storage).unwrap();
        ring.push_pair(1, 2);
        ring.push_pair(3, 4);
        ring.push_pair(5, 6);
        assert_eq!(ring.pop_pair(), Some((3, 4)));
        assert_eq!(ring.pop_pair(), Some((5, 6)));
        assert_eq!(ring.pop_pair(), None);
        let st = ring.stats();
        assert_eq!(st.pushed_bytes, 6);
        assert_eq!(st.popped_bytes, 4);
        assert_eq!(st.dropped_bytes, 2);
        assert_eq!(st.pushed_bytes, st.popped_bytes + st.dropped_bytes + ring.len() as u64);
    }
}
