//! Clean-room `esp-sdr`-compatible ASCII command parser and binary frame encoders
//! (`IQS1`, `CAP16`, `CAP20`) with IEEE/zlib CRC32 integrity protection.
//!
//! Strictly `#![no_std]` compatible (`core` only) with zero heap allocation.

use crate::dsp::{bytes_per_packed_sample, crc32_ieee, default_iqs_shift, is_valid_decimation, is_valid_fft_size};
use crate::{IqSample, SdrError, SdrRate};

/// Exact ASCII magic prefix of an `IQS1` continuous-stream frame header.
pub const IQS1_MAGIC: [u8; 4] = *b"IQS1";
/// Fixed `IQS1` little-endian header length in bytes.
pub const IQS1_HEADER_LEN: usize = 24;
/// Trailing IEEE CRC32 length in bytes.
pub const IQS1_TRAILER_LEN: usize = 4;
/// Maximum interleaved payload length carried in one `IQS1` frame.
pub const IQS1_MAX_PAYLOAD_LEN: usize = 1024;
/// Maximum complete `IQS1` wire frame size (header + payload + CRC32).
pub const IQS1_MAX_FRAME_LEN: usize = IQS1_HEADER_LEN + IQS1_MAX_PAYLOAD_LEN + IQS1_TRAILER_LEN;

/// `IQS1` flag bit 0: discontinuity/gap occurred before this frame.
pub const IQS1_FLAG_GAP: u8 = 1 << 0;
/// `IQS1` flag bit 1: one or more output frames were dropped before this frame.
pub const IQS1_FLAG_DROPPED: u8 = 1 << 1;

/// Maximum single-bank burst capture length in 32-bit dump words.
pub const MAX_BURST_SAMPLES: u32 = 16_380;
/// Maximum three-bank gapless span capture length in 32-bit dump words.
pub const MAX_SPAN_SAMPLES: u32 = 46_080;
/// Minimum accepted `FREQ` request in MHz.
pub const MIN_FREQ_MHZ: u32 = 100;
/// Maximum accepted `FREQ` request in MHz.
pub const MAX_FREQ_MHZ: u32 = 6_000;
/// Maximum absolute `FOFS` tuning offset in kHz.
pub const MAX_FOFS_KHZ: i32 = 1_000;

/// Sub-mode for the `PROBE` hardware-discovery command.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProbeMode {
    /// Run all bounded, capture-only probes.
    All,
    /// Sweep `DUMP_CONFIG_REG` lane multiplexer codes.
    Lanes,
    /// Sweep `DUMP_CTRL_REG` divider/source/mode combinations.
    Ctrl,
    /// Probe coexistence with live Wi-Fi/BLE RX enabled.
    Coex,
}

/// Parsed ASCII control command.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SdrCommand {
    /// `INFO`
    Info,
    /// `LIMITS?`
    Limits,
    /// `RANGE?`
    Range,
    /// `FREQ <mhz>`
    Freq { mhz: u32 },
    /// `FOFS <khz>`
    Fofs { khz: i32 },
    /// `GAIN AUTO` (or `GAIN HARDWARE`)
    GainAuto,
    /// `GAIN <idx>` (or `GAIN MANUAL <idx>`)
    GainManual { idx: u8 },
    /// `BW <mhz>` (`0` selects widest analogue LPF)
    Bw { mhz: u32 },
    /// `CAP <n> <rate>`
    Cap { samples: u32, rate: SdrRate },
    /// `CAP16 <n> <rate>`
    Cap16 { samples: u32, rate: SdrRate },
    /// `CAP20 <n> <rate>`
    Cap20 { samples: u32, rate: SdrRate },
    /// `SPAN <n> <rate>`
    Span { samples: u32, rate: SdrRate },
    /// `SPEC <ms> <nfft> <avg> <rate> [mode]`
    Spec {
        duration_ms: u32,
        fft_size: u16,
        avg_count: u16,
        rate: SdrRate,
        mode: u8,
    },
    /// `IQS <ms> <decim> <bits> <rate> [shift] [mode]`
    Iqs {
        duration_ms: u32,
        decim: u16,
        bits: u8,
        rate: SdrRate,
        shift: u8,
        mode: u8,
    },
    /// `LTE SCAN [band]`
    LteScan { band: Option<u8> },
    /// `LTE LOCK <mhz>`
    LteLock { mhz: u32 },
    /// `CTDO`
    Ctdo,
    /// `PROBE [lanes|ctrl|coex]`
    Probe { mode: ProbeMode },
}

/// Parse one newline-terminated or trimmed ASCII line command into `SdrCommand`.
/// Verbs and keywords are matched ASCII case-insensitively.
pub fn parse_command(line: &str) -> Result<SdrCommand, SdrError> {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return Err(SdrError::ParseError);
    }

    let mut tokens = trimmed.split_ascii_whitespace();
    let verb = tokens.next().ok_or(SdrError::ParseError)?;

    if verb.eq_ignore_ascii_case("INFO") {
        ensure_end(&mut tokens)?;
        Ok(SdrCommand::Info)
    } else if verb.eq_ignore_ascii_case("LIMITS?") {
        ensure_end(&mut tokens)?;
        Ok(SdrCommand::Limits)
    } else if verb.eq_ignore_ascii_case("RANGE?") {
        ensure_end(&mut tokens)?;
        Ok(SdrCommand::Range)
    } else if verb.eq_ignore_ascii_case("FREQ") {
        let mhz = parse_u32(next_req(&mut tokens)?)?;
        ensure_end(&mut tokens)?;
        if !(MIN_FREQ_MHZ..=MAX_FREQ_MHZ).contains(&mhz) {
            return Err(SdrError::InvalidArg);
        }
        Ok(SdrCommand::Freq { mhz })
    } else if verb.eq_ignore_ascii_case("FOFS") {
        let khz = parse_i32(next_req(&mut tokens)?)?;
        ensure_end(&mut tokens)?;
        if !(-MAX_FOFS_KHZ..=MAX_FOFS_KHZ).contains(&khz) {
            return Err(SdrError::InvalidArg);
        }
        Ok(SdrCommand::Fofs { khz })
    } else if verb.eq_ignore_ascii_case("GAIN") {
        let arg = next_req(&mut tokens)?;
        if arg.eq_ignore_ascii_case("AUTO") || arg.eq_ignore_ascii_case("HARDWARE") {
            ensure_end(&mut tokens)?;
            Ok(SdrCommand::GainAuto)
        } else if arg.eq_ignore_ascii_case("MANUAL") {
            let idx = parse_u8(next_req(&mut tokens)?)?;
            ensure_end(&mut tokens)?;
            Ok(SdrCommand::GainManual { idx })
        } else {
            let idx = parse_u8(arg)?;
            ensure_end(&mut tokens)?;
            Ok(SdrCommand::GainManual { idx })
        }
    } else if verb.eq_ignore_ascii_case("BW") || verb.eq_ignore_ascii_case("BANDWIDTH") {
        let mhz = parse_u32(next_req(&mut tokens)?)?;
        ensure_end(&mut tokens)?;
        if mhz > 80 {
            return Err(SdrError::InvalidArg);
        }
        Ok(SdrCommand::Bw { mhz })
    } else if verb.eq_ignore_ascii_case("CAP") {
        let (samples, rate) = parse_cap_args(&mut tokens, MAX_BURST_SAMPLES)?;
        Ok(SdrCommand::Cap { samples, rate })
    } else if verb.eq_ignore_ascii_case("CAP16") {
        let (samples, rate) = parse_cap_args(&mut tokens, MAX_BURST_SAMPLES)?;
        Ok(SdrCommand::Cap16 { samples, rate })
    } else if verb.eq_ignore_ascii_case("CAP20") {
        let (samples, rate) = parse_cap_args(&mut tokens, MAX_BURST_SAMPLES)?;
        Ok(SdrCommand::Cap20 { samples, rate })
    } else if verb.eq_ignore_ascii_case("SPAN") {
        let (samples, rate) = parse_cap_args(&mut tokens, MAX_SPAN_SAMPLES)?;
        Ok(SdrCommand::Span { samples, rate })
    } else if verb.eq_ignore_ascii_case("SPEC") {
        let duration_ms = parse_u32(next_req(&mut tokens)?)?;
        let fft_size = parse_u16(next_req(&mut tokens)?)?;
        let avg_count = parse_u16(next_req(&mut tokens)?)?;
        let rate_code = parse_u8(next_req(&mut tokens)?)?;
        let mode = match tokens.next() {
            Some(s) => parse_u8(s)?,
            None => 0,
        };
        ensure_end(&mut tokens)?;
        if !is_valid_fft_size(fft_size as usize) {
            return Err(SdrError::InvalidArg);
        }
        if avg_count == 0 || avg_count > 4096 {
            return Err(SdrError::InvalidArg);
        }
        let rate = SdrRate::from_code(rate_code).ok_or(SdrError::InvalidArg)?;
        if mode > 2 {
            return Err(SdrError::InvalidArg);
        }
        Ok(SdrCommand::Spec {
            duration_ms,
            fft_size,
            avg_count,
            rate,
            mode,
        })
    } else if verb.eq_ignore_ascii_case("IQS") {
        let duration_ms = parse_u32(next_req(&mut tokens)?)?;
        let decim = parse_u16(next_req(&mut tokens)?)?;
        let bits = parse_u8(next_req(&mut tokens)?)?;
        let rate_code = parse_u8(next_req(&mut tokens)?)?;
        let default_shift = default_iqs_shift(bits).ok_or(SdrError::InvalidArg)?;
        let shift = match tokens.next() {
            Some(s) => parse_u8(s)?,
            None => default_shift,
        };
        let mode = match tokens.next() {
            Some(s) => parse_u8(s)?,
            None => 0,
        };
        ensure_end(&mut tokens)?;
        if !is_valid_decimation(decim) {
            return Err(SdrError::InvalidArg);
        }
        let rate = SdrRate::from_code(rate_code).ok_or(SdrError::InvalidArg)?;
        if shift > 15 {
            return Err(SdrError::InvalidArg);
        }
        if mode != 0 && mode != 2 {
            return Err(SdrError::InvalidArg);
        }
        Ok(SdrCommand::Iqs {
            duration_ms,
            decim,
            bits,
            rate,
            shift,
            mode,
        })
    } else if verb.eq_ignore_ascii_case("LTE") {
        let sub = next_req(&mut tokens)?;
        if sub.eq_ignore_ascii_case("SCAN") {
            let band = match tokens.next() {
                Some(s) => {
                    let b = parse_u8(s)?;
                    if b == 0 {
                        return Err(SdrError::InvalidArg);
                    }
                    Some(b)
                }
                None => None,
            };
            ensure_end(&mut tokens)?;
            Ok(SdrCommand::LteScan { band })
        } else if sub.eq_ignore_ascii_case("LOCK") {
            let mhz = parse_u32(next_req(&mut tokens)?)?;
            ensure_end(&mut tokens)?;
            if !(MIN_FREQ_MHZ..=MAX_FREQ_MHZ).contains(&mhz) {
                return Err(SdrError::InvalidArg);
            }
            Ok(SdrCommand::LteLock { mhz })
        } else {
            Err(SdrError::ParseError)
        }
    } else if verb.eq_ignore_ascii_case("CTDO") {
        ensure_end(&mut tokens)?;
        Ok(SdrCommand::Ctdo)
    } else if verb.eq_ignore_ascii_case("PROBE") {
        let mode = match tokens.next() {
            None => ProbeMode::All,
            Some(s) if s.eq_ignore_ascii_case("LANES") => ProbeMode::Lanes,
            Some(s) if s.eq_ignore_ascii_case("CTRL") => ProbeMode::Ctrl,
            Some(s) if s.eq_ignore_ascii_case("COEX") => ProbeMode::Coex,
            Some(_) => return Err(SdrError::ParseError),
        };
        ensure_end(&mut tokens)?;
        Ok(SdrCommand::Probe { mode })
    } else {
        Err(SdrError::ParseError)
    }
}

#[inline]
fn next_req<'a>(tokens: &mut core::str::SplitAsciiWhitespace<'a>) -> Result<&'a str, SdrError> {
    tokens.next().ok_or(SdrError::ParseError)
}

#[inline]
fn ensure_end(tokens: &mut core::str::SplitAsciiWhitespace<'_>) -> Result<(), SdrError> {
    if tokens.next().is_some() {
        Err(SdrError::ParseError)
    } else {
        Ok(())
    }
}

#[inline]
fn parse_u8(s: &str) -> Result<u8, SdrError> {
    s.parse::<u8>().map_err(|_| SdrError::ParseError)
}

#[inline]
fn parse_u16(s: &str) -> Result<u16, SdrError> {
    s.parse::<u16>().map_err(|_| SdrError::ParseError)
}

#[inline]
fn parse_u32(s: &str) -> Result<u32, SdrError> {
    s.parse::<u32>().map_err(|_| SdrError::ParseError)
}

#[inline]
fn parse_i32(s: &str) -> Result<i32, SdrError> {
    s.parse::<i32>().map_err(|_| SdrError::ParseError)
}

fn parse_cap_args(
    tokens: &mut core::str::SplitAsciiWhitespace<'_>,
    max_samples: u32,
) -> Result<(u32, SdrRate), SdrError> {
    let samples = parse_u32(next_req(tokens)?)?;
    let rate_code = parse_u8(next_req(tokens)?)?;
    ensure_end(tokens)?;
    if samples == 0 || samples > max_samples {
        return Err(SdrError::InvalidArg);
    }
    let rate = SdrRate::from_code(rate_code).ok_or(SdrError::InvalidArg)?;
    Ok((samples, rate))
}

// ---------------------------------------------------------------------------
// Binary IQS1 continuous-stream frame encoder / decoder
// ---------------------------------------------------------------------------

/// Metadata fields of the 24-byte little-endian `IQS1` frame header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Iqs1Header {
    /// Monotonic frame sequence number, starting at `0` for each `IQS` run.
    pub seq: u32,
    /// Output sample index of the first complex sample in this frame.
    pub sample_idx: u64,
    /// Number of complex samples carried in the payload.
    pub count: u16,
    /// Bits per I and Q component (`4`, `8`, or `16`).
    pub bits: u8,
    /// Status flags (`IQS1_FLAG_GAP`, `IQS1_FLAG_DROPPED`).
    pub flags: u8,
    /// Decimation factor (`64`, `128`, `256`, `512`, or `1024`).
    pub decim: u16,
    /// Gain metadata byte from the first I/Q word in the block.
    pub gain: u8,
    /// Rounding right shift applied before packing.
    pub shift: u8,
}

/// Encode a complete `IQS1` frame (24-byte LE header + payload + 4-byte LE IEEE CRC32).
/// Rejects payloads over `1024` bytes or inconsistent `(count, bits)` lengths.
/// Returns the total encoded frame length in bytes.
pub fn encode_iqs1_frame(
    header: &Iqs1Header,
    payload: &[u8],
    out: &mut [u8],
) -> Result<usize, SdrError> {
    let bpe = bytes_per_packed_sample(header.bits).ok_or(SdrError::InvalidArg)?;
    if !is_valid_decimation(header.decim) {
        return Err(SdrError::InvalidArg);
    }
    let expected_len = (header.count as usize)
        .checked_mul(bpe)
        .ok_or(SdrError::InvalidArg)?;
    if payload.len() != expected_len || payload.len() > IQS1_MAX_PAYLOAD_LEN {
        return Err(SdrError::InvalidArg);
    }
    let total = IQS1_HEADER_LEN + payload.len() + IQS1_TRAILER_LEN;
    if out.len() < total {
        return Err(SdrError::InvalidArg);
    }

    out[0..4].copy_from_slice(&IQS1_MAGIC);
    out[4..8].copy_from_slice(&header.seq.to_le_bytes());
    out[8..16].copy_from_slice(&header.sample_idx.to_le_bytes());
    out[16..18].copy_from_slice(&header.count.to_le_bytes());
    out[18] = header.bits;
    out[19] = header.flags;
    out[20..22].copy_from_slice(&header.decim.to_le_bytes());
    out[22] = header.gain;
    out[23] = header.shift;

    let payload_end = IQS1_HEADER_LEN + payload.len();
    out[IQS1_HEADER_LEN..payload_end].copy_from_slice(payload);

    let crc = crc32_ieee(&out[0..payload_end]);
    out[payload_end..total].copy_from_slice(&crc.to_le_bytes());
    Ok(total)
}

/// Validate and decode an `IQS1` frame, verifying magic, lengths, and trailing CRC32.
pub fn decode_iqs1_frame(frame: &[u8]) -> Result<(Iqs1Header, &[u8]), SdrError> {
    if frame.len() < IQS1_HEADER_LEN + IQS1_TRAILER_LEN {
        return Err(SdrError::ParseError);
    }
    if frame[0..4] != IQS1_MAGIC {
        return Err(SdrError::ParseError);
    }

    let payload_end = frame.len() - IQS1_TRAILER_LEN;
    let payload_len = payload_end - IQS1_HEADER_LEN;
    if payload_len > IQS1_MAX_PAYLOAD_LEN {
        return Err(SdrError::ParseError);
    }

    let stored_crc = u32::from_le_bytes([
        frame[payload_end],
        frame[payload_end + 1],
        frame[payload_end + 2],
        frame[payload_end + 3],
    ]);
    if crc32_ieee(&frame[0..payload_end]) != stored_crc {
        return Err(SdrError::IntegrityFailed);
    }

    let header = Iqs1Header {
        seq: u32::from_le_bytes([frame[4], frame[5], frame[6], frame[7]]),
        sample_idx: u64::from_le_bytes([
            frame[8], frame[9], frame[10], frame[11], frame[12], frame[13], frame[14], frame[15],
        ]),
        count: u16::from_le_bytes([frame[16], frame[17]]),
        bits: frame[18],
        flags: frame[19],
        decim: u16::from_le_bytes([frame[20], frame[21]]),
        gain: frame[22],
        shift: frame[23],
    };

    let bpe = bytes_per_packed_sample(header.bits).ok_or(SdrError::ParseError)?;
    if !is_valid_decimation(header.decim) {
        return Err(SdrError::ParseError);
    }
    let expected_len = (header.count as usize)
        .checked_mul(bpe)
        .ok_or(SdrError::ParseError)?;
    if payload_len != expected_len {
        return Err(SdrError::ParseError);
    }

    Ok((header, &frame[IQS1_HEADER_LEN..payload_end]))
}

// ---------------------------------------------------------------------------
// Binary CAP16 (signed i8 I/Q) and CAP20 (packed 10-bit I/Q) encoders
// ---------------------------------------------------------------------------

/// Return the exact packed byte length for `sample_count` `CAP20` samples
/// (`ceil(sample_count * 20 / 8)` = 5 bytes per 2 samples).
#[inline]
pub const fn cap20_byte_len(sample_count: usize) -> usize {
    (sample_count * 5 + 1) / 2
}

/// Encode `IqSample` values as interleaved signed 8-bit `(I, Q)` pairs (`CAP16`).
/// Returns `(bytes_written, crc32_ieee)`.
#[inline]
pub fn encode_cap16(samples: &[IqSample], out: &mut [u8]) -> Result<(usize, u32), SdrError> {
    encode_cap16_with_q_sign(samples, false, out)
}

/// Encode `CAP16` bytes, optionally negating `Q` to match the stock `esp-sdr`
/// ESP32-S3 `(I, -Q)` wire convention. Returns `(bytes_written, crc32_ieee)`.
pub fn encode_cap16_with_q_sign(
    samples: &[IqSample],
    negate_q: bool,
    out: &mut [u8],
) -> Result<(usize, u32), SdrError> {
    let len = samples.len().checked_mul(2).ok_or(SdrError::InvalidArg)?;
    if out.len() < len {
        return Err(SdrError::InvalidArg);
    }
    for (idx, s) in samples.iter().enumerate() {
        let q_adj = if negate_q {
            s.q.saturating_neg().clamp(-512, 511)
        } else {
            s.q
        };
        let (i8v, q8v) = IqSample {
            i: s.i,
            q: q_adj,
            gain: s.gain,
        }
        .to_i8();
        out[idx * 2] = i8v as u8;
        out[idx * 2 + 1] = q8v as u8;
    }
    Ok((len, crc32_ieee(&out[0..len])))
}

/// Encode `IqSample` values as tightly packed 10-bit signed `(I, Q)` pairs (`CAP20`),
/// LSB-first, 5 bytes per 2 samples. Returns `(bytes_written, crc32_ieee)`.
#[inline]
pub fn encode_cap20(samples: &[IqSample], out: &mut [u8]) -> Result<(usize, u32), SdrError> {
    encode_cap20_with_q_sign(samples, false, out)
}

/// Encode `CAP20` bytes, optionally negating `Q` to match the stock `esp-sdr`
/// ESP32-S3 `(I, -Q)` wire convention. Returns `(bytes_written, crc32_ieee)`.
pub fn encode_cap20_with_q_sign(
    samples: &[IqSample],
    negate_q: bool,
    out: &mut [u8],
) -> Result<(usize, u32), SdrError> {
    let len = cap20_byte_len(samples.len());
    if out.len() < len {
        return Err(SdrError::InvalidArg);
    }

    let mut in_idx = 0usize;
    let mut out_idx = 0usize;
    while in_idx + 1 < samples.len() {
        let v0 = pack_10bit_pair(samples[in_idx], negate_q) as u64;
        let v1 = pack_10bit_pair(samples[in_idx + 1], negate_q) as u64;
        let packed40 = v0 | (v1 << 20);
        let bytes = packed40.to_le_bytes();
        out[out_idx..out_idx + 5].copy_from_slice(&bytes[0..5]);
        in_idx += 2;
        out_idx += 5;
    }
    if in_idx < samples.len() {
        let v0 = pack_10bit_pair(samples[in_idx], negate_q);
        let bytes = v0.to_le_bytes();
        out[out_idx..out_idx + 3].copy_from_slice(&bytes[0..3]);
        out[out_idx + 2] &= 0x0f;
    }

    Ok((len, crc32_ieee(&out[0..len])))
}

/// Decode tightly packed 10-bit signed `CAP20` bytes back into `IqSample` values
/// (with `gain = 0`).
pub fn decode_cap20(data: &[u8], sample_count: usize, out: &mut [IqSample]) -> Result<(), SdrError> {
    let expected = cap20_byte_len(sample_count);
    if data.len() < expected || out.len() < sample_count {
        return Err(SdrError::InvalidArg);
    }

    let mut in_idx = 0usize;
    let mut out_idx = 0usize;
    while out_idx + 1 < sample_count {
        let packed40 = u64::from_le_bytes([
            data[in_idx],
            data[in_idx + 1],
            data[in_idx + 2],
            data[in_idx + 3],
            data[in_idx + 4],
            0,
            0,
            0,
        ]);
        out[out_idx] = unpack_10bit_pair((packed40 & 0x000f_ffff) as u32);
        out[out_idx + 1] = unpack_10bit_pair(((packed40 >> 20) & 0x000f_ffff) as u32);
        in_idx += 5;
        out_idx += 2;
    }
    if out_idx < sample_count {
        let v0 = u32::from_le_bytes([data[in_idx], data[in_idx + 1], data[in_idx + 2], 0]);
        out[out_idx] = unpack_10bit_pair(v0 & 0x000f_ffff);
    }
    Ok(())
}

#[inline]
const fn pack_10bit_pair(s: IqSample, negate_q: bool) -> u32 {
    let i = clamp_i10(s.i);
    let q_raw = if negate_q {
        if s.q <= -512 { 511 } else { -s.q }
    } else {
        s.q
    };
    let q = clamp_i10(q_raw);
    ((i as u32) & 0x3ff) | (((q as u32) & 0x3ff) << 10)
}

#[inline]
const fn unpack_10bit_pair(v: u32) -> IqSample {
    let i = (((v & 0x3ff) as i16) << 6) >> 6;
    let q = ((((v >> 10) & 0x3ff) as i16) << 6) >> 6;
    IqSample { i, q, gain: 0 }
}

#[inline]
const fn clamp_i10(v: i16) -> i16 {
    if v < -512 {
        -512
    } else if v > 511 {
        511
    } else {
        v
    }
}
