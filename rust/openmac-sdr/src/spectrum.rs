//! `SPW1` live spectrum & waterfall wire codec (binary LE + JSON), EMA/peak-hold
//! accumulators, and channel airtime occupancy tracker.
//!
//! Strictly `#![no_std]` compatible (`core` only) with zero heap allocation.

use core::fmt::{self, Write};

use crate::dsp::{
    apply_hann_window, crc32_ieee, estimate_noise_floor_dbfs_x10, fft_q15, fft_shift_index,
    power_spectrum_dbfs_x10, remove_dc_offset, unpack_iq_samples, C16, DBFS_FLOOR_X10,
};
use crate::{IqSample, SdrError, SdrRate};

/// Exact ASCII magic prefix of an `SPW1` binary spectrum frame.
pub const SPW1_MAGIC: [u8; 4] = *b"SPW1";
/// `SPW1` wire format version.
pub const SPW1_VERSION: u8 = 1;
/// Fixed little-endian `SPW1` header length in bytes.
pub const SPW1_HEADER_LEN: usize = 32;
/// Fixed airtime record length in bytes (`ch: u8, peak_dbfs: i8, duty_permille: u16 LE`).
pub const SPW1_AIRTIME_REC_LEN: usize = 4;
/// Trailing IEEE CRC32 length in bytes.
pub const SPW1_TRAILER_LEN: usize = 4;
/// Minimum byte count to hold header + CRC32 (even before checking bins).
pub const SPW1_MIN_FRAME_LEN: usize = SPW1_HEADER_LEN + SPW1_TRAILER_LEN;
/// Minimum supported power-of-two `bin_count`.
pub const SPW1_MIN_BINS: usize = 4;
/// Maximum supported power-of-two `bin_count`.
pub const SPW1_MAX_BINS: usize = 2048;
/// Maximum airtime records carried per frame.
pub const SPW1_MAX_AIRTIME_RECORDS: usize = 16;
/// Maximum supported `avg_log2` field value.
pub const SPW1_MAX_AVG_LOG2: u8 = 15;
/// Maximum valid airtime duty cycle in permille (`100.0%`).
pub const SPW1_MAX_DUTY_PERMILLE: u16 = 1_000;

/// Flag bit 0: bins are FFT-shifted (`-fs/2 .. +fs/2`).
pub const SPW1_FLAG_FFT_SHIFTED: u8 = 0x01;
/// Flag bit 1: airtime records follow the bin array (`airtime_count` in `1..=16`).
pub const SPW1_FLAG_HAS_AIRTIME: u8 = 0x02;
/// Flag bit 2: bins contain peak-hold values.
pub const SPW1_FLAG_PEAK_HOLD: u8 = 0x04;
/// Flag bit 3: one or more upstream frames were dropped before this frame.
pub const SPW1_FLAG_DROPPED_BEFORE: u8 = 0x08;
/// Mask of all defined `SPW1` flag bits (bits 4..7 must be zero).
pub const SPW1_FLAG_VALID_MASK: u8 = 0x0F;

/// Decoded `SPW1` fixed 32-byte header fields.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Spw1Header {
    pub flags: u8,
    pub bin_count: u16,
    pub seq: u32,
    pub ts_us: u64,
    pub centre_freq_hz: u32,
    pub span_hz: u32,
    pub noise_floor_dbfs_x10: i16,
    pub airtime_count: u8,
    pub avg_log2: u8,
}

/// One 4-byte channel airtime occupancy record.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct AirtimeRecord {
    pub ch: u8,
    pub peak_dbfs: i8,
    pub duty_permille: u16,
}

/// Return `true` when `n` is a valid `SPW1` bin count (power of two in `4..=2048`).
#[inline]
pub const fn is_valid_spw1_bins(n: usize) -> bool {
    n >= SPW1_MIN_BINS && n <= SPW1_MAX_BINS && n.is_power_of_two()
}

/// Compute exact binary wire length for `bin_count` bins and `airtime_count` records.
#[inline]
pub fn spw1_frame_len(bin_count: usize, airtime_count: usize) -> Option<usize> {
    if !is_valid_spw1_bins(bin_count) || airtime_count > SPW1_MAX_AIRTIME_RECORDS {
        return None;
    }
    let bins_bytes = bin_count.checked_mul(2)?;
    let air_bytes = airtime_count.checked_mul(SPW1_AIRTIME_REC_LEN)?;
    SPW1_HEADER_LEN
        .checked_add(bins_bytes)?
        .checked_add(air_bytes)?
        .checked_add(SPW1_TRAILER_LEN)
}

/// Zero-copy validated view over a decoded `SPW1` binary frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Spw1FrameView<'a> {
    header: Spw1Header,
    raw: &'a [u8],
}

impl<'a> Spw1FrameView<'a> {
    /// Return the decoded 32-byte header.
    #[inline]
    pub const fn header(&self) -> Spw1Header {
        self.header
    }

    /// Read one spectrum bin in `0.1 dBFS` (`-1200..=0`).
    #[inline]
    pub fn bin_dbfs_x10(&self, idx: usize) -> Option<i16> {
        if idx >= self.header.bin_count as usize {
            return None;
        }
        let off = SPW1_HEADER_LEN + idx * 2;
        Some(i16::from_le_bytes([self.raw[off], self.raw[off + 1]]))
    }

    /// Copy all spectrum bins into `out`.
    pub fn copy_bins(&self, out: &mut [i16]) -> Result<usize, SdrError> {
        let count = self.header.bin_count as usize;
        if out.len() < count {
            return Err(SdrError::InvalidArg);
        }
        for (i, dst) in out[..count].iter_mut().enumerate() {
            let off = SPW1_HEADER_LEN + i * 2;
            *dst = i16::from_le_bytes([self.raw[off], self.raw[off + 1]]);
        }
        Ok(count)
    }

    /// Read one airtime record.
    #[inline]
    pub fn airtime(&self, idx: usize) -> Option<AirtimeRecord> {
        if idx >= self.header.airtime_count as usize {
            return None;
        }
        let base = SPW1_HEADER_LEN + (self.header.bin_count as usize) * 2 + idx * SPW1_AIRTIME_REC_LEN;
        Some(AirtimeRecord {
            ch: self.raw[base],
            peak_dbfs: self.raw[base + 1] as i8,
            duty_permille: u16::from_le_bytes([self.raw[base + 2], self.raw[base + 3]]),
        })
    }

    /// Copy all airtime records into `out`.
    pub fn copy_airtime(&self, out: &mut [AirtimeRecord]) -> Result<usize, SdrError> {
        let count = self.header.airtime_count as usize;
        if out.len() < count {
            return Err(SdrError::InvalidArg);
        }
        for (i, dst) in out[..count].iter_mut().enumerate() {
            *dst = self.airtime(i).ok_or(SdrError::ParseError)?;
        }
        Ok(count)
    }
}

/// Encode an `SPW1` binary frame (little-endian + trailing IEEE CRC32) into `out`.
///
/// `header.flags` bit `SPW1_FLAG_HAS_AIRTIME` is synchronised with `!airtime.is_empty()`
/// when valid; mismatched flag/length combinations are rejected with `SdrError::InvalidArg`.
pub fn encode_spw1_bin(
    header: &Spw1Header,
    bins_dbfs_x10: &[i16],
    airtime: &[AirtimeRecord],
    out: &mut [u8],
) -> Result<usize, SdrError> {
    if (header.flags & !SPW1_FLAG_VALID_MASK) != 0 {
        return Err(SdrError::InvalidArg);
    }
    if !is_valid_spw1_bins(bins_dbfs_x10.len()) || header.bin_count as usize != bins_dbfs_x10.len()
    {
        return Err(SdrError::InvalidArg);
    }
    if airtime.len() > SPW1_MAX_AIRTIME_RECORDS || header.airtime_count as usize != airtime.len() {
        return Err(SdrError::InvalidArg);
    }
    if header.avg_log2 > SPW1_MAX_AVG_LOG2 {
        return Err(SdrError::InvalidArg);
    }
    let has_air = (header.flags & SPW1_FLAG_HAS_AIRTIME) != 0;
    if has_air != !airtime.is_empty() {
        return Err(SdrError::InvalidArg);
    }
    for rec in airtime {
        if rec.duty_permille > SPW1_MAX_DUTY_PERMILLE {
            return Err(SdrError::InvalidArg);
        }
    }

    let total_len = spw1_frame_len(bins_dbfs_x10.len(), airtime.len()).ok_or(SdrError::InvalidArg)?;
    if out.len() < total_len {
        return Err(SdrError::InvalidArg);
    }

    out[0..4].copy_from_slice(&SPW1_MAGIC);
    out[4] = SPW1_VERSION;
    out[5] = header.flags;
    out[6..8].copy_from_slice(&header.bin_count.to_le_bytes());
    out[8..12].copy_from_slice(&header.seq.to_le_bytes());
    out[12..20].copy_from_slice(&header.ts_us.to_le_bytes());
    out[20..24].copy_from_slice(&header.centre_freq_hz.to_le_bytes());
    out[24..28].copy_from_slice(&header.span_hz.to_le_bytes());
    out[28..30].copy_from_slice(&header.noise_floor_dbfs_x10.clamp(DBFS_FLOOR_X10, 0).to_le_bytes());
    out[30] = header.airtime_count;
    out[31] = header.avg_log2;

    let mut pos = SPW1_HEADER_LEN;
    for &b in bins_dbfs_x10 {
        let clamped = b.clamp(DBFS_FLOOR_X10, 0);
        out[pos..pos + 2].copy_from_slice(&clamped.to_le_bytes());
        pos += 2;
    }
    for rec in airtime {
        out[pos] = rec.ch;
        out[pos + 1] = rec.peak_dbfs as u8;
        out[pos + 2..pos + 4].copy_from_slice(&rec.duty_permille.to_le_bytes());
        pos += SPW1_AIRTIME_REC_LEN;
    }

    let crc = crc32_ieee(&out[..pos]);
    out[pos..pos + 4].copy_from_slice(&crc.to_le_bytes());
    Ok(total_len)
}

/// Strictly validate and decode an `SPW1` binary frame into a zero-copy view.
pub fn decode_spw1_bin(frame: &[u8]) -> Result<Spw1FrameView<'_>, SdrError> {
    if frame.len() < SPW1_MIN_FRAME_LEN {
        return Err(SdrError::ParseError);
    }
    if frame[0..4] != SPW1_MAGIC || frame[4] != SPW1_VERSION {
        return Err(SdrError::ParseError);
    }
    let flags = frame[5];
    if (flags & !SPW1_FLAG_VALID_MASK) != 0 {
        return Err(SdrError::ParseError);
    }
    let bin_count = u16::from_le_bytes([frame[6], frame[7]]);
    if !is_valid_spw1_bins(bin_count as usize) {
        return Err(SdrError::ParseError);
    }
    let airtime_count = frame[30];
    if airtime_count as usize > SPW1_MAX_AIRTIME_RECORDS {
        return Err(SdrError::ParseError);
    }
    let has_air = (flags & SPW1_FLAG_HAS_AIRTIME) != 0;
    if has_air && airtime_count == 0 {
        return Err(SdrError::ParseError);
    }
    if !has_air && airtime_count != 0 {
        return Err(SdrError::ParseError);
    }
    let avg_log2 = frame[31];
    if avg_log2 > SPW1_MAX_AVG_LOG2 {
        return Err(SdrError::ParseError);
    }

    let expected_len =
        spw1_frame_len(bin_count as usize, airtime_count as usize).ok_or(SdrError::ParseError)?;
    if frame.len() != expected_len {
        return Err(SdrError::ParseError);
    }

    let body_end = expected_len - SPW1_TRAILER_LEN;
    let stored_crc = u32::from_le_bytes([
        frame[body_end],
        frame[body_end + 1],
        frame[body_end + 2],
        frame[body_end + 3],
    ]);
    if crc32_ieee(&frame[..body_end]) != stored_crc {
        return Err(SdrError::IntegrityFailed);
    }

    // Validate bin and airtime value bounds.
    let mut pos = SPW1_HEADER_LEN;
    for _ in 0..(bin_count as usize) {
        let v = i16::from_le_bytes([frame[pos], frame[pos + 1]]);
        if !(DBFS_FLOOR_X10..=0).contains(&v) {
            return Err(SdrError::ParseError);
        }
        pos += 2;
    }
    for _ in 0..(airtime_count as usize) {
        let duty = u16::from_le_bytes([frame[pos + 2], frame[pos + 3]]);
        if duty > SPW1_MAX_DUTY_PERMILLE {
            return Err(SdrError::ParseError);
        }
        pos += SPW1_AIRTIME_REC_LEN;
    }

    let header = Spw1Header {
        flags,
        bin_count,
        seq: u32::from_le_bytes([frame[8], frame[9], frame[10], frame[11]]),
        ts_us: u64::from_le_bytes([
            frame[12], frame[13], frame[14], frame[15], frame[16], frame[17], frame[18], frame[19],
        ]),
        centre_freq_hz: u32::from_le_bytes([frame[20], frame[21], frame[22], frame[23]]),
        span_hz: u32::from_le_bytes([frame[24], frame[25], frame[26], frame[27]]),
        noise_floor_dbfs_x10: i16::from_le_bytes([frame[28], frame[29]]),
        airtime_count,
        avg_log2,
    };

    Ok(Spw1FrameView { header, raw: frame })
}

struct SliceWriter<'a> {
    buf: &'a mut [u8],
    pos: usize,
}

impl<'a> SliceWriter<'a> {
    fn new(buf: &'a mut [u8]) -> Self {
        Self { buf, pos: 0 }
    }
}

impl Write for SliceWriter<'_> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let bytes = s.as_bytes();
        let end = self.pos.checked_add(bytes.len()).ok_or(fmt::Error)?;
        if end > self.buf.len() {
            return Err(fmt::Error);
        }
        self.buf[self.pos..end].copy_from_slice(bytes);
        self.pos = end;
        Ok(())
    }
}

/// Encode an `SPW1` single-line JSON text frame matching the exact wire schema.
pub fn encode_spw1_json(
    header: &Spw1Header,
    bins_dbfs_x10: &[i16],
    airtime: &[AirtimeRecord],
    out: &mut [u8],
) -> Result<usize, SdrError> {
    if !is_valid_spw1_bins(bins_dbfs_x10.len()) || header.bin_count as usize != bins_dbfs_x10.len()
    {
        return Err(SdrError::InvalidArg);
    }
    if airtime.len() > SPW1_MAX_AIRTIME_RECORDS || header.airtime_count as usize != airtime.len() {
        return Err(SdrError::InvalidArg);
    }
    if (header.flags & !SPW1_FLAG_VALID_MASK) != 0 || header.avg_log2 > SPW1_MAX_AVG_LOG2 {
        return Err(SdrError::InvalidArg);
    }
    let has_air = (header.flags & SPW1_FLAG_HAS_AIRTIME) != 0;
    if has_air != !airtime.is_empty() {
        return Err(SdrError::InvalidArg);
    }

    let mut w = SliceWriter::new(out);
    write!(
        w,
        "{{\"type\":\"spw1\",\"v\":1,\"seq\":{},\"ts_us\":{},\"centre_freq_hz\":{},\"span_hz\":{},\"flags\":{},\"avg_log2\":{},\"noise_floor_dbfs_x10\":{},\"bins_dbfs_x10\":[",
        header.seq,
        header.ts_us,
        header.centre_freq_hz,
        header.span_hz,
        header.flags,
        header.avg_log2,
        header.noise_floor_dbfs_x10.clamp(DBFS_FLOOR_X10, 0)
    )
    .map_err(|_| SdrError::InvalidArg)?;

    for (i, &b) in bins_dbfs_x10.iter().enumerate() {
        if i > 0 {
            w.write_str(",").map_err(|_| SdrError::InvalidArg)?;
        }
        write!(w, "{}", b.clamp(DBFS_FLOOR_X10, 0)).map_err(|_| SdrError::InvalidArg)?;
    }

    w.write_str("],\"airtime\":[").map_err(|_| SdrError::InvalidArg)?;
    for (i, rec) in airtime.iter().enumerate() {
        if rec.duty_permille > SPW1_MAX_DUTY_PERMILLE {
            return Err(SdrError::InvalidArg);
        }
        if i > 0 {
            w.write_str(",").map_err(|_| SdrError::InvalidArg)?;
        }
        write!(
            w,
            "{{\"ch\":{},\"peak_dbfs\":{},\"duty_permille\":{}}}",
            rec.ch, rec.peak_dbfs, rec.duty_permille
        )
        .map_err(|_| SdrError::InvalidArg)?;
    }
    w.write_str("]}").map_err(|_| SdrError::InvalidArg)?;
    Ok(w.pos)
}

/// Compute an FFT-shifted power spectrum (`dBFS * 10`, clamped to `[-1200, 0]`)
/// from complex Q15 samples using existing `dsp` primitives.
///
/// Returns the estimated in-band noise floor in `0.1 dBFS`.
/// Note: `work` is modified in place (DC removed, Hann-windowed, FFT'd).
pub fn compute_shifted_spectrum_c16(
    work: &mut [C16],
    rate: SdrRate,
    scratch_dbfs: &mut [i16],
    out_shifted_dbfs: &mut [i16],
) -> Result<i16, SdrError> {
    let n = work.len();
    if scratch_dbfs.len() < n || out_shifted_dbfs.len() < n {
        return Err(SdrError::InvalidArg);
    }
    let _dc = remove_dc_offset(work);
    apply_hann_window(work);
    fft_q15(work)?;
    power_spectrum_dbfs_x10(work, &mut scratch_dbfs[..n])?;
    let floor = estimate_noise_floor_dbfs_x10(&scratch_dbfs[..n], rate, 0).clamp(DBFS_FLOOR_X10, 0);
    for (bin, &val) in scratch_dbfs[..n].iter().enumerate() {
        let shifted = fft_shift_index(bin, n);
        out_shifted_dbfs[shifted] = val.clamp(DBFS_FLOOR_X10, 0);
    }
    Ok(floor)
}

/// Convenience wrapper unpacking raw 10-bit `IqSample` values into caller `C16` scratch.
pub fn compute_shifted_spectrum_iq(
    samples: &[IqSample],
    rate: SdrRate,
    work_c16: &mut [C16],
    scratch_dbfs: &mut [i16],
    out_shifted_dbfs: &mut [i16],
) -> Result<i16, SdrError> {
    let n = samples.len();
    if work_c16.len() < n {
        return Err(SdrError::InvalidArg);
    }
    let converted = unpack_iq_samples(samples, &mut work_c16[..n]);
    compute_shifted_spectrum_c16(&mut work_c16[..converted], rate, scratch_dbfs, out_shifted_dbfs)
}

/// Zero-allocation EMA smoothing and peak-hold accumulator over caller slices.
pub struct SpectrumAccumulator<'a> {
    ema: &'a mut [i16],
    peak: &'a mut [i16],
    ema_shift: u8,
    frames: u32,
}

impl<'a> SpectrumAccumulator<'a> {
    /// Construct an accumulator with EMA smoothing factor `alpha = 1 / 2^ema_shift`.
    /// `ema_buf` and `peak_buf` must share the same valid power-of-two length (`4..=2048`).
    pub fn new(
        ema_buf: &'a mut [i16],
        peak_buf: &'a mut [i16],
        ema_shift: u8,
    ) -> Result<Self, SdrError> {
        if ema_buf.len() != peak_buf.len() || !is_valid_spw1_bins(ema_buf.len()) {
            return Err(SdrError::InvalidArg);
        }
        if ema_shift > SPW1_MAX_AVG_LOG2 {
            return Err(SdrError::InvalidArg);
        }
        ema_buf.fill(DBFS_FLOOR_X10);
        peak_buf.fill(DBFS_FLOOR_X10);
        Ok(Self {
            ema: ema_buf,
            peak: peak_buf,
            ema_shift,
            frames: 0,
        })
    }

    /// Number of spectrum bins managed.
    #[inline]
    pub fn bin_count(&self) -> usize {
        self.ema.len()
    }

    /// Configured `log2(avg_count)` shift.
    #[inline]
    pub const fn ema_shift(&self) -> u8 {
        self.ema_shift
    }

    /// Number of frames accumulated since creation or `reset()`.
    #[inline]
    pub const fn frames(&self) -> u32 {
        self.frames
    }

    /// Reset both EMA and peak-hold buffers to floor.
    pub fn reset(&mut self) {
        self.ema.fill(DBFS_FLOOR_X10);
        self.peak.fill(DBFS_FLOOR_X10);
        self.frames = 0;
    }

    /// Reset only the peak-hold trace to floor (or current EMA if populated).
    pub fn reset_peak(&mut self) {
        if self.frames == 0 {
            self.peak.fill(DBFS_FLOOR_X10);
        } else {
            self.peak.copy_from_slice(self.ema);
        }
    }

    /// Fold one new `dBFS * 10` spectrum frame into EMA and peak-hold traces.
    pub fn push_frame(&mut self, bins_dbfs_x10: &[i16]) -> Result<(), SdrError> {
        if bins_dbfs_x10.len() != self.ema.len() {
            return Err(SdrError::InvalidArg);
        }
        if self.frames == 0 {
            for ((e, p), &raw) in self
                .ema
                .iter_mut()
                .zip(self.peak.iter_mut())
                .zip(bins_dbfs_x10.iter())
            {
                let v = raw.clamp(DBFS_FLOOR_X10, 0);
                *e = v;
                *p = v;
            }
        } else {
            let shift = self.ema_shift;
            for ((e, p), &raw) in self
                .ema
                .iter_mut()
                .zip(self.peak.iter_mut())
                .zip(bins_dbfs_x10.iter())
            {
                let v = raw.clamp(DBFS_FLOOR_X10, 0);
                let delta = v as i32 - *e as i32;
                let step = if shift == 0 {
                    delta
                } else if delta > 0 {
                    ((delta + (1 << (shift - 1))) >> shift).max(1)
                } else if delta < 0 {
                    -(((-delta) + (1 << (shift - 1))) >> shift).max(1)
                } else {
                    0
                };
                *e = (*e as i32 + step).clamp(DBFS_FLOOR_X10 as i32, 0) as i16;
                if v > *p {
                    *p = v;
                }
            }
        }
        self.frames = self.frames.saturating_add(1);
        Ok(())
    }

    /// Current EMA trace slice.
    #[inline]
    pub fn ema(&self) -> &[i16] {
        self.ema
    }

    /// Current peak-hold trace slice.
    #[inline]
    pub fn peak(&self) -> &[i16] {
        self.peak
    }
}

#[derive(Debug, Clone, Copy, Default)]
struct ChannelAccum {
    active: bool,
    ch: u8,
    busy_hits: u32,
    total_hits: u32,
    peak_dbfs_x10: i16,
}

/// Fixed-size zero-allocation channel airtime occupancy tracker (up to 16 channels).
#[derive(Debug, Clone, Copy)]
pub struct AirtimeTracker {
    slots: [ChannelAccum; SPW1_MAX_AIRTIME_RECORDS],
}

impl Default for AirtimeTracker {
    fn default() -> Self {
        Self::new()
    }
}

impl AirtimeTracker {
    /// Construct an empty airtime tracker.
    pub const fn new() -> Self {
        Self {
            slots: [ChannelAccum {
                active: false,
                ch: 0,
                busy_hits: 0,
                total_hits: 0,
                peak_dbfs_x10: DBFS_FLOOR_X10,
            }; SPW1_MAX_AIRTIME_RECORDS],
        }
    }

    /// Clear all tracked channels.
    pub fn reset(&mut self) {
        *self = Self::new();
    }

    /// Record one power measurement (`0.1 dBFS`) for channel `ch`.
    /// Returns `false` if all 16 channel slots are already occupied by other channels.
    pub fn update(&mut self, ch: u8, power_dbfs_x10: i16, threshold_dbfs_x10: i16) -> bool {
        let mut free_idx: Option<usize> = None;
        for (idx, slot) in self.slots.iter_mut().enumerate() {
            if slot.active && slot.ch == ch {
                slot.total_hits = slot.total_hits.saturating_add(1);
                if power_dbfs_x10 >= threshold_dbfs_x10 {
                    slot.busy_hits = slot.busy_hits.saturating_add(1);
                }
                if power_dbfs_x10 > slot.peak_dbfs_x10 {
                    slot.peak_dbfs_x10 = power_dbfs_x10;
                }
                return true;
            }
            if !slot.active && free_idx.is_none() {
                free_idx = Some(idx);
            }
        }
        if let Some(idx) = free_idx {
            let slot = &mut self.slots[idx];
            slot.active = true;
            slot.ch = ch;
            slot.total_hits = 1;
            slot.busy_hits = if power_dbfs_x10 >= threshold_dbfs_x10 {
                1
            } else {
                0
            };
            slot.peak_dbfs_x10 = power_dbfs_x10.clamp(DBFS_FLOOR_X10, 0);
            true
        } else {
            false
        }
    }

    /// Update occupancy for standard 2.4 GHz Wi-Fi channels 1..=14 covered by an
    /// FFT-shifted spectrum frame spanning `[centre_freq_hz - span_hz/2, +span_hz/2]`.
    pub fn update_from_wifi_spectrum(
        &mut self,
        shifted_dbfs_x10: &[i16],
        centre_freq_hz: u32,
        span_hz: u32,
        threshold_dbfs_x10: i16,
    ) {
        let n = shifted_dbfs_x10.len();
        if n == 0 || span_hz == 0 {
            return;
        }
        let f_start = centre_freq_hz as i64 - (span_hz as i64 / 2);
        for ch in 1u8..=14u8 {
            let ch_freq_hz: i64 = if ch == 14 {
                2_484_000_000
            } else {
                2_412_000_000 + (ch as i64 - 1) * 5_000_000
            };
            let rel = ch_freq_hz - f_start;
            if rel < 0 || rel >= span_hz as i64 {
                continue;
            }
            let idx = ((rel as u128 * n as u128) / span_hz as u128) as usize;
            let idx = idx.min(n - 1);
            // Take local peak across +/-1 bin around channel centre.
            let lo = idx.saturating_sub(1);
            let hi = (idx + 1).min(n - 1);
            let mut peak = DBFS_FLOOR_X10;
            for &v in &shifted_dbfs_x10[lo..=hi] {
                if v > peak {
                    peak = v;
                }
            }
            let _ = self.update(ch, peak, threshold_dbfs_x10);
        }
    }

    /// Export active channel records into `out`. Returns number of records written.
    pub fn export(&self, out: &mut [AirtimeRecord]) -> usize {
        let mut count = 0usize;
        for slot in &self.slots {
            if !slot.active || slot.total_hits == 0 {
                continue;
            }
            if count >= out.len() {
                break;
            }
            let duty = ((slot.busy_hits as u64 * 1_000) / slot.total_hits as u64)
                .min(SPW1_MAX_DUTY_PERMILLE as u64) as u16;
            let peak_dbfs = ((slot.peak_dbfs_x10 as i32) / 10).clamp(-128, 0) as i8;
            out[count] = AirtimeRecord {
                ch: slot.ch,
                peak_dbfs,
                duty_permille: duty,
            };
            count += 1;
        }
        count
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn golden_spw1_binary_and_json_round_trip() {
        let header = Spw1Header {
            flags: SPW1_FLAG_FFT_SHIFTED | SPW1_FLAG_HAS_AIRTIME,
            bin_count: 4,
            seq: 42,
            ts_us: 12_500_000,
            centre_freq_hz: 2_437_000_000,
            span_hz: 16_000_000,
            noise_floor_dbfs_x10: -785,
            airtime_count: 1,
            avg_log2: 2,
        };
        let bins = [-792i16, -788, -412, -790];
        let air = [AirtimeRecord {
            ch: 6,
            peak_dbfs: -41,
            duty_permille: 315,
        }];
        let mut buf = [0u8; 64];
        let len = encode_spw1_bin(&header, &bins, &air, &mut buf).unwrap();
        assert_eq!(len, 32 + 8 + 4 + 4);

        let view = decode_spw1_bin(&buf[..len]).unwrap();
        assert_eq!(view.header(), header);
        let mut out_bins = [0i16; 4];
        assert_eq!(view.copy_bins(&mut out_bins).unwrap(), 4);
        assert_eq!(out_bins, bins);
        let mut out_air = [AirtimeRecord::default(); 1];
        assert_eq!(view.copy_airtime(&mut out_air).unwrap(), 1);
        assert_eq!(out_air, air);

        // Emit golden hex for cross-check with JS waterfall decoder.
        let mut hex = std::string::String::new();
        for &b in &buf[..len] {
            use core::fmt::Write as _;
            let _ = write!(&mut hex, "{b:02x}");
        }
        assert_eq!(hex.len(), len * 2);
        // Deterministic sanity: magic prefix and known JSON format.
        assert!(hex.starts_with("53505731"));
        std::println!("GOLDEN_SPW1_HEX={hex}");

        let mut jbuf = [0u8; 512];
        let jlen = encode_spw1_json(&header, &bins, &air, &mut jbuf).unwrap();
        let json = core::str::from_utf8(&jbuf[..jlen]).unwrap();
        assert_eq!(
            json,
            "{\"type\":\"spw1\",\"v\":1,\"seq\":42,\"ts_us\":12500000,\"centre_freq_hz\":2437000000,\"span_hz\":16000000,\"flags\":3,\"avg_log2\":2,\"noise_floor_dbfs_x10\":-785,\"bins_dbfs_x10\":[-792,-788,-412,-790],\"airtime\":[{\"ch\":6,\"peak_dbfs\":-41,\"duty_permille\":315}]}"
        );
    }

    #[test]
    fn spw1_adversarial_rejections() {
        let header = Spw1Header {
            flags: SPW1_FLAG_FFT_SHIFTED,
            bin_count: 4,
            seq: 1,
            ts_us: 100,
            centre_freq_hz: 2_412_000_000,
            span_hz: 20_000_000,
            noise_floor_dbfs_x10: -900,
            airtime_count: 0,
            avg_log2: 0,
        };
        let bins = [-900i16, -850, -800, -900];
        let mut buf = [0u8; 64];
        let len = encode_spw1_bin(&header, &bins, &[], &mut buf).unwrap();

        // Truncated < 36 bytes
        assert_eq!(decode_spw1_bin(&buf[..35]), Err(SdrError::ParseError));
        // 1-bit CRC flip
        let mut flipped = buf;
        flipped[10] ^= 0x01;
        assert_eq!(decode_spw1_bin(&flipped[..len]), Err(SdrError::IntegrityFailed));
        // Trailing extra byte
        assert_eq!(decode_spw1_bin(&buf[..len + 1]), Err(SdrError::ParseError));

        // Invalid bin counts: 0, 300, 4096
        for bad_bins in [0u16, 300, 4096] {
            let mut b = buf;
            b[6..8].copy_from_slice(&bad_bins.to_le_bytes());
            let crc = crc32_ieee(&b[..len - 4]);
            b[len - 4..len].copy_from_slice(&crc.to_le_bytes());
            assert_eq!(decode_spw1_bin(&b[..len]), Err(SdrError::ParseError));
        }

        // airtime_count nonzero when HAS_AIRTIME == 0
        let mut bad_air = buf;
        bad_air[30] = 1;
        let crc = crc32_ieee(&bad_air[..len - 4]);
        bad_air[len - 4..len].copy_from_slice(&crc.to_le_bytes());
        assert_eq!(decode_spw1_bin(&bad_air[..len]), Err(SdrError::ParseError));

        // airtime_count > 16 with HAS_AIRTIME set
        let mut over_air = buf;
        over_air[5] = SPW1_FLAG_HAS_AIRTIME;
        over_air[30] = 17;
        assert_eq!(decode_spw1_bin(&over_air[..len]), Err(SdrError::ParseError));

        // Reserved flag bit 4 set
        let mut bad_flag = buf;
        bad_flag[5] = 0x10;
        assert_eq!(decode_spw1_bin(&bad_flag[..len]), Err(SdrError::ParseError));
    }

    #[test]
    fn ema_peak_hold_and_airtime_tracker() {
        let mut ema = [0i16; 4];
        let mut peak = [0i16; 4];
        let mut acc = SpectrumAccumulator::new(&mut ema, &mut peak, 1).unwrap();
        acc.push_frame(&[-800, -800, -400, -800]).unwrap();
        assert_eq!(acc.ema(), &[-800, -800, -400, -800]);
        assert_eq!(acc.peak(), &[-800, -800, -400, -800]);

        acc.push_frame(&[-800, -600, -800, -800]).unwrap();
        assert_eq!(acc.ema()[1], -700);
        assert_eq!(acc.peak()[1], -600);
        assert_eq!(acc.peak()[2], -400);

        acc.reset_peak();
        assert_eq!(acc.peak(), acc.ema());

        let mut tracker = AirtimeTracker::new();
        assert!(tracker.update(6, -500, -650));
        assert!(tracker.update(6, -700, -650));
        assert!(tracker.update(6, -420, -650));
        let mut recs = [AirtimeRecord::default(); 4];
        assert_eq!(tracker.export(&mut recs), 1);
        assert_eq!(recs[0].ch, 6);
        assert_eq!(recs[0].peak_dbfs, -42);
        assert_eq!(recs[0].duty_permille, 666);
    }
}
