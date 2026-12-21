//! Clean-room Iridium-style `25 ksymbols/s` (`50 kbps`) DQPSK/QPSK TDMA simplex burst modem.
//!
//! Parameters:
//! - Channel raster: `41.667 kHz` (`1616..=1626.5 MHz`, host IQ only)
//! - Symbol rate: `25_000 sym/s` (`50 kbps` DQPSK)
//! - Frame duration: `90 ms`, simplex burst window: `8.28 ms` (`207` symbols)
//! - Structure: unmodulated tone preamble (`16` or `64` symbols) + `12`-symbol BPSK unique word
//!   + `8 x BCH(31,21)` bit-interleaved Ring Alert (`IRA`) payload (`124` DQPSK symbols).
//!
//! Modulation (`modulate_ira_burst`) is gated behind `#[cfg(any(test, feature = "tx-lab"))]`
//! and requires a [`TxPermitToken`].

use crate::error::{NtnError, NtnResult};
use crate::math::{atan2_f32, floor_f64, sin_cos_f32, sqrt_f32, TAU_F64};
use crate::Iq16;
#[cfg(any(test, feature = "tx-lab"))]
use crate::TxPermitToken;

/// Symbol rate in symbols per second (`50 kbps` DQPSK).
pub const MSS_SYMBOL_RATE_HZ: f64 = 25_000.0;
/// Iridium channel raster spacing in Hz (`41.667 kHz`).
pub const MSS_CHANNEL_RASTER_HZ: f64 = 41_666.666_666_666_664;
/// TDMA frame duration in milliseconds.
pub const MSS_FRAME_DURATION_MS: f64 = 90.0;
/// Simplex burst duration in milliseconds (`207` symbols at `25 ksym/s`).
pub const MSS_BURST_DURATION_MS: f64 = 8.28;
/// Number of BPSK Unique Word symbols.
pub const MSS_UW_SYMS: usize = 12;
/// Number of `BCH(31,21)` codewords in one `IRA` payload.
pub const MSS_BCH_BLOCKS: usize = 8;
/// Coded bits per `BCH(31,21)` codeword.
pub const MSS_BCH_N: usize = 31;
/// Information bits per `BCH(31,21)` codeword.
pub const MSS_BCH_K: usize = 21;
/// Total interleaved payload bits (`8 * 31 = 248`).
pub const MSS_PAYLOAD_CODED_BITS: usize = MSS_BCH_BLOCKS * MSS_BCH_N;
/// Total payload DQPSK symbols (`248 / 2 = 124`).
pub const MSS_PAYLOAD_SYMS: usize = MSS_PAYLOAD_CODED_BITS / 2;

/// `BCH(31,21)` generator polynomial `x^10 + x^9 + x^8 + x^6 + x^5 + x^3 + 1` (`0x769`).
pub const MSS_BCH_GEN_POLY: u32 = 0x769;

/// Clean-room balanced 12-symbol BPSK Unique Word (6 `+1`, 6 `-1`, sharp autocorrelation).
/// Starts with `-1` to create an immediate transition out of the `+1` tone preamble.
pub const MSS_UW_BPSK: [i8; MSS_UW_SYMS] = [-1, 1, -1, -1, 1, -1, 1, 1, 1, -1, -1, 1];

/// Unmodulated tone preamble length in symbols.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PreambleLen {
    /// Short 16-symbol tone preamble (`152` symbols total = `6.08 ms`).
    Short16 = 16,
    /// Long 64-symbol simplex tone preamble (`200` symbols total = `8.00 ms`).
    Long64 = 64,
}

impl PreambleLen {
    #[inline]
    pub const fn symbols(self) -> usize {
        self as usize
    }

    #[inline]
    pub const fn total_burst_symbols(self) -> usize {
        self.symbols() + MSS_UW_SYMS + MSS_PAYLOAD_SYMS
    }
}

/// Modem configuration for MSS burst reception and lab transmission.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct MssModemConfig {
    /// Complex baseband sample rate in Hz (must be `>= 2 * 25_000`; `200_000 Hz` recommended).
    pub sample_rate_hz: f64,
    /// Expected tone preamble length (`Short16` or `Long64`).
    pub preamble_len: PreambleLen,
    /// Invert Q (`I - jQ`) for ESP32-S3 spectrally inverted captures.
    pub invert_q: bool,
    /// Maximum allowed absolute Doppler frequency offset in Hz during preamble acquisition.
    pub max_doppler_search_hz: f32,
}

impl MssModemConfig {
    pub fn validate(&self) -> NtnResult<()> {
        if !self.sample_rate_hz.is_finite()
            || self.sample_rate_hz < MSS_SYMBOL_RATE_HZ * 2.0
            || !self.max_doppler_search_hz.is_finite()
            || self.max_doppler_search_hz <= 0.0
            || self.max_doppler_search_hz as f64 >= self.sample_rate_hz * 0.49
        {
            return Err(NtnError::InvalidConfig);
        }
        Ok(())
    }

    /// Samples per symbol (`fs / 25_000`).
    #[inline]
    pub fn sps(&self) -> f64 {
        self.sample_rate_hz / MSS_SYMBOL_RATE_HZ
    }
}

/// Decoded Ring Alert (`IRA`)-style paging broadcast payload.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RingAlertPayload {
    /// Satellite identifier (`0..=127`).
    pub sat_id: u8,
    /// Spot-beam identifier (`0..=63`).
    pub beam_id: u8,
    /// Frame timestamp in `90 ms` ticks (`0..=1_048_575`, ~26 hours wrap).
    pub timestamp_ticks: u32,
    /// Number of paging slots advertised (`0..=4`).
    pub paging_slot_count: u8,
    /// Valid entries in `tmsi_list` (`0..=4`).
    pub tmsi_count: u8,
    /// Paged Temporary Mobile Subscriber Identities (active entries in `0..tmsi_count`).
    pub tmsi_list: [u32; 4],
}

impl RingAlertPayload {
    /// Pack payload into 8 × 21-bit words (`168` bits including an even parity check bit at bit 167).
    pub fn pack_words(&self) -> NtnResult<[u32; MSS_BCH_BLOCKS]> {
        if self.sat_id > 127
            || self.beam_id > 63
            || self.timestamp_ticks > 0x000f_ffff
            || self.paging_slot_count > 4
            || self.tmsi_count > 4
        {
            return Err(NtnError::InvalidBurst);
        }
        let mut bits = [0u8; MSS_BCH_BLOCKS * MSS_BCH_K];
        let mut pos = 0usize;
        put_bits(&mut bits, &mut pos, self.sat_id as u32, 7);
        put_bits(&mut bits, &mut pos, self.beam_id as u32, 6);
        put_bits(&mut bits, &mut pos, self.timestamp_ticks, 20);
        put_bits(&mut bits, &mut pos, self.paging_slot_count as u32, 3);
        put_bits(&mut bits, &mut pos, self.tmsi_count as u32, 3);
        for i in 0..4 {
            let v = if i < self.tmsi_count as usize {
                self.tmsi_list[i]
            } else {
                0
            };
            put_bits(&mut bits, &mut pos, v, 32);
        }
        let mut parity = 0u8;
        for &b in &bits[..pos] {
            parity ^= b;
        }
        bits[pos] = parity;

        let mut words = [0u32; MSS_BCH_BLOCKS];
        for (w_idx, word) in words.iter_mut().enumerate() {
            let mut v = 0u32;
            for bit_i in 0..MSS_BCH_K {
                v = (v << 1) | bits[w_idx * MSS_BCH_K + bit_i] as u32;
            }
            *word = v;
        }
        Ok(words)
    }

    /// Unpack 8 × 21-bit decoded words back into a validated `RingAlertPayload`.
    pub fn unpack_words(words: &[u32; MSS_BCH_BLOCKS]) -> NtnResult<Self> {
        let mut bits = [0u8; MSS_BCH_BLOCKS * MSS_BCH_K];
        for (w_idx, &word) in words.iter().enumerate() {
            if word >= (1 << MSS_BCH_K) {
                return Err(NtnError::InvalidBurst);
            }
            for bit_i in 0..MSS_BCH_K {
                bits[w_idx * MSS_BCH_K + bit_i] = ((word >> (MSS_BCH_K - 1 - bit_i)) & 1) as u8;
            }
        }
        let mut parity = 0u8;
        for &b in &bits[..167] {
            parity ^= b;
        }
        if parity != bits[167] {
            return Err(NtnError::FecUncorrectable);
        }

        let mut pos = 0usize;
        let sat_id = get_bits(&bits, &mut pos, 7) as u8;
        let beam_id = get_bits(&bits, &mut pos, 6) as u8;
        let timestamp_ticks = get_bits(&bits, &mut pos, 20);
        let paging_slot_count = get_bits(&bits, &mut pos, 3) as u8;
        let tmsi_count = get_bits(&bits, &mut pos, 3) as u8;
        if paging_slot_count > 4 || tmsi_count > 4 {
            return Err(NtnError::InvalidBurst);
        }
        let mut tmsi_list = [0u32; 4];
        for i in 0..4 {
            let v = get_bits(&bits, &mut pos, 32);
            if i < tmsi_count as usize {
                tmsi_list[i] = v;
            }
        }
        Ok(Self {
            sat_id,
            beam_id,
            timestamp_ticks,
            paging_slot_count,
            tmsi_count,
            tmsi_list,
        })
    }
}

#[inline]
fn put_bits(dst: &mut [u8], pos: &mut usize, val: u32, count: usize) {
    for i in (0..count).rev() {
        dst[*pos] = ((val >> i) & 1) as u8;
        *pos += 1;
    }
}

#[inline]
fn get_bits(src: &[u8], pos: &mut usize, count: usize) -> u32 {
    let mut out = 0u32;
    for _ in 0..count {
        out = (out << 1) | src[*pos] as u32;
        *pos += 1;
    }
    out
}

/// Result of a successful `IRA` burst demodulation and decode.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct MssDemodResult {
    pub payload: RingAlertPayload,
    /// Estimated carrier Doppler offset at the start of the burst in Hz.
    pub est_doppler_hz: f32,
    /// Estimated Doppler drift rate in Hz/s.
    pub est_drift_hz_s: f32,
    /// Normalised BPSK Unique Word correlation score (`0.0..=1.0`).
    pub uw_corr_score: f32,
    /// Estimated sample index of the first preamble symbol in the input slice.
    pub start_sample: usize,
    /// Total bit errors corrected across all 8 `BCH(31,21)` blocks.
    pub bch_errors_corrected: u16,
}

// --- GF(2^5) tables for BCH(31,21) with primitive polynomial x^5 + x^2 + 1 (0x25) ---

const GF_EXP: [u8; 31] = [
    1, 2, 4, 8, 16, 5, 10, 20, 13, 26, 17, 7, 14, 28, 29, 31, 27, 19, 3, 6, 12, 24, 21, 15, 30,
    25, 23, 11, 22, 9, 18,
];

const fn build_gf_log() -> [u8; 32] {
    let mut log = [0xffu8; 32];
    let mut i = 0usize;
    while i < 31 {
        log[GF_EXP[i] as usize] = i as u8;
        i += 1;
    }
    log
}

const GF_LOG: [u8; 32] = build_gf_log();

#[inline]
fn gf_mul(a: u8, b: u8) -> u8 {
    if a == 0 || b == 0 {
        return 0;
    }
    let idx = (GF_LOG[a as usize] as usize + GF_LOG[b as usize] as usize) % 31;
    GF_EXP[idx]
}

#[inline]
fn gf_inv(a: u8) -> u8 {
    if a == 0 {
        return 0;
    }
    let idx = (31 - GF_LOG[a as usize] as usize) % 31;
    GF_EXP[idx]
}

/// Systematic `BCH(31,21)` encoder using `g(x) = x^10 + x^9 + x^8 + x^6 + x^5 + x^3 + 1`.
/// Data occupies bits `10..=30`; parity sits in bits `0..=9`.
pub fn bch31_21_encode(data21: u32) -> NtnResult<u32> {
    if data21 >= (1 << MSS_BCH_K) {
        return Err(NtnError::InvalidRange);
    }
    let shifted = data21 << 10;
    let mut rem = shifted;
    for bit in (10..31).rev() {
        if ((rem >> bit) & 1) != 0 {
            rem ^= MSS_BCH_GEN_POLY << (bit - 10);
        }
    }
    Ok(shifted | (rem & 0x3ff))
}

fn bch_syndromes(cw31: u32) -> (u8, u8) {
    let mut s1 = 0u8;
    let mut s3 = 0u8;
    for i in 0..31usize {
        if ((cw31 >> i) & 1) != 0 {
            s1 ^= GF_EXP[i];
            s3 ^= GF_EXP[(i * 3) % 31];
        }
    }
    (s1, s3)
}

/// Algebraic `BCH(31,21)` decoder correcting up to 2 bit errors per 31-bit codeword.
/// Returns `(data21, errors_corrected)`.
pub fn bch31_21_decode(cw31: u32) -> NtnResult<(u32, u8)> {
    if cw31 >= (1 << MSS_BCH_N) {
        return Err(NtnError::InvalidRange);
    }
    let (s1, s3) = bch_syndromes(cw31);
    if s1 == 0 && s3 == 0 {
        return Ok((cw31 >> 10, 0));
    }
    if s1 == 0 {
        return Err(NtnError::FecUncorrectable);
    }

    let s1_sq = gf_mul(s1, s1);
    let s1_cu = gf_mul(s1_sq, s1);
    if s1_cu == s3 {
        // Single-bit error at position log(s1).
        let pos = GF_LOG[s1 as usize];
        let fixed = cw31 ^ (1u32 << pos);
        let (c1, c3) = bch_syndromes(fixed);
        if c1 != 0 || c3 != 0 {
            return Err(NtnError::FecUncorrectable);
        }
        return Ok((fixed >> 10, 1));
    }

    // Two-bit error locator polynomial: z^2 + s1*z + (s3/s1 + s1^2) = 0.
    let sigma2 = gf_mul(s3, gf_inv(s1)) ^ s1_sq;
    if sigma2 == 0 {
        return Err(NtnError::FecUncorrectable);
    }

    let mut roots = [0u8; 2];
    let mut found = 0usize;
    for pos in 0..31u8 {
        let x = GF_EXP[pos as usize];
        let eval = gf_mul(x, x) ^ gf_mul(s1, x) ^ sigma2;
        if eval == 0 {
            if found == 2 {
                return Err(NtnError::FecUncorrectable);
            }
            roots[found] = pos;
            found += 1;
        }
    }
    if found != 2 {
        return Err(NtnError::FecUncorrectable);
    }
    let fixed = cw31 ^ (1u32 << roots[0]) ^ (1u32 << roots[1]);
    let (c1, c3) = bch_syndromes(fixed);
    if c1 != 0 || c3 != 0 {
        return Err(NtnError::FecUncorrectable);
    }
    Ok((fixed >> 10, 2))
}

#[inline]
fn read_iq_norm(sample: Iq16, invert_q: bool) -> (f32, f32) {
    let re = sample.i as f32;
    let im = if invert_q {
        -(sample.q as f32)
    } else {
        sample.q as f32
    };
    (re, im)
}

/// Linearly interpolated complex sample at fractional index `idx` (with optional Q inversion).
#[inline]
fn sample_lerp_iq(buf: &[Iq16], idx: f64, invert_q: bool) -> (f32, f32) {
    if idx <= 0.0 {
        return read_iq_norm(buf[0], invert_q);
    }
    let max_idx = (buf.len() - 1) as f64;
    if idx >= max_idx {
        return read_iq_norm(buf[buf.len() - 1], invert_q);
    }
    let i0 = floor_f64(idx) as usize;
    let frac = (idx - i0 as f64) as f32;
    let (re0, im0) = read_iq_norm(buf[i0], invert_q);
    let (re1, im1) = read_iq_norm(buf[i0 + 1], invert_q);
    (re0 + (re1 - re0) * frac, im0 + (im1 - im0) * frac)
}

/// Evaluate a Root-Raised-Cosine (RRC) impulse response with roll-off `alpha` at
/// symbol-normalised time offset `u = t / T_sym`.
#[inline]
fn rrc_impulse(u: f32, alpha: f32) -> f32 {
    use core::f32::consts::PI;
    let au = if u < 0.0 { -u } else { u };
    if au < 1e-6 {
        return 1.0 - alpha + (4.0 * alpha / PI);
    }
    let four_au = 4.0 * alpha * au;
    if (four_au - 1.0).abs() < 1e-4 {
        let angle = PI / (4.0 * alpha);
        let (s, c) = sin_cos_f32(angle);
        return (alpha / sqrt_f32(2.0)) * ((1.0 + 2.0 / PI) * s + (1.0 - 2.0 / PI) * c);
    }
    let (s1, _) = sin_cos_f32(PI * u * (1.0 - alpha));
    let (_, c2) = sin_cos_f32(PI * u * (1.0 + alpha));
    let num = s1 + 4.0 * alpha * u * c2;
    let den = PI * u * (1.0 - four_au * four_au);
    num / den
}

/// RRC (`alpha = 0.4`, span `±2` symbols) Doppler-derotated matched-filter symbol sampler.
#[allow(clippy::too_many_arguments)]
fn sample_rrc_matched(
    buf: &[Iq16],
    center_idx: f64,
    sps: f64,
    ref_idx: f64,
    inv_fs: f64,
    f_hz: f64,
    df_dt: f64,
    invert_q: bool,
) -> (f32, f32) {
    const RRC_ALPHA: f32 = 0.4;
    let half_w = (2.0 * sps) as isize;
    let c_int = floor_f64(center_idx + 0.5) as isize;
    let lo = (c_int - half_w).max(0) as usize;
    let hi = ((c_int + half_w).min(buf.len() as isize - 1)).max(0) as usize;
    let inv_sps = 1.0 / sps;
    let mut acc_r = 0.0f32;
    let mut acc_i = 0.0f32;
    let mut w_sum = 0.0f32;
    for n in lo..=hi {
        let u = ((n as f64 - center_idx) * inv_sps) as f32;
        let h = rrc_impulse(u, RRC_ALPHA);
        let (re, im) = read_iq_norm(buf[n], invert_q);
        let ph = phase_at(n as f64, ref_idx, inv_fs, f_hz, df_dt);
        let (dr, di) = derotate(re, im, ph);
        acc_r += dr * h;
        acc_i += di * h;
        w_sum += h;
    }
    if w_sum > 1e-6 {
        (acc_r / w_sum, acc_i / w_sum)
    } else {
        let (re, im) = sample_lerp_iq(buf, center_idx, invert_q);
        let ph = phase_at(center_idx, ref_idx, inv_fs, f_hz, df_dt);
        derotate(re, im, ph)
    }
}

#[inline]
fn derotate(re: f32, im: f32, phase_rad: f32) -> (f32, f32) {
    let (s, c) = sin_cos_f32(-phase_rad);
    (re * c - im * s, re * s + im * c)
}

#[inline]
fn phase_at(sample_idx: f64, ref_idx: f64, inv_fs: f64, f_hz: f64, df_dt_hz_s: f64) -> f32 {
    let t = (sample_idx - ref_idx) * inv_fs;
    let cycles = f_hz * t + 0.5 * df_dt_hz_s * t * t;
    let frac = cycles - floor_f64(cycles);
    (frac * TAU_F64) as f32
}

#[cfg(any(test, feature = "tx-lab"))]
#[inline]
fn clamp_i16(v: f32) -> i16 {
    if v >= i16::MAX as f32 {
        i16::MAX
    } else if v <= i16::MIN as f32 {
        i16::MIN
    } else if v >= 0.0 {
        (v + 0.5) as i16
    } else {
        (v - 0.5) as i16
    }
}

/// Demodulate an Iridium-style `25 ksym/s` DQPSK/QPSK `IRA` simplex burst from baseband IQ.
///
/// Handles spectral inversion (`invert_q`), large LEO Doppler offsets (up to
/// `max_doppler_search_hz`, bounded by Nyquist), Doppler drift rate, arbitrary timing offset,
/// AWGN, and corrects up to 2 bit errors per `BCH(31,21)` codeword (interleaved across 8 blocks).
///
/// Designed for `#![no_std]` MCU targets with `< 1 KiB` stack usage.
pub fn demodulate_ira_burst(samples: &[Iq16], cfg: &MssModemConfig) -> NtnResult<MssDemodResult> {
    cfg.validate()?;
    let sps = cfg.sps();
    let inv_fs = 1.0 / cfg.sample_rate_hz;
    let pre_syms = cfg.preamble_len.symbols();
    let total_syms = cfg.preamble_len.total_burst_symbols();
    let min_samples = (total_syms as f64 * sps) as usize;
    if samples.len() < min_samples {
        return Err(NtnError::SyncNotFound);
    }

    // Step 1: Sliding lag-1 tone detector over the preamble window.
    // A pure tone shifted by any CFO within Nyquist has |sum(x[n]*conj(x[n-1]))| / sum(|x[n]|^2) ~ 1.
    let win_len = ((pre_syms.saturating_sub(2)) as f64 * sps) as usize;
    if win_len < 8 || samples.len() <= win_len + 2 {
        return Err(NtnError::SyncNotFound);
    }

    let mut best_win_score = 0.0f32;
    let mut best_win_start = 1usize;
    let mut best_r1_re = 0.0f32;
    let mut best_r1_im = 0.0f32;
    let mut best_energy = 0.0f32;

    // Maintain sliding sums in f64 to avoid drift across long capture buffers.
    let mut sum_re = 0.0f64;
    let mut sum_im = 0.0f64;
    let mut sum_e = 0.0f64;
    let max_n = samples.len();

    let lag_prod = |n: usize| -> (f64, f64, f64) {
        let (re0, im0) = read_iq_norm(samples[n - 1], cfg.invert_q);
        let (re1, im1) = read_iq_norm(samples[n], cfg.invert_q);
        let pr = re1 as f64 * re0 as f64 + im1 as f64 * im0 as f64;
        let pi = im1 as f64 * re0 as f64 - re1 as f64 * im0 as f64;
        let e = re1 as f64 * re1 as f64 + im1 as f64 * im1 as f64;
        (pr, pi, e)
    };

    // Prime initial window [1..1 + win_len].
    for n in 1..=(win_len) {
        let (pr, pi, e) = lag_prod(n);
        sum_re += pr;
        sum_im += pi;
        sum_e += e;
    }

    let eval_win = |sr: f64, si: f64, se: f64| -> (f32, f32) {
        if se <= 1.0 {
            return (0.0, 0.0);
        }
        let mag = crate::math::sqrt_f64(sr * sr + si * si);
        let coh = mag / se;
        // Weight coherence strongly while scaling by amplitude to suppress quiet noise streaks.
        let score = if coh > 0.50 {
            (coh * coh * crate::math::sqrt_f64(se)) as f32
        } else {
            0.0
        };
        (score, coh as f32)
    };

    let (sc0, _coh0) = eval_win(sum_re, sum_im, sum_e);
    if sc0 > best_win_score {
        best_win_score = sc0;
        best_win_start = 1;
        best_r1_re = sum_re as f32;
        best_r1_im = sum_im as f32;
        best_energy = sum_e as f32;
    }

    let mut n = win_len + 1;
    while n < max_n {
        let (old_r, old_i, old_e) = lag_prod(n - win_len);
        let (new_r, new_i, new_e) = lag_prod(n);
        sum_re += new_r - old_r;
        sum_im += new_i - old_i;
        sum_e += new_e - old_e;
        let start = n - win_len + 1;
        let (sc, _) = eval_win(sum_re, sum_im, sum_e);
        if sc > best_win_score {
            best_win_score = sc;
            best_win_start = start;
            best_r1_re = sum_re as f32;
            best_r1_im = sum_im as f32;
            best_energy = sum_e as f32;
        }
        n += 1;
    }

    if best_win_score <= 0.0 || best_energy <= 1.0 {
        return Err(NtnError::SyncNotFound);
    }

    let f_coarse = atan2_f32(best_r1_im, best_r1_re) as f64 * cfg.sample_rate_hz / TAU_F64;
    if crate::math::abs_f64(f_coarse) > cfg.max_doppler_search_hz as f64 {
        return Err(NtnError::SyncNotFound);
    }

    // Estimate coarse Doppler drift rate from the two halves of the detected preamble window.
    let half = win_len / 2;
    let mut drift_est = 0.0f64;
    if pre_syms >= 32 && half >= 16 {
        let (mut r0, mut i0) = (0.0f64, 0.0f64);
        let (mut r1, mut i1) = (0.0f64, 0.0f64);
        for k in best_win_start..(best_win_start + half) {
            let (pr, pi, _) = lag_prod(k);
            r0 += pr;
            i0 += pi;
        }
        for k in (best_win_start + half)..(best_win_start + 2 * half) {
            let (pr, pi, _) = lag_prod(k);
            r1 += pr;
            i1 += pi;
        }
        let f0 = atan2_f32(i0 as f32, r0 as f32) as f64 * cfg.sample_rate_hz / TAU_F64;
        let f1 = atan2_f32(i1 as f32, r1 as f32) as f64 * cfg.sample_rate_hz / TAU_F64;
        let raw_drift = (f1 - f0) / (half as f64 * inv_fs);
        // Clamp against noise-driven drift spikes; fine payload tracking removes residual.
        drift_est = raw_drift.clamp(-2500.0, 2500.0);
    }

    // Step 2: Search for the 12-symbol BPSK Unique Word near the end of the preamble window.
    let est_uw_start = best_win_start as f64 + (pre_syms.saturating_sub(1)) as f64 * sps;
    let search_span = (8.0 * sps) as isize;
    let min_uw = (est_uw_start as isize - search_span).max(0) as usize;
    let payload_end_margin = ((MSS_UW_SYMS + MSS_PAYLOAD_SYMS - 1) as f64 * sps) as usize + 1;
    if samples.len() <= payload_end_margin {
        return Err(NtnError::SyncNotFound);
    }
    let max_uw = (est_uw_start as isize + search_span)
        .min((samples.len() - payload_end_margin) as isize) as usize;
    if min_uw > max_uw {
        return Err(NtnError::SyncNotFound);
    }

    let ref_idx = best_win_start as f64;
    let eval_uw = |uw_start: f64, f_hz: f64, df_dt: f64| -> (f32, f32, f32, f32, f32) {
        let mut c0_re = 0.0f32;
        let mut c0_im = 0.0f32;
        let mut c1_re = 0.0f32;
        let mut c1_im = 0.0f32;
        let mut energy = 0.0f32;
        for (k, &uw_bit) in MSS_UW_BPSK.iter().enumerate() {
            let idx = uw_start + k as f64 * sps;
            let (dr, di) = sample_rrc_matched(
                samples,
                idx,
                sps,
                ref_idx,
                inv_fs,
                f_hz,
                df_dt,
                cfg.invert_q,
            );
            energy += dr * dr + di * di;
            let s = uw_bit as f32;
            if k < MSS_UW_SYMS / 2 {
                c0_re += dr * s;
                c0_im += di * s;
            } else {
                c1_re += dr * s;
                c1_im += di * s;
            }
        }
        let cr = c0_re + c1_re;
        let ci = c0_im + c1_im;
        let mag = sqrt_f32(cr * cr + ci * ci);
        let norm = if energy > 1.0 {
            mag / sqrt_f32(MSS_UW_SYMS as f32 * energy)
        } else {
            0.0
        };
        (norm, c0_re, c0_im, c1_re, c1_im)
    };

    let mut best_uw_score = 0.0f32;
    let mut best_uw_idx = min_uw as f64;
    let mut best_c = (0.0f32, 0.0f32, 0.0f32, 0.0f32);
    for cand in min_uw..=max_uw {
        let (sc, c0r, c0i, c1r, c1i) = eval_uw(cand as f64, f_coarse, drift_est);
        if sc > best_uw_score {
            best_uw_score = sc;
            best_uw_idx = cand as f64;
            best_c = (c0r, c0i, c1r, c1i);
        }
    }

    // Refine timing to 0.25-sample precision around the integer UW peak.
    let base_uw = best_uw_idx;
    for q in -4..=4 {
        let cand = base_uw + q as f64 * 0.25;
        if cand < 0.0 || cand + payload_end_margin as f64 >= samples.len() as f64 {
            continue;
        }
        let (sc, c0r, c0i, c1r, c1i) = eval_uw(cand, f_coarse, drift_est);
        if sc > best_uw_score {
            best_uw_score = sc;
            best_uw_idx = cand;
            best_c = (c0r, c0i, c1r, c1i);
        }
    }

    if best_uw_score < 0.55 {
        return Err(NtnError::SyncNotFound);
    }

    // Fine CFO correction from phase rotation between first and second half of the UW.
    let (c0r, c0i, c1r, c1i) = best_c;
    let cross_re = c1r * c0r + c1i * c0i;
    let cross_im = c1i * c0r - c1r * c0i;
    let half_uw_dt = (MSS_UW_SYMS as f64 * 0.5) / MSS_SYMBOL_RATE_HZ;
    let f_fine = atan2_f32(cross_im, cross_re) as f64 / (TAU_F64 * half_uw_dt);
    let f_est = f_coarse + f_fine;

    // Step 3: Differential QPSK demodulation with decision-directed 2nd-order frequency loop.
    // Anchor prev_sym on the last UW symbol normalised by its known BPSK sign (+1).
    let last_uw_idx = best_uw_idx + (MSS_UW_SYMS - 1) as f64 * sps;
    let (mut prev_re, mut prev_im) = sample_rrc_matched(
        samples,
        last_uw_idx,
        sps,
        ref_idx,
        inv_fs,
        f_est,
        drift_est,
        cfg.invert_q,
    );
    let last_sign = MSS_UW_BPSK[MSS_UW_SYMS - 1] as f32;
    prev_re *= last_sign;
    prev_im *= last_sign;

    // Track residual frequency error in radians per symbol.
    let mut omega_res = 0.0f32;
    let mut omega_int = 0.0f32;
    const KP: f32 = 0.08;
    const KI: f32 = 0.004;

    // Collect 248 channel bits directly into 8 interleaved 31-bit codewords.
    let mut codewords = [0u32; MSS_BCH_BLOCKS];
    let payload_start = best_uw_idx + MSS_UW_SYMS as f64 * sps;

    for sym_k in 0..MSS_PAYLOAD_SYMS {
        let idx = payload_start + sym_k as f64 * sps;
        if idx >= samples.len() as f64 {
            return Err(NtnError::SyncNotFound);
        }
        let (cr, ci) = sample_rrc_matched(
            samples,
            idx,
            sps,
            ref_idx,
            inv_fs,
            f_est,
            drift_est,
            cfg.invert_q,
        );

        // Differential product: d = curr * conj(prev).
        let dr = cr * prev_re + ci * prev_im;
        let di = ci * prev_re - cr * prev_im;
        let (d_re, d_im) = derotate(dr, di, omega_res);

        // Gray-coded DQPSK decision:
        // 00 -> 0 deg (+1), 01 -> +90 deg (+j), 11 -> 180 deg (-1), 10 -> -90 deg (-j).
        let (b0, b1, er_re, er_im) = if d_re >= d_im.abs() {
            (0u8, 0u8, d_re, d_im)
        } else if d_im > d_re.abs() {
            (0u8, 1u8, d_im, -d_re)
        } else if -d_re >= d_im.abs() {
            (1u8, 1u8, -d_re, -d_im)
        } else {
            (1u8, 0u8, -d_im, d_re)
        };

        let phase_err = atan2_f32(er_im, er_re);
        omega_int += KI * phase_err;
        omega_res = (omega_res + KP * phase_err + omega_int).clamp(-0.6, 0.6);

        prev_re = cr;
        prev_im = ci;

        // De-interleave bit stream: bit_idx = col * 8 + block.
        let bit_idx0 = sym_k * 2;
        let col0 = bit_idx0 / MSS_BCH_BLOCKS;
        let blk0 = bit_idx0 % MSS_BCH_BLOCKS;
        codewords[blk0] |= (b0 as u32) << (MSS_BCH_N - 1 - col0);

        let bit_idx1 = bit_idx0 + 1;
        let col1 = bit_idx1 / MSS_BCH_BLOCKS;
        let blk1 = bit_idx1 % MSS_BCH_BLOCKS;
        codewords[blk1] |= (b1 as u32) << (MSS_BCH_N - 1 - col1);
    }

    // Step 4: Decode all 8 BCH(31,21) codewords and unpack the Ring Alert payload.
    let mut words = [0u32; MSS_BCH_BLOCKS];
    let mut total_errs = 0u16;
    for (i, &cw) in codewords.iter().enumerate() {
        let (data21, errs) = bch31_21_decode(cw)?;
        words[i] = data21;
        total_errs = total_errs.saturating_add(errs as u16);
    }
    let payload = RingAlertPayload::unpack_words(&words)?;

    let est_start = if best_uw_idx >= pre_syms as f64 * sps {
        (best_uw_idx - pre_syms as f64 * sps + 0.5) as usize
    } else {
        0
    };

    Ok(MssDemodResult {
        payload,
        est_doppler_hz: f_est as f32,
        est_drift_hz_s: drift_est as f32,
        uw_corr_score: best_uw_score,
        start_sample: est_start,
        bch_errors_corrected: total_errs,
    })
}

/// Modulate a `RingAlertPayload` into an Iridium-style `25 ksym/s` DQPSK/QPSK simplex burst
/// with Root-Raised-Cosine (`alpha = 0.4`) pulse shaping.
///
/// Strictly gated behind `tx-lab` (or unit/integration tests) and requires a [`TxPermitToken`].
#[cfg(any(test, feature = "tx-lab"))]
pub fn modulate_ira_burst(
    _permit: &TxPermitToken,
    payload: &RingAlertPayload,
    cfg: &MssModemConfig,
    amplitude: i16,
    output: &mut [Iq16],
) -> NtnResult<usize> {
    cfg.validate()?;
    if amplitude <= 0 {
        return Err(NtnError::InvalidConfig);
    }
    let sps = cfg.sps();
    let pre_syms = cfg.preamble_len.symbols();
    let total_syms = cfg.preamble_len.total_burst_symbols();
    let out_len = crate::math::round_i64(total_syms as f64 * sps) as usize;
    if output.len() < out_len {
        return Err(NtnError::BufferTooSmall);
    }

    // Encode 8 x BCH(31,21) codewords.
    let words = payload.pack_words()?;
    let mut codewords = [0u32; MSS_BCH_BLOCKS];
    for (i, &w) in words.iter().enumerate() {
        codewords[i] = bch31_21_encode(w)?;
    }

    const MAX_BURST_SYMS: usize = PreambleLen::Long64.total_burst_symbols();
    const RRC_ALPHA: f32 = 0.4;
    const RRC_HALF_SPAN: isize = 4;

    // Build complex symbol stream on the stack (<= 200 symbols = 1.6 KiB, zero heap).
    let mut syms = [(0.0f32, 0.0f32); MAX_BURST_SYMS];
    let mut sym_idx = 0usize;

    // Tone preamble: unmodulated +1 (phase = 0).
    for _ in 0..pre_syms {
        syms[sym_idx] = (1.0, 0.0);
        sym_idx += 1;
    }

    // BPSK Unique Word: +1 -> phase 0, -1 -> phase pi.
    let mut cur_phase = 0.0f32;
    for &uw in &MSS_UW_BPSK {
        let ph = if uw > 0 { 0.0 } else { core::f32::consts::PI };
        let (s, c) = sin_cos_f32(ph);
        syms[sym_idx] = (c, s);
        cur_phase = ph;
        sym_idx += 1;
    }

    // Differential QPSK payload: anchor symbol 0 on normalised UW reference (+1 phase = 0).
    // Wrap `cur_phase` into `[-pi, pi]` on every symbol to prevent unbounded float growth.
    for sym_k in 0..MSS_PAYLOAD_SYMS {
        let bit_idx0 = sym_k * 2;
        let col0 = bit_idx0 / MSS_BCH_BLOCKS;
        let blk0 = bit_idx0 % MSS_BCH_BLOCKS;
        let b0 = ((codewords[blk0] >> (MSS_BCH_N - 1 - col0)) & 1) as u8;

        let bit_idx1 = bit_idx0 + 1;
        let col1 = bit_idx1 / MSS_BCH_BLOCKS;
        let blk1 = bit_idx1 % MSS_BCH_BLOCKS;
        let b1 = ((codewords[blk1] >> (MSS_BCH_N - 1 - col1)) & 1) as u8;

        let step = match (b0, b1) {
            (0, 0) => 0.0,
            (0, 1) => core::f32::consts::FRAC_PI_2,
            (1, 1) => core::f32::consts::PI,
            _ => -core::f32::consts::FRAC_PI_2,
        };
        cur_phase += step;
        while cur_phase > core::f32::consts::PI {
            cur_phase -= core::f32::consts::TAU;
        }
        while cur_phase < -core::f32::consts::PI {
            cur_phase += core::f32::consts::TAU;
        }
        let (s, c) = sin_cos_f32(cur_phase);
        syms[sym_idx] = (c, s);
        sym_idx += 1;
    }

    // Normalise RRC taps so a continuous +1 preamble has steady-state amplitude `amplitude`.
    let mut dc_gain = 0.0f32;
    let mut k_dc = -RRC_HALF_SPAN;
    while k_dc <= RRC_HALF_SPAN {
        dc_gain += rrc_impulse(k_dc as f32, RRC_ALPHA);
        k_dc += 1;
    }
    let scale = (amplitude as f32) / dc_gain;
    let inv_sps = 1.0 / sps;

    // Convolve symbols with truncated RRC (`alpha = 0.4`, span `±4` symbols).
    for (n, slot) in output[..out_len].iter_mut().enumerate() {
        let t_sym = (n as f64 + 0.5) * inv_sps - 0.5;
        let center = floor_f64(t_sym + 0.5) as isize;
        let lo = (center - RRC_HALF_SPAN).max(0);
        let hi = (center + RRC_HALF_SPAN).min(total_syms as isize - 1);

        let mut acc_i = 0.0f32;
        let mut acc_q = 0.0f32;
        let mut s = lo;
        while s <= hi {
            let u = (t_sym - s as f64) as f32;
            let h = rrc_impulse(u, RRC_ALPHA);
            let (si, sq) = syms[s as usize];
            acc_i += si * h;
            acc_q += sq * h;
            s += 1;
        }
        let i_val = clamp_i16(acc_i * scale);
        let q_val = clamp_i16(if cfg.invert_q { -acc_q * scale } else { acc_q * scale });
        *slot = Iq16::new(i_val, q_val);
    }

    Ok(out_len)
}
