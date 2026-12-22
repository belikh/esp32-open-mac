//! Blind LoRa / FSK / CW STFT parameter estimator.
//!
//! Uses a fixed-point sliding-hop STFT (`128 / 256 / 512`, 50% hop) with pure-`core`
//! integer arithmetic and `< 3 KiB` stack per call. Estimates occupied bandwidth
//! (snapped to `125 / 250 / 500 kHz`), LoRa spreading factor (`SF5..=SF12`),
//! preamble up-chirp count, CFO, SNR, and confidence.
//!
//! Strictly `#![no_std]` compatible (`core` only) with zero heap allocation.

use core::fmt::{self, Write};

use crate::dsp::{
    apply_hann_window, clamp_i16, fft_q15, fft_shift_index, fft_twiddle_q15, power_ratio_db_x10,
    round_shift_i32, C16, Q15_ONE,
};
use crate::SdrError;

/// Standard LoRa channel bandwidths used for snapping (Hz).
pub const LORA_BANDWIDTHS_HZ: [u32; 3] = [125_000, 250_000, 500_000];
/// Minimum LoRa spreading factor estimated.
pub const LORA_SF_MIN: u8 = 5;
/// Maximum LoRa spreading factor estimated.
pub const LORA_SF_MAX: u8 = 12;
/// Maximum supported STFT frame length (keeps stack `< 3 KiB`).
pub const MAX_STFT_FFT_N: usize = 512;
/// Maximum number of STFT frames analysed per call (keeps stack compact).
///
/// With a 50% hop, one call inspects at most `(MAX_STFT_FRAMES - 1) * (fft_n / 2) + fft_n`
/// samples (`6_208` at `fft_n = 128`, `12_416` at `fft_n = 256`, `24_832` at `fft_n = 512`).
/// For SF12 at 1 MS/s (`32_768` samples per chirp), this covers less than one chirp
/// (reporting at most `preamble_chirps = 1`). Decimate the input before calling if
/// full SF12 preamble counting is required.
const MAX_STFT_FRAMES: usize = 96;
/// Minimum hops per chirp required for reliable high-confidence LoRa STFT estimates.
const MIN_RELIABLE_HOPS_PER_CHIRP: u32 = 8;
/// Active-frame threshold above per-frame noise median (`dB * 10`, `8.0 dB`).
const ACTIVE_SNR_THRESH_DB_X10: i16 = 80;

/// Detected burst modulation family.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModulationKind {
    Unknown,
    LoRa,
    Fsk,
    Cw,
}

impl ModulationKind {
    /// Lowercase wire string used by [`encode_estimate_json`].
    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            ModulationKind::Unknown => "unknown",
            ModulationKind::LoRa => "lora",
            ModulationKind::Fsk => "fsk",
            ModulationKind::Cw => "cw",
        }
    }
}

/// Blind parameter estimate for one IQ burst.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SignalEstimate {
    pub mod_kind: ModulationKind,
    pub fft_n: u16,
    pub sample_rate_hz: u32,
    pub bw_measured_hz: u32,
    pub bw_hz: u32,
    pub sf: Option<u8>,
    pub preamble_chirps: u8,
    pub cfo_hz: i32,
    pub snr_db_x10: i16,
    pub confidence_permille: u16,
    pub active_frames: u16,
}

impl SignalEstimate {
    /// Construct an empty low-confidence estimate.
    #[inline]
    pub const fn unknown(fft_n: u16, sample_rate_hz: u32) -> Self {
        Self {
            mod_kind: ModulationKind::Unknown,
            fft_n,
            sample_rate_hz,
            bw_measured_hz: 0,
            bw_hz: 0,
            sf: None,
            preamble_chirps: 0,
            cfo_hz: 0,
            snr_db_x10: 0,
            confidence_permille: 0,
            active_frames: 0,
        }
    }
}

/// Return `true` when `fft_n` is a supported STFT size (`128`, `256`, or `512`).
#[inline]
pub const fn is_valid_stft_size(fft_n: usize) -> bool {
    matches!(fft_n, 128 | 256 | 512)
}

/// Snap a measured occupied bandwidth (Hz) to `{125_000, 250_000, 500_000}`.
/// Returns `(snapped_bw_hz, snap_quality_permille)`.
///
/// Boundaries:
/// - `< 187_500 Hz` -> `125_000 Hz`
/// - `187_500..=375_000 Hz` -> `250_000 Hz`
/// - `> 375_000 Hz` -> `500_000 Hz`
pub const fn snap_lora_bandwidth_hz(measured_hz: u32) -> (u32, u16) {
    let snapped = if measured_hz < 187_500 {
        125_000
    } else if measured_hz <= 375_000 {
        250_000
    } else {
        500_000
    };
    let diff = measured_hz.abs_diff(snapped);
    let err_permille = (diff as u64 * 1_000) / (snapped as u64);
    let quality = if err_permille >= 1_000 {
        0
    } else {
        (1_000 - err_permille) as u16
    };
    (snapped, quality)
}

/// Estimate LoRa spreading factor (`SF5..=SF12`) from bandwidth (Hz) and
/// measured chirp slope magnitude (`Hz / s`).
///
/// Theoretical LoRa slope: `S = BW^2 / 2^SF`.
/// Returns `Some((sf, quality_permille))` or `None` for zero inputs.
pub fn estimate_sf_from_slope(bw_hz: u32, slope_hz_per_s: u64) -> Option<(u8, u16)> {
    if bw_hz == 0 || slope_hz_per_s == 0 {
        return None;
    }
    let bw2 = (bw_hz as u128) * (bw_hz as u128);
    let meas = slope_hz_per_s as u128;

    let mut best_sf = LORA_SF_MIN;
    let mut best_ratio_x1000 = u128::MAX;

    let mut sf = LORA_SF_MIN;
    while sf <= LORA_SF_MAX {
        let theo = bw2 >> sf;
        if theo > 0 {
            let ratio_x1000 = if meas >= theo {
                (meas * 1_000) / theo
            } else {
                (theo * 1_000) / meas
            };
            if ratio_x1000 < best_ratio_x1000 {
                best_ratio_x1000 = ratio_x1000;
                best_sf = sf;
            }
        }
        sf += 1;
    }

    // 1000 = exact slope match, 1414 (sqrt(2)) = midpoint between adjacent SFs.
    let quality = if best_ratio_x1000 <= 1_000 {
        1_000
    } else if best_ratio_x1000 >= 2_000 {
        0
    } else {
        (2_000 - best_ratio_x1000) as u16
    };
    Some((best_sf, quality))
}

/// Pure-`core` radix-2 DIT FFT for `N = 128` using `dsp::fft_twiddle_q15`.
fn fft_128_q15(buf: &mut [C16]) -> Result<(), SdrError> {
    const N: usize = 128;
    if buf.len() != N {
        return Err(SdrError::InvalidArg);
    }

    let mut j = 0usize;
    for i in 1..N {
        let mut bit = N >> 1;
        while (j & bit) != 0 {
            j ^= bit;
            bit >>= 1;
        }
        j ^= bit;
        if i < j {
            buf.swap(i, j);
        }
    }

    let mut len = 2usize;
    while len <= N {
        let half = len >> 1;
        let tw_step = N / len;
        let mut base = 0usize;
        while base < N {
            let mut k = 0usize;
            while k < half {
                let tw = fft_twiddle_q15(k * tw_step, N);
                let u = buf[base + k];
                let v = buf[base + k + half];
                let ti = round_shift_i32((v.i as i32) * (tw.i as i32) - (v.q as i32) * (tw.q as i32), 15);
                let tq = round_shift_i32((v.i as i32) * (tw.q as i32) + (v.q as i32) * (tw.i as i32), 15);
                let ui = u.i as i32;
                let uq = u.q as i32;
                buf[base + k] = C16 {
                    i: clamp_i16(round_shift_i32(ui + ti, 1).clamp(-Q15_ONE, Q15_ONE)),
                    q: clamp_i16(round_shift_i32(uq + tq, 1).clamp(-Q15_ONE, Q15_ONE)),
                };
                buf[base + k + half] = C16 {
                    i: clamp_i16(round_shift_i32(ui - ti, 1).clamp(-Q15_ONE, Q15_ONE)),
                    q: clamp_i16(round_shift_i32(uq - tq, 1).clamp(-Q15_ONE, Q15_ONE)),
                };
                k += 1;
            }
            base += len;
        }
        len <<= 1;
    }
    Ok(())
}

#[inline]
fn run_stft_fft(buf: &mut [C16]) -> Result<(), SdrError> {
    if buf.len() == 128 {
        fft_128_q15(buf)
    } else {
        fft_q15(buf)
    }
}

/// Return `(clean_start, clean_end)` excluding a single wrap-straddling boundary
/// frame whose step deviates markedly from the linear ramp interior step.
#[inline]
fn clean_ramp_bounds(peak_bins: &[u16], s: usize, e: usize) -> (usize, usize) {
    let mut cs = s;
    let mut ce = e;
    if ce >= cs + 3 {
        let interior_steps = (ce - (cs + 1)) as i32;
        let interior_span = peak_bins[ce] as i32 - peak_bins[cs + 1] as i32;
        if interior_steps > 0 && interior_span > 0 {
            let avg_step = interior_span / interior_steps;
            let tol = (avg_step / 5).max(2);
            let first_step = peak_bins[cs + 1] as i32 - peak_bins[cs] as i32;
            if (first_step - avg_step).abs() > tol {
                cs += 1;
            }
        }
    }
    if ce >= cs + 3 {
        let interior_steps = ((ce - 1) - cs) as i32;
        let interior_span = peak_bins[ce - 1] as i32 - peak_bins[cs] as i32;
        if interior_steps > 0 && interior_span > 0 {
            let avg_step = interior_span / interior_steps;
            let tol = (avg_step / 5).max(2);
            let last_step = peak_bins[ce] as i32 - peak_bins[ce - 1] as i32;
            if (last_step - avg_step).abs() > tol {
                ce -= 1;
            }
        }
    }
    (cs, ce)
}

/// Convert shifted bin index `[0..n)` to signed frequency offset in Hz.
#[inline]
const fn shifted_bin_hz(shifted_bin: usize, n: usize, sample_rate_hz: u32) -> i32 {
    let signed_bin = shifted_bin as i64 - (n as i64 / 2);
    (signed_bin * sample_rate_hz as i64 / n as i64) as i32
}

/// Perform blind STFT estimation on Q15 baseband samples with 50% hop overlap.
///
/// Stack usage stays under 3 KiB (`[C16; 512]` = 2048 B + compact frame summaries).
/// Because at most `MAX_STFT_FRAMES` (96) overlapping frames are scanned per call,
/// very long symbols such as SF12 at 1 MS/s (`32_768` samples/chirp > `24_832` max
/// window at `fft_n = 512`) cover less than one full chirp and cap `preamble_chirps`
/// accordingly.
pub fn estimate_burst(
    samples: &[C16],
    fft_n: usize,
    sample_rate_hz: u32,
) -> Result<SignalEstimate, SdrError> {
    if !is_valid_stft_size(fft_n) || sample_rate_hz == 0 || samples.len() < fft_n {
        return Err(SdrError::InvalidArg);
    }

    let hop = fft_n / 2;
    let total_frames = ((samples.len() - fft_n) / hop + 1).min(MAX_STFT_FRAMES);
    let mut work = [C16::zero(); MAX_STFT_FFT_N];

    // Compact per-frame summaries (avoid large stack arrays).
    let mut peak_bins = [0u16; MAX_STFT_FRAMES];
    let mut frame_snr = [0i16; MAX_STFT_FRAMES];
    let mut active_mask = [false; MAX_STFT_FRAMES];
    let mut bin_hits = [0u64; 8]; // 512-bit mask of active peak bins

    let mut total_peak_p: u128 = 0;
    let mut total_noise_p: u128 = 0;
    let mut min_active_bin = fft_n;
    let mut max_active_bin = 0usize;
    let mut active_frames: usize = 0;

    for frame_idx in 0..total_frames {
        let start = frame_idx * hop;
        let slice = &mut work[..fft_n];
        slice.copy_from_slice(&samples[start..start + fft_n]);
        apply_hann_window(slice);
        run_stft_fft(slice)?;

        let mut peak_p: u64 = 0;
        let mut peak_shifted = 0usize;
        let mut sum_p: u128 = 0;
        for (bin, &s) in slice.iter().enumerate() {
            let p = s.mag_sq();
            sum_p += p as u128;
            if p > peak_p {
                peak_p = p;
                peak_shifted = fft_shift_index(bin, fft_n);
            }
        }

        // Mean excluding peak bin approximates local noise floor cleanly.
        let rest_p = sum_p.saturating_sub(peak_p as u128);
        let noise_p = if fft_n > 1 {
            rest_p / (fft_n as u128 - 1)
        } else {
            0
        };
        let snr = if peak_p == 0 {
            0
        } else if noise_p == 0 {
            600 // Clean noiseless tone/chirp floor cap (+60.0 dB)
        } else {
            power_ratio_db_x10(peak_p as u128, noise_p).max(0)
        };

        peak_bins[frame_idx] = peak_shifted as u16;
        frame_snr[frame_idx] = snr;

        if peak_p > 0 && snr >= ACTIVE_SNR_THRESH_DB_X10 {
            active_mask[frame_idx] = true;
            active_frames += 1;
            total_peak_p += peak_p as u128;
            total_noise_p += noise_p;
            bin_hits[peak_shifted >> 6] |= 1u64 << (peak_shifted & 63);
            if peak_shifted < min_active_bin {
                min_active_bin = peak_shifted;
            }
            if peak_shifted > max_active_bin {
                max_active_bin = peak_shifted;
            }
        }
    }

    if active_frames == 0 {
        return Ok(SignalEstimate::unknown(fft_n as u16, sample_rate_hz));
    }

    let avg_peak_p = total_peak_p / active_frames as u128;
    let avg_noise_p = total_noise_p / active_frames as u128;
    let snr_db_x10 = if avg_peak_p == 0 {
        0
    } else if avg_noise_p == 0 {
        600
    } else {
        power_ratio_db_x10(avg_peak_p, avg_noise_p).max(0)
    };

    // Unique active peak bins and peak-to-peak occupied bandwidth.
    let unique_bins: usize = bin_hits.iter().map(|w| w.count_ones() as usize).sum();
    let bin_hz = (sample_rate_hz / fft_n as u32).max(1);
    let span_bins = max_active_bin.saturating_sub(min_active_bin) + 1;
    let bw_measured_hz = (span_bins as u32).saturating_mul(bin_hz);
    let cfo_min_hz = shifted_bin_hz(min_active_bin, fft_n, sample_rate_hz);
    let cfo_max_hz = shifted_bin_hz(max_active_bin, fft_n, sample_rate_hz);
    let cfo_hz = ((cfo_min_hz as i64 + cfo_max_hz as i64) / 2) as i32;

    // Pure white noise check: peak bins scatter randomly across the entire FFT.
    // Measure monotonic ramp behaviour vs random jumps.
    let mut up_steps: usize = 0;
    let mut down_steps: usize = 0;
    let mut flat_steps: usize = 0;
    let mut wrap_down_events: usize = 0;
    let mut big_jumps: usize = 0;
    let mut preamble_chirps: u8 = 0;
    let mut slope_sum: u128 = 0;
    let mut slope_count: u32 = 0;
    let mut ramp_cfo_sum_hz: i128 = 0;
    let mut ramp_cfo_count: u32 = 0;

    // Track continuous up-chirp segments for accurate SF estimation even when
    // single-hop frequency step is sub-bin.
    let wrap_thresh_bins = ((span_bins * 55) / 100).max(2);
    let mut seg_active = false;
    let mut seg_start_frame = 0usize;
    let mut seg_start_bin = 0i32;
    let mut seg_last_frame = 0usize;
    let mut seg_last_bin = 0i32;
    let mut seg_positive_moves: usize = 0;
    let mut preamble_open = true;

    let mut prev_active: Option<usize> = None;
    for frame_idx in 0..total_frames {
        if !active_mask[frame_idx] {
            if seg_active
                && seg_last_frame > seg_start_frame
                && seg_last_bin > seg_start_bin
                && seg_positive_moves >= 2
            {
                let df_hz = (seg_last_bin - seg_start_bin) as u64 * bin_hz as u64;
                let df_bins = (seg_last_bin - seg_start_bin) as usize;
                let dt_samples = (seg_last_frame - seg_start_frame) as u64 * hop as u64;
                if dt_samples > 0 && df_bins * 10 >= span_bins * 6 {
                    let slope = (df_hz as u128 * sample_rate_hz as u128) / dt_samples as u128;
                    slope_sum += slope;
                    slope_count += 1;
                    let (cs, ce) = clean_ramp_bounds(&peak_bins, seg_start_frame, seg_last_frame);
                    // Average every clean frame inside the ramp for unbiased CFO.
                    for &b in &peak_bins[cs..=ce] {
                        ramp_cfo_sum_hz += shifted_bin_hz(b as usize, fft_n, sample_rate_hz) as i128;
                        ramp_cfo_count += 1;
                    }
                    if preamble_open {
                        preamble_chirps = preamble_chirps.saturating_add(1);
                    }
                }
            }
            seg_active = false;
            prev_active = None;
            continue;
        }

        let cur_bin = peak_bins[frame_idx] as i32;
        if let Some(p_idx) = prev_active {
            let p_bin = peak_bins[p_idx] as i32;
            let diff = cur_bin - p_bin;
            if frame_idx == p_idx + 1 {
                if diff == 0 {
                    flat_steps += 1;
                    if seg_active {
                        seg_last_frame = frame_idx;
                        seg_last_bin = cur_bin;
                    }
                } else if diff > 0 && (diff as usize) < wrap_thresh_bins {
                    up_steps += 1;
                    if !seg_active {
                        seg_active = true;
                        seg_start_frame = p_idx;
                        seg_start_bin = p_bin;
                        seg_positive_moves = 0;
                    }
                    seg_last_frame = frame_idx;
                    seg_last_bin = cur_bin;
                    seg_positive_moves += 1;
                } else if diff < 0 && (diff.unsigned_abs() as usize) >= wrap_thresh_bins {
                    // Potential LoRa chirp wrap back from upper band edge to lower edge.
                    wrap_down_events += 1;
                    if seg_active
                        && seg_last_frame > seg_start_frame
                        && seg_last_bin > seg_start_bin
                        && seg_positive_moves >= 2
                    {
                        let df_bins = (seg_last_bin - seg_start_bin) as usize;
                        let df_hz = (seg_last_bin - seg_start_bin) as u64 * bin_hz as u64;
                        let dt_samples = (seg_last_frame - seg_start_frame) as u64 * hop as u64;
                        if dt_samples > 0 && df_bins * 10 >= span_bins * 5 {
                            let slope =
                                (df_hz as u128 * sample_rate_hz as u128) / dt_samples as u128;
                            slope_sum += slope;
                            slope_count += 1;
                            let (cs, ce) =
                                clean_ramp_bounds(&peak_bins, seg_start_frame, seg_last_frame);
                            for &b in &peak_bins[cs..=ce] {
                                ramp_cfo_sum_hz +=
                                    shifted_bin_hz(b as usize, fft_n, sample_rate_hz) as i128;
                                ramp_cfo_count += 1;
                            }
                            if preamble_open {
                                preamble_chirps = preamble_chirps.saturating_add(1);
                            }
                        } else if preamble_chirps > 0 {
                            preamble_open = false;
                        }
                    }
                    // Start new ramp from this wrapped low bin.
                    seg_active = true;
                    seg_start_frame = frame_idx;
                    seg_start_bin = cur_bin;
                    seg_last_frame = frame_idx;
                    seg_last_bin = cur_bin;
                    seg_positive_moves = 0;
                } else if diff < 0 && (diff.unsigned_abs() as usize) < wrap_thresh_bins {
                    down_steps += 1;
                    if seg_active && seg_positive_moves >= 2 && preamble_chirps > 0 {
                        // First sustained negative slope marks SFD / payload transition.
                        preamble_open = false;
                    }
                } else {
                    big_jumps += 1;
                }
            }
        } else {
            seg_active = true;
            seg_start_frame = frame_idx;
            seg_start_bin = cur_bin;
            seg_last_frame = frame_idx;
            seg_last_bin = cur_bin;
            seg_positive_moves = 0;
        }
        prev_active = Some(frame_idx);
    }

    // Close final active segment.
    if seg_active
        && seg_last_frame > seg_start_frame
        && seg_last_bin > seg_start_bin
        && seg_positive_moves >= 2
    {
        let df_bins = (seg_last_bin - seg_start_bin) as usize;
        let df_hz = (seg_last_bin - seg_start_bin) as u64 * bin_hz as u64;
        let dt_samples = (seg_last_frame - seg_start_frame) as u64 * hop as u64;
        if dt_samples > 0 && df_bins * 10 >= span_bins * 6 {
            let slope = (df_hz as u128 * sample_rate_hz as u128) / dt_samples as u128;
            slope_sum += slope;
            slope_count += 1;
            let (cs, ce) = clean_ramp_bounds(&peak_bins, seg_start_frame, seg_last_frame);
            for &b in &peak_bins[cs..=ce] {
                ramp_cfo_sum_hz += shifted_bin_hz(b as usize, fft_n, sample_rate_hz) as i128;
                ramp_cfo_count += 1;
            }
            if preamble_open {
                preamble_chirps = preamble_chirps.saturating_add(1);
            }
        }
    }

    let total_steps = up_steps + down_steps + flat_steps + wrap_down_events + big_jumps;
    let is_cw = unique_bins <= 2
        && active_frames >= 3
        && flat_steps >= total_steps.saturating_mul(7) / 10
        && snr_db_x10 >= 100;
    let is_lora = !is_cw
        && unique_bins >= 4
        && slope_count > 0
        && up_steps >= 3
        && up_steps >= down_steps.saturating_mul(2)
        && (up_steps + flat_steps) >= (down_steps + big_jumps).saturating_mul(2)
        && span_bins >= 4;
    let is_fsk = !is_cw
        && !is_lora
        && (2..=6).contains(&unique_bins)
        && active_frames >= 4
        && snr_db_x10 >= 100
        && (flat_steps.saturating_mul(2) >= total_steps || unique_bins <= 4);

    if is_lora {
        let (bw_hz, bw_q) = snap_lora_bandwidth_hz(bw_measured_hz);
        let mean_slope = (slope_sum / slope_count as u128) as u64;
        let (sf, sf_q) = match estimate_sf_from_slope(bw_hz, mean_slope) {
            Some((s, q)) => (Some(s), q),
            None => (None, 0),
        };
        let lora_cfo_hz = if ramp_cfo_count > 0 {
            (ramp_cfo_sum_hz / ramp_cfo_count as i128) as i32
        } else {
            cfo_hz
        };
        let snr_q = (snr_db_x10.clamp(0, 300) as u32 * 1_000 / 300) as u16;
        let frame_q = ((active_frames.min(16)) * 1_000 / 16) as u16;
        let mut conf =
            ((snr_q as u32 * 3 + bw_q as u32 * 2 + sf_q as u32 * 3 + frame_q as u32 * 2) / 10)
                .min(1_000) as u16;

        // Under-resolved STFT: if one chirp spans fewer than 8 hops (comparing
        // 2^SF / BW against hop / fs), cut confidence sharply so biased BW/SF
        // estimates are never reported as high-confidence detections.
        if let Some(est_sf) = sf {
            let hops_per_chirp = ((sample_rate_hz as u128) * (1u128 << est_sf))
                / ((bw_hz as u128) * (hop as u128));
            if hops_per_chirp < MIN_RELIABLE_HOPS_PER_CHIRP as u128 {
                conf = ((conf as u32 * hops_per_chirp as u32) / MIN_RELIABLE_HOPS_PER_CHIRP)
                    .min(350) as u16;
            }
        }
        // Also check actual measured clean ramp frames against the threshold
        // (minus up to 2 wrap-adjacent straddlers) in case an under-resolved chirp
        // caused `est_sf` itself to alias upward.
        let avg_ramp_frames = ramp_cfo_count.checked_div(slope_count).unwrap_or(0);
        let min_clean_frames = MIN_RELIABLE_HOPS_PER_CHIRP.saturating_sub(2);
        if avg_ramp_frames < min_clean_frames {
            conf = ((conf as u32 * avg_ramp_frames) / min_clean_frames).min(350) as u16;
        }

        Ok(SignalEstimate {
            mod_kind: ModulationKind::LoRa,
            fft_n: fft_n as u16,
            sample_rate_hz,
            bw_measured_hz,
            bw_hz,
            sf,
            preamble_chirps,
            cfo_hz: lora_cfo_hz,
            snr_db_x10,
            confidence_permille: conf,
            active_frames: active_frames as u16,
        })
    } else if is_fsk {
        let snr_q = (snr_db_x10.clamp(0, 300) as u32 * 1_000 / 300) as u16;
        let frame_q = ((active_frames.min(16)) * 1_000 / 16) as u16;
        let conf = ((snr_q as u32 * 5 + frame_q as u32 * 5) / 10).min(850) as u16;
        Ok(SignalEstimate {
            mod_kind: ModulationKind::Fsk,
            fft_n: fft_n as u16,
            sample_rate_hz,
            bw_measured_hz,
            bw_hz: bw_measured_hz,
            sf: None,
            preamble_chirps: 0,
            cfo_hz,
            snr_db_x10,
            confidence_permille: conf,
            active_frames: active_frames as u16,
        })
    } else if is_cw {
        let snr_q = (snr_db_x10.clamp(0, 300) as u32 * 1_000 / 300) as u16;
        let conf = ((snr_q as u32 * 7 + 300) / 10 * 10).min(950) as u16;
        Ok(SignalEstimate {
            mod_kind: ModulationKind::Cw,
            fft_n: fft_n as u16,
            sample_rate_hz,
            bw_measured_hz: bin_hz,
            bw_hz: bin_hz,
            sf: None,
            preamble_chirps: 0,
            cfo_hz,
            snr_db_x10,
            confidence_permille: conf,
            active_frames: active_frames as u16,
        })
    } else {
        // Low-confidence unknown burst (e.g. random noise spikes).
        let conf = if snr_db_x10 < 100 { 50 } else { 150 };
        Ok(SignalEstimate {
            mod_kind: ModulationKind::Unknown,
            fft_n: fft_n as u16,
            sample_rate_hz,
            bw_measured_hz,
            bw_hz: 0,
            sf: None,
            preamble_chirps: 0,
            cfo_hz,
            snr_db_x10,
            confidence_permille: conf,
            active_frames: active_frames as u16,
        })
    }
}

struct SliceWriter<'a> {
    buf: &'a mut [u8],
    pos: usize,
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

/// Encode a [`SignalEstimate`] as a compact single-line JSON object.
pub fn encode_estimate_json(est: &SignalEstimate, out: &mut [u8]) -> Result<usize, SdrError> {
    let mut w = SliceWriter { buf: out, pos: 0 };
    write!(
        w,
        "{{\"type\":\"est1\",\"mod\":\"{}\",\"fft_n\":{},\"sample_rate_hz\":{},\"bw_measured_hz\":{},\"bw_hz\":{},\"sf\":",
        est.mod_kind.as_str(),
        est.fft_n,
        est.sample_rate_hz,
        est.bw_measured_hz,
        est.bw_hz
    )
    .map_err(|_| SdrError::InvalidArg)?;

    match est.sf {
        Some(sf) => write!(w, "{sf}").map_err(|_| SdrError::InvalidArg)?,
        None => w.write_str("null").map_err(|_| SdrError::InvalidArg)?,
    }

    write!(
        w,
        ",\"preamble_chirps\":{},\"cfo_hz\":{},\"snr_db_x10\":{},\"confidence_permille\":{},\"active_frames\":{}}}",
        est.preamble_chirps,
        est.cfo_hz,
        est.snr_db_x10,
        est.confidence_permille,
        est.active_frames
    )
    .map_err(|_| SdrError::InvalidArg)?;
    Ok(w.pos)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dsp::sin_cos_q15;

    fn synth_lora_preamble(
        sample_rate_hz: u32,
        bw_hz: u32,
        sf: u8,
        cfo_hz: i32,
        chirps: usize,
    ) -> std::vec::Vec<C16> {
        let sym_samples = ((sample_rate_hz as u64) * (1u64 << sf) / (bw_hz as u64)) as usize;
        let mut out = std::vec::Vec::with_capacity(sym_samples * chirps);
        let mut phase: f64 = 0.0;
        let fs = sample_rate_hz as f64;
        let bw = bw_hz as f64;
        let cfo = cfo_hz as f64;
        let tau = core::f64::consts::TAU;

        for _ in 0..chirps {
            for n in 0..sym_samples {
                let frac = n as f64 / sym_samples as f64;
                let freq = cfo - bw * 0.5 + bw * frac;
                phase += tau * freq / fs;
                let p_u32 = ((phase / tau).rem_euclid(1.0) * (u32::MAX as f64)) as u32;
                let sc = sin_cos_q15(p_u32);
                out.push(C16::new(sc.i / 2, sc.q / 2));
            }
        }
        out
    }

    #[test]
    fn bw_snap_boundaries_and_sf_slope_mapping() {
        assert_eq!(snap_lora_bandwidth_hz(125_000).0, 125_000);
        assert_eq!(snap_lora_bandwidth_hz(187_499).0, 125_000);
        assert_eq!(snap_lora_bandwidth_hz(187_500).0, 250_000);
        assert_eq!(snap_lora_bandwidth_hz(250_000).0, 250_000);
        assert_eq!(snap_lora_bandwidth_hz(375_000).0, 250_000);
        assert_eq!(snap_lora_bandwidth_hz(375_001).0, 500_000);
        assert_eq!(snap_lora_bandwidth_hz(500_000).0, 500_000);

        for sf in LORA_SF_MIN..=LORA_SF_MAX {
            let bw = 250_000u32;
            let slope = ((bw as u64) * (bw as u64)) >> sf;
            let (est_sf, q) = estimate_sf_from_slope(bw, slope).unwrap();
            assert_eq!(est_sf, sf);
            assert!(q >= 990);
        }
        assert_eq!(estimate_sf_from_slope(0, 1000), None);
        assert_eq!(estimate_sf_from_slope(125_000, 0), None);
    }

    #[test]
    fn lora_sf7_125khz_with_cfo_and_json() {
        // 1 MS/s, 125 kHz BW, SF7 -> 1024 samples/chirp, 8 preamble chirps.
        let sig = synth_lora_preamble(1_000_000, 125_000, 7, 50_000, 8);
        let est = estimate_burst(&sig, 256, 1_000_000).unwrap();
        assert_eq!(est.mod_kind, ModulationKind::LoRa);
        assert_eq!(est.bw_hz, 125_000);
        assert_eq!(est.sf, Some(7));
        assert!(est.preamble_chirps >= 6, "got {}", est.preamble_chirps);
        assert!((est.cfo_hz - 50_000).abs() <= 10_000, "cfo={}", est.cfo_hz);
        assert!(est.confidence_permille >= 700, "conf={}", est.confidence_permille);

        let mut jbuf = [0u8; 256];
        let jlen = encode_estimate_json(&est, &mut jbuf).unwrap();
        let json = core::str::from_utf8(&jbuf[..jlen]).unwrap();
        assert!(json.contains("\"type\":\"est1\""));
        assert!(json.contains("\"mod\":\"lora\""));
        assert!(json.contains("\"bw_hz\":125000"));
        assert!(json.contains("\"sf\":7"));
    }

    #[test]
    fn lora_250khz_sf8_negative_cfo_and_fft128() {
        let sig = synth_lora_preamble(1_000_000, 250_000, 8, -50_000, 6);
        let est = estimate_burst(&sig, 128, 1_000_000).unwrap();
        assert_eq!(est.mod_kind, ModulationKind::LoRa);
        assert_eq!(est.bw_hz, 250_000);
        assert_eq!(est.sf, Some(8));
        assert!((est.cfo_hz - (-50_000)).abs() <= 16_000, "cfo={}", est.cfo_hz);
    }

    #[test]
    fn lora_500khz_sf9_plus_and_minus_50khz_cfo() {
        let pos = synth_lora_preamble(2_000_000, 500_000, 9, 50_000, 8);
        let est_pos = estimate_burst(&pos, 512, 2_000_000).unwrap();
        assert_eq!(est_pos.mod_kind, ModulationKind::LoRa);
        assert_eq!(est_pos.bw_hz, 500_000);
        assert_eq!(est_pos.sf, Some(9));
        assert!(
            (est_pos.cfo_hz - 50_000).abs() <= 10_000,
            "pos cfo={}",
            est_pos.cfo_hz
        );

        let neg = synth_lora_preamble(2_000_000, 500_000, 9, -50_000, 8);
        let est_neg = estimate_burst(&neg, 512, 2_000_000).unwrap();
        assert_eq!(est_neg.mod_kind, ModulationKind::LoRa);
        assert_eq!(est_neg.bw_hz, 500_000);
        assert_eq!(est_neg.sf, Some(9));
        assert!(
            (est_neg.cfo_hz - (-50_000)).abs() <= 10_000,
            "neg cfo={}",
            est_neg.cfo_hz
        );
    }

    #[test]
    fn lora_500khz_sf7_under_resolved_cuts_confidence() {
        // fs=2 MS/s, BW=500 kHz, SF7 -> 512 samples/chirp.
        // At fft_n=256 (hop=128), one chirp spans only 4 hops (< 8 minimum).
        let sig = synth_lora_preamble(2_000_000, 500_000, 7, 0, 8);
        let est = estimate_burst(&sig, 256, 2_000_000).unwrap();
        assert!(
            est.confidence_permille <= 350,
            "expected low confidence for 4 hops/chirp, got {} (bw={}, sf={:?}, cfo={})",
            est.confidence_permille,
            est.bw_hz,
            est.sf,
            est.cfo_hz
        );
    }

    #[test]
    fn zero_noise_and_short_buffer_edge_cases() {
        // Short buffer rejected.
        let short = [C16::zero(); 100];
        assert_eq!(estimate_burst(&short, 128, 1_000_000), Err(SdrError::InvalidArg));
        assert_eq!(estimate_burst(&short, 64, 1_000_000), Err(SdrError::InvalidArg));
        assert_eq!(estimate_burst(&[C16::zero(); 256], 256, 0), Err(SdrError::InvalidArg));

        // All-zero buffer -> Unknown, confidence 0, no div-by-zero.
        let zeros = [C16::zero(); 512];
        let est = estimate_burst(&zeros, 256, 1_000_000).unwrap();
        assert_eq!(est.mod_kind, ModulationKind::Unknown);
        assert_eq!(est.confidence_permille, 0);
        assert_eq!(est.active_frames, 0);

        // Pseudo-random white noise -> low confidence, no panic.
        let mut state: u64 = 0x9E37_79B9_7F4A_7C15;
        let mut noise = [C16::zero(); 2048];
        for s in noise.iter_mut() {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            let i = ((state & 0x0FFF) as i16) - 2048;
            let q = (((state >> 16) & 0x0FFF) as i16) - 2048;
            *s = C16::new(i, q);
        }
        let n_est = estimate_burst(&noise, 256, 1_000_000).unwrap();
        assert!(n_est.confidence_permille <= 200, "noise conf={}", n_est.confidence_permille);
    }

    #[test]
    fn fsk_and_cw_detection() {
        // Pure CW tone at +125 kHz.
        let mut cw = std::vec::Vec::with_capacity(2048);
        let mut phase: u32 = 0;
        let step = ((125_000u64 << 32) / 1_000_000) as u32;
        for _ in 0..2048 {
            let sc = sin_cos_q15(phase);
            cw.push(C16::new(sc.i / 2, sc.q / 2));
            phase = phase.wrapping_add(step);
        }
        let cw_est = estimate_burst(&cw, 256, 1_000_000).unwrap();
        assert_eq!(cw_est.mod_kind, ModulationKind::Cw);
        assert!((cw_est.cfo_hz - 125_000).abs() <= 8_000);

        // Alternating 2-FSK tones at -50 kHz and +50 kHz.
        let mut fsk = std::vec::Vec::with_capacity(4096);
        let mut fphase: u32 = 0;
        for n in 0..4096 {
            let freq: i64 = if (n / 256) % 2 == 0 { -50_000 } else { 50_000 };
            let s = ((freq * (1i64 << 32)) / 1_000_000) as i32 as u32;
            let sc = sin_cos_q15(fphase);
            fsk.push(C16::new(sc.i / 2, sc.q / 2));
            fphase = fphase.wrapping_add(s);
        }
        let fsk_est = estimate_burst(&fsk, 256, 1_000_000).unwrap();
        assert_eq!(fsk_est.mod_kind, ModulationKind::Fsk);
    }
}
