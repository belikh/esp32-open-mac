//! Sliding-window CSI feature extraction: variance, temporal correlation, and slow-time Doppler DFT.

use crate::math::{clamp_f32, sin_cos_rad, sqrt_f32, TAU};
use crate::SensingError;

pub const DOPPLER_DFT_16: usize = 16;
pub const DOPPLER_DFT_32: usize = 32;

/// Compute population variance of `samples` via Welford's one-pass algorithm.
/// Returns `0.0` for empty, single-element, or constant slices (never NaN).
pub fn amplitude_variance(samples: &[f32]) -> f32 {
    let mut n = 0u32;
    let mut mean = 0.0f32;
    let mut m2 = 0.0f32;
    for &x in samples {
        if !x.is_finite() {
            continue;
        }
        n += 1;
        let delta = x - mean;
        mean += delta / (n as f32);
        let delta2 = x - mean;
        m2 += delta * delta2;
    }
    if n < 2 {
        0.0
    } else {
        let v = m2 / (n as f32);
        if v.is_finite() && v >= 0.0 {
            v
        } else {
            0.0
        }
    }
}

/// Compute Pearson temporal correlation between two equal-length amplitude vectors.
/// Returns `0.0` on empty slices, length mismatch, or zero-variance input (never NaN).
pub fn temporal_correlation(a: &[f32], b: &[f32]) -> f32 {
    let n = a.len().min(b.len());
    if n < 2 {
        return 0.0;
    }
    let mut sum_a = 0.0f32;
    let mut sum_b = 0.0f32;
    let mut count = 0u32;
    for i in 0..n {
        if a[i].is_finite() && b[i].is_finite() {
            sum_a += a[i];
            sum_b += b[i];
            count += 1;
        }
    }
    if count < 2 {
        return 0.0;
    }
    let mean_a = sum_a / (count as f32);
    let mean_b = sum_b / (count as f32);

    let mut num = 0.0f32;
    let mut da2 = 0.0f32;
    let mut db2 = 0.0f32;
    for i in 0..n {
        if a[i].is_finite() && b[i].is_finite() {
            let da = a[i] - mean_a;
            let db = b[i] - mean_b;
            num += da * db;
            da2 += da * da;
            db2 += db * db;
        }
    }
    let denom = sqrt_f32(da2 * db2);
    if denom <= 1e-12 || !denom.is_finite() {
        0.0
    } else {
        clamp_f32(num / denom, -1.0, 1.0)
    }
}

/// Compute DC-removed, Hann-windowed slow-time Doppler DFT power bins.
///
/// `out_bins.len()` must be `16` or `32` (`DOPPLER_DFT_16` or `DOPPLER_DFT_32`).
/// Bins are returned in natural DFT order: `0` is DC, `1..N/2` are positive Doppler,
/// and `N/2..N` are negative Doppler.
pub fn doppler_dft_energy(series: &[f32], out_bins: &mut [f32]) -> Result<usize, SensingError> {
    let n = out_bins.len();
    if n != DOPPLER_DFT_16 && n != DOPPLER_DFT_32 {
        return Err(SensingError::InvalidArg);
    }
    let used = series.len().min(n);
    if used == 0 {
        out_bins.fill(0.0);
        return Ok(n);
    }

    let mut sum = 0.0f32;
    let mut finite_count = 0u32;
    for &v in series.iter().take(used) {
        if v.is_finite() {
            sum += v;
            finite_count += 1;
        }
    }
    let mean = if finite_count > 0 {
        sum / (finite_count as f32)
    } else {
        0.0
    };

    let inv_n = 1.0 / (n as f32);
    let win_denom = if used > 1 { (used - 1) as f32 } else { 1.0 };

    for (k, bin) in out_bins.iter_mut().enumerate() {
        let mut re = 0.0f32;
        let mut im = 0.0f32;
        for (t, &raw) in series.iter().take(used).enumerate() {
            let val = if raw.is_finite() { raw - mean } else { 0.0 };
            let (_, w_cos) = sin_cos_rad(TAU * (t as f32) / win_denom);
            let w = if used > 1 { 0.5 * (1.0 - w_cos) } else { 1.0 };
            let angle = -TAU * (k as f32) * (t as f32) * inv_n;
            let (s, c) = sin_cos_rad(angle);
            let x = val * w;
            re += x * c;
            im += x * s;
        }
        let p = (re * re + im * im) * inv_n * inv_n;
        *bin = if p.is_finite() { p } else { 0.0 };
    }
    Ok(n)
}

/// Aggregated CSI features derived from a sliding window of cleaned frames.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct FrameFeatures {
    pub mean_variance: f32,
    pub max_variance: f32,
    pub temporal_corr: f32,
    pub doppler_total_energy: f32,
    pub doppler_dynamic_energy: f32,
    /// Normalised signed Doppler centroid in `[-1.0, 1.0]`.
    pub doppler_centroid: f32,
    /// Signed Doppler asymmetry `(pos - neg) / total` in `[-1.0, 1.0]`.
    pub doppler_asymmetry: f32,
    pub mean_amplitude: f32,
    pub valid_frames: usize,
}

impl Default for FrameFeatures {
    fn default() -> Self {
        Self {
            mean_variance: 0.0,
            max_variance: 0.0,
            temporal_corr: 0.0,
            doppler_total_energy: 0.0,
            doppler_dynamic_energy: 0.0,
            doppler_centroid: 0.0,
            doppler_asymmetry: 0.0,
            mean_amplitude: 0.0,
            valid_frames: 0,
        }
    }
}

/// Fixed-capacity sliding-window CSI feature extractor (zero heap allocation).
///
/// Recommended instantiation: `FeatureExtractor<16, 16>` or `FeatureExtractor<32, 12>`.
#[derive(Clone, Copy, Debug)]
pub struct FeatureExtractor<const WIN: usize, const SC: usize> {
    ring: [[f32; SC]; WIN],
    head: usize,
    count: usize,
    prev_frame: [f32; SC],
    has_prev: bool,
    last_corr: f32,
}

impl<const WIN: usize, const SC: usize> Default for FeatureExtractor<WIN, SC> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const WIN: usize, const SC: usize> FeatureExtractor<WIN, SC> {
    pub const fn new() -> Self {
        Self {
            ring: [[0.0; SC]; WIN],
            head: 0,
            count: 0,
            prev_frame: [0.0; SC],
            has_prev: false,
            last_corr: 0.0,
        }
    }

    pub fn reset(&mut self) {
        *self = Self::new();
    }

    /// Push a cleaned amplitude vector and compute updated sliding-window features.
    ///
    /// If `amps.len() > SC`, amplitudes are evenly sampled across `amps`.
    pub fn push_frame(&mut self, amps: &[f32]) -> FrameFeatures {
        if WIN == 0 || SC == 0 {
            return FrameFeatures::default();
        }
        let mut slot = [0.0f32; SC];
        if !amps.is_empty() {
            for (j, dst) in slot.iter_mut().enumerate() {
                let src_idx = if amps.len() <= SC {
                    j
                } else {
                    (j * amps.len()) / SC
                };
                if src_idx < amps.len() && amps[src_idx].is_finite() {
                    *dst = amps[src_idx];
                }
            }
        }

        if self.has_prev {
            self.last_corr = temporal_correlation(&self.prev_frame, &slot);
        } else {
            self.last_corr = 0.0;
            self.has_prev = true;
        }
        self.prev_frame = slot;

        self.ring[self.head] = slot;
        self.head = (self.head + 1) % WIN;
        if self.count < WIN {
            self.count += 1;
        }

        self.compute()
    }

    /// Compute features over the currently buffered frames.
    pub fn compute(&self) -> FrameFeatures {
        if self.count == 0 || WIN == 0 || SC == 0 {
            return FrameFeatures::default();
        }

        let start = if self.count < WIN { 0 } else { self.head };
        let mut sum_var = 0.0f32;
        let mut max_var = 0.0f32;
        let mut sum_amp = 0.0f32;
        let mut series = [0.0f32; WIN];
        let mut agg_series = [0.0f32; WIN];

        for (t, dst) in agg_series.iter_mut().enumerate().take(self.count) {
            let idx = (start + t) % WIN;
            let mut fsum = 0.0f32;
            for &v in &self.ring[idx] {
                fsum += v;
            }
            *dst = fsum / (SC as f32);
            sum_amp += *dst;
        }

        for sc in 0..SC {
            for (t, dst) in series.iter_mut().enumerate().take(self.count) {
                let idx = (start + t) % WIN;
                *dst = self.ring[idx][sc];
            }
            let var = amplitude_variance(&series[..self.count]);
            sum_var += var;
            if var > max_var {
                max_var = var;
            }
        }

        // Compute 16- or 32-pt Doppler DFT on the mean-subcarrier slow-time series.
        let mut bins_32 = [0.0f32; DOPPLER_DFT_32];
        let n_fft = if self.count >= DOPPLER_DFT_32 {
            DOPPLER_DFT_32
        } else {
            DOPPLER_DFT_16
        };
        let slice_start = self.count.saturating_sub(n_fft);
        let bins = &mut bins_32[..n_fft];
        let _ = doppler_dft_energy(&agg_series[slice_start..self.count], bins);

        let mut total = 0.0f32;
        let mut dynamic = 0.0f32;
        let mut pos_e = 0.0f32;
        let mut neg_e = 0.0f32;
        let mut weighted = 0.0f32;
        let half = (n_fft / 2) as i32;

        for (k, &p) in bins.iter().enumerate() {
            total += p;
            if k == 0 {
                continue;
            }
            dynamic += p;
            let signed_k = if (k as i32) < half {
                k as i32
            } else {
                k as i32 - n_fft as i32
            };
            weighted += (signed_k as f32) * p;
            if signed_k > 0 {
                pos_e += p;
            } else if signed_k < 0 {
                neg_e += p;
            }
        }

        let (centroid, asymmetry) = if dynamic > 1e-12 && half > 0 {
            (
                clamp_f32(weighted / (dynamic * half as f32), -1.0, 1.0),
                clamp_f32((pos_e - neg_e) / dynamic, -1.0, 1.0),
            )
        } else {
            (0.0, 0.0)
        };

        FrameFeatures {
            mean_variance: sum_var / (SC as f32),
            max_variance: max_var,
            temporal_corr: self.last_corr,
            doppler_total_energy: total,
            doppler_dynamic_energy: dynamic,
            doppler_centroid: centroid,
            doppler_asymmetry: asymmetry,
            mean_amplitude: sum_amp / (self.count as f32),
            valid_frames: self.count,
        }
    }
}
