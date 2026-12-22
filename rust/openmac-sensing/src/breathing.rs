//! Breathing rate estimator (0.1–0.5 Hz / 6–30 BPM) using cascaded biquad bandpass + autocorrelation.

use crate::math::{clamp_f32, round_f32, sin_cos_rad, sqrt_f32, TAU};
use crate::presence::PresenceState;

const BUF_LEN: usize = 128;

/// Select the subcarrier index with highest relative SNR (`mean^2 / (variance + eps)`).
pub fn select_top_snr_subcarrier(variances: &[f32], means: &[f32]) -> Option<usize> {
    let n = variances.len().min(means.len());
    if n == 0 {
        return None;
    }
    let mut best_idx = None;
    let mut best_score = 0.0f32;
    for i in 0..n {
        let v = variances[i];
        let m = means[i];
        if !v.is_finite() || !m.is_finite() || v <= 1e-9 || m <= 1e-9 {
            continue;
        }
        let snr = (m * m) / v;
        if snr > best_score {
            best_score = snr;
            best_idx = Some(i);
        }
    }
    best_idx
}

#[derive(Clone, Copy, Debug)]
struct Biquad {
    b0: f32,
    b1: f32,
    b2: f32,
    a1: f32,
    a2: f32,
    z1: f32,
    z2: f32,
}

impl Biquad {
    fn lowpass(sample_rate_hz: f32, cutoff_hz: f32) -> Self {
        let fs = clamp_f32(sample_rate_hz, 1.0, 200.0);
        let fc = clamp_f32(cutoff_hz, 0.05, fs * 0.45);
        let (sin_w0, cos_w0) = sin_cos_rad(TAU * fc / fs);
        let alpha = sin_w0 / sqrt_f32(2.0);
        let a0 = 1.0 + alpha;
        Self {
            b0: ((1.0 - cos_w0) * 0.5) / a0,
            b1: (1.0 - cos_w0) / a0,
            b2: ((1.0 - cos_w0) * 0.5) / a0,
            a1: (-2.0 * cos_w0) / a0,
            a2: (1.0 - alpha) / a0,
            z1: 0.0,
            z2: 0.0,
        }
    }

    fn highpass(sample_rate_hz: f32, cutoff_hz: f32) -> Self {
        let fs = clamp_f32(sample_rate_hz, 1.0, 200.0);
        let fc = clamp_f32(cutoff_hz, 0.01, fs * 0.4);
        let (sin_w0, cos_w0) = sin_cos_rad(TAU * fc / fs);
        let alpha = sin_w0 / sqrt_f32(2.0);
        let a0 = 1.0 + alpha;
        Self {
            b0: ((1.0 + cos_w0) * 0.5) / a0,
            b1: -(1.0 + cos_w0) / a0,
            b2: ((1.0 + cos_w0) * 0.5) / a0,
            a1: (-2.0 * cos_w0) / a0,
            a2: (1.0 - alpha) / a0,
            z1: 0.0,
            z2: 0.0,
        }
    }

    #[inline]
    fn process(&mut self, x: f32) -> f32 {
        let y = self.b0 * x + self.z1;
        self.z1 = self.b1 * x - self.a1 * y + self.z2;
        self.z2 = self.b2 * x - self.a2 * y;
        if y.is_finite() {
            y
        } else {
            self.z1 = 0.0;
            self.z2 = 0.0;
            0.0
        }
    }

    fn reset(&mut self) {
        self.z1 = 0.0;
        self.z2 = 0.0;
    }
}

/// Configuration for [`BreathingEstimator`].
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct BreathingConfig {
    /// CSI frame input sample rate in Hz (recommended `4.0..=10.0`).
    pub sample_rate_hz: f32,
    /// Lower breathing passband edge in Hz (`0.1` Hz = 6 BPM).
    pub low_hz: f32,
    /// Upper breathing passband edge in Hz (`0.5` Hz = 30 BPM).
    pub high_hz: f32,
    /// Minimum normalised autocorrelation peak required to report a BPM.
    pub min_autocorr: f32,
}

impl Default for BreathingConfig {
    fn default() -> Self {
        Self {
            sample_rate_hz: 5.0,
            low_hz: 0.1,
            high_hz: 0.5,
            min_autocorr: 0.35,
        }
    }
}

/// Estimates respiration rate (`bpm_x10: u16`, 60..=300) during `OccupiedStatic` intervals.
///
/// Automatically suppresses output during `Empty` and `OccupiedMoving` states to prevent
/// false breathing readings from macro-motion.
#[derive(Clone, Copy, Debug)]
pub struct BreathingEstimator {
    cfg: BreathingConfig,
    hp: Biquad,
    lp: Biquad,
    ring: [f32; BUF_LEN],
    head: usize,
    count: usize,
    dc_ema: f32,
    dc_init: bool,
    last_bpm_x10: Option<u16>,
}

impl Default for BreathingEstimator {
    fn default() -> Self {
        Self::new(BreathingConfig::default())
    }
}

impl BreathingEstimator {
    pub fn new(cfg: BreathingConfig) -> Self {
        let fs = clamp_f32(cfg.sample_rate_hz, 1.0, 200.0);
        let low = clamp_f32(cfg.low_hz, 0.05, 0.4);
        let high = clamp_f32(cfg.high_hz, low + 0.05, 1.0);
        Self {
            cfg: BreathingConfig {
                sample_rate_hz: fs,
                low_hz: low,
                high_hz: high,
                min_autocorr: clamp_f32(cfg.min_autocorr, 0.1, 0.99),
            },
            hp: Biquad::highpass(fs, low),
            lp: Biquad::lowpass(fs, high),
            ring: [0.0; BUF_LEN],
            head: 0,
            count: 0,
            dc_ema: 0.0,
            dc_init: false,
            last_bpm_x10: None,
        }
    }

    pub fn reset(&mut self) {
        self.hp.reset();
        self.lp.reset();
        self.ring = [0.0; BUF_LEN];
        self.head = 0;
        self.count = 0;
        self.dc_ema = 0.0;
        self.dc_init = false;
        self.last_bpm_x10 = None;
    }

    pub const fn last_bpm_x10(&self) -> Option<u16> {
        self.last_bpm_x10
    }

    /// Push one aggregated subcarrier sample alongside the current [`PresenceState`].
    ///
    /// Returns `Some(bpm_x10)` when static occupancy exhibits a clear 0.1–0.5 Hz periodicity,
    /// or `None` when empty, moving, warming up, or lacking periodic energy.
    pub fn push(&mut self, sample: f32, presence: PresenceState) -> Option<u16> {
        if presence != PresenceState::OccupiedStatic {
            self.reset();
            return None;
        }
        if !sample.is_finite() {
            return None;
        }

        if !self.dc_init {
            self.dc_ema = sample;
            self.dc_init = true;
        } else {
            self.dc_ema += 0.02 * (sample - self.dc_ema);
        }

        let hp_out = self.hp.process(sample - self.dc_ema);
        let bp_out = self.lp.process(hp_out);

        self.ring[self.head] = bp_out;
        self.head = (self.head + 1) % BUF_LEN;
        if self.count < BUF_LEN {
            self.count += 1;
        }

        let bpm = self.estimate_from_ring();
        self.last_bpm_x10 = bpm;
        bpm
    }

    fn estimate_from_ring(&self) -> Option<u16> {
        let min_lag = (self.cfg.sample_rate_hz / self.cfg.high_hz) as usize;
        let max_lag = (self.cfg.sample_rate_hz / self.cfg.low_hz) as usize;
        let min_lag = min_lag.max(2);
        let max_lag = max_lag.min(BUF_LEN / 2);

        // Require enough samples to evaluate the full lag window comfortably.
        if self.count < max_lag + 8 || min_lag >= max_lag {
            return None;
        }

        let used = self.count;
        let start = if used < BUF_LEN { 0 } else { self.head };

        // Compute zero-lag energy directly over the ring without allocating a second 512 B array.
        let mut r0 = 0.0f32;
        for t in 0..used {
            let v = self.ring[(start + t) % BUF_LEN];
            r0 += v * v;
        }
        if r0 <= 1e-9 || !r0.is_finite() {
            return None;
        }

        let mut best_lag = 0usize;
        let mut best_norm = 0.0f32;
        let mut prev_norm = 0.0f32;
        let mut best_prev = 0.0f32;
        let mut best_next = 0.0f32;
        let mut track_next = false;

        for lag in min_lag..=max_lag {
            let overlap = used - lag;
            let mut acc = 0.0f32;
            let mut e_a = 0.0f32;
            let mut e_b = 0.0f32;
            for t in 0..overlap {
                let a = self.ring[(start + t) % BUF_LEN];
                let b = self.ring[(start + t + lag) % BUF_LEN];
                acc += a * b;
                e_a += a * a;
                e_b += b * b;
            }
            let denom = sqrt_f32(e_a * e_b);
            let norm = if denom > 1e-9 && denom.is_finite() {
                acc / denom
            } else {
                0.0
            };

            if track_next {
                best_next = norm;
                track_next = false;
            }
            if norm > best_norm {
                best_norm = norm;
                best_lag = lag;
                best_prev = prev_norm;
                best_next = norm;
                track_next = true;
            }
            prev_norm = norm;
        }

        if best_lag == 0 || best_norm < self.cfg.min_autocorr {
            return None;
        }

        // Parabolic sub-sample peak refinement.
        let mut refined_lag = best_lag as f32;
        if best_lag > min_lag && best_lag < max_lag {
            let denom = best_prev - 2.0 * best_norm + best_next;
            if denom < -1e-6 {
                let delta = clamp_f32(0.5 * (best_prev - best_next) / denom, -0.5, 0.5);
                refined_lag += delta;
            }
        }

        let freq_hz = self.cfg.sample_rate_hz / refined_lag;
        if freq_hz < self.cfg.low_hz || freq_hz > self.cfg.high_hz {
            return None;
        }
        let bpm_x10 = round_f32(freq_hz * 600.0);
        if bpm_x10 < 60.0 || bpm_x10 > 300.0 {
            return None;
        }
        Some(bpm_x10 as u16)
    }
}
