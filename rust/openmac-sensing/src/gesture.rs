//! Doppler centroid/asymmetry/envelope gesture classifier.

use crate::features::FrameFeatures;
use crate::math::abs_f32;

const ENV_LEN: usize = 16;

/// Coarse gesture primitives recognisable from slow-time Doppler signatures.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Gesture {
    None,
    PushPull,
    SwipeLeftRight,
    StepWave,
}

/// Threshold configuration for [`GestureClassifier`].
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct GestureConfig {
    /// Minimum dynamic Doppler energy required to consider any gesture.
    pub min_dynamic_energy: f32,
    /// Minimum absolute Doppler asymmetry (`0..=1`) for `SwipeLeftRight`.
    pub swipe_asymmetry_threshold: f32,
    /// Minimum absolute Doppler centroid (`0..=1`) for `SwipeLeftRight`.
    pub swipe_centroid_threshold: f32,
    /// Minimum peak-to-mean envelope ratio for `PushPull`.
    pub push_pull_crest_ratio: f32,
}

impl Default for GestureConfig {
    fn default() -> Self {
        Self {
            min_dynamic_energy: 0.15,
            swipe_asymmetry_threshold: 0.55,
            swipe_centroid_threshold: 0.25,
            push_pull_crest_ratio: 1.8,
        }
    }
}

/// Stateful gesture classifier operating on [`FrameFeatures`].
#[derive(Clone, Copy, Debug)]
pub struct GestureClassifier {
    cfg: GestureConfig,
    env: [f32; ENV_LEN],
    head: usize,
    count: usize,
}

impl Default for GestureClassifier {
    fn default() -> Self {
        Self::new(GestureConfig::default())
    }
}

impl GestureClassifier {
    pub const fn new(cfg: GestureConfig) -> Self {
        Self {
            cfg,
            env: [0.0; ENV_LEN],
            head: 0,
            count: 0,
        }
    }

    pub fn reset(&mut self) {
        *self = Self::new(self.cfg);
    }

    /// Push the latest feature snapshot and classify the active gesture.
    pub fn classify(&mut self, features: &FrameFeatures) -> Gesture {
        let energy = if features.doppler_dynamic_energy.is_finite()
            && features.doppler_dynamic_energy >= 0.0
        {
            features.doppler_dynamic_energy
        } else {
            0.0
        };

        self.env[self.head] = energy;
        self.head = (self.head + 1) % ENV_LEN;
        if self.count < ENV_LEN {
            self.count += 1;
        }

        if energy < self.cfg.min_dynamic_energy || self.count < 4 {
            return Gesture::None;
        }

        let start = if self.count < ENV_LEN { 0 } else { self.head };
        let mut sum = 0.0f32;
        let mut peak = 0.0f32;
        let mut peaks = 0u32;

        for t in 0..self.count {
            let cur = self.env[(start + t) % ENV_LEN];
            sum += cur;
            if cur > peak {
                peak = cur;
            }
            if t > 0 && t + 1 < self.count {
                let prev = self.env[(start + t - 1) % ENV_LEN];
                let next = self.env[(start + t + 1) % ENV_LEN];
                if cur > prev && cur >= next && cur >= self.cfg.min_dynamic_energy {
                    peaks += 1;
                }
            }
        }

        let mean = sum / (self.count as f32);
        let crest = if mean > 1e-9 { peak / mean } else { 0.0 };
        let abs_asym = abs_f32(features.doppler_asymmetry);
        let abs_cent = abs_f32(features.doppler_centroid);

        if abs_asym >= self.cfg.swipe_asymmetry_threshold
            && abs_cent >= self.cfg.swipe_centroid_threshold
        {
            Gesture::SwipeLeftRight
        } else if peaks >= 2 {
            Gesture::StepWave
        } else if crest >= self.cfg.push_pull_crest_ratio {
            Gesture::PushPull
        } else {
            Gesture::None
        }
    }
}
