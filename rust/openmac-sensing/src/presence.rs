//! Hysteresis presence detector (`Empty`, `OccupiedStatic`, `OccupiedMoving`) with distance estimate.

use crate::features::FrameFeatures;
use crate::math::{clamp_f32, pow10_f32, round_f32};

/// Classified room/zone occupancy state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PresenceState {
    Empty,
    OccupiedStatic,
    OccupiedMoving,
}

impl PresenceState {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Empty => "empty",
            Self::OccupiedStatic => "occupied_static",
            Self::OccupiedMoving => "occupied_moving",
        }
    }

    pub const fn is_motion(self) -> bool {
        matches!(self, Self::OccupiedMoving)
    }
}

/// Threshold and hysteresis configuration for [`PresenceDetector`].
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct PresenceConfig {
    /// Minimum mean subcarrier variance to enter `OccupiedStatic`.
    pub static_var_threshold: f32,
    /// Minimum mean subcarrier variance to enter `OccupiedMoving`.
    pub moving_var_threshold: f32,
    /// Minimum dynamic Doppler energy supporting motion classification.
    pub moving_doppler_threshold: f32,
    /// Consecutive frames agreeing on a candidate state before switching.
    pub confirm_frames: u8,
    /// Reference RSSI (dBm) at 1 metre for path-loss distance estimate.
    pub rssi_ref_1m_dbm: f32,
    /// Log-distance path-loss exponent (typically 2.0..=3.5 indoors).
    pub path_loss_exp: f32,
}

impl Default for PresenceConfig {
    fn default() -> Self {
        Self {
            static_var_threshold: 0.05,
            moving_var_threshold: 1.5,
            moving_doppler_threshold: 0.25,
            confirm_frames: 3,
            rssi_ref_1m_dbm: -45.0,
            path_loss_exp: 2.5,
        }
    }
}

/// Summary passed to the `mqtt_room` JSON formatter.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct PresenceReport<'a> {
    pub id: &'a str,
    pub name: &'a str,
    pub state: PresenceState,
    pub distance_m: f32,
    pub rssi_dbm: i8,
    pub motion: bool,
    pub breathing_bpm_x10: Option<u16>,
    pub confidence_permille: u16,
}

/// Stateful hysteresis presence detector.
#[derive(Clone, Copy, Debug)]
pub struct PresenceDetector {
    cfg: PresenceConfig,
    state: PresenceState,
    pending_state: PresenceState,
    pending_count: u8,
    confidence_permille: u16,
    last_distance_m: f32,
}

impl Default for PresenceDetector {
    fn default() -> Self {
        Self::new(PresenceConfig::default())
    }
}

impl PresenceDetector {
    pub const fn new(cfg: PresenceConfig) -> Self {
        Self {
            cfg,
            state: PresenceState::Empty,
            pending_state: PresenceState::Empty,
            pending_count: 0,
            confidence_permille: 0,
            last_distance_m: 0.0,
        }
    }

    pub const fn state(&self) -> PresenceState {
        self.state
    }

    pub fn reset(&mut self) {
        *self = Self::new(self.cfg);
    }

    /// Estimate distance from RSSI log-distance path loss adjusted by CSI temporal coherence.
    fn estimate_distance_m(&self, rssi_dbm: i8, temporal_corr: f32) -> f32 {
        let n = if self.cfg.path_loss_exp > 0.5 && self.cfg.path_loss_exp.is_finite() {
            self.cfg.path_loss_exp
        } else {
            2.5
        };
        let exp = (self.cfg.rssi_ref_1m_dbm - rssi_dbm as f32) / (10.0 * n);
        let raw_d = pow10_f32(clamp_f32(exp, -1.0, 2.0));
        // Higher coherence slightly reduces multipath distance overestimate.
        let coh = clamp_f32(temporal_corr, 0.0, 1.0);
        let scale = 1.0 - 0.1 * coh;
        clamp_f32(raw_d * scale, 0.1, 100.0)
    }

    /// Classify the latest CSI features and return `(state, confidence_permille, distance_m)`.
    pub fn update(&mut self, features: &FrameFeatures, rssi_dbm: i8) -> (PresenceState, u16, f32) {
        let var = if features.mean_variance.is_finite() && features.mean_variance >= 0.0 {
            features.mean_variance
        } else {
            0.0
        };
        let dop = if features.doppler_dynamic_energy.is_finite()
            && features.doppler_dynamic_energy >= 0.0
        {
            features.doppler_dynamic_energy
        } else {
            0.0
        };

        let candidate = if var >= self.cfg.moving_var_threshold
            || dop >= self.cfg.moving_doppler_threshold
        {
            PresenceState::OccupiedMoving
        } else if var >= self.cfg.static_var_threshold {
            PresenceState::OccupiedStatic
        } else {
            PresenceState::Empty
        };

        let confirm = self.cfg.confirm_frames.max(1);
        if candidate == self.state {
            self.pending_state = candidate;
            self.pending_count = 0;
        } else if candidate == self.pending_state {
            self.pending_count = self.pending_count.saturating_add(1);
            if self.pending_count >= confirm {
                self.state = candidate;
                self.pending_count = 0;
            }
        } else {
            self.pending_state = candidate;
            self.pending_count = 1;
            if confirm == 1 {
                self.state = candidate;
                self.pending_count = 0;
            }
        }

        let conf = match self.state {
            PresenceState::Empty => {
                let ratio = if self.cfg.static_var_threshold > 1e-9 {
                    1.0 - clamp_f32(var / self.cfg.static_var_threshold, 0.0, 1.0)
                } else {
                    1.0
                };
                round_f32(ratio * 1000.0) as u16
            }
            PresenceState::OccupiedStatic => {
                let base = if self.cfg.static_var_threshold > 1e-9 {
                    clamp_f32(var / self.cfg.static_var_threshold, 0.0, 2.0) * 0.45
                } else {
                    0.5
                };
                round_f32(clamp_f32(base, 0.3, 0.98) * 1000.0) as u16
            }
            PresenceState::OccupiedMoving => {
                let vr = if self.cfg.moving_var_threshold > 1e-9 {
                    clamp_f32(var / self.cfg.moving_var_threshold, 0.0, 2.0)
                } else {
                    0.0
                };
                let dr = if self.cfg.moving_doppler_threshold > 1e-9 {
                    clamp_f32(dop / self.cfg.moving_doppler_threshold, 0.0, 2.0)
                } else {
                    0.0
                };
                let score = clamp_f32(0.5 + 0.25 * vr.max(dr), 0.5, 1.0);
                round_f32(score * 1000.0) as u16
            }
        };

        self.confidence_permille = conf.min(1000);
        self.last_distance_m = self.estimate_distance_m(rssi_dbm, features.temporal_corr);
        (self.state, self.confidence_permille, self.last_distance_m)
    }
}
