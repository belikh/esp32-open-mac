//! Integer propagation delay, jitter estimation, and TDMA guard-time calculations.

use crate::TdmaError;

/// Approximate speed of light in metres per microsecond (299.792 m/us rounded to 300).
pub const SPEED_OF_LIGHT_M_PER_US: u32 = 300;

/// One-way radio propagation delay in nanoseconds (rounded up).
#[inline]
pub const fn propagation_delay_ns(distance_m: u32) -> u32 {
    let numerator = (distance_m as u64) * 1_000;
    let rounded = numerator.div_ceil(SPEED_OF_LIGHT_M_PER_US as u64);
    if rounded > u32::MAX as u64 {
        u32::MAX
    } else {
        rounded as u32
    }
}

/// Round-trip radio propagation delay in nanoseconds (rounded up).
#[inline]
pub const fn round_trip_delay_ns(distance_m: u32) -> u32 {
    propagation_delay_ns(distance_m).saturating_mul(2)
}

/// Parameters contributing to TDMA inter-slot guard time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GuardTimeParams {
    /// Maximum link distance in metres (used for round-trip propagation delay).
    pub max_distance_m: u32,
    /// Worst-case relative clock drift between AP and station in parts-per-million.
    pub clock_drift_ppm: u32,
    /// Interval between synchronisation frames in microseconds.
    pub sync_interval_us: u32,
    /// Observed or bounded scheduling/PHY jitter in microseconds.
    pub max_jitter_us: u32,
    /// Radio RX-to-TX / TX-to-RX turnaround time in microseconds.
    pub rx_tx_turnaround_us: u32,
    /// Extra safety margin in microseconds.
    pub safety_margin_us: u32,
}

/// Compute the required guard time in microseconds using overflow-checked integer math.
///
/// Sums:
/// - round-trip propagation delay (rounded up to whole microseconds),
/// - worst-case clock drift over `sync_interval_us` (rounded up to whole microseconds),
/// - `max_jitter_us`,
/// - `rx_tx_turnaround_us`,
/// - `safety_margin_us`.
pub fn compute_guard_time_us(params: &GuardTimeParams) -> Result<u32, TdmaError> {
    let rtt_ns = (propagation_delay_ns(params.max_distance_m) as u64) * 2;
    let rtt_us = rtt_ns.div_ceil(1_000);

    let drift_prod = (params.clock_drift_ppm as u64)
        .checked_mul(params.sync_interval_us as u64)
        .ok_or(TdmaError::ArithmeticOverflow)?;
    let drift_us = drift_prod.div_ceil(1_000_000);

    let total = rtt_us
        .checked_add(drift_us)
        .and_then(|v| v.checked_add(params.max_jitter_us as u64))
        .and_then(|v| v.checked_add(params.rx_tx_turnaround_us as u64))
        .and_then(|v| v.checked_add(params.safety_margin_us as u64))
        .ok_or(TdmaError::ArithmeticOverflow)?;

    u32::try_from(total).map_err(|_| TdmaError::ArithmeticOverflow)
}

/// Returns `true` if `observed_offset_us` falls within `guard_time_us` of `expected_offset_us`.
#[inline]
pub const fn is_within_guard_window(
    observed_offset_us: u32,
    expected_offset_us: u32,
    guard_time_us: u32,
) -> bool {
    observed_offset_us.abs_diff(expected_offset_us) <= guard_time_us
}

/// Fixed-point RFC 3550-style inter-arrival jitter estimator (gain = 1/16).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct JitterEstimator {
    /// Jitter scaled by 16 for lossless integer EWMA updates.
    jitter_q4: u64,
    /// Running maximum absolute timing error in microseconds.
    max_abs_error_us: u32,
    /// Last timing error sample, if any.
    last_delta_us: Option<i32>,
    /// Number of samples recorded.
    samples: u64,
}

impl JitterEstimator {
    /// Create a fresh jitter estimator.
    #[inline]
    pub const fn new() -> Self {
        Self {
            jitter_q4: 0,
            max_abs_error_us: 0,
            last_delta_us: None,
            samples: 0,
        }
    }

    /// Update the estimator with a new signed arrival-time error in microseconds.
    pub fn update(&mut self, delta_us: i32) {
        let abs_err = delta_us.unsigned_abs();
        if abs_err > self.max_abs_error_us {
            self.max_abs_error_us = abs_err;
        }
        if let Some(prev) = self.last_delta_us {
            let diff = delta_us.abs_diff(prev) as i64;
            let current = (self.jitter_q4 / 16) as i64;
            let updated = self.jitter_q4 as i64 + (diff - current);
            self.jitter_q4 = updated.max(0) as u64;
        }
        self.last_delta_us = Some(delta_us);
        self.samples = self.samples.saturating_add(1);
    }

    /// Smoothed jitter estimate in microseconds.
    #[inline]
    pub const fn jitter_us(&self) -> u32 {
        (self.jitter_q4 / 16) as u32
    }

    /// Peak absolute timing error observed in microseconds.
    #[inline]
    pub const fn max_jitter_us(&self) -> u32 {
        self.max_abs_error_us
    }

    /// Number of samples fed into the estimator.
    #[inline]
    pub const fn sample_count(&self) -> u64 {
        self.samples
    }

    /// Clear all accumulated state.
    #[inline]
    pub fn reset(&mut self) {
        *self = Self::new();
    }
}
