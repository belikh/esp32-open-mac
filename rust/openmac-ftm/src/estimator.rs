//! Integer/fixed-point RTT and distance estimator with outlier filtering.
//!
//! Computes round-trip time from a 4-timestamp FTM exchange:
//! `rtt = (t4 - t1) - (t3 - t2)`
//! using 48-bit wraparound subtraction in 0.1 ns (100 ps) ticks. Distance is
//! computed in millimetres using exact integer arithmetic (`i128`/`u128`),
//! avoiding floating-point entirely for `no_std` targets.

use crate::timestamp::diff_48bit;
use crate::FtmError;

/// Default maximum number of RTT samples retained per estimator instance.
pub const MAX_RTT_SAMPLES: usize = 32;

/// Numerator of `(c / 2)` in millimetres per 100 ps tick:
/// `299_792_458 m/s * 100e-12 s / 2 = 14.9896229 mm = 149_896_229 / 10_000_000 mm`.
const SPEED_HALF_MM_NUM: i128 = 149_896_229;

/// Denominator for `SPEED_HALF_MM_NUM`.
const SPEED_HALF_MM_DEN: i128 = 10_000_000;

/// Compute the signed RTT in 0.1 ns (100 ps) ticks from a 4-timestamp exchange.
///
/// Formula: `rtt = (t4 - t1) - (t3 - t2)`, where each difference wraps cleanly
/// modulo `2^48`.
#[inline]
pub const fn compute_rtt_100ps(t1: u64, t2: u64, t3: u64, t4: u64) -> i64 {
    let responder_span = diff_48bit(t4, t1);
    let initiator_span = diff_48bit(t3, t2);
    responder_span.saturating_sub(initiator_span)
}

/// Convert a signed RTT in 0.1 ns (100 ps) ticks to one-way distance in mm.
///
/// Uses rounded integer fixed-point arithmetic with zero floating point.
#[inline]
pub const fn rtt_100ps_to_distance_mm(rtt_100ps: i64) -> i64 {
    let num = (rtt_100ps as i128) * SPEED_HALF_MM_NUM;
    let rounded = if num >= 0 {
        (num + SPEED_HALF_MM_DEN / 2) / SPEED_HALF_MM_DEN
    } else {
        (num - SPEED_HALF_MM_DEN / 2) / SPEED_HALF_MM_DEN
    };
    if rounded > i64::MAX as i128 {
        i64::MAX
    } else if rounded < i64::MIN as i128 {
        i64::MIN
    } else {
        rounded as i64
    }
}

/// Integer square root (`floor(sqrt(n))`) using Newton's method.
#[inline]
pub const fn isqrt_u128(n: u128) -> u128 {
    if n < 2 {
        return n;
    }
    let mut x = 1u128 << ((128 - n.leading_zeros()).div_ceil(2));
    loop {
        let next = (x + n / x) >> 1;
        if next >= x {
            return x;
        }
        x = next;
    }
}

/// A single RTT measurement sample produced by an FTM exchange.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RttSample {
    /// Follow-up dialog token associated with this measurement.
    pub dialog_token: u8,
    /// Raw round-trip time in 0.1 ns (100 ps) ticks.
    pub rtt_100ps: i64,
    /// Estimated one-way distance in millimetres.
    pub distance_mm: i64,
    /// Combined error bound (`t1_error + t4_error`) in 0.1 ns ticks.
    pub error_100ps: u16,
}

impl RttSample {
    /// Create a sample from raw 48-bit timestamps and responder error bounds.
    #[inline]
    pub const fn from_timestamps(
        dialog_token: u8,
        t1: u64,
        t2: u64,
        t3: u64,
        t4: u64,
        t1_error_100ps: u16,
        t4_error_100ps: u16,
    ) -> Self {
        let rtt_100ps = compute_rtt_100ps(t1, t2, t3, t4);
        let distance_mm = rtt_100ps_to_distance_mm(rtt_100ps);
        let error_100ps = t1_error_100ps.saturating_add(t4_error_100ps);
        Self {
            dialog_token,
            rtt_100ps,
            distance_mm,
            error_100ps,
        }
    }
}

/// Configuration controlling outlier filtering in [`RttEstimator`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OutlierFilterConfig {
    /// Reject samples whose absolute distance from the median exceeds
    /// `mad_multiplier * MAD` (when `MAD > 0`). Typical value: `3`.
    pub mad_multiplier: u32,
    /// Reject negative RTT samples smaller than `-max_negative_rtt_100ps`
    /// (small negative values can arise from clock error).
    pub max_negative_rtt_100ps: i64,
    /// Minimum sample count required before applying MAD filtering.
    pub min_samples_for_mad: usize,
    /// Hard fallback deviation from the median (in 0.1 ns ticks) used when
    /// `MAD == 0` (e.g. most samples are identical except one huge spike).
    /// `0` disables the fallback bound.
    pub zero_mad_threshold_100ps: i64,
}

impl Default for OutlierFilterConfig {
    fn default() -> Self {
        Self {
            mad_multiplier: 3,
            max_negative_rtt_100ps: 200, // 20 ns (~3 m clock skew tolerance)
            min_samples_for_mad: 3,
            zero_mad_threshold_100ps: 500, // 50 ns (~7.5 m)
        }
    }
}

/// Aggregated ranging result after outlier filtering.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RangingSummary {
    /// Total samples collected before filtering.
    pub total_samples: usize,
    /// Samples retained after outlier filtering.
    pub accepted_samples: usize,
    /// Samples rejected as outliers or excessive negative RTT.
    pub rejected_samples: usize,
    /// Median RTT of accepted samples in 0.1 ns ticks.
    pub median_rtt_100ps: i64,
    /// Mean RTT of accepted samples in 0.1 ns ticks.
    pub mean_rtt_100ps: i64,
    /// Standard deviation of accepted RTT samples in 0.1 ns ticks.
    pub std_dev_rtt_100ps: u64,
    /// Mean one-way distance in millimetres.
    pub mean_distance_mm: i64,
    /// Standard deviation of one-way distance in millimetres.
    pub std_dev_distance_mm: u64,
    /// Mean combined ToD/ToA error bound in 0.1 ns ticks.
    pub mean_error_100ps: u16,
}

/// Fixed-capacity RTT sample accumulator and outlier-filtering estimator.
#[derive(Clone, Debug)]
pub struct RttEstimator<const N: usize = MAX_RTT_SAMPLES> {
    samples: [RttSample; N],
    len: usize,
    config: OutlierFilterConfig,
}

impl<const N: usize> Default for RttEstimator<N> {
    fn default() -> Self {
        Self::new(OutlierFilterConfig::default())
    }
}

impl<const N: usize> RttEstimator<N> {
    /// Create a new empty estimator with the provided outlier filter settings.
    #[inline]
    pub const fn new(config: OutlierFilterConfig) -> Self {
        Self {
            samples: [RttSample {
                dialog_token: 0,
                rtt_100ps: 0,
                distance_mm: 0,
                error_100ps: 0,
            }; N],
            len: 0,
            config,
        }
    }

    /// Remove all recorded samples.
    #[inline]
    pub fn reset(&mut self) {
        self.len = 0;
    }

    /// Number of samples currently stored.
    #[inline]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` if no samples have been recorded.
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Slice of recorded raw samples.
    #[inline]
    pub fn samples(&self) -> &[RttSample] {
        &self.samples[..self.len]
    }

    /// Push a new sample. Returns `Err(FtmError::CapacityExceeded)` when full.
    pub fn push(&mut self, sample: RttSample) -> Result<(), FtmError> {
        if self.len >= N {
            return Err(FtmError::CapacityExceeded);
        }
        self.samples[self.len] = sample;
        self.len += 1;
        Ok(())
    }

    /// Compute the filtered ranging summary across all stored samples.
    ///
    /// Returns `Err(FtmError::NoValidSamples)` if no samples remain after
    /// outlier filtering.
    pub fn summarize(&self) -> Result<RangingSummary, FtmError> {
        if self.len == 0 {
            return Err(FtmError::NoValidSamples);
        }

        // First pass: discard physically implausible negative RTTs.
        let mut rtts = [0i64; N];
        let mut kept_indices = [0usize; N];
        let mut pre_len = 0usize;
        let min_rtt = self.config.max_negative_rtt_100ps.saturating_neg();

        for (i, &s) in self.samples.iter().enumerate().take(self.len) {
            if s.rtt_100ps >= min_rtt {
                rtts[pre_len] = s.rtt_100ps;
                kept_indices[pre_len] = i;
                pre_len += 1;
            }
        }

        if pre_len == 0 {
            return Err(FtmError::NoValidSamples);
        }

        // Sort a copy to compute median & MAD.
        let mut sorted = [0i64; N];
        sorted[..pre_len].copy_from_slice(&rtts[..pre_len]);
        insertion_sort_i64(&mut sorted[..pre_len]);
        let median = median_of_sorted(&sorted[..pre_len]);

        let max_dev: Option<i128> = if pre_len >= self.config.min_samples_for_mad {
            let mut abs_devs = [0i64; N];
            for i in 0..pre_len {
                let d = (rtts[i] as i128 - median as i128).abs();
                abs_devs[i] = d.min(i64::MAX as i128) as i64;
            }
            insertion_sort_i64(&mut abs_devs[..pre_len]);
            let mad = median_of_sorted(&abs_devs[..pre_len]) as i128;
            if mad > 0 {
                Some(mad.saturating_mul(self.config.mad_multiplier as i128))
            } else if self.config.zero_mad_threshold_100ps > 0 {
                Some(self.config.zero_mad_threshold_100ps as i128)
            } else {
                None
            }
        } else {
            None
        };

        // Filter and accumulate accepted samples.
        let mut accepted = [0i64; N];
        let mut accepted_len = 0usize;
        let mut sum_rtt: i128 = 0;
        let mut sum_err: u128 = 0;

        for i in 0..pre_len {
            let sample = self.samples[kept_indices[i]];
            let keep = match max_dev {
                Some(limit) => (sample.rtt_100ps as i128 - median as i128).abs() <= limit,
                None => true,
            };
            if keep {
                accepted[accepted_len] = sample.rtt_100ps;
                accepted_len += 1;
                sum_rtt += sample.rtt_100ps as i128;
                sum_err += sample.error_100ps as u128;
            }
        }

        if accepted_len == 0 {
            return Err(FtmError::NoValidSamples);
        }

        insertion_sort_i64(&mut accepted[..accepted_len]);
        let accepted_median = median_of_sorted(&accepted[..accepted_len]);

        let n_i128 = accepted_len as i128;
        let mean_rtt_i128 = div_round_i128(sum_rtt, n_i128);
        let mean_rtt_100ps = mean_rtt_i128.clamp(i64::MIN as i128, i64::MAX as i128) as i64;

        let mut var_sum: u128 = 0;
        for &val in &accepted[..accepted_len] {
            let diff = (val as i128 - mean_rtt_i128).unsigned_abs();
            var_sum = var_sum.saturating_add(diff.saturating_mul(diff));
        }
        let variance = var_sum / (accepted_len as u128);
        let std_dev_rtt_100ps = isqrt_u128(variance).min(u64::MAX as u128) as u64;

        let mean_distance_mm = rtt_100ps_to_distance_mm(mean_rtt_100ps);
        let std_dev_distance_mm = rtt_100ps_to_distance_mm(std_dev_rtt_100ps as i64).max(0) as u64;
        let mean_error_100ps = (sum_err / (accepted_len as u128)).min(u16::MAX as u128) as u16;

        Ok(RangingSummary {
            total_samples: self.len,
            accepted_samples: accepted_len,
            rejected_samples: self.len - accepted_len,
            median_rtt_100ps: accepted_median,
            mean_rtt_100ps,
            std_dev_rtt_100ps,
            mean_distance_mm,
            std_dev_distance_mm,
            mean_error_100ps,
        })
    }
}

fn insertion_sort_i64(slice: &mut [i64]) {
    let mut i = 1;
    while i < slice.len() {
        let key = slice[i];
        let mut j = i;
        while j > 0 && slice[j - 1] > key {
            slice[j] = slice[j - 1];
            j -= 1;
        }
        slice[j] = key;
        i += 1;
    }
}

fn median_of_sorted(sorted: &[i64]) -> i64 {
    let len = sorted.len();
    if len == 0 {
        return 0;
    }
    let mid = len / 2;
    if len % 2 == 1 {
        sorted[mid]
    } else {
        // Overflow-safe midpoint.
        let sum = sorted[mid - 1] as i128 + sorted[mid] as i128;
        div_round_i128(sum, 2) as i64
    }
}

#[inline]
const fn div_round_i128(num: i128, den: i128) -> i128 {
    if num >= 0 {
        (num + den / 2) / den
    } else {
        (num - den / 2) / den
    }
}
