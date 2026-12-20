//! Real-time multi-protocol 2.4 GHz spectral and envelope fingerprinter plus
//! time-domain leading-edge burst detector for ToF estimation.
//!
//! Strictly `#![no_std]` compatible (`core` only) with zero heap allocation.

use crate::dsp::{
    apply_hann_window, bin_freq_offset_hz, estimate_inband_percentile_dbfs_x10,
    estimate_noise_floor_dbfs_x10, fft_q15, inband_half_bins, isqrt_u128, isqrt_u64,
    mag_sq_to_dbfs_x10, power_ratio_db_x10, power_spectrum_dbfs_x10, power_spectrum_mag_sq,
    remove_dc_offset, unpack_iq_samples, C16, DBFS_FLOOR_X10, Q15_FULL_SCALE_SQ,
};
use crate::{IqSample, SdrError, SdrRate};

/// Nominal sample period in picoseconds at 80 MS/s (`1 / 80 MHz = 12_500 ps`).
pub const SAMPLE_PERIOD_PS_80MSPS: u32 = 12_500;

/// Maximum FFT size used on stack by `classify_signal` (4 KiB buffer).
const CLASSIFIER_MAX_FFT: usize = 1024;

/// High-level 2.4 GHz signal classification label.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignalClass {
    /// Quiet thermal noise floor with no sustained signal above threshold.
    Noise,
    /// Narrowband unmodulated continuous-wave carrier tone.
    CwTone,
    /// IEEE 802.11g/n OFDM wideband packet (`~16.6..40 MHz`, high PAPR, flat top).
    WifiOfdm,
    /// IEEE 802.11b DSSS/CCK wideband signal (`~11..22 MHz`, moderate PAPR).
    WifiDsss,
    /// Bluetooth Low Energy GFSK constant-envelope narrowband signal (`~1..2 MHz`).
    BleGfsk,
    /// IEEE 802.15.4 / Zigbee O-QPSK nearly constant-envelope signal (`~2..4 MHz`).
    ZigbeeOqpsk,
    /// Broadband interferer or elevated wideband noise filling a large fraction of the band.
    WidebandInterferer,
    /// Energy detected above noise floor, but features do not match a known profile.
    Unknown,
}

/// Summary report emitted by the real-time spectral and envelope fingerprinter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SignalReport {
    pub class: SignalClass,
    pub confidence_pct: u8,
    pub peak_freq_offset_hz: i32,
    pub occupied_bw_hz: u32,
    pub papr_db_x10: i16,
    pub env_cv_x100: u16,
    pub spectral_flatness_x100: u16,
    pub snr_db_x10: i16,
    pub estimated_gain_idx: u8,
}

/// Leading-edge burst arrival estimate for time-of-flight (ToF) ranging.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BurstEdge {
    /// Integer sample index immediately preceding the interpolated threshold crossing
    /// (arrival lies at `sample_idx + frac_q16 / 65536.0`).
    pub sample_idx: usize,
    /// Fractional sub-sample offset in Q16 (`0..=65535`).
    pub frac_q16: u16,
    /// Estimated timing uncertainty in picoseconds (`12_500 ps/sample` at 80 MS/s).
    pub uncertainty_ps: u32,
    /// Leading quiet-segment mean noise power (`I^2 + Q^2`).
    pub noise_power: u64,
    /// Peak instantaneous power (`I^2 + Q^2`) observed in the burst.
    pub peak_power: u64,
    /// Peak burst SNR above `noise_power` in tenths of a dB.
    pub snr_db_x10: i16,
}

/// Return the sample period in picoseconds for `rate`.
#[inline]
pub const fn sample_period_ps(rate: SdrRate) -> u32 {
    match rate {
        SdrRate::Msps80 => SAMPLE_PERIOD_PS_80MSPS,
        SdrRate::Msps40 => 25_000,
        SdrRate::Msps16 => 62_500,
    }
}

/// Convert a detected `BurstEdge` into arrival time in picoseconds from sample 0.
#[inline]
pub const fn edge_time_ps(edge: &BurstEdge, rate: SdrRate) -> u64 {
    let period = sample_period_ps(rate) as u128;
    let pos_q16 = (edge.sample_idx as u128) * 65_536u128 + (edge.frac_q16 as u128);
    ((pos_q16 * period + 32_768u128) >> 16) as u64
}

/// Classify raw 10-bit `IqSample` values (uses the median gain index across the window).
pub fn classify_iq_samples(samples: &[IqSample], rate: SdrRate) -> Result<SignalReport, SdrError> {
    let n = select_fft_len(samples.len()).ok_or(SdrError::InvalidArg)?;
    let mut c16_buf = [C16::zero(); CLASSIFIER_MAX_FFT];
    unpack_iq_samples(&samples[..n], &mut c16_buf[..n]);
    let mut gain_sum: u32 = 0;
    for s in &samples[..n] {
        gain_sum += s.gain as u32;
    }
    let gain_idx = (gain_sum / n as u32) as u8;
    classify_signal(&c16_buf[..n], rate, gain_idx)
}

/// Classify a Q15 complex baseband capture using time-domain envelope statistics
/// (`PAPR`, amplitude coefficient of variation) and in-band FFT spectral metrics
/// (occupied bandwidth, spectral flatness / Wiener entropy, and SNR).
///
/// Requires at least `256` samples; selects the largest power-of-two window in
/// `{256, 512, 1024}` fitting `samples.len()`.
pub fn classify_signal(
    samples: &[C16],
    rate: SdrRate,
    gain_idx: u8,
) -> Result<SignalReport, SdrError> {
    let n = select_fft_len(samples.len()).ok_or(SdrError::InvalidArg)?;

    let mut work = [C16::zero(); CLASSIFIER_MAX_FFT];
    work[..n].copy_from_slice(&samples[..n]);
    let _dc = remove_dc_offset(&mut work[..n]);

    // Time-domain envelope features computed before windowing.
    let mut sum_p: u128 = 0;
    let mut peak_p: u64 = 0;
    let mut sum_amp: u128 = 0;
    let mut sum_amp_sq: u128 = 0;

    for &s in &work[..n] {
        let p = s.mag_sq();
        sum_p += p as u128;
        if p > peak_p {
            peak_p = p;
        }
        let amp = isqrt_u64(p) as u128;
        sum_amp += amp;
        sum_amp_sq += amp * amp;
    }

    let mean_p = (sum_p / n as u128) as u64;
    if mean_p == 0 {
        return Ok(SignalReport {
            class: SignalClass::Noise,
            confidence_pct: 100,
            peak_freq_offset_hz: 0,
            occupied_bw_hz: 0,
            papr_db_x10: 0,
            env_cv_x100: 0,
            spectral_flatness_x100: 0,
            snr_db_x10: 0,
            estimated_gain_idx: gain_idx,
        });
    }

    let papr_db_x10 = power_ratio_db_x10(peak_p as u128, mean_p as u128).max(0);
    let mean_amp = sum_amp / n as u128;
    let env_cv_x100 = if mean_amp == 0 {
        0
    } else {
        let mean_amp_sq = sum_amp_sq / n as u128;
        let sq_of_mean = mean_amp * mean_amp;
        let var = mean_amp_sq.saturating_sub(sq_of_mean);
        let std = isqrt_u128(var);
        ((std * 100) / mean_amp).min(u16::MAX as u128) as u16
    };
    let time_mean_dbfs_x10 = mag_sq_to_dbfs_x10(mean_p, Q15_FULL_SCALE_SQ);

    // Frequency-domain features (periodic Hann window + Q15 FFT).
    apply_hann_window(&mut work[..n]);
    fft_q15(&mut work[..n])?;

    let mut mag_sq = [0u64; CLASSIFIER_MAX_FFT];
    let mut spec_dbfs = [DBFS_FLOOR_X10; CLASSIFIER_MAX_FFT];
    power_spectrum_mag_sq(&work[..n], &mut mag_sq[..n])?;
    power_spectrum_dbfs_x10(&work[..n], &mut spec_dbfs[..n])?;

    let rate_hz = rate.hz();
    let bin_hz = (rate_hz / n as u32).max(1);
    let half_inband = inband_half_bins(n, rate, 0);

    // Track peak bin, in-band mean/log-mean (for Wiener entropy), and floor stats.
    let mut peak_bin = 0usize;
    let mut peak_dbfs_x10 = DBFS_FLOOR_X10;
    let mut spec_sum_p: u128 = 0;
    let mut spec_sum_db_x10: i64 = 0;
    let mut spec_count: usize = 0;

    for bin in 0..n {
        if !is_inband_bin(bin, n, half_inband) {
            continue;
        }
        let d = spec_dbfs[bin];
        if d > peak_dbfs_x10 {
            peak_dbfs_x10 = d;
            peak_bin = bin;
        }
        spec_sum_p += mag_sq[bin] as u128;
        spec_sum_db_x10 += d as i64;
        spec_count += 1;
    }

    let noise_p50 = estimate_noise_floor_dbfs_x10(&spec_dbfs[..n], rate, 0);
    let noise_p15 = estimate_inband_percentile_dbfs_x10(&spec_dbfs[..n], rate, 0, 15);
    let snr_db_x10 = peak_dbfs_x10.saturating_sub(noise_p50);

    // Spectral flatness (Wiener entropy) across the flat in-band window.
    let spectral_flatness_x100 = if spec_count == 0 || spec_sum_p == 0 {
        0
    } else {
        let arith_mean_p = (spec_sum_p / spec_count as u128) as u64;
        let arith_db_x10 = mag_sq_to_dbfs_x10(arith_mean_p, Q15_FULL_SCALE_SQ);
        let geom_db_x10 = (spec_sum_db_x10 / spec_count as i64) as i16;
        let diff_db_x10 = geom_db_x10.saturating_sub(arith_db_x10);
        db_x10_to_pct(diff_db_x10)
    };

    // Count active bins well above the noise floor (`noise_p50 + 10 dB`) and also
    // compute bandwidth above `max(noise_p15 + 10 dB, peak - 20 dB)` for wideband signals.
    let active_thr_floor = noise_p50.saturating_add(100);
    let occ_thr = noise_p15.saturating_add(100).max(peak_dbfs_x10.saturating_sub(200));

    let mut active_bins_above_p50: usize = 0;
    let mut occ_bins: usize = 0;
    let mut occ_sum_p: u128 = 0;
    let mut occ_sum_db_x10: i64 = 0;
    for bin in 0..n {
        if !is_inband_bin(bin, n, half_inband) {
            continue;
        }
        let d = spec_dbfs[bin];
        if d >= active_thr_floor {
            active_bins_above_p50 += 1;
        }
        if d >= occ_thr {
            occ_bins += 1;
            occ_sum_p += mag_sq[bin] as u128;
            occ_sum_db_x10 += d as i64;
        }
    }

    let inband_bins = spec_count.max(1);
    let occupied_bw_hz = (occ_bins as u32).saturating_mul(bin_hz);
    let occ_frac_pct = (occ_bins * 100) / inband_bins;
    let occ_flatness_x100 = if occ_bins == 0 || occ_sum_p == 0 {
        0
    } else {
        let arith_mean_p = (occ_sum_p / occ_bins as u128) as u64;
        let arith_db_x10 = mag_sq_to_dbfs_x10(arith_mean_p, Q15_FULL_SCALE_SQ);
        let geom_db_x10 = (occ_sum_db_x10 / occ_bins as i64) as i16;
        db_x10_to_pct(geom_db_x10.saturating_sub(arith_db_x10))
    };

    let peak_freq_offset_hz = bin_freq_offset_hz(peak_bin, n, rate_hz);

    // Decision tree ordered from sharpest/unambiguous signatures to broader bands.
    let (class, confidence_pct) = classify_features(
        rate_hz,
        bin_hz,
        time_mean_dbfs_x10,
        snr_db_x10,
        papr_db_x10,
        env_cv_x100,
        spectral_flatness_x100,
        occ_flatness_x100,
        occupied_bw_hz,
        occ_frac_pct,
        active_bins_above_p50,
    );

    Ok(SignalReport {
        class,
        confidence_pct,
        peak_freq_offset_hz,
        occupied_bw_hz,
        papr_db_x10,
        env_cv_x100,
        spectral_flatness_x100,
        snr_db_x10,
        estimated_gain_idx: gain_idx,
    })
}

#[allow(clippy::too_many_arguments)]
fn classify_features(
    _rate_hz: u32,
    bin_hz: u32,
    time_mean_dbfs_x10: i16,
    snr_db_x10: i16,
    papr_db_x10: i16,
    env_cv_x100: u16,
    full_flatness_x100: u16,
    occ_flatness_x100: u16,
    occupied_bw_hz: u32,
    occ_frac_pct: usize,
    active_bins_above_p50: usize,
) -> (SignalClass, u8) {
    // 1. Broadband elevated flat noise / jammer filling most of the in-band window.
    //    For Exp(1) FFT bins of flat Gaussian noise, only ~19% exceed p15 + 10 dB,
    //    so rely on time-domain power, high full-band Wiener entropy, and flat SNR.
    if time_mean_dbfs_x10 >= -180 && full_flatness_x100 >= 40 && snr_db_x10 < 150 {
        return (SignalClass::WidebandInterferer, 88);
    }

    // 2. Pure low-level noise floor (single unaveraged Exp(1) FFT naturally peaks ~9-12 dB
    //    above median with at most a handful of stray bins crossing +10 dB).
    if snr_db_x10 < 135 && active_bins_above_p50 <= 8 && occ_frac_pct <= 25 {
        return (SignalClass::Noise, 90);
    }
    if time_mean_dbfs_x10 < -220 && snr_db_x10 < 145 && active_bins_above_p50 <= 12 && full_flatness_x100 >= 40 {
        return (SignalClass::Noise, 82);
    }

    // 3. Narrowband CW tone: dominant 1..4 FFT bins with flat envelope.
    let cw_bw_limit = (bin_hz.saturating_mul(6)).max(450_000);
    if snr_db_x10 >= 150
        && occupied_bw_hz <= cw_bw_limit
        && active_bins_above_p50 <= 6
        && env_cv_x100 <= 18
        && papr_db_x10 <= 25
    {
        return (SignalClass::CwTone, 95);
    }

    // 4. Constant-envelope narrowband modulations (BLE GFSK, Zigbee O-QPSK).
    if env_cv_x100 <= 25 && papr_db_x10 <= 35 {
        if occupied_bw_hz <= 2_300_000 {
            return (SignalClass::BleGfsk, 85);
        }
        if occupied_bw_hz <= 5_500_000 {
            return (SignalClass::ZigbeeOqpsk, 80);
        }
    }

    // 5. Band-limited wideband interferer exceeding Wi-Fi HT20/HT40 or flat uniform spectrum.
    if occupied_bw_hz > 24_000_000 && occ_flatness_x100 >= 45 && papr_db_x10 < 60 {
        return (SignalClass::WidebandInterferer, 82);
    }
    if occ_frac_pct >= 75 && full_flatness_x100 >= 45 {
        return (SignalClass::WidebandInterferer, 85);
    }

    // 6. Wi-Fi OFDM: wide occupied band, high PAPR (>= 5.5 dB), variable Rayleigh-like envelope.
    if occupied_bw_hz >= 8_000_000 && papr_db_x10 >= 55 && env_cv_x100 >= 38 {
        let conf = if occ_flatness_x100 >= 35 { 88 } else { 78 };
        return (SignalClass::WifiOfdm, conf);
    }

    // 7. Wi-Fi DSSS/CCK: wide sinc^2 lobe with moderate PAPR/CV.
    if occupied_bw_hz >= 6_000_000 && occupied_bw_hz <= 26_000_000 && papr_db_x10 >= 20 {
        return (SignalClass::WifiDsss, 75);
    }

    // 8. Catch-all wideband elevated interferer.
    if occupied_bw_hz >= 5_000_000 {
        return (SignalClass::WidebandInterferer, 68);
    }

    (SignalClass::Unknown, 50)
}

#[inline]
const fn select_fft_len(len: usize) -> Option<usize> {
    if len >= 1024 {
        Some(1024)
    } else if len >= 512 {
        Some(512)
    } else if len >= 256 {
        Some(256)
    } else {
        None
    }
}

#[inline]
const fn is_inband_bin(bin: usize, n: usize, half_inband: usize) -> bool {
    bin < half_inband || bin >= n - half_inband
}

/// Convert a non-positive dB*10 delta (`diff <= 0`) to a percentage `0..=100`
/// representing `100 * 10^(diff / 100)`. Pure integer lookup/interpolation.
fn db_x10_to_pct(diff_db_x10: i16) -> u16 {
    if diff_db_x10 >= 0 {
        return 100;
    }
    let atten = (-diff_db_x10) as u32;
    if atten >= 300 {
        return 0;
    }
    // Precomputed `round(100 * 10^(-k/10))` for k = 0..=30 dB.
    const TBL: [u16; 31] = [
        100, 79, 63, 50, 40, 32, 25, 20, 16, 13, 10, 8, 6, 5, 4, 3, 3, 2, 2, 1, 1, 1, 1, 1, 0, 0,
        0, 0, 0, 0, 0,
    ];
    let whole_db = (atten / 10) as usize;
    let rem = (atten % 10) as u32;
    let a = TBL[whole_db] as u32;
    let b = TBL[whole_db + 1] as u32;
    (a - ((a - b) * rem) / 10) as u16
}

/// Convert a non-negative dB*10 ratio into linear Q8 (`256` = `0 dB`).
fn db_x10_to_linear_q8(db_x10: i16) -> u64 {
    if db_x10 <= 0 {
        return 256;
    }
    // 10^(1/10) ≈ 1.2589254 -> 322/256; multiply per whole dB, then interpolate tenths.
    const TENTHS_Q8: [u64; 10] = [256, 262, 268, 274, 281, 287, 294, 301, 308, 315];
    let clamped = (db_x10 as u32).min(600); // cap at +60 dB
    let whole = clamped / 10;
    let rem = (clamped % 10) as usize;
    let mut val_q8: u128 = TENTHS_Q8[rem] as u128;
    let mut i = 0;
    while i < whole {
        // 10^(0.1) in Q16 = 82_505.
        val_q8 = (val_q8 * 82_505u128 + 32_768u128) >> 16;
        i += 1;
    }
    val_q8.min(u64::MAX as u128) as u64
}

/// Time-domain preamble/energy leading-edge detector with sub-sample linear
/// interpolation and picosecond timing-uncertainty estimate (`12_500 ps/sample` at 80 MS/s).
///
/// Estimates the quiet floor from the minimum 8-sample window energy inside the first
/// half of `samples`, triggers when energy crosses `snr_threshold_db_x10` above that floor
/// and stays elevated for at least 3 of 4 consecutive samples, and returns `None` if no
/// sustained burst is present.
pub fn detect_burst_edge(
    samples: &[C16],
    rate: SdrRate,
    snr_threshold_db_x10: i16,
) -> Option<BurstEdge> {
    let n = samples.len();
    if n < 16 {
        return None;
    }

    // Find quiet noise floor via minimum 8-sample mean power in the first half.
    let win = 8usize;
    let search_end = (n / 2).max(win);
    let mut min_win_sum: u128 = u128::MAX;
    let mut idx = 0usize;
    while idx + win <= search_end {
        let mut s: u128 = 0;
        for j in 0..win {
            s += samples[idx + j].mag_sq() as u128;
        }
        if s < min_win_sum {
            min_win_sum = s;
        }
        idx += 1;
    }
    let noise_power = (min_win_sum / win as u128) as u64;
    let base_noise = noise_power.max(1);
    let ratio_q8 = db_x10_to_linear_q8(snr_threshold_db_x10) as u128;
    let thr = (((base_noise as u128) * ratio_q8 + 128u128) >> 8).max(4) as u64;

    // Require 3 of 4 consecutive samples >= thr to suppress isolated impulse glitches.
    let confirm = 4usize;
    let mut edge_after: Option<usize> = None;
    let mut peak_power: u64 = 0;

    for i in 0..n {
        let p = samples[i].mag_sq();
        if p > peak_power {
            peak_power = p;
        }
        if edge_after.is_none() && p >= thr && i + confirm <= n {
            let mut hits = 0usize;
            for j in 0..confirm {
                if samples[i + j].mag_sq() >= thr {
                    hits += 1;
                }
            }
            if hits >= 3 {
                edge_after = Some(i);
            }
        }
    }

    let first_high = edge_after?;
    let (sample_idx, frac_q16) = if first_high == 0 {
        (0, 0)
    } else {
        let prev = first_high - 1;
        let p0 = samples[prev].mag_sq();
        let p1 = samples[first_high].mag_sq();
        if p0 >= thr || p1 <= p0 {
            (prev, 0)
        } else {
            let num = (thr - p0) as u128 * 65_536u128;
            let den = (p1 - p0) as u128;
            let f = (num / den).min(65_535) as u16;
            (prev, f)
        }
    };

    let snr_db_x10 = power_ratio_db_x10(peak_power as u128, base_noise as u128).max(0);
    let period_ps = sample_period_ps(rate);
    let snr_lin = (peak_power / base_noise).max(1);
    let denom = isqrt_u64(snr_lin).max(1) as u32;
    let min_ps = (period_ps / 8).max(1);
    let uncertainty_ps = (period_ps / denom).clamp(min_ps, period_ps);

    Some(BurstEdge {
        sample_idx,
        frac_q16,
        uncertainty_ps,
        noise_power,
        peak_power,
        snr_db_x10,
    })
}
