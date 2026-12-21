//! Clean-room pure-`core` GFSK baseband demodulator (1 Mbit/s and 2 Mbit/s) and
//! lab-only Gaussian (`BT = 0.5`) modulator for 2.4 GHz ISM packet links.

use crate::IqSample;
#[cfg(any(test, feature = "tx-lab"))]
use crate::TxPermitToken;

const PI: f32 = core::f32::consts::PI;
const TAU: f32 = core::f32::consts::TAU;
const FRAC_PI_2: f32 = core::f32::consts::FRAC_PI_2;
#[cfg(any(test, feature = "tx-lab"))]
const LN_2: f32 = core::f32::consts::LN_2;

/// Minimum allowed frequency deviation for 1 Mbit/s ESB GFSK (Hz).
pub const ESB_1M_MIN_DEV_HZ: u32 = 160_000;
/// Maximum allowed frequency deviation for 1 Mbit/s ESB GFSK (Hz).
pub const ESB_1M_MAX_DEV_HZ: u32 = 250_000;
/// Minimum allowed frequency deviation for 2 Mbit/s ESB GFSK (Hz).
pub const ESB_2M_MIN_DEV_HZ: u32 = 320_000;
/// Maximum allowed frequency deviation for 2 Mbit/s ESB GFSK (Hz).
pub const ESB_2M_MAX_DEV_HZ: u32 = 500_000;
/// Nominal ANT / ANT+ frequency deviation at 1 Mbit/s (Hz).
pub const ANT_1M_DEV_HZ: u32 = 500_000;
/// Default Gaussian `BT` product scaled by 10 (`BT = 0.5`).
pub const DEFAULT_BT_X10: u8 = 5;

/// Errors returned by GFSK configuration or demodulation/modulation routines.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GfskError {
    /// Sample rate is too low for the selected bit rate (`sample_rate < 2 * bit_rate`).
    SampleRateTooLow,
    /// Frequency deviation is outside the protocol's valid range or exceeds Nyquist.
    InvalidDeviation,
    /// Unsupported bit rate (must be 1 Mbit/s or 2 Mbit/s).
    UnsupportedBitRate,
    /// Unsupported `BT` parameter (must be non-zero).
    InvalidBt,
    /// Modulation amplitude must be strictly positive (`> 0`).
    InvalidAmplitude,
    /// Input IQ buffer is too short to estimate frequency offset and slice symbols.
    InputTooShort,
    /// Output buffer is too small for the modulated samples.
    BufferTooSmall,
}

/// GFSK modem configuration.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GfskConfig {
    /// Complex baseband sample rate (Hz). Must be at least `2 * bit_rate_bps`.
    pub sample_rate_hz: u32,
    /// Symbol / bit rate (bits/s): `1_000_000` or `2_000_000`.
    pub bit_rate_bps: u32,
    /// Peak frequency deviation `±deviation_hz` (Hz).
    pub deviation_hz: u32,
    /// Gaussian bandwidth-symbol-time product scaled by 10 (e.g. `5` = `BT 0.5`).
    pub bt_x10: u8,
    /// Negate incoming `Q` (`I - jQ`) to undo ESP32-S3 `DUMP_CONFIG_IQ` spectral inversion.
    pub invert_q: bool,
}

impl GfskConfig {
    /// Validate and construct a custom GFSK configuration.
    pub fn new(
        sample_rate_hz: u32,
        bit_rate_bps: u32,
        deviation_hz: u32,
        bt_x10: u8,
        invert_q: bool,
    ) -> Result<Self, GfskError> {
        let cfg = Self {
            sample_rate_hz,
            bit_rate_bps,
            deviation_hz,
            bt_x10,
            invert_q,
        };
        cfg.validate()?;
        Ok(cfg)
    }

    /// Validate bit rate, sample rate, frequency deviation, and `BT` parameter.
    pub fn validate(&self) -> Result<(), GfskError> {
        if self.bit_rate_bps != 1_000_000 && self.bit_rate_bps != 2_000_000 {
            return Err(GfskError::UnsupportedBitRate);
        }
        if self.sample_rate_hz < self.bit_rate_bps.saturating_mul(2) {
            return Err(GfskError::SampleRateTooLow);
        }
        if self.deviation_hz == 0 || self.deviation_hz >= self.sample_rate_hz / 2 {
            return Err(GfskError::InvalidDeviation);
        }
        if self.bt_x10 == 0 {
            return Err(GfskError::InvalidBt);
        }
        Ok(())
    }

    /// Construct a 1 Mbit/s Nordic ESB configuration (`160..=250 kHz` deviation, `BT = 0.5`).
    pub fn esb_1m(
        sample_rate_hz: u32,
        deviation_hz: u32,
        invert_q: bool,
    ) -> Result<Self, GfskError> {
        if !(ESB_1M_MIN_DEV_HZ..=ESB_1M_MAX_DEV_HZ).contains(&deviation_hz) {
            return Err(GfskError::InvalidDeviation);
        }
        Self::new(sample_rate_hz, 1_000_000, deviation_hz, DEFAULT_BT_X10, invert_q)
    }

    /// Construct a 2 Mbit/s Nordic ESB configuration (`320..=500 kHz` deviation, `BT = 0.5`).
    pub fn esb_2m(
        sample_rate_hz: u32,
        deviation_hz: u32,
        invert_q: bool,
    ) -> Result<Self, GfskError> {
        if !(ESB_2M_MIN_DEV_HZ..=ESB_2M_MAX_DEV_HZ).contains(&deviation_hz) {
            return Err(GfskError::InvalidDeviation);
        }
        Self::new(sample_rate_hz, 2_000_000, deviation_hz, DEFAULT_BT_X10, invert_q)
    }

    /// Construct a 1 Mbit/s ANT / ANT+ configuration (`±500 kHz` deviation, `BT = 0.5`).
    pub fn ant_1m(sample_rate_hz: u32, invert_q: bool) -> Result<Self, GfskError> {
        Self::new(
            sample_rate_hz,
            1_000_000,
            ANT_1M_DEV_HZ,
            DEFAULT_BT_X10,
            invert_q,
        )
    }

    /// Samples per bit as a floating-point ratio.
    #[inline]
    pub fn samples_per_bit(&self) -> f32 {
        self.sample_rate_hz as f32 / self.bit_rate_bps as f32
    }
}

/// Signal and tracking diagnostics produced by GFSK demodulation.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DemodStats {
    /// Number of hard bits written.
    pub bits_written: usize,
    /// Estimated carrier frequency offset (Hz).
    pub cfo_hz: i32,
    /// Estimated baseband `I` DC offset removed prior to discrimination.
    pub iq_dc_i: i16,
    /// Estimated baseband `Q` DC offset removed prior to discrimination.
    pub iq_dc_q: i16,
    /// Estimated peak symbol deviation after CFO removal (Hz).
    pub peak_dev_hz: u32,
    /// Approximate post-discriminator SNR in tenths of a decibel (`0.1 dB`).
    pub snr_db_x10: i16,
    /// Starting fractional timing phase in `1/256` symbol units.
    pub timing_phase_q8: u8,
}

/// Stateless/reusable GFSK demodulator supporting DC/CFO estimation and timing recovery.
#[derive(Clone, Copy, Debug)]
pub struct GfskDemodulator {
    cfg: GfskConfig,
}

impl GfskDemodulator {
    /// Create a demodulator bound to `cfg`.
    #[inline]
    pub const fn new(cfg: GfskConfig) -> Self {
        Self { cfg }
    }

    /// Access the active configuration.
    #[inline]
    pub const fn config(&self) -> &GfskConfig {
        &self.cfg
    }

    /// Estimate baseband IQ DC offset (`i`, `q`) over an active signal slice.
    ///
    /// Short slices (< 16 symbols) return `(0, 0)` to avoid biasing on incomplete phase coverage.
    pub fn estimate_iq_dc(&self, iq: &[IqSample]) -> (i16, i16) {
        let min_len = (self.cfg.samples_per_bit() * 16.0) as usize;
        if iq.len() < min_len || iq.is_empty() {
            return (0, 0);
        }
        let mut sum_i: i64 = 0;
        let mut sum_q: i64 = 0;
        for s in iq {
            let s = s.with_invert_q(self.cfg.invert_q);
            sum_i += s.i as i64;
            sum_q += s.q as i64;
        }
        let n = iq.len() as i64;
        let dc_i = (sum_i / n).clamp(i16::MIN as i64, i16::MAX as i64) as i16;
        let dc_q = (sum_q / n).clamp(i16::MIN as i64, i16::MAX as i64) as i16;
        (dc_i, dc_q)
    }

    /// Estimate discriminator CFO (rad/sample) and deviation (rad/sample) via
    /// amplitude-gated 2-pass cluster mean (immune to silence/guard padding).
    fn estimate_cfo_and_dev(
        &self,
        iq: &[IqSample],
        dc_i: f32,
        dc_q: f32,
    ) -> (f32, f32) {
        let n = iq.len();
        if n < 2 {
            return (0.0, 0.0);
        }
        let mut max_p2 = 0.0f32;
        for s in iq {
            let cur = s.with_invert_q(self.cfg.invert_q);
            let ci = cur.i as f32 - dc_i;
            let cq = cur.q as f32 - dc_q;
            let p2 = ci * ci + cq * cq;
            if p2 > max_p2 {
                max_p2 = p2;
            }
        }
        let gate_p2 = max_p2 * 0.25;
        if gate_p2 <= 1.0 {
            return (0.0, 0.0);
        }

        let mut sum = 0.0f32;
        let mut cnt: u32 = 0;
        let mut prev = iq[0].with_invert_q(self.cfg.invert_q);
        let mut prev_i = prev.i as f32 - dc_i;
        let mut prev_q = prev.q as f32 - dc_q;
        let mut prev_p2 = prev_i * prev_i + prev_q * prev_q;
        for s in &iq[1..] {
            let cur = s.with_invert_q(self.cfg.invert_q);
            let ci = cur.i as f32 - dc_i;
            let cq = cur.q as f32 - dc_q;
            let cp2 = ci * ci + cq * cq;
            if prev_p2 >= gate_p2 && cp2 >= gate_p2 {
                sum += disc_rad(prev_i, prev_q, ci, cq);
                cnt += 1;
            }
            prev_i = ci;
            prev_q = cq;
            prev_p2 = cp2;
        }
        if cnt == 0 {
            return (0.0, 0.0);
        }
        let mut mid = sum / cnt as f32;

        // Refine mid-point twice using upper/lower cluster averages on active samples.
        let mut dev = 0.0f32;
        for _ in 0..2 {
            let mut hi_sum = 0.0f32;
            let mut hi_cnt: u32 = 0;
            let mut lo_sum = 0.0f32;
            let mut lo_cnt: u32 = 0;
            prev = iq[0].with_invert_q(self.cfg.invert_q);
            prev_i = prev.i as f32 - dc_i;
            prev_q = prev.q as f32 - dc_q;
            prev_p2 = prev_i * prev_i + prev_q * prev_q;
            for s in &iq[1..] {
                let cur = s.with_invert_q(self.cfg.invert_q);
                let ci = cur.i as f32 - dc_i;
                let cq = cur.q as f32 - dc_q;
                let cp2 = ci * ci + cq * cq;
                if prev_p2 >= gate_p2 && cp2 >= gate_p2 {
                    let d = disc_rad(prev_i, prev_q, ci, cq);
                    if d >= mid {
                        hi_sum += d;
                        hi_cnt += 1;
                    } else {
                        lo_sum += d;
                        lo_cnt += 1;
                    }
                }
                prev_i = ci;
                prev_q = cq;
                prev_p2 = cp2;
            }
            if hi_cnt > 0 && lo_cnt > 0 {
                let hi = hi_sum / hi_cnt as f32;
                let lo = lo_sum / lo_cnt as f32;
                mid = 0.5 * (hi + lo);
                dev = 0.5 * (hi - lo);
            }
        }
        let max_cfo = FRAC_PI_2;
        (mid.clamp(-max_cfo, max_cfo), dev)
    }

    /// Demodulate IQ samples into hard bits (`0` or `1`) using Gardner timing recovery.
    ///
    /// Optionally fills `out_soft` with signed symbol decisions (`[-32767, 32767]`).
    pub fn demodulate_bits(
        &self,
        iq: &[IqSample],
        out_bits: &mut [u8],
        out_soft: Option<&mut [i16]>,
    ) -> Result<DemodStats, GfskError> {
        self.demodulate_internal(iq, 0.5 * self.cfg.samples_per_bit(), true, out_bits, out_soft)
    }

    /// Demodulate IQ samples starting at an explicit fractional sample offset `start_pos`
    /// without aggressive loop slewing. Useful for multi-phase sync-word search on short bursts.
    pub fn demodulate_at_phase(
        &self,
        iq: &[IqSample],
        start_pos: f32,
        out_bits: &mut [u8],
        out_soft: Option<&mut [i16]>,
    ) -> Result<DemodStats, GfskError> {
        self.demodulate_internal(iq, start_pos, false, out_bits, out_soft)
    }

    fn demodulate_internal(
        &self,
        iq: &[IqSample],
        start_pos: f32,
        use_gardner: bool,
        out_bits: &mut [u8],
        mut out_soft: Option<&mut [i16]>,
    ) -> Result<DemodStats, GfskError> {
        self.cfg.validate()?;
        let sps = self.cfg.samples_per_bit();
        if iq.len() < (sps * 2.0) as usize + 2 || out_bits.is_empty() {
            return Err(GfskError::InputTooShort);
        }

        let (dc_i, dc_q) = self.estimate_iq_dc(iq);
        let dc_if = dc_i as f32;
        let dc_qf = dc_q as f32;
        let (cfo_rad, dev_rad) = self.estimate_cfo_and_dev(iq, dc_if, dc_qf);

        let filt_len = ((sps * 0.5) as usize).clamp(1, 4);
        let inv_filt = 1.0 / filt_len as f32;

        // Streaming sample accessor over discriminator output with tiny boxcar smoothing.
        let sample_disc = |idx: usize| -> f32 {
            let max_idx = iq.len() - 1;
            let mut acc = 0.0f32;
            let half = filt_len / 2;
            for k in 0..filt_len {
                let d_idx = idx
                    .saturating_add(k)
                    .saturating_sub(half)
                    .min(max_idx - 1);
                let a = iq[d_idx].with_invert_q(self.cfg.invert_q);
                let b = iq[d_idx + 1].with_invert_q(self.cfg.invert_q);
                let ai = a.i as f32 - dc_if;
                let aq = a.q as f32 - dc_qf;
                let bi = b.i as f32 - dc_if;
                let bq = b.q as f32 - dc_qf;
                acc += disc_rad(ai, aq, bi, bq) - cfo_rad;
            }
            acc * inv_filt
        };

        let sample_interp = |pos: f32| -> f32 {
            let p = if pos < 0.0 { 0.0 } else { pos };
            let i0 = p as usize;
            let frac = p - i0 as f32;
            if i0 + 1 >= iq.len() - 1 {
                return sample_disc((iq.len() - 2).min(i0));
            }
            let y0 = sample_disc(i0);
            let y1 = sample_disc(i0 + 1);
            y0 + frac * (y1 - y0)
        };

        let expected_dev_rad = TAU * (self.cfg.deviation_hz as f32 / self.cfg.sample_rate_hz as f32);
        let scale_dev = if dev_rad > 1e-4 { dev_rad } else { expected_dev_rad };
        let soft_scale = if scale_dev > 1e-4 { 20000.0 / scale_dev } else { 1.0 };
        let inv_dev2 = if scale_dev > 1e-4 { 1.0 / (scale_dev * scale_dev) } else { 0.0 };

        let max_pos = (iq.len() - 2) as f32;
        let mut pos = start_pos.max(0.0);
        let mut prev_sym = 0.0f32;
        let mut bits_written = 0usize;
        let mut sig_acc = 0.0f32;
        let mut noise_acc = 0.0f32;
        let mut sym_mag_acc = 0.0f32;
        let mut pat_sum = [0.0f32; 8];
        let mut pat_cnt = [0u32; 8];
        let mut prev_raw = 0.0f32;
        let mut prev2_bit = 0u8;
        let mut prev1_bit = 0u8;

        while bits_written < out_bits.len() && pos <= max_pos {
            let y = sample_interp(pos);
            let bit = if y >= 0.0 { 1u8 } else { 0u8 };
            out_bits[bits_written] = bit;
            if let Some(soft) = out_soft.as_deref_mut() {
                if bits_written < soft.len() {
                    soft[bits_written] = (y * soft_scale).clamp(-32767.0, 32767.0) as i16;
                }
            }
            if bits_written >= 2 {
                let pat = ((prev2_bit as usize) << 2) | ((prev1_bit as usize) << 1) | (bit as usize);
                pat_sum[pat] += prev_raw;
                pat_cnt[pat] += 1;
            }
            prev_raw = y + cfo_rad;
            prev2_bit = prev1_bit;
            prev1_bit = bit;

            let abs_y = y.abs();
            sym_mag_acc += abs_y;
            let ideal = if bit == 1 { scale_dev } else { -scale_dev };
            let err = y - ideal;
            sig_acc += ideal * ideal;
            noise_acc += err * err;

            let mut step = sps;
            if use_gardner && bits_written > 0 && pos >= 0.5 * sps {
                let mid_y = sample_interp(pos - 0.5 * sps);
                let ted = ((y - prev_sym) * mid_y * inv_dev2).clamp(-0.6, 0.6);
                let gain = if bits_written < 12 { 0.28 } else { 0.08 };
                step = (sps - gain * sps * ted).clamp(0.75 * sps, 1.25 * sps);
            }
            prev_sym = y;
            pos += step;
            bits_written += 1;
        }

        let rad_to_hz = self.cfg.sample_rate_hz as f32 / TAU;
        let refined_cfo_rad = complementary_pair_cfo(&pat_sum, &pat_cnt).unwrap_or(cfo_rad);
        let cfo_hz = (refined_cfo_rad * rad_to_hz) as i32;
        let peak_dev_hz = if bits_written > 0 {
            ((sym_mag_acc / bits_written as f32) * rad_to_hz).max(0.0) as u32
        } else {
            0
        };
        let snr_db_x10 = estimate_snr_db_x10(sig_acc, noise_acc);
        let timing_phase_q8 = (((start_pos / sps) - (start_pos / sps) as u32 as f32) * 256.0)
            .clamp(0.0, 255.0) as u8;

        Ok(DemodStats {
            bits_written,
            cfo_hz,
            iq_dc_i: dc_i,
            iq_dc_q: dc_q,
            peak_dev_hz,
            snr_db_x10,
            timing_phase_q8,
        })
    }
}

/// Gaussian-filtered FSK modulator (`BT = 0.5` or configured `bt_x10`) for lab/loopback use.
///
/// Maps each input element in `bits` (`0` -> `-deviation_hz`, non-zero -> `+deviation_hz`) into
/// complex baseband samples scaled to `amplitude`. Requires [`TxPermitToken`].
#[cfg(any(test, feature = "tx-lab"))]
pub fn modulate_bits_scaled(
    cfg: &GfskConfig,
    bits: &[u8],
    amplitude: i16,
    token: &TxPermitToken,
    out: &mut [IqSample],
) -> Result<usize, GfskError> {
    let _ = token;
    cfg.validate()?;
    if amplitude <= 0 {
        return Err(GfskError::InvalidAmplitude);
    }
    if bits.is_empty() {
        return Ok(0);
    }
    let total_samples = ((bits.len() as f32 * cfg.samples_per_bit()) + 0.5) as usize;
    if out.len() < total_samples {
        return Err(GfskError::BufferTooSmall);
    }
    let bt = cfg.bt_x10 as f32 * 0.1;
    let alpha = PI * sqrt_f32(2.0 / LN_2) * bt;
    let dphase_scale = TAU * (cfg.deviation_hz as f32 / cfg.sample_rate_hz as f32);
    let bit_rate = cfg.bit_rate_bps as f32;
    let inv_fs = 1.0 / cfg.sample_rate_hz as f32;
    let amp = amplitude as f32;
    let n_bits = bits.len() as isize;
    let mut phase = 0.0f32;

    for (idx, dst) in out[..total_samples].iter_mut().enumerate() {
        let u = (idx as f32 + 0.5) * inv_fs * bit_rate;
        let center = u as isize;
        let mut freq_sum = 0.0f32;
        let mut tap_sum = 0.0f32;
        for d in -2..=2 {
            let bi = center + d;
            let sym = if bi < 0 {
                if bits[0] != 0 { 1.0 } else { -1.0 }
            } else if bi >= n_bits {
                if bits[bits.len() - 1] != 0 { 1.0 } else { -1.0 }
            } else if bits[bi as usize] != 0 {
                1.0
            } else {
                -1.0
            };
            let t = u - (bi as f32 + 0.5);
            let g = 0.5 * (erf_f32(alpha * (t + 0.5)) - erf_f32(alpha * (t - 0.5)));
            freq_sum += sym * g;
            tap_sum += g;
        }
        let freq_norm = if tap_sum > 1e-6 { freq_sum / tap_sum } else { freq_sum };
        phase += dphase_scale * freq_norm;
        if phase > PI {
            phase -= TAU;
        } else if phase < -PI {
            phase += TAU;
        }
        let (sin_p, cos_p) = sin_cos_rad(phase);
        let i_val = (cos_p * amp).clamp(i16::MIN as f32, i16::MAX as f32) as i16;
        let q_pos = (sin_p * amp).clamp(i16::MIN as f32, i16::MAX as f32) as i16;
        let q_val = if cfg.invert_q {
            q_pos.saturating_neg()
        } else {
            q_pos
        };
        *dst = IqSample::new(i_val, q_val);
    }
    Ok(total_samples)
}

/// Convenience wrapper around [`modulate_bits_scaled`] using amplitude `16_000`.
#[cfg(any(test, feature = "tx-lab"))]
pub fn modulate_bits(
    cfg: &GfskConfig,
    bits: &[u8],
    token: &TxPermitToken,
    out: &mut [IqSample],
) -> Result<usize, GfskError> {
    modulate_bits_scaled(cfg, bits, 16_000, token, out)
}

#[inline]
fn disc_rad(ai: f32, aq: f32, bi: f32, bq: f32) -> f32 {
    let re = bi * ai + bq * aq;
    let im = bq * ai - bi * aq;
    atan2_rad(im, re)
}

/// Average mirror-symmetric 3-bit GFSK symbol pairs `(p, 7 - p)` so ISI and unbalanced payloads
/// cancel out cleanly in the reported CFO estimate.
fn complementary_pair_cfo(pat_sum: &[f32; 8], pat_cnt: &[u32; 8]) -> Option<f32> {
    let mut num = 0.0f32;
    let mut den = 0.0f32;
    for p in 0..4 {
        let q = 7 - p;
        let cp = pat_cnt[p];
        let cq = pat_cnt[q];
        if cp > 0 && cq > 0 {
            let w = cp.min(cq) as f32;
            num += w * 0.5 * (pat_sum[p] / cp as f32 + pat_sum[q] / cq as f32);
            den += w;
        }
    }
    if den > 0.0 {
        Some(num / den)
    } else {
        None
    }
}

fn estimate_snr_db_x10(sig_power: f32, noise_power: f32) -> i16 {
    if sig_power <= 1e-12 {
        return -300;
    }
    if noise_power <= 1e-12 {
        return 400;
    }
    let ratio = sig_power / noise_power;
    let db = 10.0 * log10_f32(ratio);
    (db * 10.0).clamp(-300.0, 400.0) as i16
}

/// Pure-`core` `atan2(y, x)` approximation accurate to `< 0.0002 rad`.
#[inline]
pub(crate) fn atan2_rad(y: f32, x: f32) -> f32 {
    let abs_x = if x < 0.0 { -x } else { x };
    let abs_y = if y < 0.0 { -y } else { y };
    if abs_x < 1e-12 && abs_y < 1e-12 {
        return 0.0;
    }
    let (z, swap) = if abs_x >= abs_y {
        (abs_y / abs_x, false)
    } else {
        (abs_x / abs_y, true)
    };
    let z2 = z * z;
    let mut a = z * (0.999_866
        + z2 * (-0.330_299_5 + z2 * (0.180_141 + z2 * (-0.085_133 + z2 * 0.020_835_1))));
    if swap {
        a = FRAC_PI_2 - a;
    }
    if x < 0.0 {
        a = PI - a;
    }
    if y < 0.0 { -a } else { a }
}

/// Pure-`core` `log10(x)` for positive finite `x` (approximate to `~0.05 dB`).
pub(crate) fn log10_f32(x: f32) -> f32 {
    if x <= 0.0 {
        return -30.0;
    }
    let bits = x.to_bits();
    let exp = ((bits >> 23) & 0xFF) as i32 - 127;
    let mant = f32::from_bits((bits & 0x007F_FFFF) | 0x3F80_0000);
    // Natural log of mant in [1, 2) via y = (m-1)/(m+1) series.
    let y = (mant - 1.0) / (mant + 1.0);
    let y2 = y * y;
    let ln_m = 2.0 * y * (1.0 + y2 * (1.0 / 3.0 + y2 * (1.0 / 5.0 + y2 / 7.0)));
    (exp as f32 * core::f32::consts::LN_2 + ln_m) * core::f32::consts::LOG10_E
}

#[cfg(any(test, feature = "tx-lab"))]
pub(crate) fn sin_cos_rad(x: f32) -> (f32, f32) {
    let q = x * (1.0 / TAU);
    let k = if q >= 0.0 { (q + 0.5) as i32 } else { (q - 0.5) as i32 };
    let mut r = x - (k as f32) * TAU;
    let mut cos_sign = 1.0f32;
    if r > FRAC_PI_2 {
        r = PI - r;
        cos_sign = -1.0;
    } else if r < -FRAC_PI_2 {
        r = -PI - r;
        cos_sign = -1.0;
    }
    let r2 = r * r;
    let s = r * (1.0 + r2 * (-1.0 / 6.0 + r2 * (1.0 / 120.0 - r2 / 5040.0)));
    let c = cos_sign * (1.0 + r2 * (-0.5 + r2 * (1.0 / 24.0 + r2 * (-1.0 / 720.0 + r2 / 40320.0))));
    (s, c)
}

#[cfg(any(test, feature = "tx-lab"))]
fn sqrt_f32(x: f32) -> f32 {
    if x <= 0.0 {
        return 0.0;
    }
    let mut y = f32::from_bits(0x5f37_59df - (x.to_bits() >> 1));
    let half_x = 0.5 * x;
    for _ in 0..3 {
        y *= 1.5 - half_x * y * y;
    }
    x * y
}

#[cfg(any(test, feature = "tx-lab"))]
fn exp_f32(x: f32) -> f32 {
    let xc = x.clamp(-80.0, 80.0);
    let q = xc / LN_2;
    let k = if q >= 0.0 { (q + 0.5) as i32 } else { (q - 0.5) as i32 };
    let r = xc - (k as f32) * LN_2;
    let pow2 = f32::from_bits(((k + 127) as u32) << 23);
    let er = 1.0
        + r * (1.0
            + r * (0.5
                + r * (1.0 / 6.0
                    + r * (1.0 / 24.0 + r * (1.0 / 120.0 + r / 720.0)))));
    pow2 * er
}

#[cfg(any(test, feature = "tx-lab"))]
fn erf_f32(x: f32) -> f32 {
    let neg = x < 0.0;
    let ax = if neg { -x } else { x };
    let t = 1.0 / (1.0 + 0.327_591_1 * ax);
    let poly = (((((1.061_405_4 * t - 1.453_152) * t) + 1.421_413_7) * t - 0.284_496_74) * t
        + 0.254_829_6)
        * t;
    let y = 1.0 - poly * exp_f32(-ax * ax);
    if neg { -y } else { y }
}

/// Unpack a byte slice MSB-first into one bit per element of `out`.
#[cfg(any(test, feature = "tx-lab"))]
pub fn unpack_bytes_msb(bytes: &[u8], out: &mut [u8]) -> Result<usize, GfskError> {
    let needed = bytes.len() * 8;
    if out.len() < needed {
        return Err(GfskError::BufferTooSmall);
    }
    let mut pos = 0;
    for &b in bytes {
        for shift in (0..8).rev() {
            out[pos] = (b >> shift) & 1;
            pos += 1;
        }
    }
    Ok(needed)
}

/// Pack MSB-first bits (`0` / `1`) into a byte slice.
pub fn pack_bits_msb(bits: &[u8], out: &mut [u8]) -> usize {
    let n_bytes = (bits.len() / 8).min(out.len());
    for (i, dst) in out[..n_bytes].iter_mut().enumerate() {
        let base = i * 8;
        let mut b = 0u8;
        for j in 0..8 {
            b = (b << 1) | (bits[base + j] & 1);
        }
        *dst = b;
    }
    n_bytes
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gfsk_1m_and_2m_clean_loopback() {
        let tok = TxPermitToken::for_lab();
        let pattern: [u8; 40] = [
            1, 0, 1, 0, 1, 0, 1, 0, 1, 1, 0, 0, 1, 0, 1, 1, 0, 0, 0, 1, 1, 1, 0, 1, 0, 0, 1, 0,
            1, 1, 0, 1, 0, 1, 1, 0, 0, 1, 0, 0,
        ];
        for (cfg, name) in [
            (GfskConfig::esb_1m(8_000_000, 200_000, true).unwrap(), "1M"),
            (GfskConfig::esb_2m(8_000_000, 400_000, false).unwrap(), "2M"),
            (GfskConfig::ant_1m(8_000_000, true).unwrap(), "ANT1M"),
        ] {
            let mut iq = [IqSample::default(); 512];
            let n = modulate_bits(&cfg, &pattern, &tok, &mut iq).unwrap();
            let demod = GfskDemodulator::new(cfg);
            let mut out = [0u8; 64];
            let stats = demod.demodulate_bits(&iq[..n], &mut out, None).unwrap();
            assert_eq!(stats.bits_written, pattern.len(), "{name}");
            assert_eq!(&out[..pattern.len()], &pattern, "{name}");
        }
    }
}
