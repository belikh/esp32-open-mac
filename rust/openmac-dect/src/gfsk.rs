//! Clean-room pure-`core` DECT GFSK modem (`1.152 Mbit/s`, `BT = 0.5`, `±288 kHz` dev, `h = 0.5`).
//!
//! Demodulator is always enabled and accepts `invert_q` for `I - jQ` captures.
//! Gaussian modulator is strictly gated behind `#[cfg(any(test, feature = "tx-lab"))]`.

use crate::IqSample;
#[cfg(any(test, feature = "tx-lab"))]
use crate::TxPermitToken;

const PI: f32 = core::f32::consts::PI;
const TAU: f32 = core::f32::consts::TAU;
const FRAC_PI_2: f32 = core::f32::consts::FRAC_PI_2;
#[cfg(any(test, feature = "tx-lab"))]
const LN_2: f32 = core::f32::consts::LN_2;

/// DECT air bit rate (`1.152 Mbit/s`).
pub const DECT_BIT_RATE_BPS: u32 = 1_152_000;
/// DECT nominal peak frequency deviation (`±288 kHz`, modulation index `h = 0.5`).
pub const DECT_DEVIATION_HZ: u32 = 288_000;
/// DECT Gaussian `BT` product scaled by 10 (`BT = 0.5`).
pub const DECT_BT_X10: u8 = 5;

/// Errors returned by DECT GFSK routines.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DectGfskError {
    /// Sample rate is zero or below `2 * 1_152_000` Hz.
    SampleRateTooLow,
    /// Modulation amplitude must be strictly positive (`> 0`).
    InvalidAmplitude,
    /// Input IQ slice is too short for discrimination.
    InputTooShort,
    /// Output buffer is too small.
    BufferTooSmall,
}

/// Configuration for DECT GFSK demodulation and lab modulation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DectGfskConfig {
    /// Complex baseband sample rate (Hz). Typical host rates: `4_608_000` (`4 sps`), `9_216_000` (`8 sps`).
    pub sample_rate_hz: u32,
    /// Negate `Q` (`I - jQ`) when ingesting spectrally inverted captures.
    pub invert_q: bool,
}

impl DectGfskConfig {
    /// Validate and construct a DECT GFSK configuration.
    pub fn new(sample_rate_hz: u32, invert_q: bool) -> Result<Self, DectGfskError> {
        let cfg = Self {
            sample_rate_hz,
            invert_q,
        };
        cfg.validate()?;
        Ok(cfg)
    }

    /// Validate that `sample_rate_hz` is non-zero and meets the minimum `2 * 1.152 Mbit/s` rate.
    pub fn validate(&self) -> Result<(), DectGfskError> {
        if self.sample_rate_hz == 0 || self.sample_rate_hz < DECT_BIT_RATE_BPS.saturating_mul(2) {
            return Err(DectGfskError::SampleRateTooLow);
        }
        Ok(())
    }

    /// Samples per bit (`sample_rate_hz / 1_152_000`).
    #[inline]
    pub fn samples_per_bit(&self) -> f32 {
        self.sample_rate_hz as f32 / DECT_BIT_RATE_BPS as f32
    }
}

/// Diagnostics reported by DECT GFSK demodulation.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DectDemodStats {
    /// Hard bits written.
    pub bits_written: usize,
    /// Estimated carrier frequency offset (Hz).
    pub cfo_hz: i32,
    /// Estimated peak frequency deviation (Hz).
    pub peak_dev_hz: u32,
    /// Approximate post-discriminator SNR in tenths of a decibel (`0.1 dB`).
    pub snr_db_x10: i16,
    /// Estimated starting fractional timing phase in `1/256` symbol units.
    pub timing_phase_q8: u8,
}

/// Clean-room DECT GFSK demodulator with DC/CFO compensation and timing recovery.
#[derive(Clone, Copy, Debug)]
pub struct DectGfskDemodulator {
    cfg: DectGfskConfig,
}

impl DectGfskDemodulator {
    /// Create a demodulator for `cfg`.
    #[inline]
    pub const fn new(cfg: DectGfskConfig) -> Self {
        Self { cfg }
    }

    /// Access active configuration.
    #[inline]
    pub const fn config(&self) -> &DectGfskConfig {
        &self.cfg
    }

    /// Demodulate IQ samples into hard bits (`0` / `1`) using Gardner timing recovery.
    pub fn demodulate_bits(
        &self,
        iq: &[IqSample],
        out_bits: &mut [u8],
    ) -> Result<DectDemodStats, DectGfskError> {
        self.demodulate_internal(iq, 0.5 * self.cfg.samples_per_bit(), true, out_bits)
    }

    /// Demodulate IQ samples starting at explicit fractional sample position `start_pos`.
    pub fn demodulate_at_phase(
        &self,
        iq: &[IqSample],
        start_pos: f32,
        out_bits: &mut [u8],
    ) -> Result<DectDemodStats, DectGfskError> {
        self.demodulate_internal(iq, start_pos, false, out_bits)
    }

    fn estimate_dc(&self, iq: &[IqSample]) -> (f32, f32) {
        let min_len = (self.cfg.samples_per_bit() * 16.0) as usize;
        if iq.len() < min_len || iq.is_empty() {
            return (0.0, 0.0);
        }
        let mut si: i64 = 0;
        let mut sq: i64 = 0;
        for s in iq {
            let s = s.with_invert_q(self.cfg.invert_q);
            si += s.i as i64;
            sq += s.q as i64;
        }
        let n = iq.len() as f32;
        (si as f32 / n, sq as f32 / n)
    }

    fn estimate_cfo_and_dev(&self, iq: &[IqSample], dc_i: f32, dc_q: f32) -> (f32, f32) {
        if iq.len() < 2 {
            return (0.0, 0.0);
        }
        let mut max_p2 = 0.0f32;
        for s in iq {
            let c = s.with_invert_q(self.cfg.invert_q);
            let ci = c.i as f32 - dc_i;
            let cq = c.q as f32 - dc_q;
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
        let p0 = iq[0].with_invert_q(self.cfg.invert_q);
        let mut pi = p0.i as f32 - dc_i;
        let mut pq = p0.q as f32 - dc_q;
        let mut pp2 = pi * pi + pq * pq;
        for s in &iq[1..] {
            let c = s.with_invert_q(self.cfg.invert_q);
            let ci = c.i as f32 - dc_i;
            let cq = c.q as f32 - dc_q;
            let cp2 = ci * ci + cq * cq;
            if pp2 >= gate_p2 && cp2 >= gate_p2 {
                sum += disc_rad(pi, pq, ci, cq);
                cnt += 1;
            }
            pi = ci;
            pq = cq;
            pp2 = cp2;
        }
        if cnt == 0 {
            return (0.0, 0.0);
        }
        let mut mid = sum / cnt as f32;
        let mut dev = 0.0f32;

        // Two-pass amplitude-gated cluster split eliminates silence and pattern-density bias.
        for _ in 0..2 {
            let mut hi_s = 0.0f32;
            let mut hi_n: u32 = 0;
            let mut lo_s = 0.0f32;
            let mut lo_n: u32 = 0;
            let p0 = iq[0].with_invert_q(self.cfg.invert_q);
            pi = p0.i as f32 - dc_i;
            pq = p0.q as f32 - dc_q;
            pp2 = pi * pi + pq * pq;
            for s in &iq[1..] {
                let c = s.with_invert_q(self.cfg.invert_q);
                let ci = c.i as f32 - dc_i;
                let cq = c.q as f32 - dc_q;
                let cp2 = ci * ci + cq * cq;
                if pp2 >= gate_p2 && cp2 >= gate_p2 {
                    let d = disc_rad(pi, pq, ci, cq);
                    if d >= mid {
                        hi_s += d;
                        hi_n += 1;
                    } else {
                        lo_s += d;
                        lo_n += 1;
                    }
                }
                pi = ci;
                pq = cq;
                pp2 = cp2;
            }
            if hi_n > 0 && lo_n > 0 {
                let hi = hi_s / hi_n as f32;
                let lo = lo_s / lo_n as f32;
                mid = 0.5 * (hi + lo);
                dev = 0.5 * (hi - lo);
            }
        }
        (mid.clamp(-FRAC_PI_2, FRAC_PI_2), dev)
    }

    fn demodulate_internal(
        &self,
        iq: &[IqSample],
        start_pos: f32,
        use_gardner: bool,
        out_bits: &mut [u8],
    ) -> Result<DectDemodStats, DectGfskError> {
        self.cfg.validate()?;
        let sps = self.cfg.samples_per_bit();
        if iq.len() < (sps * 2.0) as usize + 2 || out_bits.is_empty() {
            return Err(DectGfskError::InputTooShort);
        }
        let (dc_i, dc_q) = self.estimate_dc(iq);
        let (cfo_rad, dev_rad) = self.estimate_cfo_and_dev(iq, dc_i, dc_q);

        let filt_len = ((sps * 0.5) as usize).clamp(1, 4);
        let inv_filt = 1.0 / filt_len as f32;
        let sample_disc = |idx: usize| -> f32 {
            let max_idx = iq.len() - 1;
            let half = filt_len / 2;
            let mut acc = 0.0f32;
            for k in 0..filt_len {
                let d_idx = idx.saturating_add(k).saturating_sub(half).min(max_idx - 1);
                let a = iq[d_idx].with_invert_q(self.cfg.invert_q);
                let b = iq[d_idx + 1].with_invert_q(self.cfg.invert_q);
                acc += disc_rad(
                    a.i as f32 - dc_i,
                    a.q as f32 - dc_q,
                    b.i as f32 - dc_i,
                    b.q as f32 - dc_q,
                ) - cfo_rad;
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

        let exp_dev = TAU * (DECT_DEVIATION_HZ as f32 / self.cfg.sample_rate_hz as f32);
        let scale_dev = if dev_rad > 1e-4 { dev_rad } else { exp_dev };
        let inv_dev2 = if scale_dev > 1e-4 { 1.0 / (scale_dev * scale_dev) } else { 0.0 };

        let max_pos = (iq.len() - 2) as f32;
        let mut pos = start_pos.max(0.0);
        let mut prev_y = 0.0f32;
        let mut written = 0usize;
        let mut sig_acc = 0.0f32;
        let mut noise_acc = 0.0f32;
        let mut mag_acc = 0.0f32;
        let mut pat_sum = [0.0f32; 8];
        let mut pat_cnt = [0u32; 8];
        let mut prev_raw = 0.0f32;
        let mut prev2_bit = 0u8;
        let mut prev1_bit = 0u8;

        while written < out_bits.len() && pos <= max_pos {
            let y = sample_interp(pos);
            let bit = if y >= 0.0 { 1u8 } else { 0u8 };
            out_bits[written] = bit;
            if written >= 2 {
                let pat = ((prev2_bit as usize) << 2) | ((prev1_bit as usize) << 1) | (bit as usize);
                pat_sum[pat] += prev_raw;
                pat_cnt[pat] += 1;
            }
            prev_raw = y + cfo_rad;
            prev2_bit = prev1_bit;
            prev1_bit = bit;
            let ideal = if bit == 1 { scale_dev } else { -scale_dev };
            let err = y - ideal;
            sig_acc += ideal * ideal;
            noise_acc += err * err;
            mag_acc += if y < 0.0 { -y } else { y };

            let mut step = sps;
            if use_gardner && written > 0 && pos >= 0.5 * sps {
                let mid = sample_interp(pos - 0.5 * sps);
                let ted = ((y - prev_y) * mid * inv_dev2).clamp(-0.6, 0.6);
                let gain = if written < 16 { 0.25 } else { 0.08 };
                step = (sps - gain * sps * ted).clamp(0.75 * sps, 1.25 * sps);
            }
            prev_y = y;
            pos += step;
            written += 1;
        }

        let rad_to_hz = self.cfg.sample_rate_hz as f32 / TAU;
        let refined_cfo_rad = complementary_pair_cfo(&pat_sum, &pat_cnt).unwrap_or(cfo_rad);
        let snr_db_x10 = estimate_snr_db_x10(sig_acc, noise_acc);
        let q8 = (((start_pos / sps) - (start_pos / sps) as u32 as f32) * 256.0)
            .clamp(0.0, 255.0) as u8;

        Ok(DectDemodStats {
            bits_written: written,
            cfo_hz: (refined_cfo_rad * rad_to_hz) as i32,
            peak_dev_hz: if written > 0 {
                ((mag_acc / written as f32) * rad_to_hz).max(0.0) as u32
            } else {
                0
            },
            snr_db_x10,
            timing_phase_q8: q8,
        })
    }
}

/// Gaussian (`BT = 0.5`, `±288 kHz`, `1.152 Mbit/s`) modulator for lab/loopback use.
///
/// Requires an explicit [`TxPermitToken`].
#[cfg(any(test, feature = "tx-lab"))]
pub fn modulate_bits_scaled(
    cfg: &DectGfskConfig,
    bits: &[u8],
    amplitude: i16,
    token: &TxPermitToken,
    out: &mut [IqSample],
) -> Result<usize, DectGfskError> {
    let _ = token;
    cfg.validate()?;
    if amplitude <= 0 {
        return Err(DectGfskError::InvalidAmplitude);
    }
    if bits.is_empty() {
        return Ok(0);
    }
    let total = ((bits.len() as f32 * cfg.samples_per_bit()) + 0.5) as usize;
    if out.len() < total {
        return Err(DectGfskError::BufferTooSmall);
    }
    let bt = DECT_BT_X10 as f32 * 0.1;
    let alpha = PI * sqrt_f32(2.0 / LN_2) * bt;
    let dphase_scale = TAU * (DECT_DEVIATION_HZ as f32 / cfg.sample_rate_hz as f32);
    let bit_rate = DECT_BIT_RATE_BPS as f32;
    let inv_fs = 1.0 / cfg.sample_rate_hz as f32;
    let amp = amplitude as f32;
    let n_bits = bits.len() as isize;
    let mut phase = 0.0f32;

    for (idx, dst) in out[..total].iter_mut().enumerate() {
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
        let (s, c) = sin_cos_rad(phase);
        let i_val = (c * amp).clamp(i16::MIN as f32, i16::MAX as f32) as i16;
        let q_pos = (s * amp).clamp(i16::MIN as f32, i16::MAX as f32) as i16;
        let q_val = if cfg.invert_q {
            q_pos.saturating_neg()
        } else {
            q_pos
        };
        *dst = IqSample::new(i_val, q_val);
    }
    Ok(total)
}

/// Convenience wrapper around [`modulate_bits_scaled`] using amplitude `16_000`.
#[cfg(any(test, feature = "tx-lab"))]
pub fn modulate_bits(
    cfg: &DectGfskConfig,
    bits: &[u8],
    token: &TxPermitToken,
    out: &mut [IqSample],
) -> Result<usize, DectGfskError> {
    modulate_bits_scaled(cfg, bits, 16_000, token, out)
}

#[inline]
fn disc_rad(ai: f32, aq: f32, bi: f32, bq: f32) -> f32 {
    atan2_rad(bq * ai - bi * aq, bi * ai + bq * aq)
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
    let db = 10.0 * log10_f32(sig_power / noise_power);
    (db * 10.0).clamp(-300.0, 400.0) as i16
}

#[inline]
fn atan2_rad(y: f32, x: f32) -> f32 {
    let ax = if x < 0.0 { -x } else { x };
    let ay = if y < 0.0 { -y } else { y };
    if ax < 1e-12 && ay < 1e-12 {
        return 0.0;
    }
    let (z, swap) = if ax >= ay { (ay / ax, false) } else { (ax / ay, true) };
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

fn log10_f32(x: f32) -> f32 {
    if x <= 0.0 {
        return -30.0;
    }
    let bits = x.to_bits();
    let exp = ((bits >> 23) & 0xFF) as i32 - 127;
    let m = f32::from_bits((bits & 0x007F_FFFF) | 0x3F80_0000);
    let y = (m - 1.0) / (m + 1.0);
    let y2 = y * y;
    let ln_m = 2.0 * y * (1.0 + y2 * (1.0 / 3.0 + y2 * (1.0 / 5.0 + y2 / 7.0)));
    (exp as f32 * core::f32::consts::LN_2 + ln_m) * core::f32::consts::LOG10_E
}

#[cfg(any(test, feature = "tx-lab"))]
fn sin_cos_rad(x: f32) -> (f32, f32) {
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
