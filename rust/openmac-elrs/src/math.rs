//! Pure `#![no_std]` floating-point DSP helpers and complex `Iq16` utilities.

/// Pi constant (`f32`).
pub const PI: f32 = core::f32::consts::PI;
/// Two pi (`f32`).
pub const TAU: f32 = core::f32::consts::TAU;
/// Half pi (`f32`).
pub const FRAC_PI_2: f32 = core::f32::consts::FRAC_PI_2;
const LN2: f32 = core::f32::consts::LN_2;
const INV_LN2: f32 = core::f32::consts::LOG2_E;

/// Complex signed 16-bit baseband I/Q sample (standard orientation `I + jQ`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Iq16 {
    pub i: i16,
    pub q: i16,
}

impl Iq16 {
    #[inline]
    pub const fn new(i: i16, q: i16) -> Self {
        Self { i, q }
    }

    /// Returns the complex conjugate (`I - jQ`), saturating `-32768` safely to `32767`.
    #[inline]
    pub const fn conj(self) -> Self {
        let q = if self.q == i16::MIN {
            i16::MAX
        } else {
            -self.q
        };
        Self { i: self.i, q }
    }

    /// Converts normalised `f32` components in `[-1.0, 1.0]` to `Iq16`.
    #[inline]
    pub fn from_f32(i: f32, q: f32, scale: f32) -> Self {
        Self {
            i: clamp_i16(i * scale),
            q: clamp_i16(q * scale),
        }
    }

    /// Converts to `(f32, f32)` scaled by `1 / 32767`.
    #[inline]
    pub fn to_f32(self) -> (f32, f32) {
        const INV: f32 = 1.0 / 32767.0;
        (self.i as f32 * INV, self.q as f32 * INV)
    }
}

/// Conjugates a single sample to undo ESP32-S3 `DUMP_CONFIG_IQ` spectral inversion (`I - jQ`).
#[inline]
pub const fn invert_q_sample(sample: Iq16) -> Iq16 {
    sample.conj()
}

/// Undoes ESP32-S3 `DUMP_CONFIG_IQ` spectral inversion (`I - jQ` -> `I + jQ`) in place.
#[inline]
pub fn invert_q_inplace(samples: &mut [Iq16]) {
    for s in samples.iter_mut() {
        *s = s.conj();
    }
}

/// Reads an IQ sample as normalised `(f32, f32)`, optionally undoing `I - jQ` spectral inversion.
#[inline]
pub fn read_iq_norm(samples: &[Iq16], idx: usize, invert_q: bool) -> (f32, f32) {
    let s = samples[idx];
    let (i, q) = s.to_f32();
    if invert_q {
        (i, -q)
    } else {
        (i, q)
    }
}

#[inline]
pub fn clamp_i16(x: f32) -> i16 {
    if x >= 32767.0 {
        32767
    } else if x <= -32767.0 {
        -32767
    } else {
        round_f32(x) as i16
    }
}

#[inline]
pub fn abs_f32(x: f32) -> f32 {
    f32::from_bits(x.to_bits() & 0x7FFF_FFFF)
}

#[inline]
pub fn floor_f32(x: f32) -> f32 {
    let i = x as i32;
    if (i as f32) > x {
        (i - 1) as f32
    } else {
        i as f32
    }
}

#[inline]
pub fn round_f32(x: f32) -> f32 {
    if x >= 0.0 {
        floor_f32(x + 0.5)
    } else {
        -floor_f32(-x + 0.5)
    }
}

/// Wraps a phase value in cycles (turns) into `[-0.5, 0.5)`.
#[inline]
pub fn wrap_turns(t: f32) -> f32 {
    t - floor_f32(t + 0.5)
}

/// Computes `(sin(2*pi*turns), cos(2*pi*turns))` with `< 2e-6` max error.
#[inline]
pub fn sin_cos_turns(turns: f32) -> (f32, f32) {
    let t = wrap_turns(turns);
    // Reduce into quadrant `[-0.25, 0.25]` (actually `[-0.125, 0.125]` via sin/cos swap).
    let (a, negate_cos) = if t > 0.25 {
        (0.5 - t, true)
    } else if t < -0.25 {
        (-0.5 - t, true)
    } else {
        (t, false)
    };
    let x = a * TAU;
    let x2 = x * x;
    // Degree-11 sine and degree-10 cosine polynomials accurate to < 1e-6 over [-pi/2, pi/2].
    let s = x
        * (1.0
            + x2 * (-1.666_666_6e-1
                + x2 * (8.333_333e-3
                    + x2 * (-1.984_127e-4
                        + x2 * (2.755_732e-6 + x2 * -2.505_211e-8)))));
    let c_mag = 1.0
        + x2 * (-0.5
            + x2 * (4.166_666_8e-2
                + x2 * (-1.388_888_9e-3
                    + x2 * (2.480_158_7e-5 + x2 * -2.755_732e-7))));
    let c = if negate_cos { -c_mag } else { c_mag };
    (s, c)
}

#[inline]
pub fn sin_f32(rad: f32) -> f32 {
    sin_cos_turns(rad * (1.0 / TAU)).0
}

#[inline]
pub fn cos_f32(rad: f32) -> f32 {
    sin_cos_turns(rad * (1.0 / TAU)).1
}

/// Fast `no_std` square root using IEEE-754 initial estimate and 3 Newton-Raphson steps.
#[inline]
pub fn sqrt_f32(x: f32) -> f32 {
    if x <= 0.0 {
        return 0.0;
    }
    let mut y = f32::from_bits(0x1FBD_1DF5 + (x.to_bits() >> 1));
    y = 0.5 * (y + x / y);
    y = 0.5 * (y + x / y);
    y = 0.5 * (y + x / y);
    y
}

/// `no_std` `atan2(y, x)` returning radians in `[-pi, pi]`, accurate to `< 0.002 rad`.
#[inline]
pub fn atan2_f32(y: f32, x: f32) -> f32 {
    let ax = abs_f32(x);
    let ay = abs_f32(y);
    if ax == 0.0 && ay == 0.0 {
        return 0.0;
    }
    let mn = if ax < ay { ax } else { ay };
    let mx = if ax > ay { ax } else { ay };
    let a = mn / mx;
    let s = a * a;
    // Minimax rational approximation for atan(a) on [0, 1].
    let mut r = ((-0.046_496_474 * s + 0.159_314_22) * s - 0.327_622_76) * s * a + a;
    if ay > ax {
        r = FRAC_PI_2 - r;
    }
    if x < 0.0 {
        r = PI - r;
    }
    if y < 0.0 {
        r = -r;
    }
    r
}

/// `no_std` exponential `exp(x)` accurate for Gaussian pulse shaping and dB helpers.
#[inline]
pub fn exp_f32(x: f32) -> f32 {
    if x < -87.0 {
        return 0.0;
    }
    if x > 88.0 {
        return f32::MAX;
    }
    let k = round_f32(x * INV_LN2);
    let r = x - k * LN2;
    let r2 = r * r;
    let er = 1.0 + r + r2 * (0.5 + r * (1.0 / 6.0 + r * (1.0 / 24.0 + r * (1.0 / 120.0))));
    let ki = k as i32;
    let bits = ((ki + 127) as u32) << 23;
    er * f32::from_bits(bits)
}

/// Abramowitz & Stegun 7.1.26 approximation of `erf(x)` (max error `< 1.5e-7`).
#[inline]
pub fn erf_f32(x: f32) -> f32 {
    let sign = if x < 0.0 { -1.0 } else { 1.0 };
    let ax = abs_f32(x);
    let t = 1.0 / (1.0 + 0.327_591_1 * ax);
    let poly = ((((1.061_405_4 * t - 1.453_152) * t) + 1.421_413_7) * t - 0.284_496_74) * t
        + 0.254_829_6;
    let y = 1.0 - poly * t * exp_f32(-ax * ax);
    sign * y
}

/// `no_std` natural logarithm `ln(x)` for positive finite `x`.
///
/// The range-reduction boundary below is a deliberate decimal approximation
/// of sqrt(2) (7 decimal places); `f32::consts::SQRT_2` would change the
/// reduction threshold by ~6e-8 for no benefit in a `no_std` ELRS link-layer
/// math path, so `clippy::approx_constant` is allowed here.
#[inline]
#[allow(clippy::approx_constant)]
pub fn ln_f32(x: f32) -> f32 {
    if x <= 0.0 {
        return -88.0;
    }
    let bits = x.to_bits();
    let exp = ((bits >> 23) as i32) - 127;
    let m = f32::from_bits((bits & 0x007F_FFFF) | 0x3F80_0000);
    // Reduce m into [sqrt(0.5), sqrt(2)] for fast convergence.
    let (m, exp) = if m > 1.414_213_5 {
        (m * 0.5, exp + 1)
    } else {
        (m, exp)
    };
    let z = (m - 1.0) / (m + 1.0);
    let z2 = z * z;
    let series = 2.0 * z * (1.0 + z2 * (1.0 / 3.0 + z2 * (1.0 / 5.0 + z2 * (1.0 / 7.0))));
    series + exp as f32 * LN2
}

/// `no_std` base-10 logarithm for dB SNR / RSSI reporting.
#[inline]
pub fn log10_f32(x: f32) -> f32 {
    ln_f32(x) * core::f32::consts::LOG10_E
}

/// In-place iterative radix-2 Cooley-Tukey forward FFT (`n` must be a power of 2).
///
/// Zero recursion, zero heap allocation, and minimal stack footprint.
pub fn fft_radix2_inplace(re: &mut [f32], im: &mut [f32]) {
    let n = re.len();
    debug_assert!(n == im.len() && n.is_power_of_two() && n >= 2);

    // Bit-reversal permutation.
    let mut j = 0usize;
    for i in 1..n {
        let mut bit = n >> 1;
        while j & bit != 0 {
            j ^= bit;
            bit >>= 1;
        }
        j ^= bit;
        if i < j {
            re.swap(i, j);
            im.swap(i, j);
        }
    }

    let mut len = 2usize;
    while len <= n {
        let half = len >> 1;
        let inv_len = -1.0 / (len as f32);
        let (w_step_im, w_step_re) = sin_cos_turns(inv_len);
        let mut start = 0usize;
        while start < n {
            let mut wr = 1.0f32;
            let mut wi = 0.0f32;
            for k in 0..half {
                let u = start + k;
                let v = u + half;
                let tr = wr * re[v] - wi * im[v];
                let ti = wr * im[v] + wi * re[v];
                re[v] = re[u] - tr;
                im[v] = im[u] - ti;
                re[u] += tr;
                im[u] += ti;
                let next_wr = wr * w_step_re - wi * w_step_im;
                let next_wi = wr * w_step_im + wi * w_step_re;
                wr = next_wr;
                wi = next_wi;
            }
            start += len;
        }
        len <<= 1;
    }
}

/// Computes complex linear interpolation of `iq` at fractional sample position `pos`.
#[inline]
pub fn interp_iq(iq: &[Iq16], pos: f32, invert_q: bool) -> (f32, f32) {
    if pos <= 0.0 {
        return read_iq_norm(iq, 0, invert_q);
    }
    let last = iq.len() - 1;
    let i0 = floor_f32(pos) as usize;
    if i0 >= last {
        return read_iq_norm(iq, last, invert_q);
    }
    let frac = pos - i0 as f32;
    let (r0, i_0) = read_iq_norm(iq, i0, invert_q);
    let (r1, i_1) = read_iq_norm(iq, i0 + 1, invert_q);
    (r0 + (r1 - r0) * frac, i_0 + (i_1 - i_0) * frac)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trig_and_math_accuracy() {
        for k in -20..=20 {
            let t = k as f32 * 0.07;
            let (s, c) = sin_cos_turns(t);
            let rad = t * TAU;
            assert!((s - rad.sin()).abs() < 1e-5, "sin err at {t}");
            assert!((c - rad.cos()).abs() < 1e-5, "cos err at {t}");
        }
        for &v in &[0.0f32, 0.25, 1.0, 2.5, 100.0, 1024.0] {
            assert!((sqrt_f32(v) - v.sqrt()).abs() < 1e-4 * v.max(1.0));
        }
        for &(y, x) in &[(0.0f32, 1.0f32), (1.0, 1.0), (1.0, 0.0), (-1.0, -1.0), (0.3, -0.9)] {
            assert!((atan2_f32(y, x) - y.atan2(x)).abs() < 0.003);
        }
        for &v in &[-4.0f32, -1.0, -0.25, 0.0, 0.5, 2.0] {
            assert!((exp_f32(v) - v.exp()).abs() < 1e-4 * v.exp().max(1.0));
        }
        assert!((log10_f32(100.0) - 2.0).abs() < 0.002);
        assert!((erf_f32(0.0)).abs() < 1e-6);
        assert!((erf_f32(3.0) - 0.999978).abs() < 1e-4);
        assert!((erf_f32(-3.0) + 0.999978).abs() < 1e-4);
    }

    #[test]
    fn fft_recovers_single_tone() {
        const N: usize = 64;
        let mut re = [0.0f32; N];
        let mut im = [0.0f32; N];
        let bin = 11usize;
        for n in 0..N {
            let (s, c) = sin_cos_turns((bin * n) as f32 / N as f32);
            re[n] = c;
            im[n] = s;
        }
        fft_radix2_inplace(&mut re, &mut im);
        let mut best = 0usize;
        let mut best_p = 0.0f32;
        for k in 0..N {
            let p = re[k] * re[k] + im[k] * im[k];
            if p > best_p {
                best_p = p;
                best = k;
            }
        }
        assert_eq!(best, bin);
        assert!(best_p > (N * N) as f32 * 0.99);
    }
}
