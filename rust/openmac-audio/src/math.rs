//! Pure `core` single-precision math and filter primitives for `#![no_std]` audio DSP.

pub(crate) const PI: f32 = core::f32::consts::PI;
pub(crate) const TAU: f32 = core::f32::consts::TAU;
pub(crate) const FRAC_PI_2: f32 = core::f32::consts::FRAC_PI_2;
pub(crate) const FRAC_PI_4: f32 = core::f32::consts::FRAC_PI_4;

/// Absolute value without `std`.
#[inline]
pub(crate) fn abs_f32(x: f32) -> f32 {
    f32::from_bits(x.to_bits() & 0x7FFF_FFFF)
}

/// Clamp an `f32` into `[lo, hi]`, mapping `NaN` to `0.0`.
#[inline]
pub(crate) fn clamp_f32(x: f32, lo: f32, hi: f32) -> f32 {
    if !x.is_finite() {
        0.0
    } else if x < lo {
        lo
    } else if x > hi {
        hi
    } else {
        x
    }
}

/// Floor to the nearest integer less than or equal to `x` (valid within `i32` range).
#[inline]
pub(crate) fn floor_f32(x: f32) -> f32 {
    let i = x as i32;
    let fi = i as f32;
    if fi > x {
        fi - 1.0
    } else {
        fi
    }
}

/// Wrap an angle in radians into `(-PI, PI]`.
#[inline]
pub(crate) fn wrap_phase_rad(mut p: f32) -> f32 {
    while p > PI {
        p -= TAU;
    }
    while p <= -PI {
        p += TAU;
    }
    p
}

/// Symmetric negation for `i16`, clamping `i16::MIN` (`-32768`) to `i16::MAX` (`32767`).
#[inline]
pub const fn sat_neg_i16(x: i16) -> i16 {
    if x == i16::MIN {
        i16::MAX
    } else {
        -x
    }
}

/// Saturating conversion from normalised `f32` (`-1.0..=1.0`) to signed PCM `i16`.
#[inline]
pub(crate) fn f32_to_pcm_i16(x: f32) -> i16 {
    if !x.is_finite() {
        return 0;
    }
    let scaled = x * 32_767.0;
    if scaled >= 32_767.0 {
        i16::MAX
    } else if scaled <= -32_768.0 {
        i16::MIN
    } else {
        scaled as i16
    }
}

/// Compute `sqrt(x)` for `x >= 0` using IEEE-754 bit seed plus Newton-Raphson iterations.
#[inline]
pub(crate) fn sqrt_f32(x: f32) -> f32 {
    if !x.is_finite() || x <= 0.0 {
        return 0.0;
    }
    let mut g = f32::from_bits((x.to_bits() >> 1) + 0x1FBF_B500);
    g = 0.5 * (g + x / g);
    g = 0.5 * (g + x / g);
    g = 0.5 * (g + x / g);
    g = 0.5 * (g + x / g);
    g
}

/// Compute `(sin(rad), cos(rad))` accurate to better than `1e-6` over `f32`.
pub(crate) fn sin_cos_rad(rad: f32) -> (f32, f32) {
    if !rad.is_finite() {
        return (0.0, 1.0);
    }
    let q_f = floor_f32(rad * (2.0 / PI) + 0.5);
    let q = q_f as i32;
    let r = rad - q_f * FRAC_PI_2;
    let r2 = r * r;

    let s = r * (1.0
        + r2 * (-1.666_666_6e-1
            + r2 * (8.333_334e-3 + r2 * (-1.984_127e-4 + r2 * 2.755_732e-6))));
    let c = 1.0
        + r2 * (-0.5
            + r2 * (4.166_666_8e-2 + r2 * (-1.388_888_9e-3 + r2 * 2.480_158_7e-5)));

    match q & 3 {
        0 => (s, c),
        1 => (c, -s),
        2 => (-s, -c),
        _ => (-c, s),
    }
}

/// Compute `atan2(y, x)` in `[-PI, PI]` accurate to better than `2e-5` rad.
pub(crate) fn atan2_f32(y: f32, x: f32) -> f32 {
    if !x.is_finite() || !y.is_finite() || (x == 0.0 && y == 0.0) {
        return 0.0;
    }
    let ax = abs_f32(x);
    let ay = abs_f32(y);
    let (z, swap) = if ay <= ax {
        (ay / ax, false)
    } else {
        (ax / ay, true)
    };
    let z2 = z * z;
    let mut a = if z < 0.45 && !swap {
        z * (1.0
            + z2 * (-0.333_333_34
                + z2 * (0.2 + z2 * (-0.142_857_15 + z2 * (0.111_111_11 - 0.090_909_09 * z2)))))
    } else if z < 0.45 && swap {
        let b = z * (1.0
            + z2 * (-0.333_333_34
                + z2 * (0.2 + z2 * (-0.142_857_15 + z2 * (0.111_111_11 - 0.090_909_09 * z2)))));
        FRAC_PI_2 - b
    } else {
        let t = (z - 1.0) / (z + 1.0);
        let t2 = t * t;
        let at = t * (1.0 + t2 * (-0.333_333_34 + t2 * (0.2 + t2 * (-0.142_857_15 + t2 * 0.111_111_11))));
        if swap {
            FRAC_PI_4 - at
        } else {
            FRAC_PI_4 + at
        }
    };
    if x < 0.0 {
        a = PI - a;
    }
    if y < 0.0 {
        -a
    } else {
        a
    }
}

/// Compute `exp(-x)` for `x >= 0` in pure `core` via range reduction and Taylor series.
pub(crate) fn exp_neg_f32(x: f32) -> f32 {
    if !x.is_finite() || x <= 0.0 {
        return 1.0;
    }
    if x > 40.0 {
        return 0.0;
    }
    // Scale by 2^k so t = x / 2^k <= 0.5, then square k times.
    let mut t = x;
    let mut k = 0u32;
    while t > 0.5 {
        t *= 0.5;
        k += 1;
    }
    let mt = -t;
    let mut y = 1.0
        + mt * (1.0
            + mt * (0.5
                + mt * (1.0 / 6.0
                    + mt * (1.0 / 24.0 + mt * (1.0 / 120.0 + mt * (1.0 / 720.0))))));
    for _ in 0..k {
        y *= y;
    }
    clamp_f32(y, 0.0, 1.0)
}

/// First-order IIR low-pass filter (`y += alpha * (x - y)`).
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct OnePoleLpf {
    alpha: f32,
    y: f32,
}

impl OnePoleLpf {
    /// Construct from a time constant in microseconds (e.g. `50.0` or `75.0` us).
    pub(crate) fn from_time_constant_us(sample_rate_hz: f32, tau_us: f32) -> Self {
        let tau_s = tau_us * 1.0e-6;
        let alpha = if sample_rate_hz > 0.0 && tau_s > 0.0 {
            1.0 - exp_neg_f32(1.0 / (sample_rate_hz * tau_s))
        } else {
            1.0
        };
        Self { alpha, y: 0.0 }
    }

    #[inline]
    pub(crate) fn process(&mut self, x: f32) -> f32 {
        self.y += self.alpha * (x - self.y);
        if !self.y.is_finite() {
            self.y = 0.0;
        }
        self.y
    }

    #[inline]
    pub(crate) fn reset(&mut self) {
        self.y = 0.0;
    }
}

/// First-order DC-blocking high-pass filter.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct DcBlocker {
    r: f32,
    x_prev: f32,
    y_prev: f32,
}

impl DcBlocker {
    pub(crate) fn from_cutoff_hz(sample_rate_hz: f32, cutoff_hz: f32) -> Self {
        let r = if sample_rate_hz > 0.0 && cutoff_hz > 0.0 {
            clamp_f32(exp_neg_f32(TAU * cutoff_hz / sample_rate_hz), 0.5, 0.9999)
        } else {
            0.995
        };
        Self {
            r,
            x_prev: 0.0,
            y_prev: 0.0,
        }
    }

    #[inline]
    pub(crate) fn process(&mut self, x: f32) -> f32 {
        let y = x - self.x_prev + self.r * self.y_prev;
        self.x_prev = x;
        self.y_prev = if y.is_finite() { y } else { 0.0 };
        self.y_prev
    }

    #[inline]
    pub(crate) fn reset(&mut self) {
        self.x_prev = 0.0;
        self.y_prev = 0.0;
    }
}

/// Direct Form II Transposed biquad filter (RBJ Audio EQ Cookbook coefficients).
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct Biquad {
    b0: f32,
    b1: f32,
    b2: f32,
    a1: f32,
    a2: f32,
    z1: f32,
    z2: f32,
}

impl Biquad {
    /// Pass-through identity biquad.
    pub(crate) const fn bypass() -> Self {
        Self {
            b0: 1.0,
            b1: 0.0,
            b2: 0.0,
            a1: 0.0,
            a2: 0.0,
            z1: 0.0,
            z2: 0.0,
        }
    }

    /// Second-order low-pass filter at `cutoff_hz` with quality factor `q`.
    pub(crate) fn lowpass(sample_rate_hz: f32, cutoff_hz: f32, q: f32) -> Self {
        if sample_rate_hz <= 0.0 || cutoff_hz <= 0.0 || q <= 0.0 {
            return Self::bypass();
        }
        let fc = clamp_f32(cutoff_hz, 1.0, sample_rate_hz * 0.45);
        let w0 = TAU * fc / sample_rate_hz;
        let (sin_w0, cos_w0) = sin_cos_rad(w0);
        let alpha = sin_w0 / (2.0 * q);
        let inv_a0 = 1.0 / (1.0 + alpha);
        let b1 = (1.0 - cos_w0) * inv_a0;
        Self {
            b0: 0.5 * b1,
            b1,
            b2: 0.5 * b1,
            a1: (-2.0 * cos_w0) * inv_a0,
            a2: (1.0 - alpha) * inv_a0,
            z1: 0.0,
            z2: 0.0,
        }
    }

    /// Second-order high-pass filter at `cutoff_hz` with quality factor `q`.
    pub(crate) fn highpass(sample_rate_hz: f32, cutoff_hz: f32, q: f32) -> Self {
        if sample_rate_hz <= 0.0 || cutoff_hz <= 0.0 || q <= 0.0 {
            return Self::bypass();
        }
        let fc = clamp_f32(cutoff_hz, 1.0, sample_rate_hz * 0.45);
        let w0 = TAU * fc / sample_rate_hz;
        let (sin_w0, cos_w0) = sin_cos_rad(w0);
        let alpha = sin_w0 / (2.0 * q);
        let inv_a0 = 1.0 / (1.0 + alpha);
        let b0 = 0.5 * (1.0 + cos_w0) * inv_a0;
        Self {
            b0,
            b1: -(1.0 + cos_w0) * inv_a0,
            b2: b0,
            a1: (-2.0 * cos_w0) * inv_a0,
            a2: (1.0 - alpha) * inv_a0,
            z1: 0.0,
            z2: 0.0,
        }
    }

    /// Second-order constant-skirt-gain (0 dB peak) band-pass filter.
    pub(crate) fn bandpass(sample_rate_hz: f32, centre_hz: f32, q: f32) -> Self {
        if sample_rate_hz <= 0.0 || centre_hz <= 0.0 || q <= 0.0 {
            return Self::bypass();
        }
        let fc = clamp_f32(centre_hz, 1.0, sample_rate_hz * 0.45);
        let w0 = TAU * fc / sample_rate_hz;
        let (sin_w0, cos_w0) = sin_cos_rad(w0);
        let alpha = sin_w0 / (2.0 * q);
        let inv_a0 = 1.0 / (1.0 + alpha);
        Self {
            b0: alpha * inv_a0,
            b1: 0.0,
            b2: -alpha * inv_a0,
            a1: (-2.0 * cos_w0) * inv_a0,
            a2: (1.0 - alpha) * inv_a0,
            z1: 0.0,
            z2: 0.0,
        }
    }

    #[inline]
    pub(crate) fn process(&mut self, x: f32) -> f32 {
        let y = self.b0 * x + self.z1;
        self.z1 = self.b1 * x - self.a1 * y + self.z2;
        self.z2 = self.b2 * x - self.a2 * y;
        if !y.is_finite() {
            self.reset();
            0.0
        } else {
            y
        }
    }

    #[inline]
    pub(crate) fn reset(&mut self) {
        self.z1 = 0.0;
        self.z2 = 0.0;
    }
}

/// Envelope-following automatic gain control (AGC) with bounded gain.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Agc {
    target: f32,
    attack: f32,
    release: f32,
    max_gain: f32,
    min_env: f32,
    env: f32,
}

impl Agc {
    pub(crate) fn new(sample_rate_hz: f32, target: f32, max_gain: f32) -> Self {
        let attack = 1.0 - exp_neg_f32(1.0 / (sample_rate_hz * 0.005).max(1.0));
        let release = 1.0 - exp_neg_f32(1.0 / (sample_rate_hz * 0.250).max(1.0));
        Self {
            target: clamp_f32(target, 0.05, 0.95),
            attack,
            release,
            max_gain: max_gain.max(1.0),
            min_env: 1.0e-5,
            env: target.max(0.01),
        }
    }

    #[inline]
    pub(crate) fn process(&mut self, x: f32) -> f32 {
        let mag = abs_f32(x);
        let coeff = if mag > self.env {
            self.attack
        } else {
            self.release
        };
        self.env += coeff * (mag - self.env);
        if self.env < self.min_env {
            return 0.0;
        }
        let gain = (self.target / self.env).min(self.max_gain);
        clamp_f32(x * gain, -1.0, 1.0)
    }

    #[inline]
    pub(crate) fn reset(&mut self) {
        self.env = self.target.max(0.01);
    }
}

/// Fixed-rate fractional decimator accumulator for audio output resampling.
#[derive(Debug, Clone, Copy)]
pub(crate) struct DecimAccum {
    step: f32,
    phase: f32,
    sum: f32,
    count: u32,
}

impl DecimAccum {
    pub(crate) fn new(in_rate_hz: u32, out_rate_hz: u32) -> Self {
        let step = (out_rate_hz as f32) / (in_rate_hz.max(1) as f32);
        Self {
            step,
            phase: 0.0,
            sum: 0.0,
            count: 0,
        }
    }

    #[inline]
    pub(crate) fn push(&mut self, x: f32) -> Option<f32> {
        self.sum += x;
        self.count += 1;
        self.phase += self.step;
        if self.phase >= 1.0 {
            self.phase -= 1.0;
            let avg = self.sum / (self.count as f32);
            self.sum = 0.0;
            self.count = 0;
            Some(avg)
        } else {
            None
        }
    }

    #[inline]
    pub(crate) fn reset(&mut self) {
        self.phase = 0.0;
        self.sum = 0.0;
        self.count = 0;
    }
}
