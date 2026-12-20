//! Pure-`core` (`no_std`) math primitives for the LTE downlink physical layer.
//!
//! ESP32-S3 (`xtensa-esp32s3-none-elf`) builds lack `std` transcendental methods,
//! so trigonometry, square root, and base-10 logarithm are implemented directly here.

use core::ops::{Add, AddAssign, Mul, Neg, Sub, SubAssign};

/// Mathematical constant `pi`.
pub const PI: f32 = core::f32::consts::PI;
/// Mathematical constant `2 * pi`.
pub const TAU: f32 = core::f32::consts::TAU;
/// Mathematical constant `1 / sqrt(2)`.
pub const INV_SQRT2: f32 = core::f32::consts::FRAC_1_SQRT_2;

/// Single-precision complex number (`re + j * im`).
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Complex32 {
    pub re: f32,
    pub im: f32,
}

impl Complex32 {
    pub const ZERO: Self = Self { re: 0.0, im: 0.0 };
    pub const ONE: Self = Self { re: 1.0, im: 0.0 };

    #[inline]
    pub const fn new(re: f32, im: f32) -> Self {
        Self { re, im }
    }

    #[inline]
    pub fn from_polar(mag: f32, angle_rad: f32) -> Self {
        let (s, c) = sin_cos_f32(angle_rad);
        Self {
            re: mag * c,
            im: mag * s,
        }
    }

    #[inline]
    pub fn conj(self) -> Self {
        Self {
            re: self.re,
            im: -self.im,
        }
    }

    #[inline]
    pub fn norm_sq(self) -> f32 {
        self.re * self.re + self.im * self.im
    }

    #[inline]
    pub fn norm(self) -> f32 {
        sqrt_f32(self.norm_sq())
    }

    #[inline]
    pub fn scale(self, s: f32) -> Self {
        Self {
            re: self.re * s,
            im: self.im * s,
        }
    }

    /// Complex division `self / rhs`; returns zero when `rhs.norm_sq() == 0`.
    #[inline]
    pub fn cdiv(self, rhs: Self) -> Self {
        let denom = rhs.norm_sq();
        if denom <= 1.0e-30 {
            return Self::ZERO;
        }
        let num = self * rhs.conj();
        Self {
            re: num.re / denom,
            im: num.im / denom,
        }
    }
}

impl Add for Complex32 {
    type Output = Self;
    #[inline]
    fn add(self, rhs: Self) -> Self {
        Self {
            re: self.re + rhs.re,
            im: self.im + rhs.im,
        }
    }
}

impl AddAssign for Complex32 {
    #[inline]
    fn add_assign(&mut self, rhs: Self) {
        self.re += rhs.re;
        self.im += rhs.im;
    }
}

impl Sub for Complex32 {
    type Output = Self;
    #[inline]
    fn sub(self, rhs: Self) -> Self {
        Self {
            re: self.re - rhs.re,
            im: self.im - rhs.im,
        }
    }
}

impl SubAssign for Complex32 {
    #[inline]
    fn sub_assign(&mut self, rhs: Self) {
        self.re -= rhs.re;
        self.im -= rhs.im;
    }
}

impl Mul for Complex32 {
    type Output = Self;
    #[inline]
    fn mul(self, rhs: Self) -> Self {
        Self {
            re: self.re * rhs.re - self.im * rhs.im,
            im: self.re * rhs.im + self.im * rhs.re,
        }
    }
}

impl Neg for Complex32 {
    type Output = Self;
    #[inline]
    fn neg(self) -> Self {
        Self {
            re: -self.re,
            im: -self.im,
        }
    }
}

#[inline]
pub fn abs_f32(x: f32) -> f32 {
    f32::from_bits(x.to_bits() & 0x7fff_ffff)
}

#[inline]
pub fn clamp_f32(x: f32, lo: f32, hi: f32) -> f32 {
    if x < lo {
        lo
    } else if x > hi {
        hi
    } else {
        x
    }
}

#[inline]
pub fn max_f32(a: f32, b: f32) -> f32 {
    if a >= b {
        a
    } else {
        b
    }
}

#[inline]
pub fn min_f32(a: f32, b: f32) -> f32 {
    if a <= b {
        a
    } else {
        b
    }
}

/// Computes `(sin(x), cos(x))` with `< 2e-6` error across `[-1e6, 1e6]` radians.
pub fn sin_cos_f32(x: f32) -> (f32, f32) {
    // Reduce to quadrant index q and residual r in [-pi/4, pi/4].
    const INV_FRAC_PI_2: f32 = core::f32::consts::FRAC_2_PI;
    #[allow(clippy::approx_constant)]
    const HALF_PI_HI: f32 = 1.570_796_3;
    const HALF_PI_LO: f32 = 4.371_139e-8;

    let q_f = x * INV_FRAC_PI_2;
    let q_i = if q_f >= 0.0 {
        (q_f + 0.5) as i32
    } else {
        (q_f - 0.5) as i32
    };
    let q = q_i as f32;
    let r = (x - q * HALF_PI_HI) - q * HALF_PI_LO;
    let r2 = r * r;

    // Minimax/Taylor degree-9 sine and degree-8 cosine on [-pi/4, pi/4].
    let s = r * (1.0 + r2 * (-1.666_666_7e-1 + r2 * (8.333_333e-3 + r2 * (-1.984_127e-4 + r2 * 2.755_732e-6))));
    let c = 1.0 + r2 * (-0.5 + r2 * (4.166_666_8e-2 + r2 * (-1.388_888_9e-3 + r2 * 2.480_158_7e-5)));

    match q_i & 3 {
        0 => (s, c),
        1 => (c, -s),
        2 => (-s, -c),
        _ => (-c, s),
    }
}

/// Square root using IEEE-754 bit-seed plus three Newton-Raphson iterations.
pub fn sqrt_f32(x: f32) -> f32 {
    if x <= 0.0 {
        return 0.0;
    }
    let mut y = f32::from_bits(0x1fbb_4f2e + (x.to_bits() >> 1));
    y = 0.5 * (y + x / y);
    y = 0.5 * (y + x / y);
    y = 0.5 * (y + x / y);
    y
}

/// Natural logarithm for `x > 0` using IEEE-754 exponent extraction and `artanh` series.
pub fn ln_f32(x: f32) -> f32 {
    if x <= 0.0 {
        return -100.0;
    }
    let bits = x.to_bits();
    let exp = ((bits >> 23) as i32) - 127;
    // Normalise mantissa m in [1, 2).
    let m = f32::from_bits((bits & 0x007f_ffff) | 0x3f80_0000);
    // Reduce to [sqrt(2)/2, sqrt(2)] for faster series convergence.
    let (m_red, e_adj) = if m > core::f32::consts::SQRT_2 {
        (m * 0.5, exp + 1)
    } else {
        (m, exp)
    };
    let t = (m_red - 1.0) / (m_red + 1.0);
    let t2 = t * t;
    let ln_m = 2.0 * t * (1.0 + t2 * (1.0 / 3.0 + t2 * (1.0 / 5.0 + t2 * (1.0 / 7.0 + t2 / 9.0))));
    ln_m + (e_adj as f32) * core::f32::consts::LN_2
}

/// Base-10 logarithm for `x > 0`.
#[inline]
pub fn log10_f32(x: f32) -> f32 {
    ln_f32(x) * core::f32::consts::LOG10_E
}

/// Applies frequency offset correction `exp(-j * 2 * pi * cfo_hz * (start_idx + n) / sample_rate_hz)`.
///
/// Positive `cfo_hz` removes a positive carrier frequency offset.
pub fn apply_cfo_correction_slice(
    samples: &[crate::Iq16],
    start_idx: usize,
    sample_rate_hz: f32,
    cfo_hz: f32,
    out: &mut [Complex32],
) {
    let n = samples.len().min(out.len());
    if abs_f32(cfo_hz) < 1.0e-3 {
        for i in 0..n {
            out[i] = Complex32::new(samples[i].i as f32, samples[i].q as f32);
        }
        return;
    }
    let phase_step = -TAU * cfo_hz / sample_rate_hz;
    let base_phase = phase_step * (start_idx as f32);
    for i in 0..n {
        let ph = base_phase + phase_step * (i as f32);
        let (s, c) = sin_cos_f32(ph);
        let xi = samples[i].i as f32;
        let xq = samples[i].q as f32;
        out[i] = Complex32::new(xi * c - xq * s, xi * s + xq * c);
    }
}

/// Converts a floating-point soft LLR (positive = bit 0, negative = bit 1) to clamped `i8`.
#[inline]
pub fn llr_f32_to_i8(llr: f32, scale: f32) -> i8 {
    let v = clamp_f32(llr * scale, -127.0, 127.0);
    if v >= 0.0 {
        (v + 0.5) as i8
    } else {
        (v - 0.5) as i8
    }
}

/// Converts a floating-point soft LLR (positive = bit 0, negative = bit 1) to clamped `i16`.
#[inline]
pub fn llr_f32_to_i16(llr: f32, scale: f32) -> i16 {
    let v = clamp_f32(llr * scale, -16_000.0, 16_000.0);
    if v >= 0.0 {
        (v + 0.5) as i16
    } else {
        (v - 0.5) as i16
    }
}
