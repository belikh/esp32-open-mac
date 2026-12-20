//! Pure-`core` floating-point math helpers for `#![no_std]` orbital geometry and DSP.
//!
//! Zero external crate dependencies (`libm` is not required). Accuracy targets:
//! - `sqrt_f64`: ~1e-15 relative error
//! - `sin_cos_f64`: < 1e-12 absolute error over typical orbital angles
//! - `atan2_f64`: < 1e-11 absolute error

pub const PI_F64: f64 = core::f64::consts::PI;
pub const TAU_F64: f64 = core::f64::consts::TAU;
pub const FRAC_PI_2_F64: f64 = core::f64::consts::FRAC_PI_2;
pub const FRAC_PI_4_F64: f64 = core::f64::consts::FRAC_PI_4;
pub const DEG_TO_RAD: f64 = PI_F64 / 180.0;
pub const RAD_TO_DEG: f64 = 180.0 / PI_F64;

/// Absolute value without `std`.
#[inline]
pub fn abs_f64(x: f64) -> f64 {
    f64::from_bits(x.to_bits() & 0x7fff_ffff_ffff_ffff)
}

/// Floor to integer value in `f64` without `std`.
#[inline]
pub fn floor_f64(x: f64) -> f64 {
    if !x.is_finite() || abs_f64(x) >= 4_503_599_627_370_496.0 {
        return x;
    }
    let t = x as i64 as f64;
    if t > x {
        t - 1.0
    } else {
        t
    }
}

/// Round to nearest integer (`i64`) without `std`.
#[inline]
pub fn round_i64(x: f64) -> i64 {
    if x >= 0.0 {
        (x + 0.5) as i64
    } else {
        (x - 0.5) as i64
    }
}

/// Wrap angle in radians into `(-pi, pi]`.
#[inline]
pub fn wrap_pi_f64(angle: f64) -> f64 {
    let cycles = floor_f64((angle + PI_F64) / TAU_F64);
    angle - cycles * TAU_F64
}

/// Wrap angle in radians into `[0, 2*pi)`.
#[inline]
pub fn wrap_tau_f64(angle: f64) -> f64 {
    let cycles = floor_f64(angle / TAU_F64);
    let r = angle - cycles * TAU_F64;
    if r >= TAU_F64 {
        r - TAU_F64
    } else if r < 0.0 {
        r + TAU_F64
    } else {
        r
    }
}

/// IEEE-754 bit-seeded Newton-Raphson square root.
#[inline]
pub fn sqrt_f64(x: f64) -> f64 {
    if x <= 0.0 {
        return if x == 0.0 { 0.0 } else { f64::NAN };
    }
    if !x.is_finite() {
        return x;
    }
    let bits = x.to_bits();
    // Halve biased exponent: ((bits >> 52) + 1023) >> 1 preserves subnormal/normal scale.
    let mut y = f64::from_bits(((bits >> 1) + 0x1ff8_0000_0000_0000) & 0x7fff_ffff_ffff_ffff);
    if y == 0.0 || !y.is_finite() {
        y = x;
    }
    for _ in 0..6 {
        y = 0.5 * (y + x / y);
    }
    y
}

/// Fast `f32` square root via `sqrt_f64`.
#[inline]
pub fn sqrt_f32(x: f32) -> f32 {
    sqrt_f64(x as f64) as f32
}

/// Simultaneous sine and cosine via quadrant reduction and degree-11/12 Taylor polynomials.
#[inline]
pub fn sin_cos_f64(angle: f64) -> (f64, f64) {
    if !angle.is_finite() {
        return (f64::NAN, f64::NAN);
    }
    let q_f = floor_f64(angle / FRAC_PI_2_F64 + 0.5);
    let q = (q_f as i64) & 3;
    let r = angle - q_f * FRAC_PI_2_F64;
    let r2 = r * r;

    // On [-pi/4, pi/4], truncation error of degree 13 (sin) and 14 (cos) is < 1e-14.
    let s = r
        * (1.0
            + r2 * (-1.0 / 6.0
                + r2 * (1.0 / 120.0
                    + r2 * (-1.0 / 5_040.0
                        + r2 * (1.0 / 362_880.0
                            + r2 * (-1.0 / 39_916_800.0 + r2 / 6_227_020_800.0))))));
    let c = 1.0
        + r2 * (-0.5
            + r2 * (1.0 / 24.0
                + r2 * (-1.0 / 720.0
                    + r2 * (1.0 / 40_320.0
                        + r2 * (-1.0 / 3_628_800.0
                            + r2 * (1.0 / 479_001_600.0 - r2 / 87_178_291_200.0))))));

    match q {
        0 => (s, c),
        1 => (c, -s),
        2 => (-s, -c),
        _ => (-c, s),
    }
}

/// Sine helper in `f64`.
#[inline]
pub fn sin_f64(angle: f64) -> f64 {
    sin_cos_f64(angle).0
}

/// Cosine helper in `f64`.
#[inline]
pub fn cos_f64(angle: f64) -> f64 {
    sin_cos_f64(angle).1
}

/// Simultaneous sine and cosine in `f32`.
#[inline]
pub fn sin_cos_f32(angle: f32) -> (f32, f32) {
    let (s, c) = sin_cos_f64(angle as f64);
    (s as f32, c as f32)
}

/// Arctangent of `x` on `[0, tan(pi/12)]` using a degree-17 alternating series.
#[inline]
fn atan_small(x: f64) -> f64 {
    let x2 = x * x;
    x * (1.0
        + x2 * (-1.0 / 3.0
            + x2 * (1.0 / 5.0
                + x2 * (-1.0 / 7.0
                    + x2 * (1.0 / 9.0
                        + x2 * (-1.0 / 11.0
                            + x2 * (1.0 / 13.0
                                + x2 * (-1.0 / 15.0 + x2 / 17.0))))))))
}

/// Arctangent on `[0, infinity)`.
fn atan_pos(x: f64) -> f64 {
    // tan(pi/6) = 1/sqrt(3)
    const FRAC_PI_6: f64 = PI_F64 / 6.0;
    const TAN_PI_12: f64 = 0.267_949_192_431_122_7;
    const SQRT_3: f64 = 1.732_050_807_568_877_2;

    if x > 1.0 {
        return FRAC_PI_2_F64 - atan_pos(1.0 / x);
    }
    if x > TAN_PI_12 {
        let num = SQRT_3 * x - 1.0;
        let den = SQRT_3 + x;
        return FRAC_PI_6 + atan_small(num / den);
    }
    atan_small(x)
}

/// Four-quadrant `atan2(y, x)` in radians in `[-pi, pi]`.
#[inline]
pub fn atan2_f64(y: f64, x: f64) -> f64 {
    if x > 0.0 {
        let a = atan_pos(abs_f64(y) / x);
        if y < 0.0 { -a } else { a }
    } else if x < 0.0 {
        let a = PI_F64 - atan_pos(abs_f64(y) / (-x));
        if y < 0.0 { -a } else { a }
    } else if y > 0.0 {
        FRAC_PI_2_F64
    } else if y < 0.0 {
        -FRAC_PI_2_F64
    } else {
        0.0
    }
}

/// Four-quadrant `atan2(y, x)` in `f32`.
#[inline]
pub fn atan2_f32(y: f32, x: f32) -> f32 {
    atan2_f64(y as f64, x as f64) as f32
}

/// Arcsine in `[-pi/2, pi/2]`, clamping tiny rounding overshoot at `+-1`.
#[inline]
pub fn asin_f64(x: f64) -> f64 {
    let clamped = if x > 1.0 {
        1.0
    } else if x < -1.0 {
        -1.0
    } else {
        x
    };
    atan2_f64(clamped, sqrt_f64(1.0 - clamped * clamped))
}

/// Arccosine in `[0, pi]`, clamping tiny rounding overshoot at `+-1`.
#[inline]
pub fn acos_f64(x: f64) -> f64 {
    let clamped = if x > 1.0 {
        1.0
    } else if x < -1.0 {
        -1.0
    } else {
        x
    };
    atan2_f64(sqrt_f64(1.0 - clamped * clamped), clamped)
}
