//! Pure `core` single-precision math helpers for `#![no_std]` CSI analytics.

pub(crate) const PI: f32 = core::f32::consts::PI;
pub(crate) const TAU: f32 = core::f32::consts::TAU;
pub(crate) const FRAC_PI_2: f32 = core::f32::consts::FRAC_PI_2;
pub(crate) const FRAC_PI_4: f32 = core::f32::consts::FRAC_PI_4;
const LN2: f32 = core::f32::consts::LN_2;
const LOG2_10: f32 = core::f32::consts::LOG2_10;

/// Absolute value without `std`.
#[inline]
pub(crate) fn abs_f32(x: f32) -> f32 {
    f32::from_bits(x.to_bits() & 0x7FFF_FFFF)
}

/// Floor to the nearest integer less than or equal to `x` (valid in `i32` range).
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

/// Round to nearest integer without `std`.
#[inline]
pub(crate) fn round_f32(x: f32) -> f32 {
    if x >= 0.0 {
        floor_f32(x + 0.5)
    } else {
        -floor_f32(-x + 0.5)
    }
}

/// Clamp value to `[lo, hi]`, propagating NaN to `lo`.
#[inline]
pub(crate) fn clamp_f32(x: f32, lo: f32, hi: f32) -> f32 {
    if !x.is_finite() || x < lo {
        lo
    } else if x > hi {
        hi
    } else {
        x
    }
}

/// Compute `sqrt(x)` for `x >= 0` using IEEE-754 seed plus Newton-Raphson iterations.
#[inline]
pub(crate) fn sqrt_f32(x: f32) -> f32 {
    if x <= 0.0 || !x.is_finite() {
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

/// Compute `atan2(y, x)` in `[-PI, PI]`.
pub(crate) fn atan2_f32(y: f32, x: f32) -> f32 {
    if x == 0.0 && y == 0.0 {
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
    let mut a = if z < 0.45 {
        let p = z * (1.0
            + z2 * (-0.333_333_34
                + z2 * (0.2
                    + z2 * (-0.142_857_15 + z2 * (0.111_111_11 - 0.090_909_09 * z2)))));
        if swap {
            FRAC_PI_2 - p
        } else {
            p
        }
    } else {
        let t = (z - 1.0) / (z + 1.0);
        let t2 = t * t;
        let at = t * (1.0
            + t2 * (-0.333_333_34
                + t2 * (0.2 + t2 * (-0.142_857_15 + t2 * 0.111_111_11))));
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

/// Compute `2^x` for moderate exponents (`[-126, 127]`).
pub(crate) fn exp2_f32(x: f32) -> f32 {
    let xc = clamp_f32(x, -120.0, 120.0);
    let n_f = floor_f32(xc + 0.5);
    let n = n_f as i32;
    let f = (xc - n_f) * LN2;
    let f2 = f * f;
    // exp(f) via degree-5 Taylor on [-ln2/2, ln2/2] (max error < 5e-6).
    let poly = 1.0
        + f
        + f2 * (0.5 + f * (0.166_666_67 + f * (0.041_666_668 + f * 0.008_333_334)));
    let scale = f32::from_bits(((n + 127) as u32) << 23);
    poly * scale
}

/// Compute `10^x` using `exp2_f32`.
#[inline]
pub(crate) fn pow10_f32(x: f32) -> f32 {
    exp2_f32(x * LOG2_10)
}

/// Wrap angle into `(-PI, PI]`.
#[inline]
pub(crate) fn wrap_pi(mut a: f32) -> f32 {
    while a > PI {
        a -= TAU;
    }
    while a <= -PI {
        a += TAU;
    }
    a
}
