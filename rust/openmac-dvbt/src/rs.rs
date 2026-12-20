//! Shortened Reed-Solomon `RS(204, 188, t=8)` codec over `GF(2^8)` (`0x11D`).
//!
//! Matches ETSI EN 300 744 §4.3.1: derived from `RS(255, 239, t=8)` by prepending 51
//! implicit zero bytes. Generator polynomial `g(x) = prod_{i=0}^{15} (x - alpha^i)`
//! with primitive element `alpha = 0x02` and field polynomial `x^8+x^4+x^3+x^2+1` (`0x11D`).
//! Decoding uses syndrome evaluation, Berlekamp-Massey, Chien search (rejecting roots
//! inside the 51 shortened positions), Forney error magnitudes, and full post-correction
//! syndrome verification.

use crate::{DvbtError, DvbtResult};

/// Protected packet length (`204` bytes).
pub const RS_PACKET_LEN: usize = 204;

/// Information byte count (`188` bytes, one MPEG-2 TS packet).
pub const RS_DATA_LEN: usize = 188;

/// Parity byte count (`16` bytes).
pub const RS_PARITY_LEN: usize = 16;

/// Maximum number of correctable arbitrary byte errors per packet.
pub const RS_T: usize = 8;

/// Primitive polynomial for `GF(2^8)`: `x^8 + x^4 + x^3 + x^2 + 1`.
const GF_POLY: u16 = 0x11D;

const fn build_gf_exp() -> [u8; 510] {
    let mut exp = [0u8; 510];
    let mut x: u16 = 1;
    let mut i = 0;
    while i < 255 {
        exp[i] = x as u8;
        exp[i + 255] = x as u8;
        x <<= 1;
        if (x & 0x100) != 0 {
            x ^= GF_POLY;
        }
        i += 1;
    }
    exp
}

const fn build_gf_log(exp: &[u8; 510]) -> [u8; 256] {
    let mut log = [0u8; 256];
    let mut i = 0;
    while i < 255 {
        log[exp[i] as usize] = i as u8;
        i += 1;
    }
    log
}

const GF_EXP: [u8; 510] = build_gf_exp();
const GF_LOG: [u8; 256] = build_gf_log(&GF_EXP);

#[inline]
const fn gf_mul(a: u8, b: u8) -> u8 {
    if a == 0 || b == 0 {
        0
    } else {
        GF_EXP[GF_LOG[a as usize] as usize + GF_LOG[b as usize] as usize]
    }
}

#[inline]
const fn gf_inv(a: u8) -> u8 {
    GF_EXP[255 - GF_LOG[a as usize] as usize]
}

#[inline]
const fn gf_div(a: u8, b: u8) -> u8 {
    if a == 0 {
        0
    } else {
        GF_EXP[GF_LOG[a as usize] as usize + 255 - GF_LOG[b as usize] as usize]
    }
}

/// Build monic generator coefficients `g[0..=16]` with `g[16]` as the `x^16` coefficient.
#[cfg(any(test, feature = "tx-lab"))]
const fn build_generator() -> [u8; RS_PARITY_LEN + 1] {
    let mut g = [0u8; RS_PARITY_LEN + 1];
    g[0] = 1;
    let mut len = 1;
    let mut root_idx = 0;
    while root_idx < RS_PARITY_LEN {
        let root = GF_EXP[root_idx];
        let mut j = len;
        while j > 0 {
            g[j] = g[j - 1] ^ gf_mul(g[j], root);
            j -= 1;
        }
        g[0] = gf_mul(g[0], root);
        len += 1;
        root_idx += 1;
    }
    g
}

#[cfg(any(test, feature = "tx-lab"))]
const RS_GEN: [u8; RS_PARITY_LEN + 1] = build_generator();

/// Encode a 188-byte MPEG-2 TS packet into a 204-byte `RS(204, 188)` codeword.
///
/// The first 188 bytes remain unchanged (systematic encoding); parity occupies `188..204`.
#[cfg(any(test, feature = "tx-lab"))]
pub fn rs_encode_204_188(data: &[u8; RS_DATA_LEN], out: &mut [u8; RS_PACKET_LEN]) {
    let mut rem = [0u8; RS_PARITY_LEN];
    let mut i = 0;
    while i < RS_DATA_LEN {
        let b = data[i];
        out[i] = b;
        let feedback = b ^ rem[RS_PARITY_LEN - 1];
        let mut j = RS_PARITY_LEN - 1;
        while j > 0 {
            rem[j] = rem[j - 1] ^ gf_mul(feedback, RS_GEN[j]);
            j -= 1;
        }
        rem[0] = gf_mul(feedback, RS_GEN[0]);
        i += 1;
    }
    // Emit remainder highest-degree first (`rem[15]` is `x^15` -> byte 188).
    let mut k = 0;
    while k < RS_PARITY_LEN {
        out[RS_DATA_LEN + k] = rem[RS_PARITY_LEN - 1 - k];
        k += 1;
    }
}

/// Evaluate all 16 syndromes `S_k = c(alpha^k)` (`k = 0..16`). Returns `true` if all zero.
fn compute_syndromes(cw: &[u8; RS_PACKET_LEN], syn: &mut [u8; RS_PARITY_LEN]) -> bool {
    let mut any_nonzero = false;
    let mut k = 0;
    while k < RS_PARITY_LEN {
        let root = GF_EXP[k];
        let mut acc = 0u8;
        let mut i = 0;
        while i < RS_PACKET_LEN {
            acc = gf_mul(acc, root) ^ cw[i];
            i += 1;
        }
        syn[k] = acc;
        if acc != 0 {
            any_nonzero = true;
        }
        k += 1;
    }
    !any_nonzero
}

/// Decode and correct a 204-byte `RS(204, 188, t=8)` codeword in place.
///
/// Returns the number of corrected byte errors (`0..=8`), or
/// [`DvbtError::RsUncorrectable`] if more than 8 byte errors occurred (leaving the
/// codeword untouched on failure).
pub fn rs_decode_204_188(cw: &mut [u8; RS_PACKET_LEN]) -> DvbtResult<usize> {
    let mut syn = [0u8; RS_PARITY_LEN];
    if compute_syndromes(cw, &mut syn) {
        return Ok(0);
    }

    // Berlekamp-Massey algorithm to find error-locator polynomial Lambda(x).
    let mut lambda = [0u8; RS_PARITY_LEN + 1];
    let mut prev_lambda = [0u8; RS_PARITY_LEN + 1];
    lambda[0] = 1;
    prev_lambda[0] = 1;
    let mut l: usize = 0;
    let mut m: usize = 1;
    let mut b: u8 = 1;

    let mut n = 0;
    while n < RS_PARITY_LEN {
        let mut d = syn[n];
        let mut i = 1;
        while i <= l {
            d ^= gf_mul(lambda[i], syn[n - i]);
            i += 1;
        }
        if d == 0 {
            m += 1;
        } else {
            let t_poly = lambda;
            let coef = gf_div(d, b);
            let mut i = 0;
            while i + m <= RS_PARITY_LEN {
                lambda[i + m] ^= gf_mul(coef, prev_lambda[i]);
                i += 1;
            }
            if 2 * l <= n {
                l = n + 1 - l;
                prev_lambda = t_poly;
                b = d;
                m = 1;
            } else {
                m += 1;
            }
        }
        n += 1;
    }

    if l == 0 || l > RS_T {
        return Err(DvbtError::RsUncorrectable);
    }

    // Chien search over valid shortened codeword powers p = 0..204 (byte index = 203 - p).
    let mut err_pos = [0usize; RS_T];
    let mut err_x = [0u8; RS_T];
    let mut err_x_inv = [0u8; RS_T];
    let mut found = 0usize;

    let mut p = 0usize;
    while p < RS_PACKET_LEN {
        let x_inv = if p == 0 { 1 } else { GF_EXP[255 - p] };
        let mut eval = lambda[0];
        let mut x_pow = 1u8;
        let mut j = 1;
        while j <= l {
            x_pow = gf_mul(x_pow, x_inv);
            eval ^= gf_mul(lambda[j], x_pow);
            j += 1;
        }
        if eval == 0 {
            if found >= RS_T {
                return Err(DvbtError::RsUncorrectable);
            }
            err_pos[found] = RS_PACKET_LEN - 1 - p;
            err_x[found] = GF_EXP[p];
            err_x_inv[found] = x_inv;
            found += 1;
        }
        p += 1;
    }

    if found != l {
        return Err(DvbtError::RsUncorrectable);
    }

    // Error evaluator polynomial Omega(x) = S(x) * Lambda(x) mod x^16.
    let mut omega = [0u8; RS_PARITY_LEN];
    let mut i = 0;
    while i < RS_PARITY_LEN {
        let mut acc = 0u8;
        let mut j = 0;
        while j <= i && j <= l {
            acc ^= gf_mul(lambda[j], syn[i - j]);
            j += 1;
        }
        omega[i] = acc;
        i += 1;
    }

    // Compute Forney magnitudes before mutating codeword so failed decode stays intact.
    let mut mags = [0u8; RS_T];
    let mut k = 0;
    while k < found {
        let xi_inv = err_x_inv[k];
        // Evaluate Omega(xi_inv).
        let mut num = 0u8;
        let mut xp = 1u8;
        let mut j = 0;
        while j < RS_PARITY_LEN {
            num ^= gf_mul(omega[j], xp);
            xp = gf_mul(xp, xi_inv);
            j += 1;
        }
        // Formal derivative Lambda'(xi_inv) in GF(2^8): odd terms only.
        let mut den = 0u8;
        let xi_inv2 = gf_mul(xi_inv, xi_inv);
        let mut xp_even = 1u8;
        let mut j = 1;
        while j <= l {
            den ^= gf_mul(lambda[j], xp_even);
            xp_even = gf_mul(xp_even, xi_inv2);
            j += 2;
        }
        if den == 0 {
            return Err(DvbtError::RsUncorrectable);
        }
        // First consecutive root is 0 (`alpha^0`), so e = X_l * Omega(X_l^-1) / Lambda'(X_l^-1).
        mags[k] = gf_mul(err_x[k], gf_mul(num, gf_inv(den)));
        k += 1;
    }

    // Apply corrections and verify all syndromes vanish.
    let mut candidate = *cw;
    let mut k = 0;
    while k < found {
        candidate[err_pos[k]] ^= mags[k];
        k += 1;
    }
    let mut check_syn = [0u8; RS_PARITY_LEN];
    if !compute_syndromes(&candidate, &mut check_syn) {
        return Err(DvbtError::RsUncorrectable);
    }
    *cw = candidate;
    Ok(found)
}
