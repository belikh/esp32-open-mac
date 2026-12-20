//! 3GPP TS 36.211 §7.2 Gold PRBS generator and §6.10.1 Cell-Specific Reference Signals (CRS).
//!
//! Includes LS channel estimation at CRS tones, linear frequency and time interpolation,
//! and RSRP / noise variance / SNR estimation.

use crate::phy::fft::{CyclicPrefix, N_SC_RB};
use crate::phy::math::{abs_f32, log10_f32, max_f32, sin_cos_f32, Complex32, INV_SQRT2};
use crate::{LteError, LteResult};

/// Coherence threshold above which the common linear timing phase slope is removed
/// prior to frequency interpolation and noise-variance estimation.
const TIMING_SLOPE_COHERENCE_MIN: f32 = 0.35;

/// Fast `atan2(y, x)` approximation in `[-pi, pi]` (`< 3e-4 rad` error, pure `core`).
#[inline]
pub(crate) fn atan2_f32(y: f32, x: f32) -> f32 {
    let ax = abs_f32(x);
    let ay = abs_f32(y);
    let denom = max_f32(ax, ay);
    if denom <= 1.0e-30 {
        return 0.0;
    }
    let swap = ay > ax;
    let z = if swap { ax / ay } else { ay / ax };
    let z2 = z * z;
    let mut a = z * (0.999_866_0 + z2 * (-0.330_299_5 + z2 * (0.180_141_0 - z2 * 0.085_133_0)));
    if swap {
        a = core::f32::consts::FRAC_PI_2 - a;
    }
    if x < 0.0 {
        a = core::f32::consts::PI - a;
    }
    if y < 0.0 {
        -a
    } else {
        a
    }
}

/// FFT bin coordinate relative to DC (`bin 0`), skipping the null DC subcarrier.
#[inline]
const fn rel_fft_bin(k: usize, half_sc: usize) -> i32 {
    if k < half_sc {
        (k as i32) - (half_sc as i32)
    } else {
        (k as i32) - (half_sc as i32) + 1
    }
}

/// Accumulates adjacent same-symbol CRS tone power and 6-bin cross-correlation, skipping
/// the single pair that straddles DC (`7`-bin spacing instead of `6`).
fn accum_crs_symbol_stats(
    h_sc: &[Complex32],
    k_off: usize,
    n_rb_dl: usize,
    rsrp_acc: &mut f32,
    rsrp_cnt: &mut usize,
    d_sum: &mut Complex32,
    pair_pwr: &mut f32,
    pair_cnt: &mut usize,
) {
    let half_sc = n_rb_dl * (N_SC_RB / 2);
    let n_crs = 2 * n_rb_dl;
    let mut prev_k = 0usize;
    let mut prev_h = Complex32::ZERO;
    for m in 0..n_crs {
        let k = 6 * m + k_off;
        let h = h_sc[k];
        let p = h.norm_sq();
        *rsrp_acc += p;
        *rsrp_cnt += 1;
        if m > 0 && !(prev_k < half_sc && k >= half_sc) {
            *d_sum += h * prev_h.conj();
            *pair_pwr += 0.5 * (prev_h.norm_sq() + p);
            *pair_cnt += 1;
        }
        prev_k = k;
        prev_h = h;
    }
}

/// Computes phase-slope-compensated CRS metrics from accumulated tone statistics.
///
/// Removing the common linear phase slope `exp(j * m * theta_step)` cancels FFT-window
/// timing offsets inside the cyclic prefix (which otherwise rotate adjacent CRS tones by
/// `>= 90 deg` and collapse naive difference-based SNR estimates to `-20 dB`).
fn finish_crs_metrics(
    h_syms: &[(&[Complex32], usize)],
    n_rb_dl: usize,
    rsrp_acc: f32,
    rsrp_cnt: usize,
    d_sum: Complex32,
    pair_pwr: f32,
    pair_cnt: usize,
) -> ChannelMetrics {
    let half_sc = n_rb_dl * (N_SC_RB / 2);
    let n_crs = 2 * n_rb_dl;
    let raw_power = if rsrp_cnt > 0 {
        rsrp_acc / (rsrp_cnt as f32)
    } else {
        0.0
    };
    let d_mag = d_sum.norm();
    let r_step = if pair_pwr > 1.0e-12 && d_mag > TIMING_SLOPE_COHERENCE_MIN * pair_pwr {
        d_sum.scale(1.0 / d_mag)
    } else {
        Complex32::ONE
    };

    let mut diff_acc = 0.0f32;
    for &(h_sc, k_off) in h_syms {
        let mut prev_k = 0usize;
        let mut prev_h = Complex32::ZERO;
        for m in 0..n_crs {
            let k = 6 * m + k_off;
            let h = h_sc[k];
            if m > 0 && !(prev_k < half_sc && k >= half_sc) {
                diff_acc += (h - prev_h * r_step).norm_sq();
            }
            prev_k = k;
            prev_h = h;
        }
    }

    let noise_var = if pair_cnt > 0 {
        max_f32(0.5 * diff_acc / (pair_cnt as f32), 1.0e-7)
    } else {
        1.0e-7
    };
    let rsrp_lin = max_f32(raw_power - noise_var, max_f32(raw_power * 0.01, 1.0e-9));
    ChannelMetrics {
        rsrp_lin,
        rsrp_db: 10.0 * log10_f32(rsrp_lin),
        noise_var,
        snr_db: 10.0 * log10_f32(rsrp_lin / noise_var),
    }
}

/// Estimates phase-slope-compensated CRS metrics across symbols `0` and `last_crs` for `port`
/// (`0` or `1`) in `slot_idx`.
pub(crate) fn estimate_crs_metrics_pair(
    h_sym0: &[Complex32],
    h_sym_last: &[Complex32],
    pci: u16,
    slot_idx: u8,
    port: u8,
    cp: CyclicPrefix,
    n_rb_dl: usize,
) -> ChannelMetrics {
    let last_crs = (cp.symbols_per_slot() - 3) as u8;
    let nid_mod6 = pci as usize % 6;
    let k0 = (crs_v_offset(port, slot_idx, 0, cp).unwrap_or(0) + nid_mod6) % 6;
    let k1 = (crs_v_offset(port, slot_idx, last_crs, cp).unwrap_or(0) + nid_mod6) % 6;

    let mut rsrp_acc = 0.0f32;
    let mut rsrp_cnt = 0usize;
    let mut d_sum = Complex32::ZERO;
    let mut pair_pwr = 0.0f32;
    let mut pair_cnt = 0usize;
    accum_crs_symbol_stats(
        h_sym0,
        k0,
        n_rb_dl,
        &mut rsrp_acc,
        &mut rsrp_cnt,
        &mut d_sum,
        &mut pair_pwr,
        &mut pair_cnt,
    );
    accum_crs_symbol_stats(
        h_sym_last,
        k1,
        n_rb_dl,
        &mut rsrp_acc,
        &mut rsrp_cnt,
        &mut d_sum,
        &mut pair_pwr,
        &mut pair_cnt,
    );
    finish_crs_metrics(
        &[(h_sym0, k0), (h_sym_last, k1)],
        n_rb_dl,
        rsrp_acc,
        rsrp_cnt,
        d_sum,
        pair_pwr,
        pair_cnt,
    )
}

/// Estimates phase-slope-compensated CRS metrics from a single CRS-bearing symbol (such as
/// ports `2` and `3` on symbol `1`).
pub(crate) fn estimate_crs_metrics_sym(
    h_sym: &[Complex32],
    pci: u16,
    slot_idx: u8,
    sym_in_slot: u8,
    port: u8,
    cp: CyclicPrefix,
    n_rb_dl: usize,
) -> ChannelMetrics {
    let k_off = (crs_v_offset(port, slot_idx, sym_in_slot, cp).unwrap_or(0) + pci as usize % 6) % 6;
    let mut rsrp_acc = 0.0f32;
    let mut rsrp_cnt = 0usize;
    let mut d_sum = Complex32::ZERO;
    let mut pair_pwr = 0.0f32;
    let mut pair_cnt = 0usize;
    accum_crs_symbol_stats(
        h_sym,
        k_off,
        n_rb_dl,
        &mut rsrp_acc,
        &mut rsrp_cnt,
        &mut d_sum,
        &mut pair_pwr,
        &mut pair_cnt,
    );
    finish_crs_metrics(
        &[(h_sym, k_off)],
        n_rb_dl,
        rsrp_acc,
        rsrp_cnt,
        d_sum,
        pair_pwr,
        pair_cnt,
    )
}

/// Maximum downlink resource blocks defined in LTE Release 8/9 (`20 MHz` = `100 PRB`, max grid `110`).
pub const N_RB_MAX_DL: usize = 110;

/// TS 36.211 §7.2 initial advance constant `N_c`.
pub const GOLD_NC: usize = 1600;

/// Streaming 3GPP TS 36.211 §7.2 Gold pseudo-random sequence generator.
///
/// ```text
/// x1(n + 31) = (x1(n + 3) + x1(n)) mod 2
/// x2(n + 31) = (x2(n + 3) + x2(n + 2) + x2(n + 1) + x2(n)) mod 2
/// c(n)       = (x1(n + 1600) + x2(n + 1600)) mod 2
/// ```
///
/// `state_x1` and `state_x2` hold the current 31-bit shift register windows in LSB-first order
/// (bit `k` is `x(n + k)`).
#[derive(Clone, Copy, Debug)]
pub struct GoldSeq {
    x1: u32,
    x2: u32,
}

impl GoldSeq {
    /// Initialises the generator for `c_init` (masked to 31 bits) and advances by `N_c = 1600`.
    pub fn new(c_init: u32) -> Self {
        let mut seq = Self {
            x1: 1,
            x2: c_init & 0x7fff_ffff,
        };
        seq.skip(GOLD_NC);
        seq
    }

    /// Advances the generator by `steps` output bits.
    #[inline]
    pub fn skip(&mut self, steps: usize) {
        for _ in 0..steps {
            let _ = self.next_bit();
        }
    }

    /// Emits the next bit `c(n)` in `{0, 1}`.
    #[inline]
    pub fn next_bit(&mut self) -> u8 {
        let b1 = self.x1 & 1;
        let b2 = self.x2 & 1;
        let out = (b1 ^ b2) as u8;

        let f1 = (self.x1 ^ (self.x1 >> 3)) & 1;
        let f2 = (self.x2 ^ (self.x2 >> 1) ^ (self.x2 >> 2) ^ (self.x2 >> 3)) & 1;

        self.x1 = (self.x1 >> 1) | (f1 << 30);
        self.x2 = (self.x2 >> 1) | (f2 << 30);
        out
    }

    /// Fills `out` with individual `{0, 1}` bits.
    pub fn fill_bits(&mut self, out: &mut [u8]) {
        for b in out.iter_mut() {
            *b = self.next_bit();
        }
    }
}

/// Computes `c_init` for Cell-Specific Reference Signals (TS 36.211 §6.10.1.1).
#[inline]
pub const fn crs_c_init(pci: u16, slot_idx: u8, sym_in_slot: u8, cp: CyclicPrefix) -> u32 {
    let ns = slot_idx as u32;
    let l = sym_in_slot as u32;
    let nid = pci as u32;
    (1 << 10) * (7 * (ns + 1) + l + 1) * (2 * nid + 1) + 2 * nid + cp.n_cp()
}

/// Returns the `v` frequency-shift offset for CRS antenna port `port` (`0..=3`),
/// or `None` if OFDM symbol `sym_in_slot` does not carry CRS for that port.
pub const fn crs_v_offset(port: u8, slot_idx: u8, sym_in_slot: u8, cp: CyclicPrefix) -> Option<usize> {
    let last_crs = cp.symbols_per_slot() - 3;
    match (port, sym_in_slot) {
        (0, 0) => Some(0),
        (0, l) if l as usize == last_crs => Some(3),
        (1, 0) => Some(3),
        (1, l) if l as usize == last_crs => Some(0),
        (2, 1) => Some(3 * ((slot_idx as usize) & 1)),
        (3, 1) => Some(3 + 3 * ((slot_idx as usize) & 1)),
        _ => None,
    }
}

/// Returns `true` if subcarrier `k` in symbol `sym_in_slot` of `slot_idx` carries CRS for `port`.
#[inline]
pub const fn is_crs_re_for_port(
    pci: u16,
    slot_idx: u8,
    sym_in_slot: u8,
    k: usize,
    port: u8,
    cp: CyclicPrefix,
) -> bool {
    match crs_v_offset(port, slot_idx, sym_in_slot, cp) {
        Some(v) => (k % 6) == ((v + (pci as usize % 6)) % 6),
        None => false,
    }
}

/// Returns `true` if `(sym_in_slot, k)` is reserved for CRS of any port in `0..num_reserved_ports`.
///
/// For PBCH mapping `num_reserved_ports` is always `4` (TS 36.211 §6.6.4); for PDSCH/REG mapping
/// it matches the cell's port count (`1`, `2`, or `4`).
pub const fn is_crs_re(
    pci: u16,
    slot_idx: u8,
    sym_in_slot: u8,
    k: usize,
    num_reserved_ports: u8,
    cp: CyclicPrefix,
) -> bool {
    let mut p = 0u8;
    while p < num_reserved_ports && p < 4 {
        if is_crs_re_for_port(pci, slot_idx, sym_in_slot, k, p, cp) {
            return true;
        }
        p += 1;
    }
    false
}

/// Generates the `2 * n_rb_dl` CRS complex values for the central `n_rb_dl` resource blocks
/// on `(slot_idx, sym_in_slot)`.
///
/// Matches TS 36.211 §6.10.1.2 `m' = m + N_RB_max_DL - N_RB_DL` indexing.
pub fn generate_crs_symbols(
    pci: u16,
    slot_idx: u8,
    sym_in_slot: u8,
    cp: CyclicPrefix,
    n_rb_dl: usize,
    out: &mut [Complex32],
) -> LteResult<()> {
    let needed = 2 * n_rb_dl;
    if n_rb_dl == 0 || n_rb_dl > N_RB_MAX_DL {
        return Err(LteError::InvalidArg);
    }
    if out.len() < needed {
        return Err(LteError::BufferTooSmall);
    }

    let c_init = crs_c_init(pci, slot_idx, sym_in_slot, cp);
    let mut gold = GoldSeq::new(c_init);
    let m_start = N_RB_MAX_DL - n_rb_dl;
    gold.skip(2 * m_start);

    for dst in out[..needed].iter_mut() {
        let c0 = gold.next_bit() as f32;
        let c1 = gold.next_bit() as f32;
        *dst = Complex32::new(INV_SQRT2 * (1.0 - 2.0 * c0), INV_SQRT2 * (1.0 - 2.0 * c1));
    }
    Ok(())
}

/// Channel quality metrics estimated from CRS tones.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct ChannelMetrics {
    /// Linear average reference signal received power `E[|h|^2]` per RE.
    pub rsrp_lin: f32,
    /// Relative RSRP in dB (`10 * log10(rsrp_lin)`).
    pub rsrp_db: f32,
    /// Estimated additive complex noise variance `sigma^2` per RE (in channel-gain units).
    pub noise_var: f32,
    /// Estimated post-CRS SNR in dB (`10 * log10(rsrp_lin / noise_var)`).
    pub snr_db: f32,
}

/// Computes least-squares channel estimates at the `2 * n_rb_dl` CRS subcarriers for `port`
/// on `(slot_idx, sym_in_slot)`, then linearly interpolates across all `n_rb_dl * 12` subcarriers
/// (holding edge estimates flat outside the first/last CRS subcarrier).
#[allow(clippy::too_many_arguments)]
pub fn estimate_symbol_channel_freq(
    rx_sym: &[Complex32],
    pci: u16,
    slot_idx: u8,
    sym_in_slot: u8,
    port: u8,
    cp: CyclicPrefix,
    n_rb_dl: usize,
    out_h_sc: &mut [Complex32],
    out_h_crs: Option<&mut [Complex32]>,
) -> LteResult<()> {
    let v = crs_v_offset(port, slot_idx, sym_in_slot, cp).ok_or(LteError::InvalidArg)?;
    let n_sc = n_rb_dl * N_SC_RB;
    let n_crs = 2 * n_rb_dl;
    if rx_sym.len() < n_sc {
        return Err(LteError::BufferTooShort);
    }
    if out_h_sc.len() < n_sc {
        return Err(LteError::BufferTooSmall);
    }
    if let Some(ref crs_buf) = out_h_crs {
        if crs_buf.len() < n_crs {
            return Err(LteError::BufferTooSmall);
        }
    }

    let c_init = crs_c_init(pci, slot_idx, sym_in_slot, cp);
    let mut gold = GoldSeq::new(c_init);
    gold.skip(2 * (N_RB_MAX_DL - n_rb_dl));

    let k_off = (v + (pci as usize % 6)) % 6;
    let half_sc = n_rb_dl * (N_SC_RB / 2);
    let mut crs_out = out_h_crs;

    // 1. Store raw LS CRS estimates at their subcarrier positions (zero extra stack).
    let mut d_sum = Complex32::ZERO;
    let mut pair_pwr = 0.0f32;
    let mut prev_k = 0usize;
    let mut prev_h = Complex32::ZERO;
    for m in 0..n_crs {
        let c0 = gold.next_bit() as f32;
        let c1 = gold.next_bit() as f32;
        let r = Complex32::new(INV_SQRT2 * (1.0 - 2.0 * c0), INV_SQRT2 * (1.0 - 2.0 * c1));
        let k = 6 * m + k_off;
        // Since |r|^2 == 1, LS estimate is rx * conj(r).
        let h_m = rx_sym[k] * r.conj();
        if let Some(ref mut buf) = crs_out {
            buf[m] = h_m;
        }
        out_h_sc[k] = h_m;
        if m > 0 && !(prev_k < half_sc && k >= half_sc) {
            d_sum += h_m * prev_h.conj();
            pair_pwr += 0.5 * (prev_h.norm_sq() + h_m.norm_sq());
        }
        prev_k = k;
        prev_h = h_m;
    }

    // 2. Estimate the common linear timing-offset phase slope (radians per FFT bin).
    let d_mag = d_sum.norm();
    let theta_bin = if pair_pwr > 1.0e-12 && d_mag > TIMING_SLOPE_COHERENCE_MIN * pair_pwr {
        atan2_f32(d_sum.im, d_sum.re) / 6.0
    } else {
        0.0
    };
    let use_slope = abs_f32(theta_bin) >= 1.0e-3;

    // 3. Interpolate in the derotated frame across exact FFT bin coordinates (DC gap aware),
    //    holding edge estimates flat before restoring the linear timing phase ramp.
    prev_k = 0;
    prev_h = Complex32::ZERO;
    let mut prev_bin = 0i32;
    for m in 0..n_crs {
        let k = 6 * m + k_off;
        let bin = rel_fft_bin(k, half_sc);
        let h_raw = out_h_sc[k];
        let h_m = if use_slope {
            h_raw * Complex32::from_polar(1.0, -theta_bin * (bin as f32))
        } else {
            h_raw
        };

        if m == 0 {
            for dst in out_h_sc.iter_mut().take(k + 1) {
                *dst = h_m;
            }
        } else {
            let span = (bin - prev_bin) as f32;
            let dh = h_m - prev_h;
            for (offset, dst) in out_h_sc[(prev_k + 1)..=k].iter_mut().enumerate() {
                let cur_bin = rel_fft_bin(prev_k + 1 + offset, half_sc);
                let alpha = ((cur_bin - prev_bin) as f32) / span;
                *dst = prev_h + dh.scale(alpha);
            }
        }
        prev_k = k;
        prev_bin = bin;
        prev_h = h_m;
    }

    for dst in &mut out_h_sc[(prev_k + 1)..n_sc] {
        *dst = prev_h;
    }

    if use_slope {
        let (s_step, c_step) = sin_cos_f32(theta_bin);
        let w_step = Complex32::new(c_step, s_step);
        let w_dc_skip = w_step * w_step;
        let mut w = Complex32::from_polar(1.0, theta_bin * (rel_fft_bin(0, half_sc) as f32));
        for (k, dst) in out_h_sc[..n_sc].iter_mut().enumerate() {
            *dst = *dst * w;
            w = if k + 1 == half_sc {
                w * w_dc_skip
            } else {
                w * w_step
            };
        }
    }

    Ok(())
}

/// Estimates the full-slot frequency-and-time interpolated channel `[n_sym][n_sc]` for `port`
/// (`0` or `1`) by computing LS estimates on symbols `0` and `last_crs` (`4` normal / `3` ext)
/// and linearly interpolating (and extrapolating softly as hold for trailing symbols).
pub fn estimate_slot_channel(
    rx_grid: &[Complex32],
    pci: u16,
    slot_idx: u8,
    port: u8,
    cp: CyclicPrefix,
    n_rb_dl: usize,
    out_h_grid: &mut [Complex32],
) -> LteResult<ChannelMetrics> {
    if port > 1 {
        return Err(LteError::Unsupported);
    }
    let n_sc = n_rb_dl * N_SC_RB;
    let n_sym = cp.symbols_per_slot();
    let last_crs = n_sym - 3;
    if rx_grid.len() < n_sym * n_sc {
        return Err(LteError::BufferTooShort);
    }
    if out_h_grid.len() < n_sym * n_sc {
        return Err(LteError::BufferTooSmall);
    }

    // Populate symbol 0 and symbol `last_crs` directly in `out_h_grid`.
    estimate_symbol_channel_freq(
        &rx_grid[0..n_sc],
        pci,
        slot_idx,
        0,
        port,
        cp,
        n_rb_dl,
        &mut out_h_grid[0..n_sc],
        None,
    )?;
    estimate_symbol_channel_freq(
        &rx_grid[last_crs * n_sc..(last_crs + 1) * n_sc],
        pci,
        slot_idx,
        last_crs as u8,
        port,
        cp,
        n_rb_dl,
        &mut out_h_grid[last_crs * n_sc..(last_crs + 1) * n_sc],
        None,
    )?;

    // Linear interpolation across symbols `1..last_crs` and flat hold for `last_crs+1..n_sym`.
    let denom = last_crs as f32;
    for k in 0..n_sc {
        let h0 = out_h_grid[k];
        let h1 = out_h_grid[last_crs * n_sc + k];
        let dh = h1 - h0;
        for l in 1..last_crs {
            out_h_grid[l * n_sc + k] = h0 + dh.scale((l as f32) / denom);
        }
        for l in (last_crs + 1)..n_sym {
            out_h_grid[l * n_sc + k] = h1;
        }
    }

    // Estimate phase-slope-compensated RSRP, noise variance, and SNR across symbols 0 & last_crs.
    let metrics = estimate_crs_metrics_pair(
        &out_h_grid[0..n_sc],
        &out_h_grid[last_crs * n_sc..(last_crs + 1) * n_sc],
        pci,
        slot_idx,
        port,
        cp,
        n_rb_dl,
    );
    Ok(metrics)
}

/// Estimates channel over both slots of a `1.0 ms` subframe (`14` normal / `12` extended symbols)
/// with linear interpolation across slot boundary `slot0.last_crs -> slot1.0`.
pub fn estimate_subframe_channel(
    rx_grid: &[Complex32],
    pci: u16,
    slot0_idx: u8,
    port: u8,
    cp: CyclicPrefix,
    n_rb_dl: usize,
    out_h_grid: &mut [Complex32],
) -> LteResult<ChannelMetrics> {
    let n_sc = n_rb_dl * N_SC_RB;
    let n_sym_slot = cp.symbols_per_slot();
    let slot_elems = n_sym_slot * n_sc;
    if rx_grid.len() < slot_elems * 2 {
        return Err(LteError::BufferTooShort);
    }
    if out_h_grid.len() < slot_elems * 2 {
        return Err(LteError::BufferTooSmall);
    }

    let m0 = estimate_slot_channel(
        &rx_grid[..slot_elems],
        pci,
        slot0_idx,
        port,
        cp,
        n_rb_dl,
        &mut out_h_grid[..slot_elems],
    )?;
    let m1 = estimate_slot_channel(
        &rx_grid[slot_elems..slot_elems * 2],
        pci,
        slot0_idx + 1,
        port,
        cp,
        n_rb_dl,
        &mut out_h_grid[slot_elems..slot_elems * 2],
    )?;

    // Replace flat-hold symbols at the end of slot 0 with linear interpolation to slot 1 sym 0.
    let last_crs = n_sym_slot - 3;
    let span = (n_sym_slot - last_crs) as f32;
    for k in 0..n_sc {
        let h_start = out_h_grid[last_crs * n_sc + k];
        let h_end = out_h_grid[slot_elems + k];
        let dh = h_end - h_start;
        for l in (last_crs + 1)..n_sym_slot {
            out_h_grid[l * n_sc + k] = h_start + dh.scale((l - last_crs) as f32 / span);
        }
    }

    let rsrp_lin = 0.5 * (m0.rsrp_lin + m1.rsrp_lin);
    let noise_var = 0.5 * (m0.noise_var + m1.noise_var);
    Ok(ChannelMetrics {
        rsrp_lin,
        rsrp_db: 10.0 * log10_f32(max_f32(rsrp_lin, 1.0e-9)),
        noise_var,
        snr_db: 10.0 * log10_f32(max_f32(rsrp_lin, 1.0e-9) / max_f32(noise_var, 1.0e-9)),
    })
}
