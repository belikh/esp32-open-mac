//! 3GPP TS 36.211 §7.2 Gold PRBS generator and §6.10.1 Cell-Specific Reference Signals (CRS).
//!
//! Includes LS channel estimation at CRS tones, linear frequency and time interpolation,
//! and RSRP / noise variance / SNR estimation.

use crate::phy::fft::{CyclicPrefix, N_SC_RB};
use crate::phy::math::{log10_f32, max_f32, Complex32, INV_SQRT2};
use crate::{LteError, LteResult};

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
    let mut prev_k = 0usize;
    let mut prev_h = Complex32::ZERO;
    let mut crs_out = out_h_crs;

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

        if m == 0 {
            for dst in out_h_sc.iter_mut().take(k + 1) {
                *dst = h_m;
            }
        } else {
            let span = (k - prev_k) as f32;
            let dh = h_m - prev_h;
            for (step, dst) in out_h_sc[(prev_k + 1)..=k].iter_mut().enumerate() {
                let alpha = (step + 1) as f32 / span;
                *dst = prev_h + dh.scale(alpha);
            }
        }
        prev_k = k;
        prev_h = h_m;
    }

    for dst in &mut out_h_sc[(prev_k + 1)..n_sc] {
        *dst = prev_h;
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

    // Estimate RSRP and noise variance from adjacent CRS tone differences on symbol 0 & last_crs.
    // On smooth channels, `Var(h[m+1] - h[m]) ≈ 2 * noise_var`.
    let mut rsrp_acc = 0.0f32;
    let mut rsrp_cnt = 0usize;
    let mut diff_acc = 0.0f32;
    let mut diff_cnt = 0usize;
    let nid_mod6 = pci as usize % 6;

    for &sym in &[0usize, last_crs] {
        let v = crs_v_offset(port, slot_idx, sym as u8, cp).unwrap_or(0);
        let k_off = (v + nid_mod6) % 6;
        let base = sym * n_sc;
        let mut prev = Complex32::ZERO;
        for m in 0..(2 * n_rb_dl) {
            let h = out_h_grid[base + 6 * m + k_off];
            rsrp_acc += h.norm_sq();
            rsrp_cnt += 1;
            if m > 0 {
                diff_acc += (h - prev).norm_sq();
                diff_cnt += 1;
            }
            prev = h;
        }
    }

    let raw_power = if rsrp_cnt > 0 {
        rsrp_acc / (rsrp_cnt as f32)
    } else {
        0.0
    };
    let noise_var = if diff_cnt > 0 {
        max_f32(0.5 * diff_acc / (diff_cnt as f32), 1.0e-7)
    } else {
        1.0e-7
    };
    let rsrp_lin = max_f32(raw_power - noise_var, max_f32(raw_power * 0.01, 1.0e-9));
    let rsrp_db = 10.0 * log10_f32(rsrp_lin);
    let snr_db = 10.0 * log10_f32(rsrp_lin / noise_var);

    Ok(ChannelMetrics {
        rsrp_lin,
        rsrp_db,
        noise_var,
        snr_db,
    })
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
