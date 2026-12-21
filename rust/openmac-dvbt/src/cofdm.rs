//! Clean-room COFDM modem: radix-2 `2K`/`8K` FFT/IFFT, pilots, CP sync, channel estimation,
//! Gray QAM mapper/demapper, RX-only [`DvbtDemod`], and permit-gated [`DvbtMod`].
//!
//! All FFT and carrier buffers are caller-supplied (`zero` heap allocations, `< 3 KiB` stack).

use crate::band::{Constellation, DvbtMode, DvbtParams, GuardInterval};
use crate::math::{atan2_f32, sin_cos_rad, sqrt_f32, TAU};
#[cfg(any(test, feature = "tx-lab"))]
use crate::TxPermitToken;
use crate::{DvbtError, DvbtResult, IqF32};

/// Boosted pilot amplitude (`4/3`, ETSI EN 300 744 §4.5).
pub const PILOT_BOOST: f32 = 4.0 / 3.0;

/// Reciprocal pilot amplitude (`3/4`) used during channel estimation.
pub const PILOT_INV_BOOST: f32 = 0.75;

/// ETSI EN 300 744 Table 7 continual pilot carrier indices for `2K` mode (`45` carriers).
pub const CONTINUAL_PILOTS_2K: [u16; 45] = [
    0, 48, 54, 87, 141, 156, 192, 201, 255, 279, 282, 333, 432, 450, 483, 525, 531, 618, 636, 714,
    759, 765, 780, 804, 873, 888, 918, 939, 942, 969, 984, 1050, 1101, 1107, 1110, 1137, 1140,
    1146, 1206, 1269, 1323, 1377, 1491, 1683, 1704,
];

/// ETSI EN 300 744 Table 8 TPS carrier indices for `2K` mode (`17` carriers).
pub const TPS_CARRIERS_2K: [u16; 17] = [
    34, 50, 209, 346, 413, 569, 595, 688, 790, 901, 1073, 1219, 1262, 1286, 1469, 1594, 1687,
];

const fn build_continual_pilots_8k() -> [u16; 177] {
    let mut out = [0u16; 177];
    let mut w = 0usize;
    let mut m = 0usize;
    while m < 4 {
        let shift = (m * 1704) as u16;
        let start = if m == 0 { 0 } else { 1 };
        let mut i = start;
        while i < CONTINUAL_PILOTS_2K.len() {
            out[w] = CONTINUAL_PILOTS_2K[i] + shift;
            w += 1;
            i += 1;
        }
        m += 1;
    }
    out
}

const fn build_tps_carriers_8k() -> [u16; 68] {
    let mut out = [0u16; 68];
    let mut m = 0usize;
    while m < 4 {
        let shift = (m * 1704) as u16;
        let mut i = 0usize;
        while i < TPS_CARRIERS_2K.len() {
            out[m * 17 + i] = TPS_CARRIERS_2K[i] + shift;
            i += 1;
        }
        m += 1;
    }
    out
}

/// ETSI EN 300 744 Table 7 continual pilot carrier indices for `8K` mode (`177` carriers).
pub const CONTINUAL_PILOTS_8K: [u16; 177] = build_continual_pilots_8k();

/// ETSI EN 300 744 Table 8 TPS carrier indices for `8K` mode (`68` carriers).
pub const TPS_CARRIERS_8K: [u16; 68] = build_tps_carriers_8k();

/// Return the sorted continual-pilot index table for `mode`.
#[inline]
pub fn continual_pilots(mode: DvbtMode) -> &'static [u16] {
    match mode {
        DvbtMode::Mode2k => &CONTINUAL_PILOTS_2K,
        DvbtMode::Mode8k => &CONTINUAL_PILOTS_8K,
    }
}

/// Return the sorted TPS carrier index table for `mode`.
#[inline]
pub fn tps_carriers(mode: DvbtMode) -> &'static [u16] {
    match mode {
        DvbtMode::Mode2k => &TPS_CARRIERS_2K,
        DvbtMode::Mode8k => &TPS_CARRIERS_8K,
    }
}

#[inline]
fn contains_sorted(table: &[u16], value: u16) -> bool {
    let mut lo = 0usize;
    let mut hi = table.len();
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        let v = table[mid];
        if v == value {
            return true;
        } else if v < value {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }
    false
}

/// True if active carrier `k` is a continual pilot.
#[inline]
pub fn is_continual_pilot(mode: DvbtMode, k: usize) -> bool {
    contains_sorted(continual_pilots(mode), k as u16)
}

/// True if active carrier `k` is a scattered pilot on OFDM symbol `sym_idx`.
#[inline]
pub const fn is_scattered_pilot(sym_idx: usize, k: usize) -> bool {
    (k % 12) == (3 * (sym_idx & 3))
}

/// True if active carrier `k` is either a continual or scattered pilot on symbol `sym_idx`.
#[inline]
pub fn is_pilot(mode: DvbtMode, sym_idx: usize, k: usize) -> bool {
    is_scattered_pilot(sym_idx, k) || is_continual_pilot(mode, k)
}

/// True if active carrier `k` is a TPS carrier.
#[inline]
pub fn is_tps_carrier(mode: DvbtMode, k: usize) -> bool {
    contains_sorted(tps_carriers(mode), k as u16)
}

/// Conjugate a single sample to convert ESP32-S3 spectral-inverted `I - jQ` into `I + jQ`.
#[inline]
pub const fn invert_q(sample: IqF32) -> IqF32 {
    IqF32 { i: sample.i, q: -sample.q }
}

/// Conjugate an entire buffer in place to convert ESP32-S3 `I - jQ` into standard `I + jQ`.
pub fn invert_q_slice(samples: &mut [IqF32]) {
    for s in samples.iter_mut() {
        s.q = -s.q;
    }
}

/// Map active carrier index `k` (`0..=K_max`) to FFT bin index (`0..N_fft`).
#[inline]
pub const fn carrier_to_fft_bin(mode: DvbtMode, k: usize) -> usize {
    let k_center = mode.k_center();
    if k >= k_center {
        k - k_center
    } else {
        mode.fft_len() - (k_center - k)
    }
}

/// ETSI EN 300 744 §4.5.2 pilot PRBS (`x^11 + x^2 + 1`, initialised to `0x7FF` at `k = 0`).
#[derive(Debug, Clone, Copy)]
pub struct PilotPrbs {
    state: u16,
}

impl Default for PilotPrbs {
    fn default() -> Self {
        Self::new()
    }
}

impl PilotPrbs {
    /// Initialise the 11-bit LFSR to all ones (`0x7FF`).
    #[inline]
    pub const fn new() -> Self {
        Self { state: 0x7FF }
    }

    /// Return `w_k` (`0` or `1`) and advance to carrier `k + 1`.
    #[inline]
    pub fn next_bit(&mut self) -> u8 {
        let out = (self.state & 1) as u8;
        let fb = ((self.state ^ (self.state >> 2)) & 1) as u16;
        self.state = (self.state >> 1) | (fb << 10);
        out
    }

    /// Return boosted pilot value (`+4/3` for `w_k = 0`, `-4/3` for `w_k = 1`).
    #[inline]
    pub fn next_pilot_amp(&mut self) -> f32 {
        if self.next_bit() == 0 {
            PILOT_BOOST
        } else {
            -PILOT_BOOST
        }
    }
}

/// Clean-room iterative radix-2 decimation-in-time FFT / IFFT (zero heap, `< 128 B` stack).
///
/// Supports any power-of-two slice length `>= 2` (including `2048` for 2K and `8192` for 8K).
/// Inverse FFT (`inverse = true`) applies `1 / N` scaling so `fft(ifft(x)) == x`.
pub fn fft_radix2(buf: &mut [IqF32], inverse: bool) -> DvbtResult<()> {
    let n = buf.len();
    if n < 2 || !n.is_power_of_two() {
        return Err(DvbtError::InvalidArg);
    }

    // Bit-reversal permutation in place.
    let mut j = 0usize;
    let mut i = 1usize;
    while i < n {
        let mut bit = n >> 1;
        while (j & bit) != 0 {
            j ^= bit;
            bit >>= 1;
        }
        j ^= bit;
        if i < j {
            buf.swap(i, j);
        }
        i += 1;
    }

    // Iterative Cooley-Tukey butterfly stages.
    let sign = if inverse { 1.0f32 } else { -1.0f32 };
    let mut len = 2usize;
    while len <= n {
        let half = len >> 1;
        let angle_step = sign * TAU / (len as f32);
        let (ws, wc) = sin_cos_rad(angle_step);
        let w_step = IqF32::new(wc, ws);

        let mut start = 0usize;
        while start < n {
            let mut w = IqF32::new(1.0, 0.0);
            let mut k = 0usize;
            while k < half {
                if (k & 31) == 0 && k > 0 {
                    let (ks, kc) = sin_cos_rad(angle_step * (k as f32));
                    w = IqF32::new(kc, ks);
                }
                let a = buf[start + k];
                let b = buf[start + k + half].mul(w);
                buf[start + k] = a.add(b);
                buf[start + k + half] = a.sub(b);
                w = w.mul(w_step);
                k += 1;
            }
            start += len;
        }
        len <<= 1;
    }

    if inverse {
        let inv_n = 1.0 / (n as f32);
        for s in buf.iter_mut() {
            s.i *= inv_n;
            s.q *= inv_n;
        }
    }
    Ok(())
}

/// Output of the cyclic-prefix timing & fractional CFO synchroniser.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct CpSyncResult {
    /// Sample offset where the cyclic prefix of the detected OFDM symbol starts.
    pub symbol_start: usize,
    /// Estimated fractional carrier frequency offset in radians per sample.
    pub cfo_rad_per_sample: f32,
    /// Normalised correlation metric in `[0.0, 1.0]`.
    pub metric: f32,
}

impl CpSyncResult {
    /// Convert estimated CFO into Hz for the supplied baseband sampling rate.
    #[inline]
    pub fn cfo_hz(&self, sample_rate_hz: f32) -> f32 {
        self.cfo_rad_per_sample * sample_rate_hz / TAU
    }
}

/// Cyclic-prefix correlation symbol boundary and fractional CFO synchroniser.
///
/// Accumulates correlation over `num_symbols` consecutive symbol periods for strong noise
/// immunity across both `2K` and `8K` modes with zero extra memory.
pub fn sync_cyclic_prefix(
    mode: DvbtMode,
    gi: GuardInterval,
    samples: &[IqF32],
    num_symbols: usize,
) -> DvbtResult<CpSyncResult> {
    let n_fft = mode.fft_len();
    let n_cp = mode.cp_len(gi);
    let sym_len = n_fft + n_cp;
    if num_symbols == 0 {
        return Err(DvbtError::InvalidArg);
    }
    let span = num_symbols * sym_len;
    if samples.len() < span {
        return Err(DvbtError::InvalidArg);
    }
    let search_len = (samples.len() - span + 1).min(sym_len);

    let mut best_d = 0usize;
    let mut best_metric = -1.0f32;
    let mut best_p = IqF32::ZERO;

    let mut d = 0usize;
    while d < search_len {
        let mut p = IqF32::ZERO;
        let mut ea = 0.0f32;
        let mut eb = 0.0f32;
        let mut s = 0usize;
        while s < num_symbols {
            let base = d + s * sym_len;
            let mut n = 0usize;
            while n < n_cp {
                let a = samples[base + n];
                let b = samples[base + n + n_fft];
                // conj(a) * b = (a.i*b.i + a.q*b.q) + j*(a.i*b.q - a.q*b.i)
                p.i += a.i * b.i + a.q * b.q;
                p.q += a.i * b.q - a.q * b.i;
                ea += a.norm_sq();
                eb += b.norm_sq();
                n += 1;
            }
            s += 1;
        }
        let denom = sqrt_f32(ea * eb);
        if denom > 1e-12 {
            let metric = sqrt_f32(p.norm_sq()) / denom;
            if metric > best_metric {
                best_metric = metric;
                best_d = d;
                best_p = p;
            }
        }
        d += 1;
    }

    if best_metric <= 0.05 {
        return Err(DvbtError::SyncNotFound);
    }

    let cfo_rad_per_sample = atan2_f32(best_p.q, best_p.i) / (n_fft as f32);
    Ok(CpSyncResult {
        symbol_start: best_d,
        cfo_rad_per_sample,
        metric: best_metric,
    })
}

/// Apply CFO frequency derotation `exp(-j * cfo_rad_per_sample * n)` in place.
pub fn derotate_cfo(samples: &mut [IqF32], cfo_rad_per_sample: f32, start_phase_rad: f32) {
    let mut n = 0usize;
    while n < samples.len() {
        let angle = -(start_phase_rad + cfo_rad_per_sample * (n as f32));
        let (s, c) = sin_cos_rad(angle);
        samples[n] = samples[n].mul(IqF32::new(c, s));
        n += 1;
    }
}

/// Pilot-based channel estimator with linear frequency interpolation.
pub struct PilotEstimator;

impl PilotEstimator {
    /// Detect the scattered-pilot symbol phase (`sym_mod4` in `0..=3`) blindly from FFT bins.
    ///
    /// Computes normalised adjacent-pilot phase coherence across all 4 candidate phases.
    pub fn detect_sym_mod4(mode: DvbtMode, freq_bins: &[IqF32]) -> DvbtResult<(u8, f32)> {
        if freq_bins.len() != mode.fft_len() {
            return Err(DvbtError::InvalidArg);
        }
        let k_max = mode.k_max();
        let mut best_phase = 0u8;
        let mut best_score = -1.0f32;

        let mut phase = 0u8;
        while phase < 4 {
            let mut prbs = PilotPrbs::new();
            let mut prev_h = IqF32::ZERO;
            let mut has_prev = false;
            let mut coh = IqF32::ZERO;
            let mut power = 0.0f32;
            let mut k = 0usize;
            while k <= k_max {
                let amp = prbs.next_pilot_amp();
                if is_scattered_pilot(phase as usize, k) {
                    let sign = if amp >= 0.0 { 1.0 } else { -1.0 };
                    let y = freq_bins[carrier_to_fft_bin(mode, k)];
                    let h = y.scale(sign * PILOT_INV_BOOST);
                    power += h.norm_sq();
                    if has_prev {
                        coh = coh.add(prev_h.conj().mul(h));
                    }
                    prev_h = h;
                    has_prev = true;
                }
                k += 1;
            }
            let score = if power > 1e-12 { sqrt_f32(coh.norm_sq()) / power } else { 0.0 };
            if score > best_score {
                best_score = score;
                best_phase = phase;
            }
            phase += 1;
        }
        if best_score < 0.1 {
            return Err(DvbtError::PilotSyncLost);
        }
        Ok((best_phase, best_score))
    }

    /// Estimate the channel frequency response across all active carriers `0..=K_max`
    /// using both continual and scattered pilots, linearly interpolating between pilots.
    pub fn estimate_symbol(
        mode: DvbtMode,
        sym_idx: usize,
        freq_bins: &[IqF32],
        chan_est: &mut [IqF32],
    ) -> DvbtResult<()> {
        let active = mode.active_carriers();
        if freq_bins.len() != mode.fft_len() || chan_est.len() != active {
            return Err(DvbtError::InvalidArg);
        }
        let k_max = mode.k_max();
        let mut prbs = PilotPrbs::new();
        let mut prev_k = 0usize;
        let mut prev_h = IqF32::ZERO;
        let mut have_prev = false;

        let mut k = 0usize;
        while k <= k_max {
            let amp = prbs.next_pilot_amp();
            if is_pilot(mode, sym_idx, k) {
                let sign = if amp >= 0.0 { 1.0 } else { -1.0 };
                let y = freq_bins[carrier_to_fft_bin(mode, k)];
                let h = y.scale(sign * PILOT_INV_BOOST);
                chan_est[k] = h;
                if have_prev && k > prev_k + 1 {
                    let span = (k - prev_k) as f32;
                    let di = (h.i - prev_h.i) / span;
                    let dq = (h.q - prev_h.q) / span;
                    let mut m = prev_k + 1;
                    while m < k {
                        let step = (m - prev_k) as f32;
                        chan_est[m] = IqF32::new(prev_h.i + di * step, prev_h.q + dq * step);
                        m += 1;
                    }
                }
                prev_k = k;
                prev_h = h;
                have_prev = true;
            }
            k += 1;
        }
        Ok(())
    }
}

/// Map `v` bits (`0`/`1`) into one normalised ETSI EN 300 744 §4.3.5 Gray constellation point.
///
/// Returns `Err(DvbtError::InvalidArg)` if `bits.len() < constellation.bits_per_symbol()`.
#[cfg(any(test, feature = "tx-lab"))]
pub fn qam_map(constellation: Constellation, bits: &[u8]) -> DvbtResult<IqF32> {
    if bits.len() < constellation.bits_per_symbol() {
        return Err(DvbtError::InvalidArg);
    }
    let c = constellation.norm_factor();
    Ok(match constellation {
        Constellation::Qpsk => {
            let re = if (bits[0] & 1) == 0 { 1.0 } else { -1.0 };
            let im = if (bits[1] & 1) == 0 { 1.0 } else { -1.0 };
            IqF32::new(re * c, im * c)
        }
        Constellation::Qam16 => {
            let re = map_pam4(bits[0] & 1, bits[2] & 1);
            let im = map_pam4(bits[1] & 1, bits[3] & 1);
            IqF32::new(re * c, im * c)
        }
        Constellation::Qam64 => {
            let re = map_pam8(bits[0] & 1, bits[2] & 1, bits[4] & 1);
            let im = map_pam8(bits[1] & 1, bits[3] & 1, bits[5] & 1);
            IqF32::new(re * c, im * c)
        }
    })
}

#[cfg(any(test, feature = "tx-lab"))]
#[inline]
const fn map_pam4(b0: u8, b1: u8) -> f32 {
    match (b0, b1) {
        (0, 0) => 3.0,
        (0, 1) => 1.0,
        (1, 1) => -1.0,
        _ => -3.0,
    }
}

#[cfg(any(test, feature = "tx-lab"))]
#[inline]
const fn map_pam8(b0: u8, b1: u8, b2: u8) -> f32 {
    match (b0, b1, b2) {
        (0, 0, 0) => 7.0,
        (0, 0, 1) => 5.0,
        (0, 1, 1) => 3.0,
        (0, 1, 0) => 1.0,
        (1, 1, 0) => -1.0,
        (1, 1, 1) => -3.0,
        (1, 0, 1) => -5.0,
        _ => -7.0,
    }
}

/// Division-free max-log soft LLR demapper for `QPSK`, `16-QAM`, and `64-QAM`.
///
/// Outputs `v` LLRs ordered `(y_0, ..., y_{v-1})` with positive = bit `0`, negative = bit `1`,
/// naturally weighted by `|H|^2` so deep spectral nulls yield near-zero erasure LLRs.
/// Returns `Err(DvbtError::InvalidArg)` if `out.len() < constellation.bits_per_symbol()`.
pub fn demap_carrier_llrs(
    constellation: Constellation,
    y: IqF32,
    h: IqF32,
    out: &mut [f32],
) -> DvbtResult<()> {
    if out.len() < constellation.bits_per_symbol() {
        return Err(DvbtError::InvalidArg);
    }
    let c = constellation.norm_factor();
    let c2 = c * c;
    let h_sq = h.norm_sq();
    let y_rot = y.mul(h.conj());
    let hc2 = h_sq * c2;
    let two_c = 2.0 * c;

    match constellation {
        Constellation::Qpsk => {
            // For levels {+1, -1}: d(1) - d(0) = 4 * c * y_rot_axis.
            out[0] = 4.0 * c * y_rot.i;
            out[1] = 4.0 * c * y_rot.q;
        }
        Constellation::Qam16 => {
            let (r0, r1) = pam4_llrs(y_rot.i, two_c, hc2);
            let (i0, i1) = pam4_llrs(y_rot.q, two_c, hc2);
            out[0] = r0;
            out[1] = i0;
            out[2] = r1;
            out[3] = i1;
        }
        Constellation::Qam64 => {
            let (r0, r1, r2) = pam8_llrs(y_rot.i, two_c, hc2);
            let (i0, i1, i2) = pam8_llrs(y_rot.q, two_c, hc2);
            out[0] = r0;
            out[1] = i0;
            out[2] = r1;
            out[3] = i1;
            out[4] = r2;
            out[5] = i2;
        }
    }
    Ok(())
}

#[inline]
fn pam4_llrs(y_rot: f32, two_c: f32, hc2: f32) -> (f32, f32) {
    // Metric m(s) = hc2 * s^2 - two_c * y_rot * s (lower is closer).
    const LEVELS: [(f32, u8, u8); 4] = [
        (3.0, 0, 0),
        (1.0, 0, 1),
        (-1.0, 1, 1),
        (-3.0, 1, 0),
    ];
    let mut min0 = [f32::MAX; 2];
    let mut min1 = [f32::MAX; 2];
    for &(s, b0, b1) in &LEVELS {
        let m = hc2 * (s * s) - two_c * y_rot * s;
        if b0 == 0 {
            if m < min0[0] { min0[0] = m; }
        } else if m < min1[0] {
            min1[0] = m;
        }
        if b1 == 0 {
            if m < min0[1] { min0[1] = m; }
        } else if m < min1[1] {
            min1[1] = m;
        }
    }
    (min1[0] - min0[0], min1[1] - min0[1])
}

#[inline]
fn pam8_llrs(y_rot: f32, two_c: f32, hc2: f32) -> (f32, f32, f32) {
    const LEVELS: [(f32, u8, u8, u8); 8] = [
        (7.0, 0, 0, 0),
        (5.0, 0, 0, 1),
        (3.0, 0, 1, 1),
        (1.0, 0, 1, 0),
        (-1.0, 1, 1, 0),
        (-3.0, 1, 1, 1),
        (-5.0, 1, 0, 1),
        (-7.0, 1, 0, 0),
    ];
    let mut min0 = [f32::MAX; 3];
    let mut min1 = [f32::MAX; 3];
    for &(s, b0, b1, b2) in &LEVELS {
        let m = hc2 * (s * s) - two_c * y_rot * s;
        if b0 == 0 {
            if m < min0[0] { min0[0] = m; }
        } else if m < min1[0] {
            min1[0] = m;
        }
        if b1 == 0 {
            if m < min0[1] { min0[1] = m; }
        } else if m < min1[1] {
            min1[1] = m;
        }
        if b2 == 0 {
            if m < min0[2] { min0[2] = m; }
        } else if m < min1[2] {
            min1[2] = m;
        }
    }
    (min1[0] - min0[0], min1[1] - min0[1], min1[2] - min0[2])
}

/// Receive-only COFDM demodulator (default build).
///
/// Uses caller-supplied buffers for FFT, channel estimation, and LLR output so it operates
/// in `#![no_std]` with zero heap allocation and minimal stack depth.
#[derive(Debug, Clone, Copy)]
pub struct DvbtDemod {
    pub params: DvbtParams,
}

impl DvbtDemod {
    /// Create an RX-only demodulator configured for `params`.
    #[inline]
    pub const fn new(params: DvbtParams) -> Self {
        Self { params }
    }

    /// Synchronise symbol boundary and fractional CFO using cyclic-prefix correlation.
    #[inline]
    pub fn sync_cp(&self, samples: &[IqF32], num_symbols: usize) -> DvbtResult<CpSyncResult> {
        sync_cyclic_prefix(self.params.mode, self.params.guard_interval, samples, num_symbols)
    }

    /// Demodulate one GI-stripped useful OFDM symbol (`N_fft` samples) into raw carrier-order
    /// soft LLRs (`data_carriers * v`) and extracted TPS carrier symbols (`17` or `68`).
    ///
    /// Caller should follow with [`crate::interleave::symbol_deinterleave_llrs`] and
    /// [`crate::interleave::bit_deinterleave_llrs`] before feeding [`crate::viterbi::ViterbiDecoder`].
    pub fn demod_useful_symbol(
        &self,
        useful_samples: &[IqF32],
        sym_idx: usize,
        fft_scratch: &mut [IqF32],
        chan_est: &mut [IqF32],
        raw_llrs: &mut [f32],
        tps_out: &mut [IqF32],
    ) -> DvbtResult<()> {
        let mode = self.params.mode;
        let n_fft = mode.fft_len();
        let active = mode.active_carriers();
        let v = self.params.constellation.bits_per_symbol();
        let n_data = mode.data_carriers();
        let n_tps = mode.tps_carriers();

        if useful_samples.len() != n_fft
            || fft_scratch.len() != n_fft
            || chan_est.len() != active
            || raw_llrs.len() != n_data * v
            || tps_out.len() != n_tps
        {
            return Err(DvbtError::InvalidArg);
        }

        fft_scratch.copy_from_slice(useful_samples);
        fft_radix2(fft_scratch, false)?;
        // Unitary `1 / sqrt(N_fft)` scaling matches `DvbtMod::modulate_symbol` so channel
        // estimates `H[k]` stay unit-scale across 2K and 8K modes.
        let inv_sqrt_n = 1.0 / sqrt_f32(n_fft as f32);
        for bin in fft_scratch.iter_mut() {
            bin.i *= inv_sqrt_n;
            bin.q *= inv_sqrt_n;
        }
        PilotEstimator::estimate_symbol(mode, sym_idx, fft_scratch, chan_est)?;

        let k_max = mode.k_max();
        let mut data_i = 0usize;
        let mut tps_i = 0usize;
        let mut k = 0usize;
        while k <= k_max {
            let bin = carrier_to_fft_bin(mode, k);
            if is_tps_carrier(mode, k) {
                tps_out[tps_i] = fft_scratch[bin];
                tps_i += 1;
            } else if !is_pilot(mode, sym_idx, k) {
                let off = data_i * v;
                demap_carrier_llrs(
                    self.params.constellation,
                    fft_scratch[bin],
                    chan_est[k],
                    &mut raw_llrs[off..off + v],
                )?;
                data_i += 1;
            }
            k += 1;
        }
        Ok(())
    }

    /// Convenience wrapper that strips the cyclic prefix from a full symbol (`N_cp + N_fft`).
    pub fn demod_symbol_with_cp(
        &self,
        symbol_with_cp: &[IqF32],
        sym_idx: usize,
        fft_scratch: &mut [IqF32],
        chan_est: &mut [IqF32],
        raw_llrs: &mut [f32],
        tps_out: &mut [IqF32],
    ) -> DvbtResult<()> {
        let mode = self.params.mode;
        let cp = mode.cp_len(self.params.guard_interval);
        let n_fft = mode.fft_len();
        if symbol_with_cp.len() != cp + n_fft {
            return Err(DvbtError::InvalidArg);
        }
        self.demod_useful_symbol(
            &symbol_with_cp[cp..cp + n_fft],
            sym_idx,
            fft_scratch,
            chan_est,
            raw_llrs,
            tps_out,
        )
    }
}

/// Permit-gated COFDM modulator compiled only under `#[cfg(any(test, feature = "tx-lab"))]`.
#[cfg(any(test, feature = "tx-lab"))]
pub struct DvbtMod {
    pub params: DvbtParams,
    _permit: TxPermitToken,
}

#[cfg(any(test, feature = "tx-lab"))]
impl DvbtMod {
    /// Construct a lab/loopback modulator. Requires a [`TxPermitToken`].
    #[inline]
    pub const fn new(params: DvbtParams, permit: TxPermitToken) -> Self {
        Self { params, _permit: permit }
    }

    /// Modulate one OFDM symbol from already symbol-interleaved data carriers (`data_syms`),
    /// scalar `tps_dbpsk_val` (`+1.0` or `-1.0`), and pilots into `out_time` (`N_cp + N_fft`).
    ///
    /// Note: per ETSI EN 300 744 §4.6.3, `tps_dbpsk_val` is multiplied by the PRBS sign
    /// (`+1` if `w_k == 0`, `-1` if `w_k == 1`) on each TPS carrier `k`.
    pub fn modulate_symbol(
        &self,
        sym_idx: usize,
        data_syms: &[IqF32],
        tps_dbpsk_val: f32,
        fft_scratch: &mut [IqF32],
        out_time: &mut [IqF32],
    ) -> DvbtResult<()> {
        let mode = self.params.mode;
        let n_fft = mode.fft_len();
        let cp = mode.cp_len(self.params.guard_interval);
        if data_syms.len() != mode.data_carriers()
            || fft_scratch.len() != n_fft
            || out_time.len() != cp + n_fft
        {
            return Err(DvbtError::InvalidArg);
        }

        fft_scratch.fill(IqF32::ZERO);
        let mut prbs = PilotPrbs::new();
        let k_max = mode.k_max();
        let mut data_i = 0usize;
        let mut k = 0usize;
        while k <= k_max {
            let amp = prbs.next_pilot_amp();
            let bin = carrier_to_fft_bin(mode, k);
            if is_pilot(mode, sym_idx, k) {
                fft_scratch[bin] = IqF32::new(amp, 0.0);
            } else if is_tps_carrier(mode, k) {
                let sign = if amp >= 0.0 { 1.0 } else { -1.0 };
                fft_scratch[bin] = IqF32::new(sign * tps_dbpsk_val, 0.0);
            } else {
                fft_scratch[bin] = data_syms[data_i];
                data_i += 1;
            }
            k += 1;
        }

        fft_radix2(fft_scratch, true)?;
        // Convert `1 / N_fft` IFFT scaling into unitary `1 / sqrt(N_fft)` scaling so TX
        // time-domain symbols have ~unit RMS independent of 2K/8K FFT size.
        let sqrt_n = sqrt_f32(n_fft as f32);
        for s in fft_scratch.iter_mut() {
            s.i *= sqrt_n;
            s.q *= sqrt_n;
        }
        // Prepend cyclic prefix.
        out_time[..cp].copy_from_slice(&fft_scratch[n_fft - cp..n_fft]);
        out_time[cp..cp + n_fft].copy_from_slice(fft_scratch);
        Ok(())
    }
}

/// Convert floating-point COFDM samples into 10-bit signed DAC pairs (`-511..=511`) with
/// RMS normalisation and radial crest-factor peak limiting (preserving carrier phase).
///
/// Scales the input block so its RMS approaches `target_rms` (clamped to `0.0..=511.0`,
/// typically ~`120.0`–`180.0` for 10–12 dB OFDM PAPR headroom) and radially soft-limits
/// occasional peaks whose magnitude exceeds `511.0`. Returns the number of samples written.
pub fn scale_to_iq16_dac10(samples: &[IqF32], out_iq: &mut [[i16; 2]], target_rms: f32) -> usize {
    const DAC_MAX: f32 = 511.0;
    let n = samples.len().min(out_iq.len());
    if n == 0 || !target_rms.is_finite() || target_rms <= 0.0 {
        return 0;
    }
    let clamped_target = if target_rms > DAC_MAX { DAC_MAX } else { target_rms };

    let mut sum_sq = 0.0f32;
    let mut i = 0usize;
    while i < n {
        sum_sq += samples[i].norm_sq();
        i += 1;
    }
    let rms = sqrt_f32(sum_sq / (n as f32));
    if rms <= 1e-12 || !rms.is_finite() {
        let mut k = 0usize;
        while k < n {
            out_iq[k] = [0, 0];
            k += 1;
        }
        return n;
    }

    let gain = clamped_target / rms;
    let mut k = 0usize;
    while k < n {
        let mut re = samples[k].i * gain;
        let mut im = samples[k].q * gain;
        let mag_sq = re * re + im * im;
        if mag_sq > DAC_MAX * DAC_MAX {
            let scale = DAC_MAX / sqrt_f32(mag_sq);
            re *= scale;
            im *= scale;
        }
        let qi = round_clamp_dac10(re);
        let qq = round_clamp_dac10(im);
        out_iq[k] = [qi, qq];
        k += 1;
    }
    n
}

#[inline]
fn round_clamp_dac10(v: f32) -> i16 {
    if v >= 511.0 {
        511
    } else if v <= -511.0 {
        -511
    } else if v >= 0.0 {
        (v + 0.5) as i16
    } else {
        (v - 0.5) as i16
    }
}
