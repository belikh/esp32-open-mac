//! Clean-room, 100% receive-only passive LTE cell searcher for ESP32-S3.
//!
//! Operates in pure `core` (`#![no_std]` compatible) with zero heap allocation:
//! - Accepts direct 1.92 MS/s complex [`IqSample`] captures or raw 16 MS/s
//!   dump-engine bursts resampled via a 3-phase, 25-tap Hann-sinc FIR (`3:25`).
//! - Performs DC-removed, energy-normalised quarter-symbol and split-half PSS
//!   correlation across `N_ID^(2) = 0..=2` with coarse frequency hypotheses
//!   (`-32 kHz`, `0`, `+32 kHz`) covering crystal CFO beyond `±50 kHz`.
//! - Refines fractional CFO in Hz using quarter-symbol (`±30 kHz` unambiguous)
//!   followed by dual split-half (`±15 kHz` unambiguous) phase-difference steps.
//! - Derotates and extracts the 62 active subcarriers for both PSS and SSS via
//!   exact 1.92 MS/s DFT, applies PSS-aided MRC channel equalisation, and
//!   evaluates all `168 × 2 = 336` `(N_ID^(1), subframe)` SSS hypotheses for
//!   both FDD (1 symbol spacing = 137 samples) and TDD (3 symbols = 412 samples).
//!
//! Contains zero transmit code.

#![allow(dead_code)]

use crate::lte_tables::{
    band_for_freq_mhz, sin_cos_q15, C_TILDE, FDD_SSS_TO_PSS_OFFSET, NID1_COUNT, NID2_COUNT,
    PSS_FFT_LEN, PSS_FREQ_Q15, PSS_SUBCARRIERS, PSS_TD_ENERGY, PSS_TD_Q15,
    SAMPLE_RATE_1P92M_HZ, SSS_HALF_LEN, SSS_M0_M1, S_TILDE, TDD_SSS_TO_PSS_OFFSET, Z_TILDE,
};
pub use crate::lte_tables::{LteBand, LteDuplex};
use crate::{IqSample, SdrError, SdrRate};

/// Minimum 1.92 MS/s buffer length required to hold an FDD SSS + PSS pair (`137 + 128`).
pub const MIN_SCAN_SAMPLES_1P92M: usize = FDD_SSS_TO_PSS_OFFSET + PSS_FFT_LEN;
/// Full-scale amplitude squared for 10-bit signed `IqSample` (`512^2`).
const FULL_SCALE_SQ: u64 = 512 * 512;
/// Maximum number of non-maximum-suppressed PSS candidates forwarded to SSS.
const MAX_PSS_CANDIDATES: usize = 8;
/// Minimum sample separation between distinct PSS candidate peaks.
const PEAK_SUPPRESS_RADIUS: usize = 16;
/// Coarse CFO bin offsets (Hz) covering `±54 kHz` with `<= 18 kHz` residual (default 3-bin grid).
const COARSE_CFO_BINS_HZ: [i32; 3] = [-32_000, 0, 32_000];
/// Dense 13-bin coarse CFO grid (`8 kHz` spacing, `±4.0 kHz` max midpoint residual, covering
/// `±52 kHz`, per TDD `R5` specification).
pub const COARSE_CFO_BINS_13_HZ: [i32; 13] = [
    -48_000, -40_000, -32_000, -24_000, -16_000, -8_000, 0, 8_000, 16_000, 24_000, 32_000, 40_000,
    48_000,
];
/// Maximum refined CFO clamp (Hz).
const MAX_REFINED_CFO_HZ: i32 = 60_000;

/// 3-phase, 25-tap Hann-windowed sinc anti-aliasing FIR (`fc = 0.055 * Fs`, Q15).
///
/// Exact phase shifts are `0`, `1/3`, and `2/3` input samples for `16 MS/s -> 1.92 MS/s`
/// (`3:25` rational resampling). Each row sums to exactly `32_768`.
const DECIM_TAPS: usize = 25;
const DECIM_HALF: isize = 12;
const DECIM_3PHASE_Q15: [[i16; DECIM_TAPS]; 3] = [
    [
        -11, -35, -42, 8, 161, 449, 885, 1447, 2082, 2712, 3249, 3610, 3738, 3610, 3249, 2712,
        2082, 1447, 885, 449, 161, 8, -42, -35, -11,
    ],
    [
        -5, -27, -44, -18, 96, 337, 724, 1248, 1867, 2508, 3086, 3513, 3723, 3680, 3392, 2906,
        2297, 1654, 1060, 578, 241, 46, -34, -41, -19,
    ],
    [
        -1, -19, -41, -34, 46, 241, 578, 1060, 1654, 2297, 2906, 3392, 3678, 3722, 3513, 3086,
        2508, 1866, 1248, 724, 337, 96, -18, -44, -27,
    ],
];

/// Passive LTE cell observation produced by the PSS/SSS scanner.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LteCellObservation {
    /// Tuned downlink centre frequency in MHz.
    pub rf_mhz: u32,
    /// Matched E-UTRA band when `rf_mhz` falls inside an ESP32-S3 reachable band.
    pub band: Option<LteBand>,
    /// Physical-layer cell identity (`3 * nid1 + nid2`, `0..=503`).
    pub pci: u16,
    /// Cell-identity group (`0..=167`).
    pub nid1: u8,
    /// Sector identity (`0..=2`).
    pub nid2: u8,
    /// Detected LTE subframe (`0` or `5`).
    pub subframe: u8,
    /// Duplex hint inferred from PSS/SSS symbol separation.
    pub duplex: LteDuplex,
    /// Estimated PSS in-band SNR in tenths of a dB (e.g. `125` = `12.5 dB`).
    pub snr_db_x10: i16,
    /// Burst RMS power relative to 10-bit full scale in tenths of a dBFS.
    pub power_db_x10: i16,
    /// Estimated carrier frequency offset (`f_RF - f_LO`) in Hz.
    pub cfo_hz: i32,
    /// Estimated local crystal frequency error in ppb (`-cfo_hz * 1e9 / rf_hz`).
    pub xtal_ppb: i32,
    /// Index of the detected PSS useful-symbol start in the caller's input slice.
    pub pss_sample_idx: usize,
    /// CPU cycle counter (`ccount`) corresponding to sample index `0` of the input burst.
    pub ccount_anchor: u32,
    /// Normalised coherent PSS correlation score (`0..=10_000`).
    pub pss_corr_x10k: u16,
    /// Normalised MRC SSS correlation score (`0..=10_000`).
    pub sss_corr_x10k: u16,
}

impl LteCellObservation {
    /// Estimate the wrapping CPU `ccount` at the start of the detected PSS symbol.
    #[inline]
    pub const fn pss_ccount(&self, sample_rate_hz: u32, cpu_mhz: u32) -> u32 {
        if sample_rate_hz == 0 {
            return self.ccount_anchor;
        }
        let num = (self.pss_sample_idx as u128) * (cpu_mhz as u128) * 1_000_000u128;
        let den = sample_rate_hz as u128;
        let delta_cycles = ((num + den / 2) / den) as u32;
        self.ccount_anchor.wrapping_add(delta_cycles)
    }
}

/// Configurable detection thresholds for [`scan_lte_1p92m_with_config`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LteScanConfig {
    /// Minimum normalised coherent PSS score (`0..=10_000`). Default `1500` (`0.15`).
    pub min_pss_corr_x10k: u16,
    /// Minimum normalised MRC SSS score (`0..=10_000`). Default `2000` (`0.20`).
    pub min_sss_corr_x10k: u16,
    /// Search FDD normal-CP offset (`137` samples).
    pub enable_fdd: bool,
    /// Search TDD normal-CP offset (`412` samples).
    pub enable_tdd: bool,
    /// Maximum number of top PSS candidates verified with SSS (`1..=8`).
    pub max_candidates: usize,
}

impl Default for LteScanConfig {
    fn default() -> Self {
        Self::default_config()
    }
}

impl LteScanConfig {
    /// Conservative defaults tuned for zero false positives on AWGN while
    /// detecting weak LTE cells down to roughly `0 dB` SNR.
    #[inline]
    pub const fn default_config() -> Self {
        Self {
            min_pss_corr_x10k: 1_500,
            min_sss_corr_x10k: 2_000,
            enable_fdd: true,
            enable_tdd: true,
            max_candidates: MAX_PSS_CANDIDATES,
        }
    }
}

/// Compute local crystal frequency error in ppb from observed CFO and RF frequency.
///
/// Sign convention: a crystal running fast by `+p` ppb pushes `f_LO` high by
/// `+p` ppb, so baseband CFO `f_RF - f_LO` is negative (`-f_RF * p * 1e-9`).
/// Therefore `xtal_ppb = -cfo_hz * 1e9 / rf_hz`, rounded half away from zero
/// using `i128` arithmetic.
#[inline]
pub const fn estimate_xtal_ppb(cfo_hz: i32, rf_hz: u64) -> i32 {
    if rf_hz == 0 {
        return 0;
    }
    let num = -(cfo_hz as i128) * 1_000_000_000i128;
    let den = rf_hz as i128;
    let rounded = if num >= 0 {
        (num + den / 2) / den
    } else {
        (num - den / 2) / den
    };
    if rounded > i32::MAX as i128 {
        i32::MAX
    } else if rounded < i32::MIN as i128 {
        i32::MIN
    } else {
        rounded as i32
    }
}

/// Fixed-point four-quadrant `atan2(y, x)` returning phase in `[-32768, 32767]`.
///
/// Maps `[-pi, +pi)` onto `[-32768, +32767]` (`16384 = pi/2`). Uses a degree-11
/// odd Chebyshev polynomial on `[0, 1]` with maximum error `<= 1 LSB` (`0.0055°`).
pub const fn atan2_q16(y: i64, x: i64) -> i16 {
    if x == 0 && y == 0 {
        return 0;
    }
    let ax = if x < 0 {
        x.saturating_neg() as u64
    } else {
        x as u64
    };
    let ay = if y < 0 {
        y.saturating_neg() as u64
    } else {
        y as u64
    };
    let swap = ay > ax;
    let (num, den) = if swap { (ax, ay) } else { (ay, ax) };
    // Ratio r in [0, 32768] representing u = num / den in [0, 1].
    let r = if den == 0 {
        0
    } else {
        (((num as u128) << 15) / (den as u128)) as i64
    };
    let mut oct = atan_octant_q16(r);
    if swap {
        oct = 16_384 - oct;
    }
    let angle = if x < 0 { 32_768 - oct } else { oct };
    let signed = if y < 0 { -angle } else { angle };
    if signed > 32_767 {
        32_767
    } else if signed < -32_768 {
        -32_768
    } else {
        signed as i16
    }
}

#[inline]
const fn atan_octant_q16(r_q15: i64) -> i64 {
    // Degree-11 odd Chebyshev fit to atan(u) * (32768 / pi) on [0, 1], scaled Q16.
    const A0: i64 = 683_533_932;
    const A1: i64 = -227_066_387;
    const A2: i64 = 130_645_726;
    const A3: i64 = -75_882_785;
    const A4: i64 = 32_340_211;
    const A5: i64 = -6_699_785;

    let u2 = r_q15 * r_q15; // Q30
    let mut acc = A5;
    acc = A4 + ((acc * u2) >> 30);
    acc = A3 + ((acc * u2) >> 30);
    acc = A2 + ((acc * u2) >> 30);
    acc = A1 + ((acc * u2) >> 30);
    acc = A0 + ((acc * u2) >> 30);
    (acc * r_q15 + (1 << 30)) >> 31
}

/// Exact integer square root `floor(sqrt(n))`.
#[inline]
pub const fn isqrt_u64(n: u64) -> u64 {
    if n < 2 {
        return n;
    }
    let mut x = n;
    let mut bit = 1u64 << 62;
    while bit > x {
        bit >>= 2;
    }
    let mut res = 0u64;
    while bit != 0 {
        if x >= res + bit {
            x -= res + bit;
            res = (res >> 1) + bit;
        } else {
            res >>= 1;
        }
        bit >>= 2;
    }
    res
}

/// Approximate `round(100 * log10(num / den))` (tenths of a dB) using pure integer math.
///
/// Accurate to within `±0.1 dB` across the entire 64-bit dynamic range.
pub fn log10_db_x10(num: u64, den: u64) -> i16 {
    if num == 0 {
        return -600;
    }
    if den == 0 {
        return 600;
    }
    let log2_num_q16 = log2_q16(num);
    let log2_den_q16 = log2_q16(den);
    let diff_q16 = log2_num_q16 - log2_den_q16;
    // 100 / log2(10) = 30.10299956639812 -> * 65536 = 1_972_830.179 -> 1_972_830.
    let scaled = (diff_q16 as i128) * 1_972_830i128;
    let rounded = if scaled >= 0 {
        (scaled + (1i128 << 31)) >> 32
    } else {
        -((-scaled + (1i128 << 31)) >> 32)
    };
    rounded.clamp(-600, 600) as i16
}

fn log2_q16(x: u64) -> i64 {
    debug_assert!(x > 0);
    let msb = 63 - x.leading_zeros();
    // Normalise mantissa m in [1.0, 2.0) as Q16 (65536..=131071).
    let mut m: u64 = if msb >= 16 {
        x >> (msb - 16)
    } else {
        x << (16 - msb)
    };
    // Iterative squaring extracts 16 fractional bits of log2(m).
    let mut frac: i64 = 0;
    let mut bit = 1i64 << 15;
    while bit != 0 {
        m = (m * m) >> 16;
        if m >= 131_072 {
            m >>= 1;
            frac |= bit;
        }
        bit >>= 1;
    }
    ((msb as i64) << 16) | frac
}

/// Resample a 16 MS/s `IqSample` burst to 1.92 MS/s (`3:25` polyphase Hann-sinc FIR).
///
/// Writes up to `min(out.len(), input.len() * 3 / 25)` samples and returns the
/// exact number of output samples written. Zero heap allocation.
pub fn decimate_16m_to_1p92m(input: &[IqSample], out: &mut [IqSample]) -> usize {
    if input.is_empty() || out.is_empty() {
        return 0;
    }
    let max_out = ((input.len() * 3) / 25).min(out.len());
    let in_len = input.len() as isize;

    for (m, dst) in out.iter_mut().take(max_out).enumerate() {
        let num = m * 25;
        let base = (num / 3) as isize;
        let phase = num % 3;
        let taps = &DECIM_3PHASE_Q15[phase];

        let mut acc_i: i64 = 0;
        let mut acc_q: i64 = 0;
        for (k, &w) in taps.iter().enumerate() {
            let idx = base + k as isize - DECIM_HALF;
            if idx >= 0 && idx < in_len {
                let s = input[idx as usize];
                let wi = w as i64;
                acc_i += s.i as i64 * wi;
                acc_q += s.q as i64 * wi;
            }
        }
        // Taps sum to 32_768 (Q15).
        let oi = ((acc_i + (1 << 14)) >> 15).clamp(-512, 511) as i16;
        let oq = ((acc_q + (1 << 14)) >> 15).clamp(-512, 511) as i16;
        let gain = input[(base as usize).min(input.len() - 1)].gain;
        *dst = IqSample { i: oi, q: oq, gain };
    }
    max_out
}

/// Scan a 1.92 MS/s `IqSample` burst for the strongest LTE cell (default thresholds).
#[inline]
pub fn scan_lte_1p92m(
    samples: &[IqSample],
    rf_mhz: u32,
    ccount_anchor: u32,
) -> Result<Option<LteCellObservation>, SdrError> {
    scan_lte_1p92m_with_config(samples, rf_mhz, ccount_anchor, &LteScanConfig::default_config())
}

/// Scan a 16 MS/s dump-engine `IqSample` burst using a caller-supplied scratch buffer.
///
/// Resamples into `scratch` at 1.92 MS/s (`3:25`), searches for PSS/SSS, and maps
/// `pss_sample_idx` back to the original 16 MS/s sample offset (`idx * 25 / 3`).
pub fn scan_lte_16m(
    samples: &[IqSample],
    rf_mhz: u32,
    ccount_anchor: u32,
    scratch: &mut [IqSample],
) -> Result<Option<LteCellObservation>, SdrError> {
    let n = decimate_16m_to_1p92m(samples, scratch);
    if n < MIN_SCAN_SAMPLES_1P92M {
        return Err(SdrError::InvalidArg);
    }
    let mut obs = scan_lte_1p92m(&scratch[..n], rf_mhz, ccount_anchor)?;
    if let Some(ref mut o) = obs {
        o.pss_sample_idx = (o.pss_sample_idx * 25) / 3;
    }
    Ok(obs)
}

/// Scan a raw burst at either `SdrRate::Msps16` (decimated into `scratch`) or reject
/// unsupported rates cleanly.
pub fn scan_lte_burst(
    samples: &[IqSample],
    rate: SdrRate,
    rf_mhz: u32,
    ccount_anchor: u32,
    scratch: &mut [IqSample],
) -> Result<Option<LteCellObservation>, SdrError> {
    match rate {
        SdrRate::Msps16 => scan_lte_16m(samples, rf_mhz, ccount_anchor, scratch),
        SdrRate::Msps40 | SdrRate::Msps80 => Err(SdrError::InvalidArg),
    }
}

#[derive(Clone, Copy, Default)]
/// Coarse PSS candidate peak emitted by [`find_pss_candidates_13bin`].
#[derive(Debug, PartialEq, Eq)]
pub struct PssCandidate {
    pub idx: usize,
    pub nid2: u8,
    pub coarse_cfo_hz: i32,
    pub score_x10k: u32,
}

#[derive(Clone, Copy)]
struct RefinedPss {
    idx: usize,
    nid2: u8,
    cfo_hz: i32,
    pss_corr_x10k: u16,
    snr_db_x10: i16,
}

/// Summary of the strongest PSS candidate seen during a scan (even below threshold).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PssPeakSummary {
    /// Normalised quarter-symbol PSS score (`0..=10_000`).
    pub score_x10k: u16,
    /// Sector ID (`0..=2`).
    pub nid2: u8,
    /// Coarse CFO hypothesis in Hz.
    pub coarse_cfo_hz: i32,
    /// Burst RMS power in tenths of a dBFS.
    pub power_db_x10: i16,
}

/// Resample a 2.0 MS/s boxcar-decimated complex I/Q stream to 1.92 MS/s (`24:25`).
///
/// Writes up to `min(out.len(), src.len() * 24 / 25)` samples using fixed-point
/// linear interpolation (`i * 25 / 24`). Zero heap allocation.
pub fn resample_2m_to_1p92m(src: &[(i16, i16)], gain: u8, out: &mut [IqSample]) -> usize {
    if src.len() < 2 || out.is_empty() {
        return 0;
    }
    let max_by_src = ((src.len() - 1) * 24) / 25;
    let count = max_by_src.min(out.len());
    for (m, dst) in out.iter_mut().take(count).enumerate() {
        let num = m * 25;
        let idx = num / 24;
        let frac = (num % 24) as i32;
        let inv = 24 - frac;
        let (i0, q0) = src[idx];
        let (i1, q1) = src[idx + 1];
        let oi = ((i0 as i32 * inv + i1 as i32 * frac + 12) / 24).clamp(-512, 511) as i16;
        let oq = ((q0 as i32 * inv + q1 as i32 * frac + 12) / 24).clamp(-512, 511) as i16;
        *dst = IqSample { i: oi, q: oq, gain };
    }
    count
}

/// Scan a 1.92 MS/s `IqSample` burst with custom thresholds and duplex options.
pub fn scan_lte_1p92m_with_config(
    samples: &[IqSample],
    rf_mhz: u32,
    ccount_anchor: u32,
    cfg: &LteScanConfig,
) -> Result<Option<LteCellObservation>, SdrError> {
    scan_lte_1p92m_detailed(samples, rf_mhz, ccount_anchor, cfg).map(|(obs, _)| obs)
}

/// Scan a 1.92 MS/s `IqSample` burst and also return the strongest raw PSS peak seen.
pub fn scan_lte_1p92m_detailed(
    samples: &[IqSample],
    rf_mhz: u32,
    ccount_anchor: u32,
    cfg: &LteScanConfig,
) -> Result<(Option<LteCellObservation>, PssPeakSummary), SdrError> {
    scan_lte_1p92m_inner(samples, rf_mhz, ccount_anchor, cfg, false)
}

/// Dense 13-bin (`8 kHz` step, `±48 kHz`) TDD/FDD LTE scan per `R5` specification.
pub fn scan_lte_1p92m_tdd_13bin(
    samples: &[IqSample],
    rf_mhz: u32,
    ccount_anchor: u32,
    cfg: &LteScanConfig,
) -> Result<(Option<LteCellObservation>, PssPeakSummary), SdrError> {
    scan_lte_1p92m_inner(samples, rf_mhz, ccount_anchor, cfg, true)
}

fn scan_lte_1p92m_inner(
    samples: &[IqSample],
    rf_mhz: u32,
    ccount_anchor: u32,
    cfg: &LteScanConfig,
    use_13bin: bool,
) -> Result<(Option<LteCellObservation>, PssPeakSummary), SdrError> {
    if samples.len() < MIN_SCAN_SAMPLES_1P92M || rf_mhz == 0 {
        return Err(SdrError::InvalidArg);
    }
    if !cfg.enable_fdd && !cfg.enable_tdd {
        return Err(SdrError::InvalidArg);
    }

    // 1. Global DC offset removal and burst RMS power estimation.
    let (mean_i, mean_q, total_var) = compute_dc_and_var(samples);
    if total_var == 0 {
        return Ok((None, PssPeakSummary::default()));
    }
    let power_db_x10 = log10_db_x10(total_var, FULL_SCALE_SQ);

    // 2. Coarse quarter-symbol energy-normalised PSS search across
    //    `nid2 in 0..3` and `coarse_cfo in {-32 kHz, 0, +32 kHz}`.
    let max_cands = cfg.max_candidates.clamp(1, MAX_PSS_CANDIDATES);
    let mut cands = [PssCandidate::default(); MAX_PSS_CANDIDATES];
    let mut num_cands = 0usize;

    let mut peak = if use_13bin {
        find_pss_candidates_13bin(
            samples,
            mean_i,
            mean_q,
            max_cands,
            &mut cands,
            &mut num_cands,
        )
    } else {
        find_pss_candidates(
            samples,
            mean_i,
            mean_q,
            max_cands,
            &mut cands,
            &mut num_cands,
        )
    };
    peak.power_db_x10 = power_db_x10;

    if num_cands == 0 {
        return Ok((None, peak));
    }

    // 3. Refine timing & CFO (quarter-symbol -> split-half x2), then verify SSS.
    let rf_hz = (rf_mhz as u64) * 1_000_000;
    let band = band_for_freq_mhz(rf_mhz);
    let mut best_obs: Option<LteCellObservation> = None;
    let mut best_joint: u64 = 0;

    for cand in cands.iter().take(num_cands) {
        let refined = refine_pss_candidate(samples, mean_i, mean_q, *cand);
        if refined.pss_corr_x10k < cfg.min_pss_corr_x10k {
            continue;
        }
        // Compute PSS 62-subcarrier DFT directly into `h_pss` (496 B stack, reused in-place).
        let mut h_pss = [(0i32, 0i32); PSS_SUBCARRIERS];
        dft_active_62_derotated_i32_into(
            samples,
            mean_i,
            mean_q,
            refined.idx,
            refined.idx,
            refined.cfo_hz,
            &mut h_pss,
        );
        let pss_ref = &PSS_FREQ_Q15[refined.nid2 as usize];
        let mut h_energy: u64 = 0;
        for k in 0..PSS_SUBCARRIERS {
            // H[k] = Y_pss[k] * conj(d_pss[k]) (d_pss in Q15; scale down >> 15).
            let yr = h_pss[k].0 as i64;
            let yi = h_pss[k].1 as i64;
            let dr = pss_ref[k].re as i64;
            let di = pss_ref[k].im as i64;
            let hr = (yr * dr + yi * di) >> 15;
            let hi = (yi * dr - yr * di) >> 15;
            h_pss[k] = (hr as i32, hi as i32);
            h_energy += (hr * hr + hi * hi) as u64;
        }
        if h_energy == 0 {
            continue;
        }

        // Test FDD (1 symbol apart) and TDD (3 symbols apart) normal-CP offsets.
        let offsets = [
            (LteDuplex::Fdd, FDD_SSS_TO_PSS_OFFSET, cfg.enable_fdd),
            (LteDuplex::Tdd, TDD_SSS_TO_PSS_OFFSET, cfg.enable_tdd),
        ];
        let mut sss_dft = [(0i32, 0i32); PSS_SUBCARRIERS];
        for (duplex, offset, enabled) in offsets {
            if !enabled || refined.idx < offset {
                continue;
            }
            let sss_idx = refined.idx - offset;
            dft_active_62_derotated_i32_into(
                samples,
                mean_i,
                mean_q,
                sss_idx,
                refined.idx,
                refined.cfo_hz,
                &mut sss_dft,
            );
            let mut sss_energy: u64 = 0;
            for k in 0..PSS_SUBCARRIERS {
                let yr = sss_dft[k].0 as i64;
                let yi = sss_dft[k].1 as i64;
                let hr = h_pss[k].0 as i64;
                let hi = h_pss[k].1 as i64;
                // Denominator uses per-subcarrier product so normalisation sits in [0, 1].
                let y2 = (yr * yr + yi * yi) as u128;
                let h2 = (hr * hr + hi * hi) as u128;
                let prod_sqrt = isqrt_u128(y2 * h2);
                sss_energy = sss_energy.saturating_add(prod_sqrt as u64);
            }
            if sss_energy == 0 {
                continue;
            }

            // Compute MRC Z[k] = Y_sss[k] * conj(H_pss[k]) on the fly (saves 992 B stack).
            let (nid1, subframe, best_score) = decode_sss_factored_mrc(&h_pss, &sss_dft, refined.nid2);
            // Normalised rho_sss = |sum Z[k] d[k]|^2 / (sum |Y_sss[k]||H_pss[k]|)^2.
            let denom = sss_energy as u128;
            let rho_sss_x10k = if denom == 0 {
                0
            } else {
                let num = (best_score as u128) * 10_000u128;
                let den2 = denom * denom;
                ((num + den2 / 2) / den2).min(10_000) as u16
            };

            if rho_sss_x10k < cfg.min_sss_corr_x10k {
                continue;
            }

            let joint = (refined.pss_corr_x10k as u64) * (rho_sss_x10k as u64);
            if joint > best_joint {
                best_joint = joint;
                let pci = (nid1 as u16) * 3 + (refined.nid2 as u16);
                let xtal_ppb = estimate_xtal_ppb(refined.cfo_hz, rf_hz);
                best_obs = Some(LteCellObservation {
                    rf_mhz,
                    band,
                    pci,
                    nid1,
                    nid2: refined.nid2,
                    subframe,
                    duplex,
                    snr_db_x10: refined.snr_db_x10,
                    power_db_x10,
                    cfo_hz: refined.cfo_hz,
                    xtal_ppb,
                    pss_sample_idx: refined.idx,
                    ccount_anchor,
                    pss_corr_x10k: refined.pss_corr_x10k,
                    sss_corr_x10k: rho_sss_x10k,
                });
            }
        }
    }

    Ok((best_obs, peak))
}

fn compute_dc_and_var(samples: &[IqSample]) -> (i32, i32, u64) {
    let mut sum_i: i64 = 0;
    let mut sum_q: i64 = 0;
    for s in samples {
        sum_i += s.i as i64;
        sum_q += s.q as i64;
    }
    let n = samples.len() as i64;
    let mean_i = (sum_i / n) as i32;
    let mean_q = (sum_q / n) as i32;
    let mut sum_e: u64 = 0;
    for s in samples {
        let di = (s.i as i32 - mean_i) as i64;
        let dq = (s.q as i32 - mean_q) as i64;
        sum_e = sum_e.saturating_add((di * di + dq * dq) as u64);
    }
    (mean_i, mean_q, sum_e / (samples.len() as u64))
}

fn build_shifted_pss_template_into(
    nid2: usize,
    cfo_hz: i32,
    tmpl: &mut [(i16, i16); PSS_FFT_LEN],
) {
    let base = &PSS_TD_Q15[nid2];
    if cfo_hz == 0 {
        for m in 0..PSS_FFT_LEN {
            tmpl[m] = (base[m].re, base[m].im);
        }
        return;
    }
    let step_q32 = ((cfo_hz as i64) * (1i64 << 32)) / (SAMPLE_RATE_1P92M_HZ as i64);
    for m in 0..PSS_FFT_LEN {
        // Modulate by +cfo_hz so r[m] * conj(tmpl[m]) removes +cfo_hz.
        let phase_q16 = ((step_q32 * (m as i64)) >> 16) as u16;
        let (s, c) = sin_cos_q15(phase_q16);
        let br = base[m].re as i64;
        let bi = base[m].im as i64;
        let cr = c as i64;
        let ci = s as i64;
        let re = ((br * cr - bi * ci) + (1 << 14)) >> 15;
        let im = ((br * ci + bi * cr) + (1 << 14)) >> 15;
        tmpl[m] = (
            re.clamp(-32_767, 32_767) as i16,
            im.clamp(-32_767, 32_767) as i16,
        );
    }
}

#[inline(never)]
fn find_pss_candidates(
    samples: &[IqSample],
    mean_i: i32,
    mean_q: i32,
    max_cands: usize,
    cands: &mut [PssCandidate; MAX_PSS_CANDIDATES],
    num_cands: &mut usize,
) -> PssPeakSummary {
    find_pss_candidates_with_bins(samples, mean_i, mean_q, max_cands, cands, num_cands, &COARSE_CFO_BINS_HZ)
}

/// Dense 13-bin (`8 kHz` step, `±48 kHz`) PSS candidate search per TDD `R5`.
pub fn find_pss_candidates_13bin(
    samples: &[IqSample],
    mean_i: i32,
    mean_q: i32,
    max_cands: usize,
    cands: &mut [PssCandidate; MAX_PSS_CANDIDATES],
    num_cands: &mut usize,
) -> PssPeakSummary {
    find_pss_candidates_with_bins(
        samples,
        mean_i,
        mean_q,
        max_cands,
        cands,
        num_cands,
        &COARSE_CFO_BINS_13_HZ,
    )
}

fn find_pss_candidates_with_bins(
    samples: &[IqSample],
    mean_i: i32,
    mean_q: i32,
    max_cands: usize,
    cands: &mut [PssCandidate; MAX_PSS_CANDIDATES],
    num_cands: &mut usize,
    cfo_bins: &[i32],
) -> PssPeakSummary {
    let last_start = samples.len() - PSS_FFT_LEN;
    let mut best_peak = PssPeakSummary::default();
    // Reuse a single shifted PSS template buffer (512 B stack, zero heap).
    let mut tmpl = [(0i16, 0i16); PSS_FFT_LEN];
    for &df in cfo_bins {
        for nid2 in 0..NID2_COUNT {
            build_shifted_pss_template_into(nid2, df, &mut tmpl);
            let mut tmpl_e: u64 = 0;
            for &(tr, ti) in &tmpl {
                tmpl_e += (tr as i64 * tr as i64 + ti as i64 * ti as i64) as u64;
            }
            let tmpl_e = tmpl_e.max(1);

            let mut win_e: u64 = 0;
            for s in &samples[..PSS_FFT_LEN] {
                let di = (s.i as i32 - mean_i) as i64;
                let dq = (s.q as i32 - mean_q) as i64;
                win_e += (di * di + dq * dq) as u64;
            }

            for n in 0..=last_start {
                if n > 0 {
                    let old = samples[n - 1];
                    let oi = (old.i as i32 - mean_i) as i64;
                    let oq = (old.q as i32 - mean_q) as i64;
                    let new = samples[n + PSS_FFT_LEN - 1];
                    let ni = (new.i as i32 - mean_i) as i64;
                    let nq = (new.q as i32 - mean_q) as i64;
                    win_e = win_e
                        .saturating_sub((oi * oi + oq * oq) as u64)
                        .saturating_add((ni * ni + nq * nq) as u64);
                }
                if win_e == 0 {
                    continue;
                }

                let slice = &samples[n..n + PSS_FFT_LEN];
                let q = correlate_quarters(slice, mean_i, mean_q, &tmpl);
                // Normalised non-coherent quarter-symbol energy metric (0..=10_000).
                // Each quarter covers 1/4 of signal and template energy, so
                // 4 * sum(|Q_k|^2) / (E_win * E_tmpl) peaks at 1.0 (10_000).
                let mut sum_q2: u128 = 0;
                for &(qr, qi) in &q {
                    sum_q2 += (qr as i128 * qr as i128 + qi as i128 * qi as i128) as u128;
                }
                let den = (win_e as u128) * (tmpl_e as u128);
                let score = ((sum_q2 * 40_000u128 + den / 2) / den).min(10_000) as u32;
                if (score as u16) > best_peak.score_x10k {
                    best_peak = PssPeakSummary {
                        score_x10k: score as u16,
                        nid2: nid2 as u8,
                        coarse_cfo_hz: df,
                        power_db_x10: 0,
                    };
                }

                // Fast pre-gate before peak insertion (noise mean is ~312; max ~3000).
                if score >= 1_200 {
                    insert_candidate(
                        cands,
                        num_cands,
                        max_cands,
                        PssCandidate {
                            idx: n,
                            nid2: nid2 as u8,
                            coarse_cfo_hz: df,
                            score_x10k: score,
                        },
                    );
                }
            }
        }
    }
    best_peak
}

/// Compute 4 × 32-sample quarter correlations using overflow-proof 32-bit math.
#[inline]
fn correlate_quarters(
    slice: &[IqSample],
    mean_i: i32,
    mean_q: i32,
    tmpl: &[(i16, i16); PSS_FFT_LEN],
) -> [(i32, i32); 4] {
    let mut out = [(0i32, 0i32); 4];
    for q_idx in 0..4 {
        let start = q_idx * 32;
        let mut ar: i32 = 0;
        let mut ai: i32 = 0;
        for m in start..start + 32 {
            let sr = slice[m].i as i32 - mean_i;
            let si = slice[m].q as i32 - mean_q;
            let tr = tmpl[m].0 as i32;
            let ti = tmpl[m].1 as i32;
            // r * conj(t) = (sr*tr + si*ti) + j*(si*tr - sr*ti).
            ar += sr * tr + si * ti;
            ai += si * tr - sr * ti;
        }
        out[q_idx] = (ar, ai);
    }
    out
}

fn insert_candidate(
    cands: &mut [PssCandidate; MAX_PSS_CANDIDATES],
    num_cands: &mut usize,
    max_cands: usize,
    new_cand: PssCandidate,
) {
    // Non-maximum suppression: replace existing nearby peak if strictly stronger.
    for existing in cands.iter_mut().take(*num_cands) {
        let dist = existing.idx.abs_diff(new_cand.idx);
        if dist <= PEAK_SUPPRESS_RADIUS {
            if new_cand.score_x10k > existing.score_x10k {
                *existing = new_cand;
            }
            return;
        }
    }

    if *num_cands < max_cands {
        cands[*num_cands] = new_cand;
        *num_cands += 1;
        return;
    }

    // Replace the weakest stored peak if the new candidate is stronger.
    let mut min_i = 0usize;
    for i in 1..*num_cands {
        if cands[i].score_x10k < cands[min_i].score_x10k {
            min_i = i;
        }
    }
    if new_cand.score_x10k > cands[min_i].score_x10k {
        cands[min_i] = new_cand;
    }
}

#[inline(never)]
fn refine_pss_candidate(
    samples: &[IqSample],
    mean_i: i32,
    mean_q: i32,
    cand: PssCandidate,
) -> RefinedPss {
    let nid2 = cand.nid2 as usize;

    // Reuse one 512 B template buffer across all refinement passes.
    let mut tmpl = [(0i16, 0i16); PSS_FFT_LEN];

    // Pass 1: quarter-symbol differential phase step (unambiguous ±30 kHz).
    build_shifted_pss_template_into(nid2, cand.coarse_cfo_hz, &mut tmpl);
    let q = correlate_quarters(
        &samples[cand.idx..cand.idx + PSS_FFT_LEN],
        mean_i,
        mean_q,
        &tmpl,
    );
    let mut d_re: i64 = 0;
    let mut d_im: i64 = 0;
    for k in 0..3 {
        // Q[k+1] * conj(Q[k]) captures +df phase advance over 32 samples.
        let r1 = q[k + 1].0 as i64;
        let i1 = q[k + 1].1 as i64;
        let r0 = q[k].0 as i64;
        let i0 = q[k].1 as i64;
        d_re += r1 * r0 + i1 * i0;
        d_im += i1 * r0 - r1 * i0;
    }
    let dphi_q = atan2_q16(d_im, d_re) as i64;
    // T_quarter = 32 / 1_920_000 = 1 / 60_000 s.
    let mut cfo_hz = (cand.coarse_cfo_hz + ((dphi_q * 60_000) / 65_536) as i32)
        .clamp(-MAX_REFINED_CFO_HZ, MAX_REFINED_CFO_HZ);

    // Fine integer timing search over ±2 samples using coherent 128-pt energy.
    let start_idx = cand.idx.saturating_sub(2);
    let end_idx = (cand.idx + 2).min(samples.len() - PSS_FFT_LEN);
    let mut best_idx = cand.idx;
    let mut best_p2: u128 = 0;
    build_shifted_pss_template_into(nid2, cfo_hz, &mut tmpl);
    for idx in start_idx..=end_idx {
        let (p0, p1) = correlate_halves(&samples[idx..idx + PSS_FFT_LEN], mean_i, mean_q, &tmpl);
        let pr = p0.0 + p1.0;
        let pi = p0.1 + p1.1;
        let p2 = (pr as i128 * pr as i128 + pi as i128 * pi as i128) as u128;
        if p2 > best_p2 {
            best_p2 = p2;
            best_idx = idx;
        }
    }

    // Passes 2 & 3: dual half-symbol phase difference (unambiguous ±15 kHz, 2x sharper).
    for _ in 0..2 {
        build_shifted_pss_template_into(nid2, cfo_hz, &mut tmpl);
        let (p0, p1) =
            correlate_halves(&samples[best_idx..best_idx + PSS_FFT_LEN], mean_i, mean_q, &tmpl);
        // P1 * conj(P0) captures residual CFO phase advance over 64 samples.
        let dr = (p1.0 as i128 * p0.0 as i128 + p1.1 as i128 * p0.1 as i128) >> 16;
        let di = (p1.1 as i128 * p0.0 as i128 - p1.0 as i128 * p0.1 as i128) >> 16;
        let dphi_h = atan2_q16(di as i64, dr as i64) as i64;
        // T_half = 64 / 1_920_000 = 1 / 30_000 s.
        cfo_hz = (cfo_hz + ((dphi_h * 30_000) / 65_536) as i32)
            .clamp(-MAX_REFINED_CFO_HZ, MAX_REFINED_CFO_HZ);
    }

    // Final coherent PSS correlation energy & SNR estimate at refined (best_idx, cfo_hz).
    build_shifted_pss_template_into(nid2, cfo_hz, &mut tmpl);
    let slice = &samples[best_idx..best_idx + PSS_FFT_LEN];
    let (p0, p1) = correlate_halves(slice, mean_i, mean_q, &tmpl);
    let pr = p0.0 + p1.0;
    let pi = p0.1 + p1.1;
    let p_sq = (pr as i128 * pr as i128 + pi as i128 * pi as i128) as u128;

    let mut e_win: u64 = 0;
    for s in slice {
        let di = (s.i as i32 - mean_i) as i64;
        let dq = (s.q as i32 - mean_q) as i64;
        e_win += (di * di + dq * dq) as u64;
    }
    let e_tmpl = PSS_TD_ENERGY[nid2].max(1);
    let den = (e_win as u128) * (e_tmpl as u128);
    let pss_corr_x10k = if den == 0 {
        0
    } else {
        ((p_sq * 10_000u128 + den / 2) / den).min(10_000) as u16
    };

    // Estimate PSS in-band SNR in a separate frame so `tmpl` (512 B) and `pss_dft` (496 B) never overlap.
    let snr_db_x10 = compute_pss_snr_db_x10(samples, mean_i, mean_q, best_idx, cfo_hz, nid2);

    RefinedPss {
        idx: best_idx,
        nid2: cand.nid2,
        cfo_hz,
        pss_corr_x10k,
        snr_db_x10,
    }
}

#[inline(never)]
fn compute_pss_snr_db_x10(
    samples: &[IqSample],
    mean_i: i32,
    mean_q: i32,
    best_idx: usize,
    cfo_hz: i32,
    nid2: usize,
) -> i16 {
    let mut pss_dft = [(0i32, 0i32); PSS_SUBCARRIERS];
    dft_active_62_derotated_i32_into(
        samples,
        mean_i,
        mean_q,
        best_idx,
        best_idx,
        cfo_hz,
        &mut pss_dft,
    );
    let pss_ref = &PSS_FREQ_Q15[nid2];
    let mut sum_y2: u128 = 0;
    let mut pf_re: i128 = 0;
    let mut pf_im: i128 = 0;
    for k in 0..PSS_SUBCARRIERS {
        let yr = pss_dft[k].0 as i128;
        let yi = pss_dft[k].1 as i128;
        let dr = pss_ref[k].re as i128;
        let di = pss_ref[k].im as i128;
        sum_y2 += (yr * yr + yi * yi) as u128;
        pf_re += (yr * dr + yi * di) >> 15;
        pf_im += (yi * dr - yr * di) >> 15;
    }
    let pf_sq = (pf_re * pf_re + pf_im * pf_im) as u128;
    let sig_e = pf_sq / (PSS_SUBCARRIERS as u128);
    let noise_e = sum_y2.saturating_sub(sig_e).max(1);
    log10_db_x10(
        sig_e.min(u64::MAX as u128) as u64,
        noise_e.min(u64::MAX as u128) as u64,
    )
    .clamp(-300, 600)
}

#[inline]
fn correlate_halves(
    slice: &[IqSample],
    mean_i: i32,
    mean_q: i32,
    tmpl: &[(i16, i16); PSS_FFT_LEN],
) -> ((i64, i64), (i64, i64)) {
    let q = correlate_quarters(slice, mean_i, mean_q, tmpl);
    let p0 = (q[0].0 as i64 + q[1].0 as i64, q[0].1 as i64 + q[1].1 as i64);
    let p1 = (q[2].0 as i64 + q[3].0 as i64, q[2].1 as i64 + q[3].1 as i64);
    (p0, p1)
}

/// Zero-buffer exact 62-active-subcarrier DFT into caller-supplied `i32` output.
///
/// Combines CFO derotation and DFT twiddle into one phase rotation per `(k, t)`
/// term so stack usage stays under 200 B instead of 512–2,048 B.
#[inline(never)]
fn dft_active_62_derotated_i32_into(
    samples: &[IqSample],
    mean_i: i32,
    mean_q: i32,
    sym_idx: usize,
    ref_idx: usize,
    cfo_hz: i32,
    out: &mut [(i32, i32); PSS_SUBCARRIERS],
) {
    let step_q32 = ((cfo_hz as i64) * (1i64 << 32)) / (SAMPLE_RATE_1P92M_HZ as i64);
    for n in 0..PSS_SUBCARRIERS {
        let k_bin = if n <= 30 {
            PSS_FFT_LEN - 31 + n
        } else {
            n - 30
        };
        let mut ar: i64 = 0;
        let mut ai: i64 = 0;
        for t in 0..PSS_FFT_LEN {
            let s = samples[sym_idx + t];
            let sr = (s.i as i32 - mean_i) as i64;
            let si = (s.q as i32 - mean_q) as i64;
            let rel_t = (sym_idx + t) as i64 - (ref_idx as i64);
            let derot_q16 = ((-(step_q32 * rel_t)) >> 16) as u16;
            let twiddle_q16 = (((k_bin * t) << 9) as u16).wrapping_neg();
            let (sn, cs) = sin_cos_q15(derot_q16.wrapping_add(twiddle_q16));
            ar += sr * (cs as i64) - si * (sn as i64);
            ai += sr * (sn as i64) + si * (cs as i64);
        }
        out[n] = ((ar >> 15) as i32, (ai >> 15) as i32);
    }
}

/// Exact 62-active-subcarrier DFT at 1.92 MS/s with continuous CFO derotation.
///
/// Phase reference `0` sits at `ref_idx` (the PSS symbol start) so PSS and SSS
/// share a phase-coherent frequency-domain frame across symbol gaps.
pub fn dft_active_62_derotated(
    samples: &[IqSample],
    mean_i: i32,
    mean_q: i32,
    sym_idx: usize,
    ref_idx: usize,
    cfo_hz: i32,
) -> [(i64, i64); PSS_SUBCARRIERS] {
    let mut tmp = [(0i32, 0i32); PSS_SUBCARRIERS];
    dft_active_62_derotated_i32_into(samples, mean_i, mean_q, sym_idx, ref_idx, cfo_hz, &mut tmp);
    let mut out = [(0i64, 0i64); PSS_SUBCARRIERS];
    for n in 0..PSS_SUBCARRIERS {
        out[n] = (tmp[n].0 as i64, tmp[n].1 as i64);
    }
    out
}

/// Streaming zero-extra-array factored SSS scorer (only `r_even` + `r_odd_z` = 992 B stack).
#[inline(never)]
fn decode_sss_factored_with<F>(get_eq: F, nid2: u8) -> (u8, u8, u128)
where
    F: Fn(usize) -> (i64, i64),
{
    let n2 = nid2 as usize;

    // Even correlations for all 31 cyclic shifts of s_tilde (recomputing c0 inline saves 496 B).
    let mut r_even = [(0i64, 0i64); SSS_HALF_LEN];
    for m in 0..SSS_HALF_LEN {
        let mut sr: i64 = 0;
        let mut si: i64 = 0;
        for n in 0..SSS_HALF_LEN {
            let eq = get_eq(2 * n);
            let w = (C_TILDE[(n + n2) % 31] as i64) * (S_TILDE[(n + m) % 31] as i64);
            sr += eq.0 * w;
            si += eq.1 * w;
        }
        r_even[m] = (sr, si);
    }

    // Odd correlations streamed one z8 shift at a time (saves 1,488 B vs storing odd_d/odd_z).
    let mut best_nid1: u8 = 0;
    let mut best_sf: u8 = 0;
    let mut best_sq: u128 = 0;
    let mut r_odd_z = [(0i64, 0i64); SSS_HALF_LEN];

    for z8 in 0..8usize {
        for m in 0..SSS_HALF_LEN {
            let mut sr: i64 = 0;
            let mut si: i64 = 0;
            for n in 0..SSS_HALF_LEN {
                let eq = get_eq(2 * n + 1);
                let w = (C_TILDE[(n + n2 + 3) % 31] as i64)
                    * (Z_TILDE[(n + z8) % 31] as i64)
                    * (S_TILDE[(n + m) % 31] as i64);
                sr += eq.0 * w;
                si += eq.1 * w;
            }
            r_odd_z[m] = (sr, si);
        }

        for nid1 in 0..NID1_COUNT {
            let (m0_u8, m1_u8) = SSS_M0_M1[nid1];
            let m0 = m0_u8 as usize;
            let m1 = m1_u8 as usize;

            if (m0 & 7) == z8 {
                let s0r = r_even[m0].0 as i128 + r_odd_z[m1].0 as i128;
                let s0i = r_even[m0].1 as i128 + r_odd_z[m1].1 as i128;
                let sq0 = (s0r * s0r + s0i * s0i) as u128;
                if sq0 > best_sq {
                    best_sq = sq0;
                    best_nid1 = nid1 as u8;
                    best_sf = 0;
                }
            }

            if (m1 & 7) == z8 {
                let s5r = r_even[m1].0 as i128 + r_odd_z[m0].0 as i128;
                let s5i = r_even[m1].1 as i128 + r_odd_z[m0].1 as i128;
                let sq5 = (s5r * s5r + s5i * s5i) as u128;
                if sq5 > best_sq {
                    best_sq = sq5;
                    best_nid1 = nid1 as u8;
                    best_sf = 5;
                }
            }
        }
    }

    (best_nid1, best_sf, best_sq)
}

#[inline(never)]
fn decode_sss_factored_mrc(
    h_pss: &[(i32, i32); PSS_SUBCARRIERS],
    sss_dft: &[(i32, i32); PSS_SUBCARRIERS],
    nid2: u8,
) -> (u8, u8, u128) {
    decode_sss_factored_with(
        |k| {
            let yr = sss_dft[k].0 as i64;
            let yi = sss_dft[k].1 as i64;
            let hr = h_pss[k].0 as i64;
            let hi = h_pss[k].1 as i64;
            (yr * hr + yi * hi, yi * hr - yr * hi)
        },
        nid2,
    )
}

/// Fast factored SSS scorer across all 168 `N_ID^(1)` values and subframes `0` and `5`.
///
/// Mathematically identical to correlating all 62 active subcarriers against
/// all 336 `generate_sss(nid1, nid2, subframe)` sequences directly.
/// Returns `(best_nid1, best_subframe, best_score_sq)`.
pub fn decode_sss_factored(eq_sss: &[(i64, i64); PSS_SUBCARRIERS], nid2: u8) -> (u8, u8, u128) {
    decode_sss_factored_with(|k| eq_sss[k], nid2)
}

/// Exact integer square root `floor(sqrt(n))` for `u128`.
fn isqrt_u128(n: u128) -> u128 {
    if n < 2 {
        return n;
    }
    let mut x = n;
    let mut bit = 1u128 << 126;
    while bit > x {
        bit >>= 2;
    }
    let mut res = 0u128;
    while bit != 0 {
        if x >= res + bit {
            x -= res + bit;
            res = (res >> 1) + bit;
        } else {
            res >>= 1;
        }
        bit >>= 2;
    }
    res
}
