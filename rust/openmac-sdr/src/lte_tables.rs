//! 3GPP TS 36.211 / TS 36.101 LTE synchronisation signal tables and band map.
//!
//! Pure `core`-only, allocation-free, receive-only reference tables for the
//! ESP32-S3 passive LTE cell searcher and Carrier-Tower-Disciplined Oscillator
//! (CTDO). All sequences are generated directly from the published 3GPP
//! TS 36.211 §6.11.1.1 (PSS) and §6.11.2.1 (SSS) equations.

#![allow(dead_code)]

/// Number of active subcarriers in both PSS and SSS (31 below DC, 31 above DC).
pub const PSS_SUBCARRIERS: usize = 62;
/// Time-domain DFT/IDFT length at 1.92 MS/s (`128 * 15 kHz = 1.92 MHz`).
pub const PSS_FFT_LEN: usize = 128;
/// Length of an interleaved SSS sequence across the 62 active subcarriers.
pub const SSS_LEN: usize = 62;
/// Length of each base m-sequence (`s_tilde`, `c_tilde`, `z_tilde`).
pub const SSS_HALF_LEN: usize = 31;
/// Number of cell-identity groups `N_ID^(1)` (`0..=167`).
pub const NID1_COUNT: usize = 168;
/// Number of sector identities within a group `N_ID^(2)` (`0..=2`).
pub const NID2_COUNT: usize = 3;
/// Total physical-layer cell identities (`3 * 168 = 504`, i.e. `0..=503`).
pub const PCI_COUNT: usize = 504;
/// 3GPP TS 36.211 Table 6.11.1.1-1 Zadoff-Chu roots for `N_ID^(2) = 0, 1, 2`.
pub const PSS_ROOTS: [u8; NID2_COUNT] = [25, 29, 34];

/// Standard LTE 1.4 MHz / PSS-SSS decimated sample rate in Hz.
pub const SAMPLE_RATE_1P92M_HZ: u32 = 1_920_000;
/// LTE normal-CP subcarrier spacing in Hz.
pub const SUBCARRIER_SPACING_HZ: u32 = 15_000;
/// Normal CP length for OFDM symbol 0 of each 0.5 ms slot at 1.92 MS/s.
pub const NORMAL_CP_SYM0: usize = 10;
/// Normal CP length for OFDM symbols 1..=6 of each 0.5 ms slot at 1.92 MS/s.
pub const NORMAL_CP_OTHER: usize = 9;
/// Samples from SSS useful-symbol start to PSS useful-symbol start (FDD, normal CP).
///
/// FDD places SSS in slot 0/10 symbol 5 and PSS in symbol 6: `128 + 9 = 137`.
pub const FDD_SSS_TO_PSS_OFFSET: usize = 137;
/// Samples from SSS useful-symbol start to PSS useful-symbol start (TDD, normal CP).
///
/// TDD places SSS in slot 1/11 symbol 6 and PSS in slot 2/12 symbol 2:
/// `128 (SSS) + (10 + 128) (sym 0) + (9 + 128) (sym 1) + 9 (PSS CP) = 412`.
pub const TDD_SSS_TO_PSS_OFFSET: usize = 412;

/// Complex Q15 fixed-point value (`32767 ≈ +1.0`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct IqQ15 {
    pub re: i16,
    pub im: i16,
}

impl IqQ15 {
    /// Construct a new Q15 complex value.
    #[inline]
    pub const fn new(re: i16, im: i16) -> Self {
        Self { re, im }
    }
}

/// Evaluate `(sin(theta), cos(theta))` in Q15 (`±32767`) using pure integer math.
///
/// `angle_q16` maps the full circle `[0, 2*pi)` uniformly onto `0..=65535`
/// (`0x4000` = `pi/2`, `0x8000` = `pi`, `0xC000` = `3*pi/2`), avoiding any
/// floating-point operations or range-reduction error. Maximum error against
/// exact `round(32767 * sin/cos)` is 2 LSB across all 65,536 inputs.
#[inline]
pub const fn sin_cos_q15(angle_q16: u16) -> (i16, i16) {
    let sin = sin_q15(angle_q16);
    let cos = sin_q15(angle_q16.wrapping_add(0x4000));
    (sin, cos)
}

#[inline]
const fn sin_q15(angle_q16: u16) -> i16 {
    // Degree-7 odd Chebyshev fit to sin(pi/2 * t) on [0, 1], scaled to Q28.
    const C1: i64 = 421_654_884;
    const C3: i64 = -173_371_617;
    const C5: i64 = 21_305_168;
    const C7: i64 = -1_152_978;

    let quad = (angle_q16 >> 14) & 3;
    let raw_q = (angle_q16 & 0x3fff) as i64;
    let t = if quad == 1 || quad == 3 {
        16_384 - raw_q
    } else {
        raw_q
    };
    let t2 = t * t; // Q28 in [0, 2^28]

    let mut acc = C7;
    acc = C5 + ((acc * t2) >> 28);
    acc = C3 + ((acc * t2) >> 28);
    acc = C1 + ((acc * t2) >> 28);

    // acc is Q28 and t is Q14 -> product is Q42; shift >> 27 yields Q15.
    let mut y = (acc * t + (1 << 26)) >> 27;
    if y > 32_767 {
        y = 32_767;
    }
    if quad >= 2 {
        -(y as i16)
    } else {
        y as i16
    }
}

/// Return the Zadoff-Chu root index `u` for `N_ID^(2)` (`0..=2`).
#[inline]
pub const fn pss_root_u(nid2: u8) -> Option<u8> {
    if (nid2 as usize) < NID2_COUNT {
        Some(PSS_ROOTS[nid2 as usize])
    } else {
        None
    }
}

/// Generate the 62-subcarrier frequency-domain PSS sequence `d_u(0..=61)` in Q15.
///
/// Follows 3GPP TS 36.211 §6.11.1.1:
/// - `d_u(n) = exp(-j * pi * u * n * (n + 1) / 63)` for `0 <= n <= 30`
/// - `d_u(n) = exp(-j * pi * u * (n + 1) * (n + 2) / 63)` for `31 <= n <= 61`
///
/// Subcarriers map around DC as `n = 0..=30 -> k = -31..=-1` and
/// `n = 31..=61 -> k = +1..=+31` (DC `k = 0` is punctured).
///
/// Out-of-range `nid2` values wrap modulo 3 only in `const` array generation;
/// prefer [`pss_root_u`] when validating untrusted inputs.
pub const fn generate_pss_freq_q15(nid2: u8) -> [IqQ15; PSS_SUBCARRIERS] {
    let u = PSS_ROOTS[(nid2 as usize) % NID2_COUNT] as u32;
    let mut out = [IqQ15 { re: 0, im: 0 }; PSS_SUBCARRIERS];
    let mut n = 0usize;
    while n < PSS_SUBCARRIERS {
        let np = if n <= 30 { n as u32 } else { (n + 1) as u32 };
        // np * (np + 1) is always even, so exp(-j * pi * u * np*(np+1)/63)
        // equals exp(-j * 2*pi * k / 63) with k = (u * np*(np+1)/2) mod 63.
        let k = (u * (np * (np + 1) / 2)) % 63;
        // Negated angle in u16 units representing [0, 2*pi).
        let pos_angle = ((k as u64 * 65_536 + 31) / 63) as u16;
        let angle = pos_angle.wrapping_neg();
        let (im, re) = sin_cos_q15(angle);
        out[n] = IqQ15 { re, im };
        n += 1;
    }
    out
}

/// Generate the 128-point time-domain PSS reference template at 1.92 MS/s in Q15.
///
/// Computes the unnormalised IDFT divided by 16 (`sum_k X[k] * exp(+j*2*pi*k*t/128) / 16`),
/// giving peak amplitude around `~24_900` (`~0.76` full scale in Q15) with exact
/// zero DC mean and maximum fixed-point dynamic range. Each 32-sample quarter
/// correlation against 10-bit signed IQ samples fits overflow-free in `i32`.
pub const fn generate_pss_td_q15(nid2: u8) -> [IqQ15; PSS_FFT_LEN] {
    let d = generate_pss_freq_q15(nid2);
    let mut out = [IqQ15 { re: 0, im: 0 }; PSS_FFT_LEN];
    let mut t = 0usize;
    while t < PSS_FFT_LEN {
        let mut sum_re: i64 = 0;
        let mut sum_im: i64 = 0;
        let mut n = 0usize;
        while n < PSS_SUBCARRIERS {
            // FFT bin index modulo 128: negative subcarriers -31..-1 sit at 97..=127,
            // positive subcarriers +1..+31 sit at 1..=31.
            let k_bin = if n <= 30 {
                PSS_FFT_LEN - 31 + n
            } else {
                n - 30
            };
            // Angle = +2 * pi * k_bin * t / 128 -> in u16 units: (k_bin * t) << 9.
            let angle = ((k_bin * t) << 9) as u16;
            let (s, c) = sin_cos_q15(angle);
            let xr = d[n].re as i64;
            let xi = d[n].im as i64;
            sum_re += xr * (c as i64) - xi * (s as i64);
            sum_im += xr * (s as i64) + xi * (c as i64);
            n += 1;
        }
        // d[n] is already Q15 and twiddle is Q15 -> product is Q30.
        // Dividing by 16 * 32768 (= 2^19) leaves Q15 scaled by 1/16 of raw DFT sum.
        let re = (sum_re + (1 << 18)) >> 19;
        let im = (sum_im + (1 << 18)) >> 19;
        out[t] = IqQ15 {
            re: clamp_i16(re),
            im: clamp_i16(im),
        };
        t += 1;
    }
    out
}

#[inline]
const fn clamp_i16(v: i64) -> i16 {
    if v > i16::MAX as i64 {
        i16::MAX
    } else if v < i16::MIN as i64 {
        i16::MIN
    } else {
        v as i16
    }
}

const fn pss_energy(td: &[IqQ15; PSS_FFT_LEN]) -> u64 {
    let mut e: u64 = 0;
    let mut i = 0usize;
    while i < PSS_FFT_LEN {
        let r = td[i].re as i64;
        let im = td[i].im as i64;
        e += (r * r + im * im) as u64;
        i += 1;
    }
    e
}

/// Precomputed 62-subcarrier frequency-domain PSS sequences for `N_ID^(2) = 0, 1, 2`.
pub const PSS_FREQ_Q15: [[IqQ15; PSS_SUBCARRIERS]; NID2_COUNT] = [
    generate_pss_freq_q15(0),
    generate_pss_freq_q15(1),
    generate_pss_freq_q15(2),
];

/// Precomputed 128-point time-domain PSS templates at 1.92 MS/s for `N_ID^(2) = 0, 1, 2`.
pub const PSS_TD_Q15: [[IqQ15; PSS_FFT_LEN]; NID2_COUNT] = [
    generate_pss_td_q15(0),
    generate_pss_td_q15(1),
    generate_pss_td_q15(2),
];

/// Precomputed total energy `sum(|pss_td|^2)` for each `N_ID^(2)` template.
pub const PSS_TD_ENERGY: [u64; NID2_COUNT] = [
    pss_energy(&PSS_TD_Q15[0]),
    pss_energy(&PSS_TD_Q15[1]),
    pss_energy(&PSS_TD_Q15[2]),
];

/// Generate the 3GPP TS 36.211 §6.11.2.1 `s_tilde(0..=30)` m-sequence in `{+1, -1}`.
///
/// Recurrence: `x(i + 5) = (x(i + 2) + x(i)) mod 2`, initial `[0, 0, 0, 0, 1]`.
pub const fn s_tilde() -> [i8; SSS_HALF_LEN] {
    let mut x = [0u8; SSS_HALF_LEN];
    x[4] = 1;
    let mut i = 0usize;
    while i < SSS_HALF_LEN - 5 {
        x[i + 5] = (x[i + 2] + x[i]) & 1;
        i += 1;
    }
    bits_to_bpsk(&x)
}

/// Generate the 3GPP TS 36.211 §6.11.2.1 `c_tilde(0..=30)` m-sequence in `{+1, -1}`.
///
/// Recurrence: `x(i + 5) = (x(i + 3) + x(i)) mod 2`, initial `[0, 0, 0, 0, 1]`.
pub const fn c_tilde() -> [i8; SSS_HALF_LEN] {
    let mut x = [0u8; SSS_HALF_LEN];
    x[4] = 1;
    let mut i = 0usize;
    while i < SSS_HALF_LEN - 5 {
        x[i + 5] = (x[i + 3] + x[i]) & 1;
        i += 1;
    }
    bits_to_bpsk(&x)
}

/// Generate the 3GPP TS 36.211 §6.11.2.1 `z_tilde(0..=30)` m-sequence in `{+1, -1}`.
///
/// Recurrence: `x(i + 5) = (x(i + 4) + x(i + 2) + x(i + 1) + x(i)) mod 2`,
/// initial `[0, 0, 0, 0, 1]`.
pub const fn z_tilde() -> [i8; SSS_HALF_LEN] {
    let mut x = [0u8; SSS_HALF_LEN];
    x[4] = 1;
    let mut i = 0usize;
    while i < SSS_HALF_LEN - 5 {
        x[i + 5] = (x[i + 4] + x[i + 2] + x[i + 1] + x[i]) & 1;
        i += 1;
    }
    bits_to_bpsk(&x)
}

const fn bits_to_bpsk(bits: &[u8; SSS_HALF_LEN]) -> [i8; SSS_HALF_LEN] {
    let mut out = [0i8; SSS_HALF_LEN];
    let mut i = 0usize;
    while i < SSS_HALF_LEN {
        out[i] = 1 - 2 * (bits[i] as i8);
        i += 1;
    }
    out
}

/// Precomputed `s_tilde` base m-sequence.
pub const S_TILDE: [i8; SSS_HALF_LEN] = s_tilde();
/// Precomputed `c_tilde` base m-sequence.
pub const C_TILDE: [i8; SSS_HALF_LEN] = c_tilde();
/// Precomputed `z_tilde` base m-sequence.
pub const Z_TILDE: [i8; SSS_HALF_LEN] = z_tilde();

/// Compute the 3GPP TS 36.211 §6.11.2.1 `(m0, m1)` shift indices for `N_ID^(1)`.
///
/// Returns `None` if `nid1 >= 168`.
#[inline]
pub const fn sss_m0_m1(nid1: u8) -> Option<(u8, u8)> {
    if (nid1 as usize) >= NID1_COUNT {
        return None;
    }
    let n = nid1 as u32;
    let q_prime = n / 30;
    let q = (n + (q_prime * (q_prime + 1)) / 2) / 30;
    let m_prime = n + (q * (q + 1)) / 2;
    let m0 = m_prime % 31;
    let m1 = (m0 + (m_prime / 31) + 1) % 31;
    Some((m0 as u8, m1 as u8))
}

const fn build_m0_m1_table() -> [(u8, u8); NID1_COUNT] {
    let mut table = [(0u8, 0u8); NID1_COUNT];
    let mut nid1 = 0usize;
    while nid1 < NID1_COUNT {
        let n = nid1 as u32;
        let q_prime = n / 30;
        let q = (n + (q_prime * (q_prime + 1)) / 2) / 30;
        let m_prime = n + (q * (q + 1)) / 2;
        let m0 = m_prime % 31;
        let m1 = (m0 + (m_prime / 31) + 1) % 31;
        table[nid1] = (m0 as u8, m1 as u8);
        nid1 += 1;
    }
    table
}

/// Precomputed `(m0, m1)` lookup table for all `N_ID^(1)` values `0..=167`.
pub const SSS_M0_M1: [(u8, u8); NID1_COUNT] = build_m0_m1_table();

/// Generate the 62-subcarrier BPSK SSS sequence `d(0..=61)` (`±1`) per TS 36.211 §6.11.2.1.
///
/// Valid inputs are `nid1 in 0..=167`, `nid2 in 0..=2`, and `subframe` equal to
/// `0` or `5`. Returns `None` otherwise.
pub const fn generate_sss(nid1: u8, nid2: u8, subframe: u8) -> Option<[i8; SSS_LEN]> {
    if (nid1 as usize) >= NID1_COUNT || (nid2 as usize) >= NID2_COUNT {
        return None;
    }
    if subframe != 0 && subframe != 5 {
        return None;
    }
    let (m0_u8, m1_u8) = SSS_M0_M1[nid1 as usize];
    let m0 = m0_u8 as usize;
    let m1 = m1_u8 as usize;
    let n2 = nid2 as usize;

    let mut d = [0i8; SSS_LEN];
    let mut n = 0usize;
    while n < SSS_HALF_LEN {
        let s0 = S_TILDE[(n + m0) % 31];
        let s1 = S_TILDE[(n + m1) % 31];
        let c0 = C_TILDE[(n + n2) % 31];
        let c1 = C_TILDE[(n + n2 + 3) % 31];
        let z1_m0 = Z_TILDE[(n + (m0 % 8)) % 31];
        let z1_m1 = Z_TILDE[(n + (m1 % 8)) % 31];

        if subframe == 0 {
            d[2 * n] = s0 * c0;
            d[2 * n + 1] = s1 * c1 * z1_m0;
        } else {
            d[2 * n] = s1 * c0;
            d[2 * n + 1] = s0 * c1 * z1_m1;
        }
        n += 1;
    }
    Some(d)
}

/// LTE frame-structure duplex mode inferred from the PSS/SSS symbol spacing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LteDuplex {
    /// Frame Structure Type 1 (FDD): SSS is 1 symbol (137 samples) before PSS.
    Fdd,
    /// Frame Structure Type 2 (TDD): SSS is 3 symbols (412 samples) before PSS.
    Tdd,
}

/// E-UTRA LTE downlink bands reachable by the ESP32-S3 RFPLL (direct + 5/6 LO).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LteBand {
    /// Band 1 (2110..=2170 MHz DL, FDD, reached via 5/6 LO divider).
    Band1,
    /// Band 3 ESP32-S3 reachable subset (1842..=1880 MHz DL, FDD, 5/6 LO lower bound).
    Band3,
    /// Band 7 (2620..=2690 MHz DL, FDD, direct LO).
    Band7,
    /// Band 38 (2570..=2620 MHz DL, TDD, direct LO).
    Band38,
    /// Band 40 (2300..=2400 MHz DL, TDD, direct LO).
    Band40,
    /// Band 41 (2496..=2690 MHz DL, TDD, direct LO; overlaps Bands 38 and 7).
    Band41,
}

/// Metadata for an ESP32-S3 reachable E-UTRA downlink band.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LteBandInfo {
    /// Band variant.
    pub band: LteBand,
    /// 3GPP band number (`1`, `3`, `7`, `38`, `40`, `41`).
    pub number: u8,
    /// Reachable downlink lower edge in MHz (respects ESP32-S3 5/6 LO floor).
    pub dl_min_mhz: u32,
    /// Reachable downlink upper edge in MHz.
    pub dl_max_mhz: u32,
    /// Full 3GPP TS 36.101 `F_DL_low` in MHz.
    pub full_3gpp_dl_min_mhz: u32,
    /// Full 3GPP TS 36.101 `F_DL_high` in MHz.
    pub full_3gpp_dl_max_mhz: u32,
    /// 3GPP TS 36.101 `N_Offs-DL`.
    pub earfcn_offset: u32,
    /// Lowest reachable downlink EARFCN on ESP32-S3.
    pub earfcn_min: u32,
    /// Highest 3GPP downlink EARFCN.
    pub earfcn_max: u32,
    /// Band duplex mode.
    pub duplex: LteDuplex,
    /// `true` if tuning uses the ESP32-S3 5/6 LO divider (`1842..=2209 MHz`).
    pub uses_five_sixth_lo: bool,
    /// Short Australian / Brisbane carrier annotation.
    pub au_carrier_note: &'static str,
}

/// Table of all six ESP32-S3 reachable LTE downlink bands.
pub const LTE_BANDS: [LteBandInfo; 6] = [
    LteBandInfo {
        band: LteBand::Band1,
        number: 1,
        dl_min_mhz: 2110,
        dl_max_mhz: 2170,
        full_3gpp_dl_min_mhz: 2110,
        full_3gpp_dl_max_mhz: 2170,
        earfcn_offset: 0,
        earfcn_min: 0,
        earfcn_max: 599,
        duplex: LteDuplex::Fdd,
        uses_five_sixth_lo: true,
        au_carrier_note: "AU/Brisbane: Telstra, Optus, TPG/Vodafone (2100 MHz FDD, 5/6 LO)",
    },
    LteBandInfo {
        band: LteBand::Band3,
        number: 3,
        dl_min_mhz: 1842,
        dl_max_mhz: 1880,
        full_3gpp_dl_min_mhz: 1805,
        full_3gpp_dl_max_mhz: 1880,
        earfcn_offset: 1200,
        // 1805 + 0.1 * (1570 - 1200) = 1842.0 MHz (ESP32-S3 5/6 LO lower bound).
        earfcn_min: 1570,
        earfcn_max: 1949,
        duplex: LteDuplex::Fdd,
        uses_five_sixth_lo: true,
        au_carrier_note: "AU/Brisbane: Telstra, Optus, TPG/Vodafone (1800 MHz FDD; 1842-1880 MHz subset via 5/6 LO)",
    },
    LteBandInfo {
        band: LteBand::Band7,
        number: 7,
        dl_min_mhz: 2620,
        dl_max_mhz: 2690,
        full_3gpp_dl_min_mhz: 2620,
        full_3gpp_dl_max_mhz: 2690,
        earfcn_offset: 2750,
        earfcn_min: 2750,
        earfcn_max: 3449,
        duplex: LteDuplex::Fdd,
        uses_five_sixth_lo: false,
        au_carrier_note: "AU/Brisbane: Telstra, Optus, TPG/Vodafone (2600 MHz FDD)",
    },
    LteBandInfo {
        band: LteBand::Band38,
        number: 38,
        dl_min_mhz: 2570,
        dl_max_mhz: 2620,
        full_3gpp_dl_min_mhz: 2570,
        full_3gpp_dl_max_mhz: 2620,
        earfcn_offset: 37_750,
        earfcn_min: 37_750,
        earfcn_max: 38_249,
        duplex: LteDuplex::Tdd,
        uses_five_sixth_lo: false,
        au_carrier_note: "2600 MHz TDD (overlaps B41; uncommon in AU)",
    },
    LteBandInfo {
        band: LteBand::Band40,
        number: 40,
        dl_min_mhz: 2300,
        dl_max_mhz: 2400,
        full_3gpp_dl_min_mhz: 2300,
        full_3gpp_dl_max_mhz: 2400,
        earfcn_offset: 38_650,
        earfcn_min: 38_650,
        earfcn_max: 39_649,
        duplex: LteDuplex::Tdd,
        uses_five_sixth_lo: false,
        au_carrier_note: "AU/Brisbane: Optus (2300 MHz TDD)",
    },
    LteBandInfo {
        band: LteBand::Band41,
        number: 41,
        dl_min_mhz: 2496,
        dl_max_mhz: 2690,
        full_3gpp_dl_min_mhz: 2496,
        full_3gpp_dl_max_mhz: 2690,
        earfcn_offset: 39_650,
        earfcn_min: 39_650,
        earfcn_max: 41_589,
        duplex: LteDuplex::Tdd,
        uses_five_sixth_lo: false,
        au_carrier_note: "2500/2600 MHz TDD (overlaps B38/B7; global TDD)",
    },
];

impl LteBand {
    /// Static metadata entry for this band.
    #[inline]
    pub const fn info(self) -> &'static LteBandInfo {
        match self {
            LteBand::Band1 => &LTE_BANDS[0],
            LteBand::Band3 => &LTE_BANDS[1],
            LteBand::Band7 => &LTE_BANDS[2],
            LteBand::Band38 => &LTE_BANDS[3],
            LteBand::Band40 => &LTE_BANDS[4],
            LteBand::Band41 => &LTE_BANDS[5],
        }
    }

    /// 3GPP band number.
    #[inline]
    pub const fn number(self) -> u8 {
        self.info().number
    }

    /// Lower edge of the ESP32-S3 reachable downlink band in MHz.
    #[inline]
    pub const fn dl_min_mhz(self) -> u32 {
        self.info().dl_min_mhz
    }

    /// Upper edge of the ESP32-S3 reachable downlink band in MHz.
    #[inline]
    pub const fn dl_max_mhz(self) -> u32 {
        self.info().dl_max_mhz
    }

    /// Full 3GPP TS 36.101 `F_DL_low` in MHz.
    #[inline]
    pub const fn full_3gpp_dl_min_mhz(self) -> u32 {
        self.info().full_3gpp_dl_min_mhz
    }

    /// Full 3GPP TS 36.101 `F_DL_high` in MHz.
    #[inline]
    pub const fn full_3gpp_dl_max_mhz(self) -> u32 {
        self.info().full_3gpp_dl_max_mhz
    }

    /// 3GPP TS 36.101 `N_Offs-DL`.
    #[inline]
    pub const fn earfcn_offset(self) -> u32 {
        self.info().earfcn_offset
    }

    /// Lowest ESP32-S3 reachable downlink EARFCN.
    #[inline]
    pub const fn earfcn_min(self) -> u32 {
        self.info().earfcn_min
    }

    /// Highest 3GPP downlink EARFCN.
    #[inline]
    pub const fn earfcn_max(self) -> u32 {
        self.info().earfcn_max
    }

    /// Default duplex scheme of this band.
    #[inline]
    pub const fn duplex(self) -> LteDuplex {
        self.info().duplex
    }

    /// Returns `true` when this band requires the ESP32-S3 5/6 LO divider.
    #[inline]
    pub const fn uses_five_sixth_lo(self) -> bool {
        self.info().uses_five_sixth_lo
    }

    /// Australian / Brisbane carrier note.
    #[inline]
    pub const fn au_carrier_note(self) -> &'static str {
        self.info().au_carrier_note
    }

    /// Returns `true` if `freq_mhz` lies inside this band's ESP32-S3 reachable DL range.
    #[inline]
    pub const fn contains_mhz(self, freq_mhz: u32) -> bool {
        let info = self.info();
        freq_mhz >= info.dl_min_mhz && freq_mhz <= info.dl_max_mhz
    }

    /// Returns `true` if `freq_khz` lies inside this band's ESP32-S3 reachable DL range.
    #[inline]
    pub const fn contains_khz(self, freq_khz: u32) -> bool {
        let info = self.info();
        freq_khz >= info.dl_min_mhz * 1000 && freq_khz <= info.dl_max_mhz * 1000
    }
}

/// Convert an ESP32-S3 reachable downlink EARFCN to `(LteBand, freq_khz)`.
///
/// Uses the exact 3GPP TS 36.101 §5.7.3 formula:
/// `F_DL = F_DL_low + 0.1 MHz * (N_DL - N_Offs-DL)`.
/// Returns `None` if `earfcn` is outside the six reachable bands (including
/// Band 3 channels below 1842 MHz, i.e. EARFCN `1200..=1569`).
pub const fn earfcn_to_khz(earfcn: u32) -> Option<(LteBand, u32)> {
    let mut i = 0usize;
    while i < LTE_BANDS.len() {
        let info = &LTE_BANDS[i];
        if earfcn >= info.earfcn_min && earfcn <= info.earfcn_max {
            let freq_khz = info.full_3gpp_dl_min_mhz * 1000 + (earfcn - info.earfcn_offset) * 100;
            return Some((info.band, freq_khz));
        }
        i += 1;
    }
    None
}

/// Convert an ESP32-S3 reachable downlink EARFCN to `(LteBand, freq_mhz)` (rounded).
#[inline]
pub const fn earfcn_to_mhz(earfcn: u32) -> Option<(LteBand, u32)> {
    match earfcn_to_khz(earfcn) {
        Some((band, khz)) => Some((band, (khz + 500) / 1000)),
        None => None,
    }
}

/// Convert a downlink frequency in kHz within `band` to its 3GPP EARFCN.
///
/// Returns `None` if `freq_khz` is outside the band's ESP32-S3 reachable range
/// or is not aligned to the 100 kHz E-UTRA channel raster.
pub const fn khz_to_earfcn(band: LteBand, freq_khz: u32) -> Option<u32> {
    let info = band.info();
    let f_low_khz = info.full_3gpp_dl_min_mhz * 1000;
    let max_khz = f_low_khz + (info.earfcn_max - info.earfcn_offset) * 100;
    if freq_khz < info.dl_min_mhz * 1000 || freq_khz > max_khz {
        return None;
    }
    let delta_khz = freq_khz - f_low_khz;
    if delta_khz % 100 != 0 {
        return None;
    }
    Some(info.earfcn_offset + delta_khz / 100)
}

/// Convert an integer downlink frequency in MHz within `band` to its 3GPP EARFCN.
#[inline]
pub const fn mhz_to_earfcn(band: LteBand, freq_mhz: u32) -> Option<u32> {
    khz_to_earfcn(band, freq_mhz * 1000)
}

/// Return the primary ESP32-S3 reachable LTE band containing `freq_mhz`.
///
/// Bands are checked in specificity order (`Band1`, `Band3`, `Band7`, `Band38`,
/// `Band40`, then wide-overlap `Band41`). Use [`LteBand::contains_mhz`] when
/// enumerating overlapping TDD/FDD allocations such as Band 41 over Bands 38/7.
pub const fn band_for_freq_mhz(freq_mhz: u32) -> Option<LteBand> {
    let mut i = 0usize;
    while i < LTE_BANDS.len() {
        let info = &LTE_BANDS[i];
        if freq_mhz >= info.dl_min_mhz && freq_mhz <= info.dl_max_mhz {
            return Some(info.band);
        }
        i += 1;
    }
    None
}
