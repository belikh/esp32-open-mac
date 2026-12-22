//! LTE operating band definitions, ESP32-S3 native RFPLL compatibility, and TDD subframe maps.
//!
//! Focuses on bands relevant to the ESP32-S3 validated `2.0..=2.8 GHz` RFPLL tuning range
//! (3GPP TS 36.101 §5.5 and TS 36.211 Tables 4.2-1 / 4.2-2).

use crate::phy::fft::CyclicPrefix;
use crate::{LteError, LteResult};

/// Lower bound of the validated ESP32-S3 native RFPLL tuning window (MHz).
pub const ESP32S3_RFPLL_MIN_MHZ: u16 = 2000;
/// Upper bound of the validated ESP32-S3 native RFPLL tuning window (MHz).
pub const ESP32S3_RFPLL_MAX_MHZ: u16 = 2800;

/// LTE duplexing scheme.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DuplexMode {
    /// Frequency Division Duplex (separate DL and UL carrier frequencies).
    Fdd,
    /// Time Division Duplex (shared carrier frequency alternating `D`, `S`, `U` subframes).
    Tdd,
}

/// Direction of a single `1.0 ms` LTE subframe.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SubframeDirection {
    /// Downlink subframe (`D`).
    Downlink,
    /// Special TDD subframe (`S`: DwPTS, guard period, UpPTS).
    Special,
    /// Uplink subframe (`U`).
    Uplink,
}

impl SubframeDirection {
    /// Returns `'D'`, `'S'`, or `'U'`.
    #[inline]
    pub const fn as_char(self) -> char {
        match self {
            Self::Downlink => 'D',
            Self::Special => 'S',
            Self::Uplink => 'U',
        }
    }
}

/// Static radio specification and ESP32-S3 feasibility metadata for an E-UTRA band.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LteBandSpec {
    /// 3GPP E-UTRA operating band number (e.g. `40`, `41`, `7`, `1`, `3`).
    pub band: u8,
    /// Duplexing mode (`Fdd` or `Tdd`).
    pub duplex: DuplexMode,
    /// Downlink lower band edge (MHz).
    pub dl_low_mhz: u16,
    /// Downlink upper band edge (MHz).
    pub dl_high_mhz: u16,
    /// Uplink lower band edge (MHz).
    pub ul_low_mhz: u16,
    /// Uplink upper band edge (MHz).
    pub ul_high_mhz: u16,
    /// 3GPP TS 36.101 `N_Offs-DL` for EARFCN conversion.
    pub dl_earfcn_offset: u32,
    /// 3GPP TS 36.101 `N_Offs-UL` for EARFCN conversion.
    pub ul_earfcn_offset: u32,
    /// Whether downlink frequencies lie inside the validated `2.0..=2.8 GHz` ESP32-S3 RFPLL range.
    pub esp32s3_dl_supported: bool,
    /// Whether uplink frequencies lie inside the validated `2.0..=2.8 GHz` ESP32-S3 RFPLL range.
    pub esp32s3_ul_supported: bool,
    /// Whether full-duplex FDD operation would normally require an external RF duplexer.
    pub requires_duplexer: bool,
    /// DL-to-UL retune delta in MHz (`0` for TDD; `120` for Band 7 half-duplex FDD).
    pub retune_delta_mhz: u16,
    /// Engineering summary in plain language.
    pub note: &'static str,
}

impl LteBandSpec {
    /// Returns `true` when `freq_mhz` lies within the validated ESP32-S3 RFPLL window.
    #[inline]
    pub const fn is_freq_in_rfpll_range(freq_mhz: u16) -> bool {
        freq_mhz >= ESP32S3_RFPLL_MIN_MHZ && freq_mhz <= ESP32S3_RFPLL_MAX_MHZ
    }

    /// Returns `true` if the band supports native single-LO half-duplex TDD on ESP32-S3.
    #[inline]
    pub const fn supports_tdd_no_duplexer(&self) -> bool {
        matches!(self.duplex, DuplexMode::Tdd)
            && self.esp32s3_dl_supported
            && self.esp32s3_ul_supported
            && !self.requires_duplexer
    }

    /// Returns `true` if a given downlink frequency (MHz) belongs to this band.
    #[inline]
    pub const fn contains_dl_mhz(&self, freq_mhz: u16) -> bool {
        freq_mhz >= self.dl_low_mhz && freq_mhz <= self.dl_high_mhz
    }

    /// Returns `true` if a given uplink frequency (MHz) belongs to this band.
    #[inline]
    pub const fn contains_ul_mhz(&self, freq_mhz: u16) -> bool {
        freq_mhz >= self.ul_low_mhz && freq_mhz <= self.ul_high_mhz
    }

    /// Converts a downlink EARFCN to centre frequency in MHz (`100 kHz` step).
    pub fn dl_freq_mhz_for_earfcn(&self, earfcn: u32) -> Option<f32> {
        let span = u32::from(self.dl_high_mhz - self.dl_low_mhz) * 10;
        if earfcn < self.dl_earfcn_offset || earfcn >= self.dl_earfcn_offset + span {
            return None;
        }
        Some(self.dl_low_mhz as f32 + (earfcn - self.dl_earfcn_offset) as f32 * 0.1)
    }

    /// Converts an uplink EARFCN to centre frequency in MHz (`100 kHz` step).
    pub fn ul_freq_mhz_for_earfcn(&self, earfcn: u32) -> Option<f32> {
        let span = u32::from(self.ul_high_mhz - self.ul_low_mhz) * 10;
        if earfcn < self.ul_earfcn_offset || earfcn >= self.ul_earfcn_offset + span {
            return None;
        }
        Some(self.ul_low_mhz as f32 + (earfcn - self.ul_earfcn_offset) as f32 * 0.1)
    }
}

/// E-UTRA Band 38 TDD (`2570..=2620 MHz`) — native single-LO fit, no simultaneous duplexer needed.
pub const BAND_38: LteBandSpec = LteBandSpec {
    band: 38,
    duplex: DuplexMode::Tdd,
    dl_low_mhz: 2570,
    dl_high_mhz: 2620,
    ul_low_mhz: 2570,
    ul_high_mhz: 2620,
    dl_earfcn_offset: 37_750,
    ul_earfcn_offset: 37_750,
    esp32s3_dl_supported: true,
    esp32s3_ul_supported: true,
    requires_duplexer: false,
    retune_delta_mhz: 0,
    note: "Band 38 TDD sits inside the validated 2.0..=2.8 GHz RFPLL range; no simultaneous duplexer needed.",
};

/// E-UTRA Band 40 TDD (`2300..=2400 MHz`) — native single-LO fit, no simultaneous duplexer needed.
pub const BAND_40: LteBandSpec = LteBandSpec {
    band: 40,
    duplex: DuplexMode::Tdd,
    dl_low_mhz: 2300,
    dl_high_mhz: 2400,
    ul_low_mhz: 2300,
    ul_high_mhz: 2400,
    dl_earfcn_offset: 38_650,
    ul_earfcn_offset: 38_650,
    esp32s3_dl_supported: true,
    esp32s3_ul_supported: true,
    requires_duplexer: false,
    retune_delta_mhz: 0,
    note: "Band 40 TDD sits inside the validated 2.0..=2.8 GHz RFPLL range; no simultaneous duplexer needed.",
};

/// E-UTRA Band 41 TDD (`2496..=2690 MHz`) — native single-LO fit, no simultaneous duplexer needed.
pub const BAND_41: LteBandSpec = LteBandSpec {
    band: 41,
    duplex: DuplexMode::Tdd,
    dl_low_mhz: 2496,
    dl_high_mhz: 2690,
    ul_low_mhz: 2496,
    ul_high_mhz: 2690,
    dl_earfcn_offset: 39_650,
    ul_earfcn_offset: 39_650,
    esp32s3_dl_supported: true,
    esp32s3_ul_supported: true,
    requires_duplexer: false,
    retune_delta_mhz: 0,
    note: "Band 41 TDD sits inside the validated 2.0..=2.8 GHz RFPLL range; no simultaneous duplexer needed.",
};

/// E-UTRA Band 7 FDD (`2620..=2690 MHz` DL, `2500..=2570 MHz` UL) — half-duplex fast-lock `120 MHz`.
pub const BAND_7: LteBandSpec = LteBandSpec {
    band: 7,
    duplex: DuplexMode::Fdd,
    dl_low_mhz: 2620,
    dl_high_mhz: 2690,
    ul_low_mhz: 2500,
    ul_high_mhz: 2570,
    dl_earfcn_offset: 2_750,
    ul_earfcn_offset: 20_750,
    esp32s3_dl_supported: true,
    esp32s3_ul_supported: true,
    requires_duplexer: true,
    retune_delta_mhz: 120,
    note: "Band 7 FDD DL/UL both fit 2.0..=2.8 GHz; single-LO operation uses half-duplex fast-lock retuning with a 120 MHz delta.",
};

/// E-UTRA Band 1 FDD (`2110..=2170 MHz` DL, `1920..=1980 MHz` UL) — DL only on native ESP32-S3.
pub const BAND_1: LteBandSpec = LteBandSpec {
    band: 1,
    duplex: DuplexMode::Fdd,
    dl_low_mhz: 2110,
    dl_high_mhz: 2170,
    ul_low_mhz: 1920,
    ul_high_mhz: 1980,
    dl_earfcn_offset: 0,
    ul_earfcn_offset: 18_000,
    esp32s3_dl_supported: true,
    esp32s3_ul_supported: false,
    requires_duplexer: true,
    retune_delta_mhz: 190,
    note: "Band 1 UL (1920..=1980 MHz) sits below the validated 2.0..=2.8 GHz RFPLL range.",
};

/// E-UTRA Band 3 FDD (`1805..=1880 MHz` DL, `1710..=1785 MHz` UL) — outside native ESP32-S3 range.
pub const BAND_3: LteBandSpec = LteBandSpec {
    band: 3,
    duplex: DuplexMode::Fdd,
    dl_low_mhz: 1805,
    dl_high_mhz: 1880,
    ul_low_mhz: 1710,
    ul_high_mhz: 1785,
    dl_earfcn_offset: 1_200,
    ul_earfcn_offset: 19_200,
    esp32s3_dl_supported: false,
    esp32s3_ul_supported: false,
    requires_duplexer: true,
    retune_delta_mhz: 95,
    note: "Band 3 DL (1805..=1880 MHz) and UL (1710..=1785 MHz) both sit below the validated 2.0..=2.8 GHz RFPLL range.",
};

/// All band profiles described by `openmac-lte::ul`.
pub const SUPPORTED_BANDS: &[LteBandSpec] = &[BAND_38, BAND_40, BAND_41, BAND_7, BAND_1, BAND_3];

/// Looks up a band profile by 3GPP E-UTRA band number.
pub fn band_by_number(band: u8) -> Option<&'static LteBandSpec> {
    SUPPORTED_BANDS.iter().find(|spec| spec.band == band)
}

use SubframeDirection::{Downlink as D, Special as S, Uplink as U};

/// 3GPP TS 36.211 Table 4.2-2 TDD UL/DL configurations `0..=6` (10 subframes per radio frame).
pub const TDD_UL_DL_CONFIGS: [[SubframeDirection; 10]; 7] = [
    // Config 0 (5 ms switch-point periodicity)
    [D, S, U, U, U, D, S, U, U, U],
    // Config 1 (5 ms)
    [D, S, U, U, D, D, S, U, U, D],
    // Config 2 (5 ms)
    [D, S, U, D, D, D, S, U, D, D],
    // Config 3 (10 ms)
    [D, S, U, U, U, D, D, D, D, D],
    // Config 4 (10 ms)
    [D, S, U, U, D, D, D, D, D, D],
    // Config 5 (10 ms)
    [D, S, U, D, D, D, D, D, D, D],
    // Config 6 (5 ms)
    [D, S, U, U, U, D, S, U, U, D],
];

/// Returns the direction (`D`, `S`, or `U`) of `subframe` (`0..=9`) for `tdd_config` (`0..=6`).
pub fn tdd_subframe_direction(tdd_config: u8, subframe: u8) -> LteResult<SubframeDirection> {
    if tdd_config > 6 || subframe > 9 {
        return Err(LteError::InvalidArg);
    }
    Ok(TDD_UL_DL_CONFIGS[tdd_config as usize][subframe as usize])
}

/// Returns the downlink-to-uplink switch-point periodicity (`5` or `10` ms) for `tdd_config`.
pub fn tdd_switch_period_ms(tdd_config: u8) -> LteResult<u8> {
    match tdd_config {
        0 | 1 | 2 | 6 => Ok(5),
        3 | 4 | 5 => Ok(10),
        _ => Err(LteError::InvalidArg),
    }
}

/// Counts the number of full uplink (`U`) subframes per `10 ms` frame for `tdd_config`.
pub fn tdd_ul_subframe_count(tdd_config: u8) -> LteResult<usize> {
    if tdd_config > 6 {
        return Err(LteError::InvalidArg);
    }
    let mut count = 0usize;
    for &dir in &TDD_UL_DL_CONFIGS[tdd_config as usize] {
        if dir == SubframeDirection::Uplink {
            count += 1;
        }
    }
    Ok(count)
}

/// Returns `(DwPTS, GP, UpPTS)` OFDM symbol counts for TDD special subframe configuration
/// (3GPP TS 36.211 Table 4.2-1: normal CP `0..=8`, extended CP `0..=6`).
pub fn tdd_special_subframe_symbols(ssf_config: u8, cp: CyclicPrefix) -> LteResult<(u8, u8, u8)> {
    const NORMAL: [(u8, u8, u8); 9] = [
        (3, 10, 1),
        (9, 4, 1),
        (10, 3, 1),
        (11, 2, 1),
        (12, 1, 1),
        (3, 9, 2),
        (9, 3, 2),
        (10, 2, 2),
        (11, 1, 2),
    ];
    const EXTENDED: [(u8, u8, u8); 7] = [
        (3, 8, 1),
        (8, 3, 1),
        (9, 2, 1),
        (10, 1, 1),
        (3, 7, 2),
        (8, 2, 2),
        (9, 1, 2),
    ];
    match cp {
        CyclicPrefix::Normal => NORMAL
            .get(ssf_config as usize)
            .copied()
            .ok_or(LteError::InvalidArg),
        CyclicPrefix::Extended => EXTENDED
            .get(ssf_config as usize)
            .copied()
            .ok_or(LteError::InvalidArg),
    }
}
