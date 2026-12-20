//! NTN and Mobile-Satellite Services (MSS) band definitions and ESP32-S3 RF capability honesty.
//!
//! Only 3GPP Rel-17 `n256` S-band downlink (`2170..=2200 MHz`) falls within the ESP32-S3
//! `5/6` RFPLL divider range (`2000..=2200 MHz`). L-band bands (`n255`, Iridium, Inmarsat/BGAN)
//! are strictly host-IQ only.

use crate::error::{NtnError, NtnResult};
use crate::math::{sqrt_f64, DEG_TO_RAD};

/// Standard Earth equatorial radius in metres (WGS-84).
const EARTH_RADIUS_M: f64 = 6_378_137.0;
/// Earth standard gravitational parameter (`GM`) in `m^3/s^2`.
const MU_EARTH_M3_S2: f64 = 3.986_004_418e14;
/// Speed of light in vacuum in `m/s`.
const SPEED_OF_LIGHT_M_S: f64 = 299_792_458.0;

/// ESP32-S3 `5/6` RFPLL divider tuneable window (downlink capture only).
pub const ESP32S3_DIV56_MIN_MHZ: f64 = 2000.0;
pub const ESP32S3_DIV56_MAX_MHZ: f64 = 2200.0;

/// Supported MSS / NTN band identifiers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BandId {
    /// 3GPP Rel-17 NTN `n256` S-band (`DL 2170..=2200 MHz`, `UL 1980..=2010 MHz`).
    N256SBand,
    /// 3GPP Rel-17 NTN `n255` L-band (`DL 1525..=1559 MHz`, `UL 1626.5..=1660.5 MHz`).
    N255LBand,
    /// Iridium L-band (`1616..=1626.5 MHz`, `41.667 kHz` QPSK).
    IridiumLBand,
    /// Inmarsat / BGAN L-band (`DL 1525..=1559 MHz`, `UL 1626.5..=1660.5 MHz`).
    InmarsatBganLBand,
}

/// Static band specification including honest ESP32-S3 RF hardware capability flags.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct BandSpec {
    pub id: BandId,
    pub name: &'static str,
    pub dl_min_mhz: f64,
    pub dl_max_mhz: f64,
    pub ul_min_mhz: f64,
    pub ul_max_mhz: f64,
    pub channel_raster_khz: f64,
    pub dl_esp32s3_supported: bool,
    pub ul_esp32s3_supported: bool,
    pub modulation_summary: &'static str,
}

impl BandSpec {
    /// Return `true` when `freq_mhz` lies within the downlink allocation.
    #[inline]
    pub const fn dl_contains_mhz(&self, freq_mhz: f64) -> bool {
        freq_mhz >= self.dl_min_mhz && freq_mhz <= self.dl_max_mhz
    }

    /// Return `true` when `freq_mhz` lies within the uplink allocation.
    #[inline]
    pub const fn ul_contains_mhz(&self, freq_mhz: f64) -> bool {
        freq_mhz >= self.ul_min_mhz && freq_mhz <= self.ul_max_mhz
    }

    /// Enforce ESP32-S3 downlink hardware compatibility for this band and target frequency.
    pub fn require_esp32s3_dl(&self, freq_mhz: f64) -> NtnResult<()> {
        if !self.dl_contains_mhz(freq_mhz) {
            return Err(NtnError::InvalidRange);
        }
        if !self.dl_esp32s3_supported
            || !(freq_mhz >= ESP32S3_DIV56_MIN_MHZ && freq_mhz <= ESP32S3_DIV56_MAX_MHZ)
        {
            return Err(NtnError::UnsupportedHardwareBand);
        }
        Ok(())
    }
}

/// 3GPP Rel-17 NTN `n256` S-band. Downlink sits inside the ESP32-S3 `5/6` divider (`2.0..=2.2 GHz`).
pub const BAND_N256_S: BandSpec = BandSpec {
    id: BandId::N256SBand,
    name: "n256 S-band (3GPP Rel-17 NTN)",
    dl_min_mhz: 2170.0,
    dl_max_mhz: 2200.0,
    ul_min_mhz: 1980.0,
    ul_max_mhz: 2010.0,
    channel_raster_khz: 100.0,
    dl_esp32s3_supported: true,
    ul_esp32s3_supported: false,
    modulation_summary: "NR/OFDM NTN (DL fits ESP32-S3 5/6 divider 2.0-2.2 GHz)",
};

/// 3GPP Rel-17 NTN `n255` L-band (host IQ only; outside ESP32-S3 RFPLL range).
pub const BAND_N255_L: BandSpec = BandSpec {
    id: BandId::N255LBand,
    name: "n255 L-band (3GPP Rel-17 NTN)",
    dl_min_mhz: 1525.0,
    dl_max_mhz: 1559.0,
    ul_min_mhz: 1626.5,
    ul_max_mhz: 1660.5,
    channel_raster_khz: 100.0,
    dl_esp32s3_supported: false,
    ul_esp32s3_supported: false,
    modulation_summary: "NR/NB-IoT NTN (host IQ only)",
};

/// Iridium L-band TDD/TDMA (`41.667 kHz` channel raster, `25 ksymbols/s` DQPSK/QPSK).
pub const BAND_IRIDIUM_L: BandSpec = BandSpec {
    id: BandId::IridiumLBand,
    name: "Iridium L-band MSS",
    dl_min_mhz: 1616.0,
    dl_max_mhz: 1626.5,
    ul_min_mhz: 1616.0,
    ul_max_mhz: 1626.5,
    channel_raster_khz: 41.666_666_666_666_664,
    dl_esp32s3_supported: false,
    ul_esp32s3_supported: false,
    modulation_summary: "41.667 kHz raster, 25 ksps DQPSK/QPSK TDMA (host IQ only)",
};

/// Inmarsat / BGAN L-band metadata (host IQ only).
pub const BAND_INMARSAT_BGAN_L: BandSpec = BandSpec {
    id: BandId::InmarsatBganLBand,
    name: "Inmarsat/BGAN L-band MSS",
    dl_min_mhz: 1525.0,
    dl_max_mhz: 1559.0,
    ul_min_mhz: 1626.5,
    ul_max_mhz: 1660.5,
    channel_raster_khz: 200.0,
    dl_esp32s3_supported: false,
    ul_esp32s3_supported: false,
    modulation_summary: "GEO L-band MSS metadata (host IQ only)",
};

/// Catalogue of all NTN / MSS band presets.
pub const ALL_BANDS: [BandSpec; 4] = [
    BAND_N256_S,
    BAND_N255_L,
    BAND_IRIDIUM_L,
    BAND_INMARSAT_BGAN_L,
];

/// Look up a static band specification by identifier.
#[inline]
pub const fn band_spec(id: BandId) -> &'static BandSpec {
    match id {
        BandId::N256SBand => &BAND_N256_S,
        BandId::N255LBand => &BAND_N255_L,
        BandId::IridiumLBand => &BAND_IRIDIUM_L,
        BandId::InmarsatBganLBand => &BAND_INMARSAT_BGAN_L,
    }
}

/// Compute nominal centre frequency in MHz for an Iridium `41.667 kHz` channel index (`0..=251`).
pub fn iridium_channel_freq_mhz(channel: u16) -> NtnResult<f64> {
    if channel > 251 {
        return Err(NtnError::InvalidRange);
    }
    let freq = 1616.0 + (channel as f64 + 0.5) * (41.666_666_666_666_664 / 1000.0);
    if !BAND_IRIDIUM_L.dl_contains_mhz(freq) {
        return Err(NtnError::InvalidRange);
    }
    Ok(freq)
}

/// Canonical satellite orbital altitude presets per 3GPP TR 38.821 / Rel-17 NTN.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OrbitProfile {
    /// Low Earth Orbit at `600 km` altitude (regenerative/transparent LEO).
    Leo600km,
    /// Low Earth Orbit at `1200 km` altitude.
    Leo1200km,
    /// Medium Earth Orbit at `8000 km` altitude.
    Meo8000km,
    /// Geostationary Earth Orbit at `35,786 km` altitude.
    Geo35786km,
}

impl OrbitProfile {
    /// Nominal circular altitude above Earth's equatorial surface in metres.
    #[inline]
    pub const fn altitude_m(self) -> f64 {
        match self {
            Self::Leo600km => 600_000.0,
            Self::Leo1200km => 1_200_000.0,
            Self::Meo8000km => 8_000_000.0,
            Self::Geo35786km => 35_786_000.0,
        }
    }

    /// Semi-major axis (`R_e + altitude`) in metres.
    #[inline]
    pub const fn orbital_radius_m(self) -> f64 {
        EARTH_RADIUS_M + self.altitude_m()
    }

    /// Default orbital inclination in degrees (polar-like for LEO/MEO, equatorial for GEO).
    #[inline]
    pub const fn default_inclination_deg(self) -> f64 {
        match self {
            Self::Leo600km => 86.4,
            Self::Leo1200km => 55.0,
            Self::Meo8000km => 45.0,
            Self::Geo35786km => 0.0,
        }
    }

    /// Recommended `SIB19` `ntn-UlSyncValidityDuration` (`T430`) in seconds.
    #[inline]
    pub const fn ul_sync_validity_s(self) -> u16 {
        match self {
            Self::Leo600km => 15,
            Self::Leo1200km => 30,
            Self::Meo8000km => 120,
            Self::Geo35786km => 900,
        }
    }

    /// Representative `cellSpecificKoffset` in `1 ms` slots (`15 kHz` SCS).
    #[inline]
    pub const fn typical_k_offset_ms(self) -> u16 {
        match self {
            Self::Leo600km => 25,
            Self::Leo1200km => 45,
            Self::Meo8000km => 120,
            Self::Geo35786km => 540,
        }
    }

    /// Circular Keplerian orbital speed in metres per second (inertial frame).
    #[inline]
    pub fn orbital_speed_m_s(self) -> f64 {
        sqrt_f64(MU_EARTH_M3_S2 / self.orbital_radius_m())
    }

    /// Orbital period in seconds.
    #[inline]
    pub fn orbital_period_s(self) -> f64 {
        core::f64::consts::TAU * self.orbital_radius_m() / self.orbital_speed_m_s()
    }

    /// Upper-bound service-link Doppler shift in Hz (ignoring Earth rotation cancellation).
    #[inline]
    pub fn max_doppler_hz(self, carrier_hz: f64, min_elevation_deg: f64) -> f64 {
        let cos_el = crate::math::cos_f64(min_elevation_deg * DEG_TO_RAD);
        let max_radial_speed =
            self.orbital_speed_m_s() * (EARTH_RADIUS_M / self.orbital_radius_m()) * cos_el;
        match self {
            Self::Geo35786km => 0.0,
            _ => max_radial_speed * carrier_hz / SPEED_OF_LIGHT_M_S,
        }
    }

    /// Approximate one-way minimum (zenith) and maximum (horizon `0 deg`) service-link RTT in ms.
    #[inline]
    pub fn service_rtt_range_ms(self) -> (f64, f64) {
        let h = self.altitude_m();
        let r = self.orbital_radius_m();
        let d_min = h;
        let d_max = sqrt_f64(r * r - EARTH_RADIUS_M * EARTH_RADIUS_M);
        (
            2.0 * d_min * 1000.0 / SPEED_OF_LIGHT_M_S,
            2.0 * d_max * 1000.0 / SPEED_OF_LIGHT_M_S,
        )
    }
}
