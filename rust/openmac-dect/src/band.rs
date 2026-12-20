//! DECT regional band metadata and honest ESP32-S3 RFPLL capability flags.
//!
//! All DECT allocations (`1880..=1900 MHz` EU, `1920..=1930 MHz` US DECT 6.0, and
//! DECT-2020 NR+ `1.9 GHz`) fall below the ESP32-S3 native ~2.0–2.8 GHz RFPLL range,
//! so every band descriptor marks `esp32s3_supported = false`.

/// Channel raster spacing across classic DECT and DECT-2020 NR+ narrowband profiles (kHz).
pub const DECT_CARRIER_SPACING_KHZ: u32 = 1_728;

/// Errors returned when validating a DECT band or carrier index.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DectBandError {
    /// Carrier index exceeds the band's carrier count.
    InvalidCarrier,
    /// Selected band is outside ESP32-S3 native RFPLL range (`host IQ only`).
    UnsupportedByEsp32S3,
}

/// DECT regional / standard allocation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DectRegion {
    /// ETSI EU DECT (`1880..=1900 MHz`, 10 carriers).
    Eu1880,
    /// US UPCS / DECT 6.0 (`1920..=1930 MHz`, 5 carriers).
    Us1920,
    /// ETSI DECT-2020 NR+ Band 1 (`1880..=1900 MHz`, `1.9 GHz` class, metadata only).
    Dect2020NrPlus1900,
}

/// Static descriptor for a DECT frequency band.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DectBand {
    /// Region/standard identifier.
    pub region: DectRegion,
    /// Human-readable label.
    pub name: &'static str,
    /// Lower band edge (kHz).
    pub start_khz: u32,
    /// Upper band edge (kHz).
    pub end_khz: u32,
    /// Carrier spacing (kHz), `1728` kHz for standard DECT.
    pub carrier_spacing_khz: u32,
    /// Number of RF carriers in this band.
    pub carrier_count: u8,
    /// Carrier 0 centre frequency (kHz).
    pub carrier0_khz: u32,
    /// Direction of carrier index progression (`true` = descending, EU ETSI convention).
    pub descending_carriers: bool,
    /// Whether ESP32-S3 native RFPLL can tune this band (`false` for all DECT bands).
    pub esp32s3_supported: bool,
}

impl DectBand {
    /// Compute centre frequency (kHz) of carrier `idx` (`0..self.carrier_count`).
    pub const fn carrier_freq_khz(&self, idx: u8) -> Result<u32, DectBandError> {
        if idx >= self.carrier_count {
            return Err(DectBandError::InvalidCarrier);
        }
        let offset = idx as u32 * self.carrier_spacing_khz;
        if self.descending_carriers {
            Ok(self.carrier0_khz - offset)
        } else {
            Ok(self.carrier0_khz + offset)
        }
    }

    /// Guarded hardware-tuning check: always returns [`DectBandError::UnsupportedByEsp32S3`]
    /// because DECT bands sit below the ESP32-S3 ~2.0–2.8 GHz RFPLL.
    pub const fn check_esp32s3_tune(&self) -> Result<(), DectBandError> {
        if self.esp32s3_supported {
            Ok(())
        } else {
            Err(DectBandError::UnsupportedByEsp32S3)
        }
    }
}

/// EU DECT (`1880..=1900 MHz`, 10 carriers: `1897.344 - c * 1.728 MHz`, `esp32s3_supported = false`).
pub const EU_DECT_BAND: DectBand = DectBand {
    region: DectRegion::Eu1880,
    name: "EU DECT (1880-1900 MHz, 10 carriers)",
    start_khz: 1_880_000,
    end_khz: 1_900_000,
    carrier_spacing_khz: DECT_CARRIER_SPACING_KHZ,
    carrier_count: 10,
    carrier0_khz: 1_897_344,
    descending_carriers: true,
    esp32s3_supported: false,
};

/// US DECT 6.0 / UPCS (`1920..=1930 MHz`, 5 carriers: `1921.536 + c * 1.728 MHz`, `esp32s3_supported = false`).
pub const US_DECT60_BAND: DectBand = DectBand {
    region: DectRegion::Us1920,
    name: "US DECT 6.0 (1920-1930 MHz, 5 carriers)",
    start_khz: 1_920_000,
    end_khz: 1_930_000,
    carrier_spacing_khz: DECT_CARRIER_SPACING_KHZ,
    carrier_count: 5,
    carrier0_khz: 1_921_536,
    descending_carriers: false,
    esp32s3_supported: false,
};

/// DECT-2020 NR+ Band 1 (`1880..=1900 MHz`, `1.9 GHz` class, metadata only, `esp32s3_supported = false`).
pub const DECT2020_NR_PLUS_1900_BAND: DectBand = DectBand {
    region: DectRegion::Dect2020NrPlus1900,
    name: "DECT-2020 NR+ 1.9 GHz (1880-1900 MHz)",
    start_khz: 1_880_000,
    end_khz: 1_900_000,
    carrier_spacing_khz: DECT_CARRIER_SPACING_KHZ,
    carrier_count: 10,
    carrier0_khz: 1_897_344,
    descending_carriers: true,
    esp32s3_supported: false,
};

/// All defined DECT bands (every entry reports `esp32s3_supported == false`).
pub const ALL_DECT_BANDS: [DectBand; 3] = [
    EU_DECT_BAND,
    US_DECT60_BAND,
    DECT2020_NR_PLUS_1900_BAND,
];
