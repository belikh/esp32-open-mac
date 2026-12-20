//! Explicit ExpressLRS RF band profiles and hardware capability honesty checks.

use crate::{ElrsError, ElrsResult};

/// Supported ExpressLRS RF band identifiers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BandId {
    /// 2.4 GHz ISM band (`2400..=2483 MHz`), natively supported on ESP32-S3 RF hardware.
    Band2G4,
    /// 915 MHz FCC ISM sub-GHz band (`902..=928 MHz`), host-only IQ DSP.
    Band915,
    /// 868 MHz ETSI SRD sub-GHz band (`863..=870 MHz`), host-only IQ DSP.
    Band868,
    /// 433 MHz ISM sub-GHz band (`433.05..=434.79 MHz`), host-only IQ DSP.
    Band433,
}

/// Physical-layer modulation family.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ModulationKind {
    /// LoRa Chirp Spread Spectrum (CSS).
    Lora,
    /// Fast Long-Range Communication (2.4 GHz GFSK-like mode).
    Flrc,
}

/// Explicit capabilities and RF tuning limits for an ExpressLRS band.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BandProfile {
    pub id: BandId,
    pub name: &'static str,
    pub freq_min_hz: u32,
    pub freq_max_hz: u32,
    /// `true` only when native ESP32-S3 2.4 GHz RF hardware can tune this band.
    pub esp32s3_supported: bool,
    pub lora_bandwidths_hz: &'static [u32],
    pub lora_sf_min: u8,
    pub lora_sf_max: u8,
    pub flrc_bitrates_bps: &'static [u32],
    pub default_num_channels: u16,
    pub channel_spacing_hz: u32,
}

/// 2.4 GHz ISM band profile (`2400..=2483 MHz`).
///
/// LoRa CSS supports `BW = 250 / 500 / 812 kHz` (`812_000 Hz` or SX1280 exact `812_500 Hz`) with
/// `SF5..=SF8`; FLRC supports `650 kbit/s` and `1.3 Mbit/s`.
pub const BAND_2G4: BandProfile = BandProfile {
    id: BandId::Band2G4,
    name: "2.4 GHz ISM",
    freq_min_hz: 2_400_000_000,
    freq_max_hz: 2_483_000_000,
    esp32s3_supported: true,
    lora_bandwidths_hz: &[250_000, 500_000, 812_500],
    lora_sf_min: 5,
    lora_sf_max: 8,
    flrc_bitrates_bps: &[650_000, 1_300_000],
    default_num_channels: 80,
    channel_spacing_hz: 1_000_000,
};

/// 915 MHz sub-GHz band profile (`902..=928 MHz`). Host IQ DSP only (`esp32s3_supported = false`).
pub const BAND_915: BandProfile = BandProfile {
    id: BandId::Band915,
    name: "915 MHz Sub-GHz",
    freq_min_hz: 902_000_000,
    freq_max_hz: 928_000_000,
    esp32s3_supported: false,
    lora_bandwidths_hz: &[125_000, 250_000, 500_000],
    lora_sf_min: 5,
    lora_sf_max: 12,
    flrc_bitrates_bps: &[],
    default_num_channels: 40,
    channel_spacing_hz: 650_000,
};

/// 868 MHz sub-GHz band profile (`863..=870 MHz`). Host IQ DSP only (`esp32s3_supported = false`).
pub const BAND_868: BandProfile = BandProfile {
    id: BandId::Band868,
    name: "868 MHz Sub-GHz",
    freq_min_hz: 863_000_000,
    freq_max_hz: 870_000_000,
    esp32s3_supported: false,
    lora_bandwidths_hz: &[125_000, 250_000, 500_000],
    lora_sf_min: 5,
    lora_sf_max: 12,
    flrc_bitrates_bps: &[],
    default_num_channels: 13,
    channel_spacing_hz: 525_000,
};

/// 433 MHz sub-GHz band profile (`433.05..=434.79 MHz`). Host IQ DSP only (`esp32s3_supported = false`).
pub const BAND_433: BandProfile = BandProfile {
    id: BandId::Band433,
    name: "433 MHz Sub-GHz",
    freq_min_hz: 433_050_000,
    freq_max_hz: 434_790_000,
    esp32s3_supported: false,
    lora_bandwidths_hz: &[125_000, 250_000, 500_000],
    lora_sf_min: 5,
    lora_sf_max: 12,
    flrc_bitrates_bps: &[],
    default_num_channels: 8,
    channel_spacing_hz: 200_000,
};

impl BandProfile {
    /// Returns the static band profile corresponding to `id`.
    #[inline]
    pub const fn by_id(id: BandId) -> &'static BandProfile {
        match id {
            BandId::Band2G4 => &BAND_2G4,
            BandId::Band915 => &BAND_915,
            BandId::Band868 => &BAND_868,
            BandId::Band433 => &BAND_433,
        }
    }

    /// Rejects sub-GHz bands when attempting to tune native ESP32-S3 RF hardware.
    #[inline]
    pub const fn check_esp32s3_tuning(&self) -> ElrsResult<()> {
        if self.esp32s3_supported {
            Ok(())
        } else {
            Err(ElrsError::HardwareBandUnsupported)
        }
    }

    /// Validates that `freq_hz` lies within the band limits.
    #[inline]
    pub const fn check_freq_hz(&self, freq_hz: u32) -> ElrsResult<()> {
        if freq_hz >= self.freq_min_hz && freq_hz <= self.freq_max_hz {
            Ok(())
        } else {
            Err(ElrsError::FrequencyOutOfRange)
        }
    }

    /// Validates a LoRa CSS bandwidth and spreading factor against this band profile.
    ///
    /// Note that `812_000 Hz` is accepted as an alias for `812_500 Hz` on [`BAND_2G4`].
    pub fn check_lora_config(&self, bw_hz: u32, sf: u8) -> ElrsResult<()> {
        if sf < self.lora_sf_min || sf > self.lora_sf_max {
            return Err(ElrsError::UnsupportedConfig);
        }
        let bw_ok = self
            .lora_bandwidths_hz
            .iter()
            .any(|&b| b == bw_hz || (b == 812_500 && bw_hz == 812_000));
        if bw_ok {
            Ok(())
        } else {
            Err(ElrsError::UnsupportedConfig)
        }
    }

    /// Validates an FLRC bit rate against this band profile.
    pub fn check_flrc_bitrate(&self, bitrate_bps: u32) -> ElrsResult<()> {
        if self.flrc_bitrates_bps.contains(&bitrate_bps) {
            Ok(())
        } else {
            Err(ElrsError::UnsupportedConfig)
        }
    }

    /// Computes the centre frequency of channel index `channel` inside this band.
    pub const fn channel_freq_hz(&self, channel: u16) -> ElrsResult<u32> {
        let base_margin = self.channel_spacing_hz;
        let offset = (channel as u64) * (self.channel_spacing_hz as u64);
        let freq = (self.freq_min_hz as u64) + base_margin as u64 / 2 + offset;
        if freq > self.freq_max_hz as u64 {
            return Err(ElrsError::FrequencyOutOfRange);
        }
        Ok(freq as u32)
    }
}
