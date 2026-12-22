//! DVB-T RF band honesty, Australian/European channel allocations, and PHY parameters.
//!
//! VHF Band III (`174..=230 MHz`) and UHF (`470..=862 MHz`, Australia `520..=820 MHz`)
//! sit well outside the native ESP32-S3 RFPLL range (~2.0–2.8 GHz), so
//! [`DvbtBand::esp32s3_supported`] and [`DvbtParams::esp32s3_supported`] are always `false`.
//! However, the DVB-T baseband sampling rates (`6.857 MS/s`, `8.0 MS/s`, `9.143 MS/s`)
//! fit comfortably inside the ESP32-S3 16 MS/s dump engine behind an external downconverter.

use crate::{DvbtError, DvbtResult};

/// Maximum native ESP32-S3 dump-engine sampling rate (16 MS/s).
pub const ESP32S3_MAX_DUMP_SPS: u32 = 16_000_000;

/// Minimum native ESP32-S3 RFPLL frequency (Hz).
pub const ESP32S3_RFPLL_MIN_HZ: u64 = 2_000_000_000;

/// Maximum native ESP32-S3 RFPLL frequency (Hz).
pub const ESP32S3_RFPLL_MAX_HZ: u64 = 2_800_000_000;

/// Terrestrial broadcast bands carrying DVB-T.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DvbtBand {
    /// VHF Band III (`174..=230 MHz`, 7 MHz channels in AU/EU).
    VhfBandIII,
    /// UHF Band IV/V (`470..=862 MHz`, 7 MHz in AU / 8 MHz in EU).
    Uhf,
    /// Australian UHF allocation (`520..=820 MHz`, 7 MHz channels 27–69).
    UhfAu,
}

impl DvbtBand {
    /// Lower band edge frequency in Hz.
    #[inline]
    pub const fn min_freq_hz(self) -> u64 {
        match self {
            Self::VhfBandIII => 174_000_000,
            Self::Uhf => 470_000_000,
            Self::UhfAu => 520_000_000,
        }
    }

    /// Upper band edge frequency in Hz.
    #[inline]
    pub const fn max_freq_hz(self) -> u64 {
        match self {
            Self::VhfBandIII => 230_000_000,
            Self::Uhf => 862_000_000,
            Self::UhfAu => 820_000_000,
        }
    }

    /// Default channel bandwidth for this band.
    #[inline]
    pub const fn default_bandwidth(self) -> DvbtBandwidth {
        match self {
            Self::VhfBandIII | Self::UhfAu => DvbtBandwidth::Bw7M,
            Self::Uhf => DvbtBandwidth::Bw8M,
        }
    }

    /// Whether the native ESP32-S3 RFPLL can tune directly to this band.
    ///
    /// Always `false`: VHF/UHF terrestrial broadcast lies outside ~2.0–2.8 GHz.
    #[inline]
    pub const fn esp32s3_supported(self) -> bool {
        let _ = (ESP32S3_RFPLL_MIN_HZ, ESP32S3_RFPLL_MAX_HZ);
        false
    }

    /// Compute the nominal centre frequency (Hz) for an Australian VHF Band III channel (`6..=12`).
    ///
    /// Channel 6 starts at `177.5 MHz` with `7 MHz` spacing (e.g. ch 6 = 177.5 MHz, ch 12 = 226.5 MHz,
    /// noting the 7 MHz offset between ch 9A `205.5 MHz` and ch 10 `212.5 MHz`).
    pub const fn australia_vhf_channel_hz(channel: u8) -> DvbtResult<u64> {
        match channel {
            6 => Ok(177_500_000),
            7 => Ok(184_500_000),
            8 => Ok(191_500_000),
            9 => Ok(198_500_000),
            10 => Ok(212_500_000),
            11 => Ok(219_500_000),
            12 => Ok(226_500_000),
            _ => Err(DvbtError::UnsupportedBand),
        }
    }

    /// Compute the nominal centre frequency (Hz) for an Australian UHF channel (`27..=69`, 7 MHz).
    ///
    /// Channel 28 is centred at `529.5 MHz`; channel 27 sits at `522.5 MHz` (`520..=820 MHz` band).
    pub const fn australia_uhf_channel_hz(channel: u8) -> DvbtResult<u64> {
        if channel < 27 || channel > 69 {
            return Err(DvbtError::UnsupportedBand);
        }
        Ok(522_500_000 + (channel as u64 - 27) * 7_000_000)
    }
}

/// DVB-T channel bandwidth (ETSI EN 300 744 §4.4, Table 18).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DvbtBandwidth {
    /// 6 MHz channel (`T = 7/48 us`, `fs = 6.857_143 MS/s`).
    Bw6M,
    /// 7 MHz channel (`T = 1/8 us`, `fs = 8.000_000 MS/s`, AU VHF/UHF standard).
    Bw7M,
    /// 8 MHz channel (`T = 7/64 us`, `fs = 9.142_857 MS/s`, EU UHF standard).
    Bw8M,
}

impl DvbtBandwidth {
    /// Nominal channel bandwidth in Hz.
    #[inline]
    pub const fn bandwidth_hz(self) -> u32 {
        match self {
            Self::Bw6M => 6_000_000,
            Self::Bw7M => 7_000_000,
            Self::Bw8M => 8_000_000,
        }
    }

    /// Exact baseband elementary sampling rate as `(numerator, denominator)` Hz (`8/7 * BW`).
    #[inline]
    pub const fn sample_rate_ratio_hz(self) -> (u64, u64) {
        match self {
            Self::Bw6M => (48_000_000, 7),
            Self::Bw7M => (8_000_000, 1),
            Self::Bw8M => (64_000_000, 7),
        }
    }

    /// Baseband elementary sampling rate in Hz (rounded to nearest Hz).
    #[inline]
    pub const fn sample_rate_hz(self) -> u32 {
        let (num, den) = self.sample_rate_ratio_hz();
        ((num + den / 2) / den) as u32
    }

    /// Elementary period `T` in picoseconds (`7/48 us`, `1/8 us`, `7/64 us`).
    #[inline]
    pub const fn elementary_period_ps(self) -> u32 {
        match self {
            Self::Bw6M => 145_833,
            Self::Bw7M => 125_000,
            Self::Bw8M => 109_375,
        }
    }

    /// Whether the DVB-T baseband bandwidth fits within the ESP32-S3 16 MS/s dump engine
    /// when fed by an external VHF/UHF downconverter.
    #[inline]
    pub const fn baseband_fits_esp32s3_dump_engine(self) -> bool {
        self.sample_rate_hz() <= ESP32S3_MAX_DUMP_SPS
    }
}

/// DVB-T OFDM transmission (FFT) mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DvbtMode {
    /// 2K mode: `N_fft = 2048`, `1705` active carriers, `1512` data, `17` TPS, `45` continual pilots.
    Mode2k,
    /// 8K mode: `N_fft = 8192`, `6817` active carriers, `6048` data, `68` TPS, `177` continual pilots.
    Mode8k,
}

impl DvbtMode {
    /// FFT / IFFT length (`N_fft`).
    #[inline]
    pub const fn fft_len(self) -> usize {
        match self {
            Self::Mode2k => 2048,
            Self::Mode8k => 8192,
        }
    }

    /// Number of active carriers (`K_max - K_min + 1`).
    #[inline]
    pub const fn active_carriers(self) -> usize {
        match self {
            Self::Mode2k => 1705,
            Self::Mode8k => 6817,
        }
    }

    /// Maximum carrier index (`K_max`).
    #[inline]
    pub const fn k_max(self) -> usize {
        self.active_carriers() - 1
    }

    /// Centre carrier index mapped to FFT DC bin `0` (`K_max / 2`).
    #[inline]
    pub const fn k_center(self) -> usize {
        self.k_max() / 2
    }

    /// Number of payload data carriers per OFDM symbol (`N_max`).
    #[inline]
    pub const fn data_carriers(self) -> usize {
        match self {
            Self::Mode2k => 1512,
            Self::Mode8k => 6048,
        }
    }

    /// Number of TPS carriers per OFDM symbol.
    #[inline]
    pub const fn tps_carriers(self) -> usize {
        match self {
            Self::Mode2k => 17,
            Self::Mode8k => 68,
        }
    }

    /// Number of continual pilots per OFDM symbol.
    #[inline]
    pub const fn continual_pilots(self) -> usize {
        match self {
            Self::Mode2k => 45,
            Self::Mode8k => 177,
        }
    }

    /// Number of cyclic-prefix samples for the given guard interval.
    #[inline]
    pub const fn cp_len(self, gi: GuardInterval) -> usize {
        self.fft_len() / gi.divisor()
    }

    /// Total time-domain samples per OFDM symbol (`N_fft + N_cp`).
    #[inline]
    pub const fn symbol_len(self, gi: GuardInterval) -> usize {
        self.fft_len() + self.cp_len(gi)
    }

    /// TPS 2-bit field (`s38..s39`).
    #[inline]
    pub const fn tps_bits(self) -> u8 {
        match self {
            Self::Mode2k => 0b00,
            Self::Mode8k => 0b01,
        }
    }

    /// Decode TPS 2-bit transmission-mode field (`s38..s39`).
    pub const fn from_tps_bits(bits: u8) -> DvbtResult<Self> {
        match bits & 0b11 {
            0b00 => Ok(Self::Mode2k),
            0b01 => Ok(Self::Mode8k),
            _ => Err(DvbtError::TpsSyncInvalid),
        }
    }
}

/// OFDM guard interval ratio (`Delta / T_U`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GuardInterval {
    /// `1/32` of useful symbol duration.
    Gi1_32,
    /// `1/16` of useful symbol duration.
    Gi1_16,
    /// `1/8` of useful symbol duration.
    Gi1_8,
    /// `1/4` of useful symbol duration.
    Gi1_4,
}

impl GuardInterval {
    /// Denominator `d` such that `N_cp = N_fft / d`.
    #[inline]
    pub const fn divisor(self) -> usize {
        match self {
            Self::Gi1_32 => 32,
            Self::Gi1_16 => 16,
            Self::Gi1_8 => 8,
            Self::Gi1_4 => 4,
        }
    }

    /// TPS 2-bit field (`s36..s37`).
    #[inline]
    pub const fn tps_bits(self) -> u8 {
        match self {
            Self::Gi1_32 => 0b00,
            Self::Gi1_16 => 0b01,
            Self::Gi1_8 => 0b10,
            Self::Gi1_4 => 0b11,
        }
    }

    /// Decode TPS 2-bit guard-interval field (`s36..s37`).
    pub const fn from_tps_bits(bits: u8) -> Self {
        match bits & 0b11 {
            0b00 => Self::Gi1_32,
            0b01 => Self::Gi1_16,
            0b10 => Self::Gi1_8,
            _ => Self::Gi1_4,
        }
    }
}

/// Data-carrier modulation constellation (non-hierarchical Gray mapping).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Constellation {
    /// QPSK (`v = 2` bits/carrier, normalisation `1/sqrt(2)`).
    Qpsk,
    /// 16-QAM (`v = 4` bits/carrier, normalisation `1/sqrt(10)`).
    Qam16,
    /// 64-QAM (`v = 6` bits/carrier, normalisation `1/sqrt(42)`).
    Qam64,
}

impl Constellation {
    /// Coded bits per data carrier (`v`).
    #[inline]
    pub const fn bits_per_symbol(self) -> usize {
        match self {
            Self::Qpsk => 2,
            Self::Qam16 => 4,
            Self::Qam64 => 6,
        }
    }

    /// ETSI EN 300 744 §4.3.5 normalisation factor `c` (`1/sqrt(2)`, `1/sqrt(10)`, `1/sqrt(42)`).
    #[inline]
    pub const fn norm_factor(self) -> f32 {
        match self {
            Self::Qpsk => 0.707_106_77,   // 1 / sqrt(2)
            Self::Qam16 => 0.316_227_76,  // 1 / sqrt(10)
            Self::Qam64 => 0.154_303_35,  // 1 / sqrt(42)
        }
    }

    /// Inverse normalisation factor (`sqrt(2)`, `sqrt(10)`, `sqrt(42)`).
    ///
    /// Deliberate 8-significant-digit decimal approximations of the square
    /// roots (const-fn context, `no_std`); `clippy::approx_constant` is
    /// allowed here rather than pulling in `fN::consts` for a 1e-8 delta.
    #[inline]
    #[allow(clippy::approx_constant)]
    pub const fn inv_norm_factor(self) -> f32 {
        match self {
            Self::Qpsk => 1.414_213_5,   // sqrt(2)
            Self::Qam16 => 3.162_277_7,  // sqrt(10)
            Self::Qam64 => 6.480_740_5,  // sqrt(42)
        }
    }

    /// TPS 2-bit field (`s25..s26`).
    #[inline]
    pub const fn tps_bits(self) -> u8 {
        match self {
            Self::Qpsk => 0b00,
            Self::Qam16 => 0b01,
            Self::Qam64 => 0b10,
        }
    }

    /// Decode TPS 2-bit constellation field (`s25..s26`).
    pub const fn from_tps_bits(bits: u8) -> DvbtResult<Self> {
        match bits & 0b11 {
            0b00 => Ok(Self::Qpsk),
            0b01 => Ok(Self::Qam16),
            0b10 => Ok(Self::Qam64),
            _ => Err(DvbtError::TpsSyncInvalid),
        }
    }
}

/// Hierarchical modulation indicator (`s27..s29`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Hierarchy {
    /// Non-hierarchical (native inner interleaver).
    NonHierarchical,
    /// Hierarchical `alpha = 1`.
    Alpha1,
    /// Hierarchical `alpha = 2`.
    Alpha2,
    /// Hierarchical `alpha = 4`.
    Alpha4,
}

impl Hierarchy {
    /// TPS 3-bit field (`s27..s29`).
    #[inline]
    pub const fn tps_bits(self) -> u8 {
        match self {
            Self::NonHierarchical => 0b000,
            Self::Alpha1 => 0b001,
            Self::Alpha2 => 0b010,
            Self::Alpha4 => 0b011,
        }
    }

    /// Decode TPS 3-bit hierarchy field (`s27..s29`).
    pub const fn from_tps_bits(bits: u8) -> DvbtResult<Self> {
        match bits & 0b111 {
            0b000 => Ok(Self::NonHierarchical),
            0b001 => Ok(Self::Alpha1),
            0b010 => Ok(Self::Alpha2),
            0b011 => Ok(Self::Alpha4),
            _ => Err(DvbtError::TpsSyncInvalid),
        }
    }
}

/// Inner punctured convolutional code rate (ETSI EN 300 744 Table 2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CodeRate {
    R1_2,
    R2_3,
    R3_4,
    R5_6,
    R7_8,
}

impl CodeRate {
    /// Code rate ratio `(k, n)`.
    #[inline]
    pub const fn ratio(self) -> (usize, usize) {
        match self {
            Self::R1_2 => (1, 2),
            Self::R2_3 => (2, 3),
            Self::R3_4 => (3, 4),
            Self::R5_6 => (5, 6),
            Self::R7_8 => (7, 8),
        }
    }

    /// TPS 3-bit field (`s30..s32` HP or `s33..s35` LP).
    #[inline]
    pub const fn tps_bits(self) -> u8 {
        match self {
            Self::R1_2 => 0b000,
            Self::R2_3 => 0b001,
            Self::R3_4 => 0b010,
            Self::R5_6 => 0b011,
            Self::R7_8 => 0b100,
        }
    }

    /// Decode TPS 3-bit code-rate field.
    pub const fn from_tps_bits(bits: u8) -> DvbtResult<Self> {
        match bits & 0b111 {
            0b000 => Ok(Self::R1_2),
            0b001 => Ok(Self::R2_3),
            0b010 => Ok(Self::R3_4),
            0b011 => Ok(Self::R5_6),
            0b100 => Ok(Self::R7_8),
            _ => Err(DvbtError::TpsSyncInvalid),
        }
    }
}

/// Complete DVB-T physical-layer configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DvbtParams {
    pub band: DvbtBand,
    pub bandwidth: DvbtBandwidth,
    pub mode: DvbtMode,
    pub guard_interval: GuardInterval,
    pub constellation: Constellation,
    pub code_rate: CodeRate,
}

impl DvbtParams {
    /// Common Australian 7 MHz `8K` 64-QAM `3/4` `GI 1/16` broadcast profile.
    pub const AU_UHF_8K_64QAM_R3_4: Self = Self {
        band: DvbtBand::UhfAu,
        bandwidth: DvbtBandwidth::Bw7M,
        mode: DvbtMode::Mode8k,
        guard_interval: GuardInterval::Gi1_16,
        constellation: Constellation::Qam64,
        code_rate: CodeRate::R3_4,
    };

    /// Compact `2K` 7 MHz QPSK `1/2` `GI 1/8` loopback profile.
    pub const LAB_2K_QPSK_R1_2: Self = Self {
        band: DvbtBand::UhfAu,
        bandwidth: DvbtBandwidth::Bw7M,
        mode: DvbtMode::Mode2k,
        guard_interval: GuardInterval::Gi1_8,
        constellation: Constellation::Qpsk,
        code_rate: CodeRate::R1_2,
    };

    /// Coded bits carried by one OFDM symbol (`data_carriers * bits_per_symbol`).
    #[inline]
    pub const fn coded_bits_per_symbol(self) -> usize {
        self.mode.data_carriers() * self.constellation.bits_per_symbol()
    }

    /// Net MPEG-TS payload bitrate in bits/second (after GI, pilots, inner FEC, and RS(204,188)).
    pub const fn payload_bitrate_bps(self) -> u32 {
        let (fs_num, fs_den) = self.bandwidth.sample_rate_ratio_hz();
        let (cr_k, cr_n) = self.code_rate.ratio();
        let sym_len = self.mode.symbol_len(self.guard_interval) as u64;
        let bits_per_sym = self.coded_bits_per_symbol() as u64;
        // bps = (fs_num / fs_den) * (bits_per_sym / sym_len) * (cr_k / cr_n) * (188 / 204)
        let num = fs_num * bits_per_sym * (cr_k as u64) * 188;
        let den = fs_den * sym_len * (cr_n as u64) * 204;
        ((num + den / 2) / den) as u32
    }

    /// Always `false`: VHF/UHF lies outside ESP32-S3 native ~2.0–2.8 GHz RFPLL.
    #[inline]
    pub const fn esp32s3_supported(self) -> bool {
        self.band.esp32s3_supported()
    }

    /// Whether baseband fits inside the ESP32-S3 16 MS/s dump engine via an external downconverter.
    #[inline]
    pub const fn baseband_fits_esp32s3_dump_engine(self) -> bool {
        self.bandwidth.baseband_fits_esp32s3_dump_engine()
    }
}
