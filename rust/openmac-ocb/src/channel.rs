//! Channel and bandwidth descriptors for IEEE 802.11p / OCB (5, 10, and 20 MHz).

use crate::OcbError;

/// Operating class for 10 MHz channels in the 5.9 GHz ITS band (IEEE 802.11 Table E-4).
pub const OP_CLASS_ITS_10MHZ: u8 = 180;
/// Operating class for 20 MHz channels in the 5.9 GHz ITS band.
pub const OP_CLASS_ITS_20MHZ: u8 = 181;

/// Supported OFDM channel bandwidths for IEEE 802.11p / OCB operation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Bandwidth {
    /// Quarter-clocked 5 MHz channel.
    Bw5MHz,
    /// Half-clocked 10 MHz channel (standard IEEE 802.11p / ITS-G5).
    Bw10MHz,
    /// Full-clocked 20 MHz channel.
    Bw20MHz,
}

impl Bandwidth {
    /// Channel width in MHz.
    #[inline]
    pub const fn mhz(self) -> u8 {
        match self {
            Bandwidth::Bw5MHz => 5,
            Bandwidth::Bw10MHz => 10,
            Bandwidth::Bw20MHz => 20,
        }
    }

    /// OFDM slot time (`aSlotTime`) in microseconds.
    #[inline]
    pub const fn slot_time_us(self) -> u16 {
        match self {
            Bandwidth::Bw5MHz => 21,
            Bandwidth::Bw10MHz => 13,
            Bandwidth::Bw20MHz => 9,
        }
    }

    /// Short Interframe Space (`aSIFSTime`) in microseconds.
    #[inline]
    pub const fn sifs_us(self) -> u16 {
        match self {
            Bandwidth::Bw5MHz => 64,
            Bandwidth::Bw10MHz => 32,
            Bandwidth::Bw20MHz => 16,
        }
    }

    /// Distributed Interframe Space (`DIFS = SIFS + 2 * SlotTime`) in microseconds.
    #[inline]
    pub const fn difs_us(self) -> u16 {
        self.sifs_us() + 2 * self.slot_time_us()
    }

    /// OFDM symbol duration including guard interval, in nanoseconds.
    #[inline]
    pub const fn symbol_duration_ns(self) -> u32 {
        match self {
            Bandwidth::Bw5MHz => 16_000,
            Bandwidth::Bw10MHz => 8_000,
            Bandwidth::Bw20MHz => 4_000,
        }
    }

    /// OFDM guard interval in nanoseconds.
    #[inline]
    pub const fn guard_interval_ns(self) -> u32 {
        match self {
            Bandwidth::Bw5MHz => 3_200,
            Bandwidth::Bw10MHz => 1_600,
            Bandwidth::Bw20MHz => 800,
        }
    }

    /// Lowest mandatory OFDM data rate in kbps.
    #[inline]
    pub const fn base_rate_kbps(self) -> u32 {
        match self {
            Bandwidth::Bw5MHz => 1_500,
            Bandwidth::Bw10MHz => 3_000,
            Bandwidth::Bw20MHz => 6_000,
        }
    }

    /// Index into a `[bool; 3]` policy mask (`[5MHz, 10MHz, 20MHz]`).
    #[inline]
    pub const fn policy_index(self) -> usize {
        match self {
            Bandwidth::Bw5MHz => 0,
            Bandwidth::Bw10MHz => 1,
            Bandwidth::Bw20MHz => 2,
        }
    }
}

/// Describes a radio channel and bandwidth configuration for OCB TX/RX.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChannelDescriptor {
    /// IEEE 802.11 channel number (e.g. 172..=184 in 5.9 GHz ITS).
    pub channel_number: u8,
    /// Centre frequency in MHz (e.g. 5890 for channel 178).
    pub center_freq_mhz: u16,
    /// Channel bandwidth (5, 10, or 20 MHz).
    pub bandwidth: Bandwidth,
    /// Regulatory operating class.
    pub operating_class: u8,
    /// Maximum allowed TX power in dBm.
    pub tx_power_limit_dbm: i8,
}

impl ChannelDescriptor {
    /// Construct a custom channel descriptor.
    #[inline]
    pub const fn new(
        channel_number: u8,
        center_freq_mhz: u16,
        bandwidth: Bandwidth,
        operating_class: u8,
        tx_power_limit_dbm: i8,
    ) -> Self {
        Self {
            channel_number,
            center_freq_mhz,
            bandwidth,
            operating_class,
            tx_power_limit_dbm,
        }
    }

    /// Channel 178 (5890 MHz, 10 MHz) — ITS Control Channel (CCH).
    #[inline]
    pub const fn ch178_cch() -> Self {
        Self::new(178, 5890, Bandwidth::Bw10MHz, OP_CLASS_ITS_10MHZ, 33)
    }

    /// Channel 172 (5860 MHz, 10 MHz) — safety-of-life Service Channel (SCH).
    #[inline]
    pub const fn ch172_sch() -> Self {
        Self::new(172, 5860, Bandwidth::Bw10MHz, OP_CLASS_ITS_10MHZ, 33)
    }

    /// Channel 174 (5870 MHz, 10 MHz) — Service Channel (SCH).
    #[inline]
    pub const fn ch174_sch() -> Self {
        Self::new(174, 5870, Bandwidth::Bw10MHz, OP_CLASS_ITS_10MHZ, 33)
    }

    /// Channel 176 (5880 MHz, 10 MHz) — Service Channel (SCH).
    #[inline]
    pub const fn ch176_sch() -> Self {
        Self::new(176, 5880, Bandwidth::Bw10MHz, OP_CLASS_ITS_10MHZ, 33)
    }

    /// Channel 180 (5900 MHz, 10 MHz) — Service Channel (SCH).
    #[inline]
    pub const fn ch180_sch() -> Self {
        Self::new(180, 5900, Bandwidth::Bw10MHz, OP_CLASS_ITS_10MHZ, 33)
    }

    /// Channel 182 (5910 MHz, 10 MHz) — Service Channel (SCH).
    #[inline]
    pub const fn ch182_sch() -> Self {
        Self::new(182, 5910, Bandwidth::Bw10MHz, OP_CLASS_ITS_10MHZ, 33)
    }

    /// Channel 184 (5920 MHz, 10 MHz) — public safety Service Channel (SCH).
    #[inline]
    pub const fn ch184_sch() -> Self {
        Self::new(184, 5920, Bandwidth::Bw10MHz, OP_CLASS_ITS_10MHZ, 33)
    }

    /// Validate that the channel number, centre frequency, and TX power limit are consistent.
    pub const fn validate(&self) -> Result<(), OcbError> {
        if self.channel_number == 0 {
            return Err(OcbError::InvalidChannel);
        }
        if let Some(expected_mhz) = channel_to_center_freq_mhz(self.channel_number) {
            if self.center_freq_mhz != expected_mhz {
                return Err(OcbError::InvalidFrequency);
            }
        } else if self.center_freq_mhz == 0 {
            return Err(OcbError::InvalidFrequency);
        }
        if self.tx_power_limit_dbm < -20 || self.tx_power_limit_dbm > 45 {
            return Err(OcbError::InvalidTxPower);
        }
        Ok(())
    }
}

/// Returns `true` for standard 10 MHz IEEE 802.11p / 5.9 GHz ITS channels (172..=184, even).
#[inline]
pub const fn is_its_59ghz_channel(channel: u8) -> bool {
    matches!(channel, 172 | 174 | 176 | 178 | 180 | 182 | 184)
}

/// Maps common 2.4 GHz (1..=14) and 5 GHz / 5.9 GHz ITS (36..=184) channel numbers
/// to their centre frequency in MHz.
#[inline]
pub const fn channel_to_center_freq_mhz(channel: u8) -> Option<u16> {
    if channel >= 1 && channel <= 13 {
        Some(2407 + (channel as u16) * 5)
    } else if channel == 14 {
        Some(2484)
    } else if channel >= 36 && channel <= 184 {
        Some(5000 + (channel as u16) * 5)
    } else {
        None
    }
}
