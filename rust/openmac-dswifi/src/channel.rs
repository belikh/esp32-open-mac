//! Nintendo DS local wireless operating channels (1, 7, and 13).

use crate::DsWifiError;

/// Ordered list of the three 802.11b channels used by Nintendo DS wireless.
pub const DS_CHANNELS: [DsChannel; 3] = [DsChannel::Ch1, DsChannel::Ch7, DsChannel::Ch13];

/// 2.4 GHz IEEE 802.11b channels used by Nintendo DS NiFi and PictoChat.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum DsChannel {
    /// Channel 1 (2412 MHz).
    Ch1 = 1,
    /// Channel 7 (2442 MHz).
    Ch7 = 7,
    /// Channel 13 (2472 MHz).
    Ch13 = 13,
}

impl DsChannel {
    /// Convert a raw IEEE 802.11 channel number into a [`DsChannel`].
    pub const fn from_number(channel: u8) -> Result<Self, DsWifiError> {
        match channel {
            1 => Ok(Self::Ch1),
            7 => Ok(Self::Ch7),
            13 => Ok(Self::Ch13),
            _ => Err(DsWifiError::InvalidChannel),
        }
    }

    /// Return the IEEE 802.11 channel number (1, 7, or 13).
    pub const fn number(self) -> u8 {
        self as u8
    }

    /// Return the centre frequency in MHz for this channel.
    pub const fn frequency_mhz(self) -> u16 {
        match self {
            Self::Ch1 => 2412,
            Self::Ch7 => 2442,
            Self::Ch13 => 2472,
        }
    }

    /// Return the next DS channel in scan rotation (1 -> 7 -> 13 -> 1).
    pub const fn next(self) -> Self {
        match self {
            Self::Ch1 => Self::Ch7,
            Self::Ch7 => Self::Ch13,
            Self::Ch13 => Self::Ch1,
        }
    }
}
