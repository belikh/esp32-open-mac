//! Chip-independent radio types and the [`RadioHal`] trait.

use crate::RadioError;

/// Coarse radio state. Transmit is deliberately not enterable through
/// [`RadioHal::set_state`]; only the gated `transmit` method may key the radio.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RadioState {
    /// Lowest-power state, configuration retained where the chip allows.
    Sleep,
    /// Idle with the oscillator running.
    Standby,
    /// Synthesiser locked, no RF.
    Fs,
    /// Receiving.
    Rx,
    /// Transmitting. `set_state` refuses it with [`RadioError::TxForbidden`].
    Tx,
}

/// Gaussian pulse shaping (BT product).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GfskShaping {
    /// Unfiltered FSK.
    None,
    /// BT = 0.3.
    Bt0p3,
    /// BT = 0.5.
    Bt0p5,
    /// BT = 0.7.
    Bt0p7,
    /// BT = 1.0.
    Bt1p0,
}

/// FLRC code rate: 1/2.
pub const FLRC_CR_1_2: u8 = 0;
/// FLRC code rate: 3/4.
pub const FLRC_CR_3_4: u8 = 1;
/// FLRC code rate: 1/1 (no coding).
pub const FLRC_CR_1_1: u8 = 2;

/// Modulation and packet configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModulationConfig {
    /// LoRa chirp spread spectrum.
    Lora {
        /// Spreading factor.
        sf: u8,
        /// Bandwidth in hertz.
        bw_hz: u32,
        /// Coding-rate denominator, 5..=8 (4/5 to 4/8).
        cr_denom: u8,
        /// Preamble length in symbols.
        preamble_syms: u16,
        /// Sync word: 8-bit (`0x12`, `0x34`) or 16-bit (`0x1424`, `0x3444`) form.
        sync_word: u16,
        /// Implicit (fixed-length) header.
        implicit_header: bool,
        /// Payload CRC on.
        crc_on: bool,
        /// Inverted IQ.
        iq_inverted: bool,
    },
    /// FSK / GFSK.
    Fsk {
        /// Bit rate in bits per second.
        bitrate_bps: u32,
        /// Frequency deviation in hertz.
        fdev_hz: u32,
        /// Receiver bandwidth in hertz.
        rx_bw_hz: u32,
        /// Pulse shaping.
        shaping: GfskShaping,
        /// Preamble length in bytes.
        preamble_bytes: u16,
        /// Sync word bytes (first `sync_len` used).
        sync_word: [u8; 8],
        /// Number of sync-word bytes (0 disables sync detection).
        sync_len: u8,
        /// Payload CRC on.
        crc_on: bool,
        /// Raw continuous mode on the data pin instead of packet mode.
        direct_mode: bool,
    },
    /// On-off keying / ASK.
    Ook {
        /// Bit rate in bits per second.
        bitrate_bps: u32,
        /// Receiver bandwidth in hertz.
        rx_bw_hz: u32,
        /// Fixed slicer threshold; `0` selects the peak detector.
        threshold_db: u8,
        /// Raw continuous mode on the data pin instead of packet mode.
        direct_mode: bool,
    },
    /// 2.4 GHz fast long-range communication (SX1280 only).
    Flrc {
        /// Bit rate in bits per second.
        bitrate_bps: u32,
        /// Code rate: [`FLRC_CR_1_2`], [`FLRC_CR_3_4`] or [`FLRC_CR_1_1`].
        cr: u8,
        /// Pulse shaping.
        shaping: GfskShaping,
        /// Sync word.
        sync_word: [u8; 4],
    },
}

/// Metadata for a received packet.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RxPacketMeta {
    /// Signal strength in dBm.
    pub rssi_dbm: i16,
    /// LoRa signal-to-noise ratio in quarter-dB steps (0 for other modulations).
    pub snr_db_q2: i8,
    /// Link quality indicator where the chip reports one.
    pub lqi: u8,
    /// `true` when a payload CRC was enabled and passed. A failing CRC is reported
    /// as [`RadioError::CrcMismatch`] instead of a packet.
    pub crc_ok: bool,
    /// Receive time from the bus's microsecond counter.
    pub timestamp_us: u32,
}

/// Receive-first radio driver interface.
pub trait RadioHal {
    /// Resets the chip, verifies its identity and leaves it in standby.
    fn init(&mut self) -> Result<(), RadioError>;
    /// Moves to `state`. `RadioState::Tx` returns [`RadioError::TxForbidden`].
    fn set_state(&mut self, state: RadioState) -> Result<(), RadioError>;
    /// Sets the carrier frequency.
    fn set_frequency_hz(&mut self, hz: u32) -> Result<(), RadioError>;
    /// Applies a modulation configuration.
    fn set_modulation(&mut self, cfg: &ModulationConfig) -> Result<(), RadioError>;
    /// Starts continuous receive.
    fn start_rx(&mut self) -> Result<(), RadioError>;
    /// Returns a received packet if one is waiting.
    fn poll_rx(&mut self, out: &mut [u8]) -> Result<Option<(usize, RxPacketMeta)>, RadioError>;
    /// Reads the instantaneous RSSI in dBm.
    fn read_rssi_dbm(&mut self) -> Result<i16, RadioError>;
    /// Transmits one packet. Checks the duty-cycle limiter first and records the
    /// burst. Returns to standby on completion.
    #[cfg(any(test, feature = "tx-lab"))]
    fn transmit(
        &mut self,
        permit: &crate::TxPermitToken,
        duty: &mut crate::duty::DutyCycleLimiter,
        now_ms: u32,
        airtime_ms: u32,
        power_dbm: i8,
        payload: &[u8],
    ) -> Result<(), RadioError>;
}

/// Integer LoRa symbol time test: `true` when a symbol lasts at least 16 ms
/// (the point where low-data-rate optimisation switches on).
pub(crate) fn lora_ldro(sf: u8, bw_hz: u32) -> bool {
    (1u64 << sf) * 1000 >= 16 * u64::from(bw_hz)
}

/// Expands an 8-bit LoRa sync word (`0x12`) into SX126x/SX1280 16-bit form (`0x1424`).
pub(crate) fn sync16(sync: u16) -> u16 {
    if sync > 0xFF {
        sync
    } else {
        ((sync & 0xF0) << 8) | 0x0400 | ((sync & 0x0F) << 4) | 0x04
    }
}

/// Reduces a 16-bit LoRa sync word (`0x1424`) to SX127x 8-bit form (`0x12`).
pub(crate) fn sync8(sync: u16) -> u8 {
    if sync > 0xFF {
        (((sync >> 8) & 0xF0) | ((sync >> 4) & 0x0F)) as u8
    } else {
        sync as u8
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sync_word_conversions() {
        assert_eq!(sync16(0x12), 0x1424);
        assert_eq!(sync16(0x34), 0x3444);
        assert_eq!(sync8(0x1424), 0x12);
        assert_eq!(sync8(0x3444), 0x34);
        assert_eq!(sync8(0x12), 0x12);
    }

    #[test]
    fn ldro_threshold() {
        assert!(lora_ldro(11, 125_000)); // 16.4 ms
        assert!(!lora_ldro(10, 125_000)); // 8.2 ms
        assert!(lora_ldro(12, 250_000)); // 16.4 ms
    }
}
