//! Unified auto-scanner detecting DSMX, FASST, AFHDS-2A, and FrSky ACCST D16 bursts.
//!
//! Operates directly on `16 MS/s` or pre-decimated `2–4 MS/s` IQ slices with zero heap
//! allocation and small MCU stack frames.

use crate::afhds2a::Afhds2aReceiver;
use crate::dsmx::{DsmxPacket, DsmxReceiver};
use crate::dsp::{IqSample, RcChannels, RcError, RcProtocol, ISM_24_BAND};
use crate::fasst::{FasstMode, FasstReceiver};
use crate::frsky::{FrskyD16Receiver, FrskyRate};

/// Outcome of a successful [`RcAutoScanner::scan`] detection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ScanResult {
    /// Detected proprietary RC protocol.
    pub protocol: RcProtocol,
    /// RF channel offset in MHz above `2400 MHz` (`0..=83`).
    pub channel: u8,
    /// Capture centre frequency in MHz (`2400..=2483`).
    pub freq_mhz: u16,
    /// Recovered transmitter identifier (`mfg_id` big-endian for DSMX, `tx_id` otherwise).
    pub tx_id: u32,
    /// Mean signal level proxy in tenths of dBFS.
    pub rssi_dbfs_x10: i16,
    /// Eye / chip SNR proxy in tenths of dB.
    pub snr_db_x10: i16,
    /// Estimated carrier frequency offset in Hz.
    pub cfo_hz: i32,
    /// Decoded normalised RC channels (`0..=2047`, failsafe flag included).
    pub channels: RcChannels,
}

/// Unified multi-protocol scanner across all four 2.4 GHz proprietary RC links.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RcAutoScanner {
    /// Set `true` for raw ESP32-S3 IQ (`I - jQ`).
    pub invert_q: bool,
    /// Optional bound DSMX `mfg_id` enabling seeded CRC verification of DSMX data packets.
    ///
    /// When `None`, blind scanning still detects DSMX bind packets (which carry `mfg_id` and
    /// use the fixed bind CRC seed) without forging unverified data CRC passes.
    pub dsmx_mfg_id: Option<[u8; 4]>,
    /// Air data rate used when probing FrSky ACCST D16 frames.
    pub frsky_rate: FrskyRate,
}

impl Default for RcAutoScanner {
    fn default() -> Self {
        Self::new(false)
    }
}

impl RcAutoScanner {
    /// Create a scanner configured for optional ESP32-S3 spectral inversion compensation.
    pub const fn new(invert_q: bool) -> Self {
        Self {
            invert_q,
            dsmx_mfg_id: None,
            frsky_rate: FrskyRate::Rate300k,
        }
    }

    /// Supply a bound DSMX manufacturer ID for data-frame CRC verification.
    pub const fn with_dsmx_mfg_id(mut self, mfg_id: [u8; 4]) -> Self {
        self.dsmx_mfg_id = Some(mfg_id);
        self
    }

    /// Select the FrSky ACCST D16 air data rate (`200`, `300`, or `400 kbps`).
    pub const fn with_frsky_rate(mut self, rate: FrskyRate) -> Self {
        self.frsky_rate = rate;
        self
    }

    /// Scan an IQ slice (`2–4 MS/s` or `16 MS/s`) captured at `freq_mhz` for any supported
    /// RC protocol. Returns `Ok(None)` if no CRC-verified frame is present.
    pub fn scan(
        &self,
        samples: &[IqSample],
        sample_rate_hz: u32,
        freq_mhz: u16,
    ) -> Result<Option<ScanResult>, RcError> {
        if !ISM_24_BAND.contains_mhz(freq_mhz) {
            return Err(RcError::InvalidFrequency);
        }
        if !ISM_24_BAND.supports_rate_hz(sample_rate_hz) {
            return Err(RcError::InvalidRate);
        }
        if samples.len() < 32 {
            return Ok(None);
        }
        let channel = (freq_mhz - ISM_24_BAND.min_freq_mhz) as u8;

        // 1. Flysky AFHDS-2A (500 kbps GFSK, 32-bit sync + 38B+CRC16).
        let mut afhds = Afhds2aReceiver::new();
        if let Ok(rep) = afhds.process_iq(samples, sample_rate_hz, self.invert_q) {
            return Ok(Some(ScanResult {
                protocol: RcProtocol::Afhds2a,
                channel,
                freq_mhz,
                tx_id: rep.packet.tx_id(),
                rssi_dbfs_x10: rep.rssi_dbfs_x10,
                snr_db_x10: rep.snr_db_x10,
                cfo_hz: rep.cfo_hz,
                channels: rep.channels,
            }));
        }

        // 2. FrSky ACCST D16 (200/300/400 kbps GFSK, whitened 30B+CRC16).
        let mut frsky = FrskyD16Receiver::new(self.frsky_rate);
        if let Ok(rep) = frsky.process_iq(samples, sample_rate_hz, self.invert_q) {
            return Ok(Some(ScanResult {
                protocol: RcProtocol::FrskyD16,
                channel,
                freq_mhz,
                tx_id: rep.frame.tx_id() as u32,
                rssi_dbfs_x10: rep.rssi_dbfs_x10,
                snr_db_x10: rep.snr_db_x10,
                cfo_hz: rep.cfo_hz,
                channels: rep.channels,
            }));
        }

        // 3. Futaba FASST (100 kbps GFSK, 100/124-bit + CRC16).
        let mut fasst = FasstReceiver::new(FasstMode::SevenCh);
        if let Ok(rep) = fasst.process_iq(samples, sample_rate_hz, self.invert_q) {
            return Ok(Some(ScanResult {
                protocol: RcProtocol::Fasst,
                channel,
                freq_mhz,
                tx_id: rep.frame.tx_id(),
                rssi_dbfs_x10: rep.rssi_dbfs_x10,
                snr_db_x10: rep.snr_db_x10,
                cfo_hz: rep.cfo_hz,
                channels: rep.channels,
            }));
        }

        // 4. DSMX (1 Mchip/s DSSS PN64 + seeded CRC16; blind detects Bind frames).
        let mut dsmx = match self.dsmx_mfg_id {
            Some(id) => DsmxReceiver::new(id),
            None => DsmxReceiver::unbound(),
        };
        if let Ok(rep) = dsmx.process_iq(samples, sample_rate_hz, self.invert_q) {
            let tx_id = match rep.packet {
                DsmxPacket::Bind(b) => u32::from_be_bytes(b.mfg_id),
                _ => self.dsmx_mfg_id.map(u32::from_be_bytes).unwrap_or(0),
            };
            return Ok(Some(ScanResult {
                protocol: RcProtocol::Dsmx,
                channel,
                freq_mhz,
                tx_id,
                rssi_dbfs_x10: rep.rssi_dbfs_x10,
                snr_db_x10: rep.snr_db_x10,
                cfo_hz: rep.cfo_hz,
                channels: rep.channels,
            }));
        }

        Ok(None)
    }
}
