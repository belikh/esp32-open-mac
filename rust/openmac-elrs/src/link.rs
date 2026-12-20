//! `ElrsLink` RX-only default state machine (with `tx-lab`/test gated TX helpers).

use crate::band::{BandId, BandProfile};
use crate::fhss::{FhssTable, FHSS_MAX_CHANNELS};
use crate::flrc::{FlrcConfig, FlrcDemodulator, FlrcRxResult, FlrcWorkspace};
use crate::lora::{LoraConfig, LoraDemodulator, LoraRxResult, LoraWorkspace, LORA_MAX_PAYLOAD};
use crate::math::Iq16;
use crate::ota::{uid_crc_init, uid_hash3, MspReassembler, OtaPacket, RcData, TelemetryStats};
#[cfg(any(test, feature = "tx-lab"))]
use crate::ota::SyncData;
use crate::{ElrsError, ElrsResult};
#[cfg(any(test, feature = "tx-lab"))]
use crate::TxPermitToken;
#[cfg(any(test, feature = "tx-lab"))]
use crate::flrc::FlrcModulator;
#[cfg(any(test, feature = "tx-lab"))]
use crate::lora::LoraModulator;

const TENTATIVE_MISS_LIMIT: u32 = 4;
const DISCONNECT_MISS_LIMIT: u32 = 12;

/// ExpressLRS link state machine state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LinkState {
    /// Waiting for a valid UID-matching `Sync` frame on the current channel.
    Disconnected,
    /// `Sync` matched; awaiting confirmation from a subsequent valid frame.
    Tentative,
    /// Synchronised and tracking FHSS slots.
    Connected,
}

/// High-level event produced when processing a received OTA frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LinkEvent {
    SyncAcquired {
        fhss_index: u8,
        nonce: u8,
        rate_index: u8,
    },
    RcUpdated(RcData),
    MspChunk {
        package_index: u8,
        completed_len: Option<usize>,
    },
    TelemetryUpdated(TelemetryStats),
}

/// Fixed-capacity ExpressLRS link controller (RX-only by default).
pub struct ElrsLink<const MAX_CH: usize = FHSS_MAX_CHANNELS> {
    uid: [u8; 6],
    uid_crc: u16,
    uid_hash: [u8; 3],
    band: &'static BandProfile,
    fhss: FhssTable<MAX_CH>,
    state: LinkState,
    rate_index: u8,
    nonce: u8,
    lq_window: u32,
    consecutive_misses: u32,
    last_rssi_dbm: i8,
    last_snr_db: i8,
    last_rc: Option<RcData>,
    last_telemetry: Option<TelemetryStats>,
    msp_rx: MspReassembler,
    pub rx_packets: u32,
    pub crc_errors: u32,
    pub sync_count: u32,
}

impl<const MAX_CH: usize> ElrsLink<MAX_CH> {
    /// Constructs an RX-only link state machine bound to `uid` on `band`.
    pub fn new_rx(
        uid: [u8; 6],
        band: BandId,
        num_channels: u16,
        rate_index: u8,
    ) -> ElrsResult<Self> {
        let fhss = FhssTable::new(uid, band, num_channels)?;
        Ok(Self {
            uid,
            uid_crc: uid_crc_init(&uid),
            uid_hash: uid_hash3(&uid),
            band: BandProfile::by_id(band),
            fhss,
            state: LinkState::Disconnected,
            rate_index,
            nonce: 0,
            lq_window: 0,
            consecutive_misses: 0,
            last_rssi_dbm: -120,
            last_snr_db: 0,
            last_rc: None,
            last_telemetry: None,
            msp_rx: MspReassembler::new(),
            rx_packets: 0,
            crc_errors: 0,
            sync_count: 0,
        })
    }

    #[inline]
    pub const fn state(&self) -> LinkState {
        self.state
    }

    #[inline]
    pub const fn band(&self) -> &'static BandProfile {
        self.band
    }

    /// Rejects sub-GHz bands before attempting native ESP32-S3 RF tuning.
    #[inline]
    pub const fn check_esp32s3_tuning(&self) -> ElrsResult<()> {
        self.band.check_esp32s3_tuning()
    }

    #[inline]
    pub const fn uid(&self) -> [u8; 6] {
        self.uid
    }

    #[inline]
    pub const fn fhss(&self) -> &FhssTable<MAX_CH> {
        &self.fhss
    }

    #[inline]
    pub const fn current_channel(&self) -> u16 {
        self.fhss.current_channel()
    }

    #[inline]
    pub const fn current_freq_hz(&self) -> ElrsResult<u32> {
        self.fhss.freq_hz_at(self.fhss.current_index())
    }

    #[inline]
    pub const fn rate_index(&self) -> u8 {
        self.rate_index
    }

    #[inline]
    pub const fn nonce(&self) -> u8 {
        self.nonce
    }

    #[inline]
    pub const fn last_rssi_dbm(&self) -> i8 {
        self.last_rssi_dbm
    }

    #[inline]
    pub const fn last_snr_db(&self) -> i8 {
        self.last_snr_db
    }

    #[inline]
    pub const fn last_rc(&self) -> Option<RcData> {
        self.last_rc
    }

    #[inline]
    pub const fn last_telemetry(&self) -> Option<TelemetryStats> {
        self.last_telemetry
    }

    #[inline]
    pub fn msp_payload(&self) -> &[u8] {
        self.msp_rx.payload()
    }

    /// Returns link quality (`0..=100%`) computed over the last 32 packet slots.
    #[inline]
    pub fn link_quality(&self) -> u8 {
        ((self.lq_window.count_ones() * 100) / 32) as u8
    }

    /// Validates, decodes, and applies a raw OTA frame against the link state machine.
    pub fn process_ota_frame(
        &mut self,
        frame: &[u8],
        rssi_dbm: i8,
        snr_db: i8,
    ) -> ElrsResult<LinkEvent> {
        let pkt = match OtaPacket::decode(frame, self.uid_crc) {
            Ok(p) => p,
            Err(e) => {
                if e == ElrsError::CrcMismatch {
                    self.crc_errors = self.crc_errors.saturating_add(1);
                }
                return Err(e);
            }
        };

        let event = match pkt {
            OtaPacket::Sync(sync) => {
                if sync.uid_hash != self.uid_hash {
                    return Err(ElrsError::UidMismatch);
                }
                self.fhss.sync_to(sync.fhss_index);
                self.nonce = sync.nonce;
                self.rate_index = sync.rate_index;
                self.sync_count = self.sync_count.saturating_add(1);
                self.state = match self.state {
                    LinkState::Disconnected => LinkState::Tentative,
                    LinkState::Tentative | LinkState::Connected => LinkState::Connected,
                };
                LinkEvent::SyncAcquired {
                    fhss_index: sync.fhss_index,
                    nonce: sync.nonce,
                    rate_index: sync.rate_index,
                }
            }
            OtaPacket::RcData(rc) => {
                if self.state == LinkState::Disconnected {
                    return Err(ElrsError::InvalidState);
                }
                self.state = LinkState::Connected;
                self.last_rc = Some(rc);
                LinkEvent::RcUpdated(rc)
            }
            OtaPacket::MspData(chunk) => {
                if self.state == LinkState::Disconnected {
                    return Err(ElrsError::InvalidState);
                }
                self.state = LinkState::Connected;
                let completed_len = self.msp_rx.push(&chunk)?;
                LinkEvent::MspChunk {
                    package_index: chunk.package_index,
                    completed_len,
                }
            }
            OtaPacket::Telemetry(tlm) => {
                if self.state == LinkState::Disconnected {
                    return Err(ElrsError::InvalidState);
                }
                self.state = LinkState::Connected;
                self.last_telemetry = Some(tlm);
                LinkEvent::TelemetryUpdated(tlm)
            }
        };

        self.record_rx_ok(rssi_dbm, snr_db);
        Ok(event)
    }

    /// Advances the FHSS slot timer. Tracks missed packets and demotes link state on timeout.
    pub fn advance_slot(&mut self, received_this_slot: bool) -> u16 {
        if !received_this_slot {
            self.lq_window <<= 1;
            self.consecutive_misses = self.consecutive_misses.saturating_add(1);
            if self.consecutive_misses >= DISCONNECT_MISS_LIMIT {
                self.state = LinkState::Disconnected;
                self.msp_rx.reset();
            } else if self.consecutive_misses >= TENTATIVE_MISS_LIMIT
                && self.state == LinkState::Connected
            {
                self.state = LinkState::Tentative;
            }
        }
        self.nonce = self.nonce.wrapping_add(1);
        self.fhss.next_channel()
    }

    /// Demodulates a LoRa CSS IQ capture and feeds the recovered OTA frame into the link FSM.
    pub fn ingest_lora_iq<const MAX_N: usize>(
        &mut self,
        iq: &[Iq16],
        cfg: &LoraConfig,
        ws: &mut LoraWorkspace<MAX_N>,
    ) -> ElrsResult<(LoraRxResult, LinkEvent)> {
        let mut frame = [0u8; LORA_MAX_PAYLOAD];
        let rx = LoraDemodulator::demodulate(iq, cfg, ws, &mut frame)?;
        let ev = self.process_ota_frame(&frame[..rx.payload_len], rx.rssi_dbm, rx.snr_db as i8)?;
        Ok((rx, ev))
    }

    /// Demodulates an FLRC IQ capture and feeds the recovered OTA frame into the link FSM.
    pub fn ingest_flrc_iq(
        &mut self,
        iq: &[Iq16],
        cfg: &FlrcConfig,
        ws: &mut FlrcWorkspace,
    ) -> ElrsResult<(FlrcRxResult, LinkEvent)> {
        let mut frame = [0u8; crate::flrc::FLRC_MAX_PAYLOAD];
        let rx = FlrcDemodulator::demodulate(iq, cfg, ws, &mut frame)?;
        let ev = self.process_ota_frame(&frame[..rx.payload_len], rx.rssi_dbm, rx.snr_db as i8)?;
        Ok((rx, ev))
    }

    /// Builds a UID-protected OTA frame (gated behind `tx-lab` / unit tests + [`TxPermitToken`]).
    #[cfg(any(test, feature = "tx-lab"))]
    pub fn build_tx_frame(
        &self,
        _permit: &TxPermitToken,
        pkt: &OtaPacket,
        out: &mut [u8],
    ) -> ElrsResult<usize> {
        pkt.encode(self.uid_crc, out)
    }

    /// Builds a `Sync` frame matching this link's UID, current FHSS slot, nonce, and rate index.
    #[cfg(any(test, feature = "tx-lab"))]
    pub fn build_sync_frame(
        &self,
        permit: &TxPermitToken,
        out: &mut [u8],
    ) -> ElrsResult<usize> {
        let pkt = OtaPacket::Sync(SyncData {
            fhss_index: self.fhss.current_index() as u8,
            nonce: self.nonce,
            rate_index: self.rate_index,
            uid_hash: self.uid_hash,
        });
        self.build_tx_frame(permit, &pkt, out)
    }

    /// Encodes and LoRa-modulates an OTA packet into `out_iq`. Requires [`TxPermitToken`].
    #[cfg(any(test, feature = "tx-lab"))]
    pub fn modulate_lora_frame<const MAX_N: usize>(
        &self,
        permit: &TxPermitToken,
        pkt: &OtaPacket,
        cfg: &LoraConfig,
        ws: &mut LoraWorkspace<MAX_N>,
        out_iq: &mut [Iq16],
    ) -> ElrsResult<usize> {
        let mut frame = [0u8; 16];
        let len = self.build_tx_frame(permit, pkt, &mut frame)?;
        LoraModulator::modulate(permit, &frame[..len], cfg, ws, out_iq)
    }

    /// Encodes and FLRC-modulates an OTA packet into `out_iq`. Requires [`TxPermitToken`].
    #[cfg(any(test, feature = "tx-lab"))]
    pub fn modulate_flrc_frame(
        &self,
        permit: &TxPermitToken,
        pkt: &OtaPacket,
        cfg: &FlrcConfig,
        out_iq: &mut [Iq16],
    ) -> ElrsResult<usize> {
        let mut frame = [0u8; 16];
        let len = self.build_tx_frame(permit, pkt, &mut frame)?;
        FlrcModulator::modulate(permit, &frame[..len], cfg, out_iq)
    }

    #[inline]
    fn record_rx_ok(&mut self, rssi_dbm: i8, snr_db: i8) {
        self.last_rssi_dbm = rssi_dbm;
        self.last_snr_db = snr_db;
        self.rx_packets = self.rx_packets.saturating_add(1);
        self.lq_window = (self.lq_window << 1) | 1;
        self.consecutive_misses = 0;
    }
}
