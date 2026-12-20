//! Clean-room Flysky AFHDS-2A 2.4 GHz GFSK (`500 kbps`, `±250 kHz`) codec and receiver.
//!
//! Uses a 16-channel hopping table derived from the 32-bit transmitter ID, a 38-byte canonical
//! packet (`type`, `tx_id`, `rx_id`, 28-byte payload covering `14 × 16-bit` channels in
//! `1000..=2000 us` or bind/telemetry/settings, plus `flags`), and a 2-byte `CRC-16/CCITT`
//! trailer (`40` bytes on air after sync).

use crate::dsp::{
    crc16_ccitt, GfskConfig, GfskDemod, IqSample, IqView, RcChannels, RcError,
};
#[cfg(any(test, feature = "tx-lab"))]
use crate::dsp::{gfsk_modulate_bytes, TxPermitToken};

/// Nominal AFHDS-2A bit rate (`500 kbps`).
pub const AFHDS2A_BIT_RATE_BPS: u32 = 500_000;
/// Nominal AFHDS-2A frequency deviation (`±250 kHz`).
pub const AFHDS2A_DEVIATION_HZ: u32 = 250_000;
/// Number of channels in the AFHDS-2A hop table.
pub const AFHDS2A_HOP_CHANNELS: usize = 16;
/// Number of proportional channels in a stick/failsafe packet.
pub const AFHDS2A_CHANNEL_COUNT: usize = 14;
/// Canonical AFHDS-2A packet length in bytes (excluding hardware-style CRC-16 trailer).
pub const AFHDS2A_PACKET_LEN: usize = 38;
/// Total on-air byte length including the 2-byte `CRC-16/CCITT` trailer.
pub const AFHDS2A_WIRE_LEN: usize = 40;
/// Clean-room 24-bit alternating preamble (`0xAAAAAA`).
pub const AFHDS2A_PREAMBLE: [u8; 3] = [0xAA, 0xAA, 0xAA];
/// Clean-room 32-bit sync word (distinct across `openmac-rc`).
pub const AFHDS2A_SYNC_WORD: u32 = 0x710F_5594;
/// Sync word bit length.
pub const AFHDS2A_SYNC_BITS: u8 = 32;

/// AFHDS-2A packet type identifiers.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Afhds2aPacketType {
    Settings = 0x56,
    Failsafe = 0x57,
    Sticks = 0x58,
    Telemetry = 0xAA,
    Bind = 0xBB,
}

/// Decoded AFHDS-2A packet payload.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Afhds2aPacket {
    Sticks {
        tx_id: u32,
        rx_id: u32,
        channels_us: [u16; AFHDS2A_CHANNEL_COUNT],
        failsafe: bool,
        seq: u8,
    },
    Bind {
        tx_id: u32,
        rx_id: u32,
        bind_phase: u8,
        rx_num: u8,
        hop_table: [u8; AFHDS2A_HOP_CHANNELS],
    },
    Telemetry {
        tx_id: u32,
        rx_id: u32,
        rssi: i8,
        snr_x2: i8,
        rx_voltage_mv: u16,
        current_ma: u16,
        temp_dc: i16,
        altitude_cm: i32,
        sensor_count: u8,
    },
    Settings {
        tx_id: u32,
        rx_id: u32,
        failsafe_hold_ms: u16,
        servo_freq_hz: u16,
        output_mode: u8,
        failsafe_mask: u16,
    },
}

impl Afhds2aPacket {
    /// Return the 32-bit transmitter ID carried in the header.
    #[inline]
    pub const fn tx_id(&self) -> u32 {
        match *self {
            Self::Sticks { tx_id, .. }
            | Self::Bind { tx_id, .. }
            | Self::Telemetry { tx_id, .. }
            | Self::Settings { tx_id, .. } => tx_id,
        }
    }

    /// Return the 32-bit receiver ID carried in the header.
    #[inline]
    pub const fn rx_id(&self) -> u32 {
        match *self {
            Self::Sticks { rx_id, .. }
            | Self::Bind { rx_id, .. }
            | Self::Telemetry { rx_id, .. }
            | Self::Settings { rx_id, .. } => rx_id,
        }
    }

    /// Convert stick data into normalised [`RcChannels`].
    pub fn to_rc_channels(&self) -> Option<RcChannels> {
        if let Self::Sticks {
            channels_us,
            failsafe,
            ..
        } = *self
        {
            let mut ch = RcChannels::new();
            ch.failsafe = failsafe;
            for (i, &us) in channels_us.iter().enumerate() {
                ch.set(i, RcChannels::us_to_norm(us));
            }
            Some(ch)
        } else {
            None
        }
    }
}

/// Metadata + decoded packet returned by [`Afhds2aReceiver::process_iq`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Afhds2aRxReport {
    pub packet: Afhds2aPacket,
    pub cfo_hz: i32,
    pub rssi_dbfs_x10: i16,
    pub snr_db_x10: i16,
    pub channels: RcChannels,
}

/// Derive a deterministic 16-channel hopping table inside `2405..=2475 MHz` (`2 MHz` grid).
pub fn generate_hop_table(tx_id: u32) -> [u8; AFHDS2A_HOP_CHANNELS] {
    let mut state = tx_id ^ 0xA2F5_19C3;
    if state == 0 {
        state = 0x243F_6A88;
    }
    let next = |s: &mut u32| -> u32 {
        *s ^= *s << 13;
        *s ^= *s >> 17;
        *s ^= *s << 5;
        *s
    };
    let mut pool = [0u8; 36];
    for (i, slot) in pool.iter_mut().enumerate() {
        *slot = (5 + i * 2) as u8; // 2405..=2475 MHz
    }
    for i in (1..pool.len()).rev() {
        let j = (next(&mut state) as usize) % (i + 1);
        pool.swap(i, j);
    }
    let mut table = [0u8; AFHDS2A_HOP_CHANNELS];
    table.copy_from_slice(&pool[..AFHDS2A_HOP_CHANNELS]);
    table
}

/// Encode a 38-byte canonical packet and append `CRC-16/CCITT` (40 bytes total).
#[cfg(any(test, feature = "tx-lab"))]
pub fn encode_wire(packet: &Afhds2aPacket, permit: &TxPermitToken) -> Result<[u8; AFHDS2A_WIRE_LEN], RcError> {
    permit.validate_ism_24()?;
    let mut pkt = [0u8; AFHDS2A_PACKET_LEN];
    match *packet {
        Afhds2aPacket::Sticks {
            tx_id,
            rx_id,
            channels_us,
            failsafe,
            seq,
        } => {
            pkt[0] = if failsafe {
                Afhds2aPacketType::Failsafe as u8
            } else {
                Afhds2aPacketType::Sticks as u8
            };
            pkt[1..5].copy_from_slice(&tx_id.to_le_bytes());
            pkt[5..9].copy_from_slice(&rx_id.to_le_bytes());
            for (i, &us) in channels_us.iter().enumerate() {
                let clamped = us.clamp(1000, 2000);
                let off = 9 + i * 2;
                pkt[off..off + 2].copy_from_slice(&clamped.to_le_bytes());
            }
            pkt[37] = (failsafe as u8) | ((seq & 0x7F) << 1);
        }
        Afhds2aPacket::Bind {
            tx_id,
            rx_id,
            bind_phase,
            rx_num,
            hop_table,
        } => {
            pkt[0] = Afhds2aPacketType::Bind as u8;
            pkt[1..5].copy_from_slice(&tx_id.to_le_bytes());
            pkt[5..9].copy_from_slice(&rx_id.to_le_bytes());
            pkt[9] = bind_phase;
            pkt[10] = rx_num;
            pkt[11..27].copy_from_slice(&hop_table);
        }
        Afhds2aPacket::Telemetry {
            tx_id,
            rx_id,
            rssi,
            snr_x2,
            rx_voltage_mv,
            current_ma,
            temp_dc,
            altitude_cm,
            sensor_count,
        } => {
            pkt[0] = Afhds2aPacketType::Telemetry as u8;
            pkt[1..5].copy_from_slice(&tx_id.to_le_bytes());
            pkt[5..9].copy_from_slice(&rx_id.to_le_bytes());
            pkt[9] = rssi as u8;
            pkt[10] = snr_x2 as u8;
            pkt[11..13].copy_from_slice(&rx_voltage_mv.to_le_bytes());
            pkt[13..15].copy_from_slice(&current_ma.to_le_bytes());
            pkt[15..17].copy_from_slice(&temp_dc.to_le_bytes());
            pkt[17..21].copy_from_slice(&altitude_cm.to_le_bytes());
            pkt[21] = sensor_count;
        }
        Afhds2aPacket::Settings {
            tx_id,
            rx_id,
            failsafe_hold_ms,
            servo_freq_hz,
            output_mode,
            failsafe_mask,
        } => {
            pkt[0] = Afhds2aPacketType::Settings as u8;
            pkt[1..5].copy_from_slice(&tx_id.to_le_bytes());
            pkt[5..9].copy_from_slice(&rx_id.to_le_bytes());
            pkt[9..11].copy_from_slice(&failsafe_hold_ms.to_le_bytes());
            pkt[11..13].copy_from_slice(&servo_freq_hz.to_le_bytes());
            pkt[13] = output_mode;
            pkt[14..16].copy_from_slice(&failsafe_mask.to_le_bytes());
        }
    }
    let crc = crc16_ccitt(&pkt);
    let mut wire = [0u8; AFHDS2A_WIRE_LEN];
    wire[..AFHDS2A_PACKET_LEN].copy_from_slice(&pkt);
    wire[AFHDS2A_PACKET_LEN] = (crc >> 8) as u8;
    wire[AFHDS2A_PACKET_LEN + 1] = crc as u8;
    Ok(wire)
}

/// Verify `CRC-16/CCITT` and decode a 40-byte AFHDS-2A wire frame.
pub fn decode_wire(wire: &[u8; AFHDS2A_WIRE_LEN]) -> Result<Afhds2aPacket, RcError> {
    let pkt = &wire[..AFHDS2A_PACKET_LEN];
    let expected = crc16_ccitt(pkt);
    let got = ((wire[AFHDS2A_PACKET_LEN] as u16) << 8) | wire[AFHDS2A_PACKET_LEN + 1] as u16;
    if expected != got {
        return Err(RcError::CrcMismatch);
    }
    let tx_id = u32::from_le_bytes([pkt[1], pkt[2], pkt[3], pkt[4]]);
    let rx_id = u32::from_le_bytes([pkt[5], pkt[6], pkt[7], pkt[8]]);
    match pkt[0] {
        0x58 | 0x57 => {
            let mut channels_us = [1500u16; AFHDS2A_CHANNEL_COUNT];
            for (i, slot) in channels_us.iter_mut().enumerate() {
                let off = 9 + i * 2;
                let us = u16::from_le_bytes([pkt[off], pkt[off + 1]]);
                if !(950..=2050).contains(&us) {
                    return Err(RcError::InvalidFrame);
                }
                *slot = us.clamp(1000, 2000);
            }
            let failsafe = pkt[0] == 0x57 || (pkt[37] & 0x01) != 0;
            let seq = pkt[37] >> 1;
            Ok(Afhds2aPacket::Sticks {
                tx_id,
                rx_id,
                channels_us,
                failsafe,
                seq,
            })
        }
        0xBB => {
            let mut hop_table = [0u8; AFHDS2A_HOP_CHANNELS];
            hop_table.copy_from_slice(&pkt[11..27]);
            for &ch in &hop_table {
                if ch > 83 {
                    return Err(RcError::InvalidFrame);
                }
            }
            Ok(Afhds2aPacket::Bind {
                tx_id,
                rx_id,
                bind_phase: pkt[9],
                rx_num: pkt[10],
                hop_table,
            })
        }
        0xAA => Ok(Afhds2aPacket::Telemetry {
            tx_id,
            rx_id,
            rssi: pkt[9] as i8,
            snr_x2: pkt[10] as i8,
            rx_voltage_mv: u16::from_le_bytes([pkt[11], pkt[12]]),
            current_ma: u16::from_le_bytes([pkt[13], pkt[14]]),
            temp_dc: i16::from_le_bytes([pkt[15], pkt[16]]),
            altitude_cm: i32::from_le_bytes([pkt[17], pkt[18], pkt[19], pkt[20]]),
            sensor_count: pkt[21],
        }),
        0x56 => Ok(Afhds2aPacket::Settings {
            tx_id,
            rx_id,
            failsafe_hold_ms: u16::from_le_bytes([pkt[9], pkt[10]]),
            servo_freq_hz: u16::from_le_bytes([pkt[11], pkt[12]]),
            output_mode: pkt[13],
            failsafe_mask: u16::from_le_bytes([pkt[14], pkt[15]]),
        }),
        _ => Err(RcError::InvalidFrame),
    }
}

/// Modulate a 40-byte AFHDS-2A wire frame (preamble + 32-bit sync + 40B) into GFSK IQ samples.
#[cfg(any(test, feature = "tx-lab"))]
pub fn modulate_wire_iq(
    wire: &[u8; AFHDS2A_WIRE_LEN],
    sample_rate_hz: u32,
    amplitude: i16,
    invert_q: bool,
    permit: &TxPermitToken,
    out: &mut [IqSample],
) -> Result<usize, RcError> {
    permit.validate_ism_24()?;
    let mut tx = [0u8; 3 + 4 + AFHDS2A_WIRE_LEN];
    tx[..3].copy_from_slice(&AFHDS2A_PREAMBLE);
    tx[3..7].copy_from_slice(&AFHDS2A_SYNC_WORD.to_be_bytes());
    tx[7..].copy_from_slice(wire);
    let cfg = GfskConfig {
        sample_rate_hz,
        bit_rate_bps: AFHDS2A_BIT_RATE_BPS,
        deviation_hz: AFHDS2A_DEVIATION_HZ,
        invert_q,
    };
    gfsk_modulate_bytes(&tx, &cfg, amplitude, 5, true, permit, out)
}

/// RX-only Flysky AFHDS-2A receiver.
#[derive(Clone, Debug)]
pub struct Afhds2aReceiver {
    tx_id: Option<u32>,
    rx_id: Option<u32>,
    hop_table: [u8; AFHDS2A_HOP_CHANNELS],
    hop_index: usize,
    pub last_channels_us: [u16; AFHDS2A_CHANNEL_COUNT],
    pub last_channels: RcChannels,
    pub last_telemetry: Option<Afhds2aPacket>,
    pub frames_ok: u32,
    pub crc_errors: u32,
    pub last_rssi_dbfs_x10: i16,
    pub last_snr_db_x10: i16,
}

impl Default for Afhds2aReceiver {
    fn default() -> Self {
        Self::new()
    }
}

impl Afhds2aReceiver {
    /// Construct an unbound AFHDS-2A receiver.
    pub const fn new() -> Self {
        Self {
            tx_id: None,
            rx_id: None,
            hop_table: [0u8; AFHDS2A_HOP_CHANNELS],
            hop_index: 0,
            last_channels_us: [1500; AFHDS2A_CHANNEL_COUNT],
            last_channels: RcChannels::new(),
            last_telemetry: None,
            frames_ok: 0,
            crc_errors: 0,
            last_rssi_dbfs_x10: -1000,
            last_snr_db_x10: -1000,
        }
    }

    /// Construct a bound AFHDS-2A receiver for `(tx_id, rx_id)`.
    pub fn bound(tx_id: u32, rx_id: u32) -> Self {
        Self {
            tx_id: Some(tx_id),
            rx_id: Some(rx_id),
            hop_table: generate_hop_table(tx_id),
            hop_index: 0,
            last_channels_us: [1500; AFHDS2A_CHANNEL_COUNT],
            last_channels: RcChannels::new(),
            last_telemetry: None,
            frames_ok: 0,
            crc_errors: 0,
            last_rssi_dbfs_x10: -1000,
            last_snr_db_x10: -1000,
        }
    }

    #[inline]
    pub const fn tx_id(&self) -> Option<u32> {
        self.tx_id
    }

    #[inline]
    pub const fn rx_id(&self) -> Option<u32> {
        self.rx_id
    }

    #[inline]
    pub const fn hop_table(&self) -> &[u8; AFHDS2A_HOP_CHANNELS] {
        &self.hop_table
    }

    #[inline]
    pub fn advance_channel(&mut self) -> u8 {
        self.hop_index = (self.hop_index + 1) % AFHDS2A_HOP_CHANNELS;
        self.hop_table[self.hop_index]
    }

    /// Apply a verified packet into receiver state.
    pub fn apply_packet(&mut self, pkt: Afhds2aPacket) {
        if self.tx_id.is_none() {
            self.tx_id = Some(pkt.tx_id());
            self.rx_id = Some(pkt.rx_id());
            self.hop_table = generate_hop_table(pkt.tx_id());
        }
        match pkt {
            Afhds2aPacket::Sticks {
                channels_us,
                failsafe,
                ..
            } => {
                self.last_channels_us = channels_us;
                self.last_channels.failsafe = failsafe;
                self.last_channels.frame_lost = false;
                for (i, &us) in channels_us.iter().enumerate() {
                    self.last_channels.set(i, RcChannels::us_to_norm(us));
                }
                self.frames_ok = self.frames_ok.saturating_add(1);
            }
            Afhds2aPacket::Bind {
                tx_id,
                rx_id,
                hop_table,
                ..
            } => {
                self.tx_id = Some(tx_id);
                self.rx_id = Some(rx_id);
                self.hop_table = hop_table;
                self.hop_index = 0;
                self.frames_ok = self.frames_ok.saturating_add(1);
            }
            Afhds2aPacket::Telemetry { .. } => {
                self.last_telemetry = Some(pkt);
                self.frames_ok = self.frames_ok.saturating_add(1);
            }
            Afhds2aPacket::Settings { .. } => {
                self.frames_ok = self.frames_ok.saturating_add(1);
            }
        }
    }

    /// Scan and decode an AFHDS-2A packet from IQ samples (`>= 1 MS/s`, auto-decimating `16 MS/s`).
    pub fn process_iq(
        &mut self,
        samples: &[IqSample],
        sample_rate_hz: u32,
        invert_q: bool,
    ) -> Result<Afhds2aRxReport, RcError> {
        let decim = if sample_rate_hz >= 8_000_000 {
            (sample_rate_hz / 4_000_000) as usize
        } else {
            1
        };
        let cfg = GfskConfig {
            sample_rate_hz,
            bit_rate_bps: AFHDS2A_BIT_RATE_BPS,
            deviation_hz: AFHDS2A_DEVIATION_HZ,
            invert_q,
        }
        .decimated(decim);
        let demod = GfskDemod::new(cfg)?;
        let view = IqView::new(samples, decim, invert_q);
        let mut wire = [0u8; AFHDS2A_WIRE_LEN];
        let mut decoded: Option<Afhds2aPacket> = None;
        let expected_tx = self.tx_id;

        let meta = demod.find_and_read(
            &view,
            AFHDS2A_SYNC_WORD,
            AFHDS2A_SYNC_BITS,
            1,
            true,
            &mut wire,
            |buf| {
                let mut arr = [0u8; AFHDS2A_WIRE_LEN];
                arr.copy_from_slice(buf);
                if let Ok(pkt) = decode_wire(&arr) {
                    if expected_tx.is_none() || expected_tx == Some(pkt.tx_id()) {
                        decoded = Some(pkt);
                        return true;
                    }
                }
                false
            },
        );

        match (meta, decoded) {
            (Some(m), Some(pkt)) => {
                self.last_rssi_dbfs_x10 = m.rssi_dbfs_x10;
                self.last_snr_db_x10 = m.snr_db_x10;
                self.apply_packet(pkt);
                Ok(Afhds2aRxReport {
                    packet: pkt,
                    cfo_hz: m.cfo_hz,
                    rssi_dbfs_x10: m.rssi_dbfs_x10,
                    snr_db_x10: m.snr_db_x10,
                    channels: self.last_channels,
                })
            }
            _ => {
                self.crc_errors = self.crc_errors.saturating_add(1);
                Err(RcError::SyncNotFound)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hop_table_unique_and_in_band() {
        let h = generate_hop_table(0x55AA_1234);
        for (i, &c) in h.iter().enumerate() {
            assert!((5..=75).contains(&c));
            assert!(!h[i + 1..].contains(&c));
        }
    }

    #[test]
    fn wire_roundtrip_and_crc_reject() {
        let permit = TxPermitToken::issue_lab_permit(true, true, true, 2440).unwrap();
        let pkt = Afhds2aPacket::Sticks {
            tx_id: 0x0102_0304,
            rx_id: 0xA0B0_C0D0,
            channels_us: [
                1000, 1100, 1200, 1300, 1400, 1500, 1600, 1700, 1800, 1900, 2000, 1500, 1250, 1750,
            ],
            failsafe: false,
            seq: 9,
        };
        let mut wire = encode_wire(&pkt, &permit).unwrap();
        assert_eq!(decode_wire(&wire).unwrap(), pkt);
        wire[15] ^= 0x01;
        assert_eq!(decode_wire(&wire), Err(RcError::CrcMismatch));
    }
}
