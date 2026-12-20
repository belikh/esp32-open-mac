//! Clean-room DSMX 2.4 GHz DSSS (`1 Mchip/s`, PN64) link codec and receiver.
//!
//! Uses clean-room orthogonal/whitened 64-chip PN codes (zero proprietary CYRF6936 lookup
//! tables copied from GPL/AGPL implementations), a 23-channel pseudo-random hopping sequence
//! derived from the 4-byte `mfg_id`, 16-byte channel/bind/telemetry payloads with seeded
//! `CRC-16/CCITT`, and support for both 10-bit and 11-bit resolution including multi-packet
//! 12-channel frames.

use crate::dsp::{
    crc16_ccitt_seeded, DsssConfig, DsssDemod, IqSample, IqView, RcChannels, RcError,
};
#[cfg(any(test, feature = "tx-lab"))]
use crate::dsp::{dsss_modulate_pn64_words, pn64_encode_byte, TxPermitToken};

/// DSMX hop sequence length (channels per TX).
pub const DSMX_HOP_CHANNELS: usize = 23;
/// DSMX canonical payload length in bytes (2-byte header + 7 × 16-bit channel words).
pub const DSMX_PAYLOAD_LEN: usize = 16;
/// On-air byte count after despreading (16-byte payload + 2-byte seeded CRC-16).
pub const DSMX_WIRE_LEN: usize = 18;
/// Nominal DSSS chip rate (`1 Mchip/s`).
pub const DSMX_CHIP_RATE_HZ: u32 = 1_000_000;
/// Clean-room 64-chip alternating preamble word.
pub const DSMX_PREAMBLE_PN64: u64 = 0x5555_5555_5555_5555;
/// Clean-room 64-chip frame sync word (distinct across `openmac-rc`).
pub const DSMX_SYNC_PN64: u64 = 0xD4B2_6E91_3C7A_58F0;
/// Fixed CRC-16 seed used for bind frames before `mfg_id` is known.
pub const DSMX_BIND_CRC_SEED: u16 = 0x5A3C;
/// Minimum hard sync correlation out of 64 chips required to attempt despreading.
pub const DSMX_MIN_SYNC_CORR: i32 = 34;

/// Channel resolution mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DsmxResolution {
    Bit10,
    Bit11,
}

/// Decoded DSMX packet variants.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DsmxPacket {
    Channels(DsmxChannelFrame),
    Bind(DsmxBindPacket),
    Telemetry(DsmxTelemetry),
}

/// Single 16-byte DSMX channel frame carrying up to 7 channel words.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DsmxChannelFrame {
    pub resolution: DsmxResolution,
    /// `0` for primary channels (`0..=6`), `1` for secondary packet (`7..=11`).
    pub phase: u8,
    pub failsafe: bool,
    pub seq: u8,
    pub mfg_tag: u8,
    pub slots: [Option<(u8, u16)>; 7],
}

/// DSMX bind packet advertising transmitter `mfg_id` and link capabilities.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DsmxBindPacket {
    pub mfg_id: [u8; 4],
    pub num_channels: u8,
    pub resolution: DsmxResolution,
    pub flags: u8,
}

/// DSMX telemetry reply frame (receiver -> transmitter).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DsmxTelemetry {
    pub sensor_id: u8,
    pub fades_a: u16,
    pub fades_b: u16,
    pub frame_losses: u16,
    pub holds: u16,
    pub rx_voltage_mv: u16,
    pub rssi_pct: u8,
    pub flags: u8,
}

/// Metadata attached to a successfully decoded DSMX capture.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DsmxRxReport {
    pub packet: DsmxPacket,
    pub cfo_hz: i32,
    pub rssi_dbfs_x10: i16,
    pub snr_db_x10: i16,
    pub sync_corr: i32,
    /// Updated composite channel state (only meaningful after channel frames).
    pub channels: RcChannels,
}

/// Derive the 16-bit CRC seed from the 4-byte `mfg_id`.
#[inline]
pub const fn dsmx_crc_seed(mfg_id: [u8; 4]) -> u16 {
    let hi = (mfg_id[0] ^ mfg_id[2]) as u16;
    let lo = (mfg_id[1] ^ mfg_id[3]) as u16;
    let folded = (hi << 8) | lo;
    folded ^ 0xA55A
}

/// Single-byte receiver header tag derived from `mfg_id`.
#[inline]
pub const fn dsmx_mfg_tag(mfg_id: [u8; 4]) -> u8 {
    mfg_id[2] ^ mfg_id[3]
}

/// Generate the deterministic 23-channel hopping table (`2403..=2479 MHz`, `>= 2 MHz` spacing).
pub fn generate_hop_table(mfg_id: [u8; 4]) -> [u8; DSMX_HOP_CHANNELS] {
    // Clean-room SplitMix-style PRNG seeded from the 4-byte mfg_id.
    let mut state: u32 = u32::from_be_bytes(mfg_id) ^ 0x9E37_79B9;
    if state == 0 {
        state = 0x6D2B_79F5;
    }
    let next_u32 = |s: &mut u32| -> u32 {
        *s = s.wrapping_add(0x6D2B_79F5);
        let mut t = *s;
        t = (t ^ (t >> 15)).wrapping_mul(t | 1);
        t ^= t.wrapping_add((t ^ (t >> 7)).wrapping_mul(t | 61));
        t ^ (t >> 14)
    };

    // Spread picks across 39 even-spaced candidate channels: 3, 5, 7, ..., 79 (2 MHz grid).
    let mut pool = [0u8; 39];
    for (i, slot) in pool.iter_mut().enumerate() {
        *slot = (3 + i * 2) as u8;
    }
    // Fisher-Yates shuffle restricted to picking 23 unique channels.
    for i in (1..pool.len()).rev() {
        let j = (next_u32(&mut state) as usize) % (i + 1);
        pool.swap(i, j);
    }
    let mut table = [0u8; DSMX_HOP_CHANNELS];
    table.copy_from_slice(&pool[..DSMX_HOP_CHANNELS]);
    table
}

/// Convert a DSMX RF channel offset (`0..=83`) to frequency in MHz (`2400 + ch`).
#[inline]
pub const fn channel_to_mhz(channel: u8) -> u16 {
    2400u16 + channel as u16
}

/// Encode a 16-byte payload and append its seeded 2-byte big-endian `CRC-16/CCITT`.
#[cfg(any(test, feature = "tx-lab"))]
fn append_seeded_crc(payload: &[u8; DSMX_PAYLOAD_LEN], seed: u16) -> [u8; DSMX_WIRE_LEN] {
    let mut wire = [0u8; DSMX_WIRE_LEN];
    wire[..DSMX_PAYLOAD_LEN].copy_from_slice(payload);
    let crc = crc16_ccitt_seeded(payload, seed);
    wire[DSMX_PAYLOAD_LEN] = (crc >> 8) as u8;
    wire[DSMX_PAYLOAD_LEN + 1] = crc as u8;
    wire
}

/// Verify the seeded 2-byte big-endian `CRC-16/CCITT` on an 18-byte wire frame.
pub fn verify_wire_crc(wire: &[u8; DSMX_WIRE_LEN], seed: u16) -> bool {
    let expected = crc16_ccitt_seeded(&wire[..DSMX_PAYLOAD_LEN], seed);
    let got = ((wire[DSMX_PAYLOAD_LEN] as u16) << 8) | wire[DSMX_PAYLOAD_LEN + 1] as u16;
    expected == got
}

/// Encode a DSMX channel frame into its 16-byte canonical payload.
#[cfg(any(test, feature = "tx-lab"))]
pub fn encode_channel_payload(
    mfg_id: [u8; 4],
    resolution: DsmxResolution,
    phase: u8,
    failsafe: bool,
    seq: u8,
    channels: &RcChannels,
    permit: &TxPermitToken,
) -> Result<[u8; DSMX_PAYLOAD_LEN], RcError> {
    permit.validate_ism_24()?;
    let mut payload = [0u8; DSMX_PAYLOAD_LEN];
    let is_11bit = matches!(resolution, DsmxResolution::Bit11);
    let phase_bit = phase & 1;
    payload[0] = ((is_11bit as u8) << 2)
        | (phase_bit << 3)
        | ((failsafe as u8) << 4)
        | ((seq & 0x07) << 5);
    payload[1] = dsmx_mfg_tag(mfg_id);

    let start_ch: usize = if phase_bit == 0 { 0 } else { 7 };
    let count: usize = if phase_bit == 0 { 7 } else { 5 };
    for slot in 0..7usize {
        let word = if slot < count {
            let ch_idx = start_ch + slot;
            let raw_11 = channels.get(ch_idx).min(2047);
            match resolution {
                DsmxResolution::Bit10 => {
                    let v10 = RcChannels::to_10bit(raw_11) & 0x03FF;
                    ((phase_bit as u16) << 15) | ((ch_idx as u16 & 0x1F) << 10) | v10
                }
                DsmxResolution::Bit11 => {
                    ((phase_bit as u16) << 15) | ((ch_idx as u16 & 0x0F) << 11) | (raw_11 & 0x07FF)
                }
            }
        } else {
            // Unused slot sentinel.
            match resolution {
                DsmxResolution::Bit10 => 0xFFFF,
                DsmxResolution::Bit11 => ((phase_bit as u16) << 15) | (0x0F << 11) | 0x07FF,
            }
        };
        let off = 2 + slot * 2;
        payload[off] = (word >> 8) as u8;
        payload[off + 1] = word as u8;
    }
    Ok(payload)
}

/// Encode a DSMX channel frame into an 18-byte wire buffer (16B payload + 2B seeded CRC-16).
#[cfg(any(test, feature = "tx-lab"))]
pub fn encode_channel_wire(
    mfg_id: [u8; 4],
    resolution: DsmxResolution,
    phase: u8,
    failsafe: bool,
    seq: u8,
    channels: &RcChannels,
    permit: &TxPermitToken,
) -> Result<[u8; DSMX_WIRE_LEN], RcError> {
    let payload = encode_channel_payload(mfg_id, resolution, phase, failsafe, seq, channels, permit)?;
    Ok(append_seeded_crc(&payload, dsmx_crc_seed(mfg_id)))
}

/// Encode a DSMX bind packet into an 18-byte wire frame using [`DSMX_BIND_CRC_SEED`].
#[cfg(any(test, feature = "tx-lab"))]
pub fn encode_bind_wire(
    bind: &DsmxBindPacket,
    permit: &TxPermitToken,
) -> Result<[u8; DSMX_WIRE_LEN], RcError> {
    permit.validate_ism_24()?;
    let mut payload = [0u8; DSMX_PAYLOAD_LEN];
    let is_11bit = matches!(bind.resolution, DsmxResolution::Bit11);
    payload[0] = 0x01 | ((is_11bit as u8) << 2);
    payload[1] = 0xB1; // Bind marker byte.
    payload[2..6].copy_from_slice(&bind.mfg_id);
    payload[6] = bind.num_channels.min(12);
    payload[7] = bind.flags;
    payload[8] = !bind.mfg_id[0];
    payload[9] = !bind.mfg_id[1];
    payload[10] = !bind.mfg_id[2];
    payload[11] = !bind.mfg_id[3];
    Ok(append_seeded_crc(&payload, DSMX_BIND_CRC_SEED))
}

/// Encode a DSMX telemetry reply into an 18-byte wire frame seeded with `mfg_id`.
#[cfg(any(test, feature = "tx-lab"))]
pub fn encode_telemetry_wire(
    mfg_id: [u8; 4],
    tlm: &DsmxTelemetry,
    permit: &TxPermitToken,
) -> Result<[u8; DSMX_WIRE_LEN], RcError> {
    permit.validate_ism_24()?;
    let mut payload = [0u8; DSMX_PAYLOAD_LEN];
    payload[0] = 0x02;
    payload[1] = dsmx_mfg_tag(mfg_id);
    payload[2] = tlm.sensor_id;
    payload[3..5].copy_from_slice(&tlm.fades_a.to_be_bytes());
    payload[5..7].copy_from_slice(&tlm.fades_b.to_be_bytes());
    payload[7..9].copy_from_slice(&tlm.frame_losses.to_be_bytes());
    payload[9..11].copy_from_slice(&tlm.holds.to_be_bytes());
    payload[11..13].copy_from_slice(&tlm.rx_voltage_mv.to_be_bytes());
    payload[13] = tlm.rssi_pct.min(100);
    payload[14] = tlm.flags;
    payload[15] = payload[2..15].iter().fold(0u8, |acc, &b| acc ^ b);
    Ok(append_seeded_crc(&payload, dsmx_crc_seed(mfg_id)))
}

/// Spread and modulate an 18-byte DSMX wire frame to half-sine O-QPSK IQ samples.
#[cfg(any(test, feature = "tx-lab"))]
pub fn modulate_wire_iq(
    wire: &[u8; DSMX_WIRE_LEN],
    sample_rate_hz: u32,
    amplitude: i16,
    invert_q: bool,
    permit: &TxPermitToken,
    out: &mut [IqSample],
) -> Result<usize, RcError> {
    permit.validate_ism_24()?;
    let cfg = DsssConfig {
        sample_rate_hz,
        chip_rate_hz: DSMX_CHIP_RATE_HZ,
        invert_q,
    };
    // Preamble (1 word) + sync (1 word) + 18 data bytes (18 words) = 20 words (160 bytes stack).
    let mut words = [0u64; 2 + DSMX_WIRE_LEN];
    words[0] = DSMX_PREAMBLE_PN64;
    words[1] = DSMX_SYNC_PN64;
    for (i, &b) in wire.iter().enumerate() {
        words[2 + i] = pn64_encode_byte(b);
    }
    dsss_modulate_pn64_words(&words, &cfg, amplitude, permit, out)
}

/// Parse a validated 16-byte DSMX payload into a [`DsmxPacket`].
pub fn parse_payload(payload: &[u8; DSMX_PAYLOAD_LEN], expect_mfg_tag: Option<u8>) -> Result<DsmxPacket, RcError> {
    let kind = payload[0] & 0x03;
    match kind {
        0 => {
            if let Some(tag) = expect_mfg_tag {
                if payload[1] != tag {
                    return Err(RcError::InvalidFrame);
                }
            }
            let resolution = if (payload[0] & 0x04) != 0 {
                DsmxResolution::Bit11
            } else {
                DsmxResolution::Bit10
            };
            let phase = (payload[0] >> 3) & 0x01;
            let failsafe = (payload[0] & 0x10) != 0;
            let seq = (payload[0] >> 5) & 0x07;
            let mut slots = [None; 7];
            for (slot, dst) in slots.iter_mut().enumerate() {
                let off = 2 + slot * 2;
                let word = ((payload[off] as u16) << 8) | payload[off + 1] as u16;
                match resolution {
                    DsmxResolution::Bit10 => {
                        let ch_id = ((word >> 10) & 0x1F) as u8;
                        if ch_id < 16 {
                            let val10 = word & 0x03FF;
                            *dst = Some((ch_id, RcChannels::from_10bit(val10)));
                        }
                    }
                    DsmxResolution::Bit11 => {
                        let ch_id = ((word >> 11) & 0x0F) as u8;
                        if ch_id < 15 {
                            let val11 = word & 0x07FF;
                            *dst = Some((ch_id, val11));
                        }
                    }
                }
            }
            Ok(DsmxPacket::Channels(DsmxChannelFrame {
                resolution,
                phase,
                failsafe,
                seq,
                mfg_tag: payload[1],
                slots,
            }))
        }
        1 => {
            if payload[1] != 0xB1 {
                return Err(RcError::InvalidFrame);
            }
            let mfg_id = [payload[2], payload[3], payload[4], payload[5]];
            if payload[8] != !mfg_id[0]
                || payload[9] != !mfg_id[1]
                || payload[10] != !mfg_id[2]
                || payload[11] != !mfg_id[3]
            {
                return Err(RcError::InvalidFrame);
            }
            let resolution = if (payload[0] & 0x04) != 0 {
                DsmxResolution::Bit11
            } else {
                DsmxResolution::Bit10
            };
            Ok(DsmxPacket::Bind(DsmxBindPacket {
                mfg_id,
                num_channels: payload[6],
                resolution,
                flags: payload[7],
            }))
        }
        2 => {
            if let Some(tag) = expect_mfg_tag {
                if payload[1] != tag {
                    return Err(RcError::InvalidFrame);
                }
            }
            let chk = payload[2..15].iter().fold(0u8, |acc, &b| acc ^ b);
            if chk != payload[15] {
                return Err(RcError::InvalidFrame);
            }
            Ok(DsmxPacket::Telemetry(DsmxTelemetry {
                sensor_id: payload[2],
                fades_a: u16::from_be_bytes([payload[3], payload[4]]),
                fades_b: u16::from_be_bytes([payload[5], payload[6]]),
                frame_losses: u16::from_be_bytes([payload[7], payload[8]]),
                holds: u16::from_be_bytes([payload[9], payload[10]]),
                rx_voltage_mv: u16::from_be_bytes([payload[11], payload[12]]),
                rssi_pct: payload[13],
                flags: payload[14],
            }))
        }
        _ => Err(RcError::InvalidFrame),
    }
}

/// Decode an 18-byte wire frame using `mfg_id` (or blind bind decoding if `mfg_id` is `None`).
pub fn decode_wire(wire: &[u8; DSMX_WIRE_LEN], mfg_id: Option<[u8; 4]>) -> Result<DsmxPacket, RcError> {
    let mut payload = [0u8; DSMX_PAYLOAD_LEN];
    payload.copy_from_slice(&wire[..DSMX_PAYLOAD_LEN]);
    let kind = payload[0] & 0x03;
    if kind == 1 {
        if !verify_wire_crc(wire, DSMX_BIND_CRC_SEED) {
            return Err(RcError::CrcMismatch);
        }
        return parse_payload(&payload, None);
    }
    let id = mfg_id.ok_or(RcError::CrcMismatch)?;
    if !verify_wire_crc(wire, dsmx_crc_seed(id)) {
        return Err(RcError::CrcMismatch);
    }
    parse_payload(&payload, Some(dsmx_mfg_tag(id)))
}

/// RX-only DSMX receiver with 23-channel hop tracking and 12-channel multi-packet assembly.
#[derive(Clone, Debug)]
pub struct DsmxReceiver {
    mfg_id: Option<[u8; 4]>,
    hop_table: [u8; DSMX_HOP_CHANNELS],
    hop_index: usize,
    pub last_channels: RcChannels,
    pub last_telemetry: Option<DsmxTelemetry>,
    pub frames_ok: u32,
    pub crc_errors: u32,
    pub last_rssi_dbfs_x10: i16,
    pub last_snr_db_x10: i16,
    phase_mask: u8,
}

impl DsmxReceiver {
    /// Construct a bound DSMX receiver for `mfg_id`.
    pub fn new(mfg_id: [u8; 4]) -> Self {
        Self {
            mfg_id: Some(mfg_id),
            hop_table: generate_hop_table(mfg_id),
            hop_index: 0,
            last_channels: RcChannels::new(),
            last_telemetry: None,
            frames_ok: 0,
            crc_errors: 0,
            last_rssi_dbfs_x10: -1000,
            last_snr_db_x10: -1000,
            phase_mask: 0,
        }
    }

    /// Construct an unbound DSMX receiver that accepts bind packets to acquire `mfg_id`.
    pub const fn unbound() -> Self {
        Self {
            mfg_id: None,
            hop_table: [0u8; DSMX_HOP_CHANNELS],
            hop_index: 0,
            last_channels: RcChannels::new(),
            last_telemetry: None,
            frames_ok: 0,
            crc_errors: 0,
            last_rssi_dbfs_x10: -1000,
            last_snr_db_x10: -1000,
            phase_mask: 0,
        }
    }

    /// Bound transmitter manufacturer ID, if any.
    #[inline]
    pub const fn mfg_id(&self) -> Option<[u8; 4]> {
        self.mfg_id
    }

    /// Active 23-channel hopping table.
    #[inline]
    pub const fn hop_table(&self) -> &[u8; DSMX_HOP_CHANNELS] {
        &self.hop_table
    }

    /// Current hop channel index (`0..23`).
    #[inline]
    pub const fn current_channel(&self) -> u8 {
        self.hop_table[self.hop_index]
    }

    /// Advance to the next channel in the 23-channel hopping sequence.
    #[inline]
    pub fn advance_channel(&mut self) -> u8 {
        self.hop_index = (self.hop_index + 1) % DSMX_HOP_CHANNELS;
        self.hop_table[self.hop_index]
    }

    /// Returns `true` when both primary and secondary packets of a 12-ch frame have arrived.
    #[inline]
    pub const fn multi_packet_complete(&self) -> bool {
        (self.phase_mask & 0x03) == 0x03
    }

    /// Apply a decoded packet into receiver state.
    pub fn apply_packet(&mut self, packet: DsmxPacket) {
        match packet {
            DsmxPacket::Channels(frame) => {
                self.last_channels.failsafe = frame.failsafe;
                self.last_channels.frame_lost = false;
                for slot in frame.slots.iter().flatten() {
                    let (ch_id, val) = *slot;
                    self.last_channels.set(ch_id as usize, val);
                }
                self.phase_mask |= 1 << (frame.phase & 1);
                self.frames_ok = self.frames_ok.saturating_add(1);
            }
            DsmxPacket::Bind(bind) => {
                self.mfg_id = Some(bind.mfg_id);
                self.hop_table = generate_hop_table(bind.mfg_id);
                self.hop_index = 0;
                self.phase_mask = 0;
                self.frames_ok = self.frames_ok.saturating_add(1);
            }
            DsmxPacket::Telemetry(tlm) => {
                self.last_telemetry = Some(tlm);
                self.frames_ok = self.frames_ok.saturating_add(1);
            }
        }
    }

    /// Scan and demodulate a single DSMX packet from an IQ buffer (`2..=16 MS/s`).
    pub fn process_iq(
        &mut self,
        samples: &[IqSample],
        sample_rate_hz: u32,
        invert_q: bool,
    ) -> Result<DsmxRxReport, RcError> {
        let decim = if sample_rate_hz >= 8_000_000 {
            (sample_rate_hz / 4_000_000) as usize
        } else {
            1
        };
        let cfg = DsssConfig {
            sample_rate_hz,
            chip_rate_hz: DSMX_CHIP_RATE_HZ,
            invert_q,
        }
        .decimated(decim);
        let demod = DsssDemod::new(cfg)?;
        let view = IqView::new(samples, decim, invert_q);
        let mut wire = [0u8; DSMX_WIRE_LEN];
        let mut decoded_pkt: Option<DsmxPacket> = None;
        let bound_id = self.mfg_id;

        let meta = demod.find_and_despread(&view, DSMX_SYNC_PN64, DSMX_MIN_SYNC_CORR, &mut wire, |buf| {
            let mut arr = [0u8; DSMX_WIRE_LEN];
            arr.copy_from_slice(buf);
            if let Ok(pkt) = decode_wire(&arr, bound_id) {
                decoded_pkt = Some(pkt);
                true
            } else {
                false
            }
        });

        match (meta, decoded_pkt) {
            (Some(m), Some(pkt)) => {
                self.last_rssi_dbfs_x10 = m.rssi_dbfs_x10;
                self.last_snr_db_x10 = m.snr_db_x10;
                self.apply_packet(pkt);
                Ok(DsmxRxReport {
                    packet: pkt,
                    cfo_hz: m.cfo_hz,
                    rssi_dbfs_x10: m.rssi_dbfs_x10,
                    snr_db_x10: m.snr_db_x10,
                    sync_corr: m.sync_corr,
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
    fn hop_table_is_unique_deterministic_and_in_band() {
        let a = generate_hop_table([0x12, 0x34, 0x56, 0x78]);
        let b = generate_hop_table([0x12, 0x34, 0x56, 0x78]);
        let c = generate_hop_table([0x9A, 0xBC, 0xDE, 0xF0]);
        assert_eq!(a, b);
        assert_ne!(a, c);
        for i in 0..DSMX_HOP_CHANNELS {
            assert!(a[i] >= 3 && a[i] <= 79);
            for j in (i + 1)..DSMX_HOP_CHANNELS {
                assert_ne!(a[i], a[j]);
                assert!((a[i] as i16 - a[j] as i16).abs() >= 2);
            }
        }
    }

    #[test]
    fn multi_packet_12ch_and_wrong_seed_rejection() {
        let permit = TxPermitToken::issue_lab_permit(true, true, true, 2440).unwrap();
        let mfg = [0x11, 0x22, 0x33, 0x44];
        let vals = [
            100, 300, 500, 700, 900, 1100, 1300, 1500, 1700, 1900, 2047, 0,
        ];
        let ch = RcChannels::from_slice(&vals, false);
        let w0 = encode_channel_wire(mfg, DsmxResolution::Bit11, 0, false, 1, &ch, &permit).unwrap();
        let w1 = encode_channel_wire(mfg, DsmxResolution::Bit11, 1, false, 2, &ch, &permit).unwrap();

        // Wrong mfg_id must fail CRC.
        assert_eq!(decode_wire(&w0, Some([0x11, 0x22, 0x33, 0x45])), Err(RcError::CrcMismatch));

        let mut rx = DsmxReceiver::new(mfg);
        rx.apply_packet(decode_wire(&w0, Some(mfg)).unwrap());
        assert!(!rx.multi_packet_complete());
        rx.apply_packet(decode_wire(&w1, Some(mfg)).unwrap());
        assert!(rx.multi_packet_complete());
        assert_eq!(&rx.last_channels.values[..12], &vals);
    }

    #[test]
    fn dsmx_iq_loopback_unit() {
        let permit = TxPermitToken::issue_lab_permit(true, true, true, 2440).unwrap();
        let mfg = [0xDE, 0xAD, 0xBE, 0xEF];
        let ch = RcChannels::from_slice(&[100, 512, 1024, 1536, 1900, 2047, 0], false);
        let wire = encode_channel_wire(mfg, DsmxResolution::Bit11, 0, false, 3, &ch, &permit).unwrap();
        let mut iq = [IqSample::zero(); 5200];
        let n = modulate_wire_iq(&wire, 4_000_000, 20_000, true, &permit, &mut iq).unwrap();
        let mut rx = DsmxReceiver::new(mfg);
        let rep = rx.process_iq(&iq[..n], 4_000_000, true).unwrap();
        assert_eq!(&rep.channels.values[..7], &ch.values[..7]);
    }
}
