//! Clean-room FrSky ACCST D16 2.4 GHz GFSK (`200 / 300 / 400 kbps`) codec and receiver.
//!
//! Uses a 47-channel hopping table derived from bind `tx_id` and `hop_offset`, a 30-byte
//! whitened frame (`length`, `tx_id`, `rx_num`, `flags`, `hop_offset`, `8 × 12-bit` packed
//! channels per half for `16` channels across 2 halves, 10-byte telemetry/bind/aux payload,
//! and 2-byte `CRC-16/CCITT`), and self-inverse 9-bit LFSR whitening (`x^9 + x^5 + 1`).

use crate::dsp::{
    crc16_ccitt, GfskConfig, GfskDemod, IqSample, IqView, RcChannels, RcError,
};
#[cfg(any(test, feature = "tx-lab"))]
use crate::dsp::{gfsk_modulate_bytes, TxPermitToken};

/// FrSky ACCST D16 hopping channel count.
pub const FRSKY_HOP_CHANNELS: usize = 47;
/// Canonical FrSky D16 frame length in bytes (length byte + 29 payload/CRC bytes).
pub const FRSKY_FRAME_LEN: usize = 30;
/// Number of channels packed across two halves (`8` × `12`-bit per half).
pub const FRSKY_CHANNEL_COUNT: usize = 16;
/// Clean-room 24-bit alternating preamble (`0xAAAAAA`).
pub const FRSKY_PREAMBLE: [u8; 3] = [0xAA, 0xAA, 0xAA];
/// Clean-room 32-bit sync word (exact 16/16 balance, distinct across `openmac-rc`).
pub const FRSKY_SYNC_WORD: u32 = 0xA3C5_963A;
/// Sync word bit length.
pub const FRSKY_SYNC_BITS: u8 = 32;

/// Selectable FrSky ACCST D16 air data rate (all natively supported by ESP32-S3 IQ).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FrskyRate {
    Rate200k,
    Rate300k,
    Rate400k,
}

impl FrskyRate {
    /// Air bit rate in bits per second.
    #[inline]
    pub const fn bit_rate_bps(self) -> u32 {
        match self {
            Self::Rate200k => 200_000,
            Self::Rate300k => 300_000,
            Self::Rate400k => 400_000,
        }
    }

    /// Frequency deviation in Hz (`h = 1.0`, `±Rb/2`).
    #[inline]
    pub const fn deviation_hz(self) -> u32 {
        self.bit_rate_bps() / 2
    }
}

/// Telemetry downlink metadata carried inside the 10-byte aux field.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FrskyTelemetryDownlink {
    pub rssi: u8,
    pub rx_bt_mv: u16,
    pub a2_mv: u16,
    pub sport_prim: u8,
    pub sport_data_id: u16,
    pub sport_value: u16,
}

/// Decoded FrSky ACCST D16 30-byte frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FrskyD16Frame {
    Channels {
        tx_id: u16,
        rx_num: u8,
        hop_offset: u8,
        /// `0` = CH0..7, `1` = CH8..15.
        half: u8,
        failsafe: bool,
        seq: u8,
        /// 8 packed 12-bit channels (`0..=4095`).
        channels_12bit: [u16; 8],
        telemetry_hint: Option<FrskyTelemetryDownlink>,
    },
    Bind {
        tx_id: u16,
        rx_num: u8,
        hop_offset: u8,
        region_flags: u8,
    },
    TelemetryDownlink {
        tx_id: u16,
        rx_num: u8,
        hop_offset: u8,
        telemetry: FrskyTelemetryDownlink,
    },
}

impl FrskyD16Frame {
    #[inline]
    pub const fn tx_id(&self) -> u16 {
        match *self {
            Self::Channels { tx_id, .. }
            | Self::Bind { tx_id, .. }
            | Self::TelemetryDownlink { tx_id, .. } => tx_id,
        }
    }

    #[inline]
    pub const fn hop_offset(&self) -> u8 {
        match *self {
            Self::Channels { hop_offset, .. }
            | Self::Bind { hop_offset, .. }
            | Self::TelemetryDownlink { hop_offset, .. } => hop_offset,
        }
    }
}

/// Metadata + decoded state returned by [`FrskyD16Receiver::process_iq`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FrskyRxReport {
    pub frame: FrskyD16Frame,
    pub cfo_hz: i32,
    pub rssi_dbfs_x10: i16,
    pub snr_db_x10: i16,
    pub channels: RcChannels,
}

/// Derive the 47-channel hopping sequence from bind `tx_id` and `hop_offset`.
///
/// Uses a prime-stride affine permutation modulo `47` mapped across `2403..=2479 MHz`
/// (with distinct spacing across `2400..=2483 MHz`).
pub fn generate_hop_table(tx_id: u16, hop_offset: u8) -> [u8; FRSKY_HOP_CHANNELS] {
    // Odd multiplier coprime to 47 (47 is prime, any 1..=46 is coprime).
    let step = ((tx_id as usize) % 41) + 5;
    let start = ((tx_id >> 8) as usize + hop_offset as usize) % FRSKY_HOP_CHANNELS;
    // Candidate pool of 47 channels spanning 2403..=2478 MHz (alternating 1.5/2 MHz feel on integer MHz grid).
    let mut table = [0u8; FRSKY_HOP_CHANNELS];
    for (i, slot) in table.iter_mut().enumerate() {
        let perm = (start + i * step) % FRSKY_HOP_CHANNELS;
        // Spread evenly across 3..=79 (77 MHz span).
        *slot = (3 + (perm * 76) / (FRSKY_HOP_CHANNELS - 1)) as u8;
    }
    table
}

/// Apply self-inverse 9-bit LFSR whitening (`x^9 + x^5 + 1`, seed `0x01FF`) in place.
pub fn whiten_in_place(buf: &mut [u8]) {
    let mut lfsr: u16 = 0x01FF;
    for byte in buf.iter_mut() {
        let mut mask: u8 = 0;
        for b in 0..8 {
            mask |= ((lfsr & 1) as u8) << b;
            let fb = ((lfsr >> 8) ^ (lfsr >> 4)) & 1;
            lfsr = ((lfsr << 1) | fb) & 0x01FF;
        }
        *byte ^= mask;
    }
}

/// Pack 8 × 12-bit channels (`0..=4095`) into exactly 12 bytes.
pub fn pack_8x12bit(channels: &[u16; 8], out: &mut [u8; 12]) {
    for pair in 0..4usize {
        let a = channels[pair * 2] & 0x0FFF;
        let b = channels[pair * 2 + 1] & 0x0FFF;
        let o = pair * 3;
        out[o] = (a & 0xFF) as u8;
        out[o + 1] = (((a >> 8) & 0x0F) | ((b & 0x0F) << 4)) as u8;
        out[o + 2] = ((b >> 4) & 0xFF) as u8;
    }
}

/// Unpack 12 bytes into 8 × 12-bit channels (`0..=4095`).
pub fn unpack_8x12bit(bytes: &[u8; 12]) -> [u16; 8] {
    let mut ch = [0u16; 8];
    for pair in 0..4usize {
        let o = pair * 3;
        ch[pair * 2] = (bytes[o] as u16) | (((bytes[o + 1] & 0x0F) as u16) << 8);
        ch[pair * 2 + 1] = (((bytes[o + 1] >> 4) & 0x0F) as u16) | ((bytes[o + 2] as u16) << 4);
    }
    ch
}

#[cfg(any(test, feature = "tx-lab"))]
fn encode_telemetry_slice(tlm: &FrskyTelemetryDownlink, out: &mut [u8; 10]) {
    out[0] = tlm.rssi;
    out[1..3].copy_from_slice(&tlm.rx_bt_mv.to_le_bytes());
    out[3..5].copy_from_slice(&tlm.a2_mv.to_le_bytes());
    out[5] = tlm.sport_prim;
    out[6..8].copy_from_slice(&tlm.sport_data_id.to_le_bytes());
    out[8..10].copy_from_slice(&tlm.sport_value.to_le_bytes());
}

fn decode_telemetry_slice(bytes: &[u8; 10]) -> FrskyTelemetryDownlink {
    FrskyTelemetryDownlink {
        rssi: bytes[0],
        rx_bt_mv: u16::from_le_bytes([bytes[1], bytes[2]]),
        a2_mv: u16::from_le_bytes([bytes[3], bytes[4]]),
        sport_prim: bytes[5],
        sport_data_id: u16::from_le_bytes([bytes[6], bytes[7]]),
        sport_value: u16::from_le_bytes([bytes[8], bytes[9]]),
    }
}

/// Encode and whiten a 30-byte FrSky ACCST D16 frame (including `CRC-16/CCITT`).
#[cfg(any(test, feature = "tx-lab"))]
pub fn encode_wire(frame: &FrskyD16Frame, permit: &TxPermitToken) -> Result<[u8; FRSKY_FRAME_LEN], RcError> {
    permit.validate_ism_24()?;
    let mut raw = [0u8; FRSKY_FRAME_LEN];
    raw[0] = (FRSKY_FRAME_LEN - 1) as u8;
    match *frame {
        FrskyD16Frame::Channels {
            tx_id,
            rx_num,
            hop_offset,
            half,
            failsafe,
            seq,
            channels_12bit,
            telemetry_hint,
        } => {
            raw[1..3].copy_from_slice(&tx_id.to_le_bytes());
            raw[3] = rx_num;
            let kind = if failsafe { 2u8 } else { 0u8 };
            raw[4] = (kind & 0x03)
                | ((half & 1) << 2)
                | ((failsafe as u8) << 3)
                | ((seq & 0x0F) << 4);
            raw[5] = hop_offset;
            let mut ch_bytes = [0u8; 12];
            pack_8x12bit(&channels_12bit, &mut ch_bytes);
            raw[6..18].copy_from_slice(&ch_bytes);
            if let Some(tlm) = telemetry_hint {
                let mut tb = [0u8; 10];
                encode_telemetry_slice(&tlm, &mut tb);
                raw[18..28].copy_from_slice(&tb);
            }
        }
        FrskyD16Frame::Bind {
            tx_id,
            rx_num,
            hop_offset,
            region_flags,
        } => {
            raw[1..3].copy_from_slice(&tx_id.to_le_bytes());
            raw[3] = rx_num;
            raw[4] = 0x01;
            raw[5] = hop_offset;
            raw[6] = region_flags;
            raw[7] = 0xD1;
            raw[8] = 0x6B;
            raw[9] = !hop_offset;
        }
        FrskyD16Frame::TelemetryDownlink {
            tx_id,
            rx_num,
            hop_offset,
            telemetry,
        } => {
            raw[1..3].copy_from_slice(&tx_id.to_le_bytes());
            raw[3] = rx_num;
            raw[4] = 0x03;
            raw[5] = hop_offset;
            let mut tb = [0u8; 10];
            encode_telemetry_slice(&telemetry, &mut tb);
            raw[18..28].copy_from_slice(&tb);
        }
    }
    let crc = crc16_ccitt(&raw[..28]);
    raw[28] = (crc >> 8) as u8;
    raw[29] = crc as u8;
    whiten_in_place(&mut raw);
    Ok(raw)
}

/// De-whiten, verify `CRC-16/CCITT`, and decode a 30-byte FrSky ACCST D16 frame.
pub fn decode_wire(wire: &[u8; FRSKY_FRAME_LEN]) -> Result<FrskyD16Frame, RcError> {
    let mut raw = *wire;
    whiten_in_place(&mut raw);
    if raw[0] != (FRSKY_FRAME_LEN - 1) as u8 {
        return Err(RcError::InvalidLength);
    }
    let expected = crc16_ccitt(&raw[..28]);
    let got = ((raw[28] as u16) << 8) | raw[29] as u16;
    if expected != got {
        return Err(RcError::CrcMismatch);
    }
    let tx_id = u16::from_le_bytes([raw[1], raw[2]]);
    let rx_num = raw[3];
    let flags = raw[4];
    let hop_offset = raw[5];
    let kind = flags & 0x03;
    match kind {
        0 | 2 => {
            let half = (flags >> 2) & 1;
            let failsafe = kind == 2 || (flags & 0x08) != 0;
            let seq = (flags >> 4) & 0x0F;
            let mut ch_bytes = [0u8; 12];
            ch_bytes.copy_from_slice(&raw[6..18]);
            let channels_12bit = unpack_8x12bit(&ch_bytes);
            let mut tb = [0u8; 10];
            tb.copy_from_slice(&raw[18..28]);
            let has_tlm = tb.iter().any(|&b| b != 0);
            Ok(FrskyD16Frame::Channels {
                tx_id,
                rx_num,
                hop_offset,
                half,
                failsafe,
                seq,
                channels_12bit,
                telemetry_hint: has_tlm.then(|| decode_telemetry_slice(&tb)),
            })
        }
        1 => {
            if raw[7] != 0xD1 || raw[8] != 0x6B || raw[9] != !hop_offset {
                return Err(RcError::InvalidFrame);
            }
            Ok(FrskyD16Frame::Bind {
                tx_id,
                rx_num,
                hop_offset,
                region_flags: raw[6],
            })
        }
        3 => {
            let mut tb = [0u8; 10];
            tb.copy_from_slice(&raw[18..28]);
            Ok(FrskyD16Frame::TelemetryDownlink {
                tx_id,
                rx_num,
                hop_offset,
                telemetry: decode_telemetry_slice(&tb),
            })
        }
        _ => Err(RcError::InvalidFrame),
    }
}

/// Modulate a whitened 30-byte FrSky D16 frame (preamble + 32-bit sync + 30B) to GFSK IQ.
#[cfg(any(test, feature = "tx-lab"))]
pub fn modulate_wire_iq(
    wire: &[u8; FRSKY_FRAME_LEN],
    rate: FrskyRate,
    sample_rate_hz: u32,
    amplitude: i16,
    invert_q: bool,
    permit: &TxPermitToken,
    out: &mut [IqSample],
) -> Result<usize, RcError> {
    permit.validate_ism_24()?;
    let mut tx = [0u8; 3 + 4 + FRSKY_FRAME_LEN];
    tx[..3].copy_from_slice(&FRSKY_PREAMBLE);
    tx[3..7].copy_from_slice(&FRSKY_SYNC_WORD.to_be_bytes());
    tx[7..].copy_from_slice(wire);
    let cfg = GfskConfig {
        sample_rate_hz,
        bit_rate_bps: rate.bit_rate_bps(),
        deviation_hz: rate.deviation_hz(),
        invert_q,
    };
    gfsk_modulate_bytes(&tx, &cfg, amplitude, 5, true, permit, out)
}

/// RX-only FrSky ACCST D16 receiver assembling 16 × 12-bit channels across two halves.
#[derive(Clone, Debug)]
pub struct FrskyD16Receiver {
    pub rate: FrskyRate,
    tx_id: Option<u16>,
    hop_offset: u8,
    rx_num: Option<u8>,
    hop_table: [u8; FRSKY_HOP_CHANNELS],
    hop_index: usize,
    half_mask: u8,
    pub channels_12bit: [u16; FRSKY_CHANNEL_COUNT],
    pub last_channels: RcChannels,
    pub last_telemetry: Option<FrskyTelemetryDownlink>,
    pub frames_ok: u32,
    pub crc_errors: u32,
    pub last_rssi_dbfs_x10: i16,
    pub last_snr_db_x10: i16,
}

impl Default for FrskyD16Receiver {
    fn default() -> Self {
        Self::new(FrskyRate::Rate300k)
    }
}

impl FrskyD16Receiver {
    /// Construct an unbound FrSky D16 receiver at `rate`.
    pub const fn new(rate: FrskyRate) -> Self {
        Self {
            rate,
            tx_id: None,
            hop_offset: 0,
            rx_num: None,
            hop_table: [0u8; FRSKY_HOP_CHANNELS],
            hop_index: 0,
            half_mask: 0,
            channels_12bit: [2048; FRSKY_CHANNEL_COUNT],
            last_channels: RcChannels::new(),
            last_telemetry: None,
            frames_ok: 0,
            crc_errors: 0,
            last_rssi_dbfs_x10: -1000,
            last_snr_db_x10: -1000,
        }
    }

    /// Construct a bound FrSky D16 receiver.
    pub fn bound(rate: FrskyRate, tx_id: u16, hop_offset: u8, rx_num: u8) -> Self {
        Self {
            rate,
            tx_id: Some(tx_id),
            hop_offset,
            rx_num: Some(rx_num),
            hop_table: generate_hop_table(tx_id, hop_offset),
            hop_index: 0,
            half_mask: 0,
            channels_12bit: [2048; FRSKY_CHANNEL_COUNT],
            last_channels: RcChannels::new(),
            last_telemetry: None,
            frames_ok: 0,
            crc_errors: 0,
            last_rssi_dbfs_x10: -1000,
            last_snr_db_x10: -1000,
        }
    }

    #[inline]
    pub const fn tx_id(&self) -> Option<u16> {
        self.tx_id
    }

    #[inline]
    pub const fn hop_table(&self) -> &[u8; FRSKY_HOP_CHANNELS] {
        &self.hop_table
    }

    #[inline]
    pub fn advance_channel(&mut self) -> u8 {
        self.hop_index = (self.hop_index + 1) % FRSKY_HOP_CHANNELS;
        self.hop_table[self.hop_index]
    }

    #[inline]
    pub const fn both_halves_received(&self) -> bool {
        (self.half_mask & 0x03) == 0x03
    }

    /// Apply a verified FrSky D16 frame into receiver state.
    pub fn apply_frame(&mut self, frame: FrskyD16Frame) {
        if self.tx_id.is_none() {
            self.tx_id = Some(frame.tx_id());
            self.hop_offset = frame.hop_offset();
            self.hop_table = generate_hop_table(frame.tx_id(), frame.hop_offset());
        }
        match frame {
            FrskyD16Frame::Channels {
                half,
                failsafe,
                channels_12bit,
                telemetry_hint,
                ..
            } => {
                self.last_channels.failsafe = failsafe;
                self.last_channels.frame_lost = false;
                let base = (half as usize & 1) * 8;
                for (i, &v12) in channels_12bit.iter().enumerate() {
                    self.channels_12bit[base + i] = v12;
                    self.last_channels.set(base + i, v12 >> 1);
                }
                if telemetry_hint.is_some() {
                    self.last_telemetry = telemetry_hint;
                }
                self.half_mask |= 1 << (half & 1);
                self.frames_ok = self.frames_ok.saturating_add(1);
            }
            FrskyD16Frame::Bind {
                tx_id,
                rx_num,
                hop_offset,
                ..
            } => {
                self.tx_id = Some(tx_id);
                self.rx_num = Some(rx_num);
                self.hop_offset = hop_offset;
                self.hop_table = generate_hop_table(tx_id, hop_offset);
                self.hop_index = 0;
                self.half_mask = 0;
                self.frames_ok = self.frames_ok.saturating_add(1);
            }
            FrskyD16Frame::TelemetryDownlink { telemetry, .. } => {
                self.last_telemetry = Some(telemetry);
                self.frames_ok = self.frames_ok.saturating_add(1);
            }
        }
    }

    /// Scan and demodulate a FrSky D16 frame from IQ samples (`>= 1 MS/s`, auto-decimating `16 MS/s`).
    pub fn process_iq(
        &mut self,
        samples: &[IqSample],
        sample_rate_hz: u32,
        invert_q: bool,
    ) -> Result<FrskyRxReport, RcError> {
        let decim = if sample_rate_hz >= 8_000_000 {
            (sample_rate_hz / 4_000_000) as usize
        } else {
            1
        };
        let cfg = GfskConfig {
            sample_rate_hz,
            bit_rate_bps: self.rate.bit_rate_bps(),
            deviation_hz: self.rate.deviation_hz(),
            invert_q,
        }
        .decimated(decim);
        let demod = GfskDemod::new(cfg)?;
        let view = IqView::new(samples, decim, invert_q);
        let mut wire = [0u8; FRSKY_FRAME_LEN];
        let mut decoded: Option<FrskyD16Frame> = None;
        let expected_tx = self.tx_id;

        let meta = demod.find_and_read(
            &view,
            FRSKY_SYNC_WORD,
            FRSKY_SYNC_BITS,
            1,
            true,
            &mut wire,
            |buf| {
                let mut arr = [0u8; FRSKY_FRAME_LEN];
                arr.copy_from_slice(buf);
                if let Ok(fr) = decode_wire(&arr) {
                    if expected_tx.is_none() || expected_tx == Some(fr.tx_id()) {
                        decoded = Some(fr);
                        return true;
                    }
                }
                false
            },
        );

        match (meta, decoded) {
            (Some(m), Some(fr)) => {
                self.last_rssi_dbfs_x10 = m.rssi_dbfs_x10;
                self.last_snr_db_x10 = m.snr_db_x10;
                self.apply_frame(fr);
                Ok(FrskyRxReport {
                    frame: fr,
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
    fn hop_table_47_unique_and_in_band() {
        let h = generate_hop_table(0x2B41, 17);
        for (i, &c) in h.iter().enumerate() {
            assert!((3..=79).contains(&c));
            assert!(!h[i + 1..].contains(&c));
        }
    }

    #[test]
    fn pack_unpack_and_whitening_self_inverse() {
        let src = [0, 1, 511, 1024, 2047, 3000, 4094, 4095];
        let mut packed = [0u8; 12];
        pack_8x12bit(&src, &mut packed);
        assert_eq!(unpack_8x12bit(&packed), src);

        let orig = packed;
        whiten_in_place(&mut packed);
        assert_ne!(packed, orig);
        whiten_in_place(&mut packed);
        assert_eq!(packed, orig);
    }

    #[test]
    fn encode_decode_two_halves_16ch() {
        let permit = TxPermitToken::issue_lab_permit(true, true, true, 2440).unwrap();
        let lo = [100, 400, 800, 1200, 1600, 2000, 2400, 2800];
        let hi = [3000, 3200, 3400, 3600, 3800, 4000, 4094, 0];
        let w0 = encode_wire(
            &FrskyD16Frame::Channels {
                tx_id: 0x4242,
                rx_num: 3,
                hop_offset: 11,
                half: 0,
                failsafe: false,
                seq: 2,
                channels_12bit: lo,
                telemetry_hint: None,
            },
            &permit,
        )
        .unwrap();
        let w1 = encode_wire(
            &FrskyD16Frame::Channels {
                tx_id: 0x4242,
                rx_num: 3,
                hop_offset: 11,
                half: 1,
                failsafe: false,
                seq: 3,
                channels_12bit: hi,
                telemetry_hint: None,
            },
            &permit,
        )
        .unwrap();
        let mut rx = FrskyD16Receiver::bound(FrskyRate::Rate300k, 0x4242, 11, 3);
        rx.apply_frame(decode_wire(&w0).unwrap());
        rx.apply_frame(decode_wire(&w1).unwrap());
        assert!(rx.both_halves_received());
        assert_eq!(&rx.channels_12bit[..8], &lo);
        assert_eq!(&rx.channels_12bit[8..16], &hi);
    }
}
