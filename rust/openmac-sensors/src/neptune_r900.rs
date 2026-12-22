//! Neptune R900 water-meter decoder (OOK Manchester ~30 µs half-bit @ 915 MHz).
//!
//! Frame format:
//! - Over the air: sync word `0x55AA_9669` followed by 88 Manchester-coded
//!   payload bits (11 bytes, MSB first).
//! - Packet bytes:
//!   - `0..4`: meter ID (`u32`, big endian)
//!   - `4`: status byte (`leak_flags = b[4] & 0x03`, `backflow_flags = (b[4] >> 2) & 0x03`, `battery_low = b[4] & 0x80 != 0`)
//!   - `5`: no-use days (`u8`)
//!   - `6..9`: consumption units (24-bit big endian; `0xFF_FFFF` is invalid and rejected)
//!   - `9..11`: CRC-16 (poly `0x8005`, init `0x0000`, big endian) over bytes `0..9`

use crate::{
    crc16_8005, ChipStream, Model, PacketDecoder, PacketFrame, PulseDecoder, PulseTrain,
    SensorError, SensorReading,
};

/// Half-bit period in microseconds.
pub const R900_HALF_BIT_US: u32 = 30;
/// 32-bit sync word preceding the 88-bit payload.
pub const R900_SYNC_WORD: u32 = 0x55AA_9669;
/// Payload length in bytes.
pub const R900_PACKET_LEN: usize = 11;
/// Invalid meter reading sentinel.
pub const R900_INVALID_READING: u32 = 0x00FF_FFFF;

/// Neptune R900 decoder (both [`PulseDecoder`] and [`PacketDecoder`]).
#[derive(Debug, Clone, Copy, Default)]
pub struct NeptuneR900Decoder;

fn decode_bytes(b: &[u8], rssi_dbm: Option<i16>) -> Result<SensorReading, SensorError> {
    if b.len() != R900_PACKET_LEN {
        return Err(SensorError::BadLength);
    }
    let expected_crc = u16::from_be_bytes([b[9], b[10]]);
    if crc16_8005(&b[..9]) != expected_crc {
        return Err(SensorError::BadCrc);
    }
    let consumption = u32::from_be_bytes([0, b[6], b[7], b[8]]);
    if consumption == R900_INVALID_READING {
        return Err(SensorError::InvalidField);
    }
    let mut r = SensorReading::new(Model::NeptuneR900, u32::from_be_bytes([b[0], b[1], b[2], b[3]]));
    r.leak_flags = Some(b[4] & 0x03);
    r.backflow_flags = Some((b[4] >> 2) & 0x03);
    r.battery_low = Some(b[4] & 0x80 != 0);
    r.no_use_days = Some(b[5]);
    r.consumption_units = Some(consumption);
    r.rssi_dbm = rssi_dbm;
    Ok(r)
}

#[inline]
fn decode_manchester_pair(c0: bool, c1: bool, invert: bool) -> Result<bool, SensorError> {
    if c0 == c1 {
        return Err(SensorError::ManchesterError);
    }
    Ok(if invert { c0 } else { c1 })
}

fn match_sync(chips: &ChipStream<8>, start: usize, invert: bool) -> bool {
    if start + 64 > chips.len() {
        return false;
    }
    let mut word = 0u32;
    for k in 0..32 {
        let Ok(bit) = decode_manchester_pair(
            chips.get(start + k * 2),
            chips.get(start + k * 2 + 1),
            invert,
        ) else {
            return false;
        };
        word = (word << 1) | u32::from(bit);
    }
    word == R900_SYNC_WORD
}

impl PacketDecoder for NeptuneR900Decoder {
    fn decode_packet(&self, frame: &dyn PacketFrame) -> Result<SensorReading, SensorError> {
        decode_bytes(frame.bytes(), frame.rssi_dbm())
    }
}

impl PulseDecoder for NeptuneR900Decoder {
    fn decode_pulses(&self, train: &dyn PulseTrain) -> Result<SensorReading, SensorError> {
        let chips = ChipStream::<8>::from_train(train, R900_HALF_BIT_US);
        if chips.len() < 64 {
            return Err(SensorError::BadSignature);
        }
        let mut synced = None;
        'outer: for start in 0..=chips.len() - 64 {
            for invert in [false, true] {
                if match_sync(&chips, start, invert) {
                    synced = Some((start + 64, invert));
                    break 'outer;
                }
            }
        }
        let Some((mut idx, invert)) = synced else {
            return Err(SensorError::BadSignature);
        };
        if idx + R900_PACKET_LEN * 8 * 2 > chips.len() {
            return Err(SensorError::Truncated);
        }
        let mut bytes = [0u8; R900_PACKET_LEN];
        for byte in &mut bytes {
            let mut v = 0u8;
            for _ in 0..8 {
                let bit = decode_manchester_pair(chips.get(idx), chips.get(idx + 1), invert)?;
                v = (v << 1) | u8::from(bit);
                idx += 2;
            }
            *byte = v;
        }
        decode_bytes(&bytes, None)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::{PulseSpan, RawFrame, SpanSlice};
    use std::vec::Vec;

    pub fn build(id: u32, status: u8, no_use_days: u8, consumption: u32) -> [u8; 11] {
        let mut b = [0u8; 11];
        b[0..4].copy_from_slice(&id.to_be_bytes());
        b[4] = status;
        b[5] = no_use_days;
        let c = consumption.to_be_bytes();
        b[6..9].copy_from_slice(&c[1..4]);
        let crc = crc16_8005(&b[..9]);
        b[9..11].copy_from_slice(&crc.to_be_bytes());
        b
    }

    pub fn encode_pulses(pkt: &[u8; 11], invert: bool, slip_at_bit: Option<usize>) -> Vec<PulseSpan> {
        let mut bits = Vec::new();
        for i in (0..32).rev() {
            bits.push((R900_SYNC_WORD >> i) & 1 != 0);
        }
        for &byte in pkt {
            for i in (0..8).rev() {
                bits.push((byte >> i) & 1 != 0);
            }
        }
        let mut chips = Vec::new();
        for (i, &bit) in bits.iter().enumerate() {
            let (c0, c1) = if invert { (bit, !bit) } else { (!bit, bit) };
            chips.push(c0);
            if slip_at_bit == Some(i) {
                chips.push(c0);
            } else {
                chips.push(c1);
            }
        }
        let mut spans = Vec::new();
        for c in chips {
            if let Some(last) = spans.last_mut().filter(|s: &&mut PulseSpan| s.high == c) {
                last.width_us += R900_HALF_BIT_US;
            } else {
                spans.push(PulseSpan::new(c, R900_HALF_BIT_US));
            }
        }
        spans
    }

    #[test]
    fn decodes_packet_and_pulses() {
        let pkt = build(0x1234_5678, 0x85, 7, 123_456);
        let r = NeptuneR900Decoder.decode_packet(&RawFrame { bytes: &pkt, rssi_dbm: Some(-60) }).unwrap();
        assert_eq!(r.model, Model::NeptuneR900);
        assert_eq!(r.sensor_id, 0x1234_5678);
        assert_eq!(r.leak_flags, Some(1));
        assert_eq!(r.backflow_flags, Some(1));
        assert_eq!(r.battery_low, Some(true));
        assert_eq!(r.no_use_days, Some(7));
        assert_eq!(r.consumption_units, Some(123_456));
        assert_eq!(r.rssi_dbm, Some(-60));

        for invert in [false, true] {
            let spans = encode_pulses(&pkt, invert, None);
            let rp = NeptuneR900Decoder.decode_pulses(&SpanSlice(&spans)).unwrap();
            assert_eq!(rp.sensor_id, 0x1234_5678);
            assert_eq!(rp.consumption_units, Some(123_456));
        }
    }

    #[test]
    fn rejects_invalid_reading_bad_crc_and_slip() {
        let invalid = build(1, 0, 0, R900_INVALID_READING);
        assert_eq!(
            NeptuneR900Decoder.decode_packet(&RawFrame::new(&invalid)),
            Err(SensorError::InvalidField)
        );
        let mut bad = build(1, 0, 0, 500);
        bad[8] ^= 0x01;
        assert_eq!(
            NeptuneR900Decoder.decode_packet(&RawFrame::new(&bad)),
            Err(SensorError::BadCrc)
        );
        assert_eq!(
            NeptuneR900Decoder.decode_packet(&RawFrame::new(&bad[..10])),
            Err(SensorError::BadLength)
        );
        let good = build(2, 0, 0, 100);
        // Bits 60..=62 are `0, 0, 1`, so forcing `(1, 1)` at bit 61 creates
        // a 2-half-bit Manchester violation without exceeding 2T span width.
        let slipped = encode_pulses(&good, false, Some(61));
        assert_eq!(
            NeptuneR900Decoder.decode_pulses(&SpanSlice(&slipped)),
            Err(SensorError::ManchesterError)
        );
        // A 3-half-bit run inside the payload is also rejected.
        let slipped_3t = encode_pulses(&good, false, Some(40));
        assert!(NeptuneR900Decoder.decode_pulses(&SpanSlice(&slipped_3t)).is_err());
    }
}
