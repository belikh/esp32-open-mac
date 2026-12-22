//! TFA KlimaLogg Pro thermo-hygro packet (FSK, 868.3 MHz).
//!
//! 11 bytes:
//!
//! | byte | content |
//! |------|---------|
//! | 0..2 | sensor ID, big endian |
//! | 2 | bit 7 battery low; bits 2..0 channel |
//! | 3 | temperature BCD digits: tens (high nibble), ones (low nibble) |
//! | 4 | high nibble tenths digit; low nibble must be 0 |
//! | 5 | bits 6..0 humidity (`106` = none) |
//! | 6..10 | reserved, ignored |
//! | 10 | CRC-8 (poly `0x31`, init 0) of bytes 0..10 |
//!
//! The three BCD digits give the temperature plus 40.0 °C in tenths:
//! `tens * 100 + ones * 10 + tenths - 400`. The layout follows the Wave 2
//! architecture description and has not been validated against a live unit.

use crate::{crc8_31, Model, PacketDecoder, PacketFrame, SensorError, SensorReading};

pub const KLIMALOGG_LEN: usize = 11;
/// Humidity value meaning "not available".
pub const KLIMALOGG_HUMIDITY_NA: u8 = 106;

/// KlimaLogg Pro decoder.
#[derive(Debug, Clone, Copy, Default)]
pub struct KlimaLoggDecoder;

impl PacketDecoder for KlimaLoggDecoder {
    fn decode_packet(&self, frame: &dyn PacketFrame) -> Result<SensorReading, SensorError> {
        let b = frame.bytes();
        if b.len() != KLIMALOGG_LEN {
            return Err(SensorError::BadLength);
        }
        if crc8_31(&b[..10]) != b[10] {
            return Err(SensorError::BadCrc);
        }
        let (d2, d1, d0) = (b[3] >> 4, b[3] & 0xF, b[4] >> 4);
        if d2 > 9 || d1 > 9 || d0 > 9 || b[4] & 0xF != 0 {
            return Err(SensorError::InvalidNibble);
        }
        let raw = i16::from(d2) * 100 + i16::from(d1) * 10 + i16::from(d0);
        let mut r = SensorReading::new(Model::TfaKlimaLoggPro, u32::from(u16::from_be_bytes([b[0], b[1]])));
        r.battery_low = Some(b[2] & 0x80 != 0);
        r.channel = Some(b[2] & 0x07);
        r.temp_c_x10 = Some(raw - 400);
        let h = b[5] & 0x7F;
        r.humidity_pct = match h {
            KLIMALOGG_HUMIDITY_NA => None,
            0..=100 => Some(h),
            _ => return Err(SensorError::InvalidField),
        };
        r.rssi_dbm = frame.rssi_dbm();
        Ok(r)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::RawFrame;

    pub fn build(id: u16, temp_x10: i16, hum: u8, battery_low: bool, channel: u8) -> [u8; 11] {
        let raw = (temp_x10 + 400) as u16;
        let mut b = [0u8; 11];
        b[..2].copy_from_slice(&id.to_be_bytes());
        b[2] = (u8::from(battery_low) << 7) | channel;
        b[3] = (((raw / 100) as u8) << 4) | ((raw / 10 % 10) as u8);
        b[4] = ((raw % 10) as u8) << 4;
        b[5] = hum;
        b[10] = crc8_31(&b[..10]);
        b
    }

    #[test]
    fn decodes_positive_and_negative_temperatures() {
        let r = KlimaLoggDecoder.decode_packet(&RawFrame::new(&build(0xBEEF, 225, 55, false, 3))).unwrap();
        assert_eq!(r.sensor_id, 0xBEEF);
        assert_eq!(r.temp_c_x10, Some(225));
        assert_eq!((r.humidity_pct, r.channel, r.battery_low), (Some(55), Some(3), Some(false)));
        let r = KlimaLoggDecoder.decode_packet(&RawFrame::new(&build(1, -5, 0, true, 1))).unwrap();
        assert_eq!(r.temp_c_x10, Some(-5));
        assert_eq!((r.humidity_pct, r.battery_low), (Some(0), Some(true)));
        let r = KlimaLoggDecoder.decode_packet(&RawFrame::new(&build(1, -400, 100, false, 1))).unwrap();
        assert_eq!((r.temp_c_x10, r.humidity_pct), (Some(-400), Some(100)));
    }

    #[test]
    fn humidity_na_and_invalid() {
        let r = KlimaLoggDecoder.decode_packet(&RawFrame::new(&build(1, 0, 106, false, 1))).unwrap();
        assert_eq!(r.humidity_pct, None);
        assert_eq!(
            KlimaLoggDecoder.decode_packet(&RawFrame::new(&build(1, 0, 101, false, 1))),
            Err(SensorError::InvalidField)
        );
        assert_eq!(
            KlimaLoggDecoder.decode_packet(&RawFrame::new(&build(1, 0, 127, false, 1))),
            Err(SensorError::InvalidField)
        );
    }

    #[test]
    fn rejects_non_bcd_bad_crc_and_length() {
        for (idx, val) in [(3usize, 0xA2u8), (3, 0x2F), (4, 0xA0), (4, 0x51)] {
            let mut b = build(1, 100, 50, false, 1);
            b[idx] = val;
            b[10] = crc8_31(&b[..10]);
            assert_eq!(
                KlimaLoggDecoder.decode_packet(&RawFrame::new(&b)),
                Err(SensorError::InvalidNibble),
                "{idx} {val:#x}"
            );
        }
        let mut b = build(1, 100, 50, false, 1);
        b[0] ^= 1;
        assert_eq!(KlimaLoggDecoder.decode_packet(&RawFrame::new(&b)), Err(SensorError::BadCrc));
        assert_eq!(KlimaLoggDecoder.decode_packet(&RawFrame::new(&b[..10])), Err(SensorError::BadLength));
    }
}
