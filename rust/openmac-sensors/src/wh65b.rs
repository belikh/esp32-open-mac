//! Fine Offset WH65B weather-station packet (FSK).
//!
//! 17 bytes following the `0x2D 0xD4` sync word (a leading sync is accepted
//! and stripped):
//!
//! | byte | content |
//! |------|---------|
//! | 0 | family code `0x24` |
//! | 1 | station ID |
//! | 2 | bit 7 wind direction bit 8; bit 3 battery low; bits 2..0 temperature bits 10..8 |
//! | 3 | temperature bits 7..0 (tenths °C plus 40.0 °C offset; `0x7FF` = none) |
//! | 4 | humidity % (`0xFF` = none) |
//! | 5 | wind direction bits 7..0 (degrees, 0..=359) |
//! | 6 / 7 | average / gust wind speed, 0.51 m/s per count |
//! | 8..10 | rain tips, big endian, 0.254 mm per tip |
//! | 10..12 | UV sensor raw, big endian |
//! | 12..15 | illuminance, big endian, tenths of a lux |
//! | 15 | CRC-8 (poly `0x31`, init 0) of bytes 0..15 |
//! | 16 | additive checksum (low 8 bits) of bytes 0..16 |
//!
//! Both checks must pass. The UV index is left unset: the raw-to-index
//! calibration is sensor specific and not defined here.

use crate::{
    crc8_31, Model, PacketDecoder, PacketFrame, SensorError, SensorReading,
};

pub const WH65B_FAMILY: u8 = 0x24;
pub const WH65B_LEN: usize = 17;
const SYNC: [u8; 2] = [0x2D, 0xD4];

/// WH65B decoder.
#[derive(Debug, Clone, Copy, Default)]
pub struct Wh65bDecoder;

impl PacketDecoder for Wh65bDecoder {
    fn decode_packet(&self, frame: &dyn PacketFrame) -> Result<SensorReading, SensorError> {
        let mut b = frame.bytes();
        if b.len() == WH65B_LEN + 2 && b[..2] == SYNC {
            b = &b[2..];
        }
        if b.len() != WH65B_LEN {
            return Err(SensorError::BadLength);
        }
        if b[0] != WH65B_FAMILY {
            return Err(SensorError::BadSignature);
        }
        let crc_ok = crc8_31(&b[..15]) == b[15];
        let sum_ok = b[..16].iter().fold(0u8, |a, &x| a.wrapping_add(x)) == b[16];
        if !crc_ok {
            return Err(SensorError::BadCrc);
        }
        if !sum_ok {
            return Err(SensorError::BadChecksum);
        }
        let mut r = SensorReading::new(Model::FineOffsetWh65b, u32::from(b[1]));
        r.battery_low = Some(b[2] & 0x08 != 0);
        let temp_raw = (u16::from(b[2] & 0x07) << 8) | u16::from(b[3]);
        if temp_raw != 0x7FF {
            r.temp_c_x10 = Some(temp_raw as i16 - 400);
        }
        r.humidity_pct = match b[4] {
            0xFF => None,
            h if h <= 100 => Some(h),
            _ => return Err(SensorError::InvalidField),
        };
        let dir = (u16::from(b[2] >> 7) << 8) | u16::from(b[5]);
        if dir > 359 {
            return Err(SensorError::InvalidField);
        }
        r.wind_dir_deg = Some(dir);
        r.wind_avg_cms = Some(u16::from(b[6]) * 51);
        r.wind_gust_cms = Some(u16::from(b[7]) * 51);
        let tips = u32::from(u16::from_be_bytes([b[8], b[9]]));
        r.rain_mm_x10 = Some(tips * 254 / 100);
        r.uv_raw = Some(u16::from_be_bytes([b[10], b[11]]));
        r.lux_x10 = Some(u32::from_be_bytes([0, b[12], b[13], b[14]]));
        r.rssi_dbm = frame.rssi_dbm();
        Ok(r)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::RawFrame;

    pub fn build(temp_c_x10: i16, hum: u8, dir: u16, battery_low: bool) -> [u8; 17] {
        let mut b = [0u8; 17];
        b[0] = WH65B_FAMILY;
        b[1] = 0x5A;
        let t = (temp_c_x10 + 400) as u16;
        b[2] = (((dir >> 8) as u8) << 7) | (u8::from(battery_low) << 3) | (t >> 8) as u8;
        b[3] = t as u8;
        b[4] = hum;
        b[5] = dir as u8;
        b[6] = 4;
        b[7] = 10;
        b[8..10].copy_from_slice(&100u16.to_be_bytes());
        b[10..12].copy_from_slice(&321u16.to_be_bytes());
        b[12..15].copy_from_slice(&[0x01, 0x86, 0xA0]);
        b[15] = crc8_31(&b[..15]);
        b[16] = b[..16].iter().fold(0u8, |a, &x| a.wrapping_add(x));
        b
    }

    #[test]
    fn decodes_all_fields() {
        let b = build(-123, 64, 300, true);
        let r = Wh65bDecoder.decode_packet(&RawFrame { bytes: &b, rssi_dbm: Some(-71) }).unwrap();
        assert_eq!(r.model, Model::FineOffsetWh65b);
        assert_eq!(r.sensor_id, 0x5A);
        assert_eq!(r.temp_c_x10, Some(-123));
        assert_eq!(r.humidity_pct, Some(64));
        assert_eq!(r.wind_dir_deg, Some(300));
        assert_eq!(r.battery_low, Some(true));
        assert_eq!((r.wind_avg_cms, r.wind_gust_cms), (Some(204), Some(510)));
        assert_eq!(r.rain_mm_x10, Some(254));
        assert_eq!(r.uv_raw, Some(321));
        assert_eq!(r.uvi, None);
        assert_eq!(r.lux_x10, Some(100_000));
        assert_eq!(r.rssi_dbm, Some(-71));
    }

    #[test]
    fn accepts_leading_sync_and_none_markers() {
        let mut b = build(250, 0xFF, 0, false);
        b[2] |= 0x07;
        b[3] = 0xFF;
        b[15] = crc8_31(&b[..15]);
        b[16] = b[..16].iter().fold(0u8, |a, &x| a.wrapping_add(x));
        let mut with = [0u8; 19];
        with[..2].copy_from_slice(&SYNC);
        with[2..].copy_from_slice(&b);
        let r = Wh65bDecoder.decode_packet(&RawFrame::new(&with)).unwrap();
        assert_eq!(r.temp_c_x10, None);
        assert_eq!(r.humidity_pct, None);
        assert_eq!(r.battery_low, Some(false));
    }

    #[test]
    fn needs_both_crc_and_sum() {
        let good = build(100, 50, 10, false);
        // Break only the sum.
        let mut b = good;
        b[16] ^= 1;
        assert_eq!(Wh65bDecoder.decode_packet(&RawFrame::new(&b)), Err(SensorError::BadChecksum));
        // Break only the CRC, keeping the sum consistent.
        let mut b = good;
        b[15] ^= 0x10;
        b[16] = b[..16].iter().fold(0u8, |a, &x| a.wrapping_add(x));
        assert_eq!(Wh65bDecoder.decode_packet(&RawFrame::new(&b)), Err(SensorError::BadCrc));
        // Corrupt a data byte.
        let mut b = good;
        b[6] ^= 0x01;
        assert!(Wh65bDecoder.decode_packet(&RawFrame::new(&b)).is_err());
    }

    #[test]
    fn rejects_structure_errors() {
        let good = build(100, 50, 10, false);
        assert_eq!(Wh65bDecoder.decode_packet(&RawFrame::new(&good[..16])), Err(SensorError::BadLength));
        let mut b = good;
        b[0] = 0x25;
        assert_eq!(Wh65bDecoder.decode_packet(&RawFrame::new(&b)), Err(SensorError::BadSignature));
        // Humidity above 100 (re-sealed so the checks pass).
        let mut b = good;
        b[4] = 101;
        b[15] = crc8_31(&b[..15]);
        b[16] = b[..16].iter().fold(0u8, |a, &x| a.wrapping_add(x));
        assert_eq!(Wh65bDecoder.decode_packet(&RawFrame::new(&b)), Err(SensorError::InvalidField));
        // Direction 360 or more.
        let mut b = good;
        b[2] |= 0x80;
        b[5] = 0x70;
        b[15] = crc8_31(&b[..15]);
        b[16] = b[..16].iter().fold(0u8, |a, &x| a.wrapping_add(x));
        assert_eq!(Wh65bDecoder.decode_packet(&RawFrame::new(&b)), Err(SensorError::InvalidField));
    }

    #[test]
    fn crc_check_values() {
        assert_eq!(crc8_31(b"123456789"), 0xA2);
        assert_eq!(crate::crc16_8005(b"123456789"), 0xFEE8);
    }
}
