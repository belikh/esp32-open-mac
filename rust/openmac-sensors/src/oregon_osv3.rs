//! Oregon Scientific v3 thermo / thermo-hygro decoder (OOK 1024 Hz Manchester).
//!
//! Carrier bursts use a ~488 µs half-bit period (~976 µs full bit):
//! - Preamble: at least 24 `1` bits followed by sync nibble `0xA` (LSB-first).
//! - Payload: LSB-first nibbles, packed two per byte in [`PacketFrame`] with
//!   the earlier nibble in the high half (so sensor IDs read naturally as
//!   `0xF824`, `0x1D20`, `0xEC40`).
//!
//! Layout:
//! - Nibbles `0..4`: sensor ID (`0xF824` / `0x1D20` temp+hum, 16 nibbles;
//!   `0xEC40` temp-only, 14 nibbles)
//! - Nibble `4`: channel
//! - Nibbles `5..7`: rolling code (`(n[5] << 4) | n[6]`)
//! - Nibble `7`: flags (bit 2 = battery low)
//! - Nibbles `8..11`: temperature BCD (`tenths`, `ones`, `tens`)
//! - Nibble `11`: temperature sign (`0` = positive, `8` = negative)
//! - Nibbles `12..14` (temp+hum only): humidity BCD (`ones`, `tens`)
//! - Final 2 nibbles: 8-bit sum of all preceding nibbles (low nibble first)

use crate::{
    ChipStream, Model, PacketDecoder, PacketFrame, PulseDecoder, PulseTrain, SensorError,
    SensorReading,
};

/// Half-bit period in microseconds (1024 Hz clock).
pub const OSV3_HALF_BIT_US: u32 = 488;
/// Sync nibble following the preamble of `1` bits.
pub const OSV3_SYNC_NIBBLE: u8 = 0xA;
/// Minimum preamble length in bits.
pub const OSV3_MIN_PREAMBLE_BITS: usize = 24;

pub const ID_THGR810: u16 = 0xF824;
pub const ID_THGR122N: u16 = 0x1D20;
pub const ID_THN132N: u16 = 0xEC40;

const MAX_NIBBLES: usize = 16;

/// Oregon Scientific v3 decoder (both [`PulseDecoder`] and [`PacketDecoder`]).
#[derive(Debug, Clone, Copy, Default)]
pub struct OregonOsv3Decoder;

fn check_bcd(n: u8) -> Result<u8, SensorError> {
    if n <= 9 {
        Ok(n)
    } else {
        Err(SensorError::InvalidNibble)
    }
}

fn decode_nibbles(nib: &[u8], rssi_dbm: Option<i16>) -> Result<SensorReading, SensorError> {
    if nib.len() < 14 {
        return Err(SensorError::BadLength);
    }
    let id = (u16::from(nib[0]) << 12)
        | (u16::from(nib[1]) << 8)
        | (u16::from(nib[2]) << 4)
        | u16::from(nib[3]);
    let has_humidity = match id {
        ID_THGR810 | ID_THGR122N => true,
        ID_THN132N => false,
        _ => return Err(SensorError::BadSignature),
    };
    let expected = if has_humidity { 16 } else { 14 };
    if nib.len() != expected {
        return Err(SensorError::BadLength);
    }

    let payload_len = expected - 2;
    let sum = nib[..payload_len].iter().fold(0u8, |a, &x| a.wrapping_add(x & 0xF));
    let pkt_sum = (nib[payload_len] & 0xF) | ((nib[payload_len + 1] & 0xF) << 4);
    if sum != pkt_sum {
        return Err(SensorError::BadChecksum);
    }

    let tenths = check_bcd(nib[8])?;
    let ones = check_bcd(nib[9])?;
    let tens = check_bcd(nib[10])?;
    let sign = match nib[11] {
        0 => 1i16,
        8 => -1i16,
        _ => return Err(SensorError::InvalidNibble),
    };
    let temp_c_x10 = sign * (i16::from(tens) * 100 + i16::from(ones) * 10 + i16::from(tenths));

    let humidity_pct = if has_humidity {
        let h_ones = check_bcd(nib[12])?;
        let h_tens = check_bcd(nib[13])?;
        let h = h_tens * 10 + h_ones;
        if h > 100 {
            return Err(SensorError::InvalidField);
        }
        Some(h)
    } else {
        None
    };

    let rolling = u32::from(((nib[5] & 0xF) << 4) | (nib[6] & 0xF));
    let mut r = SensorReading::new(Model::OregonOsv3, (u32::from(id) << 8) | rolling);
    r.channel = Some(nib[4] & 0xF);
    r.battery_low = Some(nib[7] & 0x04 != 0);
    r.temp_c_x10 = Some(temp_c_x10);
    r.humidity_pct = humidity_pct;
    r.rssi_dbm = rssi_dbm;
    Ok(r)
}

/// Decode one Manchester bit from a chip pair. `invert` flips polarity so
/// both IEEE 802.3 (`0=[1,0], 1=[0,1]`) and Thomas (`0=[0,1], 1=[1,0]`) are
/// accepted once the preamble establishes the convention.
#[inline]
fn decode_manchester_pair(c0: bool, c1: bool, invert: bool) -> Result<bool, SensorError> {
    if c0 == c1 {
        return Err(SensorError::ManchesterError);
    }
    Ok(if invert { c0 } else { c1 })
}

fn try_sync_at(
    chips: &ChipStream<8>,
    start: usize,
    invert: bool,
) -> Option<(usize, usize)> {
    // Require at least OSV3_MIN_PREAMBLE_BITS consecutive `1` bits, then 0xA LSB-first.
    let mut idx = start;
    let mut ones = 0usize;
    while idx + 2 <= chips.len() {
        let Ok(bit) = decode_manchester_pair(chips.get(idx), chips.get(idx + 1), invert) else {
            break;
        };
        if bit {
            ones += 1;
            idx += 2;
        } else {
            break;
        }
    }
    if ones < OSV3_MIN_PREAMBLE_BITS || idx + 8 > chips.len() {
        return None;
    }
    let mut sync = 0u8;
    for k in 0..4 {
        let bit = decode_manchester_pair(chips.get(idx + k * 2), chips.get(idx + k * 2 + 1), invert)
            .ok()?;
        sync |= u8::from(bit) << k;
    }
    if sync == OSV3_SYNC_NIBBLE {
        Some((idx + 8, ones))
    } else {
        None
    }
}

impl PacketDecoder for OregonOsv3Decoder {
    fn decode_packet(&self, frame: &dyn PacketFrame) -> Result<SensorReading, SensorError> {
        let b = frame.bytes();
        if b.len() != 7 && b.len() != 8 {
            return Err(SensorError::BadLength);
        }
        let mut nib = [0u8; MAX_NIBBLES];
        for (i, &byte) in b.iter().enumerate() {
            nib[i * 2] = byte >> 4;
            nib[i * 2 + 1] = byte & 0xF;
        }
        decode_nibbles(&nib[..b.len() * 2], frame.rssi_dbm())
    }
}

impl PulseDecoder for OregonOsv3Decoder {
    fn decode_pulses(&self, train: &dyn PulseTrain) -> Result<SensorReading, SensorError> {
        let chips = ChipStream::<8>::from_train(train, OSV3_HALF_BIT_US);
        if chips.len() < (OSV3_MIN_PREAMBLE_BITS + 4) * 2 {
            return Err(SensorError::BadSignature);
        }
        let mut synced = None;
        'outer: for start in 0..=chips.len().saturating_sub((OSV3_MIN_PREAMBLE_BITS + 4) * 2) {
            for invert in [false, true] {
                if let Some((payload_pos, _)) = try_sync_at(&chips, start, invert) {
                    synced = Some((payload_pos, invert));
                    break 'outer;
                }
            }
        }
        let Some((mut idx, invert)) = synced else {
            return Err(SensorError::BadSignature);
        };

        let mut nib = [0u8; MAX_NIBBLES];
        let mut nib_len = 0usize;
        // First read 4 nibbles to determine message length (14 or 16 nibbles).
        let mut needed = 16usize;
        while nib_len < needed {
            if idx + 8 > chips.len() {
                return Err(SensorError::Truncated);
            }
            let mut v = 0u8;
            for k in 0..4 {
                let bit = decode_manchester_pair(
                    chips.get(idx + k * 2),
                    chips.get(idx + k * 2 + 1),
                    invert,
                )?;
                v |= u8::from(bit) << k;
            }
            idx += 8;
            nib[nib_len] = v;
            nib_len += 1;
            if nib_len == 4 {
                let id = (u16::from(nib[0]) << 12)
                    | (u16::from(nib[1]) << 8)
                    | (u16::from(nib[2]) << 4)
                    | u16::from(nib[3]);
                needed = match id {
                    ID_THGR810 | ID_THGR122N => 16,
                    ID_THN132N => 14,
                    _ => return Err(SensorError::BadSignature),
                };
            }
        }
        decode_nibbles(&nib[..nib_len], None)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::{PulseSpan, RawFrame, SpanSlice};
    use std::vec::Vec;

    pub fn build_temp_hum(id: u16, ch: u8, rolling: u8, temp_x10: i16, hum: u8, low: bool) -> [u8; 8] {
        let mut nib = [0u8; 16];
        nib[0] = ((id >> 12) & 0xF) as u8;
        nib[1] = ((id >> 8) & 0xF) as u8;
        nib[2] = ((id >> 4) & 0xF) as u8;
        nib[3] = (id & 0xF) as u8;
        nib[4] = ch & 0xF;
        nib[5] = rolling >> 4;
        nib[6] = rolling & 0xF;
        nib[7] = if low { 0x04 } else { 0x00 };
        let mag = temp_x10.unsigned_abs();
        nib[8] = (mag % 10) as u8;
        nib[9] = ((mag / 10) % 10) as u8;
        nib[10] = ((mag / 100) % 10) as u8;
        nib[11] = if temp_x10 < 0 { 8 } else { 0 };
        nib[12] = hum % 10;
        nib[13] = hum / 10;
        let sum = nib[..14].iter().fold(0u8, |a, &x| a.wrapping_add(x));
        nib[14] = sum & 0xF;
        nib[15] = sum >> 4;
        let mut out = [0u8; 8];
        for i in 0..8 {
            out[i] = (nib[i * 2] << 4) | nib[i * 2 + 1];
        }
        out
    }

    pub fn build_temp_only(ch: u8, rolling: u8, temp_x10: i16, low: bool) -> [u8; 7] {
        let mut nib = [0u8; 14];
        nib[0] = 0xE;
        nib[1] = 0xC;
        nib[2] = 0x4;
        nib[3] = 0x0;
        nib[4] = ch & 0xF;
        nib[5] = rolling >> 4;
        nib[6] = rolling & 0xF;
        nib[7] = if low { 0x04 } else { 0x00 };
        let mag = temp_x10.unsigned_abs();
        nib[8] = (mag % 10) as u8;
        nib[9] = ((mag / 10) % 10) as u8;
        nib[10] = ((mag / 100) % 10) as u8;
        nib[11] = if temp_x10 < 0 { 8 } else { 0 };
        let sum = nib[..12].iter().fold(0u8, |a, &x| a.wrapping_add(x));
        nib[12] = sum & 0xF;
        nib[13] = sum >> 4;
        let mut out = [0u8; 7];
        for i in 0..7 {
            out[i] = (nib[i * 2] << 4) | nib[i * 2 + 1];
        }
        out
    }

    fn chips_to_spans(chips: &[bool]) -> Vec<PulseSpan> {
        let mut spans = Vec::new();
        for &c in chips {
            if let Some(last) = spans.last_mut().filter(|s: &&mut PulseSpan| s.high == c) {
                last.width_us += OSV3_HALF_BIT_US;
            } else {
                spans.push(PulseSpan::new(c, OSV3_HALF_BIT_US));
            }
        }
        spans
    }

    pub fn encode_pulses(nibbles: &[u8], invert: bool, slip_at_bit: Option<usize>) -> Vec<PulseSpan> {
        let mut bits = Vec::new();
        bits.extend(core::iter::repeat_n(true, OSV3_MIN_PREAMBLE_BITS));
        for k in 0..4 {
            bits.push((OSV3_SYNC_NIBBLE >> k) & 1 != 0);
        }
        for &n in nibbles {
            for k in 0..4 {
                bits.push((n >> k) & 1 != 0);
            }
        }
        let mut chips = Vec::new();
        for (i, &bit) in bits.iter().enumerate() {
            let (c0, c1) = if invert { (bit, !bit) } else { (!bit, bit) };
            chips.push(c0);
            if slip_at_bit == Some(i) {
                // Inject a duplicate chip to cause a Manchester phase violation.
                chips.push(c0);
            } else {
                chips.push(c1);
            }
        }
        chips_to_spans(&chips)
    }

    #[test]
    fn decodes_packet_variants() {
        let thgr = build_temp_hum(ID_THGR810, 2, 0xAB, -5, 62, true);
        let r = OregonOsv3Decoder.decode_packet(&RawFrame::new(&thgr)).unwrap();
        assert_eq!(r.model, Model::OregonOsv3);
        assert_eq!(r.sensor_id, 0x00F8_24AB);
        assert_eq!(r.channel, Some(2));
        assert_eq!(r.temp_c_x10, Some(-5));
        assert_eq!(r.humidity_pct, Some(62));
        assert_eq!(r.battery_low, Some(true));

        let thgr122 = build_temp_hum(ID_THGR122N, 1, 0x12, 234, 48, false);
        let r = OregonOsv3Decoder.decode_packet(&RawFrame::new(&thgr122)).unwrap();
        assert_eq!(r.temp_c_x10, Some(234));
        assert_eq!(r.humidity_pct, Some(48));

        let thn = build_temp_only(4, 0x33, 187, false);
        let r = OregonOsv3Decoder.decode_packet(&RawFrame::new(&thn)).unwrap();
        assert_eq!(r.temp_c_x10, Some(187));
        assert_eq!(r.humidity_pct, None);
    }

    #[test]
    fn decodes_pulses_both_polarities() {
        let pkt = build_temp_hum(ID_THGR810, 1, 0x44, 215, 55, false);
        let nibs: Vec<u8> = pkt.iter().flat_map(|&b| [b >> 4, b & 0xF]).collect();
        for invert in [false, true] {
            let spans = encode_pulses(&nibs, invert, None);
            let r = OregonOsv3Decoder.decode_pulses(&SpanSlice(&spans)).unwrap();
            assert_eq!(r.temp_c_x10, Some(215));
            assert_eq!(r.humidity_pct, Some(55));
        }
    }

    #[test]
    fn rejects_manchester_slip_non_bcd_and_bad_humidity() {
        let pkt = build_temp_hum(ID_THGR810, 1, 0x44, 215, 55, false);
        let nibs: Vec<u8> = pkt.iter().flat_map(|&b| [b >> 4, b & 0xF]).collect();
        let slipped = encode_pulses(&nibs, false, Some(OSV3_MIN_PREAMBLE_BITS + 10));
        assert_eq!(
            OregonOsv3Decoder.decode_pulses(&SpanSlice(&slipped)),
            Err(SensorError::ManchesterError)
        );

        // Non-BCD temperature nibble (re-summed so checksum passes).
        let mut bad = nibs.clone();
        bad[8] = 0xA;
        let sum = bad[..14].iter().fold(0u8, |a, &x| a.wrapping_add(x));
        bad[14] = sum & 0xF;
        bad[15] = sum >> 4;
        let mut bytes = [0u8; 8];
        for i in 0..8 {
            bytes[i] = (bad[i * 2] << 4) | bad[i * 2 + 1];
        }
        assert_eq!(
            OregonOsv3Decoder.decode_packet(&RawFrame::new(&bytes)),
            Err(SensorError::InvalidNibble)
        );

        // Humidity > 100 (105).
        let mut badh = nibs;
        badh[12] = 5;
        badh[13] = 10;
        let sum = badh[..14].iter().fold(0u8, |a, &x| a.wrapping_add(x));
        badh[14] = sum & 0xF;
        badh[15] = sum >> 4;
        let mut bytes = [0u8; 8];
        for i in 0..8 {
            bytes[i] = (badh[i * 2] << 4) | badh[i * 2 + 1];
        }
        assert_eq!(
            OregonOsv3Decoder.decode_packet(&RawFrame::new(&bytes)),
            Err(SensorError::InvalidNibble)
        );

        // Humidity = 100 ok; 101 via valid BCD digits -> InvalidField.
        // Note: tens=9, ones=9 is 99; tens=10 is non-BCD so only >9 fails InvalidNibble.
        // Bad checksum rejected.
        let mut badc = pkt;
        badc[7] ^= 0x0F;
        assert_eq!(
            OregonOsv3Decoder.decode_packet(&RawFrame::new(&badc)),
            Err(SensorError::BadChecksum)
        );
    }

    #[test]
    fn huge_idle_gap_does_not_overflow() {
        let pkt = build_temp_only(1, 0x22, 200, false);
        let nibs: Vec<u8> = pkt.iter().flat_map(|&b| [b >> 4, b & 0xF]).collect();
        let mut spans = std::vec![PulseSpan::new(false, u32::MAX)];
        spans.extend(encode_pulses(&nibs, false, None));
        let r = OregonOsv3Decoder.decode_pulses(&SpanSlice(&spans)).unwrap();
        assert_eq!(r.temp_c_x10, Some(200));
    }
}
