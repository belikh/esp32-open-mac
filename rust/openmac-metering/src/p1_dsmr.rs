//! Dutch P1 / DSMR v4 and v5 ASCII telegram streaming parser.
//!
//! Telegrams begin with `'/'`, end with `'!'`, and are followed by four ASCII
//! hexadecimal digits giving the CRC-16/ARC (`0xA001`) checksum computed over
//! every byte from `'/'` through `'!'` inclusive.

use crate::{MeteringError, Result};

/// CRC-16/ARC reflected polynomial (IBM / Modbus, init `0x0000`, xorout `0x0000`).
pub const P1_CRC_POLY: u16 = 0xA001;

/// OBIS code for total electricity imported (kWh).
pub const OBIS_IMPORT_TOTAL: &[u8] = b"1-0:1.8.0";
/// OBIS code for total electricity exported (kWh).
pub const OBIS_EXPORT_TOTAL: &[u8] = b"1-0:2.8.0";
/// OBIS code for instantaneous electricity imported (kW).
pub const OBIS_IMPORT_POWER: &[u8] = b"1-0:1.7.0";
/// OBIS code for instantaneous electricity exported (kW).
pub const OBIS_EXPORT_POWER: &[u8] = b"1-0:2.7.0";
/// OBIS code for gas meter delivery on M-Bus channel 1 (m3).
pub const OBIS_GAS_CH1: &[u8] = b"0-1:24.2.1";

/// Default maximum P1 telegram length in bytes (covers DSMR v4/v5 comfortably).
pub const DEFAULT_MAX_TELEGRAM_LEN: usize = 2048;

/// Exact fixed-point decimal number (`raw / 10^scale`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DecimalValue {
    /// Scaled signed integer value.
    pub raw: i64,
    /// Number of fractional decimal digits.
    pub scale: u8,
}

impl DecimalValue {
    /// Converts this value to milli-units (`value * 1000`), rounding down toward zero
    /// if `scale > 3`, or returning `None` on overflow.
    pub fn to_milli(self) -> Option<i64> {
        if self.scale == 3 {
            Some(self.raw)
        } else if self.scale < 3 {
            let factor = 10i64.checked_pow((3 - self.scale) as u32)?;
            self.raw.checked_mul(factor)
        } else {
            let div = 10i64.checked_pow((self.scale - 3) as u32)?;
            Some(self.raw / div)
        }
    }

    /// Converts a non-negative value to milli-units as `u64`.
    pub fn to_milli_u64(self) -> Option<u64> {
        let m = self.to_milli()?;
        u64::try_from(m).ok()
    }
}

/// Common metering values extracted from a validated DSMR v4/v5 telegram.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct P1Reading {
    /// Total imported electricity in Wh (`1-0:1.8.0`).
    pub import_total_wh: Option<u64>,
    /// Total exported electricity in Wh (`1-0:2.8.0`).
    pub export_total_wh: Option<u64>,
    /// Instantaneous imported power in W (`1-0:1.7.0`).
    pub import_power_w: Option<u32>,
    /// Instantaneous exported power in W (`1-0:2.7.0`).
    pub export_power_w: Option<u32>,
    /// Total gas volume in litres (`0-1:24.2.1`, i.e. milli-m3).
    pub gas_total_litres: Option<u64>,
    /// Optional 13-byte gas timestamp (`YYMMDDhhmmss[W|S]`).
    pub gas_timestamp: Option<[u8; 13]>,
}

/// Computes CRC-16/ARC (`0xA001` reflected, init `0x0000`, xorout `0x0000`).
pub fn crc16_arc(data: &[u8]) -> u16 {
    let mut crc = 0u16;
    for &byte in data {
        crc ^= byte as u16;
        for _ in 0..8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ P1_CRC_POLY;
            } else {
                crc >>= 1;
            }
        }
    }
    crc
}

/// Parses a single ASCII hexadecimal digit.
#[inline]
const fn hex_digit(b: u8) -> Option<u16> {
    match b {
        b'0'..=b'9' => Some((b - b'0') as u16),
        b'a'..=b'f' => Some((b - b'a' + 10) as u16),
        b'A'..=b'F' => Some((b - b'A' + 10) as u16),
        _ => None,
    }
}

/// Parses a 4-character ASCII hex CRC.
pub const fn parse_crc_hex4(bytes: [u8; 4]) -> Result<u16> {
    let (Some(d0), Some(d1), Some(d2), Some(d3)) = (
        hex_digit(bytes[0]),
        hex_digit(bytes[1]),
        hex_digit(bytes[2]),
        hex_digit(bytes[3]),
    ) else {
        return Err(MeteringError::MalformedTelegram);
    };
    Ok((d0 << 12) | (d1 << 8) | (d2 << 4) | d3)
}

/// Parser state machine for byte-by-byte streaming P1 telegrams.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum StreamState {
    Idle,
    Body,
    Crc(u8),
}

/// Zero-allocation streaming parser for Dutch P1/DSMR v4/v5 telegrams.
pub struct P1Parser<const N: usize = DEFAULT_MAX_TELEGRAM_LEN> {
    buf: [u8; N],
    len: usize,
    crc_bytes: [u8; 4],
    running_crc: u16,
    state: StreamState,
}

impl<const N: usize> Default for P1Parser<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> P1Parser<N> {
    /// Creates a new idle streaming parser.
    pub const fn new() -> Self {
        Self {
            buf: [0u8; N],
            len: 0,
            crc_bytes: [0u8; 4],
            running_crc: 0,
            state: StreamState::Idle,
        }
    }

    /// Resets parser state, discarding any partial telegram.
    pub fn reset(&mut self) {
        self.len = 0;
        self.running_crc = 0;
        self.state = StreamState::Idle;
    }

    #[inline]
    fn feed_crc_byte(&mut self, byte: u8) {
        self.running_crc ^= byte as u16;
        for _ in 0..8 {
            if (self.running_crc & 1) != 0 {
                self.running_crc = (self.running_crc >> 1) ^ P1_CRC_POLY;
            } else {
                self.running_crc >>= 1;
            }
        }
    }

    fn push_body(&mut self, byte: u8) -> Result<()> {
        if self.len >= N {
            self.reset();
            return Err(MeteringError::BufferTooSmall);
        }
        self.buf[self.len] = byte;
        self.len += 1;
        self.feed_crc_byte(byte);
        Ok(())
    }

    /// Feeds one byte into the streaming parser.
    ///
    /// Returns `Ok(Some(reading))` when a complete CRC-verified telegram ends.
    /// The raw validated telegram body remains accessible via [`Self::last_telegram`]
    /// until the next `'/'` byte arrives.
    pub fn push_byte(&mut self, byte: u8) -> Result<Option<P1Reading>> {
        match self.state {
            StreamState::Idle => {
                if byte == b'/' {
                    self.len = 0;
                    self.running_crc = 0;
                    self.push_body(byte)?;
                    self.state = StreamState::Body;
                }
                Ok(None)
            }
            StreamState::Body => {
                if byte == b'/' {
                    // Restart cleanly on a fresh start delimiter after a line glitch.
                    self.len = 0;
                    self.running_crc = 0;
                    self.push_body(byte)?;
                    Ok(None)
                } else if byte == b'!' {
                    self.push_body(byte)?;
                    self.state = StreamState::Crc(0);
                    Ok(None)
                } else {
                    self.push_body(byte)?;
                    Ok(None)
                }
            }
            StreamState::Crc(idx) => {
                if hex_digit(byte).is_none() {
                    self.reset();
                    return Err(MeteringError::MalformedTelegram);
                }
                self.crc_bytes[idx as usize] = byte;
                if idx == 3 {
                    let expected = parse_crc_hex4(self.crc_bytes)?;
                    let computed = self.running_crc;
                    self.state = StreamState::Idle;
                    if computed != expected {
                        self.reset();
                        return Err(MeteringError::CrcMismatch);
                    }
                    Ok(Some(parse_reading(&self.buf[..self.len])))
                } else {
                    self.state = StreamState::Crc(idx + 1);
                    Ok(None)
                }
            }
        }
    }

    /// Returns the buffered telegram body from `'/'` through `'!'` inclusive.
    pub fn last_telegram(&self) -> &[u8] {
        &self.buf[..self.len]
    }
}

/// Validates a complete telegram slice (`/...!...CCCC`, ignoring optional trailing CR/LF).
///
/// Returns the slice from `'/'` through `'!'` inclusive on success.
pub fn verify_telegram(raw: &[u8]) -> Result<&[u8]> {
    let start = raw
        .iter()
        .position(|&b| b == b'/')
        .ok_or(MeteringError::MalformedTelegram)?;
    let rest = &raw[start..];
    let bang_rel = rest
        .iter()
        .position(|&b| b == b'!')
        .ok_or(MeteringError::Truncated)?;
    let body = &rest[..=bang_rel];
    let crc_start = bang_rel + 1;
    if rest.len() < crc_start + 4 {
        return Err(MeteringError::Truncated);
    }
    let expected = parse_crc_hex4([
        rest[crc_start],
        rest[crc_start + 1],
        rest[crc_start + 2],
        rest[crc_start + 3],
    ])?;
    if crc16_arc(body) != expected {
        return Err(MeteringError::CrcMismatch);
    }
    Ok(body)
}

/// Parses a fixed-point decimal value, stopping at `'*'` (unit separator) or end of slice.
pub fn parse_decimal(input: &[u8]) -> Result<DecimalValue> {
    let num_part = match input.iter().position(|&b| b == b'*') {
        Some(idx) => &input[..idx],
        None => input,
    };
    if num_part.is_empty() {
        return Err(MeteringError::MalformedTelegram);
    }

    let (neg, digits) = match num_part[0] {
        b'-' => (true, &num_part[1..]),
        b'+' => (false, &num_part[1..]),
        _ => (false, num_part),
    };
    if digits.is_empty() {
        return Err(MeteringError::MalformedTelegram);
    }

    let mut raw = 0i64;
    let mut scale = 0u8;
    let mut seen_dot = false;
    let mut seen_digit = false;

    for &b in digits {
        if b == b'.' {
            if seen_dot {
                return Err(MeteringError::MalformedTelegram);
            }
            seen_dot = true;
        } else if b.is_ascii_digit() {
            seen_digit = true;
            let d = (b - b'0') as i64;
            raw = raw
                .checked_mul(10)
                .and_then(|v| v.checked_add(d))
                .ok_or(MeteringError::Overflow)?;
            if seen_dot {
                scale = scale.checked_add(1).ok_or(MeteringError::Overflow)?;
            }
        } else {
            return Err(MeteringError::MalformedTelegram);
        }
    }

    if !seen_digit {
        return Err(MeteringError::MalformedTelegram);
    }
    if neg {
        raw = raw.checked_neg().ok_or(MeteringError::Overflow)?;
    }

    Ok(DecimalValue { raw, scale })
}

/// Finds the first line starting with `obis_code` followed by `'('`, returning
/// the remainder of that line starting right at `'('`.
pub fn find_obis_line<'a>(body: &'a [u8], obis_code: &[u8]) -> Option<&'a [u8]> {
    for line in body.split(|&b| b == b'\n' || b == b'\r') {
        if let Some(rest) = line.strip_prefix(obis_code) {
            if rest.starts_with(b"(") {
                return Some(rest);
            }
        }
    }
    None
}

/// Extracts the content inside the first `(...)` field of an OBIS line.
pub fn extract_obis_field<'a>(body: &'a [u8], obis_code: &[u8]) -> Option<&'a [u8]> {
    let rest = find_obis_line(body, obis_code)?;
    let inner = rest.strip_prefix(b"(")?;
    let end = inner.iter().position(|&b| b == b')')?;
    Some(&inner[..end])
}

/// Extracts the timestamp and decimal gas volume from a `0-1:24.2.1(ts)(val*m3)` line.
pub fn extract_gas_ch1(body: &[u8]) -> Option<(&[u8], DecimalValue)> {
    let rest = find_obis_line(body, OBIS_GAS_CH1)?;
    let ts_start = rest.strip_prefix(b"(")?;
    let ts_end = ts_start.iter().position(|&b| b == b')')?;
    let ts = &ts_start[..ts_end];
    let after_ts = &ts_start[ts_end + 1..];
    let val_start = after_ts.strip_prefix(b"(")?;
    let val_end = val_start.iter().position(|&b| b == b')')?;
    let val = parse_decimal(&val_start[..val_end]).ok()?;
    Some((ts, val))
}

/// Extracts standard electricity and gas readings from a CRC-verified telegram body.
pub fn parse_reading(body: &[u8]) -> P1Reading {
    let import_total_wh = extract_obis_field(body, OBIS_IMPORT_TOTAL)
        .and_then(|f| parse_decimal(f).ok())
        .and_then(DecimalValue::to_milli_u64);
    let export_total_wh = extract_obis_field(body, OBIS_EXPORT_TOTAL)
        .and_then(|f| parse_decimal(f).ok())
        .and_then(DecimalValue::to_milli_u64);
    let import_power_w = extract_obis_field(body, OBIS_IMPORT_POWER)
        .and_then(|f| parse_decimal(f).ok())
        .and_then(DecimalValue::to_milli_u64)
        .and_then(|v| u32::try_from(v).ok());
    let export_power_w = extract_obis_field(body, OBIS_EXPORT_POWER)
        .and_then(|f| parse_decimal(f).ok())
        .and_then(DecimalValue::to_milli_u64)
        .and_then(|v| u32::try_from(v).ok());

    let (gas_total_litres, gas_timestamp) = match extract_gas_ch1(body) {
        Some((ts, val)) => {
            let fixed_ts = if ts.len() == 13 {
                let mut arr = [0u8; 13];
                arr.copy_from_slice(ts);
                Some(arr)
            } else {
                None
            };
            (val.to_milli_u64(), fixed_ts)
        }
        None => (None, None),
    };

    P1Reading {
        import_total_wh,
        export_total_wh,
        import_power_w,
        export_power_w,
        gas_total_litres,
        gas_timestamp,
    }
}

/// Verifies CRC-16/ARC and parses a complete P1 telegram in one call.
pub fn parse_telegram(raw: &[u8]) -> Result<P1Reading> {
    let body = verify_telegram(raw)?;
    Ok(parse_reading(body))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::format;
    use std::vec::Vec;

    fn build_telegram(body: &[u8]) -> Vec<u8> {
        let crc = crc16_arc(body);
        let mut out = Vec::from(body);
        out.extend_from_slice(format!("{crc:04X}\r\n").as_bytes());
        out
    }

    const SAMPLE_BODY: &[u8] = concat!(
        "/ISK5\\2M550E-1012\r\n",
        "\r\n",
        "1-3:0.2.8(50)\r\n",
        "1-0:1.8.0(001234.567*kWh)\r\n",
        "1-0:2.8.0(000456.789*kWh)\r\n",
        "1-0:1.7.0(01.234*kW)\r\n",
        "1-0:2.7.0(00.567*kW)\r\n",
        "0-1:24.2.1(210101120000W)(01234.567*m3)\r\n",
        "!"
    )
    .as_bytes();

    #[test]
    fn crc16_arc_matches_check_vector() {
        // CRC-16/ARC check value for ASCII "123456789" is 0xBB3D.
        assert_eq!(crc16_arc(b"123456789"), 0xBB3D);
    }

    #[test]
    fn parse_telegram_extracts_all_required_obis_values() {
        let raw = build_telegram(SAMPLE_BODY);
        let reading = parse_telegram(&raw).unwrap();
        assert_eq!(reading.import_total_wh, Some(1_234_567));
        assert_eq!(reading.export_total_wh, Some(456_789));
        assert_eq!(reading.import_power_w, Some(1_234));
        assert_eq!(reading.export_power_w, Some(567));
        assert_eq!(reading.gas_total_litres, Some(1_234_567));
        assert_eq!(reading.gas_timestamp, Some(*b"210101120000W"));
    }

    #[test]
    fn streaming_parser_handles_noise_and_restart() {
        let mut parser: P1Parser<512> = P1Parser::new();
        let telegram = build_telegram(SAMPLE_BODY);

        // Preceding garbage and an aborted partial frame.
        for &b in b"junk\r\n/PARTIAL" {
            assert_eq!(parser.push_byte(b), Ok(None));
        }
        let mut result = None;
        for &b in &telegram {
            if let Some(r) = parser.push_byte(b).unwrap() {
                result = Some(r);
            }
        }
        let reading = result.expect("complete telegram should be emitted");
        assert_eq!(reading.import_total_wh, Some(1_234_567));
        assert_eq!(parser.last_telegram(), SAMPLE_BODY);
    }

    #[test]
    fn streaming_parser_rejects_bad_crc_and_non_hex() {
        let mut parser: P1Parser<512> = P1Parser::new();
        let mut raw = build_telegram(SAMPLE_BODY);
        let crc_idx = SAMPLE_BODY.len();
        raw[crc_idx] = if raw[crc_idx] == b'0' { b'1' } else { b'0' };

        let mut last = Ok(None);
        for &b in &raw[..crc_idx + 4] {
            last = parser.push_byte(b);
        }
        assert_eq!(last, Err(MeteringError::CrcMismatch));
        assert!(parser.last_telegram().is_empty());

        parser.reset();
        for &b in SAMPLE_BODY {
            assert_eq!(parser.push_byte(b), Ok(None));
        }
        assert_eq!(parser.push_byte(b'G'), Err(MeteringError::MalformedTelegram));
    }

    #[test]
    fn streaming_parser_rejects_overflow_buffer() {
        let mut parser: P1Parser<16> = P1Parser::new();
        let mut saw_err = false;
        for &b in SAMPLE_BODY {
            if parser.push_byte(b) == Err(MeteringError::BufferTooSmall) {
                saw_err = true;
                break;
            }
        }
        assert!(saw_err);
    }

    #[test]
    fn parse_decimal_handles_units_signs_and_rejects_bad_input() {
        assert_eq!(
            parse_decimal(b"001234.56*kWh").unwrap().to_milli(),
            Some(1_234_560)
        );
        assert_eq!(parse_decimal(b"-2.5").unwrap().to_milli(), Some(-2_500));
        assert_eq!(parse_decimal(b"42*W").unwrap().to_milli(), Some(42_000));
        assert_eq!(parse_decimal(b""), Err(MeteringError::MalformedTelegram));
        assert_eq!(
            parse_decimal(b"1.2.3"),
            Err(MeteringError::MalformedTelegram)
        );
        assert_eq!(
            parse_decimal(b"abc"),
            Err(MeteringError::MalformedTelegram)
        );
    }
}
