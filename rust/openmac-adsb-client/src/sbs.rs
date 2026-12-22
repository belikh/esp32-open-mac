//! SBS-1 / BaseStation CSV parser for `MSG,1..8` records.

use crate::AdsbError;

/// Maximum callsign length in an SBS-1 message.
pub const MAX_CALLSIGN_LEN: usize = 8;

/// Parsed SBS-1 `MSG,1..8` transmission record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SbsMessage {
    pub transmission_type: u8,
    pub icao: u32,
    pub callsign: [u8; MAX_CALLSIGN_LEN],
    pub callsign_len: u8,
    pub altitude_ft: Option<i32>,
    pub ground_speed_x10_kt: Option<u32>,
    pub track_x10_deg: Option<u32>,
    /// Latitude in microdegrees (`-90_000_000..=90_000_000`).
    pub lat_e6: Option<i32>,
    /// Longitude in microdegrees (`-180_000_000..=180_000_000`).
    pub lon_e6: Option<i32>,
    pub vertical_rate_fpm: Option<i32>,
    /// 4-digit octal squawk stored in decimal digits (`0000..=7777` -> `0..=0o7777`).
    pub squawk: Option<u16>,
    pub alert: Option<bool>,
    pub emergency: Option<bool>,
    pub spi: Option<bool>,
    pub on_ground: Option<bool>,
}

fn trim_ascii(bytes: &[u8]) -> &[u8] {
    let mut start = 0usize;
    while start < bytes.len() && bytes[start].is_ascii_whitespace() {
        start += 1;
    }
    let mut end = bytes.len();
    while end > start && bytes[end - 1].is_ascii_whitespace() {
        end -= 1;
    }
    &bytes[start..end]
}

fn parse_u32_hex24(field: &[u8]) -> Result<u32, AdsbError> {
    let s = trim_ascii(field);
    if s.is_empty() || s.len() > 6 {
        return Err(AdsbError::InvalidIcao);
    }
    let mut val = 0u32;
    for &b in s {
        let d = match b {
            b'0'..=b'9' => (b - b'0') as u32,
            b'a'..=b'f' => (b - b'a' + 10) as u32,
            b'A'..=b'F' => (b - b'A' + 10) as u32,
            _ => return Err(AdsbError::InvalidIcao),
        };
        val = (val << 4) | d;
    }
    Ok(val)
}

fn parse_opt_i32(field: &[u8]) -> Result<Option<i32>, AdsbError> {
    let s = trim_ascii(field);
    if s.is_empty() {
        return Ok(None);
    }
    let (neg, digits) = if let Some(rest) = s.strip_prefix(b"-") {
        (true, rest)
    } else if let Some(rest) = s.strip_prefix(b"+") {
        (false, rest)
    } else {
        (false, s)
    };
    if digits.is_empty() {
        return Err(AdsbError::InvalidNumber);
    }
    let mut acc: i64 = 0;
    for &b in digits {
        if !b.is_ascii_digit() {
            return Err(AdsbError::InvalidNumber);
        }
        acc = acc
            .checked_mul(10)
            .and_then(|v| v.checked_add((b - b'0') as i64))
            .ok_or(AdsbError::InvalidNumber)?;
        if acc > (i32::MAX as i64) + 1 {
            return Err(AdsbError::InvalidNumber);
        }
    }
    let signed = if neg { -acc } else { acc };
    i32::try_from(signed)
        .map(Some)
        .map_err(|_| AdsbError::InvalidNumber)
}

/// Parse a decimal string into fixed-point scaled integer (`10^scale`), rejecting
/// malformed characters, multiple dots, or overflow.
fn parse_opt_fixed(field: &[u8], scale: u32, allow_neg: bool) -> Result<Option<i64>, AdsbError> {
    let s = trim_ascii(field);
    if s.is_empty() {
        return Ok(None);
    }
    let (neg, rest) = if let Some(r) = s.strip_prefix(b"-") {
        if !allow_neg {
            return Err(AdsbError::InvalidNumber);
        }
        (true, r)
    } else if let Some(r) = s.strip_prefix(b"+") {
        (false, r)
    } else {
        (false, s)
    };
    if rest.is_empty() {
        return Err(AdsbError::InvalidNumber);
    }

    let mut int_part: i64 = 0;
    let mut frac_part: i64 = 0;
    let mut frac_digits = 0u32;
    let mut seen_dot = false;
    let mut seen_digit = false;
    for &b in rest {
        if b == b'.' {
            if seen_dot {
                return Err(AdsbError::InvalidNumber);
            }
            seen_dot = true;
            continue;
        }
        if !b.is_ascii_digit() {
            return Err(AdsbError::InvalidNumber);
        }
        seen_digit = true;
        let d = (b - b'0') as i64;
        if !seen_dot {
            int_part = int_part
                .checked_mul(10)
                .and_then(|v| v.checked_add(d))
                .ok_or(AdsbError::InvalidNumber)?;
        } else if frac_digits < scale {
            frac_part = frac_part
                .checked_mul(10)
                .and_then(|v| v.checked_add(d))
                .ok_or(AdsbError::InvalidNumber)?;
            frac_digits += 1;
        }
    }
    if !seen_digit {
        return Err(AdsbError::InvalidNumber);
    }
    let mut factor = 1i64;
    for _ in 0..scale {
        factor *= 10;
    }
    let mut frac_mul = 1i64;
    for _ in frac_digits..scale {
        frac_mul *= 10;
    }
    let mag = int_part
        .checked_mul(factor)
        .and_then(|v| v.checked_add(frac_part * frac_mul))
        .ok_or(AdsbError::InvalidNumber)?;
    Ok(Some(if neg { -mag } else { mag }))
}

fn parse_opt_squawk(field: &[u8]) -> Result<Option<u16>, AdsbError> {
    let s = trim_ascii(field);
    if s.is_empty() {
        return Ok(None);
    }
    if s.len() != 4 {
        return Err(AdsbError::InvalidSquawk);
    }
    let mut val = 0u16;
    for &b in s {
        if !(b'0'..=b'7').contains(&b) {
            return Err(AdsbError::InvalidSquawk);
        }
        val = (val << 3) | (b - b'0') as u16;
    }
    Ok(Some(val))
}

fn parse_opt_bool(field: &[u8]) -> Result<Option<bool>, AdsbError> {
    let s = trim_ascii(field);
    match s {
        b"" => Ok(None),
        b"0" => Ok(Some(false)),
        b"1" => Ok(Some(true)),
        _ => Err(AdsbError::InvalidNumber),
    }
}

/// Parse one SBS-1 / BaseStation CSV line (`MSG,1..8,...`).
pub fn parse_sbs_line(line: &[u8]) -> Result<SbsMessage, AdsbError> {
    let trimmed = line
        .strip_suffix(b"\n")
        .unwrap_or(line);
    let trimmed = trimmed
        .strip_suffix(b"\r")
        .unwrap_or(trimmed);

    let mut fields = [&[][..]; 22];
    let mut count = 0usize;
    let mut start = 0usize;
    for (i, &b) in trimmed.iter().enumerate() {
        if b == b',' {
            if count >= fields.len() {
                return Err(AdsbError::InvalidFrame);
            }
            fields[count] = &trimmed[start..i];
            count += 1;
            start = i + 1;
        }
    }
    if count >= fields.len() {
        return Err(AdsbError::InvalidFrame);
    }
    fields[count] = &trimmed[start..];
    count += 1;

    // Require at least MSG + transmission type + 3 ids + hexident (fields 0..=4 minimum).
    if count < 11 {
        return Err(AdsbError::InvalidFrame);
    }
    if trim_ascii(fields[0]) != b"MSG" {
        return Err(AdsbError::InvalidFrame);
    }
    let tx_type = parse_opt_i32(fields[1])?
        .ok_or(AdsbError::InvalidTransmissionType)?;
    if !(1..=8).contains(&tx_type) {
        return Err(AdsbError::InvalidTransmissionType);
    }
    let icao = parse_u32_hex24(fields[4])?;

    let mut callsign = [0u8; MAX_CALLSIGN_LEN];
    let cs_raw = trim_ascii(fields[10]);
    let callsign_len = cs_raw.len().min(MAX_CALLSIGN_LEN);
    callsign[..callsign_len].copy_from_slice(&cs_raw[..callsign_len]);

    let altitude_ft = if count > 11 { parse_opt_i32(fields[11])? } else { None };
    let ground_speed_x10_kt = if count > 12 {
        match parse_opt_fixed(fields[12], 1, false)? {
            Some(v) => Some(u32::try_from(v).map_err(|_| AdsbError::InvalidNumber)?),
            None => None,
        }
    } else {
        None
    };
    let track_x10_deg = if count > 13 {
        match parse_opt_fixed(fields[13], 1, false)? {
            Some(v) if v <= 3_600 => Some(v as u32),
            Some(_) => return Err(AdsbError::InvalidNumber),
            None => None,
        }
    } else {
        None
    };
    let lat_e6 = if count > 14 {
        match parse_opt_fixed(fields[14], 6, true)? {
            Some(v) if (-90_000_000..=90_000_000).contains(&v) => Some(v as i32),
            Some(_) => return Err(AdsbError::InvalidCoordinate),
            None => None,
        }
    } else {
        None
    };
    let lon_e6 = if count > 15 {
        match parse_opt_fixed(fields[15], 6, true)? {
            Some(v) if (-180_000_000..=180_000_000).contains(&v) => Some(v as i32),
            Some(_) => return Err(AdsbError::InvalidCoordinate),
            None => None,
        }
    } else {
        None
    };
    let vertical_rate_fpm = if count > 16 { parse_opt_i32(fields[16])? } else { None };
    let squawk = if count > 17 { parse_opt_squawk(fields[17])? } else { None };
    let alert = if count > 18 { parse_opt_bool(fields[18])? } else { None };
    let emergency = if count > 19 { parse_opt_bool(fields[19])? } else { None };
    let spi = if count > 20 { parse_opt_bool(fields[20])? } else { None };
    let on_ground = if count > 21 { parse_opt_bool(fields[21])? } else { None };

    Ok(SbsMessage {
        transmission_type: tx_type as u8,
        icao,
        callsign,
        callsign_len: callsign_len as u8,
        altitude_ft,
        ground_speed_x10_kt,
        track_x10_deg,
        lat_e6,
        lon_e6,
        vertical_rate_fpm,
        squawk,
        alert,
        emergency,
        spi,
        on_ground,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_msg1_msg3_msg4_and_msg6() {
        let m1 = parse_sbs_line(
            b"MSG,1,1,1,7C6B2D,1,2026/12/22,19:00:00.000,2026/12/22,19:00:00.000,QFA400  ,,,,,,,,,,,\r\n",
        )
        .unwrap();
        assert_eq!(m1.transmission_type, 1);
        assert_eq!(m1.icao, 0x7C6B2D);
        assert_eq!(&m1.callsign[..m1.callsign_len as usize], b"QFA400");

        let m3 = parse_sbs_line(
            b"MSG,3,1,1,7C6B2D,1,2026/12/22,19:00:01.000,2026/12/22,19:00:01.000,,36000,,,-27.4698,153.0251,,,0,0,0,0",
        )
        .unwrap();
        assert_eq!(m3.altitude_ft, Some(36_000));
        assert_eq!(m3.lat_e6, Some(-27_469_800));
        assert_eq!(m3.lon_e6, Some(153_025_100));
        assert_eq!(m3.on_ground, Some(false));

        let m4 = parse_sbs_line(
            b"MSG,4,1,1,7C6B2D,1,2026/12/22,19:00:02.000,2026/12/22,19:00:02.000,,,452.5,180.2,,,-1280,,,,,",
        )
        .unwrap();
        assert_eq!(m4.ground_speed_x10_kt, Some(4_525));
        assert_eq!(m4.track_x10_deg, Some(1_802));
        assert_eq!(m4.vertical_rate_fpm, Some(-1_280));

        let m6 = parse_sbs_line(
            b"MSG,6,1,1,7C6B2D,1,2026/12/22,19:00:03.000,2026/12/22,19:00:03.000,,,,,,,,7700,1,1,0,0",
        )
        .unwrap();
        assert_eq!(m6.squawk, Some(0o7700));
        assert_eq!(m6.emergency, Some(true));
    }

    #[test]
    fn rejects_bad_coords_type_numbers_and_squawk() {
        assert_eq!(
            parse_sbs_line(b"MSG,9,1,1,7C6B2D,1,,,,,CALL"),
            Err(AdsbError::InvalidTransmissionType)
        );
        assert_eq!(
            parse_sbs_line(b"MSG,3,1,1,7C6B2D,1,,,,,,,,,91.0,153.0,,,,,,"),
            Err(AdsbError::InvalidCoordinate)
        );
        assert_eq!(
            parse_sbs_line(b"MSG,3,1,1,7C6B2D,1,,,,,,,,,-27.0,-180.000001,,,,,,"),
            Err(AdsbError::InvalidCoordinate)
        );
        assert_eq!(
            parse_sbs_line(b"MSG,3,1,1,7C6B2D,1,,,,,,abc,,,,,,"),
            Err(AdsbError::InvalidNumber)
        );
        assert_eq!(
            parse_sbs_line(b"MSG,6,1,1,7C6B2D,1,,,,,,,,,,,,7890,,,,"),
            Err(AdsbError::InvalidSquawk)
        );
        assert_eq!(
            parse_sbs_line(b"MSG,3,1,1,ZZZZZZ,1,,,,,CALL"),
            Err(AdsbError::InvalidIcao)
        );
        assert_eq!(
            parse_sbs_line(b"CLK,1,1,1,7C6B2D,1,,,,,CALL"),
            Err(AdsbError::InvalidFrame)
        );
    }
}
