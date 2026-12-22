//! APRS information-field codec: positions, weather and objects.
//!
//! Coordinates are integer microdegrees (`lat_udeg`, `lon_udeg`); no floating
//! point is used. Uncompressed positions carry hundredths of a minute, so a
//! round trip is accurate to about 167 microdegrees.

use crate::AprsError;

/// A decoded position report.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Position<'a> {
    pub lat_udeg: i32,
    pub lon_udeg: i32,
    pub symbol_table: u8,
    pub symbol_code: u8,
    /// Seven-character timestamp for `/` and `@` reports.
    pub timestamp: Option<[u8; 7]>,
    /// `true` for `=` and `@` (station supports messaging).
    pub messaging: bool,
    pub compressed: bool,
    pub comment: &'a [u8],
}

/// Weather report fields, in the units APRS transmits them.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Weather {
    /// Position when the report carries one: `(lat_udeg, lon_udeg)`.
    pub position: Option<(i32, i32)>,
    pub wind_dir_deg: Option<u16>,
    pub wind_speed_mph: Option<u16>,
    pub gust_mph: Option<u16>,
    pub temp_f: Option<i16>,
    /// Rainfall in the last hour, hundredths of an inch.
    pub rain_1h_hundredths_in: Option<u16>,
    pub rain_24h_hundredths_in: Option<u16>,
    pub rain_midnight_hundredths_in: Option<u16>,
    /// Relative humidity; the wire value `00` means 100 %.
    pub humidity_pct: Option<u8>,
    /// Barometric pressure in tenths of a hectopascal.
    pub pressure_dhpa: Option<u32>,
}

/// A decoded object report.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Object<'a> {
    /// Name padded with spaces to nine characters.
    pub name: [u8; 9],
    pub live: bool,
    pub timestamp: [u8; 7],
    pub position: Position<'a>,
}

/// A parsed APRS information field.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AprsPacket<'a> {
    Position(Position<'a>),
    Weather(Weather),
    Object(Object<'a>),
    /// Any other data type; the raw information field is returned.
    Other(&'a [u8]),
}

fn digits(f: &[u8]) -> Option<u32> {
    let mut v = 0u32;
    for &c in f {
        match c {
            b'0'..=b'9' => v = v * 10 + u32::from(c - b'0'),
            // Position ambiguity and missing weather values.
            b' ' | b'.' => return None,
            _ => return None,
        }
    }
    Some(v)
}

/// Digits where spaces mean "ambiguous, treat as zero".
fn digits_ambiguous(f: &[u8]) -> Result<u32, AprsError> {
    let mut v = 0u32;
    for &c in f {
        match c {
            b'0'..=b'9' => v = v * 10 + u32::from(c - b'0'),
            b' ' => v *= 10,
            _ => return Err(AprsError::InvalidPosition),
        }
    }
    Ok(v)
}

fn parse_uncompressed(d: &[u8]) -> Result<(i32, i32, u8, u8), AprsError> {
    if d.len() < 19 {
        return Err(AprsError::Malformed);
    }
    if d[2 + 2] != b'.' || d[9 + 3 + 2] != b'.' {
        return Err(AprsError::InvalidPosition);
    }
    let lat_d = digits_ambiguous(&d[0..2])?;
    let lat_m = digits_ambiguous(&d[2..4])? * 100 + digits_ambiguous(&d[5..7])?;
    let lon_d = digits_ambiguous(&d[9..12])?;
    let lon_m = digits_ambiguous(&d[12..14])? * 100 + digits_ambiguous(&d[15..17])?;
    if lat_m >= 6000 || lon_m >= 6000 || lat_d > 90 || lon_d > 180 {
        return Err(AprsError::InvalidPosition);
    }
    let to_udeg = |deg: u32, hundredths: u32| (deg * 1_000_000 + (hundredths * 10_000 + 30) / 60) as i32;
    let mut lat = to_udeg(lat_d, lat_m);
    let mut lon = to_udeg(lon_d, lon_m);
    match d[7] {
        b'N' => {}
        b'S' => lat = -lat,
        _ => return Err(AprsError::InvalidPosition),
    }
    match d[17] {
        b'E' => {}
        b'W' => lon = -lon,
        _ => return Err(AprsError::InvalidPosition),
    }
    if lat.abs() > 90_000_000 || lon.abs() > 180_000_000 {
        return Err(AprsError::InvalidPosition);
    }
    Ok((lat, lon, d[8], d[18]))
}

fn base91(f: &[u8]) -> Result<i64, AprsError> {
    let mut v = 0i64;
    for &c in f {
        if !(33..=123).contains(&c) {
            return Err(AprsError::InvalidPosition);
        }
        v = v * 91 + i64::from(c - 33);
    }
    Ok(v)
}

fn parse_compressed(d: &[u8]) -> Result<(i32, i32, u8, u8), AprsError> {
    if d.len() < 13 {
        return Err(AprsError::Malformed);
    }
    let lat = 90_000_000 - base91(&d[1..5])? * 1_000_000 / 380_926;
    let lon = -180_000_000 + base91(&d[5..9])? * 1_000_000 / 190_463;
    if lat.abs() > 90_000_000 || lon.abs() > 180_000_000 {
        return Err(AprsError::InvalidPosition);
    }
    Ok((lat as i32, lon as i32, d[0], d[9]))
}

/// Parse a position body (no data-type indicator or timestamp). Returns the
/// position and the unconsumed remainder.
fn parse_position_body<'a>(d: &'a [u8]) -> Result<(Position<'a>, &'a [u8]), AprsError> {
    let first = *d.first().ok_or(AprsError::Malformed)?;
    let (lat, lon, table, code, used, compressed) = if first.is_ascii_digit() || first == b' ' {
        let (a, b, c, e) = parse_uncompressed(d)?;
        (a, b, c, e, 19, false)
    } else {
        let (a, b, c, e) = parse_compressed(d)?;
        (a, b, c, e, 13, true)
    };
    let rest = &d[used..];
    Ok((
        Position {
            lat_udeg: lat,
            lon_udeg: lon,
            symbol_table: table,
            symbol_code: code,
            timestamp: None,
            messaging: false,
            compressed,
            comment: rest,
        },
        rest,
    ))
}

fn parse_wx_fields(mut d: &[u8], wx: &mut Weather) {
    if d.len() >= 7 && d[3] == b'/' {
        wx.wind_dir_deg = digits(&d[..3]).map(|v| v as u16);
        wx.wind_speed_mph = digits(&d[4..7]).map(|v| v as u16);
        d = &d[7..];
    }
    while let Some(&key) = d.first() {
        let w = match key {
            b'c' | b's' | b'g' | b't' | b'r' | b'p' | b'P' | b'L' | b'l' => 3,
            b'h' => 2,
            b'b' => 5,
            _ => break,
        };
        if d.len() < 1 + w {
            break;
        }
        let f = &d[1..1 + w];
        d = &d[1 + w..];
        let u = digits(f);
        match key {
            b'c' => wx.wind_dir_deg = u.map(|v| v as u16),
            b's' => wx.wind_speed_mph = u.map(|v| v as u16),
            b'g' => wx.gust_mph = u.map(|v| v as u16),
            b't' => {
                wx.temp_f = match f.split_first() {
                    Some((&b'-', rest)) => digits(rest).map(|v| -(v as i16)),
                    _ => u.map(|v| v as i16),
                }
            }
            b'r' => wx.rain_1h_hundredths_in = u.map(|v| v as u16),
            b'p' => wx.rain_24h_hundredths_in = u.map(|v| v as u16),
            b'P' => wx.rain_midnight_hundredths_in = u.map(|v| v as u16),
            b'h' => wx.humidity_pct = u.map(|v| if v == 0 { 100 } else { v.min(100) as u8 }),
            b'b' => wx.pressure_dhpa = u,
            _ => {}
        }
    }
}

/// Parse an APRS information field.
pub fn parse_aprs(info: &[u8]) -> Result<AprsPacket<'_>, AprsError> {
    let dti = *info.first().ok_or(AprsError::Malformed)?;
    match dti {
        b'!' | b'=' | b'/' | b'@' => {
            let has_ts = dti == b'/' || dti == b'@';
            let mut body = &info[1..];
            let mut ts = None;
            if has_ts {
                if body.len() < 7 {
                    return Err(AprsError::Malformed);
                }
                let mut t = [0u8; 7];
                t.copy_from_slice(&body[..7]);
                ts = Some(t);
                body = &body[7..];
            }
            let (mut pos, rest) = parse_position_body(body)?;
            pos.timestamp = ts;
            pos.messaging = dti == b'=' || dti == b'@';
            if pos.symbol_code == b'_' {
                let mut wx = Weather { position: Some((pos.lat_udeg, pos.lon_udeg)), ..Weather::default() };
                parse_wx_fields(rest, &mut wx);
                return Ok(AprsPacket::Weather(wx));
            }
            Ok(AprsPacket::Position(pos))
        }
        b'_' => {
            if info.len() < 9 {
                return Err(AprsError::Malformed);
            }
            let mut wx = Weather::default();
            parse_wx_fields(&info[9..], &mut wx);
            Ok(AprsPacket::Weather(wx))
        }
        b';' => {
            // `;` name(9) `*`/`_` timestamp(7) position
            if info.len() < 18 {
                return Err(AprsError::Malformed);
            }
            let mut name = [0u8; 9];
            name.copy_from_slice(&info[1..10]);
            let live = match info[10] {
                b'*' => true,
                b'_' => false,
                _ => return Err(AprsError::Malformed),
            };
            let mut timestamp = [0u8; 7];
            timestamp.copy_from_slice(&info[11..18]);
            let (position, _) = parse_position_body(&info[18..])?;
            Ok(AprsPacket::Object(Object { name, live, timestamp, position }))
        }
        _ => Ok(AprsPacket::Other(info)),
    }
}

struct W<'a> {
    out: &'a mut [u8],
    n: usize,
}

impl W<'_> {
    fn byte(&mut self, b: u8) -> Result<(), AprsError> {
        *self.out.get_mut(self.n).ok_or(AprsError::BufferTooSmall)? = b;
        self.n += 1;
        Ok(())
    }

    fn bytes(&mut self, b: &[u8]) -> Result<(), AprsError> {
        b.iter().try_for_each(|&c| self.byte(c))
    }

    fn num(&mut self, mut v: u32, width: usize) -> Result<(), AprsError> {
        let mut tmp = [b'0'; 10];
        for i in (0..width).rev() {
            tmp[i] = b'0' + (v % 10) as u8;
            v /= 10;
        }
        if v != 0 {
            return Err(AprsError::Malformed);
        }
        self.bytes(&tmp[..width])
    }
}

fn write_coord(w: &mut W<'_>, udeg: i32, deg_width: usize, pos: u8, neg: u8) -> Result<(), AprsError> {
    let hundredths = ((i64::from(udeg.unsigned_abs()) * 6000 + 500_000) / 1_000_000) as u32;
    let (deg, rem) = (hundredths / 6000, hundredths % 6000);
    w.num(deg, deg_width)?;
    w.num(rem / 100, 2)?;
    w.byte(b'.')?;
    w.num(rem % 100, 2)?;
    w.byte(if udeg < 0 { neg } else { pos })
}

fn write_position_body(
    w: &mut W<'_>,
    lat: i32,
    lon: i32,
    table: u8,
    code: u8,
) -> Result<(), AprsError> {
    if lat.abs() > 90_000_000 || lon.abs() > 180_000_000 {
        return Err(AprsError::InvalidPosition);
    }
    write_coord(w, lat, 2, b'N', b'S')?;
    w.byte(table)?;
    write_coord(w, lon, 3, b'E', b'W')?;
    w.byte(code)
}

/// Encode an uncompressed position report (`!` or `=`).
pub fn encode_position(
    lat_udeg: i32,
    lon_udeg: i32,
    symbol_table: u8,
    symbol_code: u8,
    messaging: bool,
    comment: &[u8],
    out: &mut [u8],
) -> Result<usize, AprsError> {
    let mut w = W { out, n: 0 };
    w.byte(if messaging { b'=' } else { b'!' })?;
    write_position_body(&mut w, lat_udeg, lon_udeg, symbol_table, symbol_code)?;
    w.bytes(comment)?;
    Ok(w.n)
}

/// Encode an object report with an uncompressed position. `obj.name` must be
/// printable ASCII padded with trailing spaces and contain a non-space
/// first character.
pub fn encode_object(obj: &Object<'_>, out: &mut [u8]) -> Result<usize, AprsError> {
    if obj.name[0] == b' ' || obj.name.iter().any(|&c| !(0x20..0x7F).contains(&c)) {
        return Err(AprsError::Malformed);
    }
    let p = &obj.position;
    let mut w = W { out, n: 0 };
    w.byte(b';')?;
    w.bytes(&obj.name)?;
    w.byte(if obj.live { b'*' } else { b'_' })?;
    w.bytes(&obj.timestamp)?;
    write_position_body(&mut w, p.lat_udeg, p.lon_udeg, p.symbol_table, p.symbol_code)?;
    w.bytes(p.comment)?;
    Ok(w.n)
}

/// Encode a positionless weather report (`_MMDDHHMMcsgtrpPhb`).
pub fn encode_weather(timestamp: &[u8; 8], wx: &Weather, out: &mut [u8]) -> Result<usize, AprsError> {
    fn field(w: &mut W<'_>, key: u8, v: Option<u32>, width: usize) -> Result<(), AprsError> {
        w.byte(key)?;
        match v {
            Some(v) => w.num(v, width),
            None => (0..width).try_for_each(|_| w.byte(b'.')),
        }
    }
    let mut w = W { out, n: 0 };
    w.byte(b'_')?;
    w.bytes(timestamp)?;
    field(&mut w, b'c', wx.wind_dir_deg.map(u32::from), 3)?;
    field(&mut w, b's', wx.wind_speed_mph.map(u32::from), 3)?;
    field(&mut w, b'g', wx.gust_mph.map(u32::from), 3)?;
    w.byte(b't')?;
    match wx.temp_f {
        Some(t) if t < 0 => {
            w.byte(b'-')?;
            w.num(u32::from(t.unsigned_abs()), 2)?;
        }
        Some(t) => w.num(t as u32, 3)?,
        None => w.bytes(b"...")?,
    }
    field(&mut w, b'r', wx.rain_1h_hundredths_in.map(u32::from), 3)?;
    field(&mut w, b'p', wx.rain_24h_hundredths_in.map(u32::from), 3)?;
    field(&mut w, b'P', wx.rain_midnight_hundredths_in.map(u32::from), 3)?;
    field(&mut w, b'h', wx.humidity_pct.map(|h| u32::from(h % 100)), 2)?;
    field(&mut w, b'b', wx.pressure_dhpa, 5)?;
    Ok(w.n)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pos(info: &[u8]) -> Position<'_> {
        match parse_aprs(info).unwrap() {
            AprsPacket::Position(p) => p,
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn uncompressed_position() {
        let p = pos(b"!4903.50N/07201.75W-Test 001234");
        assert_eq!((p.lat_udeg, p.lon_udeg), (49_058_333, -72_029_167));
        assert_eq!((p.symbol_table, p.symbol_code), (b'/', b'-'));
        assert_eq!(p.comment, b"Test 001234");
        assert!(!p.messaging && !p.compressed && p.timestamp.is_none());
        let p = pos(b"=3351.00S/15112.00E>");
        assert_eq!((p.lat_udeg, p.lon_udeg), (-33_850_000, 151_200_000));
        assert!(p.messaging);
    }

    #[test]
    fn position_with_timestamp_and_ambiguity() {
        let p = pos(b"@092345z4903.  N/07200.  W>x");
        assert_eq!(p.timestamp, Some(*b"092345z"));
        assert!(p.messaging);
        assert_eq!((p.lat_udeg, p.lon_udeg), (49_050_000, -72_000_000));
    }

    #[test]
    fn compressed_position() {
        let p = pos(b"=/5L!!<*e7>7P[");
        assert!(p.compressed);
        assert!((p.lat_udeg - 49_500_000).abs() < 10, "{}", p.lat_udeg);
        assert!((p.lon_udeg + 72_750_000).abs() < 10, "{}", p.lon_udeg);
        assert_eq!(p.symbol_code, b'>');
    }

    #[test]
    fn position_round_trip_and_carry() {
        let mut buf = [0u8; 64];
        for (lat, lon) in [(-27_470_000, 153_020_000), (89_999_999, -179_999_999), (0, 0)] {
            let n = encode_position(lat, lon, b'/', b'>', false, b"c", &mut buf).unwrap();
            let p = pos(&buf[..n]);
            assert!((p.lat_udeg - lat).abs() <= 167 && (p.lon_udeg - lon).abs() <= 167);
        }
        // 49.999999 rounds up into the next degree rather than ".100".
        let n = encode_position(49_999_999, 0, b'/', b'>', false, b"", &mut buf).unwrap();
        assert_eq!(&buf[1..9], b"5000.00N");
        assert_eq!(n, 20);
        assert_eq!(encode_position(91_000_000, 0, b'/', b'>', false, b"", &mut buf), Err(AprsError::InvalidPosition));
        assert_eq!(encode_position(0, 0, b'/', b'>', false, b"", &mut buf[..10]), Err(AprsError::BufferTooSmall));
    }

    #[test]
    fn rejects_bad_positions() {
        assert_eq!(parse_aprs(b"!4960.00N/07201.75W-"), Err(AprsError::InvalidPosition));
        assert_eq!(parse_aprs(b"!9100.00N/07201.75W-"), Err(AprsError::InvalidPosition));
        assert_eq!(parse_aprs(b"!4903.50X/07201.75W-"), Err(AprsError::InvalidPosition));
        assert_eq!(parse_aprs(b"!4903.50N/07201.75"), Err(AprsError::Malformed));
        assert_eq!(parse_aprs(b""), Err(AprsError::Malformed));
        assert_eq!(parse_aprs(b"@09234"), Err(AprsError::Malformed));
        assert_eq!(parse_aprs(b"=/5L!!<*e7"), Err(AprsError::Malformed));
        assert_eq!(parse_aprs(b"=/\x01L!!<*e7>7P["), Err(AprsError::InvalidPosition));
        // ASCII 124 ('|') is outside APRS Base-91 ('!'..'{' = 33..=123).
        assert_eq!(parse_aprs(b"=/|L!!<*e7>7P["), Err(AprsError::InvalidPosition));
    }

    #[test]
    fn weather_positionless() {
        let AprsPacket::Weather(w) = parse_aprs(b"_10090556c220s004g005t077r000p000P000h50b09900").unwrap() else {
            panic!()
        };
        assert_eq!(w.wind_dir_deg, Some(220));
        assert_eq!(w.wind_speed_mph, Some(4));
        assert_eq!(w.gust_mph, Some(5));
        assert_eq!(w.temp_f, Some(77));
        assert_eq!(w.humidity_pct, Some(50));
        assert_eq!(w.pressure_dhpa, Some(9900));
        assert_eq!(w.position, None);
    }

    #[test]
    fn weather_edge_values() {
        let AprsPacket::Weather(w) = parse_aprs(b"_10090556c...s...g...t-05r001h00b10132").unwrap() else {
            panic!()
        };
        assert_eq!(w.temp_f, Some(-5));
        assert_eq!(w.humidity_pct, Some(100));
        assert_eq!((w.wind_dir_deg, w.wind_speed_mph, w.gust_mph), (None, None, None));
        assert_eq!(w.rain_1h_hundredths_in, Some(1));
        // Truncated field stops parsing without panicking.
        let AprsPacket::Weather(w) = parse_aprs(b"_10090556c220s0").unwrap() else { panic!() };
        assert_eq!(w.wind_dir_deg, Some(220));
        assert_eq!(w.wind_speed_mph, None);
    }

    #[test]
    fn weather_with_position() {
        let AprsPacket::Weather(w) =
            parse_aprs(b"!4903.50N/07201.75W_220/004g005t-10r000h99b10132eLinux").unwrap()
        else {
            panic!()
        };
        assert_eq!(w.position, Some((49_058_333, -72_029_167)));
        assert_eq!((w.wind_dir_deg, w.wind_speed_mph, w.temp_f), (Some(220), Some(4), Some(-10)));
        assert_eq!(w.humidity_pct, Some(99));
    }

    #[test]
    fn weather_round_trip() {
        let wx = Weather {
            wind_dir_deg: Some(90),
            wind_speed_mph: Some(12),
            gust_mph: None,
            temp_f: Some(-5),
            rain_1h_hundredths_in: Some(3),
            humidity_pct: Some(100),
            pressure_dhpa: Some(10132),
            ..Weather::default()
        };
        let mut buf = [0u8; 64];
        let n = encode_weather(b"10090556", &wx, &mut buf).unwrap();
        assert_eq!(&buf[..n], b"_10090556c090s012g...t-05r003p...P...h00b10132");
        let AprsPacket::Weather(w) = parse_aprs(&buf[..n]).unwrap() else { panic!() };
        assert_eq!(w, wx);
        let hot = Weather { temp_f: Some(104), ..Weather::default() };
        encode_weather(b"10090556", &hot, &mut buf).unwrap();
        assert_eq!(&buf[21..25], b"t104");
        assert!(encode_weather(b"10090556", &hot, &mut buf[..5]).is_err());
    }

    fn obj<'a>(name: &[u8; 9], live: bool, lat: i32, lon: i32, comment: &'a [u8]) -> Object<'a> {
        Object {
            name: *name,
            live,
            timestamp: *b"092345z",
            position: Position {
                lat_udeg: lat,
                lon_udeg: lon,
                symbol_table: b'/',
                symbol_code: b'>',
                timestamp: None,
                messaging: false,
                compressed: false,
                comment,
            },
        }
    }

    #[test]
    fn object_round_trip() {
        let mut buf = [0u8; 80];
        let o = obj(b"LEADER   ", true, 49_058_333, -72_029_167, b"cmt");
        let n = encode_object(&o, &mut buf).unwrap();
        assert_eq!(&buf[..27], b";LEADER   *092345z4903.50N/");
        let AprsPacket::Object(back) = parse_aprs(&buf[..n]).unwrap() else { panic!() };
        assert_eq!(&back.name, b"LEADER   ");
        assert!(back.live);
        assert_eq!(&back.timestamp, b"092345z");
        assert_eq!(back.position.comment, b"cmt");
        let dead = obj(b"X        ", false, 0, 0, b"");
        let n = encode_object(&dead, &mut buf).unwrap();
        let AprsPacket::Object(back) = parse_aprs(&buf[..n]).unwrap() else { panic!() };
        assert!(!back.live);
        assert_eq!(encode_object(&obj(b"         ", true, 0, 0, b""), &mut buf), Err(AprsError::Malformed));
        assert_eq!(encode_object(&obj(b"A\x01       ", true, 0, 0, b""), &mut buf), Err(AprsError::Malformed));
        assert_eq!(encode_object(&o, &mut buf[..10]), Err(AprsError::BufferTooSmall));
        assert_eq!(parse_aprs(b";LEADER   x092345z4903.50N/07201.75W>"), Err(AprsError::Malformed));
        assert_eq!(parse_aprs(b";SHORT"), Err(AprsError::Malformed));
    }

    #[test]
    fn other_types_pass_through() {
        assert_eq!(parse_aprs(b":N0CALL   :hello{1"), Ok(AprsPacket::Other(b":N0CALL   :hello{1")));
    }
}
