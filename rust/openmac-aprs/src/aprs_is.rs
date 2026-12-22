//! APRS-IS (TNC2 text) line parser and formatter.
//!
//! Lines look like `SRC>DST[,PATH...]:INFO` terminated by CR LF. Every field
//! is checked so a CR, LF or NUL cannot be smuggled into a line.

use crate::ax25::Ax25Frame;
use crate::AprsError;

/// A parsed TNC2 packet borrowing from the input line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Tnc2Packet<'a> {
    pub src: &'a [u8],
    pub dst: &'a [u8],
    /// Comma-separated path, without the leading comma; may be empty.
    pub path: &'a [u8],
    pub info: &'a [u8],
}

fn bad_ctl(b: &[u8]) -> bool {
    b.iter().any(|&c| c == b'\r' || c == b'\n' || c == 0)
}

fn valid_station(s: &[u8]) -> bool {
    !s.is_empty()
        && s.len() <= 9
        && s.iter().all(|&c| c.is_ascii_alphanumeric() || c == b'-')
}

fn valid_path(p: &[u8]) -> bool {
    p.is_empty()
        || p.split(|&c| c == b',').all(|t| {
            let t = t.strip_suffix(b"*").unwrap_or(t);
            valid_station(t)
        })
}

/// Parse a TNC2 line. One trailing `\r\n`, `\n` or `\r` is accepted.
pub fn parse_tnc2(line: &[u8]) -> Result<Tnc2Packet<'_>, AprsError> {
    let body = line
        .strip_suffix(b"\r\n")
        .or_else(|| line.strip_suffix(b"\n"))
        .or_else(|| line.strip_suffix(b"\r"))
        .unwrap_or(line);
    if bad_ctl(body) {
        return Err(AprsError::Injection);
    }
    let gt = body.iter().position(|&c| c == b'>').ok_or(AprsError::Malformed)?;
    let colon = body.iter().position(|&c| c == b':').ok_or(AprsError::Malformed)?;
    if colon < gt {
        return Err(AprsError::Malformed);
    }
    let (src, header) = (&body[..gt], &body[gt + 1..colon]);
    let info = &body[colon + 1..];
    let (dst, path, has_path) = match header.iter().position(|&c| c == b',') {
        Some(p) => (&header[..p], &header[p + 1..], true),
        None => (header, &header[header.len()..], false),
    };
    if !valid_station(src) || !valid_station(dst) || !valid_path(path) || (has_path && path.is_empty())
    {
        return Err(AprsError::InvalidCallsign);
    }
    Ok(Tnc2Packet { src, dst, path, info })
}

struct W<'a> {
    out: &'a mut [u8],
    n: usize,
}

impl W<'_> {
    fn bytes(&mut self, b: &[u8]) -> Result<(), AprsError> {
        let end = self.n + b.len();
        self.out.get_mut(self.n..end).ok_or(AprsError::BufferTooSmall)?.copy_from_slice(b);
        self.n = end;
        Ok(())
    }
}

/// Format `SRC>DST[,PATH]:INFO\r\n`.
pub fn format_tnc2(
    src: &[u8],
    dst: &[u8],
    path: &[u8],
    info: &[u8],
    out: &mut [u8],
) -> Result<usize, AprsError> {
    if bad_ctl(src) || bad_ctl(dst) || bad_ctl(path) || bad_ctl(info) {
        return Err(AprsError::Injection);
    }
    if !valid_station(src) || !valid_station(dst) || !valid_path(path) {
        return Err(AprsError::InvalidCallsign);
    }
    let mut w = W { out, n: 0 };
    w.bytes(src)?;
    w.bytes(b">")?;
    w.bytes(dst)?;
    if !path.is_empty() {
        w.bytes(b",")?;
        w.bytes(path)?;
    }
    w.bytes(b":")?;
    w.bytes(info)?;
    w.bytes(b"\r\n")?;
    Ok(w.n)
}

/// Render a received AX.25 frame as a TNC2 line (the IGate direction). The
/// `*` marker is placed on the last digipeater that has repeated the frame.
pub fn ax25_to_tnc2(frame: &Ax25Frame<'_>, out: &mut [u8]) -> Result<usize, AprsError> {
    if bad_ctl(frame.info) {
        return Err(AprsError::Injection);
    }
    let last_used = frame.path().iter().rposition(|d| d.h_bit);
    let mut w = W { out, n: 0 };
    let mut tmp = [0u8; 12];
    let n = frame.src.write_text(&mut tmp, false)?;
    w.bytes(&tmp[..n])?;
    w.bytes(b">")?;
    let n = frame.dest.write_text(&mut tmp, false)?;
    w.bytes(&tmp[..n])?;
    for (i, d) in frame.path().iter().enumerate() {
        let mut c = *d;
        c.h_bit = Some(i) == last_used;
        let n = c.write_text(&mut tmp, true)?;
        w.bytes(b",")?;
        w.bytes(&tmp[..n])?;
    }
    w.bytes(b":")?;
    w.bytes(frame.info)?;
    w.bytes(b"\r\n")?;
    Ok(w.n)
}

/// APRS-IS passcode for a callsign (any SSID is ignored).
pub fn aprs_is_passcode(callsign: &[u8]) -> Result<u16, AprsError> {
    let base = callsign.split(|&c| c == b'-').next().unwrap_or(&[]);
    if base.is_empty() || base.len() > 9 || !base.iter().all(u8::is_ascii_alphanumeric) {
        return Err(AprsError::InvalidCallsign);
    }
    let mut hash: u16 = 0x73E2;
    for pair in base.chunks(2) {
        hash ^= u16::from(pair[0].to_ascii_uppercase()) << 8;
        hash ^= u16::from(pair.get(1).map_or(0, u8::to_ascii_uppercase));
    }
    Ok(hash & 0x7FFF)
}

/// Format `user CALL pass N vers SW VER[ filter F]\r\n`. A `None` passcode
/// logs in receive-only (`-1`).
pub fn format_login(
    callsign: &[u8],
    passcode: Option<u16>,
    software: &[u8],
    version: &[u8],
    filter: Option<&[u8]>,
    out: &mut [u8],
) -> Result<usize, AprsError> {
    let token_ok = |t: &[u8]| !t.is_empty() && t.iter().all(|&c| c.is_ascii_graphic());
    if bad_ctl(callsign) || bad_ctl(software) || bad_ctl(version) || filter.is_some_and(bad_ctl) {
        return Err(AprsError::Injection);
    }
    if !valid_station(callsign) {
        return Err(AprsError::InvalidCallsign);
    }
    if !token_ok(software) || !token_ok(version) || filter.is_some_and(|f| f.is_empty()) {
        return Err(AprsError::Malformed);
    }
    let mut w = W { out, n: 0 };
    w.bytes(b"user ")?;
    w.bytes(callsign)?;
    w.bytes(b" pass ")?;
    match passcode {
        Some(p) => {
            let mut digits = [0u8; 5];
            let mut v = p;
            for d in digits.iter_mut().rev() {
                *d = b'0' + (v % 10) as u8;
                v /= 10;
            }
            let start = digits.iter().position(|&d| d != b'0').unwrap_or(4);
            w.bytes(&digits[start..])?;
        }
        None => w.bytes(b"-1")?,
    }
    w.bytes(b" vers ")?;
    w.bytes(software)?;
    w.bytes(b" ")?;
    w.bytes(version)?;
    if let Some(f) = filter {
        w.bytes(b" filter ")?;
        w.bytes(f)?;
    }
    w.bytes(b"\r\n")?;
    Ok(w.n)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ax25::Callsign;

    #[test]
    fn parse_and_format_round_trip() {
        let line = b"VK4ABC-9>APRS,WIDE1-1,qAR,VK4IGT:!4903.50N/07201.75W-hi\r\n";
        let p = parse_tnc2(line).unwrap();
        assert_eq!(p.src, b"VK4ABC-9");
        assert_eq!(p.dst, b"APRS");
        assert_eq!(p.path, b"WIDE1-1,qAR,VK4IGT");
        assert_eq!(p.info, b"!4903.50N/07201.75W-hi");
        let mut out = [0u8; 128];
        let n = format_tnc2(p.src, p.dst, p.path, p.info, &mut out).unwrap();
        assert_eq!(&out[..n], line);
        assert_eq!(parse_tnc2(b"A1B>C2D:x").unwrap().path, b"");
        // Colons inside the info field are fine.
        assert_eq!(parse_tnc2(b"A1B>C2D:a:b").unwrap().info, b"a:b");
    }

    #[test]
    fn rejects_injection_and_junk() {
        assert_eq!(parse_tnc2(b"A1B>C2D:x\r\nuser X"), Err(AprsError::Injection));
        assert_eq!(parse_tnc2(b"A1B>C2D:x\0y"), Err(AprsError::Injection));
        assert_eq!(parse_tnc2(b"A1B>C2D:x\ry"), Err(AprsError::Injection));
        assert_eq!(parse_tnc2(b"no header"), Err(AprsError::Malformed));
        assert_eq!(parse_tnc2(b"A1B:C2D>x"), Err(AprsError::Malformed));
        assert_eq!(parse_tnc2(b">C2D:x"), Err(AprsError::InvalidCallsign));
        assert_eq!(parse_tnc2(b"A1B>C2D,:x"), Err(AprsError::InvalidCallsign));
        assert_eq!(parse_tnc2(b"A1B>C 2D:x"), Err(AprsError::InvalidCallsign));
        let mut out = [0u8; 64];
        assert_eq!(format_tnc2(b"A1B\r", b"C2D", b"", b"x", &mut out), Err(AprsError::Injection));
        assert_eq!(format_tnc2(b"A1B", b"C2D", b"", b"x\ny", &mut out), Err(AprsError::Injection));
        assert_eq!(format_tnc2(b"A1B", b"C2D", b"W\nX", b"x", &mut out), Err(AprsError::Injection));
        assert_eq!(format_tnc2(b"A1B", b"C2D", b"", b"x", &mut out[..5]), Err(AprsError::BufferTooSmall));
        assert_eq!(format_tnc2(b"", b"C2D", b"", b"x", &mut out), Err(AprsError::InvalidCallsign));
    }

    #[test]
    fn passcode_known_value() {
        assert_eq!(aprs_is_passcode(b"N0CALL"), Ok(13023));
        assert_eq!(aprs_is_passcode(b"n0call-5"), Ok(13023));
        assert_eq!(aprs_is_passcode(b""), Err(AprsError::InvalidCallsign));
        assert_eq!(aprs_is_passcode(b"-5"), Err(AprsError::InvalidCallsign));
        assert_eq!(aprs_is_passcode(b"BAD CALL"), Err(AprsError::InvalidCallsign));
        // Odd-length callsign uses a zero second byte for the last pair.
        assert!(aprs_is_passcode(b"VK4ABC").unwrap() <= 0x7FFF);
        assert!(aprs_is_passcode(b"VK4AB").unwrap() <= 0x7FFF);
    }

    #[test]
    fn login_lines() {
        let mut out = [0u8; 128];
        let n = format_login(b"N0CALL", Some(13023), b"openmac", b"0.1", Some(b"r/-27/153/100"), &mut out).unwrap();
        assert_eq!(&out[..n], b"user N0CALL pass 13023 vers openmac 0.1 filter r/-27/153/100\r\n");
        let n = format_login(b"N0CALL", None, b"openmac", b"0.1", None, &mut out).unwrap();
        assert_eq!(&out[..n], b"user N0CALL pass -1 vers openmac 0.1\r\n");
        let n = format_login(b"N0CALL", Some(7), b"a", b"b", None, &mut out).unwrap();
        assert_eq!(&out[..n], b"user N0CALL pass 7 vers a b\r\n");
        let n = format_login(b"N0CALL", Some(0), b"a", b"b", None, &mut out).unwrap();
        assert_eq!(&out[..n], b"user N0CALL pass 0 vers a b\r\n");
        assert_eq!(format_login(b"N0CALL", None, b"a\r\nuser x", b"b", None, &mut out), Err(AprsError::Injection));
        assert_eq!(format_login(b"N0CALL", None, b"a", b"b", Some(b"r/1\n"), &mut out), Err(AprsError::Injection));
        assert_eq!(format_login(b"N0 CALL", None, b"a", b"b", None, &mut out), Err(AprsError::InvalidCallsign));
        assert_eq!(format_login(b"N0CALL", None, b"a b", b"b", None, &mut out), Err(AprsError::Malformed));
        assert_eq!(format_login(b"N0CALL", None, b"a", b"b", Some(b""), &mut out), Err(AprsError::Malformed));
        assert_eq!(format_login(b"N0CALL", None, b"a", b"b", None, &mut out[..8]), Err(AprsError::BufferTooSmall));
    }

    #[test]
    fn ax25_frame_to_tnc2() {
        let digis = [
            Callsign::parse(b"WIDE1*").unwrap(),
            Callsign::parse(b"WIDE2-1").unwrap(),
        ];
        let f = Ax25Frame::ui(
            Callsign::parse(b"VK4ABC-9").unwrap(),
            Callsign::parse(b"APRS").unwrap(),
            &digis,
            b"!x",
        )
        .unwrap();
        let mut out = [0u8; 64];
        let n = ax25_to_tnc2(&f, &mut out).unwrap();
        assert_eq!(&out[..n], b"VK4ABC-9>APRS,WIDE1*,WIDE2-1:!x\r\n");
        let bad = Ax25Frame::ui(f.src, f.dest, &[], b"a\nb").unwrap();
        assert_eq!(ax25_to_tnc2(&bad, &mut out), Err(AprsError::Injection));
        assert_eq!(ax25_to_tnc2(&f, &mut out[..6]), Err(AprsError::BufferTooSmall));
    }
}
