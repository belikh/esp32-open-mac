//! Skyper over-the-air time, broadcast on RIC 2504 (DAPNET and compatible
//! networks).
//!
//! The payload is the text `XTIME=` followed by decimal digits, always in UTC:
//!
//! - 10 digits: `HHMMDDMMYY`, as seen in public DAPNET logs;
//! - 12 digits: `HHMMSSDDMMYY` (seconds variant, accepted but not confirmed
//!   against a live transmitter).
//!
//! The payload is frequently repeated back to back; only the first copy is
//! parsed. Years are interpreted as `2000 + YY`.

use crate::PagerError;

/// RIC carrying the Skyper time broadcast.
pub const SKYPER_TIME_RIC: u32 = 2504;

/// A validated UTC date and time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SkyperUtcTime {
    pub year: u16,
    pub month: u8,
    pub day: u8,
    pub hour: u8,
    pub minute: u8,
    pub second: u8,
}

/// Gregorian leap-year test.
pub const fn is_leap_year(year: u16) -> bool {
    (year.is_multiple_of(4) && !year.is_multiple_of(100)) || year.is_multiple_of(400)
}

/// Days in `month` (1..=12) of `year`; `0` for an invalid month.
pub const fn days_in_month(year: u16, month: u8) -> u8 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(year) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

impl SkyperUtcTime {
    /// Validate calendar and clock fields.
    pub fn new(
        year: u16,
        month: u8,
        day: u8,
        hour: u8,
        minute: u8,
        second: u8,
    ) -> Result<Self, PagerError> {
        if day == 0 || day > days_in_month(year, month) || hour > 23 || minute > 59 || second > 59
        {
            return Err(PagerError::InvalidTime);
        }
        Ok(Self { year, month, day, hour, minute, second })
    }
}

fn two(d: &[u8]) -> Result<u8, PagerError> {
    if d.len() < 2 || !d[0].is_ascii_digit() || !d[1].is_ascii_digit() {
        return Err(PagerError::Malformed);
    }
    Ok((d[0] - b'0') * 10 + (d[1] - b'0'))
}

/// Parse a Skyper time message body.
pub fn parse_skyper_time(text: &[u8]) -> Result<SkyperUtcTime, PagerError> {
    const PREFIX: &[u8] = b"XTIME=";
    if !text.starts_with(PREFIX) {
        return Err(PagerError::Malformed);
    }
    let body = &text[PREFIX.len()..];
    let digits = body.iter().take_while(|c| c.is_ascii_digit()).count();
    // A repeated payload runs straight on into the next `XTIME=`.
    match digits {
        10 => {
            let (hh, mm, dd, mo, yy) =
                (two(body)?, two(&body[2..])?, two(&body[4..])?, two(&body[6..])?, two(&body[8..])?);
            SkyperUtcTime::new(2000 + yy as u16, mo, dd, hh, mm, 0)
        }
        12 => {
            let (hh, mm, ss, dd, mo, yy) = (
                two(body)?,
                two(&body[2..])?,
                two(&body[4..])?,
                two(&body[6..])?,
                two(&body[8..])?,
                two(&body[10..])?,
            );
            SkyperUtcTime::new(2000 + yy as u16, mo, dd, hh, mm, ss)
        }
        _ => Err(PagerError::Malformed),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn repeated_payload_uses_first_copy() {
        let t = parse_skyper_time(b"XTIME=1935161018XTIME=1935161018").unwrap();
        assert_eq!(t, SkyperUtcTime::new(2018, 10, 16, 19, 35, 0).unwrap());
    }

    #[test]
    fn parses_twelve_digit_form() {
        let t = parse_skyper_time(b"XTIME=235958311299").unwrap();
        assert_eq!((t.year, t.month, t.day, t.hour, t.minute, t.second), (2099, 12, 31, 23, 59, 58));
    }

    #[test]
    fn rejects_impossible_dates() {
        assert_eq!(parse_skyper_time(b"XTIME=1200300218"), Err(PagerError::InvalidTime)); // 30 Feb
        assert_eq!(parse_skyper_time(b"XTIME=1200011318"), Err(PagerError::InvalidTime)); // month 13
        assert_eq!(parse_skyper_time(b"XTIME=1200290219"), Err(PagerError::InvalidTime)); // 2019 not leap
        assert!(parse_skyper_time(b"XTIME=1200290220").is_ok()); // 2020 leap
        assert_eq!(parse_skyper_time(b"XTIME=2400010120"), Err(PagerError::InvalidTime));
        assert_eq!(parse_skyper_time(b"XTIME=1260010120"), Err(PagerError::InvalidTime));
        assert_eq!(parse_skyper_time(b"XTIME=12"), Err(PagerError::Malformed));
        assert_eq!(parse_skyper_time(b"TIME=1200010120"), Err(PagerError::Malformed));
    }

    #[test]
    fn century_leap_rules() {
        assert!(!is_leap_year(2100));
        assert!(is_leap_year(2000));
        assert_eq!(days_in_month(2100, 2), 28);
        assert_eq!(days_in_month(2024, 13), 0);
    }
}
