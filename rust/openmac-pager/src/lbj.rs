//! LBJ railway train-approach telemetry (821.2375 MHz, POCSAG 1200 bit/s,
//! numeric pages).
//!
//! The basic page (RIC 1234000) carries three fields: a train number
//! (5 characters), the speed in km/h (3 characters, right aligned) and the
//! kilometre post in tenths of a kilometre (5 characters, right aligned, may
//! be negative). Fields are either space separated or laid out at fixed
//! offsets 0, 5 and 8.

use crate::PagerError;

/// Carrier frequency in hertz.
pub const LBJ_FREQ_HZ: u32 = 821_237_500;
/// RIC of the basic train-number, speed and position page.
pub const LBJ_RIC_BASIC: u32 = 1_234_000;
/// Bit rate used on the LBJ channel.
pub const LBJ_BAUD: u32 = 1200;

/// A parsed LBJ basic page.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LbjRecord {
    /// Train number characters as received (`*`, `U`, `-` and `[` `]` may occur).
    pub train: [u8; 5],
    /// Number of valid bytes in [`Self::train`].
    pub train_len: u8,
    /// Speed in km/h; `None` when the field was blank or corrupted.
    pub speed_kmh: Option<u16>,
    /// Kilometre post in tenths of a kilometre; `None` when unavailable.
    pub km_post_x10: Option<i32>,
}

impl LbjRecord {
    /// Train number bytes.
    pub fn train_number(&self) -> &[u8] {
        &self.train[..self.train_len as usize]
    }

    /// Direction inferred from the train-number parity: `Some(true)` for an
    /// even number ("up"), `Some(false)` for odd; `None` when not numeric.
    pub fn is_up_direction(&self) -> Option<bool> {
        let t = self.train_number();
        let last = *t.last()?;
        if t.iter().all(|c| c.is_ascii_digit()) {
            Some((last - b'0').is_multiple_of(2))
        } else {
            None
        }
    }
}

fn parse_unsigned(f: &[u8]) -> Option<u32> {
    if f.is_empty() || f.len() > 9 {
        return None;
    }
    let mut v = 0u32;
    for &c in f {
        if !c.is_ascii_digit() {
            return None;
        }
        v = v * 10 + u32::from(c - b'0');
    }
    Some(v)
}

fn parse_signed(f: &[u8]) -> Option<i32> {
    if let Some((&b'-', rest)) = f.split_first() {
        parse_unsigned(rest).map(|v| -(v as i32))
    } else {
        parse_unsigned(f).map(|v| v as i32)
    }
}

fn trim(mut f: &[u8]) -> &[u8] {
    while let Some((&b' ', r)) = f.split_first() {
        f = r;
    }
    while let Some((&b' ', r)) = f.split_last() {
        f = r;
    }
    f
}

/// Parse the text of a basic LBJ page (as produced by the POCSAG numeric
/// decoder).
pub fn parse_lbj(text: &[u8]) -> Result<LbjRecord, PagerError> {
    let text = trim(text);
    let mut parts: [&[u8]; 3] = [&[], &[], &[]];
    let mut n = 0;
    for tok in text.split(|&c| c == b' ').filter(|t| !t.is_empty()) {
        if n == 3 {
            return Err(PagerError::Malformed);
        }
        parts[n] = tok;
        n += 1;
    }
    if n < 3 {
        // Fixed-offset layout without separators.
        if text.len() != 13 {
            return Err(PagerError::Malformed);
        }
        parts = [&text[..5], &text[5..8], &text[8..13]];
    }
    let train = trim(parts[0]);
    if train.is_empty() || train.len() > 5 {
        return Err(PagerError::Malformed);
    }
    let mut rec = LbjRecord {
        train: [b' '; 5],
        train_len: train.len() as u8,
        speed_kmh: parse_unsigned(trim(parts[1])).filter(|&v| v <= 999).map(|v| v as u16),
        km_post_x10: parse_signed(trim(parts[2])),
    };
    rec.train[..train.len()].copy_from_slice(train);
    Ok(rec)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_spaced_and_fixed_layouts() {
        let a = parse_lbj(b"12345 120   382").unwrap();
        assert_eq!(a.train_number(), b"12345");
        assert_eq!(a.speed_kmh, Some(120));
        assert_eq!(a.km_post_x10, Some(382));
        assert_eq!(a.is_up_direction(), Some(false));
        let b = parse_lbj(b"G1234 08000382").unwrap_err();
        assert_eq!(b, PagerError::Malformed);
        let c = parse_lbj(b"2468 0801234 ").unwrap_err();
        assert_eq!(c, PagerError::Malformed);
        let d = parse_lbj(b"1234508001234").unwrap();
        assert_eq!((d.speed_kmh, d.km_post_x10), (Some(80), Some(1234)));
    }

    #[test]
    fn negative_post_and_blank_speed() {
        let r = parse_lbj(b"24680 --- -12").unwrap();
        assert_eq!(r.speed_kmh, None);
        assert_eq!(r.km_post_x10, Some(-12));
        assert_eq!(r.is_up_direction(), Some(true));
    }

    #[test]
    fn rejects_garbage() {
        assert!(parse_lbj(b"").is_err());
        assert!(parse_lbj(b"1 2 3 4").is_err());
        assert!(parse_lbj(b"123456 1 1").is_err());
    }
}
