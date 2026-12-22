//! Clean-room `#![no_std]` LF time-signal decoders and holdover flywheel (`G-15`).
//!
//! - [`wwvb`]: NIST 60 kHz AM frame decoder, BPSK 13-bit sync and Hamming(31,26) check/repair.
//! - [`dcf77`]: German 77.5 kHz AM 59-bit frame decoder with 3 even-parity checks.
//! - [`msf`]: UK 60 kHz MSF decoder with A/B odd-parity checks.
//! - [`jjy`]: Japanese 40/60 kHz JJY decoder with markers and PA1/PA2 even parity.
//! - [`holdover`]: integer NCO 1PPS holdover flywheel with `ppb` drift estimation.

#![no_std]
#[cfg(feature = "alloc")]
extern crate alloc;
#[cfg(any(test, feature = "std"))]
extern crate std;

pub mod dcf77;
pub mod holdover;
pub mod jjy;
pub mod msf;
pub mod wwvb;

pub use dcf77::{decode_dcf77_frame, encode_dcf77_frame};
pub use holdover::{LockState, NcoFlywheel};
pub use jjy::{decode_jjy_frame, encode_jjy_frame, JjyFrequency, JjySymbol};
pub use msf::{decode_msf_frame, encode_msf_frame};
pub use wwvb::{
    decode_wwvb_am_frame, encode_wwvb_am_frame, find_wwvb_bpsk_sync, hamming_31_26_check_repair,
    hamming_31_26_encode, WwvbSymbol, WWVB_BPSK_SYNC,
};

/// Errors returned by LF time-signal decoders and the holdover flywheel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TimeSigError {
    /// Missing or misplaced frame marker symbol.
    InvalidMarker,
    /// Fixed reserved/zero bit did not hold its mandated value.
    InvalidReservedBit,
    /// Bit value was outside `{0, 1}`.
    InvalidBit,
    /// Parity check failed.
    ParityError,
    /// Hamming syndrome indicated an uncorrectable or malformed codeword.
    EccError,
    /// Calendar date or time-of-day field is out of range.
    InvalidDateTime,
    /// DST or leap indicator bits were inconsistent.
    InvalidStatusBits,
    /// Flywheel or NCO configuration parameter is zero or out of range.
    InvalidConfig,
}

/// Decoded calendar timestamp produced by a time-signal station decoder.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DecodedTime {
    pub year: u16,
    pub month: u8,
    pub day: u8,
    pub hour: u8,
    pub minute: u8,
    pub second: u8,
    /// Day of week (`0 = Sunday ..= 6 = Saturday`, or `None` when not carried).
    pub day_of_week: Option<u8>,
    /// Daylight saving time active flag.
    pub dst: bool,
    /// Leap second warning active flag.
    pub leap_warning: bool,
    /// Station standard UTC offset in minutes (excluding DST).
    pub utc_offset_minutes: i16,
}

/// Return `true` if `year` is a Gregorian leap year.
pub const fn is_leap_year(year: u16) -> bool {
    (year.is_multiple_of(4) && !year.is_multiple_of(100)) || year.is_multiple_of(400)
}

/// Return the number of days in `month` (`1..=12`) for `year`.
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

/// Convert a 1-based day-of-year (`1..=365` or `366` in leap years) to `(month, day)`.
pub fn doy_to_month_day(year: u16, doy: u16) -> Result<(u8, u8), TimeSigError> {
    let max_doy = if is_leap_year(year) { 366 } else { 365 };
    if doy == 0 || doy > max_doy {
        return Err(TimeSigError::InvalidDateTime);
    }
    let mut rem = doy;
    for month in 1..=12u8 {
        let dim = days_in_month(year, month) as u16;
        if rem <= dim {
            return Ok((month, rem as u8));
        }
        rem -= dim;
    }
    Err(TimeSigError::InvalidDateTime)
}

/// Convert `(month, day)` in `year` to a 1-based day-of-year.
pub fn month_day_to_doy(year: u16, month: u8, day: u8) -> Result<u16, TimeSigError> {
    validate_date(year, month, day)?;
    let mut doy = 0u16;
    for m in 1..month {
        doy += days_in_month(year, m) as u16;
    }
    Ok(doy + day as u16)
}

/// Validate a Gregorian calendar date.
pub fn validate_date(year: u16, month: u8, day: u8) -> Result<(), TimeSigError> {
    let dim = days_in_month(year, month);
    if dim == 0 || day == 0 || day > dim {
        return Err(TimeSigError::InvalidDateTime);
    }
    Ok(())
}

/// Validate time-of-day (`0..=23`, `0..=59`, `0..=59`).
pub fn validate_time(hour: u8, minute: u8, second: u8) -> Result<(), TimeSigError> {
    if hour > 23 || minute > 59 || second > 59 {
        return Err(TimeSigError::InvalidDateTime);
    }
    Ok(())
}

/// Helper to sum BCD weights over bit indices (returns `Err` if any bit > 1).
pub(crate) fn decode_bcd_weighted(bits: &[u8], indices: &[usize], weights: &[u16]) -> Result<u16, TimeSigError> {
    let mut val = 0u16;
    for (&idx, &w) in indices.iter().zip(weights.iter()) {
        let b = bits[idx];
        if b > 1 {
            return Err(TimeSigError::InvalidBit);
        }
        if b == 1 {
            val += w;
        }
    }
    Ok(val)
}

/// Helper to decode a single BCD digit nibble and reject values `> 9`.
pub(crate) fn decode_bcd_digit(bits: &[u8], indices: &[usize], weights: &[u16]) -> Result<u16, TimeSigError> {
    let val = decode_bcd_weighted(bits, indices, weights)?;
    if val > 9 {
        return Err(TimeSigError::InvalidDateTime);
    }
    Ok(val)
}

/// Return `true` if `bits` contain an even number of ones.
pub(crate) fn is_even_parity(bits: &[u8]) -> Result<bool, TimeSigError> {
    let mut ones = 0u8;
    for &b in bits {
        if b > 1 {
            return Err(TimeSigError::InvalidBit);
        }
        ones ^= b;
    }
    Ok(ones == 0)
}
