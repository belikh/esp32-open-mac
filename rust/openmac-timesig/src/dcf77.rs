//! German DCF77 77.5 kHz AM 59-bit frame decoder with 3 even-parity checks.

use crate::{
    decode_bcd_digit, decode_bcd_weighted, is_even_parity, validate_date, validate_time,
    DecodedTime, TimeSigError,
};

/// Decode a 59-bit DCF77 frame into Central European Time (`CET` or `CEST`).
pub fn decode_dcf77_frame(bits: &[u8; 59]) -> Result<DecodedTime, TimeSigError> {
    if bits.iter().any(|&b| b > 1) {
        return Err(TimeSigError::InvalidBit);
    }
    if bits[0] != 0 {
        return Err(TimeSigError::InvalidMarker);
    }
    if bits[20] != 1 {
        return Err(TimeSigError::InvalidMarker);
    }
    // DST bits 17 (CEST) and 18 (CET) must be complementary.
    if bits[17] == bits[18] {
        return Err(TimeSigError::InvalidStatusBits);
    }
    // Even parity checks: minute (21..=28), hour (29..=35), date (36..=58).
    if !is_even_parity(&bits[21..=28])?
        || !is_even_parity(&bits[29..=35])?
        || !is_even_parity(&bits[36..=58])?
    {
        return Err(TimeSigError::ParityError);
    }

    let min_ones = decode_bcd_digit(bits, &[21, 22, 23, 24], &[1, 2, 4, 8])?;
    let min_tens = decode_bcd_digit(bits, &[25, 26, 27], &[1, 2, 4])?;
    let minute = min_tens * 10 + min_ones;

    let hour_ones = decode_bcd_digit(bits, &[29, 30, 31, 32], &[1, 2, 4, 8])?;
    let hour_tens = decode_bcd_digit(bits, &[33, 34], &[1, 2])?;
    let hour = hour_tens * 10 + hour_ones;

    let day_ones = decode_bcd_digit(bits, &[36, 37, 38, 39], &[1, 2, 4, 8])?;
    let day_tens = decode_bcd_digit(bits, &[40, 41], &[1, 2])?;
    let day = day_tens * 10 + day_ones;

    let dow_raw = decode_bcd_weighted(bits, &[42, 43, 44], &[1, 2, 4])?;

    let month_ones = decode_bcd_digit(bits, &[45, 46, 47, 48], &[1, 2, 4, 8])?;
    let month_tens = decode_bcd_digit(bits, &[49], &[1])?;
    let month = month_tens * 10 + month_ones;

    let year_ones = decode_bcd_digit(bits, &[50, 51, 52, 53], &[1, 2, 4, 8])?;
    let year_tens = decode_bcd_digit(bits, &[54, 55, 56, 57], &[1, 2, 4, 8])?;
    let year_2 = year_tens * 10 + year_ones;

    if !(1..=7).contains(&dow_raw) || year_2 > 99 {
        return Err(TimeSigError::InvalidDateTime);
    }
    let year = 2000 + year_2;
    validate_date(year, month as u8, day as u8)?;
    validate_time(hour as u8, minute as u8, 0)?;

    // Convert ISO weekday (1=Mon..=7=Sun) to 0=Sun..=6=Sat.
    let day_of_week = (dow_raw % 7) as u8;
    let dst = bits[17] == 1;
    let leap_warning = bits[19] == 1;

    Ok(DecodedTime {
        year,
        month: month as u8,
        day: day as u8,
        hour: hour as u8,
        minute: minute as u8,
        second: 0,
        day_of_week: Some(day_of_week),
        dst,
        leap_warning,
        utc_offset_minutes: 60,
    })
}

/// Encode a timestamp into a 59-bit DCF77 frame (for testing/verification).
pub fn encode_dcf77_frame(time: &DecodedTime) -> Result<[u8; 59], TimeSigError> {
    if !(2000..=2099).contains(&time.year) {
        return Err(TimeSigError::InvalidDateTime);
    }
    validate_date(time.year, time.month, time.day)?;
    validate_time(time.hour, time.minute, 0)?;
    let dow_iso = match time.day_of_week.unwrap_or(1) {
        0 => 7,
        d @ 1..=6 => d,
        _ => return Err(TimeSigError::InvalidDateTime),
    };

    let mut bits = [0u8; 59];
    bits[0] = 0;
    bits[17] = if time.dst { 1 } else { 0 };
    bits[18] = if time.dst { 0 } else { 1 };
    bits[19] = if time.leap_warning { 1 } else { 0 };
    bits[20] = 1;

    let set_bcd = |b: &mut [u8; 59], val: u16, idxs: &[usize], ws: &[u16]| {
        let mut rem = val;
        for (&idx, &w) in idxs.iter().zip(ws.iter()).rev() {
            if rem >= w {
                b[idx] = 1;
                rem -= w;
            }
        }
    };
    set_bcd(&mut bits, time.minute as u16, &[21, 22, 23, 24, 25, 26, 27], &[1, 2, 4, 8, 10, 20, 40]);
    bits[28] = bits[21..=27].iter().fold(0u8, |acc, &x| acc ^ x);
    set_bcd(&mut bits, time.hour as u16, &[29, 30, 31, 32, 33, 34], &[1, 2, 4, 8, 10, 20]);
    bits[35] = bits[29..=34].iter().fold(0u8, |acc, &x| acc ^ x);
    set_bcd(&mut bits, time.day as u16, &[36, 37, 38, 39, 40, 41], &[1, 2, 4, 8, 10, 20]);
    set_bcd(&mut bits, dow_iso as u16, &[42, 43, 44], &[1, 2, 4]);
    set_bcd(&mut bits, time.month as u16, &[45, 46, 47, 48, 49], &[1, 2, 4, 8, 10]);
    set_bcd(
        &mut bits,
        time.year - 2000,
        &[50, 51, 52, 53, 54, 55, 56, 57],
        &[1, 2, 4, 8, 10, 20, 40, 80],
    );
    bits[58] = bits[36..=57].iter().fold(0u8, |acc, &x| acc ^ x);
    Ok(bits)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dcf77_round_trip_and_parity_checks() {
        let t = DecodedTime {
            year: 2026,
            month: 12,
            day: 22,
            hour: 19,
            minute: 42,
            second: 0,
            day_of_week: Some(2),
            dst: false,
            leap_warning: false,
            utc_offset_minutes: 60,
        };
        let frame = encode_dcf77_frame(&t).unwrap();
        assert_eq!(decode_dcf77_frame(&frame).unwrap(), t);

        // Flip one bit in each parity-protected section.
        for idx in [21usize, 29, 45] {
            let mut bad = frame;
            bad[idx] ^= 1;
            assert_eq!(decode_dcf77_frame(&bad), Err(TimeSigError::ParityError));
        }
        // Invalid DST pair (both 1).
        let mut bad_dst = frame;
        bad_dst[17] = 1;
        bad_dst[18] = 1;
        assert_eq!(decode_dcf77_frame(&bad_dst), Err(TimeSigError::InvalidStatusBits));
    }

    #[test]
    fn dcf77_rejects_invalid_calendar_date() {
        let mut frame = encode_dcf77_frame(&DecodedTime {
            year: 2025,
            month: 2,
            day: 28,
            hour: 12,
            minute: 0,
            second: 0,
            day_of_week: Some(5),
            dst: false,
            leap_warning: false,
            utc_offset_minutes: 60,
        })
        .unwrap();
        // Force day = 29 (flip bit 36 from 0->1) and fix date parity bit 58.
        frame[36] = 1;
        frame[58] ^= 1;
        assert_eq!(decode_dcf77_frame(&frame), Err(TimeSigError::InvalidDateTime));

        // Force invalid BCD month ones nibble = 12 (bits 47=4, 48=8) and tens=0 -> 12 otherwise.
        let mut bad_bcd = encode_dcf77_frame(&DecodedTime {
            year: 2025,
            month: 4,
            day: 10,
            hour: 12,
            minute: 0,
            second: 0,
            day_of_week: Some(4),
            dst: false,
            leap_warning: false,
            utc_offset_minutes: 60,
        })
        .unwrap();
        bad_bcd[48] = 1; // ones becomes 4+8=12 (invalid BCD)
        bad_bcd[58] ^= 1;
        assert_eq!(decode_dcf77_frame(&bad_bcd), Err(TimeSigError::InvalidDateTime));
    }
}
