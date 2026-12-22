//! Japanese JJY 40/60 kHz frame decoder (markers, minute, hour, DOY, year,
//! weekday and PA1/PA2 even parity).

use crate::{doy_to_month_day, month_day_to_doy, validate_time, DecodedTime, TimeSigError};

/// Carrier frequency variant of the JJY transmitter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JjyFrequency {
    /// Ohtakadoya-yama (`40 kHz`).
    Khz40,
    /// Hagane-yama (`60 kHz`).
    Khz60,
}

/// Pulse-width symbol decoded from the JJY AM envelope.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JjySymbol {
    /// 800 ms carrier-on pulse (`0`).
    Zero,
    /// 500 ms carrier-on pulse (`1`).
    One,
    /// 200 ms carrier-on pulse (position marker `P0..P5` / `M`).
    Marker,
}

/// Fixed marker positions in a 60-second JJY frame.
pub const JJY_MARKER_INDICES: [usize; 7] = [0, 9, 19, 29, 39, 49, 59];
/// Fixed zero positions in a 60-second JJY frame.
pub const JJY_ZERO_INDICES: [usize; 13] = [4, 10, 11, 14, 20, 21, 24, 34, 35, 55, 56, 57, 58];

fn sym_bit(sym: JjySymbol) -> Result<u8, TimeSigError> {
    match sym {
        JjySymbol::Zero => Ok(0),
        JjySymbol::One => Ok(1),
        JjySymbol::Marker => Err(TimeSigError::InvalidMarker),
    }
}

fn decode_weighted_syms(
    syms: &[JjySymbol; 60],
    indices: &[usize],
    weights: &[u16],
) -> Result<u16, TimeSigError> {
    let mut sum = 0u16;
    for (&idx, &w) in indices.iter().zip(weights.iter()) {
        if sym_bit(syms[idx])? == 1 {
            sum += w;
        }
    }
    Ok(sum)
}

fn decode_bcd_digit_syms(
    syms: &[JjySymbol; 60],
    indices: &[usize],
    weights: &[u16],
) -> Result<u16, TimeSigError> {
    let val = decode_weighted_syms(syms, indices, weights)?;
    if val > 9 {
        return Err(TimeSigError::InvalidDateTime);
    }
    Ok(val)
}

/// Decode a complete 60-second JJY frame into Japan Standard Time (`UTC+9`).
pub fn decode_jjy_frame(syms: &[JjySymbol; 60]) -> Result<DecodedTime, TimeSigError> {
    for &idx in &JJY_MARKER_INDICES {
        if syms[idx] != JjySymbol::Marker {
            return Err(TimeSigError::InvalidMarker);
        }
    }
    for &idx in &JJY_ZERO_INDICES {
        if syms[idx] != JjySymbol::Zero {
            return Err(TimeSigError::InvalidReservedBit);
        }
    }
    for (idx, &sym) in syms.iter().enumerate() {
        if sym == JjySymbol::Marker && !JJY_MARKER_INDICES.contains(&idx) {
            return Err(TimeSigError::InvalidMarker);
        }
    }

    // PA1 (index 36): even parity over hour bits (12,13,15,16,17,18).
    let mut pa1 = sym_bit(syms[36])?;
    for &idx in &[12usize, 13, 15, 16, 17, 18] {
        pa1 ^= sym_bit(syms[idx])?;
    }
    // PA2 (index 37): even parity over minute bits (1,2,3,5,6,7,8).
    let mut pa2 = sym_bit(syms[37])?;
    for &idx in &[1usize, 2, 3, 5, 6, 7, 8] {
        pa2 ^= sym_bit(syms[idx])?;
    }
    if pa1 != 0 || pa2 != 0 {
        return Err(TimeSigError::ParityError);
    }

    let min_tens = decode_bcd_digit_syms(syms, &[1, 2, 3], &[4, 2, 1])?;
    let min_ones = decode_bcd_digit_syms(syms, &[5, 6, 7, 8], &[8, 4, 2, 1])?;
    let minute = min_tens * 10 + min_ones;

    let hour_tens = decode_bcd_digit_syms(syms, &[12, 13], &[2, 1])?;
    let hour_ones = decode_bcd_digit_syms(syms, &[15, 16, 17, 18], &[8, 4, 2, 1])?;
    let hour = hour_tens * 10 + hour_ones;

    let doy_hundreds = decode_bcd_digit_syms(syms, &[22, 23], &[2, 1])?;
    let doy_tens = decode_bcd_digit_syms(syms, &[25, 26, 27, 28], &[8, 4, 2, 1])?;
    let doy_ones = decode_bcd_digit_syms(syms, &[30, 31, 32, 33], &[8, 4, 2, 1])?;
    let doy = doy_hundreds * 100 + doy_tens * 10 + doy_ones;

    let year_tens = decode_bcd_digit_syms(syms, &[41, 42, 43, 44], &[8, 4, 2, 1])?;
    let year_ones = decode_bcd_digit_syms(syms, &[45, 46, 47, 48], &[8, 4, 2, 1])?;
    let year_2 = year_tens * 10 + year_ones;

    let dow = decode_weighted_syms(syms, &[50, 51, 52], &[4, 2, 1])?;

    if year_2 > 99 || dow > 6 {
        return Err(TimeSigError::InvalidDateTime);
    }
    let year = 2000 + year_2;
    let (month, day) = doy_to_month_day(year, doy)?;
    validate_time(hour as u8, minute as u8, 0)?;

    Ok(DecodedTime {
        year,
        month,
        day,
        hour: hour as u8,
        minute: minute as u8,
        second: 0,
        day_of_week: Some(dow as u8),
        dst: sym_bit(syms[40])? == 1,
        leap_warning: sym_bit(syms[53])? == 1,
        utc_offset_minutes: 540,
    })
}

/// Encode a JST timestamp into a 60-second JJY symbol frame (for testing/verification).
pub fn encode_jjy_frame(time: &DecodedTime) -> Result<[JjySymbol; 60], TimeSigError> {
    if !(2000..=2099).contains(&time.year) {
        return Err(TimeSigError::InvalidDateTime);
    }
    validate_time(time.hour, time.minute, 0)?;
    let doy = month_day_to_doy(time.year, time.month, time.day)?;
    let dow = time.day_of_week.unwrap_or(0);
    if dow > 6 {
        return Err(TimeSigError::InvalidDateTime);
    }

    let mut syms = [JjySymbol::Zero; 60];
    for &idx in &JJY_MARKER_INDICES {
        syms[idx] = JjySymbol::Marker;
    }
    let set_weighted = |s: &mut [JjySymbol; 60], val: u16, idxs: &[usize], ws: &[u16]| {
        let mut rem = val;
        for (&idx, &w) in idxs.iter().zip(ws.iter()) {
            if rem >= w {
                s[idx] = JjySymbol::One;
                rem -= w;
            }
        }
    };
    set_weighted(&mut syms, time.minute as u16, &[1, 2, 3, 5, 6, 7, 8], &[40, 20, 10, 8, 4, 2, 1]);
    set_weighted(&mut syms, time.hour as u16, &[12, 13, 15, 16, 17, 18], &[20, 10, 8, 4, 2, 1]);
    set_weighted(
        &mut syms,
        doy,
        &[22, 23, 25, 26, 27, 28, 30, 31, 32, 33],
        &[200, 100, 80, 40, 20, 10, 8, 4, 2, 1],
    );
    set_weighted(
        &mut syms,
        time.year - 2000,
        &[41, 42, 43, 44, 45, 46, 47, 48],
        &[80, 40, 20, 10, 8, 4, 2, 1],
    );
    set_weighted(&mut syms, dow as u16, &[50, 51, 52], &[4, 2, 1]);

    let mut pa1 = 0u8;
    for &idx in &[12usize, 13, 15, 16, 17, 18] {
        pa1 ^= sym_bit(syms[idx])?;
    }
    syms[36] = if pa1 == 1 { JjySymbol::One } else { JjySymbol::Zero };
    let mut pa2 = 0u8;
    for &idx in &[1usize, 2, 3, 5, 6, 7, 8] {
        pa2 ^= sym_bit(syms[idx])?;
    }
    syms[37] = if pa2 == 1 { JjySymbol::One } else { JjySymbol::Zero };
    syms[40] = if time.dst { JjySymbol::One } else { JjySymbol::Zero };
    syms[53] = if time.leap_warning { JjySymbol::One } else { JjySymbol::Zero };
    Ok(syms)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn jjy_round_trip_and_parity_rejection() {
        let t = DecodedTime {
            year: 2026,
            month: 3,
            day: 31,
            hour: 9,
            minute: 45,
            second: 0,
            day_of_week: Some(2),
            dst: false,
            leap_warning: false,
            utc_offset_minutes: 540,
        };
        let frame = encode_jjy_frame(&t).unwrap();
        assert_eq!(decode_jjy_frame(&frame).unwrap(), t);

        let mut bad_pa1 = frame;
        bad_pa1[36] = if bad_pa1[36] == JjySymbol::One {
            JjySymbol::Zero
        } else {
            JjySymbol::One
        };
        assert_eq!(decode_jjy_frame(&bad_pa1), Err(TimeSigError::ParityError));

        let mut bad_pa2 = frame;
        bad_pa2[37] = if bad_pa2[37] == JjySymbol::One {
            JjySymbol::Zero
        } else {
            JjySymbol::One
        };
        assert_eq!(decode_jjy_frame(&bad_pa2), Err(TimeSigError::ParityError));

        let mut bad_res = frame;
        bad_res[55] = JjySymbol::One;
        assert_eq!(decode_jjy_frame(&bad_res), Err(TimeSigError::InvalidReservedBit));

        // Invalid BCD minute nibble: tens=2, ones=15 -> 35 otherwise!
        let mut bad_bcd = encode_jjy_frame(&t).unwrap();
        for idx in [1, 3, 5, 6, 7, 8] {
            bad_bcd[idx] = JjySymbol::Zero;
        }
        bad_bcd[2] = JjySymbol::One; // tens = 2
        for idx in [5, 6, 7, 8] {
            bad_bcd[idx] = JjySymbol::One; // ones = 15 (invalid BCD)
        }
        // Set PA2 even parity over [1,2,3,5,6,7,8] (5 ones -> PA2 = 1).
        bad_bcd[37] = JjySymbol::One;
        assert_eq!(decode_jjy_frame(&bad_bcd), Err(TimeSigError::InvalidDateTime));
    }
}
