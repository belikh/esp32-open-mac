//! UK MSF 60 kHz decoder using A/B bits and the 4 NPL odd-parity checks.

use crate::{
    decode_bcd_digit, decode_bcd_weighted, validate_date, validate_time, DecodedTime, TimeSigError,
};

fn is_odd_parity_with(a_bits: &[u8], parity_bit: u8) -> Result<bool, TimeSigError> {
    if parity_bit > 1 {
        return Err(TimeSigError::InvalidBit);
    }
    let mut ones = parity_bit;
    for &b in a_bits {
        if b > 1 {
            return Err(TimeSigError::InvalidBit);
        }
        ones ^= b;
    }
    Ok(ones == 1)
}

/// Decode a 60-second MSF frame given sampled `A` and `B` bit arrays.
pub fn decode_msf_frame(a_bits: &[u8; 60], b_bits: &[u8; 60]) -> Result<DecodedTime, TimeSigError> {
    if a_bits.iter().any(|&b| b > 1) || b_bits.iter().any(|&b| b > 1) {
        return Err(TimeSigError::InvalidBit);
    }
    // Second 0 minute marker: A=1, B=1.
    if a_bits[0] != 1 || b_bits[0] != 1 {
        return Err(TimeSigError::InvalidMarker);
    }
    // Fixed end-of-frame identifier: A[52] = 0, A[53..=58] = 1, A[59] = 0.
    if a_bits[52] != 0 || a_bits[59] != 0 || a_bits[53..=58].iter().any(|&b| b != 1) {
        return Err(TimeSigError::InvalidMarker);
    }
    // Four odd-parity checks carried in B[54..=57].
    if !is_odd_parity_with(&a_bits[17..=24], b_bits[54])?
        || !is_odd_parity_with(&a_bits[25..=35], b_bits[55])?
        || !is_odd_parity_with(&a_bits[36..=38], b_bits[56])?
        || !is_odd_parity_with(&a_bits[39..=51], b_bits[57])?
    {
        return Err(TimeSigError::ParityError);
    }

    let year_tens = decode_bcd_digit(a_bits, &[17, 18, 19, 20], &[8, 4, 2, 1])?;
    let year_ones = decode_bcd_digit(a_bits, &[21, 22, 23, 24], &[8, 4, 2, 1])?;
    let year_2 = year_tens * 10 + year_ones;

    let month_tens = decode_bcd_digit(a_bits, &[25], &[1])?;
    let month_ones = decode_bcd_digit(a_bits, &[26, 27, 28, 29], &[8, 4, 2, 1])?;
    let month = month_tens * 10 + month_ones;

    let day_tens = decode_bcd_digit(a_bits, &[30, 31], &[2, 1])?;
    let day_ones = decode_bcd_digit(a_bits, &[32, 33, 34, 35], &[8, 4, 2, 1])?;
    let day = day_tens * 10 + day_ones;

    let dow = decode_bcd_weighted(a_bits, &[36, 37, 38], &[4, 2, 1])?;

    let hour_tens = decode_bcd_digit(a_bits, &[39, 40], &[2, 1])?;
    let hour_ones = decode_bcd_digit(a_bits, &[41, 42, 43, 44], &[8, 4, 2, 1])?;
    let hour = hour_tens * 10 + hour_ones;

    let min_tens = decode_bcd_digit(a_bits, &[45, 46, 47], &[4, 2, 1])?;
    let min_ones = decode_bcd_digit(a_bits, &[48, 49, 50, 51], &[8, 4, 2, 1])?;
    let minute = min_tens * 10 + min_ones;

    if year_2 > 99 || dow > 6 {
        return Err(TimeSigError::InvalidDateTime);
    }
    let year = 2000 + year_2;
    validate_date(year, month as u8, day as u8)?;
    validate_time(hour as u8, minute as u8, 0)?;

    Ok(DecodedTime {
        year,
        month: month as u8,
        day: day as u8,
        hour: hour as u8,
        minute: minute as u8,
        second: 0,
        day_of_week: Some(dow as u8),
        dst: b_bits[58] == 1,
        leap_warning: false,
        utc_offset_minutes: 0,
    })
}

/// Encode a timestamp into MSF `(A, B)` 60-bit arrays (for testing/verification).
pub fn encode_msf_frame(time: &DecodedTime) -> Result<([u8; 60], [u8; 60]), TimeSigError> {
    if !(2000..=2099).contains(&time.year) {
        return Err(TimeSigError::InvalidDateTime);
    }
    validate_date(time.year, time.month, time.day)?;
    validate_time(time.hour, time.minute, 0)?;
    let dow = time.day_of_week.unwrap_or(0);
    if dow > 6 {
        return Err(TimeSigError::InvalidDateTime);
    }
    let mut a = [0u8; 60];
    let mut b = [0u8; 60];
    a[0] = 1;
    b[0] = 1;
    for slot in &mut a[53..=58] {
        *slot = 1;
    }
    let set_bcd = |arr: &mut [u8; 60], val: u16, idxs: &[usize], ws: &[u16]| {
        let mut rem = val;
        for (&idx, &w) in idxs.iter().zip(ws.iter()) {
            if rem >= w {
                arr[idx] = 1;
                rem -= w;
            }
        }
    };
    set_bcd(
        &mut a,
        time.year - 2000,
        &[17, 18, 19, 20, 21, 22, 23, 24],
        &[80, 40, 20, 10, 8, 4, 2, 1],
    );
    set_bcd(&mut a, time.month as u16, &[25, 26, 27, 28, 29], &[10, 8, 4, 2, 1]);
    set_bcd(&mut a, time.day as u16, &[30, 31, 32, 33, 34, 35], &[20, 10, 8, 4, 2, 1]);
    set_bcd(&mut a, dow as u16, &[36, 37, 38], &[4, 2, 1]);
    set_bcd(&mut a, time.hour as u16, &[39, 40, 41, 42, 43, 44], &[20, 10, 8, 4, 2, 1]);
    set_bcd(&mut a, time.minute as u16, &[45, 46, 47, 48, 49, 50, 51], &[40, 20, 10, 8, 4, 2, 1]);

    b[54] = 1 ^ a[17..=24].iter().fold(0u8, |acc, &x| acc ^ x);
    b[55] = 1 ^ a[25..=35].iter().fold(0u8, |acc, &x| acc ^ x);
    b[56] = 1 ^ a[36..=38].iter().fold(0u8, |acc, &x| acc ^ x);
    b[57] = 1 ^ a[39..=51].iter().fold(0u8, |acc, &x| acc ^ x);
    b[58] = if time.dst { 1 } else { 0 };
    Ok((a, b))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn msf_round_trip_and_odd_parity_enforcement() {
        let t = DecodedTime {
            year: 2026,
            month: 7,
            day: 4,
            hour: 21,
            minute: 18,
            second: 0,
            day_of_week: Some(6),
            dst: true,
            leap_warning: false,
            utc_offset_minutes: 0,
        };
        let (a, b) = encode_msf_frame(&t).unwrap();
        assert_eq!(decode_msf_frame(&a, &b).unwrap(), t);

        for parity_idx in 54..=57 {
            let mut bad_b = b;
            bad_b[parity_idx] ^= 1;
            assert_eq!(decode_msf_frame(&a, &bad_b), Err(TimeSigError::ParityError));
        }
        let mut bad_marker = a;
        bad_marker[55] = 0;
        assert_eq!(decode_msf_frame(&bad_marker, &b), Err(TimeSigError::InvalidMarker));

        // Invalid BCD month nibble: tens=0, ones=12 (8+4) -> 12 otherwise!
        let t2 = DecodedTime {
            year: 2026,
            month: 4,
            day: 10,
            hour: 12,
            minute: 0,
            second: 0,
            day_of_week: Some(5),
            dst: false,
            leap_warning: false,
            utc_offset_minutes: 0,
        };
        let (mut bad_a, mut bad_b2) = encode_msf_frame(&t2).unwrap();
        bad_a[26] = 1; // +8 -> month ones nibble becomes 12
        bad_b2[55] ^= 1; // keep P2 odd parity valid
        assert_eq!(decode_msf_frame(&bad_a, &bad_b2), Err(TimeSigError::InvalidDateTime));
    }
}
