//! NIST WWVB 60 kHz 60-second frame decoder (AM markers, BPSK 13-bit sync and
//! Hamming(31,26) single-bit error detection/repair).

use crate::{doy_to_month_day, is_leap_year, month_day_to_doy, validate_time, DecodedTime, TimeSigError};

/// Pulse-width symbol decoded from the WWVB AM envelope.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WwvbSymbol {
    /// 200 ms carrier reduction (`0`).
    Zero,
    /// 500 ms carrier reduction (`1`).
    One,
    /// 800 ms carrier reduction (position marker `M`).
    Marker,
}

/// Indices within a 60-second WWVB frame that must carry position markers.
pub const WWVB_MARKER_INDICES: [usize; 7] = [0, 9, 19, 29, 39, 49, 59];
/// Indices within a 60-second WWVB AM frame that are fixed to `Zero`.
pub const WWVB_ZERO_INDICES: [usize; 11] = [4, 10, 11, 14, 20, 21, 24, 34, 35, 44, 54];
/// Enhanced WWVB BPSK 13-bit frame sync pattern (seconds `0..=12`).
pub const WWVB_BPSK_SYNC: [u8; 13] = [0, 0, 1, 1, 1, 0, 1, 1, 0, 1, 0, 0, 0];

fn sym_bit(sym: WwvbSymbol) -> Result<u16, TimeSigError> {
    match sym {
        WwvbSymbol::Zero => Ok(0),
        WwvbSymbol::One => Ok(1),
        WwvbSymbol::Marker => Err(TimeSigError::InvalidMarker),
    }
}

fn decode_weighted_syms(
    syms: &[WwvbSymbol; 60],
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
    syms: &[WwvbSymbol; 60],
    indices: &[usize],
    weights: &[u16],
) -> Result<u16, TimeSigError> {
    let val = decode_weighted_syms(syms, indices, weights)?;
    if val > 9 {
        return Err(TimeSigError::InvalidDateTime);
    }
    Ok(val)
}

/// Decode a complete 60-second WWVB AM frame into UTC calendar time.
pub fn decode_wwvb_am_frame(syms: &[WwvbSymbol; 60]) -> Result<DecodedTime, TimeSigError> {
    for &idx in &WWVB_MARKER_INDICES {
        if syms[idx] != WwvbSymbol::Marker {
            return Err(TimeSigError::InvalidMarker);
        }
    }
    for &idx in &WWVB_ZERO_INDICES {
        if syms[idx] != WwvbSymbol::Zero {
            return Err(TimeSigError::InvalidReservedBit);
        }
    }
    // Reject unexpected markers outside the 7 fixed slots.
    for (idx, &sym) in syms.iter().enumerate() {
        if sym == WwvbSymbol::Marker && !WWVB_MARKER_INDICES.contains(&idx) {
            return Err(TimeSigError::InvalidMarker);
        }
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

    let year_tens = decode_bcd_digit_syms(syms, &[45, 46, 47, 48], &[8, 4, 2, 1])?;
    let year_ones = decode_bcd_digit_syms(syms, &[50, 51, 52, 53], &[8, 4, 2, 1])?;
    let year_2digit = year_tens * 10 + year_ones;

    if minute > 59 || hour > 23 || year_2digit > 99 {
        return Err(TimeSigError::InvalidDateTime);
    }
    let year = 2000 + year_2digit;
    let leap_indicator = sym_bit(syms[55])? == 1;
    if leap_indicator != is_leap_year(year) {
        return Err(TimeSigError::InvalidStatusBits);
    }
    let leap_warning = sym_bit(syms[56])? == 1;
    let dst_bit57 = sym_bit(syms[57])?;
    let dst_bit58 = sym_bit(syms[58])?;
    let dst = dst_bit57 == 1 && dst_bit58 == 1;

    let (month, day) = doy_to_month_day(year, doy)?;
    validate_time(hour as u8, minute as u8, 0)?;

    Ok(DecodedTime {
        year,
        month,
        day,
        hour: hour as u8,
        minute: minute as u8,
        second: 0,
        day_of_week: None,
        dst,
        leap_warning,
        utc_offset_minutes: 0,
    })
}

/// Encode a UTC timestamp into a 60-second WWVB AM symbol frame (for testing/verification).
pub fn encode_wwvb_am_frame(time: &DecodedTime) -> Result<[WwvbSymbol; 60], TimeSigError> {
    if !(2000..=2099).contains(&time.year) {
        return Err(TimeSigError::InvalidDateTime);
    }
    validate_time(time.hour, time.minute, 0)?;
    let doy = month_day_to_doy(time.year, time.month, time.day)?;
    let mut syms = [WwvbSymbol::Zero; 60];
    for &idx in &WWVB_MARKER_INDICES {
        syms[idx] = WwvbSymbol::Marker;
    }
    let set_weighted = |s: &mut [WwvbSymbol; 60], val: u16, idxs: &[usize], ws: &[u16]| {
        let mut rem = val;
        for (&idx, &w) in idxs.iter().zip(ws.iter()) {
            if rem >= w {
                s[idx] = WwvbSymbol::One;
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
        &[45, 46, 47, 48, 50, 51, 52, 53],
        &[80, 40, 20, 10, 8, 4, 2, 1],
    );
    syms[55] = if is_leap_year(time.year) {
        WwvbSymbol::One
    } else {
        WwvbSymbol::Zero
    };
    syms[56] = if time.leap_warning {
        WwvbSymbol::One
    } else {
        WwvbSymbol::Zero
    };
    if time.dst {
        syms[57] = WwvbSymbol::One;
        syms[58] = WwvbSymbol::One;
    }
    Ok(syms)
}

/// Locate the 13-bit WWVB BPSK sync pattern in a bit stream.
/// Returns `Some((offset, inverted))` on exact match (normal or 180-degree inverted).
pub fn find_wwvb_bpsk_sync(bits: &[u8]) -> Option<(usize, bool)> {
    if bits.len() < WWVB_BPSK_SYNC.len() {
        return None;
    }
    for start in 0..=bits.len() - WWVB_BPSK_SYNC.len() {
        let slice = &bits[start..start + WWVB_BPSK_SYNC.len()];
        if slice.iter().any(|&b| b > 1) {
            continue;
        }
        let normal = slice
            .iter()
            .zip(WWVB_BPSK_SYNC.iter())
            .all(|(&a, &b)| a == b);
        if normal {
            return Some((start, false));
        }
        let inverted = slice
            .iter()
            .zip(WWVB_BPSK_SYNC.iter())
            .all(|(&a, &b)| a == (b ^ 1));
        if inverted {
            return Some((start, true));
        }
    }
    None
}

/// Encode 26 data bits (LSB-aligned in `data26`) into a 31-bit Hamming(31,26) codeword
/// with even parity bits at 1-based positions `1, 2, 4, 8, 16`.
pub fn hamming_31_26_encode(data26: u32) -> Result<u32, TimeSigError> {
    if data26 >= (1 << 26) {
        return Err(TimeSigError::EccError);
    }
    let mut cw = 0u32;
    let mut d_idx = 0u32;
    for pos in 1..=31u32 {
        if pos.is_power_of_two() {
            continue;
        }
        let bit = (data26 >> d_idx) & 1;
        if bit != 0 {
            cw |= 1 << (pos - 1);
        }
        d_idx += 1;
    }
    for p in 0..5u32 {
        let mask_bit = 1u32 << p;
        let mut parity = 0u32;
        for pos in 1..=31u32 {
            if (pos & mask_bit) != 0 && (cw & (1 << (pos - 1))) != 0 {
                parity ^= 1;
            }
        }
        if parity != 0 {
            cw |= 1 << (mask_bit - 1);
        }
    }
    Ok(cw)
}

/// Check and single-bit-repair a 31-bit Hamming(31,26) codeword.
/// Returns `(data26, repaired)` where `repaired` is `true` if one bit was flipped.
pub fn hamming_31_26_check_repair(codeword31: u32) -> Result<(u32, bool), TimeSigError> {
    if codeword31 >= (1 << 31) {
        return Err(TimeSigError::EccError);
    }
    let mut syndrome = 0u32;
    for p in 0..5u32 {
        let mask_bit = 1u32 << p;
        let mut parity = 0u32;
        for pos in 1..=31u32 {
            if (pos & mask_bit) != 0 && (codeword31 & (1 << (pos - 1))) != 0 {
                parity ^= 1;
            }
        }
        if parity != 0 {
            syndrome |= mask_bit;
        }
    }
    let mut cw = codeword31;
    let repaired = if syndrome != 0 {
        cw ^= 1 << (syndrome - 1);
        true
    } else {
        false
    };
    let mut data = 0u32;
    let mut d_idx = 0u32;
    for pos in 1..=31u32 {
        if pos.is_power_of_two() {
            continue;
        }
        if (cw & (1 << (pos - 1))) != 0 {
            data |= 1 << d_idx;
        }
        d_idx += 1;
    }
    Ok((data, repaired))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wwvb_am_round_trip_leap_year() {
        let t = DecodedTime {
            year: 2024,
            month: 2,
            day: 29,
            hour: 14,
            minute: 37,
            second: 0,
            day_of_week: None,
            dst: true,
            leap_warning: false,
            utc_offset_minutes: 0,
        };
        let frame = encode_wwvb_am_frame(&t).unwrap();
        assert_eq!(decode_wwvb_am_frame(&frame).unwrap(), t);
    }

    #[test]
    fn wwvb_rejects_bad_marker_reserved_and_leap_mismatch() {
        let t = DecodedTime {
            year: 2025,
            month: 6,
            day: 15,
            hour: 8,
            minute: 5,
            second: 0,
            day_of_week: None,
            dst: false,
            leap_warning: false,
            utc_offset_minutes: 0,
        };
        let mut frame = encode_wwvb_am_frame(&t).unwrap();
        frame[9] = WwvbSymbol::Zero;
        assert_eq!(decode_wwvb_am_frame(&frame), Err(TimeSigError::InvalidMarker));

        let mut frame2 = encode_wwvb_am_frame(&t).unwrap();
        frame2[4] = WwvbSymbol::One;
        assert_eq!(decode_wwvb_am_frame(&frame2), Err(TimeSigError::InvalidReservedBit));

        let mut frame3 = encode_wwvb_am_frame(&t).unwrap();
        frame3[55] = WwvbSymbol::One; // 2025 is not a leap year
        assert_eq!(decode_wwvb_am_frame(&frame3), Err(TimeSigError::InvalidStatusBits));

        // Invalid BCD nibble: minute tens=2, ones=15 (8+4+2+1) -> 35 otherwise!
        let mut bad_bcd = encode_wwvb_am_frame(&t).unwrap();
        for idx in [1, 3, 5, 6, 7, 8] {
            bad_bcd[idx] = WwvbSymbol::Zero;
        }
        bad_bcd[2] = WwvbSymbol::One; // tens = 2
        for idx in [5, 6, 7, 8] {
            bad_bcd[idx] = WwvbSymbol::One; // ones = 15 (invalid BCD)
        }
        assert_eq!(decode_wwvb_am_frame(&bad_bcd), Err(TimeSigError::InvalidDateTime));
    }

    #[test]
    fn wwvb_bpsk_sync_normal_and_inverted() {
        let mut stream = [1u8; 24];
        stream[5..18].copy_from_slice(&WWVB_BPSK_SYNC);
        assert_eq!(find_wwvb_bpsk_sync(&stream), Some((5, false)));

        let mut inv = [0u8; 24];
        for (i, &b) in WWVB_BPSK_SYNC.iter().enumerate() {
            inv[3 + i] = b ^ 1;
        }
        assert_eq!(find_wwvb_bpsk_sync(&inv), Some((3, true)));
    }

    #[test]
    fn hamming_31_26_repairs_every_single_bit_flip() {
        let data = 0x02AB_CD15;
        let cw = hamming_31_26_encode(data).unwrap();
        assert_eq!(hamming_31_26_check_repair(cw).unwrap(), (data, false));
        for bit in 0..31u32 {
            let corrupted = cw ^ (1 << bit);
            assert_eq!(hamming_31_26_check_repair(corrupted).unwrap(), (data, true));
        }
        assert_eq!(hamming_31_26_encode(1 << 26), Err(TimeSigError::EccError));
        assert_eq!(hamming_31_26_check_repair(1 << 31), Err(TimeSigError::EccError));
    }
}
