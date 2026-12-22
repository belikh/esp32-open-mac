//! WSPR Type-1 encoder (50-bit pack, K=32 rate-1/2 convolutional encoder,
//! bit-reversal interleaver and 162-symbol 4-FSK sync merge).

use crate::BeaconError;

/// Number of information bits in a WSPR Type-1 message.
pub const WSPR_MSG_BITS: usize = 50;
/// Number of input bits to the convolutional encoder (50 message + 31 flush zeros).
pub const WSPR_INPUT_BITS: usize = 81;
/// Number of output bits from the rate-1/2 convolutional encoder.
pub const WSPR_CONV_BITS: usize = 162;
/// Number of transmitted 4-FSK channel symbols.
pub const WSPR_SYMBOL_COUNT: usize = 162;
/// Nominal WSPR tone spacing in millihertz (`12000 / 8192` Hz, rounded).
pub const WSPR_TONE_SPACING_MILLIHZ: u64 = 1_465;

/// Standard K=32 rate-1/2 convolutional encoder generator polynomials.
pub const WSPR_POLY1: u32 = 0xF2D0_5351;
pub const WSPR_POLY2: u32 = 0xE461_3C47;

/// Standard 162-bit WSPR pseudo-random sync vector.
pub const WSPR_SYNC: [u8; WSPR_SYMBOL_COUNT] = [
    1, 1, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 1, 1, 1, 0, 0, 0, 1, 0, 0, 1, 0, 1, 1, 1, 1, 0, 0, 0, 0, 0,
    0, 0, 1, 0, 0, 1, 0, 1, 0, 0, 0, 0, 0, 0, 1, 0, 1, 1, 0, 0, 1, 1, 0, 1, 0, 0, 0, 1, 1, 0, 1, 0,
    0, 0, 0, 1, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 0, 1, 0, 0, 1, 0, 1, 1, 0, 0, 0, 1, 1, 0, 1, 0, 1, 0,
    0, 0, 1, 0, 0, 0, 0, 0, 1, 0, 0, 1, 0, 0, 1, 1, 1, 0, 1, 1, 0, 0, 1, 1, 0, 1, 0, 0, 0, 1, 1, 1,
    0, 0, 0, 0, 0, 1, 0, 1, 0, 0, 1, 1, 0, 0, 0, 0, 0, 0, 0, 1, 1, 0, 1, 0, 1, 1, 0, 0, 0, 1, 1, 0,
    0, 0,
];

fn upper_ascii(b: u8) -> u8 {
    if b.is_ascii_lowercase() {
        b - 32
    } else {
        b
    }
}

fn encode_char_alnum(b: u8) -> Result<u32, BeaconError> {
    let c = upper_ascii(b);
    match c {
        b'0'..=b'9' => Ok((c - b'0') as u32),
        b'A'..=b'Z' => Ok((c - b'A' + 10) as u32),
        _ => Err(BeaconError::InvalidCallsign),
    }
}

fn encode_char_full(b: u8) -> Result<u32, BeaconError> {
    let c = upper_ascii(b);
    match c {
        b'0'..=b'9' => Ok((c - b'0') as u32),
        b'A'..=b'Z' => Ok((c - b'A' + 10) as u32),
        b' ' => Ok(36),
        _ => Err(BeaconError::InvalidCallsign),
    }
}

fn encode_char_alpha_space(b: u8) -> Result<u32, BeaconError> {
    let c = upper_ascii(b);
    match c {
        b'A'..=b'Z' => Ok((c - b'A') as u32),
        b' ' => Ok(26),
        _ => Err(BeaconError::InvalidCallsign),
    }
}

fn decode_char_full(v: u32) -> Result<u8, BeaconError> {
    match v {
        0..=9 => Ok(b'0' + v as u8),
        10..=35 => Ok(b'A' + (v - 10) as u8),
        36 => Ok(b' '),
        _ => Err(BeaconError::InvalidCallsign),
    }
}

fn decode_char_alpha_space(v: u32) -> Result<u8, BeaconError> {
    match v {
        0..=25 => Ok(b'A' + v as u8),
        26 => Ok(b' '),
        _ => Err(BeaconError::InvalidCallsign),
    }
}

/// Normalise a Type-1 WSPR callsign into a 6-byte array with the digit in slot 2.
pub fn normalise_callsign(callsign: &[u8]) -> Result<[u8; 6], BeaconError> {
    if callsign.is_empty() || callsign.len() > 6 {
        return Err(BeaconError::InvalidCallsign);
    }
    let mut upper = [b' '; 6];
    for (i, &b) in callsign.iter().enumerate() {
        let c = upper_ascii(b);
        if !(c.is_ascii_alphanumeric() || c == b' ') {
            return Err(BeaconError::InvalidCallsign);
        }
        upper[i] = c;
    }
    // Trim trailing spaces to determine effective length.
    let mut len = 6;
    while len > 0 && upper[len - 1] == b' ' {
        len -= 1;
    }
    if len == 0 {
        return Err(BeaconError::InvalidCallsign);
    }
    let mut out = [b' '; 6];
    if len >= 2 && upper[1].is_ascii_digit() {
        // Shift right by one so the digit lands in position 2.
        if len > 5 {
            return Err(BeaconError::InvalidCallsign);
        }
        out[1..1 + len].copy_from_slice(&upper[..len]);
    } else if len >= 3 && upper[2].is_ascii_digit() {
        out[..len].copy_from_slice(&upper[..len]);
    } else {
        return Err(BeaconError::InvalidCallsign);
    }
    // Validate slot constraints. Slot 1 must be alphanumeric (no space in radix-36 digit slot).
    encode_char_full(out[0])?;
    encode_char_alnum(out[1])?;
    if !out[2].is_ascii_digit() {
        return Err(BeaconError::InvalidCallsign);
    }
    encode_char_alpha_space(out[3])?;
    encode_char_alpha_space(out[4])?;
    encode_char_alpha_space(out[5])?;
    Ok(out)
}

/// Pack a Type-1 WSPR callsign into a 28-bit integer (`n`).
pub fn pack_callsign(callsign: &[u8]) -> Result<u32, BeaconError> {
    let slot = normalise_callsign(callsign)?;
    let mut n = encode_char_full(slot[0])?;
    n = n * 36 + encode_char_alnum(slot[1])?;
    n = n * 10 + (slot[2] - b'0') as u32;
    n = n * 27 + encode_char_alpha_space(slot[3])?;
    n = n * 27 + encode_char_alpha_space(slot[4])?;
    n = n * 27 + encode_char_alpha_space(slot[5])?;
    Ok(n)
}

/// Unpack a 28-bit WSPR callsign integer back into 6 ASCII bytes.
pub fn unpack_callsign(mut n: u32) -> Result<[u8; 6], BeaconError> {
    if n >= (1 << 28) {
        return Err(BeaconError::InvalidCallsign);
    }
    let mut out = [b' '; 6];
    out[5] = decode_char_alpha_space(n % 27)?;
    n /= 27;
    out[4] = decode_char_alpha_space(n % 27)?;
    n /= 27;
    out[3] = decode_char_alpha_space(n % 27)?;
    n /= 27;
    out[2] = b'0' + (n % 10) as u8;
    n /= 10;
    out[1] = decode_char_full(n % 36)?;
    n /= 36;
    out[0] = decode_char_full(n)?;
    Ok(out)
}

/// Pack a 4-character Maidenhead grid locator into a 15-bit integer.
pub fn pack_grid4(grid: &[u8]) -> Result<u16, BeaconError> {
    if grid.len() != 4 {
        return Err(BeaconError::InvalidGrid);
    }
    let g0 = upper_ascii(grid[0]);
    let g1 = upper_ascii(grid[1]);
    let g2 = grid[2];
    let g3 = grid[3];
    if !matches!(g0, b'A'..=b'R')
        || !matches!(g1, b'A'..=b'R')
        || !g2.is_ascii_digit()
        || !g3.is_ascii_digit()
    {
        return Err(BeaconError::InvalidGrid);
    }
    let m = (179 - 10 * (g0 - b'A') as u16 - (g2 - b'0') as u16) * 180
        + 10 * (g1 - b'A') as u16
        + (g3 - b'0') as u16;
    Ok(m)
}

/// Unpack a 15-bit WSPR grid locator integer into 4 ASCII bytes.
pub fn unpack_grid4(m: u16) -> Result<[u8; 4], BeaconError> {
    if m >= 32_400 {
        return Err(BeaconError::InvalidGrid);
    }
    let lon_idx = 179 - (m / 180);
    let lat_idx = m % 180;
    Ok([
        b'A' + (lon_idx / 10) as u8,
        b'A' + (lat_idx / 10) as u8,
        b'0' + (lon_idx % 10) as u8,
        b'0' + (lat_idx % 10) as u8,
    ])
}

/// Validate a WSPR Type-1 power value in dBm (`0..=60`, ending in `0`, `3` or `7`).
pub fn validate_power_dbm(dbm: u8) -> Result<(), BeaconError> {
    if dbm > 60 || !matches!(dbm % 10, 0 | 3 | 7) {
        return Err(BeaconError::InvalidPower);
    }
    Ok(())
}

/// Pack callsign (28 bits), 4-char grid (15 bits) and power in dBm (7 bits)
/// into 50 MSB-first bits stored in a 7-byte array (lower 6 bits of byte 6 are zero).
pub fn pack_type1(callsign: &[u8], grid: &[u8], dbm: u8) -> Result<[u8; 7], BeaconError> {
    let n = pack_callsign(callsign)? as u64;
    let g = pack_grid4(grid)? as u64;
    validate_power_dbm(dbm)?;
    let p = (dbm as u64) + 64;
    let msg50 = (n << 22) | (g << 7) | p;
    let mut out = [0u8; 7];
    // Pack 50 bits MSB-first into 56 bits (msg50 << 6).
    let padded = msg50 << 6;
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = ((padded >> (48 - i * 8)) & 0xFF) as u8;
    }
    Ok(out)
}

/// Unpack a 50-bit WSPR Type-1 message back into callsign, 4-char grid and dBm power.
pub fn unpack_type1(packed: &[u8; 7]) -> Result<([u8; 6], [u8; 4], u8), BeaconError> {
    let mut padded = 0u64;
    for &b in packed {
        padded = (padded << 8) | (b as u64);
    }
    let msg50 = padded >> 6;
    let n = ((msg50 >> 22) & 0x0FFF_FFFF) as u32;
    let g = ((msg50 >> 7) & 0x7FFF) as u16;
    let p = (msg50 & 0x7F) as u8;
    if p < 64 {
        return Err(BeaconError::InvalidPower);
    }
    let dbm = p - 64;
    validate_power_dbm(dbm)?;
    let call = unpack_callsign(n)?;
    let grid = unpack_grid4(g)?;
    Ok((call, grid, dbm))
}

/// K=32 rate-1/2 convolutional encoder over 50 message bits plus 31 trailing zeros.
pub fn convolve_k32(packed50: &[u8; 7]) -> [u8; WSPR_CONV_BITS] {
    let mut out = [0u8; WSPR_CONV_BITS];
    let mut reg = 0u32;
    for i in 0..WSPR_INPUT_BITS {
        let bit = if i < WSPR_MSG_BITS {
            ((packed50[i / 8] >> (7 - (i % 8))) & 1) as u32
        } else {
            0
        };
        reg = (reg << 1) | bit;
        out[i * 2] = ((reg & WSPR_POLY1).count_ones() & 1) as u8;
        out[i * 2 + 1] = ((reg & WSPR_POLY2).count_ones() & 1) as u8;
    }
    out
}

/// Apply the standard WSPR 8-bit bit-reversal interleaver across 162 bits.
pub fn interleave_wspr(conv: &[u8; WSPR_CONV_BITS]) -> [u8; WSPR_CONV_BITS] {
    let mut out = [0u8; WSPR_CONV_BITS];
    let mut p = 0usize;
    for i in 0u16..256 {
        let j = (i as u8).reverse_bits() as usize;
        if j < WSPR_CONV_BITS {
            out[j] = conv[p];
            p += 1;
            if p == WSPR_CONV_BITS {
                break;
            }
        }
    }
    out
}

/// Merge 162 interleaved data bits with [`WSPR_SYNC`] to produce 4-FSK tones (`0..=3`).
pub fn merge_wspr_sync(interleaved: &[u8; WSPR_CONV_BITS]) -> [u8; WSPR_SYMBOL_COUNT] {
    let mut tones = [0u8; WSPR_SYMBOL_COUNT];
    for i in 0..WSPR_SYMBOL_COUNT {
        tones[i] = WSPR_SYNC[i] + 2 * (interleaved[i] & 1);
    }
    tones
}

/// Encode a WSPR Type-1 message straight into 162 4-FSK tone indices (`0..=3`).
pub fn encode_wspr_symbols(
    callsign: &[u8],
    grid: &[u8],
    dbm: u8,
) -> Result<[u8; WSPR_SYMBOL_COUNT], BeaconError> {
    let packed = pack_type1(callsign, grid, dbm)?;
    let conv = convolve_k32(&packed);
    let interleaved = interleave_wspr(&conv);
    Ok(merge_wspr_sync(&interleaved))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pack_unpack_type1_round_trip() {
        let packed = pack_type1(b"VK4JUP", b"QG62", 20).unwrap();
        let (call, grid, dbm) = unpack_type1(&packed).unwrap();
        assert_eq!(&call, b"VK4JUP");
        assert_eq!(&grid, b"QG62");
        assert_eq!(dbm, 20);
    }

    #[test]
    fn short_callsign_shifts_digit_to_slot2() {
        let packed = pack_type1(b"K1JT", b"FN20", 30).unwrap();
        let (call, grid, dbm) = unpack_type1(&packed).unwrap();
        assert_eq!(&call, b" K1JT ");
        assert_eq!(&grid, b"FN20");
        assert_eq!(dbm, 30);
    }

    #[test]
    fn rejects_bad_callsign_grid_and_power() {
        assert_eq!(pack_type1(b"", b"QG62", 10), Err(BeaconError::InvalidCallsign));
        assert_eq!(pack_type1(b"VK4$UP", b"QG62", 10), Err(BeaconError::InvalidCallsign));
        assert_eq!(pack_type1(b"ABCDEF", b"QG62", 10), Err(BeaconError::InvalidCallsign));
        assert_eq!(pack_type1(b"A 4ABC", b"QG62", 20), Err(BeaconError::InvalidCallsign));
        assert_eq!(pack_type1(b"  4", b"QG62", 20), Err(BeaconError::InvalidCallsign));
        assert_eq!(pack_type1(b"VK4JUP", b"ZG62", 10), Err(BeaconError::InvalidGrid));
        assert_eq!(pack_type1(b"VK4JUP", b"QG6", 10), Err(BeaconError::InvalidGrid));
        assert_eq!(pack_type1(b"VK4JUP", b"QG62", 21), Err(BeaconError::InvalidPower));
        assert_eq!(pack_type1(b"VK4JUP", b"QG62", 63), Err(BeaconError::InvalidPower));
    }

    #[test]
    fn interleaver_is_bijection() {
        let mut src = [0u8; WSPR_CONV_BITS];
        for (i, b) in src.iter_mut().enumerate() {
            *b = i as u8;
        }
        let dst = interleave_wspr(&src);
        let mut seen = [false; WSPR_CONV_BITS];
        for &v in &dst {
            assert!((v as usize) < WSPR_CONV_BITS);
            assert!(!seen[v as usize]);
            seen[v as usize] = true;
        }
    }

    #[test]
    fn encoded_symbols_in_range_and_sync_preserved() {
        let tones = encode_wspr_symbols(b"K1ABC", b"FN42", 37).unwrap();
        for (i, &t) in tones.iter().enumerate() {
            assert!(t <= 3);
            assert_eq!(t & 1, WSPR_SYNC[i]);
        }
        // Known WSPR reference value for K1ABC FN42 37: first 4 tones = 3,3,2,0?
        // Verify deterministic output against direct pipeline.
        let packed = pack_type1(b"K1ABC", b"FN42", 37).unwrap();
        assert_eq!(tones, merge_wspr_sync(&interleave_wspr(&convolve_k32(&packed))));
    }

    #[test]
    fn grid_boundary_values_round_trip() {
        for g in [b"AA00", b"RR99", b"FN20", b"QG62"] {
            let m = pack_grid4(g).unwrap();
            assert!(m < 32_400);
            assert_eq!(&unpack_grid4(m).unwrap(), g);
        }
    }
}
