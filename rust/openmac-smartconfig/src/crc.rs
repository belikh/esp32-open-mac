//! Clean-room Maxim/Dallas CRC-8 (`0x31` normal / `0x8C` reflected, init `0x00`).
//!
//! Used by ESPTouch v1 and WeChat AirKiss length-encoded pairing protocols.

/// Updates a running Maxim/Dallas CRC-8 state with a single byte.
#[inline]
pub const fn crc8_update_byte(mut crc: u8, byte: u8) -> u8 {
    crc ^= byte;
    let mut i = 0u8;
    while i < 8 {
        if (crc & 0x01) != 0 {
            crc = (crc >> 1) ^ 0x8C;
        } else {
            crc >>= 1;
        }
        i += 1;
    }
    crc
}

/// Updates a running CRC-8 state over a byte slice.
#[inline]
pub fn crc8_update(mut crc: u8, data: &[u8]) -> u8 {
    for &b in data {
        crc = crc8_update_byte(crc, b);
    }
    crc
}

/// Computes the Maxim/Dallas CRC-8 over `data` with initial value `0x00`.
#[inline]
pub fn crc8(data: &[u8]) -> u8 {
    crc8_update(0x00, data)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crc8_known_vectors() {
        // Empty input yields init value 0x00.
        assert_eq!(crc8(&[]), 0x00);
        // Standard Maxim/Dallas CRC-8 check value for "123456789" is 0xA1.
        assert_eq!(crc8(b"123456789"), 0xA1);
        // Incremental update matches single-shot calculation.
        let inc = crc8_update(crc8_update(0x00, b"1234"), b"56789");
        assert_eq!(inc, 0xA1);
    }
}
