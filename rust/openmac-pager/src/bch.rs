//! BCH(31,21) with overall even parity, as used by POCSAG and FLEX codewords.
//!
//! Word layout: bits `[31:11]` data, `[10:1]` check, bit `0` even parity over
//! the other 31 bits. Generator polynomial `x^10+x^9+x^8+x^6+x^5+x^3+1`
//! (`0x769`).

use crate::PagerError;

const GENERATOR: u32 = 0x769;

/// Remainder of `data21 * x^10` modulo the generator polynomial.
#[inline]
fn check_bits(data21: u32) -> u32 {
    let mut v = (data21 & 0x1F_FFFF) << 10;
    let mut i = 30;
    while i >= 10 {
        if v & (1 << i) != 0 {
            v ^= GENERATOR << (i - 10);
        }
        i -= 1;
    }
    v & 0x3FF
}

#[inline]
fn parity(x: u32) -> u32 {
    x.count_ones() & 1
}

/// Encode 21 data bits into a 32-bit codeword.
pub fn pocsag_encode_codeword(data21: u32) -> u32 {
    let d = data21 & 0x1F_FFFF;
    let w31 = (d << 10) | check_bits(d);
    (w31 << 1) | parity(w31)
}

/// `true` when `word` is a valid codeword (zero syndrome, even parity).
#[inline]
pub fn is_valid_codeword(word: u32) -> bool {
    check_bits(word >> 11) == (word >> 1) & 0x3FF && parity(word) == 0
}

/// The 21 data bits of a codeword.
#[inline]
pub const fn codeword_data(word: u32) -> u32 {
    word >> 11
}

/// Repair up to two flipped bits. Returns the corrected word and the number
/// of bits flipped. The extended code has minimum distance 6, so every 3-bit
/// error is detected and rejected rather than miscorrected.
pub fn pocsag_repair_codeword(raw32: u32) -> Result<(u32, u8), PagerError> {
    if is_valid_codeword(raw32) {
        return Ok((raw32, 0));
    }
    for i in 0..32 {
        let w = raw32 ^ (1u32 << i);
        if is_valid_codeword(w) {
            return Ok((w, 1));
        }
    }
    for i in 0..32 {
        for j in (i + 1)..32 {
            let w = raw32 ^ (1u32 << i) ^ (1u32 << j);
            if is_valid_codeword(w) {
                return Ok((w, 2));
            }
        }
    }
    Err(PagerError::UncorrectableBch)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pocsag::POCSAG_IDLE;

    #[test]
    fn idle_is_a_valid_codeword() {
        assert_eq!(pocsag_encode_codeword(POCSAG_IDLE >> 11), POCSAG_IDLE);
        assert!(is_valid_codeword(POCSAG_IDLE));
    }

    #[test]
    fn repairs_all_single_and_double_errors() {
        let base = pocsag_encode_codeword(0x1A_B3C5);
        assert_eq!(pocsag_repair_codeword(base), Ok((base, 0)));
        for i in 0..32 {
            assert_eq!(pocsag_repair_codeword(base ^ (1 << i)), Ok((base, 1)));
            for j in (i + 1)..32 {
                let bad = base ^ (1 << i) ^ (1 << j);
                assert_eq!(pocsag_repair_codeword(bad), Ok((base, 2)));
            }
        }
    }

    #[test]
    fn rejects_every_triple_error() {
        let base = pocsag_encode_codeword(0x0F_0F0F);
        for i in 0..32 {
            for j in (i + 1)..32 {
                for k in (j + 1)..32 {
                    let bad = base ^ (1 << i) ^ (1 << j) ^ (1 << k);
                    assert_eq!(
                        pocsag_repair_codeword(bad),
                        Err(PagerError::UncorrectableBch),
                        "{i},{j},{k}"
                    );
                }
            }
        }
    }
}
