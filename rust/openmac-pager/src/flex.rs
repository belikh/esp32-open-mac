//! FLEX 1600 bit/s 2-FSK Phase-A frame encoder (`tx-lab` only).
//!
//! Frame layout produced: Sync1 (112 bits), FIW (32), Sync2 (40) and eleven
//! blocks of eight column-interleaved BCH(31,21) words (2816 bits), 3000 bits
//! in total (375 bytes), packed most significant bit first.
//!
//! The BIW/vector/message word layout is a simplified, self-consistent
//! subset (one short address, alphanumeric or numeric body). It has been
//! verified here only by round trip through an in-crate decoder, **not** against
//! pager hardware or a third-party decoder.

use crate::bch::pocsag_encode_codeword;
use crate::{PagerError, TxPermitToken};

/// Bits in one encoded frame.
pub const FLEX_FRAME_BITS: usize = 112 + 32 + 40 + 11 * 256;
/// Bytes needed to hold one encoded frame.
pub const FLEX_FRAME_BYTES: usize = FLEX_FRAME_BITS / 8;
/// Sync1 pattern word `A1`.
pub const FLEX_A1: u32 = 0x870C_A6C6;
/// Maximum message characters (limited by the 88 words in a frame).
pub const FLEX_MAX_TEXT: usize = 200;
const BLOCKS: usize = 11;
const FIRST_MSG_WORD: usize = 3;
const MAX_WORDS: usize = BLOCKS * 8;
const ADDR_OFFSET: u32 = 0x8000;

/// Body type of the encoded page.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FlexBody<'a> {
    /// Printable 7-bit ASCII text.
    Alpha(&'a [u8]),
    /// Digits `0-9`, space, `-`, `*`, `U`, `[`, `]`.
    Numeric(&'a [u8]),
}

struct BitWriter<'a> {
    out: &'a mut [u8],
    pos: usize,
}

impl BitWriter<'_> {
    fn put(&mut self, v: u64, bits: u32) {
        for i in (0..bits).rev() {
            if (v >> i) & 1 != 0 {
                self.out[self.pos / 8] |= 0x80 >> (self.pos % 8);
            }
            self.pos += 1;
        }
    }
}

fn nibble_checksum(data21: u32) -> u32 {
    let d = data21 & 0x1F_FFF0;
    let s = ((d >> 4) & 0xF) + ((d >> 8) & 0xF) + ((d >> 12) & 0xF) + ((d >> 16) & 0xF) + (d >> 20);
    !s & 0xF
}

fn with_checksum(data_without: u32) -> u32 {
    (data_without & 0x1F_FFF0) | nibble_checksum(data_without)
}

/// Encode one frame carrying a single page to `capcode`.
///
/// Returns the number of bits written ([`FLEX_FRAME_BITS`]). `out` must hold
/// [`FLEX_FRAME_BYTES`] bytes.
pub fn encode_flex_frame(
    _permit: &TxPermitToken,
    cycle: u8,
    frame: u8,
    capcode: u32,
    body: FlexBody<'_>,
    out: &mut [u8],
) -> Result<usize, PagerError> {
    if out.len() < FLEX_FRAME_BYTES {
        return Err(PagerError::BufferTooSmall);
    }
    if cycle > 15 || frame > 127 || capcode == 0 || capcode > 0x1F_FFFF - ADDR_OFFSET {
        return Err(PagerError::InvalidArg);
    }
    let mut words = [0u32; MAX_WORDS];
    // Idle fill: alternating all-zero / all-one data words.
    for (i, w) in words.iter_mut().enumerate() {
        *w = pocsag_encode_codeword(if i % 2 == 0 { 0 } else { 0x1F_FFFF });
    }
    let (vtype, nwords) = match body {
        FlexBody::Alpha(t) => {
            if t.len() > FLEX_MAX_TEXT || t.iter().any(|&c| !(0x20..0x7F).contains(&c)) {
                return Err(PagerError::InvalidArg);
            }
            // First word carries 2 characters, later words 3.
            let w = 1 + t.len().saturating_sub(2).div_ceil(3);
            (5u32, w)
        }
        FlexBody::Numeric(t) => {
            if t.len() > 5 * (MAX_WORDS - FIRST_MSG_WORD) || t.iter().any(|&c| numeric_code(c).is_none()) {
                return Err(PagerError::InvalidArg);
            }
            (3u32, t.len().div_ceil(5).max(1))
        }
    };
    if FIRST_MSG_WORD + nwords > MAX_WORDS {
        return Err(PagerError::InvalidArg);
    }
    // Block information word: vector start at word 2, no extra BIW words.
    words[0] = pocsag_encode_codeword(with_checksum(2 << 10));
    words[1] = pocsag_encode_codeword(capcode + ADDR_OFFSET);
    words[2] = pocsag_encode_codeword(with_checksum(
        (vtype << 4) | ((FIRST_MSG_WORD as u32) << 7) | ((nwords as u32) << 14),
    ));
    match body {
        FlexBody::Alpha(t) => {
            // Header (complete message) in bits 0..=6, two chars after it.
            let c = |i: usize| u32::from(t.get(i).copied().unwrap_or(0));
            words[FIRST_MSG_WORD] = pocsag_encode_codeword((3 << 5) | (c(0) << 7) | (c(1) << 14));
            for k in 1..nwords {
                let base = 2 + (k - 1) * 3;
                words[FIRST_MSG_WORD + k] =
                    pocsag_encode_codeword(c(base) | (c(base + 1) << 7) | (c(base + 2) << 14));
            }
        }
        FlexBody::Numeric(t) => {
            for k in 0..nwords {
                let mut d = 0u32;
                for j in 0..5 {
                    let ch = t.get(k * 5 + j).copied().unwrap_or(b' ');
                    d |= u32::from(numeric_code(ch).unwrap_or(0xC)) << (4 * j);
                }
                words[FIRST_MSG_WORD + k] = pocsag_encode_codeword(d);
            }
        }
    }

    for b in out[..FLEX_FRAME_BYTES].iter_mut() {
        *b = 0;
    }
    let mut w = BitWriter { out, pos: 0 };
    // Sync1: bit sync, A1, comma, inverted A1.
    w.put(0xAAAA_AAAA, 32);
    w.put(u64::from(FLEX_A1), 32);
    w.put(0x5555, 16);
    w.put(u64::from(!FLEX_A1), 32);
    // Frame information word.
    let fiw = with_checksum((u32::from(cycle) << 4) | (u32::from(frame) << 8));
    w.put(u64::from(pocsag_encode_codeword(fiw)), 32);
    // Sync2: 25 ms of dotting.
    w.put(0xAA_AAAA_AAAA, 40);
    for blk in words.chunks(8) {
        for i in 0..256 {
            let word = blk[i % 8];
            w.put(u64::from((word >> (31 - i / 8)) & 1), 1);
        }
    }
    Ok(w.pos)
}

fn numeric_code(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'*' => Some(0xA),
        b'U' => Some(0xB),
        b' ' => Some(0xC),
        b'-' => Some(0xD),
        b']' => Some(0xE),
        b'[' => Some(0xF),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bch::{codeword_data, pocsag_repair_codeword};
    use std::vec::Vec;

    fn bit(buf: &[u8], i: usize) -> u32 {
        u32::from(buf[i / 8] >> (7 - i % 8) & 1)
    }

    fn word_at(buf: &[u8], pos: usize) -> u32 {
        (0..32).fold(0, |a, i| (a << 1) | bit(buf, pos + i))
    }

    /// Minimal decoder used only to prove the round trip.
    fn decode(buf: &[u8]) -> (u8, u8, u32, Vec<u8>) {
        assert_eq!(word_at(buf, 0), 0xAAAA_AAAA);
        assert_eq!(word_at(buf, 32), FLEX_A1);
        assert_eq!(word_at(buf, 80), !FLEX_A1);
        let (fiw, _) = pocsag_repair_codeword(word_at(buf, 112)).unwrap();
        let d = codeword_data(fiw);
        assert_eq!(nibble_checksum(d), d & 0xF);
        let mut words = [0u32; MAX_WORDS];
        let base = 112 + 32 + 40;
        for (b, chunk) in words.chunks_mut(8).enumerate() {
            for i in 0..256 {
                chunk[i % 8] |= bit(buf, base + b * 256 + i) << (31 - i / 8);
            }
        }
        let data: Vec<u32> = words
            .iter()
            .map(|&w| codeword_data(pocsag_repair_codeword(w).unwrap().0))
            .collect();
        let cap = data[1] - ADDR_OFFSET;
        let vtype = (data[2] >> 4) & 7;
        let start = ((data[2] >> 7) & 0x7F) as usize;
        let len = (data[2] >> 14) as usize;
        let mut text = Vec::new();
        if vtype == 5 {
            for k in 0..len {
                let w = data[start + k];
                let shifts: &[u32] = if k == 0 { &[7, 14] } else { &[0, 7, 14] };
                for s in shifts {
                    let c = ((w >> s) & 0x7F) as u8;
                    if c != 0 {
                        text.push(c);
                    }
                }
            }
        } else {
            for k in 0..len {
                for j in 0..5 {
                    let n = (data[start + k] >> (4 * j)) & 0xF;
                    text.push(b"0123456789*U -][" [n as usize]);
                }
            }
            while text.last() == Some(&b' ') {
                text.pop();
            }
        }
        (((d >> 4) & 0xF) as u8, ((d >> 8) & 0x7F) as u8, cap, text)
    }

    #[test]
    fn alpha_round_trip() {
        let permit = TxPermitToken::acquire_lab_only();
        let mut buf = [0u8; FLEX_FRAME_BYTES];
        let n = encode_flex_frame(&permit, 5, 99, 1_234_567, FlexBody::Alpha(b"Hello, FLEX!"), &mut buf)
            .unwrap();
        assert_eq!(n, FLEX_FRAME_BITS);
        assert_eq!(n, 3000);
        assert_eq!(decode(&buf), (5, 99, 1_234_567, b"Hello, FLEX!".to_vec()));
    }

    #[test]
    fn numeric_and_long_alpha_round_trip() {
        let permit = TxPermitToken::acquire_lab_only();
        let mut buf = [0u8; FLEX_FRAME_BYTES];
        encode_flex_frame(&permit, 0, 0, 1, FlexBody::Numeric(b"555-0100 U"), &mut buf).unwrap();
        assert_eq!(decode(&buf).3, b"555-0100 U");
        let long = [b'x'; FLEX_MAX_TEXT];
        encode_flex_frame(&permit, 15, 127, 2000, FlexBody::Alpha(&long), &mut buf).unwrap();
        assert_eq!(decode(&buf).3, long);
    }

    #[test]
    fn rejects_bad_arguments() {
        let permit = TxPermitToken::acquire_lab_only();
        let mut buf = [0u8; FLEX_FRAME_BYTES];
        let mut small = [0u8; 10];
        let a = FlexBody::Alpha(b"x");
        assert_eq!(encode_flex_frame(&permit, 0, 0, 1, a, &mut small), Err(PagerError::BufferTooSmall));
        assert_eq!(encode_flex_frame(&permit, 16, 0, 1, a, &mut buf), Err(PagerError::InvalidArg));
        assert_eq!(encode_flex_frame(&permit, 0, 128, 1, a, &mut buf), Err(PagerError::InvalidArg));
        assert_eq!(encode_flex_frame(&permit, 0, 0, 0, a, &mut buf), Err(PagerError::InvalidArg));
        assert_eq!(
            encode_flex_frame(&permit, 0, 0, u32::MAX, a, &mut buf),
            Err(PagerError::InvalidArg)
        );
        assert_eq!(
            encode_flex_frame(&permit, 0, 0, 0x1F_FFFF - ADDR_OFFSET + 1, a, &mut buf),
            Err(PagerError::InvalidArg)
        );
        assert_eq!(
            encode_flex_frame(&permit, 0, 0, 1, FlexBody::Alpha(b"\x01"), &mut buf),
            Err(PagerError::InvalidArg)
        );
        assert_eq!(
            encode_flex_frame(&permit, 0, 0, 1, FlexBody::Numeric(b"abc"), &mut buf),
            Err(PagerError::InvalidArg)
        );
        let too_long = [b'a'; FLEX_MAX_TEXT + 1];
        assert_eq!(
            encode_flex_frame(&permit, 0, 0, 1, FlexBody::Alpha(&too_long), &mut buf),
            Err(PagerError::InvalidArg)
        );
    }
}
