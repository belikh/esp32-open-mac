//! Decoders and encoders for the seven IR protocol families.
//!
//! Every decoder returns [`IrError::NotThisProtocol`] when the leader does not match so
//! [`decode_any`] can move on to the next protocol, and a more specific error when the leader
//! matched but the frame is corrupt. Every encoder writes alternating marks and spaces into a
//! caller-supplied `&mut [IrSpan]`.

use crate::{within_tol, IrCode, IrError, IrSpan, Protocol, Result, DEFAULT_TOL_PCT};

/// Maximum spans produced by any single protocol encoder (68 for NEC/Samsung, 63 for Sharp).
pub const MAX_PROTOCOL_SPANS: usize = 70;

struct SpanWriter<'a> {
    out: &'a mut [IrSpan],
    len: usize,
}

impl<'a> SpanWriter<'a> {
    fn new(out: &'a mut [IrSpan]) -> Self {
        Self { out, len: 0 }
    }

    fn push(&mut self, mark: bool, us: u32) -> Result<()> {
        if self.len >= self.out.len() {
            return Err(IrError::BufferTooSmall);
        }
        self.out[self.len] = IrSpan { mark, us };
        self.len += 1;
        Ok(())
    }

    /// Push a span, merging it into the previous one when the polarity matches. Used by the
    /// Manchester encoders (RC5 and RC6).
    fn push_coalesced(&mut self, mark: bool, us: u32) -> Result<()> {
        if let Some(prev) = self.len.checked_sub(1).and_then(|i| self.out.get_mut(i)) {
            if prev.mark == mark {
                prev.us = prev.us.saturating_add(us);
                return Ok(());
            }
        }
        self.push(mark, us)
    }

    fn finish(self) -> usize {
        self.len
    }
}

#[inline]
fn expect_span(
    spans: &[IrSpan],
    idx: usize,
    mark: bool,
    target_us: u32,
    tol_pct: u32,
) -> Result<()> {
    let s = spans.get(idx).ok_or(IrError::Truncated)?;
    if s.mark != mark || !within_tol(s.us, target_us, tol_pct) {
        return Err(IrError::BadTiming);
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// NEC and NEC extended (38 kHz, pulse-distance, LSB-first)
// ---------------------------------------------------------------------------------------------

const NEC_HDR_MARK: u32 = 9_000;
const NEC_HDR_SPACE: u32 = 4_500;
const NEC_RPT_SPACE: u32 = 2_250;
const NEC_BIT_MARK: u32 = 560;
const NEC_ZERO_SPACE: u32 = 560;
const NEC_ONE_SPACE: u32 = 1_690;

fn decode_nec_raw(spans: &[IrSpan], tol_pct: u32) -> Result<Option<u32>> {
    if spans.len() < 2 {
        return Err(IrError::NotThisProtocol);
    }
    if !spans[0].mark || !within_tol(spans[0].us, NEC_HDR_MARK, tol_pct) {
        return Err(IrError::NotThisProtocol);
    }
    if spans[1].mark {
        return Err(IrError::NotThisProtocol);
    }
    // Repeat frame: 9000 mark, 2250 space, 560 mark.
    if within_tol(spans[1].us, NEC_RPT_SPACE, tol_pct) {
        expect_span(spans, 2, true, NEC_BIT_MARK, tol_pct)?;
        return Ok(None);
    }
    if !within_tol(spans[1].us, NEC_HDR_SPACE, tol_pct) {
        return Err(IrError::NotThisProtocol);
    }
    // 32 bits (64 spans) + trailing stop mark (1 span) = 67 spans total.
    if spans.len() < 67 {
        return Err(IrError::Truncated);
    }
    let mut word = 0u32;
    for i in 0..32 {
        expect_span(spans, 2 + i * 2, true, NEC_BIT_MARK, tol_pct)?;
        let sp = spans[3 + i * 2];
        if sp.mark {
            return Err(IrError::BadTiming);
        }
        if within_tol(sp.us, NEC_ONE_SPACE, tol_pct) {
            word |= 1u32 << i;
        } else if !within_tol(sp.us, NEC_ZERO_SPACE, tol_pct) {
            return Err(IrError::BadTiming);
        }
    }
    expect_span(spans, 66, true, NEC_BIT_MARK, tol_pct)?;
    Ok(Some(word))
}

fn encode_pulse_distance_32(
    word: u32,
    hdr_mark: u32,
    hdr_space: u32,
    bit_mark: u32,
    zero_space: u32,
    one_space: u32,
    out: &mut [IrSpan],
) -> Result<usize> {
    let mut w = SpanWriter::new(out);
    w.push(true, hdr_mark)?;
    w.push(false, hdr_space)?;
    for i in 0..32 {
        w.push(true, bit_mark)?;
        let space = if (word >> i) & 1 != 0 {
            one_space
        } else {
            zero_space
        };
        w.push(false, space)?;
    }
    w.push(true, bit_mark)?;
    Ok(w.finish())
}

/// Decode a standard NEC frame (8-bit address with complement, 8-bit command with complement) or
/// a NEC repeat frame.
pub fn decode_nec(spans: &[IrSpan], tol_pct: u32) -> Result<IrCode> {
    let Some(word) = decode_nec_raw(spans, tol_pct)? else {
        let mut code = IrCode::new(Protocol::Nec, 0, 0);
        code.repeat = true;
        return Ok(code);
    };
    let [a, na, c, nc] = word.to_le_bytes();
    if a ^ na != 0xFF || c ^ nc != 0xFF {
        return Err(IrError::ParityMismatch);
    }
    Ok(IrCode::new(Protocol::Nec, a as u16, c as u16))
}

/// Encode a standard NEC frame (or repeat frame when `repeat == true`).
pub fn encode_nec(address: u8, command: u8, repeat: bool, out: &mut [IrSpan]) -> Result<usize> {
    if repeat {
        let mut w = SpanWriter::new(out);
        w.push(true, NEC_HDR_MARK)?;
        w.push(false, NEC_RPT_SPACE)?;
        w.push(true, NEC_BIT_MARK)?;
        return Ok(w.finish());
    }
    let word = u32::from_le_bytes([address, !address, command, !command]);
    encode_pulse_distance_32(
        word,
        NEC_HDR_MARK,
        NEC_HDR_SPACE,
        NEC_BIT_MARK,
        NEC_ZERO_SPACE,
        NEC_ONE_SPACE,
        out,
    )
}

/// Decode an extended NEC frame (16-bit LE address where `addr_lo ^ addr_hi != 0xFF`, 8-bit
/// command with complement).
pub fn decode_nec_ext(spans: &[IrSpan], tol_pct: u32) -> Result<IrCode> {
    let Some(word) = decode_nec_raw(spans, tol_pct)? else {
        return Err(IrError::NotThisProtocol);
    };
    let [a_lo, a_hi, c, nc] = word.to_le_bytes();
    if c ^ nc != 0xFF {
        return Err(IrError::ParityMismatch);
    }
    if a_lo ^ a_hi == 0xFF {
        return Err(IrError::NotThisProtocol);
    }
    Ok(IrCode::new(
        Protocol::NecExt,
        u16::from_le_bytes([a_lo, a_hi]),
        c as u16,
    ))
}

/// Encode an extended NEC frame. Rejects addresses where `lo ^ hi == 0xFF`, which would decode as
/// standard NEC.
pub fn encode_nec_ext(address: u16, command: u8, out: &mut [IrSpan]) -> Result<usize> {
    let [a_lo, a_hi] = address.to_le_bytes();
    if a_lo ^ a_hi == 0xFF {
        return Err(IrError::InvalidArg);
    }
    let word = u32::from_le_bytes([a_lo, a_hi, command, !command]);
    encode_pulse_distance_32(
        word,
        NEC_HDR_MARK,
        NEC_HDR_SPACE,
        NEC_BIT_MARK,
        NEC_ZERO_SPACE,
        NEC_ONE_SPACE,
        out,
    )
}

// ---------------------------------------------------------------------------------------------
// Samsung32 (38 kHz, 4500/4500 leader, LSB-first)
// ---------------------------------------------------------------------------------------------

const SAMSUNG_HDR_MARK: u32 = 4_500;
const SAMSUNG_HDR_SPACE: u32 = 4_500;
const SAMSUNG_BIT_MARK: u32 = 560;
const SAMSUNG_ZERO_SPACE: u32 = 560;
const SAMSUNG_ONE_SPACE: u32 = 1_690;

/// Decode a Samsung32 frame (16-bit LE address, 8-bit command with complement).
pub fn decode_samsung(spans: &[IrSpan], tol_pct: u32) -> Result<IrCode> {
    if spans.len() < 2
        || !spans[0].mark
        || !within_tol(spans[0].us, SAMSUNG_HDR_MARK, tol_pct)
        || spans[1].mark
        || !within_tol(spans[1].us, SAMSUNG_HDR_SPACE, tol_pct)
    {
        return Err(IrError::NotThisProtocol);
    }
    if spans.len() < 67 {
        return Err(IrError::Truncated);
    }
    let mut word = 0u32;
    for i in 0..32 {
        expect_span(spans, 2 + i * 2, true, SAMSUNG_BIT_MARK, tol_pct)?;
        let sp = spans[3 + i * 2];
        if sp.mark {
            return Err(IrError::BadTiming);
        }
        if within_tol(sp.us, SAMSUNG_ONE_SPACE, tol_pct) {
            word |= 1u32 << i;
        } else if !within_tol(sp.us, SAMSUNG_ZERO_SPACE, tol_pct) {
            return Err(IrError::BadTiming);
        }
    }
    expect_span(spans, 66, true, SAMSUNG_BIT_MARK, tol_pct)?;
    let [a_lo, a_hi, c, nc] = word.to_le_bytes();
    if c ^ nc != 0xFF {
        return Err(IrError::ParityMismatch);
    }
    Ok(IrCode::new(
        Protocol::Samsung,
        u16::from_le_bytes([a_lo, a_hi]),
        c as u16,
    ))
}

/// Encode a Samsung32 frame.
pub fn encode_samsung(address: u16, command: u8, out: &mut [IrSpan]) -> Result<usize> {
    let [a_lo, a_hi] = address.to_le_bytes();
    let word = u32::from_le_bytes([a_lo, a_hi, command, !command]);
    encode_pulse_distance_32(
        word,
        SAMSUNG_HDR_MARK,
        SAMSUNG_HDR_SPACE,
        SAMSUNG_BIT_MARK,
        SAMSUNG_ZERO_SPACE,
        SAMSUNG_ONE_SPACE,
        out,
    )
}

// ---------------------------------------------------------------------------------------------
// Sony SIRC (40 kHz, pulse-width, LSB-first, 12/15/20 bits)
// ---------------------------------------------------------------------------------------------

const SIRC_HDR_MARK: u32 = 2_400;
const SIRC_SPACE: u32 = 600;
const SIRC_ZERO_MARK: u32 = 600;
const SIRC_ONE_MARK: u32 = 1_200;

/// Decode a 12-, 15- or 20-bit Sony SIRC frame.
pub fn decode_sirc(spans: &[IrSpan], tol_pct: u32) -> Result<IrCode> {
    if spans.len() < 2
        || !spans[0].mark
        || !within_tol(spans[0].us, SIRC_HDR_MARK, tol_pct)
        || spans[1].mark
        || !within_tol(spans[1].us, SIRC_SPACE, tol_pct)
    {
        return Err(IrError::NotThisProtocol);
    }
    let mut word = 0u32;
    let mut bits = 0u8;
    let mut idx = 2;
    while idx < spans.len() && bits < 20 {
        let m = spans[idx];
        if !m.mark {
            return Err(IrError::BadTiming);
        }
        if within_tol(m.us, SIRC_ONE_MARK, tol_pct) {
            word |= 1u32 << bits;
        } else if !within_tol(m.us, SIRC_ZERO_MARK, tol_pct) {
            return Err(IrError::BadTiming);
        }
        bits += 1;
        idx += 1;
        if idx < spans.len() {
            let sp = spans[idx];
            if sp.mark {
                return Err(IrError::BadTiming);
            }
            if !within_tol(sp.us, SIRC_SPACE, tol_pct) {
                // A long inter-frame gap ends the frame cleanly.
                if sp.us > SIRC_SPACE * 3 {
                    break;
                }
                return Err(IrError::BadTiming);
            }
            idx += 1;
        }
    }
    if !matches!(bits, 12 | 15 | 20) {
        return Err(IrError::Truncated);
    }
    let command = (word & 0x7F) as u16;
    let address = (word >> 7) as u16;
    let mut code = IrCode::new(Protocol::Sirc, address, command);
    code.bits = bits;
    Ok(code)
}

/// Encode a 12-, 15- or 20-bit Sony SIRC frame.
pub fn encode_sirc(address: u16, command: u8, bits: u8, out: &mut [IrSpan]) -> Result<usize> {
    if command > 0x7F {
        return Err(IrError::InvalidArg);
    }
    let addr_bits = match bits {
        12 => 5,
        15 => 8,
        20 => 13,
        _ => return Err(IrError::InvalidArg),
    };
    if address >= (1u16 << addr_bits) {
        return Err(IrError::InvalidArg);
    }
    let word = (command as u32) | ((address as u32) << 7);
    let mut w = SpanWriter::new(out);
    w.push(true, SIRC_HDR_MARK)?;
    for i in 0..bits {
        w.push(false, SIRC_SPACE)?;
        let mark = if (word >> i) & 1 != 0 {
            SIRC_ONE_MARK
        } else {
            SIRC_ZERO_MARK
        };
        w.push(true, mark)?;
    }
    Ok(w.finish())
}

// ---------------------------------------------------------------------------------------------
// Philips RC5 / RC5X (36 kHz, 889 us Manchester, 14 bits MSB-first)
// ---------------------------------------------------------------------------------------------

const RC5_HALF_US: u32 = 889;

/// Decode a 14-bit RC5 or RC5X frame, handling merged `1778 us` transition spans.
pub fn decode_rc5(spans: &[IrSpan], tol_pct: u32) -> Result<IrCode> {
    if spans.is_empty() || !spans[0].mark {
        return Err(IrError::NotThisProtocol);
    }
    if !within_tol(spans[0].us, RC5_HALF_US, tol_pct)
        && !within_tol(spans[0].us, RC5_HALF_US * 2, tol_pct)
    {
        return Err(IrError::NotThisProtocol);
    }
    // Expand spans into half-bits, prepending the implicit idle space half of S1 = 1.
    let mut halves = [false; 28];
    let mut nh = 1usize;
    halves[0] = false;
    for s in spans {
        let count = if within_tol(s.us, RC5_HALF_US, tol_pct) {
            1
        } else if within_tol(s.us, RC5_HALF_US * 2, tol_pct) {
            2
        } else if nh >= 27 && !s.mark && s.us > RC5_HALF_US * 2 {
            // Trailing inter-frame silence ends the frame.
            break;
        } else {
            return Err(IrError::BadTiming);
        };
        for _ in 0..count {
            if nh >= 28 {
                break;
            }
            halves[nh] = s.mark;
            nh += 1;
        }
        if nh >= 28 {
            break;
        }
    }
    if nh == 27 && halves[26] {
        // Last bit is 0 (mark, space) and the trailing space merged into idle silence.
        halves[27] = false;
        nh = 28;
    }
    if nh < 28 {
        return Err(IrError::Truncated);
    }
    let mut frame = 0u16;
    for i in 0..14 {
        let a = halves[i * 2];
        let b = halves[i * 2 + 1];
        let bit = match (a, b) {
            (false, true) => 1u16,
            (true, false) => 0u16,
            _ => return Err(IrError::BadTiming),
        };
        frame = (frame << 1) | bit;
    }
    // S1 must be 1.
    if (frame >> 13) & 1 != 1 {
        return Err(IrError::BadTiming);
    }
    let s2 = (frame >> 12) & 1;
    let toggle = (frame >> 11) & 1 != 0;
    let address = (frame >> 6) & 0x1F;
    let cmd_lo = frame & 0x3F;
    // S2 = 1 -> standard RC5 (cmd 0..63), S2 = 0 -> RC5X (cmd 64..127).
    let command = cmd_lo | ((s2 ^ 1) << 6);
    let mut code = IrCode::new(Protocol::Rc5, address, command);
    code.toggle = toggle;
    Ok(code)
}

/// Encode a 14-bit RC5 (`command < 64`) or RC5X (`64..=127`) frame with merged transition spans.
pub fn encode_rc5(address: u8, command: u8, toggle: bool, out: &mut [IrSpan]) -> Result<usize> {
    if address > 0x1F || command > 0x7F {
        return Err(IrError::InvalidArg);
    }
    let s2 = if command >= 64 { 0u16 } else { 1u16 };
    let frame = (1u16 << 13)
        | (s2 << 12)
        | ((toggle as u16) << 11)
        | ((address as u16) << 6)
        | ((command & 0x3F) as u16);
    let mut w = SpanWriter::new(out);
    for i in (0..14).rev() {
        let bit = (frame >> i) & 1 != 0;
        if i == 13 {
            // Skip the implicit idle leading space of S1 = 1.
            w.push_coalesced(true, RC5_HALF_US)?;
        } else if bit {
            // 1: space then mark.
            w.push_coalesced(false, RC5_HALF_US)?;
            w.push_coalesced(true, RC5_HALF_US)?;
        } else {
            // 0: mark then space.
            w.push_coalesced(true, RC5_HALF_US)?;
            w.push_coalesced(false, RC5_HALF_US)?;
        }
    }
    Ok(w.finish())
}

// ---------------------------------------------------------------------------------------------
// Philips RC6 Mode 0 (36 kHz, 2666/889 leader, 444 us 1T, 2T toggle trailer)
// ---------------------------------------------------------------------------------------------

const RC6_T_US: u32 = 444;
const RC6_HDR_MARK: u32 = 2_666;
const RC6_HDR_SPACE: u32 = 889;

/// Decode an RC6 Mode 0 frame (8-bit control, 8-bit info, double-width `2T` toggle bit).
pub fn decode_rc6(spans: &[IrSpan], tol_pct: u32) -> Result<IrCode> {
    if spans.len() < 2
        || !spans[0].mark
        || !within_tol(spans[0].us, RC6_HDR_MARK, tol_pct)
        || spans[1].mark
        || !within_tol(spans[1].us, RC6_HDR_SPACE, tol_pct)
    {
        return Err(IrError::NotThisProtocol);
    }
    // 1 start + 3 mode + 2 (double-width trailer) + 8 ctrl + 8 info = 22 T-pairs = 44 half-bits.
    let mut halves = [false; 44];
    let mut nh = 0usize;
    for s in &spans[2..] {
        let count = if within_tol(s.us, RC6_T_US, tol_pct) {
            1
        } else if within_tol(s.us, RC6_T_US * 2, tol_pct) {
            2
        } else if within_tol(s.us, RC6_T_US * 3, tol_pct) {
            3
        } else if nh >= 43 && !s.mark && s.us > RC6_T_US * 3 {
            break;
        } else {
            return Err(IrError::BadTiming);
        };
        for _ in 0..count {
            if nh >= 44 {
                break;
            }
            halves[nh] = s.mark;
            nh += 1;
        }
        if nh >= 44 {
            break;
        }
    }
    if nh == 43 && halves[42] {
        // Last bit is 1 (mark, space) and the trailing space merged into idle silence.
        halves[43] = false;
        nh = 44;
    }
    if nh < 44 {
        return Err(IrError::Truncated);
    }
    let decode_1t = |pair_idx: usize| -> Result<bool> {
        match (halves[pair_idx * 2], halves[pair_idx * 2 + 1]) {
            (true, false) => Ok(true),
            (false, true) => Ok(false),
            _ => Err(IrError::BadTiming),
        }
    };
    // Start bit must be 1.
    if !decode_1t(0)? {
        return Err(IrError::BadTiming);
    }
    // Mode must be 000.
    let mode = ((decode_1t(1)? as u8) << 2) | ((decode_1t(2)? as u8) << 1) | (decode_1t(3)? as u8);
    if mode != 0 {
        return Err(IrError::UnsupportedVariant);
    }
    // Double-width trailer (toggle) bit at half-bits 8..12.
    let toggle = match (halves[8], halves[9], halves[10], halves[11]) {
        (true, true, false, false) => true,
        (false, false, true, true) => false,
        _ => return Err(IrError::BadTiming),
    };
    let mut word = 0u16;
    for i in 0..16 {
        let bit = decode_1t(6 + i)?;
        word = (word << 1) | (bit as u16);
    }
    let ctrl = word >> 8;
    let info = word & 0xFF;
    let mut code = IrCode::new(Protocol::Rc6, ctrl, info);
    code.toggle = toggle;
    Ok(code)
}

/// Encode an RC6 Mode 0 frame (8-bit control, 8-bit info, double-width `2T` toggle trailer).
pub fn encode_rc6(ctrl: u8, info: u8, toggle: bool, out: &mut [IrSpan]) -> Result<usize> {
    let mut w = SpanWriter::new(out);
    w.push(true, RC6_HDR_MARK)?;
    w.push(false, RC6_HDR_SPACE)?;
    // Start bit = 1: mark, space.
    w.push_coalesced(true, RC6_T_US)?;
    w.push_coalesced(false, RC6_T_US)?;
    // Mode = 000: each 0 is space, mark.
    for _ in 0..3 {
        w.push_coalesced(false, RC6_T_US)?;
        w.push_coalesced(true, RC6_T_US)?;
    }
    // Trailer (toggle): double-width 2T.
    if toggle {
        w.push_coalesced(true, RC6_T_US * 2)?;
        w.push_coalesced(false, RC6_T_US * 2)?;
    } else {
        w.push_coalesced(false, RC6_T_US * 2)?;
        w.push_coalesced(true, RC6_T_US * 2)?;
    }
    // 16 data bits: 8-bit control, then 8-bit info, MSB-first.
    let word = ((ctrl as u16) << 8) | (info as u16);
    for i in (0..16).rev() {
        if (word >> i) & 1 != 0 {
            w.push_coalesced(true, RC6_T_US)?;
            w.push_coalesced(false, RC6_T_US)?;
        } else {
            w.push_coalesced(false, RC6_T_US)?;
            w.push_coalesced(true, RC6_T_US)?;
        }
    }
    Ok(w.finish())
}

// ---------------------------------------------------------------------------------------------
// Sharp (38 kHz, dual 15-bit frames separated by 40 ms space, inverted check ^ 0x7FE0)
// ---------------------------------------------------------------------------------------------

const SHARP_BIT_MARK: u32 = 320;
const SHARP_ZERO_SPACE: u32 = 680;
const SHARP_ONE_SPACE: u32 = 1_680;
const SHARP_GAP_SPACE: u32 = 40_000;
const SHARP_INVERT_MASK: u16 = 0x7FE0;

fn decode_sharp_half(spans: &[IrSpan], tol_pct: u32) -> Result<u16> {
    if spans.len() < 31 {
        return Err(IrError::Truncated);
    }
    let mut frame = 0u16;
    for i in 0..15 {
        expect_span(spans, i * 2, true, SHARP_BIT_MARK, tol_pct)?;
        let sp = spans[i * 2 + 1];
        if sp.mark {
            return Err(IrError::BadTiming);
        }
        if within_tol(sp.us, SHARP_ONE_SPACE, tol_pct) {
            frame |= 1u16 << i;
        } else if !within_tol(sp.us, SHARP_ZERO_SPACE, tol_pct) {
            return Err(IrError::BadTiming);
        }
    }
    expect_span(spans, 30, true, SHARP_BIT_MARK, tol_pct)?;
    Ok(frame)
}

/// Decode a dual-frame Sharp signal (5-bit address, 9-bit command, `frame1 ^ frame2 == 0x7FE0`).
pub fn decode_sharp(spans: &[IrSpan], tol_pct: u32) -> Result<IrCode> {
    if spans.len() < 2
        || !spans[0].mark
        || !within_tol(spans[0].us, SHARP_BIT_MARK, tol_pct)
        || spans[1].mark
        || (!within_tol(spans[1].us, SHARP_ZERO_SPACE, tol_pct)
            && !within_tol(spans[1].us, SHARP_ONE_SPACE, tol_pct))
    {
        return Err(IrError::NotThisProtocol);
    }
    if spans.len() < 63 {
        return Err(IrError::Truncated);
    }
    let f1 = decode_sharp_half(&spans[..31], tol_pct)?;
    expect_span(spans, 31, false, SHARP_GAP_SPACE, tol_pct)?;
    let f2 = decode_sharp_half(&spans[32..63], tol_pct)?;
    if f1 ^ f2 != SHARP_INVERT_MASK {
        return Err(IrError::ParityMismatch);
    }
    let address = f1 & 0x1F;
    let command = (f1 >> 5) & 0x1FF;
    Ok(IrCode::new(Protocol::Sharp, address, command))
}

/// Encode a dual-frame Sharp signal (5-bit address, 9-bit command including expansion bit).
pub fn encode_sharp(address: u8, command: u16, out: &mut [IrSpan]) -> Result<usize> {
    if address > 0x1F || command > 0x1FF {
        return Err(IrError::InvalidArg);
    }
    let f1 = (address as u16) | (command << 5);
    let f2 = f1 ^ SHARP_INVERT_MASK;
    let mut w = SpanWriter::new(out);
    for (idx, frame) in [f1, f2].into_iter().enumerate() {
        for i in 0..15 {
            w.push(true, SHARP_BIT_MARK)?;
            let sp = if (frame >> i) & 1 != 0 {
                SHARP_ONE_SPACE
            } else {
                SHARP_ZERO_SPACE
            };
            w.push(false, sp)?;
        }
        w.push(true, SHARP_BIT_MARK)?;
        if idx == 0 {
            w.push(false, SHARP_GAP_SPACE)?;
        }
    }
    Ok(w.finish())
}

// ---------------------------------------------------------------------------------------------
// Dispatch helpers
// ---------------------------------------------------------------------------------------------

/// Try every decoder in order using the given tolerance (defaults to [`DEFAULT_TOL_PCT`] when
/// `0` is not intended; pass [`DEFAULT_TOL_PCT`] directly for standard tolerance).
///
/// NEC is tried before NEC-ext so standard frames with `addr_lo ^ addr_hi == 0xFF` keep their
/// canonical [`Protocol::Nec`] tag. If a decoder recognises a leader and reports a parity or
/// variant error, that error is returned immediately.
pub fn decode_any(spans: &[IrSpan], tol_pct: u32) -> Result<IrCode> {
    type Decoder = fn(&[IrSpan], u32) -> Result<IrCode>;
    let decoders: [Decoder; 7] = [
        decode_nec,
        decode_nec_ext,
        decode_samsung,
        decode_sirc,
        decode_rc6,
        decode_rc5,
        decode_sharp,
    ];
    let mut last_soft: Option<IrError> = None;
    for (idx, dec) in decoders.into_iter().enumerate() {
        match dec(spans, tol_pct) {
            Ok(code) => return Ok(code),
            Err(IrError::NotThisProtocol) => continue,
            Err(e @ (IrError::ParityMismatch | IrError::UnsupportedVariant)) => {
                // NEC rejects NEC-ext with ParityMismatch because `addr_lo ^ addr_hi != 0xFF`.
                if idx == 0 {
                    last_soft = Some(e);
                    continue;
                }
                return Err(e);
            }
            Err(e) => {
                last_soft = Some(e);
            }
        }
    }
    Err(last_soft.unwrap_or(IrError::NoMatch))
}

/// Decode with [`DEFAULT_TOL_PCT`].
pub fn decode_any_default(spans: &[IrSpan]) -> Result<IrCode> {
    decode_any(spans, DEFAULT_TOL_PCT)
}

/// Encode an [`IrCode`] according to its [`Protocol`] tag.
pub fn encode(code: &IrCode, out: &mut [IrSpan]) -> Result<usize> {
    match code.protocol {
        Protocol::Nec => {
            if code.repeat {
                encode_nec(0, 0, true, out)
            } else {
                if code.address > 0xFF || code.command > 0xFF {
                    return Err(IrError::InvalidArg);
                }
                encode_nec(code.address as u8, code.command as u8, false, out)
            }
        }
        Protocol::NecExt => {
            if code.command > 0xFF {
                return Err(IrError::InvalidArg);
            }
            encode_nec_ext(code.address, code.command as u8, out)
        }
        Protocol::Rc5 => {
            if code.address > 0x1F || code.command > 0x7F {
                return Err(IrError::InvalidArg);
            }
            encode_rc5(code.address as u8, code.command as u8, code.toggle, out)
        }
        Protocol::Rc6 => {
            if code.address > 0xFF || code.command > 0xFF {
                return Err(IrError::InvalidArg);
            }
            encode_rc6(code.address as u8, code.command as u8, code.toggle, out)
        }
        Protocol::Sirc => {
            if code.command > 0x7F {
                return Err(IrError::InvalidArg);
            }
            encode_sirc(code.address, code.command as u8, code.bits, out)
        }
        Protocol::Samsung => {
            if code.command > 0xFF {
                return Err(IrError::InvalidArg);
            }
            encode_samsung(code.address, code.command as u8, out)
        }
        Protocol::Sharp => {
            if code.address > 0x1F || code.command > 0x1FF {
                return Err(IrError::InvalidArg);
            }
            encode_sharp(code.address as u8, code.command, out)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::MAX_SPANS;

    #[test]
    fn nec_roundtrip_and_repeat() {
        let mut buf = [IrSpan::mark(0); MAX_SPANS];
        let n = encode_nec(0x04, 0x08, false, &mut buf).unwrap();
        assert_eq!(n, 67);
        let d = decode_any_default(&buf[..n]).unwrap();
        assert_eq!(d, IrCode::new(Protocol::Nec, 0x04, 0x08));

        let nr = encode_nec(0, 0, true, &mut buf).unwrap();
        assert_eq!(nr, 3);
        let dr = decode_any_default(&buf[..nr]).unwrap();
        assert_eq!(dr.protocol, Protocol::Nec);
        assert!(dr.repeat);
    }

    #[test]
    fn nec_ext_disambiguates_from_nec_and_samsung() {
        let mut buf = [IrSpan::mark(0); MAX_SPANS];
        let n = encode_nec_ext(0x1234, 0xAB, &mut buf).unwrap();
        assert_eq!(
            decode_nec(&buf[..n], DEFAULT_TOL_PCT),
            Err(IrError::ParityMismatch)
        );
        assert_eq!(
            decode_samsung(&buf[..n], DEFAULT_TOL_PCT),
            Err(IrError::NotThisProtocol)
        );
        let d = decode_any_default(&buf[..n]).unwrap();
        assert_eq!(d, IrCode::new(Protocol::NecExt, 0x1234, 0xAB));

        // Address where lo ^ hi == 0xFF is rejected by NEC-ext encoder.
        assert_eq!(
            encode_nec_ext(0xFB04, 0x08, &mut buf),
            Err(IrError::InvalidArg)
        );
    }

    #[test]
    fn nec_bit_error_parity_rejection() {
        let mut buf = [IrSpan::mark(0); MAX_SPANS];
        let n = encode_nec(0x04, 0x08, false, &mut buf).unwrap();
        // Flip bit 16 (command LSB) without flipping its complement.
        buf[3 + 16 * 2] = IrSpan::space(NEC_ONE_SPACE);
        assert_eq!(
            decode_nec(&buf[..n], DEFAULT_TOL_PCT),
            Err(IrError::ParityMismatch)
        );
        assert_eq!(decode_any_default(&buf[..n]), Err(IrError::ParityMismatch));
    }

    #[test]
    fn samsung32_roundtrip_and_parity_rejection() {
        let mut buf = [IrSpan::mark(0); MAX_SPANS];
        let n = encode_samsung(0x0707, 0x02, &mut buf).unwrap();
        assert_eq!(n, 67);
        assert_eq!(
            decode_nec(&buf[..n], DEFAULT_TOL_PCT),
            Err(IrError::NotThisProtocol)
        );
        assert_eq!(
            decode_any_default(&buf[..n]).unwrap(),
            IrCode::new(Protocol::Samsung, 0x0707, 0x02)
        );
        // Corrupt command complement bit.
        buf[3 + 24 * 2] = IrSpan::space(SAMSUNG_ZERO_SPACE);
        assert_eq!(
            decode_samsung(&buf[..n], DEFAULT_TOL_PCT),
            Err(IrError::ParityMismatch)
        );
    }

    #[test]
    fn rc5_and_rc5x_roundtrip_with_merged_spans() {
        let mut buf = [IrSpan::mark(0); MAX_SPANS];
        for toggle in [false, true] {
            for (addr, cmd) in [(0u8, 0u8), (0x1F, 0x3F), (0x05, 64), (0x12, 127)] {
                let n = encode_rc5(addr, cmd, toggle, &mut buf).unwrap();
                // Merged 1778 us spans appear whenever two adjacent half-bits match
                // (every case except all-ones with toggle=true, which alternates every half-bit).
                if !(toggle && addr == 0x1F && cmd == 0x3F) {
                    assert!(
                        buf[..n].iter().any(|s| s.us == RC5_HALF_US * 2),
                        "expected merged 1778 us span for toggle={toggle} addr={addr} cmd={cmd}"
                    );
                }
                let d = decode_any_default(&buf[..n]).unwrap();
                assert_eq!(d.protocol, Protocol::Rc5);
                assert_eq!(d.address, addr as u16);
                assert_eq!(d.command, cmd as u16);
                assert_eq!(d.toggle, toggle);
            }
        }
        assert_eq!(
            encode_rc5(0x20, 0, false, &mut buf),
            Err(IrError::InvalidArg)
        );
        assert_eq!(
            encode_rc5(0, 0x80, false, &mut buf),
            Err(IrError::InvalidArg)
        );
    }

    #[test]
    fn rc6_mode0_roundtrip_both_toggle_states() {
        let mut buf = [IrSpan::mark(0); MAX_SPANS];
        for toggle in [false, true] {
            for (ctrl, info) in [(0x00u8, 0x0Cu8), (0x80, 0x5C), (0xFF, 0xFF)] {
                let n = encode_rc6(ctrl, info, toggle, &mut buf).unwrap();
                // Verify double-width 2T/3T spans appear around the trailer.
                assert!(buf[2..n].iter().any(|s| s.us >= RC6_T_US * 2));
                let d = decode_any_default(&buf[..n]).unwrap();
                assert_eq!(d.protocol, Protocol::Rc6);
                assert_eq!(d.address, ctrl as u16);
                assert_eq!(d.command, info as u16);
                assert_eq!(d.toggle, toggle);
            }
        }
    }

    #[test]
    fn sirc_12_15_20_roundtrip() {
        let mut buf = [IrSpan::mark(0); MAX_SPANS];
        for (bits, addr, cmd) in [
            (12u8, 0x01u16, 0x15u8),
            (15, 0xA4, 0x7F),
            (20, 0x1A3B, 0x33),
        ] {
            let n = encode_sirc(addr, cmd, bits, &mut buf).unwrap();
            let d = decode_any_default(&buf[..n]).unwrap();
            assert_eq!(d.protocol, Protocol::Sirc);
            assert_eq!(d.bits, bits);
            assert_eq!(d.address, addr);
            assert_eq!(d.command, cmd as u16);
        }
        assert_eq!(encode_sirc(0x20, 0, 12, &mut buf), Err(IrError::InvalidArg));
        assert_eq!(encode_sirc(0, 0x80, 12, &mut buf), Err(IrError::InvalidArg));
        assert_eq!(encode_sirc(0, 0, 14, &mut buf), Err(IrError::InvalidArg));
    }

    #[test]
    fn sharp_roundtrip_and_inverted_frame_rejection() {
        let mut buf = [IrSpan::mark(0); MAX_SPANS];
        let n = encode_sharp(0x01, 0x12A, &mut buf).unwrap();
        assert_eq!(n, 63);
        let d = decode_any_default(&buf[..n]).unwrap();
        assert_eq!(d, IrCode::new(Protocol::Sharp, 0x01, 0x12A));

        // Corrupt a single bit in frame 2 (command region) so f1 ^ f2 != 0x7FE0.
        buf[32 + 5 * 2 + 1] = if buf[32 + 5 * 2 + 1].us == SHARP_ONE_SPACE {
            IrSpan::space(SHARP_ZERO_SPACE)
        } else {
            IrSpan::space(SHARP_ONE_SPACE)
        };
        assert_eq!(
            decode_sharp(&buf[..n], DEFAULT_TOL_PCT),
            Err(IrError::ParityMismatch)
        );
        assert_eq!(encode_sharp(0x20, 0, &mut buf), Err(IrError::InvalidArg));
        assert_eq!(encode_sharp(0, 0x200, &mut buf), Err(IrError::InvalidArg));
    }

    #[test]
    fn generic_encode_matches_and_rejects_small_buffer() {
        let mut buf = [IrSpan::mark(0); MAX_SPANS];
        let mut tiny = [IrSpan::mark(0); 2];
        let c = IrCode::new(Protocol::Nec, 0x10, 0x20);
        assert_eq!(encode(&c, &mut tiny), Err(IrError::BufferTooSmall));
        let n = encode(&c, &mut buf).unwrap();
        assert_eq!(decode_any_default(&buf[..n]).unwrap(), c);
    }

    #[test]
    fn unknown_and_empty_signals_fail_cleanly() {
        assert_eq!(decode_any_default(&[]), Err(IrError::NoMatch));
        let junk = [IrSpan::mark(500), IrSpan::space(500), IrSpan::mark(500)];
        assert_eq!(decode_any_default(&junk), Err(IrError::NoMatch));
    }
}
