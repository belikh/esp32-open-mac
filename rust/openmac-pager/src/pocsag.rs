//! POCSAG receive path: bit slicer, frame-sync search, codeword repair,
//! multi-RIC filtering and numeric/alphanumeric message assembly.
//!
//! The decoder is a pure bit-in / message-out state machine and never
//! allocates; the caller supplies the message capacity as a const generic.

use crate::bch::{codeword_data, pocsag_repair_codeword};
use crate::PagerError;

/// Frame synchronisation codeword.
pub const FSC: u32 = 0x7CD2_15D8;
/// Frame synchronisation codeword as seen on an inverted FSK channel.
pub const FSC_INVERTED: u32 = !FSC;
/// Idle codeword. Its MSB is `0`, so it must be tested *before* the
/// address/message discrimination.
pub const POCSAG_IDLE: u32 = 0x7A89_C197;
/// Maximum Hamming distance accepted when matching the frame sync word.
pub const SYNC_TOLERANCE: u32 = 2;
/// Codewords in one batch (8 frames of 2).
pub const CODEWORDS_PER_BATCH: usize = 16;

/// Supported POCSAG bit rates.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PocsagBaud {
    Bps512,
    Bps1200,
    Bps2400,
}

impl PocsagBaud {
    /// Bits per second.
    pub const fn bps(self) -> u32 {
        match self {
            Self::Bps512 => 512,
            Self::Bps1200 => 1200,
            Self::Bps2400 => 2400,
        }
    }

    /// Look up from a bit rate.
    pub const fn from_bps(bps: u32) -> Option<Self> {
        match bps {
            512 => Some(Self::Bps512),
            1200 => Some(Self::Bps1200),
            2400 => Some(Self::Bps2400),
            _ => None,
        }
    }

    /// Pick the nearest standard rate for a measured symbol period.
    pub const fn nearest_from_period_us(period_us: u32) -> Option<Self> {
        if period_us == 0 {
            return None;
        }
        let bps = 1_000_000 / period_us;
        if bps < 350 {
            None
        } else if bps < 800 {
            Some(Self::Bps512)
        } else if bps < 1700 {
            Some(Self::Bps1200)
        } else if bps <= 3400 {
            Some(Self::Bps2400)
        } else {
            None
        }
    }
}

/// Integrate-and-decide bit slicer for a sampled FM discriminator output.
///
/// Free-runs at the nominal symbol rate, re-centring on zero crossings that
/// fall near a symbol boundary, and emits one decision per symbol at the
/// middle of the bit. Output polarity is "positive sample = `true`".
#[derive(Debug, Clone)]
pub struct FskBitSlicer {
    sps_q8: u32,
    phase_q8: u32,
    emitted: bool,
    prev_positive: bool,
}

impl FskBitSlicer {
    /// Create a slicer for `sample_rate_hz` input at `baud`.
    pub fn new(sample_rate_hz: u32, baud: PocsagBaud) -> Result<Self, PagerError> {
        if sample_rate_hz < baud.bps() * 4 || sample_rate_hz > 8_000_000 {
            return Err(PagerError::InvalidArg);
        }
        Ok(Self {
            sps_q8: ((u64::from(sample_rate_hz) << 8) / u64::from(baud.bps())) as u32,
            phase_q8: 0,
            emitted: false,
            prev_positive: false,
        })
    }

    /// Feed one sample; returns a bit when a symbol decision is due.
    pub fn push_sample(&mut self, sample: i16) -> Option<bool> {
        let positive = sample > 0;
        if positive != self.prev_positive {
            let near_boundary =
                self.phase_q8 < self.sps_q8 / 4 || self.phase_q8 > self.sps_q8 / 4 * 3;
            if near_boundary {
                self.phase_q8 = 0;
                self.emitted = false;
            }
        }
        self.prev_positive = positive;
        let mut out = None;
        if !self.emitted && self.phase_q8 >= self.sps_q8 / 2 {
            self.emitted = true;
            out = Some(positive);
        }
        self.phase_q8 += 256;
        if self.phase_q8 >= self.sps_q8 {
            self.phase_q8 -= self.sps_q8;
            self.emitted = false;
        }
        out
    }
}

/// A fixed-capacity set of RICs to accept. An empty filter accepts all.
#[derive(Debug, Clone)]
pub struct MultiRicFilter<const MAX: usize = 8> {
    rics: [u32; MAX],
    len: usize,
}

impl<const MAX: usize> Default for MultiRicFilter<MAX> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const MAX: usize> MultiRicFilter<MAX> {
    /// An empty (accept-all) filter.
    pub const fn new() -> Self {
        Self { rics: [0; MAX], len: 0 }
    }

    /// Add a RIC (21-bit range); duplicates are ignored.
    pub fn add(&mut self, ric: u32) -> Result<(), PagerError> {
        if ric > 0x1F_FFFF {
            return Err(PagerError::InvalidArg);
        }
        if self.rics[..self.len].contains(&ric) {
            return Ok(());
        }
        if self.len == MAX {
            return Err(PagerError::FilterFull);
        }
        self.rics[self.len] = ric;
        self.len += 1;
        Ok(())
    }

    /// Remove all entries (back to accept-all).
    pub fn clear(&mut self) {
        self.len = 0;
    }

    /// Number of RICs configured.
    pub const fn len(&self) -> usize {
        self.len
    }

    /// `true` when no RIC is configured.
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Whether a message to `ric` should be delivered.
    pub fn matches(&self, ric: u32) -> bool {
        self.len == 0 || self.rics[..self.len].contains(&ric)
    }
}

/// Message body format selected by the address function bits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MessageKind {
    /// Function 0: BCD digits.
    Numeric,
    /// Functions 1 and 2: tone only; the body is ignored.
    Tone,
    /// Function 3: 7-bit ASCII.
    Alpha,
}

impl MessageKind {
    /// Map the two function bits of an address codeword.
    pub const fn from_function(func: u8) -> Self {
        match func & 3 {
            0 => Self::Numeric,
            3 => Self::Alpha,
            _ => Self::Tone,
        }
    }
}

/// A completed page, borrowed from the decoder's buffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PagerMessage<'a> {
    pub ric: u32,
    pub func: u8,
    pub kind: MessageKind,
    pub text: &'a [u8],
    /// Total bit errors repaired across the address and message codewords.
    pub repaired_bits: u16,
    /// Body was cut short by a full buffer or an unrepairable codeword.
    pub truncated: bool,
}

/// Counters useful for diagnostics.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DecoderStats {
    pub batches: u32,
    pub messages: u32,
    pub repaired_words: u32,
    pub uncorrectable_words: u32,
    pub sync_losses: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    Hunting,
    Words,
    Sync,
}

const NUMERIC_CHARS: &[u8; 16] = b"0123456789*U -][";

#[inline]
fn hamming(a: u32, b: u32) -> u32 {
    (a ^ b).count_ones()
}

/// Streaming POCSAG decoder with `N` bytes of message storage.
#[derive(Debug, Clone)]
pub struct PocsagDecoder<const N: usize = 128> {
    filter: MultiRicFilter<8>,
    sr: u32,
    phase: Phase,
    inverted: bool,
    acc: u32,
    acc_bits: u8,
    word_idx: u8,
    // Pending message state.
    active: bool,
    keep: bool,
    ended: bool,
    truncated: bool,
    ric: u32,
    func: u8,
    kind: MessageKind,
    repaired_bits: u16,
    len: usize,
    alpha_acc: u8,
    alpha_bits: u8,
    buf: [u8; N],
    stats: DecoderStats,
}

impl<const N: usize> Default for PocsagDecoder<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> PocsagDecoder<N> {
    /// A decoder accepting all RICs.
    pub const fn new() -> Self {
        Self {
            filter: MultiRicFilter::new(),
            sr: 0,
            phase: Phase::Hunting,
            inverted: false,
            acc: 0,
            acc_bits: 0,
            word_idx: 0,
            active: false,
            keep: false,
            ended: false,
            truncated: false,
            ric: 0,
            func: 0,
            kind: MessageKind::Numeric,
            repaired_bits: 0,
            len: 0,
            alpha_acc: 0,
            alpha_bits: 0,
            buf: [0; N],
            stats: DecoderStats {
                batches: 0,
                messages: 0,
                repaired_words: 0,
                uncorrectable_words: 0,
                sync_losses: 0,
            },
        }
    }

    /// Mutable access to the RIC filter.
    pub fn filter_mut(&mut self) -> &mut MultiRicFilter<8> {
        &mut self.filter
    }

    /// Diagnostic counters.
    pub const fn stats(&self) -> DecoderStats {
        self.stats
    }

    /// `true` once frame sync has been found and not yet lost.
    pub fn is_synchronised(&self) -> bool {
        self.phase != Phase::Hunting
    }

    /// `true` if the channel polarity was detected as inverted.
    pub const fn is_inverted(&self) -> bool {
        self.inverted
    }

    /// Feed bytes, most significant bit first.
    pub fn push_bytes<F: FnMut(&PagerMessage<'_>)>(&mut self, bytes: &[u8], mut on_message: F) {
        for &b in bytes {
            for i in (0..8).rev() {
                self.push_bit(b >> i & 1 != 0, &mut on_message);
            }
        }
    }

    /// Feed one demodulated bit.
    pub fn push_bit<F: FnMut(&PagerMessage<'_>)>(&mut self, bit: bool, on_message: &mut F) {
        if self.phase == Phase::Hunting {
            self.sr = (self.sr << 1) | u32::from(bit);
            if hamming(self.sr, FSC) <= SYNC_TOLERANCE {
                self.lock(false);
            } else if hamming(self.sr, FSC_INVERTED) <= SYNC_TOLERANCE {
                self.lock(true);
            }
            return;
        }
        let b = bit ^ self.inverted;
        self.acc = (self.acc << 1) | u32::from(b);
        self.acc_bits += 1;
        if self.acc_bits == 32 {
            let w = self.acc;
            self.acc = 0;
            self.acc_bits = 0;
            match self.phase {
                Phase::Words => {
                    self.handle_codeword(w, on_message);
                    self.word_idx += 1;
                    if self.word_idx as usize == CODEWORDS_PER_BATCH {
                        self.phase = Phase::Sync;
                    }
                }
                Phase::Sync => {
                    if hamming(w, FSC) <= SYNC_TOLERANCE {
                        self.stats.batches += 1;
                        self.word_idx = 0;
                        self.phase = Phase::Words;
                    } else {
                        self.flush(on_message);
                        self.stats.sync_losses += 1;
                        self.phase = Phase::Hunting;
                        self.sr = if self.inverted { !w } else { w };
                    }
                }
                Phase::Hunting => {}
            }
        }
    }

    /// Deliver any message still being assembled (call at end of stream).
    pub fn finish<F: FnMut(&PagerMessage<'_>)>(&mut self, mut on_message: F) {
        self.flush(&mut on_message);
    }

    fn lock(&mut self, inverted: bool) {
        self.inverted = inverted;
        self.phase = Phase::Words;
        self.acc = 0;
        self.acc_bits = 0;
        self.word_idx = 0;
        self.stats.batches += 1;
    }

    fn flush<F: FnMut(&PagerMessage<'_>)>(&mut self, on_message: &mut F) {
        if !self.active {
            return;
        }
        self.active = false;
        if !self.keep {
            return;
        }
        let mut end = self.len;
        if self.kind == MessageKind::Numeric {
            while end > 0 && self.buf[end - 1] == b' ' {
                end -= 1;
            }
        }
        self.stats.messages += 1;
        on_message(&PagerMessage {
            ric: self.ric,
            func: self.func,
            kind: self.kind,
            text: &self.buf[..end],
            repaired_bits: self.repaired_bits,
            truncated: self.truncated,
        });
    }

    fn handle_codeword<F: FnMut(&PagerMessage<'_>)>(&mut self, raw: u32, on_message: &mut F) {
        let (word, errs) = match pocsag_repair_codeword(raw) {
            Ok(v) => v,
            Err(_) => {
                self.stats.uncorrectable_words += 1;
                if self.active {
                    self.truncated = true;
                    self.ended = true;
                }
                return;
            }
        };
        if errs > 0 {
            self.stats.repaired_words += 1;
        }
        // The idle word has bit 31 clear, so it must be recognised first.
        if word == POCSAG_IDLE {
            self.flush(on_message);
            return;
        }
        if word >> 31 == 0 {
            self.flush(on_message);
            let frame = u32::from(self.word_idx >> 1);
            self.ric = ((word >> 13) & 0x3_FFFF) * 8 + frame;
            self.func = ((word >> 11) & 3) as u8;
            self.kind = MessageKind::from_function(self.func);
            self.keep = self.filter.matches(self.ric);
            self.active = true;
            self.ended = self.kind == MessageKind::Tone;
            self.truncated = false;
            self.repaired_bits = u16::from(errs);
            self.len = 0;
            self.alpha_acc = 0;
            self.alpha_bits = 0;
        } else if self.active {
            self.repaired_bits += u16::from(errs);
            if !self.ended && self.keep {
                self.append(codeword_data(word) & 0xF_FFFF);
            }
        }
    }

    fn push_char(&mut self, c: u8) {
        if self.len < N {
            self.buf[self.len] = c;
            self.len += 1;
        } else {
            self.truncated = true;
            self.ended = true;
        }
    }

    fn append(&mut self, payload: u32) {
        match self.kind {
            MessageKind::Numeric => {
                for k in 0..5 {
                    let nib = ((payload >> (16 - 4 * k)) & 0xF) as u8;
                    // Digits are sent least significant bit first.
                    let d = nib.reverse_bits() >> 4;
                    self.push_char(NUMERIC_CHARS[d as usize]);
                }
            }
            MessageKind::Alpha => {
                for i in (0..20).rev() {
                    let bit = ((payload >> i) & 1) as u8;
                    self.alpha_acc |= bit << self.alpha_bits;
                    self.alpha_bits += 1;
                    if self.alpha_bits == 7 {
                        let c = self.alpha_acc;
                        self.alpha_acc = 0;
                        self.alpha_bits = 0;
                        match c {
                            0x04 => {
                                self.ended = true;
                                return;
                            }
                            0x00 => {}
                            _ => self.push_char(c),
                        }
                        if self.ended {
                            return;
                        }
                    }
                }
            }
            MessageKind::Tone => {}
        }
    }
}

#[cfg(test)]
pub(crate) mod testutil {
    use crate::bch::pocsag_encode_codeword;
    use super::*;
    use std::vec::Vec;

    pub fn address(ric: u32, func: u8) -> (u32, usize) {
        let frame = (ric & 7) as usize;
        let data = ((ric >> 3) << 2 | u32::from(func & 3)) & 0xF_FFFF;
        (pocsag_encode_codeword(data), frame)
    }

    pub fn msg_word(payload20: u32) -> u32 {
        pocsag_encode_codeword((1 << 20) | (payload20 & 0xF_FFFF))
    }

    pub fn numeric_words(s: &[u8]) -> Vec<u32> {
        let mut out = Vec::new();
        for chunk in s.chunks(5) {
            let mut p = 0u32;
            for k in 0..5 {
                let c = chunk.get(k).copied().unwrap_or(b' ');
                let d = NUMERIC_CHARS.iter().position(|&x| x == c).unwrap() as u8;
                let nib = u32::from(d.reverse_bits() >> 4);
                p |= nib << (16 - 4 * k);
            }
            out.push(msg_word(p));
        }
        out
    }

    pub fn alpha_words(s: &[u8]) -> Vec<u32> {
        let mut bits = Vec::new();
        for &c in s.iter().chain(core::iter::once(&0x04u8)) {
            for i in 0..7 {
                bits.push((c >> i) & 1);
            }
        }
        while bits.len() % 20 != 0 {
            bits.push(0);
        }
        bits.chunks(20)
            .map(|ch| msg_word(ch.iter().fold(0u32, |a, &b| (a << 1) | u32::from(b))))
            .collect()
    }

    /// Build a bit stream: preamble, then batches carrying the given
    /// (frame, words) message starting at `frame`.
    pub fn build_stream(first_frame: usize, words: &[u32]) -> Vec<u32> {
        // Returns a sequence of 32-bit units: preamble words then FSC + 16 words ...
        let mut units = Vec::new();
        units.extend(core::iter::repeat_n(0xAAAA_AAAA, 18));
        let mut slots: Vec<u32> = std::vec![POCSAG_IDLE; first_frame * 2];
        slots.extend_from_slice(words);
        while !slots.len().is_multiple_of(16) {
            slots.push(POCSAG_IDLE);
        }
        for batch in slots.chunks(16) {
            units.push(FSC);
            units.extend_from_slice(batch);
        }
        units
    }

    pub fn to_bits(units: &[u32]) -> Vec<bool> {
        units
            .iter()
            .flat_map(|w| (0..32).rev().map(move |i| (w >> i) & 1 != 0))
            .collect()
    }

    pub fn decode(bits: &[bool], filter: &[u32]) -> Vec<(u32, MessageKind, Vec<u8>, bool)> {
        let mut dec = PocsagDecoder::<128>::new();
        for &r in filter {
            dec.filter_mut().add(r).unwrap();
        }
        let mut out = Vec::new();
        let mut cb = |m: &PagerMessage<'_>| out.push((m.ric, m.kind, m.text.to_vec(), m.truncated));
        for &b in bits {
            dec.push_bit(b, &mut cb);
        }
        dec.finish(&mut cb);
        out
    }
}

#[cfg(test)]
mod tests {
    use super::testutil::*;
    use super::*;
    use std::vec::Vec;

    #[test]
    fn idle_never_parsed_as_address() {
        let bits = to_bits(&build_stream(0, &[POCSAG_IDLE; 4]));
        assert!(decode(&bits, &[]).is_empty());
        let mut dec = PocsagDecoder::<16>::new();
        let mut n = 0;
        for b in bits {
            dec.push_bit(b, &mut |_: &PagerMessage<'_>| n += 1);
        }
        assert_eq!(n, 0);
        assert!(dec.is_synchronised());
    }

    #[test]
    fn numeric_message_round_trip() {
        let (a, frame) = address(1_234_000, 0);
        let mut words = std::vec![a];
        words.extend(numeric_words(b"12345 120   382"));
        let units = build_stream(frame, &words);
        let out = decode(&to_bits(&units), &[]);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].0, 1_234_000);
        assert_eq!(out[0].1, MessageKind::Numeric);
        assert_eq!(out[0].2, b"12345 120   382");
    }

    #[test]
    fn alpha_message_spanning_batches_and_fsc() {
        let text = b"The quick brown fox jumps over the lazy dog 0123456789 and a long tail";
        let (a, frame) = address(2_504, 3);
        let mut words = std::vec![a];
        words.extend(alpha_words(text));
        assert!(words.len() + frame * 2 > 16);
        let out = decode(&to_bits(&build_stream(frame, &words)), &[]);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].0, 2_504);
        assert_eq!(out[0].1, MessageKind::Alpha);
        assert_eq!(out[0].2, text);
        assert!(!out[0].3);
    }

    #[test]
    fn inverted_stream_decodes() {
        let (a, frame) = address(4_000, 3);
        let mut words = std::vec![a];
        words.extend(alpha_words(b"inverted"));
        let bits: Vec<bool> = to_bits(&build_stream(frame, &words)).iter().map(|b| !b).collect();
        let out = decode(&bits, &[]);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].2, b"inverted");
    }

    #[test]
    fn repairs_two_bit_errors_in_each_word() {
        let (a, frame) = address(777, 3);
        let mut words = std::vec![a];
        words.extend(alpha_words(b"error test"));
        for w in words.iter_mut() {
            *w ^= (1 << 3) | (1 << 29);
        }
        let out = decode(&to_bits(&build_stream(frame, &words)), &[]);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].2, b"error test");
    }

    #[test]
    fn three_bit_error_truncates_and_flags() {
        let (a, frame) = address(777, 3);
        let mut words = std::vec![a];
        words.extend(alpha_words(b"abcdefghijklmnopqrstuvwxyz"));
        words[2] ^= 0b1110_0000;
        let out = decode(&to_bits(&build_stream(frame, &words)), &[]);
        assert_eq!(out.len(), 1);
        assert!(out[0].3);
        assert!(out[0].2.len() < 26);
    }

    #[test]
    fn multi_ric_filter_selects() {
        let (a1, f1) = address(100, 0);
        let (a2, f2) = address(101, 0);
        assert_eq!(f1, 4);
        assert_eq!(f2, 5);
        // Two messages in one batch: frame 4 and frame 5 words.
        let mut slots = std::vec![POCSAG_IDLE; 8];
        slots.push(a1);
        slots.extend(numeric_words(b"111"));
        slots.push(a2);
        slots.extend(numeric_words(b"222"));
        let units = build_stream(0, &slots);
        let bits = to_bits(&units);
        let all = decode(&bits, &[]);
        assert_eq!(all.len(), 2);
        let only = decode(&bits, &[101, 999]);
        assert_eq!(only.len(), 1);
        assert_eq!((only[0].0, &only[0].2[..]), (101, &b"222"[..]));
    }

    #[test]
    fn filter_limits_and_duplicates() {
        let mut f = MultiRicFilter::<2>::new();
        assert!(f.matches(5));
        f.add(1).unwrap();
        f.add(1).unwrap();
        f.add(2).unwrap();
        assert_eq!(f.add(3), Err(PagerError::FilterFull));
        assert_eq!(f.add(1 << 22), Err(PagerError::InvalidArg));
        assert!(f.matches(2) && !f.matches(3));
        assert_eq!(f.len(), 2);
        f.clear();
        assert!(f.is_empty());
    }

    #[test]
    fn small_buffer_flags_truncation() {
        let (a, frame) = address(9, 3);
        let mut words = std::vec![a];
        words.extend(alpha_words(b"0123456789012345678901234567890"));
        let mut dec = PocsagDecoder::<8>::new();
        let mut got = None;
        let bits = to_bits(&build_stream(frame, &words));
        let mut cb = |m: &PagerMessage<'_>| got = Some((m.text.to_vec(), m.truncated));
        for b in bits {
            dec.push_bit(b, &mut cb);
        }
        dec.finish(&mut cb);
        assert_eq!(got.unwrap(), (b"01234567".to_vec(), true));
    }

    #[test]
    fn push_bytes_matches_push_bit() {
        let (a, frame) = address(55, 0);
        let mut words = std::vec![a];
        words.extend(numeric_words(b"98765"));
        let units = build_stream(frame, &words);
        let bytes: Vec<u8> = units.iter().flat_map(|w| w.to_be_bytes()).collect();
        let mut dec = PocsagDecoder::<32>::new();
        let mut text = Vec::new();
        dec.push_bytes(&bytes, |m| text = m.text.to_vec());
        dec.finish(|m| text = m.text.to_vec());
        assert_eq!(text, b"98765");
    }

    fn slicer_round_trip(fs: u32, baud: PocsagBaud) {
        let (a, frame) = address(31_337, 3);
        let mut words = std::vec![a];
        words.extend(alpha_words(b"slicer"));
        let bits = to_bits(&build_stream(frame, &words));
        let mut slicer = FskBitSlicer::new(fs, baud).unwrap();
        let mut dec = PocsagDecoder::<64>::new();
        let mut text = Vec::new();
        let sps = fs as f64 / baud.bps() as f64;
        let total = (bits.len() as f64 * sps) as usize;
        for n in 0..total {
            let bit = bits[(n as f64 / sps) as usize];
            let s: i16 = if bit { 8000 } else { -8000 };
            if let Some(b) = slicer.push_sample(s) {
                dec.push_bit(b, &mut |m| text = m.text.to_vec());
            }
        }
        dec.finish(|m| text = m.text.to_vec());
        assert_eq!(text, b"slicer", "{baud:?}");
    }

    #[test]
    fn slicer_all_bauds() {
        slicer_round_trip(48_000, PocsagBaud::Bps512);
        slicer_round_trip(48_000, PocsagBaud::Bps1200);
        slicer_round_trip(48_000, PocsagBaud::Bps2400);
        slicer_round_trip(22_050, PocsagBaud::Bps1200);
    }

    #[test]
    fn baud_helpers() {
        assert_eq!(PocsagBaud::from_bps(1200), Some(PocsagBaud::Bps1200));
        assert_eq!(PocsagBaud::from_bps(300), None);
        assert_eq!(PocsagBaud::nearest_from_period_us(833), Some(PocsagBaud::Bps1200));
        assert_eq!(PocsagBaud::nearest_from_period_us(1953), Some(PocsagBaud::Bps512));
        assert_eq!(PocsagBaud::nearest_from_period_us(417), Some(PocsagBaud::Bps2400));
        assert_eq!(PocsagBaud::nearest_from_period_us(0), None);
        assert!(FskBitSlicer::new(1000, PocsagBaud::Bps1200).is_err());
    }

    #[test]
    fn sync_tolerates_two_bit_errors() {
        let (a, frame) = address(12, 3);
        let mut words = std::vec![a];
        words.extend(alpha_words(b"hi"));
        let mut units = build_stream(frame, &words);
        for u in units.iter_mut().filter(|u| **u == FSC) {
            *u ^= 0x8000_0001;
        }
        assert_eq!(decode(&to_bits(&units), &[])[0].2, b"hi");
    }
}
