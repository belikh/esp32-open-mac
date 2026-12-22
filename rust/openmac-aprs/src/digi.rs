//! WIDEn-N digipeater decision engine.
//!
//! [`Digipeater::evaluate`] is pure logic (no I/O) and always compiled. The
//! KISS transmit wrapper needs the `tx-lab` feature and a
//! [`crate::TxPermitToken`].

use crate::ax25::{Ax25Frame, Callsign, MAX_DIGIS};

/// Duplicate-suppression window in milliseconds.
pub const DEDUP_WINDOW_MS: u32 = 30_000;

/// Why a frame was not repeated.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DigiDropReason {
    /// Every digipeater entry already has its H bit set (or there is none).
    NoPathLeft,
    /// The frame originated from this station.
    OwnSource,
    /// This station already appears in the repeated part of the path.
    AlreadyRepeated,
    /// `WIDEn-N` with `n` above the limit, `N` above `n`, or `N == 0`.
    WideTrap,
    /// Next hop is neither this station nor a `WIDEn-N` alias.
    NotForUs,
    /// Same source, destination and information seen within 30 seconds.
    Duplicate,
}

/// Outcome of evaluating a received frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DigiDecision<'a> {
    /// Retransmit this updated frame.
    Repeat(Ax25Frame<'a>),
    /// Do not retransmit.
    Drop(DigiDropReason),
}

#[derive(Debug, Clone, Copy)]
struct Seen {
    hash: u32,
    at_ms: u32,
    used: bool,
}

/// A digipeater with `DEDUP` duplicate-table entries.
#[derive(Debug, Clone)]
pub struct Digipeater<const DEDUP: usize = 64> {
    my_call: Callsign,
    max_wide: u8,
    seen: [Seen; DEDUP],
    next: usize,
}

fn fnv1a(parts: &[&[u8]]) -> u32 {
    let mut h = 0x811C_9DC5u32;
    for p in parts {
        for &b in *p {
            h ^= u32::from(b);
            h = h.wrapping_mul(0x0100_0193);
        }
        // Separator so that field boundaries matter.
        h ^= 0xFF;
        h = h.wrapping_mul(0x0100_0193);
    }
    h
}

/// Parse `WIDEn` (call field) → `n` in `1..=9`.
fn wide_n(c: &Callsign) -> Option<u8> {
    if &c.call[..4] == b"WIDE" && c.call[4].is_ascii_digit() && c.call[5] == b' ' {
        Some(c.call[4] - b'0')
    } else {
        None
    }
}

impl<const DEDUP: usize> Digipeater<DEDUP> {
    /// A digipeater with the default `WIDEn` limit of 3.
    pub const fn new(my_call: Callsign) -> Self {
        Self {
            my_call,
            max_wide: 3,
            seen: [Seen { hash: 0, at_ms: 0, used: false }; DEDUP],
            next: 0,
        }
    }

    /// Set the largest accepted `n` in `WIDEn-N`.
    pub fn with_max_wide(mut self, max_wide: u8) -> Self {
        self.max_wide = max_wide;
        self
    }

    /// This station's callsign.
    pub const fn my_call(&self) -> &Callsign {
        &self.my_call
    }

    fn is_duplicate(&mut self, hash: u32, now_ms: u32) -> bool {
        for s in self.seen.iter_mut().filter(|s| s.used && s.hash == hash) {
            if now_ms.wrapping_sub(s.at_ms) < DEDUP_WINDOW_MS {
                return true;
            }
            s.used = false;
        }
        if DEDUP > 0 {
            self.seen[self.next] = Seen { hash, at_ms: now_ms, used: true };
            self.next = (self.next + 1) % DEDUP;
        }
        false
    }

    /// Decide what to do with `frame` heard at `now_ms` (wrapping clock).
    pub fn evaluate<'a>(&mut self, frame: &Ax25Frame<'a>, now_ms: u32) -> DigiDecision<'a> {
        use DigiDecision::Drop;
        use DigiDropReason as R;
        let nd = frame.digi_count as usize;
        let Some(first) = frame.path().iter().position(|d| !d.h_bit) else {
            return Drop(R::NoPathLeft);
        };
        if frame.src.same_station(&self.my_call) {
            return Drop(R::OwnSource);
        }
        if frame.path()[..first].iter().any(|d| d.same_station(&self.my_call)) {
            return Drop(R::AlreadyRepeated);
        }
        let mut out = *frame;
        let hop = frame.digis[first];
        let mut mine = self.my_call;
        mine.h_bit = true;
        if hop.same_station(&self.my_call) {
            // Explicitly addressed to us: just set the H bit.
            out.digis[first] = mine;
        } else if let Some(n) = wide_n(&hop) {
            let remaining = hop.ssid;
            if n == 0 || n > self.max_wide || remaining == 0 || remaining > n {
                return Drop(R::WideTrap);
            }
            let mut left = hop;
            left.ssid = remaining - 1;
            left.h_bit = left.ssid == 0;
            if nd < MAX_DIGIS {
                // Insert `my_call*` ahead of the decremented alias.
                for i in (first..nd).rev() {
                    out.digis[i + 1] = out.digis[i];
                }
                out.digis[first] = mine;
                out.digis[first + 1] = left;
                out.digi_count += 1;
            } else {
                out.digis[first] = left;
            }
        } else {
            return Drop(R::NotForUs);
        }
        let hash = fnv1a(&[
            &frame.src.call,
            &[frame.src.ssid],
            &frame.dest.call,
            &[frame.dest.ssid],
            frame.info,
        ]);
        if self.is_duplicate(hash, now_ms) {
            return Drop(R::Duplicate);
        }
        DigiDecision::Repeat(out)
    }

    /// Evaluate and, if repeating, encode a KISS data frame for `port` into
    /// `out`. Returns the length, or `None` when the frame is dropped.
    #[cfg(any(test, feature = "tx-lab"))]
    pub fn digipeat_kiss_tx(
        &mut self,
        _permit: &crate::TxPermitToken,
        frame: &Ax25Frame<'_>,
        now_ms: u32,
        port: u8,
        out: &mut [u8],
    ) -> Result<Option<usize>, crate::AprsError> {
        match self.evaluate(frame, now_ms) {
            DigiDecision::Drop(_) => Ok(None),
            DigiDecision::Repeat(f) => {
                let mut raw = [0u8; crate::ax25::MAX_RAW_FRAME];
                let n = crate::ax25::encode_ax25_raw(&f, &mut raw)?;
                crate::kiss::encode_kiss_frame(port, crate::kiss::CMD_DATA, &raw[..n], out).map(Some)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::TxPermitToken;

    fn cs(s: &str) -> Callsign {
        Callsign::parse(s.as_bytes()).unwrap()
    }

    fn frame<'a>(src: &str, path: &[&str], info: &'a [u8]) -> Ax25Frame<'a> {
        let p: std::vec::Vec<Callsign> = path.iter().map(|s| cs(s)).collect();
        Ax25Frame::ui(cs(src), cs("APRS"), &p, info).unwrap()
    }

    fn digi() -> Digipeater<8> {
        Digipeater::new(cs("VK4DIG-1"))
    }

    fn path_text(f: &Ax25Frame<'_>) -> std::string::String {
        let mut s = std::string::String::new();
        for d in f.path() {
            let mut b = [0u8; 12];
            let n = d.write_text(&mut b, true).unwrap();
            if !s.is_empty() {
                s.push(',');
            }
            s.push_str(core::str::from_utf8(&b[..n]).unwrap());
        }
        s
    }

    #[test]
    fn wide2_2_gets_traced_and_decremented() {
        let mut d = digi();
        let f = frame("VK4ABC", &["WIDE1-1", "WIDE2-2"], b"hi");
        // First hop WIDE1-1 is consumed first.
        let DigiDecision::Repeat(r) = d.evaluate(&f, 0) else { panic!() };
        assert_eq!(path_text(&r), "VK4DIG-1*,WIDE1*,WIDE2-2");
        let f2 = frame("VK4ABC", &["WIDE2-2"], b"other");
        let DigiDecision::Repeat(r) = d.evaluate(&f2, 0) else { panic!() };
        assert_eq!(path_text(&r), "VK4DIG-1*,WIDE2-1");
        let DigiDecision::Repeat(r2) = d.evaluate(&frame("VK4ABC", &["WIDE2-1"], b"x"), 0) else {
            panic!()
        };
        assert_eq!(path_text(&r2), "VK4DIG-1*,WIDE2*");
    }

    #[test]
    fn traps_and_loops() {
        let mut d = digi();
        for p in ["WIDE7-7", "WIDE4-1", "WIDE2-3", "WIDE2-0", "WIDE0-1"] {
            assert_eq!(
                d.evaluate(&frame("VK4ABC", &[p], b"a"), 0),
                DigiDecision::Drop(DigiDropReason::WideTrap),
                "{p}"
            );
        }
        assert_eq!(
            d.evaluate(&frame("VK4DIG-1", &["WIDE1-1"], b"a"), 0),
            DigiDecision::Drop(DigiDropReason::OwnSource)
        );
        let mut f = frame("VK4ABC", &["VK4DIG-1", "WIDE2-2"], b"a");
        f.digis[0].h_bit = true;
        assert_eq!(d.evaluate(&f, 0), DigiDecision::Drop(DigiDropReason::AlreadyRepeated));
        let mut f = frame("VK4ABC", &["WIDE2*"], b"a");
        f.digis[0].h_bit = true;
        assert_eq!(d.evaluate(&f, 0), DigiDecision::Drop(DigiDropReason::NoPathLeft));
        assert_eq!(
            d.evaluate(&frame("VK4ABC", &[], b"a"), 0),
            DigiDecision::Drop(DigiDropReason::NoPathLeft)
        );
        assert_eq!(
            d.evaluate(&frame("VK4ABC", &["RELAY"], b"a"), 0),
            DigiDecision::Drop(DigiDropReason::NotForUs)
        );
        assert!(matches!(
            Digipeater::<8>::new(cs("VK4DIG-1")).with_max_wide(7).evaluate(&frame("A1B", &["WIDE7-7"], b"a"), 0),
            DigiDecision::Repeat(_)
        ));
    }

    #[test]
    fn explicit_addressing() {
        let mut d = digi();
        let DigiDecision::Repeat(r) = d.evaluate(&frame("VK4ABC", &["VK4DIG-1", "WIDE2-1"], b"a"), 0) else {
            panic!()
        };
        assert_eq!(path_text(&r), "VK4DIG-1*,WIDE2-1");
    }

    #[test]
    fn duplicates_suppressed_for_30s_across_clock_wrap() {
        let mut d = digi();
        let t0 = u32::MAX - 10_000;
        let a = frame("VK4ABC", &["WIDE2-2"], b"same");
        // A different path but the same payload is still a duplicate.
        let b = frame("VK4ABC", &["WIDE1-1"], b"same");
        assert!(matches!(d.evaluate(&a, t0), DigiDecision::Repeat(_)));
        assert_eq!(d.evaluate(&b, t0.wrapping_add(15_000)), DigiDecision::Drop(DigiDropReason::Duplicate));
        // 30 s after t0 (wrapped past zero): allowed again.
        assert!(matches!(d.evaluate(&b, t0.wrapping_add(30_000)), DigiDecision::Repeat(_)));
        assert_eq!(d.evaluate(&a, t0.wrapping_add(31_000)), DigiDecision::Drop(DigiDropReason::Duplicate));
    }

    #[test]
    fn full_path_keeps_length_but_decrements() {
        let mut d = digi();
        let names = ["A1", "A2", "A3", "A4", "A5", "A6", "A7", "WIDE2-2"];
        let mut f = frame("VK4ABC", &names, b"a");
        for d in f.digis.iter_mut().take(7) {
            d.h_bit = true;
        }
        let DigiDecision::Repeat(r) = d.evaluate(&f, 0) else { panic!() };
        assert_eq!(r.digi_count, 8);
        assert_eq!(r.digis[7].ssid, 1);
        assert!(!r.digis[7].h_bit);
    }

    #[test]
    fn zero_sized_dedup_table_never_panics() {
        let mut d = Digipeater::<0>::new(cs("VK4DIG"));
        let f = frame("VK4ABC", &["WIDE1-1"], b"a");
        assert!(matches!(d.evaluate(&f, 0), DigiDecision::Repeat(_)));
        assert!(matches!(d.evaluate(&f, 1), DigiDecision::Repeat(_)));
        assert_eq!(d.my_call().call_bytes(), b"VK4DIG");
    }

    #[test]
    fn kiss_tx_wrapper_needs_permit_and_encodes() {
        let permit = TxPermitToken::acquire_lab_only();
        let mut d = digi();
        let f = frame("VK4ABC", &["WIDE1-1"], b"tx");
        let mut out = [0u8; 128];
        let n = d.digipeat_kiss_tx(&permit, &f, 0, 0, &mut out).unwrap().unwrap();
        assert_eq!(out[0], crate::kiss::FEND);
        assert_eq!(out[n - 1], crate::kiss::FEND);
        assert_eq!(d.digipeat_kiss_tx(&permit, &f, 1, 0, &mut out).unwrap(), None);
        let mut tiny = [0u8; 4];
        let f2 = frame("VK4ABC", &["WIDE1-1"], b"tx2");
        assert!(d.digipeat_kiss_tx(&permit, &f2, 2, 0, &mut tiny).is_err());
    }
}
