//! Raw OOK pulse sampler.
//!
//! Feed it level changes with microsecond timestamps from a GPIO edge interrupt
//! or a timer capture. It deglitches short spikes, coalesces same-level pulses,
//! and cuts frames at long idle gaps. Timestamps are `u32` microseconds compared
//! with `wrapping_sub`, so the 71-minute counter wrap is harmless.

#[cfg(any(test, feature = "tx-lab"))]
use crate::{RadioError, TxPermitToken};

/// One mark or space.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct OokPulse {
    /// `true` for carrier present (mark), `false` for absent (space).
    pub level: bool,
    /// Duration in microseconds.
    pub duration_us: u32,
}

/// Result of feeding an edge or idle poll to the sampler.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SamplerStatus {
    /// More edges are needed.
    Pending,
    /// A frame of this many pulses is ready; read it with [`OokPulseSampler::frame`].
    FrameReady(usize),
    /// The pulse buffer filled; the truncated frame is ready to read.
    Overflow,
}

/// Deglitching pulse sampler holding up to `N` pulses per frame.
#[derive(Debug, Clone)]
pub struct OokPulseSampler<const N: usize = 256> {
    pulses: [OokPulse; N],
    len: usize,
    min_glitch_us: u32,
    gap_timeout_us: u32,
    last_edge_us: u32,
    level: bool,
    have_edge: bool,
    ready: bool,
}

impl<const N: usize> OokPulseSampler<N> {
    /// Creates a sampler. Pulses shorter than `min_glitch_us` are absorbed; any
    /// pulse of at least `gap_timeout_us` ends the frame.
    pub const fn new(min_glitch_us: u32, gap_timeout_us: u32) -> Self {
        Self {
            pulses: [OokPulse {
                level: false,
                duration_us: 0,
            }; N],
            len: 0,
            min_glitch_us,
            gap_timeout_us,
            last_edge_us: 0,
            level: false,
            have_edge: false,
            ready: false,
        }
    }

    /// The pulses captured so far (or the finished frame after `FrameReady`).
    pub fn frame(&self) -> &[OokPulse] {
        &self.pulses[..self.len]
    }

    /// Discards the current frame.
    pub fn clear(&mut self) {
        self.len = 0;
        self.ready = false;
    }

    fn push_pulse(&mut self, level: bool, duration_us: u32) -> bool {
        if self.len > 0 && self.pulses[self.len - 1].level == level {
            let last = &mut self.pulses[self.len - 1];
            last.duration_us = last.duration_us.saturating_add(duration_us);
            return true;
        }
        if self.len == N {
            return false;
        }
        self.pulses[self.len] = OokPulse { level, duration_us };
        self.len += 1;
        true
    }

    /// Reports that the line changed to `new_level` at `timestamp_us`.
    ///
    /// A repeated level is ignored. A finished frame stays readable until the next
    /// edge arrives.
    pub fn push_edge(&mut self, timestamp_us: u32, new_level: bool) -> SamplerStatus {
        if self.ready {
            self.clear();
        }
        if !self.have_edge {
            self.have_edge = true;
            self.last_edge_us = timestamp_us;
            self.level = new_level;
            return SamplerStatus::Pending;
        }
        if new_level == self.level {
            return SamplerStatus::Pending;
        }
        let ended_level = self.level;
        let duration = timestamp_us.wrapping_sub(self.last_edge_us);
        self.last_edge_us = timestamp_us;
        self.level = new_level;

        if duration >= self.gap_timeout_us {
            if self.len > 0 {
                self.ready = true;
                return SamplerStatus::FrameReady(self.len);
            }
            return SamplerStatus::Pending;
        }
        let ok = if duration < self.min_glitch_us {
            // Absorb the spike into the opposite-level neighbour on either side.
            if self.len == 0 {
                true
            } else {
                self.push_pulse(!ended_level, duration)
            }
        } else {
            self.push_pulse(ended_level, duration)
        };
        if ok {
            SamplerStatus::Pending
        } else {
            self.ready = true;
            SamplerStatus::Overflow
        }
    }

    /// Flushes a pending frame when the line has been idle for `gap_timeout_us`.
    pub fn poll_idle(&mut self, now_us: u32) -> SamplerStatus {
        if self.ready || !self.have_edge || self.len == 0 {
            return SamplerStatus::Pending;
        }
        if now_us.wrapping_sub(self.last_edge_us) >= self.gap_timeout_us {
            self.ready = true;
            return SamplerStatus::FrameReady(self.len);
        }
        SamplerStatus::Pending
    }
}

/// Validates and normalises an OOK pulse train for transmission.
///
/// Merges adjacent same-level pulses, rejects zero-length pulses and frames longer
/// than `max_frame_us`, and returns the number of pulses written to `out`.
#[cfg(any(test, feature = "tx-lab"))]
pub fn encode_ook_tx_pulses(
    permit: &TxPermitToken,
    pulses: &[OokPulse],
    max_frame_us: u32,
    out: &mut [OokPulse],
) -> Result<usize, RadioError> {
    let _ = permit;
    let mut total: u64 = 0;
    let mut n = 0usize;
    for p in pulses {
        if p.duration_us == 0 {
            return Err(RadioError::InvalidArg);
        }
        total += u64::from(p.duration_us);
        if total > u64::from(max_frame_us) {
            return Err(RadioError::PayloadTooLarge);
        }
        if n > 0 && out.get(n - 1).is_some_and(|o| o.level == p.level) {
            out[n - 1].duration_us += p.duration_us;
            continue;
        }
        let slot = out.get_mut(n).ok_or(RadioError::BufferTooSmall)?;
        *slot = *p;
        n += 1;
    }
    Ok(n)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn feed(s: &mut OokPulseSampler<16>, edges: &[(u32, bool)]) -> SamplerStatus {
        let mut last = SamplerStatus::Pending;
        for &(t, l) in edges {
            last = s.push_edge(t, l);
        }
        last
    }

    #[test]
    fn frames_on_gap() {
        let mut s = OokPulseSampler::<16>::new(50, 5_000);
        // idle->mark at 0, space at 400, mark at 800, space at 1200, mark after a long gap.
        let st = feed(&mut s, &[(0, true), (400, false), (800, true), (1_200, false), (10_000, true)]);
        assert_eq!(st, SamplerStatus::FrameReady(3));
        assert_eq!(s.frame().len(), 3);
        assert_eq!(s.frame()[0], OokPulse { level: true, duration_us: 400 });
        assert_eq!(s.frame()[2], OokPulse { level: true, duration_us: 400 });
    }

    #[test]
    fn glitch_is_coalesced() {
        let mut s = OokPulseSampler::<16>::new(50, 5_000);
        // 400 us mark, 10 us spike low, mark continues for 300 us, then space.
        feed(&mut s, &[(0, true), (400, false), (410, true), (710, false), (1_100, true)]);
        s.poll_idle(1_100 + 6_000);
        assert_eq!(
            s.frame(),
            &[
                OokPulse { level: true, duration_us: 710 },
                OokPulse { level: false, duration_us: 390 },
            ]
        );
    }

    #[test]
    fn glitch_across_u32_wrap() {
        let mut s = OokPulseSampler::<16>::new(50, 5_000);
        let t0 = u32::MAX - 100;
        let edges = [
            (t0, true),
            (t0.wrapping_add(400), false),
            (t0.wrapping_add(410), true),
            (t0.wrapping_add(710), false),
            (t0.wrapping_add(1_100), true),
        ];
        feed(&mut s, &edges);
        assert_eq!(s.poll_idle(t0.wrapping_add(8_000)), SamplerStatus::FrameReady(2));
        assert_eq!(s.frame()[0].duration_us, 710);
        assert_eq!(s.frame()[1].duration_us, 390);
    }

    #[test]
    fn leading_glitch_dropped_and_repeated_level_ignored() {
        let mut s = OokPulseSampler::<16>::new(50, 5_000);
        feed(&mut s, &[(0, false), (10, true), (10, true), (500, false), (900, true)]);
        assert_eq!(s.frame(), &[OokPulse { level: true, duration_us: 490 }, OokPulse { level: false, duration_us: 400 }]);
    }

    #[test]
    fn overflow_is_reported() {
        let mut s = OokPulseSampler::<4>::new(10, 5_000);
        let mut t = 0u32;
        let mut level = true;
        let mut status = SamplerStatus::Pending;
        for _ in 0..8 {
            status = s.push_edge(t, level);
            t += 200;
            level = !level;
            if status == SamplerStatus::Overflow {
                break;
            }
        }
        assert_eq!(status, SamplerStatus::Overflow);
        assert_eq!(s.frame().len(), 4);
    }

    #[test]
    fn encode_merges_and_validates() {
        let p = TxPermitToken::acquire_lab_only();
        let src = [
            OokPulse { level: true, duration_us: 100 },
            OokPulse { level: true, duration_us: 50 },
            OokPulse { level: false, duration_us: 200 },
        ];
        let mut out = [OokPulse::default(); 4];
        assert_eq!(encode_ook_tx_pulses(&p, &src, 1_000, &mut out), Ok(2));
        assert_eq!(out[0].duration_us, 150);
        assert_eq!(encode_ook_tx_pulses(&p, &src, 300, &mut out), Err(RadioError::PayloadTooLarge));
        let mut tiny = [OokPulse::default(); 1];
        assert_eq!(encode_ook_tx_pulses(&p, &src, 1_000, &mut tiny), Err(RadioError::BufferTooSmall));
        let zero = [OokPulse { level: true, duration_us: 0 }];
        assert_eq!(encode_ook_tx_pulses(&p, &zero, 1_000, &mut out), Err(RadioError::InvalidArg));
    }
}
