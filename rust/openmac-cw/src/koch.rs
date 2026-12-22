//! Koch-method CW trainer with the standard 40-character sequence, seeded `xorshift64`
//! 5-character group generator, ARRL Farnsworth timing, and permille accuracy scoring.

use crate::{CwError, CwResult};

/// Standard 40-character Koch character introduction order.
pub const KOCH_ORDER: [u8; 40] = *b"KMRSUAPTLOWI.NJEF0Y,VG5/Q9ZH38B?427C1D6X";
/// Minimum Koch level (two characters: `K`, `M`).
pub const KOCH_MIN_LEVEL: u8 = 2;
/// Maximum Koch level (all 40 characters).
pub const KOCH_MAX_LEVEL: u8 = 40;
/// Accuracy threshold (permille) required to advance to the next Koch level.
pub const KOCH_ADVANCE_PERMILLE: u16 = 900;

/// Minimal deterministic `xorshift64` PRNG for zero-dependency `#![no_std]` group generation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Xorshift64(u64);

impl Xorshift64 {
    /// Construct a new PRNG from `seed` (a zero seed is mapped to a fixed non-zero constant).
    #[inline]
    pub const fn new(seed: u64) -> Self {
        Self(if seed == 0 {
            0x9E37_79B9_7F4A_7C15
        } else {
            seed
        })
    }

    /// Generate the next pseudo-random `u64`.
    #[inline]
    pub fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
}

/// ARRL Farnsworth element and spacing durations in milliseconds.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct FarnsworthTiming {
    pub dit_ms: f32,
    pub dah_ms: f32,
    pub element_space_ms: f32,
    pub char_space_ms: f32,
    pub word_space_ms: f32,
}

/// Stateful Koch-method CW practice trainer.
#[derive(Debug, Clone, Copy)]
pub struct KochTrainer {
    level: u8,
    char_wpm: u8,
    eff_wpm: u8,
    rng: Xorshift64,
}

impl KochTrainer {
    /// Construct a trainer starting at Koch level `2` (`K`, `M`).
    pub fn new(char_wpm: u8, eff_wpm: u8, seed: u64) -> CwResult<Self> {
        if !(5..=60).contains(&char_wpm) || eff_wpm < 3 || eff_wpm > char_wpm {
            return Err(CwError::InvalidArg);
        }
        Ok(Self {
            level: KOCH_MIN_LEVEL,
            char_wpm,
            eff_wpm,
            rng: Xorshift64::new(seed),
        })
    }

    /// Return the current Koch level (`2..=40`).
    #[inline]
    pub fn level(&self) -> u8 {
        self.level
    }

    /// Explicitly set the Koch level (`2..=40`).
    pub fn set_level(&mut self, level: u8) -> CwResult<()> {
        if !(KOCH_MIN_LEVEL..=KOCH_MAX_LEVEL).contains(&level) {
            return Err(CwError::InvalidArg);
        }
        self.level = level;
        Ok(())
    }

    /// Return the character speed in WPM.
    #[inline]
    pub fn char_wpm(&self) -> u8 {
        self.char_wpm
    }

    /// Return the effective overall Farnsworth speed in WPM.
    #[inline]
    pub fn eff_wpm(&self) -> u8 {
        self.eff_wpm
    }

    /// Return the slice of currently unlocked Koch characters.
    #[inline]
    pub fn active_chars(&self) -> &[u8] {
        &KOCH_ORDER[..self.level as usize]
    }

    /// Compute ARRL Farnsworth element and spacing timings in milliseconds.
    pub fn farnsworth_timing_ms(&self) -> FarnsworthTiming {
        let c = self.char_wpm as f32;
        let e = self.eff_wpm as f32;
        let dit_ms = 1_200.0 / c;
        let (char_space_ms, word_space_ms) = if e < c {
            let ta_s = (60.0 * c - 37.2 * e) / (c * e);
            let tc_ms = (3.0 * ta_s / 19.0) * 1_000.0;
            let tw_ms = (7.0 * ta_s / 19.0) * 1_000.0;
            (tc_ms, tw_ms)
        } else {
            (3.0 * dit_ms, 7.0 * dit_ms)
        };
        FarnsworthTiming {
            dit_ms,
            dah_ms: 3.0 * dit_ms,
            element_space_ms: dit_ms,
            char_space_ms,
            word_space_ms,
        }
    }

    /// Generate a single 5-character practice group drawn uniformly from active Koch chars.
    pub fn generate_group(&mut self, out: &mut [u8; 5]) {
        let count = self.level as u64;
        for slot in out.iter_mut() {
            let idx = (self.rng.next_u64() % count) as usize;
            *slot = KOCH_ORDER[idx];
        }
    }

    /// Generate `group_count` space-separated 5-character groups into `out`.
    ///
    /// Returns the number of bytes written.
    pub fn generate_groups(&mut self, group_count: usize, out: &mut [u8]) -> CwResult<usize> {
        if group_count == 0 {
            return Ok(0);
        }
        let needed = group_count
            .checked_mul(6)
            .and_then(|n| n.checked_sub(1))
            .ok_or(CwError::BufferTooSmall)?;
        if out.len() < needed {
            return Err(CwError::BufferTooSmall);
        }
        let mut pos = 0usize;
        for g in 0..group_count {
            if g > 0 {
                out[pos] = b' ';
                pos += 1;
            }
            let mut grp = [0u8; 5];
            self.generate_group(&mut grp);
            out[pos..pos + 5].copy_from_slice(&grp);
            pos += 5;
        }
        Ok(pos)
    }

    /// Score a copied attempt against the expected prompt (case-insensitive, ignoring spaces).
    ///
    /// Returns accuracy in permille (`0..=1000`). Advances the Koch level by 1 when
    /// accuracy is at least `900` permille (90%) and `level < 40`.
    pub fn score_attempt(&mut self, expected: &[u8], copied: &[u8]) -> u16 {
        let acc = calculate_accuracy_permille(expected, copied);
        if acc >= KOCH_ADVANCE_PERMILLE && self.level < KOCH_MAX_LEVEL {
            self.level += 1;
        }
        acc
    }
}

/// Compute case-insensitive positional accuracy in permille (`0..=1000`), ignoring whitespace.
pub fn calculate_accuracy_permille(expected: &[u8], copied: &[u8]) -> u16 {
    let exp_iter = expected.iter().copied().filter(|b| !b.is_ascii_whitespace());
    let mut cop_iter = copied.iter().copied().filter(|b| !b.is_ascii_whitespace());
    let mut total = 0u32;
    let mut matches = 0u32;

    for e in exp_iter {
        total += 1;
        if let Some(c) = cop_iter.next() {
            if e.eq_ignore_ascii_case(&c) {
                matches += 1;
            }
        }
    }

    if total == 0 {
        return 0;
    }
    ((matches.saturating_mul(1_000)) / total) as u16
}
