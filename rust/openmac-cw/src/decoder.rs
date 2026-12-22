//! Adaptive Morse/CW tone decoder using a Goertzel narrowband detector (`500..=1000 Hz`),
//! Schmitt-trigger hysteresis, glitch/bounce rejection, stuck-carrier protection, and
//! an EMA dit-duration tracker capable of adapting to 2× WPM jumps.

use crate::{decode_pattern, CwError, CwResult};

/// Minimum accepted CW tone frequency (Hz).
pub const MIN_TONE_HZ: f32 = 500.0;
/// Maximum accepted CW tone frequency (Hz).
pub const MAX_TONE_HZ: f32 = 1_000.0;
/// Default minimum valid mark/space pulse duration for bounce rejection (ms).
pub const DEFAULT_MIN_PULSE_MS: u32 = 5;
/// Default stuck key-down guard timeout (ms).
pub const DEFAULT_MAX_KEY_DOWN_MS: u32 = 2_000;
/// Minimum clamped dit estimate (ms, ~80 WPM).
const MIN_DIT_EST_MS: f32 = 15.0;
/// Maximum clamped dit estimate (ms, ~3 WPM).
const MAX_DIT_EST_MS: f32 = 400.0;
/// Maximum elements buffered per Morse character (`<SOS>` has 9 elements).
const MAX_PATTERN_LEN: usize = 10;

/// Pure-`core` cosine approximation accurate to better than `1e-6` for Goertzel coeff.
fn cos_rad(rad: f32) -> f32 {
    let r2 = rad * rad;
    1.0 + r2
        * (-0.5
            + r2 * (4.166_666_8e-2 + r2 * (-1.388_888_9e-3 + r2 * 2.480_158_7e-5)))
}

/// Pure-`core` fast square root for Goertzel magnitude normalisation.
fn sqrt_f32(x: f32) -> f32 {
    if !x.is_finite() || x <= 0.0 {
        return 0.0;
    }
    let mut g = f32::from_bits((x.to_bits() >> 1) + 0x1FBF_B500);
    g = 0.5 * (g + x / g);
    g = 0.5 * (g + x / g);
    g = 0.5 * (g + x / g);
    g
}

/// Goertzel tone detector + adaptive Morse timing decoder.
#[derive(Debug, Clone, Copy)]
pub struct CwToneDecoder {
    sample_rate_hz: u32,
    block_size: usize,
    coeff: f32,
    q1: f32,
    q2: f32,
    sample_in_block: usize,
    sample_count: u64,

    // Schmitt trigger & envelope state.
    on_threshold: f32,
    off_threshold: f32,
    tone_active: bool,

    // Debounce & stuck-carrier guard.
    min_pulse_ms: u32,
    max_key_down_ms: u32,
    key_down: bool,
    last_transition_ms: u32,
    has_transition: bool,
    has_pending: bool,
    pending_state: bool,
    pending_start_ms: u32,
    stuck_carrier: bool,
    emitted_char_space: bool,
    emitted_word_space: bool,

    // Adaptive EMA dit tracker.
    dit_est_ms: f32,
    ema_alpha: f32,

    // Current element buffer.
    pattern: [u8; MAX_PATTERN_LEN],
    pattern_len: usize,
}

impl CwToneDecoder {
    /// Construct a CW tone decoder for audio sampled at `sample_rate_hz` listening on `tone_hz`.
    pub fn new(sample_rate_hz: u32, tone_hz: f32) -> CwResult<Self> {
        if sample_rate_hz < 4_000
            || !tone_hz.is_finite()
            || !(MIN_TONE_HZ..=MAX_TONE_HZ).contains(&tone_hz)
        {
            return Err(CwError::InvalidArg);
        }
        // ~4 ms Goertzel block gives responsive edge detection (<5 ms jitter).
        let block_size = ((sample_rate_hz / 250) as usize).max(16);
        let w = core::f32::consts::TAU * tone_hz / (sample_rate_hz as f32);
        let coeff = 2.0 * cos_rad(w);

        Ok(Self {
            sample_rate_hz,
            block_size,
            coeff,
            q1: 0.0,
            q2: 0.0,
            sample_in_block: 0,
            sample_count: 0,
            on_threshold: 0.18,
            off_threshold: 0.10,
            tone_active: false,
            min_pulse_ms: DEFAULT_MIN_PULSE_MS,
            max_key_down_ms: DEFAULT_MAX_KEY_DOWN_MS,
            key_down: false,
            last_transition_ms: 0,
            has_transition: false,
            has_pending: false,
            pending_state: false,
            pending_start_ms: 0,
            stuck_carrier: false,
            emitted_char_space: false,
            emitted_word_space: false,
            dit_est_ms: 80.0, // 15 WPM nominal seed
            ema_alpha: 0.35,
            pattern: [0; MAX_PATTERN_LEN],
            pattern_len: 0,
        })
    }

    /// Configure Schmitt-trigger hysteresis thresholds (normalised `0.0..=1.0`).
    pub fn set_thresholds(&mut self, on_threshold: f32, off_threshold: f32) -> CwResult<()> {
        if !on_threshold.is_finite()
            || !off_threshold.is_finite()
            || off_threshold < 0.0
            || on_threshold <= off_threshold
            || on_threshold > 1.0
        {
            return Err(CwError::InvalidArg);
        }
        self.on_threshold = on_threshold;
        self.off_threshold = off_threshold;
        Ok(())
    }

    /// Set the minimum pulse width (ms) accepted before rejecting key bounce.
    pub fn set_min_pulse_ms(&mut self, min_pulse_ms: u32) {
        self.min_pulse_ms = min_pulse_ms;
    }

    /// Set the maximum continuous key-down duration (ms) before flagging a stuck carrier.
    pub fn set_max_key_down_ms(&mut self, max_key_down_ms: u32) {
        self.max_key_down_ms = max_key_down_ms.max(100);
    }

    /// Seed the initial dit duration estimate directly (useful when WPM is already known).
    pub fn set_estimated_wpm(&mut self, wpm: u8) -> CwResult<()> {
        if !(3..=80).contains(&wpm) {
            return Err(CwError::InvalidArg);
        }
        self.dit_est_ms = (1_200.0 / wpm as f32).clamp(MIN_DIT_EST_MS, MAX_DIT_EST_MS);
        Ok(())
    }

    /// Return the current estimated dit duration in milliseconds.
    #[inline]
    pub fn estimated_dit_ms(&self) -> f32 {
        self.dit_est_ms
    }

    /// Return the current estimated Morse speed in WPM.
    #[inline]
    pub fn estimated_wpm(&self) -> u8 {
        ((1_200.0 / self.dit_est_ms) + 0.5).clamp(3.0, 80.0) as u8
    }

    /// Return whether the tone detector currently sees an active CW carrier.
    #[inline]
    pub fn is_tone_active(&self) -> bool {
        self.tone_active
    }

    /// Return whether a stuck key-down carrier condition is active.
    #[inline]
    pub fn is_stuck_carrier(&self) -> bool {
        self.stuck_carrier
    }

    /// Reset Goertzel, hysteresis, timing tracker, and element buffer.
    pub fn reset(&mut self) {
        self.q1 = 0.0;
        self.q2 = 0.0;
        self.sample_in_block = 0;
        self.sample_count = 0;
        self.tone_active = false;
        self.key_down = false;
        self.last_transition_ms = 0;
        self.has_transition = false;
        self.has_pending = false;
        self.pending_state = false;
        self.pending_start_ms = 0;
        self.stuck_carrier = false;
        self.emitted_char_space = false;
        self.emitted_word_space = false;
        self.dit_est_ms = 80.0;
        self.pattern = [0; MAX_PATTERN_LEN];
        self.pattern_len = 0;
    }

    /// Process audio PCM `i16` samples through Goertzel + Schmitt + timing decoder.
    ///
    /// Writes decoded ASCII bytes into `out` and returns the number of bytes written.
    pub fn push_samples(&mut self, samples: &[i16], out: &mut [u8]) -> usize {
        let mut written = 0usize;
        const INV_SCALE: f32 = 1.0 / 32_768.0;

        for &s in samples {
            let x = (s as f32) * INV_SCALE;
            let q0 = self.coeff * self.q1 - self.q2 + x;
            self.q2 = self.q1;
            self.q1 = q0;
            self.sample_in_block += 1;
            self.sample_count = self.sample_count.wrapping_add(1);

            if self.sample_in_block >= self.block_size {
                let power = self.q1 * self.q1 + self.q2 * self.q2 - self.coeff * self.q1 * self.q2;
                let mag = (2.0 * sqrt_f32(power.max(0.0))) / (self.block_size as f32);
                self.q1 = 0.0;
                self.q2 = 0.0;
                self.sample_in_block = 0;

                if self.tone_active {
                    if mag <= self.off_threshold {
                        self.tone_active = false;
                    }
                } else if mag >= self.on_threshold {
                    self.tone_active = true;
                }

                let now_ms = ((self.sample_count.saturating_mul(1_000))
                    / (self.sample_rate_hz as u64)) as u32;
                written += self.push_key_state(now_ms, self.tone_active, &mut out[written..]);
            }
        }
        written
    }

    /// Feed a binary key state with a wrap-safe millisecond timestamp `now_ms`.
    ///
    /// Writes any newly completed ASCII characters or word spaces into `out`.
    pub fn push_key_state(&mut self, now_ms: u32, key_down: bool, out: &mut [u8]) -> usize {
        let mut written = 0usize;

        if !self.has_transition {
            self.has_transition = true;
            self.key_down = key_down;
            self.tone_active = key_down;
            self.last_transition_ms = now_ms;
            self.has_pending = false;
            return 0;
        }

        // Steady state: cancel any short bounce/dropout that reverted before `min_pulse_ms`.
        if key_down == self.key_down {
            self.has_pending = false;
            self.tone_active = key_down;
            let dur_ms = now_ms.wrapping_sub(self.last_transition_ms);

            if self.key_down {
                // Guard against stuck continuous carrier: flush partial symbol and ignore in EMA.
                if dur_ms >= self.max_key_down_ms && !self.stuck_carrier {
                    self.stuck_carrier = true;
                    self.pattern_len = 0;
                }
                return 0;
            }

            // Emit character and word spaces proactively while key stays up.
            let dur = dur_ms as f32;
            if self.pattern_len > 0 && !self.emitted_char_space && dur >= self.dit_est_ms * 2.2 {
                written += self.emit_current_char(&mut out[written..]);
                self.emitted_char_space = true;
            }
            if self.emitted_char_space && !self.emitted_word_space && dur >= self.dit_est_ms * 5.2 {
                if written < out.len() {
                    out[written] = b' ';
                    written += 1;
                }
                self.emitted_word_space = true;
            }
            return written;
        }

        // Potential edge: wait until the new state persists for `min_pulse_ms` before committing.
        let transition_ms = if self.min_pulse_ms == 0 {
            self.has_pending = false;
            now_ms
        } else if !self.has_pending || self.pending_state != key_down {
            self.has_pending = true;
            self.pending_state = key_down;
            self.pending_start_ms = now_ms;
            return 0;
        } else {
            let held_ms = now_ms.wrapping_sub(self.pending_start_ms);
            if held_ms < self.min_pulse_ms {
                return 0;
            }
            self.has_pending = false;
            self.pending_start_ms
        };

        let dur_ms = transition_ms.wrapping_sub(self.last_transition_ms);
        self.tone_active = key_down;

        if self.key_down && !key_down {
            // Falling edge: mark completed at `transition_ms`.
            if self.stuck_carrier || dur_ms >= self.max_key_down_ms {
                // Recover cleanly from stuck carrier without corrupting dit_est_ms.
                self.stuck_carrier = false;
                self.pattern_len = 0;
            } else {
                self.record_mark(dur_ms as f32);
            }
            self.key_down = false;
            self.last_transition_ms = transition_ms;
            self.emitted_char_space = false;
            self.emitted_word_space = false;
        } else if !self.key_down && key_down {
            // Rising edge: space completed at `transition_ms`.
            let dur = dur_ms as f32;
            if self.pattern_len > 0 && !self.emitted_char_space && dur >= self.dit_est_ms * 2.2 {
                written += self.emit_current_char(&mut out[written..]);
                self.emitted_char_space = true;
            }
            if self.emitted_char_space && !self.emitted_word_space && dur >= self.dit_est_ms * 5.2 {
                if written < out.len() {
                    out[written] = b' ';
                    written += 1;
                }
                self.emitted_word_space = true;
            }
            self.key_down = true;
            self.last_transition_ms = transition_ms;
        }

        written
    }

    /// Flush any pending buffered element pattern as a decoded character.
    pub fn flush(&mut self, out: &mut [u8]) -> usize {
        self.emit_current_char(out)
    }

    fn record_mark(&mut self, dur_ms: f32) {
        let clamped = dur_ms.clamp(MIN_DIT_EST_MS * 0.5, MAX_DIT_EST_MS * 4.0);
        let is_dah = clamped >= self.dit_est_ms * 2.0;

        // Track both dit and dah/3 so a 2x WPM jump up OR down converges rapidly.
        let target_dit = if is_dah { clamped / 3.0 } else { clamped };
        let bounded = target_dit.clamp(MIN_DIT_EST_MS, MAX_DIT_EST_MS);
        self.dit_est_ms = (1.0 - self.ema_alpha) * self.dit_est_ms + self.ema_alpha * bounded;
        self.dit_est_ms = self.dit_est_ms.clamp(MIN_DIT_EST_MS, MAX_DIT_EST_MS);

        if self.pattern_len < MAX_PATTERN_LEN {
            self.pattern[self.pattern_len] = if is_dah { b'-' } else { b'.' };
            self.pattern_len += 1;
        }
    }

    fn emit_current_char(&mut self, out: &mut [u8]) -> usize {
        if self.pattern_len == 0 || out.is_empty() {
            self.pattern_len = 0;
            return 0;
        }
        let pat_str = core::str::from_utf8(&self.pattern[..self.pattern_len]).unwrap_or("");
        let ch = decode_pattern(pat_str).unwrap_or(b'?');
        self.pattern_len = 0;
        out[0] = ch;
        1
    }
}
