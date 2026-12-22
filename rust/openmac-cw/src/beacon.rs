//! CW beacon scheduler (callsign + Maidenhead grid formatter + periodic slot timer)
//! and `tx-lab`-gated click-free raised-cosine waveform generator.

use crate::{encode_char, CwError, CwResult};
#[cfg(any(test, feature = "tx-lab"))]
use crate::TxPermitToken;

/// Maximum beacon callsign length (bytes).
pub const MAX_CALLSIGN_LEN: usize = 12;
/// Maximum formatted beacon text length (bytes).
pub const MAX_BEACON_MSG_LEN: usize = 64;

/// Validate an amateur callsign (`1..=12` ASCII alphanumeric or `/` characters).
pub fn validate_callsign(callsign: &str) -> CwResult<()> {
    let bytes = callsign.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_CALLSIGN_LEN {
        return Err(CwError::InvalidCallsign);
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || *b == b'/')
    {
        return Err(CwError::InvalidCallsign);
    }
    Ok(())
}

/// Validate a 4-character or 6-character Maidenhead grid locator (e.g. `QG62` or `QG62lh`).
pub fn validate_maidenhead(grid: &str) -> CwResult<()> {
    let b = grid.as_bytes();
    if b.len() != 4 && b.len() != 6 {
        return Err(CwError::InvalidGrid);
    }
    let f0 = b[0].to_ascii_uppercase();
    let f1 = b[1].to_ascii_uppercase();
    if !(b'A'..=b'R').contains(&f0) || !(b'A'..=b'R').contains(&f1) {
        return Err(CwError::InvalidGrid);
    }
    if !b[2].is_ascii_digit() || !b[3].is_ascii_digit() {
        return Err(CwError::InvalidGrid);
    }
    if b.len() == 6 {
        let s0 = b[4].to_ascii_uppercase();
        let s1 = b[5].to_ascii_uppercase();
        if !(b'A'..=b'X').contains(&s0) || !(b'A'..=b'X').contains(&s1) {
            return Err(CwError::InvalidGrid);
        }
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TxPhase {
    WaitingSlot,
    KeyDown,
    Gap,
}

/// Periodic CW beacon timing scheduler.
///
/// Formats `"DE <CALLSIGN> <GRID>"` into an internal fixed buffer and yields wrap-safe
/// key-down/key-up states via [`BeaconScheduler::next_key_state`].
#[derive(Debug, Clone, Copy)]
pub struct BeaconScheduler {
    message: [u8; MAX_BEACON_MSG_LEN],
    message_len: u8,
    dit_ms: u32,
    interval_ms: u32,
    slot_start_ms: u32,
    phase_start_ms: u32,
    phase_dur_ms: u32,
    phase: TxPhase,
    msg_idx: usize,
    elem_idx: usize,
    initialised: bool,
}

impl BeaconScheduler {
    /// Construct a new beacon scheduler repeating every `interval_ms` milliseconds.
    pub fn new(callsign: &str, grid: &str, wpm: u8, interval_ms: u32) -> CwResult<Self> {
        validate_callsign(callsign)?;
        validate_maidenhead(grid)?;
        if !(5..=60).contains(&wpm) || interval_ms < 1_000 {
            return Err(CwError::InvalidArg);
        }

        let mut message = [0u8; MAX_BEACON_MSG_LEN];
        let mut pos = 0usize;
        for &b in b"DE " {
            message[pos] = b;
            pos += 1;
        }
        for &b in callsign.as_bytes() {
            message[pos] = b.to_ascii_uppercase();
            pos += 1;
        }
        message[pos] = b' ';
        pos += 1;
        for &b in grid.as_bytes() {
            message[pos] = b.to_ascii_uppercase();
            pos += 1;
        }

        Ok(Self {
            message,
            message_len: pos as u8,
            dit_ms: (1_200u32 / wpm as u32).max(1),
            interval_ms,
            slot_start_ms: 0,
            phase_start_ms: 0,
            phase_dur_ms: 0,
            phase: TxPhase::WaitingSlot,
            msg_idx: 0,
            elem_idx: 0,
            initialised: false,
        })
    }

    /// Copy the formatted beacon message into `out` and return its length.
    pub fn format_message(&self, out: &mut [u8]) -> CwResult<usize> {
        let len = self.message_len as usize;
        if out.len() < len {
            return Err(CwError::BufferTooSmall);
        }
        out[..len].copy_from_slice(&self.message[..len]);
        Ok(len)
    }

    /// Return the configured slot repeat interval in milliseconds.
    #[inline]
    pub fn interval_ms(&self) -> u32 {
        self.interval_ms
    }

    /// Return whether a beacon transmission is currently in progress.
    #[inline]
    pub fn is_transmitting(&self) -> bool {
        self.phase != TxPhase::WaitingSlot
    }

    /// Advance the beacon scheduler at wrap-safe timestamp `now_ms` and return key-down state.
    pub fn next_key_state(&mut self, now_ms: u32) -> bool {
        if !self.initialised {
            self.initialised = true;
            self.slot_start_ms = now_ms;
            self.start_transmission(now_ms);
            return self.phase == TxPhase::KeyDown;
        }

        match self.phase {
            TxPhase::WaitingSlot => {
                if now_ms.wrapping_sub(self.slot_start_ms) >= self.interval_ms {
                    self.slot_start_ms = now_ms;
                    self.start_transmission(now_ms);
                }
            }
            TxPhase::KeyDown | TxPhase::Gap => {
                if now_ms.wrapping_sub(self.phase_start_ms) >= self.phase_dur_ms {
                    self.advance_cursor(now_ms);
                }
            }
        }

        self.phase == TxPhase::KeyDown
    }

    fn start_transmission(&mut self, now_ms: u32) {
        self.msg_idx = 0;
        self.elem_idx = 0;
        self.begin_element(now_ms);
    }

    fn advance_cursor(&mut self, now_ms: u32) {
        let len = self.message_len as usize;
        if self.msg_idx >= len {
            self.phase = TxPhase::WaitingSlot;
            self.phase_dur_ms = 0;
            return;
        }

        let ch = self.message[self.msg_idx];
        if ch == b' ' {
            self.msg_idx += 1;
            self.elem_idx = 0;
            self.begin_element(now_ms);
            return;
        }

        let pat = match encode_char(ch) {
            Some(p) => p.as_bytes(),
            None => {
                self.msg_idx += 1;
                self.elem_idx = 0;
                self.begin_element(now_ms);
                return;
            }
        };

        if self.phase == TxPhase::KeyDown {
            // Finished an element: insert intra-character (1 dit) or inter-char (3 dits) gap.
            self.phase = TxPhase::Gap;
            self.phase_start_ms = now_ms;
            if self.elem_idx + 1 < pat.len() {
                self.phase_dur_ms = self.dit_ms;
                self.elem_idx += 1;
            } else {
                // End of character.
                self.msg_idx += 1;
                self.elem_idx = 0;
                if self.msg_idx < len && self.message[self.msg_idx] == b' ' {
                    // Word gap = 7 dits total.
                    self.phase_dur_ms = self.dit_ms * 7;
                    self.msg_idx += 1;
                } else if self.msg_idx < len {
                    self.phase_dur_ms = self.dit_ms * 3;
                } else {
                    self.phase = TxPhase::WaitingSlot;
                    self.phase_dur_ms = 0;
                }
            }
        } else {
            self.begin_element(now_ms);
        }
    }

    fn begin_element(&mut self, now_ms: u32) {
        let len = self.message_len as usize;
        while self.msg_idx < len {
            let ch = self.message[self.msg_idx];
            if ch == b' ' {
                self.phase = TxPhase::Gap;
                self.phase_start_ms = now_ms;
                self.phase_dur_ms = self.dit_ms * 7;
                self.msg_idx += 1;
                self.elem_idx = 0;
                return;
            }
            if let Some(p) = encode_char(ch) {
                let pb = p.as_bytes();
                if self.elem_idx < pb.len() {
                    let is_dah = pb[self.elem_idx] == b'-';
                    self.phase = TxPhase::KeyDown;
                    self.phase_start_ms = now_ms;
                    self.phase_dur_ms = if is_dah {
                        self.dit_ms * 3
                    } else {
                        self.dit_ms
                    };
                    return;
                }
            }
            self.msg_idx += 1;
            self.elem_idx = 0;
        }
        self.phase = TxPhase::WaitingSlot;
        self.phase_dur_ms = 0;
    }
}

/// Click-free raised-cosine CW audio/baseband waveform generator.
///
/// Strictly gated behind `#[cfg(any(test, feature = "tx-lab"))]` and requires a
/// valid [`TxPermitToken`] for both construction and sample generation.
#[cfg(any(test, feature = "tx-lab"))]
#[derive(Debug, Clone, Copy)]
pub struct CwWaveformGen {
    phase: f32,
    step_rad: f32,
    ramp_pos: f32,
    ramp_step: f32,
    amplitude: f32,
}

#[cfg(any(test, feature = "tx-lab"))]
impl CwWaveformGen {
    /// Construct a new `TxPermitToken`-gated CW waveform generator.
    pub fn new(
        _token: &TxPermitToken,
        sample_rate_hz: u32,
        tone_hz: f32,
        rise_fall_ms: f32,
        amplitude: i16,
    ) -> CwResult<Self> {
        if sample_rate_hz < 4_000
            || !tone_hz.is_finite()
            || tone_hz < 0.0
            || tone_hz >= (sample_rate_hz as f32) * 0.45
            || !rise_fall_ms.is_finite()
            || rise_fall_ms < 0.5
            || amplitude <= 0
        {
            return Err(CwError::InvalidArg);
        }
        let ramp_samples = ((sample_rate_hz as f32) * rise_fall_ms / 1_000.0).max(1.0);
        Ok(Self {
            phase: 0.0,
            step_rad: core::f32::consts::TAU * tone_hz / (sample_rate_hz as f32),
            ramp_pos: 0.0,
            ramp_step: 1.0 / ramp_samples,
            amplitude: amplitude as f32,
        })
    }

    /// Return the current normalised raised-cosine envelope value in `[0.0, 1.0]`.
    #[inline]
    pub fn envelope(&self) -> f32 {
        let (_s, c) = sin_cos_rad(core::f32::consts::PI * self.ramp_pos);
        0.5 * (1.0 - c)
    }

    /// Render real-valued audio samples into `out` with raised-cosine key-click shaping.
    pub fn render_i16(&mut self, _token: &TxPermitToken, key_down: bool, out: &mut [i16]) -> usize {
        for slot in out.iter_mut() {
            if key_down {
                self.ramp_pos = (self.ramp_pos + self.ramp_step).min(1.0);
            } else {
                self.ramp_pos = (self.ramp_pos - self.ramp_step).max(0.0);
            }
            let env = self.envelope();
            let (s, _c) = sin_cos_rad(self.phase);
            self.phase += self.step_rad;
            if self.phase >= core::f32::consts::TAU {
                self.phase -= core::f32::consts::TAU;
            }
            let val = s * env * self.amplitude;
            *slot = val.clamp(i16::MIN as f32, i16::MAX as f32) as i16;
        }
        out.len()
    }

    /// Render analytic complex `(I, Q)` baseband samples into `out`.
    pub fn render_iq16(
        &mut self,
        _token: &TxPermitToken,
        key_down: bool,
        out: &mut [(i16, i16)],
    ) -> usize {
        for slot in out.iter_mut() {
            if key_down {
                self.ramp_pos = (self.ramp_pos + self.ramp_step).min(1.0);
            } else {
                self.ramp_pos = (self.ramp_pos - self.ramp_step).max(0.0);
            }
            let env = self.envelope();
            let (s, c) = sin_cos_rad(self.phase);
            self.phase += self.step_rad;
            if self.phase >= core::f32::consts::TAU {
                self.phase -= core::f32::consts::TAU;
            }
            let i_val = (c * env * self.amplitude).clamp(i16::MIN as f32, i16::MAX as f32) as i16;
            let q_val = (s * env * self.amplitude).clamp(i16::MIN as f32, i16::MAX as f32) as i16;
            *slot = (i_val, q_val);
        }
        out.len()
    }
}

#[cfg(any(test, feature = "tx-lab"))]
fn sin_cos_rad(rad: f32) -> (f32, f32) {
    let pi = core::f32::consts::PI;
    let frac_pi_2 = core::f32::consts::FRAC_PI_2;
    let x = rad * (2.0 / pi) + 0.5;
    let xi = x as i32;
    let q_f = if (xi as f32) > x {
        (xi - 1) as f32
    } else {
        xi as f32
    };
    let q = q_f as i32;
    let r = rad - q_f * frac_pi_2;
    let r2 = r * r;
    let s = r * (1.0
        + r2 * (-1.666_666_6e-1
            + r2 * (8.333_334e-3 + r2 * (-1.984_127e-4 + r2 * 2.755_732e-6))));
    let c = 1.0
        + r2 * (-0.5
            + r2 * (4.166_666_8e-2 + r2 * (-1.388_888_9e-3 + r2 * 2.480_158_7e-5)));
    match q & 3 {
        0 => (s, c),
        1 => (c, -s),
        2 => (-s, -c),
        _ => (-c, s),
    }
}
