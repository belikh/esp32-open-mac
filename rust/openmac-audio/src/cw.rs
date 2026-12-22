//! Narrowband CW (Morse) BFO demodulator with complex low-pass filtering,
//! configurable BFO pitch (default 700 Hz), and AGC.

use crate::math::{clamp_f32, f32_to_pcm_i16, sin_cos_rad, wrap_phase_rad, Agc, Biquad, DecimAccum, TAU};
use crate::{AudioError, AudioResult, Iq16};

/// Default CW beat-frequency oscillator (BFO) pitch in Hz.
pub const DEFAULT_CW_BFO_HZ: f32 = 700.0;
/// Default narrowband CW filter bandwidth in Hz.
pub const DEFAULT_CW_BANDWIDTH_HZ: f32 = 500.0;

/// Narrowband CW BFO demodulator.
#[derive(Debug, Clone, Copy)]
pub struct CwDemod {
    fs: f32,
    audio_fs: f32,
    bfo_phase: f32,
    bfo_step_rad: f32,
    i_lpf1: Biquad,
    i_lpf2: Biquad,
    q_lpf1: Biquad,
    q_lpf2: Biquad,
    agc: Agc,
    decim_i: DecimAccum,
    decim_q: DecimAccum,
}

impl CwDemod {
    /// Create a new CW demodulator.
    pub fn new(
        sample_rate_hz: u32,
        audio_rate_hz: u32,
        bfo_hz: f32,
        bandwidth_hz: f32,
    ) -> AudioResult<Self> {
        if sample_rate_hz == 0
            || audio_rate_hz < 4_000
            || audio_rate_hz > sample_rate_hz
            || !bfo_hz.is_finite()
            || !bandwidth_hz.is_finite()
            || bandwidth_hz <= 20.0
        {
            return Err(AudioError::InvalidArg);
        }
        let fs = sample_rate_hz as f32;
        let audio_fs = audio_rate_hz as f32;
        let half_bw = (bandwidth_hz * 0.5).min(audio_fs * 0.42);
        let q1 = 0.541_196_1;
        let q2 = 1.306_563;

        Ok(Self {
            fs,
            audio_fs,
            bfo_phase: 0.0,
            bfo_step_rad: TAU * clamp_f32(bfo_hz, 200.0, audio_fs * 0.45) / audio_fs,
            i_lpf1: Biquad::lowpass(fs, half_bw, q1),
            i_lpf2: Biquad::lowpass(fs, half_bw, q2),
            q_lpf1: Biquad::lowpass(fs, half_bw, q1),
            q_lpf2: Biquad::lowpass(fs, half_bw, q2),
            agc: Agc::new(audio_fs, 0.5, 32.0),
            decim_i: DecimAccum::new(sample_rate_hz, audio_rate_hz),
            decim_q: DecimAccum::new(sample_rate_hz, audio_rate_hz),
        })
    }

    /// Update the BFO audio pitch in Hz.
    pub fn set_bfo_hz(&mut self, bfo_hz: f32) {
        self.bfo_step_rad = TAU * clamp_f32(bfo_hz, 200.0, self.audio_fs * 0.45) / self.audio_fs;
    }

    /// Update the complex filter bandwidth in Hz (resets biquad coefficients).
    pub fn set_bandwidth_hz(&mut self, bandwidth_hz: f32) {
        let half_bw = clamp_f32(bandwidth_hz * 0.5, 25.0, self.audio_fs * 0.42);
        let q1 = 0.541_196_1;
        let q2 = 1.306_563;
        self.i_lpf1 = Biquad::lowpass(self.fs, half_bw, q1);
        self.i_lpf2 = Biquad::lowpass(self.fs, half_bw, q2);
        self.q_lpf1 = Biquad::lowpass(self.fs, half_bw, q1);
        self.q_lpf2 = Biquad::lowpass(self.fs, half_bw, q2);
    }

    /// Demodulate I/Q samples into audible CW tone PCM `i16`.
    pub fn demod_i16(&mut self, input: &[Iq16], out_pcm: &mut [i16]) -> usize {
        let mut written = 0usize;
        for &s in input {
            if written >= out_pcm.len() {
                break;
            }
            let (raw_i, raw_q) = s.to_f32();
            let fi = self.i_lpf2.process(self.i_lpf1.process(raw_i));
            let fq = self.q_lpf2.process(self.q_lpf1.process(raw_q));
            let di = self.decim_i.push(fi);
            let dq = self.decim_q.push(fq);
            if let (Some(i_a), Some(q_a)) = (di, dq) {
                let (sin_p, cos_p) = sin_cos_rad(self.bfo_phase);
                self.bfo_phase = wrap_phase_rad(self.bfo_phase + self.bfo_step_rad);
                let tone = i_a * cos_p - q_a * sin_p;
                let norm = self.agc.process(tone);
                out_pcm[written] = f32_to_pcm_i16(clamp_f32(norm, -1.0, 1.0));
                written += 1;
            }
        }
        written
    }

    /// Reset filters, BFO phase, and AGC.
    pub fn reset(&mut self) {
        self.bfo_phase = 0.0;
        self.i_lpf1.reset();
        self.i_lpf2.reset();
        self.q_lpf1.reset();
        self.q_lpf2.reset();
        self.agc.reset();
        self.decim_i.reset();
        self.decim_q.reset();
    }
}
