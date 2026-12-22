//! AM demodulators: non-coherent envelope detector with DC blocker & AGC,
//! and coherent synchronous detector (`AmSyncDemod`) using a 2nd-order PLL.

use crate::math::{
    abs_f32, atan2_f32, clamp_f32, f32_to_pcm_i16, sin_cos_rad, sqrt_f32, wrap_phase_rad, Agc,
    Biquad, DcBlocker, DecimAccum, TAU,
};
use crate::{AudioError, AudioResult, Iq16};

/// Non-coherent AM envelope demodulator (`sqrt(I^2 + Q^2)` + DC block + LPF + AGC).
#[derive(Debug, Clone, Copy)]
pub struct AmEnvelopeDemod {
    dc_block: DcBlocker,
    audio_lpf: Biquad,
    agc: Agc,
    decim: DecimAccum,
}

impl AmEnvelopeDemod {
    /// Construct a new AM envelope demodulator.
    pub fn new(sample_rate_hz: u32, audio_rate_hz: u32) -> AudioResult<Self> {
        if sample_rate_hz == 0 || audio_rate_hz < 4_000 || audio_rate_hz > sample_rate_hz {
            return Err(AudioError::InvalidArg);
        }
        let fs = sample_rate_hz as f32;
        let audio_fc = 4_500.0_f32.min(audio_rate_hz as f32 * 0.42);
        Ok(Self {
            dc_block: DcBlocker::from_cutoff_hz(fs, 20.0),
            audio_lpf: Biquad::lowpass(fs, audio_fc, core::f32::consts::FRAC_1_SQRT_2),
            agc: Agc::new(fs, 0.35, 32.0),
            decim: DecimAccum::new(sample_rate_hz, audio_rate_hz),
        })
    }

    /// Demodulate baseband I/Q samples to `i16` PCM audio.
    pub fn demod_i16(&mut self, input: &[Iq16], out_pcm: &mut [i16]) -> usize {
        let mut written = 0usize;
        for &s in input {
            if written >= out_pcm.len() {
                break;
            }
            let (i, q) = s.to_f32();
            let env = sqrt_f32(i * i + q * q);
            let ac = self.dc_block.process(env);
            let lpf = self.audio_lpf.process(ac);
            let norm = self.agc.process(lpf);
            if let Some(decim) = self.decim.push(norm) {
                out_pcm[written] = f32_to_pcm_i16(clamp_f32(decim, -1.0, 1.0));
                written += 1;
            }
        }
        written
    }

    /// Reset filter and AGC state.
    pub fn reset(&mut self) {
        self.dc_block.reset();
        self.audio_lpf.reset();
        self.agc.reset();
        self.decim.reset();
    }
}

/// Coherent synchronous AM demodulator using a 2nd-order carrier-tracking PLL.
///
/// Computes `Re(z * e^{-j * theta})` to reject quadrature interference and fading distortion.
#[derive(Debug, Clone, Copy)]
pub struct AmSyncDemod {
    fs: f32,
    theta: f32,
    freq_rad: f32,
    max_freq_rad: f32,
    kp: f32,
    ki: f32,
    lock_metric: f32,
    mag_metric: f32,
    locked: bool,
    dc_block: DcBlocker,
    audio_lpf: Biquad,
    agc: Agc,
    decim: DecimAccum,
}

impl AmSyncDemod {
    /// Construct a new synchronous AM demodulator with a default 50 Hz PLL loop bandwidth.
    pub fn new(sample_rate_hz: u32, audio_rate_hz: u32) -> AudioResult<Self> {
        if sample_rate_hz == 0 || audio_rate_hz < 4_000 || audio_rate_hz > sample_rate_hz {
            return Err(AudioError::InvalidArg);
        }
        let fs = sample_rate_hz as f32;
        let audio_fc = 4_500.0_f32.min(audio_rate_hz as f32 * 0.42);
        let mut s = Self {
            fs,
            theta: 0.0,
            freq_rad: 0.0,
            max_freq_rad: (TAU * 2_500.0 / fs).min(0.5),
            kp: 0.0,
            ki: 0.0,
            lock_metric: 0.0,
            mag_metric: 0.0,
            locked: false,
            dc_block: DcBlocker::from_cutoff_hz(fs, 20.0),
            audio_lpf: Biquad::lowpass(fs, audio_fc, core::f32::consts::FRAC_1_SQRT_2),
            agc: Agc::new(fs, 0.35, 32.0),
            decim: DecimAccum::new(sample_rate_hz, audio_rate_hz),
        };
        s.set_pll_bandwidth_hz(50.0);
        Ok(s)
    }

    /// Configure the 2nd-order critically damped (`zeta = 0.707`) PLL bandwidth in Hz.
    pub fn set_pll_bandwidth_hz(&mut self, bw_hz: f32) {
        let bw = clamp_f32(bw_hz, 2.0, self.fs * 0.05);
        let wn = (TAU * bw) / self.fs;
        let zeta = core::f32::consts::FRAC_1_SQRT_2;
        self.kp = clamp_f32(2.0 * zeta * wn, 0.001, 0.5);
        self.ki = clamp_f32(wn * wn, 1.0e-7, 0.05);
    }

    /// Return whether the carrier PLL is currently locked.
    #[inline]
    pub fn is_locked(&self) -> bool {
        self.locked
    }

    /// Return the estimated carrier frequency offset in Hz.
    #[inline]
    pub fn carrier_freq_hz(&self) -> f32 {
        self.freq_rad * self.fs / TAU
    }

    /// Demodulate baseband I/Q samples coherently to `i16` PCM audio.
    pub fn demod_i16(&mut self, input: &[Iq16], out_pcm: &mut [i16]) -> usize {
        let mut written = 0usize;
        for &s in input {
            if written >= out_pcm.len() {
                break;
            }
            let (i, q) = s.to_f32();
            let (sin_t, cos_t) = sin_cos_rad(self.theta);
            // z * e^{-j*theta} = (i + j*q) * (cos_t - j*sin_t)
            let re = i * cos_t + q * sin_t;
            let im = q * cos_t - i * sin_t;

            let mag = sqrt_f32(i * i + q * q);
            self.mag_metric += 0.02 * (mag - self.mag_metric);

            if mag > 1.0e-4 {
                let err = atan2_f32(im, re);
                self.freq_rad =
                    clamp_f32(self.freq_rad + self.ki * err, -self.max_freq_rad, self.max_freq_rad);
                self.theta = wrap_phase_rad(self.theta + self.freq_rad + self.kp * err);

                let denom = abs_f32(re) + abs_f32(im);
                let coh = if denom > 1.0e-6 {
                    (abs_f32(re) - abs_f32(im)) / denom
                } else {
                    0.0
                };
                self.lock_metric += 0.02 * (coh - self.lock_metric);
            } else {
                // Zero/weak carrier streak: preserve oscillator and decay lock metric.
                self.theta = wrap_phase_rad(self.theta + self.freq_rad);
                self.lock_metric *= 0.98;
            }

            self.locked = self.mag_metric > 1.0e-3 && self.lock_metric > 0.65;

            let ac = self.dc_block.process(re);
            let lpf = self.audio_lpf.process(ac);
            let norm = self.agc.process(lpf);
            if let Some(decim) = self.decim.push(norm) {
                out_pcm[written] = f32_to_pcm_i16(clamp_f32(decim, -1.0, 1.0));
                written += 1;
            }
        }
        written
    }

    /// Reset PLL phase/frequency, lock detector, filters, and AGC.
    pub fn reset(&mut self) {
        self.theta = 0.0;
        self.freq_rad = 0.0;
        self.lock_metric = 0.0;
        self.mag_metric = 0.0;
        self.locked = false;
        self.dc_block.reset();
        self.audio_lpf.reset();
        self.agc.reset();
        self.decim.reset();
    }
}
