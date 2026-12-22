//! FM demodulators: wideband broadcast FM (with 50 us / 75 us de-emphasis and MPX output)
//! and narrowband voice FM (12.5 kHz / 25 kHz channel filter, 300–3000 Hz BPF, squelch).

use crate::math::{abs_f32, atan2_f32, clamp_f32, f32_to_pcm_i16, Biquad, DecimAccum, OnePoleLpf, TAU};
use crate::{AudioError, AudioResult, Iq16};

/// Broadcast FM de-emphasis time constant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeEmphasis {
    /// 50 µs de-emphasis (Australia, Europe, UK, NZ).
    EuAu50Us,
    /// 75 µs de-emphasis (North America, South Korea).
    Us75Us,
}

impl DeEmphasis {
    /// Return the time constant in microseconds.
    #[inline]
    pub const fn tau_us(self) -> f32 {
        match self {
            Self::EuAu50Us => 50.0,
            Self::Us75Us => 75.0,
        }
    }
}

/// Narrowband FM channel bandwidth selection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NbfmChannel {
    /// 12.5 kHz channel spacing (nominal ±2.5 kHz peak deviation).
    Narrow12k5,
    /// 25 kHz channel spacing (nominal ±5.0 kHz peak deviation).
    Wide25k,
}

impl NbfmChannel {
    /// Peak frequency deviation in Hz.
    #[inline]
    pub const fn max_deviation_hz(self) -> f32 {
        match self {
            Self::Narrow12k5 => 2_500.0,
            Self::Wide25k => 5_000.0,
        }
    }

    /// Pre-discriminator complex channel LPF cutoff in Hz (one-sided).
    #[inline]
    pub const fn channel_lpf_hz(self) -> f32 {
        match self {
            Self::Narrow12k5 => 4_500.0,
            Self::Wide25k => 8_000.0,
        }
    }
}

/// Wideband FM demodulator with polar discriminator, 15 kHz audio LPF, and de-emphasis.
#[derive(Debug, Clone, Copy)]
pub struct WbfmDemod {
    prev_i: f32,
    prev_q: f32,
    freq_scale: f32,
    audio_lpf1: Biquad,
    audio_lpf2: Biquad,
    deemph: OnePoleLpf,
    decim: DecimAccum,
}

impl WbfmDemod {
    /// Create a new WBFM demodulator.
    ///
    /// Typical values are `sample_rate_hz = 240_000`, `audio_rate_hz = 48_000`,
    /// `de_emphasis = DeEmphasis::EuAu50Us`, and `max_deviation_hz = 75_000.0`.
    pub fn new(
        sample_rate_hz: u32,
        audio_rate_hz: u32,
        de_emphasis: DeEmphasis,
        max_deviation_hz: f32,
    ) -> AudioResult<Self> {
        if sample_rate_hz == 0
            || audio_rate_hz < 8_000
            || audio_rate_hz > sample_rate_hz
            || !max_deviation_hz.is_finite()
            || max_deviation_hz <= 0.0
        {
            return Err(AudioError::InvalidArg);
        }
        let fs = sample_rate_hz as f32;
        let audio_cut = 15_000.0_f32.min(audio_rate_hz as f32 * 0.42);
        // Butterworth 4th-order low-pass implemented as two cascaded biquads.
        let audio_lpf1 = Biquad::lowpass(fs, audio_cut, 0.541_196_1);
        let audio_lpf2 = Biquad::lowpass(fs, audio_cut, 1.306_563);
        let deemph = OnePoleLpf::from_time_constant_us(fs, de_emphasis.tau_us());
        let freq_scale = fs / (TAU * max_deviation_hz);

        Ok(Self {
            prev_i: 0.0,
            prev_q: 0.0,
            freq_scale,
            audio_lpf1,
            audio_lpf2,
            deemph,
            decim: DecimAccum::new(sample_rate_hz, audio_rate_hz),
        })
    }

    /// Compute one raw polar discriminator sample normalised to `±max_deviation_hz`.
    ///
    /// Safe against `(0, 0)` I/Q streaks and `i16::MIN` inputs.
    #[inline]
    pub fn discriminate_mpx(&mut self, sample: Iq16) -> f32 {
        let (ci, cq) = sample.to_f32();
        let prev_mag = self.prev_i * self.prev_i + self.prev_q * self.prev_q;
        let curr_mag = ci * ci + cq * cq;
        // z[n] * conj(z[n-1]) = (ci + j*cq) * (pi - j*pq)
        let re = ci * self.prev_i + cq * self.prev_q;
        let im = cq * self.prev_i - ci * self.prev_q;
        self.prev_i = ci;
        self.prev_q = cq;
        if prev_mag < 1.0e-10 || curr_mag < 1.0e-10 {
            return 0.0;
        }
        let dphi = atan2_f32(im, re);
        clamp_f32(dphi * self.freq_scale, -2.0, 2.0)
    }

    /// Demodulate I/Q samples into raw wideband MPX samples (retains 57 kHz RDS subcarrier).
    ///
    /// Returns the number of MPX samples written to `out_mpx`.
    pub fn demod_mpx(&mut self, input: &[Iq16], out_mpx: &mut [f32]) -> usize {
        let n = input.len().min(out_mpx.len());
        for i in 0..n {
            out_mpx[i] = self.discriminate_mpx(input[i]);
        }
        n
    }

    /// Demodulate I/Q samples to mono de-emphasised `i16` PCM audio.
    ///
    /// Returns the number of PCM samples written to `out_pcm`.
    pub fn demod_i16(&mut self, input: &[Iq16], out_pcm: &mut [i16]) -> usize {
        let mut written = 0usize;
        for &s in input {
            if written >= out_pcm.len() {
                break;
            }
            let mpx = self.discriminate_mpx(s);
            let lpf = self.audio_lpf2.process(self.audio_lpf1.process(mpx));
            let audio = self.deemph.process(lpf);
            if let Some(decim) = self.decim.push(audio) {
                out_pcm[written] = f32_to_pcm_i16(clamp_f32(decim, -1.0, 1.0));
                written += 1;
            }
        }
        written
    }

    /// Convenience `alloc` wrapper returning demodulated mono PCM samples.
    #[cfg(feature = "alloc")]
    pub fn demod_vec(&mut self, input: &[Iq16]) -> alloc::vec::Vec<i16> {
        let mut out = alloc::vec![0i16; input.len()];
        let n = self.demod_i16(input, &mut out);
        out.truncate(n);
        out
    }

    /// Reset discriminator history and filter state.
    pub fn reset(&mut self) {
        self.prev_i = 0.0;
        self.prev_q = 0.0;
        self.audio_lpf1.reset();
        self.audio_lpf2.reset();
        self.deemph.reset();
        self.decim.reset();
    }
}

/// Narrowband FM voice demodulator with channel filter, 300–3000 Hz BPF, and squelch.
#[derive(Debug, Clone, Copy)]
pub struct NbfmDemod {
    prev_i: f32,
    prev_q: f32,
    freq_scale: f32,
    ch_i1: Biquad,
    ch_i2: Biquad,
    ch_q1: Biquad,
    ch_q2: Biquad,
    voice_hpf: Biquad,
    voice_lpf: Biquad,
    noise_hpf: Biquad,
    decim: DecimAccum,
    carrier_env: f32,
    noise_env: f32,
    carrier_alpha: f32,
    squelch_threshold: f32,
    noise_squelch_ratio: f32,
    squelched: bool,
    has_noise_band: bool,
}

impl NbfmDemod {
    /// Create a new NBFM demodulator for `channel` (`12.5 kHz` or `25 kHz`).
    pub fn new(sample_rate_hz: u32, audio_rate_hz: u32, channel: NbfmChannel) -> AudioResult<Self> {
        if sample_rate_hz == 0 || audio_rate_hz < 8_000 || audio_rate_hz > sample_rate_hz {
            return Err(AudioError::InvalidArg);
        }
        let fs = sample_rate_hz as f32;
        let ch_fc = channel.channel_lpf_hz().min(fs * 0.42);
        let q1 = 0.541_196_1;
        let q2 = 1.306_563;
        let voice_hpf = Biquad::highpass(fs, 300.0, core::f32::consts::FRAC_1_SQRT_2);
        let voice_lpf = Biquad::lowpass(
            fs,
            3_000.0_f32.min(audio_rate_hz as f32 * 0.42),
            core::f32::consts::FRAC_1_SQRT_2,
        );
        let has_noise_band = fs > 10_000.0;
        let noise_hpf = if has_noise_band {
            Biquad::highpass(fs, 3_800.0_f32.min(fs * 0.4), core::f32::consts::FRAC_1_SQRT_2)
        } else {
            Biquad::bypass()
        };
        let carrier_alpha = (200.0 / fs).min(0.2);

        Ok(Self {
            prev_i: 0.0,
            prev_q: 0.0,
            freq_scale: fs / (TAU * channel.max_deviation_hz()),
            ch_i1: Biquad::lowpass(fs, ch_fc, q1),
            ch_i2: Biquad::lowpass(fs, ch_fc, q2),
            ch_q1: Biquad::lowpass(fs, ch_fc, q1),
            ch_q2: Biquad::lowpass(fs, ch_fc, q2),
            voice_hpf,
            voice_lpf,
            noise_hpf,
            decim: DecimAccum::new(sample_rate_hz, audio_rate_hz),
            carrier_env: 0.0,
            noise_env: 0.0,
            carrier_alpha,
            squelch_threshold: 0.005,
            noise_squelch_ratio: 0.8,
            squelched: true,
            has_noise_band,
        })
    }

    /// Set the minimum normalised carrier magnitude threshold required to open squelch.
    pub fn set_squelch_threshold(&mut self, threshold: f32) {
        self.squelch_threshold = clamp_f32(threshold, 0.0, 1.0);
    }

    /// Return whether the squelch gate is currently closed.
    #[inline]
    pub fn is_squelched(&self) -> bool {
        self.squelched
    }

    /// Demodulate I/Q samples into voice-band `i16` PCM audio with squelch gating.
    pub fn demod_i16(&mut self, input: &[Iq16], out_pcm: &mut [i16]) -> usize {
        let mut written = 0usize;
        for &s in input {
            if written >= out_pcm.len() {
                break;
            }
            let (raw_i, raw_q) = s.to_f32();
            let ci = self.ch_i2.process(self.ch_i1.process(raw_i));
            let cq = self.ch_q2.process(self.ch_q1.process(raw_q));
            let curr_mag_sq = ci * ci + cq * cq;
            let prev_mag_sq = self.prev_i * self.prev_i + self.prev_q * self.prev_q;

            // Update carrier envelope (power proxy).
            self.carrier_env += self.carrier_alpha * (curr_mag_sq - self.carrier_env);

            let re = ci * self.prev_i + cq * self.prev_q;
            let im = cq * self.prev_i - ci * self.prev_q;
            self.prev_i = ci;
            self.prev_q = cq;

            let disc = if prev_mag_sq < 1.0e-10 || curr_mag_sq < 1.0e-10 {
                0.0
            } else {
                clamp_f32(atan2_f32(im, re) * self.freq_scale, -2.0, 2.0)
            };

            if self.has_noise_band {
                let hi = abs_f32(self.noise_hpf.process(disc));
                self.noise_env += self.carrier_alpha * (hi - self.noise_env);
            }

            let thresh_sq = self.squelch_threshold * self.squelch_threshold;
            let noise_high = self.has_noise_band && self.noise_env > self.noise_squelch_ratio;
            self.squelched = self.carrier_env < thresh_sq || noise_high;

            let voice = if self.squelched {
                0.0
            } else {
                self.voice_lpf.process(self.voice_hpf.process(disc))
            };

            if let Some(decim) = self.decim.push(voice) {
                out_pcm[written] = f32_to_pcm_i16(clamp_f32(decim, -1.0, 1.0));
                written += 1;
            }
        }
        written
    }

    /// Reset channel filters, discriminator, and squelch state.
    pub fn reset(&mut self) {
        self.prev_i = 0.0;
        self.prev_q = 0.0;
        self.ch_i1.reset();
        self.ch_i2.reset();
        self.ch_q1.reset();
        self.ch_q2.reset();
        self.voice_hpf.reset();
        self.voice_lpf.reset();
        self.noise_hpf.reset();
        self.decim.reset();
        self.carrier_env = 0.0;
        self.noise_env = 0.0;
        self.squelched = true;
    }
}
