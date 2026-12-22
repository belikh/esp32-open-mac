//! Clean-room `#![no_std]` analogue voice and RDS demodulation crate (`G-02`).
//!
//! Provides receive-only DSP demodulators operating on caller-supplied slices with
//! zero heap allocation and zero external dependencies:
//! - [`fm`]: Wideband broadcast FM (50 µs AU/EU and 75 µs US de-emphasis, 15 kHz LPF, MPX output)
//!   and narrowband voice FM (12.5/25 kHz channel filter, 300–3000 Hz BPF, squelch).
//! - [`rds`]: IEC 62106 57 kHz BPSK subcarrier demodulator and Group 0A/0B/2A/2B decoder.
//! - [`am`]: Envelope and coherent synchronous (PLL) AM demodulators.
//! - [`ssb`]: Phasing USB/LSB demodulator with 127-tap Hilbert FIR (`>= 30 dB` rejection).
//! - [`cw`]: Narrowband CW BFO demodulator with AGC.
//!
//! # RF Honesty Notice
//! ESP32-S3 does **not** natively tune VHF/UHF broadcast or HF amateur bands
//! ([`ESP32S3_DIRECT_VHF_SUPPORTED`] is `false`). Use baseband I/Q captured from an
//! external downconverter or SDR front end.

#![no_std]
#[cfg(feature = "alloc")]
extern crate alloc;
#[cfg(any(test, feature = "std"))]
extern crate std;

pub mod am;
pub mod cw;
pub mod fm;
mod math;
pub mod rds;
pub mod ssb;

pub use am::{AmEnvelopeDemod, AmSyncDemod};
pub use cw::{CwDemod, DEFAULT_CW_BANDWIDTH_HZ, DEFAULT_CW_BFO_HZ};
pub use fm::{DeEmphasis, NbfmChannel, NbfmDemod, WbfmDemod};
pub use math::sat_neg_i16;
pub use rds::{
    rds_encode_block, rds_syndrome, RdsDecoder, RdsGroup, RdsInfo, OFFSET_A, OFFSET_B, OFFSET_C,
    OFFSET_C_PRIME, OFFSET_D, RDS_BITRATE_BPS, RDS_POLY, RDS_SUBCARRIER_HZ,
};
pub use ssb::{Sideband, SsbPhasingDemod, HILBERT_TAPS};

/// Explicit RF capability flag: ESP32-S3 cannot directly tune VHF/UHF/HF analogue bands.
pub const ESP32S3_DIRECT_VHF_SUPPORTED: bool = false;

/// Errors returned by `openmac-audio` constructors and operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AudioError {
    /// Invalid sample rate, audio rate, deviation, or filter parameter.
    InvalidArg,
    /// Output slice was too small for the requested operation.
    BufferTooSmall,
    /// Sample rate does not satisfy Nyquist requirements for the selected demodulator.
    UnsupportedSampleRate,
    /// Carrier or frame synchroniser is not currently locked.
    NotLocked,
}

/// Convenience result alias for `openmac-audio`.
pub type AudioResult<T> = Result<T, AudioError>;

/// Selectable analogue demodulation modes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AudioMode {
    Wbfm50Us,
    Wbfm75Us,
    Nbfm12k5,
    Nbfm25k,
    AmEnvelope,
    AmSync,
    SsbUsb,
    SsbLsb,
    Cw,
}

/// Complex signed 16-bit baseband I/Q sample.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Iq16 {
    pub i: i16,
    pub q: i16,
}

impl Iq16 {
    /// Zero baseband sample.
    pub const ZERO: Self = Self { i: 0, q: 0 };

    /// Construct a new `Iq16` sample.
    #[inline]
    pub const fn new(i: i16, q: i16) -> Self {
        Self { i, q }
    }

    /// Return the complex conjugate with symmetric saturation (safe on `i16::MIN`).
    #[inline]
    pub const fn conj_sat(self) -> Self {
        Self {
            i: self.i,
            q: sat_neg_i16(self.q),
        }
    }

    /// Convert to normalised `(i, q)` floating-point components in `[-1.0, 1.0]`.
    #[inline]
    pub fn to_f32(self) -> (f32, f32) {
        const SCALE: f32 = 1.0 / 32_768.0;
        (self.i as f32 * SCALE, self.q as f32 * SCALE)
    }

    /// Return squared magnitude in normalised units (`0.0..=2.0`).
    #[inline]
    pub fn norm_sq_f32(self) -> f32 {
        let (i, q) = self.to_f32();
        i * i + q * q
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::vec;
    use std::vec::Vec;

    fn rms(samples: &[i16]) -> f32 {
        if samples.is_empty() {
            return 0.0;
        }
        let sum_sq: f64 = samples.iter().map(|&s| (s as f64) * (s as f64)).sum();
        (sum_sq / samples.len() as f64).sqrt() as f32
    }

    fn rms_f32(samples: &[f32]) -> f32 {
        if samples.is_empty() {
            return 0.0;
        }
        let sum_sq: f64 = samples.iter().map(|&s| (s as f64) * (s as f64)).sum();
        (sum_sq / samples.len() as f64).sqrt() as f32
    }

    fn gen_tone_iq(fs: f32, freq_hz: f32, amp: f32, count: usize) -> Vec<Iq16> {
        let mut out = Vec::with_capacity(count);
        for n in 0..count {
            let phase = math::TAU * freq_hz * (n as f32) / fs;
            let (s, c) = math::sin_cos_rad(phase);
            out.push(Iq16::new((c * amp) as i16, (s * amp) as i16));
        }
        out
    }

    fn gen_fm_iq(fs: f32, audio_hz: f32, dev_hz: f32, amp: f32, count: usize) -> Vec<Iq16> {
        let mut out = Vec::with_capacity(count);
        let mut phase = 0.0f32;
        for n in 0..count {
            let m = math::sin_cos_rad(math::TAU * audio_hz * (n as f32) / fs).0;
            phase = math::wrap_phase_rad(phase + math::TAU * dev_hz * m / fs);
            let (s, c) = math::sin_cos_rad(phase);
            out.push(Iq16::new((c * amp) as i16, (s * amp) as i16));
        }
        out
    }

    #[allow(clippy::too_many_arguments)]
    fn encode_rds_group_bits(
        pi: u16,
        group_type: u8,
        version_b: bool,
        tp: bool,
        pty: u8,
        b_low: u16,
        c_word: u16,
        d_word: u16,
    ) -> Vec<u8> {
        let block_b = ((group_type as u16 & 0x0F) << 12)
            | ((version_b as u16) << 11)
            | ((tp as u16) << 10)
            | ((pty as u16 & 0x1F) << 5)
            | (b_low & 0x1F);
        let c_off = if version_b { OFFSET_C_PRIME } else { OFFSET_C };
        let words = [
            rds_encode_block(pi, OFFSET_A),
            rds_encode_block(block_b, OFFSET_B),
            rds_encode_block(c_word, c_off),
            rds_encode_block(d_word, OFFSET_D),
        ];
        let mut bits = Vec::with_capacity(104);
        for w in words {
            for i in (0..26).rev() {
                bits.push(((w >> i) & 1) as u8);
            }
        }
        bits
    }

    #[test]
    fn honesty_flag_and_i16_min_safety() {
        const { assert!(!ESP32S3_DIRECT_VHF_SUPPORTED) };
        assert_eq!(sat_neg_i16(i16::MIN), i16::MAX);
        assert_eq!(Iq16::new(i16::MIN, i16::MIN).conj_sat(), Iq16::new(i16::MIN, i16::MAX));

        // Feed (0,0) streaks and extreme i16::MIN samples into every demodulator.
        let mut extreme = vec![Iq16::ZERO; 128];
        extreme.extend((0..128).map(|k| {
            if k % 2 == 0 {
                Iq16::new(i16::MIN, i16::MIN)
            } else {
                Iq16::new(i16::MAX, i16::MIN)
            }
        }));
        extreme.extend(vec![Iq16::ZERO; 128]);
        let mut pcm = [0i16; 512];

        let mut wbfm = WbfmDemod::new(240_000, 48_000, DeEmphasis::EuAu50Us, 75_000.0).unwrap();
        assert!(wbfm.demod_i16(&extreme, &mut pcm) > 0);
        let mut nbfm = NbfmDemod::new(48_000, 16_000, NbfmChannel::Narrow12k5).unwrap();
        assert!(nbfm.demod_i16(&extreme, &mut pcm) > 0);
        let mut am_env = AmEnvelopeDemod::new(48_000, 16_000).unwrap();
        assert!(am_env.demod_i16(&extreme, &mut pcm) > 0);
        let mut am_sync = AmSyncDemod::new(48_000, 16_000).unwrap();
        assert!(am_sync.demod_i16(&extreme, &mut pcm) > 0);
        let mut ssb = SsbPhasingDemod::new(48_000, Sideband::Usb).unwrap();
        assert!(ssb.demod_i16(&extreme, &mut pcm) > 0);
        let mut cw = CwDemod::new(48_000, 16_000, 700.0, 500.0).unwrap();
        assert!(cw.demod_i16(&extreme, &mut pcm) > 0);
    }

    #[test]
    fn wbfm_demod_and_deemphasis_attenuates_high_freq() {
        let fs = 240_000.0;
        let low_iq = gen_fm_iq(fs, 1_000.0, 40_000.0, 20_000.0, 24_000);
        let high_iq = gen_fm_iq(fs, 10_000.0, 40_000.0, 20_000.0, 24_000);

        let mut out_low = vec![0i16; 6_000];
        let mut out_high = vec![0i16; 6_000];
        let mut d_eu = WbfmDemod::new(240_000, 48_000, DeEmphasis::EuAu50Us, 75_000.0).unwrap();
        let n_low = d_eu.demod_i16(&low_iq, &mut out_low);
        d_eu.reset();
        let n_high = d_eu.demod_i16(&high_iq, &mut out_high);
        let rms_low = rms(&out_low[n_low / 2..n_low]);
        let rms_high_50 = rms(&out_high[n_high / 2..n_high]);
        assert!(rms_low > 8_000.0, "expected strong 1 kHz output, got {rms_low}");
        assert!(rms_high_50 < rms_low * 0.45, "50 us de-emphasis should attenuate 10 kHz");

        let mut d_us = WbfmDemod::new(240_000, 48_000, DeEmphasis::Us75Us, 75_000.0).unwrap();
        let n_us = d_us.demod_i16(&high_iq, &mut out_high);
        let rms_high_75 = rms(&out_high[n_us / 2..n_us]);
        assert!(
            rms_high_75 < rms_high_50,
            "75 us ({rms_high_75}) should attenuate 10 kHz more than 50 us ({rms_high_50})"
        );
    }

    #[test]
    fn nbfm_squelch_and_voice_recovery() {
        let mut nbfm = NbfmDemod::new(48_000, 16_000, NbfmChannel::Narrow12k5).unwrap();
        let silence = vec![Iq16::ZERO; 4_800];
        let mut out = vec![0i16; 2_000];
        let n0 = nbfm.demod_i16(&silence, &mut out);
        assert!(nbfm.is_squelched());
        assert!(out[..n0].iter().all(|&s| s == 0));

        let iq = gen_fm_iq(48_000.0, 1_000.0, 2_000.0, 20_000.0, 9_600);
        let mut voice = vec![0i16; 4_000];
        let n1 = nbfm.demod_i16(&iq, &mut voice);
        assert!(!nbfm.is_squelched());
        let level = rms(&voice[n1 / 2..n1]);
        assert!(level > 5_000.0, "expected strong NBFM voice output, got {level}");
    }

    #[test]
    fn rds_groups_0a_0b_2a_2b_c_prime_and_bit_slip_recovery() {
        let mut dec = RdsDecoder::new(228_000).unwrap();
        assert!(RdsDecoder::new(48_000).is_err());

        // Group 0A: PS = "OPENMAC "
        let ps = *b"OPENMAC ";
        let mut bits = Vec::new();
        for seg in 0..4 {
            let d = ((ps[seg * 2] as u16) << 8) | (ps[seg * 2 + 1] as u16);
            bits.extend(encode_rds_group_bits(0x3456, 0, false, true, 10, seg as u16, 0xE0CD, d));
        }
        // Group 0B (ver B, uses C' offset): repeats PI in Block C.
        bits.extend(encode_rds_group_bits(0x3456, 0, true, true, 10, 0, 0x3456, 0x4F50));
        // Simulate a 1-bit slip (insert junk bit) followed by Group 2A RadioText.
        bits.push(1);
        let rt = b"HELLO JUPITER   ";
        for seg in 0..4 {
            let c = ((rt[seg * 4] as u16) << 8) | (rt[seg * 4 + 1] as u16);
            let d = ((rt[seg * 4 + 2] as u16) << 8) | (rt[seg * 4 + 3] as u16);
            // Toggle A/B bit = 1 for clean reset.
            bits.extend(encode_rds_group_bits(0x3456, 2, false, true, 10, 0x10 | seg as u16, c, d));
        }
        // Repeat enough bad blocks to trigger re-sync after slip, then clean 2A + 2B groups.
        bits.extend(vec![0u8; 200]);
        for seg in 0..4 {
            let c = ((rt[seg * 4] as u16) << 8) | (rt[seg * 4 + 1] as u16);
            let d = ((rt[seg * 4 + 2] as u16) << 8) | (rt[seg * 4 + 3] as u16);
            bits.extend(encode_rds_group_bits(0x3456, 2, false, true, 10, 0x10 | seg as u16, c, d));
        }
        // Group 2B with A/B toggled back to 0: "AU"
        bits.extend(encode_rds_group_bits(0x3456, 2, true, true, 10, 0x00, 0x3456, 0x4155));

        let decoded = dec.push_bits(&bits);
        assert!(decoded >= 9, "expected >= 9 decoded groups, got {decoded}");
        let info = dec.info();
        assert_eq!(info.pi_code, 0x3456);
        assert_eq!(info.pty, 10);
        assert!(info.tp);
        assert!(info.ps_complete());
        assert_eq!(info.ps_bytes(), b"OPENMAC ");
        assert!(info.c_prime_blocks >= 2, "expected C' blocks to be counted");
        assert_eq!(info.rt_bytes(), b"AU");
    }

    #[test]
    fn rds_rejects_partial_group_and_corrupt_block_b() {
        // Case 1: Starting mid-group (only C and D valid) must not emit a group or pollute PI/PS.
        let mut dec = RdsDecoder::new(228_000).unwrap();
        let mut mid_bits = Vec::new();
        for w in [
            rds_encode_block(0x1111, OFFSET_C),
            rds_encode_block(0x5859, OFFSET_D), // "XY"
        ] {
            for i in (0..26).rev() {
                mid_bits.push(((w >> i) & 1) as u8);
            }
        }
        assert_eq!(dec.push_bits(&mid_bits), 0);
        assert!(!dec.info().pi_valid);
        assert_eq!(dec.info().ps_mask, 0);
        assert_eq!(dec.info().groups_decoded, 0);

        // Case 2: Valid Group 0A followed by Group 2A with corrupt Block B must not overwrite PS.
        let ps = *b"OPENMAC ";
        let mut bits = Vec::new();
        for seg in 0..4 {
            let d = ((ps[seg * 2] as u16) << 8) | (ps[seg * 2 + 1] as u16);
            bits.extend(encode_rds_group_bits(0x3456, 0, false, true, 10, seg as u16, 0, d));
        }
        let mut corrupt_2a = encode_rds_group_bits(0x3456, 2, false, true, 10, 0, 0x4142, 0x5859);
        // Flip one bit inside Block B (bits 26..52).
        corrupt_2a[30] ^= 1;
        bits.extend(corrupt_2a);

        assert_eq!(dec.push_bits(&bits), 4);
        assert_eq!(dec.info().ps_bytes(), b"OPENMAC ");
        assert_eq!(dec.info().groups_decoded, 4);
    }

    #[test]
    fn rds_mpx_57khz_bpsk_end_to_end() {
        // Use exact integer ratio: 228_000 / 1_187.5 = 192 samples per bit.
        let fs = 228_000.0;
        let spb = 192usize;
        let half = spb / 2;
        let mut group_bits = Vec::new();
        let ps = *b"TEST RDS";
        for _repeat in 0..3 {
            for seg in 0..4 {
                let d = ((ps[seg * 2] as u16) << 8) | (ps[seg * 2 + 1] as u16);
                group_bits.extend(encode_rds_group_bits(0xABCD, 0, false, false, 3, seg as u16, 0, d));
            }
        }
        // Differential + biphase (Manchester) encode onto 57 kHz carrier.
        let mut mpx = Vec::with_capacity(group_bits.len() * spb);
        let mut diff_state = 0u8;
        let mut idx = 0usize;
        for b in group_bits {
            diff_state ^= b;
            let sign = if diff_state != 0 { 1.0f32 } else { -1.0f32 };
            for s in 0..spb {
                let chip = if s < half { sign } else { -sign };
                let (_, c) = math::sin_cos_rad(math::TAU * RDS_SUBCARRIER_HZ * (idx as f32) / fs);
                mpx.push(0.5 * chip * c);
                idx += 1;
            }
        }

        let mut dec = RdsDecoder::new(228_000).unwrap();
        let n_groups = dec.process_mpx(&mpx);
        assert!(n_groups >= 4, "expected >= 4 groups from 57 kHz MPX, got {n_groups}");
        assert_eq!(dec.info().pi_code, 0xABCD);
        assert_eq!(dec.info().ps_bytes(), b"TEST RDS");
    }

    #[test]
    fn am_envelope_and_sync_pll_lock() {
        let fs = 48_000.0;
        let count = 24_000;
        let mut iq = Vec::with_capacity(count);
        for n in 0..count {
            let t = n as f32 / fs;
            let mod_sig = 1.0 + 0.7 * math::sin_cos_rad(math::TAU * 1_000.0 * t).0;
            // Small 150 Hz carrier frequency offset to exercise PLL tracking.
            let (sc, cc) = math::sin_cos_rad(math::TAU * 150.0 * t);
            iq.push(Iq16::new((mod_sig * cc * 12_000.0) as i16, (mod_sig * sc * 12_000.0) as i16));
        }

        let mut env_out = vec![0i16; 8_000];
        let mut am_env = AmEnvelopeDemod::new(48_000, 16_000).unwrap();
        let n_env = am_env.demod_i16(&iq, &mut env_out);
        assert!(rms(&env_out[n_env / 2..n_env]) > 4_000.0);

        let mut sync_out = vec![0i16; 8_000];
        let mut am_sync = AmSyncDemod::new(48_000, 16_000).unwrap();
        let n_sync = am_sync.demod_i16(&iq, &mut sync_out);
        assert!(am_sync.is_locked(), "expected AmSyncDemod PLL lock");
        assert!((am_sync.carrier_freq_hz() - 150.0).abs() < 25.0);
        assert!(rms(&sync_out[n_sync / 2..n_sync]) > 4_000.0);
    }

    #[test]
    fn ssb_hilbert_sideband_rejection_over_30db() {
        const { assert!(core::mem::size_of::<SsbPhasingDemod>() < 3_072) };
        for &fs in &[8_000u32, 16_000, 48_000] {
            for &tone_hz in &[300.0f32, 1_000.0, 2_500.0] {
                let count = (fs as usize).max(4_000);
                let pos = gen_tone_iq(fs as f32, tone_hz, 20_000.0, count);
                let neg = gen_tone_iq(fs as f32, -tone_hz, 20_000.0, count);
                let mut out_pos = vec![0.0f32; count];
                let mut out_neg = vec![0.0f32; count];
                let skip = HILBERT_TAPS * 2;

                let mut usb = SsbPhasingDemod::new(fs, Sideband::Usb).unwrap();
                usb.demod_f32(&pos, &mut out_pos);
                usb.reset();
                usb.demod_f32(&neg, &mut out_neg);
                let usb_pass = rms_f32(&out_pos[skip..]);
                let usb_rej = rms_f32(&out_neg[skip..]);
                let usb_rej_db = 20.0 * (usb_pass / usb_rej.max(1e-9)).log10();
                assert!(
                    usb_rej_db >= 30.0,
                    "USB rejection at fs={fs}, f={tone_hz:.0} Hz was {usb_rej_db:.1} dB (< 30 dB)"
                );

                let mut lsb = SsbPhasingDemod::new(fs, Sideband::Lsb).unwrap();
                lsb.demod_f32(&neg, &mut out_neg);
                lsb.reset();
                lsb.demod_f32(&pos, &mut out_pos);
                let lsb_pass = rms_f32(&out_neg[skip..]);
                let lsb_rej = rms_f32(&out_pos[skip..]);
                let lsb_rej_db = 20.0 * (lsb_pass / lsb_rej.max(1e-9)).log10();
                assert!(
                    lsb_rej_db >= 30.0,
                    "LSB rejection at fs={fs}, f={tone_hz:.0} Hz was {lsb_rej_db:.1} dB (< 30 dB)"
                );
            }
        }
    }

    #[test]
    fn cw_bfo_demod_produces_audible_tone() {
        let iq = gen_tone_iq(48_000.0, 0.0, 16_000.0, 12_000);
        let mut out = vec![0i16; 4_000];
        let mut cw = CwDemod::new(48_000, 16_000, 700.0, 500.0).unwrap();
        let n = cw.demod_i16(&iq, &mut out);
        assert!(rms(&out[n / 2..n]) > 8_000.0);

        // Zero-crossing count in second half should match ~700 Hz BFO pitch.
        let tail = &out[n / 2..n];
        let crossings = tail
            .windows(2)
            .filter(|w| w[0] < 0 && w[1] >= 0)
            .count();
        let dur_s = tail.len() as f32 / 16_000.0;
        let est_hz = crossings as f32 / dur_s;
        assert!((est_hz - 700.0).abs() < 30.0, "expected ~700 Hz BFO, got {est_hz:.1} Hz");
    }
}
