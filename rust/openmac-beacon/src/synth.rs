//! Integer frequency-synthesis planning (`Si5351Plan`, `ApllDitherPlan`) and
//! `tx-lab`-gated tone emission helpers requiring `&TxPermitToken`.

use crate::BeaconError;

/// Abstract sub-hertz frequency synthesiser driven in millihertz.
pub trait FreqSynth {
    type Error;
    /// Program the output frequency in millihertz (`1 Hz = 1_000 mHz`).
    fn set_frequency_millihz(&mut self, freq_millihz: u64) -> Result<(), Self::Error>;
    /// Enable or disable the RF output stage.
    fn set_output_enabled(&mut self, enabled: bool) -> Result<(), Self::Error>;
}

/// Si5351 integer PLL + MultiSynth divider plan (no floating-point arithmetic).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Si5351Plan {
    pub xtal_hz: u32,
    pub target_millihz: u64,
    pub pll_a: u32,
    pub pll_b: u32,
    pub pll_c: u32,
    pub ms_div: u32,
    pub r_div_shift: u8,
    pub achieved_millihz: u64,
    pub error_millihz: i64,
}

impl Si5351Plan {
    /// Minimum Si5351 VCO frequency (`600 MHz`).
    pub const VCO_MIN_HZ: u64 = 600_000_000;
    /// Maximum Si5351 VCO frequency (`900 MHz`).
    pub const VCO_MAX_HZ: u64 = 900_000_000;
    /// Maximum fractional denominator (`2^20 - 1`).
    pub const MAX_DENOM: u32 = 1_048_575;

    /// Compute an integer-MultiSynth / fractional-PLL plan for `target_millihz`.
    pub fn compute(xtal_hz: u32, target_millihz: u64) -> Result<Self, BeaconError> {
        if xtal_hz == 0 || target_millihz == 0 {
            return Err(BeaconError::InvalidFrequency);
        }
        // Choose R divider (power of 2, 1..=128) so effective output is >= 500 kHz.
        let mut r_div_shift = 0u8;
        let mut scaled_millihz = target_millihz;
        while scaled_millihz < 500_000_000 && r_div_shift < 7 {
            scaled_millihz = scaled_millihz
                .checked_mul(2)
                .ok_or(BeaconError::InvalidFrequency)?;
            r_div_shift += 1;
        }
        // Choose an even integer MultiSynth divider placing VCO near 750 MHz.
        let eff_hz = scaled_millihz / 1_000;
        if eff_hz == 0 || eff_hz > Self::VCO_MAX_HZ / 4 {
            return Err(BeaconError::InvalidFrequency);
        }
        let target_vco = 750_000_000u64;
        let mut ms_div = (target_vco / eff_hz) as u32;
        ms_div = ms_div.clamp(4, 900);
        if ms_div % 2 == 1 {
            ms_div = ms_div.saturating_sub(1).max(4);
        }
        let mut vco_millihz = (ms_div as u128) * (scaled_millihz as u128);
        if vco_millihz < (Self::VCO_MIN_HZ as u128) * 1_000 {
            ms_div = ((Self::VCO_MIN_HZ * 1_000).div_ceil(scaled_millihz)) as u32;
            if ms_div % 2 == 1 {
                ms_div += 1;
            }
            vco_millihz = (ms_div as u128) * (scaled_millihz as u128);
        }
        if vco_millihz > (Self::VCO_MAX_HZ as u128) * 1_000 || ms_div > 900 {
            return Err(BeaconError::InvalidFrequency);
        }
        let xtal_millihz = (xtal_hz as u128) * 1_000;
        let pll_a = (vco_millihz / xtal_millihz) as u32;
        if !(15..=90).contains(&pll_a) {
            return Err(BeaconError::InvalidFrequency);
        }
        let rem = vco_millihz % xtal_millihz;
        let pll_c = Self::MAX_DENOM;
        let pll_b = ((rem * (pll_c as u128)) / xtal_millihz) as u32;

        let achieved_vco_millihz = xtal_millihz * (pll_a as u128)
            + (xtal_millihz * (pll_b as u128)) / (pll_c as u128);
        let divisor = (ms_div as u128) << r_div_shift;
        let achieved_millihz = (achieved_vco_millihz / divisor) as u64;
        let error_millihz = (achieved_millihz as i128 - target_millihz as i128) as i64;
        Ok(Self {
            xtal_hz,
            target_millihz,
            pll_a,
            pll_b,
            pll_c,
            ms_div,
            r_div_shift,
            achieved_millihz,
            error_millihz,
        })
    }
}

/// ESP32 APLL fractional SDM + dither accumulator plan for fine FSK tone steps.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ApllDitherPlan {
    pub base_freq_millihz: u64,
    pub tone_spacing_millihz: u64,
    pub num_tones: u8,
    /// Integer SDM step per Hz (`Q16` fixed-point units).
    pub sdm_units_per_hz_q16: u64,
}

impl ApllDitherPlan {
    /// Create a dither plan from the reference clock (Hz), output divider and tone layout.
    pub fn compute(
        ref_clk_hz: u32,
        output_div: u32,
        base_freq_millihz: u64,
        tone_spacing_millihz: u64,
        num_tones: u8,
    ) -> Result<Self, BeaconError> {
        if ref_clk_hz == 0
            || output_div == 0
            || base_freq_millihz == 0
            || tone_spacing_millihz == 0
            || num_tones == 0
        {
            return Err(BeaconError::InvalidFrequency);
        }
        // 16-bit fractional SDM resolution over `ref_clk_hz / output_div`:
        // units_per_hz_q16 = (2^16 * 2^16 * output_div) / ref_clk_hz.
        let num = (1u128 << 32) * (output_div as u128);
        let units = num / (ref_clk_hz as u128);
        if units == 0 || units > u64::MAX as u128 {
            return Err(BeaconError::InvalidFrequency);
        }
        Ok(Self {
            base_freq_millihz,
            tone_spacing_millihz,
            num_tones,
            sdm_units_per_hz_q16: units as u64,
        })
    }

    /// Return the exact millihertz offset and Q16 SDM delta for `tone`.
    pub fn tone_offset(&self, tone: u8) -> Result<(u64, u64), BeaconError> {
        if tone >= self.num_tones {
            return Err(BeaconError::InvalidTone);
        }
        let offset_millihz = self
            .tone_spacing_millihz
            .checked_mul(tone as u64)
            .ok_or(BeaconError::InvalidFrequency)?;
        let sdm_delta_q16 =
            (((offset_millihz as u128) * (self.sdm_units_per_hz_q16 as u128)) / 1_000) as u64;
        Ok((offset_millihz, sdm_delta_q16))
    }
}

/// Render a symbol tone sequence into target frequencies in millihertz.
///
/// Strictly gated behind `#[cfg(any(test, feature = "tx-lab"))]` and `&TxPermitToken`.
#[cfg(any(test, feature = "tx-lab"))]
pub fn render_tone_frequencies_millihz(
    base_freq_millihz: u64,
    tone_spacing_millihz: u64,
    max_tones: u8,
    tones: &[u8],
    out: &mut [u64],
    _permit: &crate::TxPermitToken,
) -> Result<usize, BeaconError> {
    if base_freq_millihz == 0 || max_tones == 0 {
        return Err(BeaconError::InvalidFrequency);
    }
    if out.len() < tones.len() {
        return Err(BeaconError::BufferTooSmall);
    }
    for (i, &t) in tones.iter().enumerate() {
        if t >= max_tones {
            return Err(BeaconError::InvalidTone);
        }
        let off = tone_spacing_millihz
            .checked_mul(t as u64)
            .ok_or(BeaconError::InvalidFrequency)?;
        out[i] = base_freq_millihz
            .checked_add(off)
            .ok_or(BeaconError::InvalidFrequency)?;
    }
    Ok(tones.len())
}

/// Program each symbol frequency onto a [`FreqSynth`] and turn output off afterwards.
///
/// Strictly gated behind `#[cfg(any(test, feature = "tx-lab"))]` and `&TxPermitToken`.
#[cfg(any(test, feature = "tx-lab"))]
pub fn emit_tones_lab<S: FreqSynth>(
    synth: &mut S,
    base_freq_millihz: u64,
    tone_spacing_millihz: u64,
    max_tones: u8,
    tones: &[u8],
    _permit: &crate::TxPermitToken,
) -> Result<(), BeaconError> {
    if base_freq_millihz == 0 || max_tones == 0 {
        return Err(BeaconError::InvalidFrequency);
    }
    for &t in tones {
        if t >= max_tones {
            return Err(BeaconError::InvalidTone);
        }
        let off = tone_spacing_millihz
            .checked_mul(t as u64)
            .ok_or(BeaconError::InvalidFrequency)?;
        base_freq_millihz
            .checked_add(off)
            .ok_or(BeaconError::InvalidFrequency)?;
    }
    synth
        .set_output_enabled(true)
        .map_err(|_| BeaconError::InvalidFrequency)?;
    let mut err = Ok(());
    for &t in tones {
        let freq = match tone_spacing_millihz
            .checked_mul(t as u64)
            .and_then(|off| base_freq_millihz.checked_add(off))
        {
            Some(f) => f,
            None => {
                err = Err(BeaconError::InvalidFrequency);
                break;
            }
        };
        if synth.set_frequency_millihz(freq).is_err() {
            err = Err(BeaconError::InvalidFrequency);
            break;
        }
    }
    let _ = synth.set_output_enabled(false);
    err
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::TxPermitToken;

    #[derive(Default)]
    struct MockSynth {
        freqs: [u64; 16],
        count: usize,
        enabled: bool,
    }

    impl FreqSynth for MockSynth {
        type Error = ();
        fn set_frequency_millihz(&mut self, freq_millihz: u64) -> Result<(), ()> {
            if self.count < self.freqs.len() {
                self.freqs[self.count] = freq_millihz;
                self.count += 1;
            }
            Ok(())
        }
        fn set_output_enabled(&mut self, enabled: bool) -> Result<(), ()> {
            self.enabled = enabled;
            Ok(())
        }
    }

    #[test]
    fn si5351_plan_wspr_20m_within_1hz() {
        let plan = Si5351Plan::compute(25_000_000, 14_097_100_000).unwrap();
        assert!(plan.ms_div >= 4 && plan.ms_div.is_multiple_of(2));
        assert!(plan.error_millihz.abs() < 1_000, "err={}", plan.error_millihz);
    }

    #[test]
    fn si5351_rejects_zero_and_out_of_range() {
        assert_eq!(Si5351Plan::compute(0, 14_097_100_000), Err(BeaconError::InvalidFrequency));
        assert_eq!(Si5351Plan::compute(25_000_000, 0), Err(BeaconError::InvalidFrequency));
        assert_eq!(
            Si5351Plan::compute(25_000_000, 300_000_000_000),
            Err(BeaconError::InvalidFrequency)
        );
    }

    #[test]
    fn apll_dither_plan_monotonic_tones() {
        let plan = ApllDitherPlan::compute(40_000_000, 8, 14_097_100_000, 1_465, 4).unwrap();
        let (o0, s0) = plan.tone_offset(0).unwrap();
        let (o3, s3) = plan.tone_offset(3).unwrap();
        assert_eq!(o0, 0);
        assert_eq!(s0, 0);
        assert_eq!(o3, 4_395);
        assert!(s3 > 0);
        assert_eq!(plan.tone_offset(4), Err(BeaconError::InvalidTone));
    }

    #[test]
    fn emit_tones_requires_permit_and_disables_output() {
        let permit = TxPermitToken::acquire_lab_only();
        let mut synth = MockSynth::default();
        emit_tones_lab(&mut synth, 7_040_100_000, 1_465, 4, &[0, 1, 2, 3], &permit).unwrap();
        assert!(!synth.enabled);
        assert_eq!(synth.count, 4);
        assert_eq!(synth.freqs[3], 7_040_104_395);

        let mut freqs = [0u64; 4];
        let n = render_tone_frequencies_millihz(
            7_074_000_000,
            6_250,
            8,
            &[3, 1, 4, 0],
            &mut freqs,
            &permit,
        )
        .unwrap();
        assert_eq!(n, 4);
        assert_eq!(freqs[2], 7_074_025_000);

        // Overflow must return Err(InvalidFrequency) without panicking or leaving output on.
        let mut s2 = MockSynth::default();
        assert_eq!(
            emit_tones_lab(&mut s2, u64::MAX - 10, 1_000, 4, &[0, 1], &permit),
            Err(BeaconError::InvalidFrequency)
        );
        assert!(!s2.enabled);
        assert_eq!(s2.count, 0);
    }
}
