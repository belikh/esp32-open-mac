//! Analog Devices AD9833 28-bit DDS tuning-word, phase-word, and control-word
//! calculator.
//!
//! Uses pure integer `u128` rounding so frequency words are exact without floats.

use crate::{ComponentError, Result};

/// Default AD9833 master clock frequency (25 MHz).
pub const DEFAULT_MCLK_HZ: u32 = 25_000_000;
/// Maximum 28-bit frequency register value.
pub const FREQ_REG_MAX: u32 = (1u32 << 28) - 1;
/// Maximum 12-bit phase register value.
pub const PHASE_REG_MAX: u16 = (1u16 << 12) - 1;

// AD9833 control register bits (datasheet Table 6).
const CTRL_B28: u16 = 1 << 13;
const CTRL_HLB: u16 = 1 << 12;
const CTRL_FSELECT: u16 = 1 << 11;
const CTRL_PSELECT: u16 = 1 << 10;
const CTRL_RESET: u16 = 1 << 8;
const CTRL_SLEEP1: u16 = 1 << 7;
const CTRL_SLEEP12: u16 = 1 << 6;
const CTRL_OPBITEN: u16 = 1 << 5;
const CTRL_DIV2: u16 = 1 << 3;
const CTRL_MODE: u16 = 1 << 1;

/// Frequency register selector.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FreqReg {
    Freq0,
    Freq1,
}

impl FreqReg {
    #[inline]
    const fn prefix(self) -> u16 {
        match self {
            Self::Freq0 => 0x4000, // D15:D14 = 01
            Self::Freq1 => 0x8000, // D15:D14 = 10
        }
    }
}

/// Phase register selector.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PhaseReg {
    Phase0,
    Phase1,
}

impl PhaseReg {
    #[inline]
    const fn prefix(self) -> u16 {
        match self {
            Self::Phase0 => 0xC000, // D15:D13 = 110
            Self::Phase1 => 0xE000, // D15:D13 = 111
        }
    }
}

/// AD9833 output waveform mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Waveform {
    /// Sine wave (`OPBITEN = 0, MODE = 0, DIV2 = 0`).
    Sine,
    /// Triangle wave (`OPBITEN = 0, MODE = 1, DIV2 = 0`).
    Triangle,
    /// Square wave from DAC MSB (`OPBITEN = 1, MODE = 0, DIV2 = 1`).
    Square,
    /// Square wave at half frequency (`OPBITEN = 1, MODE = 0, DIV2 = 0`).
    SquareHalf,
}

/// Builder for the 16-bit AD9833 control register (`D15:D14 = 00`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ControlWord {
    pub waveform: Waveform,
    pub b28: bool,
    pub hlb: bool,
    pub fselect: FreqReg,
    pub pselect: PhaseReg,
    pub reset: bool,
    pub sleep1: bool,
    pub sleep12: bool,
}

impl Default for ControlWord {
    fn default() -> Self {
        Self::new(Waveform::Sine)
    }
}

impl ControlWord {
    /// Creates a default active control word with `B28` enabled.
    pub const fn new(waveform: Waveform) -> Self {
        Self {
            waveform,
            b28: true,
            hlb: false,
            fselect: FreqReg::Freq0,
            pselect: PhaseReg::Phase0,
            reset: false,
            sleep1: false,
            sleep12: false,
        }
    }

    pub const fn with_reset(mut self, reset: bool) -> Self {
        self.reset = reset;
        self
    }

    pub const fn with_sleep(mut self, sleep_mclk: bool, sleep_dac: bool) -> Self {
        self.sleep1 = sleep_mclk;
        self.sleep12 = sleep_dac;
        self
    }

    pub const fn with_freq_select(mut self, reg: FreqReg) -> Self {
        self.fselect = reg;
        self
    }

    pub const fn with_phase_select(mut self, reg: PhaseReg) -> Self {
        self.pselect = reg;
        self
    }

    /// Encodes the 16-bit SPI control word (`D15:D14 == 00`).
    pub const fn to_u16(self) -> u16 {
        let mut word = 0u16;
        if self.b28 {
            word |= CTRL_B28;
        }
        if self.hlb {
            word |= CTRL_HLB;
        }
        if matches!(self.fselect, FreqReg::Freq1) {
            word |= CTRL_FSELECT;
        }
        if matches!(self.pselect, PhaseReg::Phase1) {
            word |= CTRL_PSELECT;
        }
        if self.reset {
            word |= CTRL_RESET;
        }
        if self.sleep1 {
            word |= CTRL_SLEEP1;
        }
        if self.sleep12 {
            word |= CTRL_SLEEP12;
        }
        match self.waveform {
            Waveform::Sine => {}
            Waveform::Triangle => word |= CTRL_MODE,
            Waveform::Square => word |= CTRL_OPBITEN | CTRL_DIV2,
            Waveform::SquareHalf => word |= CTRL_OPBITEN,
        }
        word
    }
}

/// Computes the rounded 28-bit DDS tuning word for `target_hz` given `mclk_hz`.
///
/// Rejects `mclk_hz == 0` and frequencies at or above Nyquist (`mclk_hz / 2`).
pub const fn calc_tuning_word(mclk_hz: u32, target_hz: u32) -> Result<u32> {
    if mclk_hz == 0 || target_hz >= mclk_hz / 2 {
        return Err(ComponentError::OutOfRange);
    }
    let num = (target_hz as u128) * (1u128 << 28) + (mclk_hz as u128 / 2);
    let tw = num / (mclk_hz as u128);
    if tw > FREQ_REG_MAX as u128 {
        return Err(ComponentError::OutOfRange);
    }
    Ok(tw as u32)
}

/// Converts a 28-bit DDS tuning word back to the rounded output frequency in hertz.
pub const fn freq_hz_from_tuning_word(mclk_hz: u32, tuning_word: u32) -> Result<u32> {
    if mclk_hz == 0 || tuning_word > FREQ_REG_MAX {
        return Err(ComponentError::OutOfRange);
    }
    let hz = ((tuning_word as u128) * (mclk_hz as u128) + (1u128 << 27)) >> 28;
    Ok(hz as u32)
}

/// Encodes a 28-bit tuning word into consecutive `[LSB, MSB]` 16-bit SPI writes.
pub const fn encode_freq_words(reg: FreqReg, tuning_word: u32) -> Result<[u16; 2]> {
    if tuning_word > FREQ_REG_MAX {
        return Err(ComponentError::OutOfRange);
    }
    let prefix = reg.prefix();
    let lsb = prefix | (tuning_word & 0x3FFF) as u16;
    let msb = prefix | ((tuning_word >> 14) & 0x3FFF) as u16;
    Ok([lsb, msb])
}

/// Converts an angle in tenths of a degree (modulo 360.0°) into a 12-bit phase word.
pub const fn phase_word_from_deg_x10(deg_x10: u16) -> u16 {
    let wrapped = (deg_x10 % 3600) as u32;
    let raw = (wrapped * 4096 + 1800) / 3600;
    (raw & 0x0FFF) as u16
}

/// Encodes a 12-bit phase value into a 16-bit SPI write for `PHASE0` or `PHASE1`.
pub const fn encode_phase_word(reg: PhaseReg, phase_12bit: u16) -> Result<u16> {
    if phase_12bit > PHASE_REG_MAX {
        return Err(ComponentError::OutOfRange);
    }
    Ok(reg.prefix() | phase_12bit)
}

/// Builds a 5-word AD9833 initialisation SPI sequence:
/// `[reset_ctrl, freq_lsb, freq_msb, phase, active_ctrl]`.
pub fn encode_init_sequence(
    mclk_hz: u32,
    target_hz: u32,
    phase_deg_x10: u16,
    waveform: Waveform,
) -> Result<[u16; 5]> {
    let tw = calc_tuning_word(mclk_hz, target_hz)?;
    let [lsb, msb] = encode_freq_words(FreqReg::Freq0, tw)?;
    let phase = encode_phase_word(PhaseReg::Phase0, phase_word_from_deg_x10(phase_deg_x10))?;
    let reset_ctrl = ControlWord::new(waveform).with_reset(true).to_u16();
    let active_ctrl = ControlWord::new(waveform).to_u16();
    Ok([reset_ctrl, lsb, msb, phase, active_ctrl])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tuning_word_matches_1mhz_on_25mhz_mclk() {
        let tw = calc_tuning_word(DEFAULT_MCLK_HZ, 1_000_000).unwrap();
        // 1e6 / 25e6 * 2^28 = 10_737_418.24 -> 10_737_418.
        assert_eq!(tw, 10_737_418);
        assert_eq!(freq_hz_from_tuning_word(DEFAULT_MCLK_HZ, tw).unwrap(), 1_000_000);

        let [lsb, msb] = encode_freq_words(FreqReg::Freq0, tw).unwrap();
        assert_eq!(lsb & 0xC000, 0x4000);
        assert_eq!(msb & 0xC000, 0x4000);
        let reconstructed = ((lsb & 0x3FFF) as u32) | (((msb & 0x3FFF) as u32) << 14);
        assert_eq!(reconstructed, tw);
    }

    #[test]
    fn phase_and_control_words_match_datasheet_bits() {
        assert_eq!(phase_word_from_deg_x10(0), 0);
        assert_eq!(phase_word_from_deg_x10(900), 1024);
        assert_eq!(phase_word_from_deg_x10(1800), 2048);
        assert_eq!(phase_word_from_deg_x10(3600), 0);
        assert_eq!(
            encode_phase_word(PhaseReg::Phase1, 1024).unwrap(),
            0xE400
        );

        assert_eq!(ControlWord::new(Waveform::Sine).to_u16(), 0x2000);
        assert_eq!(ControlWord::new(Waveform::Triangle).to_u16(), 0x2002);
        assert_eq!(ControlWord::new(Waveform::Square).to_u16(), 0x2028);
        assert_eq!(ControlWord::new(Waveform::SquareHalf).to_u16(), 0x2020);
        assert_eq!(
            ControlWord::new(Waveform::Sine)
                .with_reset(true)
                .with_sleep(true, true)
                .to_u16(),
            0x21C0
        );
    }

    #[test]
    fn rejects_nyquist_and_out_of_range_words() {
        assert_eq!(
            calc_tuning_word(DEFAULT_MCLK_HZ, DEFAULT_MCLK_HZ / 2),
            Err(ComponentError::OutOfRange)
        );
        assert_eq!(calc_tuning_word(0, 1000), Err(ComponentError::OutOfRange));
        assert_eq!(
            encode_freq_words(FreqReg::Freq1, FREQ_REG_MAX + 1),
            Err(ComponentError::OutOfRange)
        );
        assert_eq!(
            encode_phase_word(PhaseReg::Phase0, PHASE_REG_MAX + 1),
            Err(ComponentError::OutOfRange)
        );
    }
}
