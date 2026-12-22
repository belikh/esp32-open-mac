//! Silicon Labs Si5351A integer PLL and MultiSynth divider calculator (AN619).
//!
//! Uses pure `u64`/`u128` arithmetic (no floating point) to choose a valid
//! `PLLA`/`PLLB` VCO frequency in `600..=900 MHz`, reduce fractional feedback
//! parameters `a + b/c` (`c <= 1_048_575`), and encode AN619 register writes.

use crate::{ComponentError, Result};

/// Minimum allowed VCO frequency (Hz).
pub const VCO_MIN_HZ: u64 = 600_000_000;
/// Maximum allowed VCO frequency (Hz).
pub const VCO_MAX_HZ: u64 = 900_000_000;
/// Maximum fractional denominator (`2^20 - 1`).
pub const MAX_FRAC_C: u32 = 1_048_575;
/// Minimum PLL feedback multiplier integer part.
pub const PLL_MULT_MIN: u32 = 15;
/// Maximum PLL feedback multiplier integer part.
pub const PLL_MULT_MAX: u32 = 90;
/// Maximum integer MultiSynth divider (before `R_DIV`).
pub const MS_DIV_MAX: u32 = 1800;
/// Maximum output frequency supported via `DIVBY4` (`900 MHz / 4`).
pub const MAX_OUTPUT_HZ: u32 = 200_000_000;
/// Number of consecutive registers for a PLL or MultiSynth parameter block.
pub const PARAM_REG_COUNT: usize = 8;
/// Register address for soft-resetting PLLA (`0x20`) and PLLB (`0x80`).
pub const REG_PLL_RESET: u8 = 177;

/// Reference crystal frequency.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum XtalFreq {
    Mhz25,
    Mhz27,
}

impl XtalFreq {
    /// Crystal frequency in hertz.
    #[inline]
    pub const fn hz(self) -> u64 {
        match self {
            Self::Mhz25 => 25_000_000,
            Self::Mhz27 => 27_000_000,
        }
    }
}

/// Si5351 phase-locked loop selector.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Pll {
    A,
    B,
}

impl Pll {
    /// Starting register address for this PLL's 8-byte parameter block.
    #[inline]
    pub const fn base_reg(self) -> u8 {
        match self {
            Self::A => 26,
            Self::B => 34,
        }
    }

    /// Reset bit in register `177` (`REG_PLL_RESET`).
    #[inline]
    pub const fn reset_bit(self) -> u8 {
        match self {
            Self::A => 0x20,
            Self::B => 0x80,
        }
    }
}

/// Si5351A clock output selector.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClkOutput {
    Clk0,
    Clk1,
    Clk2,
}

impl ClkOutput {
    /// Starting register address for this output's 8-byte MultiSynth block.
    #[inline]
    pub const fn ms_base_reg(self) -> u8 {
        match self {
            Self::Clk0 => 42,
            Self::Clk1 => 50,
            Self::Clk2 => 58,
        }
    }

    /// Control register address for this output (`CLKx_CTRL`).
    #[inline]
    pub const fn ctrl_reg(self) -> u8 {
        match self {
            Self::Clk0 => 16,
            Self::Clk1 => 17,
            Self::Clk2 => 18,
        }
    }
}

/// Fractional divider/multiplier parameters representing `a + b / c`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FracParams {
    pub a: u32,
    pub b: u32,
    pub c: u32,
}

impl FracParams {
    /// Validates and reduces `a + b / c` so `c <= MAX_FRAC_C` and `b < c`.
    pub fn from_ratio(num: u64, den: u64) -> Result<Self> {
        if den == 0 {
            return Err(ComponentError::InvalidFraction);
        }
        let a_u64 = num / den;
        let rem = num % den;
        let a = u32::try_from(a_u64).map_err(|_| ComponentError::OutOfRange)?;
        if rem == 0 {
            return Ok(Self { a, b: 0, c: 1 });
        }

        let g = gcd_u64(rem, den);
        let mut b_u64 = rem / g;
        let mut c_u64 = den / g;
        if c_u64 > MAX_FRAC_C as u64 {
            let scaled = ((b_u64 as u128) * (MAX_FRAC_C as u128) + (c_u64 as u128 / 2))
                / (c_u64 as u128);
            if scaled >= MAX_FRAC_C as u128 {
                let next_a = a.checked_add(1).ok_or(ComponentError::OutOfRange)?;
                return Ok(Self {
                    a: next_a,
                    b: 0,
                    c: 1,
                });
            }
            b_u64 = scaled as u64;
            c_u64 = MAX_FRAC_C as u64;
            let g2 = gcd_u64(b_u64, c_u64);
            b_u64 /= g2;
            c_u64 /= g2;
        }
        if c_u64 == 0 {
            return Err(ComponentError::InvalidFraction);
        }

        Ok(Self {
            a,
            b: b_u64 as u32,
            c: c_u64 as u32,
        })
    }

    /// Encodes `a + b/c` into the AN619 8-byte register block.
    ///
    /// Pass `r_div_code = 0` and `div_by_4 = false` when encoding a PLL block.
    pub fn encode_registers(self, r_div_code: u8, div_by_4: bool) -> Result<[u8; PARAM_REG_COUNT]> {
        if self.c == 0 || self.c > MAX_FRAC_C || self.b >= self.c || r_div_code > 7 {
            return Err(ComponentError::InvalidFraction);
        }
        let a = self.a as u128;
        let b = self.b as u128;
        let c = self.c as u128;
        let term = (128u128 * b) / c;
        let p1_raw = 128u128 * a + term;
        if p1_raw < 512 {
            return Err(ComponentError::OutOfRange);
        }
        let p1_val = p1_raw - 512;
        if p1_val > 0x0003_FFFF {
            return Err(ComponentError::OutOfRange);
        }
        let p1 = p1_val as u32;
        let p2 = (128u128 * b - c * term) as u32;
        let p3 = self.c;

        let div4_bits = if div_by_4 { 0x0C } else { 0x00 };
        Ok([
            ((p3 >> 8) & 0xFF) as u8,
            (p3 & 0xFF) as u8,
            (((p1 >> 16) & 0x03) as u8) | ((r_div_code & 0x07) << 4) | div4_bits,
            ((p1 >> 8) & 0xFF) as u8,
            (p1 & 0xFF) as u8,
            ((((p3 >> 16) & 0x0F) as u8) << 4) | (((p2 >> 16) & 0x0F) as u8),
            ((p2 >> 8) & 0xFF) as u8,
            (p2 & 0xFF) as u8,
        ])
    }
}

/// One `(register, value)` I2C write pair.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RegWrite {
    pub reg: u8,
    pub val: u8,
}

/// Complete Si5351 divider plan for one clock output.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Si5351Plan {
    pub xtal: XtalFreq,
    pub pll: Pll,
    pub output: ClkOutput,
    pub target_hz: u32,
    pub actual_hz: u32,
    pub vco_hz: u64,
    pub pll_mult: FracParams,
    pub ms_div: FracParams,
    /// Power-of-two output divider code (`0 => /1`, `7 => /128`).
    pub r_div_code: u8,
    /// `true` when high-frequency `DIVBY4` mode is active (`ms_div.a == 4`).
    pub div_by_4: bool,
}

impl Si5351Plan {
    /// Returns the absolute error `|actual_hz - target_hz|` in hertz.
    #[inline]
    pub const fn error_hz(&self) -> u32 {
        self.actual_hz.abs_diff(self.target_hz)
    }

    /// Encodes the full 18-register I2C programming sequence into `out`:
    /// 8 PLL registers, 8 MultiSynth registers, 1 `CLKx_CTRL` register, and `PLL_RESET`.
    pub fn encode_writes(&self, out: &mut [RegWrite]) -> Result<usize> {
        const TOTAL: usize = PARAM_REG_COUNT * 2 + 2;
        if out.len() < TOTAL {
            return Err(ComponentError::BufferTooSmall);
        }

        let pll_regs = self.pll_mult.encode_registers(0, false)?;
        let ms_regs = self
            .ms_div
            .encode_registers(self.r_div_code, self.div_by_4)?;

        let pll_base = self.pll.base_reg();
        let ms_base = self.output.ms_base_reg();
        let mut idx = 0usize;

        for (i, &val) in pll_regs.iter().enumerate() {
            out[idx] = RegWrite {
                reg: pll_base + i as u8,
                val,
            };
            idx += 1;
        }
        for (i, &val) in ms_regs.iter().enumerate() {
            out[idx] = RegWrite {
                reg: ms_base + i as u8,
                val,
            };
            idx += 1;
        }

        // CLK control: power up, MSx source, integer mode when b == 0, 8 mA drive.
        let mut ctrl = 0x0Fu8; // MSx source + 8 mA drive
        if self.pll == Pll::B {
            ctrl |= 0x20; // MSx_SRC = PLLB
        }
        if self.ms_div.b == 0 {
            ctrl |= 0x40; // MSx_INT = integer mode
        }
        out[idx] = RegWrite {
            reg: self.output.ctrl_reg(),
            val: ctrl,
        };
        idx += 1;

        out[idx] = RegWrite {
            reg: REG_PLL_RESET,
            val: self.pll.reset_bit(),
        };
        idx += 1;

        Ok(idx)
    }
}

/// Computes an integer-MultiSynth Si5351 plan for `target_hz` using `xtal` and `pll`.
///
/// The VCO is always placed inside `600..=900 MHz`. MultiSynth uses an even
/// integer divider (or `DIVBY4` above 150 MHz) and `R_DIV` for frequencies
/// below ~334 kHz.
pub fn plan_output(
    xtal: XtalFreq,
    target_hz: u32,
    pll: Pll,
    output: ClkOutput,
) -> Result<Si5351Plan> {
    if target_hz == 0 || target_hz > MAX_OUTPUT_HZ {
        return Err(ComponentError::OutOfRange);
    }

    // Choose the smallest power-of-two R divider so VCO / target fits MS_DIV_MAX.
    let mut r_div_code = 0u8;
    let mut ms_target_hz = target_hz as u64;
    while r_div_code < 7 && 600_000_000u64.div_ceil(ms_target_hz) > MS_DIV_MAX as u64 {
        r_div_code += 1;
        ms_target_hz *= 2;
    }
    if 600_000_000u64.div_ceil(ms_target_hz) > MS_DIV_MAX as u64 {
        return Err(ComponentError::OutOfRange);
    }

    let (ms_a, div_by_4) = if ms_target_hz > 150_000_000 {
        (4u64, true)
    } else {
        let mut a = VCO_MAX_HZ / ms_target_hz;
        if a > MS_DIV_MAX as u64 {
            a = MS_DIV_MAX as u64;
        }
        if !a.is_multiple_of(2) {
            a -= 1;
        }
        if a < 6 {
            a = 6;
        }
        (a, false)
    };

    let vco_hz = ms_target_hz
        .checked_mul(ms_a)
        .ok_or(ComponentError::OutOfRange)?;
    if !(VCO_MIN_HZ..=VCO_MAX_HZ).contains(&vco_hz) {
        return Err(ComponentError::OutOfRange);
    }

    let pll_mult = FracParams::from_ratio(vco_hz, xtal.hz())?;
    if pll_mult.a < PLL_MULT_MIN || pll_mult.a > PLL_MULT_MAX {
        return Err(ComponentError::OutOfRange);
    }

    let actual_vco_hz = ((xtal.hz() as u128)
        * ((pll_mult.a as u128) * (pll_mult.c as u128) + (pll_mult.b as u128))
        + (pll_mult.c as u128 / 2))
        / (pll_mult.c as u128);
    let total_div = (ms_a as u128) << (r_div_code as u32);
    let actual_hz = ((actual_vco_hz + total_div / 2) / total_div) as u32;

    Ok(Si5351Plan {
        xtal,
        pll,
        output,
        target_hz,
        actual_hz,
        vco_hz,
        pll_mult,
        ms_div: FracParams {
            a: ms_a as u32,
            b: 0,
            c: 1,
        },
        r_div_code,
        div_by_4,
    })
}

const fn gcd_u64(mut a: u64, mut b: u64) -> u64 {
    while b != 0 {
        let t = a % b;
        a = b;
        b = t;
    }
    a
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plans_common_ham_and_rf_frequencies_within_1hz() {
        let freqs = [
            4_000,
            100_000,
            1_000_000,
            7_030_000,
            10_140_100,
            14_074_000,
            25_000_000,
            100_000_000,
            144_200_000,
            180_000_000,
        ];
        for xtal in [XtalFreq::Mhz25, XtalFreq::Mhz27] {
            for &f in &freqs {
                let plan = plan_output(xtal, f, Pll::A, ClkOutput::Clk0).unwrap();
                assert!((VCO_MIN_HZ..=VCO_MAX_HZ).contains(&plan.vco_hz));
                assert!(plan.pll_mult.c <= MAX_FRAC_C);
                assert!(plan.pll_mult.b < plan.pll_mult.c);
                assert!(
                    plan.error_hz() <= 1,
                    "xtal={xtal:?} f={f} actual={} err={}",
                    plan.actual_hz,
                    plan.error_hz()
                );
            }
        }
    }

    #[test]
    fn encodes_18_register_writes_and_sets_divby4() {
        let plan = plan_output(XtalFreq::Mhz25, 180_000_000, Pll::B, ClkOutput::Clk1).unwrap();
        assert!(plan.div_by_4);
        assert_eq!(plan.vco_hz, 720_000_000);

        let mut writes = [RegWrite { reg: 0, val: 0 }; 18];
        let n = plan.encode_writes(&mut writes).unwrap();
        assert_eq!(n, 18);
        assert_eq!(writes[0].reg, 34); // PLLB base
        assert_eq!(writes[8].reg, 50); // MS1 base
        // DIVBY4 bits (0x0C) must be set in MS1_P1[17:16] byte (reg 52).
        assert_eq!(writes[10].reg, 52);
        assert_eq!(writes[10].val & 0x0C, 0x0C);
        // CLK1_CTRL uses PLLB (bit 5) and integer mode (bit 6).
        assert_eq!(writes[16].reg, 17);
        assert_eq!(writes[16].val & 0x60, 0x60);
        // PLL_RESET resets PLLB (0x80).
        assert_eq!(writes[17], RegWrite { reg: 177, val: 0x80 });
    }

    #[test]
    fn rejects_out_of_range_frequencies() {
        assert_eq!(
            plan_output(XtalFreq::Mhz25, 0, Pll::A, ClkOutput::Clk0),
            Err(ComponentError::OutOfRange)
        );
        assert_eq!(
            plan_output(XtalFreq::Mhz25, 1000, Pll::A, ClkOutput::Clk0),
            Err(ComponentError::OutOfRange)
        );
        assert_eq!(
            plan_output(XtalFreq::Mhz25, 220_000_000, Pll::A, ClkOutput::Clk0),
            Err(ComponentError::OutOfRange)
        );
    }

    #[test]
    fn clamps_ms_div_max_and_rejects_p1_overflow() {
        for &f in &[3_000u32, 400_000u32, 499_999u32] {
            let plan = plan_output(XtalFreq::Mhz25, f, Pll::A, ClkOutput::Clk0).unwrap();
            assert!(
                plan.ms_div.a <= MS_DIV_MAX,
                "f={f} ms_div.a={}",
                plan.ms_div.a
            );
            assert!(
                (VCO_MIN_HZ..=VCO_MAX_HZ).contains(&plan.vco_hz),
                "f={f} vco_hz={}",
                plan.vco_hz
            );
            let mut writes = [RegWrite { reg: 0, val: 0 }; 18];
            assert_eq!(plan.encode_writes(&mut writes).unwrap(), 18);
        }

        let too_large = FracParams {
            a: 2052,
            b: 0,
            c: 1,
        };
        assert_eq!(
            too_large.encode_registers(0, false),
            Err(ComponentError::OutOfRange)
        );
    }
}
