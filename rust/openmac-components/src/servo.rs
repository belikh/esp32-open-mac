//! Integer PWM servo pulse-width and duty-cycle calculator.
//!
//! Clamps every output strictly within `500..=2500 us` and `0..=180 deg`
//! (configurable within those safety bounds), including a relative-bearing
//! helper for the G-22 direction-finding servo mount.

use crate::{ComponentError, Result};

/// Hard lower pulse-width safety clamp in microseconds.
pub const HARD_MIN_PULSE_US: u16 = 500;
/// Hard upper pulse-width safety clamp in microseconds.
pub const HARD_MAX_PULSE_US: u16 = 2500;
/// Neutral centre pulse width in microseconds.
pub const CENTER_PULSE_US: u16 = 1500;
/// Standard servo refresh frequency in hertz (`20_000 us` period).
pub const STANDARD_FREQ_HZ: u16 = 50;
/// Standard maximum mechanical angle in degrees.
pub const STANDARD_MAX_ANGLE_DEG: u16 = 180;

/// Configuration for a hobby PWM servo channel.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ServoConfig {
    pub min_pulse_us: u16,
    pub max_pulse_us: u16,
    pub freq_hz: u16,
    pub max_angle_deg: u16,
    pub reversed: bool,
}

impl Default for ServoConfig {
    fn default() -> Self {
        Self::standard_50hz()
    }
}

impl ServoConfig {
    /// Standard 50 Hz servo spanning `500..=2500 us` across `0..=180 deg`.
    pub const fn standard_50hz() -> Self {
        Self {
            min_pulse_us: HARD_MIN_PULSE_US,
            max_pulse_us: HARD_MAX_PULSE_US,
            freq_hz: STANDARD_FREQ_HZ,
            max_angle_deg: STANDARD_MAX_ANGLE_DEG,
            reversed: false,
        }
    }

    /// Creates a validated servo configuration strictly bounded to `500..=2500 us`.
    pub const fn new(
        min_pulse_us: u16,
        max_pulse_us: u16,
        freq_hz: u16,
        max_angle_deg: u16,
        reversed: bool,
    ) -> Result<Self> {
        if min_pulse_us < HARD_MIN_PULSE_US
            || max_pulse_us > HARD_MAX_PULSE_US
            || min_pulse_us >= max_pulse_us
            || freq_hz == 0
            || max_angle_deg == 0
            || max_angle_deg > STANDARD_MAX_ANGLE_DEG
        {
            return Err(ComponentError::OutOfRange);
        }
        let period_us = 1_000_000u32 / freq_hz as u32;
        if period_us < max_pulse_us as u32 {
            return Err(ComponentError::OutOfRange);
        }
        Ok(Self {
            min_pulse_us,
            max_pulse_us,
            freq_hz,
            max_angle_deg,
            reversed,
        })
    }

    /// PWM period in microseconds.
    #[inline]
    pub const fn period_us(&self) -> u32 {
        1_000_000u32 / self.freq_hz as u32
    }

    /// Converts an angle in tenths of a degree to a clamped pulse width (`500..=2500 us`).
    pub const fn pulse_us_for_angle_x10(&self, angle_x10: u32) -> u16 {
        let max_x10 = self.max_angle_deg as u32 * 10;
        let clamped = if angle_x10 > max_x10 {
            max_x10
        } else {
            angle_x10
        };
        let eff = if self.reversed {
            max_x10 - clamped
        } else {
            clamped
        };
        let span = (self.max_pulse_us - self.min_pulse_us) as u64;
        let raw = self.min_pulse_us as u64
            + (eff as u64 * span + max_x10 as u64 / 2) / max_x10 as u64;
        clamp_pulse_us(raw as u16)
    }

    /// Converts an integer angle (`0..=180 deg`) to a clamped pulse width (`500..=2500 us`).
    #[inline]
    pub const fn pulse_us_for_angle_deg(&self, angle_deg: u16) -> u16 {
        self.pulse_us_for_angle_x10(angle_deg as u32 * 10)
    }

    /// Converts a pulse width in microseconds back to an angle in tenths of a degree.
    pub const fn pulse_us_to_angle_x10(&self, pulse_us: u16) -> u32 {
        let clamped = if pulse_us < self.min_pulse_us {
            self.min_pulse_us
        } else if pulse_us > self.max_pulse_us {
            self.max_pulse_us
        } else {
            pulse_us
        };
        let span = (self.max_pulse_us - self.min_pulse_us) as u64;
        let max_x10 = self.max_angle_deg as u64 * 10;
        let pos = ((clamped - self.min_pulse_us) as u64 * max_x10 + span / 2) / span;
        if self.reversed {
            (max_x10 - pos) as u32
        } else {
            pos as u32
        }
    }

    /// Converts a clamped pulse width to a timer duty value at `resolution_bits` (`1..=20`).
    pub const fn pulse_us_to_duty(&self, pulse_us: u16, resolution_bits: u8) -> Result<u32> {
        if resolution_bits == 0 || resolution_bits > 20 {
            return Err(ComponentError::OutOfRange);
        }
        let clamped = clamp_pulse_us(pulse_us) as u64;
        let max_duty = (1u64 << resolution_bits) - 1;
        let period = self.period_us() as u64;
        let raw = (clamped * max_duty + period / 2) / period;
        let duty = if raw > max_duty { max_duty } else { raw };
        Ok(duty as u32)
    }

    /// Converts an angle in degrees to a clamped PWM timer duty value.
    #[inline]
    pub const fn angle_deg_to_duty(&self, angle_deg: u16, resolution_bits: u8) -> Result<u32> {
        let pulse = self.pulse_us_for_angle_deg(angle_deg);
        self.pulse_us_to_duty(pulse, resolution_bits)
    }

    /// Maps a G-22 direction-finding bearing (degrees) onto the servo sweep.
    ///
    /// `bearing_deg - mount_offset_deg` is centred at `max_angle_deg / 2` and
    /// clamped to mechanical stops.
    pub const fn df_bearing_to_pulse_us(&self, bearing_deg: i32, mount_offset_deg: i32) -> u16 {
        let half = (self.max_angle_deg as i64) / 2;
        let rel = (bearing_deg as i64) - (mount_offset_deg as i64) + half;
        let clamped = if rel < 0 {
            0u16
        } else if rel > self.max_angle_deg as i64 {
            self.max_angle_deg
        } else {
            rel as u16
        };
        self.pulse_us_for_angle_deg(clamped)
    }
}

/// Clamps any pulse width to the hard safety range `500..=2500 us`.
#[inline]
pub const fn clamp_pulse_us(pulse_us: u16) -> u16 {
    if pulse_us < HARD_MIN_PULSE_US {
        HARD_MIN_PULSE_US
    } else if pulse_us > HARD_MAX_PULSE_US {
        HARD_MAX_PULSE_US
    } else {
        pulse_us
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn angle_pulse_and_duty_math() {
        let cfg = ServoConfig::standard_50hz();
        assert_eq!(cfg.pulse_us_for_angle_deg(0), 500);
        assert_eq!(cfg.pulse_us_for_angle_deg(90), 1500);
        assert_eq!(cfg.pulse_us_for_angle_deg(180), 2500);
        assert_eq!(cfg.pulse_us_for_angle_deg(300), 2500);
        assert_eq!(cfg.pulse_us_to_angle_x10(1500), 900);
        assert_eq!(cfg.pulse_us_to_angle_x10(100), 0);
        assert_eq!(cfg.pulse_us_to_angle_x10(4000), 1800);

        // 16-bit @ 50 Hz (20_000 us): 1500 / 20000 * 65535 = 4915.125 -> 4915.
        assert_eq!(cfg.angle_deg_to_duty(90, 16).unwrap(), 4915);
        assert_eq!(cfg.pulse_us_to_duty(1500, 0), Err(ComponentError::OutOfRange));
        assert_eq!(cfg.pulse_us_to_duty(1500, 21), Err(ComponentError::OutOfRange));
    }

    #[test]
    fn reversed_and_df_bearing_helper() {
        let rev = ServoConfig::new(500, 2500, 50, 180, true).unwrap();
        assert_eq!(rev.pulse_us_for_angle_deg(0), 2500);
        assert_eq!(rev.pulse_us_for_angle_deg(180), 500);
        assert_eq!(rev.pulse_us_to_angle_x10(2500), 0);

        let df = ServoConfig::standard_50hz();
        assert_eq!(df.df_bearing_to_pulse_us(45, 45), 1500);
        assert_eq!(df.df_bearing_to_pulse_us(-90, 0), 500);
        assert_eq!(df.df_bearing_to_pulse_us(180, 0), 2500);
        assert_eq!(df.df_bearing_to_pulse_us(i32::MAX, -10), 2500);
        assert_eq!(df.df_bearing_to_pulse_us(i32::MIN, 10), 500);
        assert_eq!(df.df_bearing_to_pulse_us(i32::MAX, i32::MAX), 1500);

        assert_eq!(
            ServoConfig::new(400, 2500, 50, 180, false),
            Err(ComponentError::OutOfRange)
        );
        assert_eq!(
            ServoConfig::new(500, 2600, 50, 180, false),
            Err(ComponentError::OutOfRange)
        );
        assert_eq!(
            ServoConfig::new(500, 2500, 500, 180, false),
            Err(ComponentError::OutOfRange)
        );
    }
}
