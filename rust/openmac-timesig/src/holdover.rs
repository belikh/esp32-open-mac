//! Integer NCO 1PPS holdover flywheel with drift estimate (`ppb`) and lock-state machine.

use crate::TimeSigError;

/// Synchronisation state of the 1PPS holdover flywheel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LockState {
    /// No valid PPS history or holdover expired.
    Unlocked,
    /// Receiving PPS pulses and converging drift/phase.
    Acquiring,
    /// Phase error within the lock window for `acquire_count` consecutive pulses.
    Locked,
    /// Running free using the last estimated drift (`ppb`).
    Holdover,
}

/// Integer numerically controlled oscillator (NCO) flywheel for 1PPS holdover.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NcoFlywheel {
    state: LockState,
    /// Estimated clock frequency error in parts per billion (positive = local clock fast).
    drift_ppb: i64,
    max_ppb: i64,
    lock_window_ns: i64,
    acquire_count: u8,
    good_pulses: u8,
    holdover_elapsed_secs: u32,
    holdover_limit_secs: u32,
    /// Nominal 32-bit phase increment per tick for a 1 Hz output.
    nominal_inc: u32,
    /// Current 32-bit phase accumulator.
    phase_acc: u32,
}

impl NcoFlywheel {
    /// Construct a new flywheel.
    ///
    /// - `nominal_inc`: nominal 32-bit NCO step per tick.
    /// - `lock_window_ns`: maximum `|phase_err_ns|` considered in lock.
    /// - `acquire_count`: consecutive in-window PPS pulses needed to enter `Locked`.
    /// - `max_ppb`: symmetric clamp on estimated drift (`ppb`).
    /// - `holdover_limit_secs`: maximum holdover duration before dropping to `Unlocked`.
    pub fn new(
        nominal_inc: u32,
        lock_window_ns: i64,
        acquire_count: u8,
        max_ppb: i64,
        holdover_limit_secs: u32,
    ) -> Result<Self, TimeSigError> {
        if nominal_inc == 0
            || lock_window_ns <= 0
            || acquire_count == 0
            || max_ppb <= 0
            || holdover_limit_secs == 0
        {
            return Err(TimeSigError::InvalidConfig);
        }
        Ok(Self {
            state: LockState::Unlocked,
            drift_ppb: 0,
            max_ppb,
            lock_window_ns,
            acquire_count,
            good_pulses: 0,
            holdover_elapsed_secs: 0,
            holdover_limit_secs,
            nominal_inc,
            phase_acc: 0,
        })
    }

    /// Return the current lock state.
    pub fn state(&self) -> LockState {
        self.state
    }

    /// Return the current estimated drift in parts per billion (`ppb`).
    pub fn drift_ppb(&self) -> i64 {
        self.drift_ppb
    }

    /// Update the flywheel with a measured 1PPS phase error (`ns`) over `dt_secs`.
    pub fn on_pps(&mut self, phase_err_ns: i64, dt_secs: u32) -> LockState {
        if dt_secs == 0 {
            return self.state;
        }
        self.holdover_elapsed_secs = 0;

        // Measured frequency error in ppb = phase_err_ns / dt_secs (since 1 s = 1e9 ns).
        let inst_ppb = (phase_err_ns as i128) / (dt_secs as i128);
        let clamped_inst = inst_ppb.clamp(-(self.max_ppb as i128), self.max_ppb as i128) as i64;
        // Integer exponential moving average (alpha = 1/4 when locked, 1/2 otherwise).
        let shift = if self.state == LockState::Locked { 2 } else { 1 };
        let delta = (clamped_inst as i128 - self.drift_ppb as i128) >> shift;
        let next_drift = (self.drift_ppb as i128 + delta)
            .clamp(-(self.max_ppb as i128), self.max_ppb as i128) as i64;
        self.drift_ppb = next_drift;

        if phase_err_ns.saturating_abs() <= self.lock_window_ns {
            self.good_pulses = self.good_pulses.saturating_add(1);
            if self.good_pulses >= self.acquire_count {
                self.state = LockState::Locked;
            } else {
                self.state = LockState::Acquiring;
            }
        } else {
            self.good_pulses = 0;
            self.state = LockState::Acquiring;
        }
        self.state
    }

    /// Advance the holdover timer when a PPS pulse is missed.
    pub fn on_missed_pps(&mut self, elapsed_secs: u32) -> LockState {
        match self.state {
            LockState::Locked | LockState::Holdover => {
                self.holdover_elapsed_secs = self.holdover_elapsed_secs.saturating_add(elapsed_secs);
                if self.holdover_elapsed_secs > self.holdover_limit_secs {
                    self.good_pulses = 0;
                    self.state = LockState::Unlocked;
                } else {
                    self.state = LockState::Holdover;
                }
            }
            LockState::Acquiring => {
                self.good_pulses = 0;
                self.state = LockState::Unlocked;
            }
            LockState::Unlocked => {}
        }
        self.state
    }

    /// Compute the drift-compensated 32-bit NCO step per tick.
    pub fn compensated_inc(&self) -> u32 {
        // inc = nominal_inc * (1 - drift_ppb / 1e9)
        let adj = (self.nominal_inc as i128) * (self.drift_ppb as i128) / 1_000_000_000i128;
        let out = (self.nominal_inc as i128) - adj;
        out.clamp(1, u32::MAX as i128) as u32
    }

    /// Step the integer phase accumulator once and return `true` when it wraps (1PPS tick).
    pub fn step_nco(&mut self) -> bool {
        let inc = self.compensated_inc();
        let (next, wrapped) = self.phase_acc.overflowing_add(inc);
        self.phase_acc = next;
        wrapped
    }

    /// Estimate accumulated uncompensated offset (`ns`) over `elapsed_secs`.
    pub fn estimated_offset_ns(&self, elapsed_secs: u64) -> i64 {
        let ns = (self.drift_ppb as i128) * (elapsed_secs as i128);
        ns.clamp(i64::MIN as i128, i64::MAX as i128) as i64
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flywheel_acquires_locks_holds_over_and_expires() {
        let mut fw = NcoFlywheel::new(1_000_000, 500, 3, 50_000, 600).unwrap();
        assert_eq!(fw.state(), LockState::Unlocked);
        assert_eq!(fw.on_pps(200, 1), LockState::Acquiring);
        assert_eq!(fw.on_pps(180, 1), LockState::Acquiring);
        assert_eq!(fw.on_pps(150, 1), LockState::Locked);
        assert!(fw.drift_ppb() > 0);
        assert!(fw.compensated_inc() <= 1_000_000);

        assert_eq!(fw.on_missed_pps(100), LockState::Holdover);
        assert_eq!(fw.on_missed_pps(500), LockState::Holdover);
        assert_eq!(fw.on_missed_pps(1), LockState::Unlocked);
    }

    #[test]
    fn flywheel_handles_zero_dt_and_clamps_spikes() {
        let mut fw = NcoFlywheel::new(100_000, 1_000, 2, 10_000, 120).unwrap();
        assert_eq!(fw.on_pps(999_999, 0), LockState::Unlocked);
        assert_eq!(fw.drift_ppb(), 0);

        fw.on_pps(i64::MAX, 1);
        assert!(fw.drift_ppb().abs() <= 10_000);
        assert_eq!(fw.estimated_offset_ns(10), fw.drift_ppb() * 10);
    }

    #[test]
    fn nco_step_wraps_periodically() {
        let mut fw = NcoFlywheel::new(1 << 30, 100, 1, 100_000, 60).unwrap();
        let mut wraps = 0u32;
        for _ in 0..8 {
            if fw.step_nco() {
                wraps += 1;
            }
        }
        assert_eq!(wraps, 2);
    }
}
