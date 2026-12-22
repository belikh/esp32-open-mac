//! Sliding-window, non-evicting duty-cycle limiter.
//!
//! The limiter tracks up to [`MAX_EVENTS`] recent bursts. It never overwrites live
//! history: when every slot holds an unexpired burst, a new burst is refused with
//! [`RadioError::DutyCycleExceeded`] instead of evicting the oldest, which would
//! silently let the radio exceed its regulatory budget.

use crate::RadioError;

/// Number of burst slots.
pub const MAX_EVENTS: usize = 64;
/// Default window: one hour, as used by the ETSI sub-band limits.
pub const DEFAULT_WINDOW_MS: u32 = 3_600_000;

/// One recorded burst.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AirtimeEvent {
    /// Millisecond timestamp when the burst started.
    pub start_ms: u32,
    /// Burst airtime in milliseconds.
    pub airtime_ms: u32,
    /// Whether the slot holds a live burst.
    pub active: bool,
}

/// Rolling-window airtime limiter with a fixed 64-slot ring.
///
/// Timestamps are `u32` milliseconds compared with `wrapping_sub`, so the 49-day
/// counter wrap is harmless as long as `window_ms < 2^31`.
#[derive(Debug, Clone)]
pub struct DutyCycleLimiter {
    window_ms: u32,
    max_duty_bp: u16,
    events: [AirtimeEvent; MAX_EVENTS],
}

impl DutyCycleLimiter {
    /// Builds a limiter for `max_duty_bp` basis points (`100` = 1.0 %) over `window_ms`.
    pub fn new(window_ms: u32, max_duty_bp: u16) -> Result<Self, RadioError> {
        if window_ms == 0 || window_ms >= 0x8000_0000 || max_duty_bp == 0 || max_duty_bp > 10_000 {
            return Err(RadioError::InvalidArg);
        }
        Ok(Self {
            window_ms,
            max_duty_bp,
            events: [AirtimeEvent::default(); MAX_EVENTS],
        })
    }

    /// One-hour window with the given duty in basis points.
    pub fn with_duty_bp(max_duty_bp: u16) -> Result<Self, RadioError> {
        Self::new(DEFAULT_WINDOW_MS, max_duty_bp)
    }

    /// Window length in milliseconds.
    pub const fn window_ms(&self) -> u32 {
        self.window_ms
    }

    /// Configured duty in basis points.
    pub const fn max_duty_bp(&self) -> u16 {
        self.max_duty_bp
    }

    /// Total airtime budget per window, in milliseconds.
    pub fn budget_ms(&self) -> u64 {
        u64::from(self.window_ms) * u64::from(self.max_duty_bp) / 10_000
    }

    fn live(&self, ev: &AirtimeEvent, now_ms: u32) -> bool {
        ev.active && now_ms.wrapping_sub(ev.start_ms) < self.window_ms
    }

    /// Airtime still counted against the window at `now_ms`.
    pub fn used_airtime_ms(&self, now_ms: u32) -> u64 {
        self.events
            .iter()
            .filter(|e| self.live(e, now_ms))
            .map(|e| u64::from(e.airtime_ms))
            .sum()
    }

    /// Number of live bursts at `now_ms`.
    pub fn active_events(&self, now_ms: u32) -> usize {
        self.events.iter().filter(|e| self.live(e, now_ms)).count()
    }

    /// Milliseconds until a burst of `airtime_ms` would fit (0 when it fits now).
    fn wait_for(&self, now_ms: u32, airtime_ms: u32) -> u32 {
        let budget = self.budget_ms();
        let used = self.used_airtime_ms(now_ms);
        let slot_free = self.events.iter().any(|e| !self.live(e, now_ms));
        if slot_free && used + u64::from(airtime_ms) <= budget {
            return 0;
        }
        if u64::from(airtime_ms) > budget {
            return u32::MAX;
        }
        // Expiry offsets (ms from now) of every live event, in no particular order.
        let mut best = u32::MAX;
        for cand in self.events.iter().filter(|e| self.live(e, now_ms)) {
            let offset = self.window_ms - now_ms.wrapping_sub(cand.start_ms);
            let mut freed: u64 = 0;
            let mut freed_slots = 0usize;
            for e in self.events.iter().filter(|e| self.live(e, now_ms)) {
                let eo = self.window_ms - now_ms.wrapping_sub(e.start_ms);
                if eo <= offset {
                    freed += u64::from(e.airtime_ms);
                    freed_slots += 1;
                }
            }
            let fits_budget = used - freed + u64::from(airtime_ms) <= budget;
            if fits_budget && (slot_free || freed_slots > 0) && offset < best {
                best = offset;
            }
        }
        best
    }

    /// Checks whether a burst fits without recording it.
    pub fn check(&self, now_ms: u32, airtime_ms: u32) -> Result<(), RadioError> {
        match self.wait_for(now_ms, airtime_ms) {
            0 => Ok(()),
            retry_after_ms => Err(RadioError::DutyCycleExceeded { retry_after_ms }),
        }
    }

    /// Checks and, on success, records the burst.
    ///
    /// Never evicts live history: a full ring returns
    /// [`RadioError::DutyCycleExceeded`].
    pub fn check_and_record(&mut self, now_ms: u32, airtime_ms: u32) -> Result<(), RadioError> {
        if airtime_ms == 0 {
            return Err(RadioError::InvalidArg);
        }
        // Retire expired events so the 49-day counter wrap cannot revive them.
        for i in 0..MAX_EVENTS {
            let ev = self.events[i];
            if ev.active && now_ms.wrapping_sub(ev.start_ms) >= self.window_ms {
                self.events[i].active = false;
            }
        }
        self.check(now_ms, airtime_ms)?;
        let slot = self
            .events
            .iter()
            .position(|e| !e.active)
            .ok_or(RadioError::DutyCycleExceeded {
                retry_after_ms: u32::MAX,
            })?;
        self.events[slot] = AirtimeEvent {
            start_ms: now_ms,
            airtime_ms,
            active: true,
        };
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_bad_config() {
        assert_eq!(DutyCycleLimiter::new(0, 100).unwrap_err(), RadioError::InvalidArg);
        assert_eq!(DutyCycleLimiter::new(1000, 0).unwrap_err(), RadioError::InvalidArg);
        assert_eq!(DutyCycleLimiter::new(1000, 10_001).unwrap_err(), RadioError::InvalidArg);
    }

    #[test]
    fn one_percent_budget() {
        let mut d = DutyCycleLimiter::with_duty_bp(100).unwrap();
        assert_eq!(d.budget_ms(), 36_000);
        d.check_and_record(0, 30_000).unwrap();
        d.check_and_record(100, 6_000).unwrap();
        let e = d.check_and_record(200, 1).unwrap_err();
        // First burst expires at 3_600_000 and frees enough budget.
        assert_eq!(e, RadioError::DutyCycleExceeded { retry_after_ms: 3_600_000 - 200 });
        d.check_and_record(3_600_000, 1).unwrap();
    }

    #[test]
    fn oversize_burst_never_fits() {
        let mut d = DutyCycleLimiter::with_duty_bp(10).unwrap();
        assert_eq!(
            d.check_and_record(0, 3_601).unwrap_err(),
            RadioError::DutyCycleExceeded { retry_after_ms: u32::MAX }
        );
    }

    #[test]
    fn full_ring_rejects_65th_burst_without_evicting() {
        // Generous budget so only the slot count binds.
        let mut d = DutyCycleLimiter::new(1_000_000, 10_000).unwrap();
        for i in 0..64u32 {
            d.check_and_record(i, 1).unwrap();
        }
        assert_eq!(d.active_events(64), 64);
        let e = d.check_and_record(64, 1).unwrap_err();
        // Oldest event (start 0) expires at 1_000_000.
        assert_eq!(e, RadioError::DutyCycleExceeded { retry_after_ms: 1_000_000 - 64 });
        // History intact: nothing was evicted.
        assert_eq!(d.active_events(64), 64);
        assert_eq!(d.used_airtime_ms(64), 64);
        d.check_and_record(1_000_000, 1).unwrap();
    }

    #[test]
    fn survives_counter_wrap() {
        let mut d = DutyCycleLimiter::new(10_000, 5_000).unwrap();
        let start = u32::MAX - 1_000;
        d.check_and_record(start, 4_000).unwrap();
        // 2_000 ms later the counter has wrapped; the event is still live.
        let now = start.wrapping_add(2_000);
        assert_eq!(d.used_airtime_ms(now), 4_000);
        assert!(d.check(now, 2_000).is_err());
        // After the window it expires.
        let later = start.wrapping_add(10_000);
        assert_eq!(d.used_airtime_ms(later), 0);
        d.check_and_record(later, 2_000).unwrap();
    }

    #[test]
    fn zero_airtime_is_invalid() {
        let mut d = DutyCycleLimiter::with_duty_bp(100).unwrap();
        assert_eq!(d.check_and_record(0, 0).unwrap_err(), RadioError::InvalidArg);
    }
}
