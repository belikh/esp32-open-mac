//! ESP32-S3 burst capture, 3-bank gapless span capture, and continuous ring state machine.
//!
//! All planning, sentinel seam verification, and ring-tracking logic is pure `core`
//! Rust and fully host-testable. Hardware MMIO execution is gated behind
//! `#[cfg(all(target_arch = "xtensa", openmac_target_esp32s3))]`.

use crate::regs::{
    bank_base, DumpCtrl, BURST_SENTINEL, DUMP_BANKS, DUMP_BANK_WORDS, DUMP_BURST_MAX_WORDS,
    DUMP_RING_MASK, DUMP_TIMEOUT_US, RING_SENTINEL, SPAN_BANK_ORDER,
};
use crate::{SdrError, SdrRate};

#[cfg(all(target_arch = "xtensa", openmac_target_esp32s3))]
use crate::regs::{
    apply_bank_owner, bank_usage_bit, check_all_banks_safe, check_bank_safe_live, live_sram_bounds,
    read_ccount, DUMP_CONFIG_IQ, DUMP_CONFIG_REG, DUMP_CTRL_CIRCULAR_MODE, DUMP_CTRL_DONE_BIT,
    DUMP_CTRL_ENABLE_BIT, DUMP_CTRL_REG, DUMP_CTRL_TRIGGER_BIT, DUMP_WRITE_INDEX_REG,
    SRAM_USAGE_3_REG,
};
#[cfg(all(target_arch = "xtensa", openmac_target_esp32s3))]
use openmac_idf_sys::mmio::{read32, write32};

// ---------------------------------------------------------------------------
// 1. Burst capture
// ---------------------------------------------------------------------------

/// Configuration for one linear snapshot burst capture.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BurstConfig {
    /// Number of 32-bit baseband sample words (`1..=16_380`).
    pub count: usize,
    /// Native dump-engine sample rate (80 / 40 / 16 MS/s).
    pub rate: SdrRate,
    /// Target dump bank index (`0..=2`; default `2` at `0x3fcd_0000`).
    pub bank: usize,
    /// Hardware completion timeout in microseconds.
    pub timeout_us: u32,
}

impl BurstConfig {
    /// Build a burst configuration targeting bank 2 (`0x3fcd_0000`).
    pub fn new(count: usize, rate: SdrRate) -> Result<Self, SdrError> {
        if count == 0 || count > DUMP_BURST_MAX_WORDS {
            return Err(SdrError::InvalidArg);
        }
        Ok(Self {
            count,
            rate,
            bank: 2,
            timeout_us: DUMP_TIMEOUT_US,
        })
    }

    /// Override the target SRAM bank index (`0..=2`).
    pub fn with_bank(mut self, bank: usize) -> Result<Self, SdrError> {
        let _ = bank_base(bank)?;
        self.bank = bank;
        Ok(self)
    }

    /// Override the completion timeout in microseconds.
    pub fn with_timeout_us(mut self, timeout_us: u32) -> Result<Self, SdrError> {
        if timeout_us == 0 {
            return Err(SdrError::InvalidArg);
        }
        self.timeout_us = timeout_us;
        Ok(self)
    }
}

/// Summary metadata returned by [`burst_capture_raw`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BurstCaptureResult {
    pub count: usize,
    pub rate: SdrRate,
    pub bank: usize,
    pub elapsed_us: u32,
    pub elapsed_cycles: u32,
    pub timed_out: bool,
    pub sentinel_hits: usize,
}

/// Count words still equal to `sentinel` inside `words` (non-zero indicates truncation).
#[inline]
pub fn verify_burst_sentinels(words: &[u32], sentinel: u32) -> usize {
    let mut hits = 0usize;
    for &w in words {
        if w == sentinel {
            hits += 1;
        }
    }
    hits
}

/// Execute one raw ESP32-S3 burst capture into `out[..cfg.count]` with sentinel verification.
#[cfg(all(target_arch = "xtensa", openmac_target_esp32s3))]
pub fn burst_capture_raw(
    cfg: &BurstConfig,
    out: &mut [u32],
) -> Result<BurstCaptureResult, SdrError> {
    if cfg.count == 0 || cfg.count > DUMP_BURST_MAX_WORDS || out.len() < cfg.count {
        return Err(SdrError::InvalidArg);
    }
    check_bank_safe_live(cfg.bank)?;
    let base = bank_base(cfg.bank)?;
    let owner_bit = bank_usage_bit(cfg.bank)?;
    let ctrl_word = DumpCtrl::burst(cfg.rate, cfg.count)?.encode();

    // Safety: `check_bank_safe_live` proved the 64 KiB bank sits above static sections.
    let bank_ptr = base as *mut u32;
    unsafe {
        for i in 0..cfg.count {
            bank_ptr.add(i).write_volatile(BURST_SENTINEL);
        }
    }

    let saved_owner = unsafe { read32(SRAM_USAGE_3_REG) };
    let start_us = openmac_idf_sys::rtos::time_us();
    let start_cycles = read_ccount();

    let done = unsafe {
        write32(DUMP_CTRL_REG, 0);
        write32(DUMP_CONFIG_REG, DUMP_CONFIG_IQ);
        write32(SRAM_USAGE_3_REG, apply_bank_owner(saved_owner, owner_bit));
        write32(DUMP_CTRL_REG, ctrl_word);
        write32(DUMP_CTRL_REG, ctrl_word | DUMP_CTRL_TRIGGER_BIT);
        write32(DUMP_CTRL_REG, ctrl_word);

        let mut finished = false;
        while (openmac_idf_sys::rtos::time_us().saturating_sub(start_us)) < (cfg.timeout_us as i64)
        {
            if (read32(DUMP_CTRL_REG) & DUMP_CTRL_DONE_BIT) != 0 {
                finished = true;
                break;
            }
        }
        // Always disarm the engine and restore CPU bank ownership immediately.
        write32(DUMP_CTRL_REG, 0);
        write32(SRAM_USAGE_3_REG, saved_owner);
        finished
    };

    let elapsed_cycles = read_ccount().wrapping_sub(start_cycles);
    let elapsed_us = openmac_idf_sys::rtos::time_us()
        .saturating_sub(start_us)
        .max(0) as u32;

    if !done {
        return Err(SdrError::Timeout);
    }

    let mut sentinel_hits = 0usize;
    unsafe {
        for (i, dst) in out.iter_mut().take(cfg.count).enumerate() {
            let word = bank_ptr.add(i).read_volatile();
            if word == BURST_SENTINEL {
                sentinel_hits += 1;
            }
            *dst = word;
        }
    }

    if sentinel_hits != 0 {
        return Err(SdrError::IntegrityFailed);
    }

    Ok(BurstCaptureResult {
        count: cfg.count,
        rate: cfg.rate,
        bank: cfg.bank,
        elapsed_us,
        elapsed_cycles,
        timed_out: false,
        sentinel_hits,
    })
}

/// Host / non-ESP32-S3 stub for [`burst_capture_raw`].
#[cfg(not(all(target_arch = "xtensa", openmac_target_esp32s3)))]
pub fn burst_capture_raw(
    cfg: &BurstConfig,
    out: &mut [u32],
) -> Result<BurstCaptureResult, SdrError> {
    if cfg.count == 0 || cfg.count > DUMP_BURST_MAX_WORDS || out.len() < cfg.count {
        return Err(SdrError::InvalidArg);
    }
    let _ = DumpCtrl::burst(cfg.rate, cfg.count)?;
    let _ = bank_base(cfg.bank)?;
    let _ = BURST_SENTINEL;
    Err(SdrError::UnsupportedTarget)
}

// ---------------------------------------------------------------------------
// 2. 3-bank gapless span capture planner & seam verifier
// ---------------------------------------------------------------------------

/// Words captured per bank visit during a 3-bank gapless span.
pub const SPAN_UNIT_WORDS: usize = 15_360;

/// Maximum gapless words across three rotating 64 KiB banks (`3 * 15_360 = 46_080`).
pub const SPAN_MAX_WORDS: usize = DUMP_BANKS * SPAN_UNIT_WORDS;

/// Maximum tolerated switch lateness per bank hop (words).
pub const SPAN_LATE_WORDS: usize = 768;

/// Guard lead words written immediately before each predicted bank handoff.
pub const SPAN_LEAD_WORDS: usize = 16;

/// Maximum backward scan distance when locating unit 0 start inside bank 2.
pub const SPAN_START_BACKSCAN: usize = 256;

/// One contiguous word slice inside one SRAM bank belonging to a span capture.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SpanSegment {
    pub bank: usize,
    pub start: usize,
    pub count: usize,
}

/// Multi-bank gapless span capture plan rotating `0x3fcd_0000 -> 0x3fcc_0000 -> 0x3fcb_0000`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SpanPlan {
    pub rate: SdrRate,
    pub total_words: usize,
    pub units: usize,
    pub last_unit_words: usize,
    pub bank_order: [usize; DUMP_BANKS],
}

impl SpanPlan {
    /// Plan a gapless span capture of `1..=46_080` words at `rate`.
    pub const fn new(total_words: usize, rate: SdrRate) -> Result<Self, SdrError> {
        if total_words == 0 || total_words > SPAN_MAX_WORDS {
            return Err(SdrError::InvalidArg);
        }
        let units = (total_words + SPAN_UNIT_WORDS - 1) / SPAN_UNIT_WORDS;
        let last_unit_words = total_words - (units - 1) * SPAN_UNIT_WORDS;
        Ok(Self {
            rate,
            total_words,
            units,
            last_unit_words,
            bank_order: SPAN_BANK_ORDER,
        })
    }

    /// Number of words to wait before switching away from `unit` (or stopping after the final unit).
    #[inline]
    pub const fn unit_wait_words(&self, unit: usize) -> usize {
        if unit + 1 < self.units {
            SPAN_UNIT_WORDS
        } else {
            self.last_unit_words + SPAN_LEAD_WORDS
        }
    }

    /// Predicted circular write index where `unit` begins given initial write index `w0`.
    #[inline]
    pub const fn predicted_start(&self, w0: u32, unit: usize) -> u32 {
        w0.wrapping_add((unit * SPAN_UNIT_WORDS) as u32) & DUMP_RING_MASK
    }

    /// Sentinel guard window `(start_idx, length)` on bank `unit` (`unit >= 1`).
    #[inline]
    pub const fn handoff_window(&self, w0: u32, unit: usize) -> Option<(u32, usize)> {
        if unit == 0 || unit >= self.units {
            return None;
        }
        let start = self
            .predicted_start(w0, unit)
            .wrapping_sub(SPAN_LEAD_WORDS as u32)
            & DUMP_RING_MASK;
        let len = SPAN_LEAD_WORDS + unit * SPAN_LATE_WORDS;
        Some((start, len))
    }
}

/// Verified bank-seam layout returned after a span capture.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SpanResult {
    /// Up to two wrapped segments per bank across three banks.
    pub segments: [SpanSegment; DUMP_BANKS * 2],
    pub seg_count: usize,
    pub total_words: usize,
    pub max_late_words: usize,
    pub elapsed_cycles: u32,
}

impl SpanResult {
    /// Copy the ordered gapless span words out of `banks` into `dst`.
    pub fn copy_into(
        &self,
        banks: [&[u32; DUMP_BANK_WORDS]; DUMP_BANKS],
        dst: &mut [u32],
    ) -> Result<usize, SdrError> {
        if dst.len() < self.total_words {
            return Err(SdrError::InvalidArg);
        }
        let mut written = 0usize;
        for seg in &self.segments[..self.seg_count] {
            let src = &banks[seg.bank][seg.start..seg.start + seg.count];
            dst[written..written + seg.count].copy_from_slice(src);
            written += seg.count;
        }
        Ok(written)
    }
}

/// Locate the offset of the first word not equal to `sentinel` in circular slice
/// `[at, at + count)` using binary search (`O(log count)`).
///
/// Assumes the window holds a monotonic prefix of sentinels followed by written samples.
/// Returns `Some(0)` if the very first word is already overwritten, or `None` if all words
/// in the window remain equal to `sentinel`.
pub fn find_first_written(
    bank: &[u32; DUMP_BANK_WORDS],
    at: usize,
    count: usize,
    sentinel: u32,
) -> Option<usize> {
    if count == 0 || count > DUMP_BANK_WORDS {
        return None;
    }
    let mask = DUMP_BANK_WORDS - 1;
    if bank[at & mask] != sentinel {
        return Some(0);
    }
    if bank[(at + count - 1) & mask] == sentinel {
        return None;
    }
    let mut lo = 0usize;
    let mut hi = count - 1;
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        if bank[(at + mid) & mask] == sentinel {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }
    Some(lo)
}

fn push_wrapped_segments(
    result: &mut SpanResult,
    bank: usize,
    from: u32,
    mut count: usize,
) -> Result<(), SdrError> {
    let mut idx = (from & DUMP_RING_MASK) as usize;
    while count != 0 {
        if result.seg_count >= result.segments.len() {
            return Err(SdrError::IntegrityFailed);
        }
        let chunk = count.min(DUMP_BANK_WORDS - idx);
        result.segments[result.seg_count] = SpanSegment {
            bank,
            start: idx,
            count: chunk,
        };
        result.seg_count += 1;
        result.total_words += chunk;
        count -= chunk;
        idx = 0;
    }
    Ok(())
}

/// Verify sentinel handoff seams across the captured span banks and compute ordered segments.
pub fn resolve_span_seams(
    banks: [&[u32; DUMP_BANK_WORDS]; DUMP_BANKS],
    plan: &SpanPlan,
    w0: u32,
) -> Result<SpanResult, SdrError> {
    let mask = DUMP_RING_MASK;
    let mut starts = [0u32; DUMP_BANKS];

    // Unit 0: walk backward from `w0` to find the first written word after sentinel.
    let bank0 = banks[plan.bank_order[0]];
    let mut back = 0usize;
    while back < SPAN_START_BACKSCAN
        && bank0[(w0.wrapping_sub(back as u32 + 1) & mask) as usize] != RING_SENTINEL
    {
        back += 1;
    }
    if back == SPAN_START_BACKSCAN {
        return Err(SdrError::IntegrityFailed);
    }
    starts[0] = w0.wrapping_sub(back as u32) & mask;

    let mut max_late = 0usize;
    for k in 1..plan.units {
        let (win_at, win_len) = plan.handoff_window(w0, k).ok_or(SdrError::InvalidArg)?;
        let cur_bank = banks[plan.bank_order[k]];
        let j = find_first_written(cur_bank, win_at as usize, win_len, RING_SENTINEL)
            .ok_or(SdrError::IntegrityFailed)?;
        // First word already overwritten implies wrap corruption or premature start.
        if j == 0 {
            return Err(SdrError::IntegrityFailed);
        }
        let handoff = win_at.wrapping_add(j as u32) & mask;
        starts[k] = handoff;
        let late = j.saturating_sub(SPAN_LEAD_WORDS);
        if late > max_late {
            max_late = late;
        }

        // Confirm the previous bank stopped strictly before `handoff` with zero gap/overlap.
        let prev_bank = banks[plan.bank_order[k - 1]];
        if prev_bank[handoff as usize] != RING_SENTINEL
            || prev_bank[(handoff.wrapping_sub(1) & mask) as usize] == RING_SENTINEL
        {
            return Err(SdrError::IntegrityFailed);
        }
    }

    let mut res = SpanResult {
        segments: [SpanSegment::default(); DUMP_BANKS * 2],
        seg_count: 0,
        total_words: 0,
        max_late_words: max_late,
        elapsed_cycles: 0,
    };
    for k in 0..plan.units {
        let len = if k + 1 < plan.units {
            (starts[k + 1].wrapping_sub(starts[k]) & mask) as usize
        } else {
            plan.last_unit_words
        };
        push_wrapped_segments(&mut res, plan.bank_order[k], starts[k], len)?;
    }
    Ok(res)
}

#[cfg(all(target_arch = "xtensa", openmac_target_esp32s3))]
#[inline]
unsafe fn fill_ring_window(bank_idx: usize, at: u32, count: usize) {
    let base = bank_base(bank_idx).unwrap_or(0) as *mut u32;
    let mask = DUMP_RING_MASK as usize;
    let mut idx = (at & DUMP_RING_MASK) as usize;
    for _ in 0..count {
        base.add(idx).write_volatile(RING_SENTINEL);
        idx = (idx + 1) & mask;
    }
}

/// Run a gapless 3-bank span capture (`0x3fcd_0000 -> 0x3fcc_0000 -> 0x3fcb_0000`) on ESP32-S3.
#[cfg(all(target_arch = "xtensa", openmac_target_esp32s3))]
pub fn span_capture_raw(plan: &SpanPlan, out: &mut [u32]) -> Result<SpanResult, SdrError> {
    if out.len() < plan.total_words {
        return Err(SdrError::InvalidArg);
    }
    check_all_banks_safe(live_sram_bounds()?)?;

    let ctrl_base = (DumpCtrl::circular_iq(plan.rate).encode()) & !DUMP_CTRL_ENABLE_BIT;
    debug_assert_eq!(ctrl_base & DUMP_CTRL_CIRCULAR_MODE, DUMP_CTRL_CIRCULAR_MODE);

    unsafe {
        fill_ring_window(plan.bank_order[0], 0, DUMP_BANK_WORDS);
    }

    let saved_owner = unsafe { read32(SRAM_USAGE_3_REG) };
    let start_us = openmac_idf_sys::rtos::time_us();
    let start_cycles = read_ccount();
    let w0: u32;
    let mut wi = 0u32;

    let timed_out = unsafe {
        write32(DUMP_CTRL_REG, 0);
        write32(DUMP_CONFIG_REG, DUMP_CONFIG_IQ);
        write32(DUMP_CTRL_REG, ctrl_base);
        write32(
            SRAM_USAGE_3_REG,
            apply_bank_owner(saved_owner, bank_usage_bit(plan.bank_order[0])?),
        );
        write32(DUMP_CTRL_REG, ctrl_base | DUMP_CTRL_ENABLE_BIT);
        w0 = read32(DUMP_WRITE_INDEX_REG) & DUMP_RING_MASK;

        for k in 1..plan.units {
            if let Some((win_at, win_len)) = plan.handoff_window(w0, k) {
                fill_ring_window(plan.bank_order[k], win_at, win_len);
            }
            if let Some((next_at, next_len)) = plan.handoff_window(w0, k + 1) {
                fill_ring_window(plan.bank_order[k], next_at, next_len);
            }
        }

        let mut timeout = false;
        for k in 0..plan.units {
            let want = plan.unit_wait_words(k) as u32;
            let from = if k == 0 { w0 } else { wi };
            loop {
                wi = read32(DUMP_WRITE_INDEX_REG) & DUMP_RING_MASK;
                if (wi.wrapping_sub(from) & DUMP_RING_MASK) >= want {
                    break;
                }
                if openmac_idf_sys::rtos::time_us().saturating_sub(start_us)
                    > DUMP_TIMEOUT_US as i64
                {
                    timeout = true;
                    break;
                }
            }
            if timeout {
                break;
            }
            if k + 1 < plan.units {
                write32(
                    SRAM_USAGE_3_REG,
                    apply_bank_owner(saved_owner, bank_usage_bit(plan.bank_order[k + 1])?),
                );
                wi = read32(DUMP_WRITE_INDEX_REG) & DUMP_RING_MASK;
            }
        }

        write32(DUMP_CTRL_REG, 0);
        write32(SRAM_USAGE_3_REG, saved_owner);
        timeout
    };

    let elapsed_cycles = read_ccount().wrapping_sub(start_cycles);
    if timed_out {
        return Err(SdrError::Timeout);
    }

    let banks = unsafe {
        [
            &*(bank_base(0)? as *const [u32; DUMP_BANK_WORDS]),
            &*(bank_base(1)? as *const [u32; DUMP_BANK_WORDS]),
            &*(bank_base(2)? as *const [u32; DUMP_BANK_WORDS]),
        ]
    };
    let mut res = resolve_span_seams(banks, plan, w0)?;
    res.elapsed_cycles = elapsed_cycles;
    res.copy_into(banks, out)?;
    Ok(res)
}

/// Host / non-ESP32-S3 stub for [`span_capture_raw`].
#[cfg(not(all(target_arch = "xtensa", openmac_target_esp32s3)))]
pub fn span_capture_raw(plan: &SpanPlan, out: &mut [u32]) -> Result<SpanResult, SdrError> {
    if out.len() < plan.total_words {
        return Err(SdrError::InvalidArg);
    }
    let _ = DumpCtrl::circular_iq(plan.rate);
    Err(SdrError::UnsupportedTarget)
}

// ---------------------------------------------------------------------------
// 3. Continuous ring capture state machine
// ---------------------------------------------------------------------------

/// Ring size in 32-bit I/Q sample words (`16,384`).
pub const RING_WORDS: usize = DUMP_BANK_WORDS;

/// Target words written per bank before switching to the next bank.
pub const RING_THRESHOLD: usize = 12_288;

/// Sentinel guard length from a unit's earliest possible start (ESP32-S3 sizing).
pub const RING_START_GUARD: usize = 3_072;

/// Sentinel guard length from a unit's earliest possible end (ESP32-S3 sizing).
pub const RING_END_GUARD: usize = 4_096;

/// Maximum permitted bank-switch lateness past `RING_THRESHOLD` (`2 * LATE_LIMIT < END_GUARD`).
pub const RING_LATE_LIMIT: usize = 2_000;

/// End guard length for unit 0 (entire bank is pre-filled with sentinels).
pub const RING_UNIT0_END_GUARD: usize = 1_024;

/// Maximum plausible length of one verified ring unit.
pub const RING_MAX_PAIRS: usize = RING_THRESHOLD + RING_LATE_LIMIT + 64;

// Compile-time invariants ensuring sentinel windows can never overlap or wrap into each other.
const _: () = {
    assert!(RING_START_GUARD + RING_THRESHOLD <= RING_WORDS);
    assert!(RING_END_GUARD + RING_THRESHOLD <= RING_WORDS);
    assert!(2 * RING_LATE_LIMIT + 64 < RING_END_GUARD);
    assert!(RING_LATE_LIMIT + 64 < RING_START_GUARD);
};

/// Status returned by [`RingTracker`] verification transitions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RingStatus {
    Ok,
    Late,
    AgeExceeded,
    StartMismatch,
    EndNotFound,
    LengthInvalid,
}

/// Verified ring unit descriptor produced on each bank switch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RingUnit {
    pub seq: u64,
    pub bank: usize,
    pub first: u32,
    pub end: u32,
    pub count: usize,
    pub late_words: u32,
}

/// Binary search for the first written (non-`RING_SENTINEL`) ring index inside `[origin, origin + guard)`.
///
/// Returns `None` if the origin is already overwritten (early start) or the whole window is still sentinel.
pub fn ring_find_first(bank: &[u32; RING_WORDS], origin: u32, guard: usize) -> Option<u32> {
    if guard == 0 || guard > RING_WORDS {
        return None;
    }
    let mask = DUMP_RING_MASK;
    if bank[(origin & mask) as usize] != RING_SENTINEL {
        return None;
    }
    if bank[(origin.wrapping_add(guard as u32 - 1) & mask) as usize] == RING_SENTINEL {
        return None;
    }
    let mut lo = 0usize;
    let mut hi = guard - 1;
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        if bank[(origin.wrapping_add(mid as u32) & mask) as usize] == RING_SENTINEL {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }
    Some(origin.wrapping_add(lo as u32) & mask)
}

/// Binary search for one past the last written word inside `[origin, origin + guard)`,
/// starting from the hardware `write_index` observed just prior to bank switch.
///
/// Returns `None` if `write_index` lies outside the guard window or the window tail is overwritten.
pub fn ring_find_end(
    bank: &[u32; RING_WORDS],
    origin: u32,
    write_index: u32,
    guard: usize,
) -> Option<u32> {
    if guard == 0 || guard > RING_WORDS {
        return None;
    }
    let mask = DUMP_RING_MASK;
    let mut lo = (write_index.wrapping_sub(origin) & mask) as usize;
    if lo >= guard || bank[(origin.wrapping_add(guard as u32 - 1) & mask) as usize] != RING_SENTINEL
    {
        return None;
    }
    let mut hi = guard - 1;
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        if bank[(origin.wrapping_add(mid as u32) & mask) as usize] == RING_SENTINEL {
            hi = mid;
        } else {
            lo = mid + 1;
        }
    }
    Some(origin.wrapping_add(lo as u32) & mask)
}

/// Verify that a queued bank has not exceeded its wrap deadline (`max_age_cycles`).
#[inline]
pub const fn check_ring_age(
    now_cycles: u32,
    bank_start_cycles: u32,
    max_age_cycles: u32,
) -> RingStatus {
    if now_cycles.wrapping_sub(bank_start_cycles) > max_age_cycles {
        RingStatus::AgeExceeded
    } else {
        RingStatus::Ok
    }
}

/// Pure-Rust continuous 3-bank ring rotation state machine with sentinel seam proofs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RingTracker {
    active_bank: usize,
    unit_seq: u64,
    prev_end: Option<u32>,
    total_pairs: u64,
    late_max: u32,
    frames: u32,
    drops: u32,
    abandoned: u32,
    last_status: RingStatus,
}

impl RingTracker {
    /// Initialise a ring tracker starting on bank `initial_bank` (`0..=2`).
    pub const fn new(initial_bank: usize) -> Result<Self, SdrError> {
        if initial_bank >= DUMP_BANKS {
            return Err(SdrError::InvalidArg);
        }
        Ok(Self {
            active_bank: initial_bank,
            unit_seq: 0,
            prev_end: None,
            total_pairs: 0,
            late_max: 0,
            frames: 0,
            drops: 0,
            abandoned: 0,
            last_status: RingStatus::Ok,
        })
    }

    /// Return the bank index currently owned by the dump engine.
    #[inline]
    pub const fn active_bank(&self) -> usize {
        self.active_bank
    }

    /// Return the next bank index in the 3-bank rotation cycle.
    #[inline]
    pub const fn next_bank(&self) -> usize {
        (self.active_bank + 1) % DUMP_BANKS
    }

    /// Return the verified exclusive end index of the previously completed unit.
    #[inline]
    pub const fn prev_end(&self) -> Option<u32> {
        self.prev_end
    }

    /// Compute `(start_origin, start_guard, end_origin, end_guard)` for sentinel preparation.
    #[inline]
    pub const fn sentinel_windows(unit_origin: u32) -> (u32, usize, u32, usize) {
        let start_origin = unit_origin & DUMP_RING_MASK;
        let end_origin = unit_origin.wrapping_add(RING_THRESHOLD as u32) & DUMP_RING_MASK;
        (
            start_origin,
            RING_START_GUARD,
            end_origin,
            RING_END_GUARD,
        )
    }

    /// Check whether `write_index` has crossed `RING_THRESHOLD` from `origin`.
    /// Returns `Some(late_words)` when it is time to switch banks.
    #[inline]
    pub const fn should_switch(origin: u32, write_index: u32) -> Option<u32> {
        let written = write_index.wrapping_sub(origin) & DUMP_RING_MASK;
        if written >= RING_THRESHOLD as u32 {
            Some(written - RING_THRESHOLD as u32)
        } else {
            None
        }
    }

    /// Validate one completed bank visit, prove gapless continuity with `prev_end`, and advance.
    pub fn record_switch(
        &mut self,
        finished_bank: &[u32; RING_WORDS],
        origin: u32,
        write_index: u32,
    ) -> Result<RingUnit, RingStatus> {
        let mask = DUMP_RING_MASK;
        let origin_m = origin & mask;
        let is_unit0 = self.prev_end.is_none();

        let written = write_index.wrapping_sub(origin_m) & mask;
        let late_words = written.saturating_sub(RING_THRESHOLD as u32);
        if late_words > RING_LATE_LIMIT as u32 {
            self.last_status = RingStatus::Late;
            return Err(RingStatus::Late);
        }

        let first = if is_unit0 {
            origin_m
        } else {
            let Some(found) = ring_find_first(finished_bank, origin_m, RING_START_GUARD) else {
                self.last_status = RingStatus::StartMismatch;
                return Err(RingStatus::StartMismatch);
            };
            if Some(found) != self.prev_end {
                self.last_status = RingStatus::StartMismatch;
                return Err(RingStatus::StartMismatch);
            }
            found
        };

        let end_origin = origin_m.wrapping_add(RING_THRESHOLD as u32) & mask;
        let end_guard = if is_unit0 {
            RING_UNIT0_END_GUARD
        } else {
            RING_END_GUARD
        };
        let Some(end) = ring_find_end(finished_bank, end_origin, write_index, end_guard) else {
            self.last_status = RingStatus::EndNotFound;
            return Err(RingStatus::EndNotFound);
        };

        let count = (end.wrapping_sub(first) & mask) as usize;
        if !(RING_THRESHOLD..=RING_MAX_PAIRS).contains(&count) {
            self.last_status = RingStatus::LengthInvalid;
            return Err(RingStatus::LengthInvalid);
        }

        let bank = self.active_bank;
        let seq = self.unit_seq;
        self.active_bank = self.next_bank();
        self.unit_seq += 1;
        self.prev_end = Some(end);
        self.total_pairs += count as u64;
        if late_words > self.late_max {
            self.late_max = late_words;
        }
        self.last_status = RingStatus::Ok;

        Ok(RingUnit {
            seq,
            bank,
            first,
            end,
            count,
            late_words,
        })
    }

    /// Record one output frame transmitted to the host.
    #[inline]
    pub fn record_frame(&mut self) {
        self.frames = self.frames.saturating_add(1);
    }

    /// Record one dropped frame due to full transport queue.
    #[inline]
    pub fn record_drop(&mut self) {
        self.drops = self.drops.saturating_add(1);
    }

    /// Record one unit abandoned because downstream processing fell behind.
    #[inline]
    pub fn record_abandon(&mut self) {
        self.abandoned = self.abandoned.saturating_add(1);
    }

    #[inline]
    pub const fn total_pairs(&self) -> u64 {
        self.total_pairs
    }

    #[inline]
    pub const fn late_max(&self) -> u32 {
        self.late_max
    }

    #[inline]
    pub const fn frames(&self) -> u32 {
        self.frames
    }

    #[inline]
    pub const fn drops(&self) -> u32 {
        self.drops
    }

    #[inline]
    pub const fn abandoned(&self) -> u32 {
        self.abandoned
    }

    #[inline]
    pub const fn last_status(&self) -> RingStatus {
        self.last_status
    }
}
