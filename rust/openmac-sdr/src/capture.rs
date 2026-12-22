//! ESP32-S3 burst capture, 3-bank gapless span capture, continuous 3-bank ring
//! state machine, and 2-bank ping-pong capture with phase-continuous decimation.
//!
//! All planning, sentinel seam verification, ring-tracking, and streaming
//! decimation logic is pure `core` Rust and fully host-testable. Hardware MMIO
//! execution is gated behind `#[cfg(all(target_arch = "xtensa", openmac_target_esp32s3))]`.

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

// ---------------------------------------------------------------------------
// 4. 2-bank ping-pong capture state machine & phase-continuous decimation
// ---------------------------------------------------------------------------

/// Default 2-bank ping-pong order (`Bank 2` `0x3fcd_0000` <-> `Bank 1` `0x3fcc_0000`).
pub const PINGPONG_BANKS: [usize; 2] = [2, 1];

/// Target words written per bank visit before flipping `SRAM_USAGE_3_REG`
/// (`12_288 / 16 MS/s = 768 us`, divisible by `8` for aligned boxcar drainage).
pub const PINGPONG_THRESHOLD: usize = 12_288;

/// Guard lead words painted prior to each predicted bank handoff (`64 / 16 MS/s = 4 us`).
pub const PINGPONG_LEAD: usize = 64;

/// Maximum permitted switch lateness past `PINGPONG_THRESHOLD` (`960 / 16 MS/s = 60 us`).
pub const PINGPONG_LATE_LIMIT: usize = 960;

/// Sentinel guard length covering the earliest possible start of a bank visit.
pub const PINGPONG_START_GUARD: usize = 1_792;

/// Sentinel guard length covering the earliest possible end of a bank visit.
pub const PINGPONG_END_GUARD: usize = 2_176;

/// Maximum plausible length of one verified ping-pong bank visit (excluding unit 0 backscan).
pub const PINGPONG_MAX_PAIRS: usize = PINGPONG_THRESHOLD + PINGPONG_LATE_LIMIT + 64;

/// Maximum backward scan distance when locating unit 0 start inside the initial bank
/// (`1_024 / 16 MS/s = 64 us`, matching `PINGPONG_LATE_LIMIT` headroom against ISR latency).
pub const PINGPONG_START_BACKSCAN: usize = 1_024;

/// Maximum contiguous ping-pong capture duration supported by the runtime (ms).
pub const PINGPONG_MAX_MS: u32 = 40;

/// Raw dump-engine words per millisecond at `SdrRate::Msps16`.
pub const PINGPONG_RAW_SAMPLES_PER_MS: usize = 16_000;

/// Intermediate samples per millisecond after `÷8` boxcar decimation (`2.0 MS/s`).
pub const PINGPONG_BOXCAR_SAMPLES_PER_MS: usize = 2_000;

/// Output LTE baseband samples per millisecond at `1.92 MS/s`.
pub const PINGPONG_1P92M_SAMPLES_PER_MS: usize = 1_920;

// Compile-time invariants proving start and end sentinel windows remain strictly
// disjoint modulo 16,384 words even under consecutive worst-case late switches.
const _: () = {
    assert!(PINGPONG_THRESHOLD % 8 == 0);
    assert!(PINGPONG_LEAD > 0 && PINGPONG_LEAD < PINGPONG_START_GUARD);
    assert!(PINGPONG_THRESHOLD > PINGPONG_LEAD);
    assert!(PINGPONG_LATE_LIMIT + PINGPONG_LEAD + 64 < PINGPONG_START_GUARD);
    assert!(2 * PINGPONG_LATE_LIMIT + PINGPONG_LEAD + 64 < PINGPONG_END_GUARD);
    assert!(PINGPONG_START_BACKSCAN > 0 && PINGPONG_START_BACKSCAN < PINGPONG_START_GUARD);
    assert!(PINGPONG_START_GUARD + PINGPONG_THRESHOLD <= DUMP_BANK_WORDS);
    assert!(PINGPONG_END_GUARD + PINGPONG_THRESHOLD <= DUMP_BANK_WORDS);
    assert!(
        PINGPONG_THRESHOLD - PINGPONG_LEAD + PINGPONG_END_GUARD + PINGPONG_START_BACKSCAN
            <= DUMP_BANK_WORDS
    );
    assert!(PINGPONG_MAX_PAIRS + PINGPONG_START_BACKSCAN <= DUMP_BANK_WORDS);
    let end_mod = (2 * PINGPONG_THRESHOLD) % DUMP_BANK_WORDS;
    assert!(end_mod >= PINGPONG_LEAD);
    let end_lo = end_mod - PINGPONG_LEAD;
    let end_hi = end_lo + PINGPONG_END_GUARD;
    let start_lo = PINGPONG_THRESHOLD - PINGPONG_LEAD;
    let start_hi = start_lo + PINGPONG_START_GUARD;
    assert!(end_hi <= start_lo);
    assert!(start_hi <= end_lo + DUMP_BANK_WORDS);
};

/// Status returned by [`PingPongTracker`] verification transitions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PingPongStatus {
    Ok,
    Late,
    AgeExceeded,
    StartMismatch,
    EndNotFound,
    LengthInvalid,
}

/// Default 4-chunk TDD UL RX ping-pong thresholds (`31,600` raw `16 MS/s` words = `1.975 ms`,
/// split evenly into four `~494 µs` chunks so every chunk drains + repaints well inside the next
/// chunk's fill window). Every chunk exceeds `PINGPONG_START_GUARD + PINGPONG_END_GUARD`
/// (`3,968` words), preserving disjoint sentinel-window invariants (`A1`).
pub const TDD_RX_PINGPONG_CHUNKS: [usize; 4] = [7_904, 7_904, 7_904, 7_888];

/// Configurable per-chunk 2-bank ping-pong capture schedule (`A1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PingPongChunkConfig {
    /// Per-chunk raw `16 MS/s` sample counts (up to 4 chunks).
    pub chunks: [usize; 4],
    /// Number of active chunks (`1..=4`).
    pub count: usize,
    /// Maximum allowed software-poll switch lateness in words (`<= PINGPONG_LATE_LIMIT`).
    pub late_limit: usize,
}

impl PingPongChunkConfig {
    /// Default 4-chunk TDD UL window (`[7_904, 7_904, 7_904, 7_888] = 31,600` words).
    pub const fn tdd_default() -> Self {
        Self {
            chunks: TDD_RX_PINGPONG_CHUNKS,
            count: 4,
            late_limit: PINGPONG_LATE_LIMIT,
        }
    }

    /// Validates that every active chunk is 8-word aligned, fits in one bank, and exceeds
    /// `PINGPONG_START_GUARD + PINGPONG_END_GUARD` (`3,968` words) so sentinel windows never overlap.
    pub fn validate(&self) -> Result<(), SdrError> {
        if self.count == 0 || self.count > 4 {
            return Err(SdrError::InvalidArg);
        }
        let min_chunk = PINGPONG_START_GUARD + PINGPONG_END_GUARD;
        for &c in &self.chunks[..self.count] {
            if c <= min_chunk || c > DUMP_BANK_WORDS || (c % 8) != 0 {
                return Err(SdrError::InvalidArg);
            }
            if c + self.late_limit > DUMP_BANK_WORDS {
                return Err(SdrError::InvalidArg);
            }
        }
        Ok(())
    }

    /// Total raw `16 MS/s` words across all active chunks.
    pub fn total_words(&self) -> usize {
        self.chunks[..self.count].iter().sum()
    }

    /// Returns the chunk threshold for sequential visit `seq`.
    #[inline]
    pub const fn threshold_for_seq(&self, seq: usize) -> usize {
        self.chunks[seq % self.count]
    }
}

/// Continuity and fault telemetry accumulated across a 4-chunk TDD RX window (`A1` / `R8`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PingPongChunkStats {
    pub chunks_completed: u32,
    pub total_words: u64,
    pub max_late_words: u32,
    pub start_mismatches: u32,
    pub end_not_found: u32,
    pub late_switches: u32,
    pub length_invalid: u32,
    pub age_exceeded: u32,
}

impl PingPongChunkStats {
    #[inline]
    pub const fn total_overruns(&self) -> u32 {
        self.start_mismatches
            .saturating_add(self.end_not_found)
            .saturating_add(self.late_switches)
            .saturating_add(self.length_invalid)
            .saturating_add(self.age_exceeded)
    }

    #[inline]
    pub fn record_status(&mut self, status: PingPongStatus) {
        match status {
            PingPongStatus::Ok => {}
            PingPongStatus::StartMismatch => {
                self.start_mismatches = self.start_mismatches.saturating_add(1);
            }
            PingPongStatus::EndNotFound => {
                self.end_not_found = self.end_not_found.saturating_add(1);
            }
            PingPongStatus::Late => {
                self.late_switches = self.late_switches.saturating_add(1);
            }
            PingPongStatus::LengthInvalid => {
                self.length_invalid = self.length_invalid.saturating_add(1);
            }
            PingPongStatus::AgeExceeded => {
                self.age_exceeded = self.age_exceeded.saturating_add(1);
            }
        }
    }
}

/// Variable-chunk 2-bank ping-pong continuity tracker (`Bank 2` <-> `Bank 1`) supporting the
/// TDD 4-chunk RX window `[9_600, 9_600, 8_000, 4_400] = 31_600` words (`A1`).
///
/// Every chunk satisfies `threshold > PINGPONG_START_GUARD + PINGPONG_END_GUARD`, so start and
/// end sentinel windows remain strictly disjoint on every hop.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PingPongChunkTracker {
    cfg: PingPongChunkConfig,
    banks: [usize; 2],
    active_slot: usize,
    unit_seq: usize,
    prev_end: Option<u32>,
    pending_sentinels: [Option<PingPongSentinelPlan>; 2],
    stats: PingPongChunkStats,
    last_status: PingPongStatus,
}

impl PingPongChunkTracker {
    /// Creates a new tracker from a validated [`PingPongChunkConfig`] on `PINGPONG_BANKS` (`[2, 1]`).
    pub fn new(cfg: PingPongChunkConfig) -> Result<Self, SdrError> {
        cfg.validate()?;
        Ok(Self {
            cfg,
            banks: PINGPONG_BANKS,
            active_slot: 0,
            unit_seq: 0,
            prev_end: None,
            pending_sentinels: [None, None],
            stats: PingPongChunkStats::default(),
            last_status: PingPongStatus::Ok,
        })
    }

    #[inline]
    pub const fn active_bank(&self) -> usize {
        self.banks[self.active_slot]
    }

    #[inline]
    pub const fn next_bank(&self) -> usize {
        self.banks[self.active_slot ^ 1]
    }

    #[inline]
    pub const fn current_threshold(&self) -> usize {
        self.cfg.threshold_for_seq(self.unit_seq)
    }

    #[inline]
    pub const fn stats(&self) -> PingPongChunkStats {
        self.stats
    }

    #[inline]
    pub const fn last_status(&self) -> PingPongStatus {
        self.last_status
    }

    /// Returns `Some(written)` once the active bank reaches `threshold - PINGPONG_LEAD`.
    #[inline]
    pub fn should_switch(origin: u32, write_index: u32, threshold: usize) -> Option<u32> {
        let written = (write_index & DUMP_RING_MASK).wrapping_sub(origin & DUMP_RING_MASK)
            & DUMP_RING_MASK;
        let trigger = threshold.saturating_sub(PINGPONG_LEAD) as u32;
        if written >= trigger {
            Some(written)
        } else {
            None
        }
    }

    /// Sentinel plan for a future chunk starting at `start_pos` with `threshold`.
    #[inline]
    pub const fn sentinel_plan(start_pos: u32, threshold: usize) -> PingPongSentinelPlan {
        let mask = DUMP_RING_MASK;
        PingPongSentinelPlan {
            start_origin: start_pos.wrapping_sub(PINGPONG_START_BACKSCAN as u32) & mask,
            start_len: PINGPONG_START_GUARD,
            end_origin: start_pos
                .wrapping_add(threshold as u32)
                .wrapping_sub(512)
                & mask,
            end_len: PINGPONG_END_GUARD,
        }
    }

    /// Records an external overrun (e.g. poll-loop timeout).
    #[inline]
    pub fn record_overrun(&mut self, status: PingPongStatus) {
        self.stats.record_status(status);
        self.last_status = status;
    }

    /// Verifies one variable-threshold chunk visit and advances to the alternate bank.
    pub fn record_switch(
        &mut self,
        finished_bank: &[u32; DUMP_BANK_WORDS],
        origin_hint: u32,
        write_index: u32,
        elapsed_cycles: Option<u32>,
        max_cycles: Option<u32>,
    ) -> Result<PingPongUnit, PingPongStatus> {
        if let (Some(elapsed), Some(limit)) = (elapsed_cycles, max_cycles) {
            if elapsed > limit {
                self.record_overrun(PingPongStatus::AgeExceeded);
                return Err(PingPongStatus::AgeExceeded);
            }
        }
        let mask = DUMP_RING_MASK;
        let origin_m = origin_hint & mask;
        let wi_m = write_index & mask;
        let threshold = self.current_threshold();
        let written = wi_m.wrapping_sub(origin_m) & mask;
        let late_words = written.saturating_sub(threshold as u32);
        if late_words > self.cfg.late_limit as u32 {
            self.record_overrun(PingPongStatus::Late);
            return Err(PingPongStatus::Late);
        }

        let slot = self.active_slot;
        let is_unit0 = self.prev_end.is_none();

        let (first, end_origin) = if is_unit0 {
            let mut back = 0usize;
            while back < PINGPONG_START_BACKSCAN
                && finished_bank[(origin_m.wrapping_sub(back as u32 + 1) & mask) as usize]
                    != RING_SENTINEL
            {
                back += 1;
            }
            if back == PINGPONG_START_BACKSCAN {
                self.record_overrun(PingPongStatus::StartMismatch);
                return Err(PingPongStatus::StartMismatch);
            }
            let first0 = origin_m.wrapping_sub(back as u32) & mask;
            let end_org0 = origin_m
                .wrapping_add(threshold as u32)
                .wrapping_sub(PINGPONG_LEAD as u32)
                & mask;
            (first0, end_org0)
        } else {
            let Some(plan) = self.pending_sentinels[slot] else {
                self.record_overrun(PingPongStatus::StartMismatch);
                return Err(PingPongStatus::StartMismatch);
            };
            let Some(found) = ring_find_first(finished_bank, plan.start_origin, plan.start_len)
            else {
                self.record_overrun(PingPongStatus::StartMismatch);
                return Err(PingPongStatus::StartMismatch);
            };
            if Some(found) != self.prev_end {
                self.record_overrun(PingPongStatus::StartMismatch);
                return Err(PingPongStatus::StartMismatch);
            }
            (found, plan.end_origin)
        };

        let Some(end) = ring_find_end(finished_bank, end_origin, wi_m, PINGPONG_END_GUARD) else {
            self.record_overrun(PingPongStatus::EndNotFound);
            return Err(PingPongStatus::EndNotFound);
        };
        if finished_bank[(end.wrapping_sub(1) & mask) as usize] == RING_SENTINEL {
            self.record_overrun(PingPongStatus::LengthInvalid);
            return Err(PingPongStatus::LengthInvalid);
        }

        let count = (end.wrapping_sub(first) & mask) as usize;
        let min_count = threshold.saturating_sub(PINGPONG_LEAD);
        let max_count = threshold + self.cfg.late_limit + 64
            + if is_unit0 {
                PINGPONG_START_BACKSCAN
            } else {
                0
            };
        if !(min_count..=max_count).contains(&count) {
            self.record_overrun(PingPongStatus::LengthInvalid);
            return Err(PingPongStatus::LengthInvalid);
        }

        let next_threshold_other = self.cfg.threshold_for_seq(self.unit_seq + 1);
        let next_threshold_same = self.cfg.threshold_for_seq(self.unit_seq + 2);
        let other_plan = Self::sentinel_plan(end, next_threshold_other);
        let next_start_same = end.wrapping_add(next_threshold_other as u32) & mask;
        let next_sentinels = Self::sentinel_plan(next_start_same, next_threshold_same);
        if is_unit0 {
            self.pending_sentinels[slot ^ 1] = Some(other_plan);
        }
        self.pending_sentinels[slot] = Some(next_sentinels);

        let bank = self.banks[slot];
        let seq = self.unit_seq as u64;
        self.active_slot = slot ^ 1;
        self.unit_seq += 1;
        self.prev_end = Some(end);
        self.stats.chunks_completed = self.stats.chunks_completed.saturating_add(1);
        self.stats.total_words += count as u64;
        if late_words > self.stats.max_late_words {
            self.stats.max_late_words = late_words;
        }
        self.last_status = PingPongStatus::Ok;

        Ok(PingPongUnit {
            seq,
            bank,
            first,
            end,
            count,
            late_words,
            next_sentinels,
        })
    }
}

/// Sentinel guard windows to paint onto the just-drained bank prior to its next visit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PingPongSentinelPlan {
    pub start_origin: u32,
    pub start_len: usize,
    pub end_origin: u32,
    pub end_len: usize,
}

/// Verified unit descriptor emitted after each 2-bank ping-pong flip.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PingPongUnit {
    pub seq: u64,
    pub bank: usize,
    pub first: u32,
    pub end: u32,
    pub count: usize,
    pub late_words: u32,
    /// Guard windows to repaint onto `bank` before the dump engine returns to it (`seq + 2`).
    pub next_sentinels: PingPongSentinelPlan,
}

/// Pure-Rust 2-bank ping-pong rotation state machine (`Bank 2` <-> `Bank 1`)
/// with modulo-16,384 sentinel seam proofs and wrap/overrun detection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PingPongTracker {
    banks: [usize; 2],
    active_slot: usize,
    unit_seq: u64,
    prev_end: Option<u32>,
    pending_sentinels: [Option<PingPongSentinelPlan>; 2],
    total_words: u64,
    late_max: u32,
    overruns: u32,
    last_status: PingPongStatus,
}

impl Default for PingPongTracker {
    fn default() -> Self {
        Self::new()
    }
}

impl PingPongTracker {
    /// Initialise a ping-pong tracker alternating `Bank 2` (`0x3fcd_0000`) <-> `Bank 1` (`0x3fcc_0000`).
    pub const fn new() -> Self {
        Self {
            banks: PINGPONG_BANKS,
            active_slot: 0,
            unit_seq: 0,
            prev_end: None,
            pending_sentinels: [None, None],
            total_words: 0,
            late_max: 0,
            overruns: 0,
            last_status: PingPongStatus::Ok,
        }
    }

    /// Initialise a ping-pong tracker with two distinct dump banks (`0..=2`).
    pub const fn with_banks(banks: [usize; 2]) -> Result<Self, SdrError> {
        if banks[0] >= DUMP_BANKS || banks[1] >= DUMP_BANKS || banks[0] == banks[1] {
            return Err(SdrError::InvalidArg);
        }
        Ok(Self {
            banks,
            active_slot: 0,
            unit_seq: 0,
            prev_end: None,
            pending_sentinels: [None, None],
            total_words: 0,
            late_max: 0,
            overruns: 0,
            last_status: PingPongStatus::Ok,
        })
    }

    /// Return the bank index currently owned by the dump engine.
    #[inline]
    pub const fn active_bank(&self) -> usize {
        self.banks[self.active_slot]
    }

    /// Return the idle bank index that will take ownership on the next flip.
    #[inline]
    pub const fn next_bank(&self) -> usize {
        self.banks[self.active_slot ^ 1]
    }

    /// Return the configured `[first, second]` bank pair.
    #[inline]
    pub const fn banks(&self) -> [usize; 2] {
        self.banks
    }

    /// Return the sequence index of the next unit to be verified.
    #[inline]
    pub const fn unit_seq(&self) -> u64 {
        self.unit_seq
    }

    /// Return the verified exclusive end index of the previous unit.
    #[inline]
    pub const fn prev_end(&self) -> Option<u32> {
        self.prev_end
    }

    /// Total verified raw 32-bit words drained across all completed visits.
    #[inline]
    pub const fn total_words(&self) -> u64 {
        self.total_words
    }

    /// Maximum switch lateness observed past `PINGPONG_THRESHOLD` (words).
    #[inline]
    pub const fn late_max(&self) -> u32 {
        self.late_max
    }

    /// Number of overrun or seam-integrity errors recorded.
    #[inline]
    pub const fn overruns(&self) -> u32 {
        self.overruns
    }

    /// Status from the most recent verification or overrun event.
    #[inline]
    pub const fn last_status(&self) -> PingPongStatus {
        self.last_status
    }

    /// Cycle budget corresponding to `PINGPONG_THRESHOLD + PINGPONG_LATE_LIMIT` words at `16 MS/s`.
    #[inline]
    pub const fn max_bank_cycles(cpu_hz: u32) -> u32 {
        let words = (PINGPONG_THRESHOLD + PINGPONG_LATE_LIMIT) as u64;
        ((words * cpu_hz as u64) / 16_000_000) as u32
    }

    /// Hard cycle limit corresponding to `DUMP_BANK_WORDS - 256` words at `16 MS/s` (pre-wrap guard).
    #[inline]
    pub const fn hard_wrap_cycles(cpu_hz: u32) -> u32 {
        let words = (DUMP_BANK_WORDS - 256) as u64;
        ((words * cpu_hz as u64) / 16_000_000) as u32
    }

    /// Return `Some(late_words)` once `write_index` has advanced `>= PINGPONG_THRESHOLD` from `origin`.
    #[inline]
    pub const fn should_switch(origin: u32, write_index: u32) -> Option<u32> {
        let written = write_index.wrapping_sub(origin) & DUMP_RING_MASK;
        if written >= PINGPONG_THRESHOLD as u32 {
            Some(written - PINGPONG_THRESHOLD as u32)
        } else {
            None
        }
    }

    /// Verify that the currently active bank has not exceeded `max_cycles` (wrap-safe `u32` delta).
    #[inline]
    pub const fn check_age(
        now_cycles: u32,
        bank_start_cycles: u32,
        max_cycles: u32,
    ) -> PingPongStatus {
        if now_cycles.wrapping_sub(bank_start_cycles) > max_cycles {
            PingPongStatus::AgeExceeded
        } else {
            PingPongStatus::Ok
        }
    }

    /// Compute the sentinel windows for visit 1 given visit 0's verified exclusive end.
    /// (Assumes the entire slot-1 bank was pre-filled with `RING_SENTINEL` before arming.)
    #[inline]
    pub const fn sentinel_plan_for_unit1(unit0_end: u32) -> PingPongSentinelPlan {
        let mask = DUMP_RING_MASK;
        PingPongSentinelPlan {
            start_origin: unit0_end.wrapping_sub(PINGPONG_LEAD as u32) & mask,
            start_len: PINGPONG_START_GUARD,
            end_origin: unit0_end
                .wrapping_add(PINGPONG_THRESHOLD as u32)
                .wrapping_sub(PINGPONG_LEAD as u32)
                & mask,
            end_len: PINGPONG_END_GUARD,
        }
    }

    /// Compute the sentinel windows to paint onto a just-drained bank for its next visit (`seq + 2`).
    #[inline]
    pub const fn sentinel_plan_for_next_visit(finished_end: u32) -> PingPongSentinelPlan {
        let mask = DUMP_RING_MASK;
        PingPongSentinelPlan {
            start_origin: finished_end
                .wrapping_add(PINGPONG_THRESHOLD as u32)
                .wrapping_sub(PINGPONG_LEAD as u32)
                & mask,
            start_len: PINGPONG_START_GUARD,
            end_origin: finished_end
                .wrapping_add((2 * PINGPONG_THRESHOLD) as u32)
                .wrapping_sub(PINGPONG_LEAD as u32)
                & mask,
            end_len: PINGPONG_END_GUARD,
        }
    }

    /// Record an externally detected overrun (for example, poll-loop wrap timeout).
    #[inline]
    pub fn record_overrun(&mut self, status: PingPongStatus) {
        self.overruns = self.overruns.saturating_add(1);
        self.last_status = status;
    }

    /// Verify one completed bank visit, prove gapless continuity with `prev_end`,
    /// update overrun/lateness counters, and advance to the alternate bank.
    pub fn record_switch(
        &mut self,
        finished_bank: &[u32; DUMP_BANK_WORDS],
        origin_hint: u32,
        write_index: u32,
        elapsed_cycles: Option<u32>,
        max_cycles: Option<u32>,
    ) -> Result<PingPongUnit, PingPongStatus> {
        if let (Some(elapsed), Some(limit)) = (elapsed_cycles, max_cycles) {
            if elapsed > limit {
                self.record_overrun(PingPongStatus::AgeExceeded);
                return Err(PingPongStatus::AgeExceeded);
            }
        }

        let mask = DUMP_RING_MASK;
        let origin_m = origin_hint & mask;
        let wi_m = write_index & mask;
        let written = wi_m.wrapping_sub(origin_m) & mask;
        let late_words = written.saturating_sub(PINGPONG_THRESHOLD as u32);
        if late_words > PINGPONG_LATE_LIMIT as u32 {
            self.record_overrun(PingPongStatus::Late);
            return Err(PingPongStatus::Late);
        }

        let slot = self.active_slot;
        let is_unit0 = self.prev_end.is_none();

        let (first, end_origin) = if is_unit0 {
            let mut back = 0usize;
            while back < PINGPONG_START_BACKSCAN
                && finished_bank[(origin_m.wrapping_sub(back as u32 + 1) & mask) as usize]
                    != RING_SENTINEL
            {
                back += 1;
            }
            if back == PINGPONG_START_BACKSCAN {
                self.record_overrun(PingPongStatus::StartMismatch);
                return Err(PingPongStatus::StartMismatch);
            }
            let first0 = origin_m.wrapping_sub(back as u32) & mask;
            let end_org0 = origin_m
                .wrapping_add(PINGPONG_THRESHOLD as u32)
                .wrapping_sub(PINGPONG_LEAD as u32)
                & mask;
            (first0, end_org0)
        } else {
            let Some(plan) = self.pending_sentinels[slot] else {
                self.record_overrun(PingPongStatus::StartMismatch);
                return Err(PingPongStatus::StartMismatch);
            };
            let Some(found) = ring_find_first(finished_bank, plan.start_origin, plan.start_len)
            else {
                self.record_overrun(PingPongStatus::StartMismatch);
                return Err(PingPongStatus::StartMismatch);
            };
            if Some(found) != self.prev_end {
                self.record_overrun(PingPongStatus::StartMismatch);
                return Err(PingPongStatus::StartMismatch);
            }
            (found, plan.end_origin)
        };

        let Some(end) = ring_find_end(finished_bank, end_origin, wi_m, PINGPONG_END_GUARD) else {
            self.record_overrun(PingPongStatus::EndNotFound);
            return Err(PingPongStatus::EndNotFound);
        };
        if finished_bank[(end.wrapping_sub(1) & mask) as usize] == RING_SENTINEL {
            self.record_overrun(PingPongStatus::LengthInvalid);
            return Err(PingPongStatus::LengthInvalid);
        }

        let count = (end.wrapping_sub(first) & mask) as usize;
        let min_count = PINGPONG_THRESHOLD - PINGPONG_LEAD;
        let max_count = if is_unit0 {
            PINGPONG_MAX_PAIRS + PINGPONG_START_BACKSCAN
        } else {
            PINGPONG_MAX_PAIRS
        };
        if !(min_count..=max_count).contains(&count) {
            self.record_overrun(PingPongStatus::LengthInvalid);
            return Err(PingPongStatus::LengthInvalid);
        }

        let next_sentinels = Self::sentinel_plan_for_next_visit(end);
        if is_unit0 {
            self.pending_sentinels[slot ^ 1] = Some(Self::sentinel_plan_for_unit1(end));
        }
        self.pending_sentinels[slot] = Some(next_sentinels);

        let bank = self.banks[slot];
        let seq = self.unit_seq;
        self.active_slot = slot ^ 1;
        self.unit_seq += 1;
        self.prev_end = Some(end);
        self.total_words += count as u64;
        if late_words > self.late_max {
            self.late_max = late_words;
        }
        self.last_status = PingPongStatus::Ok;

        Ok(PingPongUnit {
            seq,
            bank,
            first,
            end,
            count,
            late_words,
            next_sentinels,
        })
    }
}

/// Copy `count` contiguous words starting at circular index `first` out of `bank` into `dst`.
pub fn copy_bank_wrap(
    bank: &[u32; DUMP_BANK_WORDS],
    first: u32,
    count: usize,
    dst: &mut [u32],
) -> Result<usize, SdrError> {
    if count > DUMP_BANK_WORDS || dst.len() < count {
        return Err(SdrError::InvalidArg);
    }
    let start = (first & DUMP_RING_MASK) as usize;
    let first_chunk = count.min(DUMP_BANK_WORDS - start);
    dst[..first_chunk].copy_from_slice(&bank[start..start + first_chunk]);
    let rem = count - first_chunk;
    if rem != 0 {
        dst[first_chunk..count].copy_from_slice(&bank[..rem]);
    }
    Ok(count)
}

/// Unpack one 32-bit ESP32-S3 dump word into signed 10-bit `(i, q)`.
///
/// When `invert_q` is true, negates `q` via `saturating_neg()` to compensate
/// `DUMP_CONFIG_IQ` spectral inversion (`I - jQ -> I + jQ`).
#[inline]
pub const fn unpack_iq10(word: u32, invert_q: bool) -> (i16, i16) {
    let i = (((word << 22) as i32) >> 22) as i16;
    let q_raw = (((word << 12) as i32) >> 22) as i16;
    let q = if invert_q {
        q_raw.saturating_neg()
    } else {
        q_raw
    };
    (i, q)
}

/// Exact 3-phase, 25-tap Hann-windowed sinc anti-aliasing FIR (`16 MS/s -> 1.92 MS/s`, Q15).
///
/// Identical coefficients to `lte_scan::decimate_16m_to_1p92m`; each phase sums to `32_768`.
const PP_DECIM_TAPS: usize = 25;
const PP_DECIM_HALF: usize = 12;
const PP_DECIM_RING_LEN: usize = 32;
const PP_DECIM_RING_MASK: usize = PP_DECIM_RING_LEN - 1;
const PP_DECIM_3PHASE_Q15: [[i16; PP_DECIM_TAPS]; 3] = [
    [
        -11, -35, -42, 8, 161, 449, 885, 1447, 2082, 2712, 3249, 3610, 3738, 3610, 3249, 2712,
        2082, 1447, 885, 449, 161, 8, -42, -35, -11,
    ],
    [
        -5, -27, -44, -18, 96, 337, 724, 1248, 1867, 2508, 3086, 3513, 3723, 3680, 3392, 2906,
        2297, 1654, 1060, 578, 241, 46, -34, -41, -19,
    ],
    [
        -1, -19, -41, -34, 46, 241, 578, 1060, 1654, 2297, 2906, 3392, 3678, 3722, 3513, 3086,
        2508, 1866, 1248, 724, 337, 96, -18, -44, -27,
    ],
];

/// Streaming, phase-continuous `3:25` polyphase FIR decimator (`16 MS/s -> 1.92 MS/s`).
///
/// Maintains its exact 32-sample circular delay line and rational `(next_base, phase)`
/// cursor across arbitrary bank or chunk boundaries, producing output bit-for-bit
/// identical to `lte_scan::decimate_16m_to_1p92m` on the concatenated stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Decimator16mTo1p92m {
    ring: [(i16, i16); PP_DECIM_RING_LEN],
    input_count: u64,
    output_count: u64,
    next_base: u64,
    phase: u8,
}

impl Default for Decimator16mTo1p92m {
    fn default() -> Self {
        Self::new()
    }
}

impl Decimator16mTo1p92m {
    /// Construct a fresh decimator starting at input index `0`, phase `0`.
    pub const fn new() -> Self {
        Self {
            ring: [(0, 0); PP_DECIM_RING_LEN],
            input_count: 0,
            output_count: 0,
            next_base: 0,
            phase: 0,
        }
    }

    /// Clear delay history and reset rational phase back to zero.
    pub fn reset(&mut self) {
        *self = Self::new();
    }

    /// Total `16 MS/s` input samples ingested so far.
    #[inline]
    pub const fn input_count(&self) -> u64 {
        self.input_count
    }

    /// Total `1.92 MS/s` output samples emitted so far.
    #[inline]
    pub const fn output_count(&self) -> u64 {
        self.output_count
    }

    /// Current polyphase branch (`0`, `1`, or `2`).
    #[inline]
    pub const fn phase(&self) -> u8 {
        self.phase
    }

    /// Push one `16 MS/s` sample (`i`, `q` in `-512..=512`), returning an output sample
    /// whenever the delay line completes `[next_base - 12 ..= next_base + 12]`.
    #[inline]
    pub fn push_sample(&mut self, i: i16, q: i16) -> Option<[i16; 2]> {
        let idx = self.input_count;
        self.ring[(idx as usize) & PP_DECIM_RING_MASK] = (i, q);
        self.input_count = idx + 1;

        if idx == self.next_base + PP_DECIM_HALF as u64 {
            let taps = &PP_DECIM_3PHASE_Q15[self.phase as usize];
            let start = self.next_base.wrapping_sub(PP_DECIM_HALF as u64) as usize;
            let mut acc_i: i32 = 0;
            let mut acc_q: i32 = 0;
            for (k, &w) in taps.iter().enumerate() {
                let (si, sq) = self.ring[start.wrapping_add(k) & PP_DECIM_RING_MASK];
                let wi = w as i32;
                acc_i += si as i32 * wi;
                acc_q += sq as i32 * wi;
            }
            let oi = ((acc_i + (1 << 14)) >> 15).clamp(-512, 511) as i16;
            let oq = ((acc_q + (1 << 14)) >> 15).clamp(-512, 511) as i16;

            // Advance rational cursor by 25/3 without division overflow.
            let adv = 25u64 + self.phase as u64;
            self.next_base += adv / 3;
            self.phase = (adv % 3) as u8;
            self.output_count += 1;
            Some([oi, oq])
        } else {
            None
        }
    }

    /// Push one raw dump-engine 32-bit word (`invert_q = true` for `DUMP_CONFIG_IQ`).
    #[inline]
    pub fn push_raw_word(&mut self, word: u32, invert_q: bool) -> Option<[i16; 2]> {
        let (i, q) = unpack_iq10(word, invert_q);
        self.push_sample(i, q)
    }

    /// Push a slice of raw dump words into `out`, returning output samples written.
    pub fn push_raw_slice(&mut self, words: &[u32], invert_q: bool, out: &mut [[i16; 2]]) -> usize {
        let mut written = 0usize;
        for &w in words {
            if written >= out.len() {
                break;
            }
            if let Some(s) = self.push_raw_word(w, invert_q) {
                out[written] = s;
                written += 1;
            }
        }
        written
    }

    /// Stream `count` contiguous words starting at circular index `first` out of `bank` into `out`.
    pub fn push_bank_wrap(
        &mut self,
        bank: &[u32; DUMP_BANK_WORDS],
        first: u32,
        count: usize,
        invert_q: bool,
        out: &mut [[i16; 2]],
    ) -> usize {
        let start = (first & DUMP_RING_MASK) as usize;
        let first_chunk = count.min(DUMP_BANK_WORDS - start);
        let mut written = self.push_raw_slice(&bank[start..start + first_chunk], invert_q, out);
        let rem = count - first_chunk;
        if rem != 0 && written < out.len() {
            written += self.push_raw_slice(&bank[..rem], invert_q, &mut out[written..]);
        }
        written
    }

    /// Flush trailing zero-padded samples so total output equals `(input_count * 3) / 25`,
    /// matching `lte_scan::decimate_16m_to_1p92m`.
    pub fn flush(&mut self, out: &mut [[i16; 2]]) -> usize {
        let target_out = ((self.input_count as u128 * 3) / 25) as u64;
        let mut written = 0usize;
        while self.output_count < target_out && written < out.len() {
            if let Some(s) = self.push_sample(0, 0) {
                out[written] = s;
                written += 1;
            }
        }
        written
    }
}

/// Zero-multiply streaming `÷8` boxcar decimator (`16 MS/s -> 2.0 MS/s`).
///
/// Designed for real-time ESP32-S3 2-bank ping-pong drainage where every `768 us`
/// bank visit must finish well inside the hardware fill window while preserving
/// exact sample phase across arbitrary (even non-multiple-of-8) bank seams.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Boxcar8Decimator {
    acc_i: i32,
    acc_q: i32,
    phase: u8,
    input_count: u64,
    output_count: u64,
}

impl Boxcar8Decimator {
    pub const fn new() -> Self {
        Self {
            acc_i: 0,
            acc_q: 0,
            phase: 0,
            input_count: 0,
            output_count: 0,
        }
    }

    pub fn reset(&mut self) {
        *self = Self::new();
    }

    #[inline]
    pub const fn phase(&self) -> u8 {
        self.phase
    }

    #[inline]
    pub const fn input_count(&self) -> u64 {
        self.input_count
    }

    #[inline]
    pub const fn output_count(&self) -> u64 {
        self.output_count
    }

    /// Push one raw dump word, emitting one `2.0 MS/s` `[i, q]` sample every 8 words.
    #[inline]
    pub fn push_raw_word(&mut self, word: u32, invert_q: bool) -> Option<[i16; 2]> {
        let (i, q) = unpack_iq10(word, invert_q);
        self.acc_i += i as i32;
        self.acc_q += q as i32;
        self.input_count += 1;
        self.phase += 1;
        if self.phase == 8 {
            let oi = ((self.acc_i + 4) >> 3).clamp(-512, 511) as i16;
            let oq = ((self.acc_q + 4) >> 3).clamp(-512, 511) as i16;
            self.acc_i = 0;
            self.acc_q = 0;
            self.phase = 0;
            self.output_count += 1;
            Some([oi, oq])
        } else {
            None
        }
    }

    /// Drain a contiguous raw slice into `out`, using a branchless unrolled 8-word fast path
    /// whenever aligned to `phase == 0`.
    #[cfg_attr(target_arch = "xtensa", link_section = ".iram1.openmac")]
    pub fn push_raw_slice(&mut self, words: &[u32], invert_q: bool, out: &mut [[i16; 2]]) -> usize {
        let mut idx = 0usize;
        let mut out_pos = 0usize;
        let len = words.len();
        let out_len = out.len();

        // Finish any partial boxcar carried across the previous bank boundary.
        while self.phase != 0 && idx < len {
            if self.phase == 7 && out_pos >= out_len {
                return out_pos;
            }
            if let Some(s) = self.push_raw_word(words[idx], invert_q) {
                out[out_pos] = s;
                out_pos += 1;
            }
            idx += 1;
        }

        // Fast unrolled 8-word block loop in IRAM (bias-XOR avoids per-sample sign-extension shifts;
        // packed u32 store writes [oi, oq] in one instruction).
        // `w ^ 0x0008_0200` maps signed 10-bit I/Q [-512, 511] to unsigned [0, 1023].
        // Summing 8 biased values in [0, 8184] and subtracting 4096 is exact; for negated Q,
        // only all-(-512) yields +512 after rounding, capped by a single `min(511)`.
        const IQ10_BIAS: u32 = 0x0008_0200;
        let blocks = ((len - idx) >> 3).min(out_len - out_pos);
        if blocks != 0 {
            #[cfg(all(openmac_target_esp32s3, target_arch = "xtensa"))]
            unsafe {
                let mut src_p = words.as_ptr().add(idx);
                let mut dst_p = (out.as_mut_ptr() as *mut u32).add(out_pos);
                let dst_end = dst_p.add(blocks);
                let bias: u32 = IQ10_BIAS;
                if invert_q {
                    let c_m4092: i32 = -4092;
                    let c_4100: i32 = 4100;
                    let sat_hi: i32 = 511;
                    // 10 GPRs total; zero spills; sequential loads avoid 8-live-reg pressure.
                    core::arch::asm!(
                        "1:",
                        "l32i.n {b}, {sp}, 0",
                        "xor {b}, {b}, {bias}",
                        "extui {ai}, {b}, 0, 10",
                        "extui {aq}, {b}, 10, 10",
                        "l32i.n {b}, {sp}, 4",
                        "xor {b}, {b}, {bias}",
                        "extui {t}, {b}, 0, 10",
                        "add.n {ai}, {ai}, {t}",
                        "extui {t}, {b}, 10, 10",
                        "add.n {aq}, {aq}, {t}",
                        "l32i.n {b}, {sp}, 8",
                        "xor {b}, {b}, {bias}",
                        "extui {t}, {b}, 0, 10",
                        "add.n {ai}, {ai}, {t}",
                        "extui {t}, {b}, 10, 10",
                        "add.n {aq}, {aq}, {t}",
                        "l32i.n {b}, {sp}, 12",
                        "xor {b}, {b}, {bias}",
                        "extui {t}, {b}, 0, 10",
                        "add.n {ai}, {ai}, {t}",
                        "extui {t}, {b}, 10, 10",
                        "add.n {aq}, {aq}, {t}",
                        "l32i.n {b}, {sp}, 16",
                        "xor {b}, {b}, {bias}",
                        "extui {t}, {b}, 0, 10",
                        "add.n {ai}, {ai}, {t}",
                        "extui {t}, {b}, 10, 10",
                        "add.n {aq}, {aq}, {t}",
                        "l32i.n {b}, {sp}, 20",
                        "xor {b}, {b}, {bias}",
                        "extui {t}, {b}, 0, 10",
                        "add.n {ai}, {ai}, {t}",
                        "extui {t}, {b}, 10, 10",
                        "add.n {aq}, {aq}, {t}",
                        "l32i.n {b}, {sp}, 24",
                        "xor {b}, {b}, {bias}",
                        "extui {t}, {b}, 0, 10",
                        "add.n {ai}, {ai}, {t}",
                        "extui {t}, {b}, 10, 10",
                        "add.n {aq}, {aq}, {t}",
                        "l32i.n {b}, {sp}, 28",
                        "xor {b}, {b}, {bias}",
                        "extui {t}, {b}, 0, 10",
                        "add.n {ai}, {ai}, {t}",
                        "extui {t}, {b}, 10, 10",
                        "add.n {aq}, {aq}, {t}",
                        "addi {sp}, {sp}, 32",
                        "add.n {ai}, {ai}, {c_m4092}",
                        "srai {ai}, {ai}, 3",
                        "extui {ai}, {ai}, 0, 16",
                        "sub {aq}, {c_4100}, {aq}",
                        "srai {aq}, {aq}, 3",
                        "min {aq}, {aq}, {sat_hi}",
                        "slli {aq}, {aq}, 16",
                        "or {ai}, {ai}, {aq}",
                        "s32i.n {ai}, {dp}, 0",
                        "addi.n {dp}, {dp}, 4",
                        "bgeu {dp}, {dp_end}, 2f",
                        "j 1b",
                        "2:",
                        sp = inout(reg) src_p,
                        dp = inout(reg) dst_p,
                        dp_end = in(reg) dst_end,
                        bias = in(reg) bias,
                        c_m4092 = in(reg) c_m4092,
                        c_4100 = in(reg) c_4100,
                        sat_hi = in(reg) sat_hi,
                        ai = out(reg) _,
                        aq = out(reg) _,
                        b = out(reg) _,
                        t = out(reg) _,
                        options(nostack),
                    );
                } else {
                    let c_m4092: i32 = -4092;
                    core::arch::asm!(
                        "1:",
                        "l32i.n {b}, {sp}, 0",
                        "xor {b}, {b}, {bias}",
                        "extui {ai}, {b}, 0, 10",
                        "extui {aq}, {b}, 10, 10",
                        "l32i.n {b}, {sp}, 4",
                        "xor {b}, {b}, {bias}",
                        "extui {t}, {b}, 0, 10",
                        "add.n {ai}, {ai}, {t}",
                        "extui {t}, {b}, 10, 10",
                        "add.n {aq}, {aq}, {t}",
                        "l32i.n {b}, {sp}, 8",
                        "xor {b}, {b}, {bias}",
                        "extui {t}, {b}, 0, 10",
                        "add.n {ai}, {ai}, {t}",
                        "extui {t}, {b}, 10, 10",
                        "add.n {aq}, {aq}, {t}",
                        "l32i.n {b}, {sp}, 12",
                        "xor {b}, {b}, {bias}",
                        "extui {t}, {b}, 0, 10",
                        "add.n {ai}, {ai}, {t}",
                        "extui {t}, {b}, 10, 10",
                        "add.n {aq}, {aq}, {t}",
                        "l32i.n {b}, {sp}, 16",
                        "xor {b}, {b}, {bias}",
                        "extui {t}, {b}, 0, 10",
                        "add.n {ai}, {ai}, {t}",
                        "extui {t}, {b}, 10, 10",
                        "add.n {aq}, {aq}, {t}",
                        "l32i.n {b}, {sp}, 20",
                        "xor {b}, {b}, {bias}",
                        "extui {t}, {b}, 0, 10",
                        "add.n {ai}, {ai}, {t}",
                        "extui {t}, {b}, 10, 10",
                        "add.n {aq}, {aq}, {t}",
                        "l32i.n {b}, {sp}, 24",
                        "xor {b}, {b}, {bias}",
                        "extui {t}, {b}, 0, 10",
                        "add.n {ai}, {ai}, {t}",
                        "extui {t}, {b}, 10, 10",
                        "add.n {aq}, {aq}, {t}",
                        "l32i.n {b}, {sp}, 28",
                        "xor {b}, {b}, {bias}",
                        "extui {t}, {b}, 0, 10",
                        "add.n {ai}, {ai}, {t}",
                        "extui {t}, {b}, 10, 10",
                        "add.n {aq}, {aq}, {t}",
                        "addi {sp}, {sp}, 32",
                        "add.n {ai}, {ai}, {c_m4092}",
                        "srai {ai}, {ai}, 3",
                        "extui {ai}, {ai}, 0, 16",
                        "add.n {aq}, {aq}, {c_m4092}",
                        "srai {aq}, {aq}, 3",
                        "slli {aq}, {aq}, 16",
                        "or {ai}, {ai}, {aq}",
                        "s32i.n {ai}, {dp}, 0",
                        "addi.n {dp}, {dp}, 4",
                        "bgeu {dp}, {dp_end}, 2f",
                        "j 1b",
                        "2:",
                        sp = inout(reg) src_p,
                        dp = inout(reg) dst_p,
                        dp_end = in(reg) dst_end,
                        bias = in(reg) bias,
                        c_m4092 = in(reg) c_m4092,
                        ai = out(reg) _,
                        aq = out(reg) _,
                        b = out(reg) _,
                        t = out(reg) _,
                        options(nostack),
                    );
                }
            }
            #[cfg(not(all(openmac_target_esp32s3, target_arch = "xtensa")))]
            {
                let mut src_p = unsafe { words.as_ptr().add(idx) };
                let mut dst_p = unsafe { (out.as_mut_ptr() as *mut u32).add(out_pos) };
                if invert_q {
                    for _ in 0..blocks {
                        let b0 = unsafe { *src_p.add(0) } ^ IQ10_BIAS;
                        let b1 = unsafe { *src_p.add(1) } ^ IQ10_BIAS;
                        let b2 = unsafe { *src_p.add(2) } ^ IQ10_BIAS;
                        let b3 = unsafe { *src_p.add(3) } ^ IQ10_BIAS;
                        let b4 = unsafe { *src_p.add(4) } ^ IQ10_BIAS;
                        let b5 = unsafe { *src_p.add(5) } ^ IQ10_BIAS;
                        let b6 = unsafe { *src_p.add(6) } ^ IQ10_BIAS;
                        let b7 = unsafe { *src_p.add(7) } ^ IQ10_BIAS;
                        src_p = unsafe { src_p.add(8) };

                        let acc_i = (b0 & 0x3ff)
                            + (b1 & 0x3ff)
                            + (b2 & 0x3ff)
                            + (b3 & 0x3ff)
                            + (b4 & 0x3ff)
                            + (b5 & 0x3ff)
                            + (b6 & 0x3ff)
                            + (b7 & 0x3ff);
                        let acc_q = (b0 & 0x000f_fc00)
                            + (b1 & 0x000f_fc00)
                            + (b2 & 0x000f_fc00)
                            + (b3 & 0x000f_fc00)
                            + (b4 & 0x000f_fc00)
                            + (b5 & 0x000f_fc00)
                            + (b6 & 0x000f_fc00)
                            + (b7 & 0x000f_fc00);
                        let si = (acc_i as i32) - 4096;
                        let sq = ((acc_q >> 10) as i32) - 4096;
                        let oi = ((si + 4) >> 3) as i16;
                        let oq = ((-sq + 4) >> 3).min(511) as i16;
                        let packed = (oi as u16 as u32) | ((oq as u16 as u32) << 16);
                        unsafe {
                            *dst_p = packed;
                            dst_p = dst_p.add(1);
                        }
                    }
                } else {
                    for _ in 0..blocks {
                        let b0 = unsafe { *src_p.add(0) } ^ IQ10_BIAS;
                        let b1 = unsafe { *src_p.add(1) } ^ IQ10_BIAS;
                        let b2 = unsafe { *src_p.add(2) } ^ IQ10_BIAS;
                        let b3 = unsafe { *src_p.add(3) } ^ IQ10_BIAS;
                        let b4 = unsafe { *src_p.add(4) } ^ IQ10_BIAS;
                        let b5 = unsafe { *src_p.add(5) } ^ IQ10_BIAS;
                        let b6 = unsafe { *src_p.add(6) } ^ IQ10_BIAS;
                        let b7 = unsafe { *src_p.add(7) } ^ IQ10_BIAS;
                        src_p = unsafe { src_p.add(8) };

                        let acc_i = (b0 & 0x3ff)
                            + (b1 & 0x3ff)
                            + (b2 & 0x3ff)
                            + (b3 & 0x3ff)
                            + (b4 & 0x3ff)
                            + (b5 & 0x3ff)
                            + (b6 & 0x3ff)
                            + (b7 & 0x3ff);
                        let acc_q = (b0 & 0x000f_fc00)
                            + (b1 & 0x000f_fc00)
                            + (b2 & 0x000f_fc00)
                            + (b3 & 0x000f_fc00)
                            + (b4 & 0x000f_fc00)
                            + (b5 & 0x000f_fc00)
                            + (b6 & 0x000f_fc00)
                            + (b7 & 0x000f_fc00);
                        let si = (acc_i as i32) - 4096;
                        let sq = ((acc_q >> 10) as i32) - 4096;
                        let oi = ((si + 4) >> 3) as i16;
                        let oq = ((sq + 4) >> 3) as i16;
                        let packed = (oi as u16 as u32) | ((oq as u16 as u32) << 16);
                        unsafe {
                            *dst_p = packed;
                            dst_p = dst_p.add(1);
                        }
                    }
                }
            }
            idx += blocks << 3;
            out_pos += blocks;
            self.input_count += (blocks as u64) << 3;
            self.output_count += blocks as u64;
        }

        // Save trailing 0..7 words for seamless continuation across the next bank boundary.
        while idx < len {
            if self.phase == 7 && out_pos >= out_len {
                break;
            }
            if let Some(s) = self.push_raw_word(words[idx], invert_q) {
                out[out_pos] = s;
                out_pos += 1;
            }
            idx += 1;
        }
        out_pos
    }

    /// Stream `count` contiguous words starting at circular index `first` out of `bank` into `out`.
    pub fn push_bank_wrap(
        &mut self,
        bank: &[u32; DUMP_BANK_WORDS],
        first: u32,
        count: usize,
        invert_q: bool,
        out: &mut [[i16; 2]],
    ) -> usize {
        let start = (first & DUMP_RING_MASK) as usize;
        let first_chunk = count.min(DUMP_BANK_WORDS - start);
        let mut written = self.push_raw_slice(&bank[start..start + first_chunk], invert_q, out);
        let rem = count - first_chunk;
        if rem != 0 && written < out.len() {
            written += self.push_raw_slice(&bank[..rem], invert_q, &mut out[written..]);
        }
        written
    }
}

/// Precomputed Q15 Catmull-Rom 24-phase cubic weights (`24:25`, sum = `32_768` per row).
/// Eliminates all divisions, modulo, and polynomial evaluations inside the hot loop (`HW-1`).
#[cfg_attr(target_arch = "xtensa", link_section = ".dram0.data")]
static CUBIC_24_25_Q15: [[i16; 4]; 24] = [
    [0, 32767, 0, 0],
    [-627, 32629, 793, -27],
    [-1147, 32227, 1792, -104],
    [-1568, 31584, 2976, -224],
    [-1896, 30719, 4324, -379],
    [-2139, 29657, 5813, -563],
    [-2304, 28416, 7424, -768],
    [-2398, 27019, 9134, -987],
    [-2427, 25486, 10923, -1214],
    [-2400, 23840, 12768, -1440],
    [-2323, 22101, 14649, -1659],
    [-2203, 20291, 16544, -1864],
    [-2048, 18432, 18432, -2048],
    [-1864, 16543, 20292, -2203],
    [-1659, 14649, 22101, -2323],
    [-1440, 12768, 23840, -2400],
    [-1214, 10923, 25486, -2427],
    [-987, 9134, 27019, -2398],
    [-768, 7424, 28416, -2304],
    [-563, 5813, 29657, -2139],
    [-379, 4323, 30720, -1896],
    [-224, 2976, 31584, -1568],
    [-104, 1791, 32228, -1147],
    [-27, 793, 32629, -627],
];

/// 16-byte-aligned deinterleaved PIE SIMD table for `CUBIC_24_25_Q15` (`.dram0.data`).
#[cfg(all(openmac_target_esp32s3, target_arch = "xtensa"))]
#[repr(C, align(16))]
struct PieCubicTable([[i16; 8]; 48]);

#[cfg(all(openmac_target_esp32s3, target_arch = "xtensa"))]
#[cfg_attr(target_arch = "xtensa", link_section = ".dram0.data")]
static CUBIC_24_25_PIE_Q15: PieCubicTable = PieCubicTable([
    [0, 0, 32767, 0, 0, 0, 0, 0],
    [0, 0, 0, 32767, 0, 0, 0, 0],
    [-627, 0, 32629, 0, 793, 0, -27, 0],
    [0, -627, 0, 32629, 0, 793, 0, -27],
    [-1147, 0, 32227, 0, 1792, 0, -104, 0],
    [0, -1147, 0, 32227, 0, 1792, 0, -104],
    [-1568, 0, 31584, 0, 2976, 0, -224, 0],
    [0, -1568, 0, 31584, 0, 2976, 0, -224],
    [-1896, 0, 30719, 0, 4324, 0, -379, 0],
    [0, -1896, 0, 30719, 0, 4324, 0, -379],
    [-2139, 0, 29657, 0, 5813, 0, -563, 0],
    [0, -2139, 0, 29657, 0, 5813, 0, -563],
    [-2304, 0, 28416, 0, 7424, 0, -768, 0],
    [0, -2304, 0, 28416, 0, 7424, 0, -768],
    [-2398, 0, 27019, 0, 9134, 0, -987, 0],
    [0, -2398, 0, 27019, 0, 9134, 0, -987],
    [-2427, 0, 25486, 0, 10923, 0, -1214, 0],
    [0, -2427, 0, 25486, 0, 10923, 0, -1214],
    [-2400, 0, 23840, 0, 12768, 0, -1440, 0],
    [0, -2400, 0, 23840, 0, 12768, 0, -1440],
    [-2323, 0, 22101, 0, 14649, 0, -1659, 0],
    [0, -2323, 0, 22101, 0, 14649, 0, -1659],
    [-2203, 0, 20291, 0, 16544, 0, -1864, 0],
    [0, -2203, 0, 20291, 0, 16544, 0, -1864],
    [-2048, 0, 18432, 0, 18432, 0, -2048, 0],
    [0, -2048, 0, 18432, 0, 18432, 0, -2048],
    [-1864, 0, 16543, 0, 20292, 0, -2203, 0],
    [0, -1864, 0, 16543, 0, 20292, 0, -2203],
    [-1659, 0, 14649, 0, 22101, 0, -2323, 0],
    [0, -1659, 0, 14649, 0, 22101, 0, -2323],
    [-1440, 0, 12768, 0, 23840, 0, -2400, 0],
    [0, -1440, 0, 12768, 0, 23840, 0, -2400],
    [-1214, 0, 10923, 0, 25486, 0, -2427, 0],
    [0, -1214, 0, 10923, 0, 25486, 0, -2427],
    [-987, 0, 9134, 0, 27019, 0, -2398, 0],
    [0, -987, 0, 9134, 0, 27019, 0, -2398],
    [-768, 0, 7424, 0, 28416, 0, -2304, 0],
    [0, -768, 0, 7424, 0, 28416, 0, -2304],
    [-563, 0, 5813, 0, 29657, 0, -2139, 0],
    [0, -563, 0, 5813, 0, 29657, 0, -2139],
    [-379, 0, 4323, 0, 30720, 0, -1896, 0],
    [0, -379, 0, 4323, 0, 30720, 0, -1896],
    [-224, 0, 2976, 0, 31584, 0, -1568, 0],
    [0, -224, 0, 2976, 0, 31584, 0, -1568],
    [-104, 0, 1791, 0, 32228, 0, -1147, 0],
    [0, -104, 0, 1791, 0, 32228, 0, -1147],
    [-27, 0, 793, 0, 32629, 0, -627, 0],
    [0, -27, 0, 793, 0, 32629, 0, -627],
]);

/// Resample a contiguous `2.0 MS/s` `[i, q]` stream to `1.92 MS/s` (`24:25`) using precomputed
/// Q15 4-point Catmull-Rom cubic weights with incremental phase (`#80`/`#81`).
/// Uses **ESP32-S3 PIE SIMD (`ee.vmulas.s16.accx`)** inside the aligned interior loop on Xtensa.
#[cfg_attr(target_arch = "xtensa", link_section = ".iram1.openmac")]
pub fn resample_2m_to_1p92m_cubic(src: &[[i16; 2]], out: &mut [[i16; 2]]) -> usize {
    let src_len = src.len();
    if src_len < 4 || out.is_empty() {
        return 0;
    }
    let max_by_src = (((src_len - 2) * 24) + 24) / 25;
    let max_out = max_by_src.min(out.len());
    let src_ptr = src.as_ptr();
    let dst_ptr = out.as_mut_ptr();
    let tbl_ptr = CUBIC_24_25_Q15.as_ptr();
    #[cfg(all(openmac_target_esp32s3, target_arch = "xtensa"))]
    let pie_ptr = CUBIC_24_25_PIE_Q15.0.as_ptr();
    #[cfg(all(openmac_target_esp32s3, target_arch = "xtensa"))]
    let safe_hi = src_len.saturating_sub(6);

    let mut idx = 0usize;
    let mut f = 0usize;
    let mut m = 0usize;

    #[cfg(all(openmac_target_esp32s3, target_arch = "xtensa"))]
    {
        // Leading samples until idx >= 1.
        while m < max_out && idx < 1 {
            if f == 0 {
                let s = unsafe { *src_ptr.add(idx) };
                unsafe { dst_ptr.add(m).write([s[0].clamp(-512, 511), s[1].clamp(-512, 511)]); }
            } else {
                let (s0, s1, s2, s3) = unsafe {
                    (*src_ptr.add(0), *src_ptr.add(idx), *src_ptr.add(idx + 1), *src_ptr.add(idx + 2))
                };
                let w = unsafe { &*tbl_ptr.add(f) };
                let (w0, w1, w2, w3) = (w[0] as i32, w[1] as i32, w[2] as i32, w[3] as i32);
                let ai = s0[0] as i32 * w0 + s1[0] as i32 * w1 + s2[0] as i32 * w2 + s3[0] as i32 * w3;
                let aq = s0[1] as i32 * w0 + s1[1] as i32 * w1 + s2[1] as i32 * w2 + s3[1] as i32 * w3;
                let oi = ((ai + (1 << 14)) >> 15).clamp(-512, 511) as i16;
                let oq = ((aq + (1 << 14)) >> 15).clamp(-512, 511) as i16;
                unsafe { dst_ptr.add(m).write([oi, oq]); }
            }
            idx += 1;
            f += 1;
            if f == 24 { f = 0; idx += 1; }
            m += 1;
        }
        // Single pure-Xtensa PIE SIMD asm! interior loop (11 GPRs, MAC-scheduled, valid Xtensa branches).
        if m < max_out && idx < safe_hi {
            unsafe {
                let mut s_base = src_ptr.add(idx - 1) as *const u8;
                let s_end = src_ptr.add(safe_hi - 1) as *const u8;
                let mut dst = dst_ptr.add(m) as *mut u32;
                let dst_end = dst_ptr.add(max_out) as *mut u32;
                let mut cur_f = f;
                let pbase = pie_ptr as usize;
                let half_q: i32 = 1 << 14;
                let sat_hi: i32 = 511;
                core::arch::asm!(
                    "1:",
                    "bnez {cur_f}, 2f",
                    "l32i.n {ai}, {s_base}, 4",
                    "srai {aq}, {ai}, 16",
                    "sext {ai}, {ai}, 15",
                    "neg {tmp}, {sat_hi}",
                    "addi.n {tmp}, {tmp}, -1",
                    "min {ai}, {ai}, {sat_hi}",
                    "max {ai}, {ai}, {tmp}",
                    "min {aq}, {aq}, {sat_hi}",
                    "max {aq}, {aq}, {tmp}",
                    "extui {ai}, {ai}, 0, 16",
                    "slli {aq}, {aq}, 16",
                    "or {ai}, {ai}, {aq}",
                    "s32i.n {ai}, {dst}, 0",
                    "addi.n {dst}, {dst}, 4",
                    "addi.n {s_base}, {s_base}, 4",
                    "addi.n {cur_f}, {cur_f}, 1",
                    "bgeu {dst}, {dst_end}, 3f",
                    "bltu {s_base}, {s_end}, 1b",
                    "j 3f",
                    "2:",
                    "slli {tmp}, {cur_f}, 5",
                    "add {tmp}, {pbase}, {tmp}",
                    "ee.ld.128.usar.ip q0, {s_base}, 16",
                    "ee.ld.128.usar.ip q3, {s_base}, -16",
                    "ee.src.q q0, q0, q3",
                    "ee.vld.128.ip q1, {tmp}, 16",
                    "ee.zero.accx",
                    "ee.vmulas.s16.accx q0, q1",
                    "ee.vld.128.ip q2, {tmp}, 0",
                    "rur.accx_0 {ai}",
                    "ee.zero.accx",
                    "ee.vmulas.s16.accx q0, q2",
                    "neg {tmp}, {sat_hi}",
                    "addi.n {tmp}, {tmp}, -1",
                    "add {ai}, {ai}, {half_q}",
                    "srai {ai}, {ai}, 15",
                    "min {ai}, {ai}, {sat_hi}",
                    "max {ai}, {ai}, {tmp}",
                    "extui {ai}, {ai}, 0, 16",
                    "rur.accx_0 {aq}",
                    "add {aq}, {aq}, {half_q}",
                    "srai {aq}, {aq}, 15",
                    "min {aq}, {aq}, {sat_hi}",
                    "max {aq}, {aq}, {tmp}",
                    "slli {aq}, {aq}, 16",
                    "or {ai}, {ai}, {aq}",
                    "s32i.n {ai}, {dst}, 0",
                    "addi.n {dst}, {dst}, 4",
                    "addi.n {s_base}, {s_base}, 4",
                    "addi.n {cur_f}, {cur_f}, 1",
                    "bgeu {dst}, {dst_end}, 3f",
                    "addi {tmp}, {cur_f}, -24",
                    "bnez {tmp}, 4f",
                    "movi.n {cur_f}, 0",
                    "addi.n {s_base}, {s_base}, 4",
                    "4:",
                    "bgeu {s_base}, {s_end}, 3f",
                    "j 1b",
                    "3:",
                    s_base = inout(reg) s_base,
                    s_end = in(reg) s_end,
                    dst = inout(reg) dst,
                    dst_end = in(reg) dst_end,
                    cur_f = inout(reg) cur_f,
                    pbase = in(reg) pbase,
                    half_q = in(reg) half_q,
                    sat_hi = in(reg) sat_hi,
                    tmp = out(reg) _,
                    ai = out(reg) _,
                    aq = out(reg) _,
                    options(nostack),
                );
                m = (dst as usize - dst_ptr as usize) >> 2;
                idx = ((s_base as usize - src_ptr as usize) >> 2) + 1;
                f = cur_f;
            }
        }
    }

    // Scalar tail (or full loop on host).
    while m < max_out {
        if f == 0 {
            let s = unsafe { *src_ptr.add(idx) };
            unsafe { dst_ptr.add(m).write([s[0].clamp(-512, 511), s[1].clamp(-512, 511)]); }
        } else {
            let (s0, s1, s2, s3) = unsafe {
                let i0 = if idx > 0 { idx - 1 } else { 0 };
                (*src_ptr.add(i0), *src_ptr.add(idx), *src_ptr.add(idx + 1), *src_ptr.add(idx + 2))
            };
            let w = unsafe { &*tbl_ptr.add(f) };
            let (w0, w1, w2, w3) = (w[0] as i32, w[1] as i32, w[2] as i32, w[3] as i32);
            let ai = s0[0] as i32 * w0 + s1[0] as i32 * w1 + s2[0] as i32 * w2 + s3[0] as i32 * w3;
            let aq = s0[1] as i32 * w0 + s1[1] as i32 * w1 + s2[1] as i32 * w2 + s3[1] as i32 * w3;
            let oi = ((ai + (1 << 14)) >> 15).clamp(-512, 511) as i16;
            let oq = ((aq + (1 << 14)) >> 15).clamp(-512, 511) as i16;
            unsafe { dst_ptr.add(m).write([oi, oq]); }
        }
        idx += 1;
        f += 1;
        if f == 24 { f = 0; idx += 1; }
        m += 1;
    }
    max_out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fill_bank_range(bank: &mut [u32; DUMP_BANK_WORDS], start: u32, len: usize, seed: u32) {
        let mask = DUMP_RING_MASK as usize;
        for i in 0..len {
            let idx = (start as usize + i) & mask;
            bank[idx] = 0x0010_0000 | (seed.wrapping_add(i as u32) & 0x000f_ffff);
        }
    }

    #[test]
    fn unit0_start_backscan_handles_late_initial_origin_reads() {
        for (start, origin_off) in [
            (0u32, 279usize),
            (0u32, 480usize),
            (16_300u32, 480usize), // wraps across bank index 0
        ] {
            let mut bank2 = [RING_SENTINEL; DUMP_BANK_WORDS];
            let mut bank1 = [RING_SENTINEL; DUMP_BANK_WORDS];
            let total0 = origin_off + PINGPONG_THRESHOLD;
            fill_bank_range(&mut bank2, start, total0, 1);

            let origin = start.wrapping_add(origin_off as u32) & DUMP_RING_MASK;
            let wi_switch = start.wrapping_add(total0 as u32) & DUMP_RING_MASK;

            let mut tracker = PingPongTracker::new();
            let u0 = tracker
                .record_switch(&bank2, origin, wi_switch, None, None)
                .unwrap_or_else(|e| panic!("start={start} off={origin_off} failed: {e:?}"));
            assert_eq!(u0.seq, 0);
            assert_eq!(u0.first, start);
            assert_eq!(u0.end, wi_switch);
            assert_eq!(u0.count, total0);

            // Confirm unit 1 continues cleanly from unit 0's exclusive end.
            fill_bank_range(&mut bank1, u0.end, PINGPONG_THRESHOLD, 20_000);
            let wi1 = u0.end.wrapping_add(PINGPONG_THRESHOLD as u32) & DUMP_RING_MASK;
            let u1 = tracker
                .record_switch(&bank1, u0.end, wi1, None, None)
                .expect("unit 1 handoff after large unit 0 backscan must succeed");
            assert_eq!(u1.seq, 1);
            assert_eq!(u1.first, u0.end);
            assert_eq!(u1.count, PINGPONG_THRESHOLD);
            assert_eq!(tracker.overruns(), 0);
        }

        // Exhausting PINGPONG_START_BACKSCAN must still fail honestly with StartMismatch.
        let mut bank2 = [RING_SENTINEL; DUMP_BANK_WORDS];
        let total = PINGPONG_START_BACKSCAN + PINGPONG_THRESHOLD;
        fill_bank_range(&mut bank2, 0, total, 99);
        let mut tracker = PingPongTracker::new();
        assert_eq!(
            tracker.record_switch(
                &bank2,
                PINGPONG_START_BACKSCAN as u32,
                total as u32,
                None,
                None,
            ),
            Err(PingPongStatus::StartMismatch)
        );
        assert_eq!(tracker.overruns(), 1);
    }
}
