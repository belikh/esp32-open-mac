//! AWDL channel-sequence stepping and Availability Window (AW) state machine.

use crate::tlv::ChannelSequence;
use crate::AwdlError;

/// Default duration of an Availability Window in 802.11 Time Units (16 TUs = 16.384 ms).
pub const DEFAULT_AW_PERIOD_TU: u16 = 16;
/// Default duration of a channel-sequence slot in TUs (64 TUs = 65.536 ms).
pub const DEFAULT_SLOT_DURATION_TU: u16 = 64;

/// State machine tracking the current slot and active channel in an AWDL sequence.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChannelSequenceState {
    sequence: ChannelSequence,
    slot_index: usize,
    aw_period_tu: u16,
    slot_duration_tu: u16,
    slot_start_us: u64,
}

impl ChannelSequenceState {
    /// Create a new state machine from a validated [`ChannelSequence`].
    pub fn new(
        sequence: ChannelSequence,
        aw_period_tu: u16,
        slot_duration_tu: u16,
        now_us: u64,
    ) -> Result<Self, AwdlError> {
        if sequence.len == 0 || sequence.active_entries().is_empty() {
            return Err(AwdlError::InvalidSlotCount);
        }
        if aw_period_tu == 0 || slot_duration_tu == 0 {
            return Err(AwdlError::InvalidValue);
        }
        Ok(Self {
            sequence,
            slot_index: 0,
            aw_period_tu,
            slot_duration_tu,
            slot_start_us: now_us,
        })
    }

    /// Current active slot index (`0..sequence.len`).
    #[inline]
    pub const fn slot_index(&self) -> usize {
        self.slot_index
    }

    /// Active [`ChannelSequence`].
    #[inline]
    pub const fn sequence(&self) -> &ChannelSequence {
        &self.sequence
    }

    /// Currently active IEEE 802.11 channel number.
    #[inline]
    pub fn current_channel(&self) -> u8 {
        self.sequence
            .active_entries()
            .get(self.slot_index)
            .map(|e| e.channel)
            .unwrap_or(0)
    }

    /// Duration of one slot in microseconds (`slot_duration_tu * 1024`).
    #[inline]
    pub const fn slot_duration_us(&self) -> u64 {
        (self.slot_duration_tu as u64) * 1024
    }

    /// Duration of one Availability Window in microseconds (`aw_period_tu * 1024`).
    #[inline]
    pub const fn aw_period_us(&self) -> u64 {
        (self.aw_period_tu as u64) * 1024
    }

    /// Replace the active channel sequence while clamping `slot_index` safely.
    pub fn adopt_sequence(&mut self, sequence: ChannelSequence, slot_index: usize) -> Result<(), AwdlError> {
        let len = sequence.active_entries().len();
        if len == 0 {
            return Err(AwdlError::InvalidSlotCount);
        }
        self.sequence = sequence;
        self.slot_index = slot_index % len;
        Ok(())
    }

    /// Synchronise to a master's reported slot index and current timestamp.
    pub fn sync_to_slot(&mut self, slot_index: usize, now_us: u64) {
        let len = self.sequence.active_entries().len();
        if len == 0 {
            return;
        }
        self.slot_index = slot_index % len;
        self.slot_start_us = now_us;
    }

    /// Advance the slot index based on elapsed microseconds since the last slot boundary.
    ///
    /// Returns `Some(new_channel)` if the active slot changed, or `None` otherwise.
    pub fn advance(&mut self, now_us: u64) -> Option<u8> {
        let len = self.sequence.active_entries().len();
        let dur = self.slot_duration_us();
        if len == 0 || dur == 0 {
            return None;
        }
        let elapsed = now_us.saturating_sub(self.slot_start_us);
        if elapsed < dur {
            return None;
        }
        let steps = elapsed / dur;
        self.slot_start_us = self.slot_start_us.saturating_add(steps.saturating_mul(dur));
        let next_idx = (self.slot_index as u64)
            .wrapping_add(steps % (len as u64))
            % (len as u64);
        self.slot_index = next_idx as usize;
        Some(self.current_channel())
    }
}
