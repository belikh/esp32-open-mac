//! Fixed-capacity TDMA superframe slot table.

use crate::{MacAddr, TdmaError};

/// Assigned role for a superframe slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SlotRole {
    /// Unallocated / idle slot.
    Unused,
    /// Beacon / sync / polling control slot.
    Control,
    /// AP-to-station downlink slot.
    Downlink,
    /// Station-to-AP uplink slot.
    Uplink,
    /// Contention / random-access join slot.
    Contention,
    /// Explicit guard interval slot.
    Guard,
}

/// Lifecycle state of a slot entry in the current superframe.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SlotState {
    Free,
    Assigned,
    Active,
    Missed,
}

/// Describes a single slot within a TDMA superframe.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SlotEntry {
    pub slot_index: u16,
    pub role: SlotRole,
    pub state: SlotState,
    pub peer_mac: Option<MacAddr>,
    /// Start offset from the beginning of the superframe, in microseconds.
    pub offset_us: u32,
    /// Active transmission duration (excluding guard time), in microseconds.
    pub duration_us: u32,
    /// Scheduling priority (higher value = higher priority).
    pub priority: u8,
    /// Airtime actually consumed in this slot during the last cycle, in microseconds.
    pub airtime_used_us: u32,
}

impl SlotEntry {
    const fn empty(slot_index: u16, offset_us: u32, duration_us: u32) -> Self {
        Self {
            slot_index,
            role: SlotRole::Unused,
            state: SlotState::Free,
            peer_mac: None,
            offset_us,
            duration_us,
            priority: 0,
            airtime_used_us: 0,
        }
    }
}

/// Timing geometry of a TDMA superframe.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SuperframeConfig {
    /// Total duration of one superframe in microseconds.
    pub superframe_duration_us: u32,
    /// Total duration of one slot (including guard time) in microseconds.
    pub slot_duration_us: u32,
    /// Guard time reserved at the end of each slot in microseconds.
    pub guard_time_us: u32,
    /// Number of slots in the superframe.
    pub num_slots: u16,
}

impl SuperframeConfig {
    /// Validate that the superframe geometry is non-zero and fits cleanly without overflow.
    pub fn validate(&self) -> Result<(), TdmaError> {
        if self.num_slots == 0 || self.slot_duration_us == 0 {
            return Err(TdmaError::InvalidSuperframeConfig);
        }
        if self.guard_time_us >= self.slot_duration_us {
            return Err(TdmaError::InvalidSuperframeConfig);
        }
        let required = (self.num_slots as u32)
            .checked_mul(self.slot_duration_us)
            .ok_or(TdmaError::InvalidSuperframeConfig)?;
        if required > self.superframe_duration_us {
            return Err(TdmaError::InvalidSuperframeConfig);
        }
        Ok(())
    }

    /// Usable airtime per slot (slot duration minus guard time).
    #[inline]
    pub const fn usable_slot_us(&self) -> u32 {
        self.slot_duration_us.saturating_sub(self.guard_time_us)
    }
}

/// Fixed-capacity superframe slot table requiring zero heap allocation.
pub struct SlotTable<const MAX_SLOTS: usize> {
    config: SuperframeConfig,
    slots: [SlotEntry; MAX_SLOTS],
}

impl<const MAX_SLOTS: usize> SlotTable<MAX_SLOTS> {
    /// Initialise a new slot table for the given superframe configuration.
    pub fn new(config: SuperframeConfig) -> Result<Self, TdmaError> {
        config.validate()?;
        if (config.num_slots as usize) > MAX_SLOTS {
            return Err(TdmaError::SlotOutOfRange);
        }
        let usable = config.usable_slot_us();
        let mut slots = [SlotEntry::empty(0, 0, usable); MAX_SLOTS];
        for (idx, entry) in slots.iter_mut().enumerate().take(config.num_slots as usize) {
            let offset_us = (idx as u32).saturating_mul(config.slot_duration_us);
            *entry = SlotEntry::empty(idx as u16, offset_us, usable);
        }
        Ok(Self { config, slots })
    }

    /// Active superframe configuration.
    #[inline]
    pub const fn config(&self) -> &SuperframeConfig {
        &self.config
    }

    /// Return a shared reference to slot `index`, if within the configured superframe.
    pub fn get_slot(&self, index: u16) -> Result<&SlotEntry, TdmaError> {
        if index >= self.config.num_slots {
            return Err(TdmaError::SlotOutOfRange);
        }
        self.slots
            .get(index as usize)
            .ok_or(TdmaError::SlotOutOfRange)
    }

    /// Assign a free slot to a role and optional peer MAC address.
    pub fn assign_slot(
        &mut self,
        index: u16,
        role: SlotRole,
        peer_mac: Option<MacAddr>,
        priority: u8,
    ) -> Result<(), TdmaError> {
        if index >= self.config.num_slots {
            return Err(TdmaError::SlotOutOfRange);
        }
        let slot = self
            .slots
            .get_mut(index as usize)
            .ok_or(TdmaError::SlotOutOfRange)?;
        if slot.state != SlotState::Free {
            return Err(TdmaError::SlotBusy);
        }
        slot.role = role;
        slot.state = SlotState::Assigned;
        slot.peer_mac = peer_mac;
        slot.priority = priority;
        slot.airtime_used_us = 0;
        Ok(())
    }

    /// Release a slot back to the `Free` / `Unused` state.
    pub fn release_slot(&mut self, index: u16) -> Result<(), TdmaError> {
        if index >= self.config.num_slots {
            return Err(TdmaError::SlotOutOfRange);
        }
        let slot = self
            .slots
            .get_mut(index as usize)
            .ok_or(TdmaError::SlotOutOfRange)?;
        slot.role = SlotRole::Unused;
        slot.state = SlotState::Free;
        slot.peer_mac = None;
        slot.priority = 0;
        slot.airtime_used_us = 0;
        Ok(())
    }

    /// Mark a slot as active and record consumed airtime (clamped to usable slot duration).
    pub fn mark_active(&mut self, index: u16, airtime_used_us: u32) -> Result<(), TdmaError> {
        if index >= self.config.num_slots {
            return Err(TdmaError::SlotOutOfRange);
        }
        let slot = self
            .slots
            .get_mut(index as usize)
            .ok_or(TdmaError::SlotOutOfRange)?;
        slot.state = SlotState::Active;
        slot.airtime_used_us = airtime_used_us.min(slot.duration_us);
        Ok(())
    }

    /// Mark an assigned slot as missed (e.g. station did not transmit within guard window).
    pub fn mark_missed(&mut self, index: u16) -> Result<(), TdmaError> {
        if index >= self.config.num_slots {
            return Err(TdmaError::SlotOutOfRange);
        }
        let slot = self
            .slots
            .get_mut(index as usize)
            .ok_or(TdmaError::SlotOutOfRange)?;
        slot.state = SlotState::Missed;
        Ok(())
    }

    /// Map an elapsed timestamp inside the superframe to its slot index.
    pub fn slot_for_time_us(&self, elapsed_us: u32) -> Option<u16> {
        let within_sf = elapsed_us % self.config.superframe_duration_us;
        let idx = within_sf / self.config.slot_duration_us;
        if idx < self.config.num_slots as u32 {
            Some(idx as u16)
        } else {
            None
        }
    }

    /// Count how many slots are currently non-free.
    pub fn assigned_count(&self) -> usize {
        self.slots
            .iter()
            .take(self.config.num_slots as usize)
            .filter(|s| s.state != SlotState::Free)
            .count()
    }

    /// Return superframe slot assignment utilisation in permille (`0..=1000`).
    pub fn utilisation_permille(&self) -> u16 {
        let total = self.config.num_slots as u32;
        if total == 0 {
            return 0;
        }
        let used = self.assigned_count() as u32;
        ((used * 1000) / total) as u16
    }

    /// Release all slots in the superframe back to `Free` / `Unused`.
    pub fn clear(&mut self) {
        let usable = self.config.usable_slot_us();
        for (idx, entry) in self
            .slots
            .iter_mut()
            .enumerate()
            .take(self.config.num_slots as usize)
        {
            let offset_us = (idx as u32).saturating_mul(self.config.slot_duration_us);
            *entry = SlotEntry::empty(idx as u16, offset_us, usable);
        }
    }
}
