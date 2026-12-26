//! WMM / EDCA access category definitions and hardware TX slot mapping.
//!
//! Pure `no_std` helpers describing IEEE 802.11e / WMM Enhanced Distributed
//! Channel Access (EDCA) parameters and mapping each [`AccessCategory`] to the
//! ESP32 (5-slot) or ESP32-S3 (4-slot) MAC TX queue slot.
//!
//! This module does not perform any MMIO reads or writes and does not alter
//! live hardware initialisation behaviour.

use openmac_idf_sys::IS_ESP32S3;

/// Number of hardware TX queue slots on ESP32 (`0=Beacon, 1=Bk, 2=Be, 3=Vi, 4=Vo`).
pub const ESP32_TX_SLOT_CNT: usize = 5;
/// Number of hardware TX queue slots on ESP32-S3 (`0=Beacon, 1=Bk/Be, 2=Vi, 3=Vo`).
pub const ESP32S3_TX_SLOT_CNT: usize = 4;

/// Maximum valid IEEE 802.11 contention window value (`2^10 - 1`).
pub const EDCA_CW_MAX_LIMIT: u16 = 1023;
/// Minimum valid IEEE 802.11 AIFSN value.
pub const EDCA_AIFSN_MIN: u8 = 1;
/// Maximum valid IEEE 802.11 AIFSN value.
pub const EDCA_AIFSN_MAX: u8 = 15;
/// Maximum supported TXOP limit in units of 32 microseconds (1024 * 32 us = 32.768 ms).
pub const EDCA_TXOP_MAX_32US: u16 = 1024;

/// WMM / EDCA access category plus the dedicated beacon queue.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AccessCategory {
    /// Beacon / high-priority management slot (slot 0 on all targets).
    Beacon,
    /// Background traffic (`AC_BK`).
    Bk,
    /// Best-effort traffic (`AC_BE`).
    Be,
    /// Video traffic (`AC_VI`).
    Vi,
    /// Voice traffic (`AC_VO`).
    Vo,
}

impl AccessCategory {
    /// Maps an 802.11 QoS TID / User Priority (`0..=7`, masked with `0x07`) to its WMM AC.
    #[inline(always)]
    pub const fn from_tid(tid: u8) -> Self {
        match tid & 0x07 {
            1 | 2 => Self::Bk,
            4 | 5 => Self::Vi,
            6 | 7 => Self::Vo,
            _ => Self::Be,
        }
    }
}

/// Validation failure returned by [`EdcaParams::validate`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EdcaValidationError {
    /// `aifsn` is outside `EDCA_AIFSN_MIN..=EDCA_AIFSN_MAX` (`1..=15`).
    InvalidAifsn,
    /// `cw_min` is not of the form `2^k - 1` or exceeds [`EDCA_CW_MAX_LIMIT`].
    InvalidCwMin,
    /// `cw_max` is not of the form `2^k - 1` or exceeds [`EDCA_CW_MAX_LIMIT`].
    InvalidCwMax,
    /// `cw_min` is greater than `cw_max`.
    CwMinExceedsCwMax,
    /// `txop_limit_32us` exceeds [`EDCA_TXOP_MAX_32US`].
    InvalidTxopLimit,
}

/// Per-access-category EDCA timing and contention parameters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EdcaParams {
    /// Arbitration Inter-Frame Space Number (`1..=15`).
    pub aifsn: u8,
    /// Minimum contention window (`2^k - 1`, `0..=1023`).
    pub cw_min: u16,
    /// Maximum contention window (`2^k - 1`, `0..=1023`, `>= cw_min`).
    pub cw_max: u16,
    /// Transmission Opportunity limit in 32 us units (`0` = single frame).
    pub txop_limit_32us: u16,
}

impl EdcaParams {
    /// Constructs a new [`EdcaParams`] without validating it.
    pub const fn new(aifsn: u8, cw_min: u16, cw_max: u16, txop_limit_32us: u16) -> Self {
        Self {
            aifsn,
            cw_min,
            cw_max,
            txop_limit_32us,
        }
    }

    /// Returns canonical default EDCA parameters for `ac`.
    pub const fn default_for_ac(ac: AccessCategory) -> Self {
        match ac {
            AccessCategory::Beacon => Self::new(1, 0, 0, 0),
            AccessCategory::Bk => Self::new(7, 15, 1023, 0),
            AccessCategory::Be => Self::new(3, 15, 1023, 0),
            AccessCategory::Vi => Self::new(2, 7, 15, 94), // 3008 us
            AccessCategory::Vo => Self::new(2, 3, 7, 47),  // 1504 us
        }
    }

    /// Checks whether `cw` is of the form `2^k - 1` and within `0..=EDCA_CW_MAX_LIMIT`.
    #[inline(always)]
    const fn is_valid_cw(cw: u16) -> bool {
        cw <= EDCA_CW_MAX_LIMIT && (cw & cw.wrapping_add(1)) == 0
    }

    /// Validates AIFSN, CWmin, CWmax, ordering (`cw_min <= cw_max`), and TXOP limit.
    pub const fn validate(&self) -> Result<(), EdcaValidationError> {
        if self.aifsn < EDCA_AIFSN_MIN || self.aifsn > EDCA_AIFSN_MAX {
            return Err(EdcaValidationError::InvalidAifsn);
        }
        if !Self::is_valid_cw(self.cw_min) {
            return Err(EdcaValidationError::InvalidCwMin);
        }
        if !Self::is_valid_cw(self.cw_max) {
            return Err(EdcaValidationError::InvalidCwMax);
        }
        if self.cw_min > self.cw_max {
            return Err(EdcaValidationError::CwMinExceedsCwMax);
        }
        if self.txop_limit_32us > EDCA_TXOP_MAX_32US {
            return Err(EdcaValidationError::InvalidTxopLimit);
        }
        Ok(())
    }
}

/// Maps an [`AccessCategory`] to a hardware TX queue slot for the given target.
///
/// - **ESP32 (`is_esp32s3 == false`, 5 slots):** `0=Beacon, 1=Bk, 2=Be, 3=Vi, 4=Vo`.
/// - **ESP32-S3 (`is_esp32s3 == true`, 4 slots):** `0=Beacon, 1=Bk/Be (shared), 2=Vi, 3=Vo`.
#[inline(always)]
pub const fn tx_slot_for_ac_on_target(ac: AccessCategory, is_esp32s3: bool) -> usize {
    if is_esp32s3 {
        match ac {
            AccessCategory::Beacon => 0,
            AccessCategory::Bk | AccessCategory::Be => 1,
            AccessCategory::Vi => 2,
            AccessCategory::Vo => 3,
        }
    } else {
        match ac {
            AccessCategory::Beacon => 0,
            AccessCategory::Bk => 1,
            AccessCategory::Be => 2,
            AccessCategory::Vi => 3,
            AccessCategory::Vo => 4,
        }
    }
}

/// Maps an [`AccessCategory`] to a hardware TX queue slot for the active build target.
///
/// See [`tx_slot_for_ac_on_target`] for the ESP32 (5-slot) and ESP32-S3 (4-slot) tables.
#[inline(always)]
pub const fn tx_slot_for_ac(ac: AccessCategory) -> usize {
    tx_slot_for_ac_on_target(ac, IS_ESP32S3)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::regs::TX_SLOT_CNT;

    #[test]
    fn esp32_slot_mapping_uses_five_distinct_slots() {
        assert_eq!(tx_slot_for_ac_on_target(AccessCategory::Beacon, false), 0);
        assert_eq!(tx_slot_for_ac_on_target(AccessCategory::Bk, false), 1);
        assert_eq!(tx_slot_for_ac_on_target(AccessCategory::Be, false), 2);
        assert_eq!(tx_slot_for_ac_on_target(AccessCategory::Vi, false), 3);
        assert_eq!(tx_slot_for_ac_on_target(AccessCategory::Vo, false), 4);
        for ac in [
            AccessCategory::Beacon,
            AccessCategory::Bk,
            AccessCategory::Be,
            AccessCategory::Vi,
            AccessCategory::Vo,
        ] {
            assert!(tx_slot_for_ac_on_target(ac, false) < ESP32_TX_SLOT_CNT);
        }
    }

    #[test]
    fn esp32s3_slot_mapping_shares_slot_1_for_bk_and_be() {
        assert_eq!(tx_slot_for_ac_on_target(AccessCategory::Beacon, true), 0);
        assert_eq!(tx_slot_for_ac_on_target(AccessCategory::Bk, true), 1);
        assert_eq!(tx_slot_for_ac_on_target(AccessCategory::Be, true), 1);
        assert_eq!(tx_slot_for_ac_on_target(AccessCategory::Vi, true), 2);
        assert_eq!(tx_slot_for_ac_on_target(AccessCategory::Vo, true), 3);
        for ac in [
            AccessCategory::Beacon,
            AccessCategory::Bk,
            AccessCategory::Be,
            AccessCategory::Vi,
            AccessCategory::Vo,
        ] {
            assert!(tx_slot_for_ac_on_target(ac, true) < ESP32S3_TX_SLOT_CNT);
        }
    }

    #[test]
    fn active_target_slot_mapping_stays_within_tx_slot_cnt() {
        for ac in [
            AccessCategory::Beacon,
            AccessCategory::Bk,
            AccessCategory::Be,
            AccessCategory::Vi,
            AccessCategory::Vo,
        ] {
            assert!(tx_slot_for_ac(ac) < TX_SLOT_CNT);
        }
    }

    #[test]
    fn tid_to_ac_mapping_follows_wmm_table() {
        assert_eq!(AccessCategory::from_tid(0), AccessCategory::Be);
        assert_eq!(AccessCategory::from_tid(1), AccessCategory::Bk);
        assert_eq!(AccessCategory::from_tid(2), AccessCategory::Bk);
        assert_eq!(AccessCategory::from_tid(3), AccessCategory::Be);
        assert_eq!(AccessCategory::from_tid(4), AccessCategory::Vi);
        assert_eq!(AccessCategory::from_tid(5), AccessCategory::Vi);
        assert_eq!(AccessCategory::from_tid(6), AccessCategory::Vo);
        assert_eq!(AccessCategory::from_tid(7), AccessCategory::Vo);
        // Upper bits are masked off.
        assert_eq!(AccessCategory::from_tid(0x0E), AccessCategory::Vo);
    }

    #[test]
    fn default_edca_params_are_valid() {
        for ac in [
            AccessCategory::Beacon,
            AccessCategory::Bk,
            AccessCategory::Be,
            AccessCategory::Vi,
            AccessCategory::Vo,
        ] {
            assert_eq!(EdcaParams::default_for_ac(ac).validate(), Ok(()));
        }
    }

    #[test]
    fn edca_validation_rejects_invalid_fields() {
        assert_eq!(
            EdcaParams::new(0, 15, 1023, 0).validate(),
            Err(EdcaValidationError::InvalidAifsn)
        );
        assert_eq!(
            EdcaParams::new(16, 15, 1023, 0).validate(),
            Err(EdcaValidationError::InvalidAifsn)
        );
        assert_eq!(
            EdcaParams::new(3, 14, 1023, 0).validate(),
            Err(EdcaValidationError::InvalidCwMin)
        );
        assert_eq!(
            EdcaParams::new(3, 2047, 2047, 0).validate(),
            Err(EdcaValidationError::InvalidCwMin)
        );
        assert_eq!(
            EdcaParams::new(3, 15, 100, 0).validate(),
            Err(EdcaValidationError::InvalidCwMax)
        );
        assert_eq!(
            EdcaParams::new(3, 15, 2047, 0).validate(),
            Err(EdcaValidationError::InvalidCwMax)
        );
        assert_eq!(
            EdcaParams::new(3, 31, 15, 0).validate(),
            Err(EdcaValidationError::CwMinExceedsCwMax)
        );
        assert_eq!(
            EdcaParams::new(2, 3, 7, EDCA_TXOP_MAX_32US + 1).validate(),
            Err(EdcaValidationError::InvalidTxopLimit)
        );
        // Boundary valid case.
        assert_eq!(
            EdcaParams::new(15, 0, 1023, EDCA_TXOP_MAX_32US).validate(),
            Ok(())
        );
    }
}
