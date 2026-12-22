//! Unified 32-bit MMIO register access:
//! - On Xtensa/RISC-V targets: direct volatile pointer read/write.
//! - On host (`x86_64` unit tests): thread-local mock register bank + write log.

#[cfg(any(target_arch = "xtensa", target_os = "none"))]
#[inline(always)]
#[cfg_attr(target_arch = "xtensa", link_section = ".iram1.openmac")]
/// # Safety
///
/// `addr` must be a valid ESP32/ESP32-S3 peripheral or SRAM register address
/// aligned to 4 bytes, and the caller must honour the register's access
/// constraints (e.g. no reads from cache-incoherent contexts while a DMA
/// engine owns the region). On host builds this is a thread-local mock and
/// the address is arbitrary.
pub unsafe fn read32(addr: u32) -> u32 {
    core::ptr::read_volatile(addr as *const u32)
}

#[cfg(any(target_arch = "xtensa", target_os = "none"))]
#[inline(always)]
#[cfg_attr(target_arch = "xtensa", link_section = ".iram1.openmac")]
/// # Safety
///
/// `addr` must be a valid ESP32/ESP32-S3 peripheral or SRAM register address
/// aligned to 4 bytes, and the write must not violate the register's access
/// constraints (write-1-to-clear fields, read-only registers, DMA-owned
/// regions). On host builds this updates a thread-local mock.
pub unsafe fn write32(addr: u32, val: u32) {
    core::ptr::write_volatile(addr as *mut u32, val);
}

#[cfg(not(any(target_arch = "xtensa", target_os = "none")))]
mod host_mock {
    use std::cell::RefCell;
    use std::collections::BTreeMap;

    #[derive(Default)]
    pub struct MockMmio {
        pub regs: BTreeMap<u32, u32>,
        pub writes: Vec<(u32, u32)>,
    }

    thread_local! {
        pub static MOCK: RefCell<MockMmio> = RefCell::new(MockMmio::default());
    }

    pub fn reset() {
        MOCK.with(|m| {
            let mut m = m.borrow_mut();
            m.regs.clear();
            m.writes.clear();
        });
    }

    pub fn set_reg(addr: u32, val: u32) {
        MOCK.with(|m| {
            m.borrow_mut().regs.insert(addr, val);
        });
    }

    pub fn get_reg(addr: u32) -> u32 {
        MOCK.with(|m| m.borrow().regs.get(&addr).copied().unwrap_or(0))
    }

    pub fn writes() -> Vec<(u32, u32)> {
        MOCK.with(|m| m.borrow().writes.clone())
    }

    pub fn read32_inner(addr: u32) -> u32 {
        get_reg(addr)
    }

    pub fn write32_inner(addr: u32, val: u32) {
        MOCK.with(|m| {
            let mut m = m.borrow_mut();
            m.regs.insert(addr, val);
            m.writes.push((addr, val));
        });
    }
}

#[cfg(not(any(target_arch = "xtensa", target_os = "none")))]
pub use host_mock::{get_reg as mock_get_reg, reset as mock_reset, set_reg as mock_set_reg, writes as mock_writes};

#[cfg(not(any(target_arch = "xtensa", target_os = "none")))]
#[inline(always)]
/// # Safety
///
/// Host mock accessor: `addr` is an arbitrary mock-register key with no
/// hardware alignment or access constraints.
pub unsafe fn read32(addr: u32) -> u32 {
    host_mock::read32_inner(addr)
}

#[cfg(not(any(target_arch = "xtensa", target_os = "none")))]
#[inline(always)]
/// # Safety
///
/// Host mock accessor: `addr` is an arbitrary mock-register key with no
/// hardware alignment or access constraints.
pub unsafe fn write32(addr: u32, val: u32) {
    host_mock::write32_inner(addr, val);
}

#[inline(always)]
#[cfg_attr(target_arch = "xtensa", link_section = ".iram1.openmac")]
/// # Safety
///
/// Same address and access constraints as [`write32`]. The caller guarantees
/// that no other task or core performs a concurrent read-modify-write or plain
/// write to `addr`; otherwise a concurrent update can be lost. For registers
/// with multiple writers use [`rmw32_locked`], [`set_bits32_locked`] or
/// [`clear_bits32_locked`].
pub unsafe fn set_bits32(addr: u32, mask: u32) {
    write32(addr, read32(addr) | mask);
}

#[inline(always)]
#[cfg_attr(target_arch = "xtensa", link_section = ".iram1.openmac")]
/// # Safety
///
/// Same address and access constraints as [`write32`]. The caller guarantees
/// that no other task or core performs a concurrent read-modify-write or plain
/// write to `addr`; otherwise a concurrent update can be lost. For registers
/// with multiple writers use [`rmw32_locked`], [`set_bits32_locked`] or
/// [`clear_bits32_locked`].
pub unsafe fn clear_bits32(addr: u32, mask: u32) {
    write32(addr, read32(addr) & !mask);
}

#[inline(always)]
#[cfg_attr(target_arch = "xtensa", link_section = ".iram1.openmac")]
/// # Safety
///
/// Same address and access constraints as [`write32`]. The caller guarantees
/// that no other task or core performs a concurrent read-modify-write or plain
/// write to `addr`; otherwise a concurrent update can be lost. For registers
/// with multiple writers use [`rmw32_locked`], [`set_bits32_locked`] or
/// [`clear_bits32_locked`].
pub unsafe fn rmw32(addr: u32, clear_mask: u32, set_mask: u32) {
    write32(addr, (read32(addr) & !clear_mask) | set_mask);
}

/// Guards read-modify-write sequences on registers that more than one task or
/// core may write (for example the PHY frequency-memory control register
/// touched by the LO tuning path). The unlocked [`set_bits32`]/[`clear_bits32`]/
/// [`rmw32`] trio stays available — and IRAM-resident — for single-writer
/// registers on the hot path.
///
/// On device builds the lock is a FreeRTOS critical section (`Spinlock`); on
/// host builds it is a no-op because the mock register bank is thread-local.
static MMIO_RMW_LOCK: crate::rtos::Spinlock = crate::rtos::Spinlock::new();

/// Read-modify-write on `addr` under [`MMIO_RMW_LOCK`], so concurrent locked
/// updates from other tasks or cores cannot interleave between the read and
/// the write.
///
/// # Safety
///
/// Same address and access constraints as [`write32`]. Must not be called
/// from a context where taking a FreeRTOS critical section is unsafe (hard
/// fault handlers, panic handlers). On single-core builds this degrades to
/// the unlocked sequence plus interrupt exclusion.
pub unsafe fn rmw32_locked(addr: u32, clear_mask: u32, set_mask: u32) {
    MMIO_RMW_LOCK.enter();
    write32(addr, (read32(addr) & !clear_mask) | set_mask);
    MMIO_RMW_LOCK.exit();
}

/// Set bits in `addr` under [`MMIO_RMW_LOCK`]. See [`rmw32_locked`] for the
/// safety contract.
///
/// # Safety
///
/// Same address and access constraints as [`write32`]. Must not be called
/// from a context where taking a FreeRTOS critical section is unsafe.
pub unsafe fn set_bits32_locked(addr: u32, mask: u32) {
    MMIO_RMW_LOCK.enter();
    write32(addr, read32(addr) | mask);
    MMIO_RMW_LOCK.exit();
}

/// Clear bits in `addr` under [`MMIO_RMW_LOCK`]. See [`rmw32_locked`] for the
/// safety contract.
///
/// # Safety
///
/// Same address and access constraints as [`write32`]. Must not be called
/// from a context where taking a FreeRTOS critical section is unsafe.
pub unsafe fn clear_bits32_locked(addr: u32, mask: u32) {
    MMIO_RMW_LOCK.enter();
    write32(addr, read32(addr) & !mask);
    MMIO_RMW_LOCK.exit();
}

/// Run `f` with [`MMIO_RMW_LOCK`] held for the whole closure.
///
/// Use this when a *sequence* of register accesses must be atomic against
/// other locked users — e.g. the PHY frequency-memory update writes an
/// address, reads data, writes new data and pulses a strobe: locking each
/// [`rmw32_locked`] call individually would still allow another core to
/// interleave *between* the steps. Inside the closure use the plain
/// (unlocked) [`read32`]/[`write32`]/[`rmw32`] helpers; the lock is already
/// held, and the `_locked` variants would re-enter the same spinlock.
///
/// On host builds the lock is a no-op (the mock register bank is thread-local).
pub fn with_mmio_rmw_lock<R>(f: impl FnOnce() -> R) -> R {
    MMIO_RMW_LOCK.enter();
    let out = f();
    MMIO_RMW_LOCK.exit();
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mock_mmio_roundtrip() {
        mock_reset();
        unsafe {
            write32(0x6003_3000, 0x1234_5678);
            set_bits32(0x6003_3000, 0x8000_0000);
            clear_bits32(0x6003_3000, 0x0000_0008);
            assert_eq!(read32(0x6003_3000), 0x9234_5670);
        }
        assert_eq!(mock_writes().len(), 3);
    }

    #[test]
    fn locked_rmw_matches_unlocked_semantics() {
        mock_reset();
        unsafe {
            write32(0x600c_101c, 0xABCD_0000);
            // (0xABCD_0000 & !0x0000_00F0) | 0x0000_0030 == 0xABCD_0030
            rmw32_locked(0x600c_101c, 0x0000_00F0, 0x0000_0030);
            assert_eq!(read32(0x600c_101c), 0xABCD_0030);

            set_bits32_locked(0x600c_101c, 0x0001_0000);
            assert_eq!(read32(0x600c_101c), 0xABCD_0030 | 0x0001_0000);

            clear_bits32_locked(0x600c_101c, 0x0000_0030);
            assert_eq!(read32(0x600c_101c), 0xABCD_0000 | 0x0001_0000);
        }
    }

    #[test]
    fn locked_rmw_records_single_read_modify_write() {
        mock_reset();
        unsafe {
            write32(0x6000_0100, 0x0000_0002);
            rmw32_locked(0x6000_0100, 0x0000_0002, 0x0000_0001);
            assert_eq!(read32(0x6000_0100), 0x0000_0001);
            let writes = mock_writes();
            // Exactly one write for the locked RMW (plus the initial setup write).
            assert_eq!(writes.len(), 2);
            assert_eq!(writes[1], (0x6000_0100, 0x0000_0001));
        }
    }
}
