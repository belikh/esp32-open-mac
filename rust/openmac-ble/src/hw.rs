//! ESP32-S3 RW-BLE 5.0 hardware bring-up, clock sampling, ET scheduling, and IRAM ISR.

use core::cell::UnsafeCell;
#[cfg(all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3))]
use core::ffi::c_void;
use core::ptr;
#[cfg(all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3))]
use core::sync::atomic::AtomicPtr;
use core::sync::atomic::{fence, AtomicBool, AtomicU32, AtomicU8, Ordering};

#[cfg(all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3))]
use openmac_idf_sys::mmio::{clear_bits32, rmw32};
use openmac_idf_sys::mmio::{read32, set_bits32, write32};

#[cfg(all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3))]
use crate::em::EM_RXDESC_OFFSET;
use crate::em::{pack_et_entry, EmPools, EM_CS_COUNT, EM_ET_COUNT};
use crate::regs::*;

const INIT_UNINIT: u8 = 0;
const INIT_IN_PROGRESS: u8 = 1;
const INIT_READY: u8 = 2;

/// Default RW-BLE TX power index (`9` => +3 dBm on ESP32-S3, within all regulatory limits).
pub const BLE_TX_POWER_DEFAULT_IDX: u8 = 9;
/// Maximum 4-bit RW-BLE TX power index (`15`).
pub const BLE_TX_POWER_MAX_IDX: u8 = 15;

struct SyncCell<T>(UnsafeCell<T>);
unsafe impl<T> Sync for SyncCell<T> {}
impl<T> SyncCell<T> {
    const fn new(v: T) -> Self {
        Self(UnsafeCell::new(v))
    }
    #[inline(always)]
    fn get(&self) -> *mut T {
        self.0.get()
    }
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct OpenmacBleStatus {
    pub inited: bool,
    pub adv_active: bool,
    pub scan_active: bool,
    pub rwble_version: u32,
    pub tx_irq: u32,
    pub rx_irq: u32,
    pub end_irq: u32,
    pub skip_irq: u32,
    pub err_irq: u32,
    pub last_err_stat: u32,
    pub last_fsm_err: u32,
    pub adv_events: u32,
    pub scan_pkts: u32,
    pub scan_devs: u32,
    pub bd_addr: [u8; 6],
    pub connectable: bool,
    pub connected: bool,
    pub conn_count: u32,
    pub conn_events: u32,
    pub conn_rx_pkts: u32,
    pub conn_tx_pkts: u32,
    pub gatt_rx: u32,
    pub gatt_tx: u32,
    pub conn_tx_drops: u32,
}

static S_INIT_STATE: AtomicU8 = AtomicU8::new(INIT_UNINIT);
static S_RWBLE_VER: AtomicU32 = AtomicU32::new(0);
static S_TX_POWER_IDX: AtomicU8 = AtomicU8::new(BLE_TX_POWER_DEFAULT_IDX);
pub(crate) static S_TX_POWER_DIRTY: AtomicBool = AtomicBool::new(false);
#[cfg(all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3))]
pub(crate) static S_FSM_ERROR_PENDING: AtomicBool = AtomicBool::new(false);
pub(crate) static S_CLK_TIMEOUTS: AtomicU32 = AtomicU32::new(0);
pub(crate) static S_TX_IRQ: AtomicU32 = AtomicU32::new(0);
pub(crate) static S_RX_IRQ: AtomicU32 = AtomicU32::new(0);
pub(crate) static S_END_IRQ: AtomicU32 = AtomicU32::new(0);
pub(crate) static S_SKIP_IRQ: AtomicU32 = AtomicU32::new(0);
pub(crate) static S_ERR_IRQ: AtomicU32 = AtomicU32::new(0);
pub(crate) static S_LAST_ERR_STAT: AtomicU32 = AtomicU32::new(0);
pub(crate) static S_LAST_FSM_ERR: AtomicU32 = AtomicU32::new(0);
pub(crate) static S_ADV_EVENTS: AtomicU32 = AtomicU32::new(0);
pub(crate) static S_ADV_ACTIVE: AtomicBool = AtomicBool::new(false);

static S_EM_POOLS: SyncCell<EmPools> = SyncCell::new(EmPools::empty());
static S_BD_ADDR: SyncCell<[u8; 6]> = SyncCell::new([0; 6]);
#[cfg(all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3))]
static S_INTR_HANDLE: SyncCell<openmac_idf_sys::raw::intr_handle_t> =
    SyncCell::new(ptr::null_mut());
#[cfg(all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3))]
pub(crate) static S_BLE_TASK_HANDLE: AtomicPtr<c_void> = AtomicPtr::new(ptr::null_mut());

#[cfg(all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3))]
extern "C" {
    fn vTaskGenericNotifyGiveFromISR(
        xTaskToNotify: *mut c_void,
        uxIndexToNotify: u32,
        pxHigherPriorityTaskWoken: *mut i32,
    );
    fn _frxt_setup_switch();
}

#[inline(always)]
pub(crate) unsafe fn em_pools() -> &'static mut EmPools {
    &mut *S_EM_POOLS.get()
}

#[inline(always)]
pub(crate) unsafe fn bd_addr_ref() -> &'static mut [u8; 6] {
    &mut *S_BD_ADDR.get()
}

/// Clamp a BLE TX power index to `0..=15` and ensure the corresponding ESP32-S3
/// output level (`-24 + 3 * idx` dBm) does not exceed `max_phy_dbm`.
pub const fn clamp_ble_tx_power_idx(level_idx: u8, max_phy_dbm: i64) -> u8 {
    let capped_hw = if level_idx > BLE_TX_POWER_MAX_IDX {
        BLE_TX_POWER_MAX_IDX
    } else {
        level_idx
    };
    let max_from_phy = if max_phy_dbm <= -24 {
        0u8
    } else {
        let idx = (max_phy_dbm + 24) / 3;
        if idx > BLE_TX_POWER_MAX_IDX as i64 {
            BLE_TX_POWER_MAX_IDX
        } else {
            idx as u8
        }
    };
    if capped_hw > max_from_phy {
        max_from_phy
    } else {
        capped_hw
    }
}

/// Set the desired BLE TX power index (`0..=15`, bounded by `CONFIG_ESP_PHY_MAX_TX_POWER`).
///
/// The power index is staged atomically and applied cleanly to `CS[0]` and `CS[2]`
/// between hardware events by `ble_sched_task` on Core 0. Returns the clamped index.
pub fn ble_set_tx_power(level_idx: u8) -> u8 {
    let clamped = clamp_ble_tx_power_idx(
        level_idx,
        openmac_idf_sys::sdkconfig::CONFIG_ESP_PHY_MAX_TX_POWER,
    );
    S_TX_POWER_IDX.store(clamped, Ordering::Release);
    S_TX_POWER_DIRTY.store(true, Ordering::Release);
    ble_notify_sched_task();
    clamped
}

/// Return the currently configured BLE TX power index (`0..=15`).
#[inline(always)]
pub fn ble_get_tx_power() -> u8 {
    S_TX_POWER_IDX.load(Ordering::Acquire) & 0x0f
}

#[no_mangle]
pub extern "C" fn openmac_ble_set_tx_power(level_idx: u8) -> u8 {
    ble_set_tx_power(level_idx)
}

/// Wake the Core 0 BLE scheduler task from task context (no-op if not yet started or on host).
#[inline]
pub(crate) fn ble_notify_sched_task() {
    #[cfg(all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3))]
    unsafe {
        let h = S_BLE_TASK_HANDLE.load(Ordering::Acquire);
        if !h.is_null() {
            openmac_idf_sys::raw::xTaskGenericNotify(
                h as openmac_idf_sys::raw::TaskHandle_t,
                0,
                0,
                openmac_idf_sys::raw::eNotifyAction_eIncrement,
                ptr::null_mut(),
            );
        }
    }
}

#[cfg(all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3))]
#[link_section = ".iram1.openmac"]
unsafe extern "C" fn rwble_isr(_arg: *mut c_void) {
    let stat = read32(INTSTAT0);
    if stat == 0 {
        return;
    }
    write32(INTACK0, stat);

    if (stat & INT_TX) != 0 {
        S_TX_IRQ.fetch_add(1, Ordering::Relaxed);
    }
    if (stat & INT_RX) != 0 {
        S_RX_IRQ.fetch_add(1, Ordering::Relaxed);
    }
    if (stat & INT_ENDEVT) != 0 {
        S_END_IRQ.fetch_add(1, Ordering::Relaxed);
    }
    if (stat & INT_SKIPEVT) != 0 {
        S_SKIP_IRQ.fetch_add(1, Ordering::Relaxed);
    }
    if (stat & INT_ERROR) != 0 {
        let err = read32(ERRORTYPESTAT);
        S_LAST_ERR_STAT.store(err, Ordering::Relaxed);
        S_LAST_FSM_ERR.store(read32(FSMERR_REG), Ordering::Relaxed);
        S_ERR_IRQ.fetch_add(1, Ordering::Relaxed);
        S_FSM_ERROR_PENDING.store(true, Ordering::Release);
    }
    if (stat & (INT_RX | INT_ENDEVT | INT_SKIPEVT | INT_ERROR)) != 0 {
        let h = S_BLE_TASK_HANDLE.load(Ordering::Acquire);
        if !h.is_null() {
            let mut woken: i32 = 0;
            vTaskGenericNotifyGiveFromISR(h, 0, &mut woken);
            if woken != 0 {
                _frxt_setup_switch();
            }
        }
    }
}

/// Sample the RW-BLE hardware clock with timeout detection:
/// returns `Some((half_slots_312_5us, half_us_0_to_624))`, or `None` if not on ESP32-S3
/// or if `SLOTCLK_SAMP_BIT` failed to clear within the timeout window.
pub unsafe fn ble_try_read_time() -> Option<(u32, u16)> {
    if !openmac_idf_sys::IS_ESP32S3 {
        return None;
    }
    set_bits32(SLOTCLK, SLOTCLK_SAMP_BIT);
    let mut ready = false;
    for _ in 0..1000 {
        if (read32(SLOTCLK) & SLOTCLK_SAMP_BIT) == 0 {
            ready = true;
            break;
        }
    }
    if !ready {
        S_CLK_TIMEOUTS.fetch_add(1, Ordering::Relaxed);
        return None;
    }
    let hs = read32(SLOTCLK) & SLOTCLK_MASK;
    let fine_raw = (read32(FINETIMECNT) & 0x03ff) as u16;
    let hus = FINETIMECNT_MAX_HUS.saturating_sub(fine_raw);
    Some((hs, hus))
}

/// Sample the RW-BLE hardware clock: returns `(half_slots_312_5us, half_us_0_to_624)`.
pub unsafe fn ble_read_time() -> (u32, u16) {
    ble_try_read_time().unwrap_or((0, 0))
}

/// Populate `ET[et_idx]` and kick `ACTSCHCNTL` to schedule a BLE hardware event.
///
/// Emits a `Release` memory barrier after writing Exchange Memory descriptors
/// and before kicking `ACTSCHCNTL`.
pub unsafe fn ble_schedule_et(
    et_idx: usize,
    cs_idx: usize,
    target_hs: u32,
    target_hus: u16,
    dur_hs: u16,
    pti: u8,
) {
    if !openmac_idf_sys::IS_ESP32S3 || cs_idx >= EM_CS_COUNT {
        return;
    }
    let idx = et_idx % EM_ET_COUNT;
    let pools = em_pools();
    if !pools.is_allocated() {
        return;
    }
    let entry = pack_et_entry(cs_idx, target_hs, target_hus, dur_hs, pti);
    ptr::write_volatile(pools.et_mut(idx), entry);
    fence(Ordering::Release);
    write32(ACTSCHCNTL, ACTSCHCNTL_START_ACT | (idx as u32));
}

#[cfg(all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3))]
unsafe fn program_rwble_core_regs() {
    use openmac_idf_sys::raw as idf;

    clear_bits32(COEXCNTL, 1 << 12);
    write32(PRIO_ADVCHMAP, 0x8080_8080);
    // RXWINSZDEF = 7 (14 us default), ADVERTFILT_EN + MD_DSB + SYNCERR; rf_rw_v9_le_init ORs 0x0f
    write32(RWBLECNTL, 0x0010_0607);
    rf_rw_v9_le_init();

    write32(MISC_1120, 0xffff_02d9);
    write32(WLCNTL0, 0x000c_0c00);
    write32(WLCNTL1, 0x0000_0c00);
    write32(WLCNTL2, 0x000c_0c00);
    write32(WLCNTL3, 0x0000_0c00);
    write32(RALCNTL0, 0x000a_0c60);
    write32(RALCNTL1, 0x0000_0c60);
    write32(MISC_1148, 16);
    rmw32(RXBUF_THRESH, 0x0000_01ff, 255);
    set_bits32(WLCOEX_CNTL, 0x0000_0003);
    write32(CURRENTRXDESCPTR, EM_RXDESC_OFFSET as u32);

    // Configure hardware Wi-Fi/BLE Coex PTI AFTER RW-BLE soft reset so reset cannot wipe it.
    openmac_phy::btbb::coex_pti_v2();

    // Seed hardware whitening / RPA PRNG
    let seed = (idf::esp_timer_get_time() as u32) ^ 0x5a5a_3c3c;
    write32(PRAND0, 0x8000_0000 | (seed & 0x003f_ffff));
    write32(PRAND1, 0x8000_0000 | (seed.rotate_left(11) & 0x003f_ffff));
}

#[cfg(all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3))]
unsafe fn rwble_soft_reset() -> bool {
    clear_bits32(RWBLECNTL, RWBLECNTL_EN_BIT);
    set_bits32(RWBLECNTL, RWBLECNTL_MASTER_SOFT_RST_BIT);
    for _ in 0..10_000 {
        if (read32(RWBLECNTL) & RWBLECNTL_MASTER_SOFT_RST_BIT) == 0 {
            return true;
        }
    }
    false
}

/// Recover the RW-BLE 5.0 FSM after an `INT_ERROR` without reallocating DMA memory.
/// Called exclusively from `ble_sched_task` on Core 0.
#[cfg(all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3))]
pub(crate) unsafe fn ble_recover_fsm() -> bool {
    if !openmac_idf_sys::IS_ESP32S3 || S_INIT_STATE.load(Ordering::Acquire) != INIT_READY {
        return false;
    }
    write32(INTCNTL0, 0);
    write32(INTACK0, 0xffff_ffff);
    if !rwble_soft_reset() {
        return false;
    }
    crate::em::em_reset_rings(em_pools());
    program_rwble_core_regs();
    write32(INTACK0, 0xffff_ffff);
    write32(
        INTCNTL0,
        INT_RX | INT_TX | INT_ENDEVT | INT_SKIPEVT | INT_ERROR,
    );
    set_bits32(RWBLECNTL, RWBLECNTL_EN_BIT);
    true
}

/// Initialise the ESP32-S3 RW-BLE 5.0 controller hardware, EMI MMU, clean-room `btbb`,
/// hardware Coex PTI, and IRAM ISR. Idempotent and allocates zero DMA RAM until called.
pub unsafe fn ble_hw_init() -> i32 {
    if !openmac_idf_sys::IS_ESP32S3 || !openmac_idf_sys::sdkconfig::CONFIG_OPENMAC_BLE_ENABLE {
        return -1;
    }

    match S_INIT_STATE.compare_exchange(
        INIT_UNINIT,
        INIT_IN_PROGRESS,
        Ordering::AcqRel,
        Ordering::Acquire,
    ) {
        Ok(_) => {}
        Err(INIT_READY) => return 0,
        Err(_) => return -2,
    }

    #[cfg(all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3))]
    {
        use openmac_idf_sys::raw as idf;

        // Ensure default TX power obeys CONFIG_ESP_PHY_MAX_TX_POWER
        let clamped_def = clamp_ble_tx_power_idx(
            S_TX_POWER_IDX.load(Ordering::Acquire),
            openmac_idf_sys::sdkconfig::CONFIG_ESP_PHY_MAX_TX_POWER,
        );
        S_TX_POWER_IDX.store(clamped_def, Ordering::Release);

        // 1. Power domain, BT peripheral clock/reset, and PHY modem enable
        openmac_phy::init::esp_wifi_bt_power_domain_on();
        idf::periph_module_enable(idf::periph_module_t_PERIPH_BT_MODULE);
        idf::periph_module_reset(idf::periph_module_t_PERIPH_BT_MODULE);
        openmac_phy::init::esp_phy_enable(idf::esp_phy_modem_t_PHY_MODEM_BT as u32);

        // 2. Clean-room pure-Rust BT baseband init (coex_pti_v2 runs AFTER RW-BLE soft reset)
        openmac_phy::btbb::bt_bb_v2_init_cmplx(1);
        openmac_phy::btbb::bt_bb_v2_recorrect();
        openmac_phy::btbb::bt_bb_corr_set();

        // 3. Read Bluetooth MAC address from eFuse
        let mac = bd_addr_ref();
        if idf::esp_read_mac(mac.as_mut_ptr(), idf::esp_mac_type_t_ESP_MAC_BT) != 0 {
            let _ = idf::esp_efuse_mac_get_default(mac.as_mut_ptr());
            mac[5] = mac[5].wrapping_add(2);
        }

        // 4. RW-BLE master soft reset + hardware version check
        if !rwble_soft_reset() {
            S_INIT_STATE.store(INIT_UNINIT, Ordering::Release);
            return -3;
        }
        write32(INTCNTL0, 0);
        write32(INTACK0, 0xffff_ffff);

        let ver = read32(VERSION);
        S_RWBLE_VER.store(ver, Ordering::Release);
        if ver != EXPECTED_VERSION_S3 {
            S_INIT_STATE.store(INIT_UNINIT, Ordering::Release);
            return -4;
        }

        // 5. Allocate DMA Exchange Memory & program EMI MMU + RF frequency table
        if let Err(err) = crate::em::em_init_hardware(em_pools()) {
            S_INIT_STATE.store(INIT_UNINIT, Ordering::Release);
            return err;
        }

        // 6. Program RW-BLE core, RF timing registers, and Coex PTI (post-reset)
        program_rwble_core_regs();

        // 7. Install IRAM ISR for ETS_RWBLE_INTR_SOURCE
        if let Some(src) = openmac_idf_sys::RWBLE_INTR_SOURCE {
            if (*S_INTR_HANDLE.get()).is_null() {
                let err = idf::esp_intr_alloc(
                    src as i32,
                    idf::ESP_INTR_FLAG_IRAM as i32,
                    Some(rwble_isr),
                    ptr::null_mut(),
                    S_INTR_HANDLE.get(),
                );
                if err != 0 {
                    S_INIT_STATE.store(INIT_UNINIT, Ordering::Release);
                    return err;
                }
            }
        }

        // 8. Clear pending IRQs, enable RX/TX/END/SKIP/ERROR IRQs, and enable RW-BLE core
        write32(INTACK0, 0xffff_ffff);
        write32(
            INTCNTL0,
            INT_RX | INT_TX | INT_ENDEVT | INT_SKIPEVT | INT_ERROR,
        );
        set_bits32(RWBLECNTL, RWBLECNTL_EN_BIT);

        S_INIT_STATE.store(INIT_READY, Ordering::Release);
        0
    }

    #[cfg(not(all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3)))]
    {
        S_INIT_STATE.store(INIT_UNINIT, Ordering::Release);
        -1
    }
}

pub fn ble_hw_status() -> OpenmacBleStatus {
    let mac = unsafe { *bd_addr_ref() };
    OpenmacBleStatus {
        inited: S_INIT_STATE.load(Ordering::Acquire) == INIT_READY,
        adv_active: S_ADV_ACTIVE.load(Ordering::Acquire),
        scan_active: crate::scan::S_SCAN_ACTIVE.load(Ordering::Acquire),
        rwble_version: S_RWBLE_VER.load(Ordering::Acquire),
        tx_irq: S_TX_IRQ.load(Ordering::Relaxed),
        rx_irq: S_RX_IRQ.load(Ordering::Relaxed),
        end_irq: S_END_IRQ.load(Ordering::Relaxed),
        skip_irq: S_SKIP_IRQ.load(Ordering::Relaxed),
        err_irq: S_ERR_IRQ.load(Ordering::Relaxed),
        last_err_stat: S_LAST_ERR_STAT.load(Ordering::Relaxed),
        last_fsm_err: S_LAST_FSM_ERR.load(Ordering::Relaxed),
        adv_events: S_ADV_EVENTS.load(Ordering::Relaxed),
        scan_pkts: crate::scan::S_SCAN_PKTS.load(Ordering::Relaxed),
        scan_devs: crate::scan::scan_device_count(),
        bd_addr: mac,
        connectable: crate::adv::S_ADV_CONNECTABLE.load(Ordering::Acquire),
        connected: crate::conn::S_CONNECTED.load(Ordering::Acquire),
        conn_count: crate::conn::S_CONN_COUNT.load(Ordering::Relaxed),
        conn_events: crate::conn::S_CONN_EVENTS.load(Ordering::Relaxed),
        conn_rx_pkts: crate::conn::S_CONN_RX_PKTS.load(Ordering::Relaxed),
        conn_tx_pkts: crate::conn::S_CONN_TX_PKTS.load(Ordering::Relaxed),
        gatt_rx: crate::gatt::S_GATT_RX.load(Ordering::Relaxed),
        gatt_tx: crate::gatt::S_GATT_TX.load(Ordering::Relaxed),
        conn_tx_drops: crate::conn::S_CONN_TX_DROPS.load(Ordering::Relaxed),
    }
}
