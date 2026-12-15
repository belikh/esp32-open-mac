//! ESP32-S3 RW-BLE 5.0 hardware bring-up, clock sampling, ET scheduling, and IRAM ISR.

use core::cell::UnsafeCell;
#[cfg(all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3))]
use core::ffi::c_void;
use core::ptr;
#[cfg(all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3))]
use core::sync::atomic::AtomicPtr;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

#[cfg(all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3))]
use openmac_idf_sys::mmio::{clear_bits32, rmw32};
use openmac_idf_sys::mmio::{read32, set_bits32, write32};

#[cfg(all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3))]
use crate::em::EM_RXDESC_OFFSET;
use crate::em::{pack_et_entry, EmPools, EM_ET_COUNT};
use crate::regs::*;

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
}

static S_INITED: AtomicBool = AtomicBool::new(false);
static S_RWBLE_VER: AtomicU32 = AtomicU32::new(0);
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
        write32(ERRORTYPESTAT, 0xffff_ffff); // write-1-to-clear all error bits
        let err = read32(ERRORTYPESTAT);
        S_LAST_ERR_STAT.store(err, Ordering::Relaxed);
        S_LAST_FSM_ERR.store(read32(FSMERR_REG), Ordering::Relaxed);
        S_ERR_IRQ.fetch_add(1, Ordering::Relaxed);
    }
    if (stat & (INT_RX | INT_ENDEVT | INT_SKIPEVT)) != 0 {
        let h = S_BLE_TASK_HANDLE.load(Ordering::Relaxed);
        if !h.is_null() {
            let mut woken: i32 = 0;
            vTaskGenericNotifyGiveFromISR(h, 0, &mut woken);
            if woken != 0 {
                _frxt_setup_switch();
            }
        }
    }
}

/// Sample the RW-BLE hardware clock: returns `(half_slots_312_5us, half_us_0_to_624)`.
pub unsafe fn ble_read_time() -> (u32, u16) {
    set_bits32(SLOTCLK, SLOTCLK_SAMP_BIT);
    for _ in 0..1000 {
        if (read32(SLOTCLK) & SLOTCLK_SAMP_BIT) == 0 {
            break;
        }
    }
    let hs = read32(SLOTCLK) & SLOTCLK_MASK;
    let fine_raw = (read32(FINETIMECNT) & 0x03ff) as u16;
    let hus = FINETIMECNT_MAX_HUS.saturating_sub(fine_raw);
    (hs, hus)
}

/// Populate `ET[et_idx]` and kick `ACTSCHCNTL` to schedule a BLE hardware event.
pub unsafe fn ble_schedule_et(
    et_idx: usize,
    cs_idx: usize,
    target_hs: u32,
    target_hus: u16,
    dur_hs: u16,
    pti: u8,
) {
    let idx = et_idx % EM_ET_COUNT;
    let pools = em_pools();
    if !pools.is_allocated() {
        return;
    }
    let entry = pack_et_entry(cs_idx, target_hs, target_hus, dur_hs, pti);
    ptr::write_volatile(pools.et_mut(idx), entry);
    write32(ACTSCHCNTL, ACTSCHCNTL_START_ACT | (idx as u32));
}

/// Initialise the ESP32-S3 RW-BLE 5.0 controller hardware, EMI MMU, clean-room `btbb`,
/// hardware Coex PTI, and IRAM ISR. Idempotent and allocates zero DMA RAM until called.
pub unsafe fn ble_hw_init() -> i32 {
    if S_INITED.load(Ordering::Acquire) {
        return 0;
    }

    #[cfg(all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3))]
    {
        use openmac_idf_sys::raw as idf;

        // 1. Power domain, BT peripheral clock/reset, and PHY modem enable
        openmac_phy::init::esp_wifi_bt_power_domain_on();
        idf::periph_module_enable(idf::periph_module_t_PERIPH_BT_MODULE);
        idf::periph_module_reset(idf::periph_module_t_PERIPH_BT_MODULE);
        openmac_phy::init::esp_phy_enable(idf::esp_phy_modem_t_PHY_MODEM_BT as u32);

        // 2. Clean-room pure-Rust BT baseband & Wi-Fi/BLE Coex PTI init
        openmac_phy::btbb::bt_bb_v2_init_cmplx(1);
        openmac_phy::btbb::bt_bb_v2_recorrect();
        openmac_phy::btbb::bt_bb_corr_set();
        openmac_phy::btbb::coex_pti_v2();

        // 3. Read Bluetooth MAC address from eFuse
        let mac = bd_addr_ref();
        if idf::esp_read_mac(mac.as_mut_ptr(), idf::esp_mac_type_t_ESP_MAC_BT) != 0 {
            let _ = idf::esp_efuse_mac_get_default(mac.as_mut_ptr());
            mac[5] = mac[5].wrapping_add(2);
        }

        // 4. RW-BLE master soft reset
        clear_bits32(RWBLECNTL, RWBLECNTL_EN_BIT);
        set_bits32(RWBLECNTL, RWBLECNTL_MASTER_SOFT_RST_BIT);
        for _ in 0..10_000 {
            if (read32(RWBLECNTL) & RWBLECNTL_MASTER_SOFT_RST_BIT) == 0 {
                break;
            }
        }
        write32(INTCNTL0, 0);
        write32(INTACK0, 0xffff_ffff);

        let ver = read32(VERSION);
        S_RWBLE_VER.store(ver, Ordering::Release);

        // 5. Allocate DMA Exchange Memory & program EMI MMU + RF frequency table
        crate::em::em_init_hardware(em_pools());

        // 6. Program RW-BLE core & RF timing registers (matches r_lld_core_init + r_rf_rw_v9_le_init)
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

        // Seed hardware whitening / RPA PRNG
        let seed = (idf::esp_timer_get_time() as u32) ^ 0x5a5a_3c3c;
        write32(PRAND0, 0x8000_0000 | (seed & 0x003f_ffff));
        write32(PRAND1, 0x8000_0000 | (seed.rotate_left(11) & 0x003f_ffff));

        // 7. Install IRAM ISR for ETS_RWBLE_INTR_SOURCE
        if let Some(src) = openmac_idf_sys::RWBLE_INTR_SOURCE {
            let err = idf::esp_intr_alloc(
                src as i32,
                idf::ESP_INTR_FLAG_IRAM as i32,
                Some(rwble_isr),
                ptr::null_mut(),
                S_INTR_HANDLE.get(),
            );
            if err != 0 {
                return err;
            }
        }

        // 8. Clear pending IRQs, clear any stale BLE error, enable RX/TX/END/SKIP/ERROR IRQs, and enable RW-BLE core
        write32(INTACK0, 0xffff_ffff);
        write32(ERRORTYPESTAT, 0xffff_ffff);
        write32(
            INTCNTL0,
            INT_RX | INT_TX | INT_ENDEVT | INT_SKIPEVT | INT_ERROR,
        );
        set_bits32(RWBLECNTL, RWBLECNTL_EN_BIT);

        S_INITED.store(true, Ordering::Release);
        0
    }

    #[cfg(not(all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3)))]
    {
        -1
    }
}

pub fn ble_hw_status() -> OpenmacBleStatus {
    let mac = unsafe { *bd_addr_ref() };
    OpenmacBleStatus {
        inited: S_INITED.load(Ordering::Acquire),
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
    }
}
