//! Legacy BLE 1M `ADV_NONCONN_IND` advertiser over ESP32-S3 RW-BLE 5.0 hardware.

use core::ffi::c_char;
#[cfg(all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3))]
use core::ptr;
use core::sync::atomic::{AtomicBool, AtomicU8, Ordering};

#[cfg(all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3))]
use crate::em::{
    pack_adv_txph, txdesc_em_offset, TxDesc, CS_FORMAT_LDC_ADV, EM_ADV_DATA_OFFSET, EM_ET_COUNT,
};
#[cfg(all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3))]
use crate::hw::{bd_addr_ref, ble_read_time, ble_schedule_et, em_pools, S_ADV_EVENTS};
use crate::hw::{ble_hw_init, ble_hw_status, OpenmacBleStatus, S_ADV_ACTIVE};

pub const BLE_ADV_MAX_PAYLOAD: usize = 31;
pub const BLE_ADV_ACCESS_ADDRESS: u32 = 0x8e89_bed6;
pub const BLE_ADV_CRC_INIT: u32 = 0x0055_5555;
pub const BLE_PDU_ADV_NONCONN_IND: u8 = 0x02;

/// Build a standard BLE AD payload containing Flags (`0x01 = 0x06`) and Complete Local Name (`0x09`).
/// Truncates the name cleanly so the total payload never exceeds 31 bytes.
pub fn build_adv_ad_payload(name: &[u8], out: &mut [u8; BLE_ADV_MAX_PAYLOAD]) -> usize {
    // Flags AD structure: len=2, type=0x01 (Flags), val=0x06 (LE General Discoverable | BR/EDR Not Supported)
    out[0] = 0x02;
    out[1] = 0x01;
    out[2] = 0x06;

    let mut pos = 3;
    if !name.is_empty() {
        let max_name = BLE_ADV_MAX_PAYLOAD - pos - 2; // 26 bytes max
        let n = name.len().min(max_name);
        out[pos] = (n + 1) as u8;
        out[pos + 1] = 0x09; // Complete Local Name
        out[pos + 2..pos + 2 + n].copy_from_slice(&name[..n]);
        pos += 2 + n;
    }
    pos
}

static S_TASK_STARTED: AtomicBool = AtomicBool::new(false);
static S_ET_NEXT: AtomicU8 = AtomicU8::new(0);

#[cfg(all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3))]
extern "C" {
    fn xTaskCreatePinnedToCore(
        pxTaskCode: Option<unsafe extern "C" fn(*mut core::ffi::c_void)>,
        pcName: *const c_char,
        usStackDepth: u32,
        pvParameters: *mut core::ffi::c_void,
        uxPriority: u32,
        pxCreatedTask: *mut *mut core::ffi::c_void,
        xCoreID: i32,
    ) -> i32;
}

#[cfg(all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3))]
unsafe extern "C" fn ble_sched_task(_arg: *mut core::ffi::c_void) {
    use openmac_idf_sys::raw as idf;

    let delay_ticks: u32 = (50u32 * idf::configTICK_RATE_HZ / 1000).max(1); // 50 ms
    let mut tick: u32 = 0;
    loop {
        let scan_on = crate::scan::S_SCAN_ACTIVE.load(Ordering::Acquire);
        if scan_on {
            crate::scan::ble_scan_drain_rx();
        }

        let adv_on = S_ADV_ACTIVE.load(Ordering::Acquire);
        let pools = em_pools();
        if pools.is_allocated() && (adv_on || scan_on) {
            let (now_hs, _now_hus) = ble_read_time();

            if adv_on && (tick & 1) == 0 {
                // Reset TXDESC[0] TXDONE bit and CS[0] hopcntl before scheduling
                let tx = pools.txdesc_mut(0);
                let cur_ptr = ptr::read_volatile(&(*tx).txptr);
                ptr::write_volatile(&mut (*tx).txptr, cur_ptr & 0x7fff);

                let cs = &mut *pools.cs_mut(0);
                cs.set_hopcntl(0x8027);

                let target_hs = now_hs.wrapping_add(4) & crate::regs::SLOTCLK_MASK;
                let et_idx = S_ET_NEXT.fetch_add(1, Ordering::Relaxed) as usize % EM_ET_COUNT;

                // Schedule 8 half-slots (~2.5 ms) window, Coex PTI = 15
                ble_schedule_et(et_idx, 0, target_hs, 0, 8, 15);
                S_ADV_EVENTS.fetch_add(1, Ordering::Relaxed);
            }

            if scan_on && (tick & 1) == 1 {
                let target_hs = now_hs.wrapping_add(4) & crate::regs::SLOTCLK_MASK;
                let et_idx = S_ET_NEXT.fetch_add(1, Ordering::Relaxed) as usize % EM_ET_COUNT;
                crate::scan::ble_scan_schedule_window(et_idx, target_hs);
            }
        }

        tick = tick.wrapping_add(1);
        idf::vTaskDelay(delay_ticks);
    }
}

#[cfg(all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3))]
pub(crate) unsafe fn ensure_ble_task_started() -> i32 {
    if !S_TASK_STARTED.swap(true, Ordering::AcqRel) {
        let ok = xTaskCreatePinnedToCore(
            Some(ble_sched_task),
            c"openmac_ble".as_ptr(),
            4096,
            ptr::null_mut(),
            5,
            ptr::null_mut(),
            0,
        );
        if ok != openmac_idf_sys::rtos::PD_TRUE {
            S_TASK_STARTED.store(false, Ordering::Release);
            return -1;
        }
    }
    0
}

#[cfg(all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3))]
unsafe fn configure_adv_cs_and_txdesc(ad: &[u8]) {
    let pools = em_pools();
    let mac = *bd_addr_ref();

    // Copy AD payload into EM ADV_DATA buffer (0x1c00)
    for (i, &b) in ad.iter().enumerate() {
        ptr::write_volatile(pools.adv_buf.add(i), b);
    }

    // Configure TXDESC[0]
    let tx = pools.txdesc_mut(0);
    ptr::write_volatile(
        tx,
        TxDesc {
            txptr: 0,
            txphadv: pack_adv_txph(BLE_PDU_ADV_NONCONN_IND, false, ad.len() as u8),
            txdataptr: EM_ADV_DATA_OFFSET,
            aux0: 0,
            aux1: 0,
            aux2: 0,
            aux3: 0,
        },
    );

    // Configure CS[0] for Low Duty Cycle Non-Connectable Legacy Advertising on ch 37/38/39
    let cs = &mut *pools.cs_mut(0);
    cs.clear();
    // FORMAT = 4 (LDC ADV), PTI_EN = 1 (bit 10)
    cs.set_cntl(CS_FORMAT_LDC_ADV | (1 << 10));
    cs.set_adv_linkcntl(0, false);
    cs.set_thrcntl_ratecntl(0); // 1M PHY TX/RX
    cs.set_bdaddr(&mac);
    cs.set_syncword(BLE_ADV_ACCESS_ADDRESS);
    cs.set_crcinit(BLE_ADV_CRC_INIT);
    cs.set_filtpol_ralcntl(0);
    cs.set_hopcntl(0x8027); // FH_EN | ch 39 start
    cs.set_txrxcntl(0x09); // +9 dBm TX power index
    cs.set_rxwincntl(0);
    cs.set_txdescptr(txdesc_em_offset(0));
    cs.set_adv_legacy(true);
    cs.set_advchmap(0x07); // Channels 37, 38, 39
}

#[no_mangle]
pub unsafe extern "C" fn openmac_ble_init() -> i32 {
    ble_hw_init()
}

#[no_mangle]
pub unsafe extern "C" fn openmac_ble_adv_start(name: *const c_char) -> i32 {
    let err = ble_hw_init();
    if err != 0 {
        return err;
    }

    #[cfg(all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3))]
    {
        let name_bytes: &[u8] = if name.is_null() {
            b"OpenMAC-BLE"
        } else {
            let mut len = 0usize;
            while len < 26 && *name.add(len) != 0 {
                len += 1;
            }
            if len == 0 {
                b"OpenMAC-BLE"
            } else {
                core::slice::from_raw_parts(name as *const u8, len)
            }
        };

        let mut ad = [0u8; BLE_ADV_MAX_PAYLOAD];
        let ad_len = build_adv_ad_payload(name_bytes, &mut ad);
        configure_adv_cs_and_txdesc(&ad[..ad_len]);

        if ensure_ble_task_started() != 0 {
            return -1;
        }

        S_ADV_ACTIVE.store(true, Ordering::Release);
        0
    }

    #[cfg(not(all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3)))]
    {
        let _ = (name, &S_TASK_STARTED, &S_ET_NEXT);
        -1
    }
}

#[no_mangle]
pub extern "C" fn openmac_ble_adv_stop() {
    S_ADV_ACTIVE.store(false, Ordering::Release);
}

#[no_mangle]
pub unsafe extern "C" fn openmac_ble_get_status(out: *mut OpenmacBleStatus) {
    if !out.is_null() {
        *out = ble_hw_status();
    }
}
