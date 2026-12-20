//! Legacy BLE 1M `ADV_NONCONN_IND` and connectable `ADV_IND` + `SCAN_RSP`
//! advertiser plus unified BLE hardware scheduler over ESP32-S3 RW-BLE 5.0.

use core::ffi::c_char;
#[cfg(all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3))]
use core::ptr;
use core::sync::atomic::{AtomicBool, AtomicU8, Ordering};

#[cfg(all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3))]
use crate::em::{
    pack_adv_txph, txdesc_em_offset, TxDesc, CS_FORMAT_LDC_ADV, EM_ADV_DATA_OFFSET, EM_ET_COUNT,
    EM_SCAN_RSP_OFFSET,
};
#[cfg(all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3))]
use crate::hw::{
    bd_addr_ref, ble_read_time, ble_schedule_et, em_pools, S_ADV_EVENTS, S_BLE_TASK_HANDLE,
};
use crate::hw::{ble_hw_init, ble_hw_status, OpenmacBleStatus, S_ADV_ACTIVE};

pub const BLE_ADV_MAX_PAYLOAD: usize = 31;
pub const BLE_ADV_ACCESS_ADDRESS: u32 = 0x8e89_bed6;
pub const BLE_ADV_CRC_INIT: u32 = 0x0055_5555;
pub const BLE_PDU_ADV_IND: u8 = 0x00;
pub const BLE_PDU_ADV_NONCONN_IND: u8 = 0x02;
pub const BLE_PDU_SCAN_RSP: u8 = 0x04;

pub(crate) static S_ADV_CONNECTABLE: AtomicBool = AtomicBool::new(false);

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

/// Build a `SCAN_RSP` AD payload advertising the 128-bit OpenMAC GATT Service UUID (`0x07`).
pub fn build_scan_rsp_payload(out: &mut [u8; BLE_ADV_MAX_PAYLOAD]) -> usize {
    out[0] = 17; // 1 type byte + 16 UUID bytes
    out[1] = 0x07; // Complete List of 128-bit Service Class UUIDs
    out[2..18].copy_from_slice(&crate::gatt::OPENMAC_SVC_UUID);
    18
}

static S_TASK_STARTED: AtomicBool = AtomicBool::new(false);
static S_ET_NEXT: AtomicU8 = AtomicU8::new(0);

#[cfg(all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3))]
pub(crate) fn next_et_idx() -> usize {
    (S_ET_NEXT.fetch_add(1, Ordering::Relaxed) as usize) % EM_ET_COUNT
}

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
    fn ulTaskGenericNotifyTake(
        uxIndexToWaitOn: u32,
        xClearCountOnExit: i32,
        xTicksToWait: u32,
    ) -> u32;
}

#[cfg(all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3))]
unsafe extern "C" fn ble_sched_task(_arg: *mut core::ffi::c_void) {
    use openmac_idf_sys::raw as idf;

    let conn_wait_ticks: u32 = (5u32 * idf::configTICK_RATE_HZ / 1000).max(1);
    let idle_wait_ticks: u32 = (10u32 * idf::configTICK_RATE_HZ / 1000).max(1);
    let mut tick: u32 = 0;
    let mut last_sched_us: i64 = 0;

    loop {
        crate::conn::ble_drain_rx();

        if crate::conn::is_connected() {
            crate::conn::conn_tick();
            ulTaskGenericNotifyTake(0, 1, conn_wait_ticks);
            continue;
        }

        let adv_on = S_ADV_ACTIVE.load(Ordering::Acquire);
        let scan_on = crate::scan::S_SCAN_ACTIVE.load(Ordering::Acquire);
        let pools = em_pools();
        if pools.is_allocated() && (adv_on || scan_on) {
            let now_us = idf::esp_timer_get_time();
            if now_us.wrapping_sub(last_sched_us) >= 50_000 {
                let (now_hs, _now_hus) = ble_read_time();
                let do_adv = adv_on && (!scan_on || (tick & 1) == 0);

                if do_adv {
                    let connectable = S_ADV_CONNECTABLE.load(Ordering::Acquire);
                    let tx0 = pools.txdesc_mut(0);
                    ptr::write_volatile(
                        &mut (*tx0).txptr,
                        if connectable {
                            txdesc_em_offset(1) // TXDONE=0, chains to SCAN_RSP in TXDESC[1]
                        } else {
                            0 // TXDONE=0, single non-connectable descriptor
                        },
                    );
                    if connectable {
                        let tx1 = pools.txdesc_mut(1);
                        ptr::write_volatile(
                            &mut (*tx1).txptr,
                            txdesc_em_offset(0), // TXDONE=0, loops back to ADV_IND for remaining adv channels
                        );
                    }

                    let cs = &mut *pools.cs_mut(0);
                    cs.set_txdescptr(txdesc_em_offset(0));
                    cs.set_hopcntl(0x8027);

                    let target_hs = now_hs.wrapping_add(4) & crate::regs::SLOTCLK_MASK;
                    let et_idx = next_et_idx();
                    let dur_hs = if connectable { 16 } else { 8 };
                    ble_schedule_et(et_idx, 0, target_hs, 0, dur_hs, 15);
                    S_ADV_EVENTS.fetch_add(1, Ordering::Relaxed);
                } else if scan_on {
                    let target_hs = now_hs.wrapping_add(4) & crate::regs::SLOTCLK_MASK;
                    let et_idx = next_et_idx();
                    crate::scan::ble_scan_schedule_window(et_idx, target_hs);
                }

                tick = tick.wrapping_add(1);
                last_sched_us = now_us;
            }
        }

        ulTaskGenericNotifyTake(0, 1, idle_wait_ticks);
    }
}

#[cfg(all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3))]
pub(crate) unsafe fn ensure_ble_task_started() -> i32 {
    if !S_TASK_STARTED.swap(true, Ordering::AcqRel) {
        let mut handle: *mut core::ffi::c_void = ptr::null_mut();
        let ok = xTaskCreatePinnedToCore(
            Some(ble_sched_task),
            c"openmac_ble".as_ptr(),
            // Compiled ble_sched_task chain is <1 KiB; 3584 B leaves >2.5 KiB margin
            // and fits cleanly alongside 8 MB Octal PSRAM + reserved SDR Bank 2.
            3584,
            ptr::null_mut(),
            23,
            &mut handle,
            0,
        );
        if ok != openmac_idf_sys::rtos::PD_TRUE {
            S_TASK_STARTED.store(false, Ordering::Release);
            return -1;
        }
        S_BLE_TASK_HANDLE.store(handle, Ordering::Release);
    }
    0
}

#[cfg(all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3))]
unsafe fn configure_adv_cs_and_txdesc(ad: &[u8], connectable: bool) {
    let pools = em_pools();
    let mac = *bd_addr_ref();

    // Copy AD payload into EM ADV_DATA buffer (0x1c00)
    for (i, &b) in ad.iter().enumerate() {
        ptr::write_volatile(pools.adv_buf.add(i), b);
    }

    let (pdu_type, tx0_next) = if connectable {
        let mut sr = [0u8; BLE_ADV_MAX_PAYLOAD];
        let sr_len = build_scan_rsp_payload(&mut sr);
        for (i, &b) in sr[..sr_len].iter().enumerate() {
            ptr::write_volatile(pools.scan_rsp_buf.add(i), b);
        }
        ptr::write_volatile(
            pools.txdesc_mut(1),
            TxDesc {
                txptr: txdesc_em_offset(0), // TXDONE=0, loops back to TXDESC[0]
                txphadv: pack_adv_txph(BLE_PDU_SCAN_RSP, false, sr_len as u8),
                txdataptr: EM_SCAN_RSP_OFFSET,
                aux0: 0,
                aux1: 0,
                aux2: 0,
                aux3: 0,
            },
        );
        (BLE_PDU_ADV_IND, txdesc_em_offset(1))
    } else {
        (BLE_PDU_ADV_NONCONN_IND, 0)
    };

    // Configure TXDESC[0] (bit 15 TXDONE = 0 so RW-BLE FSM transmits immediately)
    let tx = pools.txdesc_mut(0);
    ptr::write_volatile(
        tx,
        TxDesc {
            txptr: tx0_next,
            txphadv: pack_adv_txph(pdu_type, false, ad.len() as u8),
            txdataptr: EM_ADV_DATA_OFFSET,
            aux0: 0,
            aux1: 0,
            aux2: 0,
            aux3: 0,
        },
    );

    // Configure CS[0] for Low Duty Cycle Legacy Advertising on ch 37/38/39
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

#[cfg(all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3))]
unsafe fn start_adv_common(name: *const c_char, connectable: bool) -> i32 {
    let err = ble_hw_init();
    if err != 0 {
        return err;
    }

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

    if connectable {
        crate::gatt::gatt_set_device_name(name_bytes);
    }

    let mut ad = [0u8; BLE_ADV_MAX_PAYLOAD];
    let ad_len = build_adv_ad_payload(name_bytes, &mut ad);
    configure_adv_cs_and_txdesc(&ad[..ad_len], connectable);

    if ensure_ble_task_started() != 0 {
        return -1;
    }

    S_ADV_CONNECTABLE.store(connectable, Ordering::Release);
    S_ADV_ACTIVE.store(true, Ordering::Release);
    0
}

#[no_mangle]
pub unsafe extern "C" fn openmac_ble_init() -> i32 {
    ble_hw_init()
}

#[no_mangle]
pub unsafe extern "C" fn openmac_ble_adv_start(name: *const c_char) -> i32 {
    #[cfg(all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3))]
    {
        start_adv_common(name, false)
    }

    #[cfg(not(all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3)))]
    {
        let _ = (name, &S_TASK_STARTED, &S_ET_NEXT, ble_hw_init());
        -1
    }
}

#[no_mangle]
pub extern "C" fn openmac_ble_adv_stop() {
    S_ADV_ACTIVE.store(false, Ordering::Release);
    S_ADV_CONNECTABLE.store(false, Ordering::Release);
}

#[no_mangle]
pub unsafe extern "C" fn openmac_ble_gatt_start(name: *const c_char) -> i32 {
    #[cfg(all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3))]
    {
        start_adv_common(name, true)
    }

    #[cfg(not(all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3)))]
    {
        let _ = name;
        -1
    }
}

#[no_mangle]
pub extern "C" fn openmac_ble_gatt_stop() {
    S_ADV_ACTIVE.store(false, Ordering::Release);
    S_ADV_CONNECTABLE.store(false, Ordering::Release);
    crate::conn::conn_disconnect();
}

#[no_mangle]
pub unsafe extern "C" fn openmac_ble_get_status(out: *mut OpenmacBleStatus) {
    if !out.is_null() {
        *out = ble_hw_status();
    }
}
