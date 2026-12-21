//! Legacy BLE 1M `ADV_NONCONN_IND` and connectable `ADV_IND` + `SCAN_RSP`
//! advertiser plus unified BLE hardware scheduler over ESP32-S3 RW-BLE 5.0.

#[cfg(all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3))]
use core::cell::UnsafeCell;
use core::ffi::c_char;
#[cfg(all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3))]
use core::ptr;
use core::sync::atomic::{AtomicBool, AtomicU8, Ordering};

#[cfg(all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3))]
use openmac_idf_sys::rtos::Spinlock;

#[cfg(all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3))]
use crate::em::{
    pack_adv_txph, txdesc_em_offset, EmPools, TxDesc, BLE_PTI_ADV, CS_FORMAT_LDC_ADV,
    EM_ADV_DATA_OFFSET, EM_ET_COUNT, EM_SCAN_RSP_OFFSET,
};
#[cfg(all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3))]
use crate::hw::{
    bd_addr_ref, ble_get_tx_power, ble_notify_sched_task, ble_recover_fsm, ble_schedule_et,
    ble_try_read_time, em_pools, S_ADV_EVENTS, S_BLE_TASK_HANDLE, S_FSM_ERROR_PENDING,
    S_TX_POWER_DIRTY,
};
use crate::hw::{ble_hw_init, ble_hw_status, OpenmacBleStatus, S_ADV_ACTIVE};

pub const BLE_ADV_MAX_PAYLOAD: usize = 31;
pub const BLE_ADV_ACCESS_ADDRESS: u32 = 0x8e89_bed6;
pub const BLE_ADV_CRC_INIT: u32 = 0x0055_5555;
pub const BLE_PDU_ADV_IND: u8 = 0x00;
pub const BLE_PDU_ADV_NONCONN_IND: u8 = 0x02;
pub const BLE_PDU_SCAN_RSP: u8 = 0x04;

/// Nominal legacy advertising base interval in microseconds (50 ms).
pub const BLE_ADV_INTERVAL_BASE_US: u32 = 50_000;
/// Maximum pseudo-random `advDelay` per Bluetooth Core Spec Vol 6 Part B §4.4.2.2.1 (10 ms).
pub const BLE_ADV_DELAY_MAX_US: u32 = 10_000;

pub(crate) static S_ADV_CONNECTABLE: AtomicBool = AtomicBool::new(false);
#[cfg(all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3))]
pub(crate) static S_ADV_RECONFIG_PENDING: AtomicBool = AtomicBool::new(false);

/// Build a standard BLE AD payload containing Flags (`0x01 = 0x06`) and either
/// Complete Local Name (`0x09`) or Shortened Local Name (`0x08`) when truncated.
/// Guarantees the total payload never exceeds 31 bytes.
pub fn build_adv_ad_payload(name: &[u8], out: &mut [u8; BLE_ADV_MAX_PAYLOAD]) -> usize {
    // Flags AD structure: len=2, type=0x01 (Flags), val=0x06 (LE General Discoverable | BR/EDR Not Supported)
    out[0] = 0x02;
    out[1] = 0x01;
    out[2] = 0x06;

    let mut pos = 3;
    if !name.is_empty() {
        let max_name = BLE_ADV_MAX_PAYLOAD - pos - 2; // 26 bytes max
        let truncated = name.len() > max_name;
        let n = name.len().min(max_name);
        out[pos] = (n + 1) as u8;
        out[pos + 1] = if truncated { 0x08 } else { 0x09 };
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

/// Generate a pseudo-random `advDelay` in `0..=10_000` microseconds
/// (Bluetooth Core Spec Vol 6 Part B §4.4.2.2.1) using an xorshift32 PRNG.
#[inline]
pub fn next_adv_delay_us(state: &mut u32) -> u32 {
    let mut x = *state;
    if x == 0 {
        x = 0x6d2b_79f5;
    }
    x ^= x << 13;
    x ^= x >> 17;
    x ^= x << 5;
    *state = x;
    x % (BLE_ADV_DELAY_MAX_US + 1)
}

#[cfg(all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3))]
struct StagedAdvConfig {
    ad: [u8; BLE_ADV_MAX_PAYLOAD],
    ad_len: usize,
    connectable: bool,
}

#[cfg(all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3))]
impl StagedAdvConfig {
    const fn empty() -> Self {
        Self {
            ad: [0; BLE_ADV_MAX_PAYLOAD],
            ad_len: 0,
            connectable: false,
        }
    }
}

#[cfg(all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3))]
struct SyncStage(UnsafeCell<StagedAdvConfig>);
#[cfg(all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3))]
unsafe impl Sync for SyncStage {}

#[cfg(all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3))]
static S_ADV_CFG_LOCK: Spinlock = Spinlock::new();
#[cfg(all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3))]
static S_STAGED_ADV: SyncStage = SyncStage(UnsafeCell::new(StagedAdvConfig::empty()));

const TASK_STOPPED: u8 = 0;
const TASK_STARTING: u8 = 1;
const TASK_RUNNING: u8 = 2;

static S_TASK_STATE: AtomicU8 = AtomicU8::new(TASK_STOPPED);
static S_ET_NEXT: AtomicU8 = AtomicU8::new(0);

#[cfg(all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3))]
pub(crate) fn next_et_idx() -> usize {
    (S_ET_NEXT.fetch_add(1, Ordering::Relaxed) as usize) % EM_ET_COUNT
}

#[cfg(all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3))]
#[inline(always)]
unsafe fn et_is_finished(pools: &EmPools, et_idx: usize) -> bool {
    let extab0 = ptr::read_volatile(&(*pools.et_mut(et_idx % EM_ET_COUNT)).extab0);
    ((extab0 >> 3) & 0x07) >= 3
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
    fn xTaskGetCurrentTaskHandle() -> *mut core::ffi::c_void;
}

#[cfg(all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3))]
unsafe extern "C" fn ble_sched_task(_arg: *mut core::ffi::c_void) {
    use openmac_idf_sys::raw as idf;

    // Publish our own handle immediately on entry so callers/ISRs cannot race startup.
    let self_handle = xTaskGetCurrentTaskHandle();
    if !self_handle.is_null() {
        S_BLE_TASK_HANDLE.store(self_handle, Ordering::Release);
    }

    const MAX_FSM_RECOVERIES: u32 = 8;

    let conn_wait_ticks: u32 = (5u32 * idf::configTICK_RATE_HZ / 1000).max(1);
    let idle_wait_ticks: u32 = (10u32 * idf::configTICK_RATE_HZ / 1000).max(1);
    let mut tick: u32 = 0;
    let mut last_sched_us: i64 = 0;
    let mut adv_rng: u32 = (idf::esp_timer_get_time() as u32) ^ 0xa5a5_5a5a;
    let mut adv_period_us: i64 = (BLE_ADV_INTERVAL_BASE_US + next_adv_delay_us(&mut adv_rng)) as i64;
    let mut last_adv_et: Option<usize> = None;
    let mut last_scan_et: Option<usize> = None;
    let mut fsm_recoveries: u32 = 0;

    loop {
        if S_FSM_ERROR_PENDING.swap(false, Ordering::AcqRel) {
            if fsm_recoveries < MAX_FSM_RECOVERIES {
                fsm_recoveries = fsm_recoveries.saturating_add(1);
                crate::conn::conn_force_teardown_on_error();
                crate::conn::reset_rx_ring_cursor();
                if ble_recover_fsm() {
                    last_adv_et = None;
                    last_scan_et = None;
                    if S_ADV_ACTIVE.load(Ordering::Acquire) {
                        S_ADV_RECONFIG_PENDING.store(true, Ordering::Release);
                    }
                    if crate::scan::S_SCAN_ACTIVE.load(Ordering::Acquire) {
                        crate::scan::S_SCAN_RECONFIG_PENDING.store(true, Ordering::Release);
                    }
                }
            }
        }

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
            // Apply staged CS[0]/TXDESC[0..1] configuration cleanly between ADV events.
            if adv_on && last_adv_et.map_or(true, |idx| et_is_finished(pools, idx)) {
                if S_ADV_RECONFIG_PENDING.swap(false, Ordering::AcqRel) {
                    let (ad, ad_len, connectable) = {
                        S_ADV_CFG_LOCK.enter();
                        let st = &*S_STAGED_ADV.0.get();
                        let copy = (st.ad, st.ad_len, st.connectable);
                        S_ADV_CFG_LOCK.exit();
                        copy
                    };
                    if ad_len > 0 {
                        configure_adv_cs_and_txdesc(&ad[..ad_len], connectable);
                    }
                    S_TX_POWER_DIRTY.store(false, Ordering::Release);
                } else if S_TX_POWER_DIRTY.swap(false, Ordering::AcqRel) {
                    let cs = &mut *pools.cs_mut(0);
                    cs.set_txrxcntl(ble_get_tx_power() as u16);
                }
            }

            let now_us = idf::esp_timer_get_time();
            let do_adv = adv_on && (!scan_on || (tick & 1) == 0);
            let min_period = if do_adv {
                adv_period_us
            } else {
                BLE_ADV_INTERVAL_BASE_US as i64
            };

            if now_us.wrapping_sub(last_sched_us) >= min_period {
                if let Some((now_hs, _now_hus)) = ble_try_read_time() {
                    if do_adv {
                        if last_adv_et.map_or(true, |idx| et_is_finished(pools, idx)) {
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
                            ble_schedule_et(et_idx, 0, target_hs, 0, dur_hs, BLE_PTI_ADV);
                            last_adv_et = Some(et_idx);
                            S_ADV_EVENTS.fetch_add(1, Ordering::Relaxed);

                            adv_period_us =
                                (BLE_ADV_INTERVAL_BASE_US + next_adv_delay_us(&mut adv_rng)) as i64;
                            tick = tick.wrapping_add(1);
                            last_sched_us = now_us;
                        }
                    } else if scan_on {
                        if last_scan_et.map_or(true, |idx| et_is_finished(pools, idx)) {
                            let target_hs = now_hs.wrapping_add(4) & crate::regs::SLOTCLK_MASK;
                            let et_idx = next_et_idx();
                            crate::scan::ble_scan_schedule_window(et_idx, target_hs);
                            last_scan_et = Some(et_idx);
                            tick = tick.wrapping_add(1);
                            last_sched_us = now_us;
                        }
                    }
                }
            }
        }

        ulTaskGenericNotifyTake(0, 1, idle_wait_ticks);
    }
}

#[cfg(all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3))]
pub(crate) unsafe fn ensure_ble_task_started() -> i32 {
    loop {
        match S_TASK_STATE.compare_exchange(
            TASK_STOPPED,
            TASK_STARTING,
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) => {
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
                if ok != openmac_idf_sys::rtos::PD_TRUE || handle.is_null() {
                    S_TASK_STATE.store(TASK_STOPPED, Ordering::Release);
                    return -1;
                }
                S_BLE_TASK_HANDLE.store(handle, Ordering::Release);
                S_TASK_STATE.store(TASK_RUNNING, Ordering::Release);
                return 0;
            }
            Err(TASK_RUNNING) => return 0,
            Err(_) => {
                openmac_idf_sys::raw::vTaskDelay(1);
            }
        }
    }
}

#[cfg(all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3))]
unsafe fn configure_adv_cs_and_txdesc(ad: &[u8], connectable: bool) {
    let pools = em_pools();
    let mac = *bd_addr_ref();
    let tx_pwr = ble_get_tx_power() as u16;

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
    cs.set_txrxcntl(tx_pwr);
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
        while len < 64 && *name.add(len) != 0 {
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

    // Stage config for Core 0; never mutate live CS[0]/TXDESC[0..1] from Core 1.
    S_ADV_CFG_LOCK.enter();
    let staged = &mut *S_STAGED_ADV.0.get();
    staged.ad = ad;
    staged.ad_len = ad_len;
    staged.connectable = connectable;
    S_ADV_CFG_LOCK.exit();
    S_ADV_RECONFIG_PENDING.store(true, Ordering::Release);

    if ensure_ble_task_started() != 0 {
        return -1;
    }

    S_ADV_CONNECTABLE.store(connectable, Ordering::Release);
    S_ADV_ACTIVE.store(true, Ordering::Release);
    ble_notify_sched_task();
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
        let _ = (name, &S_TASK_STATE, &S_ET_NEXT, TASK_STARTING, TASK_RUNNING, ble_hw_init());
        -1
    }
}

#[no_mangle]
pub extern "C" fn openmac_ble_adv_stop() {
    S_ADV_ACTIVE.store(false, Ordering::Release);
    S_ADV_CONNECTABLE.store(false, Ordering::Release);
    crate::hw::ble_notify_sched_task();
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
    crate::conn::conn_request_disconnect();
    crate::hw::ble_notify_sched_task();
}

#[no_mangle]
pub unsafe extern "C" fn openmac_ble_get_status(out: *mut OpenmacBleStatus) {
    if !out.is_null() {
        *out = ble_hw_status();
    }
}
