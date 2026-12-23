//! Passive legacy 1M BLE scanner over ESP32-S3 RW-BLE 5.0 `CS_FORMAT_PASSIVE_SCAN`
//! and the Exchange Memory `RXDESC` DMA ring.

use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicBool, AtomicPtr, AtomicU32, AtomicU8, Ordering};

use openmac_idf_sys::rtos::Spinlock;

#[cfg(all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3))]
use crate::adv::{ensure_ble_task_started, BLE_ADV_ACCESS_ADDRESS, BLE_ADV_CRC_INIT};
#[cfg(all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3))]
use crate::em::{BLE_PTI_SCAN, CS_CNTL_RXBCN, CS_FORMAT_PASSIVE_SCAN};
#[cfg(all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3))]
use crate::hw::{bd_addr_ref, ble_schedule_et, em_pools};
use crate::hw::{ble_hw_init, ble_notify_sched_task};

pub const MAX_SCAN_DEVICES: usize = 16;
pub const MAX_SCAN_NAME_LEN: usize = 28;
pub const BLE_SCAN_WIN_HS: u16 = 48; // 48 * 312.5 us = 15 ms scan window

#[repr(C)]
#[derive(Clone, Copy)]
pub struct BleScanEntry {
    pub addr: [u8; 6],
    pub addr_random: bool,
    pub pdu_type: u8,
    pub rssi: i8,
    pub channel: u8,
    pub count: u32,
    pub name_len: u8,
    pub name: [u8; MAX_SCAN_NAME_LEN],
}

impl Default for BleScanEntry {
    fn default() -> Self {
        Self {
            addr: [0; 6],
            addr_random: false,
            pdu_type: 0,
            rssi: -127,
            channel: 0,
            count: 0,
            name_len: 0,
            name: [0; MAX_SCAN_NAME_LEN],
        }
    }
}

/// Extract Complete Local Name (`0x09`) or Shortened Local Name (`0x08`) from BLE AD structures.
pub fn parse_ad_name(ad: &[u8], out: &mut [u8; MAX_SCAN_NAME_LEN]) -> usize {
    let mut pos = 0usize;
    let mut best_len = 0usize;
    while pos < ad.len() {
        let len = ad[pos] as usize;
        if len == 0 || pos + 1 + len > ad.len() {
            break;
        }
        let ad_type = ad[pos + 1];
        if ad_type == 0x09 || (ad_type == 0x08 && best_len == 0) {
            let val = &ad[pos + 2..pos + 1 + len];
            let n = val.len().min(MAX_SCAN_NAME_LEN);
            out[..n].copy_from_slice(&val[..n]);
            best_len = n;
            if ad_type == 0x09 {
                break;
            }
        }
        pos += 1 + len;
    }
    best_len
}

/// Parse a received legacy advertising packet from RW-BLE `RXDESC` fields and payload buffer.
/// Returns `true` if the packet is a valid legacy advertising PDU (`0, 2, 4, 6`).
pub fn parse_legacy_adv_rx(
    rxphadv: u16,
    rxchass: u16,
    buf: &[u8],
    out: &mut BleScanEntry,
) -> bool {
    let pdu_type = (rxphadv & 0x000f) as u8;
    if !matches!(pdu_type, 0 | 2 | 4 | 6) {
        return false;
    }
    let payload_len = ((rxphadv >> 8) & 0x00ff) as usize;
    if payload_len < 6 || payload_len > 37 || payload_len > buf.len() {
        return false;
    }

    // Reverse on-air LSB-first AdvA into standard MSB-first display order.
    out.addr = [buf[5], buf[4], buf[3], buf[2], buf[1], buf[0]];
    out.addr_random = (rxphadv & (1 << 6)) != 0;
    out.pdu_type = pdu_type;
    out.rssi = (rxchass & 0x00ff) as u8 as i8;
    out.channel = ((rxchass >> 8) & 0x003f) as u8;
    out.count = 1;
    out.name = [0; MAX_SCAN_NAME_LEN];
    out.name_len = parse_ad_name(&buf[6..payload_len], &mut out.name) as u8;
    true
}

struct ScanTable {
    entries: [BleScanEntry; MAX_SCAN_DEVICES],
    len: usize,
}

impl ScanTable {
    const fn new() -> Self {
        Self {
            entries: [BleScanEntry {
                addr: [0; 6],
                addr_random: false,
                pdu_type: 0,
                rssi: -127,
                channel: 0,
                count: 0,
                name_len: 0,
                name: [0; MAX_SCAN_NAME_LEN],
            }; MAX_SCAN_DEVICES],
            len: 0,
        }
    }

    #[allow(dead_code)]
    fn clear(&mut self) {
        self.len = 0;
    }

    #[allow(dead_code)]
    fn upsert(&mut self, pkt: &BleScanEntry) {
        for i in 0..self.len {
            if self.entries[i].addr == pkt.addr && self.entries[i].addr_random == pkt.addr_random {
                let e = &mut self.entries[i];
                e.rssi = pkt.rssi;
                e.channel = pkt.channel;
                e.pdu_type = pkt.pdu_type;
                e.count = e.count.saturating_add(1);
                if pkt.name_len > 0 {
                    e.name = pkt.name;
                    e.name_len = pkt.name_len;
                }
                return;
            }
        }
        if self.len < MAX_SCAN_DEVICES {
            self.entries[self.len] = *pkt;
            self.len += 1;
        }
    }
}

struct SyncTable(UnsafeCell<ScanTable>);
unsafe impl Sync for SyncTable {}

static S_SCAN_LOCK: Spinlock = Spinlock::new();
static S_SCAN_TABLE: SyncTable = SyncTable(UnsafeCell::new(ScanTable::new()));
pub(crate) static S_SCAN_ACTIVE: AtomicBool = AtomicBool::new(false);
#[cfg(all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3))]
pub(crate) static S_SCAN_RECONFIG_PENDING: AtomicBool = AtomicBool::new(false);
pub(crate) static S_SCAN_PKTS: AtomicU32 = AtomicU32::new(0);
#[cfg(all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3))]
static S_SCAN_CH_IDX: AtomicU8 = AtomicU8::new(0);

#[cfg(not(all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3)))]
#[allow(dead_code)]
fn _keep_atomics_referenced() {
    let _ = AtomicU8::new(0);
}

pub(crate) fn scan_device_count() -> u32 {
    S_SCAN_LOCK.enter();
    let n = unsafe { (*S_SCAN_TABLE.0.get()).len as u32 };
    S_SCAN_LOCK.exit();
    n
}

#[cfg(all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3))]
unsafe fn configure_scan_cs(win_hs: u16) {
    let pools = em_pools();
    let cs = &mut *pools.cs_mut(1);
    cs.clear();
    // FORMAT = 8 (PASSIVE LEGACY SCAN) | RXBCN (bit 5) | PTI_EN (bit 10) = 0x0428
    cs.set_cntl(CS_FORMAT_PASSIVE_SCAN | CS_CNTL_RXBCN | (1 << 10));
    cs.set_adv_linkcntl(1, false);
    cs.set_thrcntl_ratecntl(0x1000); // RXTHR = 1 << 12, 1M PHY
    cs.set_bdaddr(bd_addr_ref());
    cs.set_syncword(BLE_ADV_ACCESS_ADDRESS);
    cs.set_crcinit(BLE_ADV_CRC_INIT);
    cs.set_filtpol_ralcntl(0); // Accept all advertisers
    cs.set_hopcntl(0x8025); // FH_EN | ch 37
    cs.set_txrxcntl(0);
    cs.set_rxwincntl(0x8000 | (win_hs & 0x3fff)); // Wide RX window in half-slots
    cs.set_maxrxtime(win_hs);
}

/// Optional C callback fired for every decoded legacy BLE advertisement RX.
pub type BleAdvRxHook = unsafe extern "C" fn(
    addr: *const u8,
    addr_random: bool,
    rssi_dbm: i8,
    channel: u8,
    ad_ptr: *const u8,
    ad_len: usize,
);

static S_ADV_RX_HOOK: AtomicPtr<()> = AtomicPtr::new(core::ptr::null_mut());

/// Register or clear the BLE advertisement RX hook used by ESPHome analytics.
///
/// # Safety
/// If `hook` is `Some`, it must remain valid for the lifetime of the firmware and be safe to call
/// from the Core 0 BLE scheduler task.
#[no_mangle]
pub unsafe extern "C" fn openmac_ble_register_adv_rx_hook(hook: Option<BleAdvRxHook>) {
    let ptr = match hook {
        Some(f) => f as *mut (),
        None => core::ptr::null_mut(),
    };
    S_ADV_RX_HOOK.store(ptr, Ordering::Release);
}

#[cfg(all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3))]
pub(crate) fn ingest_scan_rx(rxphadv: u16, rxchass: u16, raw: &[u8]) {
    let mut entry = BleScanEntry::default();
    if parse_legacy_adv_rx(rxphadv, rxchass, raw, &mut entry) {
        S_SCAN_LOCK.enter();
        unsafe { (*S_SCAN_TABLE.0.get()).upsert(&entry) };
        S_SCAN_LOCK.exit();
        S_SCAN_PKTS.fetch_add(1, Ordering::Relaxed);
        let hook_ptr = S_ADV_RX_HOOK.load(Ordering::Acquire);
        if !hook_ptr.is_null() {
            let ad = if raw.len() > 8 { &raw[8..] } else { &[] };
            let hook: BleAdvRxHook = unsafe { core::mem::transmute(hook_ptr) };
            unsafe {
                hook(
                    entry.addr.as_ptr(),
                    entry.addr_random,
                    entry.rssi,
                    entry.channel,
                    ad.as_ptr(),
                    ad.len(),
                );
            }
        }
    }
}

/// Schedule one passive scan window on `CS[1]` from `ble_sched_task` on Core 0.
/// Applies any staged `CS[1]` reconfiguration cleanly between scan events.
#[cfg(all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3))]
pub(crate) unsafe fn ble_scan_schedule_window(et_idx: usize, start_hs: u32) {
    const CH_HOP: [u16; 3] = [0x8025, 0x8026, 0x8027]; // ch 37, 38, 39
    let pools = em_pools();
    if !pools.is_allocated() {
        return;
    }
    if S_SCAN_RECONFIG_PENDING.swap(false, Ordering::AcqRel) {
        configure_scan_cs(BLE_SCAN_WIN_HS);
    }
    let ch_slot = (S_SCAN_CH_IDX.fetch_add(1, Ordering::Relaxed) as usize) % 3;
    let cs = &mut *pools.cs_mut(1);
    cs.set_hopcntl(CH_HOP[ch_slot]);
    ble_schedule_et(et_idx, 1, start_hs, 0, BLE_SCAN_WIN_HS, BLE_PTI_SCAN);
}

#[no_mangle]
pub unsafe extern "C" fn openmac_ble_scan_start() -> i32 {
    let err = ble_hw_init();
    if err != 0 {
        return err;
    }

    #[cfg(all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3))]
    {
        S_SCAN_LOCK.enter();
        (*S_SCAN_TABLE.0.get()).clear();
        S_SCAN_LOCK.exit();
        S_SCAN_PKTS.store(0, Ordering::Release);

        // Stage CS[1] setup for Core 0; never mutate live CS[1] from Core 1.
        S_SCAN_RECONFIG_PENDING.store(true, Ordering::Release);
        if ensure_ble_task_started() != 0 {
            return -1;
        }
        S_SCAN_ACTIVE.store(true, Ordering::Release);
        ble_notify_sched_task();
        0
    }

    #[cfg(not(all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3)))]
    {
        -1
    }
}

#[no_mangle]
pub extern "C" fn openmac_ble_scan_stop() {
    S_SCAN_ACTIVE.store(false, Ordering::Release);
    ble_notify_sched_task();
}

#[no_mangle]
pub unsafe extern "C" fn openmac_ble_scan_snapshot(out: *mut BleScanEntry, max: usize) -> usize {
    if out.is_null() || max == 0 {
        return 0;
    }
    S_SCAN_LOCK.enter();
    let tbl = &*S_SCAN_TABLE.0.get();
    let n = tbl.len.min(max);
    for i in 0..n {
        *out.add(i) = tbl.entries[i];
    }
    S_SCAN_LOCK.exit();
    n
}
