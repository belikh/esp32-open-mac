//! Pure-Rust replacement for `main/coex.c` (hardware PTI arbitration for ESP32-S3).
//!
//! # Safety contract (ported C API mirror)
//!
//! The `pub unsafe` entry points in this module mirror an ESP-IDF / legacy C
//! API one-for-one. The caller's contract is that C API's contract: initialised
//! PHY/COEX state, valid register and buffer arguments, and the correct chip
//! variant. Per-function `# Safety` sections are omitted by design; the
//! module-wide `clippy::missing_safety_doc` allow below records that decision.
//! Code adding Rust-side invariants beyond the C contract must document them
//! inline.
#![allow(clippy::missing_safety_doc)]

use crate::pti::*;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use openmac_idf_sys::mmio;
use openmac_idf_sys::sdkconfig;

const COEX_S3_PTI_CTRL_REG: u32 = 0x6003_5084;
const COEX_S3_RX_BCN_CLR_REG: u32 = 0x6003_5088;
const COEX_S3_RX_BCN_SUB_REG: u32 = 0x6003_5090;
const COEX_S3_DEFAULT_PTI_REG: u32 = 0x6003_5094;
const COEX_S3_RX_PTI_REG: u32 = 0x6003_32ac;

const COEX_S3_TX_CONFIG_BASE_ADDR: u32 = 0x6003_3d04;
const COEX_S3_TX_PLCP2_BASE_ADDR: u32 = 0x6003_42fc;
const COEX_S3_TX_SLOT_CNT: u32 = 4;

static COEX_STARTS: AtomicU32 = AtomicU32::new(0);
static COEX_WIFI_SLICES: AtomicU32 = AtomicU32::new(0);
static COEX_BT_SLICES: AtomicU32 = AtomicU32::new(0);
static COEX_TX_BOOSTS: AtomicU32 = AtomicU32::new(0);
static COEX_ACTIVE: AtomicBool = AtomicBool::new(false);
static COEX_INFLIGHT_BOOSTS: AtomicU32 = AtomicU32::new(0);

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct openmac_coex_stats_t {
    pub starts: u32,
    pub wifi_slices: u32,
    pub bt_slices: u32,
    pub tx_boosts: u32,
    pub active: bool,
}

#[no_mangle]
pub unsafe extern "C" fn openmac_hal_coex_pti_init() {
    mmio::set_bits32(COEX_S3_PTI_CTRL_REG, 0x2);
}

#[no_mangle]
pub unsafe extern "C" fn openmac_hal_set_rx_active_pti(pti: u8) {
    mmio::rmw32(COEX_S3_RX_PTI_REG, 0x0000_000f, (pti & 0x0f) as u32);
}

#[no_mangle]
pub unsafe extern "C" fn openmac_hal_set_rx_ack_pti(pti: u8) {
    mmio::rmw32(COEX_S3_RX_PTI_REG, 0x0000_00f0, ((pti & 0x0f) as u32) << 4);
}

#[no_mangle]
pub unsafe extern "C" fn openmac_hal_set_wifi_default_pti(pti: u8) {
    let reg = mmio::read32(COEX_S3_DEFAULT_PTI_REG);
    mmio::write32(COEX_S3_DEFAULT_PTI_REG, openmac_coex_pack_default_pti(reg, pti));
}

#[no_mangle]
pub unsafe extern "C" fn openmac_hal_set_rx_beacon_pti(pti: u8, sub: u8) {
    let reg = mmio::read32(COEX_S3_DEFAULT_PTI_REG);
    mmio::write32(COEX_S3_DEFAULT_PTI_REG, openmac_coex_pack_rx_beacon_pti(reg, pti));
    mmio::rmw32(COEX_S3_RX_BCN_SUB_REG, 0x0000_000f, (sub & 0x0f) as u32);
}

#[no_mangle]
pub unsafe extern "C" fn openmac_hal_clear_rx_beacon_pti() {
    mmio::set_bits32(COEX_S3_RX_BCN_CLR_REG, 0x1);
}

#[no_mangle]
pub unsafe extern "C" fn openmac_hal_set_tx_pti(
    slot: u32,
    pti_a: u8,
    pti_b: u8,
    pti_c: u8,
    pti_d: u8,
    pti_e: u8,
    dur_us: u16,
) {
    if slot >= COEX_S3_TX_SLOT_CNT {
        return;
    }
    let tx_cfg_addr = COEX_S3_TX_CONFIG_BASE_ADDR - 8 * slot;
    let plcp2_addr = COEX_S3_TX_PLCP2_BASE_ADDR - 76 * slot;
    let cfg = mmio::read32(tx_cfg_addr);
    let plcp2 = mmio::read32(plcp2_addr);
    mmio::write32(tx_cfg_addr, openmac_coex_pack_tx_config_pti(cfg, pti_a));
    mmio::write32(
        plcp2_addr,
        openmac_coex_pack_tx_plcp2_pti(plcp2, pti_b, pti_c, pti_d, pti_e, dur_us),
    );
}

#[inline(always)]
fn s3_pti_enabled() -> bool {
    openmac_idf_sys::IS_ESP32S3 && sdkconfig::CONFIG_OPENMAC_COEX_PTI_ENABLE
}

#[no_mangle]
pub unsafe extern "C" fn openmac_coex_hal_init() {
    if s3_pti_enabled() {
        openmac_hal_coex_pti_init();
        openmac_hal_set_rx_active_pti(0);
        openmac_hal_set_rx_ack_pti(OPENMAC_COEX_PTI_FALLBACK_RX_ACK);
        openmac_hal_set_wifi_default_pti(OPENMAC_COEX_PTI_FALLBACK_DEFAULT);
        COEX_ACTIVE.store(true, Ordering::Release);
        COEX_STARTS.fetch_add(1, Ordering::Relaxed);
    }
}

#[no_mangle]
pub unsafe extern "C" fn openmac_coex_init(_initial_channel: u8) {
    if s3_pti_enabled() && !COEX_ACTIVE.load(Ordering::Acquire) {
        openmac_coex_hal_init();
    }
}

#[no_mangle]
pub extern "C" fn openmac_coex_on_channel_change(_channel: u8) {}

#[no_mangle]
pub unsafe extern "C" fn openmac_coex_tx_prepare(
    slot: u32,
    frame: *const u8,
    len: usize,
    out_req_event: *mut u8,
) {
    if !out_req_event.is_null() {
        *out_req_event = 0;
    }
    let mut policy = openmac_coex_tx_policy_t {
        tx_class: openmac_coex_tx_class_t::OPENMAC_COEX_TX_DATA,
        pti_event: OPENMAC_COEX_EVT_WIFI_NORMAL,
        req_event: 0,
        fallback_pti: OPENMAC_COEX_PTI_FALLBACK_NORMAL,
        tx_dur_us: 0,
    };
    openmac_coex_classify_tx_frame(frame, len, &mut policy);

    let mut regs = openmac_coex_tx_pti_regs_t {
        pti_a: 0,
        pti_b: 0,
        pti_c: 0,
        pti_d: 0,
        pti_e: 0,
        dur_us: 0,
    };
    openmac_coex_compute_tx_pti(
        OPENMAC_COEX_PTI_FALLBACK_NORMAL,
        policy.fallback_pti,
        policy.tx_dur_us,
        &mut regs,
    );

    if !out_req_event.is_null() {
        *out_req_event = policy.req_event;
    }

    let boosted = policy.fallback_pti > OPENMAC_COEX_PTI_FALLBACK_NORMAL || policy.req_event != 0;
    if boosted {
        COEX_TX_BOOSTS.fetch_add(1, Ordering::Relaxed);
        if policy.req_event != 0 {
            COEX_INFLIGHT_BOOSTS.fetch_add(1, Ordering::Relaxed);
        }
    }

    if s3_pti_enabled() {
        openmac_hal_set_tx_pti(
            slot,
            regs.pti_a,
            regs.pti_b,
            regs.pti_c,
            regs.pti_d,
            regs.pti_e,
            regs.dur_us,
        );
    }
}

#[no_mangle]
pub extern "C" fn openmac_coex_tx_complete(req_event: u8) {
    if req_event != 0 {
        let mut cur = COEX_INFLIGHT_BOOSTS.load(Ordering::Acquire);
        while cur > 0 {
            match COEX_INFLIGHT_BOOSTS.compare_exchange_weak(
                cur,
                cur - 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => break,
                Err(next) => cur = next,
            }
        }
    }
}

#[no_mangle]
pub extern "C" fn openmac_coex_set_mesh_connected(_connected: bool) {}

#[no_mangle]
pub extern "C" fn openmac_coex_handle_start_event() {
    COEX_ACTIVE.store(true, Ordering::Release);
    COEX_STARTS.fetch_add(1, Ordering::Relaxed);
}

#[no_mangle]
pub extern "C" fn openmac_coex_handle_schm_event() {}

#[no_mangle]
pub extern "C" fn openmac_coex_handle_status_event(_connected: bool) {}

#[no_mangle]
pub extern "C" fn openmac_coex_handle_tbtt_event() {}

#[no_mangle]
pub extern "C" fn openmac_coex_watchdog_tick(_now_us: i64) {}

#[no_mangle]
pub unsafe extern "C" fn openmac_coex_get_stats(out: *mut openmac_coex_stats_t) {
    if !out.is_null() {
        *out = openmac_coex_stats_t {
            starts: COEX_STARTS.load(Ordering::Relaxed),
            wifi_slices: COEX_WIFI_SLICES.load(Ordering::Relaxed),
            bt_slices: COEX_BT_SLICES.load(Ordering::Relaxed),
            tx_boosts: COEX_TX_BOOSTS.load(Ordering::Relaxed),
            active: COEX_ACTIVE.load(Ordering::Acquire),
        };
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    static COEX_TEST_LOCK: Mutex<()> = Mutex::new(());

    fn reset_coex_state() {
        COEX_STARTS.store(0, Ordering::SeqCst);
        COEX_WIFI_SLICES.store(0, Ordering::SeqCst);
        COEX_BT_SLICES.store(0, Ordering::SeqCst);
        COEX_TX_BOOSTS.store(0, Ordering::SeqCst);
        COEX_ACTIVE.store(false, Ordering::SeqCst);
        COEX_INFLIGHT_BOOSTS.store(0, Ordering::SeqCst);
        mmio::mock_reset();
    }

    #[test]
    fn coex_stats_and_pti_lifecycle() {
        let _guard = COEX_TEST_LOCK.lock().unwrap();
        reset_coex_state();

        unsafe {
            let mut stats = openmac_coex_stats_t::default();
            openmac_coex_get_stats(&mut stats);
            assert!(!stats.active);
            assert_eq!(stats.starts, 0);
            assert_eq!(stats.tx_boosts, 0);

            openmac_coex_hal_init();
            openmac_coex_get_stats(&mut stats);
            assert_eq!(stats.active, s3_pti_enabled());
            assert_eq!(stats.starts, u32::from(s3_pti_enabled()));

            openmac_coex_handle_start_event();
            openmac_coex_get_stats(&mut stats);
            assert!(stats.active);
            assert_eq!(stats.starts, u32::from(s3_pti_enabled()) + 1);

            // Regular data frame does not increment tx_boosts or req_event.
            let data_frame = [0x08u8; 24];
            let mut req_evt = 0xffu8;
            openmac_coex_tx_prepare(1, data_frame.as_ptr(), data_frame.len(), &mut req_evt);
            assert_eq!(req_evt, 0);
            openmac_coex_get_stats(&mut stats);
            assert_eq!(stats.tx_boosts, 0);

            // Beacon frame boosts PTI (dur = 4000 us) and increments tx_boosts.
            let mut beacon = [0u8; 24];
            beacon[0] = 0x80;
            openmac_coex_tx_prepare(0, beacon.as_ptr(), beacon.len(), &mut req_evt);
            assert_eq!(req_evt, 0);
            openmac_coex_get_stats(&mut stats);
            assert_eq!(stats.tx_boosts, 1);

            // Critical management (Auth) sets req_event and increments tx_boosts and inflight count.
            let mut auth = [0u8; 24];
            auth[0] = 0xB0;
            openmac_coex_tx_prepare(0, auth.as_ptr(), auth.len(), &mut req_evt);
            assert_eq!(req_evt, OPENMAC_COEX_EVT_WIFI_CRITICAL_MGMT);
            assert_eq!(COEX_INFLIGHT_BOOSTS.load(Ordering::Acquire), 1);
            openmac_coex_get_stats(&mut stats);
            assert_eq!(stats.tx_boosts, 2);

            // Verify HAL TX PTI helper programs PLCP2 bits [31:4] while preserving [3:0].
            mmio::write32(COEX_S3_TX_PLCP2_BASE_ADDR, 0x0000_0001);
            openmac_hal_set_tx_pti(0, 10, 14, 14, 14, 14, 4000);
            let plcp2_0 = mmio::read32(COEX_S3_TX_PLCP2_BASE_ADDR);
            assert_eq!(plcp2_0 & 0x0f, 1);
            assert_ne!(plcp2_0 & 0xffff_fff0, 0);

            // Complete critical management TX decrements inflight boosts cleanly.
            openmac_coex_tx_complete(req_evt);
            assert_eq!(COEX_INFLIGHT_BOOSTS.load(Ordering::Acquire), 0);
            // Extra completion does not underflow.
            openmac_coex_tx_complete(req_evt);
            assert_eq!(COEX_INFLIGHT_BOOSTS.load(Ordering::Acquire), 0);
        }
    }
}
