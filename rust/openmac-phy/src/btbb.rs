//! Clean-room pure-Rust replacement for `libbtbb.a` (`bt_bb_v2.o`) and
//! `components/esp_phy/src/btbb_init.c` on ESP32-S3.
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

use core::sync::atomic::{AtomicU8, Ordering};
use openmac_idf_sys::mmio::{clear_bits32, read32, rmw32, set_bits32, write32};
use openmac_idf_sys::rtos::Spinlock;
use openmac_idf_sys::sdkconfig;

static BTBB_LOCK: Spinlock = Spinlock::new();
static BTBB_REF: AtomicU8 = AtomicU8::new(0);

#[inline(always)]
unsafe fn read_phy_param_2dc() -> u32 {
    #[cfg(openmac_target_esp32s3)]
    {
        let raw = &(*core::ptr::addr_of!(crate::esp32s3::init::phy_param)).raw;
        u32::from_le_bytes([raw[0x2dc], raw[0x2dd], raw[0x2de], raw[0x2df]])
    }
    #[cfg(not(openmac_target_esp32s3))]
    {
        0
    }
}

/// Configure ESP32-S3 hardware Wi-Fi / BLE coexistence PTI arbitration registers.
#[no_mangle]
#[cfg_attr(target_arch = "xtensa", link_section = ".iram1.openmac")]
pub unsafe extern "C" fn coex_pti_v2() {
    rmw32(0x6001_c080, 0x0000_00c0, 0);
    set_bits32(0x6003_1530, 0x0000_00f0);
    set_bits32(0x6003_1150, 0x0000_00f0);
    rmw32(0x6003_5084, !0xfff0_00ff, 0x0000_3c00);
    rmw32(0x6003_509c, 0xffff_0000, 0x0014_0000);
    rmw32(0x6003_5098, 0xffff_0000, 0x0640_0000);
    rmw32(0x6003_509c, 0x0000_ffff, 100);
    set_bits32(0x6003_5084, 0x0000_0001);
    rmw32(0x6003_5084, !0xf0ff_ffff, 0x0c00_0000);
    set_bits32(0x6003_1530, 0x0000_0001);
    set_bits32(0x6003_1150, 0x0000_0001);
    set_bits32(0x6003_1048, 0x0000_0100);
    set_bits32(0x6003_1048, 0x0000_00f0);
}

#[no_mangle]
pub unsafe extern "C" fn bt_bb_filter_sel() {
    set_bits32(0x6001_104c, 16);
}

#[no_mangle]
pub unsafe extern "C" fn bt_bb_v2_recorrect() {
    rmw32(0x6001_c080, !0x1fff_ffff, 0x4000_0000);
    rmw32(0x6001_1840, !0xffff_e3ff, 0x0000_0800);
    clear_bits32(0x6001_c084, 0x4000_0000);
    set_bits32(0x6001_1868, 0x0000_2000);
    set_bits32(0x6001_1868, 32);
    set_bits32(0x6001_1868, 0x0000_1000);
    rmw32(0x6001_1868, 0x0000_001f, 10);
    rmw32(0x6001_18b0, !0xffff_c1ff, 0x0000_1400);
    rmw32(0x6001_18b0, !0xffff_fe0f, 160);
}

#[no_mangle]
pub unsafe extern "C" fn bt_bb_corr_set() {
    rmw32(0x6001_1064, !0xfc0f_ffff, 0x0020_0000);
    rmw32(0x6001_1064, !0xfff0_3fff, 0x0000_8000);
    rmw32(0x6001_1064, !0xffff_c0ff, 0x0000_0700);
    rmw32(0x6001_1064, 0x0000_00fc, 4);

    rmw32(0x6001_1068, !0x03ff_ffff, 0x1000_0000);
    rmw32(0x6001_1068, !0xffff_f81f, 96);
    rmw32(0x6001_1068, !0xfc0f_ffff, 0x00d0_0000);
    rmw32(0x6001_1068, !0xfff0_0fff, 0x000a_1000);
    set_bits32(0x6001_1068, 0x0000_0800);
}

#[no_mangle]
pub unsafe extern "C" fn bt_bb_dpo_set() {
    rmw32(0x6001_1038, !0xffff_f87f, 0x0000_0280);
    rmw32(0x6001_1024, !0x87ff_ffff, 0x2800_0000);
    rmw32(0x6001_1020, !0xfffc_3fff, 0x0001_4000);
    rmw32(0x6001_1020, !0xffff_c3ff, 0x0000_1400);
    rmw32(0x6001_1020, 0x0000_003f, 6);
    clear_bits32(0x6001_1024, 2);
    rmw32(0x6001_1028, 0x0000_0030, 32);
}

#[no_mangle]
pub unsafe extern "C" fn bt_bb_restart_set() {
    rmw32(0x6001_c084, !0xffe0_7fff, 0x0018_8000);
    rmw32(0x6001_18ac, !0xfffc_0fff, 0x0003_1000);
    rmw32(0x6001_c084, !0xffff_81ff, 0x0000_1e00);
    rmw32(0x6001_18a4, 0x0000_003f, 15);
    clear_bits32(0x6001_c058, 0x0020_0000);
    clear_bits32(0x6001_1888, 0x1000_0000);
    rmw32(0x6001_c090, !0x03ff_ffff, 0xd800_0000);
    rmw32(0x6001_18ac, !0xffff_f03f, 0x0000_0d80);
    rmw32(0x6001_c090, !0xfc0f_ffff, 0x00a0_0000);
    rmw32(0x6001_18a4, !0xf81f_ffff, 0x0140_0000);
    rmw32(0x6001_c1a0, 0x0000_003f, 12);
    rmw32(0x6001_18a4, !0xffe0_7fff, 0x0005_0000);
    rmw32(0x6001_c1a0, !0xffff_f03f, 0x0000_0c40);
    rmw32(0x6001_18ac, 0x0000_003f, 49);
}

#[no_mangle]
pub unsafe extern "C" fn bt_bb_target_set() {
    rmw32(0x6001_c080, !0xfffe_00ff, 0x0001_d400);
    rmw32(0x6001_1898, 0x0000_01ff, 0x01d4);
    rmw32(0x6001_c144, 0x0000_01ff, 0x01d4);
    rmw32(0x6001_189c, 0x0000_01ff, 0x01d4);
    rmw32(0x6001_c0d0, 0x0000_01ff, 0x01d4);
    rmw32(0x6001_1840, !0xffc0_1fff, 0x003a_8000);
    rmw32(0x6001_c144, !0xfffc_01ff, 0x0003_a800);
    rmw32(0x6001_189c, !0xfffc_01ff, 0x0003_a800);
    rmw32(0x6001_c080, !0xff81_ffff, 0x0018_0000);
    rmw32(0x6001_1898, !0xffff_81ff, 0x0000_1800);
    rmw32(0x6001_c144, !0xff03_ffff, 0x0030_0000);
    rmw32(0x6001_189c, !0xff03_ffff, 0x0030_0000);
    rmw32(0x6001_c1a4, 0x0000_01ff, 0x01d4);
    rmw32(0x6001_1894, !0xff80_3fff, 0x0075_0000);
    rmw32(0x6001_c1a4, !0xfffc_01ff, 0x0003_a800);
    rmw32(0x6001_1894, !0x007f_ffff, 0xea00_0000);
}

#[no_mangle]
pub unsafe extern "C" fn bt_bb_detect_set() {
    rmw32(0x6001_c1a0, !0xffe1_ffff, 0x001a_0000);
    rmw32(0x6001_18ac, !0xff87_ffff, 0x0068_0000);
    rmw32(0x6001_c07c, !0xf0ff_ffff, 0x0300_0000);
    rmw32(0x6001_18a0, !0xf0ff_ffff, 0x0300_0000);
    rmw32(0x6001_18a8, !0xff83_ffff, 0x0010_0000);
    rmw32(0x6001_c080, 0x0000_003e, 8);
}

#[no_mangle]
pub unsafe extern "C" fn bt_agc_gain_max(max_gain: u8) {
    let g = (max_gain & 0x7f) as u32;
    rmw32(0x6001_1850, !0xffe0_3fff, g << 14);
    rmw32(0x6001_1850, !0xffff_c07f, g << 7);
    rmw32(0x6001_1850, 0x0000_007f, g);
}

#[no_mangle]
pub unsafe extern "C" fn bt_bb_gain_set() {
    set_bits32(0x6001_c094, 1);
    set_bits32(0x6001_1854, 1);
    set_bits32(0x6001_104c, 4);

    let d0 = read32(0x6001_c0d0);
    let g = (d0 >> 9) & 0x7f;
    rmw32(0x6001_1844, !0xffff_c07f, g << 7);
    rmw32(0x6001_1844, 0x0000_007f, g);
    rmw32(0x6001_1844, !0xff07_ffff, 0x00d0_0000);

    rmw32(0x6001_1854, !0xffff_fe03, 200);
    set_bits32(0x6001_1854, 1);

    let a4_first = read32(0x6001_c0a4);
    let a4_second = read32(0x6001_c0a4);
    bt_agc_gain_max(((a4_first & 0x003f_8000) >> 15) as u8);

    let g_hi = (a4_second & 0x1fc0_0000) >> 22;
    rmw32(0x6001_1850, !0xf01f_ffff, g_hi << 21);

    rmw32(0x6001_1848, !0xff00_ffff, 0x0053_0000);
    set_bits32(0x6001_184c, 0x0400_0000);

    let p2dc = read_phy_param_2dc();
    write32(0x6001_1858, p2dc);
    write32(0x6001_185c, p2dc);

    rmw32(0x6001_184c, 0x0007_ffff, 0x0000_2710);
}

#[no_mangle]
pub unsafe extern "C" fn bt_bb_v2_rx_rssi_thresh(rssi_a: i8, rssi_b: i8) {
    let a = (rssi_a as u8 as u32) << 16;
    let b = rssi_b as u8 as u32;
    rmw32(0x6001_c07c, 0x00ff_0000, a);
    rmw32(0x6001_18a0, 0x00ff_0000, a);
    rmw32(0x6001_c1a0, !0xe01f_ffff, b << 21);
    rmw32(0x6001_18ac, !0x807f_ffff, b << 23);
}

#[no_mangle]
pub unsafe extern "C" fn bt_bb_v2_rx_set(mode: u8) {
    set_bits32(0x6002_6010, 0x000f_000b);
    rmw32(0x6001_1008, !0xe07f_ffff, ((mode & 0x3f) as u32) << 23);
    bt_bb_corr_set();
    bt_bb_dpo_set();
    bt_bb_restart_set();
    bt_bb_target_set();
    bt_bb_detect_set();
    bt_bb_gain_set();
    bt_bb_v2_rx_rssi_thresh(-100, -110);
    bt_bb_v2_recorrect();
    clear_bits32(0x6003_3c18, 0x8000_0000);
    clear_bits32(0x6001_1888, 0x2000_0000);
    clear_bits32(0x6001_1888, 0x0004_0000);
}

#[no_mangle]
pub unsafe extern "C" fn bt_bb_v2_tx_set(mode: u8) {
    rmw32(0x6001_1018, 0x0000_ff00, 0x0000_2800);
    rmw32(0x6001_1018, 0xff00_0000, 0x2000_0000);
    rmw32(0x6001_1018, 0x0000_00ff, 1);
    rmw32(0x6001_1008, !0xff81_ffff, ((mode & 0x3f) as u32) << 17);
    rmw32(0x6001_100c, 0x0000_0f00, 0x0000_0100);
}

#[no_mangle]
pub unsafe extern "C" fn bt_bb_v2_version() {
    #[cfg(any(target_arch = "xtensa", target_os = "none"))]
    {
        crate::lib_printf::phy_printf(c"btbb version: openmac-rust-v2\n".as_ptr());
    }
}

#[no_mangle]
pub unsafe extern "C" fn bt_bb_tx_cca_set(
    en: u8,
    thr: u8,
    cca_mode_en: u8,
    cca_a: u8,
    cca_b: u8,
    cca_c_en: u8,
    cca_d: u8,
    cca_e_en: u8,
    cca_f: u8,
    cca_g: u8,
) {
    if en != 0 {
        set_bits32(0x6001_10b8, 0x8000_0000);
    } else {
        clear_bits32(0x6001_10b8, 0x8000_0000);
    }
    rmw32(0x6001_10b8, 0x0000_01fe, (thr as u32) << 1);
    set_bits32(0x6001_10b8, 1);

    if cca_mode_en != 0 {
        set_bits32(0x6001_10bc, 0x4000_0000);
    } else {
        clear_bits32(0x6001_10bc, 0x4000_0000);
    }
    rmw32(0x6001_10bc, !0xc3ff_ffff, ((cca_a & 0x0f) as u32) << 26);
    rmw32(0x6001_10bc, !0xfc3f_ffff, ((cca_b & 0x0f) as u32) << 22);
    if cca_c_en != 0 {
        set_bits32(0x6001_10bc, 0x0020_0000);
    } else {
        clear_bits32(0x6001_10bc, 0x0020_0000);
    }
    rmw32(0x6001_10bc, !0xffe0_1fff, (cca_d as u32) << 13);
    if cca_e_en != 0 {
        set_bits32(0x6001_10bc, 0x0000_1000);
    } else {
        clear_bits32(0x6001_10bc, 0x0000_1000);
    }
    rmw32(0x6001_10bc, 0x0000_0f00, ((cca_f & 0x0f) as u32) << 8);
    rmw32(0x6001_10bc, 0x0000_00f0, ((cca_g & 0x0f) as u32) << 4);
    set_bits32(0x6001_10bc, 0x8000_0000);
}

#[no_mangle]
pub unsafe extern "C" fn bt_bb_v2_init_cmplx(print_ver: u8) {
    set_bits32(0x6000_e0c4, 0x0200_0000);
    bt_bb_v2_tx_set(0);
    bt_bb_v2_rx_set(4);
    bt_bb_filter_sel();
    rmw32(0x6000_60fc, 0x0000_ff00, 0x0000_c800);
    clear_bits32(0x6000_e0c4, 0x0200_0000);
    if print_ver != 0 {
        bt_bb_v2_version();
    }
}

#[no_mangle]
pub unsafe extern "C" fn force_coex_timer0_wifi_v2() {
    set_bits32(0x6003_50a8, 0x9000_0000);
}

#[no_mangle]
pub unsafe extern "C" fn force_coex_timer0_wifi_pti_v2(pti: u8) {
    rmw32(0x6003_50a8, 0x0f00_0000, ((pti & 0x0f) as u32) << 24);
}

#[no_mangle]
pub unsafe extern "C" fn force_coex_timer1_bt_v2() {
    set_bits32(0x6003_50b0, 0xd000_0000);
}

#[no_mangle]
pub unsafe extern "C" fn force_coex_timer1_bt_pti_v2(pti: u8) {
    rmw32(0x6003_50b0, 0x0f00_0000, ((pti & 0x0f) as u32) << 24);
}

#[no_mangle]
pub unsafe extern "C" fn force_coex_timer11_bt_v2() {
    set_bits32(0x6003_5100, 0xd000_0000);
}

#[no_mangle]
pub unsafe extern "C" fn force_coex_timer11_bt_pti_v2(pti: u8) {
    rmw32(0x6003_5100, 0x0f00_0000, ((pti & 0x0f) as u32) << 24);
}

#[no_mangle]
pub unsafe extern "C" fn bt_set_chn(ch: u8) {
    set_bits32(0x6000_e0c4, 0x0200_0000);
    #[cfg(openmac_target_esp32s3)]
    crate::esp32s3::rfpll_freq::set_chan_freq_sw_start(ch, 0, 0);
    #[cfg(not(openmac_target_esp32s3))]
    let _ = ch;
}

#[no_mangle]
pub unsafe extern "C" fn bt_bb_set_rx_sense(en: u8, mode: u8, val: u8) {
    if en == 0 {
        bt_bb_v2_rx_rssi_thresh(-100, -110);
        return;
    }
    if mode < 2 {
        let v = (val as u32) << 16;
        rmw32(0x6001_c07c, 0x00ff_0000, v);
        rmw32(0x6001_18a0, 0x00ff_0000, v);
    } else if mode < 4 {
        rmw32(0x6001_c1a0, !0xe01f_ffff, (val as u32) << 21);
        rmw32(0x6001_18ac, !0x807f_ffff, (val as u32) << 23);
    }
}

#[no_mangle]
pub unsafe extern "C" fn ieee802154_set_rx_sense(en: u8, val: u8) {
    bt_bb_set_rx_sense(en, 4, val);
}

#[no_mangle]
pub unsafe extern "C" fn bt_bb_set_max_gain(en: u8, max_gain: u8) {
    let g = if en == 0 {
        ((read32(0x6001_c0a4) >> 15) & 0x7f) as u8
    } else {
        max_gain
    };
    bt_agc_gain_max(g);
}

#[no_mangle]
pub unsafe extern "C" fn esp_btbb_enable() {
    if !(sdkconfig::CONFIG_BT_ENABLED
        || sdkconfig::CONFIG_IEEE802154_ENABLED
        || sdkconfig::CONFIG_OPENMAC_BLE_ENABLE)
    {
        return;
    }
    BTBB_LOCK.enter();
    let prev = BTBB_REF.fetch_add(1, Ordering::Relaxed);
    if prev == 0 {
        bt_bb_v2_init_cmplx(1);
    }
    BTBB_LOCK.exit();
}

#[no_mangle]
pub unsafe extern "C" fn esp_btbb_disable() {
    if !(sdkconfig::CONFIG_BT_ENABLED
        || sdkconfig::CONFIG_IEEE802154_ENABLED
        || sdkconfig::CONFIG_OPENMAC_BLE_ENABLE)
    {
        return;
    }
    BTBB_LOCK.enter();
    let cur = BTBB_REF.load(Ordering::Relaxed);
    if cur > 0 {
        BTBB_REF.store(cur - 1, Ordering::Relaxed);
    }
    BTBB_LOCK.exit();
}
