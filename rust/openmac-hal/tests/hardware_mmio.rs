//! Host MMIO tests migrated verbatim from `tests/host/test_hardware_mmio.c`.

use std::ptr;
use std::sync::Mutex;

use openmac_hal::hardware::host_test;
use openmac_hal::hardware::platform::{host_reset_mock, HOST_MOCK};
use openmac_hal::hardware::*;
use openmac_hal::hwinit::*;
use openmac_hal::regs::*;
use openmac_idf_sys::{mmio, rtos};
use rust_crate::ffi::{
    dma_list_item, rs_chan_bw_t, rs_key_cipher_t, rs_operating_mode_t, rs_rx_hw_crypto_status_t,
    wifi_promiscuous_pkt_openmac_t,
};

static TEST_LOCK: Mutex<()> = Mutex::new(());

fn mmio_reset() {
    mmio::mock_reset();
    // Pre-seed S3 MAC clock/reset handshake bit (0x60033d14 bit 0)
    mmio::mock_set_reg(0x6003_3d14, 0x1);
}

#[test]
fn test_channel_and_bw_bounds() {
    let _guard = TEST_LOCK.lock().unwrap();
    mmio_reset();
    host_reset_mock(32, 100_000);
    host_test::reset_ht40_saved();

    unsafe {
        host_test::init_event_queue(32);

        // Invalid channels/BW combinations rejected before queueing
        openmac_hw_change_channel_ex(0, rs_chan_bw_t::RS_BW_20 as u32);
        openmac_hw_change_channel_ex(14, rs_chan_bw_t::RS_BW_20 as u32);
        openmac_hw_change_channel_ex(10, rs_chan_bw_t::RS_BW_40_ABOVE as u32);
        openmac_hw_change_channel_ex(13, rs_chan_bw_t::RS_BW_40_ABOVE as u32);
        openmac_hw_change_channel_ex(1, rs_chan_bw_t::RS_BW_40_BELOW as u32);
        openmac_hw_change_channel_ex(4, rs_chan_bw_t::RS_BW_40_BELOW as u32);
        openmac_hw_change_channel_ex(6, 99);
        assert_eq!(HOST_MOCK.lock().unwrap().queue.len(), 0);

        // Valid bounds: 20 MHz 1..13, 40_ABOVE 1..9, 40_BELOW 5..13
        openmac_hw_change_channel_ex(1, rs_chan_bw_t::RS_BW_20 as u32);
        openmac_hw_change_channel_ex(13, rs_chan_bw_t::RS_BW_20 as u32);
        openmac_hw_change_channel_ex(1, rs_chan_bw_t::RS_BW_40_ABOVE as u32);
        openmac_hw_change_channel_ex(9, rs_chan_bw_t::RS_BW_40_ABOVE as u32);
        openmac_hw_change_channel_ex(5, rs_chan_bw_t::RS_BW_40_BELOW as u32);
        openmac_hw_change_channel_ex(13, rs_chan_bw_t::RS_BW_40_BELOW as u32);
        assert_eq!(HOST_MOCK.lock().unwrap().queue.len(), 6);

        let first = host_test::pop_event_queue().expect("first queued entry");
        assert_eq!(first.entry_type, HardwareQueueEntryType::ChangeChannel);
        assert_eq!(first.content.change_channel.channel, 1);
        while host_test::pop_event_queue().is_some() {}

        // Direct change_channel_to_ex mapping (ESP32-S3 vs classic ESP32):
        change_channel_to_ex(6, rs_chan_bw_t::RS_BW_20);
        {
            let st = HOST_MOCK.lock().unwrap();
            assert_eq!(st.phy_set_chan_calls, 1);
            assert_eq!(st.phy_last_chan, 6);
            assert_eq!(st.phy_last_bw, 0x00);
        }
        if openmac_idf_sys::IS_ESP32S3 {
            // ESP32-S3 must not touch 0x6003_32b8 (overlaps RX BA agreement slot 1).
            assert_eq!(mmio::read32(WIFI_MAC_HT40_CTRL), 0);
        } else {
            assert_eq!(
                mmio::read32(WIFI_MAC_HT40_CTRL)
                    & (WIFI_MAC_HT_MODE_BIT | WIFI_MAC_HT40_EN_BIT | WIFI_MAC_HT40_SEC_BELOW_BIT),
                WIFI_MAC_HT_MODE_BIT
            );
        }

        change_channel_to_ex(9, rs_chan_bw_t::RS_BW_40_ABOVE);
        {
            let st = HOST_MOCK.lock().unwrap();
            if openmac_idf_sys::IS_ESP32S3 {
                assert_eq!(st.phy_last_chan, 11);
                assert_eq!(st.phy_last_bw, 0x02);
            } else {
                assert_eq!(st.phy_last_chan, 9);
                assert_eq!(st.phy_last_bw, 0x01);
            }
        }
        if openmac_idf_sys::IS_ESP32S3 {
            assert_eq!(mmio::read32(WIFI_MAC_HT40_CTRL), 0);
        } else {
            assert_eq!(
                mmio::read32(WIFI_MAC_HT40_CTRL)
                    & (WIFI_MAC_HT40_EN_BIT | WIFI_MAC_HT40_SEC_BELOW_BIT),
                WIFI_MAC_HT40_EN_BIT
            );
        }

        change_channel_to_ex(5, rs_chan_bw_t::RS_BW_40_BELOW);
        {
            let st = HOST_MOCK.lock().unwrap();
            if openmac_idf_sys::IS_ESP32S3 {
                assert_eq!(st.phy_last_chan, 3);
                assert_eq!(st.phy_last_bw, 0x03);
            } else {
                assert_eq!(st.phy_last_chan, 5);
                assert_eq!(st.phy_last_bw, 0xff);
            }
            assert_eq!(st.coex_last_chan, 5);
            assert!(st.agc_disable_calls >= 3 && st.agc_enable_calls >= 3);
        }
        if openmac_idf_sys::IS_ESP32S3 {
            assert_eq!(mmio::read32(WIFI_MAC_HT40_CTRL), 0);
        } else {
            assert_eq!(
                mmio::read32(WIFI_MAC_HT40_CTRL)
                    & (WIFI_MAC_HT40_EN_BIT | WIFI_MAC_HT40_SEC_BELOW_BIT),
                WIFI_MAC_HT40_EN_BIT | WIFI_MAC_HT40_SEC_BELOW_BIT
            );
        }

        change_channel_to_ex(13, rs_chan_bw_t::RS_BW_40_BELOW);
        {
            let st = HOST_MOCK.lock().unwrap();
            if openmac_idf_sys::IS_ESP32S3 {
                assert_eq!(st.phy_last_chan, 11);
                assert_eq!(st.phy_last_bw, 0x03);
            } else {
                assert_eq!(st.phy_last_chan, 13);
                assert_eq!(st.phy_last_bw, 0xff);
            }
        }

        // ESP32-S3 `chip_v7_set_chan` centre-channel and `rom_bb_bss_cbw40` `phy_bw` mapping:
        assert_eq!(
            phy_chan_and_bw_for_target(true, 11, rs_chan_bw_t::RS_BW_20),
            (11, 0)
        );
        assert_eq!(
            phy_chan_and_bw_for_target(true, 6, rs_chan_bw_t::RS_BW_40_ABOVE),
            (8, 2)
        );
        assert_eq!(
            phy_chan_and_bw_for_target(true, 11, rs_chan_bw_t::RS_BW_40_BELOW),
            (9, 3)
        );
        assert_eq!(
            phy_chan_and_bw_for_target(false, 11, rs_chan_bw_t::RS_BW_40_BELOW),
            (11, 0xff)
        );
    }
}

#[test]
fn test_crypto_slots_and_rx_status() {
    let _guard = TEST_LOCK.lock().unwrap();
    mmio_reset();
    unsafe {
        host_test::reset_crypto_state();

        let peer: [u8; 6] = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
        let key: [u8; 16] = [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
            0x0e, 0x0f,
        ];

        assert!(!openmac_hw_crypto_set_key(
            16,
            peer.as_ptr(),
            rs_key_cipher_t::RS_KEY_CIPHER_CCMP_128,
            key.as_ptr(),
            true
        ));
        assert!(!openmac_hw_crypto_set_key(
            255,
            peer.as_ptr(),
            rs_key_cipher_t::RS_KEY_CIPHER_CCMP_128,
            key.as_ptr(),
            true
        ));
        assert!(!openmac_hw_crypto_set_key(
            0,
            ptr::null(),
            rs_key_cipher_t::RS_KEY_CIPHER_CCMP_128,
            key.as_ptr(),
            true
        ));
        assert!(!openmac_hw_crypto_set_key(
            0,
            peer.as_ptr(),
            rs_key_cipher_t::RS_KEY_CIPHER_CCMP_128,
            ptr::null(),
            true
        ));
        assert!(!openmac_hw_crypto_set_key(
            0,
            peer.as_ptr(),
            rs_key_cipher_t::RS_KEY_CIPHER_TKIP,
            key.as_ptr(),
            true
        ));
        assert!(!openmac_hw_crypto_set_key(
            0,
            peer.as_ptr(),
            rs_key_cipher_t::RS_KEY_CIPHER_NONE,
            key.as_ptr(),
            true
        ));

        openmac_hw_set_operating_mode(rs_operating_mode_t::RS_MODE_STA);
        assert_eq!(
            openmac_hw_get_operating_mode(),
            rs_operating_mode_t::RS_MODE_STA
        );

        assert!(openmac_hw_crypto_set_key(
            0,
            peer.as_ptr(),
            rs_key_cipher_t::RS_KEY_CIPHER_CCMP_128,
            key.as_ptr(),
            true
        ));
        assert!(openmac_hw_crypto_set_key(
            15,
            peer.as_ptr(),
            rs_key_cipher_t::RS_KEY_CIPHER_CCMP_128,
            key.as_ptr(),
            false
        ));
        // ESP-IDF-verified layout (libpp.a hal_crypto.o): per-slot valid
        // bitmap at base+0x14; key table at base+0xC00 with a 0x28 stride.
        let base = WIFI_CRYPTO_BASE_ADDR;
        assert_eq!(
            mmio::read32(base + WIFI_CRYPTO_KEY_VALID_OFF),
            (1 << 0) | (1 << 15)
        );
        // hal_crypto_init + hal_crypto_enable mirror ran on first programming.
        assert_eq!(mmio::read32(base + 0x00), WIFI_CRYPTO_ENABLE_CTRL_STA);
        assert_eq!(mmio::read32(base + 0x04), WIFI_CRYPTO_ENABLE_CTRL_AP);
        assert_eq!(mmio::read32(base + 0x08), 0);
        assert_eq!(mmio::read32(base + 0x0c), 0);
        assert_eq!(mmio::read32(base + 0x10), 0);
        assert_eq!(
            mmio::read32(base + 0x40) & WIFI_CRYPTO_INIT_MISC_VAL,
            WIFI_CRYPTO_INIT_MISC_VAL
        );
        let slot0 = WIFI_CRYPTO_KEY_TABLE_BASE;
        assert_eq!(mmio::read32(slot0), 0x3322_1102);
        // word1 = MAC high 2 bytes | cipher field 4 << 18 (CCMP-128).
        // is_pairwise no longer touches the register encoding (shadow only).
        assert_eq!(mmio::read32(slot0 + 0x04), 0x44 | (0x55 << 8) | (4 << 18));
        assert_eq!(mmio::read32(slot0 + 0x08), 0x0302_0100);
        assert_eq!(mmio::read32(slot0 + 0x0c), 0x0706_0504);
        assert_eq!(mmio::read32(slot0 + 0x10), 0x0b0a_0908);
        assert_eq!(mmio::read32(slot0 + 0x14), 0x0f0e_0d0c);
        for w in 0..6 {
            assert_eq!(mmio::read32(slot0 + 0x18 + w * 4), 0);
        }
        let slot15 = WIFI_CRYPTO_KEY_TABLE_BASE + 15 * WIFI_CRYPTO_KEY_SLOT_STRIDE;
        assert_eq!(mmio::read32(slot15), 0x3322_1102);
        assert_eq!(mmio::read32(slot15 + 0x04), 0x44 | (0x55 << 8) | (4 << 18));

        // Mesh modes refuse new hardware keys (sniffer bit-15 RX bypass);
        // previously programmed slots keep their valid bits, and the RX
        // status function gates mesh frames back to software.
        openmac_hw_set_operating_mode(rs_operating_mode_t::RS_MODE_MESH);
        assert!(!openmac_hw_crypto_set_key(
            1,
            peer.as_ptr(),
            rs_key_cipher_t::RS_KEY_CIPHER_CCMP_128,
            key.as_ptr(),
            true
        ));
        assert_eq!(
            mmio::read32(base + WIFI_CRYPTO_KEY_VALID_OFF),
            (1 << 0) | (1 << 15)
        );
        openmac_hw_set_operating_mode(rs_operating_mode_t::RS_MODE_STA);

        // RX HW crypto status mapping
        let mut pkt_buf = [0u8; std::mem::size_of::<wifi_promiscuous_pkt_openmac_t>() + 48];
        let pkt = pkt_buf.as_mut_ptr() as *mut wifi_promiscuous_pkt_openmac_t;
        let mut item: dma_list_item = std::mem::zeroed();
        item.packet = pkt;
        (*pkt).rx_ctrl.set_sig_len(36);
        let pl = (*pkt).payload.as_mut_ptr();
        *pl.add(0) = 0x08;
        *pl.add(1) = 0x42;
        *pl.add(4) = 0x02;
        ptr::copy_nonoverlapping(peer.as_ptr(), pl.add(10), 6);

        (*pkt).rx_ctrl.set_rx_state(0);
        assert_eq!(
            openmac_hw_dma_get_hw_crypto_status(&item),
            rs_rx_hw_crypto_status_t::RS_RX_CRYPTO_HW_OK
        );

        (*pkt).rx_ctrl.set_rx_state(0x40);
        assert_eq!(
            openmac_hw_dma_get_hw_crypto_status(&item),
            rs_rx_hw_crypto_status_t::RS_RX_CRYPTO_HW_KEY_MISS
        );
        (*pkt).rx_ctrl.set_rx_state(0x05);
        assert_eq!(
            openmac_hw_dma_get_hw_crypto_status(&item),
            rs_rx_hw_crypto_status_t::RS_RX_CRYPTO_HW_KEY_MISS
        );

        (*pkt).rx_ctrl.set_rx_state(0x41);
        assert_eq!(
            openmac_hw_dma_get_hw_crypto_status(&item),
            rs_rx_hw_crypto_status_t::RS_RX_CRYPTO_HW_MIC_ERR
        );

        // Clear keys: out-of-range slot is a no-op; clear zeroes the slot
        // words and drops the valid bit.
        openmac_hw_crypto_clear_key(16);
        openmac_hw_crypto_clear_key(0);
        assert_eq!(mmio::read32(WIFI_CRYPTO_KEY_TABLE_BASE + 0x08), 0);
        assert_eq!(
            mmio::read32(WIFI_CRYPTO_BASE_ADDR + WIFI_CRYPTO_KEY_VALID_OFF),
            1 << 15
        );
        openmac_hw_crypto_clear_key(15);
        assert_eq!(
            mmio::read32(WIFI_CRYPTO_BASE_ADDR + WIFI_CRYPTO_KEY_VALID_OFF),
            0
        );
        assert_eq!(
            mmio::read32(WIFI_CRYPTO_KEY_TABLE_BASE + 15 * WIFI_CRYPTO_KEY_SLOT_STRIDE + 0x04),
            0
        );
    }
}

#[test]
fn test_ba_rx_setup_and_teardown() {
    let _guard = TEST_LOCK.lock().unwrap();
    mmio_reset();
    unsafe {
        host_test::reset_ba_state();

        let peer: [u8; 6] = [0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x01];
        assert!(!openmac_hw_ba_rx_setup(ptr::null(), 0, 10, 8));
        assert!(!openmac_hw_ba_rx_setup(peer.as_ptr(), 8, 10, 8));
        assert!(!openmac_hw_ba_rx_setup(peer.as_ptr(), 0, 10, 0));
        assert!(!openmac_hw_ba_rx_setup(peer.as_ptr(), 0, 10, 65));

        assert!(openmac_hw_ba_rx_setup(peer.as_ptr(), 3, 0x123, 8));
        assert_eq!(host_test::ba_rx_active_count(), 1);
        assert_ne!(mmio::read32(WIFI_MAC_RX_AGG_CTRL) & (1 << 27), 0);
        // Hardware always programs ESP-IDF's 64-entry RX BA scoreboard (`max_win = 63`),
        // even when software's reorder window is 8 or 16.
        assert_eq!(mmio::read32(WIFI_MAC_BA_WIN_CFG), (63 << 8) | 126);
        assert_eq!(
            mmio::read32(WIFI_MAC_RX_BA_AGREEMENT_BASE + 0x0c),
            (64u32 << 13) | 0x123
        );
        assert_eq!(mmio::read32(WIFI_MAC_BA_TABLE_BASE + 0x18), 0);
        assert_eq!(mmio::read32(WIFI_MAC_BA_TABLE_BASE + 0x34), 0);
        assert_eq!(mmio::read32(WIFI_MAC_BA_TABLE_BASE + 0x50), 0);

        for i in 1..(HW_BA_RX_MAX_SESSIONS as u8) {
            let p = [0x02, 0xaa, 0xbb, 0xcc, 0xdd, i + 1];
            assert!(openmac_hw_ba_rx_setup(p.as_ptr(), i & 7, i as u16, 16));
        }
        assert_eq!(host_test::ba_rx_active_count(), HW_BA_RX_MAX_SESSIONS as u8);
        assert_eq!(mmio::read32(WIFI_MAC_BA_WIN_CFG), (63 << 8) | 126);
        let extra = [0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xfe];
        assert!(!openmac_hw_ba_rx_setup(extra.as_ptr(), 0, 1, 8));

        // Seed dirty scoreboard bitmap words and live_win_start[31:20] on slot 0 and slot 1;
        // updating slot 0 must reset slot 0's scoreboard + SSN with hw_win = 64 without touching slot 1!
        let slot0_base = WIFI_MAC_RX_BA_AGREEMENT_BASE;
        let slot1_base = WIFI_MAC_RX_BA_AGREEMENT_BASE - WIFI_MAC_RX_BA_AGREEMENT_STRIDE;
        mmio::mock_set_reg(slot0_base + 0x0c, (0x999u32 << 20) | (64u32 << 13) | 0x123);
        mmio::mock_set_reg(slot0_base + 0x10, 0xdead_beef);
        mmio::mock_set_reg(slot0_base + 0x14, 0xcafe_babe);
        mmio::mock_set_reg(slot1_base + 0x10, 0x1122_3344);
        mmio::mock_set_reg(slot1_base + 0x14, 0x5566_7788);
        let slot1_ctrl_before = mmio::read32(slot1_base);
        let slot1_ssn_before = mmio::read32(slot1_base + 0x0c);

        assert!(openmac_hw_ba_rx_setup(peer.as_ptr(), 3, 0x456, 32));
        assert_eq!(host_test::ba_rx_active_count(), HW_BA_RX_MAX_SESSIONS as u8);
        let s0 = host_test::ba_rx_session(0);
        assert_eq!(s0.ssn, 0x456);
        assert_eq!(s0.win_size, 32);
        assert_eq!(mmio::read32(slot0_base), 0xc000_0005 | (3 << 12));
        assert_eq!(mmio::read32(slot0_base + 0x0c), (64u32 << 13) | 0x456);
        assert_eq!(mmio::read32(slot0_base + 0x10), 0);
        assert_eq!(mmio::read32(slot0_base + 0x14), 0);
        // Slot 1 untouched.
        assert_eq!(mmio::read32(slot1_base), slot1_ctrl_before);
        assert_eq!(mmio::read32(slot1_base + 0x0c), slot1_ssn_before);
        assert_eq!(mmio::read32(slot1_base + 0x10), 0x1122_3344);
        assert_eq!(mmio::read32(slot1_base + 0x14), 0x5566_7788);
        assert_eq!(mmio::read32(WIFI_MAC_BA_WIN_CFG), (63 << 8) | 126);

        // Channel switch re-runs `sync_hw_ba_rx_agg_ctrl_locked()` after `init_mac()`.
        mmio::mock_set_reg(WIFI_MAC_RX_AGG_CTRL, 0);
        mmio::mock_set_reg(WIFI_MAC_BA_WIN_CFG, 0);
        change_channel_to_ex(11, rs_chan_bw_t::RS_BW_20);
        assert_ne!(mmio::read32(WIFI_MAC_RX_AGG_CTRL) & (1 << 27), 0);
        assert_eq!(mmio::read32(WIFI_MAC_BA_WIN_CFG), (63 << 8) | 126);
        assert_eq!(mmio::read32(slot0_base + 0x0c), (64u32 << 13) | 0x456);

        openmac_hw_ba_rx_teardown(peer.as_ptr(), 3);
        assert_eq!(
            host_test::ba_rx_active_count(),
            (HW_BA_RX_MAX_SESSIONS - 1) as u8
        );
        assert!(openmac_hw_ba_rx_setup(extra.as_ptr(), 0, 1, 8));
        assert_eq!(host_test::ba_rx_active_count(), HW_BA_RX_MAX_SESSIONS as u8);

        openmac_hw_ba_rx_teardown(extra.as_ptr(), 0);
        for i in 1..(HW_BA_RX_MAX_SESSIONS as u8) {
            let p = [0x02, 0xaa, 0xbb, 0xcc, 0xdd, i + 1];
            openmac_hw_ba_rx_teardown(p.as_ptr(), i & 7);
        }
        assert_eq!(host_test::ba_rx_active_count(), 0);
        assert_eq!(mmio::read32(WIFI_MAC_RX_AGG_CTRL) & (1 << 27), 0);
        assert_eq!(mmio::read32(WIFI_MAC_BA_WIN_CFG), (63 << 8) | 126);
    }
}

#[test]
fn test_operating_mode_and_rx_filter_accept() {
    let _guard = TEST_LOCK.lock().unwrap();
    mmio_reset();
    unsafe {
        let mac1: [u8; 6] = [0x02, 0x10, 0x20, 0x30, 0x40, 0x01];
        let mac2: [u8; 6] = [0x02, 0x10, 0x20, 0x30, 0x40, 0x02];
        let other: [u8; 6] = [0x02, 0x99, 0x99, 0x99, 0x99, 0x99];
        let bcast: [u8; 6] = [0xff, 0xff, 0xff, 0xff, 0xff, 0xff];
        iface_1_mac_addr = mac1;
        iface_2_mac_addr = mac2;

        let mut pkt_buf = [0u8; std::mem::size_of::<wifi_promiscuous_pkt_openmac_t>() + 64];
        let pkt = pkt_buf.as_mut_ptr() as *mut wifi_promiscuous_pkt_openmac_t;
        let pl = (*pkt).payload.as_mut_ptr();

        assert!(!should_accept_rx_frame(ptr::null()));
        (*pkt).rx_ctrl.set_sig_len(20);
        assert!(!should_accept_rx_frame(pkt));

        // Control BAR (0x84) & BA (0x94) pass through
        openmac_hw_set_operating_mode(rs_operating_mode_t::RS_MODE_STA);
        (*pkt).rx_ctrl.set_sig_len(24);
        *pl.add(0) = 0x84;
        ptr::copy_nonoverlapping(mac1.as_ptr(), pl.add(4), 6);
        assert!(should_accept_rx_frame(pkt));

        *pl.add(0) = 0x94;
        assert!(should_accept_rx_frame(pkt));

        // Other control frames (ACK 0xD4) or multicast BAR rejected
        *pl.add(0) = 0xd4;
        assert!(!should_accept_rx_frame(pkt));
        *pl.add(0) = 0x84;
        ptr::copy_nonoverlapping(bcast.as_ptr(), pl.add(4), 6);
        assert!(!should_accept_rx_frame(pkt));

        // APSTA accepts BAR/BA addressed to iface_2_mac_addr, STA rejects iface_2
        ptr::copy_nonoverlapping(mac2.as_ptr(), pl.add(4), 6);
        assert!(!should_accept_rx_frame(pkt));
        openmac_hw_set_operating_mode(rs_operating_mode_t::RS_MODE_APSTA);
        assert!(should_accept_rx_frame(pkt));

        // Mesh mode clears sniffer bit 15, capture bits 0xe0, and drop-filter bits 0x0f
        // (`0x7000` when bits [14:12] are set), while accepting 4-addr unicast & 3/4-addr
        // multicast and rejecting 3-addr unicast.
        openmac_hw_set_operating_mode(rs_operating_mode_t::RS_MODE_MESH);
        mmio::mock_set_reg(WIFI_RX_SNIFFER_CTRL, 0x0000_f0ef);
        filters_set_mesh_mode(0, mac1.as_ptr());
        assert_eq!(mmio::read32(WIFI_RX_SNIFFER_CTRL), 0x0000_7000);

        (*pkt).rx_ctrl.set_sig_len(40);
        *pl.add(0) = 0x08;
        *pl.add(1) = 0x03;
        ptr::copy_nonoverlapping(mac1.as_ptr(), pl.add(4), 6);
        assert!(should_accept_rx_frame(pkt));

        *pl.add(1) = 0x02;
        assert!(!should_accept_rx_frame(pkt));

        ptr::copy_nonoverlapping(bcast.as_ptr(), pl.add(4), 6);
        assert!(should_accept_rx_frame(pkt));

        ptr::copy_nonoverlapping(other.as_ptr(), pl.add(4), 6);
        assert!(!should_accept_rx_frame(pkt));

        // Switching out of MESH clears sniffer bits and rejects 4-addr data
        openmac_hw_set_operating_mode(rs_operating_mode_t::RS_MODE_STA);
        assert_eq!(mmio::read32(WIFI_RX_SNIFFER_CTRL) & ((1 << 15) | 0xe0), 0);
        *pl.add(1) = 0x03;
        ptr::copy_nonoverlapping(mac1.as_ptr(), pl.add(4), 6);
        assert!(!should_accept_rx_frame(pkt));
        *pl.add(1) = 0x02;
        assert!(should_accept_rx_frame(pkt));

        // Exercise housekeeping paths safely
        setup_interrupt();
        recover_rx_chain();
        handle_rx_messages();
        process_tx_complete();
        reclaim_tx_errors_and_timeouts(false);
    }
}

#[test]
fn test_hwinit_s3_and_esp32() {
    let _guard = TEST_LOCK.lock().unwrap();
    mmio_reset();
    rtos::mock_set_time_us(0x1234_5678);
    unsafe {
        hwinit();

        assert_eq!(mmio::read32(0x6003_3c34), 0x19a8_79e0);
        assert_eq!(mmio::read32(0x6003_3120), 0x23006);
        assert_eq!(mmio::read32(0x6003_316c), 0xff);
        assert_eq!(mmio::read32(0x6003_3800), 0);
        assert_eq!(mmio::read32(0x6003_3840), 0);
        assert_eq!(mmio::read32(0x6003_3c64) & 0xfff0_0000, 0x3fc0_0000);
        assert_eq!(mmio::read32(0x6003_5010), 0x1234_5678);

        hal_mac_tsf_reset_openmac(1);
        assert_eq!(mmio::read32(0x6003_5010), 0);
        assert_ne!(mmio::read32(0x6003_5028) & (1 << 31), 0);

        // Legacy ESP32 hal_init_esp32(), ic_enable_rx_esp32(), and TSF reset
        mmio_reset();
        mmio::write32(0x3ff7_3800, 0xdead_beef);
        mmio::write32(0x3ff7_3840, 0xffff_ffff);
        hal_init_esp32();
        ic_enable_rx_esp32();
        hal_mac_tsf_reset_esp32(0);

        assert_eq!(mmio::read32(0x3ff7_3c44), 0x19a8_79e0);
        assert_eq!(mmio::read32(0x3ff7_3120), 0x23006);
        assert_eq!(mmio::read32(0x3ff7_316c), 0xff);
        assert_eq!(mmio::read32(0x3ff7_3800), 0);
        assert_eq!(mmio::read32(0x3ff7_3840), 0);
        assert_ne!(mmio::read32(0x3ff7_3084) & 0x8000_0000, 0);
        assert_eq!(mmio::read32(0x3ff7_5010), 0x1234_5678);

        hal_mac_tsf_reset_esp32(1);
        assert_eq!(mmio::read32(0x3ff7_5010), 0);
        assert_ne!(mmio::read32(0x3ff7_5028) & (1 << 31), 0);
    }
}

#[test]
fn test_mac_tsf_get_time() {
    let _guard = TEST_LOCK.lock().unwrap();
    mmio_reset();
    // IDF blob register map for hal_mac_tsf_get_time: the select bit is
    // cleared after the read; the interface-0 counter is 32-bit (no high
    // word). ESP32-S3: control 0x6003500c (bit 1 = if0, bit 2 = if1), lo
    // 0x60035018, hi 0x6003501c. ESP32: control 0x3ff75010, if0 lo
    // 0x3ff75054, if1/2 lo 0x3ff75090 + hi 0x3ff75094.
    let (control, lo0, hi1, lo1) = if openmac_idf_sys::IS_ESP32S3 {
        (0x6003_500c, 0x6003_5018, 0x6003_501c, 0x6003_5018)
    } else {
        (0x3ff7_5010, 0x3ff7_5054, 0x3ff7_5094, 0x3ff7_5090)
    };

    // interface 0: 32-bit counter, high word zero. On S3 the high register
    // address is shared with if1; the sentinel proves the if0 path never
    // reads it.
    mmio::mock_set_reg(control, 0x40);
    mmio::mock_set_reg(lo0, 0x7654_3210);
    if openmac_idf_sys::IS_ESP32S3 {
        mmio::mock_set_reg(hi1, 0xdead_beef);
    }
    assert_eq!(
        unsafe { hal_mac_tsf_get_time_openmac(0) },
        0x0000_0000_7654_3210
    );
    assert_eq!(unsafe { mmio::read32(control) }, 0x40);

    // interface 1: 64-bit counter, read high then low.
    mmio::mock_set_reg(control, 0x40);
    mmio::mock_set_reg(hi1, 0x0123_4567);
    mmio::mock_set_reg(lo1, 0x89ab_cdef);
    assert_eq!(
        unsafe { hal_mac_tsf_get_time_openmac(1) },
        0x0123_4567_89ab_cdef
    );
    assert_eq!(unsafe { mmio::read32(control) }, 0x40);

    // Unknown interfaces return 0. On ESP32-S3 only 0/1 exist; on ESP32
    // interface 2 shares the interface-1 counter.
    assert_eq!(unsafe { hal_mac_tsf_get_time_openmac(3) }, 0);
    if openmac_idf_sys::IS_ESP32S3 {
        assert_eq!(unsafe { hal_mac_tsf_get_time_openmac(2) }, 0);
    } else {
        assert_eq!(
            unsafe { hal_mac_tsf_get_time_openmac(2) },
            0x0123_4567_89ab_cdef
        );
    }
}

fn make_smart_frame(
    buf: &mut [u8],
    len: usize,
    rate: u32,
    flags: u8,
    crypto_key_slot: u8,
    retries: u8,
) -> rust_crate::ffi::rs_smart_frame_t {
    rust_crate::ffi::rs_smart_frame_t {
        payload: buf.as_mut_ptr(),
        payload_length: len,
        payload_size: buf.len(),
        rate,
        flags,
        crypto_key_slot,
        tid: 0,
        tx_retries_limit: retries,
        tx_ctx: ptr::null_mut(),
    }
}

#[test]
fn test_tx_slot_reservation_crypto_slot_pti_and_dma_bounds() {
    use rust_crate::ffi::{RS_TX_FLAG_HW_ENCRYPT, RS_TX_FLAG_REPORT_STATUS};

    let _guard = TEST_LOCK.lock().unwrap();
    mmio_reset();
    host_reset_mock(32, 100_005);
    unsafe {
        host_test::reset_tx_state();

        // Pre-seed PLCP2 PTI bits [31:4] on slot 1 to verify program_tx_slot_hw preserves them.
        let plcp2_slot1 = MAC_TX_PLCP2_BASE - MAC_TX_SLOT_STRIDE * 1;
        mmio::mock_set_reg(plcp2_slot1, 0xABCD_EF10);

        // Submit bulk data frames -> must allocate slots 1..TX_SLOT_CNT, leaving slot 0 reserved!
        let mut data_bufs = [[0u8; 64]; TX_SLOT_CNT];
        let mut data_frames = Vec::new();
        for b in &mut data_bufs {
            b[0] = 0x88; // QoS Data
            b[1] = 0x41; // Protected + ToDS
            data_frames.push(make_smart_frame(
                b,
                60,
                0x13,
                RS_TX_FLAG_REPORT_STATUS as u8,
                0,
                5,
            ));
        }
        for i in 0..(TX_SLOT_CNT - 1) {
            assert!(transmit_80211_frame(&mut data_frames[i]));
        }
        // Slot 0 must remain free while all bulk data slots are occupied.
        assert!(!host_test::tx_slot_in_use(0));
        for s in 1..TX_SLOT_CNT {
            assert!(host_test::tx_slot_in_use(s));
        }
        // Additional bulk data frame fails while data slots are full, never stealing slot 0.
        assert!(!transmit_80211_frame(&mut data_frames[TX_SLOT_CNT - 1]));
        assert!(!host_test::tx_slot_in_use(0));

        // Software-encrypted frame (RS_TX_FLAG_HW_ENCRYPT == 0) must write hw_key_slot = 0x1f
        // in PLCP1[21:17] so it never collides with an active key in slot 0.
        let plcp1_slot1 = mmio::read32(MAC_TX_PLCP1_BASE - MAC_TX_SLOT_STRIDE * 1);
        assert_eq!((plcp1_slot1 >> 17) & 0x1f, 0x1f);

        // DMA descriptor size must be clamped to actual payload_size (64), never payload_length + 32 (92).
        assert_eq!(host_test::tx_slot_dma_size(1, 0), 64);

        // S3 PLCP2 PTI bits [31:4] preserved across program_tx_slot_hw.
        assert_eq!(mmio::read32(plcp2_slot1) & 0xffff_fff0, 0xABCD_EF10);

        // Management frame (Beacon / Auth) succeeds immediately on reserved slot 0!
        let mut mgmt_buf = [0u8; 48];
        mgmt_buf[0] = 0xB0; // Auth
        let mut mgmt_frame = make_smart_frame(&mut mgmt_buf, 40, 0x0b, 0, 0, 7);
        assert!(transmit_80211_frame(&mut mgmt_frame));
        assert!(host_test::tx_slot_in_use(0));
        assert!(HOST_MOCK.lock().unwrap().coex_tx_prepare_calls >= TX_SLOT_CNT as u32);

        // Complete slot 1 and re-submit with HW_ENCRYPT on key slot 0 -> PLCP1[21:17] == 0.
        mmio::mock_set_reg(WIFI_TXQ_GET_STATE_COMPLETE, 1 << 1);
        process_tx_complete();
        assert!(!host_test::tx_slot_in_use(1));

        let mut hw_buf = [0u8; 64];
        hw_buf[0] = 0x88;
        hw_buf[1] = 0x41;
        let mut hw_frame = make_smart_frame(
            &mut hw_buf,
            56,
            0x14,
            (RS_TX_FLAG_REPORT_STATUS | RS_TX_FLAG_HW_ENCRYPT) as u8,
            0,
            5,
        );
        assert!(transmit_80211_frame(&mut hw_frame));
        let plcp1_hw = mmio::read32(MAC_TX_PLCP1_BASE - MAC_TX_SLOT_STRIDE * 1);
        assert_eq!((plcp1_hw >> 17) & 0x1f, 0);
    }
}

#[test]
fn test_ampdu_zero_ba_bitmap_partial_retry_and_single_fallback() {
    use rust_crate::ffi::{
        rs_tx_ampdu_batch_t, RS_AMPDU_MAX_SUBFRAMES, RS_TX_FLAG_AMPDU, RS_TX_FLAG_REPORT_STATUS,
    };

    let _guard = TEST_LOCK.lock().unwrap();
    mmio_reset();
    host_reset_mock(32, 200_000);
    unsafe {
        host_test::reset_tx_state();

        let mut b0 = [0u8; 64];
        let mut b1 = [0u8; 64];
        b0[0] = 0x88;
        b0[1] = 0x01;
        b0[22] = (10u16 << 4) as u8;
        b0[23] = ((10u16 << 4) >> 8) as u8;
        b1[0] = 0x88;
        b1[1] = 0x01;
        b1[22] = (11u16 << 4) as u8;
        b1[23] = ((11u16 << 4) >> 8) as u8;

        let mut f0 = make_smart_frame(&mut b0, 48, 0x0b, RS_TX_FLAG_REPORT_STATUS as u8, 0xff, 3);
        let mut f1 = make_smart_frame(&mut b1, 48, 0x0b, RS_TX_FLAG_REPORT_STATUS as u8, 0xff, 3);

        let mut frames = [ptr::null_mut(); RS_AMPDU_MAX_SUBFRAMES as usize];
        frames[0] = &mut f0;
        frames[1] = &mut f1;

        let batch = rs_tx_ampdu_batch_t {
            frames,
            count: 2,
            tid: 0,
            flags: (RS_TX_FLAG_AMPDU | RS_TX_FLAG_REPORT_STATUS) as u8,
            crypto_key_slot: 0xff,
            rate: 0x0b, // Legacy 6M -> must be promoted to 0x10 (MCS0) in sl.rate!
            tx_ctx: ptr::null_mut(),
        };
        assert!(openmac_hw_transmit_ampdu_batch(&batch));
        assert!(host_test::tx_slot_in_use(1));
        assert!(host_test::tx_slot_last_was_ampdu(1));
        assert_eq!(host_test::tx_slot_rate(1), 0x10);

        // 1. BA bitmap == 0 must treat 0 subframes as ACKed and trigger retry with FC.Retry set!
        mmio::mock_set_reg(MAC_TX_BA_HDR_BASE - MAC_TX_SLOT_STRIDE * 1, 10);
        mmio::mock_set_reg(MAC_TX_BA_BM0_BASE - MAC_TX_SLOT_STRIDE * 1, 0);
        mmio::mock_set_reg(MAC_TX_BA_BM1_BASE - MAC_TX_SLOT_STRIDE * 1, 0);
        mmio::mock_set_reg(WIFI_TXQ_GET_STATE_COMPLETE, 1 << 1);
        process_tx_complete();

        assert!(host_test::tx_slot_in_use(1));
        assert_eq!(host_test::tx_slot_retries_done(1), 1);
        assert_ne!(b0[1] & 0x08, 0, "FC.Retry must be set on subframe 0");
        assert_ne!(b1[1] & 0x08, 0, "FC.Retry must be set on subframe 1");
        assert!(HOST_MOCK.lock().unwrap().tx_statuses.is_empty());

        // 2. Partial BA bitmap (only seq 10 ACKed, seq 11 missing) recycles f0 and falls back
        //    to 1-subframe normal MPDU (last_tx_was_ampdu == false).
        mmio::mock_set_reg(MAC_TX_BA_HDR_BASE - MAC_TX_SLOT_STRIDE * 1, 10);
        mmio::mock_set_reg(MAC_TX_BA_BM0_BASE - MAC_TX_SLOT_STRIDE * 1, 0b01);
        mmio::mock_set_reg(WIFI_TXQ_GET_STATE_COMPLETE, 1 << 1);
        process_tx_complete();

        assert!(host_test::tx_slot_in_use(1));
        assert_eq!(host_test::tx_slot_retries_done(1), 2);
        assert!(!host_test::tx_slot_last_was_ampdu(1));
        assert_eq!(HOST_MOCK.lock().unwrap().recycled_frames.len(), 1);

        // 3. Stale BA bitmap == 0 left in registers must NOT fail the 1-frame non-A-MPDU completion!
        mmio::mock_set_reg(MAC_TX_BA_BM0_BASE - MAC_TX_SLOT_STRIDE * 1, 0);
        mmio::mock_set_reg(MAC_TX_PMD_BASE - MAC_TX_SLOT_STRIDE * 1, 0);
        mmio::mock_set_reg(WIFI_TXQ_GET_STATE_COMPLETE, 1 << 1);
        process_tx_complete();

        assert!(!host_test::tx_slot_in_use(1));
        let st = HOST_MOCK.lock().unwrap();
        assert_eq!(st.tx_statuses.len(), 1);
        assert!(st.tx_statuses[0].acked);
        assert_eq!(st.tx_statuses[0].rate, 0x10);
        assert_eq!(st.recycled_frames.len(), 2);
    }
}

#[test]
fn test_tx_recoverable_err_retry_fatal_dma_err_no_ack_and_pwctrl_throttle() {
    use rust_crate::ffi::{RS_TX_FLAG_NO_ACK, RS_TX_FLAG_REPORT_STATUS};

    let _guard = TEST_LOCK.lock().unwrap();
    mmio_reset();
    host_reset_mock(32, 1_000_000);
    unsafe {
        host_test::reset_tx_state();

        // 1. Recoverable TX error (bit `slot`) retries, resets DMA owner = 1, sets FC.Retry.
        let mut buf = [0u8; 64];
        buf[0] = 0x88;
        buf[1] = 0x01;
        let mut frame = make_smart_frame(&mut buf, 48, 0x13, RS_TX_FLAG_REPORT_STATUS as u8, 0xff, 3);
        assert!(transmit_80211_frame(&mut frame));
        host_test::tx_slot_clear_dma_owner(1, 0);
        assert_eq!(host_test::tx_slot_dma_owner(1, 0), 0);

        mmio::mock_set_reg(WIFI_TXQ_GET_STATE_ERROR, 1 << 1);
        mmio::mock_set_reg(WIFI_TXQ_GET_STATE_COMPLETE, 1 << 1);
        process_tx_complete();

        assert!(host_test::tx_slot_in_use(1));
        assert_eq!(host_test::tx_slot_retries_done(1), 1);
        assert_eq!(host_test::tx_slot_dma_owner(1, 0), 1);
        assert_ne!(buf[1] & 0x08, 0);

        // 2. TXQ medium/CCA watchdog timeout (bit `16 + slot`, `lmacProcessTxTimeout`) MUST
        //    also retry up to `retries_limit` (3) rather than aborting prematurely, and only
        //    report `acked == false` once all 3 retries are exhausted!
        mmio::mock_set_reg(WIFI_TXQ_GET_STATE_ERROR, 1 << (16 + 1));
        mmio::mock_set_reg(WIFI_TXQ_GET_STATE_COMPLETE, 1 << 1);
        process_tx_complete();
        assert!(host_test::tx_slot_in_use(1));
        assert_eq!(host_test::tx_slot_retries_done(1), 2);

        mmio::mock_set_reg(WIFI_TXQ_GET_STATE_ERROR, 1 << (16 + 1));
        mmio::mock_set_reg(WIFI_TXQ_GET_STATE_COMPLETE, 1 << 1);
        process_tx_complete();
        assert!(host_test::tx_slot_in_use(1));
        assert_eq!(host_test::tx_slot_retries_done(1), 3);

        // Exhausting `retries_limit` (3) on the next timeout completes with `acked == false`.
        mmio::mock_set_reg(WIFI_TXQ_GET_STATE_ERROR, 1 << (16 + 1));
        mmio::mock_set_reg(WIFI_TXQ_GET_STATE_COMPLETE, 1 << 1);
        process_tx_complete();

        assert!(!host_test::tx_slot_in_use(1));
        assert_eq!(HOST_MOCK.lock().unwrap().tx_statuses.len(), 1);
        assert!(!HOST_MOCK.lock().unwrap().tx_statuses[0].acked);
        assert_eq!(HOST_MOCK.lock().unwrap().pwctrl_calls, 1);

        // 3. NO_ACK + REPORT_STATUS with no HW error reports acked == true, and pwctrl is
        //    throttled within 500 ms!
        let mut mc_buf = [0u8; 64];
        mc_buf[0] = 0x88;
        mc_buf[4] = 0xff;
        let mut mc_frame = make_smart_frame(
            &mut mc_buf,
            48,
            0x00,
            (RS_TX_FLAG_NO_ACK | RS_TX_FLAG_REPORT_STATUS) as u8,
            0xff,
            1,
        );
        HOST_MOCK.lock().unwrap().time_us = 1_100_000;
        assert!(transmit_80211_frame(&mut mc_frame));
        mmio::mock_set_reg(WIFI_TXQ_GET_STATE_COMPLETE, 1 << 1);
        process_tx_complete();

        {
            let st = HOST_MOCK.lock().unwrap();
            assert_eq!(st.tx_statuses.len(), 2);
            assert!(st.tx_statuses[1].acked);
            assert_eq!(st.pwctrl_calls, 1, "pwctrl must be throttled for 500 ms");
        }

        // Advance time by >= 500 ms -> next TX completion invokes pwctrl again.
        HOST_MOCK.lock().unwrap().time_us = 1_600_000;
        assert!(transmit_80211_frame(&mut mc_frame));
        mmio::mock_set_reg(WIFI_TXQ_GET_STATE_COMPLETE, 1 << 1);
        process_tx_complete();
        assert_eq!(HOST_MOCK.lock().unwrap().pwctrl_calls, 2);
    }
}

#[test]
fn test_isr_overflow_pending_cause_quiesce_and_reclaim() {
    use rust_crate::ffi::RS_TX_FLAG_REPORT_STATUS;

    let _guard = TEST_LOCK.lock().unwrap();
    mmio_reset();
    host_reset_mock(4, 100_000);
    unsafe {
        host_test::init_event_queue(4);
        host_test::reset_tx_state();

        // When ISR semaphore take fails, DMA interrupt cause is latched in PENDING_DMA_INT_CAUSE.
        HOST_MOCK.lock().unwrap().sem_take_fail = true;
        mmio::mock_set_reg(WIFI_DMA_INT_STATUS, 0x0008_0080);
        wifi_interrupt_handler(ptr::null_mut());
        assert_eq!(host_test::take_pending_dma_int_cause(), 0x0008_0080);

        // When queue send fails, DMA interrupt cause is also latched in PENDING_DMA_INT_CAUSE.
        HOST_MOCK.lock().unwrap().sem_take_fail = false;
        HOST_MOCK.lock().unwrap().queue_send_fail = true;
        mmio::mock_set_reg(WIFI_DMA_INT_STATUS, 0x0000_0100);
        wifi_interrupt_handler(ptr::null_mut());
        assert_eq!(host_test::take_pending_dma_int_cause(), 0x0000_0100);
        HOST_MOCK.lock().unwrap().queue_send_fail = false;

        // Channel switch pauses TX, reclaims active slots, and unpauses afterwards.
        let mut buf = [0u8; 64];
        buf[0] = 0x88;
        let mut frame = make_smart_frame(&mut buf, 48, 0x13, RS_TX_FLAG_REPORT_STATUS as u8, 0xff, 3);
        host_test::set_tx_paused(true);
        assert!(!transmit_80211_frame(&mut frame));
        host_test::set_tx_paused(false);
        assert!(transmit_80211_frame(&mut frame));
        assert!(host_test::tx_slot_in_use(1));

        change_channel_to_ex(6, rs_chan_bw_t::RS_BW_20);
        assert!(!host_test::tx_slot_in_use(1));
        assert_eq!(HOST_MOCK.lock().unwrap().recycled_frames.len(), 1);
        // TX is unpaused after channel switch.
        assert!(transmit_80211_frame(&mut frame));
        assert!(host_test::tx_slot_in_use(1));

        // Reclaim skips slot if COMPLETE bit is already set (no TOCTOU false reclaim).
        HOST_MOCK.lock().unwrap().time_us = 100_000 + TX_SLOT_TIMEOUT_US + 50_000;
        mmio::mock_set_reg(WIFI_TXQ_GET_STATE_COMPLETE, 1 << 1);
        reclaim_tx_errors_and_timeouts(false);
        assert!(host_test::tx_slot_in_use(1));

        // Without COMPLETE bit, aged slot is reclaimed and TX_EN + PLCP0[31:30] are cleared.
        mmio::mock_set_reg(WIFI_TXQ_GET_STATE_COMPLETE, 0);
        reclaim_tx_errors_and_timeouts(false);
        assert!(!host_test::tx_slot_in_use(1));
        assert_eq!(
            mmio::read32(WIFI_TX_CONFIG_BASE - WIFI_TX_CONFIG_STRIDE * 1) & WIFI_TX_CONFIG_TX_EN_BIT,
            0
        );
        assert_eq!(
            mmio::read32(MAC_TX_PLCP0_BASE - MAC_TX_PLCP0_STRIDE * 1) & 0xc000_0000,
            0
        );
    }
}

#[test]
fn test_control_frame_plcp0_no_ack_bar_ba_wait_and_ps_poll_ack_wait() {
    use rust_crate::ffi::{RS_TX_FLAG_AMPDU, RS_TX_FLAG_NO_ACK, RS_TX_FLAG_REPORT_STATUS};

    let _guard = TEST_LOCK.lock().unwrap();
    mmio_reset();
    host_reset_mock(32, 300_000);
    unsafe {
        host_test::reset_tx_state();

        // 1) BlockAck (0x94) — and CTS (0xc4), ACK (0xd4), CF-End (0xe4/0xf4) — submitted
        //    with `flags = 0, retries = 7` must be forced to `RS_TX_FLAG_NO_ACK`,
        //    `retries_limit = 1`, and `ack_wait_bit = 0` in PLCP0 (never stalling on ACK_WAIT).
        for &fc0 in &[0x94u8, 0xc4, 0xd4, 0xe4, 0xf4] {
            let mut ba_buf = [0u8; 32];
            ba_buf[0] = fc0;
            ba_buf[4..10].copy_from_slice(&[0x02, 0x11, 0x22, 0x33, 0x44, 0x55]);
            let mut ba_frame = make_smart_frame(&mut ba_buf, 28, 0x0b, 0, 0xff, 7);
            assert!(transmit_80211_frame(&mut ba_frame));
            assert!(host_test::tx_slot_in_use(0));
            assert_ne!(host_test::tx_slot_flags(0) & (RS_TX_FLAG_NO_ACK as u8), 0);
            assert_eq!(host_test::tx_slot_retries_limit(0), 1);

            let plcp0 = mmio::read32(MAC_TX_PLCP0_BASE);
            assert_eq!(
                plcp0 & (MAC_TX_PLCP0_ACK_WAIT_BIT | MAC_TX_PLCP0_BA_WAIT_BIT),
                0,
                "fc0=0x{fc0:02x} must set ack_wait_bit=0"
            );

            // Even if hardware asserts an error bit, NO_ACK forces single-shot reclaim with 0 retries.
            mmio::mock_set_reg(WIFI_TXQ_GET_STATE_ERROR, 1 << 0);
            mmio::mock_set_reg(WIFI_TXQ_GET_STATE_COMPLETE, 1 << 0);
            process_tx_complete();
            assert!(!host_test::tx_slot_in_use(0));
        }

        // 2) Compressed BAR (0x84) must clear NO_ACK & AMPDU, keep PLCP2/HT-SIG non-AMPDU,
        //    set `MAC_TX_PLCP0_BA_WAIT_BIT` (1 << 25), keep FC.Retry == 0 across retries,
        //    and complete cleanly even when the peer's BlockAck bitmap is 0.
        let mut bar_buf = [0u8; 32];
        bar_buf[0] = 0x84;
        bar_buf[1] = 0x00;
        bar_buf[4..10].copy_from_slice(&[0x02, 0x11, 0x22, 0x33, 0x44, 0x55]);
        let mut bar_frame = make_smart_frame(
            &mut bar_buf,
            20,
            0x13, // HT MCS3 to verify HT-SIG & PLCP2 stay non-AMPDU
            (RS_TX_FLAG_NO_ACK | RS_TX_FLAG_AMPDU | RS_TX_FLAG_REPORT_STATUS) as u8,
            0xff,
            4,
        );
        assert!(transmit_80211_frame(&mut bar_frame));
        assert!(host_test::tx_slot_in_use(0));
        assert_eq!(
            host_test::tx_slot_flags(0) & ((RS_TX_FLAG_NO_ACK | RS_TX_FLAG_AMPDU) as u8),
            0
        );
        assert!(!host_test::tx_slot_last_was_ampdu(0));
        let plcp0_bar = mmio::read32(MAC_TX_PLCP0_BASE);
        assert_eq!(
            plcp0_bar & (MAC_TX_PLCP0_ACK_WAIT_BIT | MAC_TX_PLCP0_BA_WAIT_BIT),
            MAC_TX_PLCP0_BA_WAIT_BIT
        );
        if openmac_idf_sys::IS_ESP32S3 {
            assert_eq!(mmio::read32(MAC_TX_PLCP2_BASE) & 0x0f, 0);
        }
        assert_eq!(mmio::read32(MAC_TX_HT_SIG_BASE) & (1 << 27), 0);

        // Simulate one missed BlockAck (`WIFI_TXQ_GET_STATE_ERROR`) -> BAR retries with BA_WAIT
        // and does NOT corrupt Control frame `fc1` with `FC.Retry` (`0x08`).
        mmio::mock_set_reg(WIFI_TXQ_GET_STATE_ERROR, 1 << 0);
        mmio::mock_set_reg(WIFI_TXQ_GET_STATE_COMPLETE, 1 << 0);
        process_tx_complete();
        assert!(host_test::tx_slot_in_use(0));
        assert_eq!(host_test::tx_slot_retries_done(0), 1);
        assert_eq!(bar_buf[1] & 0x08, 0, "Control frame BAR must keep FC.Retry=0");
        assert_eq!(
            mmio::read32(MAC_TX_PLCP0_BASE)
                & (MAC_TX_PLCP0_ACK_WAIT_BIT | MAC_TX_PLCP0_BA_WAIT_BIT),
            MAC_TX_PLCP0_BA_WAIT_BIT
        );

        // Peer replies with all-zero BlockAck bitmap -> BAR succeeds!
        mmio::mock_set_reg(MAC_TX_BA_BM0_BASE, 0);
        mmio::mock_set_reg(MAC_TX_BA_BM1_BASE, 0);
        mmio::mock_set_reg(MAC_TX_PMD_BASE, 0);
        mmio::mock_set_reg(WIFI_TXQ_GET_STATE_COMPLETE, 1 << 0);
        process_tx_complete();
        assert!(!host_test::tx_slot_in_use(0));
        assert!(HOST_MOCK.lock().unwrap().tx_statuses.last().unwrap().acked);

        // 3) PS-Poll (0xa4) keeps `!NO_ACK`, sets `MAC_TX_PLCP0_ACK_WAIT_BIT` (1 << 24),
        //    and preserves its AID field in bytes [2..4] verbatim.
        let mut psp_buf = [0u8; 24];
        psp_buf[0] = 0xa4;
        psp_buf[1] = 0x00;
        psp_buf[2] = 0x02;
        psp_buf[3] = 0xc0; // AID = 2 | 0xc000
        psp_buf[4..10].copy_from_slice(&[0x02, 0x11, 0x22, 0x33, 0x44, 0x55]);
        let mut psp_frame = make_smart_frame(
            &mut psp_buf,
            16,
            0x00,
            RS_TX_FLAG_NO_ACK as u8, // even if caller mis-flagged NO_ACK, PS-Poll awaits ACK
            0xff,
            3,
        );
        assert!(transmit_80211_frame(&mut psp_frame));
        assert!(host_test::tx_slot_in_use(0));
        assert_eq!(host_test::tx_slot_flags(0) & (RS_TX_FLAG_NO_ACK as u8), 0);
        let plcp0_psp = mmio::read32(MAC_TX_PLCP0_BASE);
        assert_eq!(
            plcp0_psp & (MAC_TX_PLCP0_ACK_WAIT_BIT | MAC_TX_PLCP0_BA_WAIT_BIT),
            MAC_TX_PLCP0_ACK_WAIT_BIT
        );
        assert_eq!([psp_buf[2], psp_buf[3]], [0x02, 0xc0]);
        assert_eq!(mmio::read32(MAC_TX_DURATION_BASE), 0xc002_c002);

        mmio::mock_set_reg(WIFI_TXQ_GET_STATE_COMPLETE, 1 << 0);
        process_tx_complete();
        assert!(!host_test::tx_slot_in_use(0));
    }
}

#[test]
fn test_txq_timeout_retries_pre_air_own1_rearms_and_rx_watchdog_reseeds_base_dscr() {
    use rust_crate::ffi::{
        dma_list_item, wifi_promiscuous_pkt_openmac_t, RS_TX_FLAG_NO_ACK, RS_TX_FLAG_REPORT_STATUS,
    };

    let _guard = TEST_LOCK.lock().unwrap();
    mmio_reset();
    host_reset_mock(32, 500_000);
    unsafe {
        host_test::reset_tx_state();
        host_test::reset_timeout_reclaim_count();
        host_test::reset_ba_state();

        // (a) `1 << (16 + slot)` (`lmacProcessTxTimeout` TXQ medium/CCA watchdog timeout)
        //     with `COMPLETE == 0` in `reclaim_tx_errors_and_timeouts` MUST retry unicast
        //     frames instead of aborting with 0 retries.
        let mut uni_buf = [0u8; 64];
        uni_buf[0] = 0x88;
        uni_buf[1] = 0x01;
        uni_buf[4..10].copy_from_slice(&[0x02, 0x22, 0x33, 0x44, 0x55, 0x66]);
        let mut uni_frame =
            make_smart_frame(&mut uni_buf, 48, 0x1e, RS_TX_FLAG_REPORT_STATUS as u8, 0xff, 4);
        assert!(transmit_80211_frame(&mut uni_frame));
        assert!(host_test::tx_slot_in_use(1));

        mmio::mock_set_reg(WIFI_TXQ_GET_STATE_ERROR, 1 << (16 + 1));
        mmio::mock_set_reg(WIFI_TXQ_GET_STATE_COMPLETE, 0);
        reclaim_tx_errors_and_timeouts(false);
        assert!(
            host_test::tx_slot_in_use(1),
            "TXQ medium timeout (1 << (16 + slot)) must retry rather than abort"
        );
        assert_eq!(host_test::tx_slot_retries_done(1), 1);
        assert_eq!(host_test::timeout_reclaim_count(), 0);
        mmio::mock_set_reg(WIFI_TXQ_GET_STATE_COMPLETE, 1 << 1);
        process_tx_complete();
        assert!(!host_test::tx_slot_in_use(1));

        // (b1) Pre-air virtual/PTI collision (`err = 1 << slot`, `own == 1`, `COMPLETE == 0`,
        //      `TX_EN == 0` while `plcp0[31:30] == 0xc000_0000` stays set even at `age = 100 us`)
        //      re-arms `RS_TX_FLAG_NO_ACK` multicast QoS Data up to 3 times without setting
        //      `FC.Retry` or logging `reclaimed stuck tx slot (hw_err)`.
        let mut mc_buf = [0u8; 64];
        mc_buf[0] = 0x88;
        mc_buf[1] = 0x02;
        mc_buf[4..10].copy_from_slice(&[0xff; 6]);
        let mut mc_frame = make_smart_frame(&mut mc_buf, 48, 0x00, RS_TX_FLAG_NO_ACK as u8, 0xff, 1);
        HOST_MOCK.lock().unwrap().time_us = 600_000;
        assert!(transmit_80211_frame(&mut mc_frame));
        assert!(host_test::tx_slot_in_use(1));
        assert_eq!(host_test::tx_slot_dma_owner(1, 0), 1);

        for attempt in 1..=3u8 {
            // Silicon keeps `plcp0[31:30] = 0xc000_0000` set and clears `WIFI_TX_CONFIG_TX_EN_BIT`.
            mmio::clear_bits32(
                WIFI_TX_CONFIG_BASE - WIFI_TX_CONFIG_STRIDE * 1,
                WIFI_TX_CONFIG_TX_EN_BIT,
            );
            mmio::set_bits32(MAC_TX_PLCP0_BASE - MAC_TX_PLCP0_STRIDE * 1, 0xc000_0000);
            mmio::mock_set_reg(WIFI_TXQ_GET_STATE_ERROR, 1 << 1);
            mmio::mock_set_reg(WIFI_TXQ_GET_STATE_COMPLETE, 0);
            HOST_MOCK.lock().unwrap().time_us += 100; // < 450 us: relies on `tx_cfg_idle`!
            reclaim_tx_errors_and_timeouts(false);

            assert!(host_test::tx_slot_in_use(1), "NO_ACK own==1 must re-arm on attempt {attempt}");
            assert_eq!(host_test::tx_slot_pre_air_rearms(1), attempt);
            assert_eq!(host_test::tx_slot_retries_done(1), 0);
            assert_eq!(mc_buf[1] & 0x08, 0, "pre-air re-arm must not set FC.Retry");
            assert_eq!(host_test::timeout_reclaim_count(), 0);
            assert_ne!(
                mmio::read32(WIFI_TX_CONFIG_BASE - WIFI_TX_CONFIG_STRIDE * 1)
                    & WIFI_TX_CONFIG_TX_EN_BIT,
                0
            );
        }

        // 4th consecutive `own == 1` collision on `NO_ACK` exceeds 3 pre-air re-arms and reclaims cleanly.
        mmio::clear_bits32(
            WIFI_TX_CONFIG_BASE - WIFI_TX_CONFIG_STRIDE * 1,
            WIFI_TX_CONFIG_TX_EN_BIT,
        );
        mmio::mock_set_reg(WIFI_TXQ_GET_STATE_ERROR, 1 << 1);
        reclaim_tx_errors_and_timeouts(false);
        assert!(!host_test::tx_slot_in_use(1));
        assert_eq!(host_test::timeout_reclaim_count(), 1);

        // (b2) Pre-air virtual/PTI collision (`own == 1`) on unicast QoS Data also re-arms 3x
        //      with `retries_done == 0`, `FC.Retry == 0`, and original MCS rate intact!
        let mut u2_buf = [0u8; 64];
        u2_buf[0] = 0x88;
        u2_buf[1] = 0x01;
        u2_buf[4..10].copy_from_slice(&[0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee]);
        let mut u2_frame =
            make_smart_frame(&mut u2_buf, 48, 0x1f, RS_TX_FLAG_REPORT_STATUS as u8, 0xff, 7);
        assert!(transmit_80211_frame(&mut u2_frame));
        for attempt in 1..=3u8 {
            mmio::clear_bits32(
                WIFI_TX_CONFIG_BASE - WIFI_TX_CONFIG_STRIDE * 1,
                WIFI_TX_CONFIG_TX_EN_BIT,
            );
            mmio::mock_set_reg(WIFI_TXQ_GET_STATE_ERROR, 1 << 1);
            reclaim_tx_errors_and_timeouts(false);
            assert!(host_test::tx_slot_in_use(1));
            assert_eq!(host_test::tx_slot_pre_air_rearms(1), attempt);
            assert_eq!(host_test::tx_slot_retries_done(1), 0);
            assert_eq!(host_test::tx_slot_rate(1), 0x1f);
            assert_eq!(u2_buf[1] & 0x08, 0);
        }
        mmio::mock_set_reg(WIFI_TXQ_GET_STATE_COMPLETE, 1 << 1);
        process_tx_complete();
        assert!(!host_test::tx_slot_in_use(1));

        // (c) `check_rx_idle_watchdog` MUST reload `WIFI_BASE_RX_DSCR` AFTER `init_mac()`
        //     even when `diag_chain_len > 0` (live populated RX descriptor ring)!
        let mut pkt0 = std::mem::zeroed::<wifi_promiscuous_pkt_openmac_t>();
        let mut pkt1 = std::mem::zeroed::<wifi_promiscuous_pkt_openmac_t>();
        let mut items: [dma_list_item; 2] = std::mem::zeroed();
        items[0].set_size(RX_BUFFER_SIZE as u16);
        items[0].set_owner(1);
        items[0].set_has_data(0);
        items[0].packet = &mut pkt0 as *mut wifi_promiscuous_pkt_openmac_t;
        items[0].next = &mut items[1] as *mut dma_list_item;

        items[1].set_size(RX_BUFFER_SIZE as u16);
        items[1].set_owner(1);
        items[1].set_has_data(0);
        items[1].packet = &mut pkt1 as *mut wifi_promiscuous_pkt_openmac_t;
        items[1].next = ptr::null_mut();

        host_test::set_rx_chain_bounds(
            &mut items[0] as *mut dma_list_item,
            &mut items[1] as *mut dma_list_item,
        );
        mmio::mock_set_reg(WIFI_BASE_RX_DSCR, 0);
        mmio::mock_set_reg(WIFI_MAC_BITMASK_084, 0);
        HOST_MOCK.lock().unwrap().time_us = 6_000_000;

        assert!(check_rx_idle_watchdog(6_000_000));
        assert_eq!(
            mmio::read32(WIFI_BASE_RX_DSCR),
            (&items[0] as *const dma_list_item as usize) as u32,
            "WIFI_BASE_RX_DSCR must be reloaded after init_mac() even when diag_chain_len > 0"
        );
        assert_ne!(mmio::read32(WIFI_MAC_BITMASK_084) & 0x8000_0000, 0);

        host_test::set_rx_chain_bounds(ptr::null_mut(), ptr::null_mut());
    }
}
