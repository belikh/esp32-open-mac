use core::ffi::c_void;
use core::ptr;
use openmac_wifi::bindings::*;
use openmac_wifi::platform::{reset_mocks, rs_wifi_scan_record_t, with_mock};
use openmac_wifi::*;
use std::sync::Mutex;

static TEST_LOCK: Mutex<()> = Mutex::new(());

fn copy_str(dst: &mut [u8], s: &str) {
    dst.fill(0);
    let bytes = s.as_bytes();
    dst[..bytes.len()].copy_from_slice(bytes);
}

fn cstr_bytes(buf: &[u8]) -> &[u8] {
    let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    &buf[..end]
}

#[test]
fn test_init_deinit_mode_and_config() {
    let _guard = TEST_LOCK.lock().unwrap();
    reset_state_for_test();
    reset_mocks();

    unsafe {
        /* Calls before init fail with ESP_ERR_WIFI_NOT_INIT */
        let mut mode = wifi_mode_t_WIFI_MODE_NULL;
        assert_eq!(esp_wifi_get_mode(&mut mode), OPENMAC_ESP_ERR_WIFI_NOT_INIT);
        assert_eq!(esp_wifi_start(), OPENMAC_ESP_ERR_WIFI_NOT_INIT);
        assert_eq!(esp_wifi_deinit(), OPENMAC_ESP_ERR_WIFI_NOT_INIT);

        /* Invalid init config rejected */
        let mut bad_cfg = wifi_init_config_default();
        bad_cfg.magic = 0;
        assert_eq!(esp_wifi_init(ptr::null()), OPENMAC_ESP_ERR_INVALID_ARG);
        assert_eq!(esp_wifi_init(&bad_cfg), OPENMAC_ESP_ERR_INVALID_ARG);

        /* Valid WIFI_INIT_CONFIG_DEFAULT() init */
        let init_cfg = wifi_init_config_default();
        assert_eq!(init_cfg.magic, OPENMAC_WIFI_INIT_CONFIG_MAGIC);
        assert_eq!(init_cfg.osi_funcs, core::ptr::addr_of_mut!(g_wifi_osi_funcs));
        assert_eq!(esp_wifi_init(&init_cfg), OPENMAC_ESP_OK);
        with_mock(|m| {
            assert_eq!(m.hw_started_calls, 1);
            assert_eq!(m.last_event_id, wifi_event_t_WIFI_EVENT_WIFI_READY as i32);
        });

        /* MAC address get/set + multicast rejection */
        let mut mac = [0u8; 6];
        assert_eq!(
            esp_wifi_get_mac(wifi_interface_t_WIFI_IF_STA, mac.as_mut_ptr()),
            OPENMAC_ESP_OK
        );
        assert!(mac[0] == 0x02 && mac[5] == 0x01);
        assert_eq!(
            esp_wifi_get_mac(wifi_interface_t_WIFI_IF_AP, mac.as_mut_ptr()),
            OPENMAC_ESP_OK
        );
        assert!(mac[0] == 0x02 && mac[5] == 0x02);

        let mcast_mac: [u8; 6] = [0x01, 0x00, 0x5e, 0x00, 0x00, 0x01];
        assert_eq!(
            esp_wifi_set_mac(wifi_interface_t_WIFI_IF_STA, mcast_mac.as_ptr()),
            OPENMAC_ESP_ERR_WIFI_MAC
        );
        let custom_mac: [u8; 6] = [0x02, 0x12, 0x34, 0x56, 0x78, 0x9a];
        assert_eq!(
            esp_wifi_set_mac(wifi_interface_t_WIFI_IF_STA, custom_mac.as_ptr()),
            OPENMAC_ESP_OK
        );
        assert_eq!(
            esp_wifi_get_mac(wifi_interface_t_WIFI_IF_STA, mac.as_mut_ptr()),
            OPENMAC_ESP_OK
        );
        assert_eq!(mac, custom_mac);

        /* Mode switching and runtime cfg check */
        assert_eq!(esp_wifi_set_mode(wifi_mode_t_WIFI_MODE_APSTA), OPENMAC_ESP_OK);
        assert_eq!(esp_wifi_get_mode(&mut mode), OPENMAC_ESP_OK);
        assert_eq!(mode, wifi_mode_t_WIFI_MODE_APSTA);
        let mut rcfg: rs_openmac_cfg_t = core::mem::zeroed();
        assert!(openmac_wifi_get_runtime_cfg(&mut rcfg));
        assert_eq!(rcfg.mode, rs_operating_mode_t_RS_MODE_APSTA);

        /* STA & AP configuration round-trip + short password validation */
        let mut sta_cfg: wifi_config_t = core::mem::zeroed();
        copy_str(&mut sta_cfg.sta.ssid, "lab-ap");
        copy_str(&mut sta_cfg.sta.password, "123");
        sta_cfg.sta.threshold.authmode = wifi_auth_mode_t_WIFI_AUTH_WPA3_PSK;
        assert_eq!(
            esp_wifi_set_config(wifi_interface_t_WIFI_IF_STA, &mut sta_cfg),
            OPENMAC_ESP_ERR_WIFI_PASSWORD
        );

        copy_str(&mut sta_cfg.sta.password, "supersecret99");
        sta_cfg.sta.channel = 6;
        sta_cfg.sta.pmf_cfg.required = true;
        assert_eq!(
            esp_wifi_set_config(wifi_interface_t_WIFI_IF_STA, &mut sta_cfg),
            OPENMAC_ESP_OK
        );

        let mut sta_got: wifi_config_t = core::mem::zeroed();
        assert_eq!(
            esp_wifi_get_config(wifi_interface_t_WIFI_IF_STA, &mut sta_got),
            OPENMAC_ESP_OK
        );
        assert_eq!(cstr_bytes(&sta_got.sta.ssid), b"lab-ap");
        assert_eq!(cstr_bytes(&sta_got.sta.password), b"supersecret99");
        assert_eq!(sta_got.sta.channel, 6);
        assert_eq!(
            sta_got.sta.threshold.authmode,
            wifi_auth_mode_t_WIFI_AUTH_WPA3_PSK
        );
        assert!(sta_got.sta.pmf_cfg.required);

        assert!(openmac_wifi_get_runtime_cfg(&mut rcfg));
        assert_eq!(rcfg.sta_auth_mode, rs_auth_mode_t_RS_AUTH_WPA3_SAE);
        assert!(rcfg.sta_pmf_required);

        let mut ap_cfg: wifi_config_t = core::mem::zeroed();
        copy_str(&mut ap_cfg.ap.ssid, "openmac-ap");
        copy_str(&mut ap_cfg.ap.password, "ap-password");
        ap_cfg.ap.authmode = wifi_auth_mode_t_WIFI_AUTH_WPA2_PSK;
        ap_cfg.ap.channel = 11;
        ap_cfg.ap.max_connection = 4;
        assert_eq!(
            esp_wifi_set_config(wifi_interface_t_WIFI_IF_AP, &mut ap_cfg),
            OPENMAC_ESP_OK
        );

        let mut ap_got: wifi_config_t = core::mem::zeroed();
        assert_eq!(
            esp_wifi_get_config(wifi_interface_t_WIFI_IF_AP, &mut ap_got),
            OPENMAC_ESP_OK
        );
        assert_eq!(cstr_bytes(&ap_got.ap.ssid), b"openmac-ap");
        assert_eq!(ap_got.ap.max_connection, 4);
        assert_eq!(ap_got.ap.channel, 11);

        /* wifi_init log level helper */
        assert_eq!(
            esp_wifi_internal_set_log_level(wifi_log_level_t_WIFI_LOG_DEBUG),
            OPENMAC_ESP_OK
        );
        with_mock(|m| {
            assert_eq!(m.last_log_level, esp_log_level_t_ESP_LOG_DEBUG);
        });
        assert_eq!(
            esp_wifi_internal_set_log_level(99 as wifi_log_level_t),
            OPENMAC_ESP_ERR_INVALID_ARG
        );

        assert_eq!(esp_wifi_deinit(), OPENMAC_ESP_OK);
    }
}

#[test]
fn test_start_stop_connect_scan_channel_and_events() {
    let _guard = TEST_LOCK.lock().unwrap();
    reset_state_for_test();
    reset_mocks();

    unsafe {
        let init_cfg = wifi_init_config_default();
        assert_eq!(esp_wifi_init(&init_cfg), OPENMAC_ESP_OK);

        /* Connect/scan fail before start */
        assert_eq!(esp_wifi_connect(), OPENMAC_ESP_ERR_WIFI_NOT_STARTED);
        assert_eq!(
            esp_wifi_scan_start(ptr::null(), false),
            OPENMAC_ESP_ERR_WIFI_NOT_STARTED
        );

        assert_eq!(esp_wifi_set_mode(wifi_mode_t_WIFI_MODE_STA), OPENMAC_ESP_OK);
        assert_eq!(esp_wifi_start(), OPENMAC_ESP_OK);

        /* Connect & disconnect push commands */
        with_mock(|m| m.cmd_count = 0);
        assert_eq!(esp_wifi_connect(), OPENMAC_ESP_OK);
        with_mock(|m| {
            assert_eq!(m.cmd_count, 1);
            assert_eq!(m.cmds[0].cmd, rs_mac_cmd_type_t_RS_MAC_CMD_STA_CONNECT);
        });
        assert_eq!(esp_wifi_disconnect(), OPENMAC_ESP_OK);
        with_mock(|m| {
            assert_eq!(m.cmd_count, 2);
            assert_eq!(m.cmds[1].cmd, rs_mac_cmd_type_t_RS_MAC_CMD_STA_DISCONNECT);
        });

        /* Scan: non-blocking timeout vs blocking completion, RSSI sorting, and record consumption */
        let mut scan_cfg: wifi_scan_config_t = core::mem::zeroed();
        scan_cfg.channel = 0;
        scan_cfg.scan_type = wifi_scan_type_t_WIFI_SCAN_TYPE_ACTIVE;
        with_mock(|m| m.auto_complete_scan = false);
        assert_eq!(
            esp_wifi_scan_start(&scan_cfg, true),
            OPENMAC_ESP_ERR_WIFI_TIMEOUT
        );

        with_mock(|m| {
            m.scan_count = 2;
            m.scan_recs = [rs_wifi_scan_record_t::zeroed(); 4];
            m.scan_recs[0].bssid = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];
            copy_str(&mut m.scan_recs[0].ssid, "weak-ap");
            m.scan_recs[0].channel = 1;
            m.scan_recs[0].rssi = -78;
            m.scan_recs[0].authmode = wifi_auth_mode_t_WIFI_AUTH_WPA2_PSK as u32;

            m.scan_recs[1].bssid = [0x02, 0x00, 0x00, 0x00, 0x00, 0x02];
            copy_str(&mut m.scan_recs[1].ssid, "strong-ap");
            m.scan_recs[1].channel = 6;
            m.scan_recs[1].rssi = -42;
            m.scan_recs[1].authmode = wifi_auth_mode_t_WIFI_AUTH_WPA3_PSK as u32;
            m.scan_recs[1].ht_capable = 1;
            m.scan_recs[1].ht40_capable = 1;

            m.auto_complete_scan = true;
        });
        assert_eq!(esp_wifi_scan_start(&scan_cfg, true), OPENMAC_ESP_OK);

        let mut ap_num: u16 = 0;
        assert_eq!(esp_wifi_scan_get_ap_num(&mut ap_num), OPENMAC_ESP_OK);
        assert_eq!(ap_num, 2);

        let mut recs: [wifi_ap_record_t; 2] = core::mem::zeroed();
        let mut req_num: u16 = 2;
        assert_eq!(
            esp_wifi_scan_get_ap_records(&mut req_num, recs.as_mut_ptr()),
            OPENMAC_ESP_OK
        );
        assert_eq!(req_num, 2);
        /* Sorted strongest RSSI first */
        assert_eq!(cstr_bytes(&recs[0].ssid), b"strong-ap");
        assert_eq!(recs[0].rssi, -42);
        assert_eq!(recs[0].bandwidth, wifi_bandwidth_t_WIFI_BW_HT40);
        assert_eq!(cstr_bytes(&recs[1].ssid), b"weak-ap");

        /* Second query reports 0 until next scan */
        assert_eq!(esp_wifi_scan_get_ap_num(&mut ap_num), OPENMAC_ESP_OK);
        assert_eq!(ap_num, 0);

        /* STA AP info + RSSI before and after association */
        let mut cur_ap: wifi_ap_record_t = core::mem::zeroed();
        let mut cur_rssi: core::ffi::c_int = 0;
        assert_eq!(
            esp_wifi_sta_get_ap_info(&mut cur_ap),
            OPENMAC_ESP_ERR_WIFI_NOT_CONNECT
        );
        assert_eq!(esp_wifi_sta_get_rssi(&mut cur_rssi), OPENMAC_ESP_FAIL);

        with_mock(|m| {
            m.sta_connected = true;
            m.sta_ap = m.scan_recs[1];
            m.sta_rssi = -41;
        });
        assert_eq!(esp_wifi_sta_get_ap_info(&mut cur_ap), OPENMAC_ESP_OK);
        assert_eq!(cstr_bytes(&cur_ap.ssid), b"strong-ap");
        assert_eq!(esp_wifi_sta_get_rssi(&mut cur_rssi), OPENMAC_ESP_OK);
        assert_eq!(cur_rssi, -41);

        /* Channel set/get validation */
        assert_eq!(
            esp_wifi_set_channel(0, wifi_second_chan_t_WIFI_SECOND_CHAN_NONE),
            OPENMAC_ESP_ERR_INVALID_ARG
        );
        assert_eq!(
            esp_wifi_set_channel(10, wifi_second_chan_t_WIFI_SECOND_CHAN_ABOVE),
            OPENMAC_ESP_ERR_INVALID_ARG
        );
        assert_eq!(
            esp_wifi_set_channel(4, wifi_second_chan_t_WIFI_SECOND_CHAN_BELOW),
            OPENMAC_ESP_ERR_INVALID_ARG
        );
        assert_eq!(
            esp_wifi_set_channel(6, wifi_second_chan_t_WIFI_SECOND_CHAN_ABOVE),
            OPENMAC_ESP_OK
        );

        let mut ch: u8 = 0;
        let mut sec = wifi_second_chan_t_WIFI_SECOND_CHAN_NONE;
        assert_eq!(esp_wifi_get_channel(&mut ch, &mut sec), OPENMAC_ESP_OK);
        assert_eq!(ch, 6);
        assert_eq!(sec, wifi_second_chan_t_WIFI_SECOND_CHAN_ABOVE);

        assert_eq!(
            esp_wifi_set_channel(11, wifi_second_chan_t_WIFI_SECOND_CHAN_BELOW),
            OPENMAC_ESP_OK
        );
        assert_eq!(esp_wifi_get_channel(&mut ch, &mut sec), OPENMAC_ESP_OK);
        assert_eq!(ch, 11);
        assert_eq!(sec, wifi_second_chan_t_WIFI_SECOND_CHAN_BELOW);

        /* Event tracking: STA connected/disconnected, AP client AID, probe req mask, mesh helper */
        let mut ev_conn: wifi_event_sta_connected_t = core::mem::zeroed();
        ev_conn.aid = 7;
        openmac_wifi_post_event(
            wifi_event_t_WIFI_EVENT_STA_CONNECTED as i32,
            &ev_conn as *const _ as *const c_void,
            core::mem::size_of::<wifi_event_sta_connected_t>(),
        );
        let mut sta_aid: u16 = 0;
        assert_eq!(esp_wifi_sta_get_aid(&mut sta_aid), OPENMAC_ESP_OK);
        assert_eq!(sta_aid, 7);
        openmac_wifi_post_event(
            wifi_event_t_WIFI_EVENT_STA_DISCONNECTED as i32,
            ptr::null(),
            0,
        );
        assert_eq!(esp_wifi_sta_get_aid(&mut sta_aid), OPENMAC_ESP_OK);
        assert_eq!(sta_aid, 0);

        let posts_before = with_mock(|m| m.event_posts);
        openmac_wifi_post_event(
            wifi_event_t_WIFI_EVENT_AP_PROBEREQRECVED as i32,
            ptr::null(),
            0,
        );
        assert_eq!(with_mock(|m| m.event_posts), posts_before); /* masked by default */

        assert_eq!(
            esp_wifi_set_mode(wifi_mode_t_WIFI_MODE_APSTA),
            OPENMAC_ESP_OK
        );
        let mut ap_ev: wifi_event_ap_staconnected_t = core::mem::zeroed();
        ap_ev.mac = [0x02, 0xde, 0xad, 0xbe, 0xef, 0x01];
        ap_ev.aid = 3;
        openmac_wifi_post_event(
            wifi_event_t_WIFI_EVENT_AP_STACONNECTED as i32,
            &ap_ev as *const _ as *const c_void,
            core::mem::size_of::<wifi_event_ap_staconnected_t>(),
        );
        let mut found_aid: u16 = 0;
        assert_eq!(
            esp_wifi_ap_get_sta_aid(ap_ev.mac.as_ptr(), &mut found_aid),
            OPENMAC_ESP_OK
        );
        assert_eq!(found_aid, 3);
        assert_eq!(esp_wifi_deauth_sta(3), OPENMAC_ESP_OK);

        assert_eq!(
            openmac_wifi_set_mesh_mode(c"test-mesh".as_ptr(), c"mesh-secret-123".as_ptr(), true),
            OPENMAC_ESP_OK
        );
        // ESPHome WiFiComponent calling esp_wifi_set_mode(STA) must not clobber RS_MODE_MESH!
        assert_eq!(esp_wifi_set_mode(wifi_mode_t_WIFI_MODE_STA), OPENMAC_ESP_OK);
        let mut rcfg: rs_openmac_cfg_t = core::mem::zeroed();
        assert!(openmac_wifi_get_runtime_cfg(&mut rcfg));
        assert_eq!(rcfg.mode, rs_operating_mode_t_RS_MODE_MESH);
        assert!(rcfg.mesh_is_root);
        assert!(rcfg.mesh_sae_enable);

        assert!(!openmac_wifi::wifi_api::openmac_wifi_is_mesh_connected());
        openmac_wifi::wifi_api::openmac_wifi_notify_mesh_link(true);
        assert!(openmac_wifi::wifi_api::openmac_wifi_is_mesh_connected());
        assert_eq!(esp_wifi_sta_get_aid(&mut sta_aid), OPENMAC_ESP_OK);
        assert_eq!(sta_aid, 1);
        openmac_wifi::wifi_api::openmac_wifi_notify_mesh_link(false);
        assert!(!openmac_wifi::wifi_api::openmac_wifi_is_mesh_connected());
        assert_eq!(esp_wifi_sta_get_aid(&mut sta_aid), OPENMAC_ESP_OK);
        assert_eq!(sta_aid, 0);

        assert_eq!(esp_wifi_stop(), OPENMAC_ESP_OK);
        assert_eq!(esp_wifi_deinit(), OPENMAC_ESP_OK);
    }
}

#[test]
fn test_mesh_locked_runtime_mode_forced_switch() {
    let _guard = TEST_LOCK.lock().unwrap();
    reset_state_for_test();
    reset_mocks();

    unsafe {
        let init_cfg = wifi_init_config_default();
        assert_eq!(esp_wifi_init(&init_cfg), OPENMAC_ESP_OK);
        assert_eq!(
            openmac_wifi_set_mesh_mode(c"test-mesh".as_ptr(), c"mesh-secret-123".as_ptr(), true),
            OPENMAC_ESP_OK
        );
        assert_eq!(esp_wifi_start(), OPENMAC_ESP_OK);

        // The gated path still protects a running mesh from generic callers.
        assert_eq!(esp_wifi_set_mode(wifi_mode_t_WIFI_MODE_STA), OPENMAC_ESP_OK);
        let mut rcfg: rs_openmac_cfg_t = core::mem::zeroed();
        assert!(openmac_wifi_get_runtime_cfg(&mut rcfg));
        assert_eq!(rcfg.mode, rs_operating_mode_t_RS_MODE_MESH);

        // The explicit bench-CLI path forces a real runtime transition.
        assert_eq!(
            openmac_wifi_set_runtime_mode(wifi_mode_t_WIFI_MODE_STA),
            OPENMAC_ESP_OK
        );
        assert!(openmac_wifi_get_runtime_cfg(&mut rcfg));
        assert_eq!(rcfg.mode, rs_operating_mode_t_RS_MODE_STA);
        let mut m2 = wifi_mode_t_WIFI_MODE_NULL;
        assert_eq!(esp_wifi_get_mode(&mut m2), OPENMAC_ESP_OK);
        assert_eq!(m2, wifi_mode_t_WIFI_MODE_STA);

        assert_eq!(esp_wifi_stop(), OPENMAC_ESP_OK);
        assert_eq!(esp_wifi_deinit(), OPENMAC_ESP_OK);
    }
}

#[test]
fn test_80211_tx_and_netif_backpressure() {
    let _guard = TEST_LOCK.lock().unwrap();
    reset_state_for_test();
    reset_mocks();

    unsafe {
        let mut frame = [0u8; 32];
        frame[0] = 0x80; // Management Beacon
        frame[4..10].copy_from_slice(&[0xff; 6]); // Broadcast RA
        frame[22] = 0x05; // Fragment number 5

        // Rejected before init & start.
        assert_eq!(
            esp_wifi_80211_tx(
                wifi_interface_t_WIFI_IF_STA,
                frame.as_ptr() as *const c_void,
                frame.len() as core::ffi::c_int,
                true,
            ),
            OPENMAC_ESP_ERR_WIFI_NOT_INIT
        );

        let init_cfg = wifi_init_config_default();
        assert_eq!(esp_wifi_init(&init_cfg), OPENMAC_ESP_OK);
        assert_eq!(
            esp_wifi_80211_tx(
                wifi_interface_t_WIFI_IF_STA,
                frame.as_ptr() as *const c_void,
                frame.len() as core::ffi::c_int,
                true,
            ),
            OPENMAC_ESP_ERR_WIFI_NOT_STARTED
        );

        assert_eq!(esp_wifi_set_mode(wifi_mode_t_WIFI_MODE_STA), OPENMAC_ESP_OK);
        assert_eq!(esp_wifi_start(), OPENMAC_ESP_OK);

        // Rejects too-short frame and buffer larger than smart frame payload_size - 4.
        assert_eq!(
            esp_wifi_80211_tx(
                wifi_interface_t_WIFI_IF_STA,
                frame.as_ptr() as *const c_void,
                23,
                true,
            ),
            OPENMAC_ESP_ERR_INVALID_ARG
        );
        with_mock(|m| m.smart_frame_payload_size = 34); // 32 + 4 = 36 > 34
        assert_eq!(
            esp_wifi_80211_tx(
                wifi_interface_t_WIFI_IF_STA,
                frame.as_ptr() as *const c_void,
                32,
                true,
            ),
            OPENMAC_ESP_ERR_INVALID_ARG
        );
        assert_eq!(with_mock(|m| m.recycled_smart_frames), 1);
        with_mock(|m| m.smart_frame_payload_size = 1600);

        // Broadcast management frame: appends 4 zero FCS bytes, sets NO_ACK, assigns monotonic seq.
        assert_eq!(
            esp_wifi_80211_tx(
                wifi_interface_t_WIFI_IF_STA,
                frame.as_ptr() as *const c_void,
                32,
                true,
            ),
            OPENMAC_ESP_OK
        );
        with_mock(|m| {
            assert_eq!(m.tx_80211_calls, 1);
            assert_eq!(m.last_tx_80211_len, 36);
            assert_eq!(m.last_tx_80211_flags, OPENMAC_RS_TX_FLAG_NO_ACK);
            assert_eq!(&m.last_tx_80211_buf[32..36], &[0, 0, 0, 0]);
            let sc = u16::from_le_bytes([m.last_tx_80211_buf[22], m.last_tx_80211_buf[23]]);
            assert_eq!(sc & 0x0f, 5);
            assert_eq!(sc >> 4, 0);
        });

        // Second unicast frame gets seq = 1 and RS_TX_FLAG_NONE.
        frame[4..10].copy_from_slice(&[0x02, 0x11, 0x22, 0x33, 0x44, 0x55]);
        assert_eq!(
            esp_wifi_80211_tx(
                wifi_interface_t_WIFI_IF_STA,
                frame.as_ptr() as *const c_void,
                32,
                true,
            ),
            OPENMAC_ESP_OK
        );
        with_mock(|m| {
            assert_eq!(m.last_tx_80211_flags, OPENMAC_RS_TX_FLAG_NONE);
            let sc = u16::from_le_bytes([m.last_tx_80211_buf[22], m.last_tx_80211_buf[23]]);
            assert_eq!(sc >> 4, 1);
        });

        // Control frame (ftype == 1) does NOT have bytes 22..24 overwritten even when en_sys_seq == true.
        let mut ctrl = [0u8; 24];
        ctrl[0] = 0x84; // BAR (control)
        ctrl[4..10].copy_from_slice(&[0x02, 0x11, 0x22, 0x33, 0x44, 0x55]);
        ctrl[22] = 0xAB;
        ctrl[23] = 0xCD;
        assert_eq!(
            esp_wifi_80211_tx(
                wifi_interface_t_WIFI_IF_STA,
                ctrl.as_ptr() as *const c_void,
                24,
                true,
            ),
            OPENMAC_ESP_OK
        );
        with_mock(|m| {
            assert_eq!(m.last_tx_80211_buf[22], 0xAB);
            assert_eq!(m.last_tx_80211_buf[23], 0xCD);
        });

        // TX submission failure recycles smart frame and returns OPENMAC_ESP_ERR_NO_MEM.
        with_mock(|m| {
            m.tx_80211_ok = false;
            m.recycled_smart_frames = 0;
        });
        assert_eq!(
            esp_wifi_80211_tx(
                wifi_interface_t_WIFI_IF_STA,
                frame.as_ptr() as *const c_void,
                32,
                false,
            ),
            OPENMAC_ESP_ERR_NO_MEM
        );
        assert_eq!(with_mock(|m| m.recycled_smart_frames), 1);

        // Netif TX backpressure propagates OPENMAC_ESP_ERR_NO_MEM and rejects len > u16::MAX.
        let mut eth = [0u8; 60];
        with_mock(|m| m.tx_data_ok = false);
        assert_eq!(
            esp_wifi_internal_tx(
                wifi_interface_t_WIFI_IF_STA,
                eth.as_mut_ptr() as *mut c_void,
                eth.len() as u16,
            ),
            OPENMAC_ESP_ERR_NO_MEM
        );
        assert_eq!(
            esp_wifi_internal_tx_by_ref(
                wifi_interface_t_WIFI_IF_STA,
                eth.as_mut_ptr() as *mut c_void,
                (u16::MAX as usize) + 1,
                ptr::null_mut(),
            ),
            OPENMAC_ESP_ERR_INVALID_ARG
        );

        assert_eq!(esp_wifi_stop(), OPENMAC_ESP_OK);
        assert_eq!(esp_wifi_deinit(), OPENMAC_ESP_OK);
    }
}
