---
title: esp_wifi C-ABI shim and netif driver
summary: Clean-room ESP-IDF esp_wifi_* API surface, Kconfig runtime defaults, esp_wifi_80211_tx FCS and backpressure rules, event posting, and esp_netif driver wiring.
section: wifi
order: 90
icon: router
audience: developers
status: stable
---

`openmac-wifi` (`rust/openmac-wifi/src/{lib,wifi_init,wifi_default,wifi_api,wifi_netif}.rs`) replaces Espressif's `libcore.a` and `esp_wifi` C glue in pure Rust, allowing ESP-IDF applications, ESPHome components, and lwIP `esp_netif` stacks to link cleanly against standard `esp_wifi_*` and `esp_netif_*` C symbols.

During compilation, `openmac-wifi/build.rs` reads `CONFIG_ESP_WIFI_SOFTAP_SUPPORT` from `sdkconfig.h` (`cfg(openmac_softap_support)`), ingests `14` ESP-IDF and OpenMAC headers (`esp_wifi.h`, `esp_wifi_types.h`, `esp_wifi_netif.h`, `esp_wifi_default.h`, `esp_private/wifi.h`, `80211_mac_interface.h`, and related headers), and re-exports C `#define` constants as typed `static const` variables (`OPENMAC_ESP_*`, `OPENMAC_WIFI_*`) so `bindgen` preserves every preprocessor constant.

## State machine and Kconfig defaults

`OpenmacWifiState` (`S_WIFI`, guarded by `S_WIFI_MUX: Spinlock`) tracks `27` fields mirroring ESP-IDF Wi-Fi runtime configuration and live query state:

| Group | Fields in `OpenmacWifiState` | Initial defaults |
| --- | --- | --- |
| Lifecycle & mode | `defaults_loaded`, `initialized`, `started`, `promiscuous`, `mode`, `storage`, `ps_type`, `macs_loaded` | `WIFI_MODE_NULL`, `WIFI_STORAGE_RAM`, `WIFI_PS_MIN_MODEM`. |
| Regulatory & RF | `country`, `sta_bw`, `ap_bw`, `sta_protocol`, `ap_protocol`, `max_tx_power`, `band`, `band_mode` | `country = ("01\0", schan=1, nchan=11, max_tx_power=20)`, `HT20`, `11b\|11g\|11n`, `80` qdBm, `WIFI_BAND_2G`, `BAND_MODE_2G_ONLY`. |
| Scan & filters | `scan_params`, `promis_filter`, `promis_ctrl_filter`, `sta_scan_method`, `sta_threshold_auth`, `sta_threshold_rssi`, `scan_cursor`, `scan_cleared` | Active `120 ms` / passive `360 ms`, `WIFI_FAST_SCAN`, `WIFI_AUTH_OPEN`, `rssi = 0`, `FILTER_MASK_ALL`. |
| Timers & AP/Events | `event_mask`, `sta_inactive_sec`, `ap_inactive_sec`, `ap_authmode`, `ap_dtim_period`, `sta_aid`, `ap_aids[8]`, `rxcbs[MAX_IFS]`, `buf_ref_cb`, `buf_free_cb`, `runtime_cfg` | `EVENT_MASK_AP_PROBEREQRECVED`, `sta_inactive = 6 s`, `ap_inactive = 300 s`, `ap_aids` empty. |

Calling `esp_wifi_init(config)` checks `config != null && config.magic == OPENMAC_WIFI_INIT_CONFIG_MAGIC`. Under `S_WIFI_MUX`, `ensure_macs_loaded()` reads `ESP_MAC_WIFI_STA` and `ESP_MAC_WIFI_SOFTAP` eFuse MACs via `esp_read_mac()` when still zero, `load_kconfig_defaults_locked()` populates `runtime_cfg`, and `state.initialized` turns `true`. Outside the lock, it starts `wifi_hardware_task` via `openmac_ensure_hw_started()` and posts `WIFI_EVENT_WIFI_READY`.

### Kconfig hydration and wifi_init symbols

`wifi_init.rs` defines `WIFI_EVENT` (`"WIFI_EVENT"` base symbol), `g_wifi_osi_funcs`, `g_wifi_default_wpa_crypto_funcs`, `wifi_init_config_default()`, and `esp_wifi_internal_set_log_level()` (applying log levels uniformly to `"wifi"` and `"rust_mac"`).

When `defaults_loaded == false` or `esp_wifi_restore()` runs, `load_kconfig_defaults_locked()` populates `runtime_cfg` from `openmac_idf_sys::sdkconfig`:

1. Operating mode: checks `CONFIG_OPENMAC_MODE_APSTA` -> `WIFI_MODE_APSTA`, `CONFIG_OPENMAC_MODE_AP` -> `WIFI_MODE_AP`, `CONFIG_OPENMAC_MODE_STA` -> `WIFI_MODE_STA`, else `RS_MODE_MESH` (`esp_wifi_get_mode()` continues returning `WIFI_MODE_STA` for mesh builds so ESP-IDF callers see an active interface).
2. Channel and HT40: clamps `CONFIG_OPENMAC_MESH_CHANNEL` to `1..=13`, enables `ht_enabled`, `ampdu_enabled`, and `hw_crypto_enabled` from `CONFIG_OPENMAC_*`, and maps `CONFIG_OPENMAC_HT40_ENABLE` to `RS_BW_40_ABOVE` (`ch <= 9`) or `RS_BW_40_BELOW` (`ch >= 10`).
3. STA/AP/Mesh credentials: copies configured SSIDs and passphrases, maps `OPENMAC_STA_AUTH_*` and `OPENMAC_AP_AUTH_*` (forcing `RS_AUTH_OPEN` if `ap_passphrase_len < 8`), and sets `ap_max_connections = 8`.

`openmac_wifi_get_runtime_cfg(out_cfg)` provides a thread-safe snapshot of `runtime_cfg` for `rust_mac_task` startup and `RS_MAC_CMD_UPDATE_CFG` updates.

### wifi_init_config_default() and crypto table defaults

`wifi_init_config_default()` returns a populated `wifi_init_config_t` matching `WIFI_INIT_CONFIG_DEFAULT()`:

| Field group | Fields populated in `wifi_init_config_default()` | Source / defaults |
| --- | --- | --- |
| Callbacks & crypto | `osi_funcs`, `wpa_crypto_funcs` (`version = OPENMAC_ESP_WIFI_CRYPTO_VERSION`) | Points to static `g_wifi_osi_funcs` and `g_wifi_default_wpa_crypto_funcs` (null C hooks; MAC uses `openmac-crypto`). |
| Buffer counts | `static_rx_buf_num`, `dynamic_rx_buf_num`, `tx_buf_type`, `static_tx_buf_num`, `dynamic_tx_buf_num`, `rx_mgmt_buf_type`, `rx_mgmt_buf_num`, `cache_tx_buf_num`, `mgmt_sbuf_num` | Hydrated from `OPENMAC_WIFI_*` bindgen constants matching ESP-IDF header defaults. |
| Feature switches | `csi_enable`, `ampdu_rx_enable`, `ampdu_tx_enable`, `amsdu_tx_enable`, `nvs_enable`, `nano_enable`, `sta_disconnected_pm`, `dump_hesigb_enable` (`false`) | Matches Kconfig / `OPENMAC_WIFI_*_ENABLED`; `tx_hetb_queue_num = 1`, `espnow_max_encrypt_num`, `feature_caps`. |
| Task & BA bounds | `rx_ba_win`, `wifi_task_core_id`, `beacon_max_len`, `magic` (`OPENMAC_WIFI_INIT_CONFIG_MAGIC`) | Validated by `esp_wifi_init()` before initialising MAC state. |

## esp_wifi C-ABI API groups and validation rules

All stateful C-ABI entry points enforce pre-conditions before issuing `rs_mac_cmd_t` messages or querying `QUERY_SNAPSHOT`: returning `OPENMAC_ESP_ERR_WIFI_NOT_INIT`, `NOT_STARTED`, `WIFI_MODE`, `WIFI_IF`, `WIFI_PASSWORD`, `WIFI_MAC`, `INVALID_ARG`, `NO_MEM`, `NOT_FOUND`, `NOT_SUPPORTED`, `WIFI_POST`, or `WIFI_TIMEOUT`.

| API group | Exported symbols | Validation, command mapping, and return rules |
| --- | --- | --- |
| Lifecycle & mode | `esp_wifi_init`, `deinit`, `start`, `stop`, `restore`, `set_storage`, `set_mode`, `get_mode`, `openmac_wifi_set_mesh_mode` | `set_mode(WIFI_MODE_NULL)` stops Wi-Fi; `set_mode` pushes `RS_MAC_CMD_SET_MODE`; `openmac_wifi_set_mesh_mode` configures `mesh_id`, `passphrase`, and `mesh_is_root` and pushes `UPDATE_CFG`. |
| Configuration & PHY mode | `esp_wifi_set_config`, `get_config`, `set_protocol`, `get_protocol`, `set_protocols`, `get_protocols`, `set_bandwidth`, `get_bandwidth`, `set_bandwidths`, `get_bandwidths` | Rejects WPA2/WPA3 passphrases of length `1..=7` with `WIFI_PASSWORD`; `set_bandwidth(HT40)` enables `ht_enabled` and pushes `SET_CHANNEL` while active. |
| Connection & SoftAP | `esp_wifi_connect`, `disconnect`, `deauth_sta`, `sta_get_ap_info`, `sta_get_rssi`, `sta_get_aid`, `sta_get_negotiated_phymode`, `ap_get_sta_list`, `ap_get_sta_aid`, `clear_fast_connect`, `disable_pmf_config` | `deauth_sta(0)` targets `ff:ff:ff:ff:ff:ff`; non-zero `aid` maps via `ap_aids` (`NOT_FOUND` -> `INVALID_ARG`). `sta_get_ap_info` reads `mac_sta_get_ap_info` and populates `convert_scan_record()`. |
| Scanning | `esp_wifi_scan_start`, `scan_stop`, `scan_get_ap_num`, `scan_get_ap_records`, `scan_get_ap_record`, `clear_ap_list`, `set_scan_parameters`, `get_scan_parameters` | `scan_start` supports channel and active/passive selection; unsupported filters, dwell overrides, channel bitmaps, hidden-network requests, and coexistence scans return `NOT_SUPPORTED`. Scan parameter set/get return `NOT_SUPPORTED` because the MAC command interface has no dwell-time fields. Blocking scans wait up to `5000 ms` on `SCAN_DONE_SEM` (`WIFI_TIMEOUT` on expiry). `get_ap_records` sorts up to `16` APs by RSSI descending and marks `scan_cleared = true`. |
| RF, country, MAC, PS | `esp_wifi_set_channel`, `get_channel`, `set_country`, `get_country`, `set_country_code`, `get_country_code`, `set_mac`, `get_mac`, `set_max_tx_power`, `get_max_tx_power`, `set_band`, `get_band`, `set_band_mode`, `get_band_mode`, `set_ps`, `get_ps`, `get_tsf_time`, `set_inactive_time`, `get_inactive_time`, `set_rssi_threshold`, `config_11b_rate` | Validates `primary` `1..=13` with `ABOVE` (`<= 9`) / `BELOW` (`>= 5`); `set_mac` rejects multicast bit `(mac[0] & 0x01) != 0`; `set_max_tx_power` accepts `8..=84` qdBm; `set_band` requires `WIFI_BAND_2G`. |
| Promiscuous, events, CSI | `esp_wifi_set_promiscuous`, `get_promiscuous`, `set_promiscuous_rx_cb`, `set_promiscuous_filter`, `get_promiscuous_filter`, `set_promiscuous_ctrl_filter`, `get_promiscuous_ctrl_filter`, `set_vendor_ie`, `set_vendor_ie_cb`, `set_event_mask`, `get_event_mask`, `set_csi_config`, `set_csi_rx_cb`, `set_csi` | CSI calls delegate to `openmac-csi` (`ESP_ERR_NOT_SUPPORTED` on classic ESP32 or host); `event_mask` starts with `AP_PROBEREQRECVED` masked. |
| Internal RX/TX glue | `esp_wifi_80211_tx`, `esp_wifi_internal_tx`, `esp_wifi_internal_tx_by_ref`, `esp_wifi_internal_reg_rxcb`, `esp_wifi_internal_free_rx_buffer`, `esp_wifi_internal_set_log_level`, `esp_wifi_internal_reg_netstack_buf_cb`, `esp_wifi_internal_set_sta_ip`, `esp_wifi_internal_update_mac_time`, `esp_wifi_connect_internal`, `openmac_wifi_deliver_rx_internal` | Bridges lwIP buffers to `c_transmit_data_frame()`, delivers RX Ethernet frames allocated by `rs_get_mac_rx_frame()`, and frees them via `c_recycle_mac_rx_frame()`. |

### Scan cursor, record conversion, and country validation

`esp_wifi_scan_get_ap_records()` and incremental `esp_wifi_scan_get_ap_record()` pull raw `rs_wifi_scan_record_t` entries from `mac_get_scan_records()`, sort them in place via `sort_scan_records_rssi_desc()`, and translate each entry in `convert_scan_record()`:

- Cipher mapping: `WIFI_AUTH_OPEN` sets both `pairwise_cipher` and `group_cipher` to `WIFI_CIPHER_TYPE_NONE`, while all protected modes set `WIFI_CIPHER_TYPE_CCMP`.
- PHY flags: unconditionally sets `phy_11b = 1` and `phy_11g = 1`, sets `phy_11n` from `ht_capable != 0`, sets `bandwidth` (`WIFI_BW_HT40` vs `WIFI_BW_HT20`), and copies `state.country`.
- Cursor semantics: `scan_get_ap_records()` resets `scan_cursor = 0` and sets `scan_cleared = true`, causing subsequent `scan_get_ap_num()` calls to return `0` until the next `WIFI_EVENT_SCAN_DONE` clears `scan_cleared`. `scan_get_ap_record()` steps `scan_cursor` one AP at a time and returns `OPENMAC_ESP_ERR_NOT_FOUND` once exhausted.

`esp_wifi_set_country()` requires `schan >= 1`, `nchan > 0`, and `schan + nchan - 1 <= 14`. `esp_wifi_set_country_code()` derives `nchan = 11` for `"US"`, `"CA"`, or `"01"`, `14` for `"JP"`, and `13` otherwise, keeping `cc[2]` only when `'O'`, `'I'`, or `'X'` (replacing any other third character with `' '`).

### Error codes and rs_wifi_scan_record_t contract

All `esp_wifi_*` functions map internal validation and command failures onto `12` standard `OPENMAC_ESP_*` return codes: `OPENMAC_ESP_OK`, `OPENMAC_ESP_FAIL`, `OPENMAC_ESP_ERR_NO_MEM`, `OPENMAC_ESP_ERR_INVALID_ARG`, `OPENMAC_ESP_ERR_NOT_FOUND`, `OPENMAC_ESP_ERR_NOT_SUPPORTED`, `OPENMAC_ESP_ERR_WIFI_NOT_INIT`, `OPENMAC_ESP_ERR_WIFI_NOT_STARTED`, `OPENMAC_ESP_ERR_WIFI_MODE`, `OPENMAC_ESP_ERR_WIFI_IF`, `OPENMAC_ESP_ERR_WIFI_PASSWORD`, `OPENMAC_ESP_ERR_WIFI_MAC`, `OPENMAC_ESP_ERR_WIFI_POST`, `OPENMAC_ESP_ERR_WIFI_TIMEOUT`, and `OPENMAC_ESP_ERR_INVALID_STATE`.

`platform::rs_wifi_scan_record_t` (`#[repr(C)]`) mirrors the record layout exported by `rust_crate::lib`: `bssid: [u8; 6]`, `ssid: [u8; 33]`, `channel: u8`, `second_chan: u8`, `rssi: i8`, `authmode: u32`, `ht_capable: u8`, and `ht40_capable: u8`. Both `esp_wifi_scan_get_ap_records()` and `esp_wifi_sta_get_ap_info()` convert that compact struct into `wifi_ap_record_t`.

### Interface timers, RSSI threshold, promiscuous filters, and DHCP AP list

`wifi_api.rs` implements the remaining ESP-IDF shim controls under `S_WIFI_MUX`:

- `esp_wifi_set_inactive_time()` / `get_inactive_time()`: validates interface/threshold arguments and lifecycle state, then returns `OPENMAC_ESP_ERR_NOT_SUPPORTED` because no inactivity-timer backend is wired.
- `esp_wifi_set_band()` / `set_band_mode()`: accepts `WIFI_BAND_2G` and `WIFI_BAND_MODE_2G_ONLY` exclusively, returning `OPENMAC_ESP_ERR_INVALID_ARG` for 5 GHz selections.
- `esp_wifi_set_rssi_threshold()`: validates `-100..=10` dBm but returns `OPENMAC_ESP_ERR_NOT_SUPPORTED` because no RSSI-selection backend is wired.
- `esp_wifi_disable_pmf_config()`: clears `sta_pmf_capable` / `sta_pmf_required` and pushes the updated runtime config.
- `esp_wifi_internal_set_sta_ip()`: validates initialization/start state, then returns `OPENMAC_ESP_ERR_NOT_SUPPORTED` because the corresponding driver flag has no Rust runtime hook.
- Promiscuous-mode setters and callback registration return `OPENMAC_ESP_ERR_NOT_SUPPORTED` after initialization; getters return the stored defaults. RX callback/filter behavior is not implemented by the Rust MAC backend.
- `esp_wifi_get_tsf_time()`: returns the selected MAC hardware TSF counter in microseconds, and returns `0` until Wi-Fi is started.
- `esp_wifi_internal_tx_by_ref()`: rejects lengths above `u16::MAX` (`65535` B) and forwards directly to `esp_wifi_internal_tx()`.
- `esp_wifi_ap_get_sta_list()` / `esp_wifi_ap_get_sta_list_with_ip()`: reads up to `8` clients via `mac_ap_get_sta_count()` and `mac_ap_get_sta_mac()`, and queries `esp_netif_dhcps_get_clients_by_mac()` on `WIFI_AP_DEF` to populate client IPv4 addresses.

### MAC, power, storage, and scan defaults

- `esp_wifi_set_mac()` / `get_mac()`: rejects multicast addresses (`(mac[0] & 0x01) != 0`) with `OPENMAC_ESP_ERR_WIFI_MAC`, rejects invalid interfaces with `WIFI_IF`, and writes directly into `iface_1_mac_addr` (`WIFI_IF_STA`) or `iface_2_mac_addr` (`WIFI_IF_AP`) while marking `macs_loaded = true`.
- Country setters and `esp_phy_update_country_info()` return `OPENMAC_ESP_ERR_NOT_SUPPORTED` because no regulatory-domain backend is wired; country getters report the stored default.
- `esp_wifi_set_max_tx_power()` / `get_max_tx_power()`: validates the original `8..=84` quarter-dBm range and started-state requirements, but returns `OPENMAC_ESP_ERR_NOT_SUPPORTED` because no max-TX-power backend is wired.
- `esp_wifi_set_storage()` supports `WIFI_STORAGE_RAM`; `WIFI_STORAGE_FLASH` returns `OPENMAC_ESP_ERR_NOT_SUPPORTED` because NVS-backed Wi-Fi config persistence is not wired. Power-save APIs validate lifecycle and enum arguments but return `OPENMAC_ESP_ERR_NOT_SUPPORTED` because hardware power-save control is not wired.
- Scan parameter set/get enforce their original lifecycle checks (and the getter's non-null output requirement), then return `OPENMAC_ESP_ERR_NOT_SUPPORTED`: the MAC command interface cannot apply or report configurable dwell times. `esp_wifi_scan_start()` rejects requested SSID/BSSID filters, hidden-network inclusion, custom dwell times, channel bitmaps, and coexistence scans rather than silently ignoring them.

### STA and SoftAP config validation (`esp_wifi_set_config` / `get_config`)

`esp_wifi_set_mode()` maps `WIFI_MODE_NULL` through `esp_wifi_stop()` and pushes `RS_MAC_CMD_SET_MODE` for `STA`, `AP`, or `APSTA`. `openmac_wifi_set_mesh_mode(mesh_id, passphrase, is_root)` sets `mode = WIFI_MODE_STA` with `runtime_cfg.mode = RS_MODE_MESH`, copies optional C strings (`mesh_sae_enable = (*passphrase != 0)`), updates `mesh_is_root`, and invokes `push_update_cfg()`.

`esp_wifi_connect()` requires `initialized && started` and `WIFI_MODE_STA` or `APSTA` before pushing `RS_MAC_CMD_STA_CONNECT`. `esp_wifi_disconnect()` pushes `RS_MAC_CMD_STA_DISCONNECT` with `WIFI_REASON_AUTH_LEAVE`, and `esp_wifi_deauth_sta(aid)` resolves `aid != 0` against `ap_aids` (`BROADCAST` when `aid == 0`) before pushing `RS_MAC_CMD_DEAUTH_STA`.

`esp_wifi_set_config(interface, conf)` rejects null pointers, invalid interfaces, or uninitialised state, then applies interface-specific defaults before pushing `RS_MAC_CMD_UPDATE_CFG`:

- `WIFI_IF_STA`: computes `ssid` length via `strnlen_bytes(&sta.ssid, 32)`, rejects `1..=7`-byte passphrases (`OPENMAC_ESP_ERR_WIFI_PASSWORD`), updates `sta_bssid_set` / `sta_bssid`, applies `sta.channel` if `1..=13`, maps `plen == 0` -> `Open`, `WPA3_PSK` -> `Wpa3Sae`, `WPA2_PSK` -> `Wpa2Psk`, else `Wpa2Wpa3Psk`, sets `sta_pmf_capable = true`, and mirrors `sta.pmf_cfg.required`.
- `WIFI_IF_AP`: resolves `ap.ssid_len` (or `strnlen_bytes` fallback, capped at `32`), enforces `>= 8`-byte passwords when `authmode != WIFI_AUTH_OPEN`, defaults `dtim_period = 1`, `beacon_interval = 100`, clamps `ap_max_connections` to `1..=8`, stores `ap_ssid_hidden`, and updates `runtime_cfg.ap_auth_mode`.

`esp_wifi_get_config()` zeroes `*conf` cleanly before copying live `runtime_cfg` fields, `sta_scan_method`, `sta_threshold_*`, `ap_authmode`, and `ap_dtim_period` back to callers.

## Raw 802.11 TX FCS and backpressure

`esp_wifi_80211_tx(ifx, buffer, len, en_sys_seq)` and `esp_wifi_internal_tx(wifi_if, buffer, len)` preserve strict descriptor alignment and backpressure rather than silently discarding packets:

1. Pre-condition checks: verifies `initialized`, `started`, `ifx` in `{WIFI_IF_STA, WIFI_IF_AP}`, and `buffer != null && (24..=1500).contains(&len)`.
2. Smart pool allocation: reserves `total_len = body_len + 4` bytes from `get_smart_frame(total_len)`, returning `OPENMAC_ESP_ERR_NO_MEM` if the `12`-frame smart pool is exhausted.
3. Trailing 4-byte FCS padding: copies `body_len` bytes, zeroes the final `4` bytes via `ptr::write_bytes(..., 0, 4)`, and stores `total_len` in `payload_length` because WDEV expects FCS length in the descriptor while appending the CRC32 in hardware.
4. Sequence numbering: when `en_sys_seq == true` and the frame is not a Control frame (`((*payload >> 2) & 0x03) != 1`), assigns `RAW_80211_TX_SEQ.fetch_add(1) & 0x0fff` into bits `[15:4]` of Sequence Control (`bytes 22..24`) while keeping bits `[3:0]` intact.
5. Slot submission and recycling: selects `rate = WIFI_PHY_RATE_6M`, sets `RS_TX_FLAG_NO_ACK` if `(payload[4] & 0x01) != 0`, sets `crypto_key_slot = RS_CRYPTO_KEY_SLOT_NONE`, and invokes `transmit_80211_frame(smart)`. If hardware TX queues are busy or paused, it frees `smart` with `recycle_tx_smart_frame()` and returns `OPENMAC_ESP_ERR_NO_MEM`.

`esp_wifi_internal_tx()` enforces identical backpressure for lwIP packets: when `c_transmit_data_frame()` returns `false` (either `RUST_MAC_EVENT_QUEUE` reached its `16`-slot TX reserve or `malloc` failed), it returns `OPENMAC_ESP_ERR_NO_MEM`.

## Event dispatch and host mock test harness

`openmac_wifi_post_event(event_id, data, len)` keeps `S_WIFI` synchronised with `rust_mac_task` before calling `esp_event_post(WIFI_EVENT, ...)`:

- `WIFI_EVENT_SCAN_DONE`: clears `scan_cursor` and `scan_cleared`, then gives `SCAN_DONE_SEM` via `scan_sem_give()`.
- `WIFI_EVENT_STA_CONNECTED` / `DISCONNECTED`: updates or zeroes `sta_aid`.
- `WIFI_EVENT_AP_STACONNECTED` / `AP_STADISCONNECTED` / `AP_STOP`: maintains `ap_aids[8]` for `esp_wifi_ap_get_sta_aid()` and `esp_wifi_deauth_sta()`.
- `WIFI_EVENT_AP_PROBEREQRECVED`: suppressed before `esp_event_post()` when `OPENMAC_WIFI_EVENT_MASK_AP_PROBEREQRECVED` is set in `event_mask`.

On Linux host targets (`not(any(target_arch = "xtensa", target_os = "none"))`), `openmac-wifi/src/lib.rs` compiles `platform::host::MockState` (`Mutex<MockState>`) alongside `wifi_api::reset_state_for_test()`. Unit tests configure synthetic scan records, capture `rs_mac_cmd_t` pushes, inspect `tx_data_calls` and `tx_80211_calls`, trigger `auto_complete_scan` or `sem_count` wakeups, and assert `esp_wifi_*` state transitions off-target.

`platform::host::MockState` groups mock state and fault-injection fields across three roles:

- Command, event, and log capture: `hw_started_calls`, `cmds: [rs_mac_cmd_t; 32]`, `cmd_count`, `push_cmd_ok`, `auto_complete_scan`, `last_event_id`, `event_posts`, `last_log_tag`, `last_log_level`, `sem_count`, and `timer_us`.
- Snapshot query mirrors: `scan_recs: [rs_wifi_scan_record_t; 4]`, `scan_count`, `sta_connected`, `sta_ap`, `sta_rssi`, `cur_channel`, `cur_bw`, `ap_sta_count`, `ap_sta_macs: [[u8; 6]; 2]`, and `ap_sta_rssis: [i8; 2]`.
- Data-plane frame hooks: `recycled_rx`, `tx_data_calls`, `tx_data_ok`, `smart_frame_available`, `smart_frame_payload_size`, `tx_80211_ok`, `tx_80211_calls`, `recycled_smart_frames`, `last_tx_80211_len`, `last_tx_80211_flags`, and `last_tx_80211_buf: [u8; 64]`.

## esp_netif driver and default handlers

`wifi_netif.rs` and `wifi_default.rs` implement `esp_netif_driver_base_t` and default `WIFI_EVENT` / `IP_EVENT` glue directly in Rust without ESP-IDF's C shim.

### Interface driver registration (`wifi_netif.rs`)

`esp_wifi_create_if_driver(wifi_if)` calloc-allocates `wifi_netif_driver { base, wifi_if }` and wires `base.post_attach = Some(wifi_driver_start)`. During `esp_netif_attach()`, `wifi_driver_start()` registers `wifi_transmit()`, `wifi_transmit_wrap()`, and `wifi_free()` (calling `esp_wifi_internal_free_rx_buffer()`) via `esp_netif_set_driver_config()`.

When `esp_wifi_register_if_rxcb()` binds an interface, it maps `WIFI_IF_STA` to `wifi_sta_receive()` and `WIFI_IF_AP` to `wifi_ap_receive()` inside `S_WIFI_RXCBS`, stores the `esp_netif*` in `S_WIFI_NETIFS`, and registers the shim via `esp_wifi_internal_reg_rxcb()`. Unregistered or null callbacks recycle buffers cleanly via `esp_wifi_internal_free_rx_buffer()`. `esp_wifi_is_if_ready_when_started()` returns `true` exclusively for `WIFI_IF_AP` when `CONFIG_ESP_WIFI_SOFTAP_SUPPORT` is active, matching ESP-IDF's convention of bringing AP netifs up at `AP_START` and STA netifs at `STA_CONNECTED`.

`openmac_wifi_deliver_rx_internal()` maps `AP_1_MAC_INTERFACE_TYPE` and `AP_2_MAC_INTERFACE_TYPE` to `WIFI_IF_AP`, routes `STA_1`/`STA_2`/`MESH_1` to `WIFI_IF_STA`, invokes the registered `rxcb`, and recycles orphaned RX buffers via `platform::recycle_mac_rx_frame()` if no callback is attached. Calling `esp_wifi_internal_reg_netstack_buf_cb(ref_cb, free_cb)` stores both buffer hooks under `S_WIFI_MUX`.

### Default event handlers and teardown (`wifi_default.rs`)

`wifi_default.rs` tracks attached `esp_netif_t*` handles in `S_WIFI_NETIFS[MAX_IFS]` and prevents duplicate handler setup via `S_DEFAULT_HANDLERS_SET`. Private `set_default_wifi_handlers()` registers `wifi_default_action_sta_start`, `sta_stop`, `sta_connected`, `sta_disconnected`, conditional `ap_start` / `ap_stop` (under `CONFIG_ESP_WIFI_SOFTAP_SUPPORT`), `wifi_default_action_sta_got_ip` (`IP_EVENT_STA_GOT_IP`), and `wifi_stop_shutdown_cb()` via `register_shutdown_handler()`, calling private `clear_default_wifi_handlers()` to roll back on failure. Public `esp_wifi_set_default_wifi_sta_handlers()`, `esp_wifi_set_default_wifi_ap_handlers()`, and `esp_wifi_set_default_wifi_nan_handlers()` all invoke `set_default_wifi_handlers()`.

- Start actions: upon `WIFI_EVENT_STA_START` or `AP_START`, `wifi_start_netif()` reads the active MAC via `esp_wifi_get_if_mac()`, calls `esp_netif_set_mac()`, registers RX callbacks if `esp_wifi_is_if_ready_when_started()` holds, and invokes `esp_netif_action_start()`.
- Link and IP actions: `sta_connected()` registers `wifi_sta_receive()` and calls `action_connected()`, `sta_disconnected()` calls `action_disconnected()`, `sta_stop()` / `ap_stop()` call `action_stop()`, and `sta_got_ip()` calls `esp_wifi_internal_set_sta_ip()` plus `action_got_ip()`.
- Teardown: `esp_wifi_clear_default_wifi_driver_and_handlers(esp_netif)` nulls matching `S_WIFI_NETIFS` slots, calls private `clear_default_wifi_handlers()` once every slot is null, and runs `disconnect_and_destroy()` (zeroing `esp_netif_driver_ifconfig_t` and calling `esp_wifi_destroy_if_driver()`). `esp_netif_destroy_default_wifi()` calls `esp_wifi_clear_default_wifi_driver_and_handlers()` and `netif_sys::destroy_netif()`.

### Netif constructors and DHCP client IP lookup

Each default constructor builds `RawEspNetifConfig`, calls `netif_sys::new_netif()` (`assert!(!netif.is_null())`), attaches via `esp_netif_attach_wifi_station()` or `esp_netif_attach_wifi_ap()` (delegating to internal `esp_netif_attach_wifi()`, which records `S_WIFI_NETIFS[wifi_if]`, allocates `esp_wifi_create_if_driver()`, and calls `netif_sys::attach()`), and invokes `esp_wifi_set_default_wifi_sta_handlers()` or `_ap_handlers()`:

| Constructor (`wifi_default.rs`) | `if_key` / config base | Handler and DHCP setup |
| --- | --- | --- |
| `esp_netif_create_default_wifi_sta()` | `_g_esp_netif_inherent_sta_config` | Attaches STA driver and installs `esp_wifi_set_default_wifi_sta_handlers()`. |
| `esp_netif_create_default_wifi_ap()` | `_g_esp_netif_inherent_ap_config` | Returns `null` if SoftAP is disabled; attaches AP driver and installs `_ap_handlers()`. |
| `esp_netif_create_default_wifi_mesh()` | `"OPENMAC_MESH"` / `"openmac_mesh"` | Clones `_g_esp_netif_inherent_sta_config`, attaches STA driver, and calls `_sta_handlers()`. |
| `esp_netif_create_default_wifi_mesh_netifs()` | `WIFI_IF_STA` + `WIFI_IF_AP` | Clears `ESP_NETIF_DHCP_SERVER` and `ESP_NETIF_DHCP_CLIENT` flags, attaches both drivers, registers handlers, and stops `dhcps` and `dhcpc`. |
| `esp_netif_create_default_wifi_nan()` | Returns `null` | Wi-Fi NAN is unsupported. |
| `esp_netif_create_wifi(wifi_if, cfg)` | Custom `esp_netif_inherent_config_t` | Selects STA or AP netstack config, asserts non-null `new_netif()`, and invokes `esp_netif_attach_wifi()` directly. |

`esp_wifi_ap_get_sta_list_with_ip()` returns `OPENMAC_ESP_ERR_NOT_SUPPORTED` when SoftAP is disabled, validates pointers (`OPENMAC_ESP_ERR_ESP_NETIF_INVALID_PARAMS`), resolves `"WIFI_AP_DEF"` (`IF_NOT_READY` if absent), clamps count to `0..=OPENMAC_ESP_WIFI_MAX_CONN_NUM`, copies client MACs with zeroed IPs, and fills DHCP-leased IPv4 addresses via `dhcps_get_clients_by_mac()` under `CONFIG_LWIP_DHCPS`.

:::see-also
- [[wifi/overview|Wi-Fi 802.11 subsystem overview]]
- [[wifi/mac-architecture-and-ffi|MAC architecture, pools, and FFI]]
- [[wifi/csi-and-aquila|CSI capture and Aquila streaming]]
- [[guides/esphome|ESPHome external component]]
:::
