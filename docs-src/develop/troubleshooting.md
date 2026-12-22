---
title: Troubleshooting
summary: Exact errors, hardware limits, and verified fixes across builds, Wi-Fi TX/DMA, BLE FSM recovery, SDR/LTE, and multi-protocol scans.
section: develop
order: 20
icon: alert
audience: developers
status: stable
---

Match an exact build, linker, runtime, or capture symptom below to its verified cause and fix.

## Build and bindgen errors

### `__wrap_esp_log_format` linker error in ESPHome

- **Symptom:** ESPHome linking fails with an undefined or mismatched reference to `__wrap_esp_log_format` (via `-Wl,--wrap=esp_log_format`).
- **Cause:** ESPHome 2026.12 defaults to ESP-IDF 6.1 logging wrappers when `framework.version` is unpinned, while the local toolchain and repository target ESP-IDF v5.5.2.
- **Fix:** Pin `framework.version: 5.5.2` in both `esphome/esp32s3-openmac.yaml` and `esphome/esp32-openmac.yaml` under `esp32.framework`.

### `bindgen 0.69.5` emits `{ _address: u8 }` for `netif` and `esp_netif_netstack_config`

- **Symptom:** Rust fails to access fields on `struct netif` or `struct esp_netif_netstack_config` because `bindgen 0.69.5` generates empty `{ _address: u8 }` stubs.
- **Cause:** `struct netif` is forward-declared in `esp_netif` headers, and `struct esp_netif_netstack_config` contains an anonymous union that `bindgen 0.69.5` cannot lay out.
- **Fix:** Keep the typed C constants in `rust/openmac-app/build.rs` (`APP_NETIF_*_OFF`, `APP_NETIF_STACK_CFG_SIZE`, `APP_NETIF_STACK_CFG_ALIGN`, `APP_NETIF_STACK_LWIP_INIT_OFF`, `APP_NETIF_STACK_LWIP_INPUT_OFF`). `rust/openmac-app/src/lte_netif.rs` checks `StaticLteNetstackConfig` against those constants with compile-time `assert!` statements.

### Internal DRAM OOM before `MacRuntime` PSRAM move

- **Symptom:** Early ESP32-S3 builds left roughly 13 KiB free internal DRAM (4.3 KiB largest block), blocking BLE coexistence and task allocation.
- **Cause:** `STATIC_MAC_RUNTIME` (~112 KiB) lived in `.dram0.bss` on ESP32-S3 instead of external [[term:PSRAM]].
- **Fix:** Keep `CONFIG_SPIRAM=y`, `CONFIG_SPIRAM_MODE_OCT=y`, `CONFIG_SPIRAM_MALLOC_ALWAYSINTERNAL=128`, and `CONFIG_FREERTOS_TASK_CREATE_ALLOW_EXT_MEM=n` in `sdkconfig.defaults.esp32s3`. `components/80211_mac_rust/rust_crate/src/lib.rs` allocates `MacRuntime` in Octal PSRAM first and falls back to internal DRAM only when PSRAM is absent.

## Wi-Fi MAC and HAL errors

### `esp_wifi_80211_tx` or `esp_wifi_internal_tx` returns `ESP_ERR_NO_MEM`

- **Symptom:** Raw injection or netif TX fails with `OPENMAC_ESP_ERR_NO_MEM` under burst traffic.
- **Cause:** Either all `NUM_TX_SMART_FRAME_BUFFERS` (`12`) smart frames are in flight, or `transmit_80211_frame` returned failure because the MAC TX queue hit backpressure.
- **Fix:** Back off and retry after a FreeRTOS tick rather than dropping silently or leaking smart frames. Ensure callers do not call `rs_recycle_tx_smart_frame` twice on the same pointer (`interface.rs` aborts on double-free). See [[wifi/hal-dma-and-tx-hardening]].

### Stalled A-MPDU batch or `ba_bm == 0` retries

- **Symptom:** Burst HT throughput stalls after channel noise or peer sleep without immediately dropping frames.
- **Cause:** Hardware TX slot `1..TX_SLOT_CNT` reported an incomplete Block Ack (`ba_bm == 0`) or `io.tx_ampdu_batch` failed submission.
- **Fix:** `TxAmpduCollector` retains the batch up to `MAX_AMPDU_FLUSH_RETRIES` (`4`) or `MAX_AMPDU_QUEUE_AGE_US` (`20 ms`) before dropping and sending a Compressed [[term:BAR]] via `record_pending_bar()` to advance the peer's RX scoreboard. See [[wifi/ampdu-and-rate-control]].

### Software-encrypted `Protected=1` frame fails with MIC error or wrong key

- **Symptom:** Mesh four-address data or fallback software-encrypted frames fail decryption at the peer even though a valid key exists.
- **Cause:** Hardware crypto slot `0` was selected inadvertently when `RS_TX_FLAG_HW_ENCRYPT` was clear.
- **Fix:** `openmac-hal/src/hardware.rs` writes `hw_key_slot = 0x1f` whenever `RS_TX_FLAG_HW_ENCRYPT` is unset so software-encrypted frames bypass the 16-slot hardware key table cleanly. See [[wifi/hal-dma-and-tx-hardening]].

### Channel switch (`chan` / `csa`) drops in-flight TX or fails to resume

- **Symptom:** Rapid channel switches stall TX slots or collide with active `coex_req_event` holds.
- **Cause:** Changing channel while TX slots remain armed leaves descriptors active across `deinit_mac()`.
- **Fix:** `change_channel_to_ex()` sets `S_TX_PAUSED = true`, calls `quiesce_tx_slots_for_channel_switch()` (polling up to `20 × 1 ms` then force-reclaiming stuck slots and releasing `coex_req_event`), updates HT20/HT40 registers, and clears `S_TX_PAUSED = false`.

### CSI `rate_drops`, `first-word invalid`, or `ESP_ERR_NOT_SUPPORTED`

- **Symptom:** `csi status` reports climbing `rate_drops`, flag `0x01` appears in `AQCI` headers, or `csi on` returns `ESP_ERR_NOT_SUPPORTED`.
- **Cause:** `aquila_rate_limiter_t` defaults to `40 ms` per peer and `15 ms` global (`8` peers max); hardware occasionally marks the first CSI DMA word invalid (`openmac_csi_check_first_word_invalid`); legacy ESP32 has no CSI extractor.
- **Fix:** Lower intervals via `csi rate <peer_ms> [global_ms]` or filter probes with `csi filter probe` on ESP32-S3, discard frames with `(flags & 0x01) != 0` on the collector, and run CSI capture on ESP32-S3 only. See [[wifi/csi-and-aquila]].

## BLE controller errors

### `openmac_ble_gatt_notify` returns `-1`, `-2`, or `-3`

- **Symptom:** `ble notify <text>` or `openmac_ble_gatt_notify()` returns a negative integer instead of `0`.
- **Cause:** `-1` means no BLE central is connected; `-2` means the central has not written `0x0001` to the Telemetry CCCD (`0x000a`) to enable notifications; `-3` means the 12-slot `TxPrio::Notification` quota (`TXQ_NORMAL_LIMIT`) in `TxQueue` is full.
- **Fix:** Connect a central, write `0x0001` (Notify, not Indicate `0x0002`) to handle `0x000a`, and pace application notifications so `TxPrio::Control` retains its `4` reserved LLCP slots. See [[ble/gatt-server-and-c-api]].

### Non-zero `fsm_err` or `err_irq` in `ble status`

- **Symptom:** `ble status` shows `err_irq > 0`, `fsm_err != 0x00000000`, or `skip_irq` climbing under heavy Wi-Fi traffic.
- **Cause:** RW-BLE raised `INT_ERROR` (`S_FSM_ERROR_PENDING`) during an overlapping RF event or Exchange Memory contention.
- **Fix:** `ble_sched_task` automatically runs up to `MAX_FSM_RECOVERIES` (`8`) resets (`conn_force_teardown_on_error`, `reset_rx_ring_cursor`, `ble_recover_fsm`, and pending adv/scan reconfiguration). If recoveries are exhausted, cycle `ble gatt off` then `ble gatt on`. See [[ble/connections-and-llcp]].

## Radio, SDR, and LTE errors

### BLE RFPLL contention during `lte mib`

- **Symptom:** `lte mib` reports `no cell`, unstable CFO, or missed [[term:PBCH]] decodes while BLE GATT advertising is active.
- **Cause:** BLE advertising retunes the shared [[term:RFPLL]] roughly every 50 ms, interrupting off-channel LTE captures.
- **Fix:** Run `ble gatt off` before `sdr` or `lte` captures. Restore `sdr freq 2412` and `ble gatt on OpenMAC-BLE` afterwards.

### `PCI 151` 20 MHz PDCCH exceeds 16 MS/s

- **Symptom:** `lte sib: bw=100PRB exceeds ESP32-S3 16 MS/s dump engine (PDCCH spans full BW; SIB decode unavailable on native hardware)`.
- **Cause:** Live Band 1 cells such as `PCI 151` and `PCI 246` occupy 20 MHz (`100 PRB`). Their [[term:PDCCH]] spans 30.72 MS/s, exceeding the ESP32-S3 16 MS/s dump engine.
- **Fix:** Use `lte mib` on 20 MHz cells (MIB sits inside the central 6 PRB and decodes cleanly). Run `lte sib` on cells with `dl_bw_prb <= 50`, or decode 20 MHz host I/Q captures offline.

### `PCI 246` `PBCH/MIB err=not_found`

- **Symptom:** `lte mib [1/3]: FAIL (PBCH/MIB err=not_found after ... tries; pci=246 cfo_hz=-716 pwr_db=-37.4 corr_ppb=... overruns=0 ...)`.
- **Cause:** At the bench antenna position, 2120 MHz `PCI 246` arrives around `-37.4 dBFS` with weak SNR. PSS/SSS detects the cell, but PBCH fails CRC after timing-slope derotation.
- **Fix:** Improve antenna placement or external gain, run `sdr ctdo apply` after locking a stronger cell (such as `PCI 151` at 2160 MHz), or extend the capture window with `lte mib 2120 40`.

### Spectral inversion (`I - jQ`)

- **Symptom:** Inverted spectrum, reversed frequency offset sign, or failed PSS/SSS, LoRa, and GFSK demodulation on raw ESP32-S3 captures.
- **Cause:** `DUMP_CONFIG_IQ` delivers conjugated baseband (`I - jQ`) instead of `I + jQ`.
- **Fix:** Negate `q` exactly once in any raw capture consumer. `openmac-sdr/src/runtime.rs` (`openmac_sdr_lte_scan`, ping-pong), `openmac-app/src/radio_cli.rs`, and `openmac-app/src/lte_cli.rs` apply `saturating_neg()` on `q`.

### `StartMismatch` / `PINGPONG_START_BACKSCAN`

- **Symptom:** Dual-bank capture returns `PingPongStatus::StartMismatch` or `RingStatus::StartMismatch` (`rc=-5` `seam_overrun`).
- **Cause:** The dump engine writes continuously while CPU reads are locked out of the active bank (`SRAM_USAGE_3_REG`). If ISR or task latency delays bank handoff past `PINGPONG_LATE_LIMIT` (`960` words, 60 us) or pushes unit 0 start further back than `PINGPONG_START_BACKSCAN` (`1,024` words, 64 us), sentinel verification rejects the capture instead of emitting torn samples.
- **Fix:** Run at 240 MHz (`CONFIG_ESP_DEFAULT_CPU_FREQ_MHZ_240=y`), stop competing radio tasks (`ble gatt off`), and keep `openmac-sdr` built with `reserve-two-banks` on ESP32-S3 so Bank 1 and Bank 2 (`0x3fcc0000..0x3fce0000`) remain exclusive.

### `sdr tx` or `lte attach` reports `TxForbidden`, `BankUnavailable`, or `disabled`

- **Symptom:** `sdr tx` prints `sdr tx: disabled (rebuild openmac-app with feature tx-lab)`, or `lte attach` prints `TxForbidden`, `BankUnavailable`, or `PllOutOfWindow`.
- **Cause:** `tx-lab` is disabled, `TxPermit` flags are false for the target band, PRACH Format 0 needs `reserve-all-banks`, or the uplink frequency sits outside `1842..=2800` MHz.
- **Fix:** Enable `tx-lab` only for shielded lab builds, authorise `TxPermit` with `sdr tx permit 1 1 1 1 0` inside an RF-shielded setup, and build with `reserve-all-banks` when 3-bank TX is required. See [[develop/tx-lab-and-ci]].

### Multi-protocol scan errors (`another radio scan is running`, `UNSUPPORTED`)

- **Symptom:** `elrs scan`, `rc scan`, `ism`, `dect scan`, `ntn scan`, or `dvbt scan` prints `another radio scan is running` or `UNSUPPORTED ...`.
- **Cause:** `S_RADIO_RUNNING` serialises transient Core 1 PSRAM scans (`30 s` timeout), or the requested band (sub-GHz ELRS, DECT, L-band NTN, or DVB-T) falls outside the ESP32-S3 `2000..=2800` MHz RFPLL (`2000..=2200` MHz `5/6` divider for `ntn`).
- **Fix:** Wait for the active Core 1 scan to finish, or feed captured I/Q into the crate's host unit tests for out-of-band protocols. See [[multi-protocol/overview]].

## Networking errors

### `CONFIG_LWIP_PPP_SUPPORT` unset and `lte0` stays `down`

- **Symptom:** `lte netif status` reports `if=lte0 key=OPENMAC_LTE stack=raw_l3_ipv4 inited=1 state=down bearer=-1 mtu=0 ip=0.0.0.0 gw=0.0.0.0`. Enabling `ESP_NETIF_NETSTACK_DEFAULT_PPP` or `ESP_NETIF_FLAG_IS_PPP` fails with `ESP_ERR_NOT_SUPPORTED`.
- **Cause:** `CONFIG_LWIP_PPP_SUPPORT` and `CONFIG_LWIP_L2_TO_L3_COPY` are unset in `sdkconfig`. Because PPP is disabled and `lte0` is detached from any live EPS bearer, `openmac-app/src/lte_netif.rs` registers `StaticLteNetstackConfig` (`lte_lwip_init`/`lte_lwip_input`, raw L3 IPv4) with `flags = 0` and stays `down` / `0.0.0.0`.
- **Fix:** Do not enable PPP or fake Ethernet/ARP framing on `lte0`. Leave `lte0` `down` until a real EPS bearer attaches, or run `lte loopback netif` to test the local `lte0` IPv4 path.

## OTA, NVS, and SoftSIM errors

### `POST /ota` returns `400`, `401`, or `413`, or rolls back after reboot

- **Symptom:** `tools/ota_flash.py` fails with HTTP `400`, `401`, or `413`, or the device reverts to the previous partition `8 s` after reboot.
- **Cause:** `400` indicates missing `Content-Length`, missing `0xE9` ESP image header magic, or `X-OTA-SHA256` mismatch; `401` indicates an `X-OTA-Token` mismatch against `CONFIG_OPENMAC_OTA_TOKEN`; `413` means the `.bin` exceeds `0x1f0000` bytes; rollback triggers if IP fails to come up or `CONFIG_OPENMAC_OTA_CONFIRM_DELAY_S` expires before confirmation.
- **Fix:** Verify the built `.bin` path and SHA-256, pass `--token` to `tools/ota_flash.py`, and confirm network reachability or run `ota confirm` / `POST /ota/confirm` before reboot recovery fires. See [[guides/ota-and-coex]].

### PHY calibration NVS mismatch (`cal_version` or `cal_mac`)

- **Symptom:** `esp_phy_load_cal_data_from_nvs()` returns `ESP_FAIL` or `ESP_ERR_INVALID_SIZE` and triggers recalibration on boot.
- **Cause:** `cal_version` in NVS namespace `phy` differed from `phy_get_rf_cal_version() & !(1 << 16)`, or `cal_mac` (`6` bytes) did not match `esp_efuse_mac_get_default()`.
- **Fix:** Let `esp_phy_load_cal_and_init()` recalibrate and call `esp_phy_store_cal_data_to_nvs()`, or erase stale NVS data via `idf.py erase-flash` when migrating flash dumps across chips. See [[phy-hal/rfpll-calibration-and-btbb]].

### SoftSIM `lte sim save` / `load` `BufferTooSmall` or `SqnSyncFailure`

- **Symptom:** `lte sim save` prints `BufferTooSmall`, or Milenage authentication returns `LteError::SqnSyncFailure`.
- **Cause:** Encoded TLV fields (`iccid`, `imsi`, `plmn`, `k`, `opc`, `amf`, `sqn`, `apn`) exceeded `SIM_TLV_MAX_BYTES = 192`, or the network `SQN` fell outside the USIM acceptance window.
- **Fix:** Shorten optional `apn` or `iccid` strings so the TLV stays at or below `192` bytes, and let `LteUe` / `SoftUsim` emit an `AUTS` resynchronisation token (`EMM_CAUSE_SYNCH_FAILURE = 21`) on `SqnSyncFailure`. See [[lte/softsim-and-crypto]].

:::see-also
- [[develop/build-and-test|Build and test]]
- [[develop/tx-lab-and-ci|TX lab gating and CI]]
- [[reference/registers-and-errors|Registers and error lookup]]
- [[concepts/lte-and-sdr-design|LTE and SDR design]]
:::
