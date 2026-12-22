---
title: Wi-Fi 802.11 subsystem overview
summary: Pure-Rust IEEE 802.11 MAC, WDEV DMA HAL, hardware PTI coexistence, inline CSI capture, MbedTLS crypto FFI, and esp_wifi shim without binary blobs.
section: wifi
order: 10
icon: wifi
audience: developers
status: stable
---

`esp32-open-mac` runs a complete IEEE 802.11 b/g/n Wi-Fi stack in pure Rust across six crates with zero Espressif wireless binary archives. The stack supports Station, SoftAP, concurrent AP+STA, and encrypted IEEE 802.11s mesh operation on ESP32-S3 and legacy ESP32.

Every Wi-Fi path compiles without the Rust standard library (`#![no_std]`) on bare-metal Xtensa targets while exposing deterministic hardware-mocked and multi-node simulations under Linux `cargo test`.

## Six-crate architecture

Wi-Fi responsibilities split cleanly across six workspace crates so hardware registers, protocol state machines, cryptographic primitives, and ESP-IDF compatibility shims stay isolated.

| Crate | Path | Responsibility | Target scope |
| --- | --- | --- | --- |
| `rust_crate` | `components/80211_mac_rust/rust_crate/` | Unified 802.11 MAC (`MacRuntime`), STA, SoftAP, 802.11s mesh, RSNA/SAE, A-MPDU, Minstrel rate control, C-ABI interface pools | ESP32-S3, ESP32, host `std` |
| `openmac-hal` | `rust/openmac-hal/` | WDEV MAC register map, `hwinit()`, RX DMA ring, 4/5-slot TX DMA arbiter, retry/BA recovery, channel-switch quiesce | ESP32-S3, ESP32, host mock |
| `openmac-coex` | `rust/openmac-coex/` | ESP32-S3 hardware Packet Traffic Arbitration (`PTI`), TX class priority classifier, `TX_CONFIG` and `PLCP2` bitfield packing | ESP32-S3 hardware (`COEX_PTI_ENABLE`), host tests |
| `openmac-csi` | `rust/openmac-csi/` | ESP32-S3 CSI DMA compaction, hardware CFO extraction, live RX AGC gain latch, and Aquila `AQCI` v1.1 UDP streaming | ESP32-S3 hardware (ESP32 returns `NOT_SUPPORTED`), host tests |
| `openmac-crypto` | `rust/openmac-crypto/` | MbedTLS C-FFI wrappers for SHA-1/256, HMAC, PBKDF2, AES-CMAC-128, AES-CCM-128, NIST P-256 curve arithmetic, and `rs_crypto_zeroize` | ESP32-S3, ESP32, host `cc` MbedTLS |
| `openmac-wifi` | `rust/openmac-wifi/` | Clean-room `esp_wifi_*` and `esp_netif_*_wifi_*` C-ABI shims, Kconfig defaults loader, and raw `esp_wifi_80211_tx` injector | ESP32-S3, ESP32, host mock |

The top-level `openmac-firmware` crate re-exports all six crates into the `staticlib` archive linked by ESP-IDF. Enabling `openmac-firmware` feature `app` adds `openmac-app` (`main_app`, `mac`, `ota_server`, `lte_netif`, `lte_cli`, `radio_cli`), while `reserve-two-banks` reserves 128 KiB of internal SRAM for SDR ping-pong capture on ESP32-S3.

Public C headers define the binary contracts shared across CMake, `bindgen`, and ESP-IDF components:

| Header path | Consumed by | Contract contents |
| --- | --- | --- |
| `components/80211_mac_rust/include/80211_mac_interface.h` | `rust_crate`, `openmac-hal`, `openmac-wifi` | `wifi_pkt_rx_ctrl_openmac_t`, `dma_list_item`, `rs_smart_frame_t`, `rs_tx_ampdu_batch_t`, `rs_openmac_cfg_t`, `rs_mac_cmd_t`, and `rs_*` C symbols. |
| `components/80211_mac_rust/openmac_crypto_ffi.h` | `openmac-crypto`, `rust_crate` | `rs_crypto_*` MbedTLS SHA, HMAC, PBKDF2, AES-CMAC/CCM, P-256, and zeroise prototypes. |
| `components/esp_wifi/include/esp_wifi.h` | `openmac-wifi`, `openmac-app`, ESPHome | Standard ESP-IDF `esp_wifi_*` API and `OPENMAC_ESP_ERR_*` constants. |
| `main/csi.h` and `main/aquila_stream.h` | `openmac-csi`, `openmac-hal`, `openmac-app` | `openmac_csi_packet_t`, `aquila_aqci_v11_frame_t`, and CSI/Aquila control symbols. |
| `main/coex.h` and `main/coex_pti.h` | `openmac-coex`, `openmac-hal` | `openmac_coex_stats_t`, `openmac_coex_tx_policy_t`, and PTI register packers. |

### Header contract structures and callbacks

`components/80211_mac_rust/include/80211_mac_interface.h` defines the control structures and callback prototypes shared across C and Rust tasks:

- `rs_openmac_cfg_t`: carries operating `mode` (`rs_operating_mode_t`), `channel`, `bandwidth` (`rs_chan_bw_t`), feature booleans (`ht_enabled`, `ampdu_enabled`, `hw_crypto_enabled`), nine STA parameters (`sta_ssid`, `sta_ssid_len`, `sta_passphrase`, `sta_passphrase_len`, `sta_bssid`, `sta_bssid_set`, `sta_auth_mode`, `sta_pmf_capable`, `sta_pmf_required`, `sta_auto_connect`), six SoftAP parameters (`ap_ssid`, `ap_ssid_len`, `ap_passphrase`, `ap_passphrase_len`, `ap_auth_mode`, `ap_beacon_interval_tu`, `ap_max_connections`, `ap_ssid_hidden`), and nine 802.11s mesh fields (`mesh_id`, `mesh_id_len`, `mesh_passphrase`, `mesh_passphrase_len`, `mesh_sae_enable`, `mesh_h2e_enable`, `mesh_pmf_enable`, `mesh_beacon_interval_tu`, `mesh_is_root`).
- `rs_mac_cmd_t` and `rs_mac_cmd_type_t`: carries `cmd` (`0 = NONE`, `1 = SET_MODE`, `2 = START`, `3 = STOP`, `4 = STA_CONNECT`, `5 = STA_DISCONNECT`, `6 = SCAN_START`, `7 = SCAN_STOP`, `8 = SET_CHANNEL`, `9 = DEAUTH_STA`, `10 = UPDATE_CFG`) alongside `mode`, `channel`, `bw`, `mac[6]`, `reason_code`, and `active_scan`.
- `rs_tx_status_t`: returns `peer_mac[6]`, `rate`, `flags`, `retry_count`, `acked`, and `tx_ctx` for rate-control feedback.
- `wifi_promiscuous_pkt_openmac_t`: combines `wifi_pkt_rx_ctrl_openmac_t` with flexible array `payload[0]`.
- Task and netif entry points: declares `rust_mac_task()`, `c_mac_task()`, `openmac_netif_up()`, `openmac_netif_down()`, `rs_get_time_us()`, `rs_task_yield_or_delay()`, `rs_task_delay_ms()`, `rs_request_tx_pwctrl_background()`, `rs_notify_coex_tbtt()`, and `rs_log()`.

## Zero-blob build and archive replacements

Both `sdkconfig.defaults.esp32s3` and `sdkconfig.defaults.esp32` set `CONFIG_APP_NO_BLOBS=y`, `CONFIG_BT_ENABLED=n`, and `CONFIG_ESP_COEX_SW_COEXIST_ENABLE=n`. No proprietary `.a` or `.bin` libraries exist under `components/`.

| Proprietary archive removed | Pure-Rust replacement | Link-time notes |
| --- | --- | --- |
| `libpp.a` | `openmac-hal` + `rust_crate::interface` | Replaces WDEV MAC DMA, TX slot queues, RX chain, and TSF reset. |
| `libnet80211.a` | `rust_crate` (`sta`, `ap`, `rsna`, `ampdu`, `rate`) | Replaces scanning, association, 4-way handshake, rate control, and Block Ack. |
| `libmesh.a` | `rust_crate` (`mesh_node`, `mesh_peering`, `mesh_hwmp`, `mesh_fwd`) | Replaces 802.11s SAE/AMPE peering, HWMP routing, and 4-address forwarding. |
| `libcore.a` | `openmac-wifi` + `openmac-hal` | Replaces `esp_wifi_*` state machine, default handlers, and task bootstrap. |
| `libcoexist.a` | `openmac-coex` | Replaces coexistence arbitration with pure hardware PTI register packing on ESP32-S3. |
| `libphy.a` / `librtc.a` | `openmac-phy` | Replaces RFPLL tuning, calibration, and baseband init (covered in [[phy-hal/overview|PHY and mask ROM]]). |

`openmac-wifi` calls `esp_read_mac()` if `iface_1_mac_addr` and `iface_2_mac_addr` are still zero, and `wifi_hardware_task` mounts the RX DMA ring before releasing `rs_wifi` on Core 0.

### Workspace dependency topology and features

```text title="Wi-Fi crate dependency and FFI ownership graph"
[openmac-app]
   |-- calls C-ABI --> [openmac-wifi] (esp_wifi_* / esp_netif_*)
   |                         |
   |-- links ---------> [rust_crate] (802.11 MLME / MacRuntime / A-MPDU / SAE)
                             |-- FFI --> [openmac-crypto] (MbedTLS C wrappers)
                             |-- calls -> [openmac-hal] (WDEV DMA / TX / HW Crypto / BA)
                                               |-- calls -> [openmac-coex] (S3 PTI)
                                               |-- calls -> [openmac-csi]  (S3 CSI / Aquila)
```

`openmac-firmware` sets `crate-type = ["staticlib"]` and exports `pub use` links for `rust_crate`, `openmac_hal`, `openmac_wifi`, `openmac_csi`, `openmac_coex`, `openmac_crypto`, and `openmac_phy` (plus `openmac_ble` on ESP32-S3). Feature flags propagate target definitions (`openmac_target_esp32s3` vs `openmac_target_esp32`) down into `rust_crate` so `.bss` buffer budgets, RX control word layouts, and DMA address prefixes match the target silicon.

### End-to-end backpressure and queue depth budgets

Every frame boundary enforces hard capacity caps instead of unbounded heap buffering so packet floods degrade cleanly at lwIP ingress:

| Stage or queue | Depth / size | Overflow action | Recovery path |
| --- | --- | --- | --- |
| `HARDWARE_EVENT_QUEUE` | `RX_BUFFER_AMOUNT + 16` (`26` S3 / `40` ESP32) | ISR folds bits into `PENDING_DMA_INT_CAUSE` | Merged on next `wifi_hardware_task` wake. |
| `RX_QUEUE_RESOURCES` semaphore | `RX_BUFFER_AMOUNT` (`10` S3 / `24` ESP32) | ISR folds into `PENDING_DMA_INT_CAUSE` | Released per consumed RX pass. |
| `RUST_MAC_EVENT_QUEUE` | `64` items (`16` reserved for TX) | Data TX rejected (`NO_MEM`); excess RX recycled | Allows RX and TX status completions to drain. |
| `MAC_CMD_QUEUE` | `16` `rs_mac_cmd_t` entries | `c_push_mac_command` returns `false` (`WIFI_POST`) | Caller retries command push. |
| `SMART_FRAME_LIST` | `12` x `2352` B DMA buffers | `rs_get_smart_frame` returns `null` (`NO_MEM`) | Batch collectors retain frames for retry. |
| `TX_STATUS_POOL` | `16` `rs_tx_status_t` slots | Drops status report after recycle | Rate control sees loss only on next TX. |
| `MAC_RX_FRAME_LIST` | `4` x `2304` B staging buffers | Returns `null`; packet dropped before netif | Freed immediately by `wifi_free` after lwIP copy. |

## Task bootstrap and CPU core affinity

Time-critical Wi-Fi code executes pinned to Core 0 at real-time FreeRTOS priorities (`CONFIG_FREERTOS_HZ=1000` for 1 ms tick resolution) while user networking, lwIP sockets, and CLI tasks execute on Core 1 or unpinned cores.

| Task or ISR | Priority | Stack | Core | Entry point and role |
| --- | --- | --- | --- | --- |
| `wifi_interrupt_handler` | HW IRQ | IRAM | `0` | `ETS_WMAC_INUM` (`ETS_WIFI_MAC_INTR_SOURCE` + S3 `ETS_WIFI_PWR_INTR_SOURCE`); clears W1C status, latches RX gain, feeds `HARDWARE_EVENT_QUEUE`. |
| `wifi_hardware` | `23` | `6144` B | `0` | Runs `hwinit()`, builds RX DMA ring, sets initial channel, drains TX slots and RX DMA descriptors, and spawns `rs_wifi`. |
| `rs_wifi` | `22` | `24576` B (S3) / `16384` B (ESP32) | `0` | Runs `c_mac_task()` -> `interface_init()` -> `rust_mac_task()`; executes `MacRuntime`, A-MPDU, rate control, and RSNA/SAE. |
| `aquila_csi` | `4` | `4096` B | Any | Pops `AQUILA_RING_SLOTS` (`4`), applies `aquila_rate_limiter_t`, encodes `AQCI` v1.1 UDP datagrams, and drives 40 ms RFPLL sweeps. |

Enabling `rust_crate`'s `standalone-panic` feature emits a `#![no_std]` panic handler that logs `"fatal panic in 802.11 Rust MAC"` via `rs_log` when `rust_crate` is built outside `openmac-firmware`. Normal firmware builds rely on `openmac-app`'s workspace panic handler so only one `#[panic_handler]` links into the final ELF.

## End-to-end packet dataflow

Frames traverse three decoupled execution domains on Core 0: the IRAM Wi-Fi interrupt handler (`ETS_WMAC_INUM`), the `wifi_hardware` driver task (priority `23`), and the `rs_wifi` MAC task (priority `22`). Network stack ingress and egress cross between `rs_wifi` and lwIP `esp_netif` tasks through thread-safe FreeRTOS queues and spinlock-protected DMA pools.

### Receive path from RF to lwIP

1. The WDEV DMA engine writes `wifi_pkt_rx_ctrl_openmac_t` (`48` bytes on ESP32-S3, `28` bytes on ESP32), optional inline CSI samples, the 802.11 MPDU, and the 4-byte FCS into an internal SRAM `dma_list_item` buffer (`RX_BUFFER_SIZE = 2304` on S3, `1800` on ESP32).
2. `wifi_interrupt_handler` in `.iram1.openmac` reads `WIFI_DMA_INT_STATUS`, clears it via write-1-to-clear (`WIFI_DMA_INT_CLR`), latches live RX AGC gain from `0x6001_c06c` on RX-start (`bit 3`), and posts a `HardwareQueueEntryType::Rx` message to `HARDWARE_EVENT_QUEUE`. If the ISR queue or counting semaphore is momentarily exhausted, the ISR folds the interrupt cause into `PENDING_DMA_INT_CAUSE` with `fetch_or` so no interrupt event is lost.
3. `wifi_hardware_task` pops `HARDWARE_EVENT_QUEUE`, merges `PENDING_DMA_INT_CAUSE`, and invokes `handle_rx_messages()`. Each descriptor passes through `openmac_csi_process_rx_dma_item()` first, which extracts and compacts any inline CSI block before `should_accept_rx_frame()` checks destination MAC, frame type, and operating mode.
4. Accepted descriptors move via `c_hand_rx_to_mac_stack()` onto `RUST_MAC_EVENT_QUEUE` (`64` entries) as `EVENT_TYPE_PHY_RX_DATA`. `rust_mac_task` pops the descriptor, inspects `rx_state` and `rs_dma_get_hw_crypto_status()`, dispatches the frame into `MacRuntime::on_rx_frame()`, and always returns the descriptor to hardware via `rs_recycle_dma_item()`.
5. Data frames decrypted by hardware CCMP-128 or software `ccmp_decrypt_frame()`, reordered by `BaSessionTable` if an RX Block Ack session is active, and unwrapped from LLC/SNAP (`0xAA 0xAA 0x03`) are copied into a 4-slot `MAC_RX_FRAME_LIST` buffer (`rs_get_mac_rx_frame`) and delivered to `openmac_netif_receive()`. `openmac_wifi_deliver_rx_internal()` forwards the Ethernet II frame to the registered `esp_netif` receiver callback (`wifi_sta_receive` or `wifi_ap_receive`), which frees the slot after lwIP pbuf ingestion.

### Transmit path from lwIP to RF

1. lwIP hands an outbound Ethernet II frame through `esp_netif` driver `wifi_transmit()` to `esp_wifi_internal_tx()`. That shim maps `WIFI_IF_STA` to `MESH_1_MAC_INTERFACE_TYPE` when running in mesh mode or `STA_1_MAC_INTERFACE_TYPE` otherwise, and `WIFI_IF_AP` to `AP_2_MAC_INTERFACE_TYPE`.
2. `c_transmit_data_frame()` checks `uxQueueSpacesAvailable(RUST_MAC_EVENT_QUEUE) <= MAC_EVENT_QUEUE_TX_RESERVE` (`16`) so TX bursts cannot fill the `64`-entry event queue and starve RX or TX-status completions. When headroom exists, it copies the interface byte and Ethernet payload to heap and posts `EVENT_TYPE_MAC_TX_DATA_FRAME`.
3. `rust_mac_task` passes the Ethernet payload to `MacRuntime::on_tx_netif()`. The active mode engine (`StaCore`, `ApCore`, or `MeshFwd`) translates the Ethernet header into an 802.11 MAC header plus LLC/SNAP and selects a rate from `PeerRateTable`. It then applies hardware or software CCMP-128 encryption and allocates a `rs_smart_frame_t` (`2352` B payload buffer in internal DMA RAM) with 4 trailing zero FCS bytes.
4. Established HT QoS unicast flows pass through `TxAmpduCollector::submit_frame()`, which batches up to `8` subframes per `(peer_mac, tid)` queue and flushes via `rs_transmit_ampdu_batch()`. Lone pending subframes flush immediately at the end of a `rust_mac_task` turn when `rs_mac_event_queue_depth() == 0`, eliminating 20 ms polling stalls under interactive TCP or ping traffic.
5. `submit_tx_frames()` in `openmac-hal` routes Management, Control, and EAPOL (`0x888E`) frames to slot `0` and regular data or A-MPDU batches to slots `1..TX_SLOT_CNT`. It programs the PLCP and HT-SIG registers, calls `openmac_coex_tx_prepare()` to pack PTI priorities into `TX_CONFIG` and `PLCP2`, executes a `SeqCst` + Xtensa `memw` barrier, and arms `MAC_TX_PLCP0` bits `[31:30]`.
6. Upon completion or timeout, `process_tx_complete()` and `reclaim_tx_errors_and_timeouts()` notify `openmac_coex_tx_complete()`, post `rs_tx_status_t` back to `rust_mac_task` when `RS_TX_FLAG_REPORT_STATUS` is set, and recycle every `rs_smart_frame_t` back into the 12-frame pool.

## Virtual interfaces and operating modes

The WDEV hardware exposes two programmable MAC address and BSSID filter slots (`slot 0` and `slot 1`), matching `NUM_VIRTUAL_INTERFACES = 2` in `80211_mac_interface.h`. Software maps five logical interface constants across those two hardware MAC addresses (`iface_1_mac_addr` and `iface_2_mac_addr`, read from eFuse during boot).

| C enum `rs_mac_interface_type_t` | Hardware MAC source | Filter slot | Mode role |
| --- | --- | --- | --- |
| `STA_1_MAC_INTERFACE_TYPE` (`0`) | `iface_1_mac_addr` | Slot `0` | Primary Station interface (`WIFI_STA_DEF`). |
| `STA_2_MAC_INTERFACE_TYPE` (`1`) | `iface_2_mac_addr` | Slot `1` | Secondary STA alias mapped to `iface_2_mac_addr`. |
| `AP_1_MAC_INTERFACE_TYPE` (`2`) | `iface_2_mac_addr` | Slot `0`/`1` | SoftAP alias sharing `iface_2_mac_addr`. |
| `AP_2_MAC_INTERFACE_TYPE` (`3`) | `iface_2_mac_addr` | Slot `0` (AP) / Slot `1` (AP+STA) | Primary SoftAP interface (`WIFI_AP_DEF`). |
| `MESH_1_MAC_INTERFACE_TYPE` (`4`) | `iface_1_mac_addr` | Slot `0` | Primary 802.11s mesh interface (`OPENMAC_MESH`). |

In `RS_MODE_APSTA`, `StaCore` owns filter slot `0` and hardware crypto slot `0` while `ApCore` shifts to filter slot `1` and starts its pairwise client hardware key slots at `hw_crypto_slot_base = 1`. `MacRuntime::sync_ap_channel_to_sta()` automatically locks the SoftAP beacon channel and bandwidth to the connected upstream AP channel whenever the STA finishes scanning or connecting, because both virtual interfaces share one 2.4 GHz radio and RFPLL.

## Memory layout and union storage

`MacRuntime<IO>` places `MeshNode<IO>` and `InfraStack<IO>` inside a mutually exclusive `union StackStorage<IO>` (`ActiveKind::Mesh` vs `ActiveKind::Infra`) so mesh tables (`32` HWMP paths, `32` proxy entries, `16` SAE peer contexts) never occupy DRAM simultaneously with STA and SoftAP state (`16` scan results, `8` `ApClient` contexts, `TxAmpduCollector`, `BaRxScratch`).

On ESP32-S3 targets (`openmac_target_esp32s3`), `rust_mac_task()` allocates `MacRuntime` in external 8 MB Octal [[term:PSRAM]] via `heap_caps_calloc(..., MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT)`. When PSRAM is unavailable or disabled in `sdkconfig`, it falls back automatically to `MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT`. Keeping `MacRuntime` in PSRAM saves approximately 112 KiB of internal SRAM, leaving headroom for the 128 KiB SDR capture banks and BLE Exchange Memory.

On classic ESP32 builds without PSRAM, `MacRuntime` resides in static `.dram0.bss` (`STATIC_MAC_RUNTIME`) and is zero-initialised in place with `ptr::write_bytes` to avoid overflowing the FreeRTOS task stack during startup. Every internal pool (`TxAmpduCollector`, `BaSessionTable`, `PeerRateTable`, `MacQuerySnapshot`) uses zero as its empty sentinel so static storage emits zero `.data` flash overhead.

All packet-path DMA structures stay strictly in internal DMA-capable SRAM (`0x3fc0_0000` prefix on ESP32-S3, `0x3ff0_0000` prefix on ESP32, 4-byte aligned):

- `SMART_FRAME_LIST`: `12` x `rs_smart_frame_t` descriptors and `2352`-byte frame buffers (`~28.5` KiB).
- `MAC_RX_FRAME_LIST`: `4` x `2304`-byte ingress Ethernet staging buffers (`9` KiB).
- `RX_CHAIN` (`openmac-hal`): `10` x `2304`-byte RX DMA descriptors on S3 (`22.5` KiB) or `24` x `1800`-byte buffers on ESP32 (`42.2` KiB).
- `S_AMPDU_STAGE` (`openmac-hal`): `4` TX slots x `8` subframes x `1624` bytes on ESP32-S3 (`~50.75` KiB) for single-descriptor A-MPDU subframe delimiter staging.
- `.iram1.openmac` (`openmac-hal`, `openmac-csi`): `wifi_interrupt_handler`, IRAM FreeRTOS queue/semaphore wrappers, and `openmac_csi_isr_latch_rx_gain()` stay resident in instruction RAM so flash cache misses during SPI flash writes never stall Wi-Fi interrupts.
- `.dram1.openmac` (`openmac-hal`, `openmac-csi`): `TX_SLOTS`, `CSI_MUX`, `CSI_ENABLED`, `ISR_LATCHED_RX_GAIN`, and `ISR_RX_GAIN_VALID` sit in internal DRAM so ISR writes remain cache-safe.

## Kconfig compile-time policy

Wi-Fi defaults and runtime capabilities derive from `main/Kconfig` and `sdkconfig.defaults*`, read by both `rs_get_runtime_cfg()` and `openmac_wifi_get_runtime_cfg()`.

| Kconfig symbol or choice | Default | Subsystem effect |
| --- | --- | --- |
| `OPENMAC_DEFAULT_MODE` (`choice`) | `CONFIG_OPENMAC_MODE_MESH=y` | Selects boot mode: `CONFIG_OPENMAC_MODE_MESH`, `MODE_STA`, `MODE_AP`, or `MODE_APSTA`. |
| `CONFIG_OPENMAC_MESH_CHANNEL` | `1` | Initial 2.4 GHz primary channel (`1..=13`) passed to `hwinit` and `MacRuntime`. |
| `CONFIG_OPENMAC_HT_ENABLE` | `y` | Enables 802.11n HT20, MCS0 to MCS7 rate control, and HT Capabilities/Operation IEs. |
| `CONFIG_OPENMAC_HT40_ENABLE` | `n` | Enables 40 MHz (`Bw40Above` ch `1..=9`, `Bw40Below` ch `5..=13`) at startup. |
| `CONFIG_OPENMAC_AMPDU_ENABLE` | `y` | Enables TX A-MPDU batching (`TxAmpduCollector`) and RX Block Ack (`BaSessionTable`). |
| `CONFIG_OPENMAC_HW_CRYPTO_ENABLE` | `y` | Enables 16-slot hardware CCMP-128 offload for STA and SoftAP pairwise unicast traffic. |
| `CONFIG_OPENMAC_MESH_ID` | `"openmac-mesh"` | 802.11s Mesh ID (up to `32` bytes) advertised in Mesh Beacons. |
| `CONFIG_OPENMAC_MESH_SAE_ENABLE` | `y` | Enables SAE Group 19 peering, AES-SIV AMPE, and CCMP-128 data/management protection. |
| `CONFIG_OPENMAC_MESH_PASSPHRASE` | `"openmac-test-mesh"` | Default development SAE passphrase; override via `menuconfig` before deployment. |
| `CONFIG_OPENMAC_MESH_H2E` | `y` | Initiates SAE Hash-to-Element (`status 126`) while accepting Hunting-and-Pecking peers. |
| `CONFIG_OPENMAC_MESH_PMF_ENABLE` | `y` | Negotiates `MFPC=1` and signs broadcast Deauth/Disassoc frames with BIP-CMAC-128. |
| `CONFIG_OPENMAC_MESH_BEACON_INTERVAL_TU` | `100` | Mesh beacon period in Time Units (`102.4 ms`, range `20..=1000`). |
| `CONFIG_OPENMAC_MESH_ROOT_MODE` / `RANN_INTERVAL_MS` | `n` / `5000` | Advertises proactive HWMP `RANN` frames every `500..=60000` ms when enabled. |
| `OPENMAC_MESH_IP_MODE` (`choice`) / `CONFIG_OPENMAC_MESH_IP` / `GATEWAY` | `CONFIG_OPENMAC_MESH_STATIC_IP=y` (`192.168.10.2` / `192.168.10.1`) | Selects `CONFIG_OPENMAC_MESH_STATIC_IP` vs `CONFIG_OPENMAC_MESH_DHCP` (`sdkconfig.defaults` enables DHCP). |
| `CONFIG_OPENMAC_STA_*` / `AP_*` | `"openmac-sta"` / `"esp32-open-mac"` | Default STA and SoftAP SSIDs, passphrases, and `CONFIG_OPENMAC_STA_AUTO_CONNECT=n`. |
| `CONFIG_OPENMAC_COEX_PTI_ENABLE` | `y` (S3) / `n` (ESP32) | Programs ESP32-S3 hardware Packet Traffic Arbitration (`PTI`) registers on MAC init and per TX slot. |
| `CONFIG_OPENMAC_BLE_ENABLE` | `y` (S3) / `n` (ESP32) | Compiles the pure-Rust RW-BLE 5.0 controller alongside Wi-Fi. |
| `CONFIG_OPENMAC_BENCH_CLI` | `y` | Enables the lightweight non-blocking stdin serial CLI for mode, scan, STA/AP/Mesh, and ping commands. |
| `OPENMAC_STA_AUTH` / `OPENMAC_AP_AUTH` (`choice`) | `CONFIG_OPENMAC_STA_AUTH_AUTO=y` / `CONFIG_OPENMAC_AP_AUTH_OPEN=y` | Selects `CONFIG_OPENMAC_STA_AUTH_{AUTO,OPEN,WPA2,WPA3}` and `CONFIG_OPENMAC_AP_AUTH_{OPEN,WPA2}`. |
| `CONFIG_OPENMAC_MESH_PING_*` | `""` / `20` / `500 ms` | Optional IPv4 ping target, request count (`0..=1000`), and interval (`50..=10000 ms`) once mesh comes up. |
| `OPENMAC_COEX_PREFER` (`choice`) / `CONFIG_OPENMAC_COEX_BLE_SELF_TEST` | `CONFIG_OPENMAC_COEX_PREFER_BALANCE=y` / `n` | Selects `CONFIG_OPENMAC_COEX_PREFER_{BALANCE,WIFI,BT}` (when `ESP_COEX_SW_COEXIST_ENABLE=y`) and VHCI BLE self-test. |
| `CONFIG_OPENMAC_OTA_ENABLE` / `PORT` / `DELAY` | `y` / `8080` / `8 s` | HTTP A/B OTA and remote CLI server toggle, TCP port (`1..=65535`), optional `X-OTA-Token` check, and rollback confirm delay. |

## Cross-crate error and statistics observability

Each subsystem logs faults or exposes fixed-memory telemetry counters without allocating heap diagnostics strings:

- `rust_crate`: `log_periodic_stats()` prints mode-specific TX, RX, decrypt, PMF, and A-MPDU summaries every `10 s` (`STATS_LOG_INTERVAL_US`); unexpected `rx_state` hardware errors emit rate-limited diagnostics via `log_bad_rx_state()`.
- `interface.rs`: `RX_QUEUE_DROP_COUNT` and `NETIF_TX_OOM_DROPS` track dropped RX DMA items and heap allocation failures atomically on `RUST_MAC_EVENT_QUEUE` ingress.
- `openmac-hal`: internal slot-retry accounting (`S_TX_BA_RETRY_COUNT`, logged on `tx_slot` timeout/debug paths) and `openmac_hw_get_operating_mode()` reflect live HAL mode and partial Block Ack retry progress.
- `openmac-coex` and `openmac-csi`: `openmac_coex_get_stats()` reports `starts`, `wifi_slices`, `bt_slices`, `tx_boosts`, and `active`, while `aquila_stream_print_status()` prints ring drops, rate drops, UDP counts, sweep ID, gain lock state, and free DMA SRAM.

## Off-target host simulation scope

Every Wi-Fi workspace crate includes host unit and integration suites runnable under Linux `cargo test` with zero Xtensa hardware attached:

- `rust_crate`: verifies zero-alloc `frame.rs` wire codecs, FIPS/RFC/P-256 `crypto.rs` vectors, `rsna.rs` 4-way and SAE Group 19 handshakes, `ampdu.rs` reorder/BAR recovery, `rate.rs` Minstrel ladders, and multi-node in-memory `SimIo` networks covering STA, SoftAP, AP+STA, and 802.11s mesh peering and HWMP forwarding.
- `openmac-hal`: exercises `HostMockState` TX slot arbitration, slot-0 EAPOL priority reservation, Block Ack bitmap partial retries, W1C clears, channel-switch quiesce, 16-slot hardware crypto matching, and 8-slot hardware RX BA table updates.
- `openmac-coex`, `openmac-csi`, `openmac-crypto`, and `openmac-wifi`: test PTI bitpackers and boost accounting, inline CSI DMA compaction, CFO scaling, AQCI v1.1 wire encoding, `aquila_rate_limiter_t`, MbedTLS primitives, and `MockState`-backed `esp_wifi_*` lifecycle, scan sorting, and raw `esp_wifi_80211_tx()` +4-byte FCS padding.

For interactive mode switching, OpenWrt mesh peering, and serial CLI sequences, see [[guides/modes|Operating modes and OpenWrt mesh]] and [[reference/cli-commands|CLI command reference]].

:::see-also
- [[wifi/mac-architecture-and-ffi|MAC architecture, pools, and FFI]]
- [[wifi/hal-dma-and-tx-hardening|HAL DMA rings and TX hardening]]
- [[wifi/ampdu-and-rate-control|A-MPDU aggregation and rate control]]
- [[guides/modes|Operating modes and OpenWrt mesh]]
:::
