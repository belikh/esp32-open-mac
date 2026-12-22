---
title: Architecture
summary: Pure-Rust workspace layout, zero-blob builds, ESP32-S3 memory map, and FreeRTOS task and ISR model.
section: concepts
order: 10
icon: topology
audience: developers
status: stable
---

`esp32-open-mac` runs the Wi-Fi MAC, PHY, BLE 5.0 controller, coexistence logic, CSI streamer, SDR engine, LTE stack, and application CLI in pure Rust. The repository has zero `.c` source files under `main/` or `components/`, and builds link zero proprietary wireless archives.

## Rust workspace and zero-C tree

`Cargo.toml` declares 19 workspace members: 18 crates under `rust/` plus the IEEE 802.11 MAC crate at `components/80211_mac_rust/rust_crate`. Every firmware crate builds with `#![cfg_attr(..., no_std)]` on Xtensa targets and keeps `std`-based host unit tests on Linux.

The `main/`, `components/esp_phy/`, and `components/esp_wifi/` directories hold public headers, Kconfig definitions, and CMake shims. Running `find main components -name '*.c'` returns no files. All hardware register access, DMA ring management, RFPLL tuning, and application tasks live in Rust.

::diagram system-architecture Layer split of the pure-Rust esp32-open-mac firmware from application crates to mask ROM and SRAM banks

`openmac-firmware` acts as the `staticlib` root linked by ESP-IDF. It re-exports the core radio, driver, and shim crates, and optionally links `openmac-app` under the `app` feature. Six extra zero-dependency crates cover ExpressLRS, proprietary 2.4 GHz RC, Nordic ESB and ANT+, DECT, 3GPP NTN, and DVB-T.

## Zero-blob verification

Every target configuration sets `CONFIG_APP_NO_BLOBS=y`, `CONFIG_BT_ENABLED=n`, and `CONFIG_ESP_COEX_SW_COEXIST_ENABLE=n`. No `.a` or `.bin` files sit under `components/`.

The linker map for both ESP32-S3 and legacy ESP32 excludes `libphy.a`, `librtc.a`, `libpp.a`, `libnet80211.a`, `libcore.a`, `libcoexist.a`, `libmesh.a`, `libsmartconfig.a`, `libespnow.a`, `libbtbb.a`, and `libbtdm_app.a`. Only fixed silicon mask ROM entry points remain, paired with clean-room Rust RAM overrides. See [[concepts/zero-blob-phy|Zero-blob PHY and radio shims]] for the full replacement mapping.

## ESP32-S3 memory map

On ESP32-S3 with 8 MB Octal [[term:PSRAM]], `openmac-sdr` reserves Bank 1 and Bank 2 via the `.reserved_memory_address` linker section. Enabling `reserve-two-banks` claims `0x3fcc0000..0x3fce0000` (128 KiB) for gapless ping-pong capture. The default single-bank feature claims Bank 2 (`0x3fcd0000..0x3fce0000`), and `reserve-all-banks` claims Banks 0 through 2 (`0x3fcb0000..0x3fce0000`). Bank 3 overlaps ROM data and is never used.

`openmac-sdr/src/regs.rs` checks `_data_end`, `_bss_end`, and `_iram_end` (mapped through `DIRAM_I_TO_D_OFFSET`) against each bank base before arming the dump engine. Any overlap returns `SdrError::BankUnavailable`.

| Region | Location | Contents |
| --- | --- | --- |
| App slot (`ota_0` / `ota_1`) | Flash `0x20000`, `0x210000` | `0x1f0000` bytes each; current S3 image uses `0x109540` bytes. |
| Dump Banks 1 and 2 | Internal SRAM `0x3fcc0000..0x3fce0000` | Reserved 128 KiB for 16 MS/s ping-pong capture (Bank 0 at `0x3fcb0000` optional). |
| Hot ISRs and decimation | `.iram1.openmac` | `rwble_isr`, Wi-Fi ISR queue helpers, `Boxcar8Decimator`, RF freq-mem routines. |
| Internal DRAM heap | Internal SRAM | Task stacks, Wi-Fi TX/RX DMA rings, BLE Exchange Memory, `LteNetifDriver`. |
| Octal [[term:PSRAM]] | External 8 MB (`MALLOC_CAP_SPIRAM`) | `MacRuntime`, SDR capture buffers, `LteNetifSink` (12,000 B rings), TX scratch (1,500 B). |

`rust_mac_task()` in `components/80211_mac_rust/rust_crate/src/lib.rs` allocates `MacRuntime` in Octal PSRAM on ESP32-S3, freeing roughly 112 KiB of internal DRAM. If PSRAM is absent, it falls back to internal DRAM. On legacy ESP32, `STATIC_MAC_RUNTIME` stays in `.dram0.bss`.

With `MacRuntime` moved to PSRAM and `CONFIG_FREERTOS_TASK_CREATE_ALLOW_EXT_MEM=n`, task stacks remain in internal DRAM for cache safety. On the ESP32-S3 bench build, `README.rst` records `59975` bytes of free internal DRAM (`31744` bytes largest block) with all three dump banks clear (`safe=[b0:1 b1:1 b2:1]`).

`sdkconfig.defaults.esp32s3` sets `CONFIG_SPIRAM_MALLOC_ALWAYSINTERNAL=128`, `CONFIG_SPIRAM_MALLOC_RESERVE_INTERNAL=32768`, and `CONFIG_SPIRAM_TRY_ALLOCATE_WIFI_LWIP=y`. Small allocations stay fast in internal DRAM while large protocol buffers go to PSRAM.

## Task and ISR model

Time-critical radio tasks run pinned to Core 0 at priorities 22 and 23. Interactive CLI and heavy DSP jobs run on Core 1 at priority 4 so Xtensa `ccount` cycle reads stay on one core. `CONFIG_FREERTOS_HZ=1000` gives a 1 ms tick for the 2 ms A-MPDU aggregation flush deadline.

| Task | Stack (B) | Priority | Core | Source |
| --- | --- | --- | --- | --- |
| `wifi_hardware` | `6144` | `23` | `0` | `rust/openmac-app/src/main_app.rs` |
| `openmac_ble` | `3584` | `23` | `0` | `rust/openmac-ble/src/adv.rs` |
| `rs_wifi` | `24576` (S3) / `16384` (ESP32) | `22` | `0` | `rust/openmac-hal/src/hardware.rs` |
| `openmac_cli` | `5120` | `4` | `1` (S3) / any | `rust/openmac-app/src/main_app.rs` |
| `openmac_ota` | `5120` | `4` | any | `rust/openmac-app/src/ota_server.rs` |
| `aquila_csi` | `4096` | `4` | any | `rust/openmac-csi/src/stream.rs` |
| `openmac_iperf` | `4096` | `4` | any | `rust/openmac-app/src/main_app.rs` |
| `lte_loop` | `12288` | `4` | `1` (S3) / any | `rust/openmac-app/src/lte_cli.rs` |
| `lte_mib` | `18432` | `4` | `1` | `rust/openmac-app/src/lte_cli.rs` |
| `lte_sib` | `20480` | `4` | `1` | `rust/openmac-app/src/lte_cli.rs` |
| `radio_scan` | `16384` | `4` | `1` (S3) / any | `rust/openmac-app/src/radio_cli.rs` |

Two hardware interrupt paths sit in IRAM. `openmac-hal` routes `ETS_WIFI_MAC_INTR_SOURCE` (and `ETS_WIFI_PWR_INTR_SOURCE` on ESP32-S3) to `ETS_WMAC_INUM` on Core 0 and signals `wifi_hardware` via IRAM queue and semaphore helpers.

`openmac-ble` registers `rwble_isr` with `ESP_INTR_FLAG_IRAM` on `ETS_RWBLE_INTR_SOURCE`. On `INT_RX`, `INT_ENDEVT`, or `INT_SKIPEVT`, the ISR wakes `openmac_ble` using `vTaskGenericNotifyGiveFromISR` and yields via `_frxt_setup_switch`.

## Boot initialisation sequence

`app_main()` in `rust/openmac-app/src/main_app.rs` brings up NVS, network interfaces, Wi-Fi, OTA, and the serial CLI in deterministic order:

1. Call `nvs_flash_init()`; erase and reinitialise the `nvs` partition if `ESP_ERR_NVS_NO_FREE_PAGES` or `ESP_ERR_NVS_NEW_VERSION_FOUND` occurs.
2. Log `get_phy_version_str()` (`711,open-s3,rust` on ESP32-S3 or `,open-esp32,rust,0.1.0` on ESP32).
3. Call `esp_netif_init()`, `esp_event_loop_create_default()`, `openmac_init_mac_addresses()`, and `openmac_netif_start()`.
4. Bring up both `AP_2` and `MESH_1` virtual interfaces (`openmac_netif_up()`).
5. Initialise Wi-Fi (`esp_wifi_init(&wifi_cfg)`), apply mesh or STA/AP config from `sdkconfig`, and start `wifi_hardware` (`Core 0`, priority `23`) plus `rust_mac_task`.
6. Start `openmac_ota` on TCP port `8080` when `CONFIG_OPENMAC_OTA_ENABLE=y` and `openmac_cli` (`Core 1` on ESP32-S3) when `CONFIG_OPENMAC_BENCH_CLI=y`.

BLE, SDR, LTE, and multi-protocol tasks remain idle with zero DMA/PSRAM allocations until triggered by CLI commands or C-ABI calls.

## Cross-core locking and memory ownership

Because Wi-Fi and BLE real-time state machines execute on Core 0 while CLI commands and DSP scan tasks execute on Core 1, cross-core callers never mutate active DMA descriptors directly:

- `openmac-ble` stages advertising and scan configuration updates under `S_ADV_CFG_LOCK` (`S_STAGED_ADV`, `S_ADV_RECONFIG_PENDING`, `S_SCAN_RECONFIG_PENDING`) and wakes Core 0 via `ble_notify_sched_task()`.
- `openmac-hal` drains `PENDING_DMA_INT_CAUSE` atomically in `wifi_hardware_task`, uses `tx_dma_memory_barrier()` (`fence(SeqCst)` plus Xtensa `memw`) before arming TX slots, and quiesces active slots under `S_TX_PAUSED` during channel switches.
- `openmac-sdr` serialises radio tuning and capture sessions under `RadioSessionGuard` (`S_RADIO_BUSY`) and `S_STATE_LOCK`, while `tx-lab` bank playback executes inside `.iram1.openmac` under `IrqMaskGuard` (`rsil 15` / `wsr.ps + rsync`).
- `openmac-app` allocates heavy transient buffers (`LteUe`, `LteModem`, `LoraWorkspace2G4`, `FlrcWorkspace`, `LteNetifSink` rings, and I/Q slices) in Octal PSRAM via `alloc_psram_only`, keeping `openmac_cli` stack usage under 3 KiB.

## Subsystem architecture guides

Each subsystem section documents its register maps, state machines, and crate internals in full:

- [[wifi/overview|Wi-Fi 802.11]] and [[wifi/mac-architecture-and-ffi|MAC architecture and FFI]] for the 12-frame smart pool, A-MPDU recovery, and `esp_wifi` C ABI.
- [[phy-hal/overview|PHY and mask ROM]] for ESP32-S3/ESP32 ROM overrides and `openmac-idf-sys` MMIO/RTOS wrappers.
- [[ble/overview|BLE 5.0]] for RW-BLE Exchange Memory DMA, LLCP queue reservation, and ATT/GATT handling.
- [[sdr/overview|SDR Engine]] for bank reservation, FastLock LO, SWAR decimation, and gated DAC playback.
- [[lte/overview|LTE Stack]] for DL/UL PHY, UPER/NAS codecs, `LteModem`, SoftSIM, and `lte0`.
- [[multi-protocol/overview|Multi-Protocol Radio]] for standalone `no_std` ELRS, RC, ESB/ANT+, DECT, NTN, and DVB-T DSP crates.

ESP32-S3 behaviour is verified on hardware. Legacy ESP32 is verified by blob-free builds, linker-map checks, and host tests because no ESP32 board sits on the test bench.

:::see-also
- [[concepts/zero-blob-phy|Zero-blob PHY and radio shims]]
- [[concepts/lte-and-sdr-design|LTE and SDR design]]
- [[reference/crates|Crate reference]]
- [[reference/registers-and-errors|Registers and error lookup]]
- [[develop/build-and-test|Build and test]]
:::
