---
title: Build and flash
summary: Install ESP-IDF v5.5.2 and the +esp Rust toolchain, inspect partitions.csv, flash zero-blob firmware, and run ELF audits.
section: start
order: 10
icon: play
audience: developers
status: stable
---

Install ESP-IDF v5.5.2 and the `+esp` Xtensa Rust toolchain, then build and flash zero-blob firmware for ESP32-S3R8 or legacy ESP32. ESP32-S3 builds target a 240 MHz CPU with optional 8 MB Octal [[term:PSRAM]]. Legacy ESP32 builds compile cleanly with zero blobs, though no physical ESP32 board sits on the test bench.

## Prerequisites

You need ESP-IDF v5.5.2, the `+esp` Xtensa Rust toolchain installed via `rustup` and `espup`, and `libclang` for `bindgen`.

```sh title="Source toolchains and verify bindgen prerequisites"
source "$IDF_PATH/export.sh"
source "$HOME/export-esp.sh"
rustc +esp --version
which xtensa-esp32s3-elf-gcc
```

`openmac-idf-sys`, `openmac-crypto`, `openmac-wifi`, and `openmac-app` run `bindgen 0.69` against `sdkconfig.h`. If `LIBCLANG_PATH` is unset, `build.rs` searches `$HOME/.espup/esp-clang` automatically; export `LIBCLANG_PATH` explicitly if `espup` installed `esp-clang` elsewhere.

| Tool / variable | Required version or path | Purpose |
| --- | --- | --- |
| `IDF_PATH` | ESP-IDF `v5.5.2` | Supplies CMake build system, headers, and MbedTLS sources. |
| `rustc +esp` | `espup` Xtensa toolchain (`--targets esp32,esp32s3`) | Builds `-Zbuild-std=core` staticlib for `xtensa-esp32*-none-elf`. |
| `LIBCLANG_PATH` | `esp-clang` (or system `libclang-dev` on host) | Parses ESP-IDF headers in `bindgen 0.69`. |
| `CARGO_INCREMENTAL` | `0` recommended | Cuts temporary disk usage during Cargo builds. |

## Build configurations

The build layers `sdkconfig.defaults` with one target overlay. `sdkconfig.defaults` enables mesh boot (`CONFIG_OPENMAC_MODE_MESH=y`), DHCP (`CONFIG_OPENMAC_MESH_DHCP=y`), zero blobs (`CONFIG_APP_NO_BLOBS=y`), rollback (`CONFIG_BOOTLOADER_APP_ROLLBACK_ENABLE=y`), MbedTLS primitives, and a 1 kHz tick (`CONFIG_FREERTOS_HZ=1000`) for the 2 ms [[term:A-MPDU]] deadline. Both target overlays disable proprietary Bluetooth and software coexistence (`CONFIG_BT_ENABLED=n`, `CONFIG_ESP_COEX_SW_COEXIST_ENABLE=n`).

| File | Target | Flash size | Console | Key settings |
| --- | --- | --- | --- | --- |
| `sdkconfig.defaults` | Shared | Custom table | Target default | Mesh boot, DHCP, A/B rollback, `CONFIG_APP_NO_BLOBS=y`, MbedTLS P-256/CMAC/CCM/HKDF, 4096-byte main stack, 1 kHz tick |
| `sdkconfig.defaults.esp32s3` | `esp32s3` | 16 MB | USB-Serial/JTAG | 240 MHz CPU, 8 MB Octal [[term:PSRAM]] at 80 MHz (`CONFIG_SPIRAM_IGNORE_NOTFOUND=y`), 32 KiB internal DRAM reserve |
| `sdkconfig.defaults.esp32` | `esp32` | 4 MB | UART0 default | Zero blobs, BT and SW coex disabled |

`sdkconfig.defaults.esp32s3` sets `CONFIG_SPIRAM_USE_MALLOC=y`, `CONFIG_SPIRAM_MALLOC_ALWAYSINTERNAL=128`, `CONFIG_SPIRAM_TRY_ALLOCATE_WIFI_LWIP=y`, and `CONFIG_FREERTOS_TASK_CREATE_ALLOW_EXT_MEM=n`. Setting `CONFIG_SPIRAM_IGNORE_NOTFOUND=y` lets the image boot on ESP32-S3 boards without [[term:PSRAM]] by falling back to internal DRAM.

`components/80211_mac_rust/CMakeLists.txt` selects `openmac-firmware` features automatically: `--features app,reserve-two-banks` on `esp32s3` (reserving 128 KiB Banks 1 and 2 for SDR ping-pong) and `--features app` on `esp32`.

## Partition layout

`partitions.csv` places dual A/B OTA slots inside the first 4 MiB of flash, so one table fits both 4 MB ESP32 and 16 MB ESP32-S3 boards.

| Name | Type | SubType | Offset | Size | Bytes / KiB |
| --- | --- | --- | --- | --- | --- |
| `nvs` | `data` | `nvs` | `0x9000` | `0x6000` | 24 KiB |
| `otadata` | `data` | `ota` | `0xf000` | `0x2000` | 8 KiB |
| `phy_init` | `data` | `phy` | `0x11000` | `0x1000` | 4 KiB |
| `ota_0` | `app` | `ota_0` | `0x20000` | `0x1f0000` | 1,984 KiB |
| `ota_1` | `app` | `ota_1` | `0x210000` | `0x1f0000` | 1,984 KiB |

The reported full ESP32-S3 binary size is `0x109540` bytes (`1,086,784` bytes), leaving roughly 47% free in each `0x1f0000` app slot.

## Build and flash ESP32-S3

1. Build the ESP32-S3 image with both defaults files (set `CARGO_INCREMENTAL=0` if disk space is tight).
2. Flash the bootloader, `partitions.csv`, and firmware over USB-Serial/JTAG, then open the serial monitor.

```sh title="Build and flash ESP32-S3"
CARGO_INCREMENTAL=0 idf.py -B build_s3 \
  -D SDKCONFIG_DEFAULTS="sdkconfig.defaults;sdkconfig.defaults.esp32s3" build
idf.py -B build_s3 -p /dev/ttyACM0 flash monitor
```

After this first USB flash installs `partitions.csv`, push later updates over Wi-Fi or 802.11s mesh with `tools/ota_flash.py`. See [[guides/ota-and-coex|OTA updates and BLE coexistence]].

## Build legacy ESP32

Build the zero-blob image for legacy ESP32:

```sh title="Build ESP32"
CARGO_INCREMENTAL=0 idf.py -B build_esp32 \
  -D SDKCONFIG_DEFAULTS="sdkconfig.defaults;sdkconfig.defaults.esp32" build
```

Flash with `idf.py -B build_esp32 -p /dev/ttyUSB0 flash monitor` if you have a legacy ESP32 board.

## First boot verification and audits

On boot, `rust/openmac-app/src/main_app.rs` logs the open [[term:PHY]] version string formatted by `get_phy_version_str()`. On ESP32-S3 the suffix is `,open-s3,rust`; on ESP32 it is `,open-esp32,rust,0.1.0`.

```text title="Expected ESP32-S3 boot log lines"
I (312) main: esp32-open-mac starting (PHY version: 711,open-s3,rust)
I (340) rust_mac: MacRuntime allocated in PSRAM
I (365) ota: running partition=ota_0 state=0 pending_verify=0
I (366) ota: OTA/remote server listening on TCP port 8080
```

If Octal [[term:PSRAM]] is absent on ESP32-S3, the MAC task logs `MacRuntime allocated in internal DRAM` instead. Confirm zero C sources, zero proprietary archives, and `TX_LAB_HW_SYMS=0` before deploying:

```sh title="Zero-blob and tx-lab audit"
find main components -name '*.c'
grep -E 'lib(phy|rtc|pp|net80211|core|coexist|mesh|smartconfig|espnow|btbb|btdm_app)\.a' build_s3/esp32-open-mac.map
find components -type f \( -name '*.a' -o -name '*.bin' \)
xtensa-esp32s3-elf-nm -C build_s3/esp32-open-mac.elf | grep -iE '(tx_lab|TxPermit|enable_tx_hw|openmac_sdr_tx|modulate_)' | grep -v demodulate_
```

On a clean RX-only zero-blob build, the first three commands print nothing; check [[develop/tx-lab-and-ci|TX lab gating and CI]] regarding `openmac-app`'s default `tx-lab` feature resolution when auditing ELF symbols. On the serial console, run `status` and `sdr status` to confirm heap headroom and bank ownership (`safe=[b0:1 b1:1 b2:1]`).

## Explore subsystems

After first boot, move to the subsystem section matching your task:

- [[wifi/overview|Wi-Fi 802.11]] and [[guides/modes|Operating modes and OpenWrt mesh]] for STA, SoftAP, and 802.11s mesh networking.
- [[phy-hal/overview|PHY and mask ROM]] for silicon ROM overrides and calibration data.
- [[ble/overview|BLE 5.0]] and [[guides/ble|BLE controller and GATT server]] for RW-BLE peripheral setup.
- [[sdr/overview|SDR Engine]] and [[lte/overview|LTE Stack]] for passive LTE cell search, [[term:CTDO]], and `lte0` loopback.
- [[multi-protocol/overview|Multi-Protocol Radio]] for ExpressLRS, RC, ESB/ANT+, DECT, NTN, and DVB-T scanning.

:::warning
Change `CONFIG_OPENMAC_MESH_PASSPHRASE` from `openmac-test-mesh` and set `CONFIG_OPENMAC_OTA_TOKEN` before deploying hardware outside a test bench.
:::

:::see-also
- [[guides/modes|Operating modes and OpenWrt mesh]]
- [[guides/ota-and-coex|OTA updates and BLE coexistence]]
- [[reference/configuration|Configuration reference]]
- [[develop/build-and-test|Build and test]]
- [[develop/tx-lab-and-ci|TX lab gating and CI]]
:::
