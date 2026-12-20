---
title: Build and flash
summary: Install ESP-IDF v5.5.2 and the +esp Rust toolchain, inspect partitions.csv, and flash zero-blob firmware to ESP32-S3 or ESP32.
section: start
order: 10
icon: play
audience: developers
status: stable
---

Install ESP-IDF v5.5.2 and the `+esp` Xtensa Rust toolchain, then build and flash zero-blob firmware for ESP32-S3R8 or legacy ESP32. ESP32-S3 builds target a 240 MHz CPU with optional 8 MB Octal [[term:PSRAM]]. Legacy ESP32 builds compile cleanly with zero blobs, though no physical ESP32 board sits on the test bench.

## Prerequisites

You need ESP-IDF v5.5.2 and the `+esp` Xtensa Rust toolchain installed through `rustup` and `espup`. Because `bindgen` parses `sdkconfig.h`, export `xtensa-esp-elf-clang` and `LIBCLANG_PATH` in your shell.

```sh title="Source toolchains"
source "$IDF_PATH/export.sh"
source "$HOME/export-esp.sh"
```

## Build configurations

The build layers a shared defaults file with one target file. `sdkconfig.defaults` enables mesh boot (`CONFIG_OPENMAC_MODE_MESH=y`), DHCP (`CONFIG_OPENMAC_MESH_DHCP=y`), zero blobs (`CONFIG_APP_NO_BLOBS=y`), rollback (`CONFIG_BOOTLOADER_APP_ROLLBACK_ENABLE=y`), MbedTLS primitives, and a 1 kHz tick (`CONFIG_FREERTOS_HZ=1000`) for the 2 ms [[term:A-MPDU]] deadline. Both target files disable the proprietary Bluetooth and software coexistence blobs (`CONFIG_BT_ENABLED=n`, `CONFIG_ESP_COEX_SW_COEXIST_ENABLE=n`).

| File | Target | Flash size | Console | Key settings |
| --- | --- | --- | --- | --- |
| `sdkconfig.defaults` | Shared | Custom table | Target default | Mesh boot, DHCP, A/B rollback, `CONFIG_APP_NO_BLOBS=y`, MbedTLS P-256/CMAC/CCM/HKDF, 4096-byte main stack, 1 kHz tick |
| `sdkconfig.defaults.esp32s3` | `esp32s3` | 16 MB | USB-Serial/JTAG | 240 MHz CPU, 8 MB Octal [[term:PSRAM]] at 80 MHz (`CONFIG_SPIRAM_IGNORE_NOTFOUND=y`), 32 KiB internal DRAM reserve |
| `sdkconfig.defaults.esp32` | `esp32` | 4 MB | UART0 default | Zero blobs, BT and SW coex disabled |

`sdkconfig.defaults.esp32s3` sets `CONFIG_SPIRAM_USE_MALLOC=y`, `CONFIG_SPIRAM_MALLOC_ALWAYSINTERNAL=128`, `CONFIG_SPIRAM_TRY_ALLOCATE_WIFI_LWIP=y`, and `CONFIG_FREERTOS_TASK_CREATE_ALLOW_EXT_MEM=n`. Setting `CONFIG_SPIRAM_IGNORE_NOTFOUND=y` lets the image boot on ESP32-S3 boards without [[term:PSRAM]] by falling back to internal DRAM.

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

1. Build the ESP32-S3 image with both defaults files.
2. Flash the bootloader, `partitions.csv`, and firmware over USB-Serial/JTAG, then open the monitor.

```sh title="Build and flash ESP32-S3"
idf.py -B build_s3 -D SDKCONFIG_DEFAULTS="sdkconfig.defaults;sdkconfig.defaults.esp32s3" build
idf.py -B build_s3 -p /dev/ttyACM0 flash monitor
```

After this first USB flash installs `partitions.csv`, push later updates over Wi-Fi or 802.11s mesh with `tools/ota_flash.py`. See [[guides/ota-and-coex|OTA updates and BLE coexistence]].

## Build legacy ESP32

Build the zero-blob image for legacy ESP32:

```sh title="Build ESP32"
idf.py -B build_esp32 -D SDKCONFIG_DEFAULTS="sdkconfig.defaults;sdkconfig.defaults.esp32" build
```

Flash with `idf.py -B build_esp32 -p /dev/ttyUSB0 flash monitor` if you have a legacy ESP32 board.

## First boot verification

On boot, `rust/openmac-app/src/main_app.rs` logs the open [[term:PHY]] version string formatted by `get_phy_version_str()`. On ESP32-S3 the suffix is `,open-s3,rust`; on ESP32 it is `,open-esp32,rust,0.1.0`.

```text title="Expected ESP32-S3 boot log lines"
I (312) main: esp32-open-mac starting (PHY version: 711,open-s3,rust)
I (340) rust_mac: MacRuntime allocated in PSRAM
I (365) ota: running partition=ota_0 state=0 pending_verify=0
I (366) ota: OTA/remote server listening on TCP port 8080
```

If Octal [[term:PSRAM]] is absent on ESP32-S3, the MAC task logs `MacRuntime allocated in internal DRAM` instead. Confirm zero C sources, zero proprietary archives, and zero active `tx-lab` symbols before deploying:

```sh title="Zero-blob and tx-lab audit"
find main components -name '*.c'
grep -E 'lib(phy|rtc|pp|net80211|core|coexist|mesh|smartconfig|espnow|btbb|btdm_app)\.a' build_s3/esp32-open-mac.map
find components -type f \( -name '*.a' -o -name '*.bin' \)
xtensa-esp32s3-elf-nm -C build_s3/esp32-open-mac.elf | grep -iE '(tx_lab|TxPermit|enable_tx_hw|openmac_sdr_tx|modulate_)' | grep -v demodulate_
```

All four commands print no output on a clean build. On the serial console, run `status` and `sdr status` to confirm heap headroom and bank ownership (`safe=[b0:1 b1:1 b2:1]`).

:::warning
Change `CONFIG_OPENMAC_MESH_PASSPHRASE` from `openmac-test-mesh` before deploying hardware outside a test bench.
:::

:::see-also
- [[guides/modes|Operating modes and OpenWrt mesh]]
- [[guides/ota-and-coex|OTA updates and BLE coexistence]]
- [[reference/configuration|Configuration reference]]
- [[develop/build-and-test|Build, test, and CI]]
:::
