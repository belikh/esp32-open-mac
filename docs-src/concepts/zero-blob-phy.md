---
title: Zero-blob PHY and radio shims
summary: How five Rust crates replace Espressif wireless archives and patch silicon mask ROM tables on ESP32-S3 and ESP32.
section: concepts
order: 20
icon: shield
audience: developers
status: stable
---

Five Rust crates replace the proprietary Wi-Fi, PHY, coexistence, and Bluetooth archives on ESP32-S3 and legacy ESP32. Builds link zero vendor `.a` wireless blobs and bind only to fixed silicon mask ROM tables.

## Replaced proprietary archives

Upstream ESP-IDF expects closed static archives for baseband control, Wi-Fi MAC, coexistence, and Bluetooth. `esp32-open-mac` removes those archives and supplies clean-room Rust symbols with compatible C ABIs.

| Proprietary archive | Replacement crate | Scope |
| --- | --- | --- |
| `libnet80211.a` (+ `libcore.a`, `libmesh.a`, `libsmartconfig.a`, `libespnow.a`) | `openmac-wifi` and `rust_crate` | `esp_wifi_*` API shims, `WIFI_EVENT`, STA, SoftAP, AP+STA, and 802.11s mesh. |
| `libpp.a` | `openmac-hal` | `hal_init_s3()`, `hal_init_esp32()`, TX/RX DMA rings, TSF, and interrupts. |
| `libphy.a` (+ `librtc.a` on ESP32) | `openmac-phy` | Analogue I2C, [[term:RFPLL]] tuning, calibration, AGC gain control, and ROM patching. |
| `libbtbb.a` | `openmac-phy::btbb` | Bluetooth baseband init (`bt_bb_v2_init_cmplx`), RSSI thresholds, and `coex_pti_v2()`. |
| `libcoexist.a` | `openmac-coex` | Hardware [[term:PTI]] arbitration registers and TX frame priority policies. |
| `libbtdm_app.a` | `openmac-ble` | RivieraWaves RW-BLE 5.0 controller, advertising, connections, and [[term:GATT]] server. |

`components/esp_phy/` and `components/esp_wifi/` keep only public headers, Kconfig files, and CMake shims so existing ESP-IDF apps and ESPHome compile unchanged. `license/BLOB_AUDIT.md` lists every removed archive size and its pure-Rust replacement crate.

## Silicon mask ROM interfaces

Both targets retain small read-only ROM PHY helper routines burned into silicon, then override mutable slots with Rust functions stored in RAM.

On ESP32-S3, `phy_get_romfuncs()` resides at `0x40005c58` and returns a pointer to the 165-slot `PhyRomFuncs` table (`g_phyFuns_instance` at `0x3fcef3d8`, spanning `0x000..0x290`). During boot, `phy_get_romfunc_addr()` in `rust/openmac-phy/src/esp32s3/init.rs` overwrites 30 slots in `g_phyFuns` with Rust RAM routines, including `ram_wifi_set_tx_gain`, `ram_disable_wifi_agc`, `ram_enable_wifi_agc`, `ram_chip_i2c_readReg`, `ram_chip_i2c_writeReg`, `ram_phy_en_hw_set_freq`, `ram_phy_dis_hw_set_freq`, and `spur_coef_cfg_new`. It then calls `call_rom_phy_param_addr()` to bind the `0x2e4`-byte `phy_param` DRAM struct.

On legacy ESP32, `phy_get_romfuncs()` resides at `0x40004100`, `rom_phyFuns` at `0x3ffae0c0`, and `g_phyFuns_instance` at `0x3ffae0c4`. `PhyEsp32RomFuncs` in `rust/openmac-phy/src/esp32/rom.rs` defines 107 pointer slots with a compile-time assertion locking its size to `0x1ac` bytes. `phy_get_romfunc_addr()` binds `g_phy_esp32_state.rom_funcs` and points `rom_phyFuns` at `g_phyFuns_instance`.

## Core driver crates

`openmac-phy` implements target modules under `src/esp32s3/` (`init.rs`, `cal.rs`, `reg_i2c.rs`, `rfpll_freq.rs`, `rom.rs`, `rx_gain.rs`) and `src/esp32/` (`init.rs`, `cal.rs`, `reg_i2c.rs`, `rfpll.rs`, `rom.rs`). Shared modules cover `init_data.rs`, `override_hooks.rs` (wrapping `regi2c_enter_critical`, SAR power, temperature sensor, and eFuse MAC helpers), `lib_printf.rs`, and `btbb.rs`.

`openmac-hal` drives the Wi-Fi MAC DMA hardware and WDEV registers. `hwinit.rs` performs open-source MAC and TSF initialisation for both chips without `libpp.a`. `hardware.rs` owns the RX/TX DMA descriptors, HT20/HT40 channel switches, hardware CCMP-128 key slots, and the `rs_wifi` task launcher.

`openmac-coex` configures ESP32-S3 hardware PTI registers (`0x60035084`, `0x60035088`, `0x60035090`, `0x60035094`, and `0x600332ac`) plus four TX slot priority registers. `openmac_coex_classify_tx_frame()` maps outgoing frames to data, beacon, probe request, or critical management classes with fallback PTI values from `1` to `14`.

`openmac-wifi` implements the standard ESP-IDF Wi-Fi surface (`wifi_init.rs`, `wifi_api.rs`, `wifi_netif.rs`, `wifi_default.rs`). It exposes `WIFI_EVENT`, `wifi_init_config_default()`, and `g_wifi_default_wpa_crypto_funcs`, forwarding commands to `rust_crate` over C-ABI hooks. On Linux hosts, `platform::host` swaps in mock state so shim tests run without silicon.

`openmac-ble` drives the ESP32-S3 RivieraWaves RW-BLE 5.0 (IP v9) block at `0x60031000` (expected version `0x09001b00`). On first start, `ble_hw_init()` powers the BT domain, invokes `openmac_phy::btbb` initialisation and `coex_pti_v2()`, allocates Exchange Memory DMA pools, programs the EMI MMU registers (`0x60031204..`), and registers `rwble_isr`. The [[term:GATT]] server in `gatt.rs` fixes `ATT_MTU = 23` bytes so each ATT response plus 4-byte L2CAP header fits in one 27-byte BLE 1M PDU with zero TX fragmentation.

`openmac-idf-sys` supplies generated bindgen bindings, MMIO helpers, FreeRTOS wrappers, and `sdkconfig` constants shared across crates. `openmac-crypto` binds MbedTLS ECP, CMAC, CCM, and HKDF primitives for `rust_crate` without FreeRTOS coupling.

## PLL tracking lock and chip revision handling

Sharing one RFPLL across Wi-Fi, BLE, and SDR/LTE requires coordinating background calibration with off-channel captures and DAC playback:

- `phy_track_pll_pause(pause: bool)` in `rust/openmac-phy/src/common.rs` maintains the atomic refcount `S_PLL_TRACK_PAUSE_CNT`. SDR `TxFrontendGuard` and capture loops pause background PLL tracking before tuning so periodic temperature adjustments do not overwrite manual SDM settings.
- `phy_s3_get_chip_ver()` and `phy_s3_tx_power_step_params(step)` in `rust/openmac-phy/src/esp32s3/cal.rs` distinguish ESP32-S3 V0 (`-148..+48` qdB) from V1 (`-112..+40` qdB) TX PBUS and gain tables, ensuring `rom_set_tx_gain_mem()` receives the correct `dco_tbl` and `txiq_word` parameters.
- `wait_rfpll_cal_end()` and `wait_freq_set_busy()` in `rust/openmac-phy/src/esp32s3/rfpll_freq.rs` bound hardware register polls at `HW_BUSY_SPIN_LIMIT = 100_000` iterations so an unclocked peripheral never hangs Core 0.

`esp32s3` runs all five crates on physical silicon. Legacy `esp32` builds and passes host MMIO tests for `openmac-phy`, `openmac-hal`, and `openmac-wifi`, while `openmac-ble` and `openmac-coex` PTI target ESP32-S3 hardware.

## Target verification matrix (ESP32-S3 vs classic ESP32)

| Capability | ESP32-S3 (`esp32s3`) | Classic ESP32 (`esp32`) | Verification scope |
| --- | --- | --- | --- |
| Zero-blob Wi-Fi MAC (`rust_crate`, `openmac-wifi`, `openmac-hal`) | Supported (4 TX slots, HT20/40, A-MPDU) | Supported (5 TX slots, legacy rates) | S3 hardware + ESP32 zero-blob build and host tests |
| Pure-Rust PHY & mask ROM (`openmac-phy`) | `0x4000_5c58` (165 slots, 30 overrides) | `0x4000_4100` (107 slots) | S3 hardware + ESP32 zero-blob build and host tests |
| Hardware CCMP-128 & software fallback | 16 key slots (`0x6003_3800`) | 16 key slots (`0x3ff7_3800`) | S3 hardware + host crypto tests |
| Hardware PTI coexistence (`openmac-coex`) | Supported (`0x6003_5084..`) | Disabled (`CONFIG_OPENMAC_COEX_PTI_ENABLE=n`) | S3 hardware + host packing tests |
| Inline CSI & AQCI v1.1 (`openmac-csi`) | Supported (`640` B max, gain lock, CFO) | Returns `ESP_ERR_NOT_SUPPORTED` | S3 hardware + host codec tests |
| Pure-Rust BLE 5.0 controller (`openmac-ble`) | Supported (`0x6003_1000`, 56 EMI slots) | Returns `-1` | S3 hardware + `ble_hw` host tests |
| Dual-bank SDR & LTE RF (`openmac-sdr`, `openmac-lte`) | Supported (`2000..=2800` MHz, 128 KiB ring) | Returns `ESP32-S3 target only` | S3 hardware + host PHY/modem tests |
| `lte loopback`, `lte sim`, and `lte netif` | Supported | Supported (no RF) | S3 hardware + host tests |

:::see-also
- [[concepts/architecture|Architecture]]
- [[phy-hal/overview|PHY and mask ROM overview]]
- [[phy-hal/esp32s3-phy-and-rom|ESP32-S3 PHY and ROM]]
- [[phy-hal/esp32-phy-and-rom|ESP32 PHY and ROM]]
- [[wifi/esp-wifi-shim-and-netif|esp_wifi shim and netif]]
- [[guides/ble|BLE 5.0 GATT server]]
- [[guides/ota-and-coex|OTA updates and coexistence]]
- [[reference/crates|Crate reference]]
:::
