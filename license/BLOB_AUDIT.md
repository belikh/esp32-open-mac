# Proprietary Binary & Licence Audit (`esp32-open-mac`)

This document records the inventory of proprietary binary archives, binary calibration tables, disabled ESP-IDF external blobs, retained Apache-2.0 wrapper/header files, and target configuration dispositions for `esp32-open-mac`.

---

## 1. Summary

- **Supported targets:** `esp32s3` (ESP32-S3) and `esp32` (legacy ESP32).
- **Proprietary blob elimination:** All vendored `.a` static archives and `.bin` tables under `components/esp_phy/` and `components/esp_wifi/` have been replaced by clean-room open-source implementations or deleted as unused/non-target artefacts:
  - Open-source ESP32-S3 PHY (`rust/openmac-phy/`, `components/esp_phy/include/esp_private/phy_s3_rom.h`).
  - Open-source ESP32 PHY (`rust/openmac-phy/`, `components/esp_phy/include/esp_private/phy_esp32_rom.h`).
  - Clean-room `esp_wifi` IDF compatibility layer (`rust/openmac-wifi/`, headers and CMake shim in `components/esp_wifi/`).
  - Pure open-source Rust IEEE 802.11 MAC layer (`components/80211_mac_rust/rust_crate/`), HAL (`rust/openmac-hal/`), coexistence (`rust/openmac-coex/`), BLE 5.0 (`rust/openmac-ble/`), and MbedTLS crypto FFI (`rust/openmac-crypto/`).
  - Zero C/C++ source files remain in `main/` or `components/`.
- **Zero-blob verification:** `find components -type f \( -name '*.a' -o -name '*.bin' \)` returns empty, and both `esp32s3` and `esp32` linker maps (`CONFIG_APP_NO_BLOBS=y`) contain zero matches for `lib(phy|rtc|pp|net80211|core|coexist|mesh|smartconfig|espnow|btbb|btdm_app)\.a`.
- **Hardware mask ROM:**
  - **ESP32-S3:** Silicon mask ROM (`chip728_phyrom` at `0x40005c58..0x4000642c`, exposed via `esp32s3.rom.ld`) provides fixed ROM PHY primitives (`phy_get_romfuncs()`, `rom_phy_param_addr()`), patched at boot with open-source Rust RAM implementations in `rust/openmac-phy/`.
  - **ESP32:** Silicon mask ROM (`esp32.rom.ld` `phy_get_romfuncs()` at `0x40004100`, `g_phyFuns_instance` at `0x3ffae0c4`, `rom_phyFuns` at `0x3ffae0c0`) provides fixed ROM PHY primitives, paired with clean-room open Rust wrappers in `rust/openmac-phy/` and open MAC/WDEV initialisation in `rust/openmac-hal/`.

---

## 2. Vendored Proprietary Blobs Replaced or Removed (`components/`)

### 2.1 `esp32s3` Target Archives & Binary Tables

| Path | Size (B) | Disposition | Open-Source Replacement |
|---|---:|---|---|
| `components/esp_phy/lib/esp32s3/libphy.a` | 255,594 | **Replaced & Deleted** | `components/esp_phy/include/esp_private/phy_s3_rom.h` + `rust/openmac-phy/` |
| `components/esp_phy/lib/esp32s3/libbtbb.a` | 22,244 | **Eliminated & Deleted** | Replaced by open-source `get_phy_version_str()` in `rust/openmac-phy/` and pure-Rust BLE controller in `rust/openmac-ble/` |
| `components/esp_phy/lib/esp32s3/libbttestmode.a` | 229,768 | **Deleted** | Certification-test blob removed; Kconfig option disabled (`CONFIG_ESP_PHY_ENABLE_CERT_TEST=n`) |
| `components/esp_phy/lib/esp32s3/librfate.a` | 23,238 | **Deleted** | Certification-test blob removed |
| `components/esp_phy/lib/esp32s3/librftest.a` | 259,304 | **Deleted** | Certification-test blob removed |
| `components/esp_phy/esp32s3/phy_multiple_init_data.bin` | 1,072 | **Deleted** | Default init table compiled in `rust/openmac-phy/`; multiple-bin option disabled |

### 2.2 Legacy `esp32` & Non-Target SoC Archives & Tables

| Path | Size (B) | Target | Disposition | Open-Source Replacement / Notes |
|---|---:|---|---|---|
| `components/esp_phy/lib/esp32/libphy.a` | 864,848 | `esp32` | **Replaced & Deleted** | `components/esp_phy/include/esp_private/phy_esp32_rom.h` + `rust/openmac-phy/` |
| `components/esp_phy/lib/esp32/librtc.a` | 297,160 | `esp32` | **Replaced & Deleted** | Clean-room PM/RTC/RF calibration helpers in `rust/openmac-phy/` |
| `components/esp_wifi/lib/esp32/libpp.a` | 546,614 | `esp32` | **Replaced & Deleted** | Open ESP32 HAL/MAC bring-up in `rust/openmac-hal/` |
| `components/esp_phy/lib/esp32/libbttestmode.a` | 1,403,670 | `esp32` | **Deleted** | Certification-test blob removed |
| `components/esp_phy/lib/esp32/librftest.a` | 1,148,634 | `esp32` | **Deleted** | Certification-test blob removed |
| `components/esp_phy/lib/esp32c2/{libphy,libbtbb}.a` | 72,984 | `esp32c2` | **Deleted** | Unsupported target (CMake fails with `FATAL_ERROR`) |
| `components/esp_phy/lib/esp32c3/{libphy,libbtbb}.a` | 189,784 | `esp32c3` | **Deleted** | Unsupported target (CMake fails with `FATAL_ERROR`) |
| `components/esp_phy/lib/esp32h2/rev{1,2}/{libphy,libbtbb}.a` | 320,938 | `esp32h2` | **Deleted** | Unsupported target (CMake fails with `FATAL_ERROR`) |
| `components/esp_phy/lib/esp32s2/libphy.a` | 160,240 | `esp32s2` | **Deleted** | Unsupported target (CMake fails with `FATAL_ERROR`) |
| `components/esp_phy/{esp32,esp32c2,esp32c3,esp32s2}/phy_multiple_init_data.bin` | 4,288 | Non-S3 | **Deleted** | Default init tables compiled in `rust/openmac-phy/` for `esp32` and `esp32s3` |
| `components/esp_phy/lib/{.gitlab-ci.yml,fix_printf.sh,README.rst,LICENSE}` | 15,533 | Vendor metadata | **Deleted** | Removed with `components/esp_phy/lib/` (`components/esp_phy/LICENSE` retained) |
| `components/esp_wifi/lib/LICENSE` | 11,358 | Vendor metadata | **Deleted** | Removed with `components/esp_wifi/lib/` (`components/esp_wifi/LICENSE` retained) |

---

## 3. ESP-IDF External Binary Archives (Disabled / Unlinked)

The following external proprietary archives exist inside the upstream ESP-IDF SDK (`$IDF_PATH/components/`) and are **not linked** into `esp32-open-mac` builds (`CONFIG_APP_NO_BLOBS=y`):

| ESP-IDF Archive | Linked in `build_s3` / `build_esp32`? | Condition to Link | Disposition |
|---|---|---|---|
| `esp_coex/lib/*/libcoexist.a` | **No** | `CONFIG_ESP_COEX_SW_COEXIST_ENABLE=y` or `EXTERNAL_COEX=y` | **Disabled** (`CONFIG_BT_ENABLED=n`, `CONFIG_ESP_COEX_SW_COEXIST_ENABLE=n`). Hardware PTI coexistence is implemented in open-source Rust (`rust/openmac-coex/`). |
| `bt/controller/*/libbtdm_app.a` | **No** | `CONFIG_BT_ENABLED=y` | **Disabled** (`CONFIG_BT_ENABLED=n`, incompatible with `CONFIG_APP_NO_BLOBS=y`). Open-source BLE 5.0 lives in `rust/openmac-ble/`. |
| `esp_wifi/lib/*/libnet80211.a` (+ `libcore.a`, `libmesh.a`, `libsmartconfig.a`, `libespnow.a`) | **No** | Linked only when IDF's binary Wi-Fi stack is used | **Bypassed** by `components/esp_wifi/` headers, `rust/openmac-wifi/`, and `components/80211_mac_rust/rust_crate/`. |

---

## 4. Open-Source & Apache-2.0 Source File Licences

### 4.1 Original `esp32-open-mac` Code (MIT Licence — `license/LICENSE.md`)

- Application, CLI, OTA, hardware bring-up, coexistence, CSI, BLE, SDR, LTE, and multi-protocol radio crates (`rust/`):
  - `openmac-app`, `openmac-ble`, `openmac-coex`, `openmac-crypto`, `openmac-csi`, `openmac-dect`, `openmac-dvbt`, `openmac-elrs`, `openmac-firmware`, `openmac-hal`, `openmac-idf-sys`, `openmac-ism24`, `openmac-lte`, `openmac-ntn`, `openmac-phy`, `openmac-rc`, `openmac-sdr`, `openmac-wifi`
- Complete IEEE 802.11 MAC layer in Rust (`components/80211_mac_rust/rust_crate/`):
  - `components/80211_mac_rust/include/80211_mac_interface.h`
  - `components/80211_mac_rust/rust_crate/src/{lib.rs,ffi.rs,types.rs,frame.rs,crypto.rs,rsna.rs,rate.rs,ampdu.rs,mesh_peering.rs,mesh_hwmp.rs,mesh_fwd.rs,mesh_node.rs,sta.rs,ap.rs}`
- MIT PHY ROM headers:
  - `components/esp_phy/include/esp_private/phy_s3_rom.h`
  - `components/esp_phy/include/esp_private/phy_esp32_rom.h`
- Companion headers in `main/`:
  - `main/{aquila_stream,coex,coex_ble_test,coex_pti,csi,hardware,hwinit,mac,ota_server,proprietary}.h`

### 4.2 Clean-Room `esp_wifi` & Retained Espressif Open-Source Headers (`Apache-2.0`)

These headers and component `LICENSE` files (`components/esp_phy/LICENSE`, `components/esp_wifi/LICENSE`, `license/LICENSE.esp32-wifi-lib.txt`) preserve the standard ESP-IDF component ABI (zero C sources remain under `components/`):

- `components/esp_wifi/include/{esp_wifi.h,esp_wifi_types.h,esp_wifi_types_generic.h,esp_wifi_crypto_types.h,esp_wifi_default.h,esp_wifi_netif.h,esp_wifi_ap_get_sta_list.h,esp_private/wifi.h}`
- `components/esp_phy/include/*.h`, `components/esp_phy/include/esp_private/*.h` (except `phy_s3_rom.h` and `phy_esp32_rom.h`, which are MIT)
- `components/esp_phy/{esp32,esp32s3}/include/phy_init_data.h`

---

## 5. Target Verification Scope (`esp32s3` & `esp32`)

- **`esp32s3`:** Verified by blob-free `idf.py` compilation (`CONFIG_APP_NO_BLOBS=y`), linker-map zero-blob checks, ESPHome compilation (`openmac_wifi`), Rust host unit/simulation tests, and live RF bench testing on ESP32-S3 hardware.
- **`esp32`:** Verified by blob-free `idf.py` compilation (`sdkconfig.defaults;sdkconfig.defaults.esp32`, `CONFIG_APP_NO_BLOBS=y`), linker-map zero-blob checks, ESPHome compilation, and Rust host unit tests. Live RF hardware testing on physical legacy `esp32` silicon has not been run because only `esp32s3` boards are present on the test bench.
- **Unsupported targets:** `components/esp_phy/CMakeLists.txt` rejects any `IDF_TARGET` other than `esp32` or `esp32s3` with `FATAL_ERROR` rather than linking proprietary archives.
