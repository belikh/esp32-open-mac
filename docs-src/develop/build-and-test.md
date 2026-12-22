---
title: Build and test
summary: Host workspace tests, per-crate simulation suites, ESP32-S3 and ESP32 IDF builds, zero-blob audits, and docs checks.
section: develop
order: 10
icon: check
audience: developers
status: stable
---

Run host unit and integration tests with `stable` Rust and `IDF_PATH` pointing to ESP-IDF v5.5.2. Build target firmware with the `+esp` Xtensa toolchain and verify zero C files, zero proprietary blobs, and clean documentation before pushing.

## Host workspace tests

`openmac-crypto` compiles MbedTLS C sources from `$IDF_PATH/components/mbedtls/mbedtls/library/` during host tests, so `IDF_PATH` must point to an ESP-IDF v5.5.2 tree with initialised `mbedtls` submodules. Run both default features and `--all-features` (which activates `tx-lab` synthetic I/Q loopbacks across the SDR, LTE, and multi-protocol crates):

```sh title="Run workspace host tests"
export IDF_PATH=/path/to/esp-idf
cargo test --workspace
cargo test --workspace --all-features
```

### Dedicated integration suites

In addition to inline unit tests inside each module, four standalone integration suites exercise end-to-end hardware models and 3GPP protocols on Linux hosts:

| Test target | Crate | Scope |
| --- | --- | --- |
| `ble_hw` | `openmac-ble` | EMI MMU encoding, 4-bit PTI clamping, passive-scan `CONNECT_IND` rejection, LLCP `TxQueue` reservation, and ATT/GATT server roundtrips. |
| `rrc_nas_3gpp` | `openmac-lte` | ITU-T X.691 UPER SIB1/SIB2/RRC codecs, NAS EMM Attach/TAU/Auth/Security/Info, ESM PDN connectivity, and `OPERATOR_TABLE` lookups. |
| `phy_data_plane` | `openmac-lte` | `1..=110 PRB` TBS lookup, 1/2/4-port SFBC-FSTD PBCH/PDCCH/PDSCH, 64-QAM soft LLRs, multi-CB Turbo, DCI 0, and TDD DwPTS. |
| `modem_e2e` | `openmac-lte` | Zero-heap `LteModem` state machine, 3GPP timers, BSR mapping, `UlHarqScheduler`, and (`--features tx-lab`) PRACH/PUSCH roundtrips. |

Run individual protocol crates quickly without rebuilding MbedTLS bindings when iterating on DSP or codec changes:

```sh title="Run targeted crate and integration tests"
cargo test -p openmac-ble --test ble_hw
cargo test -p openmac-lte --all-features
cargo test -p openmac-sdr --features tx-lab
cargo test -p openmac-elrs -p openmac-rc -p openmac-ism24 -p openmac-dect -p openmac-ntn -p openmac-dvbt --features tx-lab
```

### How `build.rs` handles host vs Xtensa targets

Eight workspace members run `build.rs` scripts so Linux host tests compile without silicon while Xtensa builds match `sdkconfig.h` exactly:

| Crate `build.rs` | Host (`x86_64` / `aarch64`) behaviour | Xtensa (`esp32s3` / `esp32`) behaviour |
| --- | --- | --- |
| `rust_crate` | Runs `bindgen` on `80211_mac_interface.h` and `openmac_crypto_ffi.h` with `-DCONFIG_IDF_TARGET_ESP32S3=1` (or `ESP32`). | Reads `OPENMAC_CONFIG_DIR/sdkconfig.h` and generates target FFI enums/structs. |
| `openmac-idf-sys` | Emits default `sdkconfig` constants; omits `openmac_has_idf_bindings` so `mmio` and `rtos` use host mocks. | Runs `bindgen 0.69.4` over `OPENMAC_IDF_INCLUDE_FILE`, setting `openmac_has_idf_bindings`. |
| `openmac-crypto` | Compiles MbedTLS C sources directly from `$IDF_PATH/components/mbedtls/mbedtls/library/` via `cc` with `mbedtls_host_config.h`. | Generates `mbedtls` bindings against `mbedtls/esp_config.h` and links ESP-IDF MbedTLS. |
| `openmac-wifi` | Binds against `host_inc` headers and `openmac-wifi` host platform state. | Binds ESP-IDF `esp_wifi`, `esp_netif`, and `80211_mac_interface.h` headers; checks `CONFIG_ESP_WIFI_SOFTAP_SUPPORT`. |
| `openmac-app` | Emits `app_config.rs` with default gateway `"192.168.10.1"`; skips IDF bindings. | Emits `APP_NETIF_*` ABI constants (`offsetof`, `sizeof`, `_Alignof`) and sets `openmac_has_app_bindings`. |
| `openmac-phy`, `openmac-ble`, `openmac-sdr` | Emits `openmac_target_esp32s3` (or `esp32` in `openmac-phy`) from `OPENMAC_IDF_TARGET`. | Selects target `cfg(...)` gate from `TARGET` triple (`xtensa-esp32s3-none-elf` vs `xtensa-esp32-none-elf`). |

Every `bindgen` build script checks `LIBCLANG_PATH` and falls back to `$HOME/.espup/esp-clang` if unset. Set `OPENMAC_IDF_TARGET=esp32` when running host unit tests targeting legacy ESP32 register layouts in `openmac-phy` or `rust_crate`.

### Low disk space builds

Set `CARGO_INCREMENTAL=0` and redirect build artefacts to a fast temporary directory when disk space is limited:

```sh title="Disable incremental cache"
CARGO_INCREMENTAL=0 CARGO_TARGET_DIR=/tmp/openmac-host \
  cargo test --workspace --all-features
```

## Firmware builds

Source ESP-IDF v5.5.2 and `export-esp.sh` (from `espup`) before invoking `idf.py`. `components/80211_mac_rust/CMakeLists.txt` automatically passes `--features app,reserve-two-banks` for `esp32s3` and `--features app` for `esp32`, using `-Zbuild-std=core` and `--release`.

```sh title="Build ESP32-S3 and ESP32 firmware"
source "$IDF_PATH/export.sh"
source "$HOME/export-esp.sh"

# ESP32-S3 (240 MHz, optional 8 MB Octal PSRAM, 2-bank ping-pong SDR)
CARGO_INCREMENTAL=0 idf.py -B build_s3 \
  -D SDKCONFIG_DEFAULTS="sdkconfig.defaults;sdkconfig.defaults.esp32s3" build

# Classic ESP32 (4 MB flash, UART0 console)
CARGO_INCREMENTAL=0 idf.py -B build_esp32 \
  -D SDKCONFIG_DEFAULTS="sdkconfig.defaults;sdkconfig.defaults.esp32" build
```

Inspect flash footprint, DRAM/IRAM sections, and per-component sizes with `idf.py size`:

```sh title="Inspect binary footprint and component sizes"
idf.py -B build_s3 size
idf.py -B build_s3 size-components
```

On ESP32-S3, verify `libopenmac_firmware.a` fits inside each `0x1f0000` (`1,984 KiB`) OTA partition (`ota_0`/`ota_1`) and that `.reserved_memory_address` covers `0x3fcc_0000..0x3fce_0000` (128 KiB) without colliding with `.dram0.data`, `.dram0.bss`, or `.iram0.text`.

## Zero-blob and ELF audit

Run these four checks after every firmware build. Each command must print zero lines for a clean RX-only zero-blob binary:

```sh title="Verify C_FILES=0, S3_BLOBS=0, S3_MAP=0, TX_LAB_HW_SYMS=0"
# 1. C_FILES=0: no C source files in main/ or components/
find main components -name '*.c'

# 2. S3_BLOBS=0: no binary archives or firmware blobs in components/
find components -type f \( -name '*.a' -o -name '*.bin' \)

# 3. S3_MAP=0: no proprietary Espressif archives linked into the firmware
grep -E 'lib(phy|rtc|pp|net80211|core|coexist|mesh|smartconfig|espnow|btbb|btdm_app)\.a' \
  build_s3/esp32-open-mac.map

# 4. TX_LAB_HW_SYMS=0: no active tx-lab or modulator symbols in the ELF
xtensa-esp32s3-elf-nm -C build_s3/esp32-open-mac.elf \
  | grep -iE '(tx_lab|TxPermit|enable_tx_hw|openmac_sdr_tx|modulate_)' \
  | grep -v demodulate_
```

Repeat the linker-map check against `build_esp32/esp32-open-mac.map` for classic ESP32 builds. See [[develop/tx-lab-and-ci|TX lab gating and CI]] for how `openmac-app` feature resolution affects ELF symbols and for the full CI job matrix.

## Documentation checks

Validate `README.rst`, `docs-src/`, SVG diagrams, cross-links, and generated `docs/*.md` files before committing:

```sh title="Run docs and voice checks"
rst2html5 --strict README.rst >/dev/null
JUPITER_DESIGN_DIR=/path/to/docs/vendor/design npx jupiter-docs voice --strict README.rst
JUPITER_DESIGN_DIR=/path/to/docs/vendor/design npx jupiter-docs check --strict
JUPITER_DESIGN_DIR=/path/to/docs/vendor/design npx jupiter-docs build --check
```

When you change files in `docs-src/` or `docs.config.json`, regenerate `docs/*.md` and `docs/diagrams/*.svg` with `jupiter-docs build` and commit them together. Never hand-edit files in `docs/`.

:::see-also
- [[start/install|Build and flash]]
- [[develop/tx-lab-and-ci|TX lab gating and CI]]
- [[reference/configuration|Configuration reference]]
- [[develop/troubleshooting|Troubleshooting]]
:::
