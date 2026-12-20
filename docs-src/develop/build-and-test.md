---
title: Build and test
summary: Host workspace tests, ESP32-S3 and ESP32 IDF builds, zero-blob ELF audits, docs checks, and CI jobs.
section: develop
order: 10
icon: check
audience: developers
status: stable
---

Run host tests with `stable` Rust and `IDF_PATH` pointing to ESP-IDF v5.5.2. Build firmware with the `+esp` Xtensa toolchain and verify zero C files, zero blobs, and zero active `tx-lab` symbols before pushing.

## Host workspace tests

`openmac-crypto` compiles MbedTLS C sources from `$IDF_PATH/components/mbedtls/mbedtls/library/` during host tests. Run both default features and `--all-features` (which includes `tx-lab` synthetic I/Q loopbacks):

```sh title="Run workspace host tests"
export IDF_PATH=/path/to/esp-idf
cargo test --workspace
cargo test --workspace --all-features
```

Verified counts on the latest hardening commit are 279 passed tests with default features and 305 passed tests with `--all-features`.

### Low disk space builds

Set `CARGO_INCREMENTAL=0` and redirect build directories to a larger filesystem when `/` or `/tmp` is tight:

```sh title="Disable incremental cache"
CARGO_INCREMENTAL=0 CARGO_TARGET_DIR=/tmp/openmac-host \
  cargo test --workspace --all-features
```

## Firmware builds

Source ESP-IDF v5.5.2 and `export-esp.sh` (from `espup`) before invoking `idf.py`. `components/80211_mac_rust/CMakeLists.txt` automatically passes `--features app,reserve-two-banks` for `esp32s3` and `--features app` for `esp32`.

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

## Zero-blob and ELF audit

Run these four checks after every firmware build. Each command must print zero lines:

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

Repeat the linker-map check against `build_esp32/esp32-open-mac.map` for classic ESP32 builds.

## Documentation checks

Validate `README.rst`, `docs-src/`, diagrams, cross-links, and generated `docs/*.md` files before committing:

```sh title="Run docs and voice checks"
rst2html5 --strict README.rst >/dev/null
JUPITER_DESIGN_DIR=/path/to/docs/vendor/design npx jupiter-docs voice --strict README.rst
JUPITER_DESIGN_DIR=/path/to/docs/vendor/design npx jupiter-docs check
JUPITER_DESIGN_DIR=/path/to/docs/vendor/design npx jupiter-docs build --check
```

When you change files in `docs-src/` or `docs.config.json`, regenerate `docs/*.md` with `jupiter-docs build` and commit both together.

## CI workflow jobs (`.github/workflows/ci.yml`)

CI runs on pushes and pull requests to `main` using `ESP_IDF_VERSION=v5.5.2`:

| Job | Runner | Steps |
| --- | --- | --- |
| `hygiene-and-docs` | `ubuntu-24.04` | Checks zero `.a`/`.bin`/`.c` files, rejects leaked personal paths or LAN IPs, runs `rst2html5 --strict README.rst`, then runs `jupiter-docs voice --strict README.rst`, `check`, and `build --check`. |
| `host-tests` | `ubuntu-24.04` | Sparse-clones ESP-IDF `v5.5.2` `components/mbedtls`, installs `stable` Rust and `libclang-dev`, and runs `cargo test --workspace --all-features`. |
| `firmware-build` | `ubuntu-24.04` matrix (`esp32s3`, `esp32`) | Installs ESP-IDF `v5.5.2` and `+esp` via `espup`, builds each target with its `sdkconfig.defaults` overlay, and verifies zero proprietary archives in the linker map and `components/`. |
| `esphome-check` | `ubuntu-24.04` | Runs `esphome config` on both sample YAMLs, compiles `esphome/esp32s3-openmac.yaml`, and checks `esphome/.esphome/build/esp32s3-openmac/build/esp32s3-openmac.map` for proprietary archives. |

:::see-also
- [[start/install|Install and first flash]]
- [[reference/configuration|Configuration reference]]
- [[develop/troubleshooting|Troubleshooting]]
:::
