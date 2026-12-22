---
title: TX lab gating and CI
summary: Cargo feature gates, TxPermit regulatory policy, ELF symbol audits, and GitHub Actions verification jobs.
section: develop
order: 15
icon: shield
audience: developers
status: stable
---

All non-Wi-Fi/BLE arbitrary I/Q DAC transmit paths and protocol modulators are gated behind the `tx-lab` Cargo feature and runtime `TxPermit` checks. Continuous integration in `.github/workflows/ci.yml` enforces zero binary blobs, zero C files in `main/` or `components/`, repository hygiene, documentation builds, host tests, and target firmware compilation.

## Cargo feature gates and SRAM bank flags

Nine workspace crates participate in SDR bank allocation or `tx-lab` transmit gating. Each crate defaults to receive-only DSP unless a caller enables `tx-lab`.

| Crate | `tx-lab` effect | Bank / app features | Default feature |
| --- | --- | --- | --- |
| `openmac-sdr` | Compiles `DAC_TRIG_REG` MMIO (`dac_fire_banks`, `dac_fire_three_bank`) and `TxFrontendGuard` | `reserve-two-banks`, `reserve-all-banks` | `[]` |
| `openmac-lte` | Compiles `TxPermitToken::issue_lab_permit`, `synthesize_prach_tx`, `pusch_tx_subframe`, `LteModem::modulate_ul_subframe` | none | `[]` |
| `openmac-elrs` | Compiles `TxPermitToken::acquire_lab_only`, `LoraModulator::modulate_scaled`, and `FlrcModulator::modulate_scaled` | none | `[]` |
| `openmac-rc` | Compiles `TxPermitToken::issue_lab_permit`, `modulate_wire_iq`, and `modulate_frame_iq` | none | `[]` |
| `openmac-ism24` | Compiles `TxPermitToken::for_lab`, `openmac_ism24::gfsk::modulate_bits_scaled`, `EsbTx::modulate_packet`, and `EsbTx::modulate_ack` | none | `[]` |
| `openmac-dect` | Compiles `TxPermitToken::for_lab`, `openmac_dect::gfsk::modulate_bits_scaled`, and `modulate_p32_slot` | none | `[]` |
| `openmac-ntn` | Compiles `TxPermitToken::lab_loopback` and `modulate_ira_burst` with RRC pulse shaping | none | `[]` |
| `openmac-dvbt` | Compiles `TxPermitToken::new_lab_loopback`, `DvbtMod::modulate_symbol`, `qam_map`, and `scale_to_iq16_dac10` | none | `[]` |
| `openmac-firmware` | Propagates `openmac-sdr/tx-lab` and `openmac-app?/tx-lab` | `app`, `reserve-two-banks` | `[]` |

Check `rust/openmac-app/Cargo.toml` carefully before shipping an application image. `openmac-app/Cargo.toml` currently declares `default = ["tx-lab"]`, while `openmac-firmware/Cargo.toml` declares `app = ["dep:openmac-app"]` without `default-features = false`. Because Cargo unifies features across dependencies, building `openmac-firmware --features app` enables `openmac-app/tx-lab` unless `openmac-app` sets `default = []` or `openmac-firmware` sets `default-features = false`. Always verify the compiled ELF with `xtensa-esp32s3-elf-nm` below when auditing a release binary for `TX_LAB_HW_SYMS=0`.

### SRAM bank reservation flags

`components/80211_mac_rust/CMakeLists.txt` automatically passes `--features app,reserve-two-banks` when `IDF_TARGET` equals `esp32s3`, and `--features app` for `esp32`.

| Feature | Reserved SRAM range | Size | Purpose |
| --- | --- | --- | --- |
| default (`openmac-sdr`) | `0x3fcd_0000..0x3fce_0000` | 64 KiB | Single Bank 2 capture or 1-bank DAC TX (`TX_SAMPLES_MAX = 16,380`). |
| `reserve-two-banks` | `0x3fcc_0000..0x3fce_0000` | 128 KiB | Gapless dual-bank ping-pong RX or 2-bank DAC TX (`32,760` samples). |
| `reserve-all-banks` | `0x3fcb_0000..0x3fce_0000` | 192 KiB | All 3 banks (`49,140` samples; needed for 3-bank PRACH Format 0 at 40 MS/s). |

See [[sdr/regs-and-bank-reservation|Registers and bank reservation]] for `SramBounds` verification and [[sdr/tx-lab-and-dac|TX lab and DAC engine]] for DAC clock rates, `TxFrontendGuard`, and inter-bank seam timing.

## Regulatory `TxPermit` and `TxPermitToken` policy

Even when `tx-lab` is compiled in, neither `openmac-sdr` nor `openmac-lte` touches transmit registers without explicit operator authorisation.

### Compile-time `TxPermitToken` across protocol crates

In `rust/openmac-lte/src/ul/mod.rs` and each multi-protocol crate (`openmac-elrs`, `openmac-rc`, `openmac-ism24`, `openmac-dect`, `openmac-ntn`, `openmac-dvbt`), `TxPermitToken` holds a private unit field whose lab constructor (`issue_lab_permit`, `acquire_lab_only`, `for_lab`, `lab_loopback`, or `new_lab_loopback`) compiles only under `#[cfg(any(test, feature = "tx-lab"))]`. Functions such as `synthesize_prach_tx`, `LteModem::modulate_ul_subframe`, `modulate_ira_burst`, and `DvbtMod::modulate_symbol` require `&TxPermitToken` before generating waveforms. See [[lte/uplink-phy-and-harq|Uplink PHY and HARQ]] for PRACH and PUSCH modulation details.

### Runtime `TxPermit` (`openmac-sdr`)

`TxPermit::default()` in `rust/openmac-sdr/src/tx_lab.rs` sets all five boolean flags to `false`. `validate_tx_permit(freq_mhz, permit)` enforces two distinct regimes inside `TX_RFPLL_MIN_MHZ..=TX_RFPLL_MAX_MHZ` (`1842..=2800` MHz):

| Frequency window | Required `TxPermit` flags | Behaviour if any flag is false |
| --- | --- | --- |
| `2400..=2483` MHz (2.4 GHz ISM) | `explicit_tx_enabled` | Returns `Err(SdrError::TxForbidden)`, increments `permit_denials`. |
| `1842..2400` or `2484..=2800` MHz | `explicit_tx_enabled`, `shielded_lab_confirmed`, `band_authorised`, `operator_ack` | Returns `Err(SdrError::TxForbidden)`, increments `permit_denials`. |
| `< 1842` or `> 2800` MHz | Any | Returns `Err(SdrError::PllOutOfWindow)`, increments `pll_unlock_denials`. |

Power clamping adds a second guard. `clamp_power_step(step, permit)` forces step `0` (weakest step on the V0/V1 18-step TX power ladder) unless `permit.allow_above_min_power` is `true`.

### Bench safety checklist for `tx-lab` builds

1. Terminate the RF output into a 50-ohm dummy load, coaxial attenuator, or RF-shielded enclosure before invoking any `sdr tx` or `lte attach` command.
2. Confirm `sdr tx permit show` prints all flags `0` before connecting test hardware.
3. Keep `allow_above_min_power` set to `0` (`TX_DEFAULT_POWER_STEP = 0`) unless power-ladder calibration is required.
4. Run `sdr tx stop` and `sdr tx permit revoke` immediately after capturing measurements so `TX_ABORT` is cleared and `TxPermit` returns to denied state.

### `TxStats` telemetry and `TX_ABORT`

`openmac-sdr/src/tx_lab.rs` records atomic telemetry across every playback attempt in `TxStats` (`TxStatsSnapshot`), while `openmac_sdr_tx_abort()` (`TX_ABORT` flag) lets `sdr tx stop` interrupt multi-bank playback cleanly:

| Field | Type | Meaning |
| --- | --- | --- |
| `bursts_attempted` | `u32` | Total calls reaching `dac_fire_banks` or `dac_fire_three_bank`. |
| `bursts_succeeded` | `u32` | Bursts completing `DAC_TRIG_DONE` within `TX_DONE_TIMEOUT_US` (`20,000` us). |
| `timeouts` | `u32` | Hardware polls exceeding `20,000` us before `DAC_TRIG_DONE` asserted. |
| `aborts` | `u32` | Bursts halted early by `tx_request_abort()` / `sdr tx stop`. |
| `permit_denials` | `u32` | Attempts blocked by `validate_tx_permit()` (`TxForbidden`). |
| `bank_denials` | `u32` | Attempts blocked by `bank_is_reserved()` (`BankUnavailable`). |
| `pll_unlock_denials` | `u32` | Attempts blocked outside `1842..=2800` MHz (`PllOutOfWindow`). |
| `total_samples` | `u64` | Split 64-bit (`total_samples_lo`/`hi`) complex samples clocked through the DAC. |

:::warning
Do not connect an open antenna when testing `tx-lab` outside `2400..=2483` MHz. Use a coax attenuator, dummy load, or RF-shielded enclosure and obtain spectrum authorisation for your jurisdiction.
:::

## ELF symbol and zero-blob gates

Run these four verification commands on every release build (`build_s3` or `build_esp32`). Each command must print zero lines for a clean RX-only zero-blob firmware image.

```sh title="Verify C_FILES=0, BLOBS=0, MAP=0, and TX_LAB_HW_SYMS=0"
# 1. Zero C source files under main/ or components/
find main components -name '*.c'

# 2. Zero static archives or binary blobs under components/
find components -type f \( -name '*.a' -o -name '*.bin' \)

# 3. Zero proprietary Espressif wireless archives in the linker map
grep -E 'lib(phy|rtc|pp|net80211|core|coexist|mesh|smartconfig|espnow|btbb|btdm_app)\.a' \
  build_s3/esp32-open-mac.map

# 4. TX_LAB_HW_SYMS=0: zero active TX-lab or baseband modulator symbols in ELF
xtensa-esp32s3-elf-nm -C build_s3/esp32-open-mac.elf \
  | grep -iE '(tx_lab|TxPermit|enable_tx_hw|openmac_sdr_tx|modulate_)' \
  | grep -v demodulate_
```

If you build `openmac-sdr` or `openmac-lte` with `--features tx-lab` for shielded lab work, command 4 intentionally lists `dac_fire_banks`, `dac_fire_three_bank`, and `TxFrontendGuard` symbols. Keep those lab binaries off production devices.

## GitHub Actions CI pipeline (`.github/workflows/ci.yml`)

Every push and pull request targeting `main` runs four parallel jobs on `ubuntu-24.04` with `ESP_IDF_VERSION=v5.5.2` and `step-security/harden-runner`.

| Job | Dependencies / toolchain | Checks enforced |
| --- | --- | --- |
| `hygiene-and-docs` | Python 3.12, Node 22, `docutils`, `pygments`, `belikh/docs` | Zero `.a`/`.bin`/`.c` files under `components/` and `main/`, zero leaked personal home paths (`:!license/BLOB_AUDIT.md`), zero `192.168.1.<n>` LAN IPs (`:!tests/`), `rst2html5 --strict README.rst`, `jupiter-docs voice --strict README.rst`, `jupiter-docs check`, and `jupiter-docs build --check`. |
| `host-tests` | `stable` Rust, `cmake`, `ninja-build`, `gcc`, `g++`, `libclang-dev`, sparse ESP-IDF `v5.5.2` `components/mbedtls` | Runs `cargo test --workspace --all-features` across all 19 workspace members including `tx-lab` host DSP loopbacks. |
| `firmware-build` | Matrix `[esp32s3, esp32]`, ESP-IDF `v5.5.2`, `espup` `+esp` toolchain | Builds `idf.py` with `sdkconfig.defaults` plus target overlay, then checks `esp32-open-mac.map` and `components/` for proprietary archives. |
| `esphome-check` | Python 3.12, `esphome`, ESP-IDF `v5.5.2`, `+esp` toolchain | Generates temporary `esphome/secrets.yaml`, runs `esphome config` on both YAMLs, compiles `esphome/esp32s3-openmac.yaml`, and checks `esp32s3-openmac.map` for proprietary archives. |

Because CI checks out `belikh/docs` fresh during `hygiene-and-docs`, `jupiter-docs build --check` fails immediately if any edit to `docs.config.json` or `docs-src/` is committed without regenerating `docs/`.

### CI cache keys and toolchain pins

| Job | Runner | Cache keys / pinned versions |
| --- | --- | --- |
| `hygiene-and-docs` | `ubuntu-24.04` | Python `3.12`, Node `22`, `belikh/docs` HEAD |
| `host-tests` | `ubuntu-24.04` | `esp-idf-src-mbedtls-v5.5.2`, `stable` Rust, `libclang-dev` |
| `firmware-build` | `ubuntu-24.04` | `idf-v5.5.2-espup-v2` (`esp32,esp32s3`), `ESP_IDF_VERSION=v5.5.2` |
| `esphome-check` | `ubuntu-24.04` | `idf-v5.5.2-espup-v2`, `esp-idf-size<2`, `esphome` latest |

### Run CI checks locally before pushing

Reproduce the `hygiene-and-docs` and `host-tests` checks locally in one pass:

```sh title="Local pre-push CI verification"
set -euo pipefail
test -z "$(find components -type f \( -name '*.a' -o -name '*.bin' \))"
test -z "$(find main components -name '*.c')"
git grep -n -E '192\.168\.1\.[0-9]+' -- ':!tests/' && exit 1 || true
rst2html5 --strict README.rst >/dev/null
JUPITER_DESIGN_DIR=/path/to/docs/vendor/design npx jupiter-docs voice --strict README.rst
JUPITER_DESIGN_DIR=/path/to/docs/vendor/design npx jupiter-docs check --strict
JUPITER_DESIGN_DIR=/path/to/docs/vendor/design npx jupiter-docs build --check
IDF_PATH=/path/to/esp-idf cargo test --workspace --all-features
```

:::see-also
- [[sdr/tx-lab-and-dac|TX lab and DAC engine]]
- [[lte/uplink-phy-and-harq|Uplink PHY and HARQ]]
- [[develop/build-and-test|Build and test]]
- [[reference/configuration|Configuration reference]]
:::
