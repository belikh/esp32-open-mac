---
title: ESPHome integration
summary: Compile ESPHome ESP-IDF firmware with the openmac_wifi external component pinned to ESP-IDF 5.5.2 and zero proprietary blobs.
section: guides
order: 20
icon: esphome
audience: users
status: stable
---

Use the `openmac_wifi` external component from [belikh/esphome-components](https://github.com/belikh/esphome-components) to run `esp32-open-mac` inside ESPHome `esp-idf` builds with `CONFIG_APP_NO_BLOBS=y`. Sample device configurations live in `esphome/esp32s3-openmac.yaml` and `esphome/esp32-openmac.yaml`.

## How the component integrates

The component lives in [belikh/esphome-components](https://github.com/belikh/esphome-components) rather than inside `esp32-open-mac`. It maps `components/esp_wifi`, `components/esp_phy`, `components/80211_mac_rust`, and the HAL/PTI sources into ESPHome's ESP-IDF build tree.

Do not confuse `esphome/*.yaml` with the root `esp32-wifi.yaml` file. Root `esp32-wifi.yaml` is an `svdtools` register patch for `esp32.svd`.

## Sample device configurations

Both sample configs set `openmac_wifi.path: ..`, enable `ht`, `ampdu`, and `hw_crypto`, and force `CONFIG_APP_NO_BLOBS: "y"`.

| File | Board | Variant | Logger UART | Framework version |
| --- | --- | --- | --- | --- |
| `esphome/esp32s3-openmac.yaml` | `esp32-s3-devkitc-1` | `esp32s3` | `USB_SERIAL_JTAG` | `5.5.2` |
| `esphome/esp32-openmac.yaml` | `esp32dev` | `esp32` | Default UART | `5.5.2` |

## Why framework.version is pinned to 5.5.2

Both YAML files pin `framework.version: 5.5.2` to match the repository's ESP-IDF v5.5.2 toolchain. Without this pin, ESPHome 2026.12 targets ESP-IDF 6.1 defaults and passes `-Wl,--wrap=esp_log_format` to the linker. Against an ESP-IDF 5.5.2 build, that causes an undefined reference error on `__wrap_esp_log_format`.

Keep `version: 5.5.2` in every custom ESPHome config that consumes `openmac_wifi` until the toolchain moves past ESP-IDF 5.5.2.

## Validate and compile

1. Create `esphome/secrets.yaml` containing `wifi_ssid` and `wifi_password`. Do not commit `secrets.yaml`.
2. Source ESP-IDF v5.5.2 and your `+esp` Rust toolchain.
3. Run `esphome config` and `esphome compile` against your target file.

```sh title="Validate and compile ESP32-S3 ESPHome config"
source "$IDF_PATH/export.sh"
source "$HOME/export-esp.sh"
esphome config esphome/esp32s3-openmac.yaml
esphome compile esphome/esp32s3-openmac.yaml
```

For a standalone config outside this repository, omit `path: ..` so ESPHome resolves the upstream source URL:

```yaml title="Minimal external ESPHome configuration"
esp32:
  board: esp32-s3-devkitc-1
  variant: esp32s3
  framework:
    type: esp-idf
    version: 5.5.2
    sdkconfig_options:
      CONFIG_APP_NO_BLOBS: "y"

external_components:
  - source: github://belikh/esphome-components
    components: [openmac_wifi]

openmac_wifi:
  ht: true
  ampdu: true
  hw_crypto: true

logger:
  hardware_uart: USB_SERIAL_JTAG

wifi:
  ssid: !secret wifi_ssid
  password: !secret wifi_password
```

To flash the compiled image, run `esphome run esphome/esp32s3-openmac.yaml`. See [[develop/troubleshooting|Troubleshooting]] if the linker reports `__wrap_esp_log_format`.

## Component wiring and Kconfig overrides

`components/openmac_wifi/__init__.py` in `belikh/esphome-components` generates ESP-IDF `sdkconfig` options and registers the four replacement components (`components/esp_wifi`, `components/esp_phy`, `components/80211_mac_rust`, and HAL/PTI shims) inside ESPHome's build tree.

| YAML key | Kconfig symbol set | Default in component |
| --- | --- | --- |
| `mode` (`STA`, `AP`, `APSTA`, `MESH`) | `CONFIG_OPENMAC_MODE_*` | `STA` |
| `channel` (`1..=13`) | `CONFIG_OPENMAC_MESH_CHANNEL` | `1` |
| `ht`, `ht40`, `ampdu` | `CONFIG_OPENMAC_HT_ENABLE`, `HT40_ENABLE`, `AMPDU_ENABLE` | `true`, `false`, `true` |
| `hw_crypto` | `CONFIG_OPENMAC_HW_CRYPTO_ENABLE` | `true` |
| `coex_pti` | `CONFIG_OPENMAC_COEX_PTI_ENABLE` | `true` (S3) / `false` (ESP32) |

The component forces `CONFIG_APP_NO_BLOBS=y`, `CONFIG_BT_ENABLED=n`, `CONFIG_ESP_COEX_SW_COEXIST_ENABLE=n`, `CONFIG_OPENMAC_BENCH_CLI=n`, and the MbedTLS ECP/CMAC/CCM/HKDF options needed for WPA3-SAE and mesh peering. See [[wifi/esp-wifi-shim-and-netif|esp_wifi shim and netif]] for how `esp_wifi_*` calls bridge into `rust_crate`.

## Verify zero proprietary blobs in ESPHome builds

Inspect the generated ESPHome linker map after compiling `esp32s3-openmac.yaml` to confirm zero Espressif wireless archives linked in:

```sh title="Audit ESPHome linker map for zero proprietary archives"
grep -E 'lib(phy|rtc|pp|net80211|core|coexist|mesh|smartconfig|espnow|btbb|btdm_app)\.a' \
  esphome/.esphome/build/esp32s3-openmac/build/esp32s3-openmac.map
```

A clean build prints zero matching lines, matching the `esphome-check` CI job in `.github/workflows/ci.yml`. See [[develop/tx-lab-and-ci|TX lab gating and CI]] for CI details.

:::see-also
- [[start/install|Build and flash]]
- [[wifi/esp-wifi-shim-and-netif|esp_wifi shim and netif]]
- [[phy-hal/overview|PHY and mask ROM overview]]
- [[reference/configuration|Configuration reference]]
- [[develop/troubleshooting|Troubleshooting]]
:::
