---
title: Troubleshooting
summary: Exact errors, hardware limits, and verified fixes for building and running esp32-open-mac.
section: develop
order: 20
icon: alert
audience: developers
status: stable
---

Match an exact build, linker, runtime, or capture symptom below to its verified cause and fix.

## Build and bindgen errors

### `__wrap_esp_log_format` linker error in ESPHome

- **Symptom:** ESPHome linking fails with an undefined or mismatched reference to `__wrap_esp_log_format` (via `-Wl,--wrap=esp_log_format`).
- **Cause:** ESPHome 2026.12 defaults to ESP-IDF 6.1 logging wrappers when `framework.version` is unpinned, while the local toolchain and repository target ESP-IDF v5.5.2.
- **Fix:** Pin `framework.version: 5.5.2` in both `esphome/esp32s3-openmac.yaml` and `esphome/esp32-openmac.yaml` under `esp32.framework`.

### `bindgen 0.69.5` emits `{ _address: u8 }` for `netif` and `esp_netif_netstack_config`

- **Symptom:** Rust fails to access fields on `struct netif` or `struct esp_netif_netstack_config` because `bindgen 0.69.5` generates empty `{ _address: u8 }` stubs.
- **Cause:** `struct netif` is forward-declared in `esp_netif` headers, and `struct esp_netif_netstack_config` contains an anonymous union that `bindgen 0.69.5` cannot lay out.
- **Fix:** Keep the typed C constants in `rust/openmac-app/build.rs` (`APP_NETIF_*_OFF`, `APP_NETIF_STACK_CFG_SIZE`, `APP_NETIF_STACK_CFG_ALIGN`, `APP_NETIF_STACK_LWIP_INIT_OFF`, `APP_NETIF_STACK_LWIP_INPUT_OFF`). `rust/openmac-app/src/lte_netif.rs` checks `StaticLteNetstackConfig` against those constants with compile-time `assert!` statements.

### Internal DRAM OOM before `MacRuntime` PSRAM move

- **Symptom:** Early ESP32-S3 builds left roughly 13 KiB free internal DRAM (4.3 KiB largest block), blocking BLE coexistence and task allocation.
- **Cause:** `STATIC_MAC_RUNTIME` (~112 KiB) lived in `.dram0.bss` on ESP32-S3 instead of external [[term:PSRAM]].
- **Fix:** Keep `CONFIG_SPIRAM=y`, `CONFIG_SPIRAM_MODE_OCT=y`, `CONFIG_SPIRAM_MALLOC_ALWAYSINTERNAL=128`, and `CONFIG_FREERTOS_TASK_CREATE_ALLOW_EXT_MEM=n` in `sdkconfig.defaults.esp32s3`. `components/80211_mac_rust/rust_crate/src/lib.rs` allocates `MacRuntime` in Octal PSRAM first and falls back to internal DRAM only when PSRAM is absent.

## Radio and SDR capture errors

### BLE RFPLL contention during `lte mib`

- **Symptom:** `lte mib` reports `no cell`, unstable CFO, or missed [[term:PBCH]] decodes while BLE GATT advertising is active.
- **Cause:** BLE advertising retunes the shared [[term:RFPLL]] roughly every 50 ms, interrupting off-channel LTE captures.
- **Fix:** Run `ble gatt off` before `sdr` or `lte` captures. Restore `sdr freq 2412` and `ble gatt on OpenMAC-BLE` afterwards.

### `PCI 151` 20 MHz PDCCH exceeds 16 MS/s

- **Symptom:** `lte sib: bw=100PRB exceeds ESP32-S3 16 MS/s dump engine (PDCCH spans full BW; SIB decode unavailable on native hardware)`.
- **Cause:** Live Band 1 cells such as `PCI 151` and `PCI 246` occupy 20 MHz (`100 PRB`). Their [[term:PDCCH]] spans 30.72 MS/s, exceeding the ESP32-S3 16 MS/s dump engine.
- **Fix:** Use `lte mib` on 20 MHz cells (MIB sits inside the central 6 PRB and decodes cleanly). Run `lte sib` on cells with `dl_bw_prb <= 50`, or decode 20 MHz host I/Q captures offline.

### `PCI 246` `PBCH/MIB err=not_found`

- **Symptom:** `lte mib [1/3]: FAIL (PBCH/MIB err=not_found after ... tries; pci=246 cfo_hz=-716 pwr_db=-37.4 corr_ppb=... overruns=0 ...)`.
- **Cause:** At the bench antenna position, 2120 MHz `PCI 246` arrives around `-37.4 dBFS` with weak SNR. PSS/SSS detects the cell, but PBCH fails CRC after timing-slope derotation.
- **Fix:** Improve antenna placement or external gain, run `sdr ctdo apply` after locking a stronger cell (such as `PCI 151` at 2160 MHz), or extend the capture window with `lte mib 2120 40`.

### Spectral inversion (`I - jQ`)

- **Symptom:** Inverted spectrum, reversed frequency offset sign, or failed PSS/SSS, LoRa, and GFSK demodulation on raw ESP32-S3 captures.
- **Cause:** `DUMP_CONFIG_IQ` delivers conjugated baseband (`I - jQ`) instead of `I + jQ`.
- **Fix:** Negate `q` exactly once in any raw capture consumer. `openmac-sdr/src/runtime.rs` (`openmac_sdr_lte_scan`, ping-pong), `openmac-app/src/radio_cli.rs`, and `openmac-app/src/lte_cli.rs` apply `saturating_neg()` on `q`.

### `StartMismatch` / `PINGPONG_START_BACKSCAN`

- **Symptom:** Dual-bank capture returns `PingPongStatus::StartMismatch` or `RingStatus::StartMismatch`.
- **Cause:** The dump engine writes continuously while CPU reads are locked out of the active bank (`SRAM_USAGE_3_REG`). If ISR or task latency delays bank handoff past `PINGPONG_LATE_LIMIT` (`960` words, 60 us) or pushes unit 0 start further back than `PINGPONG_START_BACKSCAN` (`1_024` words, 64 us), sentinel verification rejects the capture instead of emitting torn samples.
- **Fix:** Run at 240 MHz (`CONFIG_ESP_DEFAULT_CPU_FREQ_MHZ_240=y`), stop competing radio tasks (`ble gatt off`), and keep `openmac-sdr` built with `reserve-two-banks` on ESP32-S3 so Bank 1 and Bank 2 (`0x3fcc0000..0x3fce0000`) remain exclusive.

## Networking errors

### `CONFIG_LWIP_PPP_SUPPORT` unset and `lte0` stays `down`

- **Symptom:** `lte netif status` reports `if=lte0 key=OPENMAC_LTE stack=raw_l3_ipv4 inited=1 state=down bearer=-1 mtu=0 ip=0.0.0.0 gw=0.0.0.0`. Enabling `ESP_NETIF_NETSTACK_DEFAULT_PPP` or `ESP_NETIF_FLAG_IS_PPP` fails with `ESP_ERR_NOT_SUPPORTED`.
- **Cause:** `CONFIG_LWIP_PPP_SUPPORT` and `CONFIG_LWIP_L2_TO_L3_COPY` are unset in `sdkconfig` (lines 1697 and 1589). Because PPP is disabled and `lte0` is detached from any live EPS bearer, `openmac-app/src/lte_netif.rs` registers `StaticLteNetstackConfig` (`lte_lwip_init`/`lte_lwip_input`, raw L3 IPv4) with `flags = 0` and stays `down` / `0.0.0.0`.
- **Fix:** Do not enable PPP or fake Ethernet/ARP framing on `lte0`. Leave `lte0` `down` until a real EPS bearer calls `lte_netif_attach_bearer()`, or run `lte loopback` to test the full UE IPv4/UDP/TCP stack locally.

:::see-also
- [[develop/build-and-test|Build and test]]
- [[guides/sdr-and-lte|SDR and LTE]]
- [[concepts/lte-and-sdr-design|LTE and SDR design]]
:::
