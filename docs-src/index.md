---
title: esp32-open-mac
summary: Pure-Rust, zero-blob Wi-Fi MAC/PHY, BLE 5.0 GATT, dual-bank SDR, LTE, and multi-protocol radio stack for ESP32-S3 and ESP32.
icon: wifi
audience: developers
status: stable
---

`esp32-open-mac` builds pure-Rust radio firmware for ESP32-S3 and ESP32 with `CONFIG_APP_NO_BLOBS=y`, zero proprietary binary archives, and zero C source files in `main/` or `components/`. The workspace contains 19 Cargo members: 18 crates in `rust/` plus the 802.11 MAC crate in `components/80211_mac_rust/rust_crate/`.

It forks [esp32-open-mac](https://github.com/esp32-open-mac/esp32-open-mac) and replaces the vendored `esp_phy`, `esp_wifi`, `btbb`, and `btdm` archives with Rust crates patched onto silicon mask ROM. ESP32-S3 is verified on hardware; legacy ESP32 is verified by blob-free compilation, linker-map checks, and host tests because no ESP32 board sits on the bench.

::graphic rule/end

## Platform capabilities

The Wi-Fi stack implements STA (Open, WPA2-PSK, WPA3-SAE), SoftAP (Open, WPA2-PSK), AP+STA concurrency, and encrypted IEEE 802.11s mesh. Mesh peering uses [[term:SAE]] Group 19, [[term:AMPE]] AES-SIV, [[term:PMF]] BIP-CMAC-128, and [[term:HWMP]] with proactive [[term:RANN]], PERR recovery, proxy updates, and channel switching. On ESP32-S3 it adds 802.11n HT20/HT40, dynamic MCS0 to MCS7 rate control, and [[term:A-MPDU]] with Block Ack.

Hardware [[term:CCMP-128]] offload protects STA and SoftAP unicast data frames with software fallback, while four-address mesh data always uses software CCMP. Inline [[term:CSI]] extraction captures raw subcarriers with fixed-gain [[term:AGC]] lock, hardware [[term:CFO]] readout, and [[term:AQCI]] v1.1 UDP streaming. A pure-Rust [[term:BLE]] 5.0 [[term:GATT]] peripheral shares the radio using hardware [[term:PTI]] arbitration.

The SDR stack captures dual-bank ping-pong I/Q samples into 8 MB Octal [[term:PSRAM]] and runs passive LTE cell locking with [[term:CTDO]] crystal tracking. It decodes live LTE [[term:PBCH]]/[[term:MIB]] broadcasts and includes a [[term:SoftSIM]] with [[term:Milenage]], [[term:EEA2]], and [[term:EIA2]] loopback testing. Six `no_std` crates add [[term:ELRS]], proprietary RC, Nordic [[term:ESB]] and ANT+, [[term:DECT]], [[term:NTN]], and [[term:DVB-T]]. All transmit paths stay gated behind the `tx-lab` feature, which is off by default (`TX_LAB_HW_SYMS=0`).

::graphic rule/end

## Documentation sections

### Start

- [[start/install|Build and flash]]: install ESP-IDF v5.5.2 and the `+esp` Rust toolchain, review `partitions.csv`, build, flash, and verify zero blobs.

### Guides

- [[guides/modes|Operating modes and OpenWrt mesh]]: configure STA, SoftAP, AP+STA, and encrypted 802.11s mesh with an OpenWrt peer.
- [[guides/esphome|ESPHome integration]]: compile `openmac_wifi` through `belikh/esphome-components` with `framework.version: 5.5.2`.
- [[guides/ota-and-coex|OTA updates and BLE coexistence]]: push SHA-256 verified A/B firmware updates with `tools/ota_flash.py` and configure Wi-Fi/BLE [[term:PTI]] arbitration.
- [[guides/csi-sensing|CSI sensing and Aquila streaming]]: stream gain-locked [[term:AQCI]] v1.1 datagrams over UDP port `9100` and run 80 MHz stepped-band sweeps.
- [[guides/ble|BLE 5.0 peripheral and GATT]]: run the pure-Rust [[term:BLE]] controller and handle shared [[term:RFPLL]] caveats.
- [[guides/sdr-and-lte|SDR capture and LTE]]: lock cells with [[term:CTDO]], decode [[term:MIB]] and [[term:SIB1]], inspect `lte0`, and run crypto loopback.
- [[guides/multi-protocol-radio|Multi-protocol radio]]: scan [[term:ELRS]], RC, [[term:ESB]], ANT+, [[term:DECT]], [[term:NTN]], and [[term:DVB-T]] within ESP32-S3 tuning limits.

### Concepts

- [[concepts/architecture|Architecture]]: workspace layout, zero-C structure, ESP32-S3 memory map, and task/ISR model.
- [[concepts/zero-blob-phy|Zero-blob PHY and compatibility]]: mask ROM bindings and pure-Rust replacements for proprietary archives.
- [[concepts/lte-and-sdr-design|LTE and SDR design]]: ping-pong DMA pipeline, spectral inversion fix, `lte0` raw L3 netstack, and `tx-lab` boundary.

### Reference

- [[reference/configuration|Configuration reference]]: every Kconfig option, `sdkconfig.defaults` layer, partition layout, and environment variable.
- [[reference/cli-commands|CLI command reference]]: syntax, arguments, and sample output for every serial and remote command.
- [[reference/crates|Workspace crates reference]]: all 18 crates in `rust/`, their Cargo features, `no_std` status, and modules.
- [[reference/glossary|Glossary]]: definitions of radio, Wi-Fi, LTE, SDR, and hardware terms used across the project.

### Develop

- [[develop/build-and-test|Build, test, and CI]]: run host workspace tests, target builds, ELF symbol audits, and CI checks.
- [[develop/troubleshooting|Troubleshooting]]: exact error messages, causes, and fixes for common build and radio failures.

:::see-also
- [[start/install|Build and flash]]
- [[guides/modes|Operating modes and OpenWrt mesh]]
- [[concepts/architecture|Architecture]]
- [[reference/crates|Workspace crates reference]]
:::
