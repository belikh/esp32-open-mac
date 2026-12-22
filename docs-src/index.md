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

The Wi-Fi stack implements STA (Open, WPA2-PSK, WPA3-SAE), SoftAP (Open, WPA2-PSK), AP+STA concurrency, and encrypted IEEE 802.11s mesh. Mesh peering uses [[term:SAE]] Group 19, [[term:AMPE]] AES-SIV, [[term:PMF]] BIP-CMAC-128, and [[term:HWMP]] with proactive [[term:RANN]], PERR recovery, proxy updates, and channel switching. On ESP32-S3 it adds 802.11n HT20/HT40, dynamic MCS0 to MCS7 rate control, and [[term:A-MPDU]] with non-dropping flush retry and Compressed [[term:BAR]] recovery.

Hardened TX/HAL scheduling in `openmac-hal` provides zero-loss TX interrupt accumulation, slot `0` priority reservation for management and EAPOL frames, invalid hardware crypto slot guards, channel-switch slot quiesce, and `+4 B` FCS handling in `esp_wifi_80211_tx()`. Inline [[term:CSI]] extraction captures raw subcarriers with fixed-gain [[term:AGC]] lock, hardware [[term:CFO]] readout, and [[term:AQCI]] v1.1 UDP streaming. A pure-Rust [[term:BLE]] 5.0 [[term:GATT]] peripheral shares the radio using 4-bit hardware [[term:PTI]] arbitration, LLCP-reserved TX queues, and passive-scan `CONNECT_IND` filtering.

The SDR stack captures dual-bank ping-pong I/Q samples into 8 MB Octal [[term:PSRAM]] and runs passive LTE cell locking with [[term:CTDO]] crystal tracking. `openmac-lte` adds complete `1..=110 PRB` TBS tables, 1/2/4-port [[term:SFBC]]-[[term:FSTD]] downlink decoding with 64-QAM soft LLRs, uplink PRACH/PUSCH/HARQ, RRC [[term:UPER]] and [[term:NAS]] EMM/ESM codecs, the zero-heap `LteModem` engine (`modem.rs`), static PLMN directory (`stack/plmn.rs`), [[term:SoftSIM]] [[term:Milenage]]/[[term:EEA2]]/[[term:EIA2]] loopback, raw L3 `lte0` netif, and `lte scan`/`attach`/`detach` CLI subcommands.

Six standalone `no_std` crates add [[term:ELRS]], proprietary RC, Nordic [[term:ESB]] and ANT+, [[term:DECT]], Rel-17 [[term:NTN]], and [[term:DVB-T]]. All non-Wi-Fi/BLE DAC transmit paths (`openmac-sdr/src/tx_lab.rs`, `sdr tx` CLI, and protocol modulators) stay gated behind `tx-lab` and runtime `TxPermit` checks.

::graphic rule/end

## Documentation sections

### Start

- [[start/install|Build and flash]]: install ESP-IDF v5.5.2 and the `+esp` Rust toolchain, review `partitions.csv`, build, flash, and audit ELF symbols.

### Wi-Fi 802.11

- [[wifi/overview|Wi-Fi 802.11 overview]]: 802.11 MAC, HAL, coexistence, CSI, and ESP-IDF shim crate boundaries.
- [[wifi/mac-architecture-and-ffi|MAC architecture and FFI]]: 12-frame smart pool, `MacRuntime` PSRAM placement, and C-ABI hooks.
- [[wifi/hal-dma-and-tx-hardening|HAL DMA and TX hardening]]: zero-loss TX IRQs, slot `0` reservation, retry/BA, and channel-switch quiesce.
- [[wifi/ampdu-and-rate-control|A-MPDU and rate control]]: non-dropping flush retry, Compressed BAR recovery, and MCS0 to MCS7 probing.
- [[wifi/sta-ap-and-rsna|STA, SoftAP, and RSNA]]: Open, WPA2-PSK, WPA3-SAE handshakes, and retransmission state preservation.
- [[wifi/mesh-80211s|IEEE 802.11s mesh]]: SAE Group 19, AMPE AES-SIV, HWMP RANN/PERR, and four-address forwarding.
- [[wifi/coex-pti-and-crypto|Coex PTI and crypto]]: hardware PTI slot packing, software/hardware CCMP-128, and BIP-CMAC-128.
- [[wifi/csi-and-aquila|CSI and Aquila]]: inline DMA extraction, AGC gain lock, hardware CFO, and AQCI v1.1 sweeps.
- [[wifi/esp-wifi-shim-and-netif|esp_wifi shim and netif]]: C-ABI wrappers, `esp_wifi_80211_tx` FCS padding, and netif delivery.

### PHY & Mask ROM

- [[phy-hal/overview|PHY and mask ROM overview]]: pure-Rust baseband, `phy_track_pll_pause` refcounting, and target split.
- [[phy-hal/esp32s3-phy-and-rom|ESP32-S3 PHY and ROM]]: 165-slot `PhyRomFuncs`, 30 RAM overrides, and V0/V1 power ladders.
- [[phy-hal/esp32-phy-and-rom|ESP32 PHY and ROM]]: 107-slot `PhyEsp32RomFuncs`, ROM entry points, and host MMIO verification.
- [[phy-hal/rfpll-calibration-and-btbb|RFPLL calibration and BTBB]]: frequency memory, bounded calibration waits, and BT baseband init.
- [[phy-hal/idf-sys-and-mmio|idf-sys and MMIO]]: bindgen ABI layout, volatile MMIO helpers, and FreeRTOS `Spinlock` wrappers.

### BLE 5.0

- [[ble/overview|BLE 5.0 overview]]: zero-blob RW-BLE 5.0 controller, atomic init state, and Core 0 scheduling.
- [[ble/rwble-registers-and-em|RW-BLE registers and Exchange Memory]]: `0x6003_1000` MMIO map, 56-slot EMI MMU, and DMA fences.
- [[ble/advertising-and-scanning|Advertising and scanning]]: cross-core staged config, `advDelay` PRNG, and passive scan snapshot.
- [[ble/connections-and-llcp|Connections and LLCP]]: `rxlinklbl` `CONNECT_IND` filtering, LLCP-reserved `TxQueue`, and FSM recovery.
- [[ble/gatt-server-and-c-api|GATT server and C API]]: fixed `ATT_MTU = 23` table, CCCD checks, and `openmac_ble_gatt_notify` codes.

### SDR Engine

- [[sdr/overview|SDR overview]]: `openmac-sdr` architecture, `RadioSessionGuard`, and PSRAM capture model.
- [[sdr/regs-and-bank-reservation|SDR registers and bank reservation]]: dump/DAC registers, `SramBounds` checks, and 1/2/3-bank features.
- [[sdr/lo-fastlock-and-ctdo|LO FastLock and CTDO]]: `5/6` divider (`1842..=2210` MHz), `FastLockCache`, and CTDO crystal disciplining.
- [[sdr/pingpong-rx-and-dsp|Ping-pong RX and DSP]]: `.iram1` SWAR `Boxcar8`, sentinel guards, `24:25` Catmull-Rom, and Q-inversion.
- [[sdr/tx-lab-and-dac|TX lab and DAC engine]]: 1/2/3-bank `DAC_TRIG_REG`, `TxFrontendGuard`, `ccount` seam, and `TxPermit`.

### LTE Stack

- [[lte/overview|LTE stack overview]]: zero-heap Rel-8/9 PHY, codecs, `LteModem`, SoftSIM, and ESP32-S3 hardware scope.
- [[lte/downlink-phy-and-pbch|Downlink PHY and PBCH]]: CRS, FFT, 1/2/4-port SFBC-FSTD PBCH/MIB, Viterbi, and Turbo decoding.
- [[lte/pdcch-pdsch-and-tdd|PDCCH, PDSCH, and TDD]]: `1..=110 PRB` TBS table, 64-QAM soft LLRs, `DCI 0/1A/1C`, and DwPTS.
- [[lte/uplink-phy-and-harq|Uplink PHY and HARQ]]: PRACH formats `0..=4`, PUSCH/PUCCH, SC-FDMA, and `UlHarqScheduler`.
- [[lte/rrc-uper-codecs|RRC UPER codecs]]: ITU-T X.691 bit writer/reader, SIB1/SIB2, and RRC connection/security messages.
- [[lte/nas-emm-esm-and-plmn|NAS EMM, ESM, and PLMN]]: Attach/TAU/Auth/Bearer codecs, `EEA2`/`EIA2` wrapping, and `OPERATOR_TABLE`.
- [[lte/modem-engine|Modem engine]]: `LteModem` state machine, 3GPP timers, BSR mapping, and half-duplex FDD retunes.
- [[lte/softsim-and-crypto|SoftSIM and crypto]]: Milenage `f1..f5`/`AUTS`, AES-CTR/CMAC, and NVS TLV profile storage.
- [[lte/lte0-netif-and-cli|lte0 netif and CLI]]: raw L3 IPv4 `StaticLteNetstackConfig`, PSRAM rings, and `lte` CLI flows.

### Multi-Protocol Radio

- [[multi-protocol/overview|Multi-protocol radio overview]]: RFPLL tuning bounds, `tx-lab` DSP gates, and Core 1 `radio_cli` tasks.
- [[multi-protocol/elrs|ELRS]]: 2.4 GHz and sub-GHz profiles, LoRa CSS `SF5..=SF10`, FLRC, FHSS, and DAC10 modulators.
- [[multi-protocol/rc-protocols|RC protocols]]: AFHDS-2A, FrSky D16, FASST, and DSMX decoders and WDT-safe Core 1 scanning.
- [[multi-protocol/ism24-esb-and-ant|ISM 2.4 GHz ESB and ANT+]]: GFSK modem, `EsbTx` retry FSM, 0-byte ACKs, and `AntRx` framing.
- [[multi-protocol/dect|DECT]]: EU/US/NR+ bands, 24-slot TDMA, 56-bit silent guard window, and host-I/Q codecs.
- [[multi-protocol/ntn-satellite|NTN and MSS satellite]]: `n256` S-band DL, RRC-shaped burst modem, `±40 kHz` Doppler, and orbits.
- [[multi-protocol/dvbt-cofdm|DVB-T COFDM]]: `2K`/`8K` OFDM, `RS(204,188)`, Forney interleaver, punctured Viterbi, and crest limiting.

### Guides, Reference, Concepts, & Develop

- [[guides/modes|Operating modes and OpenWrt mesh]], [[guides/esphome|ESPHome integration]], [[guides/ota-and-coex|OTA updates and BLE coexistence]], [[guides/csi-sensing|CSI sensing and Aquila streaming]], [[guides/ble|BLE 5.0 peripheral and GATT]], [[guides/sdr-and-lte|SDR capture and LTE]], and [[guides/multi-protocol-radio|Multi-protocol radio]].
- [[reference/configuration|Configuration reference]], [[reference/cli-commands|CLI command reference]], [[reference/crates|Workspace crates reference]], [[reference/registers-and-errors|Registers and error lookup]], and [[reference/glossary|Glossary]].
- [[concepts/architecture|Architecture]], [[concepts/zero-blob-phy|Zero-blob PHY and compatibility]], and [[concepts/lte-and-sdr-design|LTE and SDR design]].
- [[develop/build-and-test|Build and test]], [[develop/tx-lab-and-ci|TX lab gating and CI]], and [[develop/troubleshooting|Troubleshooting]].

:::see-also
- [[start/install|Build and flash]]
- [[reference/crates|Workspace crates]]
- [[reference/registers-and-errors|Registers and error lookup]]
- [[develop/tx-lab-and-ci|TX lab gating and CI]]
:::
