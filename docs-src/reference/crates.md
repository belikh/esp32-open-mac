---
title: Workspace crates
summary: Inventory of all 18 crates in rust/ plus the companion rust_crate MAC, with features, no_std status, and modules.
section: reference
order: 30
icon: code
audience: developers
status: stable
---

The Cargo workspace in `Cargo.toml` contains 19 members: 18 crates under `rust/` and the core 802.11 MAC crate at `components/80211_mac_rust/rust_crate`. Every crate compiles without `std` on bare-metal Xtensa targets (`xtensa-esp32s3-none-elf`, `xtensa-esp32-none-elf`).

## Summary table

| Crate | Purpose | Cargo features | `no_std` rule | Dependencies |
| --- | --- | --- | --- | --- |
| `openmac-app` | Application layer: `app_main`, CLI, `lte0`, OTA server | none | `cfg_attr(not(test) && (xtensa \|\| none))` | 15 workspace crates + `bindgen` |
| `openmac-ble` | Pure-Rust RW-BLE 5.0 controller and GATT server | none | `cfg_attr(not(test) && (xtensa \|\| none))` | `openmac-idf-sys`, `openmac-phy` |
| `openmac-coex` | Coexistence API and ESP32-S3 hardware PTI | none | `cfg_attr(not(test) && (xtensa \|\| none))` | `openmac-idf-sys` |
| `openmac-crypto` | MbedTLS FFI bindings and constant-time helpers | none | `cfg_attr(not(test) && (xtensa \|\| none))` | none (`bindgen`, `cc` build-deps) |
| `openmac-csi` | Inline CSI extraction and AQCI v1.1 streamer | none | `cfg_attr(not(test) && (xtensa \|\| none))` | `openmac-idf-sys`, `rust_crate` |
| `openmac-dect` | DECT / NR+ GFSK, TDMA, and MAC (host I/Q only) | `tx-lab` | always `#![no_std]` | none |
| `openmac-dvbt` | ETSI EN 300 744 2K/8K COFDM / DVB-T decoder | `tx-lab` | always `#![no_std]` | none |
| `openmac-elrs` | ExpressLRS LoRa CSS, FLRC, FHSS, and OTA codecs | `tx-lab` | always `#![no_std]` | none |
| `openmac-firmware` | Root `staticlib` linking the full firmware | `app`, `reserve-two-banks` | `cfg_attr(not(test) && (xtensa \|\| none))` | all 17 other crates |
| `openmac-hal` | MAC DMA engine, TX/RX rings, and hardware task | none | `cfg_attr(not(test) && (xtensa \|\| none))` | `openmac-coex`, `openmac-csi`, `openmac-idf-sys`, `rust_crate` |
| `openmac-idf-sys` | ESP-IDF bindgen sys crate, MMIO, and RTOS shims | none | `cfg_attr(not(test) && (xtensa \|\| none))` | none (`bindgen` build-dep) |
| `openmac-ism24` | Nordic ESB (1/2 Mbps) and ANT+ GFSK suite | `tx-lab` | always `#![no_std]` | none |
| `openmac-lte` | LTE Rel-8/9 DL/UL PHY, SoftSIM, and UE stack | `tx-lab` | `cfg_attr(not(test) && (xtensa \|\| none))` | none |
| `openmac-ntn` | MSS and 3GPP Rel-17 NTN orbit, SIB19, and burst modem | `tx-lab` | always `#![no_std]` | none |
| `openmac-phy` | ESP32-S3 and ESP32 pure-Rust PHY and mask ROM hooks | none | `cfg_attr(not(test) && (xtensa \|\| none))` | `openmac-idf-sys` |
| `openmac-rc` | DSMX, FASST, AFHDS-2A, and FrSky D16 RC suite | `tx-lab` | `cfg_attr(not(test), no_std)` | none |
| `openmac-sdr` | SDR HAL, ping-pong capture, CTDO, and `tx-lab` gate | `tx-lab`, `reserve-two-banks`, `reserve-all-banks` | `cfg_attr(target_os = "none", no_std)` | `openmac-idf-sys`, `openmac-phy` |
| `openmac-wifi` | Clean-room `esp_wifi` C-ABI and netif wrappers | none | `cfg_attr(not(test) && (xtensa \|\| none))` | `openmac-idf-sys`, `openmac-csi`, `openmac-hal`, `rust_crate` |

### Companion workspace member

`rust_crate` (`components/80211_mac_rust/rust_crate`) holds the unified 802.11 MAC (STA, SoftAP, AP+STA, and 802.11s mesh). It depends on `openmac-crypto` and `openmac-idf-sys`, defines `standalone-panic`, uses `cfg_attr(not(test) && (xtensa || none), no_std)`, and exposes `ampdu`, `ap`, `crypto`, `ffi`, `frame`, `interface`, `mesh_fwd`, `mesh_hwmp`, `mesh_node`, `mesh_peering`, `rate`, `rsna`, `sta`, and `types`.

## Crate modules

### Firmware and platform (`openmac-firmware`, `openmac-app`, `openmac-idf-sys`, `openmac-crypto`)

- `openmac-firmware`: `lib.rs` (staticlib entry point). Enables `app` for normal firmware and `reserve-two-banks` automatically on ESP32-S3 in `components/80211_mac_rust/CMakeLists.txt`.
- `openmac-app`: `lib.rs`, `main_app.rs` (boot, Wi-Fi CLI, `iperf`), `mac.rs` (netif glue and ping), `ota_server.rs` (HTTP A/B OTA and `/cmd`), `lte_cli.rs`, `lte_netif.rs` (custom raw L3 IPv4 `lte0` stack and 4-slot PSRAM rings), `radio_cli.rs` (Core 1 radio scan dispatcher).
- `openmac-idf-sys`: `lib.rs`, `mmio.rs`, `rtos.rs`. Generates ESP-IDF bindings via `bindgen 0.69.4`.
- `openmac-crypto`: `lib.rs`. Compiles MbedTLS C sources only on host tests via `cc`; links ESP-IDF's MbedTLS on Xtensa.

### Wi-Fi, PHY, CSI, BLE, and coexistence

- `openmac-phy`: `btbb.rs`, `common.rs`, `init.rs`, `init_data.rs`, `lib_printf.rs`, `override_hooks.rs`, `esp32/{cal,init,mod,reg_i2c,rfpll,rom}.rs`, and `esp32s3/{cal,init,mod,reg_i2c,rfpll_freq,rom,rx_gain}.rs`.
- `openmac-hal`: `hardware.rs` (MAC DMA engine, ISR, TX/RX rings, hardware CCMP), `hwinit.rs`, `regs.rs`.
- `openmac-wifi`: `wifi_api.rs`, `wifi_default.rs`, `wifi_init.rs`, `wifi_netif.rs`.
- `openmac-csi`: `csi.rs` (DMA compaction, CFO, gain latch), `stream.rs` ([[term:AQCI]] v1.1 UDP streamer, stepped-band sweeps).
- `openmac-coex`: `coex.rs` (software coex shim), `pti.rs` (ESP32-S3 hardware [[term:PTI]] arbitration).
- `openmac-ble`: `adv.rs`, `conn.rs`, `em.rs`, `gatt.rs`, `hw.rs`, `regs.rs`, `scan.rs`.

### SDR and LTE

- `openmac-sdr`: `capture.rs` (burst, span, and dual-bank ping-pong with [[term:SWAR]] `Boxcar8` decimation), `classifier.rs`, `ctdo.rs`, `dsp.rs`, `lo.rs`, `lte_scan.rs`, `lte_tables.rs`, `probe.rs`, `protocol.rs`, `regs.rs`, `runtime.rs`, `tx_lab.rs`. Feature `reserve-two-banks` reserves `0x3fcc0000..0x3fce0000` (128 KiB); `reserve-all-banks` reserves `0x3fcb0000..0x3fce0000` (192 KiB); default reserves Bank 2 (`0x3fcd0000..0x3fce0000`, 64 KiB).
- `openmac-lte`: `error.rs`, `sim_adapter.rs`, `phy/{crs,fft,math,mod,pbch,pdcch_pdsch,turbo,viterbi}.rs`, `sim/{crypto,milenage,mod,profile}.rs`, `stack/{l2,loopback,mod,nas,traits,ue,uper}.rs`, `ul/{bands,harq,mod,prach,pucch,pusch,scfdma}.rs`. Implements 1/2/4-port [[term:SFBC]]-[[term:FSTD]] DL channels and ETSI TS 136 211 Table 5.7.2-4 [[term:PRACH]] roots (`0..=837`).

### Multi-protocol radio suites

- `openmac-elrs`: `band.rs`, `fhss.rs`, `flrc.rs`, `link.rs`, `lora.rs`, `math.rs`, `ota.rs`.
- `openmac-rc`: `afhds2a.rs`, `dsmx.rs`, `dsp.rs`, `fasst.rs`, `frsky.rs`, `scanner.rs`.
- `openmac-ism24`: `ant.rs`, `esb.rs`, `gfsk.rs`.
- `openmac-dect`: `band.rs`, `gfsk.rs`, `mac.rs`, `tdma.rs`.
- `openmac-ntn`: `bands.rs`, `error.rs`, `math.rs`, `monitor.rs`, `mss_burst.rs`, `orbit.rs`, `sib19.rs`.
- `openmac-dvbt`: `band.rs`, `cofdm.rs`, `interleave.rs`, `math.rs`, `prbs.rs`, `rs.rs`, `tps.rs`, `viterbi.rs`.

## `tx-lab` feature gate

Eight crates (`openmac-sdr`, `openmac-lte`, `openmac-elrs`, `openmac-rc`, `openmac-ism24`, `openmac-dect`, `openmac-ntn`, and `openmac-dvbt`) define an opt-in `tx-lab` feature that is off by default. Without `tx-lab`, default firmware builds compile zero transmit MMIO helpers and zero modulation encoders in those crates.

:::see-also
- [[concepts/architecture|System architecture]]
- [[concepts/lte-and-sdr-design|LTE and SDR design]]
- [[develop/build-and-test|Build and test]]
:::
