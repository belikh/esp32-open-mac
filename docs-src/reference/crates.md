---
title: Workspace crates
summary: Inventory of all 19 workspace Cargo members, their features, no_std rules, modules, test suites, and subsystem links.
section: reference
order: 30
icon: code
audience: developers
status: stable
---

`Cargo.toml` defines 19 workspace members: 18 crates under `rust/` and the 802.11 MAC crate at `components/80211_mac_rust/rust_crate`. Every firmware crate compiles with `no_std` on Xtensa targets (`xtensa-esp32s3-none-elf`, `xtensa-esp32-none-elf`) and supports `std` host unit and integration tests on Linux.

## Workspace inventory

| Crate | Purpose | Cargo features | `no_std` rule | Documentation |
| --- | --- | --- | --- | --- |
| `rust_crate` | 802.11 STA, SoftAP, AP+STA, and 802.11s mesh MAC | `standalone-panic` | `cfg_attr(not(test) && (xtensa \|\| none))` | [[wifi/overview]] |
| `openmac-idf-sys` | ESP-IDF bindgen sys crate, MMIO, and RTOS wrappers | none | `cfg_attr(not(test) && (xtensa \|\| none))` | [[phy-hal/idf-sys-and-mmio]] |
| `openmac-crypto` | MbedTLS ECP, CMAC, CCM, HKDF, and SHA-256 bindings | none | `cfg_attr(not(test) && (xtensa \|\| none))` | [[wifi/coex-pti-and-crypto]] |
| `openmac-coex` | Coexistence API and ESP32-S3 hardware [[term:PTI]] | none | `cfg_attr(not(test) && (xtensa \|\| none))` | [[wifi/coex-pti-and-crypto]] |
| `openmac-csi` | Inline [[term:CSI]] extraction and [[term:AQCI]] v1.1 UDP streamer | none | `cfg_attr(not(test) && (xtensa \|\| none))` | [[wifi/csi-and-aquila]] |
| `openmac-hal` | Wi-Fi MAC DMA rings, TX slot retry/BA, and ISR engine | none | `cfg_attr(not(test) && (xtensa \|\| none))` | [[wifi/hal-dma-and-tx-hardening]] |
| `openmac-phy` | ESP32-S3 and ESP32 pure-Rust [[term:PHY]] and mask ROM hooks | none | `cfg_attr(not(test) && (xtensa \|\| none))` | [[phy-hal/overview]] |
| `openmac-ble` | Pure-Rust RW-BLE 5.0 controller and [[term:GATT]] server | none | `cfg_attr(not(test) && (xtensa \|\| none))` | [[ble/overview]] |
| `openmac-sdr` | SDR HAL, ping-pong RX, [[term:CTDO]], FastLock, and `tx-lab` | `tx-lab`, `reserve-two-banks`, `reserve-all-banks` | `cfg_attr(target_os = "none", no_std)` | [[sdr/overview]] |
| `openmac-lte` | LTE Rel-8/9 DL/UL PHY, `LteModem`, [[term:SoftSIM]], and stack | `tx-lab` | `cfg_attr(not(test) && (xtensa \|\| none))` | [[lte/overview]] |
| `openmac-elrs` | ExpressLRS [[term:LoRa]] CSS, [[term:FLRC]], FHSS, and OTA codecs | `tx-lab` | always `#![no_std]` | [[multi-protocol/elrs]] |
| `openmac-rc` | DSMX, FASST, AFHDS-2A, and FrSky D16 RC suite | `tx-lab` | `cfg_attr(not(test), no_std)` | [[multi-protocol/rc-protocols]] |
| `openmac-ism24` | Nordic [[term:ESB]] (1/2 Mbps) and ANT+ [[term:GFSK]] suite | `tx-lab` | always `#![no_std]` | [[multi-protocol/ism24-esb-and-ant]] |
| `openmac-dect` | [[term:DECT]] / NR+ GFSK, TDMA, and MAC (host I/Q only) | `tx-lab` | always `#![no_std]` | [[multi-protocol/dect]] |
| `openmac-ntn` | MSS and 3GPP Rel-17 [[term:NTN]] orbit, SIB19, and burst modem | `tx-lab` | always `#![no_std]` | [[multi-protocol/ntn-satellite]] |
| `openmac-dvbt` | ETSI EN 300 744 2K/8K COFDM / [[term:DVB-T]] decoder | `tx-lab` | always `#![no_std]` | [[multi-protocol/dvbt-cofdm]] |
| `openmac-wifi` | Clean-room `esp_wifi` C-ABI and `esp_netif` wrappers | none | `cfg_attr(not(test) && (xtensa \|\| none))` | [[wifi/esp-wifi-shim-and-netif]] |
| `openmac-app` | Application tasks, CLI, `lte0`, and HTTP OTA server | `tx-lab` (default) | `cfg_attr(not(test) && (xtensa \|\| none))` | [[reference/cli-commands]] |
| `openmac-firmware` | Root `staticlib` linked by ESP-IDF CMake | `app`, `reserve-two-banks`, `tx-lab` | `cfg_attr(not(test) && (xtensa \|\| none))` | [[develop/tx-lab-and-ci]] |

## Core platform and Wi-Fi crates

### `openmac-firmware` (`rust/openmac-firmware/`)

`openmac-firmware` compiles as a single `staticlib` (`libopenmac_firmware.a`) consumed by `components/80211_mac_rust/CMakeLists.txt`. Its `src/lib.rs` re-exports all workspace crates, activates `openmac-app` when `app` is enabled, and forwards `reserve-two-banks` and `tx-lab` to `openmac-sdr` and `openmac-app`.

### `openmac-app` (`rust/openmac-app/`)

`openmac-app` drives device bring-up, networking, OTA updates, and all interactive serial commands across seven modules:

- `main_app.rs`: implements `app_main`, NVS flash initialisation, dual-netif startup (`AP_2` + `MESH_1`), built-in TCP/UDP `iperf` on port `5001`, and the non-blocking serial parser dispatching Wi-Fi, `ble`, `ota`, `csi`, `sdr` (including `sdr tx`), `lte`, and multi-protocol commands.
- `mac.rs`: bridges `esp_netif` interfaces (`WIFI_STA_DEF`, `WIFI_AP_DEF`, `OPENMAC_MESH`), assigns eFuse-derived MAC addresses, runs DHCP or static IPv4, and runs ICMP ping sessions.
- `ota_server.rs`: serves the HTTP/1.1 A/B OTA and remote CLI server on port `8080` with constant-time `X-OTA-Token` checks and MbedTLS SHA-256 verification.
- `lte_netif.rs`: registers the custom raw L3 IPv4 lwIP netstack (`StaticLteNetstackConfig`) for `lte0` (`OPENMAC_LTE`), backed by two `4 × 1,500 B` PSRAM rings and compile-time `build.rs` ABI assertions.
- `lte_cli.rs`: implements `lte scan`, `lte mib`, `lte sib`, `lte attach`, `lte detach`, `lte loopback`, `lte status`, `lte bands`, `lte netif`, and `lte sim`, plus `reflect_icmp_echo` and `tx-lab`-gated `synthesize_prach_dac10`.
- `radio_cli.rs`: dispatches transient Core 1 PSRAM scan jobs for `elrs`, `rc`, `ism`, `dect`, `ntn`, and `dvbt` with WDT-safe yielding and single-negation IQ handling.
- `app_config.rs` and `util.rs`: expose Kconfig defaults and C-runtime helpers.

`rust/openmac-app/Cargo.toml` sets `default = ["tx-lab"]`, while `openmac-firmware` sets `default = []`. See [[develop/tx-lab-and-ci|TX lab gating and CI]] for how CMake features resolve and how to verify `TX_LAB_HW_SYMS=0` on ELF binaries.

### `openmac-idf-sys` (`rust/openmac-idf-sys/`)

`openmac-idf-sys` runs `bindgen 0.69.4` in `build.rs` against ESP-IDF headers and `sdkconfig.h` when `OPENMAC_CONFIG_DIR` is set, or falls back to host mock definitions for Linux tests. Modules `mmio.rs` and `rtos.rs` provide volatile register accessors (`read32`, `write32`, `rmw32`, `set_bits32`, `clear_bits32`) and FreeRTOS `Spinlock` RAII guards.

### `openmac-crypto` (`rust/openmac-crypto/`)

`openmac-crypto` binds MbedTLS ECP (NIST P-256), AES-CMAC, AES-CCM, HKDF, and SHA-256. On Linux hosts, `build.rs` compiles MbedTLS C files from `$IDF_PATH/components/mbedtls/mbedtls/library/` via `cc`; on Xtensa targets, it links against ESP-IDF's MbedTLS component.

### `rust_crate` (`components/80211_mac_rust/rust_crate/`)

`rust_crate` implements the unified pure-Rust 802.11 MAC across 14 modules:

| Module | Scope and hardened behaviour |
| --- | --- |
| `lib.rs` | `rust_mac_task()` allocates `MacRuntime` in Octal PSRAM on ESP32-S3 (internal DRAM fallback; `.dram0.bss` on ESP32). |
| `interface.rs` | Manages the 12-frame smart pool (`2,352 B` internal DMA buffers), `MAC_EVENT_QUEUE_DEPTH = 64` (`16` TX reserve), and double-free panics. |
| `ampdu.rs` | `TxAmpduCollector` retains stalled subframes up to `MAX_AMPDU_FLUSH_RETRIES = 4` (`20 ms` age) before emitting a Compressed [[term:BAR]] to advance RX reorder windows. |
| `rate.rs` | Dynamic HT MCS0 to MCS7 and legacy rate controller; rate-probing failures do not trigger false MCS step-downs. |
| `rsna.rs`, `sta.rs`, `ap.rs` | STA (Open, WPA2, WPA3-SAE), SoftAP (Open, WPA2), and AP+STA; `ApRsna::retransmit_m3` and `Wpa3SaeSta::retry_auth_frame` preserve handshake state on retry. |
| `mesh_node.rs`, `mesh_peering.rs`, `mesh_hwmp.rs`, `mesh_fwd.rs` | IEEE 802.11s SAE Group 19 (H2E/H&P), AMPE AES-SIV, PMF BIP-CMAC-128, HWMP PREQ/PREP/PERR/RANN, proxy updates, and four-address forwarding. |
| `crypto.rs`, `frame.rs`, `types.rs`, `ffi.rs` | Software CCMP-128/BIP/SIV, 802.11 codec (`FrameError`), hardware crypto status, and C-ABI hooks (`include/80211_mac_interface.h`). |

### `openmac-hal`, `openmac-phy`, `openmac-coex`, `openmac-csi`, and `openmac-wifi`

- `openmac-hal` (`hardware.rs`, `hwinit.rs`, `regs.rs`): implements zero-loss TX IRQ accumulation (`PENDING_DMA_INT_CAUSE`), W1C register clears, slot `0` reservation for Management/Control/EAPOL frames, `0x1f` invalid HW crypto slot guard, `FC.Retry` and A-MPDU descriptor re-arming, `change_channel_to_ex()` TX quiesce, and `500 ms` rate-limited `tx_pwctrl_background`. See [[wifi/hal-dma-and-tx-hardening]].
- `openmac-phy` (`common.rs`, `init.rs`, `init_data.rs`, `btbb.rs`, `override_hooks.rs`, `lib_printf.rs`, `esp32s3/*`, `esp32/*`): patches ESP32-S3 (`0x40005c58`) and ESP32 (`0x40004100`) mask ROM tables, adds `phy_track_pll_pause()` refcounting, distinguishes V0 vs V1 TX power ladders (`phy_s3_get_chip_ver`), bounds RFPLL calibration waits (`HW_BUSY_SPIN_LIMIT = 100_000`), and provides BT baseband init. See [[phy-hal/overview]].
- `openmac-coex` (`coex.rs`, `pti.rs`): drives ESP32-S3 hardware PTI registers (`0x6003_5084..0x6003_509c`, `0x6003_32ac`) and packs `PLCP2` / `TX_CONFIG` PTI fields while preserving existing `[3:0]` / `[27:0]` bits. See [[wifi/coex-pti-and-crypto]].
- `openmac-csi` (`csi.rs`, `stream.rs`): extracts inline ESP32-S3 CSI up to `640` bytes, decodes HT/legacy CFO, latches live AGC gain, and streams [[term:AQCI]] v1.1 UDP datagrams with 80 MHz stepped-band sweeps. See [[wifi/csi-and-aquila]].
- `openmac-wifi` (`wifi_init.rs`, `wifi_default.rs`, `wifi_api.rs`, `wifi_netif.rs`, `platform/`): exposes `esp_wifi_*`, `WIFI_EVENT`, and `esp_wifi_80211_tx()` (including `+4 B` FCS padding, `RAW_80211_TX_SEQ`, and smart-pool backpressure). See [[wifi/esp-wifi-shim-and-netif]].

## BLE, SDR, and LTE crates

### `openmac-ble` (`rust/openmac-ble/`)

`openmac-ble` drives the ESP32-S3 RivieraWaves RW-BLE 5.0 IP (`0x6003_1000`) across `regs.rs`, `em.rs`, `hw.rs`, `adv.rs`, `scan.rs`, `conn.rs`, and `gatt.rs`, backed by `tests/ble_hw.rs`. Key hardening includes atomic init state (`INIT_UNINIT` / `IN_PROGRESS` / `READY`), volatile Exchange Memory DMA access with fences, 4-bit `pti_prio` clamping, `rxlinklbl` filtering to prevent passive-scan `CONNECT_IND` hijacking, LLCP-reserved `TxQueue` (`4` of `16` slots), cross-core staged adv/scan reconfiguration, `advDelay` PRNG, `ble_set_tx_power` clamping, and up to `8` FSM error recoveries. See [[ble/overview]].

### `openmac-sdr` (`rust/openmac-sdr/`)

`openmac-sdr` exposes 13 modules: `regs.rs`, `lo.rs`, `capture.rs`, `ctdo.rs`, `dsp.rs`, `classifier.rs`, `lte_scan.rs`, `lte_tables.rs`, `probe.rs`, `protocol.rs`, `runtime.rs`, `tx_lab.rs`, and `lib.rs`. `tx_lab.rs` holds pure waveform generators, `TxPermit` validation, V0/V1 power ladders, NCO/Hann shaping, and `tx-lab`-gated 1/2/3-bank `DAC_TRIG_REG` playback (`TxFrontendGuard` in `runtime.rs`). See [[sdr/overview]] and [[sdr/tx-lab-and-dac]].

### `openmac-lte` (`rust/openmac-lte/`)

`openmac-lte` implements a 3GPP Release 8/9 PHY, L2/L3 protocol stack, and SoftSIM across four module trees and three dedicated integration suites (`tests/rrc_nas_3gpp.rs`, `tests/phy_data_plane.rs`, `tests/modem_e2e.rs`):

| Tree / file | Modules and additions |
| --- | --- |
| Root | `error.rs`, `sim_adapter.rs`, `modem.rs` (`LteModem` zero-heap UE engine with `init_in_place`, timers `T300`/`T301`/`T3410`/`T3411`/`T3421`, BSR mapping, HARQ/power integration, and `tx-lab` UL modulation). |
| `phy/` | `crs.rs`, `fft.rs`, `math.rs`, `pbch.rs`, `pdcch_pdsch.rs` (complete `TBS_TABLE_BYTES` `1..=110 PRB`, `64-QAM` soft LLR, multi-CB Turbo, `Dci0Grant`, TDD DwPTS), `turbo.rs`, `viterbi.rs`. |
| `ul/` | `bands.rs`, `harq.rs` (`UlHarqScheduler`, `UlPowerControl`, `plan_retune`), `prach.rs`, `pucch.rs`, `pusch.rs`, `scfdma.rs`, `mod.rs` (`TxPermitToken`). |
| `stack/` | `traits.rs`, `uper.rs` (SIB1/2, RRC setup/security/reconfig/release), `nas.rs` (EMM Attach/TAU/Auth/Security/Info + ESM), `plmn.rs` (`OPERATOR_TABLE` + zero-heap `format_plmn_label`), `l2.rs`, `ue.rs`, `loopback.rs`. |
| `sim/` | `crypto.rs` (`EEA2`/`EIA2`), `milenage.rs`, `profile.rs` (NVS TLV + CLI KV parser), `mod.rs`. |

See [[lte/modem-engine|Modem engine]] and [[lte/nas-emm-esm-and-plmn|NAS EMM, ESM, and PLMN]] for details.

## Multi-protocol radio crates

Six standalone `#![no_std]` crates carry zero external dependencies and gate modulators behind `tx-lab`:

| Crate | Modules | Hardening & TX DSP highlights | Documentation |
| --- | --- | --- | --- |
| `openmac-elrs` | `band.rs`, `fhss.rs`, `flrc.rs`, `link.rs`, `lora.rs`, `math.rs`, `ota.rs` | `LoraModulator::modulate_scaled` & `FlrcModulator::modulate_scaled` DAC10 scaling, `invert_q` TX pre-comp, `SF5..=SF10` validation. | [[multi-protocol/elrs]] |
| `openmac-rc` | `afhds2a.rs`, `dsmx.rs`, `dsp.rs`, `fasst.rs`, `frsky.rs`, `scanner.rs` | Four 2.4 GHz RC demodulators plus `tx-lab` modulators and host I/Q roundtrips. | [[multi-protocol/rc-protocols]] |
| `openmac-ism24` | `ant.rs`, `esb.rs`, `gfsk.rs` | `GfskConfig::validate()`, non-mutating `EsbTx` retry state checks, 0-byte ESB ACKs in Fixed mode, `AntPeriodTracker`. | [[multi-protocol/ism24-esb-and-ant]] |
| `openmac-dect` | `band.rs`, `gfsk.rs`, `mac.rs`, `tdma.rs` | `56`-bit silent guard window, `X_CRC_B_FIELD_BYTES` ETSI §6.2.5.4 subset, `DectGfskConfig::validate()`. | [[multi-protocol/dect]] |
| `openmac-ntn` | `bands.rs`, `error.rs`, `math.rs`, `monitor.rs`, `mss_burst.rs`, `orbit.rs`, `sib19.rs` | RRC (`alpha = 0.4`, span `±4`) pulse shaping & matched filter, `±40 kHz` Doppler search, `leo600`/`leo1200`/`meo8000`/`geo`. | [[multi-protocol/ntn-satellite]] |
| `openmac-dvbt` | `band.rs`, `cofdm.rs`, `interleave.rs`, `math.rs`, `prbs.rs`, `rs.rs`, `tps.rs`, `viterbi.rs` | `qam_map` / `demap_carrier_llrs` validation, `scale_to_iq16_dac10` crest limiting, atomic `conv_encode_punctured` bounds check. | [[multi-protocol/dvbt-cofdm]] |

## Key public types and entry points

Use this index to locate the primary entry structs, state machines, and configuration handles across the workspace:

| Crate | Key public types & functions | Source module |
| --- | --- | --- |
| `rust_crate` | `MacRuntime`, `TxAmpduCollector`, `PeerRateState`, `ApRsna`, `Wpa3SaeSta`, `MeshNode` | `components/80211_mac_rust/rust_crate/src/` |
| `openmac-hal` | `wifi_hardware_task`, `wifi_interrupt_handler`, `transmit_80211_frame`, `openmac_hw_transmit_ampdu_batch`, `hwinit` | `rust/openmac-hal/src/{hardware,hwinit}.rs` |
| `openmac-phy` | `PhyRomFuncs`, `PhyEsp32RomFuncs`, `phy_track_pll_pause`, `phy_s3_get_chip_ver`, `bt_bb_v2_init_cmplx` | `rust/openmac-phy/src/` |
| `openmac-coex` | `openmac_coex_classify_tx_frame`, `openmac_coex_pack_tx_plcp2_pti`, `openmac_coex_tx_prepare` | `rust/openmac-coex/src/{coex,pti}.rs` |
| `openmac-csi` | `openmac_csi_extract_from_dma_buf`, `aquila_encode_aqci_v11`, `aquila_stream_start` | `rust/openmac-csi/src/{csi,stream}.rs` |
| `openmac-wifi` | `esp_wifi_init`, `esp_wifi_80211_tx`, `esp_wifi_internal_tx`, `openmac_wifi_set_mesh_mode` | `rust/openmac-wifi/src/wifi_api.rs` |
| `openmac-ble` | `EmPools`, `ControlStruct`, `TxQueue`, `OpenmacBleStatus`, `openmac_ble_gatt_notify` | `rust/openmac-ble/src/` |
| `openmac-sdr` | `RadioLo`, `FastLockCache`, `PingPongTracker`, `Boxcar8Decimator`, `CtdoState`, `TxPermit`, `TxFrontendGuard` | `rust/openmac-sdr/src/` |
| `openmac-lte` | `LteModem`, `LteModemState`, `LteUe`, `UlHarqScheduler`, `UlPowerControl`, `SoftUsim`, `SimProfile`, `OPERATOR_TABLE` | `rust/openmac-lte/src/` |
| `openmac-app` | `app_main`, `StaticLteNetstackConfig`, `LteNetifSink`, `reflect_icmp_echo`, `select_scan_bands` | `rust/openmac-app/src/` |

## Build-time code generation (`build.rs`)

Eight crates execute build scripts before Rust compilation. `openmac-idf-sys`, `openmac-crypto`, `openmac-wifi`, `openmac-app`, and `rust_crate` invoke `bindgen 0.69` when headers or `sdkconfig.h` are present, while `openmac-phy`, `openmac-ble`, and `openmac-sdr` emit target `cfg(...)` flags from `TARGET` and `OPENMAC_IDF_TARGET`. See [[develop/build-and-test|Build and test]] for host fallback details.

## Workspace test coverage map

Every workspace crate exposes Linux host tests compiled with `std` mocks or pure `no_std` algorithms:

| Crate | Inline unit tests / integration targets | Host test requirements |
| --- | --- | --- |
| `rust_crate` | `ampdu`, `ap`, `crypto`, `frame`, `interface`, `mesh_*`, `rate`, `rsna`, `sta` unit tests | Requires `IDF_PATH` (via `openmac-crypto`) and `libclang` |
| `openmac-idf-sys`, `openmac-phy`, `openmac-hal`, `openmac-coex`, `openmac-csi`, `openmac-wifi` | Host MMIO mocks, PTI packing, AQCI v1.1 encoding, `esp_wifi_80211_tx` and netif hooks | Requires `libclang` for `openmac-wifi` |
| `openmac-ble` | Inline unit tests + `tests/ble_hw.rs` | Zero external dependencies |
| `openmac-sdr` | Pure math, `SramBounds`, `FastLockCache`, `PingPongTracker`, `CtdoState`, `tx_lab` (`--features tx-lab`) | Zero external dependencies |
| `openmac-lte` | Inline PHY/codec/SoftSIM tests + `tests/rrc_nas_3gpp.rs`, `tests/phy_data_plane.rs`, `tests/modem_e2e.rs` | Zero external dependencies (`--features tx-lab` enables UL roundtrips) |
| `openmac-app` | `ota_server`, `lte_netif`, `lte_cli` (`reflect_icmp_echo`, `select_scan_bands`, `synthesize_prach_dac10`) | Requires `IDF_PATH` (transitive `rust_crate`) |
| `openmac-elrs`, `rc`, `ism24`, `dect`, `ntn`, `dvbt` | Pure `no_std` demodulators + `--features tx-lab` modulators | Zero external dependencies |

## Cross-crate dependency graph

All six multi-protocol crates plus `openmac-lte` and `openmac-crypto` carry zero workspace crate dependencies, keeping DSP and cryptographic verification decoupled from ESP-IDF:

| Crate | Direct workspace dependencies | Build-only dependencies |
| --- | --- | --- |
| `openmac-idf-sys`, `openmac-crypto` | None | `bindgen` (`cc` in `openmac-crypto`) |
| `openmac-lte`, `openmac-elrs`, `rc`, `ism24`, `dect`, `ntn`, `dvbt` | None | None |
| `rust_crate` | `openmac-crypto`, `openmac-idf-sys` | `bindgen` |
| `openmac-coex`, `openmac-phy` | `openmac-idf-sys` | None |
| `openmac-ble` | `openmac-idf-sys`, `openmac-phy` | None |
| `openmac-sdr` | `openmac-idf-sys`, `openmac-phy` | None |
| `openmac-csi` | `openmac-idf-sys`, `rust_crate` | None |
| `openmac-hal` | `openmac-coex`, `openmac-csi`, `openmac-idf-sys`, `rust_crate` | None |
| `openmac-wifi` | `openmac-idf-sys`, `openmac-csi`, `openmac-hal`, `rust_crate` | `bindgen` |
| `openmac-app` | `16` direct workspace deps (`15` in `rust/` plus `rust_crate`; `openmac-crypto` transitive) | `bindgen` |
| `openmac-firmware` | `18` workspace deps (`17` required plus optional `openmac-app`) | None |

:::see-also
- [[concepts/architecture|System architecture]]
- [[reference/registers-and-errors|Registers and error lookup]]
- [[develop/build-and-test|Build and test]]
- [[develop/tx-lab-and-ci|TX lab gating and CI]]
:::
