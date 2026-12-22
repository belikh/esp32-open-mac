---
title: LTE stack overview
summary: Clean-room pure-Rust LTE Release 8/9 PHY, SoftSIM, LteModem, and raw L3 lte0 architecture on ESP32-S3.
section: lte
order: 10
icon: signal
audience: developers
status: stable
---

`openmac-lte` implements a clean-room, pure-Rust, `#![no_std]` LTE Release 8/9 User Equipment stack covering physical channels, ASN.1 UPER and NAS codecs, Milenage SoftSIM authentication, `LteModem` state supervision, and an optional `tx-lab` uplink baseband pipeline. `openmac-app` pairs that crate with a custom raw L3 IPv4 `lwIP` network interface (`lte0`) and a ten-subcommand FreeRTOS CLI dispatcher.

Every module compiles without `std` and performs zero heap allocations inside `openmac-lte`. On ESP32-S3 hardware, large capture buffers, Turbo scratch slices, `LteUe`, `LteModem`, and `LteNetifSink` rings sit in 8 MB Octal [[term:PSRAM]] so internal DMA DRAM remains free for Wi-Fi and BLE. Default firmware builds compile with `tx-lab` disabled and emit zero cellular RF transmit instructions.

::graphic rule/end

## Crate layout and module boundaries

`rust/openmac-lte/src/lib.rs` sets `#![cfg_attr(all(not(test), any(target_arch = "xtensa", target_os = "none")), no_std)]` and exports six top-level modules alongside `Iq16`, `LteError`, and `LteResult`. `Iq16` stores signed 16-bit complex baseband samples (`pub i: i16`, `pub q: i16`) in standard `I + jQ` orientation because `openmac-sdr` removes hardware spectral inversion before handing captures to LTE demodulators.

| Module | Source path | Responsibility |
| --- | --- | --- |
| `phy` | `rust/openmac-lte/src/phy/` | Downlink math, radix-2 FFT/OFDM, CRS channel estimation, TBCC Viterbi, Turbo Max-Log-MAP, `PBCH`/`MIB`, `PCFICH`, `PHICH`, `PDCCH`, `PDSCH`, and TDD DwPTS. |
| `ul` | `rust/openmac-lte/src/ul/` | Band specifications, SC-FDMA mixed-radix DFT and DM-RS, `PRACH` Formats `0..=4`, `PUCCH` `1/1a/1b/2`, `PUSCH`, `UlHarqScheduler`, `UlPowerControl`, and `TxPermitToken`. |
| `stack` | `rust/openmac-lte/src/stack/` | Security and USIM traits, `PLMN` lookup table, ASN.1 `UPER` (`SIB1`/`SIB2`/RRC), `MAC`/`RLC`/`PDCP`, `NAS` EMM/ESM codecs, `LteUe`, and `FakeEnodeB` loopback. |
| `modem` | `rust/openmac-lte/src/modem.rs` | Zero-heap `LteModem` engine combining `LteUe`, `UlHarqScheduler`, `UlPowerControl`, `CellInfo`, `ModemTimers`, and `ModemStats`. |
| `sim` | `rust/openmac-lte/src/sim/` | Pure-Rust `AES-128`, `AES-128-CMAC`, `SHA-256`, `HMAC-SHA256`, `EEA2`/`EIA2`, TS 33.401 `KDF`, TS 35.206 `Milenage`, and `SimProfile` KV/TLV parser. |
| `sim_adapter` | `rust/openmac-lte/src/sim_adapter.rs` | `SimCrypto`, `SoftUsim`, `plmn_to_stack_id`, and `ZeroizingKey` bridging `sim` onto `stack::traits`. |

In `rust/openmac-app/src/`, two modules integrate `openmac-lte` with ESP-IDF and `openmac-sdr`. `lte_netif.rs` implements the `IpSink` bridge (`LteNetifSink`) and the `StaticLteNetstackConfig` raw L3 IPv4 `lwIP` adapter. `lte_cli.rs` drives `lte scan`, `lte mib`, `lte sib`, `lte attach`, `lte detach`, `lte loopback`, `lte status`, `lte bands`, `lte netif`, and `lte sim` across Core 1 PSRAM-backed tasks.

For step-by-step bench commands and hardware capture recipes, see [[guides/sdr-and-lte|SDR capture and LTE receiver]]. For a compact list of CLI syntax and output lines, see [[reference/cli-commands|CLI commands]].

::graphic rule/end

## Build configuration and feature gates

`rust/openmac-lte/Cargo.toml` declares zero external crate dependencies (`[dependencies]` is empty) and one optional feature, `tx-lab = []`. On host targets, `std` is linked automatically for `cargo test` runs, while Xtensa ESP32 and ESP32-S3 builds compile strictly under `#![no_std]` against `core`.

`rust/openmac-app/build.rs` emits four `rustc-cfg` flags that control how `lte_netif.rs` and `lte_cli.rs` compile for firmware versus host unit tests:

| Cfg flag | Source condition in `build.rs` | Effect on LTE modules |
| --- | --- | --- |
| `openmac_target_esp32s3` | `TARGET == "xtensa-esp32s3-none-elf"` or `OPENMAC_IDF_TARGET == "esp32s3"`. | Enables live RF CLI handlers (`lte scan`, `lte mib`, `lte sib`, `lte attach`) and Core 1 pinning. |
| `openmac_has_app_bindings` | `OPENMAC_IDF_INCLUDE_FILE` exists on Xtensa or RISC-V target. | Compiles `lte_netif::device` and `lte_cli::device` against ESP-IDF, `lwIP`, FreeRTOS, and NVS C symbols. |
| `openmac_netif_recv_ret` | `#define CONFIG_ESP_NETIF_RECEIVE_REPORT_ERRORS 1` in `sdkconfig.h`. | Selects the `esp_err_t`-returning signature of `lte_lwip_input` matching ESP-IDF v5 `input_fn_t`. |
| `tx-lab` | Explicit Cargo feature on `openmac-lte`, `openmac-sdr`, and `openmac-app`. | Unlocks `TxPermitToken::issue_lab_permit()`, uplink modulators, and `lte attach` PRACH TX bursts. |

Because `bindgen 0.69.5` emits forward-declared `struct netif` and anonymous-union `struct esp_netif_netstack_config` as empty `{ _address: u8 }` structs, `openmac-app/build.rs` exports 11 typed `APP_NETIF_*` constants directly from C `offsetof`, `sizeof`, and `_Alignof` expressions in `app_wrapper.h`. `lte_netif.rs` verifies `StaticLteNetstackConfig` size, alignment, `init_fn` offset, and `input_fn` offset at compile time before calling `esp_netif_new`.

::graphic rule/end

## Shared error model and CLI diagnostics

`rust/openmac-lte/src/error.rs` defines the `LteError` enum (`#[derive(Clone, Copy, Debug, PartialEq, Eq)]`) and `type LteResult<T> = core::result::Result<T, LteError>`. Every layer from `phy::fft` up to `LteModem` and `LteNetifSink` propagates this single enum without panic unwinding or heap-allocated error strings.

| Variant | CLI string (`lte_err_name`) | Trigger conditions across layers |
| --- | --- | --- |
| `InvalidArg` | `invalid_arg` | Out-of-range PCI (`> 503`), `i_tbs > 26`, invalid PRB count, invalid IPv4 header or MTU outside `20..=1500`, invalid `SQN > SQN_MAX`, or non-power-of-two FFT size. |
| `BufferTooShort` | `buffer_too_short` | Input IQ capture shorter than `cp.subframe_samples(n_fft)`, truncated `UPER`/`NAS` byte slice, or short LLR slice for `PBCH`/`PUSCH`. |
| `BufferTooSmall` | `buffer_too_small` | Caller scratch slice or output byte buffer smaller than required, full `PacketRing<4>` FIFO (`4` slots), or full 16-slot `RlcAmEntity` window. |
| `CrcMismatch` | `crc_mismatch` | Failed `PBCH` CRC-16 antenna-mask check (or soft score `<= 0.48`), failed `PDSCH`/`PUSCH` CRC-24A/B, or failed IPv4/UDP/TCP header checksum. |
| `AuthFailed` | `auth_failed` | Constant-time `MAC-A` mismatch in `Milenage`, bad `NAS` `EIA2` MAC in `unwrap_nas_security`, bad `PDCP` `MAC-I` on `SRB1`, or replayed `UE` capabilities mismatch. |
| `SqnSyncFailure` | `sqn_sync_failure` | Valid `MAC-A` paired with a stale or out-of-window `SQN` (`> SQN_DELTA` or replayed `IND` slot), signalling the caller to send `AUTS` resynchronisation. |
| `Unsupported` | `unsupported` | `EEA1`/`EEA3` or `EIA1`/`EIA3` requested, `num_ports > 1` on unsupported slot estimator, `QPP` length outside the 188-entry table, or `CyclicPrefix::Extended` on PUCCH. |
| `NotFound` | `not_found` | No matching `RNTI` grant found in `PDCCH` blind search, `decode_mib_from_stream` exhausted candidates, or `MacRar::decode_matching` missed `RAPID`. |
| `InvalidState` | `invalid_state` | Out-of-order `LteUe` or `LteModem` transition, `lte0` packet injection while detached, or TDD subframe slot query on an incompatible subframe direction. |
| `ParseError` | `parse_error` | Malformed ASN.1 `UPER` stream, bad `RIV`, invalid BCD mobile digit, malformed `SimProfile` KV/TLV record, or unexpected `NAS` message discriminator. |

When `lte_cli.rs` reports a failure in `lte sim`, `lte mib`, `lte sib`, or `lte attach`, `lte_err_name()` maps the `LteError` variant to the lowercase snake-case string in the middle column. Functions inside `lte_netif.rs` translate `LteError::InvalidState` to `APP_ESP_ERR_INVALID_STATE`, `LteError::InvalidArg` to `APP_ESP_ERR_INVALID_ARG`, and `LteError::BufferTooSmall` to `APP_ESP_ERR_NO_MEM` when called from the `lwIP` driver hook.

::graphic rule/end

## End-to-end downlink and uplink data flow

Both live RF monitoring and the on-device loopback self-test traverse the same `openmac-lte` protocol modules, changing only the RF front-end boundary at the bottom of the stack.

### Downlink path from dump engine to `lwIP`

1. **Baseband capture**: On ESP32-S3, `openmac-sdr` alternates Bank 2 (`0x3fcd0000`) and Bank 1 (`0x3fcc0000`) at `16 MS/s`, decimating to `2.0 MS/s` via `Boxcar8Decimator` (removing `DUMP_CONFIG_IQ` spectral inversion once) and resampling `24:25` to `1.92 MS/s` `Iq16` pairs in PSRAM. For `15/25/50 PRB` SIB captures, `burst_capture_raw` pulls a `1.024 ms` `16 MS/s` Bank 2 burst and resamples linearly to `(n_fft * 15_000)` Hz while negating `Q`.
2. **Synchronisation and broadcast PHY**: `openmac_sdr::lte_scan::scan_lte_1p92m_detailed` identifies `PCI`, duplex mode, CFO, and PSS sample offset. `decode_mib_from_stream` recovers the `24`-bit `Mib`, antenna port count (`1`, `2`, or `4`), `SFN`, and subframe-0 offset. `decode_dl_data_subframe` (or `decode_dl_subframe_tb`) then runs `PCFICH`, `PDCCH` blind search, `PDSCH` soft LLR demapping, and multi-code-block Turbo decoding to emit `SIB1`, `SIB2`, `RAR`, or unicast `DL-SCH` MAC PDUs.
3. **L2/L3 and `lte0` delivery**: `LteModem::on_dl_mac_pdu` passes the MAC PDU into `LteUe::on_dl_mac_pdu`, which demultiplexes `LCID` channels, applies MAC Timing Advance commands, reassembles `RLC AM` segments, unprotects `PDCP` (`EEA2` + `EIA2`), processes `RRC` and `NAS` messages, and pushes decrypted IPv4 packets to `IpSink::on_dl_ipv4`. `lte_netif_deliver_dl_ipv4` injects each validated IPv4 packet straight into `lwIP` via `esp_netif_receive` -> `lte_lwip_input` -> `netif->input` (or buffers it in the `4 x 1500 B` PSRAM `dl_ring` if the driver is not yet started).

### Uplink path from `lwIP` to `DAC10`

1. **Packet capture and validation**: `lwIP` sends outbound IPv4 packets through `lte_lwip_output`, which linearises chained `pbuf` lists via `pbuf_copy_partial` into a single `1500`-byte PSRAM buffer (`S_LTE_TX_SCRATCH`) guarded by `S_LTE_TX_SCRATCH_BUSY`, then calls `esp_netif_transmit`. `lte_driver_transmit` invokes `LteNetifSink::queue_ul_ipv4`, enforcing IPv4 version `4`, `20 <= IHL <= total_len <= bearer.mtu <= 1500`, and pushing into the `4 x 1500 B` PSRAM `ul_ring`.
2. **Protocol framing and BSR**: `LteModem::poll_ul_mac_pdu` checks that `RlcAmEntity` has enough contiguous TX slots for a full MTU packet (`11` segments at `DEFAULT_DRB_PDU_BYTES = 140` B) before popping `IpSink`, protecting packets from drops under back-pressure. It enciphers the IPv4 payload in `PdcpDrbEntity`, segments it into `RlcAmEntity`, and multiplexes a 1-byte `MacShortBsr` CE (`LCID 29`) alongside the `DRB1` or `SRB1` payload.
3. **HARQ scheduling and `tx-lab` modulation**: `UlHarqScheduler` tracks synchronous FDD (`8` processes) or TDD (`1..=7` processes) grants, applies RAR and MAC CE Timing Advance (`N_TA` up to `1282`), and builds `RetunePlan`. Only when compiled with `tx-lab` and given a `TxPermitToken` do `synthesize_prach_tx` and `pusch_tx_subframe` produce baseband `Complex32` waveforms, which `scale_and_clip_to_dac10` converts into signed 10-bit `[-511..=511]` DAC pairs.

::graphic rule/end

## Memory placement, `.rodata` tables, and stack discipline

Xtensa ESP32-S3 tasks enforce tight internal stack limits, and the `openmac_cli` command task keeps stack usage below `3 KiB`. Both static `.rodata` compression and explicit PSRAM placement prevent `openmac-lte` from exhausting internal DRAM.

### Compact `.rodata` lookup tables

Rather than generating large runtime tables in RAM, `openmac-lte` stores complete 3GPP tables in `.rodata` flash using compact symmetry rules:

| Table symbol | File | Size in `.rodata` | Contents |
| --- | --- | --- | --- |
| `TBS_TABLE_BYTES` | `phy/pdcch_pdsch.rs` | `5,940` B (`27 x 110` `u16`) | Complete TS 36.213 Table 7.1.7.2.1-1 (`TBS / 8` bytes, max `9,422` B = `75,376` bits). |
| `QPP_TABLE` | `phy/turbo.rs` | `1,128` B (`188 x 3` `u16`) | All 188 TS 36.212 Table 5.1.3-3 `(K, f1, f2)` rows (`K = 40..=6144`). |
| `TABLE_5_7_2_4_EVEN` | `ul/prach.rs` | `838` B (`419` `u16`) | Halved TS 36.211 Table 5.7.2-4 roots (`N_ZC = 839`), exploiting `u_{2i+1} = 839 - u_{2i}`. |
| `PHI_24` | `ul/scfdma.rs` | `720` B (`30 x 24` `i8`) | All 30 TS 36.211 Table 5.5.1.2-2 DM-RS phase rows (`N_RB = 2`). |
| `PHI_12` | `ul/scfdma.rs` | `360` B (`30 x 12` `i8`) | All 30 TS 36.211 Table 5.5.1.2-1 DM-RS phase rows (`N_RB = 1`). |
| `SBOX` | `sim/crypto.rs` | `256` B (`[u8; 256]`) | Compile-time `GF(2^8)` FIPS 197 AES forward S-box (`0` static RAM). |
| `OPERATOR_TABLE` | `stack/plmn.rs` | `45` `OperatorInfo` entries | Static MCC/MNC directory covering AU, NZ, US, GB, CA, DE, FR, JP, SG, and 3GPP/lab networks. |

### In-place PSRAM allocation and `O(1)` stack bounds

Every large state container provides an unsafe in-place initialiser (`RlcAmEntity::init_in_place`, `LteUe::init_in_place`, `FakeEnodeB::init_in_place`, and `LteModem::init_in_place`). Calling `LteModem::new()` on the stack would stage roughly `20 KiB` of `RlcAmEntity` reassembly and retransmission slots (`16` TX slots and `16` RX slots of `256` B each across `SRB1` and `DRB1`). Instead, `lte_cli.rs` allocates PSRAM via `heap_caps_calloc(1, size, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT)` and initialises the struct directly at the returned pointer using `core::ptr::write_bytes` and `core::ptr::write`.

Heavy baseband arrays are always borrowed through caller-owned slices. `TurboScratch` (`ext`, `ext_tmp`, `alpha_cp`), `PuschScratch`, `PuschTxScratch`, and `decode_dl_data_subframe` accept PSRAM-allocated buffers from the caller (`lte_cli.rs::try_decode_sib_subframe` allocates `fft_work`, `rx_grid`, `h0_grid`, `h1_grid`, `reg_scratch`, `llr_ptr`, `s0/s1/s2`, `ext/ext2`, `alpha_cp`, and `bits_ptr` in PSRAM and frees all of them before returning). Inside `phy::turbo`, the sliding-window Max-Log-MAP BCJR stores forward metrics every `TURBO_WIN = 32` steps so per-frame local stack stays under `1.2 KiB`. Inside `phy::pdcch_pdsch`, `CrsSymEstimator` computes 4-port `CRS` channel estimates on the fly using `O(1)` stack (~120 bytes) rather than allocating an extra `1200`-element complex vector for `100 PRB` grids.

`lte_netif.rs` similarly places `LteNetifSink` (`12,000` B of `PacketRing<4>` slots plus `LteBearerState`) and `S_LTE_TX_SCRATCH` (`1,500` B) in Octal PSRAM. Heavy CLI operations run on Core 1 FreeRTOS tasks whose stack sizes and watermarks are tracked via `uxTaskGetStackHighWaterMark`:

| Task name | Stack size (bytes) | Core | Purpose and PSRAM allocation |
| --- | --- | --- | --- |
| `lte_loop` | `12_288` | `1` (or `TSK_NO_AFFINITY`) | Runs on-device `ts35.207-set1` Milenage, `AUTS` resync, `EEA2`/`EIA2`, UDP, TCP, and detach loopback. |
| `lte_session` | `12_288` | `1` (or `TSK_NO_AFFINITY`) | Runs persistent `lte loopback netif` / `lte attach loopback` session bridging `lte0` to `FakeEnodeB` and ICMP echo reflection. |
| `lte_mib` | `18_432` | `1` | Runs up to 3 ping-pong `1.92 MS/s` captures and `decode_mib_from_stream` across 1, 2, and 4 ports. |
| `lte_sib` | `20_480` | `1` | Decodes `MIB`, then decodes `SIB1`/`SIB2` across `6 PRB` stream or up to 5 phase-staggered wideband bursts. |
| `lte_scan` | `20_480` | `1` | Sweeps selected bands (`b40`, `b41`, `b38`, `b7`, `b1`, `b3`, `all`) storing up to `MAX_SCAN_HITS = 64` entries. |
| `lte_attach` | `20_480` | `1` | Captures live `MIB`/`SIB1`/`SIB2`, runs `LteUe::select_cell`, and handles `tx-lab`-gated `PRACH` synthesis and `RAR` monitoring. |

::graphic rule/end

## Hardware RF boundaries on ESP32-S3

Passive LTE reception and active uplink experiments on ESP32-S3 are bounded by two physical chip properties rather than software shortcuts: the RFPLL tuning window and the dump-engine sampling rate.

`rust/openmac-lte/src/ul/bands.rs` sets the validated RFPLL range to `ESP32S3_RFPLL_MIN_MHZ = 2000` through `ESP32S3_RFPLL_MAX_MHZ = 2800` MHz. Band 40 TDD (`2300..=2400 MHz`) and Band 41 TDD (`2496..=2690 MHz`) sit inside that window on both downlink and uplink and require no external duplexer because DL and UL alternate in time. Band 7 FDD (`2620..=2690 MHz` DL, `2500..=2570 MHz` UL) also fits inside `2000..=2800 MHz`, so a single LO can attempt half-duplex FDD with a `120 MHz` fast-lock retune delta. Band 1 (`2110..=2170 MHz` DL, `1920..=1980 MHz` UL) is downlink-only on native hardware. Band 3 (`1805..=1880 MHz` DL, `1710..=1785 MHz` UL) sits below `2000 MHz`, although `openmac-sdr` reaches `1842..=1880 MHz` downlink via the `5/6` LO divider (`lte scan b3` sweeps `1845..=1880 MHz`).

The second boundary is the `16 MS/s` baseband dump engine (`DUMP_CTRL_REG` at `0x6003_3d5c`) paired with `64 KiB` (`16,384`-word) SRAM banks:

- **6 PRB (1.4 MHz)**: Requires `1.92 MS/s` (`N_FFT = 128`), which fits continuously inside dual-bank ping-pong capture (`openmac_sdr_pingpong_capture_1p92m`, up to `40 ms` contiguous). Full `PBCH`, `PCFICH`, `PDCCH`, and `PDSCH` decoding runs across arbitrary contiguous frames.
- **15, 25, and 50 PRB (3, 5, 10 MHz)**: Require `3.84`, `7.68`, and `15.36 MS/s` (`N_FFT = 256`, `512`, `1024`). Because ping-pong decimation fixes the stream at `1.92 MS/s`, `lte_cli.rs` switches to `burst_capture_raw` (`16 MS/s` single Bank 2 burst of `16,384` samples = `1.024 ms`) phase-staggered across up to 5 windows (`compute_sib1_stagger_delays_ms`) and resampled to `(n_fft * 15_000)` Hz.
- **75 and 100 PRB (15 and 20 MHz)**: Require `23.04` and `30.72 MS/s` (`N_FFT = 2048`). `PBCH`/`MIB` always occupies the central 6 PRBs (`72` subcarriers = `1.08 MHz`), so `lte mib` decodes 100 PRB cells such as live `2160 MHz` Band 1 `PCI 151` from the `1.92 MS/s` ping-pong stream. Conversely, `PCFICH` and `PDCCH` spread across all `100 PRB`, exceeding the `16 MS/s` hardware Nyquist span, so `lte sib` and `lte attach` reject `dl_bw_prb > 50` instead of fabricating a partial decode.

::graphic rule/end

## Default rx-only safety gate (`tx-lab`)

`rust/openmac-lte/Cargo.toml` defines one optional Cargo feature, `tx-lab = []`, disabled by default. In `rust/openmac-lte/src/ul/mod.rs`, `TxPermitToken` (aliased as `PrachPermit`) is a zero-sized struct with a private field (`_private: ()`). Outside `#[cfg(any(test, feature = "tx-lab"))]`, `TxPermitToken` has no public constructor.

Every baseband transmit synthesiser in `openmac-lte` (`transform_precode`, `insert_cp`, `scfdma_mod_symbol`, `scfdma_mod_slot`, `synthesize_prach_tx`, `modulate_pucch_format1_grid`, `modulate_pucch_format2_grid`, `modulate_pucch_subframe`, `pusch_tx_subframe`, `LteModem::synthesize_prach_iq`, and `LteModem::modulate_ul_subframe`) carries `#[cfg(any(test, feature = "tx-lab"))]` and requires `&TxPermitToken`. Default firmware builds therefore contain zero LTE transmit modulation symbols, while host `cargo test` builds exercise every TX-to-RX loop cleanly. Even when `openmac-app` is compiled with `--features tx-lab`, `openmac_sdr_tx_iq_burst` in `openmac-sdr` enforces `validate_tx_permit()` (`explicit_tx_enabled`, `shielded_lab_confirmed`, `band_authorised`, `operator_ack`) before touching any TX register, as documented in [[sdr/tx-lab-and-dac|SDR TX lab and DAC]].

::graphic rule/end

## Subsystem guide and verification suite

Follow the LTE pipeline from downlink I/Q capture through protocol state machines and OS networking across the pages below:

| Page | Focus |
| --- | --- |
| [[lte/downlink-phy-and-pbch\|Downlink PHY and PBCH]] | `no_std` math, radix-2 OFDM, `CRS` slope-aware estimation, `TBCC` Viterbi, and multi-port `PBCH`/`MIB` decoding. |
| [[lte/pdcch-pdsch-and-tdd\|PDCCH, PDSCH, and TDD]] | `PCFICH`, `PHICH`, `DCI 0/1A/1C`, 64-QAM soft LLRs, `TBS` tables, multi-CB Turbo, and TDD DwPTS. |
| [[lte/uplink-phy-and-harq\|Uplink PHY and HARQ]] | Band profiles, mixed-radix SC-FDMA, ZC `PRACH`, `PUCCH`, `PUSCH`, `UlHarqScheduler`, and `UlPowerControl`. |
| [[lte/rrc-uper-codecs\|RRC UPER codecs and L2]] | `BitWriter`/`BitReader`, `SIB1`/`SIB2`, RRC `CCCH`/`DCCH` codecs, and `MAC`/`RLC`/`PDCP`. |
| [[lte/nas-emm-esm-and-plmn\|NAS EMM, ESM, and PLMN]] | EMM/ESM wire codecs, `EEA2`/`EIA2` NAS wrapper, `GUTI`, GSM-7/UCS-2 names, and `OPERATOR_TABLE`. |
| [[lte/modem-engine\|LteModem engine]] | `LteUe`, `LteModem` states, `ModemTimers`, BSR/SR scheduling, `FakeEnodeB`, and the state machine diagram. |
| [[lte/softsim-and-crypto\|SoftSIM and crypto]] | FIPS 197 AES-128, CMAC, SHA-256, `EEA2`/`EIA2`, TS 33.401 `KDF`, TS 35.206 `Milenage`, and NVS/KV/TLV profiles. |
| [[lte/lte0-netif-and-cli\|lte0 netif and CLI]] | Raw L3 `lwIP` `lte0` bridge, PSRAM rings, `build.rs` ABI assertions, ICMP reflection, and CLI task orchestration. |

Nine integration test suites under `rust/openmac-lte/tests/` and host unit tests in `openmac-app` verify every layer against 3GPP vectors and synthetic AWGN/multipath/CFO channels:

| Test file | Verified invariants |
| --- | --- |
| `phy_dl.rs` | `GoldSeq`, `math` accuracy, radix-2 FFT/OFDM roundtrips (`128..=2048`), `CRS` multipath, `CRC-16/24A/24B`, `TBCC`, 188 `QPP` bijections, Turbo AWGN, and 1/2/4-port `PBCH`/`PCFICH`/`PDCCH`/`PDSCH`. |
| `phy_data_plane.rs` | Complete TS 36.213 MCS/TBS spot checks, 64-QAM 1/2/4-port soft LLRs, FDD/TDD `DCI 0`, `1500 B` multi-CB `PDSCH` and `PUSCH`, and TDD `DwPTS` subframes. |
| `phy_rx_diag.rs` | Weak-signal `PBCH` diagnostics, timing-offset CP phase slopes, and unaligned multi-ms stream scanning. |
| `ul_phy.rs` | Bands/TDD configs, mixed-radix DFT across all `SUPPORTED_UL_N_RB`, `+7.5 kHz` shift, `PRACH` Formats `0..=4` (including restricted sets), `PUCCH` `1/1a/1b/2` and DTX, `PUSCH` multipath, `HARQ` SFN wrap, and `DAC10` clipping. |
| `sim_milenage.rs` | FIPS 197 AES-128, RFC 4493 CMAC, FIPS 180-4 SHA-256, RFC 4231 HMAC, TS 33.401 Annex C `EEA2`/`EIA2` and `KDF`, all 6 TS 35.207 Milenage sets, `SqnWindow`, and `SimProfile` KV/TLV redaction. |
| `stack_loopback.rs` | `UPER` roundtrips, `MAC`/`RLC`/`PDCP` HFN rollover and `RLC` wraparound slot protection, `NAS` security wrapper, `LteUe` state guards, `EEA0`/`EIA0`, and UDP/TCP loopback. |
| `rrc_nas_3gpp.rs` | `OPERATOR_TABLE`, real TS 36.331 `SIB1`/`SIB2`/RRC wire vectors, `AttachAccept` optional IEs, GSM-7/UCS-2 `EMM Information`, `IdentityRequest`, `TAU`, and `AttachReject`. |
| `full_e2e.rs` | Full IQ `PBCH` + `SIB1`/`SIB2` `DCI 1C` decode feeding into `LteUe` and `FakeEnodeB` real-crypto attach, `AUTS` resync, UDP/TCP echo, and detach. |
| `modem_e2e.rs` | `LteModem::init_in_place`, Telstra FDD 1500 B MTU attach/detach, Band 40 TDD HARQ/`T300` recovery, `T3410`/`BSR` table checks, and `tx-lab` `PRACH`/`PUSCH` `DAC10` roundtrips. |
| `lte_netif.rs` / `lte_cli.rs` | Detached `down`/`0.0.0.0` semantics, IPv4/MTU validation, `4 x 1500 B` FIFO back-pressure, direct DL delivery, `format_plmn_cstr`, `compute_sib1_stagger_delays_ms`, and `reflect_icmp_echo`. |

::graphic rule/end

## Public crate export map and memory ownership boundaries

`rust/openmac-lte/src/lib.rs` acts as the sole public facade for `openmac-app` and external host tests, exporting fixed-size types and `no_std`-compatible submodules while isolating all transmit synthesisers behind `tx-lab`.

### File-by-file module inventory

| Source file | Primary abstractions | Allocation & stack strategy |
| --- | --- | --- |
| `src/lib.rs` | Re-exports `Iq16`, `LteError`, `LteResult`, and `phy`, `ul`, `stack`, `modem`, `sim`, `sim_adapter` | Zero runtime state |
| `src/error.rs` | 10-variant `LteError` enum (`InvalidArg` .. `ParseError`) | `Copy`, 1-byte enum, zero strings |
| `src/phy/math.rs` | `Complex32`, `sin_cos_f32`, `sqrt_f32`, `ln_f32`, `log10_f32`, `apply_cfo_correction_slice` | `O(1)` stack, zero `libm` |
| `src/phy/fft.rs` | `fft_radix2_inplace` (`2..=4096`), `CyclicPrefix`, `active_sc_to_fft_bin`, OFDM slot helpers | Operates on caller FFT slice |
| `src/phy/crs.rs` | `GoldSeq`, `crs_v_offset`, `estimate_symbol_channel_freq`, `finish_crs_metrics` | Zero extra `1200`-element grid copy |
| `src/phy/viterbi.rs` | `crc16_bits`, `tbcc_encode`, `CC_INTERCOL_PERM`, `tbcc_decode_viterbi` | `~1.5 KiB` stack (`u64` packed TB) |
| `src/phy/turbo.rs` | `QPP_TABLE` (`188` rows), `TurboScratch`, `turbo_encode`, `turbo_decode`, `decode_pdsch_tb` | `< 1.2 KiB` stack (`TURBO_WIN = 32`) |
| `src/phy/pbch.rs` | `Mib`, `encode_pbch_subframe0`, `decode_mib_from_stream` (1/2/4-port diversity) | Single `[f32; 480]` LLR buffer |
| `src/phy/pdcch_pdsch.rs` | `CrsSymEstimator`, `TBS_TABLE_BYTES`, `decode_pdcch_grants`, `decode_dl_data_subframe`, TDD `DwPTS` | `O(1)` stack 4-port estimator |
| `src/ul/mod.rs` | `TxPermitToken` / `PrachPermit` (`issue_lab_permit` under `cfg(test \| tx-lab)`) | Zero-sized private safety token |
| `src/ul/bands.rs` | `SUPPORTED_BANDS` (`40, 41, 7, 1, 3`), `TDD_UL_DL_CONFIGS`, `tdd_special_subframe_symbols` | `.rodata` tables only |
| `src/ul/scfdma.rs` | Stockham `mixed_radix_dft`, `+7.5 kHz` shift, `PHI_12`, `PHI_24`, UL DM-RS | Caller-owned `work` slice |
| `src/ul/prach.rs` | `TABLE_5_7_2_4_EVEN` (`838 B`), `PrachFormat::Format0..=4`, `O(N_ZC)` DFT, `detect_prach_preamble` | Caller-owned correlation slices |
| `src/ul/pucch.rs` | `PUCCH_RM20_BASIS`, `W_OC_4`, `detect_pucch_format1`, `decode_pucch_format2` | Normal CP; rejects Extended |
| `src/ul/pusch.rs` | `PuschConfig`, `PuschScratch`, `PuschTxScratch`, `pusch_tx_subframe`, `pusch_rx_subframe` | Caller-owned PSRAM slices |
| `src/ul/harq.rs` | `UlHarqScheduler`, `TDD_K_PUSCH_TABLE`, `TDD_K_PHICH_TABLE`, `UlPowerControl`, `scale_and_clip_to_dac10` | `< 1 KiB` scheduler state |
| `src/stack/traits.rs` | `PdcpSecurity`, `NasSecurity`, `UsimAuth`, `IpSink`, `PlmnId`, `BearerInfo`, `zeroize_bytes` | Trait boundary with zeroisation |
| `src/stack/plmn.rs` | `OPERATOR_TABLE` (`45` entries), `lookup_operator`, `format_plmn_label` | Static `.rodata` directory |
| `src/stack/uper.rs` | `BitWriter`/`BitReader`, `Sib1`, `Sib2`, `RrcConnectionRequest`..`RrcConnectionRelease` | Fixed structs, `0` heap |
| `src/stack/l2.rs` | `mac_mux_pdu`/`demux`, `MacRar`, `RlcAmEntity` (`init_in_place`), `PdcpSrbEntity`/`PdcpDrbEntity` | Fixed 16-slot AM rings |
| `src/stack/nas.rs` | `PD_EMM`/`PD_ESM`, `wrap/unwrap_nas_security`, `Guti`, `Attach*`, `Auth*`, `PCO` `0x27`, `GSM-7`/`UCS-2` | `NAS_WORK_MAX = 260` B buffer |
| `src/stack/ue.rs` | `LteUe` (`init_in_place`, `Drop` zeroise, contiguous slot guard ahead of `IpSink`) | In-place PSRAM allocation |
| `src/stack/loopback.rs` | `FakeEnodeB` (`init_in_place`), `ipv4_checksum`, `l4_checksum`, UDP & TCP echo state | Self-contained test peer |
| `src/modem.rs` | `LteModem` (`10` states), `ModemTimers`, `ModemStats`, `BSR_UPPER_BYTES`, `dci0_to_ul_grant` | In-place PSRAM allocation |
| `src/sim/*.rs` | `Aes128`, `Aes128Cmac`, `Sha256`, `HmacSha256`, `eea2`/`eia2`, `kdf`, `Milenage`, `SqnWindow`, `SimProfile` | Volatile zeroise + redacted logs |
| `src/sim_adapter.rs` | `ZeroizingKey<N>`, `SimCrypto`, `SoftUsim`, `plmn_to_stack_id` | Scrubs all keys on `Drop` |

### End-to-End Memory Budget on ESP32-S3 (`8 MB` Octal PSRAM)

Keeping internal `DMA` DRAM clean for Wi-Fi, BLE, and FreeRTOS ISRs dictates every memory choice in `openmac-app`:

| Allocation target | Memory region | Footprint | Lifecycle |
| --- | --- | --- | --- |
| `openmac-lte` `.rodata` tables | Flash (`XIP`) | `~11 KiB` total | Read-only constants (`TBS`, `QPP`, `PRACH`, `DM-RS`, `SBOX`, `OPERATOR_TABLE`) |
| `S_LTE_SINK` (`LteNetifSink`) | Octal PSRAM | `12,000 B` + bearer state | Persistent after `lte_netif_init()` (`2 x 4 x 1500 B` rings) |
| `S_LTE_TX_SCRATCH` | Octal PSRAM | `1,500 B` | Persistent single-packet `pbuf_copy_partial` scratch |
| `LteModem` + `FakeEnodeB` (`lte loopback`) | Octal PSRAM (`heap_caps_calloc`) | `~40 KiB` combined | Allocated on `lte_loop` / `lte_session`, freed cleanly on exit/detach |
| `try_decode_sib_subframe` DSP grids | Octal PSRAM | `~120 KiB` peak (`50 PRB`) | Ephemeral per `lte sib` / `lte attach` burst, freed immediately |
| Core 1 worker stacks (`lte_sib`, etc.) | Internal SRAM (FreeRTOS stack) | `12,288..=20,480 B` | Freed on task deletion; console task itself remains `< 3 KiB` |

### Cross-Layer Data Types and Zero-Copy Conversions

Each stage converts sample or packet formats without intermediate dynamic allocations:

| Boundary | Input representation | Output representation | Scale / Alignment invariant |
| --- | --- | --- | --- |
| `openmac-sdr` -> `phy::pbch` / `pdcch_pdsch` | `&[Iq16]` (`i16` I/Q @ `1.92–15.36 MS/s`) | `&mut [Complex32]` via `ofdm_demod_symbol_iq16` | Normalised by `1 / sqrt(n_fft)`; `I + jQ` polarity restored once |
| `phy` equaliser -> `viterbi` / `turbo` | `Complex32` RE + `CrsSymEstimator` `h` | `f32` soft LLRs (`[-40.0, 40.0]`) | Positive LLR = bit `0`; negative LLR = bit `1` |
| `phy` / `ul` FEC -> `stack::l2` | Packed bit slice or decoded `&mut [u8]` TB | `&[u8]` MAC PDU / `MacSduSlice` | Byte-aligned transport blocks (`tbs_bits % 8 == 0`) |
| `stack::l2` (`PdcpDrbEntity`) -> `IpSink` | Ciphered PDCP PDU (`<= 1502 B`) | Raw IPv4 frame (`<= 1500 B`) | `has_contiguous_tx_slots` checked before `poll_ul_ipv4` |
| `LteNetifSink` <-> `lwIP` | `PacketRing<4>` (`4 x 1500 B` PSRAM) | `struct pbuf` (`PBUF_RAM` / `pbuf_copy_partial`) | `S_LTE_LOCK` held strictly for memcpy inside PSRAM rings |
| `ul::pusch` / `prach` (`tx-lab`) | `&[Complex32]` TX baseband | `&mut [[i16; 2]]` DAC-10 (`-511..=511`) | Radial phase-preserving limiting in `scale_and_clip_to_dac10` |

### Compile-Time vs Runtime Verification Split

Host `cargo test --manifest-path rust/openmac-lte/Cargo.toml` enables `std` and `cfg(test)` automatically, verifying all downlink RX, `UPER`, `NAS`, `Milenage`, `LteModem`, and `tx-lab` TX-to-RX roundtrips on `x86_64` in seconds without ESP32-S3 hardware. Firmware builds omit `tx-lab` by default (`--no-default-features` equivalent) so `TxPermitToken::issue_lab_permit()` does not exist in production binaries, while `cargo test --features tx-lab` on `openmac-app` checks `lte_netif` IPv4 ring backpressure, `lte_cli` wideband staggering, ICMP echo reflection, and `DAC-10` PRACH synthesis cleanly.

### `openmac-app/build.rs` Probe & ABI Guard Sequence

At firmware compile time, `rust/openmac-app/build.rs` reconciles C `ESP-IDF` headers with pure-Rust `no_std` drivers in three deterministic steps:

1. Inspects `TARGET`, `OPENMAC_IDF_TARGET`, `OPENMAC_IDF_INCLUDE_FILE`, and `sdkconfig.h` (`CONFIG_ESP_NETIF_RECEIVE_REPORT_ERRORS`) to emit the four `rustc-cfg` flags (`openmac_target_esp32s3`, `openmac_has_app_bindings`, `openmac_netif_recv_ret`, and pass-through `tx-lab`).
2. Compiles `app_wrapper.h` against the ESP-IDF include tree using `bindgen` / C offset extraction to generate exact `APP_NETIF_STACK_CFG_SIZE`, `APP_NETIF_STACK_CFG_ALIGN`, `APP_NETIF_STACK_LWIP_INIT_OFF`, `APP_NETIF_STACK_LWIP_INPUT_OFF`, `APP_NETIF_STATE_OFF`, `APP_NETIF_MTU_OFF`, `APP_NETIF_FLAGS_OFF`, `APP_NETIF_NAME_OFF`, `APP_NETIF_INPUT_OFF`, `APP_NETIF_OUTPUT_OFF`, and `APP_NETIF_LINKOUTPUT_OFF` constants.
3. Enforces compile-time `const _: () = assert!(...)` layout checks inside `lte_netif.rs`, failing the Rust build immediately if `esp_netif_netstack_config_t` or `struct netif` changes layout across ESP-IDF toolchain updates.

### Concurrency and Global-State Isolation

`openmac-lte` stores **zero** mutable global or `static mut` variables anywhere in `rust/openmac-lte/src/`. All DSP scratches, cryptographic contexts (`Milenage`, `SimCrypto`), L2 rings (`RlcAmEntity`), and modem state (`LteUe`, `LteModem`, `FakeEnodeB`) belong strictly to caller-owned instances, allowing arbitrary concurrent sessions on host tests and Core 1 tasks. All static hardware singletons (`S_LTE_LOCK`, `S_LTE_NETIF`, `S_LWIP_NETIF`, `S_LTE_DRIVER`, `S_LTE_SINK`, `S_LTE_TX_SCRATCH`, and `S_LTE_TX_SCRATCH_BUSY`) live exclusively inside `openmac-app` (`lte_netif::device` and `lte_cli::device`), synchronised by `Spinlock` and atomic flags.

### `LteError` to `ESP-IDF` / `lwIP` Code Translation

| `LteError` (`openmac-lte`) | `lte_cli` tag (`lte_err_name`) | `lte_netif` / `lwIP` mapping |
|---|---|---|
| `InvalidArg` | `invalid_arg` | `APP_ESP_ERR_INVALID_ARG` (`ERR_ARG` on `lwIP` output) |
| `InvalidState` | `invalid_state` | `APP_ESP_ERR_INVALID_STATE` |
| `BufferTooSmall` | `buffer_too_small` | `APP_ESP_ERR_NO_MEM` (`ERR_MEM` when `ul_ring` or scratch busy) |
| `BufferTooShort` | `buffer_too_short` | Rejected before ring enqueue (`ERR_ARG`) |
| `CrcMismatch`, `AuthFailed`, `ParseError`, `SqnSyncFailure`, `Unsupported`, `NotFound` | Snake-case label (`crc_mismatch` .. `not_found`) | Logged cleanly on session/CLI path without crashing `lwIP` |

### Subcommand-to-Module Routing Matrix (`openmac-app`)

Every `lte <subcommand>` entered on the `openmac_cli` console routes cleanly across `openmac-app` and `openmac-lte`:

| CLI subcommand | `lte_cli.rs` worker / handler | Underlying `openmac-lte` / SDR / netif modules |
|---|---|---|
| `lte scan` | `lte_scan` (`20,480` B stack, Core 1) | `openmac_sdr` + `phy::{pbch, pdcch_pdsch}` + `stack::{uper, plmn}` |
| `lte mib` | `lte_mib` (`18,432` B stack, Core 1) | `openmac_sdr` ping-pong + `phy::{fft, crs, viterbi, pbch}` |
| `lte sib` | `lte_sib` (`20,480` B stack, Core 1) | `openmac_sdr` `16 MS/s` burst + `phy::{pdcch_pdsch, turbo}` + `stack::uper` (`Sib1`, `Sib2`) |
| `lte attach` | `lte_attach` + `lte_session` | `ul::{bands, prach}` (`tx-lab`) + `modem::LteModem` + `sim_adapter` + `lte_netif` (`lte0`) |
| `lte detach` | Inline -> `lte_session` signal | `LteModem::initiate_detach()` + `lte_netif_detach_bearer()` |
| `lte loopback` | `lte_loop` / `lte_session` (`12,288` B) | `LteModem` + `FakeEnodeB` + `ts35.207-set1` + `LoopbackSink` / `NetifBridgeSink` + `reflect_icmp_echo` |
| `lte status` / `bands` | Console inline (`< 3` KiB) | `LteSessionMeta` + `ul::bands::SUPPORTED_BANDS` |
| `lte netif` | Console inline (`cli_handle_lte_netif`) | `S_LTE_SINK` (`LteNetifSink` IP/GW/DNS/MTU & `4 x 1500 B` ring stats) |
| `lte sim` | Console inline + `zeroize_cli_args` | `SimProfile` (`parse_kv`/`parse_tlv`) + NVS `openmac_sim/profile` (`<= 192` B) |

:::see-also
- [[lte/downlink-phy-and-pbch|Downlink PHY and PBCH]]
- [[lte/modem-engine|LteModem engine]]
- [[guides/sdr-and-lte|SDR capture and LTE receiver]]
- [[concepts/lte-and-sdr-design|LTE and SDR design]]
:::
