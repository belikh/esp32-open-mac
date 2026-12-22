---
title: lte0 Raw L3 Netif, Build-Time lwIP ABI, and LTE CLI Architecture
summary: Raw L3 lwIP netif integration (OPENMAC_LTE / lte0), build.rs compile-time C struct offset assertions, 12 KB PSRAM packet rings, FreeRTOS stack sizing, wideband SIB resampling, and RF attach orchestration.
section: lte
order: 90
icon: terminal
---

`rust/openmac-app/src/lte_netif.rs`, `rust/openmac-app/build.rs`, and `rust/openmac-app/src/lte_cli.rs` wire `openmac-lte` to the ESP-IDF TCP/IP stack (`lwIP`), SDR DMA capture/transmit pipelines, encrypted NVS storage, and the serial command handler. `lte0` registers as a raw Layer 3 IPv4 network interface (`flags = 0`, `linkoutput = None`) backed by two 4-slot `1500`-byte PSRAM packet rings and compile-time verified `lwIP`/`esp_netif` C struct offsets.

For CLI command syntax and example serial output, read [[reference/cli-commands]]. For bench verification procedures and hardware limitations, read [[guides/sdr-and-lte]] and [[concepts/lte-and-sdr-design]].

## Raw Layer 3 `lte0` Interface (`lte_netif.rs`)

LTE radio bearers (`DRB1`) transport raw IPv4 datagrams without Ethernet MAC headers or Address Resolution Protocol (`ARP`) frames. `lte_netif.rs` registers an `esp_netif` instance whose `lwIP` hooks bypass L2 Ethernet encapsulation completely.

### Interface Configuration and Packet Ring Geometry

| Constant / Field | Value | Role |
|---|---|---|
| `if_key` / `if_desc` | `"OPENMAC_LTE"` / `"lte0"` | ESP-IDF interface registry key and user-facing interface name |
| `lwIP` `name` | `"lt"` (`flags = 0`, `linkoutput = None`) | Raw L3 `netif` without `NETIF_FLAG_ETHARP` or Ethernet broadcast flags |
| `route_prio` | `5` | Static route priority registered during `lte_netif_init` |
| `LTE_NETIF_MTU_MAX` | `1500` B | Maximum IPv4 MTU advertised to `lwIP` (`S_LWIP_NETIF`) |
| `IPV4_MIN_HEADER_LEN` | `20` B | Minimum IPv4 header size enforced by `validate_ipv4_packet` |
| `LTE_NETIF_RING_CAP` | `4` slots | Depth of each fixed `PacketRing<4>` (`4 x 1500 B = 6,000 B` per direction) |
| Total ring PSRAM | `12,000` B | Combined UL + DL ring allocation inside `S_LTE_SINK` (`LteNetifSink`) |

`S_LTE_TX_SCRATCH` allocates a separate single `1500`-byte buffer guarded by `S_LTE_TX_SCRATCH_BUSY: AtomicBool` so `lte_lwip_output` can linearise fragmented `lwIP` `pbuf` chains via `pbuf_copy_partial` before locking `S_LTE_LOCK` (`Spinlock`) to push into `LteNetifSink::ul_ring`.

### `PacketRing<N>`, Validation, and `LteNetifSink`

`PacketRing<const N: usize>`, `validate_ipv4_packet`, `LteBearerState`, and `LteNetifSink` contain zero ESP-IDF C FFI dependencies, allowing host `cargo test` runs to exercise full ring wraparound, MTU checks, and `IpSink` integration deterministically:

1. **`validate_ipv4_packet(pkt: &[u8], mtu: u16) -> Result<(), LteError>`**: Checks `pkt.len() >= IPV4_MIN_HEADER_LEN` (`20`), verifies IP version nibble `pkt[0] >> 4 == 4`, checks header length `(pkt[0] & 0x0F) * 4 >= 20` and `<= pkt.len()`, reads 16-bit IP `Total Length` (`pkt[2..4]`), and rejects truncated slices or packets exceeding `mtu.min(LTE_NETIF_MTU_MAX)`.
2. **Uplink path (`lte_lwip_output` -> `queue_ul_ipv4` -> `IpSink::poll_ul_ipv4`)**: When an ESP-IDF socket (`ping`, `lwIP` UDP/TCP, or `reflect_icmp_echo`) transmits via `lte0`, `lwIP` invokes `lte_lwip_output`. The callback acquires `S_LTE_TX_SCRATCH_BUSY`, flattens the `pbuf` chain into `S_LTE_TX_SCRATCH`, checks `validate_ipv4_packet`, and queues the packet into `ul_ring` under `S_LTE_LOCK`. `NetifBridgeSink::poll_ul_ipv4` later pops queued uplink packets when `LteUe` confirms contiguous `RLC AM` TX slots.
3. **Downlink path (`IpSink::on_dl_ipv4` -> `lte_netif_deliver_dl_ipv4` -> `lte_lwip_input_inner`)**: Downlink IPv4 packets decoded by `PdcpDrbEntity::rx_unprotect` pass through `NetifBridgeSink::on_dl_ipv4` into `lte_netif_deliver_dl_ipv4`. If `lte0` is active (`started`), `esp_netif_receive` injects the frame directly into `lte_lwip_input_inner`, which allocates a `PBUF_RAM` (`PBUF_RAW`), copies bytes via `pbuf_take`, and delivers the `pbuf` to `openmac_netif_recv_ret`. If the interface is not yet started, packets queue safely in `dl_ring` (`accept_dl_direct` vs `dl_ring`).

```text
lte0 Data-Plane Path (Raw L3 lwIP <-> openmac-lte)
lwIP IPv4 Socket
  ├── TX ──► lte_lwip_output ─► S_LTE_TX_SCRATCH (1500B) ─► ul_ring (4x1500B)
  │                                                             │
  │                                              NetifBridgeSink::poll_ul_ipv4
  │                                                             ▼
  │                                              LteUe DRB1 (PDCP -> RLC AM -> MAC)
  │                                                             │
  └── RX ◄── lte_lwip_input_inner ◄─ esp_netif_receive ◄─ NetifBridgeSink::on_dl_ipv4
             (PBUF_RAM + pbuf_take)    (else dl_ring)
```

### Bearer Lifecycle Hooks

- **`lte_netif_init()`**: Allocates `S_LTE_NETIF`, `S_LTE_DRIVER`, and `S_LTE_SINK`, installs `StaticLteNetstackConfig`, and registers `OPENMAC_LTE` / `lte0` with `esp_netif`.
- **`lte_netif_attach_bearer(bearer: &BearerInfo)`**: Configures `esp_netif` IPv4 address, netmask, gateway (`bearer.gw`), and primary DNS (`bearer.dns1`), updates `S_LWIP_NETIF` MTU (`bearer.mtu.min(LTE_NETIF_MTU_MAX)`), and marks the interface started and connected (`action_start`).
- **`lte_netif_detach_bearer()`**: Clears bearer state inside `LteNetifSink` (`detach_bearer`), flushes pending rings, and notifies `esp_netif` action-stop so `lwIP` drops stale routes immediately on detach or `RRC` release.

## Compile-Time lwIP ABI Verification (`openmac-app/build.rs`)

Because `esp-idf-sys` bindings vary across `ESP-IDF` versions and `sdkconfig` options (such as `LWIP_IPV6`, `LWIP_NETIF_API`, or custom hooks), hard-coding raw byte offsets into `struct netif` or `esp_netif_netstack_config_t` risks silent memory corruption on firmware upgrades. `rust/openmac-app/build.rs` prevents ABI skew by inspecting C headers at build time (`clang`/`bindgen` or generated offset probe) and emitting Rust constants checked via compile-time assertions inside `lte_netif.rs`.

| Emitted `build.rs` constant | Checked C layout target | Purpose in `lte_netif.rs` |
|---|---|---|
| `APP_NETIF_STACK_CFG_SIZE` | `sizeof(esp_netif_netstack_config_t)` | Asserts exact size match with `StaticLteNetstackConfig` |
| `APP_NETIF_STACK_CFG_ALIGN` | `_Alignof(esp_netif_netstack_config_t)` | Enforces `#[repr(C)]` alignment match |
| `APP_NETIF_STACK_LWIP_INIT_OFF` | `offsetof(..., lwip.init_fn)` | Verifies `StaticLteNetstackConfig::init_fn` offset |
| `APP_NETIF_STACK_LWIP_INPUT_OFF` | `offsetof(..., lwip.input_fn)` | Verifies `StaticLteNetstackConfig::input_fn` offset |
| `APP_NETIF_STATE_OFF` | `offsetof(struct netif, state)` | Reads driver pointer cleanly during `lte_lwip_output` |
| `APP_NETIF_MTU_OFF` / `APP_NETIF_FLAGS_OFF` / `APP_NETIF_NAME_OFF` | `struct netif::{mtu, flags, name}` | Sets `"lt"`, `flags = 0`, and runtime bearer `mtu` |
| `APP_NETIF_INPUT_OFF` / `APP_NETIF_OUTPUT_OFF` / `APP_NETIF_LINKOUTPUT_OFF` | `struct netif::{input, output, linkoutput}` | Installs `lte_lwip_output` and clears `linkoutput = None` |

Four `const _: () = assert!(...)` guards inside `lte_netif.rs` check `StaticLteNetstackConfig { init_fn, input_fn }` against `APP_NETIF_STACK_CFG_SIZE`, `APP_NETIF_STACK_CFG_ALIGN`, `APP_NETIF_STACK_LWIP_INIT_OFF`, and `APP_NETIF_STACK_LWIP_INPUT_OFF` on every compile. Any mismatch between Rust wrappers and `ESP-IDF` C headers aborts the build before linking firmware.

## LTE CLI Task Architecture and Stack Sizing (`lte_cli.rs`)

DSP FFT buffers, `SIB` turbo decoders, and in-place `LteModem` / `FakeEnodeB` instances exceed the default `esp_console` command-dispatcher stack. `lte_cli.rs` therefore spawns dedicated pinned worker tasks with verified FreeRTOS stack allocations and explicit heap/PSRAM lifetimes:

| Task constant | Stack (bytes) | Commands served & memory rationale |
|---|---|---|
| `LOOPBACK_TASK_STACK` | `12_288` | `lte loopback`: allocates `LteModem` + `FakeEnodeB` via `init_in_place` in PSRAM boxes |
| `SESSION_TASK_STACK` | `12_288` | Long-lived `lte attach` / `lte netif` session pump (`LteSessionMode`) |
| `MIB_TASK_STACK` | `18_432` | `lte mib`: FFT sync, `PBCH` channel estimation, and Viterbi decoding stacks |
| `SIB_TASK_STACK` | `20_480` | `lte sib`: wideband resampling, `PCFICH`/`PDCCH` blind search, and turbo `SIB1`/`SIB2` decoding |
| `SCAN_TASK_STACK` | `20_480` | `lte scan`: multi-band `RSSI` sweeps + full `PSS`/`SSS`/`PBCH`/`SIB` cell probes |
| `ATTACH_TASK_STACK` | `20_480` | `lte attach`: wideband sync, `PRACH` synthesis, and RF burst scheduling |

Session state transitions track cleanly across `LteSessionMode::{Idle, Attached, Loopback}` and `LteSessionMeta`. `lte_err_name(err: LteError) -> &'static str` formats stable error tags in serial responses, and `zeroize_cli_args` scrubs mutable argument vectors inside `lte sim load <kv>`.

## Band Scanning and TDD Priority (`check_attach_band_support`)

`lte_cli.rs` defines `ScanBandRange` entries inside `SCAN_BANDS_ALL` covering Bands `40`, `41`, `7`, `1`, and `3`, with optional Band `38` (`2570–2620 MHz`, subset inside Band `41` `2496–2690 MHz`) selectable via `select_scan_bands`.

When validating whether an arbitrary frequency or cell supports uplink attach on ESP32-S3 (`check_attach_band_support`), `lte_cli.rs` evaluates `ul::bands` rules in strict priority order:

| `AttachBandCheck` variant | Condition & matching bands | Serial / attach behaviour |
|---|---|---|
| `SupportedTdd` | `TDD` inside `2000–2800 MHz` (`Band 40`, `Band 41` / `Band 38`) | Full single-PLL time-switched RX/TX capability (`retune_delta_mhz = 0`) |
| `HalfDuplexFdd` | `FDD` inside `2000–2800 MHz` on both DL and UL (`Band 7`) | Requires `120 MHz` FDD retune and external duplexing |
| `UnsupportedUl` | DL in range but UL `< 2000 MHz` (`Band 1` UL `1920–1980 MHz`) | Reports RX-only compatibility and refuses RF UL transmit |
| `UnknownBand` | Outside all ESP32-S3 RX/TX ranges (`Band 3` or unmapped EARFCN) | Reports unsupported carrier bounds cleanly |

Checking `TDD` bands before `FDD` `Band 7` inside `check_attach_band_support` prevents false duplexer/retune warnings on frequencies between `2620 MHz` and `2690 MHz`, where `Band 41` (`TDD`, `2496–2690 MHz`) overlaps `Band 7` downlink (`2620–2690 MHz`).

## `lte mib`, Staggered `lte sib`, and `lte attach` RF Mechanics

### `lte mib` Frame Alignment (`run_lte_mib_inner`)

`run_lte_mib_inner` executes up to 3 RX captures and resolves physical cell ID, cyclic prefix, [[term:MIB]] bandwidth (`n_rb_dl`), `PHICH` config, and `SFN`:

- Locates `PSS` sample offset `pss_global` inside the `1.92 MS/s` capture buffer.
- Computes the exact subframe-0 modulo phase `base_mod = (pss_global - 832) mod 9600` (because `PSS` sits on the last symbol of slot `0` in FDD subframe `0`/`5`, `832` samples from subframe start at `1.92 MS/s`).
- Passes aligned slots to `phy::pbch` across `4`-frame (`40 ms`) scrambling phases to verify CRC-16 against `1`-port, `2`-port, and `4`-port antenna masks.

### Wideband `lte sib` Staggered Capture (`decode_wideband_sib_staggered`)

Because the ESP32-S3 baseband SDR captures full-bandwidth LTE bursts (`5–20 MHz`) via DMA Bank 2 at `16 MS/s` rather than `15.36 MS/s` (`10 MHz`) or `7.68 MS/s` (`5 MHz`), `decode_wideband_sib_staggered` processes each burst in two deterministic stages:

1. **IQ correction and resampling**: Negates quadrature samples via `q.saturating_neg()` to match complex baseband polarity and linearly resamples the `16 MS/s` Bank 2 capture to the exact LTE FFT sample rate derived from `MIB` `n_rb_dl` (`1.92`, `3.84`, `7.68`, or `15.36 MS/s`).
2. **Staggered `SIB1` capture timing (`compute_sib1_stagger_delays_ms`)**: Because `SIB1` repeats every `20 ms` (`SFN mod 2 == 0`, subframe `5`), sequential capture windows drift if timed blindly after decode latency. `compute_sib1_stagger_delays_ms(subframe0_offset, total_samples, elapsed_us) -> [u32; 5]` schedules five retry sleep offsets `[first_ms, 10, 5, 2, 2]` aligned dynamically against `subframe0_offset` and processing `elapsed_us` so consecutive captures bracket `SF5` reliably across `SI-RNTI` (`0xFFFF`) `PCFICH`/`PDCCH`/`PDSCH` decoding.

### `lte attach` RF Synthesis and Honest Non-Fabrication (`run_lte_rf_attach_inner`)

`run_lte_rf_attach_inner` enforces hardware-honest RF attachment without faking network responses when no live cell answers:

1. Validates carrier band via `check_attach_band_support`, captures `MIB` + `SIB1` + `SIB2` using `decode_wideband_sib_staggered`, and verifies `SIB2` `prach-ConfigIndex`.
2. Selects `PrachFormat::Format0` (`1920` samples @ `1.92 MS/s`, `1.0 ms`) when SDR transmit DMA capacity has `tx_banks >= 3`, or falls back to `PrachFormat::Format4` (`302` samples in TDD `UpPTS`) when TX DMA banks are tighter.
3. Synthesises `preamble_id = 7` into DAC-10 IQ samples via `synthesize_prach_dac10` (`tx-lab`) and dispatches the burst over `openmac_sdr_tx_iq_burst`.
4. Listens for a genuine `RA-RNTI` `PDCCH` + `PDSCH` `MacRar` matching `RAPID = 7`. If no matching RAR arrives within the `SIB2` response window, `run_lte_rf_attach_inner` reports timeout or no-RAR status directly and cleans up session state instead of fabricating synthetic `RRC` or bearer success.

## Local `lte loopback` Benchmarks (`LoopbackSink` and `reflect_icmp_echo`)

`lte loopback` runs self-contained verification using `LteModem` paired against `FakeEnodeB` (`stack/loopback.rs`) and the `ts35.207-set1` test vector:

- **`LoopbackSink`**: Allocates compact `512`-byte DL/UL queues inside PSRAM, feeds `200`-byte UDP datagrams and `TCP` handshake/payload frames through encrypted `DRB1` (`PdcpDrbEntity` -> `RlcAmEntity` -> `MAC`), verifies echoed replies, and executes clean `initiate_detach()` teardown back to `Idle`.
- **`reflect_icmp_echo`**: Helper in `lte_cli.rs` tested directly by unit tests; validates incoming IPv4 ICMP Echo Requests (`IP_PROTO_ICMP = 1`, `ICMP_TYPE_ECHO_REQUEST = 8`), swaps source/destination IPv4 addresses, rewrites `ICMP_TYPE_ECHO_REPLY = 0`, and updates both IPv4 header checksum and ICMP payload checksum cleanly.
- **`NetifBridgeSink`**: Connects `LteModem` to `S_LTE_SINK` (`1500`-byte `lte0` PSRAM rings) when attaching `LteModem` user-plane traffic directly onto `esp_netif` / `lwIP` (`lte attach` / `lte netif`).

## Deep Internals: Ring State Machine, Resampling, and C FFI Hooks

### Spinlock Discipline and `PacketRing<N>` Overflow Accounting

Both `lte_lwip_output` (invoked from the `lwIP` TCP/IP thread) and `NetifBridgeSink::poll_ul_ipv4` (invoked from the Core 1 LTE session task) access `LteNetifSink` concurrently across cores. `lte_netif.rs` prevents tearing and priority inversion by guarding every ring index update with `S_LTE_LOCK` (`Spinlock`) and keeping all `esp_netif` / `pbuf` allocations strictly **outside** the spinlock critical section:

1. **Transmit critical section**: `lte_lwip_output` acquires `S_LTE_TX_SCRATCH_BUSY` (`AtomicBool`) via `compare_exchange` before `pbuf_copy_partial` and copies the `lwIP` chain into `S_LTE_TX_SCRATCH`. It validates IPv4 and MTU bounds outside `S_LTE_LOCK`, holds `S_LTE_LOCK` only during the `ul_ring` memcpy, and then clears `S_LTE_TX_SCRATCH_BUSY`.
2. **Direct vs queued DL delivery**: `lte_netif_deliver_dl_ipv4` first copies the packet out of `DRB1` and checks `started` under `S_LTE_LOCK`. When `lte0` is started, it unlocks `S_LTE_LOCK` immediately and calls `esp_netif_receive` directly on the `lwIP` thread-safe path (`accept_dl_direct`); only when `lte0` is paused or mid-initialisation does it stage the frame inside the `4 x 1500 B` `dl_ring` FIFO.
3. **Zero-allocation FIFO cursors**: `PacketRing<4>` stores fixed `[[u8; 1500]; 4]` payload slots, `[u16; 4]` byte lengths, `head`, `tail`, and `count` indices, returning `LteError::BufferTooSmall` on push when `count == 4` without overwriting unread packets.

```text
Cross-Core Locking & Scratch Ownership (lte_netif.rs)
Core 0 (lwIP tcpip_thread)              Core 1 (lte_session task)
  │                                       │
  ├─ cas(S_LTE_TX_SCRATCH_BUSY: 0 -> 1)   │
  ├─ pbuf_copy_partial -> SCRATCH (1500B) │
  ├─ validate_ipv4_packet(mtu)            │
  ├─ lock(S_LTE_LOCK) ───► ul_ring.push   │
  ├─ unlock(S_LTE_LOCK)                   ├─ lock(S_LTE_LOCK) ──► ul_ring.pop
  └─ store(S_LTE_TX_SCRATCH_BUSY: 0)      └─ unlock(S_LTE_LOCK) ─► PdcpDrbEntity
```

### `build.rs` C FFI Callback Signatures and `struct netif` Patching

Because `StaticLteNetstackConfig` (`#[repr(C)]`) mirrors only `init_fn` and `input_fn` fields verified by `const` assertions, `lte_lwip_init` patches the remaining `lwIP` `struct netif` fields using the C header offsets emitted by `openmac-app/build.rs`:

- Writes `APP_NETIF_MTU_OFF` (`netif->mtu = 1500`, later updated dynamically by `lte_netif_attach_bearer` if `BearerInfo::mtu < 1500`).
- Clears `APP_NETIF_FLAGS_OFF` (`netif->flags = 0`), stripping `NETIF_FLAG_BROADCAST`, `NETIF_FLAG_ETHARP`, and `NETIF_FLAG_IGMP` so `lwIP` sends outbound packets straight to `netif->output` without initiating ARP resolution.
- Writes `"lt"` into `APP_NETIF_NAME_OFF` (`netif->name[0..2]`).
- Installs `lte_lwip_output` into `APP_NETIF_OUTPUT_OFF` (`netif->output`) and writes `NULL` into `APP_NETIF_LINKOUTPUT_OFF` (`netif->linkoutput = None`).
- Reads `APP_NETIF_STATE_OFF` (`netif->state`) inside `lte_lwip_output` to locate the active `esp_netif` handle without relying on global singletons inside the `lwIP` fast path.
- Switches `lte_lwip_input` return type (`void` vs `esp_err_t`) via `#[cfg(openmac_netif_recv_ret)]` so `CONFIG_ESP_NETIF_RECEIVE_REPORT_ERRORS = 1` configurations match `esp_netif`'s `input_fn_t` signature cleanly.

### Staggered `SIB1` Capture Cadence (`compute_sib1_stagger_delays_ms`)

Wideband `16 MS/s` DMA Bank 2 captures span `16,384` samples (`1.024 ms`), covering slightly more than one `1.0 ms` LTE subframe. Because `SIB1` broadcasts only in subframe `5` of even radio frames (`SFN mod 2 == 0`, repeating every `20 ms`), catching subframe `5` cleanly requires tracking exact `subframe0_offset` and decode latency (`elapsed_us`):

1. `compute_sib1_stagger_delays_ms(subframe0_offset, total_samples, elapsed_us)` computes the phase inside the `20 ms` (`19,200` @ `0.96 MS/s` / `38,400`-sample) `SIB1` cycle from `subframe0_offset` and `total_samples`.
2. It returns `[first_ms, 10, 5, 2, 2]`: `first_ms` sleeps until immediately ahead of the next `SF5` boundary after subtracting host/SDR decode time `elapsed_us`, while `[10, 5, 2, 2]` millisecond micro-staggers sweep across +/-1 subframe around `SF5` if clock drift or `10 ms` parity uncertainty (`SFN % 2`) shifts the window.
3. For each captured `1.024 ms` burst, `decode_wideband_sib_staggered` applies `q.saturating_neg()`, resamples linearly from `16.0 MS/s` to `n_fft * 15_000` Hz (`3.84`, `7.68`, or `15.36 MS/s`), runs `decode_dl_data_subframe` searching `SI-RNTI` (`0xFFFF`), and branches into `SIB1` and `SIB2` `UPER` decoders.

### `reflect_icmp_echo` Packet Rewrite and `lte_netif` / `lte_cli` Test Matrix

`reflect_icmp_echo(req: &[u8], resp: &mut [u8]) -> Option<usize>` exercises full IPv4 and ICMP checksum verification in pure Rust for `lte loopback netif` ping testing:

- Validates `req.len() >= 28` (`20`-byte IPv4 header + `8`-byte ICMP header), IPv4 version `4`, `IHL >= 20`, `req[9] == IP_PROTO_ICMP` (`1`), and `req[ihl] == ICMP_TYPE_ECHO_REQUEST` (`8`).
- Copies the frame into `resp`, swaps `src_ip` (`12..16`) and `dst_ip` (`16..20`), sets ICMP type to `ICMP_TYPE_ECHO_REPLY` (`0`), clears IPv4 header checksum (`10..12`) and ICMP checksum (`ihl + 2..ihl + 4`), and recomputes both RFC 1071 ones-complement checksums cleanly.

Host `cargo test` unit suites in `lte_netif.rs` and `lte_cli.rs` verify:

| Test domain (`openmac-app`) | Invariants verified |
| --- | --- |
| `lte_netif` bearer defaults & validation | Detached interface reports down / `0.0.0.0`; IPv4 version, `IHL < 20`, truncated length, and MTU `> 1500` return `InvalidArg` |
| `lte_netif` ring back-pressure | `PacketRing<4>` holds 4 full `1500`-byte frames, rejects the 5th with `BufferTooSmall`, preserves FIFO order, and recovers after pop |
| `lte_netif` DL direct vs ring delivery | Started bearer triggers `accept_dl_direct`; stopped bearer buffers cleanly into `dl_ring` |
| `lte_cli` band checks | `check_attach_band_support` classifies Band 40/41/38 as `SupportedTdd` (prioritised over Band 7 overlap), Band 7 as `HalfDuplexFdd`, Band 1 as `UnsupportedUl`, and Band 3 as `UnknownBand` |
| `lte_cli` staggering & ICMP echo | `compute_sib1_stagger_delays_ms` hits `[first_ms, 10, 5, 2, 2]`; `reflect_icmp_echo` produces valid `ICMP_TYPE_ECHO_REPLY = 0` frames; `format_plmn_cstr` & `zeroize_cli_args` scrub secrets |

### `ScanBandRange` Sweep Plan and `LteSessionMeta` Concurrency

`lte_cli.rs` manages RF scanning bands and asynchronous modem sessions with explicit bounds so background tasks never collide over SDR DMA ownership or stale session pointers:

| Constant / Type | Value / Variants | Role in `lte_cli.rs` |
| --- | --- | --- |
| `SCAN_BANDS_ALL` | Bands `40`, `41`, `7`, `1`, `3` (`b38` selectable via `select_scan_bands`) | Defines EARFCN/MHz sweep windows (`2300–2400`, `2496–2690`, `2570–2620`, `2620–2690`, `2110–2170`, `1845–1880` MHz) |
| `LteSessionMode` | `Idle`, `Attached`, `Loopback` | Tracks active Core 1 `lte_session` ownership and prevents duplicate concurrent sessions |
| `LteSessionMeta` | Bearer IPv4, operator label, mode, RX/TX packet stats | Read safely under synchronisation by `lte status` and `lte netif` without pausing `LteModem` |
| `lte_err_name(err)` | Lowercase snake-case string (`invalid_arg` .. `parse_error`) | Formats deterministic diagnostics across serial commands without panic formatting |

Because Band 3 (`1805–1880 MHz`) sits below `ESP32S3_RFPLL_MIN_MHZ = 2000`, `lte scan b3` restricts its sweep to `1845–1880 MHz`, where the `openmac-sdr` `5/6` LO divider reaches Band 3 downlink signals (`lte attach` still flags Band 3 as `UnknownBand` because native TX does not cover `1710–1785 MHz`).

### `lte_netif.rs` State Transitions (`init` -> `attach` -> `detach`)

`lte_netif.rs` synchronises `LteNetifSink` state with ESP-IDF's `esp_netif` and `lwIP` event loops across three lifecycle transitions:

1. **Initialisation (`lte_netif_init`)**: Allocates `S_LTE_NETIF`, `S_LTE_DRIVER`, `S_LTE_SINK`, and `S_LTE_TX_SCRATCH` in PSRAM, registers `OPENMAC_LTE` / `lte0` with `route_prio = 5`, sets `LteBearerState` to detached (`0.0.0.0`), and exposes `cli_handle_lte_netif` for status and manual IP/ring inspection.
2. **Bearer activation (`lte_netif_attach_bearer`)**: Copies `BearerInfo { ipv4, dns1, gw, mtu, eps_bearer_id }` into `LteNetifSink::attach_bearer`, updates `lwIP` IP/netmask/gateway (`esp_netif_set_ip_info`), configures primary DNS (`dns1`) when non-zero, clamps `lwIP` `netif->mtu` to `bearer.mtu.min(1500)`, and fires `esp_netif_action_start` + `esp_netif_action_connected` so OS sockets immediately begin routing through `lte0`. Any DL frames staged in `dl_ring` before startup drain cleanly via `pop_dl_ipv4`.
3. **Bearer teardown (`lte_netif_detach_bearer`)**: Invoked by `lte_cli` session control on `T3410`, inactivity, `RLF` recovery, or `lte detach`. It clears `started`, flushes both `4 x 1500 B` rings inside `LteNetifSink::detach_bearer`, restores `0.0.0.0` IP state, and invokes `esp_netif_action_disconnected` + `esp_netif_action_stop` so `lwIP` drops active sockets and TCP timers promptly.

### End-to-End `16 MS/s` to `N_FFT` Resampling Error Budget

In `decode_wideband_sib_staggered`, linear resampling from `16.0 MS/s` (Bank 2 burst) to `3.84 MS/s` (`15 PRB`), `7.68 MS/s` (`25 PRB`), or `15.36 MS/s` (`50 PRB`) converts `16,384` raw samples (`1.024 ms`) into slightly over `1.0 ms` of exact LTE sample-rate IQ (`3,840`, `7,680`, or `15,360` samples per subframe). Because `16.0 / 15.36 = 25 / 24`, linear interpolation introduces mild high-frequency rolloff across edge PRBs while fitting inside a compact integer-ratio phase accumulator without multi-tap FIR overhead. Paired with `CRS` phase-slope compensation (`phy::crs`), `SIB1` (`DCI 1A` / `1C`) and `SIB2` turbo decoding succeed reliably across live `5 MHz` (`25 PRB`) and `10 MHz` (`50 PRB`) carriers.

### Complete C ABI Structure & Driver Hooks (`lte_netif.rs` vs `build.rs`)

When `openmac_has_app_bindings` is active, `lte_netif.rs` bridges Rust's `#[repr(C)]` `StaticLteNetstackConfig` directly to ESP-IDF's `esp_netif` driver lifecycle without heap-allocated callbacks:

```rust
#[repr(C)]
struct StaticLteNetstackConfig {
    init_fn: Option<unsafe extern "C" fn(*mut c_void) -> c_int>,
    input_fn: Option<unsafe extern "C" fn(*mut c_void, *mut c_void, usize, *mut c_void)>, // or -> c_int under openmac_netif_recv_ret
}
```

Four `const` assertions compare `core::mem::size_of::<StaticLteNetstackConfig>()`, `core::mem::align_of::<StaticLteNetstackConfig>()`, and `core::mem::offset_of!` fields against `APP_NETIF_STACK_CFG_SIZE`, `APP_NETIF_STACK_CFG_ALIGN`, `APP_NETIF_STACK_LWIP_INIT_OFF`, and `APP_NETIF_STACK_LWIP_INPUT_OFF` emitted by `build.rs`. Inside `lte_driver_transmit`, `esp_netif` hands outbound TX pointers from `lwIP` (`lte_lwip_output`) back into `LteNetifSink::queue_ul_ipv4`, completing the full zero-ARP Layer 3 loop:

| Layer 3 hook | Thread / Context | Data movement | Error / back-pressure behaviour |
| --- | --- | --- | --- |
| `lte_lwip_init` | `esp_netif` init | Sets `name = "lt"`, `flags = 0`, `mtu = 1500`, `output = lte_lwip_output`, `linkoutput = None` | Compile-time offset assertions guarantee layout safety |
| `lte_lwip_output` | `lwIP` `tcpip_thread` | Flattens `pbuf` chain into `S_LTE_TX_SCRATCH` (`1500 B`) -> `esp_netif_transmit` | Contention on `S_LTE_TX_SCRATCH_BUSY` or invalid IPv4 returns `ERR_MEM` / `ERR_ARG` |
| `lte_driver_transmit` | `lwIP` `tcpip_thread` | Acquires `S_LTE_LOCK`, pushes packet into `PacketRing<4>` `ul_ring` | Full `4`-slot ring increments TX drop count and returns `ESP_ERR_NO_MEM` |
| `lte_netif_deliver_dl_ipv4` | Core 1 `lte_session` | When `started`: calls `esp_netif_receive` directly; otherwise stages into `dl_ring` | Full `dl_ring` increments DL drop counter cleanly without blocking |
| `lte_lwip_input_inner` | `esp_netif` RX path | Allocates `PBUF_RAM` (`PBUF_RAW`), runs `pbuf_take`, calls `netif->input` | Frees `pbuf` immediately if `netif->input` rejects frame (`!= ERR_OK`) |

### `lte_cli.rs` Command Dispatch & Non-Blocking Task Pinning

Serial commands arrive on the `openmac_cli` console task (kept `< 3 KiB` stack usage). Inline console handlers cover status, configuration, NVS SIM, and teardown commands (`lte status`, `lte bands`, `lte netif`, `lte detach`, `lte sim status`, `lte sim save`, `lte sim load`, `lte sim clear`, with `zeroize_cli_args` scrubbing secrets inside `lte sim load <kv>`). Heavy RF/DSP and long-lived protocol operations (`lte scan`, `lte mib`, `lte sib`, `lte attach`, `lte loopback`) spawn dedicated pinned FreeRTOS tasks (`MIB_TASK_STACK = 18_432`, `SIB`/`SCAN`/`ATTACH` = `20_480`, `LOOPBACK`/`SESSION` = `12_288`) with PSRAM scratch allocations and completion tracking via `LteSessionMeta`.

### `PacketRing<4>` Internal Slot Mechanics & `cli_handle_lte_netif`

Inside `lte_netif.rs`, `PacketRing<const N: usize>` manages deterministic fixed-slot transfers without pointer aliasing or dynamic resizing:

```text
PacketRing<4> PSRAM Layout (6,000 B data + 16 B metadata per direction)
  slots: [[u8; 1500]; 4]     // LTE_NETIF_MTU_MAX = 1500
  lens:  [u16; 4]            // validated IPv4 total length <= mtu
  head:  usize               // next slot to pop (0..4)
  tail:  usize               // next slot to push (0..4)
  count: usize               // active queued frames (0..=4)
  drops: u32                 // monotonic counter incremented when count == 4
```

- **Push invariant**: When `count == LTE_NETIF_RING_CAP` (`4`), `push` increments `drops` and returns `LteError::BufferTooSmall` immediately without overwriting unread slot `head`, preserving in-flight TCP/ICMP ordering.
- **Pop invariant**: `pop_dl_ipv4` / `poll_ul_ipv4` copies `lens[head]` bytes into the caller slice (`LteError::BufferTooSmall` if caller slice `< lens[head]` without advancing `head`), advances `head = (head + 1) % 4`, and decrements `count`.
- **`cli_handle_lte_netif`**: Exposes `lte netif` status (interface key `OPENMAC_LTE`, descriptor `lte0`, bearer `up`/`down`, IPv4/GW/mask/DNS, MTU, `ul_ring` / `dl_ring` depths, TX/RX packet & drop counts) and manual loopback/ping injection hooks guarded by `S_LTE_LOCK`.

### FreeRTOS Task Stack Watermarks and Error Cleanup

Every Core 1 worker task (`lte_mib`, `lte_sib`, `lte_scan`, `lte_attach`, `lte_loop`, `lte_session`) frees all PSRAM scratch buffers (`heap_caps_free`) and unlocks SDR DMA ownership before calling `vTaskDelete(NULL)`. Monitoring `uxTaskGetStackHighWaterMark` confirms safe stack headroom on `MIB_TASK_STACK = 18_432`, `20_480`-byte wideband SIB/scan/attach workers, and `12_288`-byte `LteModem` sessions while keeping `openmac_cli` console memory overhead flat across repeated bench runs.

### `LteNetifSink` Public Method Summary (`lte_netif.rs`)

Both `lte_netif::device` and host `cargo test` unit tests drive `LteNetifSink` through five core methods plus its `IpSink` trait implementation:

| Method / Hook (`LteNetifSink`) | Direction / Effect | Validation & Overflow Behaviour |
|---|---|---|
| `attach_bearer(&mut self, bearer: BearerInfo)` | Stores IPv4, GW, DNS1, MTU (`<= 1500`), marks bearer started | Clamps MTU against `LTE_NETIF_MTU_MAX = 1500` |
| `detach_bearer(&mut self)` | Marks bearer inactive (`0.0.0.0`), flushes `ul_ring` & `dl_ring` | Prevents stale pre-detach packets from leaking into a new session |
| `queue_ul_ipv4(&mut self, pkt: &[u8])` | Validates IPv4 + pushes into `4 x 1500 B` `ul_ring` | Returns `InvalidState` if detached, `InvalidArg` if bad IPv4, `BufferTooSmall` if full |
| `pop_dl_ipv4(&mut self, out: &mut [u8])` | Pops queued DL IPv4 frame from `dl_ring` | Leaves `head` intact if `out.len() < lens[head]` |
| `accept_dl_direct(&mut self)` | Returns whether bearer is active for zero-ring `esp_netif_receive` | Lets `lte_netif_deliver_dl_ipv4` bypass `dl_ring` safely on active sessions |

### `run_lte_mib_inner` Frame Timing Arithmetic

Because `openmac_sdr_pingpong_capture_1p92m` captures contiguous `1.92 MS/s` windows up to `40 ms`, `PSS` correlates on symbol `6` of slot `0` (`subframe 0` or `subframe 5`), which begins `832` samples after subframe start (`(10 + 6*(128+9)) = 832` samples: symbol `0` uses `10 + 128 = 138`, symbols `1..=5` use `5 * 137 = 685`, symbol `6` starts with `9`-sample CP -> `138 + 685 + 9 = 832`). Computing `base_mod = (pss_global - 832) mod 9600` aligns candidate `subframe 0` offsets directly across `0.5 ms` (`960`-sample) / `5 ms` (`9600`-sample) FDD boundaries before invoking `decode_mib_from_stream`.

### `LoopbackSink` vs `NetifBridgeSink` Comparison (`lte_cli.rs`)

`lte_cli.rs` switches between two `IpSink` adapters depending on whether `lte loopback` tests internal `FakeEnodeB` echoes or routes through `lwIP` (`lte0`):

| Sink adapter | Buffer geometry | User-plane workload | Teardown behaviour |
|---|---|---|---|
| `LoopbackSink` | `512`-byte DL/UL scratch rings in PSRAM | Injects `200`-byte UDP + `ts35.207-set1` auth + TCP echo | Drives `initiate_detach()` cleanly and verifies `Idle` return |
| `NetifBridgeSink` | Bridges directly to `S_LTE_SINK` (`2 x 4 x 1500 B` PSRAM) | Forwards live `lte0` OS sockets (`ping` / `reflect_icmp_echo`) | Invokes `lte_netif_detach_bearer()` on `RLF` or `lte detach` |

Under `tx-lab`, `synthesize_prach_dac10` allocates temporary `PrachTxScratch` slices in PSRAM, drives `LteModem::synthesize_prach_iq`, clamps IQ within `[-511, 511]`, and hands `[i16; 2]` pairs to `openmac_sdr_tx_iq_burst` only after `validate_tx_permit()` succeeds.

### Zero-Heap CLI String Helpers (`format_plmn_cstr` and `zeroize_cli_args`)

- **`format_plmn_cstr`**: Formats decoded `SIB1` PLMN descriptors (`PlmnId`) into caller-supplied fixed stack byte slices (`format_plmn_label` backed) for `lte scan`, `lte sib`, and `lte status` serial output without allocating `String` objects on internal DRAM.
- **`zeroize_cli_args`**: Iterates over raw mutable CLI token buffers after `lte sim load <kv>` parses secrets into `SimProfile`, overwriting every character with `0` via volatile byte writes before console prompt return so UART command history cannot expose provisioned `K`, `OP`, or `OPc` strings.
