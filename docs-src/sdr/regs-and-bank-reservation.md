---
title: SDR registers and bank reservation
summary: ESP32-S3 dump-engine MMIO map, DumpCtrl and DumpConfig bitfields, .reserved_memory_address linker safety, and silicon lane discovery.
section: sdr
order: 20
icon: memory
audience: developers
status: stable
---

`rust/openmac-sdr/src/regs.rs` defines the ESP32-S3 baseband dump-engine MMIO registers, `DumpCtrl` and `DumpConfig` bitfield codecs, `64` KiB SRAM bank geometries, and live linker-bound safety checks. `rust/openmac-sdr/src/probe.rs` builds receive-only lane mux, clock divider, mode, and coexistence sweeps on top of those registers.

## Dump-engine and SRAM MMIO register map

All SDR receive and transmit DMA operations target eleven hardware registers spanning the MAC baseband, sensitive SRAM matrix, [[term:AGC]] front end, and hardware frequency sequencer.

| Constant (`regs.rs`) | MMIO address | Subsystem | Primary role |
| --- | --- | --- | --- |
| `DUMP_CTRL_REG` | `0x6003_3d5c` | MAC baseband | Receive burst/circular word count, clock rate, mode, source tap, trigger, done, enable. |
| `DUMP_WRITE_INDEX_REG` | `0x6003_3d60` | MAC baseband | Live circular ring write pointer modulo `16,384` words (`bits[13:0]`). |
| `DAC_TRIG_REG` | `0x6003_3d64` | MAC baseband | Transmit DAC mirror of `DUMP_CTRL_REG` (`+0x08`), gating `40`/`80` MS/s playback. |
| `DUMP_CONFIG_REG` | `0x6003_3d90` | MAC baseband | Four 6-bit lane mux selectors (`bits[23:0]`) plus 8-bit auxiliary selector (`bits[31:24]`). |
| `SRAM_USAGE_3_REG` | `0x600c_101c` | Sensitive SRAM | `SENSITIVE_INTERNAL_SRAM_USAGE_3_REG`: `bits[3:0]` (`MAC_DUMP_USAGE`) grant bank ownership. |
| `AGC_FORCE_REG` | `0x6001_c02c` | Wi-Fi AGC | Baseband manual AGC override and calibrated max gain index (`bits[14:8]`). |
| `AGC_LIVE_REG` | `0x6001_c06c` | Wi-Fi AGC | Live hardware-latched AGC gain index (`bits[7:0]`). |
| `PHY_FREQ_MEM_DATA_REG` | `0x6000_e0c0` | PHY freq mem | Read word register for the `85`-slot x `3`-word hardware channel table. |
| `PHY_FREQ_MEM_CTRL_REG` | `0x6000_e0c4` | PHY freq mem | Slot word address (`bits[7:0]`) and write strobe (`bit 9`). |
| `PHY_FREQ_MEM_WDATA_REG` | `0x6000_e148` | PHY freq mem | Write data word latched into frequency memory when `bit 9` pulses. |
| `PHY_FREQ_BUSY_REG` | `0x6000_e168` | PHY freq mem | Frequency-sequencer busy status flag (`bit 31` high during active transitions). |

### `DUMP_CTRL_REG` (`0x6003_3d5c`) bitfield codec (`DumpCtrl`)

`DumpCtrl` provides deterministic construction, encoding, and decoding for every bitfield inside `DUMP_CTRL_REG` without relying on C bitfield layouts:

```rust title="Structured DumpCtrl layout in rust/openmac-sdr/src/regs.rs"
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DumpCtrl {
    pub count: u16,    // bits 14:0 (`1 << 14` = 16,384 in circular mode)
    pub clk_bits: u8,  // bits 17:15 (`0..=7`)
    pub done: bool,    // bit 18 hardware completion flag
    pub trigger: bool, // bit 19 start trigger pulse
    pub source: u8,    // bits 27:20 data source tap byte
    pub mode: u8,      // bits 30:28 dump mode (`0..=7`)
    pub enable: bool,  // bit 31 enable / run flag
}
```

| Bits | Constant (`regs.rs`) | Value / Mask | Field | Behaviour |
| --- | --- | --- | --- | --- |
| `14:0` | `DUMP_CTRL_COUNT_MASK` | `0x7fff` | `count` | Linear sample count (`1..=16_380`) or `1 << 14` (`16,384`) in circular mode. |
| `17:15` | `DUMP_CTRL_CLK_MASK` | `0x7 << 15` | `clk_bits` | `0`: `80 MS/s`; `1 << 15` (`DUMP_CTRL_40MSPS_BIT`): `40 MS/s`; `1 << 16` (`DUMP_CTRL_16MSPS_BIT`): `16 MS/s`; `1 << 17` (`DUMP_CTRL_CIRCULAR_BIT`): circular mode. |
| `18` | `DUMP_CTRL_DONE_BIT` | `1 << 18` | `done` | Set by hardware when a triggered linear burst finishes writing SRAM. |
| `19` | `DUMP_CTRL_TRIGGER_BIT` | `1 << 19` | `trigger` | Rising-edge trigger (`0 -> 1 -> 0`) for linear bursts only. |
| `27:20` | `DUMP_CTRL_SOURCE8_MASK` | `0xff << 20` | `source` | Eight-bit tap selector (`DUMP_CTRL_SOURCE_SHIFT = 20`, `SOURCE4_MASK = 0xf << 20`). |
| `30:28` | `DUMP_CTRL_MODE_MASK` | `0x7 << 28` | `mode` | Three-bit mode selector (`DUMP_CTRL_MODE_SHIFT = 28`; `0` for normal I/Q). |
| `31` | `DUMP_CTRL_ENABLE_BIT` | `1 << 31` | `enable` | Enables the dump engine block. |

`DumpCtrl` exposes three preset constructors matching every capture mode in `openmac-sdr`, alongside `encode()`, `decode(word)`, and `is_circular()`:

| Constructor / Method | Configuration produced | Intended caller |
| --- | --- | --- |
| `DumpCtrl::burst(rate, count)` | Validates `1..=16_380` count, sets `clk_bits = rate.rx_ctrl_bits()`, `enable = true`. | `capture::burst_capture_raw()` single-bank bursts. |
| `DumpCtrl::circular_iq(rate)` | Sets `DUMP_CTRL_CIRCULAR_MODE = (1 << 17) \| (1 << 14)` (`0x0002_4000`), `rate.rx_ctrl_bits()`, `enable = true`, `trigger = false`. | `span_capture_raw()`, `RingTracker`, `PingPongTracker`. |
| `DumpCtrl::probe(...)` | Parameterises `clk_bits`, `mode`, `source`, `count`, and `trigger` directly while asserting `enable`. | `probe::probe_ctrl_sweep()` and `openmac_sdr_probe_deep()`. |
| `DumpCtrl::encode(&self)` | Packs all seven fields into a `u32` suitable for `write32(DUMP_CTRL_REG, ...)`. | All capture and probe MMIO callers. |
| `DumpCtrl::decode(word)` | Unpacks raw `DUMP_CTRL_REG` snapshots back into structured Rust fields. | Diagnostics (`openmac_sdr_probe_regs`) and unit tests. |
| `DumpCtrl::is_circular(&self)` | Returns `true` when circular mode bits (`(clk_bits & 0x4) != 0 && (count & (1 << 14)) != 0`) are active. | Guards circular-mode register sequences against trigger pulses. |

:::warning Never pulse TRIGGER_BIT in circular mode
Empirical verification in `openmac_sdr_ring_test()` proves that circular mode (`DUMP_CTRL_CIRCULAR_MODE = 0x0002_4000`) begins advancing `DUMP_WRITE_INDEX_REG` immediately once `DUMP_CTRL_ENABLE_BIT` is set (`0x8003_4000` at `16 MS/s`). Writing `DUMP_CTRL_TRIGGER_BIT` (`bit 19`) in circular mode stalls the ring engine.
:::

### `DUMP_CONFIG_REG` (`0x6003_3d90`) lane multiplexers (`DumpConfig`)

`DumpConfig` packs four 6-bit baseband signal-tap multiplexers and an 8-bit auxiliary byte into `DUMP_CONFIG_REG`:

```rust title="Structured DumpConfig layout in rust/openmac-sdr/src/regs.rs"
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DumpConfig {
    pub lane0: u8, // bits 5:0
    pub lane1: u8, // bits 11:6
    pub lane2: u8, // bits 17:12
    pub lane3: u8, // bits 23:18
    pub aux: u8,   // bits 31:24
}
```

```text title="Bitfield packing of DUMP_CONFIG_REG (0x6003_3d90)"
 31       24 23     18 17     12 11      6 5       0
+-----------+---------+---------+---------+---------+
|  aux [7:0]| lane3   | lane2   | lane1   | lane0   |
+-----------+---------+---------+---------+---------+
```

- **`DumpConfig::IQ_DEFAULT` / `DUMP_CONFIG_IQ`**: Encodes `(lane0 = 0, lane1 = 1, lane2 = 2, lane3 = 3, aux = 0)` as `0x000c_2040`, routing 10-bit `I`, 10-bit `Q`, and the 8-bit [[term:AGC]] gain byte into every 32-bit word.
- **`DumpConfig::uniform(lane, aux)`**: Routes the same 6-bit `lane` selector (`0..=63`) into all four lane slots so silicon sweeps inspect isolated internal buses across bit positions.
- **`DumpConfig::consecutive(base_lane, aux)`**: Maps `[base_lane, base_lane + 1, base_lane + 2, base_lane + 3]` across the four slots for sliding-window lane discovery.
- **`encode()` / `decode(word)`**: Translates cleanly between Rust struct fields and the packed 32-bit register word while masking each lane to `0x3f`.

| Constant (`regs.rs`) | Address / Value | Subsystem / Field |
| --- | --- | --- |
| `RFPLL_CAP_BLOCK` / `RFPLL_SDM_BLOCK` / `RFPLL_HOST` | `0x62` (`98`) / `0x63` (`99`) / `1` | Analogue RFPLL VCO cap and 24-bit SDM blocks on host `1`. |
| `RFPLL_STATUS_REG` / `RFPLL_STATUS_VCO_MASK` | `12` / `0x0c` (`bits[3:2]`) | VCO window status (`0` = locked, `1` = low, `2` = high). |
| `RFPLL_SDM_LATCH_REG` / `UNLOCK` / `LOCK` | `0` / `0x07` / `0x17` | SDM unlock (`0x07`), bytes `3..=5`, and latch (`0x17`). |
| `CKGEN_BLOCK` / `HOST` / `LO_DIV_REG` / `MASK` | `0x65` / `1` / `0` / `1 << 4` | Selects `5/6` receive LO divider (`1842..2210` MHz). |
| `BBTOP_BLOCK` / `HOST` / `LPF_REG_I` / `Q` / `DCAP_MASK` | `0x67` / `0` / `4` / `5` / `0x3f` | Six-bit baseband I/Q analogue low-pass capacitor codes. |
| `AGC_FORCE_EN_BIT` / `GAIN_SHIFT` / `MASK` | `1 << 23` / `24` / `0xff00_0000` | Manual RX AGC gain enable and forced index in `AGC_FORCE_REG`. |
| `AGC_GAIN_MAX_SHIFT` / `MASK` / `VALID` | `8` / `0x0000_7f00` / `82` | Calibrated max AGC gain ceiling in `AGC_FORCE_REG[14:8]`. |
| `SRAM_MAC_DUMP_USAGE_MASK` / `SHIFT` | `0x0f` / `0` | Bank ownership field inside `SRAM_USAGE_3_REG[3:0]`. |
| `PHY_FREQ_MEM_ADDR_MASK` / `WR_STROBE_BIT` | `0xff` / `1 << 9` | Frequency-memory word address (`bits[7:0]`) and write strobe (`bit 9`). |

Two compile-time constants cap polling and TX clock control: `DUMP_TIMEOUT_US = 20_000` (`20` ms hardware completion bound), `BURST_SENTINEL = 0xa5a0_055a`, `RING_SENTINEL = 0xa5c3_3c5a`, and `DAC_CTRL_80MSPS_BIT = 1 << 15` (used on `DAC_TRIG_REG` where `1` selects `80 MS/s`, inverted relative to `DUMP_CTRL_REG`).

## 64 KiB SRAM banks and `.reserved_memory_address`

ESP32-S3 maps three usable `64` KiB (`DUMP_BANK_SIZE = 0x1_0000` bytes = `DUMP_BANK_WORDS = 16_384` words) baseband dump SRAM banks at the upper end of internal DRAM. Bank 3 (`0x3fce_0000`) overlaps silicon ROM data and is excluded permanently (`DUMP_BANKS = 3`).

| Logical bank index | Base constant | DRAM base | `MAC_DUMP_USAGE` (`SRAM_USAGE_3_REG[3:0]`) | Reservation Cargo feature |
| --- | --- | --- | --- | --- |
| `0` | `DUMP_BANK0_BASE` | `0x3fcb_0000` | `1 << 0` (`0x01`) | `reserve-all-banks` (`192` KiB) |
| `1` | `DUMP_BANK1_BASE` | `0x3fcc_0000` | `1 << 1` (`0x02`) | `reserve-two-banks` (`128` KiB) |
| `2` | `DUMP_BANK2_BASE` | `0x3fcd_0000` | `1 << 2` (`0x04`) | Default build (`64` KiB) |

Every bank contains `16,384` 32-bit words (`DUMP_RING_MASK = 0x3fff` wrap mask). Linear triggered bursts cap at `DUMP_BURST_MAX_WORDS = 16_380` words so four guard words stay clear at the bank top, whereas circular captures wrap across all `16,384` words. Multi-bank span capture (`SPAN_BANK_ORDER = [2, 1, 0]`) walks descending physical addresses from Bank 2 down to Bank 0 so single-bank builds default to `0x3fcd_0000`.

### Pure-Rust `.reserved_memory_address` reservation

`rust/openmac-sdr/src/runtime.rs` reserves the selected SRAM banks without any C linker script helper by emitting a `SocReservedRegion { start, end }` static placed inside ESP-IDF's `.reserved_memory_address` linker section:

```rust title="Compile-time SRAM reservation in rust/openmac-sdr/src/runtime.rs"
#[repr(C)]
struct SocReservedRegion {
    start: usize,
    end: usize,
}

#[used]
#[link_section = ".reserved_memory_address"]
static OPENMAC_SDR_RESERVED_BANKS: SocReservedRegion = SocReservedRegion {
    start: 0x3fcc_0000, // reserve-two-banks example; default starts at 0x3fcd_0000
    end: 0x3fce_0000,
};
```

ESP-IDF's boot heap allocator reads `.reserved_memory_address` descriptors before building `MALLOC_CAP_INTERNAL` free lists, ensuring `malloc()` and FreeRTOS stacks never touch reserved dump SRAM. `reserved_bank_range()` exports the active `(start, end)` bounds as a `const fn`, and `bank_is_reserved(base_addr)` checks whether a full `64` KiB window fits inside `[start, end)`.

| Cargo feature combination (`openmac-sdr`) | `OPENMAC_SDR_RESERVED_BANKS` `(start, end)` | Total reserved internal DRAM |
| --- | --- | --- |
| Default (neither feature enabled) | `(0x3fcd_0000, 0x3fce_0000)` | `64` KiB (Bank 2 only) |
| `reserve-two-banks` | `(0x3fcc_0000, 0x3fce_0000)` | `128` KiB (Banks 1 and 2) |
| `reserve-all-banks` (overrides `reserve-two-banks`) | `(0x3fcb_0000, 0x3fce_0000)` | `192` KiB (Banks 0, 1, and 2) |

### Exclusive bank ownership helpers and bus semantics

On ESP32-S3 rev v0.2, asserting a bank's `MAC_DUMP_USAGE` bit in `SRAM_USAGE_3_REG[3:0]` hands exclusive SRAM bus ownership to the MAC dump/DAC engine. While hardware owns a bank, CPU reads from that DRAM address range return latched zeros instead of live words.

`regs.rs` provides pure bit-mask helpers enforcing single-bank exclusivity:

| Helper (`regs.rs`) | Signature / Behaviour | Hardware guarantee |
| --- | --- | --- |
| `bank_base(bank)` | Maps `0..3` to `0x3fcb_0000`, `0x3fcc_0000`, or `0x3fcd_0000`. | Returns `Err` if `>= 3`, preventing access to Bank 3 ROM alias (`0x3fce_0000`). |
| `bank_usage_bit(bank)` | Returns `1 << bank` for valid banks `0..3`. | Matches `SENSITIVE_INTERNAL_SRAM_USAGE_3_REG[3:0]` bit map. |
| `apply_bank_owner(cur, bank)` | Clears bits `[3:0]` (`!0x0f`) and ORs `bank_usage_bit(bank)`. | Ensures one active bank owner while leaving `bits[31:4]` intact. |
| `decode_bank_owner(reg)` | Inspects bits `[3:0]` to report which logical bank holds bus access. | Used during status reports and state recovery assertions. |

Because CPU loads read zeros while hardware owns a bank, capture and TX paths enforce a strict three-phase sequence:

1. Paint `BURST_SENTINEL` or `RING_SENTINEL` while the CPU owns the bank (`SRAM_USAGE_3_REG[3:0] == 0`), followed by a memory barrier (`memw`).
2. Transfer bank ownership to hardware via `apply_bank_owner(saved, bank)` and start `DUMP_CTRL_REG` or `DAC_TRIG_REG`.
3. Disarm `DUMP_CTRL_REG = 0` (or switch `SRAM_USAGE_3_REG` to the alternate bank in ping-pong mode) and restore CPU ownership *before* reading words out of SRAM.

## Live D/IRAM bounds verification (`SramBounds`)

Reserving `.reserved_memory_address` excludes dynamic heap allocations from dump SRAM, but static firmware sections (`.data`, `.bss`, `.iram`) can still collide with `0x3fcb_0000..0x3fce_0000` if large buffers remain in internal memory instead of Octal [[term:PSRAM]].

ESP32-S3 aliases a single physical SRAM array onto dual data and instruction buses:

| Constant (`regs.rs`) | Address / Value | Architectural meaning |
| --- | --- | --- |
| `DIRAM_DRAM_START` | `0x3fc8_8000` | Base address of shared D/IRAM on the DRAM data bus. |
| `DIRAM_IRAM_START` | `0x4037_8000` | Base address of shared D/IRAM on the IRAM instruction bus. |
| `DIRAM_I_TO_D_OFFSET` | `0x000f_0000` | Fixed translation offset `DIRAM_IRAM_START - DIRAM_DRAM_START`. |
| `DIRAM_IRAM_END_LIMIT` | `0x403c_b700` | Upper ESP-IDF v5.x physical D/IRAM boundary in IRAM space. |

`SramBounds` captures `_data_end`, `_bss_end`, and `_iram_end` linker symbol addresses via `live_sram_bounds()` using symbol addresses without dereferencing memory:

```rust title="D/IRAM static boundary struct in rust/openmac-sdr/src/regs.rs"
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SramBounds {
    pub data_end: u32,
    pub bss_end: u32,
    pub iram_end: u32,
}
```

- **`SramBounds::iram_end_as_dram(&self)`**: Subtracts `DIRAM_I_TO_D_OFFSET` (`0x000f_0000`) from `iram_end` whenever `iram_end >= DIRAM_IRAM_START`, mapping instruction footprint onto the DRAM address axis.
- **`SramBounds::highest_static_dram_end(&self)`**: Computes `max(data_end, bss_end, iram_end_as_dram())` as the lowest safe boundary for baseband dump banks.
- **`check_bank_safe(bounds, bank)` / `check_all_banks_safe(bounds)`**: Verifies `highest_static_dram_end() <= base` for a single bank or all three banks, returning `SdrError::BankUnavailable` on overlap.
- **`check_bank_safe_live(bank)`**: Combines `bank_is_reserved(base)` (proving `.reserved_memory_address` excludes heap allocations) with `check_bank_safe(live_sram_bounds(), bank)` (proving static firmware sections lie below `base`).

Whenever an overlap occurs, `check_bank_safe_live()` refuses DMA arming unconditionally rather than overwriting live `.bss` variables or FreeRTOS stacks.

## Silicon discovery and probe engine (`probe.rs`)

`rust/openmac-sdr/src/probe.rs` and the `openmac_sdr_probe_*` C-ABI routines in `runtime.rs` provide receive-only hardware discovery sweeps (`DEFAULT_PROBE_SAMPLES = 256`). Every sweep captures into Bank 2 via `check_bank_safe_live(2)` and leaves transmit registers completely untouched.

### Mapped baseband mux lanes (`DUMP_CONFIG_REG`)

Sweeping all `64` 6-bit lane codes (`0..=63`) with `DumpConfig::uniform(lane, 0)` on ESP32-S3 rev v0.2 identified 15 non-dead lanes and mapped six core baseband signals:

| Constant (`probe.rs`) | Lane code | Observed hardware signal | Usage |
| --- | --- | --- | --- |
| `LANE_IQ_I_LOW` | `0` | Standard baseband I channel low bits. | Default `lane0` in `DUMP_CONFIG_IQ`. |
| `LANE_IQ_Q_LOW` | `1` | Standard baseband Q channel low bits. | Default `lane1` in `DUMP_CONFIG_IQ`. |
| `LANE_IQ_MSBS_LOW` | `2` | Baseband I/Q MSB packing bits. | Default `lane2` in `DUMP_CONFIG_IQ`. |
| `LANE_GAIN_BYTE` | `3` | Eight-bit hardware [[term:AGC]] gain index. | Default `lane3` (`bits[27:20]`). |
| `LANE_BB_STATE6` | `4` | Live 6-bit dynamic internal baseband state/counter bus (`0x3f`). | Swap into `lane3` via `dump_cfg_iq_with_lane3()`. |
| `LANE_HW_STROBE_BIT5` | `23` | Sparse 1-bit internal hardware strobe (`0x20`). | Swap into `lane3` via `dump_cfg_iq_with_lane3()`. |

Calling `dump_cfg_iq_with_lane3(lane3, aux)` preserves standard 10-bit `I` and `Q` on lanes `0..=2` while swapping `lane3` (`bits[23:18]`) to `LANE_BB_STATE6` (`4`) or `LANE_HW_STROBE_BIT5` (`23`), allowing firmware to co-capture live baseband samples and hardware strobes inside the upper byte (`bits[31:24]`) of each 32-bit word.

### Zero-heap buffer classifier (`ProbeStats` and `ProbeClass`)

`ProbeStats::analyze(words, sentinel)` classifies raw 32-bit capture buffers on the stack without dynamic allocation. It tracks distinct words inside a stack-allocated 256-entry array and folds each non-sentinel 32-bit sample via `b0 ^ b1 ^ b2 ^ b3` into a 256-bin byte histogram before evaluating `approx_entropy_mbits()` (backed by integer `log2_milli()`):

Each field of `ProbeStats` captures one orthogonal structural property of the captured SRAM window (`DEFAULT_PROBE_SAMPLES = 256` default):

| `ProbeStats` field | Type | Meaning in `probe.rs` |
| --- | --- | --- |
| `sample_count` | `u32` | Total 32-bit words examined (`words.len()`). |
| `nonzero_count` | `u32` | Number of non-zero non-sentinel words observed. |
| `sentinel_count` | `u32` | Number of words still equal to `BURST_SENTINEL` (`0xa5a0_055a`). |
| `distinct_capped` | `u16` | Unique non-sentinel word count saturated at `255`. |
| `transition_count` | `u32` | Count of adjacent samples whose 32-bit values differ. |
| `toggle_mask` | `u32` | Bitwise OR of `word ^ first_word` across all non-sentinel samples. |
| `active_bits` | `u8` | Population count of `toggle_mask` (`0..=32` active wires). |
| `mean_delta_abs` | `u32` | Mean absolute step between consecutive samples (low 16-bit folded view). |
| `monotonic_steps` | `u32` | Consecutive steps sharing the most recent non-zero wrapping stride. |
| `byte_entropy_mbits` | `u32` | Approximate folded-byte Shannon entropy in milli-bits/sample (`0..=8000`). |
| `class` | `ProbeClass` | Behavioural category derived by `classify()`. |

`ProbeStats` assigns each buffer to one of five `ProbeClass` variants in strict order:

| `ProbeClass` variant | Classification rule | Diagnostic interpretation |
| --- | --- | --- |
| `Dead` | Empty valid window or `nonzero_count == 0`. | Clock gated, unpowered tap, or capture never wrote SRAM. |
| `Constant` | `distinct_capped <= 1` with non-zero static value. | Static configuration wire or tied bus. |
| `RampOrClock` | `transitions >= 4` with `>= 75%` `monotonic_steps`, or `distinct_capped == 2` toggling at `>= 50%` rate. | Hardware test counter, cycle ramp, or divider square wave. |
| `AnalogNoiseOrIq` | `distinct_capped >= 16`, `active_bits >= 8`, and `byte_entropy_mbits >= 3_500`. | Live ADC/DAC baseband signal or broadband thermal noise. |
| `Bitfield` | Remaining multi-value buffers failing `RampOrClock` and `AnalogNoiseOrIq`. | Dynamic control bus, state flags, or AGC index transitions. |

### Probe sweeps, coexistence checks, and differential timing

`probe.rs` captures and aggregates diagnostic sweeps through four structured result types:

- **`LaneProbeEntry` & `probe_lanes_sweep()`**: Records `(lane_code, aux_bits, dump_config_raw, timed_out, stats)` across selectable `0..=63` `DUMP_CONFIG_REG` lane values.
- **`CtrlProbeEntry` & `probe_ctrl_sweep()`**: Records `(clk_div, source, mode, dump_ctrl_raw, elapsed_cycles, sample_count, empirical_ksps, timed_out, stats)` across `(clk_div, mode, source)` combinations.
- **`CoexProbeResult` & `probe_coex_rx()`**: Runs a bounded `DUMP_CTRL` capture while verifying `wifi_rx_preserved`, `ble_rx_preserved`, `captured_ok`, and `elapsed_cycles`.
- **`ProbeReport::from_entries()`**: Aggregates `total_entries`, `dead_count`, `constant_count`, `ramp_or_clock_count`, `bitfield_count`, `analog_iq_count`, `timeout_count`, `fastest_ksps`, and `coex`.

On Xtensa hardware, `DUMP_CTRL_REG` trigger setup adds fixed CPU overhead that distorts naive cycle timing on short `256`-sample bursts. `openmac_sdr_probe_deep()` eliminates trigger overhead by running two back-to-back bursts per `(clk_div, mode, source)` tuple:

1. Capture `256` samples and record `t256` CPU cycles via `read_ccount()`.
2. Capture `768` samples with identical settings and record `t768` CPU cycles.
3. Compute `dcyc = t768 - t256` across the `512`-sample difference and compute `empirical_ksps(512, dcyc, cpu_hz)` (`sample_count * cpu_hz / (elapsed_cycles * 1_000)`).

`openmac_sdr_probe_*` C-ABI routines expose five targeted diagnostic workflows on Bank 2:

| C-ABI probe entry point | Sweep / Measurement performed | Key insight reported |
| --- | --- | --- |
| `openmac_sdr_probe_regs()` | Reads `DUMP_CTRL_REG`, `DUMP_CONFIG_REG`, `SRAM_USAGE_3_REG`, `AGC_FORCE_REG`, and `AGC_LIVE_REG`. | Confirms live bus state non-destructively before starting captures. |
| `openmac_sdr_probe_lanes()` | Sweeps `DUMP_CONFIG_REG` mux selectors across `0..=63` with `DumpConfig::uniform(lane, 0)`. | Identifies dead (`0`), constant, ramp/clock, bitfield, and `AnalogNoiseOrIq` lanes (`0..=3`, `4`, `23`). |
| `openmac_sdr_probe_ctrl()` | Sweeps `DumpCtrl::probe(...)` across `(clk_div, mode, source)` combinations. | Verifies valid clock dividers (`0`, `1`, `2`) and source/mode taps. |
| `openmac_sdr_probe_coex()` | Captures bounded bursts alongside live Wi-Fi/BLE traffic via `probe_coex_rx()`. | Confirms concurrent SDR sampling leaves `wifi_rx_preserved` and `ble_rx_preserved` intact. |
| `openmac_sdr_probe_deep()` | Executes differential `256`/`768`-sample timing bursts per `(clk_div, mode, source)` tuple. | Reports exact `empirical_ksps` free of trigger-setup overhead (`80`/`40`/`16` MS/s vs `40` MHz clock dividers). |

:::see-also
- [[sdr/overview|SDR engine overview]]
- [[sdr/pingpong-rx-and-dsp|SDR ping-pong RX and DSP]]
- [[sdr/tx-lab-and-dac|SDR TX lab and DAC engine]]
- [[phy-hal/esp32s3-phy-and-rom|ESP32-S3 PHY and mask ROM]]
:::
