---
title: SDR engine overview
summary: Crate topology, sample formats, SdrError enum, RadioSessionGuard locking, PSRAM staging, and esp-sdr binary protocols in openmac-sdr.
section: sdr
order: 10
icon: sliders
audience: developers
status: stable
---

`openmac-sdr` turns the ESP32-S3 Wi-Fi and [[term:BLE]] baseband dump engine into a pure-Rust `#![no_std]` software-defined radio receiver with optional feature-gated [[term:DAC]] transmit (`tx-lab`). All register planners, fixed-point DSP, passive LTE cell search, [[term:CTDO]] tracking, and binary protocol codecs compile on both Xtensa firmware and host Linux test targets.

For step-by-step serial console usage and Brisbane bench examples, see [[guides/sdr-and-lte|SDR and LTE receiver]].

## Crate module topology and target split

`rust/openmac-sdr/src/lib.rs` exposes twelve public modules arranged as a layered hardware abstraction. Pure integer DSP, protocol parsers, and planners compile unconditionally on every host and firmware target so `cargo test` validates math without silicon attached. MMIO drivers and C-ABI entry points gate behind `#[cfg(all(openmac_target_esp32s3, target_arch = "xtensa"))]`.

| Module | Source file | Pure `core` scope | ESP32-S3 Xtensa hardware scope |
| --- | --- | --- | --- |
| `regs` | `rust/openmac-sdr/src/regs.rs` | `DumpCtrl`, `DumpConfig`, `SramBounds`, bank ownership helpers. | Live `_data_end` / `_bss_end` / `_iram_end` linker bounds, `read_ccount()`. |
| `lo` | `rust/openmac-sdr/src/lo.rs` | `plan_lo()`, `compute_rfpll_sdm()`, `FastLockCache`, `LpfState`, `RxGainTracker`. | `RadioLo` analogue I2C calls via `g_phyFuns`, `apply_xtal_ppb_to_phy_freq_mem()`. |
| `capture` | `rust/openmac-sdr/src/capture.rs` | `BurstConfig`, `SpanPlan`, `RingTracker`, `PingPongTracker`, decimators. | MMIO burst, 3-bank span, ring, and 2-bank ping-pong capture loops. |
| `dsp` | `rust/openmac-sdr/src/dsp.rs` | `C16`, `fft_q15()`, `estimate_iq_imbalance()`, `Decimator`, `crc32_ieee()`. | None required; runs identically across all targets. |
| `classifier` | `rust/openmac-sdr/src/classifier.rs` | 8-class `SignalClass` spectral/envelope classifier and `detect_burst_edge()`. | None required; runs identically across all targets. |
| `lte_tables` | `rust/openmac-sdr/src/lte_tables.rs` | 3GPP TS 36.211 PSS/SSS sequence generators and `LTE_BANDS` EARFCN tables. | None required; runs identically across all targets. |
| `lte_scan` | `rust/openmac-sdr/src/lte_scan.rs` | `scan_lte_1p92m_detailed()`, `3:25` polyphase decimator, SSS MRC scorer. | None required; consumes captured `IqSample` buffers. |
| `ctdo` | `rust/openmac-sdr/src/ctdo.rs` | `CtdoState`, median/MAD outlier gate, Huber EWMA, 16-byte NVS codec. | None required; fed by `LteCellObservation` and `read_ccount()`. |
| `probe` | `rust/openmac-sdr/src/probe.rs` | `ProbeStats`, `ProbeClass`, `ProbeReport`, folded-byte entropy estimator. | `probe_lanes_sweep()`, `probe_ctrl_sweep()`, `probe_coex_rx()`. |
| `protocol` | `rust/openmac-sdr/src/protocol.rs` | `parse_command()`, `Iqs1Header`, `encode_iqs1_frame()`, `CAP16`/`CAP20`. | None required; runs identically across all targets. |
| `runtime` | `rust/openmac-sdr/src/runtime.rs` | `reserved_bank_range()` exposing compile-time SRAM reservation tuple. | `.reserved_memory_address` anchor, `SdrRuntimeState`, C-ABI `openmac_sdr_*`. |
| `tx_lab` | `rust/openmac-sdr/src/tx_lab.rs` | `TxPermit`, V0/V1 ladders, seam planners, waveform synthesisers, `TxStats`. | IRAM `dac_fire_banks()` and `IrqMaskGuard` under `feature = "tx-lab"`. |

On legacy ESP32 builds where `openmac_target_esp32s3` is absent, all ESP32-S3 hardware entry points remain stubbed cleanly and return `SdrError::UnsupportedTarget`. No global heap allocator is required inside `openmac-sdr` core logic; callers supply slice buffers or use PSRAM staging inside `runtime.rs`.

## Core types: `SdrError`, `SdrRate`, and `IqSample`

`rust/openmac-sdr/src/lib.rs` defines the unified error enum, native dump-engine rates, and 32-bit packed baseband word layout shared across every module.

### Error taxonomy (`SdrError`)

Every fallible API in `openmac-sdr` returns `Result<T, SdrError>`. Variants distinguish hardware readiness, SRAM safety violations, protocol syntax errors, and regulatory blocks without panicking in `#![no_std]` code.

| Variant (`SdrError`) | Root condition | Primary origin modules | C-ABI handling pattern |
| --- | --- | --- | --- |
| `UnsupportedTarget` | ESP32-S3 MMIO routine called on ESP32 or host build. | `runtime`, `tx_lab`, `probe` | Prints unsupported target notice and returns `-1`. |
| `InvalidArg` | Out-of-range frequency, offset, sample count, rate code, or slice size. | `lib`, `lo`, `protocol`, `capture`, `dsp`, `tx_lab` | Prints parameter bounds message and returns `-1`. |
| `NotReady` | Null `g_phyFuns` pointer or `RadioSessionGuard` contention. | `lo`, `runtime` | Returns `-1` immediately without touching radio registers. |
| `BankUnavailable` | Target 64 KiB SRAM bank overlaps `.data`/`.bss`/`.iram` or lacks reservation. | `regs`, `capture`, `runtime`, `tx_lab` | Aborts capture or TX and prints bank conflict status (`-2` in ping-pong). |
| `Timeout` | Hardware `DUMP_CTRL_DONE_BIT` or `DAC_TRIG_DONE` poll exceeded limit. | `capture`, `tx_lab`, `runtime` | Restores `SRAM_USAGE_3_REG` and returns `-1` (`-4` in ping-pong). |
| `IntegrityFailed` | `BURST_SENTINEL` or `RING_SENTINEL` intact, seam mismatch, or CRC failure. | `capture`, `protocol`, `ctdo` | Discards corrupted frame and increments error telemetry (`-5` in ping-pong). |
| `PllOutOfWindow` | `RFPLL` VCO status bits (`0x62:1:12[3:2]`) non-zero after tune or settle. | `lo`, `tx_lab`, `runtime` | Invalidates `FastLockCache` slot and aborts PBUS TX bring-up. |
| `TxForbidden` | `TxPermit` validation rejected transmit or `tx_request_abort()` tripped. | `tx_lab`, `runtime` | Increments `permit_denials` or `aborts` in `TxStats` and drops guard. |
| `ParseError` | Unknown command token, trailing token, or malformed `IQS1` wire header. | `protocol` | Rejects host frame before altering radio state. |

### Native baseband sample rates (`SdrRate`)

`SdrRate` encodes the three hardware receive decimation clocks driven by bits `[17:15]` of `DUMP_CTRL_REG` (`0x6003_3d5c`). All other divider ratios are derived in integer DSP (`dsp::Decimator` or `capture::Boxcar8Decimator` + `resample_2m_to_1p92m_cubic`).

| Variant | Sample rate (`hz()`) | Protocol `code()` | `DUMP_CTRL_REG` `rx_ctrl_bits()` | Sample period |
| --- | --- | --- | --- | --- |
| `SdrRate::Msps80` | `80_000_000` Hz | `0` | `0x0000_0000` | `12.5` ns (`12_500` ps) |
| `SdrRate::Msps40` | `40_000_000` Hz | `1` | `1 << 15` (`0x0000_8000`) | `25.0` ns (`25_000` ps) |
| `SdrRate::Msps16` | `16_000_000` Hz | `6` | `1 << 16` (`0x0001_0000`) | `62.5` ns (`62_500` ps) |

Receive rates above `16 MS/s` bypass digital decimation inside the Wi-Fi baseband dump path and expose the full anti-aliasing skirt (`40` MHz flat passband at `80 MS/s`, `30` MHz at `40 MS/s`, and `12.8` MHz at `16 MS/s`). TX DAC playback supports only `80 MS/s` and `40 MS/s` (`TxRate::Msps80` and `TxRate::Msps40`).

### 32-bit hardware word layout (`IqSample`)

When `DUMP_CONFIG_REG` (`0x6003_3d90`) selects `DUMP_CONFIG_IQ = 0x000c_2040`, the dump engine packs two signed 10-bit quadrature components and an 8-bit hardware [[term:AGC]] gain index into every 32-bit SRAM word. Bits `[31:28]` carry zero in standard `DUMP_CONFIG_IQ` mode or alternate lane mux nibbles during probe captures.

```text title="Bit layout of one 32-bit SRAM dump word under DUMP_CONFIG_IQ"
 31       28 27           20 19               10 9                 0
+-----------+---------------+-------------------+-------------------+
| aux/spare | agc_gain [7:0]|  signed Q [9:0]   |  signed I [9:0]   |
+-----------+---------------+-------------------+-------------------+
```

`IqSample` performs deterministic two's-complement sign extension and saturation in pure integer operations:

```rust title="IqSample packing and unpacking contract in rust/openmac-sdr/src/lib.rs"
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct IqSample {
    pub i: i16,
    pub q: i16,
    pub gain: u8,
}
```

- **`IqSample::from_raw(word: u32)`**: Extracts bit `[9:0]` as `i`, shifts left by `22` and arithmetic-shifts right by `22` to sign-extend 10 bits into `-512..=511`, extracts `[19:10]` via identical shift sign extension into `q`, and reads `[27:20]` as `gain`.
- **`IqSample::to_raw(self)`**: Clamps both `i` and `q` symmetrically to `-512..=511`, masks each to `0x3ff`, shifts `q` left by `10`, and places `gain` into bits `[27:20]`.
- **`IqSample::to_i8(self)`**: Performs an arithmetic right shift by `2` (`(i >> 2) as i8`, `(q >> 2) as i8`), mapping `-512..=511` cleanly into `-128..=127` for `CAP16` framing and ASCII oscilloscope dumps.

:::note Hardware Q inversion on ESP32-S3 RX dumps
Silicon dump captures under `DUMP_CONFIG_IQ` invert the sign of `Q` relative to standard complex baseband (`I - jQ`). Pure codecs keep `IqSample` values literal, while `openmac_sdr_lte_scan()` and `Boxcar8Decimator` invert `Q` once at ingress so downstream demodulators observe positive frequency alignment.
:::

## Runtime state, concurrency, and PSRAM staging

`rust/openmac-sdr/src/runtime.rs` arbitrates access across CLI diagnostic tasks, LTE scanning loops, Wi-Fi/[[term:BLE]] coexistence, and optional `tx-lab` bursts. Two complementary synchronisation primitives enforce lock ordering without priority inversion.

### Two-tier locking: `S_STATE_LOCK` vs `RadioSessionGuard`

1. **`S_STATE_LOCK` (`Spinlock`) and `with_state()`**: Protects `SdrRuntimeState` fields (`inited`, `freq_mhz`, `fofs_khz`, `gain_auto`, `gain_idx`, `bw_mhz`, `lo`, and `ctdo`). Callers hold `SpinlockGuard` only for brief in-memory struct reads or field updates and never across analogue I2C calibration, `vTaskDelay`, or DMA capture windows.
2. **`S_RADIO_BUSY` (`AtomicBool`) and `RadioSessionGuard`**: Serialises multi-millisecond RF transactions. `RadioSessionGuard::try_acquire()` executes `compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)` on `S_RADIO_BUSY`. If a second task attempts `openmac_sdr_set_freq()`, `openmac_sdr_set_sdm_hz()`, `capture_bank2_in_place()`, or any `tx_lab` transmit while another operation owns the radio, `try_acquire()` fails immediately with `SdrError::NotReady` rather than spinning with interrupts masked.
3. **RAII session release**: Dropping `RadioSessionGuard` stores `false` with `Ordering::Release`, ensuring timeouts, sentinel errors, or `PllOutOfWindow` aborts never leave `S_RADIO_BUSY` stuck true.

### Octal PSRAM staging and watchdog cooperation

Internal DRAM near `0x3fcb_0000..0x3fce_0000` is precious because static `.data`, `.bss`, or heap buffers extending upward collide with the three `64` KiB dump SRAM banks. `runtime.rs` solves this with `alloc_psram_only(nmemb, size)`:

- Calls `heap_caps_calloc(nmemb, size, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT)` using `MALLOC_CAP_SPIRAM = 1 << 10` and `MALLOC_CAP_8BIT = 1 << 2`, keeping internal DRAM completely free of capture arrays.
- **`openmac_sdr_lte_scan()` allocation strategy**: When Octal [[term:PSRAM]] returns valid pointers, `openmac_sdr_lte_scan()` allocates `16,380` raw `IqSample`s plus `1,968` decimated `1.92 MS/s` `IqSample`s in PSRAM and processes full `1.024 ms` bursts per step across up to `128` bursts. On PSRAM-less boards, it automatically degrades to an internal DRAM staging path reading `250`-sample decimated chunks over `8,250` raw samples so LTE detection stays functional inside tight SRAM.
- **`openmac_sdr_pingpong_capture_1p92m()` staging**: Allocates `buf_2m` in PSRAM (`duration_ms * 2_000` packed words up to `40` ms = `80,000` words) via `alloc_psram_only()`, returning `-3` (`psram_oom`) cleanly if allocation fails rather than touching internal heap.
- **FreeRTOS watchdog yields**: `cpu_hz()` queries the live clock frequency (falling back to `160_000_000` Hz if zero), and multi-burst loops in `openmac_sdr_lte_scan()`, `openmac_sdr_pingpong_capture_1p92m()`, and `openmac_sdr_vco_sweep()` call `vTaskDelay(1)` between hardware windows so `IDLE1` services the task watchdog timer.

## Host `esp-sdr` ASCII command parser

`rust/openmac-sdr/src/protocol.rs` implements a zero-allocation, case-insensitive command parser (`parse_command(line: &str) -> Result<SdrCommand, SdrError>`) designed for USB-CDC / UART streaming from host `esp-sdr` Python and Rust tools.

### Tokenisation and error rules

`parse_command()` trims leading and trailing ASCII whitespace, splits on ASCII whitespace, uppercases tokens on the stack for matching, and enforces strict argument counts. Missing required arguments or unknown command verbs return `Err(SdrError::ParseError)`. Trailing unexpected tokens after a complete command also return `Err(SdrError::ParseError)`. Values violating numerical ranges return `Err(SdrError::InvalidArg)` so host tooling distinguishes syntax corruption from radio limit violations.

| Command grammar | `SdrCommand` variant | Parameter validation rules | Rejection code |
| --- | --- | --- | --- |
| `INFO` | `Info` | Zero arguments permitted. | `ParseError` on extra tokens |
| `LIMITS?` | `Limits` | Zero arguments permitted. | `ParseError` on extra tokens |
| `RANGE?` | `Range` | Zero arguments permitted. | `ParseError` on extra tokens |
| `FREQ <mhz>` | `Freq { mhz: u16 }` | `100..=6_000` (`MIN_FREQ_MHZ..=MAX_FREQ_MHZ`). | `InvalidArg` out of range |
| `FOFS <khz>` | `Fofs { khz: i32 }` | `-1_000..=1_000` (`-MAX_FOFS_KHZ..=MAX_FOFS_KHZ`). | `InvalidArg` out of range |
| `GAIN AUTO` \| `GAIN HARDWARE` | `GainAuto` | Case-insensitive keyword; zero trailing tokens. | `ParseError` on extra tokens |
| `GAIN [MANUAL] <idx>` | `GainManual { idx: u8 }` | Optional `MANUAL` keyword; `idx` parses as `u8` (`0..=255`). | `ParseError` on bad integer |
| `BW <mhz>` \| `BANDWIDTH <mhz>` | `Bw { mhz: u8 }` | `0..=80` MHz (`0` restores widest LPF calibration). | `InvalidArg` if `> 80` |
| `CAP <n> <rate>` | `Cap { samples, rate }` | `1..=16_380` (`MAX_BURST_SAMPLES`), `rate in {0, 1, 6}`. | `InvalidArg` out of bounds |
| `CAP16 <n> <rate>` | `Cap16 { samples, rate }` | `1..=16_380` (`MAX_BURST_SAMPLES`), `rate in {0, 1, 6}`. | `InvalidArg` out of bounds |
| `CAP20 <n> <rate>` | `Cap20 { samples, rate }` | `1..=16_380` (`MAX_BURST_SAMPLES`), `rate in {0, 1, 6}`. | `InvalidArg` out of bounds |
| `SPAN <n> <rate>` | `Span { samples, rate }` | `1..=46_080` (`MAX_SPAN_SAMPLES`), `rate in {0, 1, 6}`. | `InvalidArg` out of bounds |
| `SPEC <ms> <nfft> <avg> <rate> [mode]` | `Spec { ... }` | `nfft in {256, 512, 1024, 2048}`, `avg in 1..=4096`, `mode in 0..=2`. | `InvalidArg` on invalid grid |
| `IQS <ms> <decim> <bits> <rate> [shift] [mode]` | `Iqs { ... }` | `decim in {64,128,256,512,1024}`, `bits in {4,8,16}`, `shift <= 15`, `mode in {0,2}`. | `InvalidArg` on invalid config |
| `LTE SCAN [band]` | `LteScan { band: Option<u8> }` | Optional non-zero `u8` band index (`0` rejected). | `InvalidArg` if `band == 0` |
| `LTE LOCK <mhz>` | `LteLock { mhz: u16 }` | `100..=6_000` (`MIN_FREQ_MHZ..=MAX_FREQ_MHZ`). | `InvalidArg` out of range |
| `CTDO` | `Ctdo` | Zero arguments permitted. | `ParseError` on extra tokens |
| `PROBE [all\|lanes\|ctrl\|coex]` | `Probe { mode: ProbeMode }` | Optional mode token; defaults to `ProbeMode::All`. | `ParseError` on unknown mode |

Rate code decoding accepts `0` (`SdrRate::Msps80`), `1` (`SdrRate::Msps40`), and `6` (`SdrRate::Msps16`). Notice that `MAX_FOFS_KHZ` inside `protocol.rs` caps ASCII `FOFS` host commands at `±1,000` kHz (`±1` MHz), whereas internal `lo::plan_lo()` accepts up to `±50,000` kHz for multi-MHz intermediate offsets.

## Binary wire frames (`IQS1`, `CAP16`, `CAP20`)

Every binary transfer format in `protocol.rs` appends a little-endian 32-bit IEEE 802.3 / zlib CRC (`crc32_ieee()` from `dsp.rs`, reflected polynomial `0xEDB8_8320`, verified against `"123456789" -> 0xCBF4_3926`).

### `IQS1` continuous-stream frame format

Continuous decimated I/Q streaming (`IQS` command) packets baseband samples into bounded `IQS1` frames (`IQS1_HEADER_LEN = 24`, `IQS1_MAX_PAYLOAD_LEN = 1024`, `IQS1_TRAILER_LEN = 4`, `IQS1_MAX_FRAME_LEN = 1052` bytes).

| Byte offset | Size | Field (`Iqs1Header`) | Encoding and validation |
| --- | --- | --- | --- |
| `0..4` | `4` B | `magic` | Literal ASCII `b"IQS1"` (`IQS1_MAGIC`). |
| `4..8` | `4` B | `seq` | Monotonic little-endian `u32` frame sequence counter starting at `0`. |
| `8..16` | `8` B | `sample_idx` | Little-endian `u64` index of the first output sample in this frame. |
| `16..18` | `2` B | `count` | Little-endian `u16` complex sample count (`payload.len() == count * bytes_per_sample`). |
| `18` | `1` B | `bits` | Component width: `4` (1 byte/sample), `8` (2 bytes/sample), or `16` (4 bytes/sample). |
| `19` | `1` B | `flags` | Bit `0`: `IQS1_FLAG_GAP = 1` (clock/FIFO gap); bit `1`: `IQS1_FLAG_DROPPED = 2` (samples lost). |
| `20..22` | `2` B | `decim` | Little-endian `u16` decimation factor (`64`, `128`, `256`, `512`, or `1024`). |
| `22` | `1` B | `gain` | Hardware [[term:AGC]] gain byte captured on the first sample of the block. |
| `23` | `1` B | `shift` | Rounding right shift passed to `Decimator::process_packed()` (`default_iqs_shift`). |
| `24..24+N` | `N` B | `payload` | Packed interleaved signed `(I, Q)` stream (`N <= 1024`). |
| `24+N..28+N` | `4` B | `crc32` | Little-endian `crc32_ieee()` calculated across bytes `0..24+N`. |

`encode_iqs1_frame(header, payload, out)` validates payload length against `IQS1_MAX_PAYLOAD_LEN`, verifies `count` matches `payload.len()`, writes the 24-byte header and payload, and appends the 4-byte CRC. `decode_iqs1_frame(buf)` checks minimum frame length (`28` bytes), `IQS1_MAGIC`, `bits`, `decim`, exact payload length match, and finally verifies the CRC32 trailer, returning `SdrError::IntegrityFailed` on CRC mismatch or `SdrError::ParseError` on framing corruption.

### `CAP16` and `CAP20` snapshot formats

Burst snapshot commands (`CAP16` and `CAP20`) serialise raw 10-bit capture arrays plus a trailing 4-byte IEEE CRC32 without splitting across fixed frames:

- **`CAP16` (`encode_cap16` / `encode_cap16_with_q_sign`)**: Writes `2` bytes per `IqSample` (`[i8, q8]`) by calling `IqSample::to_i8()`, returning `(total_bytes, crc32_ieee)`. Passing `negate_q = true` saturating-negates `Q` before shifting to align `(I, -Q)` hardware captures with positive baseband conventions.
- **`CAP20` (`cap20_byte_len` / `encode_cap20` / `encode_cap20_with_q_sign` / `decode_cap20`)**: Preserves full 10-bit sample resolution without precision loss, requiring `cap20_byte_len(n) = (n * 5 + 1) / 2` payload bytes before the CRC32 trailer.

`CAP20` packs every pair of complex samples `(s0, s1)` LSB-first across `5` consecutive bytes (`40` bits = `4 * 10` signed bits):

| Byte index in 5-byte pair | Bits `[3:0]` | Bits `[7:4]` |
| --- | --- | --- |
| Byte `0` | `s0.i[3:0]` | `s0.i[7:4]` |
| Byte `1` | `s0.i[9:8]` in `[1:0]`, `s0.q[1:0]` in `[3:2]` | `s0.q[5:2]` |
| Byte `2` | `s0.q[9:6]` | `s1.i[3:0]` (or `0x0` if odd sample count) |
| Byte `3` | `s1.i[7:4]` | `s1.i[9:8]` in `[1:0]`, `s1.q[1:0]` in `[3:2]` |
| Byte `4` | `s1.q[5:2]` | `s1.q[9:6]` |

When `n` is odd, `encode_cap20_with_q_sign()` emits `3` bytes for the trailing sample and masks the upper nibble of byte `2` with `0x0f`. `decode_cap20()` unpacks 10-bit unsigned slices back into two's-complement `i16` values (`-512..=511`) and sets `gain = 0` on decoded samples.

## Runtime C-ABI entry points

`runtime.rs` exports the C-ABI surface invoked by `openmac-app/src/main_app.rs` and `openmac-app/src/lte_cli.rs` on ESP32-S3 Xtensa firmware.

| C-ABI symbol | Execution prerequisites | Operations and output behaviour |
| --- | --- | --- |
| `openmac_sdr_print_status()` | Reads `S_STATE_LOCK`, `live_sram_bounds()`. | Reports bank reservation, DRAM/IRAM/PSRAM headroom, LO state, `tx_lab` status, and `CtdoSnapshot`. |
| `openmac_sdr_set_freq(mhz)` | Acquires `RadioSessionGuard`, ensures `RadioLo`. | Tunes `RadioLo::tune(mhz, fofs_khz, ctdo.corr_ppb(), now_ms())` via `FastLockCache`. |
| `openmac_sdr_set_sdm_hz(rf_hz)` | Acquires `RadioSessionGuard`, ensures `RadioLo`. | Writes direct 24-bit SDM via `RadioLo::tune_direct_sdm()` for sub-kHz crystal experiments. |
| `openmac_sdr_set_fofs(khz)` | Reads/updates `S_STATE_LOCK` (`±50_000` kHz). | Stores runtime frequency offset applied on subsequent `RadioLo` tunes. |
| `openmac_sdr_set_gain(auto, idx)` | Updates `RxGainTracker`, applies via `RadioLo`. | Toggles hardware AGC or forces manual baseband gain (`0..=255`). |
| `openmac_sdr_set_bw(mhz)` | Updates `LpfState` (`0..=80` MHz). | Writes BBTOP LPF capacitor code (`0x67:0:4/5`) or restores calibrated auto defaults. |
| `openmac_sdr_capture_and_report(n, rate, do_fft)` | `RadioSessionGuard`, Bank 2 safe (`1..=16_380`). | Runs burst capture via `capture_bank2_in_place()`, logs `analyze_lite` min/max, `empirical_ksps`, `detect_burst_edge()`, IQ imbalance, and 32-bin spectrum. |
| `openmac_sdr_ring_test(dur_ms)` | Bank 2 safe (`DUMP_CTRL_CIRCULAR_MODE`). | Arms circular mode (`16 MS/s`), waits `dur_ms`, verifies sentinel overwriting and `DUMP_WRITE_INDEX_REG` progress. |
| `openmac_sdr_lte_scan(freq_mhz, bursts)` | Tunes LO, stages PSRAM (`<= 128` bursts) or DRAM fallback. | Captures bursts, negates `Q`, runs `scan_lte_16m()`, prints PCI/PSS/SSS/SNR/CFO, and feeds `st.ctdo.update()`. |
| `openmac_sdr_pingpong_capture_1p92m(...)` | Requires `reserve-two-banks` + PSRAM `buf_2m`. | Streams `1..=40` ms contiguous `16 MS/s` via Bank 2/1 ping-pong, decimates to `2.0 MS/s`, resamples to `1.92 MS/s`. |
| `openmac_sdr_ctdo_apply()` | Reads `st.ctdo.corr_ppb()`. | Propagates net crystal delta to all `85` slots via `apply_xtal_ppb_to_phy_freq_mem()`. |
| `openmac_sdr_vco_sweep()` | Calls `vTaskDelay(1)` between steps. | Sweeps `1800..=2900` MHz in `50` MHz steps and logs VCO lock window boundaries (`0x62:1:12[3:2]`). |
| `openmac_sdr_probe_{regs,lanes,ctrl,coex,deep}()` | Receive-only Bank 2 captures. | Sweeps lane muxes, clock dividers, Wi-Fi/BLE coexistence, and differential `256/768`-sample timing. |
| `openmac_sdr_tx_*()` | Feature `tx-lab` + `TxPermit` + `RadioSessionGuard`. | Exposes status, abort, permit management, CW, two-tone, and arbitrary baseband TX bursts. |

Internally, `ensure_lo()` calls `openmac_phy::init::esp_wifi_bt_power_domain_on()`, constructs `RadioLo::new()` with `set_fast_lock(true, 300)`, and lazily seeds `CtdoState::new(cpu_hz() / 1_000_000)` when `obs_count == 0`. `run_raw_ctrl_capture()` provides the shared Bank 2 hardware probe engine (`BURST_SENTINEL` fill, `SRAM_USAGE_3_REG` restore, timeout reporting), `err_name()` maps all nine `SdrError` variants onto static diagnostic strings (`"unsupported"`, `"invalid_arg"`, `"not_ready"`, `"bank_unavailable"`, `"timeout"`, `"integrity"`, `"pll_out_of_window"`, `"tx_forbidden"`, `"parse"`), `lock_state_name()` formats `CtdoLockState` as `"UNLOCKED"`, `"ACQUIRING"`, `"LOCKED"`, or `"HOLDOVER"`, and `analyze_lite()` computes lightweight time-domain min/max/DC metrics when `do_fft` is false.

:::see-also
- [[sdr/regs-and-bank-reservation|SDR registers and bank reservation]]
- [[sdr/lo-fastlock-and-ctdo|SDR LO, FastLock, and CTDO]]
- [[sdr/pingpong-rx-and-dsp|SDR ping-pong RX and DSP]]
- [[sdr/tx-lab-and-dac|SDR TX lab and DAC engine]]
:::
