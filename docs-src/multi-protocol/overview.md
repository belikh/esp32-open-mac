---
title: Multi-protocol radio architecture
summary: Cross-crate no_std design, ESP32-S3 RFPLL and host-I/Q boundaries, Core 1 scan execution, spectral inversion contracts, and tx-lab DAC DSP integration.
section: multi-protocol
order: 10
icon: router
audience: developers
status: stable
---

Six standalone `#![no_std]` Rust crates (`openmac-elrs`, `openmac-rc`, `openmac-ism24`, `openmac-dect`, `openmac-ntn`, and `openmac-dvbt`) implement clean-room physical layers, forward error correction, framing codecs, and link state machines with zero external crate dependencies. On ESP32-S3, `rust/openmac-app/src/radio_cli.rs` dispatches receive-only CLI scans for those crates onto a transient Core 1 FreeRTOS task backed by Octal [[term:PSRAM]] and the `openmac-sdr` capture engine.

## Crate design principles

Every multi-protocol crate separates pure baseband DSP and framing from board hardware. None of the six crates declares a `[dependencies]` entry on `openmac-idf-sys`, `openmac-sdr`, `openmac-phy`, or `alloc`. This isolation keeps host unit and integration tests running directly on x86_64 and ARM64 toolchains while guaranteeing deterministic memory usage on bare-metal Xtensa targets.

### Workspace feature and `no_std` matrix

Each crate defines an identical opt-in `tx-lab` feature flag (`default = []`) in its `Cargo.toml` so default firmware builds exclude all transmit frame builders and IQ modulators at compile time.

| Crate | `Cargo.toml` features | `no_std` attribute | Integration test file | Key workspace consumers |
| --- | --- | --- | --- | --- |
| `openmac-elrs` | `default = []`, `tx-lab = []` | `#![no_std]` | `rust/openmac-elrs/tests/elrs_loopback.rs` | `openmac-app` (`radio_cli.rs`) |
| `openmac-rc` | `default = []`, `tx-lab = []` | `#![cfg_attr(not(test), no_std)]` | `rust/openmac-rc/tests/rc_loopback.rs` | `openmac-app` (`radio_cli.rs`) |
| `openmac-ism24` | `default = []`, `tx-lab = []` | `#![no_std]` | `rust/openmac-ism24/tests/ism24_loopback.rs` | `openmac-app` (`radio_cli.rs`) |
| `openmac-dect` | `default = []`, `tx-lab = []` | `#![no_std]` | `rust/openmac-dect/tests/dect_loopback.rs` | `openmac-app` (`radio_cli.rs`) |
| `openmac-ntn` | `default = []`, `tx-lab = []` | `#![no_std]` | `rust/openmac-ntn/tests/ntn_loopback.rs` | `openmac-app` (`radio_cli.rs`) |
| `openmac-dvbt` | `default = []`, `tx-lab = []` | `#![no_std]` | `rust/openmac-dvbt/tests/dvbt_loopback.rs` | `openmac-app` (`radio_cli.rs`) |

### Compile-time safety and transactional pre-validation

Every multi-protocol crate enforces two defensive coding contracts across its public APIs so host callers and Core 1 tasks never corrupt partial state on invalid inputs:

- **Compile-time TX exclusion**: Default Cargo builds omit every transmit waveform builder, sync encoder, and `TxPermitToken` constructor behind `#[cfg(any(test, feature = "tx-lab"))]`. Firmware images compiled without `tx-lab` cannot even reference modulation functions at link time.
- **Pre-mutation validation**: Mutating functions validate lengths, offsets, and finite bounds before writing to caller buffers or updating internal protocol state machines. In `openmac-ism24`, `EsbTx::begin_tx` checks `WaitAck` state and payload size before advancing `next_pid`. In `openmac-dvbt`, `conv_encode_punctured` validates `*punc_pos` and `out.len()` before mutating `*state`, `*punc_pos`, or `out`. Likewise, `rs_decode_204_188` leaves `pkt204` untouched when more than `8` byte errors occur, while `qam_map` and `demap_carrier_llrs` reject mismatched slice lengths before writing.

### Error taxonomy symmetry across crates

All six crates avoid panic-based error handling in DSP and parser loops, returning `Copy + Eq` error enums instead.

| Crate | Primary error type(s) | Band / RFPLL check error | Amplitude / TX permit error | Sync / FEC mismatch errors |
| --- | --- | --- | --- | --- |
| `openmac-elrs` | `ElrsError` (`11` variants) | `HardwareBandUnsupported`, `FrequencyOutOfRange` | `InvalidArg` (`amplitude <= 0`, bad `sps` / `preamble_bytes`) | `SyncNotFound`, `CrcMismatch`, `FecFailure`, `UidMismatch` |
| `openmac-rc` | `RcError` (`10` variants) | `InvalidFrequency` | `InvalidConfig`, `TxNotPermitted` | `SyncNotFound`, `CrcMismatch`, `InvalidFrame`, `InvalidLength` |
| `openmac-ism24` | `GfskError`, `EsbError`, `AntError` | `InvalidRfChannel`, `AntError::InvalidRfChannel` | `GfskError::InvalidAmplitude`, `EsbError::InvalidTxState` | `NoSync`, `CrcMismatch`, `DuplicatePacket`, `NetworkKeyMismatch` |
| `openmac-dect` | `DectBandError`, `DectGfskError`, `TdmaError`, `MacError` | `UnsupportedByEsp32S3`, `InvalidCarrier` | `DectGfskError::InvalidAmplitude` | `NoSync`, `Truncated`, `UnexpectedChannel` |
| `openmac-ntn` | `NtnError` (`13` variants) | `UnsupportedHardwareBand`, `InvalidRange` | `InvalidConfig`, `TxNotPermitted` | `SyncNotFound`, `FecUncorrectable`, `InvalidSib19`, `BitStreamEof` |
| `openmac-dvbt` | `DvbtError` (`9` variants) | `UnsupportedBand` | `InvalidArg`, `TxForbidden` | `SyncNotFound`, `RsUncorrectable`, `TpsBchUncorrectable`, `TpsSyncInvalid`, `PilotSyncLost`, `TsSyncLost` |

### Zero-heap and bounded-stack discipline

All six crates compile and run without dynamic heap allocation. Large working arrays never sit on automatic call stacks, keeping MCU stack depth predictable across FreeRTOS tasks:

| Crate | Modulation / Rate | Forward Error Correction (FEC) | Integrity Check | Working memory budget |
| --- | --- | --- | --- | --- |
| `openmac-elrs` | LoRa CSS (`SF5..=SF10`), FLRC (`650k`/`1.3M`) | Hamming `(4, 5..=8)` + LFSR, `8`-state conv (`1/2`, `3/4`) | `CRC-14` (UID-seeded), `CRC-8`, `CRC-16` | `LoraWorkspace2G4` (~`2.8` KiB) / `SubGhz` (~`9.0` KiB), `FlrcWorkspace` (`580` B) |
| `openmac-rc` | GFSK (`100k`–`500k`), O-QPSK/MSK (`1 Mchip/s`) | Walsh-32 PN64 spreading (`6` chip errors/byte on DSMX) | `CRC-16/CCITT` (or seeded `dsmx_crc_seed`) | Two `32`-entry stack rings (`256` B total) |
| `openmac-ism24` | GFSK (`1M`/`2M`, `BT = 0.5`) | None (ESB/ANT raw + 3-bit preamble recovery) | `CRC-8` / `CRC-16`, ANT header XOR + `CRC-16` | Fixed `32` B / `64` B frame buffers |
| `openmac-dect` | GFSK (`1.152 Mbit/s`, `h = 0.5`, `BT = 0.5`) | None (A-field + 4x protected B-field CRC) | `R-CRC16` (`0x0589`), `X-CRC4` (`0x03`), Z-field | `24`-slot `P32FrameScan` (`~1.5` KiB) |
| `openmac-ntn` | RRC DQPSK (`25 ksym/s`, `alpha = 0.4`) | `8x BCH(31,21)` (`t = 2` per block) | `MSS_UW_BPSK` + 8 BCH syndromes + `SIB19` UPER | `< 1` KiB stack (`demodulate_ira_burst`), `1.6` KiB TX symbol array |
| `openmac-dvbt` | `2K`/`8K` COFDM (`QPSK`/`16QAM`/`64QAM`) | `64`-state Viterbi + `Forney` (`I=12, M=17`) + `RS(204,188)` | `TPS BCH(67,53)`, `PRBS`, `RS(204,188)` (`t = 8`) | Borrowed FFT/channel slices + `ViterbiDecoder` (`< 2048` B) |

Large working arrays use one of three explicit ownership patterns across the workspace:

- **Caller-owned workspaces (`openmac-elrs`)**: `LoraWorkspace<const MAX_N: usize = 1024>` (`LoraWorkspace2G4` for `256` FFT bins and `LoraWorkspaceSubGhz` for `1024` FFT bins) stores `re: [f32; MAX_N]`, `im: [f32; MAX_N]`, `symbols: [u16; 256]`, `codewords: [u8; 256]`, and `bytes: [u8; 66]` in caller or PSRAM memory. `FlrcWorkspace` stores `traceback: [u8; 528]` and `decoded: [u8; 52]` (`~580` bytes, well under 1.2 KiB).
- **Borrowed delay lines and scratch slices (`openmac-dvbt`)**: `ForneyInterleaver` and `ForneyDeinterleaver` borrow `&mut [u8; FORNEY_BUF_LEN]` (`1122` bytes), while `DvbtDemod` and `DvbtMod` borrow `fft_scratch` (`2048` or `8192` `IqF32` slots), `chan_est` (`1705` or `6817` `IqF32` slots), and `raw_llrs`. `ViterbiDecoder` holds `[i32; 64]` path metrics and `[u64; 128]` traceback masks (`size_of::<ViterbiDecoder>() < 2048` bytes).
- **Fixed-capacity stack rings (`openmac-rc`, `openmac-ism24`, `openmac-ntn`)**: `GfskDemod::find_and_read` allocates two 32-entry circular arrays (`p_ring: [u32; 32]` and `d_ring: [i32; 32]`, `256` bytes total). `demodulate_ira_burst` in `openmac-ntn` keeps stack usage under `1 KiB`, while `modulate_ira_burst` bounds its stack symbol buffer at `PreambleLen::Long64.total_burst_symbols()` (`200` `(f32, f32)` pairs = `1.6 KiB`).

### Non-coherent vs coherent DSP acquisition strategies

Because the six crates span constant-envelope FSK, chirp spread spectrum, direct-sequence O-QPSK, RRC-filtered DQPSK, and multi-carrier COFDM, each crate pairs its modulation physics with a tailored `#![no_std]` timing and CFO estimator:

| Modulation family | Used in | Discriminator / Transform | CFO estimation | Symbol / frame timing recovery |
| --- | --- | --- | --- | --- |
| LoRa CSS (`SF5..=SF10`) | `openmac-elrs` | Baseband dechirp + radix-2 FFT (`32..=1024` bins) | Joint `(kd + ku) / 2` upchirp/downchirp pairing | `(kd - ku) / 2` plus SFD 2.25-symbol interpolation |
| GFSK (`BT = 0.5`, `h = 0.5..1.0`) | `openmac-elrs` FLRC, `openmac-rc`, `openmac-ism24`, `openmac-dect` | Conjugate phase step (`atan2_rad` or CORDIC `atan2_q15`) | Complementary alternating 3-bit / sync polarity mean | Multi-phase sync scan + Gardner TED (`0.28 -> 0.08` gain) |
| PN64 O-QPSK / MSK (`1 Mchip/s`) | `openmac-rc` DSMX | Integer CORDIC `atan2_q15` + 64-chip Walsh correlator | Mean phase step across `DSMX_SYNC_PN64` chip polarities | Sub-chip phase scan + soft Walsh-32 correlation peak |
| RRC DQPSK (`alpha = 0.4`, `25 ksym/s`) | `openmac-ntn` IRA | Sliding lag-1 tone detector + `±2`-symbol RRC matched filter | Coarse lag-1 frequency within `[-max_doppler_search_hz, +max_doppler_search_hz]` + UW half-split fine fit | `0.25`-sample UW sweep correlating `MSS_UW_BPSK` (`12` sym) |
| 2K / 8K COFDM | `openmac-dvbt` | `fft_radix2` (`2048` / `8192` bins) | Cyclic prefix fractional CFO + scattered/continual pilot CPE | Normalised delay-and-multiply CP metric (`sync_cyclic_prefix`) |

Notice how each GFSK demodulator eliminates carrier frequency drift asymmetrically against sync words. Non-alternating payload runs bias raw mean frequency estimates, so `openmac-ism24` and `openmac-dect` average opposite 3-bit transitions (`1, 0, 1` and `0, 1, 0`), while `openmac-rc` weights `refined_dc` from known expected sync-word bit polarities plus the alternating preamble tail.

| Crate | Verified CFO loopback envelope | Timing offset resilience |
| --- | --- | --- |
| `openmac-elrs` | `±11.2` kHz (`BAND_2G4` LoRa), FLRC sync regression | Arbitrary fractional delay (`interp_iq` + `lock_and_decode`) |
| `openmac-rc` | `±35` to `±45` kHz across all 4 protocols | `2..=4` phase grid + 8-step eye search + Gardner TED |
| `openmac-ism24` | `±55` kHz (`1M` / `2M` ESB and `1M` ANT+) | `0.5`-sample fractional delay + `4..=16` phase sweep + Gardner TED |
| `openmac-dect` | `±45` kHz (`1.152` Mbps P32 bursts) | Multi-phase `slot_score` sweep + `0.28 -> 0.08` Gardner TED |
| `openmac-ntn` | `±35` kHz CFO + `±400` Hz/s Doppler ramp (`< 0.49 * fs`) | Lag-1 tone preamble + `0.25`-sample `MSS_UW_BPSK` timing sweep |
| `openmac-dvbt` | `380` Hz CFO + `[-0.5, +0.5)` subcarrier fractional lock | `sync_cyclic_prefix` delay-and-multiply + linear pilot interpolation |

### Pure-core fixed-point and transcendental math

Because bare-metal `#![no_std]` builds cannot link `libm` or `std::f32`, each crate implements deterministic arithmetic matched to its signal-processing tolerances:

| Crate | Arithmetic model | Key primitives | Precision / role |
| --- | --- | --- | --- |
| `openmac-elrs` | `core` `f32` + radix-2 FFT | `sin_cos_turns`, `atan2_f32`, `exp_f32`, `erf_f32`, `fft_radix2_inplace` | `< 2e-6` trig, `< 1.5e-7` `erf`, iterative power-of-2 FFT |
| `openmac-rc` | Integer CORDIC Q15 / Q24 / Q32 | `atan2_q15`, `sin_cos_q15`, `isqrt_u64`, `erf_q24`, `ratio_to_db_x10` | 14-iteration CORDIC, zero floating point in DSP path |
| `openmac-ism24` | `core` `f32` | `atan2_rad`, `log10_f32`, `sin_cos_rad`, `erf_f32` | `< 0.0002 rad` discriminator, `erf` GFSK pulse shaping |
| `openmac-dect` | `core` `f32` | `atan2_rad`, `log10_f32`, `sin_cos_rad`, `erf_f32` | `1.152 Mbit/s` GFSK discrimination and `BT = 0.5` TX |
| `openmac-ntn` | `core` `f64` + `f32` | `sqrt_f64`, `sin_cos_f64`, `atan2_f64`, `asin_f64`, `acos_f64` | `< 1e-12` `sin_cos` for RK4 ECEF orbit propagation |
| `openmac-dvbt` | `core` `f32` | `sqrt_f32`, `sin_cos_rad`, `atan2_f32`, `fft_radix2` | `< 1e-6` trig for `2K`/`8K` COFDM FFT and max-log LLR |

### Baseband I/Q sample types across crates

Each crate defines a self-contained complex sample struct so crates compile independently:

| Crate | Sample type | Scale / range | Conjugation / inversion helper |
| --- | --- | --- | --- |
| `openmac-elrs` | `Iq16 { i: i16, q: i16 }` | Normalised via `1.0 / 32767.0` (`clamp_i16` clamps to `±32767`) | `Iq16::conj()`, `invert_q_sample()`, `invert_q_inplace()` |
| `openmac-rc` | `IqSample { i: i16, q: i16 }` | Integer `i16` (`power_u64` in `i64` arithmetic) | `IqSample::conj()`, `invert_q_sample()`, `invert_q_in_place()`, `IqView` |
| `openmac-ism24` | `IqSample { i: i16, q: i16 }` | Signed `i16` (`q.saturating_neg()` on `i16::MIN`) | `IqSample::from_raw(i, q, invert_q)`, `with_invert_q(invert_q)` |
| `openmac-dect` | `IqSample { i: i16, q: i16 }` | Signed `i16` (`q.saturating_neg()` on `i16::MIN`) | `IqSample::from_raw(i, q, invert_q)`, `with_invert_q(invert_q)` |
| `openmac-ntn` | `Iq16 { i: i16, q: i16 }` | Signed `i16` (`clamp_i16` saturates to `i16::MIN..=i16::MAX`) | `invert_q` param in `MssModemConfig` and `apply_doppler_ramp` |
| `openmac-dvbt` | `IqF32` and `Iq16` | `Iq16::to_f32()` divides by `32768.0`; `scale_to_iq16_dac10` clamps `±511` | `invert_q(IqF32)`, `invert_q_slice(&mut [IqF32])` |

## RF hardware limits versus host-I/Q mode

The ESP32-S3 [[term:RFPLL]] tunes across `2000..=2800 MHz` (`2400..=2483 MHz` directly, and `2000..=2200 MHz` via its `5/6` divider), and its baseband dump engine samples up to `16 MS/s`. Every multi-protocol crate encodes explicit band honesty constants and runtime checks so firmware never tunes an out-of-window frequency silently. For the full per-CLI band summary and step-by-step operator instructions, see [[guides/multi-protocol-radio|Multi-protocol radio scanning]] and [[reference/cli-commands|CLI commands]].

| Crate | Native ESP32-S3 RF check | Rejection error / flag | Host-I/Q only allocations |
| --- | --- | --- | --- |
| `openmac-elrs` | `BandProfile::check_esp32s3_tuning()` | `ElrsError::HardwareBandUnsupported` | `BAND_915` (`902..=928`), `BAND_868` (`863..=870`), `BAND_433` (`433.05..=434.79 MHz`) |
| `openmac-rc` | `ISM_24_BAND.contains_mhz(freq_mhz)` | `RcError::InvalidFrequency` | None (`2400..=2483 MHz` is native) |
| `openmac-ism24` | `is_esp32s3_freq_supported(freq_mhz)` | `ESP32S3_SUPPORTED = true` (`ch 0..=83`) | `ch 84..=125` (`2484..=2525 MHz`) rejected on live CLI |
| `openmac-dect` | `DectBand::check_esp32s3_tune()` | `DectBandError::UnsupportedByEsp32S3` | All bands (`1880..=1900`, `1920..=1930 MHz`) |
| `openmac-ntn` | `BandSpec::require_esp32s3_dl(freq_mhz)` | `NtnError::UnsupportedHardwareBand` | `n256` UL (`1980..=2010`), `n255` L-band, Iridium, Inmarsat/BGAN |
| `openmac-dvbt` | `DvbtBand::esp32s3_supported()` | Always `false` (`DvbtError::UnsupportedBand`) | VHF (`174..=230`), UHF (`470..=862`), AU UHF (`520..=820 MHz`); baseband `<= 9.143 MS/s` fits external downconverter |

Notice the asymmetry between TX lab RFPLL limits and RX scan policy. `openmac-sdr/src/tx_lab.rs` defines `TX_RFPLL_MIN_MHZ = 1842` for its `5/6` divider sweep in shielded lab tests. The receive crates (`openmac-dect`, `openmac-ntn`, `openmac-dvbt`, and `openmac-elrs` sub-GHz) enforce `2000..=2800 MHz` (`2000..=2200 MHz` for `5/6` divider `n256` DL) because ESP32-S3 RX front-end matching and calibration tables are validated only down to `2000 MHz`.

## Spectral inversion and I/Q sample contracts

ESP32-S3 hardware capture via `DUMP_CONFIG_IQ` delivers spectrally inverted complex baseband (`I - jQ`). Every multi-protocol demodulator accepts an explicit `invert_q: bool` configuration field and every crate exports a conjugation helper.

To prevent double negation, `rust/openmac-app/src/radio_cli.rs` enforces a single-negation contract between `openmac-sdr` and downstream demodulators:

1. **Ping-pong `1.92 MS/s` path**: `openmac_sdr_pingpong_capture_1p92m` already negates `Q` inside its `.iram1.openmac` `Boxcar8Decimator` (`(-sq + 4) >> 3`, clamped at `511`). Downstream handlers `run_elrs_scan`, `run_rc_scan`, and `run_ntn_scan` copy the `[i16; 2]` samples verbatim and pass `invert_q = false`.
2. **Raw `16 MS/s` Bank 2 burst path**: `openmac_sdr::capture::burst_capture_raw` returns un-negated hardware words (`I - jQ`). The shared helper `capture_raw_16m_iq` in `radio_cli.rs` unpacks `IqSample::from_raw(w)` and executes `s.q = s.q.saturating_neg()` once while accumulating RMS and peak power, then sets `invert_q = false` on `FlrcConfig`, `RcProtocol` receivers, `GfskConfig`, and `AntRx`.
3. **Host-I/Q capture path**: Offline captures taken directly from `burst_capture_raw` or SDR file dumps that retain raw `I - jQ` polarity pass `invert_q = true` directly to the crate's config or demodulator.

## Core 1 transient task dispatcher (`radio_cli.rs`)

Running multi-protocol FFTs, Viterbi tracebacks, and four-protocol RC scans directly on the main CLI task would risk exhausting the shell stack or tripping the Core 0 task watchdog. `rust/openmac-app/src/radio_cli.rs` isolates all live capture and DSP work inside a transient FreeRTOS task pinned to Core 1 under `#[cfg(openmac_has_app_bindings)]`.

### Memory capabilities, `RadioJob`, and task lifecycle

`radio_cli.rs` defines three ESP-IDF heap capability flags (`MALLOC_CAP_SPIRAM = 1 << 10`, `MALLOC_CAP_INTERNAL = 1 << 11`, `MALLOC_CAP_8BIT = 1 << 2`) and two global synchronisation statics (`S_RADIO_RUNNING: AtomicBool` and `S_LAST_TASK_HWM: SyncCell<u32>`). `run_transient_radio_job(kind: RadioJobKind, mhz: u32, ms: u32, label: *const c_char)` coordinates execution across five `RadioJobKind` variants (`ElrsScan`, `RcScan`, `IsmEsb { rate_mbps }`, `IsmAnt { ch }`, and `NtnScan`):

1. **Exclusive lock**: `S_RADIO_RUNNING.swap(true, Ordering::AcqRel)` rejects concurrent calls immediately with `<label>: another radio scan is running`.
2. **Job control block**: Allocates `RadioJob { kind, mhz, ms, done: AtomicBool }` via `calloc(1, size_of::<RadioJob>())` (returning `<label>: oom` on failure and releasing `S_RADIO_RUNNING`).
3. **Core 1 task spawn**: Invokes `xTaskCreatePinnedToCore` with stack `RADIO_TASK_STACK = 16_384` bytes, priority `4`, task name `"radio_scan"`, and `core_id = 1` on `openmac_target_esp32s3` (`APP_TSK_NO_AFFINITY` otherwise). If creation fails (`!= APP_PD_PASS`), it queries `heap_caps_get_largest_free_block(MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT)` and prints `<label>: task create failed (largest_int=<n> need=16384)`.
4. **Target guard**: Inside `radio_scan_task`, builds lacking both `target_arch = "xtensa"` and `openmac_target_esp32s3` skip hardware execution and print `radio scan: ESP32-S3 target only`.
5. **Polling and teardown**: The CLI thread polls `(*job_ptr).done.load(Ordering::Acquire)` every `pd_ms_to_ticks(10).max(1)` up to `30_000` ms. On timeout it prints `<label>: timeout after 30000 ms` and returns early leaving `S_RADIO_RUNNING` set so a hung task cannot be re-entered; on completion it delays `pd_ms_to_ticks(20).max(2)` for `vTaskDelete(null_mut())`, frees `job_ptr`, and clears `S_RADIO_RUNNING`.
6. **High-water mark tracking**: Every scan prints `hwm=<bytes>` from `uxTaskGetStackHighWaterMark(null_mut())`, and `radio_scan_task` records the final reading in `S_LAST_TASK_HWM`.

All large capture, workspace, and resampled buffers inside `run_elrs_scan`, `run_rc_scan`, `run_ism_esb`, `run_ism_ant`, and `run_ntn_scan` allocate strictly from Octal PSRAM via `alloc_psram_only(nmemb, size)` (`heap_caps_calloc(..., MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT)`). If any allocation returns null, the helper frees any prior buffers and prints `<cmd> err: psram oom`.

| Core 1 routine | PSRAM allocations | Internal stack allocation | Hardware capture rate |
| --- | --- | --- | --- |
| `run_elrs_scan` | `pp` (`1.92 MS/s`), resampled `1.625 MS/s` IQ, `LoraWorkspace2G4`, `burst_raw`, resampled `5.2 MS/s` IQ, `FlrcWorkspace` | `RADIO_TASK_STACK = 16_384` B | Ping-pong `1.92 MS/s` + 1 Bank 2 `16 MS/s` burst |
| `run_rc_scan` | `pp` (`1.92 MS/s`), `rc_pp_ptr` (`RC_WIN_1P92M = 3_840` window), `4.0 MS/s` decimated fallback | `RADIO_TASK_STACK = 16_384` B | Ping-pong `1.92 MS/s` + 1 Bank 2 `16 MS/s` fallback |
| `run_ism_esb` / `run_ism_ant` | `burst_raw` (`16_384` words per capture) | `RADIO_TASK_STACK = 16_384` B | `1..=5` Bank 2 `16 MS/s` bursts |
| `run_ntn_scan` | `pp` (`1.92 MS/s`), `200 kS/s` decimated IQ buffer (`n * 200 / 1920`) | `RADIO_TASK_STACK = 16_384` B | Ping-pong `1.92 MS/s` |
| `openmac-dvbt` (host / external RX) | Caller-owned `fft_scratch`, `chan_est`, `raw_llrs`, `FORNEY_BUF_LEN` (`1122` B) | `ViterbiDecoder < 2048` B | External down-converter / `16 MS/s` capture |

### Capture error mapping and power telemetry

`radio_cli.rs` maps `openmac_sdr_pingpong_capture_1p92m` negative return codes and `capture_raw_16m_iq` failures into fixed diagnostic strings:

| Path | Error condition | Reported label |
| --- | --- | --- |
| `pingpong_err_str(rc)` | `-1`, `-2`, `-3`, `-4`, `-5`, other | `invalid_arg`, `unavailable_single_bank`, `psram_oom`, `timeout`, `seam_overrun`, `unknown` |
| `capture_raw_16m_iq` | `alloc_psram_only` returns null | `psram_oom` |
| `capture_raw_16m_iq` | `BurstConfig::new(n, Msps16)` fails | `invalid_burst_cfg` |
| `capture_raw_16m_iq` | `r.timed_out == true` | `timeout` |
| `capture_raw_16m_iq` | `r.sentinel_hits != 0` | `sentinel_hit` |
| `capture_raw_16m_iq` | `burst_capture_raw` returns `Err` | `capture_err` |

Both `rms_dbfs_x10` and `peak_dbfs_x10` compute signal levels relative to full-scale 10-bit signed I/Q amplitude (`512`, so `512^2 = 262_144.0`). Ratios are clamped at `1.0e-10` (`-100.0 dBFS`) and converted via `(10.0 * openmac_lte::phy::log10_f32(ratio as f32) * 10.0) as i32`. Before any capture starts, each scan calls `openmac_sdr_set_freq(mhz)` and logs a warning if tuning fails.

Compare that hardware capture telemetry against the internal `openmac-rc` fixed-point scaler (`power_to_dbfs_x10`):

- **Hardware CLI telemetry (`radio_cli.rs`)**: Normalises against `512^2` (`262_144.0`) because ESP32-S3 10-bit I/Q dump words clip at `±511`. A reading near `0.0` dBFS indicates ADC/decimator saturation, whereas `-40.0` to `-20.0` dBFS reflects clean unsaturated RF capture.
- **Crate-internal `power_to_dbfs_x10` (`openmac-rc/src/dsp.rs`)**: Normalises against full signed 16-bit range `32767^2` (`1.0737e9`) so loopback vectors scaled at `amplitude = 16_000` (`~ -6.2 dBFS`) or `511` (`~ -36.1 dBFS`) scale uniformly across host and hardware runs.

### Interfacing external downconverters and offline host-I/Q files

For protocols marked host-I/Q only (`openmac-elrs` sub-GHz, `openmac-dect`, `openmac-ntn` L-band, and `openmac-dvbt`), engineers bridge hardware captures via two routes:

1. **External frequency downconversion into `2000..=2800` MHz**: Mixing VHF/UHF DVB-T, DECT, or L-band satellite carriers into ESP32-S3's `2000..=2200` MHz `div56` or `2400..=2483` MHz ISM passband preserves the native `16 MS/s` baseband engine. For `8` MHz DVB-T (`9.143 MS/s` elementary rate), `16 MS/s` provides roughly `1.75x` Nyquist headroom without analogue aliasing.
2. **Offline host I/Q ingestion**: Raw `16 MS/s` Bank 2 captures or bench SDR `.iq` recordings pass straight into each crate's pure-core `no_std` demodulators (`LoraDemodulator`, `P32SlotScanner`, `demodulate_ira_burst`, or `DvbtDemod`). Matching `invert_q = true` handles un-negated `DUMP_CONFIG_IQ` `I - jQ` polarity directly without extra host pre-processing.

### Sample-rate bridging across CLI scanners

Each live scanner adapts `openmac-sdr`'s two capture rates (`1.92 MS/s` ping-pong and `16 MS/s` raw Bank 2 burst) to the target protocol's symbol rate without heap growth:

| CLI scan | Native SDR stream | Resampling / slicing in `radio_cli.rs` | Target DSP input rate | Window / burst cap |
| --- | --- | --- | --- | --- |
| `elrs scan` (LoRa) | Ping-pong `1.92 MS/s` | Linear interpolation (`step = 1_920_000.0 / 1_625_000.0`) | `1.625 MS/s` (`2 * 812.5 kHz`) | `ms` clamped `1..=40` (default `20`) |
| `elrs scan` (FLRC) | Raw `16 MS/s` (`DUMP_BURST_MAX_WORDS`) | Linear interpolation (`step = 16_000_000.0 / 5_200_000.0`) | `5.2 MS/s` (`4 * 1.3 Mbit/s`) | 1 Bank 2 burst |
| `rc scan` (stage 1) | Ping-pong `1.92 MS/s` | Peak-energy `RC_WIN_1P92M = 3_840` slice (`2.0 ms`, half-window stride, subsampled by 4) + `vTaskDelay(1)` between protocols | `1.92 MS/s` | `ms` clamped `1..=40` (default `20`) |
| `rc scan` (stage 2) | Raw `16 MS/s` fallback | 4-sample boxcar decimation (`(s0+s1+s2+s3)/4`) | `4.0 MS/s` | 1 Bank 2 burst |
| `ism esb` / `ism ant` | Raw `16 MS/s` | Direct `capture_raw_16m_iq` (`q.saturating_neg()`) | `16.0 MS/s` | `bursts = ms.clamp(1, 5)` |
| `ntn scan` | Ping-pong `1.92 MS/s` | Variable-length `9`–`10` sample boxcar decimation (`n * 200 / 1920`) | `200 kS/s` (`8 sps` at `25 ksym/s`) | `ms` clamped `1..=40` (default `20`) |

In `run_ntn_scan`, integer bounds `start = ((i as u64) * 1_920 / 200) as usize` and `end = ((((i + 1) as u64) * 1_920 / 200) as usize).min(n).max(start + 1)` implement exact rational `48:5` decimation (`9.6` samples per output sample) by averaging alternating 9- and 10-sample blocks in integer `i64` arithmetic.

## `tx-lab` transmit gating and TX DSP contract

In default firmware builds, `feature = "tx-lab"` is disabled across all six multi-protocol crates as well as `openmac-sdr` and `openmac-lte`. Neither `openmac-app` nor `radio_cli.rs` enables `tx-lab`, so default firmware compiles zero transmit builders and reports `tx_enabled=0 (rx-only)` or `tx_lab=0`.

When `feature = "tx-lab"` or `cfg(test)` is enabled for shielded bench testing or host loopback verification, every crate enforces two independent boundaries:

| Crate | `TxPermitToken` constructor (`#[cfg(any(test, feature = "tx-lab"))]`) | DAC10 / scaled TX entry point | Q-inversion TX pre-compensation |
| --- | --- | --- | --- |
| `openmac-elrs` | `TxPermitToken::acquire_lab_only()` | `LoraModulator::modulate_scaled`, `FlrcModulator::modulate_scaled` | `cfg.invert_q` negates `sin` output |
| `openmac-rc` | `TxPermitToken::issue_lab_permit(tx, shield, band, mhz)` | `gfsk_modulate_bytes(..., amp, ...)`, `dsss_modulate_pn64_words(..., amp, ...)` | `cfg.invert_q` negates `sin_q15` output |
| `openmac-ism24` | `TxPermitToken::for_lab()` | `gfsk::modulate_bits_scaled(cfg, bits, amp, tok, out)` | `cfg.invert_q` calls `q_pos.saturating_neg()` |
| `openmac-dect` | `TxPermitToken::for_lab()` | `gfsk::modulate_bits_scaled`, `tdma::modulate_p32_slot` (ramped guard) | `cfg.invert_q` calls `q_pos.saturating_neg()` |
| `openmac-ntn` | `TxPermitToken::lab_loopback()` | `modulate_ira_burst(&tok, &payload, &cfg, amp, &mut out)` | `cfg.invert_q` / `invert_output_q` conjugates after rotation |
| `openmac-dvbt` | `TxPermitToken::new_lab_loopback()` | `DvbtMod::modulate_symbol` + `scale_to_iq16_dac10` (`511.0` radial limit) | `invert_q_slice` before or after packing |

Constant-envelope modulations (LoRa CSS, FLRC, GFSK, O-QPSK, and RRC-filtered DQPSK) accept `amplitude = 511` (`TX_MAX_AMPLITUDE` in `openmac-sdr/src/tx_lab.rs`) directly for 10-bit DAC output. High-PAPR COFDM symbols use `scale_to_iq16_dac10` with `target_rms` around `120.0..=180.0` and radial crest-factor limiting at `511.0` so peak excursions preserve carrier phase. See [[sdr/tx-lab-and-dac|SDR TX lab and DAC engine]] for hardware `TxPermit`, `TxFrontendGuard`, and 1/2/3-bank DAC playback.

## Host verification and loopback test suites

Each of the six crates ships a standalone integration test suite under `rust/<crate>/tests/`. Every suite verifies RX-only compile gating by default. With `--features tx-lab`, each suite also verifies synthetic RF impairment loopbacks covering fractional sample delay, CFO, Doppler drift, Box-Muller AWGN, and `I - jQ` spectral inversion.

| Crate | Integration suite | Default RX-only coverage | `--features tx-lab` coverage |
| --- | --- | --- | --- |
| `openmac-elrs` | `elrs_loopback.rs` | Band honesty, FHSS wrap, OTA `CRC-14`/`CRC-8` rejection, AWGN noise floor, `ElrsLink` RX gate | `SF5..=SF8` 2.4 GHz, `915`/`868`/`433` MHz LoRa, `1.3M`/`650k` FLRC, `ElrsLink` E2E, `invert_q` TX, `preamble_bytes` cap |
| `openmac-rc` | `rc_loopback.rs` | `ISM_24_BAND` bounds, all 4 hop tables, silence/noise rejection, per-protocol CRC rejection | `DSMX`, `FASST`, `AFHDS-2A`, `FrSky D16` (`200/300/400k`), `16 MS/s` `RcAutoScanner`, exact Q32 MSK & `erf` GFSK pulse tests |
| `openmac-ism24` | `ism24_loopback.rs` | `1M`/`2M` ESB (`3/4/5` B addr, `Crc8`/`Crc16`, `Dynamic`/`Fixed`), ANT+ `0xA6`/`0x78`, `AntPeriodTracker`, HR/Power/S&C profiles | `EsbTx` retry/ACK payload, `next_pid` non-mutation, 0-byte ACK under `Fixed`, `encode_serial_msg` bounds, `InvalidAmplitude` |
| `openmac-dect` | `dect_loopback.rs` | `EU`/`US`/`NR+` refusal, RFP/PP `P32` slot IQ loopback, `10 ms` 24-slot scan, `X_CRC_B_FIELD_BYTES` subset check | `Rfpi` roundtrips, `modulate_p32_slot` silent 55-bit guard space, `InvalidAmplitude` |
| `openmac-ntn` | `ntn_loopback.rs` | `n256`/L-band honesty, Iridium raster, `f64` math vs `std`, LEO/GEO Doppler/RTT, `SIB19` UPER, exhaustive 1/2-bit `BCH(31,21)`, `IRA` burst under `±35 kHz` Doppler | `modulate_ira_burst` `Long64`/`Short16`, `precompensate_ul_iq`, `T430` refusal, TX `invert_q` post-rotation conjugation |
| `openmac-dvbt` | `dvbt_loopback.rs` | AU VHF/UHF channels, `PRBS` + `MpegTsSync`, `RS` zero/2-err/9-err, `2K`/`8K` `SymbolPermIter`, `TPS` `BCH(67,53)`, `2K`/`8K` FFT | `RS` 8-err/9-err, Forney 80B burst error, bit/symbol interleavers, all 5 Viterbi rates, E2E `2K` QPSK/16QAM/64QAM COFDM, `conv_encode_punctured` pre-mutation & DAC10 guards |

Run the full workspace verification across both RX-only and `tx-lab` builds on the host toolchain, and confirm bare-metal Xtensa compilation cleanly excludes TX builders:

```sh title="Run host unit/integration tests and Xtensa firmware compilation checks"
cargo test -p openmac-elrs -p openmac-rc -p openmac-ism24 -p openmac-dect -p openmac-ntn -p openmac-dvbt
cargo test -p openmac-elrs -p openmac-rc -p openmac-ism24 -p openmac-dect -p openmac-ntn -p openmac-dvbt --features tx-lab
cargo check -p openmac-elrs -p openmac-rc -p openmac-ism24 -p openmac-dect -p openmac-ntn -p openmac-dvbt --no-default-features
```

:::see-also
- [[guides/multi-protocol-radio|Multi-protocol radio scanning]]
- [[multi-protocol/elrs|ExpressLRS (openmac-elrs)]]
- [[multi-protocol/rc-protocols|Proprietary RC protocols (openmac-rc)]]
- [[multi-protocol/ism24-esb-and-ant|Nordic ESB and ANT+ (openmac-ism24)]]
- [[multi-protocol/dect|DECT and DECT-2020 NR+ (openmac-dect)]]
- [[multi-protocol/ntn-satellite|MSS and Rel-17 NTN (openmac-ntn)]]
- [[multi-protocol/dvbt-cofdm|DVB-T COFDM (openmac-dvbt)]]
- [[sdr/tx-lab-and-dac|SDR TX lab and DAC engine]]
:::
