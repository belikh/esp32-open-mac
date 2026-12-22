---
title: SDR ping-pong RX and DSP
summary: Burst, 3-bank span, continuous ring, and 2-bank ping-pong capture engines plus Q15 FFT, polyphase decimators, classifier, and LTE scanner.
section: sdr
order: 40
icon: pulse
audience: developers
status: stable
---

`rust/openmac-sdr/src/capture.rs`, `dsp.rs`, `classifier.rs`, `lte_tables.rs`, and `lte_scan.rs` implement gapless baseband capture across ESP32-S3 SRAM banks, phase-continuous decimation, fixed-point Q15 spectral analysis, signal classification, and passive LTE cell search.

For the pipeline diagram (`sdr-pingpong-pipeline`), see [[concepts/lte-and-sdr-design|LTE and SDR design]].

## Capture engines (`capture.rs`)

`capture.rs` implements four baseband capture engines scaled to `1`, `2`, or `3` reserved `64` KiB SRAM banks. Every engine pre-populates target words with `BURST_SENTINEL` (`0xa5a0_055a`) or `RING_SENTINEL` (`0xa5c3_3c5a`) so hardware writes are verified word-by-word with zero silent gaps.

| Engine (`capture.rs`) | Banks used | Contiguous capacity | Sentinel & seam constants |
| --- | --- | --- | --- |
| Linear burst (`BurstConfig`) | `1` (Bank 2 default) | `16,380` words (`1.024 ms` @ `16 MS/s`) | `BURST_SENTINEL` (`0xa5a0_055a`) checked across `0..count`. |
| 3-bank gapless span (`SpanPlan`) | `3` (`2 -> 1 -> 0`) | `46,080` words (`SPAN_UNIT_WORDS = 15_360` x `3`) | `SPAN_LEAD_WORDS = 16`, `SPAN_LATE_WORDS = 768`, `SPAN_START_BACKSCAN = 256`. |
| Continuous 3-bank ring (`RingTracker`) | `3` (`0 -> 1 -> 2 -> ...`) | Unbounded streamed units | `RING_THRESHOLD = 12_288`, `RING_START_GUARD = 3_072`, `RING_END_GUARD = 4_096`, `RING_LATE_LIMIT = 2_000`. |
| 2-bank ping-pong (`PingPongTracker`) | `2` (`2 <-> 1`) | `40` ms (`PINGPONG_MAX_MS`, `640,000` raw @ `16 MS/s`) | `PINGPONG_THRESHOLD = 12_288`, `PINGPONG_LEAD = 64`, `PINGPONG_LATE_LIMIT = 960`, `PINGPONG_START_GUARD = 1_792`, `PINGPONG_END_GUARD = 2_176`. |

### Linear burst (`BurstConfig`) and `BurstCaptureResult`

`BurstConfig` targets Bank 2 (`0x3fcd_0000`) by default with `DUMP_TIMEOUT_US = 20_000` us, configurable via `BurstConfig::new(count, rate)`, `with_bank(bank)`, and `with_timeout_us(timeout_us)`. `burst_capture_raw(cfg, out)` paints `BURST_SENTINEL` across `0..cfg.count`, configures `DUMP_CONFIG_IQ`, assigns hardware bank ownership via `SRAM_USAGE_3_REG`, pulses `DUMP_CTRL_TRIGGER_BIT`, and polls `DUMP_CTRL_DONE_BIT`.

After disarming `DUMP_CTRL_REG = 0` and restoring `SRAM_USAGE_3_REG`, `verify_burst_sentinels()` counts any remaining `BURST_SENTINEL` words and fails with `SdrError::IntegrityFailed` if `sentinel_hits != 0`.

| Struct / Field (`capture.rs`) | Type | Meaning |
| --- | --- | --- |
| `BurstConfig::count` | `usize` | Complex sample count (`1..=16_380`). |
| `BurstConfig::rate` | `SdrRate` | Hardware sample rate (`Msps80`, `Msps40`, or `Msps16`). |
| `BurstConfig::bank` | `usize` | Target SRAM bank index (`0..=2`; default `2`). |
| `BurstConfig::timeout_us` | `u32` | Maximum poll duration before `SdrError::Timeout` (`20_000` us default). |
| `BurstCaptureResult` | Struct | Reports `count`, `rate`, `bank`, `elapsed_us`, `elapsed_cycles`, `timed_out`, and `sentinel_hits`. |

### 3-bank gapless span (`SpanPlan`, `SpanSegment`, `SpanResult`)

`span_capture_raw(plan, out)` rotates `SPAN_BANK_ORDER = [2, 1, 0]` in continuous `16,384`-word circular mode (`DUMP_CTRL_CIRCULAR_MODE`, without asserting `TRIGGER_BIT`) to capture up to `SPAN_MAX_WORDS = 46,080` contiguous samples (`576` us at `80 MS/s`, `1.152` ms at `40 MS/s`, `2.88` ms at `16 MS/s`).

`SpanPlan::new(total_words, rate)` splits `total_words` into `units` (`1..=3`) of `SPAN_UNIT_WORDS = 15_360` plus `last_unit_words`, exposing `unit_wait_words(unit)` for polling thresholds. `resolve_span_seams()` binary-searches `find_first_written()` over each bank's `handoff_window(w0, k)` (`16 + k * 768` words), proves the preceding bank stopped at `handoff - 1` while `prev_bank[handoff] == RING_SENTINEL`, and returns ordered `SpanSegment { bank, start, count }` descriptors copied into output slices via `SpanResult::copy_into()`.

### Continuous 3-bank ring (`RingTracker`, `RingUnit`, `RingStatus`)

`RingTracker` rotates infinitely across all three reserved `16,384`-word banks (`RING_WORDS = 16_384`, `DUMP_RING_MASK = 0x3fff`) using binary sentinel search helpers `ring_find_first()`, `ring_find_end()`, and `check_ring_age()`:

- **Sentinel windows (`sentinel_windows(unit_origin)`)**: Reserves `RING_START_GUARD = 3_072`, `RING_END_GUARD = 4_096`, `RING_UNIT0_END_GUARD = 1_024`, `RING_THRESHOLD = 12_288`, `RING_LATE_LIMIT = 2_000`, and `RING_MAX_PAIRS = 14_352`.
- **Unit tracking (`RingUnit`)**: Emits `{ seq, bank, first, end, count, late_words }` per completed bank hop.
- **Status variants (`RingStatus`)**: Reports `Ok`, `Late`, `AgeExceeded`, `StartMismatch`, `EndNotFound`, or `LengthInvalid` while accumulating `frames`, `drops`, `abandoned`, and `late_max` counters.

### 2-bank ping-pong (`PingPongTracker`, `PingPongUnit`, `PingPongStatus`)

On default `reserve-two-banks` (`128` KiB) builds, `PingPongTracker` alternates across `PINGPONG_BANKS = [2, 1]` to stream up to `PINGPONG_MAX_MS = 40` ms of contiguous `16 MS/s` I/Q (`16,000` raw/ms -> `2,000` boxcar/ms -> `1,920` resampled/ms). Compile-time `const _` assertions in `capture.rs` mathematically prove start and end sentinel guards can never overlap modulo `16,384`:

1. `PINGPONG_THRESHOLD = 12_288` words (`768` us at `16 MS/s`, divisible by `8` for `Boxcar8Decimator`).
2. `PINGPONG_LEAD = 64` words (`4` us) and `PINGPONG_LATE_LIMIT = 960` words (`60` us).
3. `PINGPONG_START_GUARD = 1_792` words (`> 960 + 64 + 64`) and `PINGPONG_END_GUARD = 2_176` words (`> 2 * 960 + 64 + 64`), bounding readable words at `PINGPONG_MAX_PAIRS = 13_312`.
4. `PINGPONG_START_BACKSCAN = 1_024` words (`64` us) on visit `0`, tolerating ISR jitter between enabling `DUMP_CTRL_REG` and first polling `DUMP_WRITE_INDEX_REG`.
5. Non-overlap modulo `16,384`: `end_mod = (2 * 12_288) % 16_384 = 8_192`, ensuring `end_hi = 8_192 - 64 + 2_176 = 10_304 <= start_lo = 12_224` and `start_hi = 14_016 <= end_lo + 16_384 = 24_512`.
6. `max_bank_cycles(cpu_hz)` covers `13,248` words (`12_288 + 960`), while `hard_wrap_cycles(cpu_hz)` traps overruns past `16,128` words (`16,384 - 256`).

| Type (`capture.rs`) | Fields / Variants | Role in 2-bank ping-pong |
| --- | --- | --- |
| `PingPongStatus` | `Ok`, `Late`, `AgeExceeded`, `StartMismatch`, `EndNotFound`, `LengthInvalid` | Outcome classified by `PingPongTracker::record_switch()`. |
| `PingPongSentinelPlan` | `start_origin`, `start_len`, `end_origin`, `end_len` | Repaint window descriptors returned per finished bank (`1_792` + `2_176` words). |
| `PingPongUnit` | `seq`, `bank`, `first`, `end`, `count`, `late_words`, `next_sentinels` | Verified unit emitted after each bank flip. |
| `PingPongTracker` | `banks: [usize; 2]`, `active_slot`, `unit_seq`, `prev_end`, `pending_sentinels`, `total_words`, `late_max`, `overruns`, `last_status` | Stateful sentinel verifier and `seq + 2` window planner. |

Each bank flip inside `openmac_sdr_pingpong_capture_1p92m()` runs five deterministic steps:

1. `should_switch(active_origin, wi)` triggers when written words reach `>= 12_288`.
2. `SRAM_USAGE_3_REG` swaps hardware ownership to `next_bank` *before* CPU reads `finished_bank`.
3. `PingPongTracker::record_switch()` validates cycle age, lateness `<= 960`, `found == prev_end` (`StartMismatch`), `ring_find_end` (`EndNotFound`), and length (`LengthInvalid`), emitting `PingPongUnit { seq, bank, first, end, count, late_words, next_sentinels }` and `PingPongStatus` (`Ok`, `Late`, `AgeExceeded`, `StartMismatch`, `EndNotFound`, `LengthInvalid`).
4. `Boxcar8Decimator::push_bank_wrap()` (via `copy_bank_wrap()`) drains `finished_bank` into PSRAM `buf_2m` (`2.0 MS/s`) with `invert_q = true`.
5. `fill_pingpong_sentinel()` repaints `PingPongSentinelPlan { start_origin, start_len: 1_792, end_origin, end_len: 2_176 }`, issues `compiler_fence(SeqCst)` plus Xtensa `memw`, and leaves the bank ready for `seq + 2`.

Return codes from `openmac_sdr_pingpong_capture_1p92m()` report failures unambiguously: `-1` (`InvalidArg`), `-2` (`BankUnavailable` / missing `reserve-two-banks`), `-3` (`psram_oom`), `-4` (`Timeout` / wrap overrun), and `-5` (`IntegrityFailed` / `PingPongStatus` check failure).

## Streaming decimators and Catmull-Rom resampling

`capture.rs` provides three zero-heap baseband rate converters linking native `16 MS/s`, intermediate `2.0 MS/s`, and 3GPP LTE `1.92 MS/s`:

- **`Decimator16mTo1p92m`**: Executes a 3-phase, 25-tap Hann-sinc FIR (`PP_DECIM_3PHASE_Q15`, each phase normalised to `32_768`) over a 32-word ring buffer. Advancing `next_base` by exact rational `25/3` steps ensures chunked drainage produces output bit-identical to single-slice `decimate_16m_to_1p92m()`.
- **`Boxcar8Decimator` (`.iram1.openmac`)**: Zero-multiply `÷8` boxcar accumulator (`16 -> 2.0 MS/s`) fitting well inside the `768` us bank-flip budget. Once `phase == 0`, `push_raw_slice()` enters an unrolled 8-word IRAM loop XORing each 32-bit word with `IQ10_BIAS = 0x0008_0200` to offset signed 10-bit `[-512, 511]` into unsigned `[0, 1023]`. It sums 8 `I` and 8 `Q` values without per-sample sign-extension shifts, subtracts `4096`, applies `(-sq + 4) >> 3` clamped via `.min(511)` when `invert_q = true`, and writes `[oi, oq]` in one 32-bit PSRAM store.
- **`resample_2m_to_1p92m_cubic`**: Zero-float 4-point Catmull-Rom cubic interpolator converting `2.0 MS/s` to `1.92 MS/s` (`24:25`) using exact integer denominator `DEN = 27_648` (`2 * 24^3`), clamping outputs to `-512..=511`.

:::note Spectral inversion rule
`DUMP_CONFIG_IQ` delivers `I - jQ`. `Boxcar8Decimator` (`invert_q = true`) and `openmac_sdr_lte_scan()` (`s.q.saturating_neg()`) compensate `Q` once at capture time, while `unpack_iq10(word, invert_q)` exposes the same flag for raw readers. Downstream `openmac-lte` demodulators always run with `invert_q = false`.
:::

## Fixed-point Q15 DSP (`dsp.rs`)

`rust/openmac-sdr/src/dsp.rs` implements all spectral, resampling, and checksum math in pure integer arithmetic (`Q15_ONE = 32_767`, `Q15_FULL_SCALE_SQ`, `DBFS_FLOOR_X10 = -1_200`), keeping stack footprint bounded across every target.

### Complex numbers, math primitives, and Q15 FFT

| Symbol (`dsp.rs`) | Signature / Constant | Mathematical behaviour |
| --- | --- | --- |
| `C16` | `{ i: i16, q: i16 }` | Complex Q15 sample with `new(i, q)`, `zero()`, and `from_iq_sample()` (`* 64` clamped to `±32_767`). |
| `C16::conj` / `mag_sq` / `mul_q15` | `const fn` helpers | Complex conjugate (handling `i16::MIN`), 64-bit `i^2 + q^2`, and rounded Q15 multiply (`round_shift_i32(..., 15)`). |
| Integer helpers | `clamp_i16()`, `round_shift_i32()`, `isqrt_u64()`, `isqrt_u128()` | Deterministic rounding, saturation, and square roots without `libm`. |
| Trig & twiddles | `sin_cos_q15(phase)`, `fft_twiddle_q15()`, `SIN_Q15_LUT[513]` | 11th-order Q30 quadrant Taylor approximation (`< 1` LSB error) plus LUT. |
| `fft_q15` | `FFT_SIZES = [256, 512, 1024, 2048]` | In-place iterative DIT radix-2 FFT scaling `1/2` per butterfly (`1/N` net). |
| Spectrum helpers | `fft_shift_index()`, `bin_freq_offset_hz()`, `remove_dc_offset()`, `apply_hann_window()` | Zero-IF bin centring, mean DC cancellation, and Hann sidelobe tapering. |
| `estimate_iq_imbalance` | Returns `IqImbalance` (`gain_err_mdb`, `phase_err_ddeg`) | Uses `u128` `power_ratio_mdb()`, `power_ratio_db_x10()`, and `atan2_ddeg()` (`0.1` deg step). |
| `crc32_update` / `crc32_ieee` | IEEE 802.3 (`0xEDB8_8320`) | Verified to yield `0xCBF4_3926` for ASCII `"123456789"`. |

### Power spectrum, DIT butterflies, and in-band noise floor

`fft_q15(buf)` executes an in-place bit-reversal permutation followed by `log2(N)` iterative Cooley-Tukey decimation-in-time stages across `FFT_SIZES = [256, 512, 1024, 2048]`. Each butterfly stage queries `fft_twiddle_q15(k * tw_step, n)` (derived from `sin_cos_q15` / `SIN_Q15_LUT`), evaluates `round_shift_i32(..., 15)` on the complex twiddle product, and right-shifts butterfly sums and differences by `1` bit (`1/N` overall attenuation) clamped via `clamp_sym_i16` so Q15 arithmetic never wraps.

`power_spectrum_mag_sq()` and `power_spectrum_dbfs_x10()` (via `mag_sq_to_dbfs_x10()`) convert `fft_q15()` outputs into `0.1` dBFS spectra floored at `-120.0` dBFS. At `80 MS/s`, ESP32-S3's analogue anti-aliasing filter skirts roll off by roughly `25` dB near band edges (`±40` MHz), which would bias whole-band median noise estimates downward.

`inband_half_bins()` restricts `estimate_inband_percentile_dbfs_x10()` and `estimate_noise_floor_dbfs_x10()` to the flat analogue passband (`40` MHz at `80 MS/s`, `30` MHz at `40 MS/s`, `12.8` MHz at `16 MS/s`) while skipping `±1` DC bins. A two-pass stack histogram (`MIN_DB = -120` across `BUCKETS = 127` `1` dB coarse bins from `-120..=+6` dBFS, followed by a `10`-slot `0.1` dB fine pass over the winning bucket) computes exact percentiles without allocating scratch arrays.

| Rate (`SdrRate`) | Nyquist span | Flat passband enforced by `inband_half_bins()` | Fraction of FFT bins retained |
| --- | --- | --- | --- |
| `Msps80` (`80` MHz) | `±40` MHz | `±20` MHz (`40` MHz total) | `50%` (central half) |
| `Msps40` (`40` MHz) | `±20` MHz | `±15` MHz (`30` MHz total) | `75%` |
| `Msps16` (`16` MHz) | `±8` MHz | `±6.4` MHz (`12.8` MHz total) | `80%` |

### Multi-stage continuous `Decimator`

For narrowband `IQS` streaming (`16 MS/s` down to `250..15.625 kS/s`), `Decimator` cascades symmetric integer half-band and FIR stages across `VALID_DECIMATIONS = [64, 128, 256, 512, 1024]`, with optional `+fs/4` (`j^n`) digital translation (`shift_fs4`) to shift target carriers away from zero-IF DC leakage.

`STAGE1_TAPS` (`32` taps, `sum = 32_768`) convolves an 8-sample boxcar squared triangle window with an 18-tap Kaiser low-pass FIR (`beta = 5.65`), placing double attenuation zeros at every multiple of `fs / 8`. `MID4_TAPS` (`23` taps, `sum = 32_768`) convolves a 4-sample boxcar squared window with a 17-tap Kaiser FIR (`beta = 5.65`) for intermediate decimation by `4` at `decim = 256` and `512`.

| `decim` factor | Output rate @ `16 MS/s` | Cascaded FIR tap stages | Stopband rejection |
| --- | --- | --- | --- |
| `64` | `250.000 kS/s` | `STAGE1_TAPS` (`32` taps, `/8`) -> `STAGE2_D8_TAPS` (`128` taps, `/8`) | `> 52` dB |
| `128` | `125.000 kS/s` | `STAGE1_TAPS` (`32`, `/8`) -> `STAGE2_D16_TAPS` (`256` taps, `/16`) | `> 54` dB |
| `256` | `62.500 kS/s` | `STAGE1_TAPS` (`/8`) -> `MID4_TAPS` (`23` taps, `/4`) -> `STAGE2_D8_TAPS` (`/8`) | `> 52` dB |
| `512` | `31.250 kS/s` | `STAGE1_TAPS` (`/8`) -> `MID4_TAPS` (`/4`) -> `STAGE2_D16_TAPS` (`/16`) | `> 54` dB |
| `1024` | `15.625 kS/s` | `STAGE1_TAPS` (`/8`) -> `STAGE1_TAPS` (`/8`) -> `STAGE2_D16_TAPS` (`/16`) | `> 54` dB |

`Decimator::push_iq()`, `process()`, and `process_packed()` feed `pack_iq_samples()`, applying `default_iqs_shift(bits)` (`11` for 4-bit nibbles, `7` for 8-bit bytes, `0` for 16-bit little-endian words) and saturating cleanly to wire width.

## 2.4 GHz classifier and ToF edge detector (`classifier.rs`)

`rust/openmac-sdr/src/classifier.rs` inspects `256`, `512`, or `1024` baseband samples (`CLASSIFIER_MAX_FFT = 1024`) via `classify_iq_samples()` and `classify_signal()`, returning a nine-field `SignalReport`:

| `SignalReport` field | Type | Metric description |
| --- | --- | --- |
| `class` | `SignalClass` | Assigned emitter class (`Noise`, `CwTone`, `WifiOfdm`, `WifiDsss`, `BleGfsk`, `ZigbeeOqpsk`, `WidebandInterferer`, `Unknown`). |
| `confidence_pct` | `u8` | Heuristic confidence percentage (`0..=100`). |
| `peak_freq_offset_hz` | `i32` | Signed frequency offset of the strongest FFT bin relative to tuned LO. |
| `occupied_bw_hz` | `u32` | Occupied signal bandwidth in Hz estimated above the noise floor. |
| `papr_db_x10` | `i16` | Time-domain peak-to-average power ratio in tenths of a dB. |
| `env_cv_x100` | `u16` | Amplitude envelope coefficient of variation (`stddev / mean * 100`). |
| `spectral_flatness_x100` | `u16` | Wiener spectral flatness across active bins (`0..=100`). |
| `snr_db_x10` | `i16` | Peak in-band SNR over estimated noise floor in tenths of a dB. |
| `estimated_gain_idx` | `u8` | AGC gain byte sampled from the captured input slice. |

`SignalClass` decision boundaries distinguish ISM waveforms reliably without training weights:

| `SignalClass` variant | Discriminating profile | Typical emitter |
| --- | --- | --- |
| `Noise` | `snr < 13.5` dB with `<= 8` active bins, or low mean power with flat spectrum. | Quiet channel floor. |
| `CwTone` | `snr >= 15.0` dB, `occupied_bw_hz <= max(6 * bin_hz, 450 kHz)`, `env_cv <= 0.18`, `papr <= 2.5` dB. | Unmodulated carrier or crystal spur. |
| `BleGfsk` | Constant envelope (`env_cv <= 0.25`, `papr <= 3.5` dB) and `occupied_bw_hz <= 2.3` MHz. | BLE `1M`/`2M` advertisement or packet. |
| `ZigbeeOqpsk` | Constant envelope (`env_cv <= 0.25`, `papr <= 3.5` dB) and `occupied_bw_hz <= 5.5` MHz. | IEEE 802.15.4 / Thread frame. |
| `WifiOfdm` | Wide occupied spectrum (`>= 8` MHz), high `papr >= 5.5` dB, and `env_cv >= 0.38`. | IEEE 802.11a/g/n/ax OFDM burst. |
| `WifiDsss` | `occupied_bw_hz` in `6..=26` MHz with moderate `papr >= 2.0` dB. | IEEE 802.11b CCK/DSSS burst. |
| `WidebandInterferer` | Flat power `>= -18.0` dBFS or flat spectrum wider than `24` MHz. | Microwave oven or wideband jammer. |
| `Unknown` | Sustained energy above noise floor matching none of the rules above. | Proprietary FHSS or partial burst edge. |

For Time-of-Flight (ToF) ranging, `detect_burst_edge(samples, rate, snr_threshold_db_x10)` finds the quietest 8-sample window across the first half of `samples` to establish `noise_power`. It then locates where `3` of `4` consecutive samples cross `snr_threshold_db_x10` and interpolates `frac_q16`, returning `BurstEdge { sample_idx, frac_q16, uncertainty_ps, noise_power, peak_power, snr_db_x10 }`.

Helpers `sample_period_ps(rate)` and `edge_time_ps(&edge, rate)` convert index and Q16 fraction into picoseconds using `SAMPLE_PERIOD_PS_80MSPS = 12_500` ps (`25_000` ps at `40 MS/s`, `62_500` ps at `16 MS/s`), bounding `uncertainty_ps` between `period_ps / 8` and `period_ps`.

## Passive LTE cell searcher (`lte_tables.rs`, `lte_scan.rs`)

`rust/openmac-sdr/src/lte_tables.rs` and `lte_scan.rs` implement 3GPP TS 36.211 cell search and CFO estimation down to `~0` dB SNR (`MIN_SCAN_SAMPLES_1P92M = 265`).

### 3GPP sequence generators and band tables (`lte_tables.rs`)

`lte_tables.rs` builds primary and secondary synchronisation sequences purely in fixed-point integer tables:

- **PSS Zadoff-Chu sequences**: `PSS_SUBCARRIERS = 62`, `PSS_FFT_LEN = 128` (at `1.92 MS/s`), and `PSS_ROOTS = [25, 29, 34]` for `NID2_COUNT = 3` (`N_ID^(2) = 0, 1, 2`). `generate_pss_freq_q15()` and `generate_pss_td_q15()` populate frequency and time templates via `lte_tables::sin_cos_q15(u16)`.
- **SSS factored sequences**: Computes binary m-sequences `s_tilde`, `c_tilde`, and `z_tilde`, plus `sss_m0_m1()` across all `NID1_COUNT = 168` groups (`PCI_COUNT = 504` physical cell IDs) via `generate_sss()`.
- **Duplex frame offsets**: `FDD_SSS_TO_PSS_OFFSET = 137` samples (`1` normal-CP symbol before PSS) and `TDD_SSS_TO_PSS_OFFSET = 412` samples (`3` symbols before PSS in DwPTS).
- **EARFCN converters**: `earfcn_to_khz()`, `earfcn_to_mhz()`, `khz_to_earfcn()`, `mhz_to_earfcn()`, and `band_for_freq_mhz()` span all six ESP32-S3 reachable LTE downlink bands in `LTE_BANDS[6]`:

| `LteBand` | 3GPP DL range (MHz) | ESP32-S3 reachable DL (MHz) | EARFCN range (`N_Offs-DL`) | Duplex | `5/6` LO divider |
| --- | --- | --- | --- | --- | --- |
| `Band1` | `2110..2170` | `2110..2170` | `0..=599` (`0`) | FDD | Yes |
| `Band3` | `1805..1880` | `1842..1880` | `1570..=1949` (`1200`) | FDD | Yes |
| `Band7` | `2620..2690` | `2620..2690` | `2750..=3449` (`2750`) | FDD | No |
| `Band38` | `2570..2620` | `2570..2620` | `37750..=38249` (`37750`) | TDD | No |
| `Band40` | `2300..2400` | `2300..2400` | `38650..=39649` (`38650`) | TDD | No |
| `Band41` | `2496..2690` | `2496..2690` | `39650..=41589` (`39650`) | TDD | No |

### Four-stage PSS/SSS detector (`lte_scan.rs`)

`lte_scan.rs` resamples `16 MS/s` or `2.0 MS/s` inputs via `decimate_16m_to_1p92m()` (`DECIM_3PHASE_Q15` 3x25 polyphase FIR) or `resample_2m_to_1p92m()`, then invokes `scan_lte_1p92m_detailed()`, `scan_lte_16m()`, or `scan_lte_burst()`. Default `LteScanConfig` thresholds use `min_pss_corr_x10k = 1_500`, `min_sss_corr_x10k = 2_000`, `enable_fdd = true`, `enable_tdd = true`, and `max_candidates = 8`, whereas `openmac_sdr_lte_scan()` raises thresholds to `2_500` and `3_500` across multi-burst scans:

1. **Coarse PSS search (`PssPeakSummary`)**: Slides normalised non-coherent `4x32` quarter-symbol correlations across `N_ID^(2) = 0..=2` and coarse CFO bins `[-32_000, 0, +32_000]` Hz, collecting up to `8` suppressed peaks.
2. **3-pass CFO & timing refinement**: Measures quarter-symbol phase slope (`±30` kHz), checks coherent `±2`-sample timing offsets, and executes two split-half phase-difference passes (`±15` kHz) clamped to `±60_000` Hz using `atan2_q16()` and `log10_db_x10()`.
3. **62-subcarrier DFT & factored MRC SSS decoding**: `dft_active_62_derotated()` extracts phase-corrected subcarriers at `refined.idx` (PSS) and `refined.idx - 137` (FDD) or `refined.idx - 412` (TDD). `decode_sss_factored()` scores all `168` `N_ID^(1)` groups across subframes `0` and `5` inside `992` bytes of stack, returning `LteCellObservation`.
4. **Crystal error feedback (`estimate_xtal_ppb`)**: Computes `-cfo_hz * 1_000_000_000 / rf_hz`. During active [[term:CTDO]] tracking, `openmac_sdr_lte_scan()` adds the current `corr` back to `o.xtal_ppb` before calling `st.ctdo.update()` so the loop converges onto true crystal error instead of halving it.

`lte_scan.rs` performs all CFO and square-root calculations cleanly in fixed-point integer math without `libm`:

- `atan2_q16(y, x) -> i16`: Maps `[-pi, +pi)` onto `[-32_768, 32_767]` (`16_384 = pi/2`) via `atan_octant_q16()`, using an odd degree-11 Chebyshev polynomial (`A0..A5` Q30 Horner chain) accurate within `<= 1` LSB (`0.0055` deg).
- `isqrt_u64(n) -> u64`: Exact bit-by-bit non-restoring floor square root operating cleanly inside `const fn`.
- `LteCellObservation::pss_ccount(sample_rate_hz, cpu_mhz)`: Computes `ccount_anchor.wrapping_add(round(pss_sample_idx * cpu_mhz * 1_000_000 / sample_rate_hz))` in `u128` arithmetic, anchoring the detected PSS symbol onto the 5 ms CTDO `ccount` epoch grid.

Every accepted cell emits an `LteCellObservation` struct:

| `LteCellObservation` field | Type | Meaning |
| --- | --- | --- |
| `rf_mhz` / `band` | `u32` / `Option<LteBand>` | Downlink centre frequency and matched E-UTRA band. |
| `pci` / `nid1` / `nid2` | `u16` / `u8` / `u8` | Physical cell identity (`3 * nid1 + nid2`), group (`0..=167`), sector (`0..=2`). |
| `subframe` / `duplex` | `u8` / `LteDuplex` | Detected subframe (`0` or `5`) and duplex mode (`FDD` vs `TDD`). |
| `snr_db_x10` / `power_db_x10` | `i16` / `i16` | In-band PSS SNR and burst RMS dBFS relative to 10-bit full scale. |
| `cfo_hz` / `xtal_ppb` | `i32` / `i32` | Carrier frequency offset (`f_RF - f_LO`) and implied crystal error in ppb. |
| `pss_sample_idx` / `ccount_anchor` | `usize` / `u32` | PSS start index and CPU `ccount` captured at sample `0` of the burst. |
| `pss_corr_x10k` / `sss_corr_x10k` | `u16` / `u16` | Normalised PSS coherent and SSS MRC correlation scores (`0..=10_000`). |

:::see-also
- [[sdr/lo-fastlock-and-ctdo|SDR LO, FastLock, and CTDO]]
- [[sdr/regs-and-bank-reservation|SDR registers and bank reservation]]
- [[lte/downlink-phy-and-pbch|LTE downlink PHY and PBCH]]
- [[concepts/lte-and-sdr-design|LTE and SDR design]]
:::
