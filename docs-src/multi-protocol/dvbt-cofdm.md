---
title: DVB-T COFDM (ETSI EN 300 744)
summary: Source-verified reference for openmac-dvbt, covering 2K/8K COFDM FFT and pilot equalisation, TPS BCH(67,53) DBPSK decoding, 64-state punctured Viterbi, Forney interleaving, Reed-Solomon(204,188), and DAC10 TX scaling.
section: multi-protocol
order: 70
icon: monitor
audience: developers
status: stable
---

`openmac-dvbt` implements a complete `#![no_std]` ETSI EN 300 744 DVB-T receiver and `tx-lab` transmitter pipeline, supporting 2K (`2048`-FFT) and 8K (`8192`-FFT) Coded Orthogonal Frequency-Division Multiplexing (COFDM) across 6, 7, and 8 MHz bandwidths. Australian, European, and Taiwanese terrestrial UHF/VHF broadcasts lie below `862` MHz while the ESP32-S3 RFPLL starts at `2000` MHz (`ESP32S3_RFPLL_MIN_HZ`). Live reception on the ESP32-S3 therefore requires an external UHF/VHF tuner feeding `2000..=2800` MHz, or offline host-IQ captures. At `16 MS/s` (`ESP32S3_MAX_DUMP_SPS`), the full `8` MHz DVB-T channel (`9.142857` MHz elementary sample rate) fits cleanly inside Nyquist.

All types, generator polynomials, permutation formulas, memory limits, and regression guards below are verified directly against `rust/openmac-dvbt/src/*.rs`, `rust/openmac-dvbt/tests/dvbt_loopback.rs`, and `rust/openmac-app/src/radio_cli.rs`.

## Crate layout, IQ types, and regional bands (`lib.rs`, `band.rs`)

`rust/openmac-dvbt/src/lib.rs` defines the `#![no_std]` module hierarchy (`band`, `cofdm`, `interleave`, `math`, `prbs`, `rs`, `tps`, `viterbi`), error enum `DvbtError`, complex sample types `IqF32` and `Iq16`, and `TxPermitToken::new_lab_loopback()` (`#[cfg(any(test, feature = "tx-lab"))]`).

`DvbtError` unifies errors across all eight submodules into nine `Copy + Eq` variants:

| `DvbtError` variant | Triggering layer & condition |
|---|---|
| `InvalidArg` | Invalid slice length (`qam_map`, `demap_carrier_llrs`, `*punc_pos`, FFT size) |
| `UnsupportedBand` | Terrestrial TV channel outside AU VHF (`6..=12`) or AU UHF (`27..=69`) |
| `RsUncorrectable` | `rs_decode_204_188` syndrome reports more than `8` byte errors (packet left unmodified) |
| `TpsBchUncorrectable` | `bch_decode_67_53` detected more than `2` bit errors across `s1..=s67` |
| `TpsSyncInvalid` | Missing `0x35EE` / `0xCA11` TPS sync word, reserved bits, or bad length indicator |
| `SyncNotFound` | Cyclic prefix metric below acquisition floor (`<= 0.05`) |
| `PilotSyncLost` | `PilotEstimator::detect_sym_mod4` coherence fell below `0.1` |
| `TsSyncLost` | `MpegTsSync` lost `0x47` / `0xB8` sync markers (`188`-byte stride) |
| `TxForbidden` | Transmit operation attempted without a valid lab permit |

`DvbtResult<T>` aliases `Result<T, DvbtError>`.

`IqF32` stores `pub i: f32` and `pub q: f32` with `ZERO`, `new`, `norm_sq`, `conj`, `mul`, `add`, `sub`, and `scale`. `Iq16` stores `pub i: i16` and `pub q: i16` (`new`, `to_f32`).

### Band specifications and modulation parameters (`band.rs`)

`rust/openmac-dvbt/src/band.rs` captures ESP32-S3 RF limits (`ESP32S3_MAX_DUMP_SPS = 16_000_000`, `ESP32S3_RFPLL_MIN_HZ = 2_000_000_000`, `ESP32S3_RFPLL_MAX_HZ = 2_800_000_000`) alongside regional bands in `DvbtBand`:

| `DvbtBand` variant | Range (MHz) | Default bandwidth | Channel formula / notes |
|---|---|---|---|
| `VhfBandIII` | `174..=230` | `Bw7M` | `australia_vhf_channel_hz(6..=12)` (`177.5` to `226.5` MHz, including `9A` at `205.5` MHz before ch `10` at `212.5` MHz) |
| `Uhf` | `470..=862` | `Bw8M` | Generic European/worldwide UHF allocation (`esp32s3_supported() == false`) |
| `UhfAu` | `520..=820` | `Bw7M` | `australia_uhf_channel_hz(27..=69)`: `522_500_000 + (ch - 27) * 7_000_000` Hz |

`DvbtBand::min_freq_hz`, `max_freq_hz`, `default_bandwidth`, and `esp32s3_supported` expose band bounds (`esp32s3_supported()` always returns `false` because terrestrial TV lies below `2.0` GHz). `DvbtBandwidth::baseband_fits_esp32s3_dump_engine()` returns `true` for all three bandwidths (`6.857`, `8.000`, and `9.143 MS/s` <= `16 MS/s`).

`DvbtParams` bundles six public fields: `band: DvbtBand`, `bandwidth: DvbtBandwidth` (`Bw6M`, `Bw7M`, `Bw8M`), `mode: DvbtMode` (`Mode2k`, `Mode8k`), `guard_interval: GuardInterval` (`Gi1_32`, `Gi1_16`, `Gi1_8`, `Gi1_4`), `constellation: Constellation` (`Qpsk`, `Qam16`, `Qam64`), and `code_rate: CodeRate` (`R1_2`, `R2_3`, `R3_4`, `R5_6`, `R7_8`). Preset `DvbtParams::AU_UHF_8K_64QAM_R3_4` sets Australian multiplex defaults (`UhfAu`, `Bw7M`, `Mode8k`, `Gi1_16`, `Qam64`, `R3_4`, `payload_bitrate_bps()` ~`23.04` Mbps), while `DvbtParams::LAB_2K_QPSK_R1_2` provides a compact loopback preset.

Every physical timing helper is computed deterministically across `DvbtBandwidth`, `DvbtMode`, and `DvbtParams`:

| Method | Return / Value (`Mode2k` / `Mode8k`) | Description |
|---|---|---|
| `bandwidth.sample_rate_hz()` | `6_857_143` (`6`M), `8_000_000` (`7`M), `9_142_857` (`8`M) | Rounded baseband elementary clock (`sample_rate_ratio_hz()`) |
| `mode.fft_len()` | `2048` (`Mode2k`) / `8192` (`Mode8k`) | Inverse/forward FFT size |
| `mode.active_carriers()` | `1705` (`Mode2k`) / `6817` (`Mode8k`) | Active subcarriers `k = 0..=k_max` |
| `mode.data_carriers()` | `1512` (`Mode2k`) / `6048` (`Mode8k`) | Useful data carriers after removing continual, scattered, and TPS pilots |
| `mode.cp_len(gi)` | `fft_len / gi.divisor()` | Cyclic prefix duration (`32`, `16`, `8`, or `4`) |
| `mode.symbol_len(gi)` | `fft_len + cp_len(gi)` | Total COFDM symbol length in samples |
| `params.payload_bitrate_bps()` | Computed `u32` | Net MPEG-TS payload rate (`188/204 * data_carriers * v * rate / sym_len`) |

### `DvbtParams` enum variants and Australian channel grid

| Enum type | Variants | Parameter helper / values |
|---|---|---|
| `DvbtBandwidth` | `Bw6M`, `Bw7M`, `Bw8M` | Sets exact `sample_rate_ratio_hz()`: `(48e6, 7)`, `(8e6, 1)`, or `(64e6, 7)` |
| `DvbtMode` | `Mode2k`, `Mode8k` | Selects `2048`/`8192` FFT (`1705`/`6817` active, `1512`/`6048` data carriers) |
| `GuardInterval` | `Gi1_32`, `Gi1_16`, `Gi1_8`, `Gi1_4` | Sets `divisor()` (`32`, `16`, `8`, `4`) for `cp_len` |
| `Constellation` | `Qpsk`, `Qam16`, `Qam64` | Sets `2`, `4`, or `6` coded bits per carrier symbol (`norm_factor()`) |
| `Hierarchy` | `NonHierarchical`, `Alpha1`, `Alpha2`, `Alpha4` | Used in `TpsFrame` (`s27..s29`) for hierarchical signalling |
| `CodeRate` | `R1_2`, `R2_3`, `R3_4`, `R5_6`, `R7_8` | Selects punctured convolutional `ratio()` numerator and denominator |

For Australian terrestrial television (`VhfBandIII` and `UhfAu`), `DvbtParams::AU_UHF_8K_64QAM_R3_4` gives `23_041_176` bps useful bitrate (`sample_rate_hz = 8_000_000`, `fft_len = 8192`, `cp_len = 512`, `symbol_len = 8704`). VHF Band III maps channels `6..=12` (`177.5` to `226.5` MHz via `australia_vhf_channel_hz`), while `UhfAu` maps channels `27..=69` (`522.5` to `816.5` MHz via `australia_uhf_channel_hz`).

| Profile example | Bandwidth & clock | `fft_len` + `cp_len` | Symbol duration | Useful TS bitrate |
| --- | --- | --- | --- | --- |
| `DvbtParams::AU_UHF_8K_64QAM_R3_4` (`Qam64`, `R3_4`, `Gi1_16`) | `7` MHz (`8_000_000` Hz) | `8192 + 512 = 8704` | `1.088` ms | `~23.04` Mbps (`23_041_176` bps) |
| `2K` Europe `8` MHz (`Qam16`, `R2_3`, `Gi1_8`) | `8` MHz (`64/7` MHz = `9.143` MS/s) | `2048 + 256 = 2304` | `252.0` us | `~14.93` Mbps |
| `DvbtParams::LAB_2K_QPSK_R1_2` (`Qpsk`, `R1_2`, `Gi1_8`) | `7` MHz (`8_000_000` Hz) | `2048 + 256 = 2304` | `288.0` us | `~4.98` Mbps |

## COFDM physical layer (`cofdm.rs`)

`rust/openmac-dvbt/src/cofdm.rs` implements time/frequency synchronisation, radix-2 Cooley-Tukey FFT, ETSI pilot generation and equalisation, soft LLR QAM demapping, and DAC10 output scaling.

### Pilot structure and spectral conventions

DVB-T multiplexes four carrier classes inside each active OFDM symbol (`k = 0..=1704` in `2K`, `0..=6816` in `8K`):

- **Continual pilots**: `CONTINUAL_PILOTS_2K` (`45` fixed carriers) and `CONTINUAL_PILOTS_8K` (`177` fixed carriers) boost every symbol at `PILOT_BOOST = 4.0 / 3.0` (`+2.5` dB) and drive common-phase / integer-CFO estimation (`continual_pilots(mode)`, `is_continual_pilot(mode, k)`).
- **Scattered pilots**: Every 12th carrier (`k mod 12 == 3 * (sym_idx mod 4)`), shifting by 3 carriers per symbol over a 4-symbol cycle (`is_scattered_pilot(sym_idx, k)`), enabling linear channel frequency interpolation (`PILOT_INV_BOOST = 0.75`).
- **TPS pilots**: `TPS_CARRIERS_2K` (`17` carriers) and `TPS_CARRIERS_8K` (`68` carriers) transmit identical DBPSK-modulated Transmission Parameter Signalling (`is_tps_carrier(mode, k)`).
- **Data carriers**: Remaining `1512` (`2K`) or `6048` (`8K`) active carriers carrying interleaved QPSK, 16-QAM, or 64-QAM symbols.

Carrier index `k` (`0 <= k < n_carriers`) maps to FFT bin `bin` centred around DC via `carrier_to_fft_bin(k, mode) -> usize`: `(n_fft - k_max/2 + k) % n_fft`, where `k_max = 1704` (`2K`) or `6816` (`8K`). `PilotPrbs` implements the ETSI `x^11 + x^2 + 1` reference sequence (`w_k`) defining exact BPSK phases `±(4/3)` for continual and scattered pilots, plus `0/π` DBPSK initialisation for TPS carriers.

| Parameter (`DvbtMode`) | `Mode2k` | `Mode8k` | Mapping rule |
|---|---|---|---|
| `fft_len()` | `2048` | `8192` | Power-of-2 transform length (`fft_radix2`) |
| `active_carriers()` | `1705` (`0..=1704`) | `6817` (`0..=6816`) | Centred around DC bin `0` via `carrier_to_fft_bin` |
| `CONTINUAL_PILOTS_*` | `45` carriers | `177` carriers | Fixed per-symbol boost `PILOT_BOOST = 4.0 / 3.0` |
| Scattered pilots | Every 12th carrier (`k % 12 == 3 * (sym % 4)`) | Every 12th carrier (`k % 12 == 3 * (sym % 4)`) | 4-symbol cycle identified by `PilotEstimator::detect_sym_mod4` |
| `TPS_CARRIERS_*` | `17` carriers | `68` carriers | Redundant DBPSK carriers carrying 1 `TpsFrame` bit per symbol |
| `data_carriers()` | `1512` | `6048` | Useful QPSK/16QAM/64QAM payload carriers |

Spectral inversion helpers `invert_q(s: IqF32)` and `invert_q_slice(buf: &mut [IqF32])` negate `q` when baseband recordings come from an inverted RF mixer. `fft_radix2(buf: &mut [IqF32], inverse: bool)` performs in-place iterative bit-reversed Cooley-Tukey transforms over arbitrary power-of-2 lengths (`2048` or `8192`).

### Synchronisation, channel equalisation, and QAM demapping

```text
IQ stream ─▶ sync_cyclic_prefix ─▶ derotate_cfo ─▶ fft_radix2 ─▶ PilotEstimator (mod-4 detect + linear interp) ─▶ demap_carrier_llrs
```

1. **Cyclic prefix correlation (`sync_cyclic_prefix`)**: Slides an energy-normalised delay-and-multiply correlator spaced by `fft_len()` across `cp_len` samples over `num_symbols` consecutive symbols, returning `CpSyncResult { symbol_start, cfo_rad_per_sample, metric }` (`metric` in `0.0..=1.0`; `cfo_hz(sample_rate_hz)` converts radians/sample to Hz). `derotate_cfo` removes estimated frequency shift in the time domain.
2. **Pilot equalisation (`PilotEstimator`)**: `detect_sym_mod4(mode, freq_bins) -> DvbtResult<(u8, f32)>` evaluates all four scattered-pilot alignments (`0..=3`) using adjacent-pilot phase coherence and returns `(best_phase, best_score)`. `estimate_symbol(mode, sym_idx, freq_bins, chan_est)` then computes least-squares channel estimates at pilots (`H_p = Y_p * (3/4) * w_p`) and linearly interpolates across intermediate carriers into `chan_est`.
3. **QAM demapping and mapping (`demap_carrier_llrs`, `qam_map`)**: Both functions validate slice sizes before encoding or writing LLRs. `demap_carrier_llrs(constellation, y, h, out: &mut [f32]) -> DvbtResult<()>` returns `Err(DvbtError::InvalidArg)` if `out.len() < constellation.bits_per_symbol()`, computing division-free max-log LLRs naturally weighted by `|H|^2`. `qam_map(constellation, bits) -> DvbtResult<IqF32>` verifies `bits.len() >= bits_per_symbol` before returning normalised Gray-coded QPSK, 16-QAM, or 64-QAM symbols.

`DvbtDemod` exposes `sync_cp`, `demod_useful_symbol`, and `demod_symbol_with_cp` (`sym_idx`, `fft_scratch`, `chan_est`, `raw_llrs`, `tps_out`) as a reusable per-symbol demodulator state machine.

| Processing stage | Method / Helper | Borrowed buffers & output precision |
|---|---|---|
| Time & fractional CFO lock | `sync_cyclic_prefix`, `derotate_cfo` | Normalised `CpSyncResult { symbol_start, cfo_rad_per_sample, metric }` |
| Forward OFDM transform | `fft_radix2(buf, false)` | In-place radix-2 butterfly across `fft_scratch` (`2048` or `8192` `IqF32`) |
| Mod-4 pilot phase & interpolation | `PilotEstimator::detect_sym_mod4`, `estimate_symbol` | Channel frequency response written into `chan_est` (`1705` or `6817` `IqF32`) |
| Soft QAM demapper | `demap_carrier_llrs` + `quantise_llr` | `|H|^2`-weighted max-log LLRs scaled and clamped to `i16` (`-255..=255`) for `ViterbiDecoder` |
| TPS differential BPSK | `dbpsk_decode_carriers` | Averages phase differences across `17` (`2K`) or `68` (`8K`) TPS carriers |

### Transmit modulator and DAC10 output scaling (`tx-lab`)

Under `#[cfg(any(test, feature = "tx-lab"))]`, `DvbtMod::new(params, permit)` requires a `TxPermitToken`. Its `modulate_symbol(sym_idx, data_syms, tps_dbpsk_val, fft_scratch, out_time)` inserts pilots, TPS carriers, and symbol-interleaved `data_syms`, executes unitary-scaled `fft_radix2(fft_scratch, true)`, and prepends the cyclic prefix.

To feed the `openmac-sdr` 10-bit TX DAC contract safely, `scale_to_iq16_dac10(samples: &[IqF32], out_iq: &mut [[i16; 2]], target_rms: f32) -> usize` enforces two hard guards:

- It validates `target_rms > 0.0` (returning `0` if invalid or empty), computes input RMS power, and caps the requested RMS target with `target_rms.min(511.0)`.
- After scaling each sample, if complex magnitude exceeds `511.0` (the 10-bit signed DAC peak), it applies **radial limiting** (`scale = 511.0 / sqrt(mag_sq)`) preserving constellation phase instead of independent I/Q axis clipping, and writes rounded `[i16; 2]` pairs (`invert_q_slice` handles spectral polarity separately).

## TPS signalling and BCH(67,53) DBPSK (`tps.rs`)

`rust/openmac-dvbt/src/tps.rs` extracts the 68-bit Transmission Parameter Signalling frame carried once per 68-symbol COFDM superframe across `17` (`2K`) or `68` (`8K`) redundant TPS carriers.

| Constant | Value | Role |
|---|---|---|
| `TPS_FRAME_BITS` | `68` | Total bits (`68` COFDM symbols) per TPS frame |
| `TPS_INFO_BITS` | `53` | BCH information bits (`s1..s53`) |
| `TPS_PARITY_BITS` | `14` | BCH parity bits (`s54..s67`) |
| `TPS_CODEWORD_BITS` | `67` | Systematic `BCH(67,53)` codeword (`s1..s67`; `s0` is initialisation bit) |
| `TPS_SYNC_EVEN` / `ODD` | `0x35EE` / `0xCA11` | 16-bit alternating TPS frame sync words (`s1..s16`) |
| `TPS_LEN_NO_CELL_ID` / `WITH` | `23` / `31` | Standard `length_indicator` values |

`bch_encode_67_53(info: &[u8; 53], out: &mut [u8; 67])` calculates the 14-bit BCH parity using ETSI's degree-14 generator (`x^14 + x^9 + x^8 + x^6 + x^5 + x^4 + x^2 + x + 1`). `bch_decode_67_53(cw: &[u8; 67]) -> DvbtResult<([u8; 53], usize)>` corrects up to `2` bit errors across `s1..=s67` via `GF(2^7)` syndrome decoding, returning `Err(DvbtError::TpsBchUncorrectable)` when more than 2 errors exist.

`TpsFrame` parses and serialises `frame_number` (`0..=3`), `constellation`, `hierarchy`, `hp_code_rate`, `lp_code_rate`, `guard_interval`, `mode`, `cell_id_part: Option<u8>`, and `reserved_flags: u8` (`encode`, `decode`, `combine_cell_id`, `new_non_hierarchical`). `dbpsk_encode` and `dbpsk_decode_carriers` handle differential BPSK phase transitions averaged across all redundant TPS carriers (`17` or `68`) per symbol.

Because every TPS pilot inside one COFDM symbol carries the exact same DBPSK transition relative to the preceding symbol, `dbpsk_decode_carriers` computes the sum of `curr[c] * conj(prev[c])` across all `17` (`2K`) or `68` (`8K`) TPS carriers. Taking the sign of the summed real component yields `~12.3 dB` (`2K`) to `~18.3 dB` (`8K`) coherent combining gain before feeding the `68`-bit vector into `TPS_SYNC_EVEN` / `TPS_SYNC_ODD` detection and `bch_decode_67_53`.

| TPS bit range | Field / purpose | Constant / rule |
|---|---|---|
| `s0` | DBPSK phase reference initialisation | Fixed reference phase on symbol `0` |
| `s1..=s16` | Frame synchronisation word (`16` bits) | Alternates `TPS_SYNC_EVEN = 0x35EE` and `TPS_SYNC_ODD = 0xCA11` |
| `s17..=s22` | `length_indicator` (`6` bits) | `TPS_LEN_NO_CELL_ID = 23` or `TPS_LEN_WITH_CELL_ID = 31` |
| `s23..=s24` | `frame_num` (`2` bits) | Superframe index `0..=3` |
| `s25..=s39` | Modulation parameters (`15` bits) | `constellation`, `hierarchy`, `code_rate_hp`, `code_rate_lp`, `guard`, `mode` |
| `s40..=s53` | `cell_id` or reserved (`14` bits) | Transmits 16-bit Cell ID split across even/odd frames when `length_indicator == 31` |
| `s54..=s67` | Systematic `BCH(67,53)` parity (`14` bits) | Corrects up to `2` bit errors across `s1..=s67` |

## Punctured convolutional coding and bounded-RAM Viterbi (`viterbi.rs`)

`rust/openmac-dvbt/src/viterbi.rs` implements the ETSI 64-state rate-1/2 mother convolutional encoder (`G1 = 0o171`, `G2 = 0o133`, constraint length `K = 7`) punctured to all five DVB-T code rates (`1/2`, `2/3`, `3/4`, `5/6`, `7/8`), plus a stack-allocated Viterbi decoder guaranteed below 2 KB RAM.

| Constant / Helper | Value | Details |
|---|---|---|
| `CONV_STATES` | `64` | `2^(K - 1)` trellis states |
| `CONV_G1` / `CONV_G2` | `0o171` / `0o133` | Mother generator polynomials (`X` then `Y`) |
| `VITERBI_TRACEBACK_DEPTH` | `128` | Fixed traceback window in trellis stages (`usize`) |
| `puncture_pattern(rate)` | `(usize, &'static [u8], &'static [u8])` | Returns `(period, x_mask, y_mask)` with period `1, 2, 3, 5, 7` |
| `quantise_llr(llr: f32, scale: f32) -> i16` | Clamped `-255..=255` | Scales soft float LLRs into 16-bit branch metrics (`>0 => 0`, `<0 => 1`) |

Two safety guarantees govern `viterbi.rs`:

- **Transactional pre-checks in `conv_encode_punctured`**: Before mutating `*state`, `*punc_pos`, or any element of `out`, `conv_encode_punctured(rate, input_bits, tail_zeros, state, punc_pos, out)` validates `*punc_pos < period`, checks `input_bits.len() + tail_zeros`, and verifies `out.len() >= needed`. Failing calls leave `state`, `punc_pos`, and `out` completely untouched.
- **Static memory ceiling**: `ViterbiDecoder` packs traceback decisions as `[u64; 128]` (`1024` bytes) alongside `pm: [i32; 64]` (`256` bytes), keeping `core::mem::size_of::<ViterbiDecoder>()` around `1.6` KiB (`< 2048` bytes) so it runs directly on Core 1's `16_384`-byte stack without heap or PSRAM allocation.

| `CodeRate` | Puncture period | Coded bits per cycle (`X`, `Y`) | Target payload throughput scaling |
|---|---|---|---|
| `R1_2` | `1` | `2` (`X1`, `Y1`) | `1/2` mother rate (no puncturing) |
| `R2_3` | `2` | `3` (`X1, Y1, Y2`) | `4/3x` of rate `1/2` |
| `R3_4` | `3` | `4` (`X1, Y1, Y2, X3`) | `3/2x` of rate `1/2` |
| `R5_6` | `5` | `6` (`X1, Y1, Y2, X3, Y4, X5`) | `5/3x` of rate `1/2` |
| `R7_8` | `7` | `8` (`X1, Y1, Y2, Y3, Y4, X5, Y6, X7`) | `7/4x` of rate `1/2` |

## Inner bit, symbol, and outer Forney interleavers (`interleave.rs`)

`rust/openmac-dvbt/src/interleave.rs` implements all three ETSI EN 300 744 interleaving stages that break up frequency-selective fading and Viterbi burst errors:

```text
188 B TS ─▶ PRBS (0x00A9, 8 pkt mux) ─▶ RS(204,188) ─▶ Forney (I=12, M=17) ─▶ Conv (K=7) ─▶ Bit (126 b) ─▶ Symbol (1512/6048)
```

| Stage | Scope | Constants & API |
|---|---|---|
| **Symbol interleaver** | `1512` (`2K`) / `6048` (`8K`) data carriers per COFDM symbol | `SymbolPermIter::new(mode, sym_idx)` computes ETSI `H(q)` bit-shuffled permutations on the fly without an 8K lookup table; `symbol_interleave`, `symbol_deinterleave`, and `symbol_deinterleave_llrs` swap even/odd symbol mapping (`y_{H(q)} = y'_q` vs `y_q = y'_{H(q)}`). |
| **Bit interleaver** | `126`-bit blocks (`BIT_INTERLEAVER_BLOCK = 126`) | `bit_interleave` and `bit_deinterleave_llrs` apply ETSI per-stream cyclic shifts `(0, 63, 105, 42, 21, 84)` across `1` (QPSK), `2` (16-QAM), or `6` (64-QAM) parallel demultiplexer streams (`v = 2 * bits_per_sym / 2`). |
| **Forney convolutional byte interleaver** | `I = 12` branches, unit delay `M = 17` bytes | `FORNEY_I = 12`, `FORNEY_M = 17`, `FORNEY_BUF_LEN = 1122`, `FORNEY_TOTAL_DELAY = 2244` (`11 * 204` = 11 RS packets end-to-end delay). `ForneyInterleaver` and `ForneyDeinterleaver` step branch-by-branch with zero heap buffers, spreading any 12-byte Reed-Solomon error correction window across `204` packets to survive deep contiguous channel fades. |

Notice how the Forney delay geometry locks cleanly to `RS(204,188)`: because branch `j` (`0 <= j < 12`) introduces `(11 - j) * 17` bytes on RX (`j * 17` on TX), total delay equals `11 * 17 * 12 = 2244` bytes = `11 * 204` bytes. Any contiguous `80`-byte error burst entering `ForneyDeinterleaver` splits into at most `ceil(80 / 12) = 7` corrupted bytes per `204`-byte Reed-Solomon packet, comfortably inside `RS_T = 8`.

In the inner interleaver (`bit_interleave` and `bit_deinterleave_llrs`), `126`-bit blocks (`BIT_INTERLEAVER_BLOCK = 126`) demultiplex into `v` parallel streams (`1` for QPSK, `2` for 16-QAM, `6` for 64-QAM) and rotate each stream using ETSI cyclic shifts `(0, 63, 105, 42, 21, 84)`. `SymbolPermIter::new(mode, sym_idx)` then maps even and odd COFDM symbols inversely (`y_{H(q)} = y'_q` vs `y_q = y'_{H(q)}`) so adjacent data bits never land on neighbouring subcarriers.

## Reed-Solomon(204,188) and MPEG-TS dispersal (`rs.rs`, `prbs.rs`)

`rust/openmac-dvbt/src/rs.rs` implements systematic `RS(204,188)` over `GF(2^8)` (`0x11D`, shortened from `RS(255,239)` with `51` implicit leading zeros):

| Constant / Function | Details |
|---|---|
| `RS_PACKET_LEN` / `RS_DATA_LEN` / `RS_PARITY_LEN` / `RS_T` | `204` / `188` / `16` / `8` (corrects up to `8` arbitrary byte errors per `204`-byte packet) |
| `rs_encode_204_188(msg188: &[u8; 188], pkt204: &mut [u8; 204])` | Computes `16`-byte parity remainder over shortened `RS(255,239)` |
| `rs_decode_204_188(pkt204: &mut [u8; 204]) -> DvbtResult<usize>` | Runs syndrome evaluation, Berlekamp-Massey key equation solver, Chien search for error locator roots, and Forney error-magnitude evaluation. Returns exact corrected byte count (`0..=8`) or `Err(DvbtError::RsUncorrectable)` without mutating `pkt204` when `> 8` byte errors occur. |

Inside `rs_decode_204_188`, shortening imposes an explicit two-stage guard before mutating `pkt204`:

1. **Syndrome short-circuit**: If all `16` syndromes equal `0`, the decoder returns `Ok(0)` immediately with zero heap or scratch allocation.
2. **Error locator degree & boundary verification**: After Berlekamp-Massey solves the error-locator polynomial `Lambda(x)`, Chien search checks that its root count equals `deg(Lambda)` (`<= 8`). It also confirms every located error index falls inside the transmitted `204`-byte codeword rather than the `51` implicit zero prefix bytes. Only after Forney magnitudes pass validation does `rs_decode_204_188` apply XOR corrections in place.

`rust/openmac-dvbt/src/prbs.rs` handles energy dispersal and MPEG-2 Transport Stream packet framing:

- `TS_PACKET_LEN = 188`, `TS_SYNC_BYTE = 0x47`, `TS_SYNC_INVERTED = 0xB8`, `MUX_FRAME_PACKETS = 8`, `PRBS_SEED = 0x00A9` (`100101010000000` in 15 bits), and `PRBS_POLY_MASK` (`(1 << 13) | (1 << 14)`).
- `PrbsDispersal` synchronises to inverted sync bytes `0xB8` every `8`-packet mux frame (`1504` bytes), XORing payloads `1..188` across packets `0..8` while leaving sync bytes `0xB8`/`0x47` unscrambled on wire (`step_byte`, `randomise_packet`, `derandomise_packet`).
- `MpegTsSync::new(lock_threshold, accept_inverted_sync)` scans byte streams via `find_lock` and `validate_packet` for `lock_threshold` consecutive valid `0x47` or `0xB8` sync markers spaced at `188` bytes (`TS_PACKET_LEN`) and parses every MPEG-2 TS header field into `TsPacketInfo`.

| `TsPacketInfo` field | Bit width / location | Description |
|---|---|---|
| `tei` | `1` bit (`byte[1] & 0x80`) | Transport Error Indicator set by outer decoder or multiplexer |
| `pusi` | `1` bit (`byte[1] & 0x40`) | Payload Unit Start Indicator flagging PES/PSI start |
| `priority` | `1` bit (`byte[1] & 0x20`) | Transport Priority flag |
| `pid` | `13` bits (`((byte[1] & 0x1F) << 8) \| byte[2]`) | 13-bit Packet Identifier (`0..=8191`, `0x1FFF` null packet) |
| `scrambling_ctrl` | `2` bits (`(byte[3] >> 6) & 0x03`) | Transport Scrambling Control (`0` unscrambled) |
| `adaptation_ctrl` | `2` bits (`(byte[3] >> 4) & 0x03`) | Adaptation Field Control (`1` payload, `2` adaptation, `3` both) |
| `continuity_counter` | `4` bits (`byte[3] & 0x0F`) | Per-PID 4-bit wrap-around sequence counter (`0..=15`) |

### Host `tx-lab` 2K COFDM and DAC10 loopback

```rust title="2K QAM16 COFDM symbol modulation and DAC10 radial clipping under feature = tx-lab"
use openmac_dvbt::band::{CodeRate, Constellation, DvbtBand, DvbtBandwidth, DvbtMode, DvbtParams, GuardInterval};
use openmac_dvbt::cofdm::{invert_q_slice, qam_map, scale_to_iq16_dac10, DvbtMod};
use openmac_dvbt::{IqF32, TxPermitToken};

let permit = TxPermitToken::new_lab_loopback();
let params = DvbtParams {
    band: DvbtBand::Uhf,
    bandwidth: DvbtBandwidth::Bw8M,
    mode: DvbtMode::Mode2k,
    guard_interval: GuardInterval::Gi1_8,
    constellation: Constellation::Qam16,
    code_rate: CodeRate::R2_3,
};
let mut fft_scratch = [IqF32::ZERO; 2048];
let mut sym_out = [IqF32::ZERO; 2304]; // fft_len (2048) + cp_len (256)
let mut iq16_out = [[0i16; 2]; 2304];
let data_syms = [qam_map(Constellation::Qam16, &[0, 1, 1, 0])?; 1512];

let tx = DvbtMod::new(params, permit);
tx.modulate_symbol(0, &data_syms, 1.0, &mut fft_scratch, &mut sym_out)?;
invert_q_slice(&mut sym_out);
let n_dac = scale_to_iq16_dac10(&sym_out, &mut iq16_out, 150.0);
for &[qi, qq] in &iq16_out[..n_dac] {
    assert!(qi.unsigned_abs() <= 511 && qq.unsigned_abs() <= 511);
}
```

## Host CLI capture and loopback verification (`radio_cli.rs`, `dvbt_loopback.rs`)

In `rust/openmac-app/src/radio_cli.rs`, `cli_handle_dvbt(args)` implements three hardware-honest CLI subcommands for terrestrial broadcasts:

- `dvbt status`: Reports `s3_rf=0` (VHF/UHF outside ESP32-S3 `2.0..=2.8` GHz RFPLL), `baseband_fits_16msps=1` (`6.857/8.000/9.143 MS/s` behind an external downconverter), and `tx_enabled=0`.
- `dvbt bands`: Prints `DvbtBand::VhfBandIII`, `Uhf`, and `UhfAu` frequency limits and `s3_rf=0`, plus `Bw6M`, `Bw7M`, and `Bw8M` sample rates (`baseband_fits_esp32s3_dump_engine()`).
- `dvbt scan`: Prints `UNSUPPORTED native RF` explaining that `174..=230` MHz VHF and `470..=862` MHz UHF sit below the `2.0..=2.8` GHz RFPLL while fitting the `16 MS/s` dump engine behind an external downconverter.

`rust/openmac-dvbt/tests/dvbt_loopback.rs` verifies every module independently and end-to-end:

- **Regional frequency tables and bitrate**: Asserts Australian VHF/UHF frequencies (`australia_vhf_channel_hz`, `australia_uhf_channel_hz`) and confirms `DvbtParams::AU_UHF_8K_64QAM_R3_4.payload_bitrate_bps()` evaluates to ~`23.04` Mbps.
- **Bounded stack decoder**: Asserts `core::mem::size_of::<ViterbiDecoder>() < 2048`.
- **MPEG-TS, PRBS, and `RS(204,188)`**: Verifies 8-packet mux frame dispersal round-trips, `MpegTsSync` PID lock, and `rs_decode_204_188` correcting `0`, `1`, `4`, and `8` random byte errors while rejecting `9` byte errors with `RsUncorrectable` and leaving the input packet unmodified.
- **Forney burst resilience**: Injects an `80`-byte contiguous zero/corrupted burst after `ForneyInterleaver` (`11` packet delay) and verifies `ForneyDeinterleaver` spreads the burst well within `RS(204,188)`'s `8`-byte limit per packet for `0`-error recovery.
- **TPS `BCH(67,53)` and all 5 Viterbi rates**: Exhaustively tests all `67` single-bit flips plus representative `2`-bit and `3`-bit error patterns on `bch_decode_67_53`, and verifies `conv_encode_punctured` + `ViterbiDecoder` across `R1_2`, `R2_3`, `R3_4`, `R5_6`, and `R7_8`.
- **End-to-end 68-symbol 2K COFDM superframe**: Generates and decodes complete 68-symbol superframes in `Qpsk R1_2`, `Qam16 R2_3`, and `Qam64 R3_4` through a 3-tap multipath channel, `380` Hz CFO, AWGN, and `I - jQ` spectral inversion, verifying zero MPEG-TS packet errors.
- **Regression guards**: Verifies `conv_encode_punctured` leaves `*state`, `*punc_pos`, and `out` untouched on invalid `*punc_pos` or undersized `out`, `scale_to_iq16_dac10` strictly limits output sample radius `<= 511.0` even when passed `target_rms = 900.0`, and both `qam_map` and `demap_carrier_llrs` return `Err(DvbtError::InvalidArg)` on mismatched slice lengths.

| `dvbt_loopback.rs` suite | Channel / Fault model | Verified pass condition |
| --- | --- | --- |
| Regional bands & bitrate | AU VHF/UHF `DvbtParams::AU_UHF_8K_64QAM_R3_4` | Exact AU frequencies (`177.5..816.5` MHz) and `~23.04` Mbps payload bitrate |
| `ViterbiDecoder` stack bound | Compile-time layout probe | `core::mem::size_of::<ViterbiDecoder>() < 2048` bytes |
| `RS(204,188)` short code | `0`, `1`, `4`, `8`, and `9` corrupted bytes | `<= 8` errors corrected cleanly; `9` errors returns `RsUncorrectable` untouched |
| `Forney` burst spreading | `80`-byte contiguous zeroed burst (`I=12, M=17`) | Disperses into `<= 7` corrupted bytes per `204`-byte RS packet (`0` TS errors) |
| `TPS BCH(67,53)` | All `67` 1-bit + sample 2-bit / 3-bit errors | `100%` 1/2-bit recovery; 3-bit returns `Err(DvbtError::TpsBchUncorrectable)` |
| E2E `2K` COFDM (`68` symbols) | 3-tap multipath + `380` Hz CFO + AWGN + `I - jQ` | Zero MPEG-TS errors across `Qpsk R1_2`, `Qam16 R2_3`, and `Qam64 R3_4` |
