---
title: ExpressLRS PHY and MAC (openmac-elrs)
summary: Clean-room ExpressLRS LoRa CSS (SF5 to SF10) and FLRC (Cr1_2/Cr3_4) PHYs, SplitMix64 FHSS, UID-seeded CRC-14 OTA packets, and ElrsLink FSM.
section: multi-protocol
order: 20
icon: signal
audience: developers
status: stable
---

`openmac-elrs` (`rust/openmac-elrs`) is a zero-dependency `#![no_std]` ExpressLRS ([[term:ELRS]]) physical and link layer. It implements 2.4 GHz [[term:LoRa]] CSS, 2.4 GHz [[term:FLRC]], sub-GHz LoRa CSS (host I/Q only), SplitMix64 FHSS, UID-seeded `CRC-14` over-the-air framing, MSP reassembly, and the `ElrsLink` state machine. Default builds are receive-only; all modulators and packet encoders require `feature = "tx-lab"` (or `cfg(test)`) and `TxPermitToken::acquire_lab_only()`.

## Band profiles and spreading factor bounds (`band.rs`)

Four static `BandProfile` descriptors in `rust/openmac-elrs/src/band.rs` encode regional frequencies, ESP32-S3 [[term:RFPLL]] capability, supported bandwidths, and default hop counts.

| Constant | `BandId` | Frequency range (Hz) | `esp32s3_supported` | LoRa BWs (Hz) | `BandProfile` SF range | FLRC bit rates (bit/s) | Default channels / spacing |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `BAND_2G4` | `Band2G4` | `2_400_000_000..=2_483_000_000` | `true` | `250_000`, `500_000`, `812_500` | `5..=8` | `650_000`, `1_300_000` | `80` / `1_000_000 Hz` |
| `BAND_915` | `Band915` | `902_000_000..=928_000_000` | `false` | `125_000`, `250_000`, `500_000` | `5..=12` | None | `40` / `650_000 Hz` |
| `BAND_868` | `Band868` | `863_000_000..=870_000_000` | `false` | `125_000`, `250_000`, `500_000` | `5..=12` | None | `13` / `525_000 Hz` |
| `BAND_433` | `Band433` | `433_050_000..=434_790_000` | `false` | `125_000`, `250_000`, `500_000` | `5..=12` | None | `8` / `200_000 Hz` |

### `BandProfile` struct, API, and validation bounds

`BandProfile` holds nine `pub` descriptors defining each allocation:

| Field | Type | Purpose |
| --- | --- | --- |
| `id` | `BandId` | Enum tag (`Band2G4`, `Band915`, `Band868`, `Band433`) |
| `name` | `&'static str` | Human-readable band identifier printed by `elrs bands` |
| `freq_min_hz` | `u32` | Lower regulatory band boundary in Hz |
| `freq_max_hz` | `u32` | Upper regulatory band boundary in Hz |
| `esp32s3_supported` | `bool` | `true` only on `BAND_2G4` (`2.0..=2.8 GHz` RFPLL) |
| `lora_bandwidths_hz` | `&'static [u32]` | Permitted LoRa chirp bandwidths for this band |
| `lora_sf_min` / `lora_sf_max` | `u8` / `u8` | Band-level advertised SF bounds (`5..=8` 2.4 GHz; `5..=12` sub-GHz) |
| `flrc_bitrates_bps` | `&'static [u32]` | Permitted FLRC rates (`[650_000, 1_300_000]` or empty) |
| `default_num_channels` / `channel_spacing_hz` | `u16` / `u32` | Default FHSS channel count and raster spacing |

`BandProfile` exposes six public `const` and slice-checking methods (`ModulationKind` distinguishes `Lora` and `Flrc`):

| Method signature | Return / error | Behaviour |
| --- | --- | --- |
| `BandProfile::by_id(id: BandId)` | `&'static BandProfile` | Maps `Band2G4`, `Band915`, `Band868`, `Band433` to its static descriptor |
| `check_esp32s3_tuning(&self)` | `ElrsResult<()>` | Returns `Ok(())` on `BAND_2G4`; returns `Err(HardwareBandUnsupported)` on sub-GHz bands |
| `check_freq_hz(&self, freq_hz: u32)` | `ElrsResult<()>` | Checks `freq_min_hz <= freq_hz <= freq_max_hz`; rejects with `FrequencyOutOfRange` |
| `check_lora_config(&self, bw_hz: u32, sf: u8)` | `ElrsResult<()>` | Checks `lora_sf_min..=lora_sf_max` and accepts `812_000` Hz as alias for `812_500` Hz on `BAND_2G4` |
| `check_flrc_bitrate(&self, bitrate_bps: u32)` | `ElrsResult<()>` | Checks membership in `flrc_bitrates_bps`; sub-GHz profiles always return `UnsupportedConfig` |
| `channel_freq_hz(&self, channel: u16)` | `ElrsResult<u32>` | Computes `freq_min_hz + channel_spacing_hz / 2 + channel * channel_spacing_hz` within `freq_max_hz` |

Notice the deliberate difference between `BandProfile::lora_sf_max` and `LoraConfig::validate()`. Although `BAND_915`, `BAND_868`, and `BAND_433` set `lora_sf_max = 12` in `band.rs`, `LoraConfig::validate()` in `lora.rs` enforces `5..=10` (`if self.sf < 5 || self.sf > 10 { return Err(ElrsError::UnsupportedConfig); }`). This bound matches `LoraWorkspaceSubGhz` (`MAX_N = 1024 = 2^10` FFT bins); requests for `SF11` or `SF12` fail validation with `ElrsError::UnsupportedConfig`.

### Error taxonomy (`ElrsError`)

All fallible functions return `ElrsResult<T>` (`core::result::Result<T, ElrsError>`).

| Variant | Trigger condition |
| --- | --- |
| `HardwareBandUnsupported` | Sub-GHz band passed to `check_esp32s3_tuning()` |
| `UnsupportedConfig` | `sf` outside `5..=10`, unsupported LoRa BW or FLRC bit rate, `low_data_rate_opt` with `sf < 7`, or invalid `rdd` |
| `FrequencyOutOfRange` | Frequency outside `[freq_min_hz, freq_max_hz]` or channel index exceeds band upper edge |
| `InvalidArg` | `num_channels == 0` or `> MAX_CH`, `oversample` not in `{1, 2, 4}`, `preamble_len < 4`, `payload.len() > max`, `amplitude <= 0`, `sps` outside `4..=16`, `preamble_bytes` outside `1..=16`, or `ch > 1023`/`2047` |
| `BufferTooShort` | Capture shorter than minimum preamble/SFD/header samples or OTA frame `< 8` bytes |
| `BufferTooSmall` | `LoraWorkspace<MAX_N>` smaller than `2^sf`, output slice smaller than frame/payload, or MSP buffer full |
| `SyncNotFound` | No valid preamble/SFD (LoRa) or 32-bit sync word correlation `>= 0.55` (FLRC) found |
| `CrcMismatch` | Explicit LoRa header `CRC-8`, payload `CRC-16`, FLRC `CRC-16`, or OTA `CRC-14` mismatch |
| `FecFailure` | Uncorrectable Hamming `(4, 5..=8)` error (including 2-bit SECDED error on `Cr4_8`) |
| `UidMismatch` | `SyncData::uid_hash` does not match local `uid_hash3(&uid)` |
| `InvalidState` | Non-`Sync` OTA frame received while `Disconnected` or out-of-order `MspChunk` |

## Pure-core DSP and math helpers (`math.rs`)

`rust/openmac-elrs/src/math.rs` implements `Iq16 { i: i16, q: i16 }` and all `#![no_std]` floating-point DSP primitives without `libm`:

| Symbol | Signature / implementation | Accuracy / behaviour |
| --- | --- | --- |
| `Iq16::conj(self)` | Saturating negation of `q` (`i16::MIN` maps to `i16::MAX`) | Exact `I - jQ` conjugation |
| `Iq16::from_f32(i, q, scale)` | Calls `clamp_i16(x * scale)` (`±32767.0` clamp + `round_f32`) | Avoids `i16::MIN` asymmetry |
| `Iq16::to_f32(self)` | Multiplies by `1.0 / 32767.0` | Normalised `[-1.0, 1.0]` range |
| `invert_q_sample` / `invert_q_inplace` | Conjugates one `Iq16` or a mutable slice in place | Restores `DUMP_CONFIG_IQ` `I - jQ` |
| `read_iq_norm(samples, idx, invert_q)` | Returns `(f32, f32)` with optional `-q` | Single-sample zero-copy conversion |
| `sin_cos_turns(turns)` | Wraps `turns` via `wrap_turns`, folds into `[-0.25, 0.25]`, evaluates degree-11 sin & degree-10 cos | `< 2e-6` max error |
| `sqrt_f32(x)` | IEEE-754 seed `0x1FBD_1DF5 + (bits >> 1)` plus 3 Newton-Raphson iterations | `< 1e-4` relative error |
| `atan2_f32(y, x)` | Octant-reduced minimax rational polynomial `((-0.0465*s + 0.1593)*s - 0.3276)*s*a + a` | `< 0.002 rad` error |
| `exp_f32(x)` / `erf_f32(x)` | Range-reduced `exp` (`[-87, 88]`) plus Abramowitz & Stegun 7.1.26 `erf` | `< 1.5e-7` error for `erf` |
| `ln_f32(x)` / `log10_f32(x)` | Exponent extraction, mantissa reduced to `[sqrt(0.5), sqrt(2)]`, 4-term `(m-1)/(m+1)` series | Used for RSSI / SNR estimates |
| `fft_radix2_inplace(re, im)` | Iterative bit-reversal permutation plus Cooley-Tukey butterfly stages | Power-of-two `n >= 2`, zero recursion |
| `interp_iq(iq, pos, invert_q)` | Complex linear interpolation clamped to `[0, iq.len() - 1]` | Fractional symbol timing recovery |

## LoRa CSS PHY (`lora.rs`)

The LoRa CSS modem supports `SF5..=SF10` with zero heap allocations. Caller-supplied workspaces keep MCU stack frames under 3 KiB: `LoraWorkspace2G4` (`LoraWorkspace<256>`) handles `SF5..=SF8` (up to `256` chips), and `LoraWorkspaceSubGhz` (`LoraWorkspace<1024>`) handles `SF5..=SF10` (up to `1024` chips). Both reserve `LORA_MAX_SYMBOLS = 256`, `LORA_MAX_CODEWORDS = 256`, and `LORA_MAX_PAYLOAD = 64` bytes.

### `LoraConfig` fields and geometry helpers

| Field / method | Type / signature | Default (`new_2g4` / `new_subghz`) & constraint |
| --- | --- | --- |
| `band` | `BandId` | `Band2G4` (or selected sub-GHz band) |
| `bw_hz` | `u32` | Checked against `BandProfile::lora_bandwidths_hz` (`812_000` alias supported) |
| `sf` | `u8` | Must satisfy `5..=10` in `validate()` |
| `cr` | `CodingRate` | `Cr4_5`, `Cr4_6`, `Cr4_7`, or `Cr4_8` |
| `oversample` | `usize` | Default `2`; valid values `1`, `2`, `4` |
| `preamble_len` | `usize` | Default `8`; minimum `4` |
| `sync_word` | `u8` | Default `0x12` |
| `crc_enabled` | `bool` | Default `true` |
| `low_data_rate_opt` | `bool` | Default `false`; requires `sf >= 7` when `true` |
| `invert_q` | `bool` | Default `false`; set `true` for raw `I - jQ` captures |
| `sample_rate_hz(&self)` | `u32` | `bw_hz * oversample` |
| `chip_count(&self)` | `usize` | `1usize << sf` (`32..=1024`) |
| `symbol_samples(&self)` | `usize` | `chip_count() * oversample` |
| `ppm(&self)` | `usize` | `sf - 2` if `low_data_rate_opt && sf >= 7`, else `sf` |
| `sync_symbols(&self)` | `(u16, u16)` | `((sync_word >> 4) << (sf - 4), (sync_word & 0x0f) << (sf - 4))` |

### Spreading factor symbol geometry (`SF5..=SF10`)

The table below shows how `LoraConfig` spreads symbol samples and selects the matching `LoraWorkspace` tier across valid spreading factors:

| `sf` | `chip_count()` (`N = 2^sf`) | `symbol_samples()` (`oversample = 2`) | `ppm()` (LDRO `false` / `true`) | Minimum workspace tier |
| --- | --- | --- | --- | --- |
| `5` | `32` | `64` | `5` / unsupported | `LoraWorkspace2G4` (`MAX_N = 256`) |
| `6` | `64` | `128` | `6` / unsupported | `LoraWorkspace2G4` (`MAX_N = 256`) |
| `7` | `128` | `256` | `7` / `5` | `LoraWorkspace2G4` (`MAX_N = 256`) |
| `8` | `256` | `512` | `8` / `6` | `LoraWorkspace2G4` (`MAX_N = 256`) |
| `9` | `512` | `1024` | `9` / `7` | `LoraWorkspaceSubGhz` (`MAX_N = 1024`) |
| `10` | `1024` | `2048` | `10` / `8` | `LoraWorkspaceSubGhz` (`MAX_N = 1024`) |

### Explicit LoRa header nibble encoding

Every ELRS LoRa frame carries an `8`-symbol (`HEADER_SYMBOLS = 8`) explicit physical header encoded at Hamming `(4, 8)` SECDED before payload chirps start:

| Header nibble | Value carried | Decoding validation |
| --- | --- | --- |
| `nib0` | High nibble of `payload_len` (`len >> 4`) | Must reconstruct `payload_len <= LORA_MAX_PAYLOAD` (`64`) |
| `nib1` | Low nibble of `payload_len` (`len & 0x0f`) | Combined with `nib0` to fix exact payload symbol block count |
| `nib2` | `(cr.to_index() << 1) \| (crc_enabled as u8)` | Bit `3` must equal `0`; `cr_idx` maps `0..=3` to `Cr4_5..=Cr4_8` |
| `nib3` | High nibble of DVB-S2 header `CRC-8` (`crc >> 4`) | Checked against `crc8_dvb_s2(&[len, cr_crc_byte])` |
| `nib4` | Low nibble of DVB-S2 header `CRC-8` (`crc & 0x0f`) | Rejects corrupt header locks with `Err(ElrsError::CrcMismatch)` |

### Demodulation, CFO decoupling, and SFD locking

`LoraDemodulator::demodulate<const MAX_N: usize>(iq, cfg, ws, out)` checks `cfg.chip_count() <= MAX_N` and requires `iq.len() >= (4 + 2) * m + (9 * m) / 4 + 8 * m` (`HEADER_SYMBOLS = 8`). It returns `LoraRxResult`:

| `LoraRxResult` field | Type | Meaning |
| --- | --- | --- |
| `payload_len` | `usize` | Decoded payload length in bytes (`0..=64`) |
| `coding_rate` | `CodingRate` | Payload coding rate decoded from explicit header |
| `crc_enabled` | `bool` | Payload CRC flag decoded from explicit header |
| `crc_ok` | `bool` | Always `true` on `Ok` (mismatches return `Err(CrcMismatch)`) |
| `sfd_sample` | `f32` | Refined sample index of the SFD start |
| `cfo_hz` | `f32` | Estimated carrier frequency offset (`df * bw_hz / N`) |
| `timing_offset_samples` | `f32` | Residual offset `sfd_start - d_ref` |
| `snr_db` | `f32` | Mean post-FFT symbol SNR across header and payload symbols |
| `rssi_dbm` | `i8` | `(20 * log10(avg_mag / N) - 10)` proxy |
| `bit_corrections` | `u16` | Total single-bit Hamming corrections across header and payload |

The receiver executes four sequential stages:

1. **Preamble detection**: `dechirp_fft` interpolates `N = 2^sf` samples via `interp_iq` (negating `Q` when `cfg.invert_q` is set), multiplies by `exp(j * 2*pi * (±chirp_phase(u, N) - df_corr * u))` where `chirp_phase(u, N) = N * (0.5 * u^2 - 0.5 * u)`, executes `fft_radix2_inplace`, and refines the peak bin parabolically across `(m_l, m_c, m_r)`. Noise average excludes the peak and its two adjacent bins (`n - 3` bins). A preamble run locks once `run_len >= 3` consecutive upchirps exceed `PREAMBLE_SNR_MIN_DB = 9.5` dB within `1.25` circular bins of `run_k`.
2. **SFD search**: After the preamble run ends, the scanner steps forward up to `(cfg.preamble_len + 4) * m` samples checking both upchirp and downchirp FFTs until two consecutive downchirps achieve `snr_db >= SFD_SNR_MIN_DB` (`8.0` dB) and exceed the upchirp SNR.
3. **Joint CFO and fractional timing decoupling (`lock_and_decode`)**: Given upchirp peak `ku` (`pre_pos`) and downchirp peak `kd` (`d_ref`), `lock_and_decode` computes `df0 = 0.5 * (kd + ku)` (CFO in bins) and `dt0 = 0.5 * (kd - ku)` (timing offset in chips). To resolve half-period ambiguity when `|dt|` nears `N / 2`, it evaluates `(df0, dt0)` and `(df0 ± N/2, dt0 ± N/2)` across symbol offsets `{-1, 0, +1}` against the two sync-word upchirps (`sw0`, `sw1`) and two downchirps (`0.0`), discarding `|df_c| > 0.45 * N`. A second refinement pass updates `sfd_start` and `df` when residuals fall within `±1.5` bins/chips.
4. **Header and payload decoding**: Payload symbols begin at `sfd_start + 2.25 * m`. Symbols `0..8` carry the 5-nibble explicit header (`payload_len` byte, `(cr_idx << 1) | crc_enabled` nibble with bit 3 forced `0`, and DVB-S2 `CRC-8`) encoded at Hamming `(4, 8)`. Remaining `num_blocks * rdd` payload symbols are Gray-decoded, diagonally deinterleaved, Hamming-decoded, de-whitened via `whiten_inplace`, and verified against trailing `CRC-16/CCITT` if `crc_enabled` is set.

### Coding, interleaving, whitening, and TX modulation

`CodingRate` selects one of four Hamming `(4, rdd)` codes implemented by `hamming_encode(nibble, rdd)` and `hamming_decode(cw, rdd)` (`bit` layout `[d0, d1, d2, d3, p0, p1, p2, p3]` LSB to MSB):

| Variant | `code_bits()` (`rdd`) | `to_index()` | Parity equations | Decoder behaviour and syndrome table |
| --- | --- | --- | --- | --- |
| `Cr4_5` | `5` | `0` | `p0 = d0 ^ d1 ^ d2` | Parity check only; returns `Err(FecFailure)` on mismatch |
| `Cr4_6` | `6` | `1` | `p0`, `p1 = d1 ^ d2 ^ d3` | Checks `p0` and `p1`; no correction |
| `Cr4_7` | `7` | `2` | `p0`, `p1`, `p2 = d0 ^ d1 ^ d3` | Syndrome `(s0, s1, s2)` flips bit `0..=6` (`0b101->d0`, `0b111->d1`, `0b011->d2`, `0b110->d3`, `0b001->p0`, `0b010->p1`, `0b100->p2`) |
| `Cr4_8` | `8` | `3` | `p0..p2`, `p3 = d0 ^ d2 ^ d3` | SECDED: even parity (`all_p == 0`) with non-zero syndrome returns `Err(FecFailure)`; `syn == 0 && s3 != 0` corrects `p3` |

Three deterministic stages link codewords to chirp symbols:

- **Diagonal interleaving (`interleave_block` / `deinterleave_block`)**: Maps `ppm` codewords of `rdd` bits into `rdd` symbols of `ppm` bits via `cw_idx = (x + y) % ppm`.
- **Whitening (`whiten_inplace`)**: Self-inverse XOR with a 9-bit LFSR (`x^9 + x^5 + 1`, initial seed `0x1FF`, feedback `(lfsr ^ (lfsr >> 4)) & 1`).
- **Gray mapping (`bin_to_gray` / `gray_to_bin`)**: Applies `b ^ (b >> 1)` on RX and the 4-shift inverse on TX, shifting by `2` bits under LDRO (`low_data_rate_opt && sf >= 7`).

Under `#[cfg(any(test, feature = "tx-lab"))]`, `LoraModulator` exposes three helpers:

- `LoraModulator::frame_samples(cfg, payload_len) -> ElrsResult<usize>`: computes `(total_syms * m) + (9 * m) / 4`.
- `LoraModulator::modulate_scaled(permit, payload, cfg, amplitude, ws, out_iq) -> ElrsResult<usize>`: validates `amplitude > 0` (`511` for DAC10), encodes header and payload, synthesises upchirp preamble, `sw0`/`sw1`, `2.25` base downchirps (`SFD`), and data chirps, negating `Q` when `cfg.invert_q` is set.
- `LoraModulator::modulate(permit, payload, cfg, ws, out_iq)`: delegates to `modulate_scaled` with default amplitude `24_000`.

### Caller-owned workspaces (`LoraWorkspace`)

`LoraWorkspace<const MAX_N: usize = 1024>` stores all FFT scratch vectors and symbol arrays outside the MCU stack. Type aliases `LoraWorkspace2G4` (`MAX_N = 256`) and `LoraWorkspaceSubGhz` (`MAX_N = 1024`) let callers pick the smallest footprint matching `cfg.chip_count()`:

| `LoraWorkspace` field | Element type & count | Approximate size (`2G4` / `SubGhz`) | Role |
| --- | --- | --- | --- |
| `re` | `[f32; MAX_N]` | `1024` B / `4096` B | In-place FFT real component and dechirped I input |
| `im` | `[f32; MAX_N]` | `1024` B / `4096` B | In-place FFT imaginary component and dechirped Q input |
| `symbols` | `[u16; LORA_MAX_SYMBOLS]` (`256`) | `512` B | Demodulated / encoded chirp symbol indices |
| `codewords` | `[u8; LORA_MAX_CODEWORDS]` (`256`) | `256` B | Hamming `(4, 5..=8)` nibbles between interleaver and encoder/decoder |
| `bytes` | `[u8; LORA_MAX_PAYLOAD + 2]` (`66`) | `66` B | Whitened payload bytes plus optional 2-byte `CRC-16` |

## FLRC PHY (`flrc.rs`)

FLRC delivers `650 kbit/s` and `1.3 Mbit/s` packets on `BAND_2G4` (`esp32s3_supported = true`) using Gaussian FSK (`BT = 0.5`, `h = 0.5`, `freq_dev_hz = bitrate_bps * 0.25`) and constraint-length-4 convolutional coding.

### Configuration limits and `FlrcCodingRate`

Unlike SX1280 datasheets that also list an uncoded rate-1 mode, `FlrcCodingRate` in `rust/openmac-elrs/src/flrc.rs` defines only two FEC rates:

- `FlrcCodingRate::Cr1_2`: unpunctured rate `1/2` convolutional code (`G0_MASK = 0b1101`, `G1_MASK = 0b1111`, `NUM_STATES = 8`, `TAIL_BITS = 3`).
- `FlrcCodingRate::Cr3_4`: punctured rate `3/4` code keeping indices `{0, 1, 2, 5}` out of every 6 rate-1/2 bits (`coded_bit_count(uncoded_bytes, cr)` computes exact coded bits for `uncoded_bytes` plus 3 tail bits).

`FlrcConfig` defaults via `FlrcConfig::new_2g4(bitrate_bps, coding_rate)` and enforces bounds in `validate()`:

| `FlrcConfig` field | Type | Default (`new_2g4`) | Validated bounds |
| --- | --- | --- | --- |
| `band` | `BandId` | `Band2G4` | Checked via `BandProfile::check_flrc_bitrate` |
| `bitrate_bps` | `u32` | `650_000` or `1_300_000` | Must exist in `BandProfile::flrc_bitrates_bps` |
| `coding_rate` | `FlrcCodingRate` | `Cr1_2` or `Cr3_4` | No uncoded bypass variant |
| `bt` | `f32` | `0.5` | Must satisfy `(0.1, 2.0]` (`InvalidArg` otherwise) |
| `freq_dev_hz` | `f32` | `bitrate_bps * 0.25` | Must be `> 0.0` |
| `sps` | `usize` | `4` | Must satisfy `4..=16` |
| `preamble_bytes` | `usize` | `2` | Must satisfy `1..=FLRC_MAX_PREAMBLE_BYTES` (`16`) |
| `sync_word` | `u32` | `FLRC_DEFAULT_SYNC_WORD` (`0xA35C_9E47`) | Any 32-bit pattern |
| `invert_q` | `bool` | `false` | Set `true` for raw `I - jQ` captures |

Maximum payload is `FLRC_MAX_PAYLOAD = 48` bytes, and `FlrcWorkspace` stores `traceback: [u8; FLRC_MAX_CODED_BITS / 2 + 16]` (`528` bytes for `FLRC_MAX_CODED_BITS = 1024`) plus `decoded: [u8; 52]`.

### Sync correlation, soft Viterbi, and TX pulse shaping

`FlrcDemodulator::demodulate(iq, cfg, ws, out)` returns `FlrcRxResult { payload_len, sync_sample, sync_corr, cfo_hz, snr_db, rssi_dbm }`:

1. **Differential phase and sync search**: `bit_dphi` averages the middle differential phase readings of each bit period (`0.5 * (d[mid] + d[mid + 1])` when `sps <= 4`, or `[sps/4 + 1 .. 3*sps/4 + 1]` otherwise). `demodulate` computes zero-mean normalised correlation against `cfg.sync_word` at each sample; once `corr >= SYNC_CORR_MIN` (`0.55`), it fine-searches `+1..sps` and runs linear regression over the 32 sync symbols (`±1`) to recover `est_swing = (cov / var_t).max(0.2 * nom_dphi)` and `cfo_dphi = m_d - est_swing * m_sym`.
2. **Soft 8-state Viterbi (`decode_viterbi_frame`)**: Scales `(bit_dphi - cfo_dphi) / est_swing` into `[-3.0, 3.0]` (injecting `0.0` erasures at punctured positions `m == 3 || m == 4` mod 6 for `Cr3_4`). Predecessors of `next_s` are `prev0 = next_s >> 1` and `prev1 = prev0 | 0x04` with input bit `next_s & 1`. After `in_step == 20` (`8` length bits + `12`-bit traceback lag), it peeks `pkt_len = len_byte as usize`, rejects `pkt_len > FLRC_MAX_PAYLOAD`, sets `target_steps = (1 + pkt_len + 2) * 8 + 3`, traces back from terminated state `0`, and verifies `crc16_ccitt(&payload) == rx_crc`.

Under `#[cfg(any(test, feature = "tx-lab"))]`, `FlrcModulator` exposes `frame_samples`, `modulate` (amplitude `24_000`), and `modulate_scaled(permit, payload, cfg, amplitude, out_iq)`. It prepends `preamble_bytes` of `0xAA` and `sync_word`, convolutionally encodes `[len, payload.., crc16_be]` plus 3 zero tail bits, and shapes symbols with an `erf_f32` Gaussian filter (`k_g = 5.336_446 * cfg.bt`, `L = 3` symbol span, normalised so discrete taps sum to `sps`), applying `cfg.invert_q` to `out_iq`. Rejecting `preamble_bytes > 16` in `validate()` ensures `bits` (`(1024 + 256) / 8 + 1 = 161` bytes) never overflows.

| `FlrcCodingRate` | `G0` / `G1` masks | Punctured positions in 6-bit cycle | Coded bits formula (`uncoded_bytes`) | Viterbi erasure handling |
| --- | --- | --- | --- | --- |
| `Cr1_2` | `0b1101` / `0b1111` | None (all `6` emitted) | `(uncoded_bytes * 8 + 3) * 2` | Soft branch metric for every `X`, `Y` pair |
| `Cr3_4` | `0b1101` / `0b1111` | Keeps `{0, 1, 2, 5}`; drops `3, 4` | `((uncoded_bytes * 8 + 3) * 4 + 2) / 3` | Injects `0.0` soft erasure at positions `3` and `4` mod 6 |

## Deterministic FHSS (`fhss.rs`)

`FhssTable<const MAX_CH: usize = FHSS_MAX_CHANNELS>` (`FHSS_MAX_CHANNELS = 80`) creates a deterministic hopping permutation from a 6-byte binding UID, `BandId`, and `num_channels` without heap allocation:

- `FhssTable::new(uid, band, num_channels)` validates `1..=MAX_CH` and checks `profile.channel_freq_hz(num_channels - 1)`. `new_default(uid, band)` uses `BandProfile::default_num_channels`.
- Slot `0` is pinned to `sync_channel = num_channels / 2` so receivers acquire on a fixed centre channel.
- Slots `1..num_channels` undergo a Fisher-Yates shuffle driven by `SplitMix64::from_uid` (64-bit FNV-1a hash `0xCBF2_9CE4_8422_2325` / prime `0x0100_0000_01B3` over `uid`, `band as u8`, and `num_channels`).
- Methods: `uid()`, `band()`, `len()`, `is_empty()`, `sync_channel()`, `current_index()`, `current_channel()`, `channel_at(idx)`, `freq_hz_at(idx)`, `next_channel()`, `set_index(idx)`, and `sync_to(fhss_index)`.

## OTA wire framing (`ota.rs`) and `ElrsLink` FSM (`link.rs`)

`rust/openmac-elrs/src/ota.rs` frames all OTA packets inside a `CRC-14` envelope (`CRC14_POLY = 0x2E57`), seeded by `uid_crc_init(&uid) = crc14_with_init(uid, 0x1A5B)`. Byte `0` stores `(pkt_type & 0x03) | ((crc14_hi & 0x3f) << 2)` (`0b00` RC, `0b01` Sync, `0b10` MSP, `0b11` Telemetry), and the final byte stores `crc14_lo`. Free functions `crc14`, `crc14_with_init`, `crc8_dvb_s2` (`0xD5`), `crc16_ccitt` (`0x1021`), `uid_crc_init`, and `uid_hash3` are always available in RX-only builds.

| Variant | Wire bytes | Field layout | Integrity checks |
| --- | --- | --- | --- |
| `OtaPacket::RcData` (`high_res = false`) | `8` (`OTA_RC_10BIT_LEN`) | `4 × 10`-bit `ch` (`0..=1023`) + `switch_bits: u8` LE in `out[1..7]` | UID-seeded `CRC-14` |
| `OtaPacket::RcData` (`high_res = true`) | `9` (`OTA_RC_11BIT_LEN`) | `4 × 11`-bit `ch` (`0..=2047`) + `switch_bits: u8` LE in `out[1..8]` | UID-seeded `CRC-14` |
| `OtaPacket::Sync(SyncData)` | `8` (`OTA_SYNC_LEN`) | `fhss_index`, `nonce`, `rate_index`, `uid_hash: [u8; 3]` | UID-seeded `CRC-14` + `uid_hash3` (`crc16_ccitt(uid)` + `crc8_dvb_s2(uid)`) |
| `OtaPacket::MspData(MspChunk)` | `8` (`OTA_MSP_DATA_LEN`) | `hdr = (is_last << 7) \| (valid_len << 4) \| package_index`, `data[5]` | UID-seeded `CRC-14` + trailing DVB-S2 `CRC-8` (`0xD5`) on `MspReassembler` (`<= 60` B) |
| `OtaPacket::Telemetry(TelemetryStats)` | `11` (`OTA_TELEMETRY_LEN`) | `uplink_rssi/lq/snr`, `downlink_rssi/lq/snr`, `tx_power_mw` LE | UID-seeded `CRC-14` + inner DVB-S2 `CRC-8` (`0xD5`) over `buf[1..9]` in `buf[9]` |

`MspReassembler` accumulates up to `MSP_MAX_PAYLOAD = 60` bytes plus 1 trailing `CRC-8` byte, rejecting out-of-sequence `package_index` with `Err(ElrsError::InvalidState)`. Under `tx-lab` or `test`, `MspChunkEncoder::split(payload, out_chunks)` appends `crc8_dvb_s2(payload)` and chunks up to `16` packets of 5 bytes.

### Payload structs and bitfield layouts (`ota.rs`)

| Struct / Enum | Fields & types | Bit-packing / validation details |
| --- | --- | --- |
| `RcData` | `channels: [u16; 4]`, `switch_bits: u8`, `high_res: bool` | `channels[0..4]` packed LSB-first across 40 bits (`0..=1023`) or 44 bits (`0..=2047`); `high_res` sets frame length `8` vs `9` B |
| `SyncData` | `fhss_index: u8`, `nonce: u8`, `rate_index: u8`, `uid_hash: [u8; 3]` | `uid_hash` verified against local `uid_hash3(&uid)` (`crc16_ccitt` + `crc8_dvb_s2`) before sync lock |
| `MspChunk` | `package_index: u8`, `is_last: bool`, `valid_len: u8`, `data: [u8; 5]` | `hdr = (is_last << 7) \| ((valid_len & 0x07) << 4) \| (package_index & 0x0f)`; rejects `valid_len > 5` |
| `TelemetryStats` | `uplink_rssi: i8`, `uplink_lq: u8`, `uplink_snr: i8`, `downlink_rssi: i8`, `downlink_lq: u8`, `downlink_snr: i8`, `tx_power_mw: u16` | Protected by both outer `CRC-14` and inner DVB-S2 `CRC-8` in `buf[9]` |
| `LinkState` | `Disconnected`, `Tentative`, `Connected` | `Sync` moves `Disconnected -> Tentative -> Connected`; `advance_slot` demotes at `4` and `12` missed slots |
| `LinkEvent` | `SyncAcquired { fhss_index, nonce, rate_index }`, `RcUpdated(RcData)`, `MspChunk { package_index, completed_len }`, `TelemetryUpdated(TelemetryStats)` | Returned by `ElrsLink::process_ota_frame` inside `Option<LinkEvent>` (returns `Ok(None)` when frame is accepted without an emitted event) |

### CRC functions and UID key derivation

| Function | Polynomial / Init | Purpose |
| --- | --- | --- |
| `crc14_with_init(data, init)` | `CRC14_POLY = 0x2E57` | Masks final remainder to 14 bits (`& 0x3FFF`) |
| `crc14(data)` | `CRC14_POLY`, `init = 0` | Standard unseeded 14-bit CRC |
| `uid_crc_init(uid)` | `crc14_with_init(uid, 0x1A5B)` | Derives private 14-bit binding seed from 6-byte UID |
| `uid_hash3(uid)` | `crc16_ccitt(uid)` BE + `crc8_dvb_s2(uid)` | Produces 3-byte sync verification fingerprint |
| `crc8_dvb_s2(data)` | `0xD5`, `init = 0` | Explicit LoRa header, telemetry inner check, and MSP trailing checksum |
| `crc16_ccitt(data)` | `0x1021`, `init = 0xFFFF` | Optional LoRa payload CRC and mandatory FLRC packet CRC |

### `ElrsLink` state machine and API

`ElrsLink<const MAX_CH: usize = FHSS_MAX_CHANNELS>` combines `FhssTable`, `uid_crc`, `uid_hash`, `MspReassembler`, and a 32-bit `lq_window` across `LinkState::{Disconnected, Tentative, Connected}`:

| Method | Signature | Behaviour |
| --- | --- | --- |
| `new_rx` | `(uid: [u8; 6], band: BandId, num_channels: u16, rate_index: u8) -> ElrsResult<Self>` | Initialises FHSS table and starts in `Disconnected` |
| `check_esp32s3_tuning` | `(&self) -> ElrsResult<()>` | Delegates to `self.band.check_esp32s3_tuning()` |
| `link_quality` | `(&self) -> u8` | Computes `(self.lq_window.count_ones() * 100) / 32` (`0..=100%`) |
| `process_ota_frame` | `(&mut self, frame: &[u8], rssi_dbm: i8, snr_db: i8) -> ElrsResult<LinkEvent>` | Rejects non-`Sync` while `Disconnected`; transitions `Disconnected -> Tentative -> Connected` |
| `advance_slot` | `(&mut self, received_this_slot: bool) -> u16` | Demotes `Connected -> Tentative` at `4` misses and `Tentative -> Disconnected` at `12` misses |
| `ingest_lora_iq` | `(&mut self, iq, cfg, ws) -> ElrsResult<(LoraRxResult, LinkEvent)>` | Chains `LoraDemodulator::demodulate` into `process_ota_frame` |
| `ingest_flrc_iq` | `(&mut self, iq, cfg, ws) -> ElrsResult<(FlrcRxResult, LinkEvent)>` | Chains `FlrcDemodulator::demodulate` into `process_ota_frame` |
| `build_tx_frame` / `build_sync_frame` | `tx-lab` / `test` gated, requires `&TxPermitToken` | Encodes `OtaPacket` or current `SyncData` |
| `modulate_lora_frame` / `modulate_flrc_frame` | `tx-lab` / `test` gated, requires `&TxPermitToken` | Encodes + modulates an OTA packet into IQ |

### Host `tx-lab` loopback example

```rust title="LoRa DAC10 TX/RX link loopback under feature = tx-lab"
use openmac_elrs::{
    BandId, CodingRate, ElrsLink, LinkEvent, LoraConfig, LoraModulator, LoraWorkspace2G4,
    OtaPacket, SyncData, TxPermitToken, uid_hash3,
};

let permit = TxPermitToken::acquire_lab_only();
let uid = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66];
let mut link = ElrsLink::<80>::new_rx(uid, BandId::Band2G4, 80, 0)?;

let mut cfg = LoraConfig::new_2g4(812_500, 6, CodingRate::Cr4_7)?;
cfg.invert_q = true; // Simulate ESP32-S3 DUMP_CONFIG_IQ spectral polarity
let mut ws = LoraWorkspace2G4::new();

let sync = OtaPacket::Sync(SyncData {
    fhss_index: 0,
    nonce: 1,
    rate_index: 0,
    uid_hash: uid_hash3(&uid),
});
let mut frame = [0u8; 16];
let frame_len = link.build_tx_frame(&permit, &sync, &mut frame)?;

let mut iq = [openmac_elrs::Iq16::default(); 2048];
let n = LoraModulator::modulate_scaled(&permit, &frame[..frame_len], &cfg, 511, &mut ws, &mut iq)?;
let (rx_meta, ev) = link.ingest_lora_iq(&iq[..n], &cfg, &mut ws)?;
assert!(rx_meta.crc_ok);
assert!(matches!(ev, LinkEvent::SyncAcquired { .. }));
```

## Device integration (`elrs` CLI)

In `rust/openmac-app/src/radio_cli.rs`, `cli_handle_elrs` exposes `elrs status`, `elrs bands`, and `elrs scan <mhz> [ms]`. Sub-GHz inputs (`433..=435`, `863..=870`, `902..=928` MHz) fail `BandProfile::check_esp32s3_tuning()` before spawning a task and print `elrs scan: UNSUPPORTED <mhz> MHz (... sub-GHz is host-IQ only; outside ESP32-S3 2.0..=2.8 GHz RFPLL)`.

On `2400..=2483 MHz`, `run_elrs_scan` runs on Core 1 (`ms` clamped `1..=40`, default `20`):

```text title="2.4 GHz ELRS scan capture and demodulation flow"
openmac_sdr_set_freq(mhz)
  -> openmac_sdr_pingpong_capture_1p92m(pp, max_pp, ms)   // Q already negated
  -> linear resample 1.92 MS/s -> 1.625 MS/s
  -> LoraDemodulator::demodulate(..., BW=812_500, SF=6, Cr4_7, invert_q=false)
  -> capture_raw_16m_iq(DUMP_BURST_MAX_WORDS)             // negates Q once
  -> linear resample 16.0 MS/s -> 5.2 MS/s
  -> FlrcDemodulator::demodulate(..., 1_300_000, Cr1_2, invert_q=false)
```

Both `LoraWorkspace2G4` and `FlrcWorkspace` sit in Octal PSRAM alongside the `pp` and resampled `Iq16` slices, and are freed before printing the summary line with `rms`, `peak`, `lora`, `flrc`, `overruns`, `dt`, and `hwm`.

The `elrs` CLI supports three operational sub-commands implemented in `cli_handle_elrs`:

- `elrs status`: Prints `rx_only` / `tx_lab` compile flag status, currently active RF band capability, and `S_LAST_TASK_HWM` high-water mark.
- `elrs bands`: Prints all four `BandProfile` entries (`2.4 GHz`, `915 MHz`, `868 MHz`, `433 MHz`), flagging sub-GHz entries as host-I/Q only.
- `elrs scan <mhz> [ms]`: Validates `mhz` against `BandProfile::check_esp32s3_tuning()`, dispatches `run_elrs_scan` onto Core 1 for `1..=40` ms, and frees `pp`, `resampled`, `burst_raw`, `LoraWorkspace2G4`, and `FlrcWorkspace` before exit.

### `elrs_loopback.rs` verification matrix

Integration suite `rust/openmac-elrs/tests/elrs_loopback.rs` exercises both default RX-only builds and `--features tx-lab` loopbacks across synthetic channel impairments:

- **Default RX-only tests**: Confirm `BAND_915`, `BAND_868`, and `BAND_433` reject ESP32-S3 tuning (`HardwareBandUnsupported`), verify `LoraConfig::validate()` rejects `SF11` and `SF12` (`UnsupportedConfig`), verify `FhssTable` slot 0 centre pinning and permutation bounds, validate `CRC-14` / `CRC-8` / `uid_hash3` rejection paths, confirm pure AWGN triggers `SyncNotFound`, and verify `ElrsLink` drops `RcData` while `Disconnected`.
- **`tx-lab` LoRa loopback tests**: Modulate and demodulate `SF5..=SF8` `BAND_2G4` (`812.5` kHz) plus `915` / `868` / `433` MHz sub-GHz frames across `±11.2` kHz CFO, `2..=10` dB SNR, fractional sample delays, `invert_q = true`, and DAC10 `amplitude = 511` bounds.
- **`tx-lab` FLRC and FSM tests**: Verify `1.3` Mbit/s (`Cr1_2`, `Cr3_4`) and `650` kbit/s (`Cr1_2`, `Cr3_4`) waveforms under CFO and AWGN, test `FlrcConfig::validate()` rejecting `preamble_bytes > 16` and unsupported rates, confirm `LoraModulator::modulate_scaled` rejects `amplitude <= 0`, and drive full `ElrsLink` cycles across `Sync`, `RcData` (10-bit and 11-bit), `TelemetryStats`, multi-chunk `MspReassembler`, and `4`/`12`-slot loss demotion.

:::see-also
- [[guides/multi-protocol-radio|Multi-protocol radio scanning]]
- [[multi-protocol/overview|Multi-protocol radio architecture]]
- [[multi-protocol/rc-protocols|Proprietary RC protocols (openmac-rc)]]
- [[reference/cli-commands|CLI commands]]
:::
