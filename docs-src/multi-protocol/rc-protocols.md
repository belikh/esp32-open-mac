---
title: Proprietary RC protocols (openmac-rc)
summary: Fixed-point CORDIC GFSK and PN64 DSSS DSP plus clean-room codecs for DSMX, Futaba FASST, Flysky AFHDS-2A, and FrSky ACCST D16.
section: multi-protocol
order: 30
icon: sliders
audience: developers
status: stable
---

`openmac-rc` (`rust/openmac-rc`) implements four 2.4 GHz radio-control links inside a single `#![cfg_attr(not(test), no_std)]` crate: Flysky AFHDS-2A, FrSky ACCST D16, Futaba FASST, and DSMX. All four protocols sit natively inside the ESP32-S3 [[term:RFPLL]] tuning window (`2400..=2483 MHz`, `<= 16 MS/s` I/Q), share pure-integer fixed-point DSP kernels, and compile as receive-only unless `feature = "tx-lab"` (or `cfg(test)`) is enabled with a `TxPermitToken`.

## Shared integer DSP and safety model (`dsp.rs`)

Unlike `openmac-elrs`, `openmac-ism24`, and `openmac-ntn`, `openmac-rc`'s entire signal-processing pipeline uses integer and fixed-point arithmetic (`Q8`, `Q15`, `Q24`, and `Q32`). Avoiding floating-point operations inside sample-by-sample sync search keeps Core 1 demodulation deterministic on ESP32-S3 across `1.92 MS/s`, `4 MS/s`, and `16 MS/s` captures.

### Band validation, `RcError`, and `RcChannels`

`ISM_24_BAND` (`BandInfo`) defines `min_freq_mhz = 2400`, `max_freq_mhz = 2483`, `max_iq_rate_hz = 16_000_000`, and `esp32s3_supported = true`. Helper methods `contains_mhz(freq_mhz)` and `supports_rate_hz(rate_hz)` validate inputs before scanning.

| `RcError` variant | Trigger condition |
| --- | --- |
| `InvalidConfig` | Zero sample/bit/chip/deviation rate, `deviation_hz >= sample_rate_hz / 2`, `bt_x10 == 0`, or `amplitude <= 0` |
| `InvalidFrequency` | Centre frequency outside `2400..=2483 MHz` |
| `InvalidRate` | Sample rate is zero, exceeds `16_000_000 Hz`, or yields `< 2` samples per bit/chip |
| `BufferTooShort` | Output IQ slice shorter than modulated frame samples |
| `SyncNotFound` | Receiver scanned IQ slice without matching a CRC-verified frame |
| `CrcMismatch` | `CRC-16/CCITT` (or seeded DSMX `CRC-16`) check failed |
| `InvalidLength` | FASST payload length is neither `16` nor `13` bytes, or FrSky `raw[0] != 29` |
| `InvalidFrame` | Invalid type tag, AFHDS-2A channel out of `950..=2050 us`, bind marker mismatch, or non-zero FASST pad bits |
| `TxNotPermitted` | `TxPermitToken::issue_lab_permit` called with any safety boolean set to `false` |
| `UnsupportedChannel` | Reserved for out-of-range channel indexing |

`RcChannels` stores `MAX_RC_CHANNELS = 16` proportional channels normalised to 11-bit `0..=2047` (`RC_CHANNEL_MAX = 2047`, default mid-stick `1024`), `valid_count: u8`, `failsafe: bool`, `frame_lost: bool`, and `digital: u8` (`DG1` = bit 0, `DG2` = bit 1 for FASST Multi):

| `RcChannels` method | Signature / formula | Behaviour |
| --- | --- | --- |
| `new()` | `const fn new() -> Self` | Initialises all 16 channels to `1024`, `valid_count = 0` |
| `from_slice(src, failsafe)` | `(&[u16], bool) -> Self` | Copies up to 16 values clamped to `2047` |
| `set(index, value)` / `get(index)` | `(&mut self, usize, u16)` / `(&self, usize) -> u16` | Clamps to `2047`; out-of-range `get` returns `1024` |
| `us_to_norm(us)` | `((clamped - 1000) * 2047 + 500) / 1000` | Clamps `1000..=2000 us` to `0..=2047` |
| `norm_to_us(norm)` | `1000 + (clamped * 1000 + 1023) / 2047` | Clamps `0..=2047` to `1000..=2000 us` |
| `from_10bit(val)` / `to_10bit(norm)` | Rounding scale between `1023` and `2047` | Preserves `0` and full scale across 10-bit links |

Multi-packet protocols map split subframes into `RcChannels` deterministically:

- **FrSky ACCST D16**: `half = 0` updates `CH0..=CH7` and `half = 1` updates `CH8..=CH15`. Each 12-bit channel value (`0..=4095`) shifts right by `1` into `0..=2047` (`RcChannels`), and `both_halves_received()` turns `true` once both `half` flags arrive.
- **Futaba FASST Multi (`Multi8Ch`)**: `half = 0` sets `CH0..=CH3` and `half = 1` sets `CH4..=CH7` directly at `11`-bit precision (`0..=2047`). `dg1` and `dg2` write bits `0` and `1` of `channels.digital`, and `multi_complete()` checks `(half_mask & 0x03) == 0x03`.
- **DSMX (`Bit10` / `Bit11`)**: Seven channel slots per packet carry tagged indices across `phase = 0` (`CH0..=CH6`) and `phase = 1` (`CH7..=CH11`). `Bit10` discards `0xFFFF` idle slots and scales via `from_10bit`; `Bit11` discards `ch == 0x0F` idle slots and stores `0..=2047` directly.

### `TxPermitToken` lab gating

Under `#[cfg(any(test, feature = "tx-lab"))]`, `TxPermitToken::issue_lab_permit(explicit_tx_enabled, shielded_lab_confirmed, band_authorised, freq_mhz)` enforces all three boolean flags (`Err(RcError::TxNotPermitted)` if any is `false`) and checks `ISM_24_BAND.contains_mhz(freq_mhz)` (`Err(RcError::InvalidFrequency)` otherwise). Every TX encoder and IQ modulator calls `permit.validate_ism_24()?` before writing output bytes or samples.

### Fixed-point CORDIC maths and `IqView`

`IqSample { i: i16, q: i16 }` provides `new`, `zero`, `conj` (`q.saturating_neg()`), and `power_u64` (`i^2 + q^2` in `i64`). `IqView<'a>` wraps an `&[IqSample]` slice with integer boxcar decimation (`factor >= 1`) and `invert_q` conjugation (`decimate_iq` materialises a decimated copy into `&mut [IqSample]`).

| Integer helper | Signature / Q format | Mathematical behaviour |
| --- | --- | --- |
| `atan2_q15(y: i32, x: i32) -> i32` | 14-step CORDIC, `Q15` | Maps `[-pi, pi)` to `[-32768, 32767]`; pre-shifts operands (`>> 5` / `<< shift`) to prevent `1.647x` vector overflow |
| `sin_cos_q15(phase: u16) -> (i16, i16)` | 14-step CORDIC, `Q15` | Maps `[0, 65536)` to `[0, 2*pi)` starting from `CORDIC_INV_GAIN_Q15 = 19898` (`0.607253 * 32768`) |
| `isqrt_u64(n: u64) -> u32` | `const fn` binary shift | Exact floor square root without floating point |
| `ratio_to_db_x10(num, den) -> i16` | `Q8` mantissa LUT (`7706`) | Computes `10 * log10(num / den)` in tenths of a dB, clamped `[-1000, 1000]` |
| `power_to_dbfs_x10(mean_power) -> i16` | Relative to `32767^2` | Converts mean integer sample power into `-100.0..=0.0` dBFS (`0.1` dB steps) |
| `crc16_ccitt_seeded(data, seed) -> u16` | Poly `0x1021`, configurable `seed` | Shared CRC engine across AFHDS-2A (`0xFFFF`), FrSky, FASST, and DSMX (`dsmx_crc_seed`) |
| `gaussian_weight_q24(t_q8, bt_x10) -> i32` | `Q24` `erf` difference | Evaluates `0.5 * (erf(alpha * (t + 0.5)) - erf(alpha * (t - 0.5)))` using `exp_neg_q24` and `erf_q24` |

### `GfskConfig`, packet metadata, and `DsssFrameMeta`

`GfskConfig { sample_rate_hz, bit_rate_bps, deviation_hz, invert_q }` validates non-zero rates, `sample_rate_hz >= bit_rate_bps * 2`, and `deviation_hz < sample_rate_hz / 2`. Helper methods compute `sps_q8`, `expected_dphi = (deviation_hz << 16) / sample_rate_hz`, and `decimated(factor)`. Successful demodulation reports structured metadata through `GfskPacketMeta` or `DsssFrameMeta`:

| Metadata field | `GfskPacketMeta` | `DsssFrameMeta` | Meaning |
| --- | --- | --- | --- |
| Start position | `payload_start_idx: usize` | `payload_start_chip: usize` | Sample or chip index immediately following sync lock |
| Raw phase offset | `cfo_dphi: i32` | `cfo_dphi: i32` | Discriminator DC phase error per sample (`Q16` turns) |
| Frequency offset | `cfo_hz: i32` | `cfo_hz: i32` | Estimated CFO converted to Hz |
| Signal level | `rssi_dbfs_x10: i16` | `rssi_dbfs_x10: i16` | Mean burst power in `0.1` dBFS |
| Link margin | `snr_db_x10: i16` | `snr_db_x10: i16` | Sync eye or correlation SNR in `0.1` dB |
| Sync metric | `sync_bit_errors: u8` | `sync_corr: i16` | Bit Hamming errors matched (`<= max_sync_errors`) or chip correlation (`-64..=64`) |

### Rolling-cache GFSK demodulator and `Q24` modulator

`GfskConfig { sample_rate_hz, bit_rate_bps, deviation_hz, invert_q }` validates non-zero rates, `sample_rate_hz >= bit_rate_bps * 2`, and `deviation_hz < sample_rate_hz / 2`. Helper methods compute `sps_q8`, `expected_dphi = (deviation_hz << 16) / sample_rate_hz`, and `decimated(factor)`.

`GfskDemod::new` sets discriminator smoothing half-window `half_win = (sps / 4).min(8)`. `GfskDemod::find_and_read` scans `phase_count = sps_int.clamp(2, 4)` sub-symbol phases using two 32-entry circular stack caches (`p_ring: [u32; 32]` and `d_ring: [i32; 32]`, `256` bytes total):

1. **Silence gating**: Windows whose rolling `I^2 + Q^2` sum falls below `MIN_SYNC_SAMPLE_POWER * est_bits` (`16 * sync_bits`) skip `atan2_q15` discriminator evaluation.
2. **Rough DC and sync match**: Over `d_ring`, `rough_dc` blends `(3 * midpoint + mean) / 4` to tolerate skewed sync words. Candidates within `max_sync_errors` Hamming distance refine `refined_dc` from the known expected sync-word bit polarities (`+` bits vs `-` bits).
3. **Fine eye alignment**: An 8-step fractional search (`sps_q8 / 8`, range `-4..=+4`) centres `best_pos_q8` on maximum sync eye opening.
4. **Preamble CFO blend**: `find_and_read` recomputes `centred_sync_dc` at `best_pos_q8` and averages it with the preceding 8 alternating preamble bits (skipping `k = 1` adjacent to sync to avoid edge ISI) when preamble swing meets `expected_dphi`.
5. **Gardner TED payload read (`read_bytes_from`)**: Extracts MSB- or LSB-first bytes while applying a clamped timing nudge (`-32..=+32` Q8, `<= 1/8` sample per bit) from midpoint slope `(y - prev_y) * y_mid`. When `accept(out_buf)` confirms CRC-16 and framing, `find_and_read` returns `GfskPacketMeta { payload_start_idx, cfo_dphi, cfo_hz, rssi_dbfs_x10, snr_db_x10, sync_bit_errors }`.

In `tx-lab` or `test`, `gfsk_modulate_bytes(bytes, cfg, amplitude, bt_x10, msb_first, permit, out)` shapes symbols `{-2..=+2}` strictly in integers using `exp_neg_q24` (`LN2_Q16 = 45426`, degree-6 Taylor), `erf_q24` (Abramowitz & Stegun 7.1.26 in Q24), and `gaussian_weight_q24` (`alpha_q12 = bt_x10 * 2186`), integrating continuous `phase_q32` into `sin_cos_q15`.

| Integer GFSK/DSSS TX primitive | Scale / constant | Role in `tx-lab` waveform synthesis |
| --- | --- | --- |
| `exp_neg_q24` | `LN2_Q16 = 45426` | 6-term integer exponential for Gaussian error-function tails |
| `erf_q24` | `Q24` (`1.0 == 16_777_216`) | Exact cumulative Gaussian integral without `f32` dependencies |
| `gaussian_weight_q24` | `alpha_q12 = bt_x10 * 2186` | Evaluates symmetric pulse filter tap weights across bit spans |
| `chip_phase_q32` | `((chip_rate_hz as u64) << 30) / sample_rate_hz` | Exact `pi/2` per-chip MSK phase step preventing drift at `sps = 2, 4, 8` |

### Clean-room Walsh-32 PN64 DSSS engine

DSMX uses non-coherent `1 Mchip/s` half-sine O-QPSK / MSK (`±chip_rate / 4` Hz = `±pi/2` phase per chip). Because `openmac-rc` avoids copying proprietary CYRF6936 tables, `dsp.rs` builds clean-room orthogonal 64-chip byte codes via `clean_room_walsh32_pn` and `pn64_encode_byte`:

- Each 4-bit nibble picks one of 8 orthogonal Sylvester-Hadamard Walsh-32 rows (`row * 4` in `{0, 4, 8, 12, 16, 20, 24, 28}`) via bits `0..3` and sets antipodal polarity via bit `3`.
- The low nibble XORs with `CLEAN_ROOM_PN_MASK_LO = 0x9D3A_6E51`, and the high nibble XORs with `CLEAN_ROOM_PN_MASK_HI = 0x4B72_C8E6`. This yields `16`-chip minimum distance across orthogonal rows and `32`-chip antipodal distance per nibble, recovering from up to 3 chip flips per nibble (6 chips per byte).

`DsssDemod::find_and_despread(view, sync_pn, min_sync_corr, out_bytes, accept)` searches `phase_count` sub-chip phases for `sync_pn`, refines CFO DC offset from sync-chip polarities, centres chip timing via soft correlation, and despreads each 64-chip block via `pn64_decode_byte_soft`, returning `DsssFrameMeta { payload_start_chip, cfo_dphi, cfo_hz, sync_corr, rssi_dbfs_x10, snr_db_x10 }`.

| Fixed-point demod parameter | `GfskDemod` constant / rule | `DsssDemod` constant / rule |
| --- | --- | --- |
| Silence power gate | `MIN_SYNC_SAMPLE_POWER * 16 * sync_bits` | Skips despreading below minimum chip energy floor |
| Stack cache memory | `p_ring: [u32; 32]`, `d_ring: [i32; 32]` (`256` B) | Single-pass 64-chip correlation per candidate offset |
| Fine timing alignment | `8`-step fractional search (`sps_q8 / 8`, `-4..=+4`) | Sub-chip correlation peak over `phase_count` offsets |
| Frequency drift lock | Blends sync DC with 8 preamble bits (skipping `k = 1`) | Estimates DC phase bias directly across `DSMX_SYNC_PN64` chips |
| Payload loop tracking | Gardner TED clamped to `[-32, +32]` Q8 (`<= 1/8` sample/bit) | Fixed-stride chip correlation against Walsh-32 PN64 pair |

Under `tx-lab` or `test`, `dsss_modulate_pn64_words` drives a Q32 phase accumulator with `chip_phase_q32 = ((chip_rate_hz as u64) << 30) / sample_rate_hz as u64`. Using the exact `2^30` (`pi/2`) chip step eliminates Riemann integration phase drift and spectral sidelobe bloat at low oversampling ratios (`sps = 2, 4, 8`).

## Protocol comparison

| Protocol | Module | Modulation / rate | Deviation / chip rate | Sync word | Payload / wire size | Hop channels | Integrity check |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Flysky AFHDS-2A | `afhds2a.rs` | GFSK `500 kbps` | `±250 kHz` | `0x710F_5594` (32-bit) | `38` B + `2` B CRC (`40` B) | `16` (`2405..=2475`) | `CRC-16/CCITT` (`0xFFFF`) |
| FrSky ACCST D16 | `frsky.rs` | GFSK `200`/`300`/`400 kbps` | `±100`/`±150`/`±200 kHz` (`h = 1.0`) | `0xA3C5_963A` (32-bit) | `30` B whitened | `47` (`2403..=2479`) | 9-bit LFSR + `CRC-16/CCITT` |
| Futaba FASST | `fasst.rs` | GFSK `100 kbps` | `±150 kHz` | `0xD3914B` (24-bit) | `124` bits (`16` B) 7ch; `100` bits (`13` B) Multi | `28` (7ch) / `36` (Multi) | `CRC-16/CCITT` over padded bits |
| DSMX | `dsmx.rs` | O-QPSK/MSK DSSS `1 Mchip/s` | `±250 kHz` (`±pi/2`/chip) | `0xD4B2_6E91_3C7A_58F0` (64-chip) | `16` B + `2` B CRC (`18` B, `1152` chips) | `23` (`2403..=2479`) | Seeded `CRC-16` (`dsmx_crc_seed`) |

### Deterministic FHSS hop-table derivation

Each protocol builds its receiver frequency-hopping sequence cleanly from transmitter bind IDs without lookup tables borrowed from vendor blobs:

| Protocol | Hop generator signature | Channel count & grid | Seed / permutation rule |
| --- | --- | --- | --- |
| AFHDS-2A | `generate_hop_table(tx_id: u32)` | `16` ch (`2405..=2475` MHz, `2` MHz grid) | `xorshift32` PRNG seeded with `tx_id ^ 0xA2F5_19C3` |
| FrSky D16 | `generate_hop_table(tx_id: u16, hop_offset: u8)` | `47` ch (`3..=79`, `2403..=2479` MHz) | Affine prime-stride `step = (tx_id % 41) + 5`, `start = ((tx_id >> 8) + hop_offset) % 47` |
| FASST 7ch | `generate_hop_table_7ch(tx_id: u32)` | `28` ch (`2403..=2475` MHz, `2` MHz grid) | Salted shuffle (`0x7C10_28B5`) over `36` candidate frequencies |
| FASST Multi | `generate_hop_table_multi(tx_id: u32)` | `36` ch (`2403..=2475` MHz, `2` MHz grid) | Salted permutation (`0x36A1_9E47`) over all `36` grid slots |
| DSMX | `generate_hop_table(mfg_id: [u8; 4])` | `23` ch (`3, 5, ..., 79`, `>= 2` MHz spacing) | Draws `23` unique channels from the `39` odd ISM channels |

## Flysky AFHDS-2A (`afhds2a.rs`)

AFHDS-2A runs at `AFHDS2A_BIT_RATE_BPS = 500_000` with `AFHDS2A_DEVIATION_HZ = 250_000`, `AFHDS2A_PREAMBLE = [0xAA, 0xAA, 0xAA]`, and 32-bit `AFHDS2A_SYNC_WORD = 0x710F_5594`. `generate_hop_table(tx_id)` shuffles 36 candidates on a 2 MHz grid (`2405..=2475 MHz`) with an xorshift32 PRNG seeded by `tx_id ^ 0xA2F5_19C3` and takes `AFHDS2A_HOP_CHANNELS = 16` unique channels.

### Wire format (`40` bytes) and `Afhds2aReceiver` API

Every wire frame holds `AFHDS2A_PACKET_LEN = 38` canonical bytes followed by 2 big-endian `CRC-16/CCITT` bytes (`AFHDS2A_WIRE_LEN = 40`):

| Offset | `Sticks` (`0x58`) / `Failsafe` (`0x57`) | `Bind` (`0xBB`) | `Telemetry` (`0xAA`) | `Settings` (`0x56`) |
| --- | --- | --- | --- | --- |
| `0` | Packet type (`0x58` or `0x57`) | `0xBB` | `0xAA` | `0x56` |
| `1..5` | `tx_id` (`u32` LE) | `tx_id` (`u32` LE) | `tx_id` (`u32` LE) | `tx_id` (`u32` LE) |
| `5..9` | `rx_id` (`u32` LE) | `rx_id` (`u32` LE) | `rx_id` (`u32` LE) | `rx_id` (`u32` LE) |
| `9..37` | `14 × u16` LE (`950..=2050` decoded, clamped `1000..=2000`) | `bind_phase` (`[9]`), `rx_num` (`[10]`), `hop_table[16]` (`[11..27]`, each `<= 83`) | `rssi` (`i8`), `snr_x2` (`i8`), `rx_voltage_mv` (`u16`), `current_ma` (`u16`), `temp_dc` (`i16`), `altitude_cm` (`i32`), `sensor_count` (`u8`) | `failsafe_hold_ms` (`u16`), `servo_freq_hz` (`u16`), `output_mode` (`u8`), `failsafe_mask` (`u16`) |
| `37` | `(failsafe as u8) \| ((seq & 0x7f) << 1)` | `0` | `0` | `0` |
| `38..40` | Big-endian `CRC-16/CCITT` over `0..38` | Big-endian `CRC-16/CCITT` | Big-endian `CRC-16/CCITT` | Big-endian `CRC-16/CCITT` |

`Afhds2aReceiver` exposes `new()`, `bound(tx_id, rx_id)`, `tx_id()`, `rx_id()`, `hop_table()`, `advance_channel()`, `apply_packet(pkt)`, and `process_iq(samples, sample_rate_hz, invert_q) -> Result<Afhds2aRxReport, RcError>`. `process_iq` auto-decimates `>= 8 MS/s` inputs down to `4 MS/s` (`decim = sample_rate_hz / 4_000_000`), matches `AFHDS2A_SYNC_WORD` with `max_sync_errors = 1`, and rejects frames whose `tx_id` differs when already bound. Under `tx-lab` or `test`, `encode_wire` and `modulate_wire_iq` generate IQ waveforms with `bt_x10 = 5`.

| Type | Variants / Key fields | Role |
| --- | --- | --- |
| `Afhds2aPacket` | `Sticks { tx_id, rx_id, channels, failsafe, seq }`, `Bind { tx_id, rx_id, bind_phase, rx_num, hop_table }`, `Telemetry { tx_id, rx_id, rssi, snr_x2, rx_voltage_mv, current_ma, temp_dc, altitude_cm, sensor_count }`, `Settings { ... }` | Typed representation of all four `40`-byte frame payloads |
| `Afhds2aRxReport` | `packet: Afhds2aPacket`, `channels: RcChannels`, `meta: GfskPacketMeta` | Returned by `Afhds2aReceiver::process_iq` on CRC-16 pass |
| `AFHDS2A_CRC_OFFSET` | `38` (`usize`) | Byte offset where big-endian `CRC-16/CCITT` begins (`wire[38..40]`) |

## FrSky ACCST D16 (`frsky.rs`)

FrSky ACCST D16 supports three rates via `FrskyRate` (`Rate200k`, `Rate300k`, `Rate400k`, each with `deviation_hz() = bit_rate_bps() / 2`, modulation index `h = 1.0`) across `FRSKY_HOP_CHANNELS = 47` channels. `generate_hop_table(tx_id, hop_offset)` computes a prime-stride affine permutation modulo `47` (`step = (tx_id % 41) + 5`, `start = ((tx_id >> 8) + hop_offset) % 47`) mapped across `3..=79` (`2403..=2479 MHz`).

### Whitened 30-byte frame layout and `FrskyD16Receiver` API

Every `FRSKY_FRAME_LEN = 30` wire frame is whitened in place via `whiten_in_place` using a self-inverse 9-bit LFSR (`x^9 + x^5 + 1`, seed `0x01FF`, feedback `((lfsr >> 8) ^ (lfsr >> 4)) & 1`). After de-whitening, `decode_wire` validates `raw[0] == 29` (`RcError::InvalidLength`) and checks big-endian `CRC-16/CCITT` over `raw[..28]` against `raw[28..30]`:

| Offset | `Channels` (`kind = 0 \| 2`) | `Bind` (`kind = 1`) | `TelemetryDownlink` (`kind = 3`) |
| --- | --- | --- | --- |
| `0` | `29` (`FRSKY_FRAME_LEN - 1`) | `29` | `29` |
| `1..3` | `tx_id` (`u16` LE) | `tx_id` (`u16` LE) | `tx_id` (`u16` LE) |
| `3` | `rx_num` (`u8`) | `rx_num` (`u8`) | `rx_num` (`u8`) |
| `4` | `kind[1:0] \| (half << 2) \| (failsafe << 3) \| (seq[3:0] << 4)` | `0x01` | `0x03` |
| `5` | `hop_offset` (`u8`) | `hop_offset` (`u8`) | `hop_offset` (`u8`) |
| `6..18` | `8 × 12`-bit channels (`12` B via `pack_8x12bit`) | `[6]=region_flags`, `[7]=0xD1`, `[8]=0x6B`, `[9]=!hop_offset` | `0` |
| `18..28` | Optional `FrskyTelemetryDownlink` (`10` B) | `0` | `FrskyTelemetryDownlink` (`rssi`, `rx_bt_mv`, `a2_mv`, `sport_prim`, `sport_data_id`, `sport_value`) |
| `28..30` | Big-endian `CRC-16/CCITT` over `0..28` | Big-endian `CRC-16/CCITT` | Big-endian `CRC-16/CCITT` |

`FrskyD16Receiver` assembles `FRSKY_CHANNEL_COUNT = 16` 12-bit channels across `half = 0` (`CH0..7`) and `half = 1` (`CH8..15`), storing raw 12-bit values in `channels_12bit: [u16; 16]` and right-shifting by 1 into `last_channels: RcChannels`. Public methods include `new(rate)`, `bound(rate, tx_id, hop_offset, rx_num)`, `tx_id()`, `hop_table()`, `advance_channel()`, `both_halves_received()`, `apply_frame(frame)`, and `process_iq(samples, sample_rate_hz, invert_q) -> Result<FrskyRxReport, RcError>`. `process_iq` auto-decimates `>= 8 MS/s` inputs to `4 MS/s` and matches `FRSKY_SYNC_WORD = 0xA3C5_963A` (`max_sync_errors = 1`). Under `tx-lab` or `test`, `encode_wire` and `modulate_wire_iq` generate IQ bursts (`FRSKY_PREAMBLE = [0xAA; 3]`, `bt_x10 = 5`).

| Type | Variants / Key fields | Role |
| --- | --- | --- |
| `FrskyRate` | `Rate200k` (`200_000` bps), `Rate300k` (`300_000` bps), `Rate400k` (`400_000` bps) | Selects `bit_rate_bps()` and `deviation_hz() = bit_rate_bps() / 2` |
| `FrskyTelemetryDownlink` | `rssi`, `rx_bt_mv`, `a2_mv`, `sport_prim`, `sport_data_id`, `sport_value` | Parsed SmartPort and receiver battery/ADC telemetry (`bytes[18..28]`) |
| `FrskyD16Frame` | `Channels { tx_id, rx_num, hop_offset, half, failsafe, seq, channels_12bit, telemetry_hint }`, `Bind { tx_id, rx_num, hop_offset, region_flags }`, `TelemetryDownlink { tx_id, rx_num, hop_offset, telemetry }` | Typed representation of de-whitened 30-byte frames |
| `FrskyRxReport` | `frame: FrskyD16Frame`, `cfo_hz: i32`, `rssi_dbfs_x10: i16`, `snr_db_x10: i16`, `channels: RcChannels` | Returned by `FrskyD16Receiver::process_iq` |

## Futaba FASST (`fasst.rs`)

Futaba FASST runs at `FASST_BIT_RATE_BPS = 100_000` with `FASST_DEVIATION_HZ = 150_000`, `FASST_PREAMBLE = [0x55, 0x55, 0x55]`, and 24-bit `FASST_SYNC_WORD = 0xD3914B`. `generate_hop_table_7ch(tx_id)` (`FASST_HOP_7CH = 28`, salt `0x7C10_28B5`) and `generate_hop_table_multi(tx_id)` (`FASST_HOP_MULTI = 36`, salt `0x36A1_9E47`) pick unique channels on a 2 MHz grid (`2403..=2475 MHz`).

### Packed bit layouts (`SevenCh` 124-bit and `Multi8Ch` 100-bit)

Both modes pack fields MSB-first and zero-pad the final nibble (validated on decode: `(buf[last] & 0x0F) == 0`):

| Bit range | `SevenCh` (`124` bits / `16` bytes) | `MultiHalf` (`100` bits / `13` bytes) |
| --- | --- | --- |
| `0..32` | `tx_id` (`u32`) | `tx_id` (`u32`) |
| `32..38` / `32..40` | Flags (`mode=0`, `failsafe`, `bind`, `seq[2:0]`) | Flags (`mode=1`, `half`, `failsafe`, `bind`, `dg1`, `dg2`, `seq[1:0]`) |
| `38..108` / `40..84` | `7 × 10`-bit channels (`RcChannels::from_10bit`) | `4 × 11`-bit channels (`half = 0`: `CH1..4`, `half = 1`: `CH5..8`) |
| `108..124` / `84..100` | `CRC-16/CCITT` over `buf[..14]` (`buf[13] &= 0xF0`) | `CRC-16/CCITT` over `buf[..11]` (`buf[10] &= 0xF0`) |
| Trailing bits | `4` zero pad bits (`buf[15] & 0x0F == 0`) | `4` zero pad bits (`buf[12] & 0x0F == 0`) |

`FasstReceiver` exposes `new(mode)`, `bound(mode, tx_id)`, `tx_id()`, `hop_table()`, `advance_channel()`, `multi_complete()` (`(half_mask & 0x03) == 0x03`), `apply_frame(frame)`, and `process_iq(samples, sample_rate_hz, invert_q) -> Result<FasstRxReport, RcError>`. Because FASST's air rate is `100 kbps`, `FasstReceiver::process_iq` decimates `>= 8 MS/s` captures to `2 MS/s` and `>= 4 MS/s` captures by `2` so `sps` remains in `10..=20`. In `SevenCh` mode, `try_7ch` also probes the first `13` bytes against `decode_multi_half_bytes` so an unbound scanner catches both frame formats. Under `tx-lab` or `test`, `encode_7ch_bytes`, `encode_multi_half_bytes`, and `modulate_frame_iq` construct and modulate both modes.

| Type | Variants / Key fields | Role |
| --- | --- | --- |
| `FasstMode` | `SevenCh`, `Multi8Ch` | Selects `124`-bit (7x10-bit) vs `100`-bit half-frame (8x11-bit) framing |
| `FasstFrame` | `SevenCh { tx_id, channels_10bit, failsafe, bind, seq }`, `MultiHalf { tx_id, half, channels_11bit, failsafe, bind, dg1, dg2, seq }` | Typed representation of decoded FASST bitstreams |
| `FasstRxReport` | `frame: FasstFrame`, `channels: RcChannels`, `meta: GfskPacketMeta` | Returned by `FasstReceiver::process_iq` with `DG1`/`DG2` mapped to `channels.digital` |

## DSMX (`dsmx.rs`)

DSMX spreads an `18`-byte frame (`DSMX_PAYLOAD_LEN = 16` + `2`-byte seeded `CRC-16/CCITT`) across `PN64` codes (`DSMX_PREAMBLE_PN64 = 0x5555_5555_5555_5555`, `DSMX_SYNC_PN64 = 0xD4B2_6E91_3C7A_58F0`, `DSMX_MIN_SYNC_CORR = 34`) at `DSMX_CHIP_RATE_HZ = 1_000_000`. `generate_hop_table(mfg_id)` draws `DSMX_HOP_CHANNELS = 23` unique channels from the 39 odd channels `3, 5, ..., 79` (`2403..=2479 MHz`, `>= 2 MHz` spacing).

### Seeded CRC, `mfg_tag`, and packet types

- `dsmx_crc_seed(mfg_id)` computes `(((mfg_id[0] ^ mfg_id[2]) << 8) | (mfg_id[1] ^ mfg_id[3])) ^ 0xA55A`.
- `dsmx_mfg_tag(mfg_id)` computes `mfg_id[2] ^ mfg_id[3]` and verifies `payload[1]` on bound channel and telemetry frames.
- `channel_to_mhz(channel)` returns `2400 + channel as u16`.

| Packet variant (`kind = payload[0] & 0x03`) | `CRC-16` seed | Payload layout (`bytes[0..16]`) |
| --- | --- | --- |
| `Channels` (`0`) | `dsmx_crc_seed(mfg_id)` | `[0]`: `res_11 << 2 \| phase << 3 \| failsafe << 4 \| seq[2:0] << 5`; `[1]`: `mfg_tag`; `[2..16]`: `7 × u16` BE slots (`Bit10`: `phase << 15 \| ch[4:0] << 10 \| v10`, unused `0xFFFF`; `Bit11`: `phase << 15 \| ch[3:0] << 11 \| v11`, unused `ch = 0x0F`) |
| `Bind` (`1`) | `DSMX_BIND_CRC_SEED` (`0x5A3C`) | `[0]`: `0x01 \| (res_11 << 2)`; `[1]`: `0xB1`; `[2..6]`: `mfg_id`; `[6]`: `num_channels`; `[7]`: `flags`; `[8..12]`: `!mfg_id[0..4]` |
| `Telemetry` (`2`) | `dsmx_crc_seed(mfg_id)` | `[0]`: `0x02`; `[1]`: `mfg_tag`; `[2]`: `sensor_id`; `[3..13]`: `fades_a`, `fades_b`, `frame_losses`, `holds`, `rx_voltage_mv` BE; `[13]`: `rssi_pct`; `[14]`: `flags`; `[15]`: XOR of `[2..15]` |

`DsmxReceiver` exposes `new(mfg_id)`, `unbound()`, `mfg_id()`, `hop_table()`, `current_channel()`, `advance_channel()`, `multi_packet_complete()` (both `phase = 0` for `CH0..6` and `phase = 1` for `CH7..11`), `apply_packet(pkt)`, and `process_iq(samples, sample_rate_hz, invert_q) -> Result<DsmxRxReport, RcError>` (auto-decimating `>= 8 MS/s` to `4 MS/s`). In `unbound()` mode, only `Bind` packets pass `decode_wire`; receiving a valid `Bind` packet populates `mfg_id` and derives the 23-channel hop table. Under `tx-lab` or `test`, `encode_channel_payload`, `encode_channel_wire`, `encode_bind_wire`, `encode_telemetry_wire`, and `modulate_wire_iq` generate frames and O-QPSK/MSK IQ waveforms.

| Type | Variants / Key fields | Role |
| --- | --- | --- |
| `DsmxResolution` | `Bit10`, `Bit11` | Selects `1024`-step (5-bit channel ID) vs `2048`-step (4-bit channel ID) slots |
| `DsmxTelemetry` | `sensor_id`, `fades_a`, `fades_b`, `frame_losses`, `holds`, `rx_voltage_mv`, `rssi_pct`, `flags` | Parsed 14-byte receiver telemetry block (`bytes[2..16]`) |
| `DsmxPacket` | `Channels { res, phase, failsafe, seq, slots: [Option<(u8, u16)>; 7] }`, `Bind { mfg_id, num_channels, flags }`, `Telemetry(DsmxTelemetry)` | Typed representation of decoded 18-byte `DSMX` packets |
| `DsmxRxReport` | `packet: DsmxPacket`, `channels: RcChannels`, `meta: DsssFrameMeta` | Returned by `DsmxReceiver::process_iq` |

## Unified scanner (`scanner.rs`) and Core 1 `rc scan` (`radio_cli.rs`)

`RcAutoScanner` wraps all four protocols behind a single zero-allocation API:

- `RcAutoScanner::new(invert_q)`: defaults to `dsmx_mfg_id = None` and `frsky_rate = FrskyRate::Rate300k`.
- `with_dsmx_mfg_id(mfg_id)` and `with_frsky_rate(rate)`: builder methods to supply a bound DSMX `mfg_id` or non-default FrSky air rate.
- `scan(samples, sample_rate_hz, freq_mhz) -> Result<Option<ScanResult>, RcError>`: validates `ISM_24_BAND` frequency and sample-rate bounds, returns `Ok(None)` when `samples.len() < 32`, and probes AFHDS-2A, FrSky D16, FASST (`SevenCh`), and DSMX in order.

`ScanResult` returns `protocol`, `channel` (`freq_mhz - 2400`), `freq_mhz`, `tx_id`, `rssi_dbfs_x10`, `snr_db_x10`, `cfo_hz`, and `channels`.

| `ScanResult` / CLI field | Type / Units | Source |
| --- | --- | --- |
| `protocol` | `RcProtocol` (`Afhds2a`, `FrskyD16`, `Fasst`, `Dsmx`) | First CRC-verified receiver returning `Ok` |
| `channel` / `freq_mhz` | `u8` (`0..=83`) / `u16` (`2400..=2483`) | Derived directly from capture centre frequency |
| `tx_id` | `u32` | Bound or decoded transmitter ID (`mfg_id` LE for DSMX) |
| `rssi_dbfs_x10` / `snr_db_x10` | `i16` (`0.1` dB units) | Reported by `GfskPacketMeta` or `DsssFrameMeta` |
| `cfo_hz` | `i32` (Hz) | Estimated discriminator / chip carrier frequency offset |
| `channels` | `RcChannels` | Normalised `0..=2047` channel array + `failsafe` + `digital` |

```rust title="Host loopback across RcAutoScanner under feature = tx-lab"
use openmac_rc::dsmx::{encode_channel_wire, modulate_wire_iq, DsmxResolution};
use openmac_rc::{IqSample, RcAutoScanner, RcChannels, RcProtocol, TxPermitToken};

let permit = TxPermitToken::issue_lab_permit(true, true, true, 2440)?;
let mfg = [0xDE, 0xAD, 0xBE, 0xEF];
let ch = RcChannels::from_slice(&[100, 512, 1024, 1536, 1900, 2047, 0], false);
let wire = encode_channel_wire(mfg, DsmxResolution::Bit11, 0, false, 3, &ch, &permit)?;

let mut iq = [IqSample::zero(); 5200];
let n = modulate_wire_iq(&wire, 4_000_000, 511, true, &permit, &mut iq)?;
let scanner = RcAutoScanner::new(true).with_dsmx_mfg_id(mfg);
let hit = scanner.scan(&iq[..n], 4_000_000, 2440)?.expect("DSMX frame");
assert_eq!(hit.protocol, RcProtocol::Dsmx);
assert_eq!(&hit.channels.values[..7], &ch.values[..7]);
```

On ESP32-S3 hardware, calling `RcAutoScanner::scan` directly over a full `20 ms` ping-pong capture (`38,400` samples) without yielding would starve Core 1 `IDLE1` and trip the FreeRTOS task watchdog. `rust/openmac-app/src/radio_cli.rs` prevents this in `run_rc_scan` and `scan_rc_window_yielding`:

1. **Peak-energy slicing**: After `openmac_sdr_pingpong_capture_1p92m`, `run_rc_scan` scans in `RC_WIN_1P92M = 3_840`-sample (`2.0 ms`) windows with half-window stride (sampling every 4th sample for energy) and copies only the highest-energy `2.0 ms` window into `rc_pp_ptr` (passing `invert_q = false` because ping-pong already negated `Q`).
2. **Inter-protocol WDT yielding**: `scan_rc_window_yielding` runs `Afhds2aReceiver`, `FrskyD16Receiver` (`Rate300k`), `FasstReceiver` (`SevenCh`), and `DsmxReceiver::unbound()` sequentially, calling `bindings::vTaskDelay(1)` after each protocol so `IDLE1` feeds the task watchdog.
3. **`16 -> 4 MS/s` raw fallback**: If Stage 1 finds no CRC-verified frame, `run_rc_scan` captures one `capture_raw_16m_iq(DUMP_BURST_MAX_WORDS)` burst (`q` negated once), boxcar-decimates every 4 samples to `4.0 MS/s`, and invokes `scan_rc_window_yielding` again. On the bench ESP32-S3, `rc scan 2440 20` completes in `221 ms`.

| `radio_cli.rs` RC stage | Sample rate | Window size | Probes & `vTaskDelay(1)` yields |
| --- | --- | --- | --- |
| Stage 1 (ping-pong) | `1.92 MS/s` | `3_840` samples (`2.0 ms` peak-energy slice) | `AFHDS-2A` -> yield -> `FrSky 300k` -> yield -> `FASST` -> yield -> `DSMX` |
| Stage 2 (Bank 2 fallback) | `16 -> 4 MS/s` | `1` burst decimated `4:1` (`~16_384` / `4`) | Same 4-protocol sequence with `invert_q = false` |
| CLI entry guards | `2400..=2483` MHz | `ms` clamped `1..=40` (default `20`) | Rejects out-of-band frequencies before spawning Core 1 task |

Integration suite `rust/openmac-rc/tests/rc_loopback.rs` verifies both RX-only boundaries and full synthetic RF loopbacks across all four protocols:

- **RX-only safety and negative tests**: Confirms `ISM_24_BAND` rejects `< 2400` MHz, `> 2483` MHz, and `> 16 MS/s`, verifies deterministic permutation invariants across all four hop tables (`generate_hop_table`), ensures silence and pseudo-random white noise return `SyncNotFound` across every receiver, and checks single-bit corruptions fail `CRC-16` with `CrcMismatch`.
- **Weak-signal and impairment loopbacks**: Modulates and demodulates `DSMX`, `FASST` (`SevenCh` and `Multi8Ch`), `AFHDS-2A`, and `FrSky D16` (`200k`, `300k`, `400k`) across `amplitude = 10` (~`-34 dBFS` 10-bit IQ), `±35` kHz to `±45` kHz CFO, `I - jQ` inversion, and `16 MS/s` downsampled `RcAutoScanner::scan` detection.
- **TX DSP regression assertions**: Verifies `dsss_modulate_pn64_words` maintains exact `Q32` MSK `pi/2` per-chip phase progression at `sps = 2, 4, 8` with zero sidelobe drift, and verifies `gfsk_modulate_bytes` achieves steady-state frequency deviation matching `deviation_hz` under `erf_q24` Gaussian pulse shaping.

:::see-also
- [[guides/multi-protocol-radio|Multi-protocol radio scanning]]
- [[multi-protocol/overview|Multi-protocol radio architecture]]
- [[multi-protocol/elrs|ExpressLRS (openmac-elrs)]]
- [[multi-protocol/ism24-esb-and-ant|Nordic ESB and ANT+ (openmac-ism24)]]
:::
