---
title: DECT and DECT-2020 NR+
summary: Source-verified reference for openmac-dect, covering EU/US DECT GFSK baseband DSP, P32 24-slot TDMA framing, R-CRC and X-CRC checks, A-field MAC demultiplexing, and RFPLL constraints.
section: multi-protocol
order: 50
icon: phone
audience: developers
status: stable
---

`openmac-dect` implements the physical layer, P32 Time Division Multiple Access (TDMA) burst framing, and Media Access Control (MAC) A-field demultiplexer for European DECT (`1880` to `1900` MHz) and North American DECT 6.0 (`1920` to `1930` MHz). It also provides channel raster metadata for DECT-2020 NR+ Band 1 (`1900` MHz). Because the ESP32-S3 RFPLL only tunes across `2000..=2800` MHz, all three DECT bands fall outside native ESP32-S3 RF reception (`ESP32S3_SUPPORTED = false`). Live testing therefore relies on offline baseband IQ, external down-converter captures, or `tx-lab` loopback.

All APIs, slot layouts, polynomials, and verification checks below are verified against `rust/openmac-dect/src/*.rs`, `rust/openmac-dect/tests/dect_loopback.rs`, and `rust/openmac-app/src/radio_cli.rs`.

## Crate root and regional bands (`lib.rs`, `band.rs`)

`rust/openmac-dect/src/lib.rs` marks `#![no_std]` and exposes `ESP32S3_SUPPORTED = false`, `TX_LAB_ENABLED = cfg!(feature = "tx-lab")`, `IqSample` (`new`, `from_raw`, `with_invert_q`), and `TxPermitToken::for_lab()` (`#[cfg(any(test, feature = "tx-lab"))]`).

`rust/openmac-dect/src/band.rs` models all three 1.728 MHz channel rasters using `DECT_CARRIER_SPACING_KHZ = 1_728`:

| Static `DectBand` | Region enum | Band limits (kHz) | Carriers | Carrier 0 (kHz) | Order (`descending`) | ESP32-S3 |
|---|---|---|---|---|---|---|
| `EU_DECT_BAND` | `DectRegion::Eu1880` | `1_880_000..=1_900_000` | `10` (`0..=9`) | `1_897_344` | `true` (`-1728` per step) | `false` |
| `US_DECT60_BAND` | `DectRegion::Us1920` | `1_920_000..=1_930_000` | `5` (`0..=4`) | `1_921_536` | `false` (`+1728` per step) | `false` |
| `DECT2020_NR_PLUS_1900_BAND` | `DectRegion::Dect2020NrPlus1900` | `1_880_000..=1_900_000` | `10` (`0..=9`) | `1_897_344` | `true` (`-1728` per step) | `false` |

`ALL_DECT_BANDS: [DectBand; 3]` collects all three definitions. `DECT2020_NR_PLUS_1900_BAND` carries band and raster metadata only; `openmac-dect` does not implement the DECT-2020 NR+ OFDM PHY.

Each `DectBand` exposes `region`, `name`, `start_khz`, `end_khz`, `carrier_spacing_khz`, `carrier_count`, `carrier0_khz`, `descending_carriers`, and `esp32s3_supported`, along with two helper methods:

- `carrier_freq_khz(&self, idx: u8) -> Result<u32, DectBandError>` checks `idx < self.carrier_count` (returning `DectBandError::InvalidCarrier` otherwise) and returns `carrier0_khz - idx * 1_728` when `descending_carriers` is `true`, or `carrier0_khz + idx * 1_728` when `false`. Thus `EU_DECT_BAND` spans `1_897_344` kHz (carrier `0`) down to `1_881_792` kHz (carrier `9`), while `US_DECT60_BAND` spans `1_921_536` kHz (carrier `0`) up to `1_928_448` kHz (carrier `4`).
- `check_esp32s3_tune(&self) -> Result<(), DectBandError>` checks `self.esp32s3_supported` and always returns `Err(DectBandError::UnsupportedByEsp32S3)` across all three static bands.

### Complete EU and US channel frequency tables

Because `DECT_CARRIER_SPACING_KHZ` equals `1_728` kHz, `EU_DECT_BAND` descends across 10 allocations while `US_DECT60_BAND` ascends across 5 allocations:

| Carrier index | `EU_DECT_BAND` (`Eu1880`) kHz | `US_DECT60_BAND` (`Us1920`) kHz | `check_esp32s3_tune` result |
| --- | --- | --- | --- |
| `0` | `1_897_344` | `1_921_536` | `Err(UnsupportedByEsp32S3)` |
| `1` | `1_895_616` | `1_923_264` | `Err(UnsupportedByEsp32S3)` |
| `2` | `1_893_888` | `1_924_992` | `Err(UnsupportedByEsp32S3)` |
| `3` | `1_892_160` | `1_926_720` | `Err(UnsupportedByEsp32S3)` |
| `4` | `1_890_432` | `1_928_448` | `Err(UnsupportedByEsp32S3)` |
| `5` | `1_888_704` | `Err(InvalidCarrier)` | `Err(UnsupportedByEsp32S3)` / `Err(InvalidCarrier)` |
| `6` | `1_886_976` | `Err(InvalidCarrier)` | `Err(UnsupportedByEsp32S3)` / `Err(InvalidCarrier)` |
| `7` | `1_885_248` | `Err(InvalidCarrier)` | `Err(UnsupportedByEsp32S3)` / `Err(InvalidCarrier)` |
| `8` | `1_883_520` | `Err(InvalidCarrier)` | `Err(UnsupportedByEsp32S3)` / `Err(InvalidCarrier)` |
| `9` | `1_881_792` | `Err(InvalidCarrier)` | `Err(UnsupportedByEsp32S3)` / `Err(InvalidCarrier)` |

### Crate error taxonomy across layers

Every layer exposes a dedicated `Copy + Eq` error enum so higher layers can inspect failure causes cleanly:

| Error enum | Variants | Trigger condition |
| --- | --- | --- |
| `DectBandError` | `InvalidCarrier`, `UnsupportedByEsp32S3` | Out-of-range carrier index or ESP32-S3 RFPLL check below `2000` MHz |
| `DectGfskError` | `SampleRateTooLow`, `InvalidAmplitude`, `InputTooShort`, `BufferTooSmall` | Rate `< 2 * 1_152_000` Hz, `amplitude <= 0`, IQ too short, or output buffer undersized |
| `TdmaError` | `InvalidSlotIndex`, `Truncated`, `NoSync`, `Gfsk(DectGfskError)` | Slot `>= 24`, fewer than `424` bits after sync, no S-field found, or GFSK failure |
| `MacError` | `Band(DectBandError)`, `FrameTooShort`, `UnexpectedChannel` | Band validation error, `< 11_520` frame bits, or wrong A-field T-mux channel |

## GFSK physical layer (`gfsk.rs`)

Classic DECT transmits continuous-phase GFSK at `1.152` Mbps (`2.4x` slower than `4.608` MS/s IQ when oversampled `4x`, or `3x` / `2x` at lower rates) with modulation index `h = 0.5`.

| Constant | Value | Meaning |
|---|---|---|
| `DECT_BIT_RATE_BPS` | `1_152_000` | Nominal ETSI EN 300 175-2 bit rate (1.152 Mbps) |
| `DECT_DEVIATION_HZ` | `288_000` | Peak frequency deviation (`0.25 * 1_152_000`, giving `h = 0.5`) |
| `DECT_BT_X10` | `5` | Gaussian filter bandwidth-time product `BT = 0.5` |

`DectGfskConfig` contains two fields: `pub sample_rate_hz: u32` and `pub invert_q: bool`. `DectGfskConfig::new(sample_rate_hz, invert_q)` and `validate(&self)` verify `sample_rate_hz >= 2 * DECT_BIT_RATE_BPS` (`2_304_000` Hz), returning `DectGfskError::SampleRateTooLow` otherwise. `samples_per_bit(&self) -> f32` computes `sample_rate_hz as f32 / DECT_BIT_RATE_BPS as f32`.

`DectGfskDemodulator::new(cfg)` wraps the configuration infallibly (`config(&self) -> &DectGfskConfig`) and exposes two demodulation routines:

- `demodulate_bits(&self, iq: &[IqSample], out_bits: &mut [u8]) -> Result<DectDemodStats, DectGfskError>` automatically estimates IQ DC offset when `iq.len() >= (16.0 * sps) as usize`, enables Gardner timing recovery starting at `0.5 * samples_per_bit()`, and extracts hard bits.
- `demodulate_at_phase(&self, iq: &[IqSample], start_pos: f32, out_bits: &mut [u8]) -> Result<DectDemodStats, DectGfskError>` runs fixed-stride discrimination (`use_gardner = false`) from an explicit fractional sample offset `start_pos` for multi-phase sync searches.

Inside `demodulate_internal`, the FM discriminator uses conjugate phase differences (`atan2_rad`), runs a 2-pass amplitude-gated cluster split (`gate = 0.25 * max_p2`) refined across mirror-symmetric 3-bit pairs (`(p, 7 - p)`), and optionally applies Gardner TED with gain `0.25` for the first `16` bits followed by `0.08` tracking gain (`[0.75 * sps, 1.25 * sps]`). `DectDemodStats` reports five fields:

| `DectDemodStats` field | Type | Meaning |
| --- | --- | --- |
| `bits_written` | `usize` | Total hard bits written into `out_bits` |
| `cfo_hz` | `i32` | Carrier frequency offset estimated from gated cluster split and 3-bit pair average |
| `peak_dev_hz` | `u32` | Measured peak frequency deviation around the `288` kHz target |
| `snr_db_x10` | `i16` | Post-discriminator burst SNR in tenths of a dB (`~0.05` dB `log10_f32` precision) |
| `timing_phase_q8` | `u8` | Fractional starting timing phase in Q8 units |

Both `atan2_rad` (`< 0.0002` rad error across all quadrants) and `log10_f32` (`~0.05` dB precision) compile inside `#![no_std]` with zero `libm` dependency. When `iq.len() >= (16.0 * sps) as usize`, `estimate_dc` removes baseband I/Q DC offset before discrimination.

| GFSK DSP stage | Parameter / bound | Purpose in `DectGfskDemodulator` |
| --- | --- | --- |
| Input Q polarity | `cfg.invert_q` | Negates raw `Q` sample on entry when capturing un-inverted `I - jQ` IQ |
| Phase discriminator | `atan2_rad(cross, dot)` | Extracts instantaneous frequency step from conjugate consecutive samples |
| Complementary CFO | `(p, 7 - p)` 3-bit pairs | Cancels payload data DC bias across symmetric peak frequency excursions |
| Gardner TED acquisition | `gain = 0.25` (first `16` bits) | Locks rapidly onto arbitrary fractional slot arrival timing |
| Gardner TED tracking | `gain = 0.08`, clamp `[0.75 * sps, 1.25 * sps]` | Rejects payload modulation jitter across `424` active bits |

Under `#[cfg(any(test, feature = "tx-lab"))]`, free functions in `openmac_dect::gfsk` implement TX synthesis:

- `gfsk::modulate_bits_scaled(cfg: &DectGfskConfig, bits: &[u8], amplitude: i16, token: &TxPermitToken, out: &mut [IqSample]) -> Result<usize, DectGfskError>` validates `cfg`, rejects `amplitude <= 0` with `DectGfskError::InvalidAmplitude`, shapes bits through a `BT = 0.5` Gaussian pulse filter at `288` kHz deviation, and honours `cfg.invert_q` when writing `Q`.
- `gfsk::modulate_bits(cfg: &DectGfskConfig, bits: &[u8], token: &TxPermitToken, out: &mut [IqSample])` delegates to `modulate_bits_scaled` with default amplitude `16_000`.

`DectGfskError` defines four variants: `SampleRateTooLow`, `InvalidAmplitude`, `InputTooShort`, and `BufferTooSmall`.

## P32 TDMA slot framing (`tdma.rs`)

`rust/openmac-dect/src/tdma.rs` implements ETSI EN 300 175-1 and 175-3 P32 full-slot TDMA framing across a `10` ms (`10_000` us) frame divided into `24` slots of `480` bits each (`11_520` bits/frame).

```text
|<---------------------------------------- 480 bits (416.67 us) ---------------------------------------->|
+----------+-----------+----------------+-----------------------------------+-------+-------+------------+
| Preamble | Sync Word |    A-field     |              B-field              | X-CRC | Z-fld | Guard Time |
|  16 b    |   16 b    |  64 b (48+16)  |           320 b (40 B)            |  4 b  |  4 b  |   56 b     |
+----------+-----------+----------------+-----------------------------------+-------+-------+------------+
|<------------------------------------- 424 active bits ----------------------------------->|<-- silent ->|
```

### Slot constants and CRCs

| Constant | Value | Meaning |
|---|---|---|
| `SLOTS_PER_FRAME` | `24` | Full slots per `10` ms DECT TDMA frame |
| `BITS_PER_SLOT` | `480` | Total bit periods per slot (`416.67` us) |
| `BITS_PER_FRAME` | `11_520` | `24 * 480` bits per `10` ms frame |
| `FRAME_DURATION_US` | `10_000` | Nominal TDMA frame period (`10` ms) |
| `PREAMBLE_BITS` / `SYNC_WORD_BITS` | `16` / `16` | Combined 32-bit `S`-field synchronisation header |
| `A_FIELD_BITS` | `64` | 48-bit MAC/control body plus 16-bit R-CRC |
| `B_FIELD_BITS` | `320` | 40-byte payload (`Unprotected` or `Protected` subfields) |
| `X_CRC_BITS` / `Z_FIELD_BITS` | `4` / `4` | B-field check nibble and duplicate Z check nibble |
| `GUARD_BITS` | `56` | Silent inter-slot RF ramp/turnaround guard period |
| `ACTIVE_SLOT_BITS` | `424` | Transmitted bits before the 56-bit guard space |
| `PREAMBLE_RFP` / `SYNC_WORD_RFP` | `0xAAAA` / `0xE98A` | Radio Fixed Part (base station) downlink sync pattern |
| `PREAMBLE_PP` / `SYNC_WORD_PP` | `0x5555` / `0x1675` | Portable Part (handset) uplink sync pattern |
| `R_CRC_POLY` / `R_CRC_XOR_OUT` | `0x0589` / `0x0001` | ETSI A-field 16-bit R-CRC generator and final XOR mask |
| `X_CRC_POLY` | `0x03` | 4-bit B-field X-CRC polynomial (`x^4 + x + 1`) |
| `X_CRC_B_FIELD_BYTES` | `[6, 7, 14, 15, 22, 23, 30, 31, 38, 39]` | The 10 specific B-field byte indices covered by X-CRC |

Because `SYNC_WORD_PP` (`0x1675`) is the bitwise complement of `SYNC_WORD_RFP` (`0xE98A`) and `PREAMBLE_PP` (`0x5555`) complements `PREAMBLE_RFP` (`0xAAAA`), slot reception distinguishes `DectDirection::Rfp` (downlink) from `DectDirection::Pp` (uplink) on every burst.

Three CRC helpers operate directly on byte and bit slices:

- `r_crc16_bytes(data: &[u8]) -> u16` shifts `data` MSB-first through polynomial `0x0589` and XORs the final 16-bit remainder with `R_CRC_XOR_OUT` (`0x0001`).
- `a_field_r_crc16(a_header: u8, a_tail: &[u8; 5]) -> u16` packs the 6-byte A-field slice `[a_header, a_tail[0..5]]` and passes it to `r_crc16_bytes`.
- `x_crc4(b_field: &[u8; 40]) -> u8` computes the 4-bit CRC using `X_CRC_POLY` (`0x03`) exclusively over the 10 byte indices in `X_CRC_B_FIELD_BYTES` (`[6, 7, 14, 15, 22, 23, 30, 31, 38, 39]`), remaining completely invariant to mutations in the other 30 bytes of `b_field`.

### Decoding, slot scoring, and TX burst synthesis

`P32Slot` holds all fifteen decoded burst fields:

| `P32Slot` field | Type | Meaning |
|---|---|---|
| `slot_index` | `u8` | TDMA slot index (`0..24`) within the `10` ms frame |
| `direction` | `DectDirection` | `Rfp` or `Pp` sync polarity matched |
| `sync_offset_bits` | `usize` | Bit index where the 16-bit preamble began |
| `sync_hamming` | `u8` | Hamming distance against `SYNC_WORD_RFP` or `SYNC_WORD_PP` (`0` = exact) |
| `a_header` | `u8` | 8-bit A-field header byte (`TA \| Q1 \| BA \| Q2`) |
| `a_tail` | `[u8; 5]` | 40-bit A-field MAC tail (`A1..A5`) |
| `a_crc` / `a_crc_ok` | `u16` / `bool` | Received 16-bit A-field `R-CRC` and validation result (`a_crc == a_field_r_crc16`) |
| `b_field` | `[u8; 40]` | 320-bit B-field bytes |
| `b_mode` | `BFieldMode` | Active `Unprotected` or `Protected` B-field validation mode |
| `b_subfield_crc_ok` | `[bool; 4]` | Per-subfield `R-CRC-16` checks under `Protected` mode (`[true; 4]` when `Unprotected`) |
| `x_crc` / `x_crc_ok` | `u8` / `bool` | Received 4-bit X-CRC nibble and check (`x_crc == x_crc4(&b_field)`) |
| `z_field` / `z_ok` | `u8` / `bool` | Received 4-bit Z-field nibble and collision check (`z_field == x_crc`) |

### Slot bit-budget and sample durations

At `1_152_000` bps (`0.86806` us per bit), each P32 full slot consumes exact time and IQ sample budgets across supported demodulator oversampling rates:

| Subfield | Bits | Air duration (us) | Samples (`2x`: `2.304` MS/s) | Samples (`4x`: `4.608` MS/s) |
| --- | --- | --- | --- | --- |
| Preamble (`0xAAAA` / `0x5555`) | `16` | `13.89` | `32` | `64` |
| Sync word (`0xE98A` / `0x1675`) | `16` | `13.89` | `32` | `64` |
| A-field (`48` b + `16` b R-CRC) | `64` | `55.56` | `128` | `256` |
| B-field (`40` bytes) | `320` | `277.78` | `640` | `1280` |
| X-CRC + Z-field | `8` (`4 + 4`) | `6.94` | `16` | `32` |
| Guard space (zero IQ output) | `56` | `48.61` | `112` | `224` |
| **Total slot (`424` active + `56` guard)** | **`480`** | **`416.67`** | **`960`** | **`1920`** |
| **Full `24`-slot TDMA frame** | **`11_520`** | **`10_000.00`** | **`23_040`** | **`46_080`** |

Two slot decoding entry points exist:

- `decode_p32_slot_bits(bits: &[u8], slot_index: u8, b_mode: BFieldMode, max_sync_hamming: u8) -> Result<P32Slot, TdmaError>` searches for `SYNC_WORD_RFP` (`0xE98A`) or `SYNC_WORD_PP` (`0x1675`) within `max_sync_hamming` bit errors, requiring at least `8` of the last `12` preamble bits (`bits[4..16]`) to match. It requires `ACTIVE_SLOT_BITS` (`424`) bits and populates `P32Slot` without aborting on CRC mismatches (`a_crc_ok`, `x_crc_ok`, `z_ok`, `b_subfield_crc_ok`).
- `decode_p32_slot_iq(iq: &[IqSample], gfsk: &DectGfskConfig, slot_index: u8, b_mode: BFieldMode) -> Result<(P32Slot, DectDemodStats), TdmaError>` sweeps `4..=16` fractional starting phases across `[0, samples_per_bit())`. Each decoded phase receives `slot_score = 4*(sync_hamming==0) + 4*a_crc_ok + 2*x_crc_ok + 1*z_ok + sum(b_subfield_crc_ok)`, breaking ties by highest `stats.snr_db_x10`.

Under `#[cfg(any(test, feature = "tx-lab"))]`:

- `encode_p32_slot_bits(dir: DectDirection, a_header: u8, a_tail: &[u8; 5], b_field: &[u8; 40], b_mode: BFieldMode, token: &TxPermitToken, out: &mut [u8; BITS_PER_SLOT]) -> Result<(), TdmaError>` populates subfields in `Protected` mode, computes `a_field_r_crc16` and `x_crc4`, writes the `424` active bits, and appends `56` zero guard bits.
- `modulate_p32_slot(dir: DectDirection, a_header: u8, a_tail: &[u8; 5], b_field: &[u8; 40], b_mode: BFieldMode, gfsk: &DectGfskConfig, token: &TxPermitToken, out_iq: &mut [IqSample]) -> Result<usize, TdmaError>` calls `gfsk::modulate_bits` (amplitude `16_000`) on **only** the `424` active bits, applies smooth linear ramp-up and ramp-down edges across `ramp = samples_per_bit().clamp(2, 8)` samples, and zero-fills the remaining `56`-bit guard window.

`BFieldMode::{Unprotected, Protected}` distinguishes raw 320-bit voice or data payloads from ETSI four-subfield protected B-field blocks. Under `Protected` mode, the 40-byte B-field splits into `4 × 10`-byte subfields (`8` bytes data + `2` bytes `R-CRC-16` each). Because `x_crc4` hashes `X_CRC_B_FIELD_BYTES = [6, 7, 14, 15, 22, 23, 30, 31, 38, 39]`, it stays completely invariant to bytes outside those 10 positions.

```text
Protected B-field (4 x 10 B = 40 B):
  Subfield 0 (bytes  0..10): bytes  0..=7  (64 b data) | bytes  8..=9  (16 b R-CRC-16)
  Subfield 1 (bytes 10..20): bytes 10..=17 (64 b data) | bytes 18..=19 (16 b R-CRC-16)
  Subfield 2 (bytes 20..30): bytes 20..=27 (64 b data) | bytes 28..=29 (16 b R-CRC-16)
  Subfield 3 (bytes 30..40): bytes 30..=37 (64 b data) | bytes 38..=39 (16 b R-CRC-16)
  (X-CRC checks the trailing 2 bytes [6..8] of each 8-byte data window: [6, 7, 14, 15, 22, 23, 30, 31, 38, 39])
```

## MAC A-field demultiplexing and 24-slot frame scanner (`mac.rs`)

`rust/openmac-dect/src/mac.rs` parses ETSI EN 300 175-3 A-field headers (`A0..A7`), identities (`RFPI`), logical channels (`Q`, `N`, `P`, `M`, `C`, `E`), and 10 ms 24-slot P32 frames.

### A-field headers, RFPI, and logical channels

Every 64-bit A-field begins with an 8-bit header (`A0`, decoded by `AFieldHeader::decode(raw: u8)`) carrying:

- `ta: TaChannel`: Bits `7..=5`, identifying one of 8 T-mux channels (`CPlane0 = 0`, `CPlane1 = 1`, `IdentitiesN = 2`, `IdentitiesNFirst = 3`, `SystemInfoQ = 4`, `EscapeE = 5`, `MacControlM = 6`, `PagingP = 7`).
- `q1: bool`: Bit `4`, quality bit 1 (`Q1`).
- `ba: u8`: Bits `3..=1`, B-field format indicator (`0..=7`).
- `q2: bool`: Bit `0`, quality bit 2 (`Q2`).

```text
A0 byte: [ ta (b7..b5) | q1 (b4) | ba (b3..b1) | q2 (b0) ]
A1..A5:  40-bit T-mux payload (RFPI, SystemInfoQ, PagingP, MacControlM, CPlaneC, or Escape)
A6..A7:  16-bit R-CRC (0x0589, XOR_OUT 0x0001) computed over A0..A5
```

`AFieldHeader::logical_channel(&self) -> LogicalChannel` maps `ta` to `LogicalChannel`:

| `TaChannel` (`ta` value) | `LogicalChannel` variant | Purpose |
|---|---|---|
| `CPlane0` (`0`), `CPlane1` (`1`) | `LogicalChannel::C` | Higher-layer C-plane call control |
| `IdentitiesN` (`2`), `IdentitiesNFirst` (`3`) | `LogicalChannel::N` | Radio Fixed Part Identity (RFPI) broadcast |
| `SystemInfoQ` (`4`) | `LogicalChannel::Q` | Fixed part capabilities, carrier bitmap, multiframe number |
| `EscapeE` (`5`) | `LogicalChannel::E` | Extended / escape signalling |
| `MacControlM` (`6`) | `LogicalChannel::M` | Bearer request/confirm and MAC layer signalling |
| `PagingP` (`7`) | `LogicalChannel::P` | Handset paging and quick page notifications |

When `LogicalChannel::N` arrives, `Rfpi::parse(tail: &[u8; 5])` extracts the 40-bit Radio Fixed Part Identity (`a_tail`). Its fields map directly to ETSI fixed-part addressing:

| `Rfpi` field | Type | Meaning |
| --- | --- | --- |
| `e_bit` | `bool` | Extension flag indicating whether secondary fixed-part descriptors follow |
| `class` | `RfpiClass` | `ClassA`, `ClassB`, `ClassC`, `ClassD`, `ClassE`, or `Reserved(u8)` residential/public network class |
| `ari_prefix` | `u16` | 16-bit Access Rights Identifier prefix (`EMC`/`EIC`/`POC`/`GOP`/`FIL`) |
| `fpn` | `u32` | Fixed Part Number identifying the base installation (`17`, `13`, or `12` bits by class) |
| `rpn` | `u8` | Radio Fixed Part Number distinguishing individual transceivers (`3`, `7`, or `8` bits) |
| `raw` | `[u8; 5]` | Original 5-byte A-field slice |

Under `tx-lab` or test builds, associated function `Rfpi::encode(e_bit, class, ari_prefix, fpn, rpn) -> [u8; 5]` packs fields back into wire bytes. `demux_a_field(slot: &P32Slot) -> (AFieldHeader, AFieldMessage)` parses `slot.a_header` infallibly and returns `(hdr, msg)` across all six `AFieldMessage` variants: `SystemInfo(SystemInfoQ)`, `Identity(Rfpi)`, `Paging(PagingP)`, `MacControl(MacControlM)`, `CPlane(CPlaneC)`, and `Escape([u8; 5])`.

### 24-slot 10 ms frame scanner (`P32SlotScanner`)

`P32SlotScanner::new(b_mode: BFieldMode, max_sync_hamming: u8) -> Self` stores B-field protection mode and sync Hamming tolerance infallibly. Its two scan methods return `P32FrameScan` containing `stats: FrameScanStats` and `slots: [SlotScanEntry; 24]`:

- `scan_frame_bits(&self, band: &DectBand, carrier_idx: u8, frame_bits: &[u8]) -> Result<P32FrameScan, MacError>` validates `band.carrier_freq_khz(carrier_idx)?`, requires at least `BITS_PER_SLOT` (`480`) bits (`FrameTooShort` otherwise), decodes up to `24` `480`-bit windows via `decode_p32_slot_bits`, and calls `demux_a_field` on each active slot.
- `scan_frame_iq(&self, band: &DectBand, carrier_idx: u8, frame_iq: &[IqSample], gfsk: &DectGfskConfig) -> Result<P32FrameScan, MacError>` slices each slot span `((i * 480) * sps .. ((i + 1) * 480) * sps)` and calls `decode_p32_slot_iq`, filtering out matches whose `sync_hamming > self.max_sync_hamming`.

`SlotScanEntry` stores `{ active, slot_index, direction, channel, rfpi, a_crc_ok, x_crc_ok, z_ok, snr_db_x10 }`, and `FrameScanStats` summarises `{ carrier_idx, carrier_freq_khz, slots_scanned, active_slots, r_crc_ok, r_crc_fail, x_crc_ok, x_crc_fail, z_fail }`.

### Host `tx-lab` loopback example (`P32` slot TX/RX)

```rust title="DECT RFP P32 slot synthesis and frame scan under feature = tx-lab"
use openmac_dect::band::EU_DECT_BAND;
use openmac_dect::gfsk::DectGfskConfig;
use openmac_dect::mac::{AFieldHeader, P32SlotScanner, Rfpi, RfpiClass, TaChannel};
use openmac_dect::tdma::{
    decode_p32_slot_iq, modulate_p32_slot, BFieldMode, DectDirection, BITS_PER_SLOT,
};
use openmac_dect::{IqSample, TxPermitToken};

let permit = TxPermitToken::for_lab();
let cfg = DectGfskConfig::new(4_608_000, true)?; // 4x oversampling + DUMP_CONFIG_IQ polarity

let a_tail = Rfpi::encode(false, RfpiClass::ClassA, 0x2345, 0x007, 2);
let hdr = AFieldHeader { ta: TaChannel::IdentitiesN, q1: false, ba: 7, q2: false, raw: 0 };
let b_field = [0xA5u8; 40];

let mut slot_iq = [IqSample::new(0, 0); BITS_PER_SLOT * 4];
let n = modulate_p32_slot(
    DectDirection::Rfp,
    hdr.encode(),
    &a_tail,
    &b_field,
    BFieldMode::Unprotected,
    &cfg,
    &permit,
    &mut slot_iq,
)?;

let (slot, stats) = decode_p32_slot_iq(&slot_iq[..n], &cfg, 0, BFieldMode::Unprotected)?;
assert!(slot.a_crc_ok && slot.x_crc_ok && slot.z_ok);
assert_eq!(stats.bits_written, 424);

let scanner = P32SlotScanner::new(BFieldMode::Unprotected, 1);
let scan = scanner.scan_frame_iq(&EU_DECT_BAND, 0, &slot_iq[..n], &cfg)?;
assert_eq!(scan.stats.active_slots, 1);
```

## Host CLI and hardware constraints (`radio_cli.rs`)

In `rust/openmac-app/src/radio_cli.rs`, `cli_handle_dect(args)` exposes three subcommands demonstrating the firmware boundary between RFPLL-reachable protocols and `openmac-dect`:

- `dect status`: Prints `s3=0` and `tx_lab` status alongside the notice that `1880..=1930` MHz sits below the ESP32-S3 `2000..=2800` MHz RFPLL.
- `dect bands`: Enumerates every entry in `ALL_DECT_BANDS` (`name`, `carrier_spacing_khz`, `carrier_count`, and `esp32s3_supported`).
- `dect scan`: Invokes `EU_DECT_BAND.check_esp32s3_tune()` (`0` arguments), explicitly refuses impossible RFPLL tuning below `2000..=2800` MHz, and directs operators to host-IQ captures.

## Multi-phase scoring, guard isolation, and slot scan pipeline

Two physical-layer design choices give `openmac-dect` resilience against symbol timing jitter and adjacent-slot leakage across 10 ms TDMA frames:

### 1. AGC preamble tolerance and multi-phase `slot_score`

When an RF receiver enters a DECT slot from silence, AGC settling can corrupt the first 1 to 4 preamble bits. `decode_p32_slot_bits` checks that at least `8` of the trailing `12` preamble bits (`bits[4..16]`) match, while demanding `SYNC_WORD_RFP` (`0xE98A`) or `SYNC_WORD_PP` (`0x1675`) within `max_sync_hamming` bit errors.

Over raw IQ captures, `decode_p32_slot_iq` tests `4..=16` fractional symbol starting offsets across `[0, samples_per_bit())`. Rather than picking solely by SNR, it ranks valid decodes with a deterministic CRC-weighted score:

- `sync_hamming == 0` contributes `+4` points and `a_crc_ok == true` contributes `+4` points.
- `x_crc_ok == true` contributes `+2` points and `z_ok == true` contributes `+1` point.
- Each passing `b_subfield_crc_ok[0..4]` element adds `+1` point (total `4` when all pass).
- Ties between equal-scoring timing phases resolve by selecting the highest `stats.snr_db_x10`.

### 2. Window alignment and 24-slot `P32SlotScanner`

`P32SlotScanner::scan_frame_iq` maps a 10 ms frame (`46_080` samples at `4.608` MS/s) into `24` sequential slot windows (`slot_index = 0..24`), slicing `[((i * 480) * sps) .. (((i + 1) * 480) * sps)]` and filtering matches exceeding `self.max_sync_hamming`. Whenever `slot.a_crc_ok` holds, `record_slot` populates `SlotScanEntry::rfpi` for `AFieldMessage::Identity(rfpi)` slots and updates `FrameScanStats` (`r_crc_ok`, `r_crc_fail`, `x_crc_ok`, `x_crc_fail`, `z_fail`, and `active_slots`).

| `RfpiClass` / `AFieldMessage` type | Encoded fields | Source `TaChannel` mapping |
| --- | --- | --- |
| `RfpiClass` | `ClassA`, `ClassB`, `ClassC`, `ClassD`, `ClassE`, `Reserved(u8)` | Top bits of `A1` classifying residential vs public WLL systems |
| `AFieldMessage::Identity(Rfpi)` | `e_bit`, `class`, `ari_prefix`, `fpn`, `rpn`, `raw` | `TaChannel::IdentitiesN` (`2`) / `IdentitiesNFirst` (`3`) |
| `AFieldMessage::SystemInfo(SystemInfoQ)` | `q_head: u8`, `raw: [u8; 5]` | `TaChannel::SystemInfoQ` (`4`) capability broadcast |
| `AFieldMessage::Paging(PagingP)` | `extend_flag`, `length_ind`, `raw: [u8; 5]` | `TaChannel::PagingP` (`7`) handset alerting |
| `AFieldMessage::MacControl(MacControlM)` | `command: u8`, `params: [u8; 4]` | `TaChannel::MacControlM` (`6`) bearer signalling |
| `AFieldMessage::CPlane(CPlaneC)` | `packet_seq: u8`, `data: [u8; 5]` | `TaChannel::CPlane0` (`0`) or `CPlane1` (`1`) |
| `AFieldMessage::Escape([u8; 5])` | Raw 40-bit escape tail | `TaChannel::EscapeE` (`5`) |

## Integration test verification (`dect_loopback.rs`)

`rust/openmac-dect/tests/dect_loopback.rs` verifies every band table, slot bit, CRC invariant, and 10 ms frame scan:

- **Band and carrier math**: Asserts `esp32s3_supported == false` on every entry in `ALL_DECT_BANDS`, checks `EU_DECT_BAND` carrier `0` (`1_897_344` kHz) through carrier `9` (`1_881_792` kHz), checks `US_DECT60_BAND` carrier `0` (`1_921_536` kHz) through carrier `4` (`1_928_448` kHz), and confirms `check_esp32s3_tune` rejects valid carriers with `UnsupportedByEsp32S3` and out-of-range carriers with `InvalidCarrier`.
- **RFP and PP GFSK burst loopback**: Modulates and demodulates both `DectDirection::Rfp` (`0xAAAA_E98A`) and `DectDirection::Pp` (`0x5555_1675`) P32 bursts at `4.608` MS/s (`4x` oversampling) under `±45` kHz CFO, `20` dB AWGN, fractional symbol delays, and `I - jQ` spectral inversion, verifying `a_crc_ok == true`, `x_crc_ok == true`, `z_ok == true`, and exact `Rfpi` / `SystemInfoQ` round-trips.
- **Silent guard space & amplitude checks**: Verifies `modulate_p32_slot` emits `(0, 0)` samples across the trailing `56`-bit guard space and confirms `modulate_bits_scaled` rejects `amplitude <= 0` with `InvalidAmplitude`.
- **X-CRC byte subset invariance**: Confirms modifying any byte of `b_field` outside `X_CRC_B_FIELD_BYTES` leaves `x_crc4(&b_field)` unchanged, whereas flipping a bit inside `[6, 7, 14, 15, 22, 23, 30, 31, 38, 39]` always alters `x_crc4`.
- **Full 10 ms 24-slot frame scan**: Synthesises a `46_080`-sample (`10` ms at `4.608` MS/s) 24-slot TDMA frame containing active `Rfp`, `Pp`, dummy bearer (`Q`/`N`), and silent slots plus a bit-error fault-injected slot, asserting `P32SlotScanner::scan_frame_iq` achieves exact per-slot direction classification and accurate `FrameScanStats`.

| 10 ms test frame slot role | Direction / Channel | Verified assertions in `dect_loopback.rs` |
| --- | --- | --- |
| Downlink RFPI / Q bearers | `DectDirection::Rfp` (`IdentitiesN`, `SystemInfoQ`) | Exact `Rfpi` / `SystemInfoQ` fields, `a_crc_ok == true`, `x_crc_ok == true` |
| Uplink portable transmissions | `DectDirection::Pp` (`PagingP`, `MacControlM`) | Distinct `0x5555_1675` uplink sync lock and `a_crc_ok` / `x_crc_ok` counts |
| Inactive TDMA guard slots | Silent `(0, 0)` IQ windows | Zero false sync detections (`active_slots` matches exact slot count) |
| Fault-injected corrupted slot | Deliberate A-field / R-CRC bit errors | Detected burst reported with `a_crc_ok == false` without panicking `demux_a_field` |

| `dect_loopback.rs` invariant check | Tested target | Asserted outcome |
| --- | --- | --- |
| `ALL_DECT_BANDS` tuning refusal | `EU_DECT_BAND`, `US_DECT60_BAND`, `DECT2020_NR_PLUS_1900_BAND` | `esp32s3_supported == false` and `Err(UnsupportedByEsp32S3)` |
| Out-of-band carrier error | `EU` carrier `>= 10`, `US` carrier `>= 5` | `Err(DectBandError::InvalidCarrier)` |
| Trailing slot guard floor | `modulate_p32_slot` last `55`+ bit periods | Exact `(0, 0)` I/Q sample magnitude with zero CW carrier bleed |
| Zero/negative TX amplitude | `modulate_p32_slot` / `modulate_bits_scaled` (`amp <= 0`) | `Err(DectGfskError::InvalidAmplitude)` |
