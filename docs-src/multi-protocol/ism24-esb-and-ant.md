---
title: 2.4 GHz ISM (ESB and ANT+)
summary: Source-verified reference for openmac-ism24, covering GFSK modulation, Nordic Enhanced ShockBurst framing and retry state machines, ANT+ burst and serial protocols, and Core 1 capture paths.
section: multi-protocol
order: 40
icon: bolt
audience: developers
status: stable
---

`openmac-ism24` implements pure `no_std` Nordic Enhanced ShockBurst (ESB) and ANT+ protocol stacks alongside a reusable 1 Mbps and 2 Mbps Gaussian Frequency-Shift Keying (GFSK) modem for the 2.4 GHz Industrial, Scientific, and Medical (ISM) band. Both protocols fall within the ESP32-S3 RFPLL tuning range (`2400` to `2483` MHz), enabling direct RF front-end reception in addition to offline and `tx-lab` host-IQ loopback.

Every numeric constant, frame field, error variant, and state transition documented below comes directly from `rust/openmac-ism24/src/*.rs`, `rust/openmac-ism24/tests/ism24_loopback.rs`, and `rust/openmac-app/src/radio_cli.rs`.

## Crate layout and band limits

`rust/openmac-ism24/src/lib.rs` defines the `#![no_std]` crate root, band constants, common `IqSample` container, and lab transmit permit guard.

| Symbol | Type / Value | Role |
|---|---|---|
| `BAND_START_MHZ` | `u16 = 2400` | Lower 2.4 GHz ISM band boundary |
| `BAND_END_MHZ` | `u16 = 2483` | Upper 2.4 GHz ISM band boundary |
| `ESP32S3_SUPPORTED` | `bool = true` | Indicates ESP32-S3 RFPLL covers the 2.4 GHz ISM band |
| `TX_LAB_ENABLED` | `bool = cfg!(feature = "tx-lab")` | Compile-time flag gating TX waveform generators |
| `ISM24_BAND` | `BandInfo` | Metadata struct naming `"2.4 GHz ISM (ESB / ANT+)"` across `2400..=2483` MHz |

`BandInfo` is defined with four public fields: `name: &'static str`, `start_mhz: u16`, `end_mhz: u16`, and `esp32s3_supported: bool`. Calling `is_esp32s3_freq_supported(freq_mhz: u16) -> bool` checks whether `freq_mhz` lies inclusively within `BAND_START_MHZ..=BAND_END_MHZ` (`2400..=2483`).

`IqSample` stores raw interleaved baseband pairs as `pub i: i16` and `pub q: i16`. It provides three constructors:

- `IqSample::new(i: i16, q: i16) -> Self` stores `{ i, q }` directly.
- `IqSample::from_raw(i: i16, q: i16, invert_q: bool) -> Self` negates `q` with `q.saturating_neg()` when `invert_q` is `true`.
- `IqSample::with_invert_q(self) -> Self` applies `q.saturating_neg()` to an existing sample without modifying `i`.

Under `#[cfg(any(test, feature = "tx-lab"))]`, `TxPermitToken::for_lab()` issues the zero-sized private-field permit required by all `openmac-ism24` TX synthesis functions. Production firmware builds without `tx-lab` omit `TxPermitToken::for_lab()`, preventing unintended RF transmission at compile time.

:::see-also
- [[multi-protocol/overview|Multi-protocol radio architecture]]
- [[sdr/tx-lab-and-dac|SDR TX lab and DAC engine]]
:::

## GFSK physical layer (`gfsk.rs`)

`rust/openmac-ism24/src/gfsk.rs` implements a zero-allocation `f32`-arithmetic GFSK modulator and non-coherent FM discriminator demodulator with carrier frequency offset (CFO) estimation and Gardner timing recovery.

### Constants and validation bounds

`gfsk.rs` exposes six public configuration constants for ESB and ANT+ profiles:

| Constant | Value | Meaning |
|---|---|---|
| `ESB_1M_MIN_DEV_HZ` | `160_000` | Minimum 1 Mbps ESB peak frequency deviation |
| `ESB_1M_MAX_DEV_HZ` | `250_000` | Maximum 1 Mbps ESB peak frequency deviation |
| `ESB_2M_MIN_DEV_HZ` | `320_000` | Minimum 2 Mbps ESB peak frequency deviation |
| `ESB_2M_MAX_DEV_HZ` | `500_000` | Maximum 2 Mbps ESB peak frequency deviation |
| `ANT_1M_DEV_HZ` | `500_000` | Nominal 1 Mbps ANT+ peak frequency deviation |
| `DEFAULT_BT_X10` | `5` | Default Gaussian filter bandwidth-time product `BT = 0.5` |

`GfskConfig` packages five public fields: `sample_rate_hz: u32`, `bit_rate_bps: u32`, `deviation_hz: u32`, `bt_x10: u8`, and `invert_q: bool`. Its constructors and validation helpers enforce hardware-realistic bounds before DSP execution:

- `GfskConfig::new(sample_rate_hz, bit_rate_bps, deviation_hz, bt_x10, invert_q)` constructs and calls `validate()`.
- `GfskConfig::esb_1m(sample_rate_hz, deviation_hz, invert_q)` selects `1_000_000` bps and `bt_x10 = DEFAULT_BT_X10`.
- `GfskConfig::esb_2m(sample_rate_hz, deviation_hz, invert_q)` selects `2_000_000` bps and `bt_x10 = DEFAULT_BT_X10`.
- `GfskConfig::ant_1m(sample_rate_hz, invert_q)` selects `1_000_000` bps, `ANT_1M_DEV_HZ` (`500_000` Hz), and `DEFAULT_BT_X10`.
- `GfskConfig::samples_per_bit(&self) -> f32` returns `self.sample_rate_hz as f32 / self.bit_rate_bps as f32`.

Calling `validate(&self) -> Result<(), GfskError>` enforces four rules in order:

1. `bit_rate_bps` must equal `1_000_000` or `2_000_000`; otherwise it returns `GfskError::UnsupportedBitRate`.
2. `sample_rate_hz` must satisfy `sample_rate_hz >= 2 * bit_rate_bps`; otherwise it returns `GfskError::SampleRateTooLow`.
3. `deviation_hz` must satisfy `deviation_hz > 0` and `deviation_hz * 2 < sample_rate_hz`; otherwise it returns `GfskError::InvalidDeviation`.
4. `bt_x10` must be non-zero (`bt_x10 > 0`); otherwise it returns `GfskError::InvalidBt`.

All seven variants of `GfskError` derive `Copy`, `Clone`, `Debug`, `Eq`, and `PartialEq`: `SampleRateTooLow`, `InvalidDeviation`, `UnsupportedBitRate`, `InvalidBt`, `InvalidAmplitude`, `InputTooShort`, and `BufferTooSmall`.

### Demodulator and DSP pipeline

`GfskDemodulator::new(cfg: GfskConfig)` wraps the configuration infallibly and exposes `&GfskConfig` via `config(&self) -> &GfskConfig`. Rather than relying on `libm` or `std` transcendentals, `gfsk.rs` includes self-contained `no_std` scalar math helpers:

- `atan2_rad(y, x)` uses a rational polynomial approximation over octants with verified error below `0.0002` rad across all four quadrants.
- `log10_f32(x)` decomposes IEEE-754 exponent and mantissa terms for `10 * log10` SNR computation within roughly `0.05` dB.

Before demodulating long bursts, callers can invoke `estimate_iq_dc(&self, iq: &[IqSample]) -> (i16, i16)`, which returns `(0, 0)` on slices shorter than `16 * samples_per_bit()` and averages `i` and `q` in `i64` accumulators otherwise.

Two entry points extract hard bits and optional soft decisions (`Option<&mut [i16]>`):

- `demodulate_bits(&self, iq, out_bits, out_soft)` enables Gardner timing recovery starting from `0.5 * samples_per_bit()` and automatically removes IQ DC offset when `iq.len() >= 16 * sps`.
- `demodulate_at_phase(&self, iq, start_pos: f32, out_bits: &mut [u8], out_soft: Option<&mut [i16]>) -> Result<DemodStats, GfskError>` runs fixed-stride discrimination from an explicit fractional offset `start_pos` for multi-phase sync searches.

Inside `demodulate_internal`, the DSP chain executes four stages:

1. **Quadrature conjugate discriminator**: Each complex sample `(I, Q)` (applying `invert_q` if configured) is multiplied by the conjugate of the previous sample (`I_prev - j Q_prev`). Passing `(cross, dot)` into `atan2_rad` yields instantaneous phase step `delta_theta`.
2. **Cluster & complementary-pair CFO estimation**: `estimate_cfo_and_dev` computes an amplitude-gated 2-pass cluster mean (`gate = 0.25 * max_p2`) to reject silence padding, and refines `cfo_hz` across balanced 3-bit mirror pairs `(p, 7 - p)` when observed.
3. **Gardner timing error detector (TED)**: When `demodulate_bits` runs (`use_gardner = true`), linear interpolation adjusts stride around `samples_per_bit()` using gain `0.28` for the first `12` bits and `0.08` afterwards, clamped to `[0.75 * sps, 1.25 * sps]`.
4. **Metrics and soft decision scaling**: Soft values (`-32767..=32767` in `i16`) preserve normalised frequency error relative to peak deviation. `DemodStats` reports every diagnostic metric collected during the run.

| `DemodStats` field | Type | Description |
|---|---|---|
| `bits_written` | `usize` | Number of output bits written to `out_bits` |
| `cfo_hz` | `i32` | Estimated carrier frequency offset in Hz |
| `iq_dc_i` | `i16` | Estimated DC bias removed from I channel |
| `iq_dc_q` | `i16` | Estimated DC bias removed from Q channel |
| `peak_dev_hz` | `u32` | Measured peak frequency deviation in Hz |
| `snr_db_x10` | `i16` | Estimated post-discriminator SNR in tenths of a dB |
| `timing_phase_q8` | `u8` | Final fractional sample timing phase in Q8 units |

### GFSK transmit synthesis (`tx-lab`)

When `feature = "tx-lab"` or `#[cfg(test)]` is enabled, free functions in `openmac_ism24::gfsk` provide Gaussian pulse-shaped FSK synthesis alongside MSB-first bit helpers:

- `gfsk::modulate_bits_scaled(cfg: &GfskConfig, bits: &[u8], amplitude: i16, token: &TxPermitToken, out: &mut [IqSample]) -> Result<usize, GfskError>` validates `cfg`, rejects `amplitude <= 0` with `GfskError::InvalidAmplitude`, checks `out.len()`, shapes bits through a Gaussian filter matching `cfg.bt_x10`, writes `(cos(phi) * amp, ±sin(phi) * amp)` according to `cfg.invert_q`, and returns the written sample count.
- `gfsk::modulate_bits(cfg: &GfskConfig, bits: &[u8], token: &TxPermitToken, out: &mut [IqSample])` delegates to `modulate_bits_scaled` with default amplitude `16_000`.
- `gfsk::unpack_bytes_msb(bytes: &[u8], out: &mut [u8]) -> Result<usize, GfskError>` expands each byte MSB-first into `0` and `1` bit values.
- `gfsk::pack_bits_msb(bits: &[u8], out: &mut [u8]) -> usize` packs groups of 8 bit values MSB-first into bytes (`bits.len() / 8`, capped at `out.len()`).

```text
bits (MSB) ─▶ NRZ (±1) ─▶ Gaussian pulse filter (BT = bt_x10 / 10) ─▶ phase accumulator ─▶ (I = A cos φ, Q = ±A sin φ)
```

## Nordic Enhanced ShockBurst (`esb.rs`)

`rust/openmac-ism24/src/esb.rs` implements the Nordic Enhanced ShockBurst air interface for 1 Mbps and 2 Mbps packets, multi-pipe reception, duplicate packet filtering, and a retransmission-aware `EsbTx` state machine.

### Wire format and parameters

ESB packet constants in `esb.rs` follow Nordic nRF24L01+ and nRF52 ESB frame geometry:

| Constant | Value | Meaning |
|---|---|---|
| `MAX_PAYLOAD_LEN` | `32` | Maximum ESB application payload size in bytes |
| `MIN_ADDR_LEN` | `3` | Minimum on-air address length in bytes |
| `MAX_ADDR_LEN` | `5` | Maximum on-air address length in bytes |
| `MAX_FRAME_BITS` | `329` | Maximum bit length of a complete ESB frame |
| `MAX_RX_PIPES` | `6` | Maximum simultaneous RX address pipes in `EsbRx` |
| `MAX_RF_CHANNEL` | `125` | Highest valid channel index (`2400 + 125 = 2525` MHz; ESP32-S3 supports `0..=83`) |

| Field | Length | Coding & bit ordering |
|---|---|---|
| Preamble | `8` bits | `0xAA` if MSB of address MSByte is `1`, else `0x55`, transmitted MSB-first |
| Address | `24..=40` bits | `3..=5` bytes transmitted MSB-first (LSByte on wire corresponds to MSByte of Nordic register) |
| Packet Control Field (PCF) | `9` bits | `[6-bit length][2-bit PID][1-bit NO_ACK]` in `Dynamic` mode |
| Payload | `0..=256` bits | `0..=32` bytes MSB-first |
| CRC | `0`, `8`, or `16` bits | Covers address, PCF, and payload using `CrcMode` |

### Addresses, PCF, and configuration types

`EsbAddress` stores up to 5 address bytes alongside an explicit length (`3..=5`) and abstracts the byte-reversal quirk between Nordic hardware registers and on-air byte transmission:

- `EsbAddress::from_on_air_msb(bytes: &[u8]) -> Result<Self, EsbError>` accepts slices of `3`, `4`, or `5` bytes already ordered as transmitted on air (`bytes[0]` sent first).
- `EsbAddress::from_register_lsb(bytes: &[u8]) -> Result<Self, EsbError>` reverses Nordic LSByte-first register arrays (`[LSByte .. MSByte]`) into on-air MSB order.
- `as_on_air_msb(&self) -> &[u8]`, `to_register_lsb(&self, out: &mut [u8; MAX_ADDR_LEN]) -> usize`, `len(&self) -> usize`, `is_empty(&self) -> bool`, and `preamble_byte(&self) -> u8` expose both representations and compute the exact alternating preamble byte (`0xAA` or `0x55`).

`EsbPcf` encodes `{ pub length: u8, pub pid: u8, pub no_ack: bool }` into the 9-bit Packet Control Field:

- `EsbPcf::pack9(&self) -> u16` infallibly masks and packs `(length & 0x3F) << 3 | (pid & 0x03) << 1 | no_ack_bit`.
- `EsbPcf::unpack9(raw: u16) -> Result<Self, EsbError>` extracts `length`, `pid`, and `no_ack` and rejects lengths above `32`.

`EsbConfig` combines five configuration fields:

- `addr: EsbAddress`: Primary pipe 0 address.
- `payload_mode: PayloadMode`: Either `PayloadMode::Dynamic` (includes 9-bit PCF and variable `0..=32` byte payload) or `PayloadMode::Fixed(u8)` (fixed `0..=32` byte payload).
- `crc_mode: CrcMode`: `CrcMode::None`, `CrcMode::Crc8` (polynomial `0x07`, init `0xFF`), or `CrcMode::Crc16` (CCITT polynomial `0x1021`, init `0xFFFF`).
- `rate: EsbDataRate`: `EsbDataRate::Rate1Mbps` or `EsbDataRate::Rate2Mbps`.
- `rf_channel: u8`: Channel index `0..=125`.

`EsbConfig::validate(&self)` checks `rf_channel <= MAX_RF_CHANNEL` (`InvalidRfChannel`) and verifies `Fixed(n)` payload size fits `0..=32` (`InvalidPayloadLen`). `rf_freq_mhz(&self)` returns `2400 + self.rf_channel as u16`, and `esp32s3_supported(&self)` delegates to `is_esp32s3_freq_supported(self.rf_freq_mhz())`.

### Register-to-air address endianness guide

Nordic radio hardware registers program `BASE0`/`TX_ADDR` starting at the LSByte, whereas ESB air frames shift the MSByte out first (`as_on_air_msb()`). `EsbAddress` converts cleanly in both directions and derives the matching 8-bit preamble byte (`0xAA` when bit `7` of on-air byte `0` is `1`, or `0x55` when `0`):

| Length | Register `[LSByte .. MSByte]` | On-air MSB order (`as_on_air_msb()`) | Leading bit of wire byte `0` | `preamble_byte()` |
| --- | --- | --- | --- | --- |
| `3` B | `[0x11, 0x22, 0xE7]` | `[0xE7, 0x22, 0x11]` | `1` (`0xE7 & 0x80 != 0`) | `0xAA` |
| `4` B | `[0x01, 0x02, 0x03, 0x5A]` | `[0x5A, 0x03, 0x02, 0x01]` | `0` (`0x5A & 0x80 == 0`) | `0x55` |
| `5` B | `[0x22, 0x11, 0xA9, 0xD3, 0xE7]` | `[0xE7, 0xD3, 0xA9, 0x11, 0x22]` | `1` (`0xE7 & 0x80 != 0`) | `0xAA` |

`crc8_esb(addr: &EsbAddress, pcf9: u16, payload: &[u8]) -> u8` and `crc16_esb(addr: &EsbAddress, pcf9: u16, payload: &[u8]) -> u16` compute exact Nordic CRCs over address, 9-bit PCF, and payload, while `encode_frame_bits(frame: &EsbFrame, token: &TxPermitToken, out: &mut [u8; MAX_FRAME_BITS]) -> Result<usize, EsbError>` serialises an `EsbFrame` into bits.

### Multi-pipe receiver (`EsbRx`)

`EsbRx::new(cfg: EsbConfig)` initialises pipe 0 infallibly, accepts additional addresses via `add_pipe(&mut self, addr: EsbAddress) -> Result<u8, EsbError>` (returning `PipeTableFull` once all 6 pipes are active), and tracks reception statistics in `EsbRxStats`:

| `EsbRxStats` field | Counter meaning |
|---|---|
| `frames_ok` | Packets passing sync, length, CRC, and deduplication checks |
| `duplicates_dropped` | Packets dropped because `(pid, crc)` matched the previous packet on that pipe |
| `crc_errors` | Candidate frames failing `Crc8` or `Crc16` verification |
| `length_errors` | Candidate frames whose PCF `length` exceeded `32` bytes or mismatched `Fixed` mode |
| `sync_misses` | Scans that failed to locate a valid preamble and pipe address |

Successful decodes return `EsbFrame { pub pipe: u8, pub addr: EsbAddress, pub pcf: EsbPcf, pub payload: [u8; MAX_PAYLOAD_LEN], pub payload_len: u8, pub crc: u16, pub crc_mode: CrcMode }` with a `payload(&self) -> &[u8]` accessor.

Two receive paths exist on `EsbRx`:

- `decode_bits(&mut self, bits: &[u8]) -> Result<EsbFrame, EsbError>` searches the bit stream for a valid preamble and any configured pipe address. It skips checking preamble bits `0..2` to absorb initial radio AGC settling. It then requires an exact match on preamble bits `2..8` and the entire `24..=40`-bit address, checks duplicate `(pid, crc)` per pipe (`DuplicatePacket`), verifies CRC, and updates `EsbRxStats`. Calling `reset_dedup(&mut self)` clears saved `(pid, crc)` history.
- `decode_iq(&mut self, iq: &[IqSample], gfsk: &GfskConfig) -> Result<(EsbFrame, DemodStats), EsbError>` probes `4..=16` candidate fractional bit-timing start phases (bounded by `samples_per_bit()`). Before probing, `decode_iq` snapshots `self.stats()` into `saved_stats`, restoring it on non-delivering trial phases so unsuccessful phase probes never inflate `sync_misses` or distort counters. Once a phase returns `Ok(frame)` or `DuplicatePacket`, it updates cumulative stats once and returns immediately.

### Retransmission state machine (`EsbTx`)

Under `#[cfg(any(test, feature = "tx-lab"))]`, `esb.rs` provides `EsbTx`, managing packet ID (PID) sequencing, automatic retransmission backoff, and ACK payload parsing.

`EsbTxConfig` defines `max_retries: u8` (default `3`), `retry_delay_us: u32` (default `500`), and `pid_start: u8` (default `0`). `EsbTxState` tracks four explicit states:

- `EsbTxState::Idle`: Ready to accept a new transmit transaction.
- `EsbTxState::WaitAck { attempt: u8, remaining_backoff_us: u32, pid: u8, crc: u16 }`: Waiting for an acknowledgement frame with matching PID and non-colliding payload CRC.
- `EsbTxState::Acked { pid: u8, ack_payload: [u8; MAX_PAYLOAD_LEN], ack_len: u8 }`: Transaction succeeded, carrying any piggybacked ACK payload bytes.
- `EsbTxState::MaxRetriesExceeded { attempts: u8, pid: u8 }`: Exhausted `max_retries` without receiving a valid ACK.

Key methods on `EsbTx` enforce clean state and PID invariants:

- `new(esb: EsbConfig, tx_cfg: EsbTxConfig) -> Result<Self, EsbError>` validates `esb`.
- `begin_tx(&mut self, payload: &[u8], no_ack: bool, token: &TxPermitToken) -> Result<EsbFrame, EsbError>` checks that `self.state` is not `WaitAck` (`InvalidTxState`) and validates payload length against `PayloadMode::Fixed` or `MAX_PAYLOAD_LEN` (`InvalidPayloadLen`) **before** incrementing `next_pid`. Rejected calls therefore never skip PIDs. When `no_ack` is `true`, `state` returns to `Idle`; otherwise it enters `WaitAck`.
- `build_packet_bits(&mut self, payload: &[u8], no_ack: bool, token: &TxPermitToken, out_bits: &mut [u8; MAX_FRAME_BITS]) -> Result<(usize, EsbFrame), EsbError>` and `current_retransmit_bits(&self, token, out_bits) -> Result<usize, EsbError>` build air frames from `active_frame` so retransmissions keep identical PID and CRC values.
- `build_ack_bits(&self, pid: u8, ack_payload: &[u8], token: &TxPermitToken, out_bits: &mut [u8; MAX_FRAME_BITS]) -> Result<(usize, EsbFrame), EsbError>` passes `allow_empty_ack = true`, permitting `0`-byte ACKs even when `PayloadMode::Fixed(n > 0)` is active.
- `on_ack_received(&mut self, ack: &EsbFrame) -> Result<(), EsbError>` checks `WaitAck`, matching `ack.addr == self.esb.addr` and `ack.pcf.pid == pid`, and transitions to `EsbTxState::Acked`.
- `on_timeout_tick(&mut self, elapsed_us: u32, token: &TxPermitToken) -> Result<Option<EsbFrame>, EsbError>` decrements `remaining_backoff_us`, returning `Ok(Some(active_frame))` on retry or transitioning to `MaxRetriesExceeded` (`Ok(None)`) when retries exhaust.
- `modulate_packet(&mut self, payload, no_ack, gfsk: &GfskConfig, token: &TxPermitToken, out_iq) -> Result<(usize, EsbFrame), EsbError>` and `modulate_ack(&self, pid, ack_payload, gfsk: &GfskConfig, token: &TxPermitToken, out_iq) -> Result<(usize, EsbFrame), EsbError>` delegate frame bit encoding into `gfsk::modulate_bits` (`amplitude = 16_000`).

All eleven `EsbError` variants cover configuration, parsing, and TX FSM failures: `InvalidAddressLen`, `InvalidPayloadLen`, `InvalidRfChannel`, `PipeTableFull`, `NoSync`, `Truncated`, `CrcMismatch`, `DuplicatePacket`, `Gfsk(GfskError)`, `BufferTooSmall`, and `InvalidTxState`.

## ANT+ and ANT serial protocol (`ant.rs`)

`rust/openmac-ism24/src/ant.rs` implements both the 2.4 GHz over-the-air ANT/ANT+ GFSK burst frame format (`0xA6` and `0x78` sync bytes) and the host-to-chip ANT serial frame protocol (`0xA4`), alongside standard ANT+ Heart Rate, Bike Power, and Speed/Cadence profiles.

### Constants, message IDs, and device types

| Constant | Value | Role |
|---|---|---|
| `ANT_PLUS_RF_CHANNEL` | `57` | Standard ANT+ RF channel (`2457` MHz) |
| `ANT_PLUS_FREQ_MHZ` | `2457` | `2400 + 57` MHz centre frequency |
| `ANT_SERIAL_SYNC` | `0xA4` | UART / host serial message sync byte |
| `ANT_OTA_SYNC` | `0xA6` | Primary 2.4 GHz OTA burst sync byte |
| `ANT_OTA_SYNC_ALT` | `0x78` | Alternate OTA burst sync byte |
| `ANT_PAYLOAD_LEN` | `8` | Fixed 8-byte ANT data page payload |
| `ANT_BASE_TICK_HZ` | `32_768` | ANT channel period clock frequency (32.768 kHz) |
| `PERIOD_4HZ_TICKS` | `8192` | Nominal 4.00 Hz period in 32.768 kHz ticks |
| `PERIOD_8HZ_TICKS` | `4096` | Nominal 8.00 Hz period in 32.768 kHz ticks |
| `PERIOD_HR_TICKS` | `8070` | ANT+ Heart Rate ~4.06 Hz channel period |
| `PERIOD_BIKE_POWER_TICKS` | `8182` | ANT+ Bike Power ~4.005 Hz channel period |
| `PERIOD_SPEED_CADENCE_TICKS` | `8086` | ANT+ Speed & Cadence ~4.05 Hz channel period |
| `MAX_SERIAL_DATA_LEN` | `32` | Maximum payload data bytes in `AntSerialMsg` |
| `MAX_NETWORK_SLOTS` | `4` | Number of `AntNetworkKey` slots (`0..=3`) |
| `ANT_OTA_FRAME_BYTES` | `20` | Total bytes per OTA ANT burst frame (`160` bits) |
| `ANT_OTA_FRAME_BITS` | `160` | Exact on-air length of `AntOtaFrame` |
| `MAX_BURST_BYTES` | `64` | Maximum reassembled burst transfer buffer size |

Submodules expose standard constants for ANT+ profiles and serial messages:

- `device_type`: `HEART_RATE = 0x78` (120), `BIKE_POWER = 0x0B` (11), `BIKE_SPEED_CADENCE = 0x79` (121).
- `msg_id`: `CHANNEL_PERIOD = 0x43`, `CHANNEL_RF_FREQ = 0x45`, `NETWORK_KEY = 0x46`, `BROADCAST_DATA = 0x4E`, `ACKNOWLEDGED_DATA = 0x4F`, `BURST_TRANSFER_DATA = 0x50`.

### Network keys, OTA framing, and serial messages

For licensing and repository hygiene reasons, `openmac-ism24` embeds **zero** proprietary ANT+ network keys in source code. Users supply keys at runtime via `AntNetworkKey::new(bytes: [u8; 8])`. Calling `ota_tag(&self) -> u8` derives a 1-byte FNV-1a fold over the 8 key bytes starting from `0xA5` with multiplier `0x1B`, binding each OTA frame to its configured network key.

An encoded ANT OTA burst occupies `20` bytes (`160` bits) on air (with `AntOtaFrame` capturing the `19`-byte payload starting at `sync`):

| On-air byte offset | `AntOtaFrame` field | Role |
|---|---|---|
| `0` | *(wire preamble only)* | `0xAA` if `(sync & 0x80) != 0`, else `0x55` (skipped when scanning from `sync`) |
| `1` | `sync: u8` | Sync byte (`ANT_OTA_SYNC = 0xA6` or `ANT_OTA_SYNC_ALT = 0x78`) |
| `2` | `kind`, `burst_last`, `burst_seq` | Packed as `(kind << 6) \| (burst_last << 5) \| (burst_seq & 0x1F)` |
| `3` | `rf_channel: u8` | Channel offset `0..=125` (`2400 + rf_channel` MHz) |
| `4` | `network_tag: u8` | 1-byte tag returned by `AntNetworkKey::ota_tag()` |
| `5..7` | `device_number: u16` | Little-endian 16-bit ANT device identifier |
| `7` | `device_type: u8` | ANT+ device type identifier (`0x78`, `0x0B`, `0x79`) |
| `8` | `transmission_type: u8` | Transmission type descriptor |
| `9..17` | `payload: [u8; 8]` | Fixed 8-byte ANT data payload |
| `17` | `xor_checksum: u8` | Bytewise XOR checksum covering wire bytes `1..17` (`sync..=payload[7]`) |
| `18..20` | `crc16: u16` | Big-endian CRC-16-CCITT (`0x1021`, init `0xFFFF`) over wire bytes `1..18` |

`AntChannelConfig` configures `rf_channel: u8`, `period_ticks: u16`, `device_number: u16`, `device_type: u8`, `transmission_type: u8`, and `network_slot: u8`. Its `ant_plus(device_number, device_type, period_ticks)` 3-argument constructor sets `rf_channel = ANT_PLUS_RF_CHANNEL` (`57`), `transmission_type = 0x01`, and `network_slot = 0`. `rf_freq_mhz()` returns `2400 + rf_channel as u16`, `esp32s3_supported()` checks `2400..=2483`, and `rate_mhz_hz()` returns `ANT_BASE_TICK_HZ * 1000 / period_ticks as u32`.

`AntSerialMsg` handles host-format serial frames (`[0xA4][LEN][MSG_ID][DATA...][XOR_CHECKSUM]`) with `parse_serial_msg(bytes)` and `encode_serial_msg(&self, out)` validating checksum integrity and rejecting lengths exceeding `MAX_SERIAL_DATA_LEN` (`32`).

| `msg_id` constant | Hex value | Direction / Purpose |
| --- | --- | --- |
| `CHANNEL_PERIOD` | `0x43` | Configures 16-bit channel messaging period in `1/32_768` s ticks |
| `CHANNEL_RF_FREQ` | `0x45` | Sets RF offset `MHz = 2400 + channel` (`57 -> 2457` MHz for ANT+) |
| `NETWORK_KEY` | `0x46` | Installs caller-supplied 8-byte `AntNetworkKey` into slot `0..=3` |
| `BROADCAST_DATA` | `0x4E` | Unacknowledged 8-byte channel data page transfer |
| `ACKNOWLEDGED_DATA` | `0x4F` | Point-to-point 8-byte transfer requesting link acknowledgement |
| `BURST_TRANSFER_DATA` | `0x50` | Multi-packet sequenced transfer reassembled up to `MAX_BURST_BYTES` (`64`) |

### Receiver, burst reassembly, and period tracker

`AntPeriodTracker::new(period_ticks: u16)` synchronises against the 32.768 kHz ANT channel clock. Each call to `observe(&mut self, tick_32768: u32) -> u32` computes elapsed ticks from the previous observation using `wrapping_sub`, estimates `missed_events() -> u32` when intervals span multiple periods, tracks `last_drift_ticks() -> i32`, and predicts `next_expected_tick() -> Option<u32>`.

| Profile period constant | Ticks (`32_768` Hz) | Exact message rate | Typical sensor profile |
| --- | --- | --- | --- |
| `PERIOD_4HZ_TICKS` | `8192` | `4.000` Hz (`250.0` ms) | Generic 4 Hz ANT channel |
| `PERIOD_8HZ_TICKS` | `4096` | `8.000` Hz (`125.0` ms) | Generic 8 Hz high-rate channel |
| `PERIOD_HR_TICKS` | `8070` | `~4.060` Hz (`246.28` ms) | `device_type::HEART_RATE` (`0x78`) |
| `PERIOD_BIKE_POWER_TICKS` | `8182` | `~4.005` Hz (`249.69` ms) | `device_type::BIKE_POWER` (`0x0B`) |
| `PERIOD_SPEED_CADENCE_TICKS` | `8086` | `~4.052` Hz (`246.77` ms) | `device_type::BIKE_SPEED_CADENCE` (`0x79`) |

`AntRx::new(period_ticks: u16)` creates a receiver managing four network key slots (`set_network_key(slot, key)`), burst accumulation across sequenced `AntFrameKind::Burst` frames (`completed_burst(&self) -> &[u8]` up to `MAX_BURST_BYTES`), channel timing (`tracker()`, `observe_tick(tick_32768)`), and counters via `counters(&self) -> (u32, u32, u32)` returning `(frames_ok, checksum_errors, crc_errors)`.

`AntOtaFrame` stores twelve public fields (`sync`, `kind`, `burst_seq`, `burst_last`, `rf_channel`, `network_tag`, `device_number`, `device_type`, `transmission_type`, `payload`, `xor_checksum`, and `crc16`). Reception entry points cover every layer:

- `decode_ota_bytes(&mut self, bytes: &[u8]) -> Result<AntOtaFrame, AntError>` checks sync (`0xA6`/`0x78`), channel (`0..=125`), XOR checksum, CRC-16, and configured key `ota_tag` (`NetworkKeyMismatch`), and drives multi-frame burst reassembly.
- `decode_ota_bits(&mut self, bits: &[u8]) -> Result<AntOtaFrame, AntError>` aligns to `0xA6` or `0x78` across bit offsets `0..8`, packs bytes via `pack_bits_msb`, and delegates to `decode_ota_bytes`.
- `decode_ota_iq(&mut self, iq: &[IqSample], gfsk: &GfskConfig) -> Result<(AntOtaFrame, DemodStats), AntError>` demodulates the 1 Mbps `500` kHz deviation GFSK IQ burst and decodes the resulting frame.

When `tx-lab` or `#[cfg(test)]` is active, `encode_ota_bytes`, `encode_ota_bits`, and `modulate_ota` synthesise compliant `20`-byte (`160`-bit) ANT+ GFSK bursts.

`AntError` defines eleven variants: `NoSync`, `Truncated`, `ChecksumMismatch`, `CrcMismatch`, `NetworkKeyMismatch`, `InvalidNetworkSlot`, `InvalidRfChannel`, `InvalidPage`, `BurstError`, `BufferTooSmall`, and `Gfsk(GfskError)`.

### ANT+ device data profiles

`ant.rs` ships complete encoders and decoders for the three most common fitness and telemetry ANT+ profiles, carefully preserving bit-exact page parsing and rollover math:

- **Heart Rate (`HeartRateData`)**: `decode(data: &[u8; 8])` extracts `page` (bits `0..=6`), `page_change_toggle` (bit `7`), `beat_time_1024` (`1/1024` s LE at bytes `4..=5`), `beat_count` (byte `6`), and `computed_bpm` (byte `7`). Profile-specific decoders extract `manufacturer_id` / `serial_upper` (Page `2`), `hw_version` / `sw_version` / `model_number` (Page `3`), and `manufacturer_specific` / `prev_beat_time_1024` (Page `4`). Helper methods `rr_interval_ms(&self, prev)` and `page4_rr_ms(&self)` handle `u16` rollover via `wrapping_sub`, converting `(dt * 1000) / 1024` ms. `encode_hr_data(&hr)` serialises pages `0, 2, 3, 4` back to 8 bytes.
- **Bike Power Page 0x10 (`BikePowerPage10`)**: `decode(data: &[u8; 8])` validates `data[0] == 0x10` (`InvalidPage` otherwise) and parses `event_count`, `pedal_power_raw` (`0xFF` = unused), `instantaneous_cadence_rpm: Option<u8>`, `accumulated_power_w`, and `instantaneous_power_w`. `average_power_w(&self, prev: &Self) -> Option<u16>` computes `dp / de` across 16-bit counter wrap-around. `encode_bike_power_page10(&p)` encodes Page `0x10` payloads.
- **Speed and Cadence (`SpeedCadenceData` + `SpeedCadenceCalc`)**: `decode(data: &[u8; 8])` parses `cadence_event_time_1024`, `crank_rev_count`, `speed_event_time_1024`, and `wheel_rev_count`. `compute_deltas(&self, prev: &Self, wheel_circumference_mm: u32) -> SpeedCadenceCalc` handles 16-bit rollover across ticks (`1/1024` s) and revolution counters, returning `{ speed_mps_x100, speed_kph_x100, cadence_rpm_x10, wheel_rev_delta, crank_rev_delta }`. `encode_speed_cadence(&sc)` creates 8-byte sensor pages.

| Heart Rate page | Extracted fields (`HeartRateData`) | Byte offsets in 8-byte payload |
| --- | --- | --- |
| Page `0` (Default) | Common page tag, `beat_time_1024`, `beat_count`, `computed_bpm` | `0` (`page`/`toggle`), `4..=5` (`beat_time_1024`), `6` (`beat_count`), `7` (`computed_bpm`) |
| Page `2` (Manufacturer) | `manufacturer_id: Option<u8>`, `serial_upper: Option<u16>` LE | `1` (`mfg_id`), `2..=3` (`serial_upper`) |
| Page `3` (Product) | `hw_version`, `sw_version`, `model_number` | `1` (`hw`), `2` (`sw`), `3` (`model`) |
| Page `4` (Previous beat) | `manufacturer_specific`, `prev_beat_time_1024` (`page4_rr_ms()`) | `1` (`mfg_specific`), `2..=3` (`prev_beat_time_1024`) |

### Host `tx-lab` loopback example (`EsbTx` and `EsbRx`)

```rust title="ESB 2 Mbps TX/RX ACK payload loopback under feature = tx-lab"
use openmac_ism24::esb::{CrcMode, EsbAddress, EsbConfig, EsbDataRate, EsbRx, EsbTx, EsbTxConfig, PayloadMode};
use openmac_ism24::gfsk::GfskConfig;
use openmac_ism24::{IqSample, TxPermitToken};

let permit = TxPermitToken::for_lab();
let addr = EsbAddress::from_on_air_msb(&[0xE7, 0xD3, 0xA9, 0x11, 0x22])?;
let cfg = EsbConfig {
    addr,
    payload_mode: PayloadMode::Dynamic,
    crc_mode: CrcMode::Crc16,
    rate: EsbDataRate::Rate2Mbps,
    rf_channel: 40,
};
let gfsk_cfg = GfskConfig::esb_2m(8_000_000, 320_000, true)?;

let mut tx = EsbTx::new(cfg, EsbTxConfig::default())?;
let mut rx = EsbRx::new(cfg);

let mut tx_iq = [IqSample::new(0, 0); 2048];
let (n_tx, tx_frame) = tx.modulate_packet(b"CMD", false, &gfsk_cfg, &permit, &mut tx_iq)?;
let (rx_frame, _stats) = rx.decode_iq(&tx_iq[..n_tx], &gfsk_cfg)?;
assert_eq!(rx_frame.payload(), b"CMD");

let mut ack_iq = [IqSample::new(0, 0); 2048];
let (n_ack, _ack_tx) = tx.modulate_ack(tx_frame.pcf.pid, b"OK", &gfsk_cfg, &permit, &mut ack_iq)?;
let (ack_frame, _ack_stats) = rx.decode_iq(&ack_iq[..n_ack], &gfsk_cfg)?;
tx.on_ack_received(&ack_frame)?;
```

## Host CLI and Core 1 capture pipeline (`radio_cli.rs`)

In `rust/openmac-app/src/radio_cli.rs`, `cli_handle_ism(args)` wires interactive hardware reception directly into `openmac-ism24` on Core 1 without any custom DMA capture fork:

- **Default command arguments**: `ism esb <mhz> [1|2] [ms]` tunes `2400..=2483` MHz, sets `rate_mbps` (`1` or `2`), and runs `1..=5` Bank 2 captures (`ms.clamp(1, 5)`). `ism ant [ch] [ms]` tunes `2400 + ch` MHz (default `ANT_PLUS_RF_CHANNEL = 57`, `2457` MHz) across valid ESP32-S3 channels `0..=83`.
- **ESP32-S3 capture geometry**: On Core 1 (`RADIO_TASK_STACK = 16_384` bytes), `run_ism_esb` and `run_ism_ant` capture `DUMP_BURST_MAX_WORDS` raw `16 MS/s` samples into PSRAM (`capture_raw_16m_iq` negates `Q` once in-place) and run demodulators at native `16 MS/s` (`invert_q = false`) without boxcar aliasing.
- **ESB and ANT+ demodulation strategies**: `run_ism_esb` runs raw `GfskDemodulator::demodulate_at_phase` (`200` kHz deviation at `1` Mbps, `320` kHz deviation at `2` Mbps) reporting signal diagnostics with no pipe address configured. `run_ism_ant` invokes `AntRx::decode_ota_iq` using `GfskConfig::ant_1m(16_000_000, false)` (`ANT_PLUS_RF_CHANNEL = 57`, `PERIOD_4HZ_TICKS`) and leaves key slots empty (`no ANT+ network key hardcoded`).
- **Telemetry**: Both commands report `rms_dbfs_x10`, `peak_dbfs_x10`, decoded pipe/PID/length/bytes for ESB, or device number/type/page for ANT+, plus `S_LAST_TASK_HWM`.

## Integration test verification (`ism24_loopback.rs`)

`rust/openmac-ism24/tests/ism24_loopback.rs` validates the full baseband and protocol surface under host tests:

- **Channel impairments**: Helper functions inject deterministic AWGN (`20` dB SNR), `±55` kHz CFO, fractional sample delays (up to `0.5` samples), `iq_dc` bias offsets, and spectral inversion (`I - jQ`) into synthetic GFSK waveforms.
- **ESB loopback matrix**: Tests verify `1` Mbps (`160`, `250` kHz) and `2` Mbps (`320`, `500` kHz) across `3`-, `4`-, and `5`-byte addresses (`from_on_air_msb`, `from_register_lsb`), `Crc8`/`Crc16`, `Dynamic`/`Fixed` payloads (`0..=32` B), 6-pipe demuxing, preamble tolerance, deduplication, and `EsbTx` ACK/retry handling.
- **TX state guard regressions**: Explicit assertions prove `begin_tx` during `WaitAck` or with invalid fixed payload lengths returns `Err(...)` without advancing `next_pid`, `build_ack_bits` accepts 0-byte ACKs under `PayloadMode::Fixed(8)`, and `modulate_bits_scaled` rejects `amplitude <= 0`.
- **ANT+ loopback matrix**: Tests verify `0xA6` and `0x78` sync detection, Broadcast, Acknowledged, and multi-frame Burst transfers (`48`-byte burst), `NetworkKeyMismatch` rejection, `AntSerialMsg` checksum validation, and 16-bit rollover edge cases across `HeartRateData`, `BikePowerPage10`, and `SpeedCadenceCalc`.
