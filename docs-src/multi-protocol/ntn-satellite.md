---
title: NTN Satellite (3GPP Rel-17, Iridium, Inmarsat)
summary: Source-verified reference for openmac-ntn, covering 3GPP NTN n255/n256 and Iridium/Inmarsat bands, WGS84/Kepler orbit propagation, SIB19 UPER codecs, BCH(31,21) IRA bursts, and TX/RX Doppler pre-compensation.
section: multi-protocol
order: 60
icon: globe
audience: developers
status: stable
---

`openmac-ntn` implements Non-Terrestrial Network (NTN) downlink geometry, orbital kinematics, 3GPP Release-17 `SIB19` Packed Encoding Rules (UPER) codecs, Iridium Ring Alert (IRA) DQPSK burst reception and synthesis, and Doppler ramp compensation across four satellite bands. On ESP32-S3 hardware, the RFPLL `div56` range (`2000` to `2200` MHz) directly receives the 3GPP NTN **n256 S-band** downlink (`2170..=2200` MHz). By contrast, L-band NTN **n255** (`1525..=1559` MHz), **Iridium** (`1616..=1626.5` MHz), and **Inmarsat BGAN** (`1525..=1559` MHz) operate via offline baseband files, external L-band converters, or `tx-lab` loopback.

Every formula, struct, UPER bit field, error enum, and loopback check below is verified against `rust/openmac-ntn/src/*.rs`, `rust/openmac-ntn/tests/ntn_loopback.rs`, and `rust/openmac-app/src/radio_cli.rs`.

## Crate root and error types (`lib.rs`, `error.rs`, `math.rs`)

`rust/openmac-ntn/src/lib.rs` defines a `#![no_std]` crate exporting seven public modules (`bands`, `error`, `math`, `monitor`, `mss_burst`, `orbit`, `sib19`) alongside the `tx-lab` guard token `TxPermitToken::lab_loopback()` (`#[cfg(any(test, feature = "tx-lab"))]`).

`rust/openmac-ntn/src/error.rs` unifies all crate errors in `NtnError` (13 variants):

| `NtnError` variant | Originating subsystem / failure reason |
|---|---|
| `UnsupportedHardwareBand` | Frequency outside `[2000.0, 2200.0]` MHz `div56` window or host-IQ-only band |
| `InvalidConfig` | Invalid `MssModemConfig`, monitor parameter, Doppler ramp arg, or TX amplitude (`<= 0`) |
| `InvalidOrbit` | Invalid Keplerian element (`eccentricity >= 1.0`, `a <= WGS84_A_M`) or non-finite time |
| `InvalidGeometry` | Out-of-bounds geodetic coordinates or degenerate (`< 1.0` m) slant range |
| `InvalidSib19` | Malformed ASN.1 UPER framing (`extended == true`, missing ephemeris, invalid enum) |
| `BufferTooSmall` | Caller-provided slice too short for encoded UPER bytes or output IQ samples |
| `BitStreamEof` | `UperReader` reached end of input buffer early |
| `InvalidRange` | Out-of-range frequency, Iridium channel (`> 251`), UPER field, or `bch31_21` word |
| `SyncNotFound` | IRA preamble tone coherence or `MSS_UW_BPSK` unique word correlation missed |
| `FecUncorrectable` | `BCH(31,21)` syndrome indicates more than 2 bit errors or payload parity failed |
| `InvalidBurst` | `RingAlertPayload` fields violate range bounds (`sat_id > 127`, `beam_id > 63`, etc.) |
| `ValidityExpired` | `SIB19` uplink synchronisation duration (`T430`) has expired or no step completed |
| `TxNotPermitted` | Transmit operation attempted without a valid lab capability permit |

`rust/openmac-ntn/src/math.rs` eliminates `std` and `libm` dependencies by providing all 21 pure-core `f64` and `f32` geometric primitives:

| Function / Constant | Precision / Range | Primary consumers |
| --- | --- | --- |
| `PI_F64`, `TAU_F64`, `FRAC_PI_2_F64`, `FRAC_PI_4_F64`, `DEG_TO_RAD`, `RAD_TO_DEG` | IEEE-754 `f64` constants | Geodetic conversions, Keplerian elements, orbital angles |
| `abs_f64`, `floor_f64`, `round_i64` | Exact scalar helpers | UPER integer quantisation in `sib19.rs` |
| `wrap_pi_f64`, `wrap_tau_f64` | Periodic reduction to `(-pi, pi]` and `[0, 2*pi)` | Mean/eccentric anomaly solver and DQPSK TX phase wrapping |
| `sqrt_f64`, `sqrt_f32` | Newton-Raphson iterations from IEEE seed | Slant range magnitude, elevation cosine, RRC normalisation |
| `sin_cos_f64`, `sin_f64`, `cos_f64`, `sin_cos_f32` | High-order range-reduced polynomials | ECEF/ENU rotation, Doppler ramp mixing, coarse FFT twiddles |
| `atan2_f64`, `atan2_f32`, `asin_f64`, `acos_f64` | Quadrant-folded rational/series approximations | Topocentric elevation/azimuth angles and DQPSK phase differential |

## Satellite bands and orbit profiles (`bands.rs`)

`rust/openmac-ntn/src/bands.rs` defines the ESP32-S3 RFPLL `div56` hardware window (`ESP32S3_DIV56_MIN_MHZ = 2000.0`, `ESP32S3_DIV56_MAX_MHZ = 2200.0`), four satellite bands (`BandId`), and four canonical orbit profiles (`OrbitProfile`).

| `BandId` / Static `BandSpec` | UL (MHz) | DL (MHz) | Raster / Channel | ESP32-S3 RX |
|---|---|---|---|---|
| `BandId::N256SBand` (`BAND_N256_S`) | `1980.0..=2010.0` | `2170.0..=2200.0` | `100.0` kHz | Yes (`2170..=2200` MHz) |
| `BandId::N255LBand` (`BAND_N255_L`) | `1626.5..=1660.5` | `1525.0..=1559.0` | `100.0` kHz | No (external L-band RX) |
| `BandId::IridiumLBand` (`BAND_IRIDIUM_L`) | `1616.0..=1626.5` | `1616.0..=1626.5` | `41.6667` kHz (`252` ch) | No (external L-band RX) |
| `BandId::InmarsatBganLBand` (`BAND_INMARSAT_BGAN_L`) | `1626.5..=1660.5` | `1525.0..=1559.0` | `200.0` kHz | No (external L-band RX) |

`ALL_BANDS: [BandSpec; 4]` and `band_spec(id: BandId) -> &'static BandSpec` expose band descriptors carrying `id`, `name`, `dl_min_mhz`, `dl_max_mhz`, `ul_min_mhz`, `ul_max_mhz`, `channel_raster_khz`, `dl_esp32s3_supported`, `ul_esp32s3_supported`, and `modulation_summary`. Helper `BandSpec::require_esp32s3_dl(&self, freq_mhz: f64) -> NtnResult<()>` verifies `freq_mhz` lies within `[dl_min_mhz, dl_max_mhz]` (`InvalidRange` otherwise) and `[2000.0, 2200.0]` (`UnsupportedHardwareBand` otherwise).

`iridium_channel_freq_mhz(channel: u16) -> NtnResult<f64>` validates `channel <= 251` (`NtnError::InvalidRange` if larger) and computes `1616.0 + (channel as f64 + 0.5) * (41_666.666_666_666_664 / 1000.0)` MHz, centring channel `251` inside `1616..=1626.5` MHz.

`OrbitProfile` defines four reference constellations with closed-form timing and Doppler helpers computed directly from WGS84 radius and `MU_EARTH_M3_S2`:

| `OrbitProfile` variant | `altitude_m` | `orbital_radius_m` | `orbital_speed_m_s` | `orbital_period_s` | `service_rtt_range_ms` |
|---|---|---|---|---|---|
| `OrbitProfile::Leo600km` | `600_000.0` m | `6_978_137.0` m | `~7_557.8` m/s | `~5_801.4` s | `4.00` to `18.88` ms |
| `OrbitProfile::Leo1200km` | `1_200_000.0` m | `7_578_137.0` m | `~7_252.4` m/s | `~6_565.0` s | `8.01` to `27.27` ms |
| `OrbitProfile::Meo8000km` | `8_000_000.0` m | `14_378_137.0` m | `~5_265.2` m/s | `~17_158.1` s | `53.37` to `85.99` ms |
| `OrbitProfile::Geo35786km` | `35_786_000.0` m | `42_164_137.0` m | `~3_074.7` m/s | `~86_164.1` s | `238.7` to `277.9` ms |

Every `OrbitProfile` exposes nine methods: `altitude_m`, `orbital_radius_m`, `default_inclination_deg` (`86.4`, `55.0`, `45.0`, `0.0`), `ul_sync_validity_s` (`15`, `30`, `120`, `900`), `typical_k_offset_ms` (`25`, `45`, `120`, `540`), `orbital_speed_m_s`, `orbital_period_s`, `max_doppler_hz(carrier_hz, min_elevation_deg)`, and `service_rtt_range_ms() -> (f64, f64)`.

Comparing `OrbitProfile` extremes across bands explains why receiver front-ends differ sharply between LEO and GEO passes:

- **`Leo600km` at S-band (`2.18` GHz)**: High orbital velocity (`~7.56` km/s) produces `±44..52` kHz peak Doppler and `400..700` Hz/s Doppler rate over a ground observer (`-27.47°, 153.02°`), while RTT varies rapidly between `~4` ms (zenith) and `~14` ms (low elevation).
- **`Leo600km` at L-band (`1.62` GHz)**: Peak Doppler scales linearly with carrier frequency (`±33..39` kHz), fitting comfortably inside `MssModemConfig`'s `40` kHz CLI search grid at `200` kHz sample rate.
- **`Geo35786km`**: Sub-satellite geometry fixes slant delay inside `238..280` ms (`ta_common_us` exceeding `238_000` us) with negligible orbital Doppler shift, placing pressure on `SIB19` timing-advance range rather than AFC slew rates.

## WGS84 kinematics, Keplerian orbits, and Doppler ramps (`orbit.rs`)

`rust/openmac-ntn/src/orbit.rs` converts Earth-Centred Earth-Fixed (ECEF) vectors, geodetic coordinates, Keplerian elements, and numeric RK4 ephemeris propagators into instantaneous range, Doppler shift, Doppler rate, and 3GPP timing advance (`TA`).

### Geodetic and orbital constants

| Constant | Value | Meaning |
|---|---|---|
| `WGS84_A_M` | `6_378_137.0` | WGS84 semi-major Earth radius (m) |
| `WGS84_F` | `1.0 / 298.257_223_563` | WGS84 flattening factor |
| `WGS84_E2` | `WGS84_F * (2.0 - WGS84_F)` | First eccentricity squared |
| `MU_EARTH_M3_S2` | `3.986_004_418e14` | Earth standard gravitational parameter (`GM`, m^3/s^2) |
| `OMEGA_EARTH_RAD_S` | `7.292_115e-5` | Sidereal Earth rotation rate (rad/s) |
| `SPEED_OF_LIGHT_M_S` | `299_792_458.0` | Vacuum speed of light (m/s) |
| `LTE_TS_HZ` | `30_720_000.0` | LTE / NR `Ts` sampling rate (`30.72` MHz) |
| `LTE_TS_S` | `1.0 / 30_720_000.0` | LTE basic time unit (~`32.55` ns) |
| `NR_TC_HZ` | `1_966_080_000.0` | 3GPP 5G NR `Tc` time unit (`64 * LTE_TS_HZ`) |

### Coordinate, propagation, and geometry types

- `Vec3 { pub x: f64, pub y: f64, pub z: f64 }` implements `add`, `sub`, `scale`, `dot`, `cross`, `norm_sq`, and `norm`.
- `EcefState { pub pos_m: Vec3, pub vel_m_s: Vec3 }` stores position and velocity in WGS84 ECEF coordinates.
- `GeodeticPos { pub lat_deg: f64, pub lon_deg: f64, pub alt_m: f64 }` provides `new` (checking latitude in `[-90, 90]`) and `to_ecef(&self) -> Vec3` using the closed-form WGS84 prime vertical radius `N = WGS84_A_M / sqrt(1 - WGS84_E2 * sin^2(lat))`.
- `KeplerOrbit` holds six classical elements (`semi_major_axis_m`, `eccentricity`, `inclination_rad`, `raan_rad`, `arg_perigee_rad`, `mean_anomaly_0_rad`). `KeplerOrbit::from_profile(profile, raan_deg, mean_anomaly_0_deg)` builds a circular orbit from `OrbitProfile`; `KeplerOrbit::new(...)` validates eccentricity `< 1.0` and semi-major axis `> WGS84_A_M` (`InvalidOrbit`); `mean_motion_rad_s()` returns `sqrt(mu / a^3)`; `period_s()` returns `2 * pi / n`; and `propagate_ecef(&self, t_s: f64) -> NtnResult<EcefState>` solves Kepler's equation (`M = E - e sin E`) via Newton-Raphson iteration and rotates perifocal position/velocity into rotating ECEF accounting for `OMEGA_EARTH_RAD_S * t_s`.
- `propagate_ecef_state(epoch_state: &EcefState, dt_s: f64) -> NtnResult<EcefState>` integrates two-body gravity plus Coriolis (`-2 w x v`) and centrifugal (`-w x (w x r)`) forces in rotating ECEF using fixed-step 4th-order Runge-Kutta (RK4, `<= 2000` steps), enabling sub-2-metre agreement against analytical `KeplerOrbit` propagation over `SIB19` validity horizons.

Calling `compute_link_geometry(ue: &GeodeticPos, sat: &EcefState, carrier_hz: f64, ta_common_us: f64, min_elevation_deg: f64) -> NtnResult<LinkGeometry>` projects the ECEF line-of-sight vector into the user's topocentric East-North-Up (ENU) basis (`asin(up / range)` for `elevation_deg` and `atan2(east, north)` wrapped to `[0, 360)` for `azimuth_deg`). Even when the satellite lies below `min_elevation_deg`, `compute_link_geometry` returns valid range, Doppler, and timing numbers with `visible = false` so pass trackers can predict acquisition-of-signal windows. Its output populates all 13 fields of `LinkGeometry`:

| `LinkGeometry` field | Type / Units | Meaning |
|---|---|---|
| `slant_range_m` | `f64` (m) | Slant distance between UE and satellite |
| `range_rate_m_s` | `f64` (m/s) | Line-of-sight velocity (`v_sat . u_los`) |
| `range_accel_m_s2` | `f64` (m/s^2) | Radial acceleration along line of sight |
| `elevation_deg` | `f64` (deg) | Topocentric elevation above local WGS84 tangent plane |
| `azimuth_deg` | `f64` (deg) | Topocentric azimuth clockwise from local true North |
| `one_way_delay_ms` | `f64` (ms) | `(slant_range_m / SPEED_OF_LIGHT_M_S) * 1000.0` |
| `rtt_ms` | `f64` (ms) | `2.0 * one_way_delay_ms` (service-link RTT) |
| `ta_ue_ts` | `i64` (`Ts`) | UE-specific service-link TA in `30.72` MHz `Ts` units |
| `ta_common_ts` | `i64` (`Ts`) | Common timing advance (`ta_common_us`) in `Ts` units |
| `ta_total_ts` | `i64` (`Ts`) | Total NTN timing advance (`ta_ue_ts + ta_common_ts`) |
| `doppler_hz` | `f64` (Hz) | `-range_rate_m_s * carrier_hz / SPEED_OF_LIGHT_M_S` |
| `doppler_drift_hz_s` | `f64` (Hz/s) | `-range_accel_m_s2 * carrier_hz / SPEED_OF_LIGHT_M_S` |
| `visible` | `bool` | `true` when `elevation_deg >= min_elevation_deg` |

### Timing advance and propagation delay conversion

Because 3GPP NTN terminals must pre-advance uplink slots against the full transparent or regenerative satellite round-trip delay, `compute_link_geometry` converts propagation delay cleanly into 3GPP timing advance ticks:

- `one_way_delay_ms = (slant_range_m / SPEED_OF_LIGHT_M_S) * 1000.0` and `rtt_ms = 2.0 * one_way_delay_ms`.
- `ta_ue_ts = round_i64((rtt_ms * 1e-3) * LTE_TS_HZ)` (`30.72` MHz basic unit; note `NR_TC_HZ = 4096.0 * 480_000.0 = 64 * LTE_TS_HZ` is also exported in `orbit.rs`).
- `ta_common_ts = round_i64((ta_common_us * 1e-6) * LTE_TS_HZ)` and `ta_total_ts = ta_ue_ts.saturating_add(ta_common_ts)`.

### RX and TX Doppler ramp compensation (`apply_doppler_ramp` vs `apply_doppler_ramp_tx`)

`orbit.rs` splits RX compensation and TX pre-compensation into two functions whose Q-channel handling reflects the shared `I - jQ` conjugation rule:

- `apply_doppler_ramp(input: &[Iq16], sample_rate_hz: f64, f_d_hz: f64, df_dt_hz_s: f64, invert_q: bool, output: &mut [Iq16]) -> NtnResult<usize>` mixes each incoming `Iq16` sample (applying `invert_q` at input if true) by `exp(j * 2*pi*(f_d_hz * t + 0.5 * df_dt_hz_s * t^2))`, using fractional cycle reduction before scaling by `TAU_F64`.
- `apply_doppler_ramp_tx(input: &[Iq16], sample_rate_hz: f64, f_d_hz: f64, df_dt_hz_s: f64, invert_output_q: bool, output: &mut [Iq16]) -> NtnResult<usize>` treats `input` as standard `I + jQ`, applies rotation first, and applies `invert_output_q` (`-out_q`) **only to the final output Q sample**. Applying `invert_output_q` before rotation would reverse the sign of `df_dt_hz_s` and `f_d_hz` on the wire.

```text
RX:  raw (I, Q) ─▶ invert_q (if set) ─▶ multiply e^{-j φ(t)} ─▶ compensated IQ
TX:  baseband (I, Q) ─▶ multiply e^{+j φ(t)} ─▶ invert_q on Q_out (if set) ─▶ TX IQ16
```

## 3GPP Release-17 SIB19 UPER codec (`sib19.rs`)

`rust/openmac-ntn/src/sib19.rs` encodes and decodes 3GPP TS 38.331 `SIB19-r17` Assistance Information in unaligned PER (UPER), using exact 3GPP quantisation steps and bit widths.

### Quantisation steps and field limits

| Constant | Value | 3GPP TS 38.331 semantics |
|---|---|---|
| `EPHEM_POS_MIN` / `MAX` / `STEP_M` | `-33_554_432` / `33_554_431` / `1.3` m | 26-bit signed ECEF position (`PositionStateVector-r17`) |
| `EPHEM_VEL_MIN` / `MAX` / `STEP_M_S` | `-131_072` / `131_071` / `0.06` m/s | 19-bit signed ECEF velocity (`VelocityStateVector-r17`) |
| `TA_COMMON_MAX_RAW` / `STEP_US` | `66_820_800` / `4.072e-3` us | 26-bit common TA (`ta-Common-r17` in `4.072` ns steps) |
| `TA_DRIFT_MIN_RAW` / `MAX_RAW` / `STEP_PPB_S` | `-257_303` / `257_303` / `0.2` | 19-bit linear TA drift (`ta-CommonDrift-r17` in `0.2` ppb/s steps) |
| `K_OFFSET_MIN` / `MAX` | `1` / `1023` | 10-bit `cellSpecificKoffset-r17` scheduling offset (ms) |
| `K_MAC_MIN` / `MAX` | `1` / `512` | 10-bit `kmac-r17` feeder-link MAC offset (ms) |
| `UL_SYNC_VALIDITY_SECONDS` | `[5, 10, 15, 20, 25, 30, 35, 40, 45, 50, 55, 60, 120, 180, 240, 900]` | 4-bit enumerated `ntn-UlSyncValidityDuration-r17` (`T430`) LUT |

Bit-level UPER primitives `UperWriter` and `UperReader` handle arbitrary bit widths `write_bits(val, num_bits)`, `write_bool(b)`, `write_constrained_u64(val, min, max)`, `write_constrained_i64(val, min, max)`, `read_bits`, `read_bool`, `read_constrained_u64`, and `read_constrained_i64` without heap allocation.

### SIB19 message structs

- `EpochTime { pub sfn: u16, pub subframe: u8 }`: Optional `0..=1023` SFN (10 bits) and `0..=9` subframe (4 bits) validated via `EpochTime::new(sfn, subframe)`.
- `Polarization { Rhcp = 0, Lhcp = 1, Linear = 2 }`: 2-bit enumerated service-link polarisation tags bundled inside `PolarizationInfo { pub dl: Option<Polarization>, pub ul: Option<Polarization> }`.
- `Sib19Ephemeris { pub position_x: i32, position_y: i32, position_z: i32, velocity_vx: i32, velocity_vy: i32, velocity_vz: i32 }`: Quantises `EcefState` into `1.3` m / `0.06` m/s integer units (`from_ecef_state`, `to_ecef_state`, `validate`).
- `Sib19`: Assistance payload storing `epoch_time: Option<EpochTime>`, `ntn_ul_sync_validity_duration_s: u16`, `k_offset_ms: u16`, `k_mac_ms: Option<u16>`, `ephemeris_ecef: Option<Sib19Ephemeris>`, `ta_common_us: f64`, `ta_common_drift_ppb_s: f64`, `cell_specific_koffset: u16`, and `polarization_info: Option<PolarizationInfo>`.

Key methods on `Sib19`:

- `validate(&self) -> NtnResult<()>` verifies `ntn_ul_sync_validity_duration_s` appears in `UL_SYNC_VALIDITY_SECONDS`, checks `k_offset_ms == cell_specific_koffset` inside `1..=1023`, checks `k_mac_ms` in `1..=512`, validates `ephemeris_ecef`, and confirms `ta_common_raw()` (`0..=66_820_800`) and `ta_common_drift_raw()` (`±257_303`) fit spec ranges.
- `encode_uper(&self, out: &mut [u8]) -> NtnResult<usize>` and `decode_uper(bytes: &[u8]) -> NtnResult<Self>` pack/unpack complete `SIB19` payloads into compact buffers (at most `32` bytes for typical LEO ephemeris messages).
- `predict_link(&self, ue: &GeodeticPos, carrier_hz: f64, dt_s: f64, min_elevation_deg: f64) -> NtnResult<LinkGeometry>` rejects `dt_s > ntn_ul_sync_validity_duration_s` with `Err(NtnError::ValidityExpired)`, propagates `ephemeris_ecef` via `propagate_ecef_state`, advances `ta_common_us` by `ta_common_drift_ppb_s * 1e-3 * dt_s`, and calls `compute_link_geometry`.

| UPER field / helper | Bit width | Encoding range & quantisation |
| --- | --- | --- |
| Extension + presence bitmap | `1 + 4` bits | `extended = 0`, flags for `epoch_time`, `k_mac_ms`, `ephemeris_ecef`, `polarization_info` |
| `epoch_time` (`sfn`, `subframe`) | `10 + 4` bits | `0..=1023` SFN and `0..=9` subframe (when present) |
| `ntn_ul_sync_validity_duration_s` | `4` bits | Enumerated index into `UL_SYNC_VALIDITY_SECONDS` (`5..=900` s) |
| `cell_specific_koffset` / `k_mac_ms` | `10 + 10` bits | Constrained `1..=1023` ms (`k-Offset`) and optional `1..=512` ms (`k-Mac`) |
| `ta_common_raw` | `26` bits | Unsigned `0..=66_820_800` in `4.072e-3` us (`4.072` ns) steps |
| `ta_common_drift_raw` | `19` bits | Signed `-257_303..=257_303` in `0.2` ppb/s steps |
| `ephemeris_ecef` (`X/Y/Z`, `VX/VY/VZ`) | `3*26 + 3*19` bits | Signed ECEF position (`1.3` m) and velocity (`0.06` m/s) |
| `polarization_info` (`dl`, `ul`) | `2 + 4` bits | Presence bits plus `Rhcp`, `Lhcp`, or `Linear` tags (when present) |

## Iridium Ring Alert (IRA) burst modem (`mss_burst.rs`)

`rust/openmac-ntn/src/mss_burst.rs` implements physical-layer DQPSK bursts and `BCH(31,21)` forward error correction for Iridium-style Mobile Satellite Service (MSS) paging frames.

### Physical and coding parameters

| Constant | Value | Meaning |
|---|---|---|
| `MSS_SYMBOL_RATE_HZ` | `25_000.0` | DQPSK symbol rate (`25` ksymbols/s = `50` kbps raw) |
| `MSS_CHANNEL_RASTER_HZ` | `41_666.666_666_666_664` | Iridium FDMA channel spacing (`41.67` kHz) |
| `MSS_FRAME_DURATION_MS` | `90.0` | Iridium TDMA frame period (`90` ms) |
| `MSS_BURST_DURATION_MS` | `8.28` | Nominal IRA downlink burst window (`207` symbols) |
| `MSS_UW_SYMS` | `12` | BPSK-mapped 12-symbol Unique Word (`MSS_UW_BPSK`) |
| `MSS_BCH_BLOCKS` | `8` | Eight `BCH(31,21)` codewords per IRA payload |
| `MSS_BCH_N` / `MSS_BCH_K` | `31` / `21` | `2`-error-correcting BCH block parameters (`d_min = 5`) |
| `MSS_PAYLOAD_CODED_BITS` | `248` | `8 * 31` encoded payload bits |
| `MSS_PAYLOAD_SYMS` | `124` | `248 / 2` DQPSK payload symbols |
| `MSS_BCH_GEN_POLY` | `0x769` | Primitive binary polynomial `(1 + x + x^3 + x^5 + ...)` degree 10 |

The 12-symbol unique word `MSS_UW_BPSK: [i8; 12]` equals `[-1, 1, -1, -1, 1, -1, 1, 1, 1, -1, -1, 1]`, starting with `-1` to create an immediate transition out of the `+1` tone preamble, preceded by `PreambleLen::Short16` (`16` symbols, `152` total) or `PreambleLen::Long64` (`64` symbols, `200` total).

```text
Short16 IRA burst: [ 16 CW preamble ] [ 12 UW BPSK ] [ 124 DQPSK payload (248 b = 8 x BCH(31,21)) ] = 152 syms (6.08 ms)
Long64  IRA burst: [ 64 CW preamble ] [ 12 UW BPSK ] [ 124 DQPSK payload (248 b = 8 x BCH(31,21)) ] = 200 syms (8.00 ms)
```

### Configuration bound mismatch: `MssModemConfig` vs `radio_cli.rs`

`MssModemConfig` exposes four public fields:

- `sample_rate_hz: f64` (requires `sample_rate_hz >= MSS_SYMBOL_RATE_HZ * 2.0`, i.e. `>= 50_000.0` Hz; `200_000.0` Hz recommended)
- `preamble_len: PreambleLen` (`Short16` or `Long64`)
- `invert_q: bool`
- `max_doppler_search_hz: f32`

Calling `MssModemConfig::validate(&self) -> NtnResult<()>` strictly checks `self.max_doppler_search_hz > 0.0` and `(self.max_doppler_search_hz as f64) < self.sample_rate_hz * 0.49`, returning `NtnError::InvalidConfig` if violated. At `sample_rate_hz = 100_000.0` Hz, the ceiling is `< 49_000.0` Hz. In `rust/openmac-app/src/radio_cli.rs`, live `ntn scan` captures decimate to `200_000.0` Hz (ceiling `< 98_000.0` Hz) and configure `PreambleLen::Short16` with `max_doppler_search_hz = 40_000.0`.

### BCH(31,21) codec and IRA demodulation / modulation

`bch31_21_encode(data21: u32) -> NtnResult<u32>` computes the 10-bit parity remainder of `data21 < (1 << 21)` against `MSS_BCH_GEN_POLY` (`0x769`). `bch31_21_decode(cw31: u32) -> NtnResult<(u32, u8)>` returns `(corrected_data21, errors_corrected)` for `0`, `1`, or `2` bit errors via `GF(2^5)` syndrome lookup (`0x25`), returning `Err(NtnError::FecUncorrectable)` for uncorrectable patterns.

Receive and transmit burst routines implement complete Root-Raised Cosine (RRC, `alpha = 0.4`) matched filtering and phase-continuous differential QPSK:

| Burst processing stage | Algorithm / parameters | Output / artefact |
| --- | --- | --- |
| Coarse CFO search | Sliding lag-1 tone detector over preamble checked against `[-max_doppler_search_hz, +max_doppler_search_hz]` | Initial carrier Doppler and preamble half-split drift (`±2500` Hz/s clamp) |
| Matched filter | Symmetric `±2`-symbol RRC (`alpha = 0.4`) tap kernel | Maximises eye opening at `sps()` |
| Unique word acquisition | Integer + `0.25`-sample sweep correlating `MSS_UW_BPSK` (`>= 0.55` normalised score) | Refined UW sample timing and `uw_corr_score` |
| Fine drift & DQPSK PLL | UW half-split CFO correction + decision-directed 2nd-order loop (`KP = 0.08`, `KI = 0.004`) | Tracked `est_doppler_hz`, `est_drift_hz_s`, and `124` de-interleaved DQPSK symbols |
| Payload FEC decoding | `248` bits de-interleaved across `8 x BCH(31,21)` blocks + even parity bit `167` | `RingAlertPayload` + `bch_errors_corrected` |

- `demodulate_ira_burst(samples: &[Iq16], cfg: &MssModemConfig) -> NtnResult<MssDemodResult>` executes the five stages above with `< 1 KiB` stack usage.
- `modulate_ira_burst(_permit: &TxPermitToken, payload: &RingAlertPayload, cfg: &MssModemConfig, amplitude: i16, output: &mut [Iq16]) -> NtnResult<usize>` checks `cfg.validate()` and `amplitude > 0` (`InvalidConfig`), `BCH(31,21)`-encodes `8` blocks, prefixes tone preamble and `MSS_UW_BPSK`, integrates wrapped DQPSK phases (`[-pi, pi]`), shapes through a `±4`-symbol RRC (`alpha = 0.4`) filter, and applies `cfg.invert_q` at output `Q`.

| Struct / field | Type | Meaning |
| --- | --- | --- |
| `RingAlertPayload::sat_id` / `beam_id` | `u8` / `u8` | Satellite ID (`0..=127`) and spot-beam ID (`0..=63`) |
| `RingAlertPayload::timestamp_ticks` | `u32` | Frame timestamp in `90 ms` ticks (`0..=1_048_575`) |
| `RingAlertPayload::paging_slot_count` / `tmsi_count` | `u8` / `u8` | Count of paging slots (`0..=4`) and valid entries in `tmsi_list: [u32; 4]` |
| `MssDemodResult::est_doppler_hz` / `est_drift_hz_s` | `f32` / `f32` | Estimated burst Doppler offset (Hz) and drift rate (Hz/s) |
| `MssDemodResult::uw_corr_score` / `start_sample` | `f32` / `usize` | Normalised UW correlation (`0.0..=1.0`) and detected preamble start index |
| `MssDemodResult::bch_errors_corrected` | `u16` | Total bit errors corrected across all `8` `BCH(31,21)` blocks (`0..=16`) |

### Host `tx-lab` Doppler ramp and IRA burst loopback

```rust title="UL pre-compensation and IRA burst verification under feature = tx-lab"
use openmac_ntn::mss_burst::{demodulate_ira_burst, modulate_ira_burst, MssModemConfig, PreambleLen, RingAlertPayload};
use openmac_ntn::orbit::{apply_doppler_ramp, apply_doppler_ramp_tx};
use openmac_ntn::{Iq16, TxPermitToken};

let permit = TxPermitToken::lab_loopback();
let cfg = MssModemConfig {
    sample_rate_hz: 200_000.0,
    preamble_len: PreambleLen::Long64,
    invert_q: true,
    max_doppler_search_hz: 40_000.0,
};
let payload = RingAlertPayload::default();
let mut iq_buf = [Iq16::default(); 4096];
let n = modulate_ira_burst(&permit, &payload, &cfg, 511, &mut iq_buf)?;

// Simulate UL TX pre-compensation then RX de-rotation with invert_q = true
let mut ul_tx = [Iq16::default(); 4096];
let mut dl_rx = [Iq16::default(); 4096];
apply_doppler_ramp_tx(&iq_buf[..n], 200_000.0, 28_000.0, -350.0, true, &mut ul_tx[..n])?;
apply_doppler_ramp(&ul_tx[..n], 200_000.0, -28_000.0, 350.0, true, &mut dl_rx[..n])?;
```

## Closed-loop link monitor (`monitor.rs`)

`rust/openmac-ntn/src/monitor.rs` combines `Sib19` kinematics and measured burst CFO/drift into a single `NtnLinkMonitor` state tracker:

```text
Sib19 (UPER) ─▶ update_sib19 ─▶ step(dt_s) ─▶ open-loop Doppler & drift ─▶ compensate_dl_iq / precompensate_ul_iq
                                     ▲                                            │
                                     └──── update_from_burst ◀── demodulate_ira_burst
```

| `NtnLinkMonitor` method | Signature | Role |
| --- | --- | --- |
| `new` | `(sib19: Sib19, ue_pos: GeodeticPos, dl_carrier_hz: f64, min_elevation_deg: f64) -> NtnResult<Self>` | Validates `sib19` and initialises monitor (`last_geometry() == None`) |
| `update_sib19` | `(&mut self, sib19: Sib19) -> NtnResult<()>` | Validates and installs updated cell ephemeris and clears `validity_expired` |
| `step` | `(&mut self, dt_s: f64) -> NtnResult<LinkGeometry>` | Propagates via `Sib19::predict_link`; sets `validity_expired` on `T430` expiry |
| `update_from_burst` | `(&mut self, demod: &MssDemodResult, alpha: f64)` | Exponentially blends `demod.est_doppler_hz` and `est_drift_hz_s` |
| `last_geometry` | `(&self) -> Option<LinkGeometry>` | Returns most recent computed geometry if available |
| `tracked_doppler_hz` / `tracked_drift_hz_s` | `(&self) -> f64` | Returns active Doppler frequency and rate estimates |
| `is_validity_expired` | `(&self) -> bool` | Checks whether `SIB19` validity (`T430`) has expired |
| `compensate_dl_iq` | `(&self, input, sample_rate_hz, invert_q, output) -> NtnResult<usize>` | Calls `apply_doppler_ramp` with `-tracked_doppler_hz` and `-tracked_drift_hz_s` |
| `precompensate_ul_iq` | `(&self, _permit, ul_carrier_hz, input, sample_rate_hz, invert_q, output) -> NtnResult<usize>` | `tx-lab` / test gated; scales ramp by `ul / dl` and rejects expired `T430` |

## Host CLI capture and loopback tests (`radio_cli.rs`, `ntn_loopback.rs`)

In `rust/openmac-app/src/radio_cli.rs`, `cli_handle_ntn(args)` provides live 3GPP NTN **n256 S-band** reception (`2170..=2200` MHz inside ESP32-S3's `2000..=2200` MHz `div56` range) and supports four subcommands:

- `ntn status`: Reports `s3_div56=2000..=2200MHz`, `n256_dl=1`, `lband=host-IQ-only`, `tx_enabled=0`, and `cli_hwm`.
- `ntn bands`: Prints every `BandSpec` in `ALL_BANDS` (`name`, DL/UL ranges, `dl_s3`, `ul_s3`).
- `ntn orbit <leo600|leo1200|meo8000|geo> <freq_mhz>`: Evaluates `OrbitProfile` altitude, orbital speed, period, `0` and `10` degree max Doppler, `service_rtt_range_ms()`, `ul_sync_validity_s()`, and `typical_k_offset_ms()`.
- `ntn scan <freq_mhz> [ms]`: Validates `freq_mhz` against `BAND_N256_S.require_esp32s3_dl`, printing `UNSUPPORTED` if L-band (`1525..=1660.5` MHz) is requested directly on ESP32-S3 RF. On `2170..=2200` MHz, Core 1 captures `1.92 MS/s` ping-pong samples into PSRAM (`ms` clamped `1..=40`, default `20`), decimates `48:5` to `200_000.0` Hz (`8` sps), configures `MssModemConfig { sample_rate_hz: 200_000.0, preamble_len: PreambleLen::Short16, invert_q: false, max_doppler_search_hz: 40_000.0 }`, and calls `demodulate_ira_burst`.

`rust/openmac-ntn/tests/ntn_loopback.rs` verifies the complete stack across seven deterministic test suites:

- **Orbital kinematics over Brisbane (`-27.47°`, `153.02°`)**: Verifies `Leo600km` pass reaches `44..52` kHz peak Doppler in S-band (`2.18` GHz), `33..39` kHz in L-band (`1.62` GHz), and `400..700` Hz/s Doppler rate; verifies RK4 `propagate_ecef_state` tracks analytical `KeplerOrbit` within `< 2` metres over `60` s; and checks `Geo35786km` RTT stays within `238..280` ms.
- **SIB19 UPER round-trips**: Encodes and decodes full `SIB19` ephemeris messages within `<= 32` bytes and confirms predicted slant range matches direct propagation.
- **Exhaustive `BCH(31,21)` verification**: Tests every `0`-bit, all `31` single-bit, and all `465` two-bit error patterns for 100% correction, plus confirms 3-bit error patterns return `Err(NtnError::FecUncorrectable)`.
- **IRA burst and TX Doppler ramp loopback**: Modulates and demodulates `Short16` and `Long64` IRA bursts under `±35` kHz CFO, `±400` Hz/s Doppler drift, `20` dB AWGN, and `invert_q = true`. The suite also confirms `apply_doppler_ramp_tx` paired with `apply_doppler_ramp` cancels ramp phase cleanly even when `invert_q` flips Q polarity.

| Test category in `ntn_loopback.rs` | Quantitative pass criterion | Regression guards exercised |
| --- | --- | --- |
| `math.rs` accuracy | Max error `< 1e-12` (`sin_cos_f64`) vs `std` | Quadrant edge wrapping (`wrap_pi_f64`, `wrap_tau_f64`) |
| `bands.rs` honesty | `BandId::N256SBand` `2180` MHz `Ok`, L-band `Err(UnsupportedHardwareBand)` | Iridium channel `252 -> Err(InvalidRange)` |
| `orbit.rs` kinematics | RK4 vs Kepler `< 2` m (`60` s); GEO RTT `238..280` ms | Negative elevation `visible = false` (`InvalidGeometry` on bad coords) |
| `sib19.rs` codec | Encoded payload `<= 32` B; exact ephemeris round-trip | Out-of-range `ta_common_raw`, `k_offset_ms`, or `ValidityExpired` |
| `mss_burst.rs` FEC & TX | `100%` of `31` 1-bit + `465` 2-bit `BCH(31,21)` corrected | `max_doppler_search_hz >= 0.49 * fs` -> `InvalidConfig`; `amplitude <= 0` -> `InvalidConfig` |
