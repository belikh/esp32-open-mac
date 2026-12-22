---
title: Uplink PHY, PRACH, PUCCH, PUSCH, and HARQ
summary: Transmit gating, ESP32-S3 RFPLL band support, SC-FDMA with Stockham mixed-radix DFT, PRACH formats 0 to 4, PUCCH, PUSCH, uplink HARQ scheduling, and DAC-10 clipping in openmac-lte.
section: lte
order: 40
icon: upload
---

The `openmac_lte::ul` module implements the LTE Release 8/9 uplink physical layer, timing-advance tracking, open-loop/closed-loop power control, and synchronous [[term:HARQ]] scheduling for FDD and TDD cells. Receive-side demodulation and scheduling structures compile unconditionally, while waveform synthesis entry points require a valid `TxPermitToken` unlocked only by `cfg(test)` or the `tx-lab` Cargo feature. Every uplink waveform targets the ESP32-S3 baseband DAC via `scale_and_clip_to_dac10`, which preserves phase during peak limiting across `-511..=511`.

For downlink synchronisation and [[term:PDCCH]] grant extraction (`DCI` Format 0), read [[lte/downlink-phy-and-pbch]] and [[lte/pdcch-pdsch-and-tdd]]. For how `LteModem` drives random access and scheduled grants, read [[lte/modem-engine]].

## Transmit Gating and the tx-lab Feature

All uplink transmission paths in `rust/openmac-lte/src/ul/mod.rs` enforce compile-time and token-based transmit safety so default RX-only firmware builds cannot emit radio frames.

```rust
pub struct TxPermitToken {
    _private: (),
}

pub type PrachPermit = TxPermitToken;

impl TxPermitToken {
    #[cfg(any(test, feature = "tx-lab"))]
    pub fn issue_lab_permit() -> Self {
        Self { _private: () }
    }
}
```

The private zero-sized `_private` field prevents external crates from constructing `TxPermitToken` via struct literal syntax. Because `issue_lab_permit()` exists only under `cfg(test)` or `feature = "tx-lab"`, production builds without `tx-lab` contain no reachable constructor for `TxPermitToken` or `PrachPermit`.

Functions gated by `#[cfg(any(test, feature = "tx-lab"))]` across `ul` and `modem.rs` include:

- `ul::scfdma::transform_precode`, `ul::scfdma::insert_cp`, `ul::scfdma::scfdma_mod_symbol`, and `ul::scfdma::scfdma_mod_slot`
- `ul::prach::synthesize_prach_tx`
- `ul::pusch::pusch_tx_subframe`
- `modem::LteModem::synthesize_prach_iq` and `modem::LteModem::modulate_ul_subframe`

By contrast, `ul::pucch::modulate_pucch_format1_grid`, `ul::pucch::modulate_pucch_format2_grid`, and `ul::pucch::modulate_pucch_subframe` generate normalised complex resource grids without emitting time-domain IQ waveforms directly, so they remain available for loopback verification alongside their demodulators.

## Band Plan, EARFCN Mapping, and TDD Subframe Geometry

`rust/openmac-lte/src/ul/bands.rs` models the ESP32-S3 [[term:RFPLL]] tuning window (`2000 MHz` to `2800 MHz`), duplexer requirements, [[term:RFPLL]] retune deltas between FDD downlink and uplink carriers, and 3GPP TS 36.211 TDD frame configurations.

### ESP32-S3 RFPLL Window and Band Specifications

Constants `ESP32S3_RFPLL_MIN_MHZ = 2000` and `ESP32S3_RFPLL_MAX_MHZ = 2800` define the usable centre-frequency bounds of the ESP32-S3 radio synthesiser. `DuplexMode` selects `Fdd` or `Tdd`, while `LteBandSpec` captures the frequency limits and hardware compatibility flags for each supported band.

```rust
pub struct LteBandSpec {
    pub band: u8,
    pub duplex: DuplexMode,
    pub dl_low_mhz: u32,
    pub dl_high_mhz: u32,
    pub ul_low_mhz: u32,
    pub ul_high_mhz: u32,
    pub dl_earfcn_offset: u32,
    pub ul_earfcn_offset: u32,
    pub esp32s3_dl_supported: bool,
    pub esp32s3_ul_supported: bool,
    pub requires_duplexer: bool,
    pub retune_delta_mhz: i32,
    pub note: &'static str,
}
```

| Band | Constant | Duplex | DL range (MHz) | UL range (MHz) | DL/UL EARFCN offset | S3 DL | S3 UL | Duplexer | Retune delta (MHz) |
|---|---|---|---|---|---|---|---|---|---|
| 40 | `BAND_40` | `Tdd` | `2300..2400` | `2300..2400` | `38650` / `38650` | Yes | Yes | No | `0` |
| 41 | `BAND_41` | `Tdd` | `2496..2690` | `2496..2690` | `39650` / `39650` | Yes | Yes | No | `0` |
| 7 | `BAND_7` | `Fdd` | `2620..2690` | `2500..2570` | `2750` / `20750` | Yes | Yes | Yes | `120` |
| 1 | `BAND_1` | `Fdd` | `2110..2170` | `1920..1980` | `0` / `18000` | Yes | No | Yes | `190` |
| 3 | `BAND_3` | `Fdd` | `1805..1880` | `1710..1785` | `1200` / `19200` | No | No | Yes | `95` |

`SUPPORTED_BANDS` stores `[BAND_40, BAND_41, BAND_7, BAND_1, BAND_3]` in hardware suitability order, with `band_by_number(band: u8) -> Option<&'static LteBandSpec>` providing lookup. Note how `BAND_40` sits adjacent to the 2.4 GHz ISM RF path (`retune_delta_mhz = 0`, `supports_tdd_no_duplexer() == true`), making TDD Band 40 and Band 41 the only bands in `SUPPORTED_BANDS` that support single-PLL time-switched TX/RX without external FDD duplexers or retuning jumps.

Band 7 falls inside the 2.4 GHz–2.7 GHz window on both DL and UL (`2620–2690` and `2500–2570` MHz), but requires a `120 MHz` PLL retune between DL RX and UL TX (`requires_duplexer = true`, `retune_delta_mhz = 120`). Band 1 UL (`1920–1980 MHz`) drops below `ESP32S3_RFPLL_MIN_MHZ`, so `esp32s3_ul_supported` is `false`. Band 3 sits below `2000 MHz` on both directions and serves only as a catalogue entry for external front-end or file-capture verification.

`LteBandSpec` helper methods evaluate carrier bounds and EARFCN conversions:

- `is_freq_in_rfpll_range(freq_mhz: u32) -> bool`: tests `freq_mhz >= 2000 && freq_mhz <= 2800`.
- `supports_tdd_no_duplexer(&self) -> bool`: checks `self.duplex == DuplexMode::Tdd && !self.requires_duplexer`.
- `contains_dl_mhz(&self, freq_mhz: f64) -> bool` and `contains_ul_mhz(&self, freq_mhz: f64) -> bool`: check closed interval bounds `[dl_low_mhz, dl_high_mhz]` and `[ul_low_mhz, ul_high_mhz]`.
- `dl_freq_mhz_for_earfcn(&self, n_dl: u32) -> Option<f64>` and `ul_freq_mhz_for_earfcn(&self, n_ul: u32) -> Option<f64>`: compute `low + 0.1 * (earfcn - offset)` in 100 kHz channel raster steps and validate that the result stays inside the band range.

### TDD UL/DL Configurations and Special Subframe Patterns

`SubframeDirection` encodes `Downlink` (`'D'`), `Special` (`'S'`), and `Uplink` (`'U'`) via `.as_char()`. `TDD_UL_DL_CONFIGS: [[SubframeDirection; 10]; 7]` encodes 3GPP TS 36.211 Table 4.2-2:

| Config | SF 0 | SF 1 | SF 2 | SF 3 | SF 4 | SF 5 | SF 6 | SF 7 | SF 8 | SF 9 | Switch period (ms) | UL subframes |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| `0` | `D` | `S` | `U` | `U` | `U` | `D` | `S` | `U` | `U` | `U` | `5` | `6` |
| `1` | `D` | `S` | `U` | `U` | `D` | `D` | `S` | `U` | `U` | `D` | `5` | `4` |
| `2` | `D` | `S` | `U` | `D` | `D` | `D` | `S` | `U` | `D` | `D` | `5` | `2` |
| `3` | `D` | `S` | `U` | `U` | `U` | `D` | `D` | `D` | `D` | `D` | `10` | `3` |
| `4` | `D` | `S` | `U` | `U` | `D` | `D` | `D` | `D` | `D` | `D` | `10` | `2` |
| `5` | `D` | `S` | `U` | `D` | `D` | `D` | `D` | `D` | `D` | `D` | `10` | `1` |
| `6` | `D` | `S` | `U` | `U` | `U` | `D` | `S` | `U` | `U` | `D` | `5` | `5` |

Lookup helpers `tdd_subframe_direction(tdd_config: u8, subframe: u8) -> Result<SubframeDirection, LteError>`, `tdd_switch_period_ms(tdd_config: u8) -> Result<u8, LteError>`, and `tdd_ul_subframe_count(tdd_config: u8) -> Result<usize, LteError>` validate `tdd_config <= 6` and `subframe <= 9`, returning `LteError::InvalidArg` otherwise.

`tdd_special_subframe_symbols(ssf_config: u8, cp: CyclicPrefix) -> Result<(u8, u8, u8), LteError>` returns `(DwPTS, GP, UpPTS)` OFDM symbol counts from TS 36.211 Table 4.2-1:

| `ssf_config` | Normal CP `(DwPTS, GP, UpPTS)` | Extended CP `(DwPTS, GP, UpPTS)` |
|---|---|---|
| `0` | `(3, 10, 1)` | `(3, 8, 1)` |
| `1` | `(9, 4, 1)` | `(8, 3, 1)` |
| `2` | `(10, 3, 1)` | `(9, 2, 1)` |
| `3` | `(11, 2, 1)` | `(10, 1, 1)` |
| `4` | `(12, 1, 1)` | `(3, 7, 2)` |
| `5` | `(3, 9, 2)` | `(8, 2, 2)` |
| `6` | `(9, 3, 2)` | `(9, 1, 2)` |
| `7` | `(10, 2, 2)` | `InvalidArg` |
| `8` | `(11, 1, 2)` | `InvalidArg` |

All tuples sum to 14 symbols for Normal CP and 12 symbols for Extended CP. `DwPTS` always occupies symbols `0..dwpts`, guard period (`GP`) sits silent in the middle, and `UpPTS` occupies the trailing `1` or `2` symbols (carrying Format 4 [[term:PRACH]] or SRS).

## SC-FDMA Modulation, Demodulation, and UL DM-RS

`rust/openmac-lte/src/ul/scfdma.rs` implements single-carrier FDMA modulation/demodulation, Stockham mixed-radix transforms, half-subcarrier frequency shifts, and TS 36.211 Section 5.5 uplink demodulation reference signals.

### Supported Uplink Bandwidths and FFT Bin Mapping

Unlike LTE downlink OFDM (which skips DC bin `0` so `k_dl` splits around the centre frequency), LTE uplink [[term:SC-FDMA]] occupies a contiguous block of subcarriers with no DC skip (`ul_sc_to_fft_bin`). `SUPPORTED_UL_N_RB: [usize; 10] = [1, 2, 3, 4, 5, 6, 12, 15, 25, 50]` covers standard 1–50 RB uplink allocations (up to 10 MHz) and arbitrary 1–5 RB PUSCH grants.

`ul_sc_to_fft_bin(k: usize, n_rb_ul: usize, n_fft: usize) -> usize` maps `k in 0..(12 * n_rb_ul)` as follows:

- Let `half_sc = 6 * n_rb_ul`.
- Negative frequencies `k < half_sc` map to `n_fft - half_sc + k`.
- Non-negative frequencies `k >= half_sc` map to `k - half_sc`.

Because there is no DC skip, bin `0` holds subcarrier `k = half_sc`. An explicit `+7.5 kHz` half-subcarrier phase ramp then shifts the spectrum so DC energy never lands directly on a data subcarrier.

### Half-Subcarrier Shift and Stockham Mixed-Radix DFT

Per TS 36.211 Section 5.6, continuous-time uplink baseband adds a frequency offset of `df / 2 = 7.5 kHz` before IFFT/CP or after CP insertion. In `ul/scfdma.rs`, `apply_half_sc_shift(samples, n_fft, cp_len, inverse)` multiplies sample index `n` (within a symbol of length `n_fft`, relative to `cp_len` phase origin) by `exp(sign * j * pi * ((n - cp_len) as f32) / (n_fft as f32))`, where `sign = +1.0` on TX (`inverse = false`) and `sign = -1.0` on RX (`inverse = true`). `remove_half_sc_shift` calls `apply_half_sc_shift(..., true)`, and `apply_half_sc_shift_window` processes arbitrary contiguous slices using an explicit starting sample index so multi-symbol time windows maintain phase continuity across CP boundaries.

PUSCH transform precoding requires exact DFT/IDFT sizes equal to `M_sc = 12 * N_RB_UL`, whose prime factorisations are `{2, 3, 5}` for every standard LTE RB allocation up to `1200` (`100` RBs). `mixed_radix_dft(input: &[Complex], output: &mut [Complex], work: &mut [Complex], inverse: bool) -> Result<(), LteError>` runs an iterative Stockham auto-sort mixed-radix Cooley-Tukey kernel without recursion or heap allocation:

- Factorises `N` over primes `5`, `3`, and `2` up to `MAX_RADIX_FACTORS = 16` factors (`2^16 = 65536` maximum length). Returns `LteError::InvalidArg` if `N == 0`, lengths mismatch, `work.len() < N`, or any prime factor other than `{2, 3, 5}` remains.
- Uses dedicated butterfly loops for radix-2, radix-3, and radix-5 stages with double-buffered `output`/`work` ping-ponging so intermediate stages need no bit-reversal permutation pass.
- Multiplies by `1.0 / (N as f32)` on the inverse transform (`inverse = true`).

`transform_deprecode(freq_in, sym_out, work)` wraps `mixed_radix_dft(..., true)` and rescales by `sqrt(M_sc)` (undoing TX normalisation `1 / sqrt(M_sc)`), leaving exact single-carrier constellation symbols ready for hard slicing or LLR extraction. The `tx-lab`-gated `transform_precode` computes `mixed_radix_dft(..., false)` followed by `1.0 / sqrt(M_sc)` scaling.

### Cyclic Prefix and SC-FDMA Grid Helpers

`remove_cp(rx_sym, cp_len, n_fft)` slices `&rx_sym[cp_len..cp_len + n_fft]`, while `scfdma_demod_symbol` removes the CP, calls `remove_half_sc_shift`, runs the crate FFT (`phy::fft`), and copies the `12 * n_rb_ul` active subcarriers via `ul_sc_to_fft_bin`. `scfdma_demod_symbol_iq16` takes interleaved signed `i16` I/Q buffers directly to avoid caller allocation. `scfdma_demod_slot` repeats this across all 7 normal-CP or 6 extended-CP symbols of a 0.5 ms slot using `phy::crs::cp_len_for_symbol`. Under `tx-lab`, `insert_cp`, `scfdma_mod_symbol`, and `scfdma_mod_slot` perform the exact inverse path: IFFT mapping, `apply_half_sc_shift`, and CP prepending.

### Uplink DM-RS Base Sequences, Group Hopping, and Cyclic Shifts

`ul/scfdma.rs` computes TS 36.211 Section 5.5.1 / 5.5.2 demodulation reference signals for both PUCCH and PUSCH:

- `N_DMRS_1_MAP: [u8; 8] = [0, 2, 3, 4, 6, 8, 9, 10]` maps broadcast `cyclicShift` (3 bits) to `n^(1)_DMRS`.
- `N_DMRS_2_MAP: [u8; 8] = [0, 6, 3, 4, 2, 8, 10, 9]` maps `DCI` Format 0 `n_DMRS_2` cyclic-shift field (`map_n_dmrs_2`).
- `PHI_12: [[i8; 12]; 30]` and `PHI_24: [[i8; 24]; 30]` store the full 30-group TS 36.211 Tables 5.5.1.2-1 and 5.5.1.2-2 phase tables (`exp(j * pi * phi[i] / 4)` for 1-RB `M_sc = 12` and 2-RB `M_sc = 24` allocations).
- For `M_sc >= 36` (`N_RB >= 3`), `largest_prime_below(m_sc)` finds `N_ZC`, computes root `q_bar = N_ZC * (u + 1) / 31` and `q = floor(q_bar + 0.5) + v * (-1)^(floor(2 * q_bar))`, evaluates the prime-length Zadoff-Chu sequence `exp(-j * pi * q * (m mod N_ZC) * ((m mod N_ZC) + 1) / N_ZC)`, and cyclically extends it across `m = 0..M_sc`.

Group and sequence selection follows TS 36.211 Section 5.5.1.3:

- `ul_dmrs_group_u_v(cell_id, group_assignment_pusch, group_hopping_enabled, sequence_hopping_enabled, slot_idx) -> (u, v)`: derives `f_ss_pucch = cell_id mod 30`, `f_ss_pusch = (f_ss_pucch + group_assignment_pusch) mod 30`, `c_init = floor(cell_id / 30) * 32 + f_ss_pusch`, Gold-sequence group shift `f_gh(slot_idx)` when `group_hopping_enabled`, `u = (f_gh + f_ss_pusch) mod 30`, and base sequence `v` when `sequence_hopping_enabled` (only active when `N_RB >= 6` and `!group_hopping_enabled`).
- `ul_dmrs_cyclic_shift_alpha_with_cp(cp, cell_id, group_assignment_pusch, n_dmrs_1, n_dmrs_2, slot_idx, disable_hopping) -> f32`: combines `n^(1)_DMRS`, `n^(2)_DMRS`, and pseudo-random cyclic shift `n_PN(slot_idx)` (wrapping modulo `12` per symbol across the slot; `0` when `disable_hopping`) into `alpha = 2 * pi * ((n_dmrs_1 + n_dmrs_2 + n_pn) mod 12) / 12`.
- `ul_dmrs_base_seq(u, v, m_sc, out)` and `ul_dmrs_sequence_with_cp` / `ul_dmrs_sequence`: apply `exp(j * alpha * n)` pointwise across the `M_sc` base sequence.

## PRACH Preamble Generation and Detection

`rust/openmac-lte/src/ul/prach.rs` implements all five LTE Random Access Channel formats (`Format0..=Format4`), restricted and unrestricted cyclic-shift tables, root translation tables, an exact `O(N_ZC)` closed-form DFT generator, and circular-correlation detection.

### Preamble Formats and Timing Constants

| Format | `T_CP` (`Ts`) | `T_SEQ` (`Ts`) | `T_GT` (`Ts`) | Repetitions | Subcarrier spacing (Hz) | `N_ZC` | FFT len @ 1.92 MS/s | CP @ 1.92 MS/s | GT @ 1.92 MS/s | Total @ 1.92 MS/s |
|---|---|---|---|---|---|---|---|---|---|---|
| `Format0` | `3168` | `24576` | `2976` | `1` | `1250` | `839` | `1536` | `198` | `186` | `1920` (1.0 ms) |
| `Format1` | `21024` | `24576` | `15840` | `1` | `1250` | `839` | `1536` | `1314` | `990` | `3840` (2.0 ms) |
| `Format2` | `6240` | `49152` | `6048` | `2` | `1250` | `839` | `1536` | `390` | `378` | `3840` (2.0 ms) |
| `Format3` | `21024` | `49152` | `21984` | `2` | `1250` | `839` | `1536` | `1314` | `1374` | `5760` (3.0 ms) |
| `Format4` | `448` | `4096` | `288` | `1` | `7500` | `139` | `256` | `28` | `18` | `302` (`UpPTS`) |

Here `1 Ts = 1 / 30.72 MHz`. At the standard LTE [[term:PRACH]] decimation rate of `1.92 MS/s` (`decimation = 16`, `dt = 16 Ts`), every format timing divides cleanly by `16` (`cp_samples_1p92m`, `gt_samples_1p92m`, `total_samples_1p92m`), yielding exact sample lengths (`1920`, `3840`, `3840`, `5760`, `302`) with no fractional-sample rounding.

### Cyclic Shift Tables and Root Sequence Mapping

- `PRACH_N_ZC_LONG = 839`, `PRACH_N_ZC_SHORT = 139`, `PRACH_NUM_PREAMBLES = 64`.
- `N_CS_UNRESTRICTED_839: [u16; 16] = [0, 13, 15, 18, 22, 26, 32, 38, 46, 59, 76, 93, 119, 167, 279, 419]` (TS 36.211 Table 5.7.2-2, `zeroCorrelationZoneConfig` `0..=15` for unrestricted sets).
- `N_CS_RESTRICTED_839: [u16; 15] = [15, 18, 22, 26, 32, 38, 46, 55, 68, 82, 100, 128, 158, 202, 237]` (TS 36.211 Table 5.7.2-2, `0..=14` for high-speed restricted sets; config `15` is reserved/invalid).
- `N_CS_FORMAT4_139: [u16; 7] = [2, 4, 6, 8, 10, 12, 15]` (TS 36.211 Table 5.7.2-3, `0..=6` for Format 4).

TS 36.211 Table 5.7.2-4 contains 838 logical-to-physical root mappings for `N_ZC = 839`. Because odd indices satisfy `u_{2i+1} = 839 - u_{2i}`, `TABLE_5_7_2_4_EVEN: [u16; 419]` stores only the 419 even-indexed entries (`838` bytes in `.rodata`), saving half the table footprint. `logical_to_physical_root(logical: u16)` resolves both even and odd indices (`logical <= 837`), while `logical_to_physical_root_format4(logical: u16)` handles `N_ZC = 139` (`logical <= 137`, TS 36.211 Table 5.7.2-5) using the same `139 - even` pairing formula.

`PrachConfig` resolves any `preamble_id in 0..64` via `resolve_preamble(preamble_id) -> Result<(u16, u16, u16), LteError>`, returning `(physical_root_u, c_v, n_cs)`. For `high_speed_flag = false`, `shifts_per_root` equals `1` if `n_cs == 0` else `floor(n_zc / n_cs)`, advancing `logical_idx` whenever `preamble_id` exhausts the cyclic shifts of the current root. When `high_speed_flag = true` on `N_ZC = 839`, `restricted_du(u)` computes `u^(-1) mod 839`, maps `p` into `[1, 419]`, and `restricted_set_params(u, n_cs)` derives `n_shift_ra` and `d_start` so `c_v` avoids Doppler-aliased side peaks.

### Closed-Form `O(N_ZC)` Frequency-Domain ZC DFT

A naive `O(N_ZC^2)` DFT of length `839` would require `703,921` complex multiply-accumulates per preamble. `prach_generate_fd(u, c_v, n_zc, out_fd)` uses the prime-length quadratic Gauss sum identity from TS 36.211 Section 5.7.2:

```rust
// x_{u,v}(n) = exp(-j * pi * u * ((n + c_v) * (n + c_v + 1)) / N_ZC)
// y_{u,v}(k) = sum_{n=0}^{N_ZC-1} x_{u,v}(n) * exp(-j * 2*pi*k*n / N_ZC)
//            = y_{u,0}(k) * exp(j * 2*pi*k*c_v / N_ZC)
// With y_{u,0}(k) = C_u * exp(j * pi * (u_inv * k) * (u_inv * k + 1) / N_ZC)
```

By factoring out `n = c_v + m` and evaluating the base `k = 0` DC bin once (`O(N_ZC)`) to obtain the global unit-modulus phase constant `C_u`, every frequency bin `k in 0..N_ZC` evaluates in constant time from `u_inv = u^(-1) mod N_ZC`. Generating all 839 frequency bins completes in `2 * 839 = 1,678` complex steps (`~420x` fewer operations than a direct DFT) with machine-precision agreement (`< 1e-5` RMS error).

Under `tx-lab`, `synthesize_prach_tx(cfg, preamble_id, permit, out_iq) -> Result<usize, LteError>` maps the 839 or 139 bins into the `1536`-point or `256`-point IFFT grid centred at `cfg.freq_offset_bins` (matching `prach_freq_offset_bins(format, n_prb_ra, n_rb_ul)`). It transforms the grid to the time domain at `1.92 MS/s`, inserts `cp_samples_1p92m`, repeats Formats 2 and 3 twice, and appends `gt_samples_1p92m` guard zeros.

On the receiver side, `detect_prach_preamble(cfg, rx_iq, threshold_snr_db)` extracts the PRACH sequence window and averages repetitions coherently for Formats 2 and 3. It shifts bins back by `-freq_offset_bins`, multiplies pointwise by `conj(prach_zc_root_fd(u))`, transforms via an `N_ZC`-point IDFT, and searches each preamble's `n_cs`-wide cyclic-shift window modulo `N_ZC` to populate `PrachDetection { preamble_id, root_u, c_v, timing_offset_samples, timing_advance_ts, peak_power, noise_floor, snr_db }`.

## PUCCH Formats 1, 1a, 1b, and 2

`rust/openmac-lte/src/ul/pucch.rs` implements [[term:PUCCH]] Format 1 (Scheduling Request), Format 1a/1b (1-bit and 2-bit HARQ ACK/NACK), and Format 2 (20-bit Reed-Muller encoded CQI/PMI/RI reports) for Normal cyclic prefix. Subframe helpers reject `CyclicPrefix::Extended` with `LteError::Unsupported`.

### Format 1, 1a, 1b Structure and Orthogonal Covers

In each 7-symbol Normal-CP slot, `PUCCH_F1_DATA_SYMS_NORMAL = [0, 1, 5, 6]` carries four control symbols and `PUCCH_F1_DMRS_SYMS_NORMAL = [2, 3, 4]` carries three demodulation reference symbols. `W_OC_4: [[f32; 4]; 3]` stores the 3 orthogonal Walsh/DFT spreading sequences across the 4 data symbols (`[1,1,1,1]`, `[1,-1,1,-1]`, `[1,-1,-1,1]`), while `W_OC_3: [[Complex; 3]; 3]` stores the length-3 DFT covers (`exp(j * 2*pi*m*k / 3)`) across the 3 DM-RS symbols.

`PucchPayload` represents the decoded/encoded control payloads:

```rust
pub enum PucchPayload {
    Sr(bool),
    Harq1(bool),
    Harq2(bool, bool),
    Cqi20 { bits: [u8; 3], n_bits: u8 },
}
```

Slot-level frequency hopping is computed by `pucch_slot_prb(prb_idx, slot_idx, n_rb_ul)`: slot 0 uses `prb_idx` on one band edge and slot 1 mirrors to `n_rb_ul - 1 - prb_idx` on the opposite band edge. For `PucchFormat::Format1`, `modulate_pucch_format1_grid` outputs an all-zero grid when `sr == false` (discontinuous transmission, DTX) and transmits complex `1 + 0j` when `sr == true`. For `Format1a` and `Format1b`, data bit(s) map onto BPSK (`+1`, `-1`) and QPSK (`(+-1 +- j) / sqrt(2)`) symbols (`false -> 0`, `true -> 1`, matching TS 36.211 Table 5.4.1-1). `detect_pucch_format1` performs MRC combining across the two hopped PRBs using the three DM-RS channel estimates per slot (`PUCCH_F1_DMRS_SYMS_NORMAL`) and applies an energy threshold (`metric >= 0.25`) to separate `Sr(false)` DTX from positive detections.

### Format 2 and the `(20, A)` Reed-Muller Code

Format 2 places five QPSK data symbols per slot on `PUCCH_F2_DATA_SYMS_NORMAL = [0, 2, 3, 4, 6]` (totalling 10 QPSK symbols = 20 coded bits across the subframe) and two DM-RS symbols per slot on `PUCCH_F2_DMRS_SYMS_NORMAL = [1, 5]`. Payload bits `A in 1..=13` are encoded by `encode_rm20(bits, a_bits) -> Result<[u8; 20], LteError>` using `PUCCH_RM20_BASIS: [u16; 20]` (each row packed as a 13-bit mask from TS 36.212 Table 5.2.3.3-1). Bits are scrambled before QPSK mapping by the cell/RNTI-dependent Gold sequence seeded with `pucch2_c_init(n_subframe, cell_id, rnti) = (floor(n_subframe) + 1) * (2 * cell_id + 1) * 2^16 + rnti`.

`decode_rm20_soft(llrs: &[f32; 20], a_bits: u8) -> Result<(u16, f32), LteError>` performs maximum-likelihood soft correlation across all `2^a_bits` codewords (`<= 8192` hypotheses for `a_bits = 13`) by precomputing `codeword_mask` parity against the signed LLR vector, guaranteeing optimal ML decoding across all Format 2 UCI lengths without iterative approximation.

## PUSCH Transport Channel Processing and Equalisation

`rust/openmac-lte/src/ul/pusch.rs` implements [[term:PUSCH]] scrambling (`pusch_c_init = n_rnti * 2^14 + q * 2^13 + n_s_half * 2^9 + n_id_cell`), DM-RS symbol placement (`pusch_dmrs_symbols`: `[3, 10]` for Normal CP or `[2, 8]` for Extended CP), data symbol counts (`pusch_data_symbols_per_subframe`: `12` or `10`), multi-code-block segmentation (`pusch_code_block_count`), channel interleaving, modulation, equalisation, and soft LLR extraction.

`PuschConfig` specifies `n_id_cell`, `n_rnti`, `subframe_idx`, `n_rb_ul`, `prb_start`, `prb_len`, `n_fft`, `cp`, `modulation` (`Qpsk`, `Qam16`, `Qam64`), `rv_idx`, `tb_bit_len`, `n_dmrs_1`, `n_dmrs_2`, `delta_ss`, `group_hopping`, and `seq_hopping`. Equalisation mode `PuschEqualiser` (`Zf` or `Mmse`) is supplied directly to `pusch_rx_subframe` and `pusch_rx_llrs`. `validate()` enforces:

- `is_supported_ul_n_rb(n_rb_ul)` and `prb_start + prb_len <= n_rb_ul`
- `prb_len > 0` and its prime factorisation contains only `{2, 3, 5}` (required for exact Stockham transform precoding of `12 * prb_len` subcarriers)
- `subframe_idx < 10`, `n_dmrs_1 < 8`, `n_dmrs_2 < 8`

`coded_bit_len()` returns `12 * prb_len * pusch_data_symbols_per_subframe(cp) * bits_per_symbol`.

### Transport Processing Chain and Scratches

Under `tx-lab`, `pusch_tx_subframe(cfg, tb, tx_scratch, tx_samples_out, permit)` executes the full TS 36.212 uplink data chain without heap allocation via caller-owned `PuschTxScratch`:

```rust
pub struct PuschTxScratch<'a> {
    pub fft_work: &'a mut [Complex32],   // n_fft
    pub dft_work: &'a mut [Complex32],   // m_sc = 12 * prb_len
    pub full_sc: &'a mut [Complex32],    // 12 * n_rb_ul
    pub sym_a: &'a mut [Complex32],      // m_sc
    pub sym_b: &'a mut [Complex32],      // m_sc
    pub b_bits: &'a mut [u8],            // tb_bit_len + 24
    pub cb_in: &'a mut [u8],             // <= 6144
    pub d0: &'a mut [u8],                // <= 6148
    pub d1: &'a mut [u8],                // <= 6148
    pub d2: &'a mut [u8],                // <= 6148
    pub coded_bits: &'a mut [u8],        // coded_bit_len()
}
```

1. Appends 24-bit CRC-24A (`phy::turbo::crc24a`) to the transport block (`tb`).
2. Computes segmentation via `dl_code_block_geometry`; for `C > 1` (`pusch_code_block_count(tb_bit_len) > 1`, e.g. `1500`-byte MTUs use `C = 2` blocks), splits into blocks with filler bits and per-block CRC-24B, else encodes a single block directly.
3. Turbo-encodes (`phy::turbo::turbo_encode`) and circular-buffer rate-matches (`rate_match_turbo`) each code block to total capacity `coded_bit_len()`.
4. Reassembles the bitstream and writes row-wise into the channel interleaver (`pusch_interleave_sym_idx(row, col, c_mux) = row * c_mux + col` with `c_mux = pusch_data_symbols_per_subframe(cp)`), then reads column-wise per SC-FDMA symbol.
5. Scrambles bits with the TS 36.211 Section 5.3.1 Gold sequence seeded at `pusch_c_init`, maps onto `Qpsk`, `Qam16` (`map_16qam_symbol`), or `Qam64` constellations, applies `transform_precode`, inserts UL DM-RS on `[3, 10]` (or `[2, 8]`), and runs `scfdma_mod_slot` into `tx_samples_out`.

On the receiver side, `pusch_rx_llrs`, `pusch_rx_subframe_soft`, and `pusch_rx_subframe` accept `PuschEqualiser` (`Zf` or `Mmse`) alongside caller-supplied `PuschScratch`:

1. Averages the two slot DM-RS least-squares channel estimates across `[prb_start..prb_start + prb_len]` and estimates noise variance `sigma2` from adjacent subcarrier differences.
2. Applies frequency-domain equalisation per subcarrier (`Zf`: `conj(h) / |h|^2`; `Mmse`: `conj(h) / (|h|^2 + sigma2)`) and rescales the equalised constellation by `1 / post_eq_gain` (`|h|^2 / (|h|^2 + sigma2)` for MMSE) so QAM decision boundaries stay centred at unit power.
3. Transforms each data symbol back to the time-like single-carrier domain via `transform_deprecode`, extracts max-log soft LLRs (descrambling in place), reverses the channel interleaver, and runs `rate_dematch_turbo` + `turbo_decode` per code block, verifying CRC-24B (for `C > 1`) and overall CRC-24A.

`PuschRxResult` reports `tb_len`, `crc_ok`, `snr_db`, and `iterations`. Host integration tests (`tests/ul_phy.rs` and `tests/phy_data_plane.rs`) verify QPSK and 16-QAM multipath recovery, Extended CP `2`-CB `1500`-byte MTUs, `64-QAM` loopback, and deliberate CRC rejection on corrupted blocks.

## Uplink HARQ Scheduler, Timing Advance, Power Control, and DAC Scaling

`rust/openmac-lte/src/ul/harq.rs` coordinates synchronous non-adaptive/adaptive uplink [[term:HARQ]] processes, timing advance accumulation, FDD/TDD turnaround retune planning, open/closed-loop power control, and transmit IQ DAC scaling inside a compact `< 1 KiB` struct (`core::mem::size_of::<UlHarqScheduler>() < 1024`).

### HARQ Timing Tables (FDD and TDD)

In FDD (`DuplexMode::Fdd`), LTE runs `FDD_HARQ_PROCESSES = 8` round-robin processes with fixed offsets `FDD_K_PUSCH = 4` (grant at `n` schedules PUSCH at `n + 4`), `FDD_K_PHICH = 4` (PUSCH at `n` receives PHICH at `n + 4`), and `FDD_K_RAR = 6` (RAR at `n` schedules Msg3 at `n + 6` or later). Redundancy version cycles through `RV_SEQUENCE = [0, 2, 3, 1]` on successive retransmissions up to configurable `max_retx` (default `4`).

In TDD (`DuplexMode::Tdd`), `TDD_HARQ_PROCS = [7, 4, 2, 3, 2, 1, 6]` sets the active UL HARQ process count per TDD configuration `0..=6` (`tdd_harq_process_count`). Both `TDD_K_PUSCH_TABLE` (TS 36.213 Table 8-2) and `TDD_K_PHICH_TABLE` (TS 36.213 Table 9.1.2-1) map `(tdd_config, subframe)` to exact scheduling delays via `tdd_k_pusch` and `tdd_k_phich`. In TDD Config 0, `DCI` carries a 2-bit `ul_index`: bit `1` (MSB, `ul_index = 2`) schedules `k = 4`, bit `0` (LSB, `ul_index = 1`) schedules `k = 7`, and `ul_index = 3` schedules both UL subframes. On feedback, `on_phich_ex(sfn, sf, ack, i_phich)` uses `i_phich = 1` for UL subframes `4/9` (`k_PHICH = 6`) and `i_phich = 0` for UL subframes `3/8` (`k_PHICH = 4`) arriving in subframes `0` and `5`.

### `UlHarqScheduler` and Timing Advance State

```rust
pub struct UlGrant {
    pub prb_start: u8,
    pub prb_len: u8,
    pub mcs: u8,
    pub ndi: bool,
    pub rv_idx: Option<u8>,
    pub is_rar: bool,
    pub tpc: u8,
    pub ul_index: u8,
}
```

`UlHarqScheduler::new(band, tdd_config, dl_mhz, ul_mhz, retune_lead_us)` validates that TDD downlink and uplink frequencies match (rejecting mismatched TDD frequencies with `LteError::InvalidArg`) and initialises `[Option<UlHarqProcess>; MAX_HARQ_PROCESSES]` (`MAX_HARQ_PROCESSES = 8`), `n_ta`, `n_ta_offset` (`N_TA_OFFSET_FDD = 0`, `N_TA_OFFSET_TDD = 624`), `duplex`, `tdd_config`, and `max_retx`:

- **`unwrap_abs_sf(&mut self, sfn: u16, subframe: u8) -> Result<u32, LteError>`**: Converts `(sfn, subframe)` (`0..1023`, `0..9`, modulus `ABS_SF_MOD = 10_240`) into a monotonic `u32` counter across 10.24-second SFN rollovers (`1023 -> 0`), keeping TDD Config 6 (`5` UL/frame, `6` HARQ PIDs) process rotation monotonic across frame wraps.
- **`apply_rar_ta(&mut self, ta_11bit: u16)`**: Validates `ta_11bit <= N_TA_MAX` (`1282`) and sets `n_ta = ta_11bit * 16` (in `Ts` units).
- **`apply_ta_command(&mut self, ta_cmd_6bit: u8)`**: Interprets MAC TA command `0..=63` relative to neutral `TA_CMD_NEUTRAL = 31` via `n_ta = (n_ta + 16 * (cmd - 31)).clamp(0, N_TA_MAX * 16)`.
- **`schedule_rar_grant(&mut self, rar_sfn, rar_sf, ta_11bit, grant)`**: Applies RAR timing advance, computes the earliest valid Msg3 UL subframe at or after `abs_sf + FDD_K_RAR` (or TDD `tdd_k_pusch`), and arms HARQ process `0`.
- **`on_ul_grant(&mut self, grant_sfn, grant_sf, grant)`**: Toggles process allocation by `ndi` (or honours explicit adaptive retransmission `rv_idx = Some(rv)`), accumulates `tpc`, and schedules transmission at `abs_sf + k_pusch`.
- **`on_phich` / `on_phich_ex(sfn, sf, ack, i_phich)`**: On `ack == true`, clears the active process (`process(pid).active == false`); on `ack == false`, increments `tx_count`, cycles `RV_SEQUENCE`, and schedules a non-adaptive retransmission if `tx_count < max_retx`.
- **`poll_tx(&mut self, current_sfn, current_sf)`**: Returns `Some(ScheduledUlTx)` when the scheduled subframe matches, attaching `ta_total_ts()` (`n_ta + n_ta_offset`) and `RetunePlan` (`delta_mhz`, `needs_retune`, `tx_supported`, `duplex`, populated by `plan_retune(retune_lead_us)`).

### Uplink Power Control and Phase-Preserving DAC Clipping

`UlPowerControl::new(p_cmax_dbm, p0_pusch_dbm, alpha, accum_enabled)` computes TS 36.213 Section 5.1.1.1 target PUSCH transmit power:

`P_PUSCH = min(P_CMAX, 10 * log10(M_PUSCH) + P0_PUSCH + alpha * PL + delta_TF + f_i)`

`TPC_ACCUMULATED_DB: [i8; 4] = [-1, 0, 1, 3]` and `TPC_ABSOLUTE_DB: [i8; 4] = [-4, -1, 1, 4]` map 2-bit DCI/RAR TPC fields onto closed-loop state `f_i` via `apply_tpc(tpc_cmd)`. `pusch_tx_power_dbm(m_rb, pathloss_db, delta_tf_db)` clamps at `p_cmax_dbm`, while `power_headroom_db(m_rb, pathloss_db, delta_tf_db)` returns remaining headroom for `MacPhr` (`LCID 26`) reporting.

Finally, `scale_and_clip_to_dac10(iq_in: &[Complex32], dac_out: &mut [[i16; 2]], scale: f32) -> usize` converts baseband IQ for the 10-bit signed ESP32-S3 DAC (`-511..=511`):

- Multiplies each `Complex32 { re, im }` by `scale`.
- Measures vector magnitude `mag = hypot(re, im)` instead of clamping `re` and `im` independently, which would rotate constellation angles toward `+-45` degrees and increase spectral regrowth.
- When `mag > 511.0`, scales both components radially by `511.0 / mag` before `round().clamp(-511.0, 511.0)` conversion into `[i16; 2]` pairs (`dac[k][0] == dac[k][1]` for `(5, 5)` peak clipping), preserving phase under compression.

### TDD `k_PUSCH` and `k_PHICH` Schedule Summary (`ul/harq.rs`)

Because TDD alternates downlink and uplink subframes asynchronously across radio frames, `TDD_K_PUSCH_TABLE` (`TS 36.213` Table 8-2) and `TDD_K_PHICH_TABLE` (`TS 36.213` Table 9.1.2-1) replace FDD's fixed `k = 4` offset:

| TDD Config | DL Grant SF -> `k_PUSCH` (Target UL SF) | UL TX SF -> `k_PHICH` (DL ACK/NACK SF) |
|---|---|---|
| `0` | SF `0/5`: `4` or `7` via `ul_index`; SF `1/6`: `6` (`-> 7/2`) | SF `2/7`: `4` (`-> 6/1`); SF `3/8`: `7` (`-> 0/5`); SF `4/9`: `6` (`-> 0/5`, `i_phich=1`) |
| `1` | SF `1/6`: `6` (`-> 7/2`); SF `4/9`: `4` (`-> 8/3`) | SF `2/7`: `4` (`-> 6/1`); SF `3/8`: `6` (`-> 9/4`) |
| `2` | SF `3/8`: `4` (`-> 7/2`) | SF `2/7`: `6` (`-> 8/3`) |
| `3` | SF `0`: `4` (`-> 4`); SF `8`: `4` (`-> 2`); SF `9`: `4` (`-> 3`) | SF `2`: `6` (`-> 8`); SF `3`: `6` (`-> 9`); SF `4`: `6` (`-> 0`) |
| `4` | SF `8`: `4` (`-> 2`); SF `9`: `4` (`-> 3`) | SF `2`: `6` (`-> 8`); SF `3`: `6` (`-> 9`) |
| `5` | SF `8`: `4` (`-> 2`) | SF `2`: `6` (`-> 8`) |
| `6` | SF `0/1/5/6/9`: `7, 7, 7, 7, 5` -> UL SFs `7, 8, 2, 3, 4` | SF `2/3/4/7/8`: `4, 6, 6, 4, 7` -> DL SFs `6, 9, 0, 1, 5` |

### Uplink PHY Test Coverage (`tests/ul_phy.rs`)

All uplink primitives and edge regressions pass deterministic host test suites in `rust/openmac-lte/tests/ul_phy.rs`:

- **Bands & SC-FDMA**: `bands_and_tdd_configs_match_esp32s3_capabilities`, `mixed_radix_dft_matches_naive_for_all_supported_ul_n_rb`, `half_sc_shift_and_dmrs_sequences_are_unit_modulus_and_invertible`, `scfdma_symbol_and_slot_loopback_with_7p5khz_shift`.
- **PRACH & PUCCH**: `prach_zc_closed_form_dft_and_tables_match_spec`, `prach_format0_and_format4_loopback_with_delay_and_awgn`, `prach_restricted_high_speed_loopback`, `pucch_rm20_code_roundtrip_and_minimum_distance`, `pucch_format1_1a_1b_and_format2_loopback`.
- **PUSCH & HARQ**: `pusch_qpsk_and_16qam_full_subframe_loopback_multipath_and_awgn`, `pusch_extended_cp_multi_cb_crc24b_and_crc_reject`, `harq_scheduler_fdd_and_tdd_ta_and_retune_plan`, `harq_tdd_config0_sfn_wrap_rv_power_control_and_dac10`, `pusch_validate_and_pucch_dtx_delta_ss_and_ext_cp_regressions`.

### Downlink OFDM vs Uplink SC-FDMA Subcarrier Mapping Comparison

| Property | Downlink OFDM (`phy/fft.rs`) | Uplink SC-FDMA (`ul/scfdma.rs`) |
|---|---|---|
| Transform pipeline | Direct frequency RE -> `N_FFT` IFFT + CP | `M_sc` DFT (`mixed_radix_dft`) -> `N_FFT` IFFT -> `+7.5 kHz` shift + CP |
| DC bin (`FFT` index `0`) | Unused (`active_sc_to_fft_bin` skips bin `0`) | Active (`ul_sc_to_fft_bin` maps `k = half_sc` onto bin `0`) |
| DC interference mitigation | Blank DC carrier | Half-subcarrier shift (`+7.5 kHz`) centres every tone at `(m + 0.5) * 15 kHz` |
| PAPR profile | High multi-carrier Gaussian peaks | Low single-carrier envelope enabling efficient `DAC-10` PA headroom |
