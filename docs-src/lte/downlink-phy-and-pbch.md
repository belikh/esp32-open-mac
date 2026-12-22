---
title: Downlink PHY and PBCH
summary: Pure-core math, radix-2 OFDM, timing-slope-aware CRS estimation, TBCC Viterbi, and 1/2/4-port PBCH/MIB decoding.
section: lte
order: 20
icon: pulse
audience: developers
status: stable
---

`openmac-lte::phy` decodes LTE Release 8/9 downlink channels from signed `Iq16` captures using pure-`core` math, iterative radix-2 FFTs, phase-slope-compensated [[term:CRS]] channel estimation, wrap-around `TBCC` Viterbi decoding, and 1-, 2-, and 4-port [[term:PBCH]] diversity combiners.

Every primitive runs without heap allocation and without `std` floating-point intrinsics (`libm` transcendentals are absent on `xtensa-esp32s3-none-elf`). The PBCH scanner locates subframe 0 in both PSS-aligned buffers and unaligned multi-millisecond captures, decoding `1.92 MS/s` streams across 1-port MRC, 2-port [[term:SFBC]], and 4-port SFBC-[[term:FSTD]].

::graphic rule/end

## Pure-core complex math and LLR scaling

`rust/openmac-lte/src/phy/math.rs` provides `Complex32` (`re: f32`, `im: f32`), scalar helpers, and baseband CFO derotation. `Complex32` defines `ZERO`, `ONE`, `new`, `from_polar`, `conj`, `norm_sq`, `norm`, `scale`, and `cdiv`, plus `Add`, `AddAssign`, `Sub`, `SubAssign`, `Mul`, and `Neg` operator implementations.

`cdiv` guards against zero denominators by returning `Complex32::ZERO` whenever `rhs.norm_sq() <= 1.0e-30`. Scalar helpers `abs_f32` (sign-bit mask `0x7fff_ffff`), `clamp_f32`, `max_f32`, and `min_f32` avoid `f32::abs` / `f32::clamp` libm dependencies.

| Function | Algorithm | Bounds and accuracy |
| --- | --- | --- |
| `sin_cos_f32(x)` | Quadrant reduction with `HALF_PI_HI` (`1.570_796_3`) and `HALF_PI_LO` (`4.371_139e-8`) plus degree-9 sine and degree-8 cosine polynomials on `[-pi/4, pi/4]`. | `< 2e-6` error across `[-1e6, 1e6]` radians. |
| `sqrt_f32(x)` | IEEE-754 bit-seed `0x1fbb_4f2e + (x.to_bits() >> 1)` followed by three Newton-Raphson iterations `0.5 * (y + x / y)`. | Returns `0.0` for `x <= 0.0`. |
| `ln_f32(x)` | Exponent extraction, mantissa reduction to `[sqrt(2)/2, sqrt(2)]`, and 5-term `artanh` series `(2*t*(1 + t^2/3 + ... + t^8/9))`. | Returns `-100.0` for `x <= 0.0`. |
| `log10_f32(x)` | Multiplies `ln_f32(x)` by `core::f32::consts::LOG10_E`. | Returns `-100.0 * LOG10_E` for `x <= 0.0`. |
| `atan2_f32(y, x)` | Octant-reduced 4-term minimax `atan(z)` polynomial in `phy/crs.rs`. | `< 3e-4` rad error over `[-pi, pi]`. |

All soft-bit decoders in `openmac-lte` follow one LLR sign convention: positive LLRs favour bit `0` and negative LLRs favour bit `1`. `llr_f32_to_i8(llr, scale)` rounds and clamps scaled LLRs to `[-127, 127]`, while `llr_f32_to_i16(llr, scale)` clamps to `[-16_000, 16_000]`.

`apply_cfo_correction_slice(samples, start_idx, sample_rate_hz, cfo_hz, out)` derotates each sample by `exp(-j * 2 * pi * cfo_hz * (start_idx + i) / sample_rate_hz)`. Passing `start_idx` maintains exact phase continuity across OFDM symbols inside a subframe. When `abs_f32(cfo_hz) < 1.0e-3`, it widens `Iq16` directly to `Complex32` without calling `sin_cos_f32`.

::graphic rule/end

## Radix-2 FFT and cyclic-prefix OFDM

`rust/openmac-lte/src/phy/fft.rs` implements iterative power-of-two Cooley-Tukey transforms and LTE cyclic-prefix OFDM modulation and demodulation (`N_SC_RB = 12`).

### In-place radix-2 FFT and IFFT

`fft_radix2_inplace(buf: &mut [Complex32], inverse: bool) -> LteResult<()>` accepts any power-of-two slice length `2 <= n <= 4096` (`LteError::InvalidArg` otherwise). It runs an in-place bit-reversal permutation, evaluates Cooley-Tukey decimation-in-time butterflies using `sin_cos_f32` twiddle recurrence (`sign = -1.0` forward, `+1.0` inverse), and scales every bin by `1 / n` on the inverse pass. Convenience functions `fft_inplace`, `ifft_inplace`, `fft_128`, and `ifft_128` delegate to `fft_radix2_inplace`.

### Cyclic prefix scaling across LTE bandwidths

`CyclicPrefix` (`Normal` or `Extended`) encodes exact 3GPP TS 36.211 §6.12 / Table 6.12-1 sample counts scaled linearly from the `2048`-point (`30.72 MS/s`) reference:

| Parameter | `6 PRB` (`N_FFT=128`, `1.92 MS/s`) | `15 PRB` (`256`, `3.84 MS/s`) | `25 PRB` (`512`, `7.68 MS/s`) | `50 PRB` (`1024`, `15.36 MS/s`) | `100 PRB` (`2048`, `30.72 MS/s`) |
| --- | --- | --- | --- | --- | --- |
| Normal CP sym `0` (`(160 * n_fft) / 2048`) | `10` | `20` | `40` | `80` | `160` |
| Normal CP sym `1..6` (`(144 * n_fft) / 2048`) | `9` | `18` | `36` | `72` | `144` |
| Extended CP all (`(512 * n_fft) / 2048`) | `32` | `64` | `128` | `256` | `512` |
| `slot_samples(n_fft)` (`0.5 ms`) | `960` | `1,920` | `3,840` | `7,680` | `15,360` |
| `subframe_samples(n_fft)` (`1.0 ms`) | `1,920` | `3,840` | `7,680` | `15,360` | `30,720` |

`fft_len_for_prb(n_rb_dl)` maps `6 -> Some(128)`, `15 -> Some(256)`, `25 -> Some(512)`, `50 -> Some(1024)`, `75 | 100 -> Some(2048)`, and any other count to `None`. `CyclicPrefix::symbols_per_slot()` returns `7` for `Normal` and `6` for `Extended`, `symbols_per_subframe()` doubles that (`14` or `12`), and `n_cp()` returns `1` or `0` for CRS seed initialisation.

### DC-skip subcarrier mapping and OFDM helpers

Because LTE downlink leaves the DC subcarrier (FFT bin `0`) empty, `active_sc_to_fft_bin(k, n_rb_dl, n_fft)` maps active subcarrier `k` (`0..n_rb_dl * 12`) around bin `0`:

- Negative subcarriers (`k < half_sc`, where `half_sc = (n_rb_dl * 12) / 2`) map to `n_fft - half_sc + k`.
- Positive subcarriers (`k >= half_sc`) map to `k - half_sc + 1`, skipping bin `0`.

`ofdm_demod_symbol` and `ofdm_demod_symbol_iq16` skip `cp_len` cyclic-prefix samples, optionally call `apply_cfo_correction_slice` starting at `sym_start + cp_len`, run `fft_inplace(fft_work)`, and scale each active bin by `1 / sqrt(n_fft)`. `ofdm_mod_symbol` zeroes `fft_work`, writes active bins via `active_sc_to_fft_bin`, runs `ifft_inplace`, multiplies by `sqrt(n_fft)`, copies the last `cp_len` samples to `out_samples[0..cp_len]`, and appends all `n_fft` samples. `ofdm_demod_slot` and `ofdm_mod_slot` iterate across `symbols_per_slot()` using `cp_len(n_fft, sym)` for each symbol.

::graphic rule/end

## Gold PRBS and CRS channel estimation

`rust/openmac-lte/src/phy/crs.rs` implements the 3GPP TS 36.211 §7.2 Gold pseudo-random sequence (`GoldSeq`) and §6.10.1 Cell-Specific Reference Signal (CRS) generator and channel estimator.

### Gold sequence generator (`GoldSeq`)

`GoldSeq` holds two 31-bit shift registers (`x1: u32`, `x2: u32`) in LSB-first order where bit `k` stores `x(n + k)`. `GoldSeq::new(c_init)` initialises `x1 = 1` and `x2 = c_init & 0x7fff_ffff`, then advances `GOLD_NC = 1600` steps via `skip(GOLD_NC)`. Each `next_bit()` returns `(x1 ^ x2) & 1` and shifts both registers with feedback polynomials `f1 = (x1 ^ (x1 >> 3)) & 1` and `f2 = (x2 ^ (x2 >> 1) ^ (x2 >> 2) ^ (x2 >> 3)) & 1` injected at bit `30`. `fill_bits` fills an unpacked `{0, 1}` slice directly.

### CRS placement and sequence generation

`crs_c_init(pci, slot_idx, sym_in_slot, cp)` evaluates `(1 << 10) * (7 * (ns + 1) + l + 1) * (2 * pci + 1) + 2 * pci + cp.n_cp()`. `crs_v_offset(port, slot_idx, sym_in_slot, cp)` defines which OFDM symbols and `v` shifts carry CRS (`last_crs = cp.symbols_per_slot() - 3`, which is `4` for normal CP and `3` for extended CP):

| Port | Symbol `0` `v` | Symbol `last_crs` `v` | Symbol `1` `v` |
| --- | --- | --- | --- |
| `0` | `0` | `3` | none |
| `1` | `3` | `0` | none |
| `2` | none | none | `3 * (slot_idx & 1)` |
| `3` | none | none | `3 + 3 * (slot_idx & 1)` |

Subcarrier `k` carries CRS for `port` when `(k % 6) == ((v + (pci % 6)) % 6)` (`is_crs_re_for_port`). `is_crs_re(pci, slot_idx, sym_in_slot, k, num_reserved_ports, cp)` checks all ports in `0..num_reserved_ports.min(4)`. `generate_crs_symbols` advances `GoldSeq` by `2 * (N_RB_MAX_DL - n_rb_dl)` (`N_RB_MAX_DL = 110`, TS 36.211 §6.10.1.2 `m' = m + N_RB_max_DL - N_RB_DL`) and outputs `2 * n_rb_dl` QPSK symbols `INV_SQRT2 * ((1 - 2*c0) + j*(1 - 2*c1))`.

### Timing-offset phase-slope compensation

On live captures, the FFT start sample often sits a few samples inside the cyclic prefix. A timing offset of `d` samples multiplies subcarrier `k` by `exp(j * 2 * pi * k * d / N_FFT)`, rotating adjacent CRS tones (6 FFT bins apart) by `>= 90` degrees. Naive complex linear interpolation across raw CRS estimates blurs amplitude into cancellation troughs, and naive adjacent-tone differences collapse estimated SNR toward `-20 dB`.

`estimate_symbol_channel_freq` and `finish_crs_metrics` remove that linear timing ramp before interpolating or estimating noise variance:

1. **LS CRS extraction**: For each CRS tone `m` in `0..(2 * n_rb_dl)` at subcarrier `k = 6 * m + k_off`, compute `h_m = rx_sym[k] * conj(r)` (`|r|^2 == 1`) and write directly into `out_h_sc[k]` with zero extra stack arrays.
2. **Coherent phase-slope detection**: Accumulate adjacent same-symbol cross-correlation `d_sum += h_m * prev_h.conj()` and mean pair power `pair_pwr += 0.5 * (prev_h.norm_sq() + h_m.norm_sq())`, skipping the single CRS pair that straddles DC (`prev_k < half_sc && k >= half_sc`, where bin spacing is `7` instead of `6`).
3. **Derotation and DC-aware interpolation**: When `pair_pwr > 1.0e-12` and `d_sum.norm() > TIMING_SLOPE_COHERENCE_MIN * pair_pwr` (`0.35`), compute `theta_bin = atan2_f32(d_sum.im, d_sum.re) / 6.0`. When `abs_f32(theta_bin) >= 1.0e-3`, derotate each CRS estimate by `exp(-j * theta_bin * rel_fft_bin(k, half_sc))`, linearly interpolate across `rel_fft_bin` coordinates (`k` below `0`th CRS and above last CRS hold flat), and restore the phase ramp via incremental complex multiplication (`w_dc_skip = w_step * w_step` across `half_sc`).

`finish_crs_metrics` populates `ChannelMetrics` (`rsrp_lin`, `rsrp_db`, `noise_var`, `snr_db`). It removes the unit phase step `r_step = d_sum / |d_sum|` before measuring `noise_var = max(0.5 * diff_acc / pair_cnt, 1.0e-7)`, computes `rsrp_lin = max(raw_power - noise_var, max(raw_power * 0.01, 1.0e-9))`, and derives `snr_db = 10 * log10(rsrp_lin / noise_var)`.

`estimate_slot_channel` estimates ports `0` or `1` (`port > 1` returns `LteError::Unsupported`, because ports `2/3` have only one CRS symbol per slot and are handled on demand by `CrsSymEstimator` in `pdcch_pdsch.rs`). It interpolates linearly across symbols `1..last_crs` and holds `last_crs` flat for trailing symbols. `estimate_subframe_channel` calls `estimate_slot_channel` on slots `0` and `1`, then replaces the trailing flat hold in slot `0` (`last_crs + 1..n_sym_slot`) with linear interpolation into slot `1` symbol `0` and averages `rsrp_lin` and `noise_var`.

::graphic rule/end

## Tail-biting convolutional coding (`TBCC` and Viterbi)

`rust/openmac-lte/src/phy/viterbi.rs` implements TS 36.212 CRC-16, rate-1/3 tail-biting convolutional encoding (`K = 7`, `TBCC_STATES = 64`), sub-block interleaving, circular-buffer rate matching, and two-pass wrap-around Viterbi decoding.

`crc16_bits` and `crc16_bytes` compute MSB-first CRC-16 with generator `CRC16_POLY = 0x1_1021` (`x^16 + x^12 + x^5 + 1`). `tbcc_encode` implements octal generator polynomials `G0 = 0o133`, `G1 = 0o171`, and `G2 = 0o165` (`tbcc_outputs`). Per TS 36.212 §5.1.3.1, it seeds the 6-bit trellis state from the final 6 input bits (`state = (state << 1) | input_bits[k - 1 - i]`) so the shift register starts and ends in the same state, then shifts `state = ((bit << 5) | (state >> 1)) & 0x3f` for each bit.

For circular-buffer rate matching (`§5.1.4.2`), `cc_subblock_rows(k)` computes `R = (k + 31) / 32` (`CC_SUBBLOCK_COLS = 32`). `subblock_interleave_cc` prepends `nd = R * 32 - k` `u8::MAX` (`<NULL>`) markers before the `k` bits in an `R x 32` row-major matrix and reads columns out in `CC_INTERCOL_PERM` order (`cc_interleave_index` computes the inverse mapping via `CC_INTERCOL_PERM_INV`):

```text title="CC_INTERCOL_PERM (TS 36.212 Table 5.1.4-2)"
[1, 17, 9, 25, 5, 21, 13, 29, 3, 19, 11, 27, 7, 23, 15, 31,
 0, 16, 8, 24, 4, 20, 12, 28, 2, 18, 10, 26, 6, 22, 14, 30]
```

`rate_match_cc` concatenates interleaved streams `d0`, `d1`, and `d2` into `v_scratch` of length `kw = 3 * R * 32` and reads out `out.len()` non-null bits wrapping at `kw`. `rate_dematch_cc` avoids any `kw`-byte buffer by advancing the virtual circular index `w_idx`, skipping `<NULL>` cells (`mat_idx < nd`), and soft-combining incoming LLRs directly into `s0[0..k]`, `s1[0..k]`, and `s2[0..k]`.

`tbcc_decode_viterbi(s0, s1, s2, out_bits)` supports `6 <= k <= 128` using `~1.5 KiB` of stack:

- `pm` and `pm_next` (`[f32; 64]` each) hold path metrics across all `TBCC_STATES = 64` states.
- `tb: [u64; 128]` packs all `64` survivor decisions at time `t` into a single `u64`, where bit `next_s` is `1` when the winning predecessor was `prev1 = ((next_s << 1) & 0x3e) | 1` rather than `prev0 = (next_s << 1) & 0x3e`.
- Pass `0` runs `0..k` from zero-initialised metrics, subtracting `max_m` every symbol step to prevent floating-point drift. Pass `1` continues from the converged wrapped metrics and populates `tb[t]`.
- Traceback starts at the highest-metric ending state `best_s` and recovers `in_bit = ((cur >> 5) & 1) as u8` while stepping backward `cur = ((cur << 1) & 0x3e) | prev_lsb`. If `cur != best_s` at `t = 0`, the decoder tests all `64` candidate ending states and selects the highest-metric path that closes circularly (`c == cand`).

`rate_dematch_and_decode_tbcc(rx_llrs, k, out_bits)` wraps `rate_dematch_cc` and `tbcc_decode_viterbi` for messages up to `128` bits (`[f32; 128]` scratch per stream).

::graphic rule/end

## PBCH encoding and 1/2/4-port MIB decoding

`rust/openmac-lte/src/phy/pbch.rs` encodes and decodes the 24-bit Master Information Block (`Mib`, TS 36.331 §6.2.2) carried on the central `PBCH_PRB = 6` resource blocks (`PBCH_SC = 72` subcarriers) in slot `1`, symbols `0..4` of subframe `0`.

### `Mib` wire layout and CRC masks

`Mib` encodes big-endian across 24 bits (`to_bits` / `from_bits`):

| Bit slice | Width | Field | Decoding / values |
| --- | --- | --- | --- |
| `0..3` | `3` | `dl-Bandwidth` | `0 -> 6`, `1 -> 15`, `2 -> 25`, `3 -> 50`, `4 -> 75`, `5 -> 100` PRBs (`DL_BW_PRB_TABLE`). |
| `3` | `1` | `phich-Duration` | `0` = normal, `1` = extended (`phich_duration_extended`). |
| `4..6` | `2` | `phich-Resource` | `0 -> 1/6`, `1 -> 1/2`, `2 -> 1`, `3 -> 2` (`phich_ng_ratio()`). |
| `6..14` | `8` | `systemFrameNumber` MSBs | Upper 8 bits (`sfn_msb8`); full 10-bit `sfn()` combines `(sfn_msb8 << 2) | (sfn_mod4 & 3)`. |
| `14..24` | `10` | `spare` | Reserved trailing bits (`0` in Release 8/9). |

`encode_pbch_bits` appends CRC-16 XORed with the TS 36.212 Table 5.3.1.1-1 antenna-port mask (`PBCH_MASK_1PORT = 0x0000`, `PBCH_MASK_2PORT = 0xffff`, `PBCH_MASK_4PORT = 0x5555`), calls `tbcc_encode` on the `40`-bit block, rate-matches to `4 * chunk_bits` (`PBCH_BITS_NORMAL = 480` for `240` QPSK REs, `PBCH_BITS_EXTENDED = 432` for `216` QPSK REs), slices the `sfn_mod4` (`0..=3`) 10 ms phase, and scrambles with `GoldSeq::new(pci as u32)` skipped by `phase * chunk_bits`.

`decode_pbch_llrs` tests all four `40 ms` scrambling phases (`0..4`). For each phase, it descrambles, runs `rate_dematch_cc` (`K = 40`), decodes via `tbcc_decode_viterbi`, computes `xor_mask = crc16_bits(&decoded[..24]) ^ rx_crc`, and maps `{0x0000, 0xffff, 0x5555}` to `1`, `2`, or `4` antenna ports. To reject random 16-bit CRC collisions on pure noise (`~1 in 65536` per phase), it re-encodes each candidate `Mib` and requires normalised soft correlation `corr / energy > 0.48`, keeping the highest-scoring phase.

### Multi-port SFBC and SFBC-FSTD combining

`is_pbch_re` excludes CRS positions of all four antenna ports (`0..=3`) in slot `1` regardless of the cell's actual port count, matching TS 36.211 §6.6.4. In `decode_mib_from_subframe0_inner`, slot `1` symbols `0..4` and symbol `last_crs` (`4` normal / `3` extended) are demodulated once (`N_FFT = 128`, `SAMPLE_RATE_1P92M_HZ = 1_920_000.0`). Residual CFO phase rotation across slot `1` (`dphi_time`) is estimated from `h0_sym0` and `h0_last` (`h1` fallback if `h0` is near zero) via `estimate_time_phase_delta` and applied by `interp_time_coherent` when `abs_f32(dphi_time) >= 0.02` rad.

The decoder reuses a single `[f32; 480]` LLR buffer across all three port modes in order:

1. **2-port SFBC**: Combines `(prev_r, r)` with `(prev_h0, prev_h1)` and `(h0, h1)` using `x0 = prev_h0.conj() * prev_r + h1 * r.conj()` and `x1 = h0.conj() * r - prev_h1 * prev_r.conj()`, divided by `norm2 = max(m0.rsrp_lin + m1.rsrp_lin, 1.0e-6)` and clamped to `[-16.0, 16.0]`. Returns `(mib, snr_2p)` when `mib.num_ant_ports == 2`.
2. **4-port SFBC-FSTD (`fill_llrs_4port_sfbc_fstd`)**: Marked `#[inline(never)]` so `h2_sym1` and `h3_sym1` never overlap `decode_pbch_llrs` on the Xtensa stack. It demodulates slot `1` symbol `1`, estimates ports `2` and `3`, phase-aligns them from symbol `1` to symbol `l` via `dphi_time * (alpha - 1 / last_crs)`, and alternates port pairs `(0, 2)` on even RE pairs (`norm02 = m0.rsrp_lin + m2.rsrp_lin`) and `(1, 3)` on odd RE pairs (`norm13 = m1.rsrp_lin + m3.rsrp_lin`). Combined `snr_4p` weights ports `[2.0, 2.0, 1.0, 1.0]` to reflect that ports `0` and `1` carry twice as many CRS symbols as ports `2` and `3`.
3. **1-port MRC**: Computes `eq1 = r * h0.conj()` divided by `norm1 = max(m0.rsrp_lin, 1.0e-6)`, serving both 1-port cells and deeply faded multi-port fallbacks.

### Unaligned multi-ms stream scanner (`decode_mib_from_stream`)

`decode_mib_from_stream(samples_1p92m, pci, cfo_hz) -> LteResult<PbchDecodeResult>` finds subframe 0 at arbitrary offsets and returns `PbchDecodeResult { mib, subframe0_offset, snr_db }`:

1. **Slot-aligned fast path**: Tests offsets `0, 960, 1920, ...` (`SUBFRAME_SAMPLES_1P92M / 2` steps) for buffers already aligned by PSS correlation.
2. **CP autocorrelation excess ranking**: Samples up to `16` evenly spaced chunks across the capture. For each lag `d` in `0..137` (`137` is the nominal normal-CP OFDM symbol period at `1.92 MS/s`), it correlates `9`-sample cyclic prefixes against sample `d + 128` across `6` consecutive symbols. Ranking by `excess = best_coh - (sum_coh / 137.0)` rejects both unmodulated CW tones (which yield flat high correlation at every `d`) and wideband interference bursts, retaining up to `3` distinct symbol phases modulo `137` (`mod137_dist > 3`).
3. **CRS coherence ranking and fine offset search**: For each retained symbol phase and `14` symbol offsets per `1920`-sample frame, `slot1_sym0_crs_score` measures adjacent-CRS coherence on slot `1` symbol `0` (`max(port 0, port 1)`). `insert_top_candidate` deduplicates offsets within `±3` samples so one wide peak cannot crowd out true `+10 ms` frame boundaries, keeping the top `16` candidates. Stage 3 tries `[0, -1, 1, -2, 2, -3, 3]`-sample fine shifts around each candidate until `decode_mib_from_subframe0_inner` succeeds.

`encode_pbch_subframe0(mib, pci, cp, out_tx_port0, out_tx_port1)` synthesises `1920`-sample `Complex32` waveforms containing `1`- or `2`-port CRS and `PBCH` symbols for unit tests (`tests/phy_dl.rs` and `tests/phy_rx_diag.rs`).

::graphic rule/end

## Resource Grid Allocation and Live Field Diagnostics (`phy_rx_diag.rs`)

### `PBCH` and `CRS` Resource Element Layout in Subframe `0`

Understanding why `is_pbch_re` reserves all four antenna ports' `CRS` locations even on 1-port cells requires viewing Slot `1`, Symbols `0..=3` of a `PBCH` resource block (`k mod 12`):

```text
Slot 1, Symbols 0..=3 in One Central PRB (k_rel = 0..11, 1 PRB = 12 subcarriers)
Symbol 0: CRS0/1 occupy k_off + {0, 3, 6, 9} -> 4 CRS REs, 8 PBCH QPSK REs
Symbol 1: CRS2/3 occupy k_off + {0, 3, 6, 9} -> 4 CRS REs, 8 PBCH QPSK REs
Symbol 2: Zero CRS REs across all 4 ports     -> 0 CRS REs, 12 PBCH QPSK REs
Symbol 3: Zero CRS REs across all 4 ports     -> 0 CRS REs, 12 PBCH QPSK REs
Total per PRB: 40 PBCH REs -> across 6 central PRBs = 240 QPSK REs (480 bits, Normal CP)
Extended CP: Symbol 3 moves CRS0/1 to sym 3 -> 4 fewer PBCH REs/PRB = 216 QPSK REs (432 bits)
```

Because `is_pbch_re` skips `CRS` tones of ports `0..=3` unconditionally on Symbols `0` and `1` (Normal CP) or Symbols `0`, `1`, and `3` (Extended CP), total `PBCH` capacity stays fixed at `480` bits (`Normal`) or `432` bits (`Extended`). That invariant holds regardless of whether the cell uses `1`, `2`, or `4` antennas (`TS 36.211` Section 6.6.4).

### `4`-Port `SFBC-FSTD` Transmission vs Reception Matrix

In 3GPP `TS 36.211` Section 6.3.4.3, 4-port `PBCH` and `PDSCH` precoding splits adjacent QPSK/QAM pairs across disjoint antenna port pairs so no four-way cancellation nulls form:

- **Even symbol pairs `(x_{4i}, x_{4i+1})`** map onto antenna ports `(0, 2)`:
  - `y^(0) = [ x_{4i}, x_{4i+1} ] / sqrt(2)`
  - `y^(2) = [ -conj(x_{4i+1}), conj(x_{4i}) ] / sqrt(2)`
- **Odd symbol pairs `(x_{4i+2}, x_{4i+3})`** map onto antenna ports `(1, 3)`:
  - `y^(1) = [ x_{4i+2}, x_{4i+3} ] / sqrt(2)`
  - `y^(3) = [ -conj(x_{4i+3}), conj(x_{4i+2}) ] / sqrt(2)`

`fill_llrs_4port_sfbc_fstd` implements the exact Alamouti conjugate inverse for both pairs while interpolating ports `2` and `3` from `slot 1 symbol 1` across `symbols 0..=3` using `dphi_time` CFO tracking from `h0` (`h1` fallback).

### Diagnostic Regression Invariants (`tests/phy_rx_diag.rs`)

Live over-the-air ESP32-S3 SDR captures exposed three real-world impairments now permanently locked down in `tests/phy_rx_diag.rs`:

1. **Cyclic-prefix timing offsets (`tau = 3..7` samples early)**: When `PSS` peak selection lands a few samples inside the cyclic prefix, adjacent `CRS` tones (spaced `6` bins apart) rotate by `>= 90` degrees. Without `theta_bin` derotation inside `estimate_symbol_channel_freq` and `finish_crs_metrics`, linear complex interpolation suffers destructive troughs and SNR collapses to `-20.8 dB`. Compensating `theta_bin` restores calibrated `10 dB` `SNR` accuracy within `±1.5 dB` across `tau = 3..7`.
2. **Residual `CFO` across `slot 1`**: Uncompensated residual carrier frequency offset bends `h0` vs `h1` across symbols `0..=4`. `estimate_time_phase_delta` measures `dphi_time` whenever `abs_f32(dphi_time) >= 0.02` radians and phases ports `0..=3` coherently via `interp_time_coherent`.
3. **CW tones, `Boxcar8` passband droop, and impulse interference (`stream_scanner_30ms_survives_interference_cw_droop_and_jitter`)**: Evaluates `PCI 151` (`2` and `4` ports, `50 PRB`, `+545 Hz` CFO) and `PCI 246` (`4` ports, `100 PRB`, `-710 Hz` CFO) inside `30 ms` (`57,600`-sample) buffers containing `Boxcar8` `sinc` passband droop, `±3`-sample jitter, a `22,000`-amplitude broadband impulse burst in `[1..2 ms]`, and a `26,000`-amplitude `135 kHz` pure CW tone in `[10..11.5 ms]`. `decode_mib_from_stream`'s CP `excess` ranking rejects the CW tone (high correlation everywhere, zero excess over mean), resolves `subframe0_offset` within `<= 4` samples, and recovers `snr_db` within `10 ± 3 dB`, while `pure_awgn_30ms_is_cleanly_rejected` confirms zero false-positive `MIB` detections on pure noise.

### Parseval Scaling and `N_FFT` Subcarrier Geometry (`phy/fft.rs`)

Because `ofdm_demod_symbol` divides FFT outputs by `sqrt(n_fft)` (matching unitary DFT normalisation), average signal energy per active resource element remains `1.0` across all supported LTE carrier widths (`6, 15, 25, 50, 75, 100 PRB`), keeping `PBCH`, `PCFICH`, `PDCCH`, and `PDSCH` `noise_var` thresholds width-independent:

```text
active_sc_to_fft_bin Mapping (Example: 6 PRB, 72 Active Subcarriers, N_FFT = 128)
k = 0..36  (negative freq, half_sc = 36) -> FFT bins  92..128 (N_FFT - 36 + k)
DC bin     (unused in LTE DL)            -> FFT bin   0       (always skipped)
k = 36..72 (positive freq)               -> FFT bins  1..37   (k - 36 + 1)
Unused guard bands                       -> FFT bins  37..92  (55 null subcarriers)
```

Using `rel_fft_bin(k, half_sc)` (`k - half_sc` for negative `k`, `k - half_sc + 1` for positive `k`), `estimate_symbol_channel_freq` accounts for the exact `7`-bin jump across DC when one `CRS` pair straddles `k = half_sc` while keeping standard `6`-bin steps everywhere else.

### `TBCC` Circular Closure and `PBCH` 40 ms Phase Matrix

`PBCH` repeats a scrambled `40`-bit `Mib + CRC-16` payload across four `10 ms` radio frames (`sfn_mod4 = 0, 1, 2, 3`) using `GoldSeq::new(pci)` split into four `480`-bit (Normal CP) or `432`-bit (Extended CP) quarters. Because a single `10 ms` subframe capture carries no explicit `sfn_mod4` field inside the `24`-bit `Mib` payload, `decode_pbch_llrs` runs four independent descramble-and-Viterbi passes (`phase = 0..4`):

| Phase tested | Gold sequence skip offset | Derived `sfn()` LSBs | Acceptance gate |
|---|---|---|---|
| `0` | `0` bits | `(sfn_msb8 << 2) \| 0` | CRC XOR mask in `{0x0000, 0xffff, 0x5555}` + `corr / energy > 0.48` |
| `1` | `1 * chunk_bits` (`480` / `432`) | `(sfn_msb8 << 2) \| 1` | CRC XOR mask in `{0x0000, 0xffff, 0x5555}` + `corr / energy > 0.48` |
| `2` | `2 * chunk_bits` (`960` / `864`) | `(sfn_msb8 << 2) \| 2` | CRC XOR mask in `{0x0000, 0xffff, 0x5555}` + `corr / energy > 0.48` |
| `3` | `3 * chunk_bits` (`1440` / `1296`) | `(sfn_msb8 << 2) \| 3` | CRC XOR mask in `{0x0000, 0xffff, 0x5555}` + `corr / energy > 0.48` |

When the Viterbi traceback from `best_s` fails circular closure (`cur != best_s` at `t = 0`), `tbcc_decode_viterbi` evaluates all `64` ending states (`0..64`) and picks the highest-metric trellis cycle whose starting state matches its ending state. Combined with re-encoded soft correlation (`corr / energy > 0.48`), false `16`-bit CRC positives across `4` phases x `3` antenna masks (`12` trials per subframe) drop to zero in pure AWGN.

### IEEE-754 Bit Math and `phy_dl.rs` / `phy_rx_diag.rs` Verification

Because `xtensa-esp32s3-none-elf` compiles `openmac-lte` under `#![no_std]` without linking `libm`, `phy/math.rs` keeps transcendental errors bounded for physical-layer metrics:

- **`sin_cos_f32` range reduction**: Subtracts multiples of `pi / 2` using split high/low constants (`HALF_PI_HI` and `HALF_PI_LO`) before degree-9/degree-8 minimax polynomials, holding phase error under `2e-6` even after accumulating `1.92 MHz * 30 ms` sample indices during CFO derotation.
- **`sqrt_f32` Newton-Raphson seed**: Starts at bit-pattern `0x1fbb_4f2e + (x.to_bits() >> 1)` (`~3%` initial accuracy) and runs three iterations `0.5 * (y + x / y)` to achieve full `f32` mantissa precision.
- **Test coverage (`tests/phy_dl.rs` & `tests/phy_rx_diag.rs`)**: Unit suites verify `GoldSeq` against 3GPP reference vectors, `fft_radix2_inplace` across `128..=2048` points, `CRS` multipath SNR calibration across `1/2/4` ports, `TBCC` rate matching under punctured AWGN, CP timing offsets (`tau = 3..7` samples), residual `slot 1` CFO, and `30 ms` interference/CW immunity.

### `decode_mib_from_stream` 3-Stage Search Architecture

Scanning raw `1.92 MS/s` captures without prior PSS alignment follows a deterministic three-stage funnel that balances false-positive rejection against CPU cost on ESP32-S3:

```text
Raw 1.92 MS/s Iq16 Buffer (typically 20..40 ms)
  │
  ├──► Stage 1 (Aligned Fast Path):
  │      Probe offsets 0, 960, 1920... (0.5 ms slot boundaries)
  │      -> Instant decode for already PSS-aligned buffers
  │
  ├──► Stage 2 (CP Autocorrelation Excess Ranking):
  │      Sample up to 16 chunks; test lags d in 0..137 (9-sample CP @ +128)
  │      Rank by excess = best_coh - mean_coh (rejects CW tones & impulse bursts)
  │      Retain top 3 distinct symbol phases modulo 137 (mod137_dist > 3)
  │
  └──► Stage 3 (CRS Coherence & Fine ±3-Sample Polish):
         Evaluate slot1_sym0_crs_score across 14 symbols/frame x 3 phases
         Deduplicate ±3 samples; test top 16 candidates at offsets [0,-1,1,-2,2,-3,3]
         -> decode_mib_from_subframe0_inner (1/2/4-port + 40 ms phase check)
```

Using `excess` rather than raw autocorrelation energy is critical on live ESP32-S3 SDR captures. Unmodulated LO leakage or CW spurs exhibit high correlation at every lag `d in 0..137`, yielding `excess ~ 0`, whereas true cyclic-prefix LTE OFDM waveforms peak sharply at one lag modulo `137` samples.

### `GoldSeq` 31-Bit LFSR Registers (`phy/crs.rs`)

Per `3GPP TS 36.211` Section 7.2, `GoldSeq` runs two length-31 m-sequences shifted `GOLD_NC = 1600` steps ahead of the first output bit so initial seed correlations decay before bit `0`:

```text
GoldSeq Shift Registers (LSB-first bit k = x(n + k))
  x1 (init = 1):          feedback f1 = (x1 ^ (x1 >> 3)) & 1          -> inject at bit 30
  x2 (init = c_init):     feedback f2 = (x2 ^ (x2>>1) ^ (x2>>2) ^ (x2>>3)) & 1 -> bit 30
  output bit c(n) = (x1 ^ x2) & 1
```

Skipping `GOLD_NC = 1600` cycles on construction plus `2 * (110 - n_rb_dl)` cycles ahead of `generate_crs_symbols` keeps `CRS`, `PBCH`, `PCFICH`, `PDCCH`, and `PDSCH` scrambling sequences aligned to narrow-band central PRBs across all carrier widths (`6..=100 PRB`).

### Normal-CP 4-Port `CRS` Resource Grid (`Slot 0` & `Slot 1`)

Each Normal-CP subframe (`14` OFDM symbols, `0..13`) distributes cell-specific pilots across four antenna ports (`3GPP TS 36.211` Section 6.10.1.2) using `v_shift = pci % 6`:

```text
One PRB (k = 0..11) Across Symbols l = 0..6 (Slot 0) and l = 7..13 (Slot 1)
  l = 0, 7  (sym 0): Port 0 at v=0 (+v_shift); Port 1 at v=3 (+v_shift)
  l = 1, 8  (sym 1): Port 2 at v=0/3 (slot%2);  Port 3 at v=3/0 (slot%2)
  l = 2, 3  (sym 2,3): Data / PDCCH / PBCH only (zero CRS tones)
  l = 4, 11 (sym 4): Port 0 at v=3 (+v_shift); Port 1 at v=0 (+v_shift)
  l = 5, 6, 12, 13: Data / PDSCH / PSS / SSS (zero CRS tones)
```

Note how Ports `0` and `1` appear twice per slot (`sym 0` and `sym 4`, spaced `4` symbols apart) whereas Ports `2` and `3` appear only once per slot (`sym 1`), explaining why `estimate_slot_channel` supports Ports `0` and `1` across full slots while `CrsSymEstimator` handles Ports `2` and `3` on demand.

### `Mib` Reserved Field Validation and `phich_ng_ratio`

`Mib::from_bits(&[u8; 24])` checks `dl-Bandwidth` (`0..=5`) against `DL_BW_PRB_TABLE = [6, 15, 25, 50, 75, 100]` (`6` and `7` return `None` / `LteError::ParseError` so random bit errors on `PBCH` never produce bogus bandwidth allocations such as `0` or `200` PRBs). `phich_ng_ratio()` maps `phich-Resource` (`0..=3`) onto numerator/denominator pairs `(1, 6)`, `(1, 2)`, `(1, 1)`, and `(2, 1)` consumed directly by `num_phich_groups` in `phy::pdcch_pdsch`.

### Diversity Combining Weights Across `1`, `2`, and `4` Ports

In `decode_mib_from_subframe0_inner`, soft LLR amplitudes and final reported SNR account for port-specific energy normalisation:

- **1-port MRC**: Single-antenna symbol energy divides by `max(m0.rsrp_lin, 1e-6)`; SNR comes directly from `m0.snr_db`.
- **2-port SFBC**: Pairs adjacent QPSK symbols `(prev_r, r)` via Alamouti combining, normalises by `max(m0.rsrp_lin + m1.rsrp_lin, 1e-6)` (`3 dB` transmit split across two ports), and averages `m0` and `m1` metrics.
- **4-port SFBC-FSTD**: `fill_llrs_4port_sfbc_fstd` normalises even pairs `(0, 2)` by `m0.rsrp_lin + m2.rsrp_lin` and odd pairs `(1, 3)` by `m1.rsrp_lin + m3.rsrp_lin`. Because ports `0` and `1` carry two CRS symbols per slot (`sym 0`, `sym 4`) while ports `2` and `3` carry one CRS symbol per slot (`sym 1`), overall cell SNR applies weights `[2.0, 2.0, 1.0, 1.0]` across the four per-port SNR estimates.

:::see-also
- [[lte/overview|LTE stack overview]]
- [[lte/pdcch-pdsch-and-tdd|PDCCH, PDSCH, and TDD]]
- [[concepts/lte-and-sdr-design|LTE and SDR design]]
:::
