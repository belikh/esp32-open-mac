---
title: PDCCH, PDSCH, and TDD
summary: PCFICH, PHICH REG avoidance, FDD/TDD DCI 0/1A/1C blind search, 64-QAM LLRs, TS 36.213 TBS tables, multi-CB Turbo, and DwPTS.
section: lte
order: 30
icon: sliders
audience: developers
status: stable
---

`rust/openmac-lte/src/phy/pdcch_pdsch.rs` and `turbo.rs` implement the complete LTE Release 8/9 downlink control and shared-channel receiver plus synthetic IQ loopback encoders. The receiver handles `1`, `2` ([[term:SFBC]]), and `4` (SFBC-[[term:FSTD]]) antenna ports across `6..=100` PRBs, QPSK, 16-QAM, and 64-QAM constellations, multi-code-block (`C >= 1`) transport blocks beyond `1500` bytes, and both FDD and TDD frames including `DwPTS` special subframes.

All large grids, LLR vectors, and Turbo extrinsic arrays are borrowed from caller-supplied slices, while 4-port `CRS` estimation runs on the fly inside `CrsSymEstimator` using roughly `120` bytes of stack. Complete 3GPP TS 36.213 Table 7.1.7.2.1-1 transport block sizes and all `188` TS 36.212 Table 5.1.3-3 `QPP` parameters live in flash `.rodata`.

::graphic rule/end

## `PCFICH`, `PHICH`, and `O(1)`-stack 4-port CRS estimation

Control-region decoding starts on symbol `0` of every downlink or `DwPTS` subframe by extracting the 2-bit Control Format Indicator (`CFI` in `1..=3`) from `PCFICH`.

### `PCFICH` mapping and decoding

`pcfich_reg_starts(pci, n_rb_dl)` computes the four starting subcarriers of the `PCFICH` Resource Element Groups (`REG`s) in symbol `0` per TS 36.211 §6.7.4:

```text title="PCFICH REG subcarrier calculation"
k_bar = 6 * (pci % (2 * n_rb_dl))
reg[i] = (k_bar + ((i * n_rb_dl) / 2) * 6) % (n_rb_dl * 12)   // i = 0..=3
```

Each `REG` spans `6` contiguous subcarriers in symbol `0`, of which `2` are reserved for `CRS` ports `0` and `1` and `4` carry `PCFICH` QPSK symbols (`16` symbols = `32` coded bits total). `pcfich_c_init(pci, subframe_idx)` computes `((subframe_idx + 1) * (2 * pci + 1) * 512) + pci` for `GoldSeq` scrambling. `encode_pcfich_symbols` maps `CFI` `1..=3` through `CFI_CODEWORDS = [0x6db6_db6d, 0xb6db_6db6, 0xdb6d_b6db]` (TS 36.212 Table 5.3.4-1).

`cfi_to_ctrl_symbols(cfi, n_rb_dl)` translates `CFI` to the number of control OFDM symbols per TS 36.211 Table 6.7-1: `(cfi as usize) + 1` when `n_rb_dl <= 10` (`2`, `3`, or `4` symbols at `1.4 MHz`), and `cfi as usize` otherwise.

`decode_pcfich` handles `1`-port MRC and `2`-port SFBC (`x0 = prev_h0.conj() * prev_r + h1 * r.conj()`, `x1 = h0.conj() * r - prev_h1 * prev_r.conj()`). `decode_pcfich_4port` handles `4`-port SFBC-FSTD by pairing `(0, 2)` on even RE pairs and `(1, 3)` on odd RE pairs, calling `finish_pcfich_decode` to descramble all `32` soft LLRs and correlate against `CFI_CODEWORDS`.

### `CrsSymEstimator` for 4-port ports `2` and `3`

On a `100 PRB` (`1200`-subcarrier) subframe, allocating full-symbol `[Complex32; 1200]` arrays for ports `2` and `3` would consume `9.6 KiB` per symbol on the stack or require two extra PSRAM buffers. `CrsSymEstimator` avoids both by streaming least-squares `CRS` estimation in `O(1)` stack (`~120` bytes):

1. `CrsSymEstimator::new(rx_sym, pci, slot_idx, sym_in_slot, port, cp, n_rb_dl)` makes two lightweight read-only passes over `rx_sym` (symbol `1` of slot `0` or slot `1`) to extract `ChannelMetrics` (`rsrp_lin`, `noise_var`, `snr_db`) and the common timing-offset phase slope `theta_bin`.
2. `reset_cursor` caches the first two derotated `CRS` tone estimates (`cur_h_derot`, `next_h_derot`) and a `GoldSeq` cursor at `m = 1`.
3. `estimate_at(rx_sym, k)` advances the cursor lazily as `k` increases across `0..n_sc`, linearly interpolates across DC-aware `rel_fft_bin` coordinates, holds edge tones flat, and restores `exp(+j * theta_bin * rel_fft_bin(k, half_sc))`. If `k` steps backward, `estimate_at` resets the cursor automatically.

Because symbol `1` sits one symbol after symbol `0` (`rot_from_sym1 = exp(-j * dphi / last_crs)`), `decode_pcfich_4port` and `decode_pdcch_grants` compensate residual CFO rotation between symbol `1` and any symbol `sym` using `dphi` estimated from `h0_grid`.

### `PHICH` avoidance and `PDCCH` REG interleaving

`num_phich_groups(mib, n_rb_dl, cp)` computes `base = ceil((num * n_rb_dl) / (den * 8))` from `mib.phich_ng_ratio()` (`1/6`, `1/2`, `1`, `2`), doubling `base` under `CyclicPrefix::Extended`.

`collect_pdcch_regs(pci, n_rb_dl, num_ctrl_syms, num_ant_ports, phich_groups, phich_extended, out_regs)` enumerates all free control `REG`s (`RegCoord { sym: u8, k_start: u16 }`, public alias `PdcchRegCoord`) in TS 36.211 §6.8.5 order (ascending `k`, then ascending `sym`):

- Symbol `0` and symbol `1` when `num_ant_ports == 4` divide into `6`-subcarrier `REG`s (`2 * n_rb_dl` per symbol, containing `2` CRS tones and `4` data REs).
- Symbol `1` (`1` or `2` ports) and symbol `2..num_ctrl_syms` divide into `4`-subcarrier `REG`s (`3 * n_rb_dl` per symbol).
- `is_pcfich_reg` skips the `4` `PCFICH` `REG`s in symbol `0`, and `is_phich_reg` skips the `3` `REG`s belonging to each of the `phich_groups` groups across symbol `0` (normal `PHICH` duration) or symbols `0..=2` (extended `PHICH` duration).

Each `CCE` holds `9` `REG` quadruplets (`72` coded bits per `CCE`), returning `(m_quad, m_cce = m_quad / 9)`. `pdcch_quad_to_phys_reg(q, m_quad, pci)` maps logical quadruplet `q` through the `CC_INTERCOL_PERM` `32`-column sub-block interleaver and cyclic cell-ID shift `(q + pci) % m_quad` per TS 36.211 §6.8.5.

::graphic rule/end

## `PDCCH` blind decoding and FDD/TDD `DCI` formats

`openmac-lte::phy::pdcch_pdsch` decodes and encodes `DCI` Formats `0`, `1A`, and `1C` across FDD and TDD configurations `0..=6`.

### Payload lengths, ambiguous sizes, and `RIV`

`dci_0_1a_len(n_rb_dl, is_tdd, tdd_cfg)` computes the shared Format `0` / Format `1A` bit width before CRC-16 attachment (`dci_1a_len_fdd(n_rb_dl)` fixes `is_tdd = false`). Using `riv_bits = ceil_log2(n_rb_dl * (n_rb_dl + 1) / 2)`:

| Mode | Format `1A` raw bits | Format `0` raw bits | Equalised raw bits |
| --- | --- | --- | --- |
| FDD | `15 + riv_bits` (`1` flag + `1` VRB + `riv` + `5` MCS + `3` HARQ + `1` NDI + `2` RV + `2` TPC) | `14 + riv_bits` (`1` flag + `1` hop + `riv` + `5` MCS + `1` NDI + `2` TPC + `3` DM-RS + `1` CQI) | `15 + riv_bits` (`Format 0` padded with 1 zero bit). |
| TDD (`cfg 0..=6`) | `18 + riv_bits` (adds `1` HARQ bit = `4` bits + `2`-bit `DAI`) | `16 + riv_bits` (adds `2`-bit `UL_index` for `cfg 0` or `DAI` for `cfg 1..=6`) | `18 + riv_bits` (`Format 0` padded with 2 zero bits). |

`dci_1c_len(n_rb_dl)` computes the compact Format `1C` length using `n_rb_step = 4` (`n_rb_dl >= 50`) or `2` (`< 50`), `n_vrb_gap` (`6, 12, 24, 48, 64, 96`), and `1` gap-indicator bit for `>= 50 PRB` (`gap_flag + riv_bits + 5`). Both `dci_0_1a_len` and `dci_1c_len` append `1` padding bit whenever the raw length lands in `AMBIGUOUS_DCI_SIZES = [12, 14, 16, 20, 24, 26, 32, 40, 44, 56]` (TS 36.212 Table 5.3.3.1.2-1).

`encode_riv(n_rb_dl, rb_start, l_crbs)` and `decode_riv(n_rb_dl, riv)` implement TS 36.213 §7.1.6.3 Resource Indication Value packing for contiguous RB allocations `1 <= l_crbs <= n_rb_dl`.

### `Dci0Grant`, `DciGrant`, and `DecodedDci`

`Dci0Grant` carries uplink grant fields (`rnti`, `aggregation`, `cce_start`, `hopping`, `prb_start`, `prb_len`, `mcs`, `ndi`, `tpc`, `n_dmrs_2`, `ul_index`, `dai`, `cqi_request`) and provides `modulation_and_itbs()` and `tbs_bits()` using the uplink MCS table. `DciGrant` represents Format `1A`, `1C`, or an FDD summary of Format `0` (`format`, `rnti`, `aggregation`, `cce_start`, `prb_start`, `prb_len`, `distributed`, `mcs`, `harq_pid`, `ndi`, `rv_idx`, `tpc`, `gap_value`).

Notice how `DciGrant::tbs_bits()` dispatches by `format` and `rnti`:

- **`DciFormat::Format1C`**: Looks up `DCI_1C_TBS_TABLE[self.mcs]` (`32` entries from `40` to `1736` bits, TS 36.213 Table 7.1.7.2.3-1).
- **`DciFormat::Format1A` with common RNTI** (`SI_RNTI = 0xffff`, `P_RNTI = 0xfffe`, or `RA-RNTI` `0x0001..=0x003c`): Uses `TBS_NPRB6_TABLE[0..=10]` (`152..=680` bits) when `prb_len == 6 && mcs < 11`, otherwise `DCI_1C_TBS_TABLE`.
- **`DciFormat::Format1A` with unicast `C-RNTI` / `TC-RNTI`**: Calls `mcs_to_mod_itbs_dl(self.mcs)` and `lookup_tbs_bits(i_tbs, self.prb_len as usize)`.
- **`DciFormat::Format0`**: Calls `mcs_to_mod_itbs_ul(self.mcs)` and `lookup_tbs_bits(i_tbs, self.prb_len as usize)`.

### Blind search across aggregation levels `1, 2, 4, 8`

`decode_pdcch_grants` walks aggregation levels `agg in [1, 2, 4, 8]` and CCE start indices `cce_start` stepping by `agg` up to `m_cce`. For each candidate:

1. Equalise the `agg * 9` physical `REG`s (`1`-port MRC, `2`-port SFBC, or `4`-port SFBC-FSTD via `CrsSymEstimator`) and descramble the `agg * 72` soft LLRs with `GoldSeq::new((subframe_idx as u32) * 512 + (pci as u32))` skipped by `cce_start * 72`.
2. **Pass 1 (`k_0_1a = len_0_1a + 16`)**: Run `rate_dematch_cc` and `tbcc_decode_viterbi`, compute `matched_rnti = crc16_bits(&decoded[..len_0_1a]) ^ rx_crc`, and check `target_rntis.contains(&matched_rnti)`. If `decoded[0] == 0` and `!is_common_rnti(matched_rnti)`, decode via `decode_dci_0` into `DecodedDci::Ul(Dci0Grant)`. If `decoded[0] == 1`, decode via `parse_dci_1a_duplex` into `DecodedDci::Dl(DciGrant)`.
3. **Pass 2 (`k_1c = len_1c + 16`)**: Whenever `len_1c != len_0_1a` and `k_1c <= 64`, repeat rate de-matching and TBCC Viterbi on the same candidate LLRs to check `DciFormat::Format1C`.

`blind_decode_pdcch_with_regs` wraps `decode_pdcch_grants` for FDD single-grant lookups, preferring `DecodedDci::Dl` if both DL and UL grants appear in the same subframe. `encode_pdcch_dci` performs the exact inverse: CRC-16 XORed with `rnti`, `tbcc_encode`, `rate_match_cc`, `GoldSeq` scrambling, and `1/2/4`-port mapping onto physical `REG`s.

::graphic rule/end

## `PDSCH` modulation, 64-QAM soft LLRs, and TS 36.213 tables

`openmac-lte` supports full Release 8/9 downlink and uplink modulation orders and transport block sizes across `1..=110` PRBs.

### MCS-to-`(Modulation, I_TBS)` and `TBS_TABLE_BYTES`

`Modulation` (`Qpsk`, `Qam16`, `Qam64`) returns `bits_per_symbol()` of `2`, `4`, or `6`. Two const mapping functions implement TS 36.213 Tables 7.1.7.1-1 (DL) and 8.6.1-1 (UL), returning `None` for reserved HARQ retransmission indices `29..=31`:

| `I_MCS` range | Downlink (`mcs_to_mod_itbs_dl`) | Uplink (`mcs_to_mod_itbs_ul`) |
| --- | --- | --- |
| `0..=9` | `Qpsk`, `I_TBS = I_MCS` | `Qpsk`, `I_TBS = I_MCS` |
| `10` | `Qam16`, `I_TBS = 9` | `Qpsk`, `I_TBS = 10` |
| `11..=16` | `Qam16`, `I_TBS = I_MCS - 1` (`10..=15`) | `Qam16`, `I_TBS = I_MCS - 1` (`10..=15`) |
| `17..=20` | `Qam64`, `I_TBS = I_MCS - 2` (`15..=18`) | `Qam16`, `I_TBS = I_MCS - 1` (`16..=19`) |
| `21..=28` | `Qam64`, `I_TBS = I_MCS - 2` (`19..=26`) | `Qam64`, `I_TBS = I_MCS - 2` (`19..=26`) |
| `29..=31` | `None` (RV retransmission) | `None` (RV retransmission) |

`TBS_TABLE_BYTES: [[u16; 110]; 27]` stores every cell of TS 36.213 Table 7.1.7.2.1-1 divided by `8` (`u16` fits the maximum `75,376 / 8 = 9,422` bytes in `5,940` bytes of `.rodata`). `lookup_tbs_bits(i_tbs, n_prb)` returns `Some((TBS_TABLE_BYTES[i_tbs][n_prb - 1] as usize) * 8)` for `i_tbs <= 26` and `1 <= n_prb <= 110`.

### Constellation mapping and exact Max-Log-MAP soft LLRs

`map_bits_to_symbols` and `map_64qam_symbol` implement TS 36.211 §§7.1.2–7.1.4 Gray-coded constellations with unit average energy (`INV_SQRT2` for QPSK, `INV_SQRT10 = 0.316_227_76` for 16-QAM, and `INV_SQRT42 = 0.154_303_35` for 64-QAM). For 64-QAM, `pam8(c0, c1, c2)` maps triplets to `INV_SQRT42 * s0 * (4.0 - s1 * (2.0 - s2))` on I (`b0, b2, b4`) and Q (`b1, b3, b5`).

Soft demappers compute exact piecewise Max-Log-MAP LLRs clamped to `[-40.0, 40.0]` (`positive = bit 0`, `negative = bit 1`):

- **`demap_qpsk_soft(y, h, noise_var)`**: Computes `eq = y * h.conj()` and scales by `(2 * INV_SQRT2) / max(noise_var, 1e-7)`.
- **`demap_16qam_soft(y, h, noise_var)`**: Forms `z = (y * h.conj()) / h2` (`h2 = max(|h|^2, 1e-8)`), `g = h2 / noise_var`, and `d = INV_SQRT10`. Piecewise MSB LLR switches at `±2*d` (`8*d*(z ± d)*g` vs `4*d*z*g`), and LSB LLR is `4*d*(2*d - |z|)*g`.
- **`demap_64qam_soft(y, h, noise_var)`**: Normalises `u = ((y * h.conj()) / h2) * sqrt(42)` onto the `{±1, ±3, ±5, ±7}` 8-PAM grid with `scale = (h2 / noise_var) / 42.0`. Using squared distances `d1, d3, d5, d7` from `a = |u|`, it evaluates exact 1D max-log differences for all 3 bits per axis (`l0` via `((a + 1)^2 - min(d1,d3,d5,d7)) * scale * sign(u)`, `l1 = (min(d5,d7) - min(d1,d3)) * scale`, and `l2 = (min(d1,d7) - min(d3,d5)) * scale`).

### Multi-port `PDSCH` extraction and descrambling

`demap_pdsch_llrs_with_syms` (`1`/`2` ports) and `demap_pdsch_llrs_4port_with_syms` (`4` ports) scan OFDM symbols `num_ctrl_syms..n_sym_dl` across `prb_start..prb_start + prb_len`. `is_pdsch_excluded_re` skips `CRS` REs for `num_ports` and, when `skip_sync_pbch == true`, skips the central `72` subcarriers carrying `PBCH` (`slot 1`, symbols `0..=3`) and `PSS`/`SSS` (`slot 0` and `slot 10`, last `2` symbols).

For `2`-port SFBC and `4`-port SFBC-FSTD (`(0, 2)` on even RE pairs, `(1, 3)` on odd RE pairs), `demap_sfbc_pair` computes effective diversity gain `g_eff = 0.5 * (|prev_ha|^2 + |hb|^2 + |prev_hb|^2 + |ha|^2)`, forms equalised symbols `y0, y1` scaled by `(2 * INV_SQRT2) / sqrt(g_eff)`, and calls `demap_qpsk_soft` / `demap_16qam_soft` / `demap_64qam_soft` with doubled effective noise variance `nv = 2 * noise_var`. Finally, `descramble_pdsch_llrs` flips LLR signs against `GoldSeq::new(rnti * 16_384 + subframe_idx * 512 + pci)`.

::graphic rule/end

## `QPP` Turbo coding and multi-code-block segmentation

`rust/openmac-lte/src/phy/turbo.rs` implements CRC-24A (`CRC24A_POLY = 0x186_4cfb`, transport block) and CRC-24B (`CRC24B_POLY = 0x180_0063`, code block), the `188`-entry `QPP` interleaver, rate-1/3 Turbo encoding with trellis termination, circular-buffer rate matching, and a sliding-window Max-Log-MAP decoder.

### `QPP` table and code-block geometry

`QPP_TABLE: &[(u16, u16, u16)]` stores all `188` TS 36.212 Table 5.1.3-3 `(K, f1, f2)` tuples from `K = 40` to `TURBO_MAX_K = 6144`. `qpp_params(k)` binary-searches `QPP_TABLE`, `select_code_block_size(b)` finds the smallest `K >= b` and filler count `K - b`, and `qpp_interleave_index(i, k, f1, f2)` evaluates `(f1 * i + f2 * i^2) mod K` in `u64` to avoid intermediate overflow.

When `b_len = tbs_bits + 24 > 6144`, `dl_code_block_geometry(tbs_bits)` segments the transport block per TS 36.212 §5.1.2 into `DlCodeBlockGeometry`:

- `c = ceil(b_len / (6144 - 24))` (`cb_crc_len = 24` CRC-24B appended to each code block when `c > 1`).
- `b_prime = b_len + c * 24`, `k_plus` = smallest `QPP_TABLE` entry `>= ceil(b_prime / c)`, `k_minus = prev_code_block_size(k_plus)`.
- `c_minus = (c * k_plus - b_prime) / (k_plus - k_minus)`, `c_plus = c - c_minus`, and leading `<NULL>` filler count `filler = c_plus * k_plus + c_minus * k_minus - b_prime` prepended strictly to code block `0`.
- `cb_rate_match_len(r, total_bits, n_layers, modulation)` splits available channel bits across code blocks via `unit = n_layers * bits_per_symbol`, `g_prime = total_bits / unit`, and `gamma = g_prime % c`, assigning `unit * (g_prime / c)` bits to the first `c - gamma` blocks and `unit * (g_prime / c + 1)` bits to the remainder.

### Turbo encoder, circular rate matcher, and windowed Max-Log-MAP

`turbo_encode` runs two 8-state RSC encoders (`g0 = 1 + D^2 + D^3`, `g1 = 1 + D + D^3`) on natural order (`s1`) and `QPP`-interleaved order (`s2`), then runs three tail steps per encoder (`rsc_tail_step`) and packs the `12` termination bits across `d0[k..k+4]`, `d1[k..k+4]`, and `d2[k..k+4]` per TS 36.212 §5.1.3.2.2.

`rate_match_turbo` and `rate_dematch_turbo` evaluate virtual circular buffer positions (`circular_buf_source` using `TC_SUBBLOCK_COLS = 32` and `TC_INTERCOL_PERM`) starting from `turbo_rv_start(r, n_cb, rv_idx)` without allocating a `3 * K_pi` scratch buffer. `rate_dematch_turbo` clamps known leading filler indices `0..num_filler` to `+100.0` so the BCJR decoder anchors filler bits at `0`.

`turbo_decode(s0, s1, s2, k, cfg, scratch, out_bits)` executes `cfg.iterations` (default `7`, `extrinsic_scale = 0.75`) of `bcjr_siso_nat` and `bcjr_siso_int`. Forward state metrics `alpha` (`[f32; 8]`) are saved only at checkpoints spaced by `TURBO_WIN = 32` inside `scratch.alpha_cp`. During the backward pass, each `32`-bit window recomputes `alpha_win: [[f32; 8]; 32]` (`1 KiB` on stack), computes `l_post = max0 - max1`, clamps extrinsic updates `(l_post - l_sys_ap) * extrinsic_scale` to `[-50.0, 50.0]`, and writes hard decisions `if l_post >= 0.0 { 0 } else { 1 }` on the final pass.

### Multi-CB transport block decoding (`decode_pdsch_tb`)

`decode_pdsch_tb` decodes both single-CB (`C == 1`) and multi-CB (`C > 1`, such as a `1500`-byte IPv4 MTU packet) transport blocks using only single-CB buffers (`s0/s1/s2` of length `K+ + 4 <= 6148` and `bits_buf` of length `K+ <= 6144`):

1. For each code block `r` in `0..C`, slice `e_r` LLRs, rate-dematch, and run `turbo_decode`.
2. When `C > 1`, verify per-block `crc24b_bits(&bits_buf[f_r..k_r - 24])` immediately; return `LteError::CrcMismatch` on failure.
3. Stream decoded payload bits directly into `out_tb_bytes` while advancing a running CRC-24A shift register (`crc24a_step`), then compare against the final `24` bits of the transport block.

`decode_pdsch_from_llrs` remains as a convenience wrapper assuming single-layer QPSK (`N_L * Q_m = 2`) for `C == 1` and QPSK callers.

::graphic rule/end

## TDD subframes, `DwPTS`, and full-subframe pipelines

`pdcch_pdsch.rs` classifies TDD frames and decodes both regular `14`-symbol downlink subframes and truncated `DwPTS` special subframes per 3GPP TS 36.211 Tables 4.2-1 and 4.2-2.

`TDD_DWPTS_SYMBOLS_NORMAL_CP: [u8; 9] = [3, 9, 10, 11, 12, 3, 9, 10, 11]` maps normal-CP special subframe configurations `0..=8`. `tdd_subframe_kind(tdd_cfg, special_sf_pattern, sf_idx)` returns `TddSubframeKind::Downlink`, `Uplink`, or `Special { dwpts_symbols }` for `tdd_cfg` in `0..=6` and `sf_idx` in `0..=9`.

`estimate_dl_channel_with_syms` adapts `CRS` estimation to the active symbol count `n_sym_dl`:

- **`n_sym_dl == 14` (full DL subframe)**: Calls `estimate_subframe_channel` across both slots.
- **`n_sym_dl == 3` (`DwPTS` configs `0` and `5`)**: Estimates slot `0` symbol `0` via `CrsSymEstimator` and copies across symbols `1..3`.
- **`9 <= n_sym_dl <= 11` (`DwPTS` configs `1, 2, 3, 6, 7, 8`)**: Runs `estimate_slot_channel` on slot `0` (symbols `0` and `4`), then estimates slot `1` symbol `0` (subframe symbol `7`) via `CrsSymEstimator` and holds across symbols `8..n_sym_dl`, because symbol `11` sits inside the guard period (`GP`).
- **`n_sym_dl >= 12` (`DwPTS` config `4`)**: Runs `estimate_slot_channel` on both slot `0` and slot `1` (`sym 7` and `sym 11` both fall inside `DwPTS`).

`decode_dl_data_subframe` chains all six downlink stages (`ofdm_demod_symbol_iq16` over `0..n_sym_dl` -> `estimate_dl_channel_with_syms` for `1/2/4` ports -> `decode_pcfich`/`decode_pcfich_4port` -> `decode_pdcch_grants` with `is_tdd`, `tdd_cfg` -> `demap_pdsch_llrs_with_syms`/`demap_pdsch_llrs_4port_with_syms` -> `decode_pdsch_tb`) and returns `(DciGrant, TransportBlockMeta, ChannelMetrics)`. `decode_dl_subframe_tb` forwards FDD `14`-symbol calls into `decode_dl_data_subframe`.

For loopback and unit testing (`tests/phy_dl.rs`, `tests/phy_data_plane.rs`, `tests/full_e2e.rs`), `encode_dl_data_subframe` synthesises full `Iq16` subframes across FDD, TDD, `DwPTS`, simultaneous `DCI 0` + `DCI 1A/1C`, `QPSK`/`16-QAM`/`64-QAM`, `1`/`2`/`4` ports, and multi-CB MTUs, while `encode_dl_sib_subframe` and `encode_dl_sib_subframe_ports` emit superposed `Iq16` or per-port `Complex32` multipath waveforms.

::graphic rule/end

## Bit-Exact DCI Wire Layouts, Transport Block Tables, and Multi-CB Math

### Bit-Field Wire Layouts for `DCI` Formats `0`, `1A`, and `1C`

`openmac_lte::phy::pdcch_pdsch` packs and unpacks MSB-first `DCI` bitfields ahead of `16`-bit RNTI-masked CRC attachment (`TS 36.212` Section 5.3.3.1):

```text
DCI Format 0 (Uplink Grant, FDD = 14 + riv_bits [+ padding])
┌────┬───┬───────────┬───────┬───┬─────┬──────┬───┬──────────────────────┐
│F=0 │Hop│ RIV       │ MCS   │NDI│ TPC │DMRS2 │CQI│ Pad to match 1A/ambig│
│1b  │1b │ ceil_log2 │ 5b    │1b │ 2b  │ 3b   │1b │ + 2b UL_idx/DAI (TDD)│
└────┴───┴───────────┴───────┴───┴─────┴──────┴───┴──────────────────────┘

DCI Format 1A (Compact DL Assignment, FDD = 15 + riv_bits [+ padding])
┌────┬───┬───────────┬───────┬────────┬───┬───┬─────┬────────────────────┐
│F=1 │VRB│ RIV       │ MCS   │ HARQ   │NDI│RV │ TPC │ +1b HARQ, 2b DAI   │
│1b  │1b │ ceil_log2 │ 5b    │ 3b FDD │1b │2b │ 2b  │ when TDD cfg 0..=6 │
└────┴───┴───────────┴───────┴────────┴───┴───┴─────┴────────────────────┘

DCI Format 1C (System Info / Paging / RAR Compact Assignment)
┌───────┬──────────────────────────┬───────┐
│ Gap   │ RIV (step N_RB_step 2/4) │ MCS   │  +1 pad if in AMBIGUOUS_DCI_SIZES
│0|1 bit│ (only 1b when N_RB>=50)  │ 5b    │  Lookup via DCI_1C_TBS_TABLE[0..32]
└───────┴──────────────────────────┴───────┘
```

Format `0` and Format `1A` share identical bit widths (`15 + riv_bits` in FDD, `18 + riv_bits` in TDD after zero-padding Format `0`). A single TBCC Viterbi pass therefore decodes both grants simultaneously, branching on bit `0` (`0` = `DCI 0` UL if non-common RNTI, `1` = `DCI 1A` DL). Whenever `len_1c != len_0_1a`, a second blind pass checks `DCI 1C` without re-demodulating `PDCCH` symbols.

### `AMBIGUOUS_DCI_SIZES` and `TBS_TABLE_BYTES` Spot-Checks

3GPP `TS 36.212` Table 5.3.3.1.2-1 forbids exact sizes `[12, 14, 16, 20, 24, 26, 32, 40, 44, 56]` (`AMBIGUOUS_DCI_SIZES`) so Format `0`/`1A`/`1C`/`3`/`3A` never collide with blind-decoding search hypotheses across bandwidths. `dci_0_1a_len` and `dci_1c_len` append one trailing `0` bit automatically whenever a raw bit count hits that list.

Verified transport block sizes in `TBS_TABLE_BYTES` (`TS 36.213` Table 7.1.7.2.1-1, verified across all `27 x 100` active entries in `tests/phy_data_plane.rs`):

| `I_TBS` | `N_PRB = 1` | `N_PRB = 6` | `N_PRB = 10` | `N_PRB = 25` | `N_PRB = 50` | `N_PRB = 100` | Notes |
|---|---|---|---|---|---|---|---|
| `0` | `16` b | `152` b | `256` b | `680` b | `1,384` b | `2,792` b | Lowest QPSK rate |
| `6` | `328` b | `600` b | `1,000` b | `2,600` b | `5,160` b | `10,296` b | `(6, 1) -> 328` b 3GPP VoIP exception |
| `9` | `176` b | `936` b | `1,544` b | `3,880` b | `7,736` b | `15,840` b | Highest QPSK / lowest 16-QAM |
| `10` | `192` b | `1,032` b | `1,736` b | `4,392` b | `8,760` b | `17,568` b | `16-QAM` `I_MCS = 11` |
| `15` | `312` b | `1,544` b | `2,600` b | `7,736` b | `15,264` b | `30,576` b | `16-QAM` / `64-QAM` crossover |
| `26` | `712` b | `4,392` b | `7,224` b | `18,336` b | `36,696` b | `75,376` b | Peak Cat-3 single-stream (`9,422` B) |

### Multi-CB `1500`-Byte IPv4 MTU Walkthrough (`dl_code_block_geometry`)

Tracing a maximum-size `1500`-byte (`12,000`-bit) IPv4 packet through `PDSCH` illustrates why `decode_pdsch_tb` handles `C > 1` code blocks inside single-CB `6144`-bit scratch memory:

1. Appending the transport-block CRC-24A yields `B = 12,024` bits, exceeding `TURBO_MAX_K = 6144`.
2. `dl_code_block_geometry(12_000)` computes `C = ceil(12,024 / (6144 - 24)) = 2` code blocks, adding `2 * 24 = 48` per-block CRC-24B bits (`B' = 12,072`).
3. Dividing `12,072 / 2 = 6,036` selects `k_plus = 6,080` (`k_minus = 6,016` from `QPP_TABLE`), placing `1` code block at `6,080` and `1` at `6,016` (`c_plus = 1`, `c_minus = 1`, `filler = 24` bits on block `0`) or balanced `QPP` segments.
4. `decode_pdsch_tb` iterates `r = 0..C` using one `K+ <= 6144` `TurboScratch`, validates per-block CRC-24B right after each `turbo_decode`, feeds payload bytes straight to `out_tb_bytes` while updating `crc24a_step`, and asserts the final 24-bit transport-block CRC at completion.

### `TURBO_WIN = 32` Sliding-Window BCJR Stack Budget

Running full-length Max-Log-MAP BCJR on `K = 6144` bits with stored `[f32; 8]` forward alpha vectors per trellis step would require `6144 * 32 = 196,608` bytes of RAM. `phy/turbo.rs` cuts that by `32x`:

- During the forward pass, `bcjr_siso_nat` and `bcjr_siso_int` store `alpha` into `scratch.alpha_cp` only every `TURBO_WIN = 32` trellis steps (`193` checkpoints * `32` bytes = `6,176` bytes).
- During the reverse pass, each `32`-step window loads its starting checkpoint, recomputes the `32` intermediate alpha vectors into a stack array `[[f32; 8]; 32]` (`1,024` bytes exact), and runs backward `beta` updates cleanly in `< 1.2 KiB` of task stack.

### Data-Plane Verification (`tests/phy_data_plane.rs`)

`tests/phy_data_plane.rs` exercises every downlink and uplink data-plane boundary added for full-MTU IPv4 support:

- **`ts36213_mcs_and_tbs_table_complete_spot_checks`**: Checks every `I_MCS` `0..=31` mapping for DL and UL, validates all `2,700` active entries `(I_TBS = 0..=26, N_PRB = 1..=100)` in `TBS_TABLE_BYTES`, and confirms `DciGrant::tbs_bits()` routing across `SI_RNTI`, `C-RNTI`, and `Dci0Grant`.
- **`qam64_constellation_and_soft_demap_1port_2port_4port`**: Tests exact Gray constellation coordinates and Max-Log-MAP 64-QAM LLRs across `1`, `2`, and `4` antenna ports.
- **`dci_format0_ul_grant_fdd_and_tdd_pdcch_blind_decode`**: Verifies simultaneous FDD and TDD Format `0` + Format `1A` blind decoding inside real `PCFICH`/`PDCCH` search spaces.
- **`pdsch_multi_cb_1500_byte_ipv4_mtu_full_iq_roundtrip`**: Encodes a real `1500`-byte IPv4 MTU transport block over multi-CB `PDSCH` IQ with AWGN and recovers bit-exact IPv4 bytes.
- **`tdd_subframe_layout_and_dwpts_special_subframe_roundtrip`**: Exercises TDD configurations `0..=6` and truncated `DwPTS` subframes (`3`, `9`, `10`, `11`, `12` symbols) end-to-end.

### `RIV` Packing Formula and `TBS_NPRB6_TABLE`

`encode_riv(n_rb_dl, rb_start, l_crbs)` and `decode_riv(n_rb_dl, riv)` implement TS 36.213 §7.1.6.3 contiguous resource allocation (`1 <= l_crbs <= n_rb_dl - rb_start`):

```text
if (l_crbs - 1) <= floor(n_rb_dl / 2):
    RIV = n_rb_dl * (l_crbs - 1) + rb_start
else:
    RIV = n_rb_dl * (n_rb_dl - l_crbs + 1) + (n_rb_dl - 1 - rb_start)
```

Decoding reverses the quotient `q = riv / n_rb_dl` and remainder `r = riv % n_rb_dl`: if `q + r >= n_rb_dl`, it flips `(l_crbs, rb_start) = (n_rb_dl - q + 1, n_rb_dl - 1 - r)`; otherwise `(q + 1, r)`. Invalid allocations (`rb_start + l_crbs > n_rb_dl` or `l_crbs == 0`) return `LteError::InvalidArg` / `ParseError`.

For broadcast messages (`SI-RNTI`, `P-RNTI`, `RA-RNTI`) using `DCI Format 1A` with `prb_len == 6` (`N_PRB = 6`), `DciGrant::tbs_bits()` routes `mcs < 11` through `TBS_NPRB6_TABLE` (`[152, 208, 256, 328, 408, 504, 600, 680, ...]` up to `680` bits) while `DCI Format 1C` uses `DCI_1C_TBS_TABLE` (`32` values spanning `40` to `1,736` bits).

### Sub-Block Rate-Match Virtual Circular Buffer (`phy/turbo.rs`)

Instead of materialising the `3 * K_pi`-element circular buffer on heap or stack, `rate_match_turbo` and `rate_dematch_turbo` resolve indices analytically via `circular_buf_source`:

1. Computes `R_tc = (k + 31) / 32` rows (`TC_SUBBLOCK_COLS = 32`), `n_d = R_tc * 32 - k` leading `<NULL>` positions, and `k_pi = R_tc * 32`.
2. Maps systematic stream `d0` across `[0..k_pi)` using `TC_INTERCOL_PERM`, and bit-interleaves parity streams `d1` and `d2` across `[k_pi..3 * k_pi)` (`TS 36.212` §5.1.4.1.2 `pi(k)` shifts `d2` by `+1` column step).
3. Starts reading/accumulating at `k_0 = turbo_rv_start(R_tc, n_cb, rv_idx)`, skipping `<NULL>` markers cleanly and wrapping modulo `n_cb`. Because `rate_dematch_turbo` accumulates signed LLRs straight into `s0`, `s1`, and `s2`, HARQ soft combining (`rv_idx` `0, 2, 3, 1`) is automatic across retransmissions without extra scratch arrays.

### `CrsSymEstimator` Streaming Architecture (`O(1)` Stack)

For `4`-port cells up to `100 PRB` (`1200` subcarriers), `CrsSymEstimator` tracks channel estimates without allocating secondary `[Complex32; 1200]` buffers:

```text
CrsSymEstimator Streaming Cursor (120 bytes stack)
Pass 1 (init):  rx_sym[k_crs] * conj(r_m) -> measure d_sum (timing slope theta_bin)
                                          -> compute ChannelMetrics (rsrp, noise_var, snr)
Pass 2 (lazy):  estimate_at(rx_sym, k):
                  advance GoldSeq cursor only while k > next_k_crs
                  derotate cur_h_derot, next_h_derot by exp(-j * theta_bin * rel_fft_bin)
                  linearly interpolate across DC-aware rel_fft_bin coordinates
                  restore exp(+j * theta_bin * rel_fft_bin(k, half_sc))
```

Whenever a `PDCCH` interleaver lookup steps backward across `k`, `estimate_at` detects `k < cur_k` and invokes `reset_cursor` automatically in `O(1)` additional RAM.

### Piecewise Soft LLR Equations (`16-QAM` and `64-QAM`)

All three constellation demappers (`demap_qpsk_soft`, `demap_16qam_soft`, `demap_64qam_soft`) evaluate exact 1D piecewise Max-Log-MAP LLR approximations along independent In-Phase (`I`) and Quadrature (`Q`) axes:

- **16-QAM (`INV_SQRT10` spacing `d = 1 / sqrt(10)`)**: With `z = (y * conj(h)) / max(|h|^2, 1e-8)` and gain `g = |h|^2 / max(noise_var, 1e-7)`, MSB LLR (`b0`/`b1`) uses `4*d*z*g` for `|z| <= 2*d` and `8*d*(z - sign(z)*d)*g` outside; LSB LLR (`b2`/`b3`) equals `4*d*(2*d - |z|)*g`.
- **64-QAM (`INV_SQRT42` grid `{±1, ±3, ±5, ±7}`)**: Maps `u = z * sqrt(42)` and computes four squared distances `d1 = (a - 1)^2`, `d3 = (a - 3)^2`, `d5 = (a - 5)^2`, `d7 = (a - 7)^2` (`a = |u|`), evaluating `l0`, `l1`, `l2` directly from `min(d_neg) - min(d_pos)` scaled by `(g / 42.0)` and clamped to `[-40.0, 40.0]`.

### Downlink PHY Control & Shared Channel Tests (`tests/phy_dl.rs`)

`tests/phy_dl.rs` complements `phy_data_plane.rs` and `phy_rx_diag.rs` by verifying all core `PCFICH`, `PHICH`, `PDCCH`, `PDSCH`, and `Turbo` primitives from unit blocks upward:

| Layer (`phy_dl.rs`) | Verified properties |
|---|---|
| `GoldSeq`, `math`, `fft` | Reference 3GPP PRBS sequences, `sin_cos_f32`/`sqrt_f32`/`ln_f32` precision, and `128..=2048` radix-2 OFDM roundtrips |
| `CRS` & `Viterbi` | Frequency-selective multipath interpolation, `CRC-16`/`24A`/`24B`, and `TBCC` punctured AWGN bit-error curves |
| `Turbo` & `QPP` | All `188` `QPP_TABLE` rows verified strictly bijective (`0..K` permutation) plus windowed BCJR AWGN convergence |
| `PBCH` / `PCFICH` / `PDCCH` / `PDSCH` | `1/2/4`-port `CFI = 1..=3`, `PHICH` normal/extended REG avoidance, `Format 1A`/`1C` blind search, and multipath `SIB1` decode |

### `PDCCH` CCE Aggregation Levels and `PDSCH` Sync/PBCH Exclusion

`decode_pdcch_grants` and `demap_pdsch_llrs_with_syms` structure control and data resource budgets strictly around standard 3GPP channel boundaries:

| Search / Resource rule | Values in `pdcch_pdsch.rs` | Effect on receiver |
|---|---|---|
| `PDCCH` CCE aggregations | `1, 2, 4, 8` CCEs (`9, 18, 36, 72` REGs) | Scales from `72` coded bits (strong unicast) to `576` bits (cell-edge `SI-RNTI`) |
| Search step per level | `cce_start += agg` (`0..m_cce`) | Bounds blind TBCC Viterbi decode cost per subframe |
| `is_pdsch_excluded_re` | `CRS` (`0..num_ports`) + optional central `72` SCs | Skips `PBCH` (`slot 1`, `sym 0..=3`) and `PSS`/`SSS` (`slot 0` & `slot 10`, last `2` syms) |
| `skip_sync_pbch` flag | `true` on Subframes `0` and `5`; `false` elsewhere | Prevents `PSS`/`SSS`/`PBCH` energy from corrupting `SIB1` (`SF 5`) soft LLRs |

On subframe `5` (which carries `SIB1` and `SSS`/`PSS` across the central 6 PRBs in FDD), setting `skip_sync_pbch = true` avoids the central `72` subcarriers of symbols `5` and `6` automatically so `PDSCH` LLR extraction sees clean data REs.

:::see-also
- [[lte/downlink-phy-and-pbch|Downlink PHY and PBCH]]
- [[lte/uplink-phy-and-harq|Uplink PHY and HARQ]]
- [[lte/modem-engine|LteModem engine]]
:::
