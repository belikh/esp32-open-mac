---
title: SDR LO, FastLock, and CTDO
summary: Direct 24-bit RFPLL SDM synthesis, 5/6 LO divider rules, 4-slot FastLockCache, BBTOP LPF curve, and CTDO crystal disciplining.
section: sdr
order: 30
icon: clock
audience: developers
status: stable
---

`rust/openmac-sdr/src/lo.rs` drives sub-kHz [[term:RFPLL]] tuning, the 5/6 receive LO divider (`1842..2210` MHz), a 4-slot `FastLockCache`, BBTOP analogue low-pass filters, and RX gain refresh. `rust/openmac-sdr/src/ctdo.rs` disciplines the 40 MHz crystal from passive commercial LTE towers and propagates corrections into the 85-slot hardware frequency table.

## Direct 24-bit SDM synthesis and `plan_lo`

ESP32-S3 synthesises carrier frequencies using a fractional-N [[term:RFPLL]] driven by a 24-bit Sigma-Delta Modulator (SDM) inside analogue I2C block `0x63` (`RFPLL_SDM_BLOCK = 99`, `RFPLL_HOST = 1`). Pure `core` functions `compute_rfpll_sdm()` and `compute_rfpll_sdm_with_div()` in `lo.rs` compute integer-rounded register bytes using `i128` arithmetic (`DEFAULT_XTAL_HZ = 40_000_000`) to avoid 64-bit overflow.

### Exact SDM equations and `SdmTuning`

```rust title="Exact integer-rounded SDM synthesis in rust/openmac-sdr/src/lo.rs"
// Step 1: Compensate crystal ppb error so the RF output lands on true rf_hz
// target_rf_hz = round(rf_hz * 1_000_000_000 / (1_000_000_000 + corr_ppb))
//
// Step 2: Scale VCO target upward by 6/5 when the 5/6 receive divider is active
// target_pll_hz = divided ? round(target_rf_hz * 6 / 5) : target_rf_hz
//
// Step 3: Solve f_vco = f_xtal * 3/4 * (32 + sdm24 / 65_536) for 24-bit sdm24
// denom = xtal_hz * 3
// num = target_pll_hz * 4 - 32 * denom
// sdm24 = clamp(round(num * 65_536 / denom), 0, 0x00ff_ffff)
```

Using signed half-away-from-zero `div_round_i128(num, den)`, `compute_rfpll_sdm_with_div()` converts the target frequency into an unsigned 24-bit scalar clamped to `0..=0x00ff_ffff`, unpacks `sdm_from_word24()` into `[n, frac_hi, frac_lo]`, and reverses the equation to compute exact `achieved_rf_hz` and signed quantisation `residual_hz`. At a `40` MHz crystal reference (`denom = 120_000_000`), one LSB of `sdm24` shifts the direct VCO frequency by `30 MHz / 65,536 = 457.76 Hz`, keeping direct rounding error below `230` Hz. Engaging the `5/6` receive LO divider shrinks step resolution to `25 MHz / 65,536 = 381.47 Hz`, keeping rounding error below `192` Hz.

Whenever `xtal_hz == 0`, both `compute_rfpll_sdm()` and `compute_rfpll_sdm_with_div()` substitute `DEFAULT_XTAL_HZ` (`40_000_000` Hz), and `corr_ppb` clamps cleanly inside `±MAX_CORR_PPB` (`±100_000` ppb) before division so denominator `1_000_000_000 + corr_ppb` remains strictly positive (`999_900_000..=1_000_100_000`).

`SdmTuning` exposes every intermediate and quantised outcome of the computation, paired with `sdm_from_word24(word24)` and `sdm_to_word24(bytes)`:

| `SdmTuning` field | Type | Meaning |
| --- | --- | --- |
| `bytes` | `[u8; 3]` | Three SDM register bytes written to `0x63:1:3`, `0x63:1:4`, and `0x63:1:5` (`[n, frac_hi, frac_lo]`). |
| `word24` | `u32` | Packed 24-bit SDM integer `(bytes[0] << 16) \| (bytes[1] << 8) \| bytes[2]`. |
| `divided` | `bool` | `true` when the `5/6` receive LO divider is enabled (`target_pll_hz = rf_hz * 6 / 5`). |
| `xtal_hz` | `u32` | Reference crystal frequency used in the calculation (`40_000_000` Hz default). |
| `target_pll_hz` | `u64` | Crystal-compensated target PLL VCO frequency in Hz. |
| `achieved_rf_hz` | `u64` | Quantised RF output frequency produced by `bytes` under the nominal crystal. |
| `residual_hz` | `i32` | Signed quantisation residual `achieved_rf_hz - rf_hz` in Hz. |

### LO planning invariants (`plan_lo` and `LoPlan`)

`plan_lo(freq_mhz, fofs_khz, corr_ppb)` prepares every frequency transition before touching analogue hardware:

| Constant (`lo.rs`) | Value | Validation / Purpose |
| --- | --- | --- |
| `FREQ_MIN_MHZ` | `100` | Minimum accepted RF input passed into `plan_lo()`. |
| `FREQ_MAX_MHZ` | `6000` | Maximum accepted RF input passed into `plan_lo()`. |
| `LO_DIVIDER_MIN_MHZ` | `1842` | Inclusive lower bound where `uses_lo_div_5_6(mhz)` enables the `5/6` divider. |
| `LO_DIVIDER_MAX_EXCLUSIVE_MHZ` | `2210` | Exclusive upper bound of the `5/6` divider range (`1842..2210` MHz). |
| `MAX_FOFS_KHZ` | `50_000` | Symmetric `±50` MHz baseband/IF offset limit (`fofs_khz`). |
| `MAX_CORR_PPB` | `100_000` | Symmetric `±100` ppm crystal correction limit. |
| `CAL_CHANNEL_MHZ` | `2412` | Wi-Fi channel `1` reference anchor used for off-grid calibration bootstrapping. |
| `DEFAULT_XTAL_HZ` | `40_000_000` | Nominal crystal reference frequency assumed by SDM math. |

Because the underlying PHY `set_rf_freq_offset()` C-ABI helper takes an `i16` kHz offset, `plan_lo()` folds whole MHz of `target_pll_hz` into `pll_mhz: u32` so `pll_offset_khz: i32` stays within `0..=999` kHz and never truncates when narrowed to `i16`.

| `LoPlan` field | Type | Role in `RadioLo::tune()` |
| --- | --- | --- |
| `rf_mhz` | `u32` | Requested RF carrier in whole MHz (`100..=6000`). |
| `rf_fofs_khz` | `i32` | Requested signed frequency offset in kHz (`±50_000`). |
| `corr_ppb` | `i32` | Applied crystal frequency correction in ppb (`±100_000`). |
| `use_div_5_6` | `bool` | Set by `uses_lo_div_5_6(freq_mhz)` (`1842..2210` MHz). |
| `target_pll_hz` | `u64` | Crystal-compensated PLL frequency in Hz. |
| `pll_mhz` | `u32` | Whole-MHz PLL anchor passed to `set_rf_freq_offset` and `FastLockCache`. |
| `pll_offset_khz` | `i32` | Folded remainder `0..=999` kHz passed to `set_rf_freq_offset`. |
| `is_wifi_channel` | `bool` | `true` when `rf_mhz` matches `is_wifi_channel_mhz()`, `fofs_khz == 0`, `corr_ppb == 0`, and `!use_div_5_6`. |
| `residual_hz` | `i32` | Whole-kHz representation error before sub-kHz SDM refinement. |
| `sdm` | `SdmTuning` | Precomputed 24-bit SDM bytes (`bytes[0..3]`) latched after calibration or fast-lock restore. |

### The 5/6 receive LO divider (`1842..2210` MHz)

`uses_lo_div_5_6(mhz)` returns `true` across `1842..2210` MHz, extending the native `2.21..2.65` GHz VCO lock range down to commercial LTE Band 3 (`1842..1880` MHz) and Band 1 (`2110..2170` MHz). Bit `4` (`CKGEN_LO_DIV_5_6_MASK = 1 << 4`) of `CKGEN_BLOCK:0` (`0x65:1:0`) enables or disables this divider.

:::warning Disengage the 5/6 divider before VCO calibration
Both `RadioLo::tune()` and `RadioLo::tune_direct_sdm()` clear `CKGEN_LO_DIV_5_6_MASK` (`0x65:1:0[4]`) before calling `set_chanfreq`, `set_rf_freq_offset`, or `restart_cal()`, then re-enable it afterward. Leaving the 5/6 divider active during VCO capacitor calibration steers the capacitor search outside its lock window (`SdrError::PllOutOfWindow`).
:::

## RFPLL I2C coordinates and `FastLockCache`

`lo.rs` communicates with ESP32-S3 analogue I2C subsystems through the `RfI2c` trait (`read_reg`, `write_reg`) backed on hardware by `openmac_phy`'s `g_phyFuns` (`i2c_readReg` / `i2c_writeReg`), keeping register planning testable against host mock implementations of `RfI2c`.

| Coordinate / Symbol | Block / Host / Reg | Bitfield / Sequence | Purpose |
| --- | --- | --- | --- |
| `RFPLL_CAP_BLOCK` | `0x62` (`98`), host `1`, regs `1, 2` | `r62[1..=2]` | VCO coarse capacitor code `OR_PLL_CAP` snapshot and restore. |
| `RFPLL_STATUS_REG` | `0x62` (`98`), host `1`, reg `12` | `bits[3:2]` (`0x0c`) | VCO lock detector: `0` = in window, `1` = below, `2` = above. |
| `RFPLL_SDM_LATCH_REG` | `0x63` (`99`), host `1`, reg `0` | `0x07 -> bytes 3..5 -> 0x17` | Unlocks SDM latch (`0x07`), writes `24`-bit bytes, latches (`0x17`). |
| `CKGEN_LO_DIV_REG` | `0x65` (`101`), host `1`, reg `0` | `bit 4` (`1 << 4`) | Enables `5/6` receive LO divider (`CKGEN_LO_DIV_5_6_MASK`). |
| `BBTOP_LPF_REG_I` / `Q` | `0x67` (`103`), host `0`, regs `4, 5` | `bits[5:0]` (`0x3f`) | Analogue baseband low-pass filter `dcap` tuning for I and Q. |

### `FastLockCache` eviction and warm-restore pipeline

Full VCO capacitor calibration (`set_chanfreq` + `set_rf_freq_offset`) takes roughly `1.15 ms` and budgets up to `FASTLOCK_MAX_SETTLE_US = 3000` us for settle. `FastLockCache` avoids repeated search latency during channel hops by storing `FASTLOCK_SLOTS = 4` `FastLockProfile` records (`r62: [u8; 16]`, `r63: [u8; 8]`) with `FASTLOCK_DEFAULT_SETTLE_US = 300` us.

```text title="FastLockCache FIFO lifecycle and RadioLo::tune() decision tree"
RadioLo::tune(freq_mhz, fofs_khz, corr_ppb, now_ms)
  |--> cache_key = plan.pll_mhz  (VCO freq after 5/6 scaling & offset fold)
  |--> clear CKGEN_LO_DIV_5_6_MASK (0x65:1:0[4] = 0)
  |--> if FastLockCache hits cache_key:
  |       restore_cap_and_sdm(cache_key, plan.sdm.bytes, &mut i2c)
  |         1. write 0x62:1:1 and 0x62:1:2 from cached r62[1..=2]
  |         2. latch freshly computed plan.sdm.bytes via write_sdm_bytes_to_i2c()
  |    else (cache miss):
  |       calibrate via set_chanfreq(cal_mhz, 0) + set_rf_freq_offset(0, pll_mhz, pll_offset_khz)
  |       save_from_i2c(cache_key, &mut i2c) -> alloc_slot() FIFO ring overwrite
  |--> force RX-only PBUS state + apply RxGainTracker + restore 5/6 divider + apply BBTOP LPF
  |--> wait active_settle_us() (300 us hit / 3000 us miss)
  |--> verify pll_in_window() (0x62:1:12[3:2] == 0)
         |--> on non-zero failure: fast_lock.invalidate(cache_key) -> Err(SdrError::PllOutOfWindow)
```

Key invariants inside `FastLockCache`:

- **Keying on `plan.pll_mhz`**: Keying on post-divider VCO MHz keeps cached `1842` MHz (`5/6` active, `2210` MHz VCO) capacitor bytes distinct from direct `2210` MHz or shifted tunes.
- **FIFO eviction (`alloc_slot()`)**: Four slots fit four common cellular/ISM hops statically; adding a fifth distinct `pll_mhz` overwrites the oldest occupied slot in circular FIFO order.
- **Fresh SDM overwrite (`restore_cap_and_sdm`)**: `restore_to_i2c()` replays the entire cached `r62`/`r63` snapshot, whereas `restore_cap_and_sdm()` replays only `0x62:1:1` and `0x62:1:2` and then calls `write_sdm_bytes_to_i2c()` with freshly computed `plan.sdm.bytes` so incremental `fofs_khz` or [[term:CTDO]] `corr_ppb` updates always take effect.
- **Invalidation (`invalidate(key)`)**: Any non-zero `pll_in_window()` check evicts the stale capacitor entry immediately before returning `Err(SdrError::PllOutOfWindow)`.
- **Settle timing bounds**: `FastLockCache` exposes `active_settle_us()` returning `FASTLOCK_DEFAULT_SETTLE_US` (`300` us) on cache hits or `FASTLOCK_MAX_SETTLE_US` (`3000` us) after cold calibration misses, cutting per-hop LTE scan deadtime by nearly `10x` across known channels. Operators adjust fast-lock enablement and settle time at runtime via `RadioLo::set_fast_lock(enabled, settle_us)`, which clamps `settle_us` cleanly at `FASTLOCK_MAX_SETTLE_US` (`3000` us).
- **`RxGainMode` transitions**: `RxGainTracker` switches between `RxGainMode::Auto` (hardware Wi-Fi AGC enabled via `phy_force_rx_gain(0, 0)`) and `RxGainMode::Manual(idx)` (clamped via `decode_agc_max_gain`), resetting its `20` ms `GAIN_REFRESH_MS` watchdog whenever mode changes.

### `RadioLo` public control methods

`RadioLo` owns `FastLockCache`, `LpfState`, `RxGainTracker`, and the currently latched LO state:

| `RadioLo` method | Purpose |
| --- | --- |
| `set_fast_lock(&mut self, enabled, settle_us)` | Enables or disables `FastLockCache` and clamps settle delay to `FASTLOCK_MAX_SETTLE_US`. |
| `tune(&mut self, freq_mhz, fofs_khz, corr_ppb, now_ms)` | Primary RF tuning path using `plan_lo()`, `FastLockCache`, PBUS RX setup, and VCO window verification. |
| `tune_direct_sdm(&mut self, rf_hz, div_5_6, corr_ppb, now_ms)` | Writes an exact 24-bit SDM word via `compute_rfpll_sdm_with_div()` for sub-kHz crystal experiments. |
| `set_lpf_mhz(&mut self, bw_mhz)` / `set_lpf_auto(&mut self)` | Sets pending BBTOP LPF bandwidth (`0` or `13..=69` MHz) or clears manual override in `LpfState`. |
| `apply_lpf(&mut self)` / `restore_lpf(&mut self)` | Writes pending BBTOP `dcap` overrides or restores boot-calibrated `0x67:0:4/5` via `PhyRomI2c`. |
| `set_gain_mode(&mut self, mode)` / `apply_gain(&mut self, now_ms)` | Configures `RxGainMode::Auto` or `Manual(idx)` and executes `phy_force_rx_gain()` immediately on hardware. |
| `refresh_gain_if_due(&mut self, now_ms)` | Re-asserts manual RX gain whenever `GAIN_REFRESH_MS` (`20` ms) elapsed since last gain write. |
| `select_lo_div_5_6(&self, enable)` | Toggles bit `4` of `CKGEN_BLOCK:0` (`0x65:1:0[4]`) via `PhyRomI2c`. |
| `pll_in_window(&self)` | Reads `0x62:1:12[3:2]` (`RFPLL_STATUS_REG`) via `PhyRomI2c` and returns `true` only when `0`. |

After calibrating or restoring caps, `RadioLo` forces receive-only PBUS state by calling `stop_tx_tone(1)`, `pbus_workmode`, `pbus_xpd_tx_off`, `pbus_xpd_rx_on(1)`, and `set_rxclk_en(1)` before polling `RFPLL` lock.

## Analogue BBTOP LPF and 20 ms gain refresh

`LpfState` manages the 6-bit baseband low-pass filter capacitor bank (`dcap` `0..=63`) in `0x67:0:4` (`BBTOP_LPF_REG_I`) and `0x67:0:5` (`BBTOP_LPF_REG_Q`). Narrowing the analogue passband attenuates strong adjacent Wi-Fi or cellular emitters before the 10-bit ADC clips.

`lpf_bandwidth_to_dcap(bw_mhz)` clamps requests between `LPF_MIN_MHZ = 13` and `LPF_MAX_MHZ = 69` MHz (with `0` MHz returning `dcap = 0` widest mode) and interpolates piecewise-linearly across eight characterised nodes (`LPF_CAL_POINTS`):

| `dcap` code (`0..=60`) | `0` | `4` | `8` | `16` | `24` | `32` | `48` | `60` |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Approx. -3 dB BW (`lpf_dcap_to_approx_mhz`) | `69` MHz | `51` MHz | `45` MHz | `33` MHz | `25` MHz | `21` MHz | `16` MHz | `13` MHz |

Before writing `dcap` into bits `[5:0]`, `LpfState::apply_to_i2c()` snapshots the PHY-calibrated `0x67:0:4` and `0x67:0:5` bytes once into `saved_regs` and preserves upper control bits `[7:6]` on every write. Calling `RadioLo::set_lpf_auto()` plus `restore_lpf()` (or `LpfState::restore_to_i2c()`) restores those original `saved_regs` bytes cleanly before VCO calibration.

`RxGainTracker` arbitrates between `RxGainMode::Auto` (hardware Wi-Fi [[term:AGC]]) and `RxGainMode::Manual(idx)`. `decode_agc_max_gain(read32(AGC_FORCE_REG))` extracts the calibrated ceiling from bits `[14:8]` (`AGC_DEFAULT_INDEX = 40` fallback when invalid). Because PHY/MAC routines silently re-enable hardware AGC on channel transitions, `RxGainTracker::needs_refresh(now_ms)` flags manual gain overrides for re-forcing via `phy_force_rx_gain(1, idx)` whenever more than `GAIN_REFRESH_MS = 20` ms have elapsed.

## Closed-loop CTDO crystal disciplining (`ctdo.rs`)

`rust/openmac-sdr/src/ctdo.rs` implements a zero-wire Carrier-Tower-Disciplined Oscillator (`CtdoState`) driven by passive `LteCellObservation` detections from commercial LTE eNodeBs. See [[concepts/lte-and-sdr-design#closed-loop-ctdo-crystal-tracking|LTE and SDR design]] for the system architecture.

### Configuration parameters and `CtdoSnapshot`

`CtdoConfig::default_config()` bounds every filter gain, outlier gate, and holdover rule:

| `CtdoConfig` field | Default value | Role in loop stability |
| --- | --- | --- |
| `max_corr_ppb` | `100_000` (`±100` ppm) | Hard symmetric clamp applied to `corr_ppb()`. |
| `max_input_ppb` | `150_000` (`±150` ppm) | Pre-filter hard reject for grossly corrupted measurements. |
| `min_snr_db_x10` | `30` (`3.0` dB) | Minimum PSS in-band SNR required for acceptance. |
| `acquiring_obs` | `4` | Accepted observations required before transitioning `Acquiring -> Locked`. |
| `lock_uncertainty_ppb` | `1_000` (`1` ppm) | Maximum 1-sigma MAD/SNR uncertainty permitted to enter or stay `Locked`. |
| `gate_base_ppb` | `2_000` (`2` ppm) | Base median-gate half-width (`outlier_gate_ppb = gate_base_ppb + 3 * uncertainty`). |
| `huber_delta_ppb` | `500` (`0.5` ppm) | Steady-state innovation clamp applied once `obs_count >= 3` and not acquiring. |
| `ewma_alpha_q8` | `64` (`0.25`) | Q8 steady-state EWMA gain (`128` for `obs <= 2`, `96` while `Acquiring`). |
| `holdover_timeout_ms` | `60_000` (`60` s) | Staleness window in `poll_holdover()` before transition `Locked -> Holdover`. |
| `holdover_drift_ppb_per_min` | `50` ppb/min | Linear uncertainty growth rate while in `Holdover`. |
| `max_consecutive_outliers` | `5` | Consecutive gate rejections before `seed_from_observation()` re-seeds cleanly. |

`CtdoState` maintains internal state fields cleanly inside `64` bytes with zero heap allocation:

| Internal field (`CtdoState`) | Initial / Cold-start state | Role |
| --- | --- | --- |
| `config` | `CtdoConfig::default_config()` | Immutable filter, gate, and holdover bounds. |
| `cpu_mhz` | `CTDO_DEFAULT_CPU_MHZ` (`240` fallback if `0`) | CPU frequency used for `5` ms `ccount` scaling. |
| `state` / `corr_ppb_q8` | `Unlocked` / `0` | Current `CtdoLockState` and Q8 fixed-point crystal estimator. |
| `uncertainty_ppb` | `50_000` (`50` ppm) | Active 1-sigma uncertainty combining `1.483 * MAD` and SNR floor. |
| `locked_pci` / `locked_freq_mhz` / `locked_snr_db_x10` | `0` / `0` / `-300` | Anchor tower PCI, MHz carrier, and signal strength. |
| `obs_count` / `outlier_count` / `consecutive_outliers` | `0` / `0` / `0` | Counters driving `Acquiring -> Locked` and `seed_from_observation()`. |
| `last_update_ms` / `epoch_ccount_5ms` / `last_pss_ccount` / `has_epoch` | `0` / `0` / `0` / `false` | Timestamps and phase tracking across the 5 ms half-frame grid. |
| `hist: [i32; 7]` / `hist_len` / `hist_head` | `[0; 7]` / `0` / `0` | Circular median/MAD ring buffer (`HIST_CAP = 7`). |

`CtdoState::snapshot()` exports an immutable nine-field `CtdoSnapshot` for status displays and telemetry:

| `CtdoSnapshot` field | Type | Description |
| --- | --- | --- |
| `state` | `CtdoLockState` | Active lock phase: `Unlocked` (`0`), `Acquiring` (`1`), `Locked` (`2`), or `Holdover` (`3`). |
| `corr_ppb` | `i32` | Current clamped crystal correction estimate (`±max_corr_ppb`). |
| `uncertainty_ppb` | `u32` | Estimated 1-sigma frequency uncertainty (`50_000` ppb on cold init). |
| `locked_pci` | `u16` | Physical-layer cell ID of the anchor eNodeB (`0..=503`). |
| `locked_freq_mhz` | `u32` | Downlink centre frequency of the anchor eNodeB in MHz. |
| `obs_count` | `u32` | Total accepted observations since creation or re-seed. |
| `outlier_count` | `u32` | Total rejected outlier observations. |
| `last_update_ms` | `u64` | Timestamp (ms) of the most recently accepted observation. |
| `epoch_ccount_5ms` | `u32` | Smoothed `ccount` phase modulo the drift-corrected 5 ms LTE half-frame period. |

### SNR uncertainty floor, median/MAD gate, and state transitions

Every accepted observation maps its SNR into an empirical noise floor via `snr_uncertainty_floor_ppb()`:

| Observation SNR (`snr_db_x10`) | Assigned `snr_uncertainty_floor_ppb` |
| --- | --- |
| `>= 200` (`>= 20.0` dB) | `50` ppb |
| `120..199` (`12.0..19.9` dB) | `150` ppb |
| `60..119` (`6.0..11.9` dB) | `350` ppb |
| `< 60` (`< 6.0` dB) | `700` ppb |

`CtdoState::update()` processes each `LteCellObservation` through a fixed-point pipeline:

1. **Input validation**: Rejects observations with `snr_db_x10 < 30`, `|xtal_ppb| > 150_000`, `pci > 503`, or `rf_mhz == 0`.
2. **Tower anchor policy**: Switches anchor tower only while `Unlocked` or when a different `pci` exceeds `locked_snr_db_x10`.
3. **7-sample circular median and MAD (`HIST_CAP = 7`)**: `median_hist()` finds the sample median across history; `mad_hist()` scales median absolute deviation by `1_483 / 1_000` (`1.483 * MAD` normal-sigma equivalence).
4. **Adaptive outlier gate (`outlier_gate_ppb()`)**: Gate half-width equals `gate_base_ppb + 3 * uncertainty_ppb`, capped at `10_000` ppb while `Locked` and `25_000` ppb while `Acquiring`. After `5` consecutive rejections, `seed_from_observation()` resets onto the new crystal baseline.
5. **Huber-clamped Q8 EWMA**: Innovations exceeding `huber_delta_ppb = 500` clamp to `±500` ppb once `obs_count >= 3` and acquiring finishes, preventing transient multipath spikes from pulling the crystal estimate off lock.
6. **Holdover propagation (`poll_holdover`)**: If `now_ms - last_update_ms > 60_000`, `CtdoState` transitions from `Locked` (`2`) to `Holdover` (`3`) and inflates `uncertainty_ppb` by `50` ppb per elapsed minute until fresh LTE beacons arrive.

### 5 ms `ccount` epoch grid and NVS persistence

`CtdoState` maintains a shared `5` ms LTE half-frame phase grid across independent ESP32-S3 nodes using raw Xtensa `ccount` cycles (`CTDO_DEFAULT_CPU_MHZ = 240`):

- **`period_5ms_cycles()`**: Computes `round(cpu_mhz * 5_000 * (1_000_000_000 + corr_ppb) / 1_000_000_000)`, matching physical crystal cycles per `5` ms LTE half-frame.
- **`update_epoch(pss_ccount)`**: Tracks signed modular phase error modulo `period_5ms_cycles()` into `epoch_ccount_5ms` with `1/4` smoothing so frame phase bridges missed scans.
- **`predict_next_epoch_ccount(now_ccount)`**: Steps forward (or backward if slightly ahead of `now_ccount`) from `last_pss_ccount` by integer multiples of `period_5ms_cycles()`, yielding sub-microsecond trigger deadlines.
- **`drift_correction_us_per_sec_x1000(corr_ppb)`**: Returns `-corr_ppb` (`ns/s`) so callers compute `true_us = raw_us + elapsed_s * (corr / 1000)`.

For warm restarts across reboot or deep sleep, `to_nvs_record()` serialises `CtdoState` into a `16`-byte `CTDO_NVS_RECORD_LEN` blob sealed by CRC-16/CCITT-FALSE (`crc16_ccitt()`, polynomial `0x1021`, initial `0xFFFF`):

| Byte offset | Size | Field | Validation rule in `from_nvs_record()` / `load_nvs_record()` |
| --- | --- | --- | --- |
| `0..2` | `2` B | `magic` | Must equal `NVS_MAGIC = *b"CT"`. |
| `2` | `1` B | `version` | Must equal `NVS_VERSION = 1`. |
| `3` | `1` B | `flags` | `bits[1:0]` = `CtdoLockState` (`0..=3`); `bit 2` = valid (`Locked` or `Holdover`). |
| `4..8` | `4` B | `corr_ppb` | Little-endian `i32`; validated `\|corr_ppb\| <= 100_000`. |
| `8..10` | `2` B | `uncertainty_ppb` | Little-endian `u16` (saturated at `65_535`). |
| `10..12` | `2` B | `locked_pci` | Little-endian `u16`; validated `<= 503`. |
| `12..14` | `2` B | `locked_freq_mhz` | Little-endian `u16` anchor carrier frequency in MHz. |
| `14..16` | `2` B | `crc16` | Little-endian CRC-16/CCITT-FALSE computed over bytes `0..14`. |

`load_nvs_record()` verifies magic, version, CRC, bounds, and the valid flag, then restores `CtdoState` into `CtdoLockState::Holdover` with `uncertainty_ppb` floored at `lock_uncertainty_ppb` (`1_000` ppb) until live LTE observations restore `Locked`.

### Hardware frequency-memory propagation

Calling `openmac_sdr_ctdo_apply()` invokes `apply_xtal_ppb_to_phy_freq_mem(corr_ppb)` in `lo.rs`. It reads `S_APPLIED_FREQ_MEM_PPB` (`AtomicI32`) so repeated invocations apply only the incremental `delta_ppb = corr_ppb - prev_ppb`, avoiding cumulative double-corrections across successive LTE scans.

Across all `PHY_FREQ_MEM_ENTRIES = 85` Wi-Fi/BLE channel entries (`2400..=2484` MHz), each hardware step performs a read-modify-write cycle on word `1` (`addr = entry * 3 + 1`):

1. `compute_freq_mem_sdm_delta(rf_hz, delta_ppb, xtal_hz)` evaluates `round(-4 * rf_hz * delta_ppb * 65_536 / (3 * xtal_hz * 1_000_000_000))` for `rf_hz = (2400 + entry) * 1_000_000`.
2. Writes `addr` into `PHY_FREQ_MEM_CTRL_REG` (`0x6000_e0c4[7:0]`) and reads the packed 32-bit word from `PHY_FREQ_MEM_DATA_REG` (`0x6000_e0c0`).
3. Extracts bits `[23:0]`, adds signed `sdm_delta`, preserves upper control bits `[31:24]`, writes the updated 32-bit word to `PHY_FREQ_MEM_WDATA_REG` (`0x6000_e148`), and pulses write strobe bit `9` (`0x0000_0200`) in `PHY_FREQ_MEM_CTRL_REG`.
4. Stores `corr_ppb` back into `S_APPLIED_FREQ_MEM_PPB` once all `85` slots settle cleanly.

:::see-also
- [[sdr/overview|SDR engine overview]]
- [[sdr/pingpong-rx-and-dsp|SDR ping-pong RX and DSP]]
- [[phy-hal/rfpll-calibration-and-btbb|RFPLL, calibration, and BT baseband]]
- [[guides/sdr-and-lte|SDR and LTE receiver]]
:::
