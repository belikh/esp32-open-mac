---
title: SDR TX lab and DAC engine
summary: Feature-gated 1/2/3-bank ESP32-S3 DAC transmit engine, TxPermit gates, V0/V1 power ladders, IRAM seam scheduling, and waveform packing.
section: sdr
order: 50
icon: bolt
audience: developers
status: stable
---

`rust/openmac-sdr/src/tx_lab.rs` and the `tx` submodule inside `rust/openmac-sdr/src/runtime.rs` implement an off-by-default arbitrary I/Q [[term:DAC]] transmit engine for shielded lab verification on ESP32-S3. All hardware MMIO transmit routines compile only when Cargo feature `tx-lab`, `openmac_target_esp32s3`, and `target_arch = "xtensa"` are enabled together; default firmware builds emit zero TX MMIO symbols (`TX_LAB_HW_SYMS=0`).

For Cargo feature gating rules and ELF symbol verification in CI, see [[develop/tx-lab-and-ci|TX lab gating and CI checks]].

::diagram sdr-dac-tx-banks End-to-end 1/2/3-bank DAC transmit pipeline from TxPermit and TxFrontendGuard through IRAM seam execution and unconditional teardown

## Feature gating and regulatory permit (`TxPermit`)

Without `feature = "tx-lab"`, `tx_lab.rs` compiles only pure `core` types, V0/V1 power-ladder tables, cycle-timing planners, waveform generators, `TxStats`, and `validate_tx_permit()`. `runtime.rs` compiles stub C-ABI symbols: `openmac_sdr_tx_permit`, `openmac_sdr_tx_cw`, and `openmac_sdr_tx_twotone` log `"sdr tx: disabled (rx-only build)\n"` and return `-1`; `openmac_sdr_tx_permit_show` and `openmac_sdr_tx_status` log that message and return `()`; `openmac_sdr_tx_abort` returns `0` silently; `openmac_sdr_tx_iq_burst` returns `-1` silently.

Even with `tx-lab` compiled in, `TxPermit::default()` (`TxPermit::denied()`) initialises every boolean field to `false`, blocking stray emissions until an operator explicitly configures a runtime permit:

```rust title="TxPermit safety gate and default lockout in rust/openmac-sdr/src/tx_lab.rs"
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct TxPermit {
    pub explicit_tx_enabled: bool,
    pub shielded_lab_confirmed: bool,
    pub band_authorised: bool,
    pub operator_ack: bool,
    pub allow_above_min_power: bool,
}
```

| `TxPermit` field | Policy requirement | Scope |
| --- | --- | --- |
| `explicit_tx_enabled` | Master transmit enable bit. | Required for **every** TX call, including `2400..=2483` MHz ISM. |
| `shielded_lab_confirmed` | Confirms RF shielding, attenuator, or dummy load. | Mandatory outside `ISM_24_MIN_MHZ..=ISM_24_MAX_MHZ` (`2400..=2483`). |
| `band_authorised` | Confirms regulatory or lab licence authorisation. | Mandatory outside `2400..=2483` MHz. |
| `operator_ack` | Explicit operator acknowledgement of responsibility. | Mandatory outside `2400..=2483` MHz. |
| `allow_above_min_power` | Unlocks TX power steps `1..=17` (`TX_MAX_POWER_STEP`). | When `false`, `clamp_power_step()` forces step `0` (`TX_DEFAULT_POWER_STEP`). |

`validate_tx_permit(freq_mhz, permit)` relies on pure `const fn` checks `is_ism_24_mhz(freq_mhz)` (`2400..=2483` MHz) and `is_valid_tx_rfpll_mhz(freq_mhz)` (`1842..=2800` MHz), enforcing checks in fixed order:

1. Returns `Err(SdrError::TxForbidden)` if `!permit.explicit_tx_enabled`.
2. Returns `Err(SdrError::TxForbidden)` if `!is_ism_24_mhz(freq_mhz)` and any of `shielded_lab_confirmed`, `band_authorised`, or `operator_ack` is `false`.
3. Returns `Err(SdrError::InvalidArg)` if `freq_mhz == 0`.
4. Returns `Err(SdrError::PllOutOfWindow)` if `!is_valid_tx_rfpll_mhz(freq_mhz)`.

## Silicon-revision V0 and V1 TX power ladders

ESP32-S3 silicon revisions `V0` (`chip_ver == 0`) and `V1` (`chip_ver == 1`) map distinct PA gain-memory indices and baseband codes onto quarter-dB output levels (`power_qdb`), matching `openmac-phy`'s `S_TX_PBUS_PARAM_V1` and `S_TX_GAIN_DB_V1` tables. `TxFrontendGuard::enter()` queries `openmac_phy::esp32s3::cal::phy_s3_get_chip_ver()` and calls `resolve_power_step_for_chip(requested_step, chip_ver, permit)` (or `resolve_power_step()` for V0), applying `clamp_power_step()` before indexing `TX_POWER_LADDER` (`V0`) or `TX_POWER_LADDER_V1` (`V1`).

| Step | V0 `gain_mem_index` | V0 `bb_code` | V0 `power_qdb` | V1 `gain_mem_index` | V1 `bb_code` | V1 `power_qdb` |
| --- | --- | --- | --- | --- | --- | --- |
| `0` (default) | `0` | `0x000` | `-148` (`-37.00` dB) | `0x02` | `0x000` | `-112` (`-28.00` dB) |
| `1` | `16` | `0x000` | `-124` (`-31.00` dB) | `0x03` | `0x000` | `-103` (`-25.75` dB) |
| `2` | `32` | `0x000` | `-110` (`-27.50` dB) | `0x06` | `0x000` | `-88` (`-22.00` dB) |
| `3` | `48` | `0x000` | `-99` (`-24.75` dB) | `0x13` | `0x000` | `-79` (`-19.75` dB) |
| `4` | `49` | `0x000` | `-78` (`-19.50` dB) | `0x32` | `0x000` | `-64` (`-16.00` dB) |
| `5` | `81` | `0x000` | `-63` (`-15.75` dB) | `0x33` | `0x000` | `-55` (`-13.75` dB) |
| `6` | `82` | `0x000` | `-53` (`-13.25` dB) | `0x43` | `0x000` | `-47` (`-11.75` dB) |
| `7` | `115` | `0x000` | `-30` (`-7.50` dB) | `0x36` | `0x000` | `-40` (`-10.00` dB) |
| `8` | `87` | `0x000` | `-16` (`-4.00` dB) | `0x37` | `0x000` | `-31` (`-7.75` dB) |
| `9` | `119` | `0x000` | `-7` (`-1.75` dB) | `0x47` | `0x000` | `-24` (`-6.00` dB) |
| `10` | `107` | `0x000` | `0` (`0.00` dB) | `0x4b` | `0x000` | `-10` (`-2.50` dB) |
| `11` | `95` | `0x000` | `6` (`+1.50` dB) | `0x4f` | `0x000` | `0` (`0.00` dB) |
| `12` | `111` | `0x000` | `12` (`+3.00` dB) | `0x5f` | `0x000` | `6` (`+1.50` dB) |
| `13` | `127` | `0x000` | `16` (`+4.00` dB) | `0x6f` | `0x000` | `12` (`+3.00` dB) |
| `14` | `127` | `0x080` | `24` (`+6.00` dB) | `0x7f` | `0x000` | `16` (`+4.00` dB) |
| `15` | `127` | `0x100` | `32` (`+8.00` dB) | `0x7f` | `0x080` | `24` (`+6.00` dB) |
| `16` | `127` | `0x020` | `40` (`+10.00` dB) | `0x7f` | `0x100` | `32` (`+8.00` dB) |
| `17` | `127` | `0x0a0` | `48` (`+12.00` dB) | `0x7f` | `0x020` | `40` (`+10.00` dB) |

Without `permit.allow_above_min_power`, every transmission locks safely to step `0` (`-37` dB V0 / `-28` dB V1 backoff), allowing operators to confirm LO frequency and modulation cleanly before unlocking higher PA power.

## DAC bank geometry, `BankSelect`, and `TxRate`

Each 64 KiB SRAM bank (`TX_BANK_SIZE_BYTES = 0x10_000`, `TX_BANK_WORDS = 16_384`) accepts `1..=16_380` (`TX_SAMPLES_MIN..=TX_SAMPLES_MAX`) packed 10-bit `IqSample` words bounded to symmetric `±511` (`TX_MAX_AMPLITUDE`), leaving four guard words clear at the top of the bank. Waveforms always terminate with at least `TX_ZERO_TAIL_SAMPLES = 4` zeroed samples (`apply_zero_tail()`) so the DAC rests at `(0, 0)` instead of radiating a standing carrier DC offset after `DAC_TRIG_DONE`.

`BankSelect` models the three contiguous banks walked in descending physical address order (`BankSelect::ALL = [Bank0, Bank1, Bank2]`), inverting physical indices relative to `regs::DUMP_BANK_BASES`:

| `BankSelect` variant | SRAM base constant | Physical address | `regs_bank_index()` | `usage_bit()` (`MAC_DUMP_USAGE_MASK = 0x0f`) | Reservation required |
| --- | --- | --- | --- | --- | --- |
| `BankSelect::Bank0` | `TX_BANK0_ADDR` | `0x3fcd_0000` | `2` | `1 << 2` (`0x04`) | Default (`64` KiB) |
| `BankSelect::Bank1` | `TX_BANK1_ADDR` | `0x3fcc_0000` | `1` | `1 << 1` (`0x02`) | `reserve-two-banks` (`128` KiB) |
| `BankSelect::Bank2` | `TX_BANK2_ADDR` | `0x3fcb_0000` | `0` | `1 << 0` (`0x01`) | `reserve-all-banks` (`192` KiB) |

| `BankSelect` helper | Behaviour |
| --- | --- |
| `from_index(index)` / `index()` | Decodes or returns `0..=2` playback order index (`None` if `>= 3`). |
| `base_addr()` / `is_reserved()` | Returns physical DRAM address and checks `bank_is_reserved(base_addr as u32)`. |
| `apply_to_reg(saved_sram_usage)` | Replaces `bits[3:0]` of `SENSITIVE_INTERNAL_SRAM_USAGE_3_REG` (`0x600c_101c`) while preserving `bits[31:4]`. |
| `reserved_tx_bank_count()` | Counts contiguous reserved banks starting from `Bank0` (`0..=3`: up to `49,140` samples). |

In `runtime.rs`, `available_tx_banks()` additionally enforces `check_bank_safe_live(bank.regs_bank_index())` against live `_data_end`, `_bss_end`, and `_iram_end` linker symbols before exposing banks to waveform staging.

### `TxRate` and `DAC_TRIG_REG` (`0x6003_3d64`) control words

`TxRate` supports `TxRate::Msps80` (`code = 0`, `80_000_000` Hz) and `TxRate::Msps40` (`code = 1`, `40_000_000` Hz), returning `None` for RX-only `SdrRate::Msps16` via `from_sdr_rate(rate)`.

| `TxRate` method | Return / Contract |
| --- | --- |
| `hz(self)` / `mhz(self)` | Returns `80_000_000` (`80`) or `40_000_000` (`40`). |
| `code(self)` / `from_code(u8)` | Maps `0 <-> Msps80` and `1 <-> Msps40` cleanly (`None` otherwise). |
| `to_sdr_rate(self)` / `from_sdr_rate(SdrRate)` | Converts between TX and RX rate enums (`SdrRate::Msps16 -> None`). |
| `ctrl_bit(self)` | Returns `DAC_TRIG_80MSPS` (`1 << 15`) for `80 MS/s`, or `0` for `40 MS/s`. |
| `cycles_per_sample(self, cpu_mhz)` | Divides `cpu_mhz / self.mhz()` only when `cpu_mhz` is non-zero and an exact multiple. |

`dac_ctrl_word(sample_count, rate, trigger)` and `dac_is_done(reg)` encode and poll `DAC_TRIG_REG` (`0x6003_3d64`):

| Bit(s) | Constant (`tx_lab.rs`) | Value | Hardware semantics |
| --- | --- | --- | --- |
| `31` | `DAC_TRIG_ENABLE` | `1 << 31` | Enables the DAC playback engine. |
| `19` | `DAC_TRIG_GO` | `1 << 19` | Trigger pulse (`0 -> 1 -> 0`) launching playback from the armed bank. |
| `18` | `DAC_TRIG_DONE` | `1 << 18` | Hardware completion flag read by `dac_is_done()`. |
| `15` | `DAC_TRIG_80MSPS` | `1 << 15` | Clock divider select: `1` = `TxRate::Msps80` (`80` MS/s); `0` = `TxRate::Msps40` (`40` MS/s). |
| `13:0` | `DAC_TRIG_COUNT_MASK` | `0x3fff` | Complex 10-bit sample count (`1..=16_380`). |

Notice the bit `15` inversion relative to receive `DUMP_CTRL_REG`: setting bit `15` in `DAC_TRIG_REG` selects `80 MS/s`, whereas clearing bit `15` selects `40 MS/s`. Invalid sample counts (`0` or `> 16_380`) fail inside `dac_ctrl_word()` before touching hardware.

## Cycle-exact `ccount` scheduling and IRAM seam loop

To chain `1`, `2`, or `3` SRAM banks into one phase-continuous RF frame without flash cache stalls, `tx_lab.rs` plans exact wrapping 32-bit `ccount` timestamps ahead of time via `plan_multi_bank_frame()`, `plan_multi_bank_frame_from()`, `plan_three_bank_frame()`, and `plan_three_bank_frame_from()`.

### Timing invariants (`BankTiming`, `BankSchedule`, `MultiBankSchedule`)

- **Clock ratio (`TxRate::cycles_per_sample(cpu_mhz)`)**: Requires `cpu_mhz` to be a whole multiple of `rate.mhz()` (`3` cycles/sample at `240` MHz / `80` MS/s, `6` at `240` MHz / `40` MS/s, `2` at `160` MHz / `80` MS/s, `4` at `160` MHz / `40` MS/s).
- **Pre-spin lead (`TX_PRE_SPIN_US = 2`)**: Masks interrupts two microseconds (`2 * cpu_mhz` cycles) before register arming.
- **Arm guard (`TX_ARM_GUARD_US = 20`)**: Allocates twenty microseconds (`20 * cpu_mhz` cycles) between register writes and `fire_cycle`.
- **Inter-bank seam (`TX_DEFAULT_SEAM_NS = 350`)**: `seam_cycles_for_cpu(cpu_mhz)` computes `(cpu_mhz * 350 + 500) / 1_000` (`TX_DEFAULT_SEAM_CYCLES = 84` cycles at `240` MHz, `56` cycles at `160` MHz) across bank handoffs.
- **Minimum non-final bank duration**: Every non-final bank must exceed `guard_cycles + pre_spin_cycles` (`22` us = `880` samples at `40` MS/s or `1,760` samples at `80` MS/s) so consecutive bank arming windows never collide.

`plan_multi_bank_frame_from(counts, rate, cpu_mhz, now_cycle, target_cycle, seam_cycles)` validates five timing invariants before returning `Ok(MultiBankSchedule)` (and `plan_three_bank_frame_from()` provides the fixed 3-bank `BankSchedule` counterpart):

1. `counts.len()` lies in `1..=3` and every bank sample count passes `dac_ctrl_word(count, rate, ...)` (`1..=16_380`).
2. `rate.cycles_per_sample(cpu_mhz)` succeeds (`cpu_mhz` is a non-zero integer multiple of `40` or `80`).
3. `first_pre_spin = target_cycle.wrapping_sub(pre_spin_cycles)` satisfies `cycle_is_after(first_pre_spin, now_cycle)` under signed 32-bit wrapping arithmetic (`target_cycle` is strictly ahead of `now_cycle + 2 us`).
4. Bank `0` fires at `fire_cycle = target_cycle.wrapping_add(guard_cycles)`, leaving `guard_cycles = 20 * cpu_mhz` (`TX_ARM_GUARD_US`) and `pre_spin_cycles = 2 * cpu_mhz` (`TX_PRE_SPIN_US`) headroom.
5. Every non-final bank `i < bank_count - 1` spans `duration_cycles >= guard_cycles + pre_spin_cycles` (`880` samples at `40 MS/s`, `1,760` at `80 MS/s`) so bank `i + 1` arms cleanly after `fire_cycle[i]`.

| Struct (`tx_lab.rs`) | Fields | Role |
| --- | --- | --- |
| `BankTiming` | `bank`, `sample_count`, `pre_spin_cycle`, `arm_cycle`, `fire_cycle`, `end_cycle`, `ctrl_word`, `trigger_word` | Precomputed `ccount` deadlines and register words for one SRAM bank. |
| `BankSchedule` | `banks: [BankTiming; 3]`, `cpu_mhz`, `rate`, `cycles_per_sample`, `target_cycle`, `seam_cycles`, `guard_cycles`, `pre_spin_cycles`, `total_end_cycle` | Fixed 3-bank contiguous DAC playback schedule. |
| `MultiBankSchedule` | `banks: [BankTiming; 3]`, `bank_count: usize` (`1..=3`), `cpu_mhz`, `rate`, `cycles_per_sample`, `target_cycle`, `seam_cycles`, `guard_cycles`, `pre_spin_cycles`, `total_end_cycle` | Flexible `1`-, `2`-, or `3`-bank schedule; `.active_banks()` yields `&banks[..bank_count]`. |

### IRAM execution sequence (`dac_fire_banks` and `IrqMaskGuard`)

All time-critical playback routines (`dac_fire_banks()`, `dac_fire_three_bank()`, `dac_disarm()`, `dac_select_bank()`, `xtensa_memw_fence()`, and `IrqMaskGuard`) live in `.iram1.openmac_tx_lab` so SPI-flash cache misses cannot jitter the `350` ns seam.

| IRAM primitive (`tx_lab.rs`) | Section | Responsibility during burst execution |
| --- | --- | --- |
| `IrqMaskGuard` | `.iram1.openmac_tx_lab` | Executes Xtensa `rsil 15` on entry and `wsr.ps` + `rsync` on `Drop`, keeping seam windows interrupt-free. |
| `xtensa_memw_fence()` | `.iram1.openmac_tx_lab` | Issues Xtensa `memw` so SRAM waveform writes and `DAC_TRIG_REG` clears order strictly before bus transfers. |
| `dac_disarm(saved_sram_usage)` | `.iram1.openmac_tx_lab` | Clears `DAC_TRIG_REG = 0`, executes `memw`, and restores `SRAM_USAGE_3_REG` to CPU ownership. |
| `dac_select_bank(bank, saved)` | `.iram1.openmac_tx_lab` | Requires `DAC_TRIG_REG` to already be `0`; verifies `bank.is_reserved()`, writes `bank.apply_to_reg(saved)` onto `0x600c_101c`, and calls `xtensa_memw_fence()`. |
| `dac_fire_banks(schedule, permit)` | `.iram1.openmac_tx_lab` | Re-validates `TxPermit` + bank bounds, writes `DAC_TRIG_REG = 0` + `memw` before calling `dac_select_bank`, runs per-bank waits, and calls `dac_disarm` unconditionally. |
| `dac_fire_three_bank(schedule, permit)` | `.iram1.openmac_tx_lab` | Convenience wrapper converting a `BankSchedule` into `MultiBankSchedule` (`bank_count = 3`) and calling `dac_fire_banks()`. |

```text title="IRAM execution loop inside dac_fire_banks() (tx_lab.rs)"
for (idx, bank) in schedule.active_banks():
  1. Spin with IRQs enabled until wrapping `ccount >= pre_spin_cycle` (polling `tx_abort_requested()`).
  2. Enter `IrqMaskGuard` (Xtensa `rsil 15`): mask interrupts strictly across the arm/seam window.
  3. Spin on `ccount` until `arm_cycle`.
  4. If idx > 0: poll `DAC_TRIG_REG & DAC_TRIG_DONE` up to `TX_DONE_TIMEOUT_US` (20,000 us).
  5. Write `DAC_TRIG_REG = 0` + `memw` -> call `dac_select_bank()` -> write `ctrl_word` + `memw`.
  6. Spin on `ccount` until `fire_cycle`, pulse `trigger_word` (`GO = 1`), restore `ctrl_word` (`GO = 0`), `memw`.
  7. Drop `IrqMaskGuard` (`wsr.ps` + `rsync`) so FreeRTOS ticks and UART/USB IRQs resume.
Poll final bank `DAC_TRIG_DONE` up to `TX_DONE_TIMEOUT_US` -> unconditionally call `dac_disarm(saved_sram_usage)`.
```

Writing `DAC_TRIG_REG = 0` followed by `xtensa_memw_fence()` in `dac_fire_banks()` before invoking `dac_select_bank()` prevents the DAC from reading stale words during bank switching. Dropping `IrqMaskGuard` unconditionally restores interrupt priority (`wsr.ps` + `rsync`) even when `SdrError::Timeout` or `SdrError::TxForbidden` aborts playback early.

## RAII `TxFrontendGuard` and abort safety

`TxFrontendGuard` (`runtime::tx`) wraps the entire radio front-end lifecycle in RAII `Drop` cleanup so early returns never leave the power amplifier biased or `phy_track_pll` stalled:

1. Calls `openmac_phy::common::phy_track_pll_pause(true)` to increment `S_PLL_TRACK_PAUSE_CNT` and block background PLL retuning.
2. Snapshots `DUMP_CTRL_REG`, `DUMP_CONFIG_REG`, and `SRAM_USAGE_3_REG`, then writes `0` to `DUMP_CTRL_REG` and `DAC_TRIG_REG`.
3. Tunes `RadioLo::tune(freq_mhz, fofs_khz, corr_ppb, now_ms())`; on `PllOutOfWindow`, increments `tx_stats().record_pll_unlock_denial()` and returns without biasing PA stages.
4. Resolves V0/V1 `TxPowerStep`, enables PBUS debug mode (`pbus_debugmode`), turns off RX (`pbus_xpd_rx_off`), enables TX clock (`set_txclk_en(1)`), biases TX PA (`pbus_xpd_tx_on(step.gain_mem_index, step.bb_code)`), and writes calibrated DC offsets from `phy_param.fields.pbus_dco_tbl` via `txbbgain_to_index` + `pbus_set_dco`.
5. On `Drop`, runs `dac_disarm(saved_sram_usage)`, shuts off TX PA (`pbus_xpd_tx_off`, `set_txclk_en(0)`, `pbus_workmode`), restores `DUMP_CONFIG_REG` and `DUMP_CTRL_REG`, executes `memw`, and calls `phy_track_pll_pause(false)`.

## Waveform generators and protocol bridge

`tx_lab.rs` and `runtime::tx` supply deterministic pure `core` synthesisers and an upsampling bridge consumed by higher-layer multi-protocol crates (`openmac-elrs`, `openmac-ism24`, `openmac-rc`, `openmac-dect`, `openmac-ntn`, `openmac-dvbt`).

### Phase-continuous CW and two-tone NCO synthesis

- **32-bit NCO CW (`generate_cw_tone`, `generate_cw_tone_cont`)**: Validates `0 <= amplitude <= 511` (`TX_MAX_AMPLITUDE`) and `tone_hz.unsigned_abs() <= rate.hz() / 2` (Nyquist limit), computes phase increment `phase_step_u32(tone_hz, sr) = round((tone_hz << 32) / sr)`, and evaluates `(cos_u32, sin_u32)` via an odd degree-9 Taylor polynomial on `[0, pi/2]` (`< 4e-6` error, over `500x` finer than a 10-bit DAC LSB).
- **Two-tone IMD (`generate_two_tone`, `generate_two_tone_cont`)**: Enforces identical amplitude and Nyquist bounds on both `tone1_hz` and `tone2_hz`, scaling each independent NCO by `0.5 * amp` so combined outputs never exceed `±511`.
- **Inter-bank phase continuity (`advance_phase_for_seam`)**: Advances the 32-bit NCO accumulator across `seam_cycles` (`advance_phase_for_seam(phase, tone_hz, rate, cpu_mhz, seam_cycles)`), preserving coherent phase across each `350` ns bank handoff.
- **Raised-cosine edge tapering (`apply_edge_ramp`, `apply_zero_tail`)**: Multiplies up to `ramp_samples.min(n / 2)` leading and trailing samples (`RAMP_SAMPLES = 32` in `runtime::tx`) by `hann_ramp_weight()`, then clears `tail_samples.max(TX_ZERO_TAIL_SAMPLES).min(n)` trailing words to `(0, 0)`.

```rust title="Pure-core Q32 NCO trigonometry in rust/openmac-sdr/src/tx_lab.rs"
// Quadrant folding maps u32 phase [0..2^32) onto [0, pi/2], then evaluates:
// x * (1 + x^2 * (-1/6 + x^2 * (1/120 + x^2 * (-1/5040 + x^2 * 1/362880))))
// cos_u32(phase) = sin_u32(phase.wrapping_add(0x4000_0000))
```

### Arbitrary baseband upsampler (`pack_baseband_to_dac10`, `tx_iq_burst`)

External protocol crates pass narrowband `[i16; 2]` baseband pairs at `in_rate_hz` into `pack_baseband_to_dac10(input_iq, in_rate_hz, out, out_rate, max_amp, invert_q)` and `openmac_sdr_tx_iq_burst()`:

1. **Input contract checks**: Rejects empty `input_iq`, `in_rate_hz == 0`, `in_rate_hz > out_rate.hz()`, `max_amp` outside `0..=511`, or `out.len() <= TX_ZERO_TAIL_SAMPLES` with `SdrError::InvalidArg`. Computes `out_active = input_iq.len() * out_hz / in_rate_hz` and requires `out_active + 4 <= out.len()`.
2. **Linear interpolation**: Evaluates sample index `idx = (k * in_rate_hz / out_hz)` and fractional interpolation weight `frac = ((k * in_rate_hz) % out_hz) / out_hz` between `input_iq[idx]` and `input_iq[next]` without heap allocation.
3. **Peak scaling & rational soft clipping (`soft_clip_dac`)**: Scans the peak absolute I/Q value across `input_iq`. When `peak > max_amp`, scales inputs by `max_amp / peak` (or `0.0` if `max_amp == 0`). Values past `knee = 0.9 * limit` compress asymptotically via `knee + (headroom * excess) / (headroom + excess)` into `[-limit, limit]`.
4. **Q alignment, edge taper, & zero tail**: Applies `-q_val` when `invert_q` is true, tapers leading/trailing boundaries when `out_active >= 4` using `ramp = (out_active / 16).clamp(1, 32)` via `apply_edge_ramp()`, and zeroes the trailing `TX_ZERO_TAIL_SAMPLES = 4` guard slots.
5. **Bank staging (`runtime::tx`)**: `stream_cw_to_banks()`, `stream_twotone_to_banks()`, and `tx_iq_burst()` partition multi-bank waveforms across `available_tx_banks()`, verify every non-final bank holds `>= 1,760` (`80 MS/s`) or `>= 880` (`40 MS/s`) samples, write packed `IqSample::to_raw()` words directly into reserved SRAM, plan `MultiBankSchedule`, and execute `dac_fire_banks()`.

Hardware callers must clear any active `TX_ABORT` flag via `tx_clear_abort()` before launching a new burst after a prior `sdr tx stop` command.

## Telemetry counters (`TxStats`) and `sdr tx` CLI dispatch

`TxStats` (`tx_stats()`, `TxStatsSnapshot`) tracks operational and safety counters using 32-bit atomics (`AtomicU32`) so telemetry stays `#![no_std]`-compatible on Xtensa targets lacking 64-bit atomics (`total_samples` splits across `total_samples_lo` and `total_samples_hi`).

| `TxStatsSnapshot` field | Atomic source & Trigger condition |
| --- | --- |
| `bursts_attempted` | `AtomicU32` incremented on every `dac_fire_banks()` entry after permit and bank checks pass. |
| `bursts_succeeded` | `AtomicU32` incremented when final bank reaches `DAC_TRIG_DONE` within `TX_DONE_TIMEOUT_US` (`20,000` us). |
| `timeouts` | `AtomicU32` incremented when any `DAC_TRIG_DONE` spin exceeds `20,000` us. |
| `aborts` | `AtomicU32` incremented when `tx_request_abort()` (`tx_abort_requested()`) stops pre-spin waiting (`tx_clear_abort()` resets). |
| `permit_denials` | `AtomicU32` incremented when `validate_tx_permit()` returns `Err(SdrError::TxForbidden)` or invalid arguments. |
| `bank_denials` | `AtomicU32` incremented when `available_tx_banks()` finds insufficient safe contiguous SRAM banks. |
| `pll_unlock_denials` | `AtomicU32` incremented when `RadioLo::tune()` fails `pll_in_window()` inside `TxFrontendGuard::enter()`. |
| `total_samples` | Split across `total_samples_lo: AtomicU32` and `total_samples_hi: AtomicU32`, summed into `u64` on `snapshot()`. |

When `feature = "tx-lab"` is enabled on ESP32-S3 Xtensa targets, `runtime.rs` exports seven C-ABI transmit functions wired into `openmac-app/src/main_app.rs` and protocol TX bridges (`openmac_sdr_tx_permit`, `openmac_sdr_tx_permit_show`, `openmac_sdr_tx_status`, `openmac_sdr_tx_abort`, `openmac_sdr_tx_cw`, `openmac_sdr_tx_twotone`, `openmac_sdr_tx_iq_burst`). When `openmac_sdr_tx_iq_burst` launches `dac_fire_banks()`, it computes `target = read_ccount().wrapping_add(cpu_mhz * 2_000)` (`2` ms future scheduling lead) and `seam_cycles = seam_cycles_for_cpu(cpu_mhz)`.

`rust/openmac-app/src/main_app.rs` routes interactive `sdr tx` console commands into `openmac_sdr::runtime::tx` (guarded by `S_TX_PERMIT_LOCK`):

| CLI command (`main_app.rs`) | Arguments | Runtime action |
| --- | --- | --- |
| `sdr tx status` | none | Prints chip revision (`V0`/`V1`), available TX banks, active `TxPermit` flags, and `TxStatsSnapshot`. |
| `sdr tx stop` | none | Sets `TX_ABORT` via `openmac_sdr_tx_abort()` (`tx_request_abort()`). |
| `sdr tx permit` | `show \| revoke \| <e> <s> <a> <k> [p]` | Reads, revokes, or sets `TxPermit` (`explicit`, `shielded`, `authorised`, `ack`, `[allow_above_min_power]`). |
| `sdr tx cw` | `<mhz> <tone_hz> <amp> [step 0..17] [rate 0\|1]` | Streams `N_PER_BANK = 4096` phase-continuous samples per bank (`0` = `80` MS/s, `1` = `40` MS/s). |
| `sdr tx twotone` | `<mhz> <t1_hz> <t2_hz> <amp> [step 0..17] [rate 0\|1]` | Streams two-tone IMD waveform across all available reserved banks (`RAMP_SAMPLES = 32`). |

:::see-also
- [[sdr/overview|SDR engine overview]]
- [[sdr/regs-and-bank-reservation|SDR registers and bank reservation]]
- [[develop/tx-lab-and-ci|TX lab gating and CI checks]]
- [[multi-protocol/overview|Multi-protocol radio overview]]
:::
