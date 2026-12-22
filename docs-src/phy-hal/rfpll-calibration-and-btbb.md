---
title: RFPLL, calibration, and BT baseband
summary: ESP32-S3 hardware frequency memory, RFPLL SDM and capacitor search, thermal/power calibration loops, and pure-Rust BT baseband initialisation.
section: phy-hal
order: 40
icon: sliders
audience: developers
status: stable
---

`rust/openmac-phy/src/esp32s3/rfpll_freq.rs`, `cal.rs`, and `rust/openmac-phy/src/btbb.rs` implement ESP32-S3 [[term:RFPLL]] synthesis, 85-slot hardware frequency memory, analogue/thermal calibration loops, and the pure-Rust replacement for `libbtbb.a`.

## Hardware frequency memory and sequencer

ESP32-S3 stores `85` precomputed 2.4 GHz channel entries (`2400..=2484` MHz, `3` 32-bit words per entry) inside hardware frequency memory mapped at `0x6000_e0c0..0x6000_e170`. Placing `wait_freq_set_busy()`, `ram_phy_en_hw_set_freq()`, `ram_phy_dis_hw_set_freq()`, `wr_rf_freq_mem()`, `write_freq_mem_all()`, `pll_cap_mem_update()`, `correct_rfpll_offset()`, and `set_chan_freq_sw_start()` in `.iram1.openmac` ensures hardware channel hops execute deterministically without SPI flash cache stalls.

| Raw address (`rfpll_freq.rs`) | `openmac-sdr/src/regs.rs` constant | Role and bitfields |
| --- | --- | --- |
| `0x6000_e0c0` | `PHY_FREQ_MEM_DATA_REG` | Read word for the 3-word channel slot selected by `0x6000_e0c4[7:0]`. |
| `0x6000_e0c4` | `PHY_FREQ_MEM_CTRL_REG` | Slot address `[7:0]`, trigger start bit `8`, write strobe bit `9`, count `[14:10]`, hardware enable bit `25` (`0` = enabled). |
| `0x6000_e0c8`, `0xe0cc`, `0xe114`, `0xe118` | `data0` / `data1` banks | 16 constant I2C byte slots (`idx >> 2` selects register, `(idx & 3) * 8` selects byte shift). |
| `0x6000_e0d0/d4`, `0xe11c/20/24`, `0xe128/2c` | `idx0` / `idx1` nibble maps | 5-bit indices (`4`-bit nibble + bit `4` MSB in `0xe128/0xe12c`) addressing `data` or channel entry bytes. |
| `0x6000_e0d8..0xe110` | `(reg << 8) \| block` pairs | Up to `20` target analogue I2C `(block, reg_addr)` descriptors (`2` pairs per 32-bit word). |
| `0x6000_e100`, `0xe104`, `0xe108` | `wr_en` nibbles | 4-bit write-enable flags (`8` descriptors per 32-bit word) across all `20` slots. |
| `0x6000_e148` | `PHY_FREQ_MEM_WDATA_REG` | Write data word latched into frequency memory on a `0 -> 1 -> 0` pulse of `0x6000_e0c4[9]`. |
| `0x6000_e150`, `0x6000_e164` | Sequencer target/flag regs | Active channel index in `0x6000_e150[27:20]` and step flag mask in `0x6000_e164`. |
| `0x6000_e168` | `PHY_FREQ_BUSY_REG` | Bit `31` (`(read32(0x6000_e168) as i32) < 0`) stays high while hardware updates I2C regs. |
| `0x6000_e170` | Sequencer status readback | Bits `[23:17]` report the currently latched channel index (`0..=84`). |

`rfpll_freq.rs` accesses `0x6000_e0c0`, `0x6000_e0c4`, `0x6000_e148`, and `0x6000_e168` directly by hex address rather than importing `openmac-sdr` constants (`PHY_FREQ_MEM_*` are defined in `rust/openmac-sdr/src/regs.rs`).

Every hardware polling loop (`wait_freq_set_busy()`, `wait_hw_freq_busy()`, `pwdet_tone_start()`, `ram_iq_est_enable()`, `txdc_cal_v70()`, and `ram_chip_i2c_writeReg()`) stops after `HW_BUSY_SPIN_LIMIT = 100_000` spins so a stalled peripheral never wedges a CPU core.

### Frequency-table population and live updates

`wr_rf_freq_mem(chan, data)` writes three consecutive words (`base = chan * 3 + 0..3`) by setting `0x6000_e0c4[7:0]`, writing `0x6000_e148`, and pulsing write strobe `0x6000_e0c4[9]`. `write_freq_mem_all(data)` bulk-loads 85 8-byte entries when `(phy_status_bits & 0x30) == 0x20` and marks bit `0x10`.

`get_rf_freq_init()` populates all `85` slots (`2400..=2484` MHz) during `rf_init()`:

1. Writes initial capacitor value `200` via `wrtie_pll_cap(200)`, calibrates at `2437` MHz to read baseline lower nibble `cap_lo` (`i2c(98, 1, 6)[3:0]`), and writes it to `i2c(98, 1, 2)[3:0]` with bit `7` asserted.
2. Calibrates `2400` MHz (`cap_2400`) and `2464` MHz (`cap_2464`) via `read_pll_cap()`.
3. Loops `i = 0..85`, computes the 24-bit SDM bytes for `2400 + i` MHz via `rfpll_set_freq()`, interpolates `cap` linearly across `acc / 64` clamped to `0..=0x1ff`, and stores word `0` (capacitor bytes) and word `1` (`(sdm[0] << 16) | (sdm[1] << 8) | sdm[2]`) via `wr_rf_freq_mem(i, mem)`.
4. Sets `phy_status_bits |= 0x20`.

`freq_i2c_data_write()` configures `10` parallel analogue I2C descriptors across blocks `98`, `99`, and `103` via `freq_get_i2c_data()` and `freq_i2c_write_set()`, mapping `idx0` / `idx1` nibble tables (`0x6000_e0d0/d4`, `0xe11c/20/24`, `0xe128/2c`) and constant byte banks (`0x6000_e0c8/cc`, `0xe114/18`).

| Runtime table update routine | Target word inside slot | Arithmetic applied across `85` slots |
| --- | --- | --- |
| `pll_cap_mem_update(cap: i16)` | Word `0` (`addr = chan * 3 + 0`) | Reads 9-bit signed capacitor `((word >> 12) & 1) << 8 \| (word & 0xff)`, adds `cap`, writes back `[8]` to bit `12` and `[7:0]` to `[7:0]`. |
| `correct_rfpll_offset(freq, a, b)` | Word `1` (`addr = chan * 3 + 1`) | Scales `freq * 9 / 4` (`a == 0`) or `freq * 27 / 8` (`a != 0`), computes `delta = new_off - *b`, and adds `delta` into 24-bit `word[23:0]`. |
| `set_chan_freq_sw_start(chan, freq_off, bw)` | `0x6000_e150[27:20]`, `0x6000_e0c4[7:0]` | Invokes `correct_rfpll_offset()`, sets target channel index, and pulses trigger `0x6000_e0c4[8]` up to `3` retries until `0x6000_e170[23:17]` latches. |
| `set_chan_freq_hw_init(a, b)` | `0x6003_509c`, `0x6000_e0c4` | Runs `get_rf_freq_init()` + `freq_i2c_data_write()`, sets `0x6003_509c[31:16] = 0x0c80`, packs `a` (`[19:16]`), `b` (`[23:20]`), and bits `24`, `30`. |

Notice `ram_phy_dis_hw_set_freq()` sets bit `25` (`0x0200_0000`) and pauses `2` us via `delay_us(2)` before touching table slots so an in-flight sequencer transition drains safely. `ram_phy_en_hw_set_freq()` clears bit `25` to re-enable hardware frequency switching.

## RFPLL synthesis and capacitor calibration

When tuning arbitrary frequencies outside the precomputed `2400..=2484` MHz Wi-Fi/BLE grid or operating under `openmac-sdr`, `rfpll_freq.rs` drives analogue I2C blocks `98` (`0x62`) and `99` (`0x63`) on I2C host `1`.

```rust title="Fractional-N SDM calculation in rust/openmac-phy/src/esp32s3/rfpll_freq.rs"
pub unsafe extern "C" fn rfpll_set_freq(freq: u16, a: u8, b: i16, out: *mut i8) {
    let xtal = if a == 1 { 26i32 } else if a == 2 { 32i32 } else { 40i32 };
    let denom = xtal * 3000;
    let num = (((freq as i32) * 1000) + (b as i32)) * 4 - (denom << 5);

    let n = (num / denom) as u8;
    *out.add(0) = n as i8;

    let mut rem = (num - (n as i32) * denom) << 8;
    let f1 = (rem / denom) as u8;
    *out.add(1) = f1 as i8;

    rem = (rem - (f1 as i32) * denom) << 8;
    *out.add(2) = (rem / denom) as i8;
}
```

`set_rfpll_freq()` runs the five-step hardware lock sequence:

1. Clears `i2c(98, 1, 11)[6]` to select active PLL calibration mode.
2. Computes `[n, f1, f2]` via `rfpll_set_freq()` and latches them through `write_rfpll_sdm()` (`i2c(99, 1, 0) = 7`, bytes `3/4/5`, latch `23`).
3. Triggers `restart_cal()` by toggling `i2c(98, 1, 0)` bits `[6:5]`.
4. Polls `wait_rfpll_cal_end() -> bool` up to `100` steps of `20` us (`2` ms max) until `i2c(98, 1, 7)[1]` reads `1`.
5. Waits `5` us and invokes `rfpll_cap_init_cal()`, sweeping capacitor codes around `init_cap`, selecting the midpoint where `i2c(98, 1, 12)[3:2] == 0` (VCO inside lock window), and programming the result via `wrtie_pll_cap()`.

In `ram_write_pll_cap(cap)`, the driver writes `OR_PLL_CAP[7:0]` to register `1` of block `98` (`0x62:1:1`) and bit `8` to register `2` bit `4` (`0x62:1:2[4]`). Register `5` (`0x62:1:5`) is read-only and read back alongside `0x62:1:7[2]` inside `read_pll_cap()`.

Under thermal drift, `rfpll_cap_correct(print_en, track_flag)` polls `st = (i2c(98, 1, 12) >> 2) & 3` (`1` = below window, `2` = above window, `0` = locked) and steps capacitor code by `±2` across up to `10` iterations. Upon entering `0` (`st: 1 -> 0` steps `+2`, `2 -> 0` steps `-4`) or `0 -> 2` (`-6`), `pll_cap_mem_update(delta_cap)` shifts every slot in the `85`-entry hardware frequency table so Wi-Fi/BLE switches stay centred without recalibrating.

`chip_v7_set_chan(channel, bw)` acquires `enter_critical_phy()`, toggles `0x6001_c130[12]` when `channel != cur_chan`, updates `cur_bw`, `cur_chan`, `rfpll_chan_1f3`, and `rfpll_cap_track_flag = 1`, disables Wi-Fi AGC, and asserts `force_txrx_off(1)`. It then invokes `set_channel_rfpll_freq(ch, xtal_freq, off)`, programs `bb_bss_cbw40(bw_s)` and `chip_v7_set_chan_misc(channel)` (`wr_rx_gain_mem`, `set_chan_reg(1)`, and `wifi_set_tx_gain(chan, 0)`), configures Japan channel 14 (`chan14_mic_cfg`) or 802.11p (`phy_11p_set`) if enabled, clears `force_txrx_off(0)`, and re-enables AGC.

Two companion frequency helpers in `rfpll_freq.rs` support dynamic crystal offset tuning without switching Wi-Fi channels:

- `chip_v7_set_chan_offset(off: i16)`: Rounds `off` to 4-step boundaries via `(off.wrapping_add(2)) & !3`, adds `rfpll_flag_11f * 8` when `rfpll_flag_11e != 0`, updates `rfpll_param_e0`, calls `phy_freq_correct(1, ...)`, and re-tunes the active channel under `disable_wifi_agc` / `enable_wifi_agc`.
- `phy_set_freq(freq: u16, off: i16)`: Computes direct SDM bytes `[0u8; 4]` using `param_fields().xtal_freq` by forwarding to `set_rfpll_freq()`.

## Analogue RC, temperature, and SAR2 calibration

`rust/openmac-phy/src/esp32s3/cal.rs` calibrates baseband filters, the internal temperature sensor, and the SAR2 power detector during boot.

- **RC and filter delay (`rc_cal`, `phy_analog_delay_cal`)**: `get_rc_dout(bw)` writes crystal-specific bandwidth bits (`7` for 26 MHz, `6` for 32 MHz, `11` for 40 MHz) into `106:0:4[7:4]`, arms `97:0:8[2]` + `106:0:4[3]`, waits `100` us, and reads `106:0:5[5:0]`. `rc_cal()` stores `dout` in `param_raw[0x166]`, scales `((dout + 56) * 82)` across four dividers (`190`, `155/190`, `410`, `355/410` selected by `analog_cal_2a5`), and computes `rc0[0..4]` / `rc1[0..4]` clamped to `2..=63` (`param_raw[0x166..0x16f]`). `phy_analog_delay_cal()` injects a `64`-step TX tone (`start_tx_tone_step`), integrates I/Q estimators `0x6000_6148..0x6000_6154`, interpolates `diff / (sum >> 6)` against `S_ANALOG_DELAY_TBL0` (`21` entries, `0x34..0x9a`) and `S_ANALOG_DELAY_TBL1` (`0x09..0x2f`), and records calibrated delays in `rc_cal_ed` and `rc_cal_ee`.

| Delay table (`cal.rs`) | Entry count | Calibration range | Stored destination |
| --- | --- | --- | --- |
| `S_ANALOG_DELAY_TBL0` | `21` bytes | `0x34..0x9a` (exponential curve) | Drives fine analogue TX/RX delay alignment (`rc_cal_ed`). |
| `S_ANALOG_DELAY_TBL1` | `21` bytes | `0x09..0x2f` (coarse phase step) | Drives secondary stage delay tap (`rc_cal_ee`). |
| `S_ANALOG_DCO_INIT` | `4` `u16`s | `[1, 1, 1, 1]` | Initial DCO seed passed into analogue calibration sweeps. |
- **Temperature sensor (`phy_tsens_attribute`)**: `tsens_read_init_new()` enables TSENS registers `0x6000_8034[22]` and `0x6000_8904[31,29]` and acquires sensor power through `call_phy_set_tsens_power(true)`. `ram_tsens_code_read()` toggles `0x6000_8850[24]` and masks `[7:0]`, while `tsens_dac_cal_new()` switches across five overlapping temperature calibration ranges stored in `phy_tsens_attribute`:

| Index | `offset` | `dac` | `min_temp` (C) | `max_temp` (C) |
| --- | --- | --- | --- | --- |
| `0` | `-2` | `5` | `50` | `125` |
| `1` | `-1` | `7` | `20` | `100` |
| `2` | `0` | `15` | `-10` | `80` |
| `3` | `1` | `11` | `-30` | `50` |
| `4` | `2` | `10` | `-40` | `20` |

- **Power detector (`pwdet_code_cal`, `get_power_db`, `meas_tone_pwr_db`)**: `pwdet_tone_start()` sets `0x6000_6040[18]`, toggles `0x6000_e050[1]`, and spins until `(read32(0x6000_e050) >> 24) & 7 == 7`. `pwdet_ref_code(80)` averages `4` SAR readings (`get_tone_sar_dout(4)`) across `0x6000_e05c` states `0x0000` (`pwdet_ref_da`) and `0x5555` (`pwdet_ref_dc`), allowing `get_power_db()` to return `val + linear_to_db(sig, 3) - linear_to_db(ref_v, 3)`. `pocket_sar_power(a)` performs an identical 8-sample `read_sar_dout()` lookup (`sig = sig - 40`, adding `+8` dB offset when `a >= 8`) via `get_sar_sig_ref()`.

## TX/RX IQ, DC offset, and thermal tracking

Factory-free boot calibration in `cal.rs` converges TX/RX DC offsets, IQ gain/phase mismatch, capacitor banks, and power backoff using on-chip RF loopback and the SAR2 power detector.

| Stage | Entry point(s) | Hardware / target | Output stored in `phy_param` |
| --- | --- | --- | --- |
| TX DC offset | `txdc_cal_init`, `txdc_cal_v70` | 12-iteration binary search (`step` `124 -> 1`) on `0x6000_e04c` across 5 BB gains (`0, 128, 256, 32, 160`). | `pbus_dco_tbl[16]` (`0x124`) and BT `0x182`. |
| TX IQ mismatch | `txiq_cal_init`, `rfcal_txiq`, `txiq_cover` | 7-iteration power balance (`0x6000_607c`, `txtone_linear_pwr`) at `56` target power (`get_power_atten`). | `rx_cal_iq[0]` (`0x14c`) and `cal_val_162` (`0x162`). |
| TX cap bank | `tx_cap_init`, `rfcal_txcap` | 3-stage peak-SAR sweep (`107:0:1[3:0]`, `2[3:0]`, `2[7:4]`) on ch `1`, `6`, `11`. | `txcap_tbl[9]` (`0x158`). |
| TX power ctrl | `tx_pwctrl_init`, `tx_pwctrl_init_cal`, `rfcal_pwrctrl` | Closed-loop SAR2 feedback targeting `56` (`14` dBm ref) on ch `1`, `6`, `11`. | `tx_gain_tbl_16f` (`0x16f`) and BT `0x179`. |
| RX IQ mismatch | `set_rx_gain_cal_iq`, `rxiq_cover_mg_mp`, `get_rfcal_rxiq_data` | Internal RF loopback (`loopback_mode_en(1)`) + `iq_est_enable` (`0x6000_6148..0x6000_6154`). | `rx_cal_iq[2..6]` (`0x150`). |
| RX DC offset | `set_rx_gain_cal_dc`, `pbus_rx_dco_cal`, `pbus_rx_dco_cal_1step` | 3-stage coarse/fine DCO search across channels `2..=14` (`rxdc_est_min`, `rx_chan_dc_sort`). | `rf_gain_mem_210[32]` (`0x210`) and `i2c_data_ptr_290`. |

TX and RX IQ compensation pack signed gain and phase values into `0x6000_607c` via `txiq_set_reg()` (bits `[4:0]` phase clamped `±15`, bits `[10:5]` gain clamped `±31`) and `rxiq_set_reg()` (bits `[20:16]` phase halved and clamped `±15`, bits `[26:21]` gain clamped `±31`).

| `phy_param` field / byte offset | Populated by | Consumed by |
| --- | --- | --- |
| `pbus_dco_tbl[16]` (`0x124`) | `txdc_cal_init()` / `txdc_cal_v70()` | `openmac-sdr` `TxFrontendGuard` (`pbus_set_dco`) and `chip_v7_tx_init`. |
| `rx_cal_iq[0]` (`0x14c`) & `0x162` | `txiq_cover()` / `rfcal_txiq()` | `txiq_set_reg()` (`0x6000_607c`) on wakeups and restores. |
| `rx_cal_iq[2..6]` (`0x150`) | `rxiq_cover_mg_mp()` / `get_rfcal_rxiq_data()` | `rxiq_set_reg()` (`0x6000_607c`) across RX calibration. |
| `txcap_tbl[9]` (`0x158`) | `rfcal_txcap()` / `tx_cap_init()` | `set_txcap_reg()` on every channel change (`1..=14`). |
| `tx_gain_tbl_16f` (`0x16f`) | `rfcal_pwrctrl()` | Wi-Fi rate TX gain programming (`wifi_set_tx_gain`). |
| `rf_gain_mem_210[32]` (`0x210`) | `pbus_rx_dco_cal()` | `wr_rx_gain_mem()` inside `chip_v7_set_chan_misc()`. |
| `rfpll_val_200` (`0x200`) | `txpwr_offset()` | Caches `VDD33` voltage and calculated dB supply backoff. |
| `param_raw[0x2d7..0x2d8]` | `phy_2448m_spur_pwr()` | Stores measured `2443..2448` MHz harmonic spur power. |
| `param_raw[0x2dc..0x2df]` | `PHY_PARAM_DEFAULT` (`[0x30, 0x24, 0x17, 0x06]`) | Loaded by `bt_bb_gain_set()` (`read_phy_param_2dc()`) into `0x6001_1858` and `0x6001_185c`. |

### Background thermal, ULP, and VDD33 loops

During runtime operation, `phy_param_track_tot(en_wifi, en_ble_154)`, `ram_bt_track_pll_cap()` (`bt_track_pll_cap`), and `ram_tx_pwctrl_background(a, b)` acquire `enter_critical_phy()`, check `tsens_xpd_flag == 0 && phy_wakeup_flag == 0`, call `tsens_temp_read()`, and coordinate three compensation loops:

1. **Thermal TX power tracking (`ram_wifi_track_tx_power`, `ram_bt_track_tx_power`)**: Delegates to `rom().txpwr_cal_track` (`ram_txpwr_cal_track`). When temperature shifts by `>= 2` C (or `>= 4` C when `|cur_temp - init_temp| >= 8`), `ram_temp_to_power(sat_temp, init_temp)` computes a backoff delta (`diff / 5` above init, `diff / 4` below) and updates Wi-Fi or BT TX gain tables.
2. **RFPLL capacitor & ULP tracking (`rfpll_cap_track`, `ulp_code_track`, `ulp_ext_code_set`)**: When `abs_temp(cur_temp - prev_temp) > 9` and `track_2a4 == 0`, sets `track_2a4 = 1`, disables hardware frequency switching (`phy_dis_hw_set_freq`, `wait_hw_freq_busy`), executes `rfpll_cap_correct()`, and refreshes `ulp_code_cur` (`ulp_code_ref + clamp(diff >> 3 or diff / 6, -15, 15)`) in `i2c(97, 0, 6)` (`ulp_ext_code_set`). When `a != 0`, `ulp_ext_code_set` snapshots `i2c(97, 0, 4)` into `ulp_code_ref`, writes it to `97:0:6`, and sets enable bit `97:0:5[6]`.
3. **Supply & spur compensation (`txpwr_offset`, `spur_coef_cfg_new`, `phy_2448m_spur_pwr`)**: When `vdd <= 3299` mV, `txpwr_offset()` evaluates `(linear_to_db(vdd, 3) - linear_to_db(3300, 3)) * 2` rounded by `(+2) >> 2` and packs `(vdd << 16) | (offset << 8)` into `rfpll_val_200` (`phy_status_bits |= 0x0040_0000`). `spur_coef_cfg_new()` configures USB/crystal spur cancellation (`0x6001_d014`, `0x6001_d018`, `0x6001_cc48`), and `phy_2448m_spur_pwr()` logs the `2443..2448` MHz harmonic spur in `param_raw[0x2d7..0x2d8]`.

| Tracking API (`rfpll_freq.rs`) | Condition / Guard | Hardware effect |
| --- | --- | --- |
| `phy_param_track_tot(en_wifi, en_ble_154)` | Skips when `tsens_xpd_flag != 0` or `phy_wakeup_flag != 0`. | Dispatches `rfpll_cap_track`, `bt_track_tx_power`, `wifi_track_tx_power`, and `tsens_temp_read` in one critical section. |
| `ram_bt_track_pll_cap()` / `bt_track_pll_cap()` | Checks `track_flag_9c` and `bt_power_track_en`. | Tracks RFPLL capacitor and Bluetooth TX power without touching Wi-Fi tables. |
| `ram_tx_pwctrl_background(a, b)` | Checks `tsens_xpd_flag == 0 && phy_wakeup_flag == 0`. | Refreshes temperature, updates Wi-Fi TX power, and runs `rfpll_cap_track` when enabled. |
| `rom_wifi_track_pll_cap()` | ROM patch stub (`no_mangle`). | Preserves compatibility with legacy ROM tracking dispatchers (`no-op` under `phy_param_track_tot`). |

## Pure-Rust BT baseband (`btbb.rs`)

`rust/openmac-phy/src/btbb.rs` replaces `libbtbb.a` (`bt_bb_v2.o` and `btbb_init.c`) on ESP32-S3, configuring the Bluetooth baseband modem (`0x6001_1000..0x6001_18b0`, `0x6001_c000..0x6001_c1a4`) and Wi-Fi/[[term:BLE]] coexistence arbitration (`0x6003_5084..0x6003_5100`).

### Reference counting and `bt_bb_v2_init_cmplx` sequence

`esp_btbb_enable()` and `esp_btbb_disable()` check `CONFIG_BT_ENABLED || CONFIG_IEEE802154_ENABLED || CONFIG_OPENMAC_BLE_ENABLE`, acquire `BTBB_LOCK` (`Spinlock`), and reference-count `BTBB_REF` (`AtomicU8`). On the `0 -> 1` transition, `esp_btbb_enable()` executes `bt_bb_v2_init_cmplx(1)`:

1. Disables hardware frequency switching temporarily via `set_bits32(0x6000_e0c4, 0x0200_0000)`.
2. Configures the TX modulator (`bt_bb_v2_tx_set(0)`): programs `0x6001_1018` (`0x2000_2801` fields), `0x6001_1008[22:17] = mode`, and `0x6001_100c[11:8] = 1`.
3. Configures the RX modem (`bt_bb_v2_rx_set(4)`): enables peripheral clocks in `0x6002_6010` (`0x000f_000b`), sets RX mode `0x6001_1008[28:23] = 4`, invokes `bt_bb_corr_set()`, `bt_bb_dpo_set()`, `bt_bb_restart_set()`, `bt_bb_target_set()`, `bt_bb_detect_set()`, `bt_bb_gain_set()`, `bt_bb_v2_rx_rssi_thresh(-100, -110)`, and `bt_bb_v2_recorrect()`, and clears `0x6003_3c18[31]` plus `0x6001_1888[29,18]`.
4. Enables digital filtering (`bt_bb_filter_sel()` setting `0x6001_104c |= 16`), writes `0x6000_60fc[15:8] = 0xc8`, clears `0x6000_e0c4[25]` to re-enable hardware channel switching, and logs `"btbb version: openmac-rust-v2\n"` via `bt_bb_v2_version()`.

### Modem configuration stages and gain-table linkage

| `btbb.rs` subroutine | Target register block(s) | Function in BT/BLE RX chain |
| --- | --- | --- |
| `bt_bb_corr_set()` | `0x6001_1064`, `0x6001_1068` | Programs access-address correlator windows and preamble match thresholds. |
| `bt_bb_dpo_set()` | `0x6001_1020`, `1024`, `1028`, `1038` | Configures demodulator phase-offset tracking and symbol timing loops. |
| `bt_bb_restart_set()` | `0x6001_c058/84/90`, `0x6001_1888/a4/ac`, `0x6001_c1a0` | Sets AGC unlock/restart thresholds upon RSSI drop or packet error. |
| `bt_bb_target_set()` | `0x6001_c080/d0`, `0x6001_c144/a4`, `0x6001_1840/94/98/9c` | Sets target ADC amplitude `0x01d4` and power-control backoff bounds. |
| `bt_bb_detect_set()` | `0x6001_c07c/80`, `0x6001_c1a0`, `0x6001_18a0/a8/ac` | Arms preamble packet-detect windows across GFSK/BLE rates. |
| `bt_bb_gain_set()` | `0x6001_c094/a4/d0`, `0x6001_104c`, `0x6001_1844..5c` | Calls `bt_agc_gain_max` from `0x6001_c0a4[21:15]` and copies `phy_param.raw[0x2dc..0x2e0]` (`read_phy_param_2dc()`) into `0x6001_1858` and `0x6001_185c`. |
| `bt_bb_v2_recorrect()` | `0x6001_c080/84`, `0x6001_1840/68/b0` | Tunes DC/IQ re-correction settling timers and saturation clamps. |

### Public BTBB, CCA, sensitivity, and PTI C-ABI exports

| Exported C-ABI symbol | Arguments & Target registers | Behaviour |
| --- | --- | --- |
| `coex_pti_v2()` | Placed in `.iram1.openmac`; writes `0x6001_c080`, `0x6003_1048/1150/1530`, `0x6003_5084/98/9c`. | Enables hardware Wi-Fi/BLE [[term:PTI]] arbitration windows (`0x0c00_3c01` base config + `100` slot timer). |
| `bt_bb_tx_cca_set(en, thr, cca_mode_en, cca_a..cca_g)` | Writes `0x6001_10b8` (`bit 31` enable, `[8:1]` threshold, `bit 0` latch) and `0x6001_10bc` (`[30]` mode, `[29:26]` `cca_a`, `[25:22]` `cca_b`, `[21]` `cca_c_en`, `[20:13]` `cca_d`, `[12]` `cca_e_en`, `[11:8]` `cca_f`, `[7:4]` `cca_g`, `bit 31` latch). | Configures Bluetooth TX Clear Channel Assessment energy thresholds and backoff timers. |
| `bt_bb_v2_rx_rssi_thresh(rssi_a: i8, rssi_b: i8)` | Programs `0x6001_c07c[23:16]`, `0x6001_18a0[23:16]` (`rssi_a`) and `0x6001_c1a0`, `0x6001_18ac` (`rssi_b`). | Sets hardware RSSI squelch thresholds (`-100`, `-110` dBm default). |
| `bt_bb_set_rx_sense(en, mode, val)` | Updates `rssi_a` when `mode < 2` or `rssi_b` when `mode < 4`; resets `-100 / -110` if `en == 0`. | Dynamic RX sensitivity gate used by link-layer diagnostics. |
| `ieee802154_set_rx_sense(en, val)` | Forwards directly to `bt_bb_set_rx_sense(en, 4, val)`. | Resets RSSI thresholds on IEEE 802.15.4 sensitivity callbacks. |
| `bt_bb_set_max_gain(en, max_gain)` | Calls `bt_agc_gain_max(max_gain)` or restores `0x6001_c0a4[21:15]` when `en == 0`. | Caps BT AGC gain (`0x7f` mask across `0x6001_1850` three 7-bit fields). |
| `bt_set_chn(ch)` | Sets `0x6000_e0c4[25]` and calls `set_chan_freq_sw_start(ch, 0, 0)`. | Tunes hardware frequency memory to BLE channel `ch`. |
| `force_coex_timer0_wifi_v2()` / `_pti_v2(pti)` | Sets `0x6003_50a8` (`0x9000_0000` force + `[27:24]` `pti`). | Forces Wi-Fi timer 0 hardware coexistence priority. |
| `force_coex_timer1_bt_v2()` / `_pti_v2(pti)` | Sets `0x6003_50b0` (`0xd000_0000` force + `[27:24]` `pti`). | Forces BT timer 1 hardware coexistence priority. |
| `force_coex_timer11_bt_v2()` / `_pti_v2(pti)` | Sets `0x6003_5100` (`0xd000_0000` force + `[27:24]` `pti`). | Forces BT timer 11 hardware coexistence priority. |
| `esp_btbb_enable()` / `esp_btbb_disable()` | Guards `BTBB_REF` under `BTBB_LOCK`. | Reference-counts BTBB bring-up when `CONFIG_BT_ENABLED \|\| CONFIG_IEEE802154_ENABLED \|\| CONFIG_OPENMAC_BLE_ENABLE`. |

### Pure-Rust vs `libbtbb.a` replacement contract

All symbols above carry `#[no_mangle] pub unsafe extern "C"` ABI linkage inside `rust/openmac-phy/src/btbb.rs` (`libopenmac_phy.a`), replacing Espressif's closed `libbtbb.a` archive cleanly during firmware linking while preserving coexistence arbitration parity for Wi-Fi and [[term:BLE]].

When `CONFIG_BT_ENABLED`, `CONFIG_IEEE802154_ENABLED`, and `CONFIG_OPENMAC_BLE_ENABLE` are all disabled in `sdkconfig`, both `esp_btbb_enable()` and `esp_btbb_disable()` exit immediately without claiming `BTBB_LOCK` or altering modem clocks.

:::see-also
- [[phy-hal/esp32s3-phy-and-rom|ESP32-S3 PHY and mask ROM]]
- [[sdr/lo-fastlock-and-ctdo|SDR LO, FastLock, and CTDO]]
- [[ble/rwble-registers-and-em|RW-BLE registers and Exchange Memory]]
- [[wifi/coex-pti-and-crypto|Coexistence PTI and crypto]]
:::
