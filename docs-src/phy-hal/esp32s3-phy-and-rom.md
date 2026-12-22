---
title: ESP32-S3 PHY and mask ROM
summary: ESP32-S3 165-slot PhyRomFuncs table, 30 RAM overrides, 0x2e4-byte phy_param layout, V0/V1 TX power tables, and ISR-safe RX gain control.
section: phy-hal
order: 20
icon: memory
audience: developers
status: stable
---

On ESP32-S3, `openmac-phy` binds to the silicon mask ROM function table returned by `phy_get_romfuncs()` at `0x40005c58`, patches 30 mutable slots in `g_phyFuns_instance` (`0x3fcef3d8`) with pure-Rust RAM routines, and binds a `0x2e4`-byte `phy_param` DRAM state block.

## Mask ROM function table and RAM overrides

`rust/openmac-phy/src/esp32s3/rom.rs` defines `PhyRomFuncs` as a `#[repr(C)]` table of 165 `Option<unsafe extern "C" fn(...)>` pointers spanning `0x294` bytes (`0x000..0x290`) on 32-bit Xtensa. Compile-time assertions in `rom.rs` verify `size_of::<PhyRomFuncs>() == 165 * size_of::<usize>()` (`0x294` bytes) and lock 30 critical slot byte offsets against `phy_s3_rom.h`.

During boot, `phy_get_romfunc_addr()` in `rust/openmac-phy/src/esp32s3/init.rs` calls `call_phy_get_romfuncs()`, stores the table pointer in `g_phyFuns` (`.dram1.openmac`), patches 30 slots in place, and binds `phy_param` via `call_rom_phy_param_addr(&mut phy_param)`.

| Offset | `PhyRomFuncs` slot | Rust replacement symbol | Source module |
| --- | --- | --- | --- |
| `0x008` | `disable_wifi_agc` | `ram_disable_wifi_agc` | `esp32s3::reg_i2c` |
| `0x00c` | `enable_wifi_agc` | `ram_enable_wifi_agc` | `esp32s3::reg_i2c` |
| `0x054` | `spur_coef_cfg` | `spur_coef_cfg_new` | `esp32s3::cal` |
| `0x080` | `set_noise_floor` | `ram_set_noise_floor` | `esp32s3::reg_i2c` |
| `0x0c8` | `set_pbus_reg` | `ram_set_pbus_reg` | `esp32s3::reg_i2c` |
| `0x0f0` | `iq_est_enable` | `ram_iq_est_enable` | `esp32s3::cal` |
| `0x0fc` | `set_chan_cal_interp` | `ram_set_chan_cal_interp` | `esp32s3::reg_i2c` |
| `0x100` | `set_txcap_reg` | `ram_set_txcap_reg` | `esp32s3::reg_i2c` |
| `0x128` | `read_sar2_code` | `ram_read_sar2_code` | `esp32s3::cal` |
| `0x144` | `temp_to_power` | `ram_temp_to_power` | `esp32s3::cal` |
| `0x15c` | `get_i2c_hostid` | `ram_get_i2c_hostid` | `esp32s3::reg_i2c` |
| `0x16c` | `chip_i2c_readReg` | `ram_chip_i2c_readReg` | `esp32s3::reg_i2c` |
| `0x18c` | `chip_i2c_writeReg` | `ram_chip_i2c_writeReg` | `esp32s3::reg_i2c` |
| `0x1e4` | `tsens_code_read` | `ram_tsens_code_read` | `esp32s3::cal` |
| `0x200` | `phy_en_hw_set_freq` | `ram_phy_en_hw_set_freq` | `esp32s3::rfpll_freq` |
| `0x204` | `phy_dis_hw_set_freq` | `ram_phy_dis_hw_set_freq` | `esp32s3::rfpll_freq` |
| `0x208` | `pll_vol_cal` | `ram_pll_vol_cal` | `esp32s3::rfpll_freq` |
| `0x20c` | `wrtie_pll_cap` | `ram_write_pll_cap` | `esp32s3::rfpll_freq` |
| `0x218` | `bt_get_tx_gain` | `ram_bt_get_tx_gain` | `esp32s3::cal` |
| `0x224` | `wifi_tx_dig_gain` | `ram_wifi_tx_dig_gain` | `esp32s3::cal` |
| `0x228` | `wifi_get_tx_gain` | `ram_wifi_get_tx_gain` | `esp32s3::cal` |
| `0x22c` | `fe_i2c_reg_renew` | `ram_fe_i2c_reg_renew` | `esp32s3::reg_i2c` |
| `0x234` | `i2c_master_reset` | `ram_i2c_master_reset` | `esp32s3::reg_i2c` |
| `0x254` | `phy_i2c_init1` | `ram_phy_i2c_init1` | `esp32s3::reg_i2c` |
| `0x258` | `tsens_temp_read` | `ram_tsens_temp_read` | `esp32s3::cal` |
| `0x264` | `wifi_set_tx_gain` | `ram_wifi_set_tx_gain` | `esp32s3::cal` |
| `0x268` | `txpwr_cal_track` | `ram_txpwr_cal_track` | `esp32s3::rfpll_freq` |
| `0x270` | `bt_set_tx_gain` | `ram_bt_set_tx_gain` | `esp32s3::cal` |
| `0x288` | `bt_track_tx_power` | `ram_bt_track_tx_power` | `esp32s3::rfpll_freq` |
| `0x28c` | `wifi_track_tx_power` | `ram_wifi_track_tx_power` | `esp32s3::rfpll_freq` |

### Retained silicon mask ROM slots

The remaining 135 slots keep their silicon ROM routines or are shadowed by C-ABI functions linked from `openmac-phy`. Below are the functional groups across `0x000..0x290`:

| Byte span | Functional group | Key ROM slots called by `openmac-phy` |
| --- | --- | --- |
| `0x000..0x024` | AGC, CCA & loopback | `disable_agc`, `enable_agc`, `phy_disable_cca`, `phy_enable_cca`, `set_loopback_gain`, `set_cal_rxdc`, `loopback_mode_en` |
| `0x028..0x06c` | Saturation, gain mem & BW | `get_data_sat`, `write_gain_mem`, `bt_index_to_bb`, `bt_bb_to_index`, `rx_gain_force`, `set_txclk_en`, `set_rxclk_en`, `spur_cal`, `mhz2ieee`, `bb_bss_cbw40` |
| `0x070..0x098` | Noise floor, WDT & helpers | `noise_floor_auto_set`, `phy_get_noisefloor`, `check_noise_floor`, `read_hw_noisefloor`, `bb_wdt_*`, `phy_byte_to_word` |
| `0x09c..0x0dc` | Init, PBUS & RF | `tx_paon_set`, `i2cmst_reg_init`, `iq_corr_enable`, `fe_reg_init`, `agc_reg_init`, `bb_reg_init`, `mac_enable_bb`, `bb_wdg_cfg`, `fe_txrx_reset`, `write_chan_freq`, `phy_xpd_rf`, `txbbgain_to_index`, `index_to_txbbgain` |
| `0x0e0..0x150` | SAR, IQ est & power | `en_pwdet`, `abs_temp`, `iq_est_disable`, `dc_iq_est`, `linear_to_db`, `write_txrate_power_offset`, `pkdet_vol_start`, `read_sar_dout`, `get_sar2_vol`, `tx_pwctrl_bg_init` |
| `0x154..0x198` | Analogue I2C bus | `get_i2c_read_mask`, `get_i2c_mst0_mask`, `enter_critical_phy`, `exit_critical_phy`, `chip_i2c_readReg_org`, `i2c_paral_write_num`, `i2c_readReg`, `i2c_writeReg`, `i2c_readReg_Mask`, `i2c_writeReg_Mask` |
| `0x19c..0x1f4` | PBUS control & TSENS | `pbus_force_test`, `pbus_rd`, `pbus_debugmode`, `pbus_workmode`, `pbus_set_rxgain`, `pbus_xpd_rx_off`, `pbus_xpd_rx_on`, `pbus_xpd_tx_off`, `pbus_xpd_tx_on`, `pbus_set_dco`, `chan_to_freq`, `open_i2c_xpd`, `code_to_temp` |
| `0x1f8..0x290` | PLL, TX/RX & backup | `bt_tx_dig_gain`, `phy_bbpll_cal`, `phy_param_addr`, `phy_reg_init`, `set_chan_reg`, `phy_wakeup_init`, `tx_pwctrl_background`, `phy_close_rf`, `phy_ant_init`, `phy_dig_reg_backup` |

Notice the field name spelling `wrtie_pll_cap` at offset `0x20c`: it preserves the exact identifier from Espressif's `phy_s3_rom.h` struct definition.

:::note Host-side unit test mock
On non-`xtensa` targets, `esp32s3::rom::host_mock` provides `set_romfuncs()`, `get_bound_phy_param()`, `set_chip_ver_pkg()`, `set_efuse_mac()`, and `get_tsens_power()` / `get_pwdet_power()` flags so `phy_get_romfunc_addr()` and calibration serialisation run in host `cargo test` suites.
:::

## The `phy_param` DRAM state block

`phy_param` is a `0x2e4`-byte (`740`-byte) `#[repr(C)]` union (`PhyParam`) placed in `.dram1.openmac` alongside `chip7_phy_init_ctrl: [u8; 42]`. `PHY_PARAM_DEFAULT` pre-populates offsets `0x68..0xf4` with initial power-table defaults and writes `0x06172430` (`[0x30, 0x24, 0x17, 0x06]`) to `0x2dc..0x2df` (`rx_gain_2dc`).

| Offset | Field | Size | Role |
| --- | --- | --- | --- |
| `0x00e` | `txcal_pbus_param` | `18` B | Active 18-step TX PA PBUS gain-index table (`V0` or `V1`). |
| `0x020` | `txcal_pbus_gain` | `36` B | Active 18-step TX baseband gain code table (`u16` per step). |
| `0x044` | `tx_gain_param` | `36` B | Relative step powers in quarter-dB centred around `txcal_pbus_idx`. |
| `0x068` | `tx_gain_lvl_tbl` | `14` B | BT/BLE PBUS gain level table (`0x7f, 0x6f, ..., 0x00`). |
| `0x076` | `tx_gain_db_tbl` | `28` B | BT/BLE relative power table in quarter-dB (`i16`). |
| `0x092..0x097` | `tsens_init_temp`, `tsens_track_val0/1` | `6` B | Initial and tracked TSENS temperature readings. |
| `0x098..0x09d` | `most_tpw`, `tx_gain_flag_99/9a`, `track_flag_9b/9c`, `bt_power_track_en` | `6` B | Max TX power cap, backoff, tracking verbose flag, PLL cap track, and BT power track. |
| `0x09f..0x0a0` | `ulp_code_ref`, `ulp_code_cur` | `2` B | Reference and active ULP temperature-compensated frequency codes. |
| `0x0aa..0x0ad` | `tsens_dac_idx`, `rx_cal_flag_ab`, `rx_cal_val_ac` | `4` B | Active TSENS DAC range index (`0..=5`) and RX noise-check state. |
| `0x0ae..0x0bc` | `temp_thresh[4]`, `chan_reg_b6/b9/bc` | `15` B | Thermal clamp thresholds and `set_rx_comp` channel registers. |
| `0x0bd` | `i2c_data` | `20` B | Snapshot of analogue I2C registers (`10` MST0 + `10` MST1 bytes). |
| `0x0d1..0x0d2` | `bbpll_reg9`, `bbpll_reg10` | `2` B | Cached BBPLL block `102` registers `9` and `10` restored on wakeup. |
| `0x0d4` | `agc_sat_gain` | `4` B | Packed AGC saturation threshold written to `0x6001_c064` and `0x6001_c114`. |
| `0x0d8` | `tx_cal_state_d8` | `1` B | Baseline TX power attenuation state (`80` after `tx_pwctrl_init`). |
| `0x0da..0x0df` | `pwdet_ref_da/dc`, `bias_ref_code` | `6` B | Power-detector SAR reference readings and bias calibration code. |
| `0x0e0..0x0e4` | `rfpll_param_e0`, `hw_freq_cap`, `chan14_mic_pwr` | `5` B | RFPLL channel offset, hardware cap word, and Japan CH14 MIC power cap. |
| `0x0e5..0x0eb` | `cal_flag_e5`, `chan14_mic_dis`, `feature_val_e8` | `6` B | First-cal completion flag (`1`), CH14 MIC disable, and feature word. |
| `0x0ed..0x0f1` | `rc_cal_ed/ee`, `phy_11p_en/bw5m`, `rx_gain_f1` | `5` B | Analogue filter delays, IEEE 802.11p flags, and top RX gain byte. |
| `0x0f2..0x101` | `init_param_f2`, `xtal_freq`, `tx_pwr_limit` | `16` B | `xtal_freq` (`0`=40M, `1`=26M, `2`=32M) and 14 per-rate TX power ceilings. |
| `0x104..0x11f` | `feature_104/105`, `spur_param_*`, `rfpll_flag_*` | `10` B | FCC enable, spur coefficients, and RFPLL offset flags from `init_data`. |
| `0x120` | `phy_status_bits` | `4` B | Bitmask recording which calibration stages have completed. |
| `0x124` | `pbus_dco_tbl` | `32` B | `16` TX DC offset words (`4` words per BB gain index `0..3` + stage 2). |
| `0x14c` | `rx_cal_iq` | `12` B | TX IQ word (`[0..1]`) and RX IQ imbalance words (`[2..5]`). |
| `0x158` | `txcap_tbl` | `9` B | TX capacitor bank calibration across channels `1`, `6`, and `11` (`3` bytes each). |
| `0x162..0x165` | `cal_val_162`, `noisefloor_164` | `4` B | Secondary TX IQ word and calibrated noise floor (`-384` qdB default). |
| `0x16f..0x18f` | `tx_gain_tbl_16f`, `tx_cal_17e[9]` | `33` B | Power-control attenuation offsets (`0x16f..0x17d`) and BT cal words. |
| `0x1aa..0x1c7` | `bt_tx_dig_gain`, `wifi_tx_dig_gain` | `30` B | Digital TX gain offsets for BT (`16` B) and Wi-Fi (`14` B). |
| `0x1f2..0x1f9` | `cur_chan`, `cur_bw`, `rx_gain_1f5/1f6`, `rx_cal_1f8` | `7` B | Current channel (`1..=14`), HT20/HT40 mode, max RX gains, and NF tracker. |
| `0x200..0x20d` | `rfpll_val_200`, `tsens_*`, `txcal_pbus_idx`, `chip_ver_20d` | `14` B | `VDD33` offset, TSENS snapshots, TX ref index, and silicon rev (`0`/`1`). |
| `0x210..0x29f` | `rf_gain_mem_210[32]`, `i2c_data_ptr_290[4]` | `144` B | RX gain DC/channel calibration staging memory. |
| `0x2a0..0x2ab` | `bbpll_reg5_val`, flags, `hw_freq_val_2aa` | `12` B | BBPLL reg 5 shadow, `tsens_xpd_flag`, `phy_wakeup_flag`, `enable_usb`, `combo_module`. |
| `0x2ac..0x2c3` | `pbus_reg[6]` | `24` B | Saved values of hardware PBUS sequence descriptors `0x6000_60e0..0x6000_60f4`. |
| `0x2c4..0x2d6` | `tsens_val_2c4/2c6`, `tx_gain_2c8[5]`, `txcap_override*` | `19` B | Reference TSENS temps, TX gain ref overrides, and `txcap` overrides. |
| `0x2dc..0x2e1` | `rx_gain_2dc`, `rx_cal_2e0` | `6` B | Packed RX saturation gain thresholds (`0x0617_2430`) and IQ sat count. |

### `phy_status_bits` state flags

Calibration routines test and set individual bits in `phy_status_bits` (`offset 0x120`) so partial recovery (`PHY_RF_CAL_PARTIAL`) skips redundant stages while full calibration re-runs everything.

| Bit mask | Set by | Meaning |
| --- | --- | --- |
| `0x0000_0010` | `write_freq_mem_all` | Hardware 85-slot frequency memory loaded from external data. |
| `0x0000_0020` | `get_rf_freq_init`, `phy_wakeup_init` | Hardware 85-slot `2400..=2484` MHz frequency table populated. |
| `0x0000_0200` | `set_rx_gain_table` | RX gain table (`rx_mem1`, `rx_mem2`) written to gain memory. |
| `0x0000_0400` | `set_rx_gain_param` | RX IQ calibration (`set_rx_gain_cal_iq`) completed. |
| `0x0000_0800` | `bt_txiq_cal` | Bluetooth TX IQ imbalance calibration completed. |
| `0x0000_1000` | `bt_txdc_cal` | Bluetooth TX DC offset calibration completed. |
| `0x0000_4000` | `txiq_cal_init` | Wi-Fi TX IQ imbalance calibration completed. |
| `0x0000_8000` | `bt_tx_pwctrl_init` | Bluetooth TX power-control calibration completed. |
| `0x0001_0000` | `bb_init` | `set_pbus_mem()` loaded PBUS sequences into `0x6000_60c8..0x6000_60f4`. |
| `0x0004_0000` | `tx_cap_init` | 3-band TX capacitor bank calibration (`txcap_tbl`) completed. |
| `0x0008_0000` | `bb_init` | `txdc_cal_init()` completed for `pbus_dco_tbl`. |
| `0x0010_0000` | `tx_pwctrl_init` | Wi-Fi TX power-control calibration completed. |
| `0x0040_0000` | `txpwr_offset` | Supply voltage (`phy_get_vdd33`) TX power offset computed. |
| `0x0080_0000` | `rc_cal` | Analogue RC filter calibration (`0x166..0x16e`) completed. |
| `0x0100_0000` | `pwdet_code_cal` | SAR2 power-detector reference calibration (`pwdet_ref_da/dc`) completed. |
| `0x0200_0000` | `phy_analog_delay_cal` | Baseband analogue delay calibration (`rc_cal_ed/ee`) completed. |

When `register_chipv7_phy()` enters `PHY_RF_CAL_PARTIAL` (`mode == 1`), it calls `rf_cal_data_recovery(cal_bytes)` and masks `phy_status_bits &= 0xfffe_fddf`, clearing bits `5` (`0x20`), `9` (`0x200`), and `16` (`0x1_0000`) so `get_rf_freq_init()`, `set_rx_gain_table()`, and `set_pbus_mem()` re-apply cleanly.

## Boot, sleep, and calibration verification

`register_chipv7_phy(init_data, cal_data, cal_mode)` drives the complete ESP32-S3 PHY bring-up sequence:

1. Calls `get_chip_version()`, `pwr_limit_force()`, and `phy_get_romfunc_addr()` to load the silicon revision, power caps, and 30 RAM ROM overrides.
2. Disables hardware frequency switching (`phy_dis_hw_set_freq`) and resets the analogue I2C masters (`i2c_master_reset`).
3. Parses `init_data` via `register_chipv7_phy_init_param()`, clamping the 14 per-rate TX limits against `S_PWR_LIMIT_DEFAULT` (`[82, 82, 80, 76, 76, 72, 76, 72, 72, 70, 74, 70, 70, 68]`) or `S_PWR_LIMIT_VER1` (`[80, 80, 76, 74, 74, 70, 74, 70, 70, 68, 72, 68, 68, 66]`) when `chip_ver_20d == 1`.
4. Verifies `cal_data` via `phy_rfcal_data_check(1, cal_bytes, 0x2c7)`. That function writes the version (`phy_get_rf_cal_version() = 0x2c7`) into word `0`, sums `0x2f0` bytes (`0x000..0x2ec`) as little-endian 32-bit words, and compares `sum ^ 0xffff_ffff` against the checksum stored at offset `0x2f0`.
5. Executes `rf_init()` (bias, BBPLL, I2C masters, TSENS init, PBUS default DCO `[256, 256, 256, 256]`, `rc_cal`, `phy_i2c_init2`, and `set_chan_freq_hw_init(2, 4)`).
6. Executes `bb_init()` (`set_pbus_mem`, `tx_gain_set`, `txdc_cal_init`, `pwdet_code_cal`, `tx_cap_init`, `freq_i2c_data_write`, `txpwr_offset`, `tx_pwctrl_init`, `txiq_cal_init`, `bt_tx_gain_init`, `phy_rx_table_init`, `set_rx_gain_table`, `rx_11b_opt(1)`, `chip_v7_set_chan(11, 0)`).
7. Backs up `phy_param` into `cal_bytes` via `rf_cal_data_backup()` (`phy_rfcal_data_sub(cal_bytes, 1)` starting at offset `12`) and signs offset `0x2f0` via `phy_rfcal_data_check(0, ...)`.

### `phy_rfcal_data_check_value` calibration diffing

When `check_fail == 0` and `mode != 1`, `register_chipv7_phy()` snapshots `93` bytes into a `96`-byte `cal_check_buf` before running `rf_init()`/`bb_init()`, then re-compares every field afterward (`check_en = 1`):

| `cal_check_buf` offset | Size | Source in `phy_param` | Comparison check |
| --- | --- | --- | --- |
| `0..40` | `40` B | `raw[0x124..0x14c]` (`20` x `u16` TX DCO words) | First `2` words of each `8`-byte block differ by `< 5`. |
| `40..64` | `24` B | `raw[0x182..0x19a]` (`12` x `u16` BT DCO words) | First `2` words of each `8`-byte block differ by `< 5`. |
| `64..76` | `12` B | `rx_cal_iq[0..6]` (`6` x `u16`) | Unpacked `(I, Q)` via `get_iq_value` differ by `< 5`. |
| `76..78` | `2` B | `tx_cal_17e[1]` (`u16`) | Unpacked `(I, Q)` (`kind = 0`) differ by `< 5`. |
| `78..84` | `6` B | `raw[0x172..0x174]` and `raw[0x176..0x178]` | Signed `i8` differences `< 5`. |
| `84..93` | `9` B | `txcap_tbl[0..9]` | Byte differences `< 5`. |

Any field drifting by `>= 5` counts increments `mismatch_cnt` and forces `check_fail = 1`, which triggers `esp_phy_store_cal_data_to_nvs()` to save the updated calibration record. `phy_get_rfdata_num()` returns `0x2f4` (`756` bytes: `0x2f0` data + `4`-byte checksum).

### Wakeup and RF shutdown

On modem wakeup, `phy_wakeup_init()` calls `ram_phy_wakeup_init()` in `.iram1.openmac` and refreshes `get_rf_freq_init()` if bit `5` of `phy_status_bits` is clear. `ram_phy_wakeup_init()` restores `bias_reg_set(1)`, powers on TSENS, writes `bbpll_reg9`/`bbpll_reg10` to block `102`, restores PBUS/FE/gain/I2C registers, writes `cur_chan`, enables AGC, re-arms hardware frequency switching, and clears `phy_wakeup_flag`.

On sleep or disable, `phy_close_rf()` runs `ram_phy_close_rf()`, which reads temperature if `tsens_xpd_flag == 0`, executes `rom_phy_xpd_rf()` (forcing PBUS power-down test vectors and writing `0x5555` to `0x6000_61c0`), sets `bias_reg_set(0)`, writes `6` to `i2c(103, 0, 2)`, puts BBPLL into calibration-off mode (`phy_bbpll_cal(1)`), disables hardware frequency switching, and sets `phy_wakeup_flag = 1`.

## Chip revision and TX power tables

ESP32-S3 silicon revisions `V0` and `V1` use distinct PA PBUS gain indices and relative quarter-dB step tables inside `rust/openmac-phy/src/esp32s3/cal.rs`. `phy_s3_get_chip_ver()` returns `param_fields().chip_ver_20d` (`0` for V0, `1` for V1).

`tx_gain_set()` populates `phy_param` (`txcal_pbus_param`, `txcal_pbus_gain`, `tx_gain_param`) from the strongest-first silicon tables and normalises `tx_gain_param` around reference index `8` (V0) or `6` (V1). For external callers such as `openmac-sdr`'s `tx-lab` engine, `phy_s3_tx_power_step_params(step)` inverts the index (`17 - clamped`) to return weakest-first `(pbus_param, bb_gain)` pairs matching `TX_POWER_LADDER` and `TX_POWER_LADDER_V1`.

| Weakest step | V0 PBUS param | V0 BB gain | V0 qdB | V1 PBUS param | V1 BB gain | V1 qdB |
| --- | --- | --- | --- | --- | --- | --- |
| `0` | `0x00` | `0` | `-148` | `0x02` | `0` | `-112` |
| `4` | `0x31` | `0` | `-78` | `0x32` | `0` | `-64` |
| `7` | `0x52` | `0` | `-30` | `0x36` | `0` | `-40` |
| `10` | `0x77` | `0` | `0` | `0x4b` | `0` | `-10` |
| `13` | `0x7f` | `0` | `16` | `0x6f` | `0` | `12` |
| `14` | `0x7f` | `0x080` (`128`) | `24` | `0x7f` | `0` | `16` |
| `15` | `0x7f` | `0x100` (`256`) | `32` | `0x7f` | `0x080` (`128`) | `24` |
| `16` | `0x7f` | `0x020` (`32`) | `40` | `0x7f` | `0x100` (`256`) | `32` |
| `17` | `0x7f` | `0x0a0` (`160`) | `48` | `0x7f` | `0x020` (`32`) | `40` |

### `rom_set_tx_gain_mem` DCO and TXIQ pointer handling

In `cal.rs`, `rom_set_tx_gain_mem(mode, count, c, d, dco_tbl, txiq_word)` programs the hardware TX gain memory via `write_gain_mem` starting at base `((read32(0x6000_6000) >> 18) & 0xff) + (if mode != 0 { 16 } else { 0 })`. Each entry packs `txiq_word[0]` into bits `[31:21]` of `mem_hi`, packs four 9-bit DCO words (`dco_tbl[idx * 4 .. idx * 4 + 4]`) across `mem_hi` and `mem_lo`, and encodes the PBUS index (`c[i]`) and baseband gain (`d[i]`) into `mem_lo`.

`ram_wifi_set_tx_gain()` invokes `set_tx_gain_mem` with `dco_tbl = phy_param.raw[0x124]` (`pbus_dco_tbl`) and `txiq_word = phy_param.raw[0x14c]` (`rx_cal_iq[0]`), while `ram_bt_set_tx_gain()` passes `dco_tbl = phy_param.raw[0x182]` and `txiq_word = phy_param.raw[0x180]` (`mode = 1`, `count = 16`). Passing `txiq_word` and `dco_tbl` in the right parameter positions avoids zeroing TX IQ pre-distortion or writing corrupted DCO words into hardware gain memory.

## Baseband RX gain and gain-memory tables

`rust/openmac-phy/src/esp32s3/rx_gain.rs` manages baseband RX [[term:AGC]] locking and FFT scaling for `openmac-csi` and `openmac-sdr`. Every ISR-reachable symbol lives in `.iram1.openmac` and backs its state in `.dram1.openmac` (`S_RX_GAIN_FORCED`, `S_RX_GAIN_INDEX`, `S_FFT_SCALE_FORCED`, `S_FFT_SCALE_VAL`), because `wifi_interrupt_handler()` invokes `openmac_csi_isr_latch_rx_gain()` directly from interrupt context even while SPI flash writes run.

| Register (`rx_gain.rs`) | Address | Bit constants and field semantics |
| --- | --- | --- |
| `PHY_S3_BB_RX_GAIN_CTRL_REG` | `0x6001_c02c` | Forced index (`[31:24]`, `FORCE_SHIFT = 24`, `FORCE_MASK = 0xff00_0000`), force enable (`FORCE_EN_BIT = 1 << 23`), max ceiling (`[14:8]`, `MAX_SHIFT = 8`, `MAX_MASK = 0x0000_7f00`). |
| `PHY_S3_BB_RX_GAIN_LIVE_REG` | `0x6001_c06c` | Live hardware-latched RX AGC gain index (`bits[7:0]`). |
| `PHY_S3_BB_FFT_SCALE_CTRL_REG` | `0x6001_cc00` | Forced FFT scale (`[27:20]`, `VAL_SHIFT = 20`, `VAL_MASK = 0x0ff0_0000`) and force enable (`FORCE_EN_BIT = 1 << 19`). |

`apply_rx_gain_hw(enable, gain_idx)` clears both `PHY_S3_RX_GAIN_FORCE_MASK` and `PHY_S3_RX_GAIN_FORCE_EN_BIT` (`1 << 23`) first while writing the new `gain_idx` into bits `[31:24]`, then asserts bit `23` in a second `write32()` when `enable` is `true` so updating an already locked gain always triggers a rising-edge hardware re-latch.

| Function (`rx_gain.rs`) | Section | Behaviour |
| --- | --- | --- |
| `phy_s3_get_max_rx_gain() -> u8` | `.iram1.openmac` | Reads `0x6001_c02c[14:8]` (`PHY_S3_RX_GAIN_MAX_MASK`) and falls back to `80` when zero. |
| `phy_s3_get_rx_gain() -> u8` | `.iram1.openmac` | Returns cached `S_RX_GAIN_INDEX` when forced, else live `0x6001_c06c[7:0]`. |
| `phy_s3_force_rx_gain(en, gain_idx)` | `.iram1.openmac` | Clamps `gain_idx` into `0..=phy_s3_get_max_rx_gain()`, updates atomics, and calls `apply_rx_gain_hw()`. |
| `phy_s3_force_fft_scale(en, scale)` | `.iram1.openmac` | Stores `S_FFT_SCALE_FORCED` / `S_FFT_SCALE_VAL`, writes `0x6001_cc00[27:20]`, and toggles `bit 19`. |
| `phy_s3_reapply_rx_gain()` | `.iram1.openmac` | Restores cached forced RX gain and FFT scale registers after channel switches or baseband resets. |
| `phy_s3_is_rx_gain_forced(out)` | `.text` | Writes `S_RX_GAIN_INDEX` to `out` (if non-null) and returns `S_RX_GAIN_FORCED`. |

In `cal.rs`, `set_rx_gain_table(freq, rx_comp_en)` generates two RX gain tables via `gen_rx_gain_table()` (BT max `22` / `rx_gain_1f5 <= 76`, Wi-Fi max `25` / `rx_gain_1f6 <= 82`), runs RX IQ and DC calibration (`set_rx_gain_param`), and packs 64-bit `(mem_hi, mem_lo)` gain-memory entries via `wr_rx_gain_mem()` (`base = 83` for BT, `0` for Wi-Fi). `phy_check_rx_sat()` tests `((read32(0x6001_c08c) >> 12) & 0x7f) <= 69` across `100` polls and sets `rx_cal_2da = 1` if saturation occurs, reducing `agc_sat_gain` and `rx_gain_2dc` by `5` steps.

## Analogue I2C, PBUS sequences, and register retention

`rust/openmac-phy/src/esp32s3/reg_i2c.rs` wraps ESP32-S3's dual analogue I2C masters (`0x6000_e000` host 0, `0x6000_e004` host 1), hardware PBUS state-machine tables, and sleep retention.

- `ram_get_i2c_hostid(block)` maps block IDs `98..=107` via the bitmask `0x227 >> (block - 98)` (`host 1` for blocks `98`, `99`, `100`, `103`, `107`; `host 0` otherwise) and restores `0x6000_e048` timing bits.
- `ram_chip_i2c_writeReg()` acquires `enter_critical_phy` and `phy_i2c_enter_critical()`, resolves `host_id`, writes `0x0500_0000 | (data << 16) | (reg << 8) | block` to `(0x1800_3800 + host_id) << 2` (`0x6000_e000` / `0x6000_e004`), and polls busy bit `0x0200_0000` up to `100_000` iterations.
- `ram_i2c_master_reset()` clears stalled transfers by writing `0x0400_0000` to `0x6000_e000` or `0x6000_e004` whenever bit `25` (`1 << 25`) is stuck high.
- `set_pbus_mem()` writes 12 sequence segments (`SEQ_TX_ON`, `SEQ_OFF_3`, `SEQ_RX_ON`, `SEQ_TX_OFF_F9`, `SEQ_BT_OFF`, `SEQ_TX_ON_17`, `SEQ_RX_ON_4831`, `SEQ_TX_OFF_FD`) into PBUS memory (`0x6000_60c8` / `0x6000_60cc`) and packs segment bounds into `0x6000_60e0..0x6000_60f4`, saving copies into `phy_param.pbus_reg`.
- `rom_phy_dig_reg_backup(backup_en, mem)` saves and restores `21` digital baseband and front-end registers (`DIG_REGS` spanning `0x6001_cd0c..0x6001_c124` and `0x6000_60b0..0x6000_60bc`), while `rom_phy_freq_mem_backup()` saves and restores `2` words per entry across all `85` frequency-memory entries (`0x6000_e0c0/e0c4/e148`).

### Additional public helpers in `init.rs` and `reg_i2c.rs`

- `phy_get_mac_addr(mac)` reads 6 bytes from `call_esp_phy_efuse_get_mac()` and reverses byte order (`efuse_mac[5..0]`) into `mac`.
- `phy_get_vdd33()` measures SAR2 reference voltage via `get_bias_ref_code()` (`i2c(106, 0, 2/7)`) and `get_sar2_vol(3)` scaled by `3840 / bias_ref`.
- `phy_rx_band_set(mode, arg)` scales BBTOP I2C filter registers `103:0:4` and `103:0:5` from `param_raw[0x167]` by `19 / min(arg, 19)`, and `phy_11p_set(en, bw_5m)` reconfigures `0x6002_600c[4:2]` (`4` for 10 MHz, `5` for 5 MHz) plus BBTOP capacitor values.
- `phy_set_tx_seed(seed)` / `phy_get_tx_seed()` program `0x6001_c400[6:0]` (`76` in signal test mode, `37` default).
- `chan14_mic_enable()` and `chan14_mic_cfg()` cap channel 14 output power to `48` (`12` dBm) and clear bit `14` of `0x6001_c400`.

:::see-also
- [[phy-hal/rfpll-calibration-and-btbb|RFPLL, calibration, and BT baseband]]
- [[phy-hal/esp32-phy-and-rom|ESP32 PHY and mask ROM]]
- [[sdr/regs-and-bank-reservation|SDR registers and bank reservation]]
- [[wifi/csi-and-aquila|CSI capture and Aquila]]
:::
