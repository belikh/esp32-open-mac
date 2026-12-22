---
title: ESP32 PHY and mask ROM
summary: Legacy ESP32 107-slot mask ROM bindings, PhyEsp32State, 2PHY calibration serialisation, HT20/HT40 tuning, and DPORT/FE MMIO map.
section: phy-hal
order: 30
icon: memory
audience: developers
status: stable
---

On legacy ESP32 silicon, `openmac-phy` binds to the 107-slot mask ROM function table at `0x3ffa_e0c4` via `phy_get_romfuncs()` (`0x4000_4100`), maintains global state in `g_phy_esp32_state`, and wraps `rom_*` hardware primitives for calibration, channel switching, and sleep retention.

## Mask ROM bindings and `PhyEsp32RomFuncs`

`rust/openmac-phy/src/esp32/rom.rs` defines the fixed ROM entry points verified against `esp32.rom.ld`. Unlike ESP32-S3, which patches 30 mutable slots inside `g_phyFuns_instance`, the legacy ESP32 ROM places `chipv7` PHY calibration and baseband primitives directly in silicon mask ROM under `rom_*` symbol names.

| Symbol / Constant | Address / Size | Role |
| --- | --- | --- |
| `PHY_ESP32_ROM_PHY_GET_ROMFUNCS_ADDR` | `0x4000_4100` | ROM helper `phy_get_romfuncs() -> *mut PhyEsp32RomFuncs`. |
| `PHY_ESP32_ROM_PHYFUNS_ADDR` | `0x3ffa_e0c0` | Mutable ROM pointer `rom_phyFuns: *mut PhyEsp32RomFuncs`. |
| `PHY_ESP32_ROM_GFUN_INSTANCE_ADDR` | `0x3ffa_e0c4` | Static 107-pointer `g_phyFuns_instance` table immediately before `g_rom_flashchip`. |
| `PhyEsp32RomFuncs` | `0x1ac` bytes (`428` B) | `#[repr(C)]` struct containing `slots: [*mut c_void; 107]`, compile-time size-checked. |

`PhyEsp32RomFuncs` enforces a compile-time `const _` layout size assertion (`size_of::<PhyEsp32RomFuncs>() == 0x1ac`) against Espressif's ESP32 ROM linker table. During boot, `phy_get_romfunc_addr()` in `rust/openmac-phy/src/esp32/init.rs` calls `rom::phy_get_romfuncs()`, saves the pointer in `g_phy_esp32_state.rom_funcs`, and assigns `rom::rom_phyFuns = &raw mut rom::g_phyFuns_instance` if it is null.

### Bound ROM primitives by subsystem

`rom.rs` declares `extern "C"` bindings for every ESP32 mask ROM function invoked by `init.rs`, `cal.rs`, `reg_i2c.rs`, and `rfpll.rs`:

| Group | ROM symbols (`extern "C"`) |
| --- | --- |
| AGC & CCA | `rom_phy_disable_agc`, `rom_phy_enable_agc`, `rom_disable_agc`, `rom_enable_agc`, `rom_phy_disable_cca`, `rom_phy_enable_cca`. |
| Math & loopback | `rom_pow_usr(a, b)`, `rom_set_loopback_gain(a, b, c)`, `rom_set_cal_rxdc(a, b, c)`, `rom_loopback_mode_en(en)`, `rom_get_data_sat(val, max, min)`, `rom_abs_temp(t)`, `rom_linear_to_db(val, shift)`, `rom_mhz2ieee(freq_mhz)`. |
| PBUS, gain & clocks | `rom_set_pbus_mem`, `rom_write_gain_mem(a, b, idx)`, `rom_rx_gain_force(en, gain)`, `rom_set_txclk_en(en)`, `rom_set_rxclk_en(en)`, `rom_pbus_force_mode(en)`, `rom_pbus_rd_addr(a, b)`, `rom_pbus_rd_shift(a, b)`, `rom_pbus_force_test(id, en, val)`, `rom_pbus_rd(a, b)`, `rom_pbus_debugmode`, `rom_pbus_workmode`, `rom_pbus_set_rxgain(gain)`, `rom_pbus_xpd_rx_off`, `rom_pbus_xpd_rx_on(en)`, `rom_pbus_xpd_tx_off`, `rom_pbus_xpd_tx_on(a, b)`, `rom_pbus_set_dco(dco)`. |
| Tones, BB & HT20/40 | `rom_start_tx_tone_step`, `rom_start_tx_tone`, `rom_stop_tx_tone`, `rom_clk_force_on_vit(en)`, `rom_bb_rx_ht20_cen_bcov_en(en)`, `rom_bb_tx_ht20_cen(en)`, `rom_spur_reg_write_one_tone`, `rom_spur_coef_cfg`, `rom_bb_wdg_test_en`, `rom_bb_bss_cbw40_dig`, `rom_bb_bss_bw_40_en`, `rom_cbw2040_cfg`, `rom_chip_v7_rx_rifs_en`. |
| Noise floor & backup | `rom_noise_floor_auto_set`, `rom_phy_get_noisefloor`, `rom_check_noise_floor`, `rom_set_noise_floor(nf)`, `rom_rtc_mem_backup(en, mem)`, `rom_rtc_mem_recovery(en, mem)`, `rom_gen_rx_gain_table`. |
| Analogue I2C | `rom_chip_i2c_readReg`, `rom_i2c_readReg`, `rom_chip_i2c_writeReg`, `rom_i2c_writeReg`, `rom_i2c_readReg_Mask`, `rom_i2c_writeReg_Mask`. |
| RFPLL & freq synth | `rom_rfpll_reset`, `rom_restart_cal`, `rom_write_rfpll_sdm`, `rom_wait_rfpll_cal_end`, `rom_rfpll_set_freq`, `rom_set_channel_freq`, `rom_phy_freq_correct`, `rom_set_rf_freq_offset`. |
| Chip v7 init & cal | `rom_chip_v7_rx_init`, `rom_chip_v7_tx_init`, `rom_chip_v7_bt_init`, `rom_txbbgain_to_index`, `rom_index_to_txbbgain`, `rom_txdc_cal_init`, `rom_txdc_cal_v70`, `rom_en_pwdet`, `rom_txcal_work_mode`, `rom_txiq_set_reg`, `rom_read_sar_dout`, `rom_get_fm_sar_dout`, `rom_txtone_linear_pwr`, `rom_txiq_get_mis_pwr`, `rom_txiq_cover`, `rom_iq_est_enable`, `rom_iq_est_disable`, `rom_dc_iq_est`, `rom_pbus_rx_dco_cal`, `rom_rxiq_get_mis`, `rom_rxiq_set_reg`, `rom_rxiq_cover_mg_mp`, `rom_rfcal_rxiq`, `rom_get_rfcal_rxiq_data`, `rom_set_chan_cal_interp`, `rom_set_txcap_reg`, `rom_rfcal_txcap`, `rom_get_power_db`, `rom_meas_tone_pwr_db`, `rom_rfcal_pwrctrl`, `rom_tx_atten_set_interp`, `rom_target_power_add_backoff`, `rom_get_rf_gain_qdb`, `rom_correct_rf_ana_gain`, `rom_phy_get_vdd33`, `rom_get_sar_dout`, `rom_get_pwctrl_correct`, `rom_tx_pwctrl_bg_init`. |

`rom.rs` also re-exports `openmac_idf_sys::rtos::delay_us` as `ets_delay_us` and imports `phy_i2c_enter_critical`, `phy_i2c_exit_critical`, `phy_set_pwdet_power`, `phy_set_tsens_power`, `phy_enter_critical`, and `phy_exit_critical` from `openmac-phy`.

## Peripheral MMIO register map

`rom.rs` and `reg_i2c.rs` define the legacy ESP32 peripheral register addresses across DPORT, RF front end, analogue I2C, baseband AGC, and 21-register sleep retention.

| Constant | Address | Purpose |
| --- | --- | --- |
| `PHY_ESP32_DPORT_WIFI_BB_CFG_REG` | `0x3ff0_0024` | Bit `1` (`0x0000_0002`) enables/disables Wi-Fi baseband via `phy_wifi_enable_set`. |
| `PHY_ESP32_DPORT_WIFI_BB_CFG_2_REG` | `0x3ff0_0028` | Bit `0` (`0x0000_0001`) enables Bluetooth high-priority arbitration in `coex_bt_high_prio`. |
| `PHY_ESP32_FE_TX_DIG_GAIN_CTRL` | `0x3ff4_6000` | Front-end base (`PHY_ESP32_FE_BASE`) and TX digital gain control. |
| `PHY_ESP32_FE_ANT_TX0_CTRL` | `0x3ff4_60b0` | TX antenna 0 and RX antenna 0 front-end routing bits. |
| `PHY_ESP32_FE_ANT_TX1_CTRL` | `0x3ff4_60b4` | TX antenna 1 and RX antenna 0/1 routing bits. |
| `PHY_ESP32_FE_ANT_BT0_CTRL` | `0x3ff4_60b8` | Bluetooth TX/RX antenna 0/1 routing bits. |
| `PHY_ESP32_FE_ANT_BT1_CTRL` | `0x3ff4_60bc` | Bluetooth RX antenna 1 trailing nibble (`[7:0]`). |
| `PHY_ESP32_ANA_CONFIG_REG` | `0x6000_e044` | Clears `PHY_ESP32_I2C_BBPLL_MASK` (`1<<17`) and `PHY_ESP32_I2C_APLL_MASK` (`1<<14`) to enable PLL I2C. |
| `PHY_ESP32_FREQ_MEM_RDATA_REG` | `0x6000_e0c0` | Hardware frequency-memory read data register. |
| `PHY_ESP32_FREQ_MEM_ADDR_REG` | `0x6000_e0c4` | Hardware frequency-memory address/control register. |
| `PHY_ESP32_FREQ_MEM_WDATA_REG` | `0x6000_e148` | Hardware frequency-memory write data register. |
| `PHY_ESP32_BB_AGC_GAIN_CTRL` | `0x3ff5_c01c` | Baseband AGC gain control (`PHY_ESP32_BB_AGC_BASE = 0x3ff5_c000`). |
| `PHY_ESP32_BB_AGC_CTRL` | `0x3ff5_c034` | Baseband AGC control register. |
| `PHY_ESP32_BB_AGC_SAT_GAIN` | `0x3ff5_c064` | Baseband AGC saturation gain threshold. |
| `PHY_ESP32_BB_AGC_FORCE_OFF` | `0x3ff5_c080` | Baseband AGC force-off control. |
| `PHY_ESP32_BB_AGC_ANT_CTRL` | `0x3ff5_c11c` | Default antenna bit `11` (`0x0800`) and RX auto-antenna bits `1` and `3` (`0x000a`). |
| `PHY_ESP32_BB_TX_SEED_CTRL` | `0x3ff5_c400` | Baseband TX scrambler seed control. |
| `PHY_ESP32_NRX_BASE` | `0x3ff5_cc00` | Narrowband RX baseband register block. |
| `PHY_ESP32_BB_BASE` | `0x3ff5_d000` | Wi-Fi baseband register block. |

### 21-register retention table (`DIG_REGS`)

For light-sleep retention, `phy_dig_reg_backup(backup_en, mem_addr)` saves and restores `PHY_ESP32_DIG_REG_COUNT = 21` 32-bit registers from `DIG_REGS` (`reg_i2c.rs`) in exact order, returning `21` (`0` if `mem_addr` is null):

| Index | Address | Subsystem block |
| --- | --- | --- |
| `0..=3` | `0x3ff5_cd0c`, `0x3ff5_cc0c`, `0x3ff5_cd08`, `0x3ff5_cd04` | NRX / digital baseband (`PHY_ESP32_NRX_BASE`). |
| `4..=5` | `0x3ff5_c074`, `0x3ff5_c11c` | BB AGC / antenna diversity control. |
| `6..=9` | `0x3ff4_60b0`, `0x3ff4_60b4`, `0x3ff4_60b8`, `0x3ff4_60bc` | RF front-end Wi-Fi/BT antenna muxes. |
| `10..=11` | `0x3ff5_c860`, `0x3ff5_c87c` | BB CFO / channel estimation registers. |
| `12..=20` | `0x3ff5_c02c`, `0x3ff5_c018`, `0x3ff5_c01c`, `0x3ff5_c010`, `0x3ff5_c014`, `0x3ff5_c044`, `0x3ff5_c108`, `0x3ff5_c0cc`, `0x3ff5_c124` | BB AGC thresholds, gain limits, and 11b/RX filters. |

`phy_freq_mem_backup()` delegates directly to `rom_rtc_mem_backup(1, mem)` and `rom_rtc_mem_recovery(1, mem)`.

## Global `g_phy_esp32_state` and power caps

`g_phy_esp32_state: PhyEsp32State` resides in `.dram1.openmac` (`init.rs`) and stores the active channel, bandwidth, crystal frequency code, calibration status, supply voltage, noise floor, and IQ/DC/TXCAP tables. Note `cur_bw` encodes three channel-width layouts: `0` for `20` MHz HT20, `1` for `40` MHz secondary-above (`HT40+`), and `0xff` (`-1` signed) for `40` MHz secondary-below (`HT40-`).

```rust title="PhyEsp32State layout in rust/openmac-phy/src/esp32/rom.rs"
#[repr(C)]
#[derive(Clone, Copy)]
pub struct PhyEsp32State {
    pub rom_funcs: *mut PhyEsp32RomFuncs,
    pub cur_chan: u8,
    pub cur_bw: u8,        // 0 = 20 MHz, 1 = 40 MHz above, 0xff (-1) = 40 MHz below
    pub xtal_freq: u8,     // 0 = 40 MHz, 1 = 26 MHz, 2 = 32 MHz
    pub combo_module: u8,
    pub wifi_only: bool,
    pub cal_done: bool,
    pub rf_enabled: bool,
    pub most_tpw: i8,
    pub freq_offset: i16,
    pub noisefloor: i16,
    pub vdd33: u16,
    pub tx_pwr_limit: [u8; 14],
    pub txcap_tbl: [u8; 9],
    pub tx_pwr_cal_out: [u8; 14],
    pub rxiq_mis: [i8; 2],
    pub txiq_mis: [i8; 2],
    pub txdc_cal: [i16; 4],
    pub pbus_dco_tbl: [u16; 16],
    pub rx_gain_mem: [u32; 32],
}
```

`PhyEsp32State::DEFAULT` sets `cur_chan = 1`, `most_tpw = 80`, `noisefloor = -384`, `vdd33 = 3300`, and `tx_pwr_limit = ESP32_DEFAULT_PWR_LIMIT` (`[80, 80, 80, 76, 76, 72, 76, 72, 72, 68, 74, 70, 70, 66]` quarter-dBm). `register_chipv7_phy_init_param()` inspects `params[1]` into `xtal_freq`, clamps `params[2..16]` against `ESP32_DEFAULT_PWR_LIMIT`, and stores `tx_pwr_limit[0] as i8` into `most_tpw`.

| C-ABI state accessor (`esp32/init.rs`) | Input / Output | Behaviour |
| --- | --- | --- |
| `phy_get_rf_cal_version() -> u32` | Returns `0x101` (`PHY_ESP32_CAL_DATA_VERSION`) or `0x1_0101` | Asserts bit `16` (`1 << 16`) when `wifi_only` is `true` so NVS distinguishes Wi-Fi-only records from Wi-Fi+BT records. |
| `phy_init_param_set(param: u32)` | Stores `param & 1` into `combo_module` | Tracks combo vs Wi-Fi-only PHY initialisation flags from `esp_phy_load_cal_and_init()`. |
| `phy_wifi_enable_set(enable: u32)` | Modifies `0x3ff0_0024[1]` (`DPORT_WIFI_BB_CFG_REG`) | Enables or disables the Wi-Fi baseband digital clock gate cleanly without touching BT bits. |
| `phy_get_romfunc_addr()` | Reads `phy_get_romfuncs()` (`0x4000_4100`) | Populates `g_phy_esp32_state.rom_funcs` and seeds `rom_phyFuns` when null. |

## Calibration modes and `2PHY` serialisation

`register_chipv7_phy(init_data, cal_data, cal_mode)` runs inside `phy_enter_critical()` / `phy_exit_critical()`:

1. Binds `phy_get_romfunc_addr()` and parses `init_data` (falling back to `ESP32_DEFAULT_PWR_LIMIT` if null).
2. If `cal_data` is null, forces `PHY_RF_CAL_FULL` (`2`) and sets `check_fail = 1`. Otherwise, when `eff_mode != PHY_RF_CAL_FULL`, calls `phy_esp32_cal_data_verify_or_sign(true, cal_data, ver)` and falls back to `PHY_RF_CAL_FULL` if verification fails.
3. Resets the RFPLL (`rom_rfpll_reset`) and brings up front-end and baseband clocks (`phy_esp32_fe_bb_init`).
4. Dispatches `PHY_RF_CAL_NONE` (`phy_esp32_cal_data_restore` + `phy_esp32_apply_cal_state`), `PHY_RF_CAL_PARTIAL` (`phy_esp32_cal_data_restore` + `phy_esp32_run_partial_cal`), or `PHY_RF_CAL_FULL` (`phy_esp32_run_full_cal`).
5. Marks `rf_enabled = true`, asserts `phy_wifi_enable_set(1)`, tunes to channel `11` (`chip_v7_set_chan_nomac(11, 0)`), and saves plus signs `cal_data` when `eff_mode != PHY_RF_CAL_NONE`.

Both sleep-transition functions live in `.iram1.openmac` (`rust/openmac-phy/src/esp32/init.rs`) so flash power-down sequences never stall on cache misses:

- **`phy_wakeup_init()`**: Acquires `phy_enter_critical()`, executes `rom_rfpll_reset()`, `phy_esp32_fe_bb_init()`, and `phy_esp32_apply_cal_state()`, marks `rf_enabled = true`, asserts `phy_wifi_enable_set(1)`, exits `phy_exit_critical()`, and then re-tunes `cur_chan` (`1..=14`, falling back to `11`) and `cur_bw` via `chip_v7_set_chan_nomac()`.
- **`phy_close_rf()`**: Acquires `phy_enter_critical()`, invokes `phy_esp32_xpd_rf()` (which disables AGC, gates `phy_wifi_enable_set(0)`, switches PBUS to debug mode, powers down TX/RX, and restores PBUS work mode), clears `rf_enabled = false`, and exits `phy_exit_critical()`.
- **`register_chipv7_phy()` fallback rules**: When `init_data` is null, populates `tx_pwr_limit` from `ESP32_DEFAULT_PWR_LIMIT`; when `cal_data` is null, forces `check_fail = 1` and promotes `eff_mode` to `PHY_RF_CAL_FULL` (`2`) before releasing locks and tuning channel `11`.

### Full vs partial calibration routines

`phy_esp32_run_full_cal()` (`rust/openmac-phy/src/esp32/cal.rs`) enables SAR power-detector power (`rom::phy_set_pwdet_power(true)`), resets PBUS (`rom_pbus_debugmode`, `rom_pbus_set_dco([256; 4])`, `rom_pbus_xpd_tx_off`, `rom_pbus_xpd_rx_off`, `rom_pbus_workmode`), reads `vdd33`, and executes four calibration passes:

1. **RX DC offset**: `rom_pbus_rx_dco_cal(4000, ...)` and `rom_set_cal_rxdc(0, 0, 0)`.
2. **TX DC & IQ**: `rom_txdc_cal_init(..., 15, 32, 0)`, `rom_txdc_cal_v70`, `rom_txiq_cover(0, 0, &mut txiq_mis)`, writing gain via `rom_txiq_set_reg(txiq_mis[0], 1)` and phase via `rom_txiq_set_reg(txiq_mis[1], 0)`, then `rom_txcal_work_mode()`.
3. **TX cap & power control**: `rom_rfcal_txcap`, `rom_set_txcap_reg`, `rom_en_pwdet`, and `rom_rfcal_pwrctrl` using `vdd33` and `most_tpw`.
4. **RX IQ & noise floor**: `rom_rfcal_rxiq`, `rom_rxiq_set_reg(rxiq_mis[0], 1)`, `rom_rxiq_set_reg(rxiq_mis[1], 0)`, `rom_noise_floor_auto_set`, `rom_check_noise_floor`, and `rom_set_noise_floor`.

`phy_esp32_run_partial_cal()` skips TX IQ and TX power-control sweeps, refreshing only `vdd33`, `rom_pbus_rx_dco_cal`, `rom_set_txcap_reg`, and the baseband noise floor. `phy_esp32_apply_cal_state()` writes restored `txiq_mis`, `rxiq_mis`, `txcap_tbl`, and `noisefloor` values directly to hardware registers without RF sweeps.

### `PhyEsp32CalPayload` wire format and checksum

Calibration persistence packs `PhyEsp32CalPayload` (`#[repr(C, packed)]`) into `EspPhyCalibrationData.opaque` starting at `PHY_ESP32_CAL_OPAQUE_OFFSET` (`10`), followed by a 4-byte little-endian checksum at `PHY_ESP32_CAL_CSUM_OFFSET` (`10 + size_of::<PhyEsp32CalPayload>() = 211` bytes).

| Field | Size | Description |
| --- | --- | --- |
| `magic` | `4` B | Exact constant `PHY_ESP32_CAL_MAGIC = 0x3250_4859` (`"2PHY"`). |
| `vdd33` | `2` B | Supply voltage reading from `rom_phy_get_vdd33()`. |
| `noisefloor` | `2` B | Calibrated baseband noise floor (`i16`). |
| `freq_offset` | `2` B | Signed crystal frequency offset (`i16`). |
| `txcap_tbl` | `9` B | TX capacitor bank calibration table. |
| `tx_pwr_cal_out` | `14` B | Per-rate TX power-control calibration output. |
| `rxiq_mis`, `txiq_mis` | `4` B | RX and TX IQ imbalance `[gain, phase]` (`[i8; 2]` each). |
| `txdc_cal` | `8` B | TX DC offset calibration words (`[i16; 4]`). |
| `pbus_dco_tbl` | `32` B | PBUS DCO calibration table (`[u16; 16]`). |
| `rx_gain_mem` | `128` B | RX gain memory snapshot (`[u32; 32]`). |

`calc_cal_checksum(bytes)` initialises `sum = 0x5a5a_5a5a`, iterates over `raw[..PHY_ESP32_CAL_CSUM_OFFSET]` computing `sum = sum.rotate_left(5) ^ u32::from(b)`, and returns `sum ^ 0xffff_ffff`. Verification requires `(stored_ver & !0x0001_0000) == (version & !0x0001_0000)`, `payload.magic == PHY_ESP32_CAL_MAGIC`, and an exact checksum match.

```rust title="Packed ESP32 calibration layout and checksum check in rust/openmac-phy/src/esp32/cal.rs"
#[repr(C, packed)]
#[derive(Clone, Copy)]
struct PhyEsp32CalPayload {
    magic: u32,
    vdd33: u16,
    noisefloor: i16,
    freq_offset: i16,
    txcap_tbl: [u8; 9],
    tx_pwr_cal_out: [u8; 14],
    rxiq_mis: [i8; 2],
    txiq_mis: [i8; 2],
    txdc_cal: [i16; 4],
    pbus_dco_tbl: [u16; 16],
    rx_gain_mem: [u32; 32],
}
```

Both `PHY_ESP32_CAL_OPAQUE_OFFSET` (`offset_of!(EspPhyCalibrationData, opaque) = 10`) and `PHY_ESP32_CAL_CSUM_OFFSET` (`10 + size_of::<PhyEsp32CalPayload>() = 211`) are evaluated at compile time, preventing drift against `EspPhyCalibrationData::opaque: [u8; 1894]`.

## Channel tuning, HT20/HT40, and TX power tracking

`rust/openmac-phy/src/esp32/rfpll.rs` handles 2.4 GHz channel selection (`1..=14`), HT20/HT40 bandwidth switching, and periodic `VDD33` power backoff.

`chip_v7_set_chan_nomac(channel, bw)` (aliased by `chip_v7_set_chan`, `RFChannelSel`, and `phy_change_channel(freq, bw)` via `rom_mhz2ieee`):

1. Validates `channel` in `1..=14` and enters `phy_enter_critical()` (`phy_change_channel` converts `freq` MHz via `rom_mhz2ieee` first, returning `-1` if out of range; `RFChannelSel` drops negative channels).
2. Records `cur_chan = channel`, `cur_bw = bw`, and disables Wi-Fi AGC (`disable_wifi_agc()`).
3. Tunes the RFPLL (`rom_set_channel_freq(channel as i8, state.xtal_freq, state.freq_offset)`) and waits for lock via `rom_wait_rfpll_cal_end()`.
4. Calls `apply_cbw_config(bw)`: converts `bw as i8 != 0` into `is_40m` (`1` for HT40, `0` for HT20), programs `rom_bb_bss_cbw40_dig(is_40m)`, `rom_bb_bss_bw_40_en(is_40m)`, and `rom_cbw2040_cfg(is_40m)`, and sets central-bin tracking (`rom_bb_rx_ht20_cen_bcov_en` and `rom_bb_tx_ht20_cen` to `0` for HT40 or `1` for HT20).
5. Applies `rom_set_txcap_reg(txcap_tbl, channel)`, `rom_tx_atten_set_interp(channel, xtal_freq)`, and `rom_spur_coef_cfg(channel, bw as i8, 0, xtal_freq, 0, 0, 0)`.
6. Re-enables AGC (`enable_wifi_agc()`) and exits `phy_exit_critical(crit)`.

| Bandwidth value (`bw`) | Mode | Baseband `is_40m` | Central-bin tracking (`rx_ht20_cen` / `tx_ht20_cen`) |
| --- | --- | --- | --- |
| `0` | HT20 (`20` MHz) | `0` | Enabled (`1`) |
| `1` | HT40+ (`40` MHz, secondary above) | `1` | Disabled (`0`) |
| `0xff` (`-1` signed) | HT40- (`40` MHz, secondary below) | `1` | Disabled (`0`) |

For periodic tracking, `phy_param_track_tot(en_wifi, _en_ble_154)` invokes `tx_pwctrl_background(1, 0)` when `rf_enabled && cal_done && en_wifi`. `tx_pwctrl_background()` samples `vdd33 = rom_phy_get_vdd33()`, computes `corr = rom_get_pwctrl_correct(vdd33, 3300, most_tpw, 0)`, saturates the backoff to `[-12, 12]` via `rom_get_data_sat`, passes it to `rom_target_power_add_backoff`, and updates `state.noisefloor` from `rom_phy_get_noisefloor()`.

## Analogue I2C, coexistence, and host test mocks

`rust/openmac-phy/src/esp32/reg_i2c.rs` wraps all four analogue I2C operations (`phy_esp32_i2c_read`, `phy_esp32_i2c_write`, `phy_esp32_i2c_read_mask`, and `phy_esp32_i2c_write_mask`) in nested `phy_enter_critical()` and `phy_i2c_enter_critical()` guards so concurrent Wi-Fi, Bluetooth, and SAR ADC reads never corrupt serial clock frames.

- `get_phy_version_str()` formats `"<ver & 0xffff>,open-esp32,rust,0.1.0"` via a custom `#![no_std]` `BufWriter` implementing `core::fmt::Write` over the static `40`-byte `S_PHY_ESP32_VERSION_STR` buffer in `.dram1.openmac`.
- `phy_get_vdd33()` acquires `phy_enter_critical()`, reads `rom_phy_get_vdd33()`, and caches the millivolt measurement inside `g_phy_esp32_state.vdd33`.
- `phy_esp32_fe_bb_init()` clears `PHY_ESP32_I2C_BBPLL_MASK | PHY_ESP32_I2C_APLL_MASK` in `0x6000_e044`, calls `rom_set_pbus_mem()`, `rom_chip_v7_rx_init()`, `rom_chip_v7_tx_init()`, `rom_chip_v7_bt_init()` (unless `wifi_only` is set), `rom_tx_pwctrl_bg_init()`, and `rom_noise_floor_auto_set()`.
- `phy_esp32_xpd_rf()` disables AGC, clears `phy_wifi_enable_set(0)`, switches PBUS to debug mode, powers down TX and RX via `rom_pbus_xpd_tx_off()` / `rom_pbus_xpd_rx_off()`, and returns PBUS to work mode.
- `coex_bt_high_prio()` sets bit `0` in `0x3ff0_0028` (`DPORT_WIFI_BB_CFG_2_REG`) when `sdkconfig::CONFIG_BT_ENABLED` is `true`.
- `ant_dft_cfg()`, `ant_tx_cfg()`, and `ant_rx_cfg()` program `0x3ff5_c11c` (`default_ant << 11`, `auto_en` bits `1` and `3`) and `0x3ff4_60b0..0x3ff4_60bc` for dual-antenna diversity.

| Calibration / Init function (`esp32/cal.rs`) | Hardware registers / ROM calls | State updated in `g_phy_esp32_state` |
| --- | --- | --- |
| `phy_esp32_run_full_cal()` | `phy_set_pwdet_power`, PBUS reset, `rom_pbus_rx_dco_cal`, `rom_txdc_cal_v70`, `rom_txiq_cover`, `rom_rfcal_txcap`, `rom_rfcal_pwrctrl`, `rom_rfcal_rxiq`, `rom_check_noise_floor`. | Populates `vdd33`, `pbus_dco_tbl`, `txdc_cal`, `txiq_mis`, `txcap_tbl`, `tx_pwr_cal_out`, `rxiq_mis`, `noisefloor`, `cal_done = true`. |
| `phy_esp32_run_partial_cal()` | `phy_set_pwdet_power`, `rom_phy_get_vdd33`, `rom_pbus_rx_dco_cal(4000, ...)`, `rom_set_txcap_reg`, `rom_check_noise_floor`. | Refreshes `vdd33`, RX DCO state, `noisefloor`, and `cal_done = true` without TX RF tones. |
| `phy_esp32_apply_cal_state()` | `rom_txiq_set_reg`, `rom_rxiq_set_reg`, `rom_set_txcap_reg`, `rom_set_noise_floor`. | Replays saved `txiq_mis`, `rxiq_mis`, `txcap_tbl`, and `noisefloor` onto silicon registers cleanly. |

`openmac-phy`'s `esp32/reg_i2c.rs` also wraps `rom_i2c_readReg_Mask` and `rom_i2c_writeReg_Mask` through `phy_esp32_i2c_read_mask(block, host_id, reg, msb, lsb)` and `phy_esp32_i2c_write_mask(block, host_id, reg, msb, lsb, data)` under nested critical sections.

On host Linux test targets, `esp32::rom::host_mock` emulates a 16x32-byte analogue I2C register array (`blocks 96..112`), `MOCK_ROM`, and `MockState` telemetry counters. Unit tests call `reset()`, `snapshot()`, `set_vdd33(mv)`, `set_noisefloor(nf)`, and `set_pwctrl_corr(corr)` to verify every calibration path deterministically without ESP32 silicon.

| `MockState` counter / field | Verified invariant |
| --- | --- |
| `agc_disable_calls` / `agc_enable_calls` | Proves `chip_v7_set_chan_nomac` brackets every tune with balanced AGC disable/enable pairs. |
| `rfpll_reset_calls` / `wait_rfpll_calls` | Confirms `register_chipv7_phy` and `phy_wakeup_init` reset and settle the RFPLL. |
| `pbus_mem_calls`, `rx_init_calls`, `tx_init_calls`, `bt_init_calls` | Verifies `phy_esp32_fe_bb_init` ordering and confirms `bt_init_calls == 0` when `wifi_only` is set. |
| `full_cal_steps` | Counts all executed RX DCO, TX DC, TX IQ, TX cap, TX power-control, and RX IQ stages. |
| `rtc_backup_calls` / `rtc_recovery_calls` | Tracks `phy_freq_mem_backup(backup_en, mem)` sleep save/restore dispatches. |
| `i2c_crit_depth` / `crit_depth` | Asserts zero leaked critical sections upon exit from every `reg_i2c` or `rfpll` routine. |
| `last_cbw40_*`, `last_backoff`, `last_txiq_reg`, `last_rxiq_reg` | Inspects exact HT20/HT40 channel flags, `VDD33` backoff clamps (`[-12, 12]`), and IQ register writes. |

:::see-also
- [[phy-hal/overview|PHY and Mask ROM overview]]
- [[phy-hal/esp32s3-phy-and-rom|ESP32-S3 PHY and mask ROM]]
- [[phy-hal/idf-sys-and-mmio|openmac-idf-sys and MMIO]]
- [[wifi/hal-dma-and-tx-hardening|Wi-Fi HAL DMA and TX hardening]]
:::
