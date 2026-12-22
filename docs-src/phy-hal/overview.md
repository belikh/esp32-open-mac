---
title: PHY and Mask ROM overview
summary: Pure-Rust radio front-end driver, calibration lifecycle, power domains, PLL tracking gate, and NVS persistence in openmac-phy.
section: phy-hal
order: 10
icon: cpu
audience: developers
status: stable
---

`openmac-phy` replaces Espressif's closed `libphy.a`, `libbtbb.a`, and `librtc.a` archives with pure-Rust front-end calibration, analogue I2C control, power-domain management, and silicon mask ROM patching for ESP32-S3 and ESP32. The crate exposes C-ABI symbols matching `components/esp_phy/` so ESP-IDF, Wi-Fi, [[term:BLE]], and `openmac-sdr` share one hardware radio state.

For the crate inventory and archive replacement summary, see [[concepts/zero-blob-phy|Zero-blob PHY and radio shims]].

## Crate layout and target selection

`openmac-phy` compiles as `#![no_std]` on `xtensa` and bare-metal targets while allowing `std` unit tests on host Linux machines. Conditional compilation selects the chip backend at build time from `openmac-idf-sys` configuration flags.

| Module | File path | Scope |
| --- | --- | --- |
| Root types & calibration modes | `rust/openmac-phy/src/lib.rs` | `EspPhyInitData`, `EspPhyCalibrationData`, `PHY_RF_CAL_*`, and `ESP_CAL_DATA_CHECK_FAIL`. |
| Shared modem & PLL tracking | `rust/openmac-phy/src/common.rs` | `S_PHY_MODEM_FLAG`, `phy_track_pll_pause`, periodic tracking timer, and antenna selection APIs. |
| Power domain & NVS lifecycle | `rust/openmac-phy/src/init.rs` | `esp_phy_enable`, `esp_phy_disable`, `esp_wifi_bt_power_domain_on`, and `"phy"` NVS persistence. |
| Initialisation parameter tables | `rust/openmac-phy/src/init_data.rs` | `phy_init_data` (`EspPhyInitData`) tables for ESP32-S3 and ESP32 capped by `CONFIG_ESP_PHY_MAX_TX_POWER`. |
| Bluetooth baseband & coex | `rust/openmac-phy/src/btbb.rs` | Pure-Rust replacement for `libbtbb.a`: `bt_bb_v2_init_cmplx`, `coex_pti_v2`, RSSI thresholds, and CCA. |
| ESP-IDF override hooks | `rust/openmac-phy/src/override_hooks.rs` | `regi2c` critical sections, SAR power, temperature sensor power, and eFuse MAC readers. |
| Logging bridge | `rust/openmac-phy/src/lib_printf.rs` | `phy_printf` and `rtc_printf` formatters routed to `esp_log_write` at `ESP_LOG_INFO`. |
| ESP32-S3 backend | `rust/openmac-phy/src/esp32s3/` | 165-slot ROM bindings, `0x2e4`-byte `phy_param`, `txiq`/`txdc`/`rxiq` calibration, and `rx_gain`. |
| ESP32 backend | `rust/openmac-phy/src/esp32/` | 107-slot ROM bindings, `PhyEsp32State`, `"2PHY"` calibration payload, and `chip_v7_set_chan_nomac`. |

On host builds where neither `xtensa` nor `target_os = "none"` is active, `lib.rs` compiles both `esp32` and `esp32s3` modules simultaneously so unit tests can exercise both ROM mock layers in one `cargo test` run. On firmware targets, `lib.rs` re-exports only the active target module via `#[cfg(openmac_target_esp32)]` or `#[cfg(openmac_target_esp32s3)]`.

## Core structures and calibration constants

`rust/openmac-phy/src/lib.rs` defines the two C-ABI data structures exchanged between `esp_phy_load_cal_and_init()`, NVS storage, and target `register_chipv7_phy()` implementations, along with the four calibration mode constants.

```rust title="Core structs and calibration constants in rust/openmac-phy/src/lib.rs"
#[repr(C)]
#[derive(Clone, Copy)]
pub struct EspPhyInitData {
    pub params: [u8; 128],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct EspPhyCalibrationData {
    pub version: [u8; 4],
    pub mac: [u8; 6],
    pub opaque: [u8; 1894],
}

pub const PHY_RF_CAL_PARTIAL: u32 = 0;
pub const PHY_RF_CAL_NONE: u32 = 1;
pub const PHY_RF_CAL_FULL: u32 = 2;
pub const ESP_CAL_DATA_CHECK_FAIL: i32 = 1;
```

`EspPhyCalibrationData` occupies `1,904` bytes in total (`4 + 6 + 1,894`). Both `esp32s3` and `esp32` store chip-specific serialised payloads and checksums inside `opaque`, while `esp_phy_load_cal_and_init()` populates `mac` from `esp_efuse_mac_get_default` before calling `register_chipv7_phy()`.

| Constant | Value | Meaning during `register_chipv7_phy` |
| --- | --- | --- |
| `PHY_RF_CAL_PARTIAL` | `0` | Restore saved calibration data and run temperature/DC partial recalibration. |
| `PHY_RF_CAL_NONE` | `1` | Restore saved calibration data without RF transmission if the checksum passes. |
| `PHY_RF_CAL_FULL` | `2` | Run full RX/TX DC, IQ, capacitor bank, and power-control calibration from scratch. |
| `ESP_CAL_DATA_CHECK_FAIL` | `1` | Return code indicating saved calibration verification failed and fresh data must be stored. |

## Modem reference counting and power domains

`rust/openmac-phy/src/common.rs` and `rust/openmac-phy/src/init.rs` coordinate shared hardware clocks, power domains, and mutual exclusion across Wi-Fi, BLE, and IEEE 802.15.4 callers.

```text title="Modem enable and calibration lifecycle"
esp_phy_enable(modem)
  -> phy_lock_acquire() [S_PHY_ACCESS_LOCK]
  -> if phy_get_modem_flag() == 0:
       esp_phy_common_clock_enable() [wifi_bt_common_module_enable]
       if !S_IS_PHY_CALIBRATED -> esp_phy_load_cal_and_init()
       else -> phy_wakeup_init()
       phy_track_pll_init() [ESP32-S3 only, starts esp_timer]
       apply deferred antenna config if phy_ant_need_update()
  -> phy_set_modem_flag(modem)
  -> phy_track_pll() [ESP32-S3 only]
  -> phy_lock_release()
```

Modem activity bits are stored atomically in `S_PHY_MODEM_FLAG` (`AtomicU16` in `.dram1.openmac`):

- `PHY_MODEM_WIFI = 1` tracks the Wi-Fi MAC and `openmac-hal`.
- `PHY_MODEM_BT = 2` tracks the `openmac-ble` controller.
- `PHY_MODEM_IEEE802154 = 4` tracks IEEE 802.15.4 callers when enabled in `sdkconfig`.

`common.rs` exports four C-ABI accessors around `S_PHY_MODEM_FLAG`: `phy_enabled_modem_contains(modem: u32) -> bool`, `phy_set_modem_flag(modem: u32)`, `phy_clr_modem_flag(modem: u32)`, and `phy_get_modem_flag() -> u32`. All four use `Ordering::Relaxed` atomic operations.

When `phy_get_modem_flag() == 0`, `esp_phy_enable(modem)` brings up the first active radio domain in six ordered steps:

1. On `IS_ESP32`, reads `time_us()` and updates `S_PHY_RF_EN_TS` under `S_PHY_RF_EN_TS_LOCK`.
2. Calls `esp_phy_common_clock_enable()` (`wifi_bt_common_module_enable()`).
3. Checks `S_IS_PHY_CALIBRATED.load(Ordering::Acquire)`: runs `esp_phy_load_cal_and_init()` + `store(true, Ordering::Release)` on cold boot, or `phy_wakeup_init()` on warm resume.
4. Calls `coex_bt_high_prio()` on ESP32 targets when Bluetooth is enabled.
5. Starts `phy_track_pll_init()` on ESP32-S3 (`!IS_ESP32`) unless `CONFIG_ESP_PHY_DISABLE_PLL_TRACK` is true.
6. Applies deferred antenna pin routing (`phy_ant_update()` + `phy_ant_clr_update_flag()`) whenever `phy_ant_need_update()` is true, then sets `phy_set_modem_flag(modem)` and invokes `phy_track_pll()`.

When disabling a modem, `esp_phy_disable(modem)` acquires `phy_lock_acquire()`, reads `saved_modem = phy_get_modem_flag()`, and clears `modem` via `phy_clr_modem_flag(modem)`. Only when `saved_modem == modem` (indicating the last active modem just turned off) does it stop the PLL tracking timer (`phy_track_pll_deinit()` on ESP32-S3), call `phy_close_rf()`, power down `TSENS` (`phy_xpd_tsens()` on ESP32-S3), and gate common clocks via `esp_phy_common_clock_disable()`.

`esp_phy_common_clock_enable()` and `esp_phy_common_clock_disable()` forward cleanly to `wifi_bt_common_module_enable()` and `wifi_bt_common_module_disable()` inside `openmac_idf_sys::raw`. Meanwhile, `esp_phy_load_cal_and_init()` registers `phy_close_rf` (plus `phy_xpd_tsens` on ESP32-S3) via `esp_deep_sleep_register_phy_hook()` so deep sleep entry shuts down active analogue blocks automatically.

Coexistence edge cases handled cleanly by `S_PHY_MODEM_FLAG` transitions:

- **Shared clock retention**: Enabling [[term:BLE]] (`PHY_MODEM_BT = 2`) while Wi-Fi (`PHY_MODEM_WIFI = 1`) is already running sets bit `1` atomically (`1 -> 3`) and skips re-running `esp_phy_load_cal_and_init()`, `phy_wakeup_init()`, or duplicate `phy_track_pll_init()` timer creation.
- **Last-modem teardown**: Disabling Wi-Fi while BLE remains active changes `3 -> 2` (`saved_modem != modem`), keeping RF power, PLL tracking timers, and common clocks active until BLE also calls `esp_phy_disable(PHY_MODEM_BT)`.
- **Safe dual-thread wakeup**: Acquiring `S_PHY_ACCESS_LOCK` around both `esp_phy_enable()` and `esp_phy_disable()` prevents concurrent Wi-Fi and BLE tasks from tearing down RF rails mid-initialisation.

### Power domain sequencing and reset

Power-domain control in `esp_wifi_bt_power_domain_on()` and `esp_wifi_bt_power_domain_off()` uses `S_WIFI_BT_PD_LOCK` (`Spinlock`) and `S_WIFI_BT_PD_COUNT` (`AtomicI32` in `.dram1.openmac`). On the `0 -> 1` transition, `esp_wifi_bt_power_domain_on()` performs four ordered register steps:

1. Clears `OPENMAC_RTC_CNTL_WIFI_FORCE_PD` in `RTC_CNTL_DIG_PWC_REG` and waits `10` us via `delay_us(10)`.
2. Calls `wifi_bt_common_module_enable()`, pulses `OPENMAC_MODEM_RESET_FIELD_WHEN_PU` high then low in `openmac_idf_sys::MODEM_RST_EN_REG` (`SYSCON_WIFI_RST_EN_REG` on ESP32-S3, `DPORT_CORE_RST_EN_REG` on ESP32).
3. Clears `OPENMAC_RTC_CNTL_WIFI_FORCE_ISO` in `RTC_CNTL_DIG_ISO_REG`.
4. Calls `wifi_bt_common_module_disable()` so peripheral clock gating stays decoupled until `esp_phy_enable()` enables it.

On the `1 -> 0` transition, `esp_wifi_bt_power_domain_off()` sets `OPENMAC_RTC_CNTL_WIFI_FORCE_ISO` and then `OPENMAC_RTC_CNTL_WIFI_FORCE_PD`. `esp_wifi_power_domain_on()` and `esp_wifi_power_domain_off()` alias directly to the combined Wi-Fi/BT power-domain functions. `esp_phy_modem_init()` and `esp_phy_modem_deinit()` are retained as empty C-ABI hooks for ESP-IDF compatibility.

### Critical sections and locking hierarchy

`openmac-phy` separates short interrupt-masking spinlocks from blocking mutex locks so ISR handlers never sleep on FreeRTOS primitives.

| Lock symbol | Type | Section | Protects |
| --- | --- | --- | --- |
| `S_PHY_ACCESS_LOCK` | `idf::_lock_t` | `.bss` | Full `esp_phy_enable`, `esp_phy_disable`, and `phy_track_pll_timer_callback` sequences. |
| `S_PHY_INT_MUX` | `Spinlock` | `.dram1.openmac` | `phy_enter_critical()` / `phy_exit_critical()` (IRAM-safe critical regions). |
| `S_WIFI_BT_PD_LOCK` | `Spinlock` | `.dram1.openmac` | `S_WIFI_BT_PD_COUNT` power-domain and reset transitions. |
| `S_PLL_TS_LOCK` | `Spinlock` | `.bss` | `S_WIFI_PREV_TS` and `S_BT_PREV_TS` timestamp updates. |
| `S_PHY_RF_EN_TS_LOCK` | `Spinlock` | `.bss` | `S_PHY_RF_EN_TS` timestamp read by `esp_phy_rf_get_on_ts()` on ESP32. |
| `BTBB_LOCK` | `Spinlock` | `.bss` | `BTBB_REF` reference counter in `btbb.rs`. |

Always acquire `phy_lock_acquire()` before calling `phy_param_track_tot()` from task or timer context. `phy_get_lock()` returns `*S_PHY_ACCESS_LOCK.get()` for external callers such as `esp_wifi` or `openmac-hal`. Never call `phy_lock_acquire()` from an interrupt handler, because `_lock_acquire` blocks on a FreeRTOS mutex.

## Reference-counted PLL tracking gate

Background RFPLL and TX-power tracking runs periodically on ESP32-S3 via `phy_track_pll_init()`, which creates an `esp_timer` named `"phy-track-pll-timer"` firing every `PHY_TRACK_PLL_PERIOD_US = CONFIG_ESP_PHY_PLL_TRACK_PERIOD_MS * 1000` microseconds (`1,000,000` us by default). If that timer fires while `openmac-sdr` or `tx-lab` holds a custom [[term:RFPLL]] tune, `phy_param_track_tot()` resets channel calibration state.

`common.rs` prevents those collisions with an atomic reference counter `S_PLL_TRACK_PAUSE_CNT` placed in `.dram1.openmac`:

```rust title="Reference-counted PLL tracking gate in rust/openmac-phy/src/common.rs"
#[no_mangle]
pub extern "C" fn phy_track_pll_pause(pause: bool) {
    if pause {
        S_PLL_TRACK_PAUSE_CNT.fetch_add(1, Ordering::AcqRel);
    } else {
        loop {
            let cur = S_PLL_TRACK_PAUSE_CNT.load(Ordering::Acquire);
            if cur == 0 {
                break;
            }
            if S_PLL_TRACK_PAUSE_CNT
                .compare_exchange_weak(cur, cur - 1, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                break;
            }
        }
    }
}

#[no_mangle]
pub extern "C" fn phy_track_pll_is_paused() -> bool {
    S_PLL_TRACK_PAUSE_CNT.load(Ordering::Acquire) != 0
}
```

Both `phy_track_pll()` and `phy_track_pll_internal()` check `sdkconfig::CONFIG_ESP_PHY_DISABLE_PLL_TRACK || phy_track_pll_is_paused()` at entry and return immediately when paused. The compare-exchange loop in `phy_track_pll_pause(false)` prevents underflow if a mismatched resume call runs while the count is already `0`.

When `phy_track_pll()` runs unpaused, it checks `now - wifi_prev > PHY_TRACK_PLL_PERIOD_US` (when `CONFIG_ESP_WIFI_ENABLED && phy_enabled_modem_contains(1)`) and `now - bt_prev > PHY_TRACK_PLL_PERIOD_US` (when `CONFIG_BT_ENABLED || CONFIG_IEEE802154_ENABLED` and `phy_enabled_modem_contains(2 | 4)`). If either timer expired, `phy_track_pll_internal()` updates `S_WIFI_PREV_TS` / `S_BT_PREV_TS` under `S_PLL_TS_LOCK` and calls `phy_param_track_tot(wifi_track, ble_track)`.

In `openmac-sdr`, `TxFrontendGuard::enter()` calls `phy_track_pll_pause(true)` on entry and `TxFrontendGuard::drop()` calls `phy_track_pll_pause(false)` unconditionally on exit, keeping background tracking suspended even across nested error returns. See [[sdr/tx-lab-and-dac|SDR TX lab and DAC engine]] for the full front-end guard sequence.

## Calibration NVS persistence and deep sleep

When `CONFIG_ESP_PHY_CALIBRATION_AND_DATA_STORAGE` is enabled, `esp_phy_load_cal_and_init()` reads and writes calibration records in NVS namespace `"phy"` (`PHY_NAMESPACE`) using three keys defined in `init.rs`:

| NVS key | Type | Validation check |
| --- | --- | --- |
| `cal_version` | `u32` | Must equal `phy_get_rf_cal_version() & !(1 << 16)`. |
| `cal_mac` | `6`-byte blob | Must match `esp_efuse_mac_get_default(&mut sta_mac)`. |
| `cal_data` | `1,904`-byte blob | Length must equal `size_of::<EspPhyCalibrationData>()`. |

Each NVS API exposes a C-ABI entry point in `init.rs`:

- `esp_phy_load_cal_data_from_nvs(out_cal_data) -> i32`: Opens `"phy"` with `NVS_READONLY` via `load_cal_data_from_nvs_handle()`. Returns `ESP_ERR_INVALID_ARG` if `out_cal_data` is null, `ESP_FAIL` on version or MAC mismatch, `ESP_ERR_INVALID_SIZE` if `cal_mac != 6` or `cal_data != 1904` bytes, or `0` (`ESP_OK`) on success.
- `esp_phy_store_cal_data_to_nvs(cal_data) -> i32`: Opens `"phy"` with `NVS_READWRITE`, writes `cal_data` (`1904` B), retrieves `esp_efuse_mac_get_default()` into `cal_mac`, writes `phy_get_rf_cal_version() & !(1 << 16)` into `cal_version`, and calls `nvs_commit()` before `nvs_close()`.
- `esp_phy_erase_cal_data_in_nvs() -> i32`: Opens `"phy"` with `NVS_READWRITE`, invokes `nvs_erase_all()`, and commits immediately. On host test targets, both load and store hooks return `-1`.

| NVS function (`init.rs`) | Open mode | Keys touched (`PHY_NAMESPACE = "phy"`) | Failure / guard checks |
| --- | --- | --- | --- |
| `esp_phy_load_cal_data_from_nvs` | `NVS_READONLY` | `cal_version`, `cal_mac`, `cal_data` | Rejects null output pointer, mismatched MAC/version (`bit 16` masked), or wrong blob size (`6` / `1904`). |
| `esp_phy_store_cal_data_to_nvs` | `NVS_READWRITE` | `cal_data`, `cal_mac`, `cal_version` | Asserts `esp_efuse_mac_get_default() == 0` before committing flash sector updates. |
| `esp_phy_erase_cal_data_in_nvs` | `NVS_READWRITE` | All keys in `"phy"` | Commits cleanly and closes NVS handle even if erase reports an error. |

During `esp_phy_load_cal_and_init()`:

1. It calls `get_phy_version_str()` and `phy_init_param_set(1)` on ESP32 and ESP32-S3.
2. It allocates `1,904` bytes via `calloc(1, size_of::<EspPhyCalibrationData>())` and retrieves `&phy_init_data` via `esp_phy_get_init_data()`.
3. On ESP32-S3, if `CONFIG_ESP_PHY_ENABLE_USB` is set, it calls `phy_bbpll_en_usb(true)`.
4. If `esp_rom_get_reset_reason(0) == OPENMAC_RESET_REASON_CORE_DEEP_SLEEP`, it forces `cal_mode = PHY_RF_CAL_NONE` (`1`). If `esp_phy_load_cal_data_from_nvs()` returns non-zero, it promotes `cal_mode = PHY_RF_CAL_FULL` (`2`).
5. It writes `sta_mac` into `(*cal_data).mac`, runs `register_chipv7_phy(init_data, cal_data, cal_mode)`, and persists `cal_data` via `esp_phy_store_cal_data_to_nvs()` when `cal_mode != PHY_RF_CAL_NONE && (err != 0 || ret == ESP_CAL_DATA_CHECK_FAIL)`.
6. It releases `init_data`, registers `phy_close_rf` (and `phy_xpd_tsens` on ESP32-S3) via `esp_deep_sleep_register_phy_hook()`, and frees `cal_data`.

## Default `phy_init_data` parameter tables

`rust/openmac-phy/src/init_data.rs` exports `static phy_init_data: EspPhyInitData` in `.dram1.openmac` when `CONFIG_ESP_PHY_INIT_DATA_IN_PARTITION` is not enabled. Both target tables compute `MAX_TX_QDB = CONFIG_ESP_PHY_MAX_TX_POWER * 4` (quarter-dBm units, default `20 * 4 = 80`) and clamp each ceiling via `const fn limit(val, low, high)`:

Both `esp_phy_get_init_data()` and `esp_phy_release_init_data()` operate directly against this static struct without dynamic allocation. Notice that ESP32 clamps tier limits between `[40, tier_max]` (`10.0` dBm minimum floor), whereas ESP32-S3 clamps `[0, rate_max]`.

```rust title="const fn TX ceiling clamp and rate limits in rust/openmac-phy/src/init_data.rs"
const fn limit(val: i64, low: i64, high: i64) -> u8 {
    if val < low { low as u8 } else if val > high { high as u8 } else { val as u8 }
}

const MAX_TX_QDB: i64 = sdkconfig::CONFIG_ESP_PHY_MAX_TX_POWER * 4;
// ESP32-S3 14 rate ceilings (quarter-dBm): [0x50, 0x50, 0x50, 0x4c, 0x4c, 0x48, 0x4c, 0x48, 0x48, 0x44, 0x4a, 0x46, 0x46, 0x42]
// ESP32 6 tier ceilings (quarter-dBm, low = 40): [78, 72, 66, 60, 56, 52]
```

| Target | Parameter byte offsets | Default values / clamping bounds | Role in `register_chipv7_phy_init_param` |
| --- | --- | --- | --- |
| ESP32-S3 | `0..2` | `[0x00, 0x00]` | `init_param_f2` (`0`), `xtal_freq` (`0` = 40 MHz). |
| ESP32-S3 | `2..16` | `limit(MAX_TX_QDB, 0, [0x50..0x42])` | `14` per-rate TX power ceilings (`20.0` dBm down to `16.5` dBm). |
| ESP32-S3 | `16..19` | `[0x00, 0x00, 0x00]` | Feature flags (`feature_104` at byte `18`). |
| ESP32-S3 | `19..61` | `[0xff; 42]` | Copied into `chip7_phy_init_ctrl[42]` (FCC rate tables). |
| ESP32-S3 | `61..70` | `[0xff; 9]` | Copied into `phy_param.raw[0x105..0x10e]`. |
| ESP32-S3 | `70..77` | `[0; 7]` | `spur_param_118`, `11a`, `11c`, `rfpll_flag_11e`, `11f`. |
| ESP32-S3 | `111` | `0x74` (`116`) | Target-specific tuning byte; remaining bytes `0`. |
| ESP32 | `0..2` | `[3, 3]` | `init_param` and `xtal_freq` (`3` in table; `0` = 40 MHz). |
| ESP32 | `2..16` | `[0x05, 0x09, 0x06, ..., 0x00]` | Channel/rate backoff offsets clamped against `ESP32_DEFAULT_PWR_LIMIT`. |
| ESP32 | `32..44` | `[0xfc..0xe0, 0x18, 0x18, 0x18]` | Signed TX power compensation offsets. |
| ESP32 | `44..50` | `limit(MAX_TX_QDB, 40, [78, 72, 66, 60, 56, 52])` | `6` rate-tier power ceilings (`19.5` dBm down to `13.0` dBm). |
| ESP32 | `50..58` | `[0, 1, 1, 2, 2, 3, 4, 5]` | Rate-to-tier index map. |

## Antenna routing and `lib_printf` logging

`common.rs` implements the ESP-IDF antenna control APIs (`esp_phy_set_ant_gpio`, `esp_phy_get_ant_gpio`, `esp_phy_set_ant`, and `esp_phy_get_ant`). `esp_phy_set_ant_gpio()` validates every enabled entry (`gpio_select() == 1`) against `esp_gpio_is_reserved`, configures each selected pin as `GPIO_MODE_OUTPUT` with `GPIO_INTR_DISABLE`, connects `ANT_SEL0_IDX + i` for `i in 0..4` via `esp_rom_gpio_connect_out_signal()`, and caches the struct in `S_PHY_ANT_GPIO_CFG`.

`esp_phy_set_ant()` rejects out-of-range `rx_ant_mode`, `tx_ant_mode`, or `rx_ant_default` enum values and rejects `ESP_PHY_ANT_MODE_AUTO` for TX when RX is not also `AUTO`. `phy_ant_update()` translates the configured mode into target hardware calls (`ant_dft_cfg`, `ant_tx_cfg`, `ant_rx_cfg`):

| `rx_ant_mode` | `rx_ant0` passed | `rx_ant1` passed | `rx_auto` passed | `tx_ant0` passed |
| --- | --- | --- | --- | --- |
| `ESP_PHY_ANT_MODE_ANT0` | `enabled_ant0` | `enabled_ant0` | `false` | `enabled_ant0` (`ANT1` if `tx_ant_mode == ANT1`) |
| `ESP_PHY_ANT_MODE_ANT1` | `enabled_ant1` | `enabled_ant1` | `false` | `enabled_ant1` (or `ant0` unless `tx_ant_mode == ANT1`) |
| `ESP_PHY_ANT_MODE_AUTO` | `enabled_ant0` | `enabled_ant1` | `true` | `enabled_ant0` / `enabled_ant1` |

`phy_ant_update()` derives `def_ant` from `cfg.rx_ant_default == ESP_PHY_ANT_ANT1` and delegates directly to hardware symbols `ant_dft_cfg(def_ant)`, `ant_tx_cfg(tx_ant0)`, and `ant_rx_cfg(rx_auto, rx_ant0, rx_ant1)` implemented in `esp32/reg_i2c.rs` and `esp32s3/reg_i2c.rs`.

If `phy_get_modem_flag() == 0`, `esp_phy_set_ant()` sets `S_PHY_ANT_NEED_UPDATE_FLAG` so `esp_phy_enable()` runs `phy_ant_update()` once clocks are active and clears the flag via `phy_ant_clr_update_flag()`. Otherwise it runs `phy_ant_update()` immediately.

`common.rs` wraps shared static handles (`S_WIFI_PREV_TS`, `S_BT_PREV_TS`, `S_PLL_TIMER`, `S_PHY_ANT_GPIO_CFG`, `S_PHY_ANT_CFG`) in a zero-cost `#[repr(transparent)] struct SyncCell<T>(UnsafeCell<T>)`, ensuring C-ABI structs zero-initialise statically without global mutex allocation.

For timing diagnostics, `init.rs` also exports `esp_phy_rf_get_on_ts() -> i64`, returning `S_PHY_RF_EN_TS` protected by `S_PHY_RF_EN_TS_LOCK` so upper layers know when RF rails powered on.

On firmware builds, `common.rs` also implements `phy_track_pll_timer_callback()` and `phy_track_pll_deinit()`, deleting and cleaning up the `S_PLL_TIMER` `esp_timer` handle cleanly when the last active modem shuts down.

For diagnostics, `rust/openmac-phy/src/lib_printf.rs` exports `phy_printf` and `rtc_printf`. On `xtensa` targets, `lib_printf()` formats variadic C arguments into an `80`-byte stack buffer via `vsnprintf(temp, 79, format, args)`, forces `temp[79] = 0`, strips trailing `\n`, `\r`, and space bytes, and emits non-empty lines through `esp_log_write(ESP_LOG_INFO, tag, "I %s: %s\n", tag, buf)`. Because `vsnprintf` truncates at `79` characters and trailing whitespace strips cleanly, Espressif ROM/PHY log callers never cause stack overflow or double-spaced console newlines. On host test targets, both functions return `0` as no-ops.

:::see-also
- [[phy-hal/esp32s3-phy-and-rom|ESP32-S3 PHY and mask ROM]]
- [[phy-hal/esp32-phy-and-rom|ESP32 PHY and mask ROM]]
- [[phy-hal/rfpll-calibration-and-btbb|RFPLL, calibration, and BT baseband]]
- [[phy-hal/idf-sys-and-mmio|openmac-idf-sys and MMIO]]
:::
