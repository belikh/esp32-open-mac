---
title: openmac-idf-sys and MMIO
summary: Bindgen ESP-IDF C bindings, sdkconfig constant generation, IRAM-safe MMIO with host mocks, Spinlock wrappers, and PHY override hooks.
section: phy-hal
order: 50
icon: code
audience: developers
status: stable
---

`openmac-idf-sys` supplies compile-time `sdkconfig` constants, `bindgen`-generated ESP-IDF C bindings, unified 32-bit MMIO helpers, and `#![no_std]` FreeRTOS primitives (`Spinlock`, `time_us`, `delay_us`) shared across `openmac-phy`, `openmac-hal`, `openmac-ble`, `openmac-sdr`, and `openmac-wifi`.

## Crate surface and target constants

`rust/openmac-idf-sys/src/lib.rs` compiles as `#![no_std]` on `xtensa` and bare-metal targets while allowing `std` test harnesses on Linux hosts. It exports top-level target flags and interrupt constants alongside four submodules (`mmio`, `rtos`, `sdkconfig`, and gated `raw`).

| Symbol (`openmac-idf-sys`) | ESP32-S3 value | ESP32 value | Non-IDF / Host behaviour |
| --- | --- | --- | --- |
| `IS_ESP32` | `false` | `true` | `cfg!(openmac_target_esp32)` |
| `IS_ESP32S3` | `true` | `false` | `cfg!(openmac_target_esp32s3)` |
| `WIFI_PWR_INTR_SOURCE` | `Some(raw::periph_interrupt_t_ETS_WIFI_PWR_INTR_SOURCE as u32)` | `None` | Gated behind `openmac_has_idf_bindings` |
| `RWBLE_INTR_SOURCE` | `Some(raw::periph_interrupt_t_ETS_RWBLE_INTR_SOURCE as u32)` | `None` | Gated behind `openmac_has_idf_bindings` |
| `BT_BB_INTR_SOURCE` | `Some(raw::periph_interrupt_t_ETS_BT_BB_INTR_SOURCE as u32)` | `None` | Gated behind `openmac_has_idf_bindings` |
| `MODEM_RST_EN_REG` | `raw::SYSCON_WIFI_RST_EN_REG` | `raw::DPORT_CORE_RST_EN_REG` | Gated behind `openmac_has_idf_bindings` |

On ESP32 targets (`openmac_target_esp32`), `WIFI_PWR_INTR_SOURCE`, `RWBLE_INTR_SOURCE`, and `BT_BB_INTR_SOURCE` intentionally evaluate to `None` because the original ESP32 interrupt matrix lacks those ESP32-S3-specific peripheral interrupt sources. Callers pattern-match on the `Option<u32>` constants cleanly before allocating interrupt handlers with `esp_intr_alloc`.

`build.rs` inspects `TARGET` and `OPENMAC_IDF_TARGET` at compile time. When `TARGET == "xtensa-esp32-none-elf"` or `OPENMAC_IDF_TARGET == "esp32"`, `build.rs` emits `cargo:rustc-cfg=openmac_target_esp32`; otherwise it defaults to `cargo:rustc-cfg=openmac_target_esp32s3`. Because `WIFI_PWR_INTR_SOURCE`, `RWBLE_INTR_SOURCE`, `BT_BB_INTR_SOURCE`, and `MODEM_RST_EN_REG` depend on `raw::*` types generated from C headers, they compile solely under `#[cfg(openmac_has_idf_bindings)]` so host unit tests compile cleanly without ESP-IDF toolchains.

It declares `cargo:rustc-check-cfg` for `openmac_target_esp32`, `openmac_target_esp32s3`, and `openmac_has_idf_bindings`. Cargo reruns the build script whenever `OPENMAC_CONFIG_DIR`, `OPENMAC_IDF_TARGET`, `OPENMAC_IDF_INCLUDE_FILE`, `IDF_PATH`, or `LIBCLANG_PATH` changes.

## Build-time `sdkconfig.rs` generation

`generate_sdkconfig_rs()` in `build.rs` generates `$OUT_DIR/sdkconfig.rs` unconditionally on every target. Crates read typed `CONFIG_*` constants uniformly during firmware builds and host unit tests without conditional macro boilerplate.

### Complete fallback defaults (`DEFAULT_BOOLS`, `DEFAULT_INTS`, `DEFAULT_STRS`)

When `OPENMAC_CONFIG_DIR` is unset or `sdkconfig.h` is missing, `build.rs` seeds `50` boolean defaults (`DEFAULT_BOOLS`), `10` integer defaults (`DEFAULT_INTS`), and `10` string defaults (`DEFAULT_STRS`):

| Subsystem group | Constant | Fallback default | Purpose |
| --- | --- | --- | --- |
| PHY & coexistence | `CONFIG_ESP_PHY_ENABLED` | `true` | Enables PHY initialisation and RF calibration paths. |
| PHY & coexistence | `CONFIG_ESP_PHY_CALIBRATION_AND_DATA_STORAGE` | `false` | Controls `"phy"` NVS calibration persistence. |
| PHY & coexistence | `CONFIG_ESP_PHY_DEFAULT_INIT_IF_INVALID` | `false` | Controls init-data CRC recovery behaviour. |
| PHY & coexistence | `CONFIG_ESP_PHY_DISABLE_PLL_TRACK` | `false` | Disables periodic `phy_track_pll` timer callbacks. |
| PHY & coexistence | `CONFIG_ESP_PHY_ENABLE_USB` | `false` | Requests `phy_bbpll_en_usb(true)` during PHY bring-up. |
| PHY & coexistence | `CONFIG_ESP_PHY_IMPROVE_RX_11B` | `false` | Toggles 802.11b receive sensitivity adjustments. |
| PHY & coexistence | `CONFIG_ESP_PHY_INIT_DATA_ERROR` / `IN_PARTITION` / `MULTIPLE_INIT_DATA_BIN` | `false` | Selects embedded `phy_init_data` table vs flash partition. |
| PHY & coexistence | `CONFIG_ESP_PHY_PLL_TRACK_DEBUG` / `RECORD_USED_TIME` / `REDUCE_TX_POWER` | `false` | Controls tracking telemetry and brownout power reduction. |
| PHY & coexistence | `CONFIG_BT_ENABLED` / `CONFIG_IEEE802154_ENABLED` / `CONFIG_OPENMAC_BLE_ENABLE` | `false` | Gates Bluetooth baseband and 802.15.4 tracking paths. |
| PHY & coexistence | `CONFIG_ESP_COEX_SW_COEXIST_ENABLE` / `CONFIG_OPENMAC_COEX_*` | `false` | Controls software coexistence, BLE self-test, and PTI policy. |
| Wi-Fi & power mgmt | `CONFIG_ESP_WIFI_ENABLED` / `CONFIG_ESP_WIFI_SOFTAP_SUPPORT` / `CONFIG_LWIP_DHCPS` | `true` | Enables Wi-Fi PHY tracking, SoftAP interfaces, and DHCP server. |
| Wi-Fi & power mgmt | `CONFIG_ESP_WIFI_NVS_ENABLED` / `ENHANCED_LIGHT_SLEEP` / `CONFIG_MAC_BB_PD` | `false` | Gates Wi-Fi NVS flash and baseband power-down sleep hooks. |
| Wi-Fi & power mgmt | `CONFIG_FREERTOS_USE_TICKLESS_IDLE` / `CONFIG_SOC_TEMP_SENSOR_SUPPORTED` | `false` | Controls tickless idle and TSENS register probes. |
| OpenMAC MAC & mesh | `CONFIG_OPENMAC_AMPDU_ENABLE` / `HT_ENABLE` / `HW_CRYPTO_ENABLE` | `true` | Enables TX/RX AMPDU aggregation, HT rates, and CCMP offload. |
| OpenMAC MAC & mesh | `CONFIG_OPENMAC_MESH_DHCP` / `H2E` / `PMF_ENABLE` / `SAE_ENABLE` / `MODE_MESH` | `true` | Enables WPA3-SAE H2E, PMF, and mesh mode by default. |
| OpenMAC MAC & mesh | `CONFIG_OPENMAC_OTA_ENABLE` | `true` | Enables firmware OTA state machine compilation. |
| OpenMAC modes & auth | `CONFIG_OPENMAC_MODE_AP` / `APSTA` / `STA` / `STA_*` / `MESH_GATEWAY` / `ROOT_MODE` / `STATIC_IP` / `BENCH_CLI` / `HT40_ENABLE` / `AP_AUTH_WPA2` | `false` | Disabled in generic host test defaults unless `sdkconfig.h` sets them. |

All `10` integer fallback constants and `10` string fallback constants map as follows:

| Constant (`DEFAULT_INTS` / `DEFAULT_STRS`) | Default value | Subsystem role |
| --- | --- | --- |
| `CONFIG_ESP_PHY_CALIBRATION_MODE` | `0` (`i64`) | Selects partial (`0`), none (`1`), or full (`2`) boot calibration. |
| `CONFIG_ESP_PHY_MAX_TX_POWER` | `20` (`i64`) | Global max TX power ceiling in dBm (`* 4` quarter-dBm inside `init_data.rs`). |
| `CONFIG_ESP_PHY_MAX_WIFI_TX_POWER` | `20` (`i64`) | Wi-Fi rate table TX power cap in dBm. |
| `CONFIG_ESP_PHY_PLL_TRACK_PERIOD_MS` | `1000` (`i64`) | Periodic `phy_track_pll` timer period in milliseconds. |
| `CONFIG_OPENMAC_MESH_BEACON_INTERVAL_TU` / `CHANNEL` | `100` / `1` (`i64`) | Default mesh beacon interval (TU) and radio channel. |
| `CONFIG_OPENMAC_MESH_PING_COUNT` / `INTERVAL_MS` | `0` / `1000` (`i64`) | Optional periodic mesh ping count and interval. |
| `CONFIG_OPENMAC_OTA_CONFIRM_DELAY_S` / `PORT` | `8` / `8080` (`i64`) | OTA rollback confirmation window and HTTP listen port. |
| `CONFIG_OPENMAC_AP_SSID` / `MESH_ID` / `MESH_PASSPHRASE` | `"openmac-ap"` / `"openmac-mesh"` / `"openmac-test-mesh"` | Default AP and mesh identifiers for host compilation. |
| `CONFIG_OPENMAC_MESH_IP` / `NETMASK` | `"192.168.10.2"` / `"255.255.255.0"` | Default mesh static address fallback. |
| `CONFIG_OPENMAC_AP_PASSPHRASE` / `STA_SSID` / `STA_PASSPHRASE` / `OTA_TOKEN` / `MESH_PING_TARGET` | `""` | Empty strings until supplied by project `sdkconfig`. |

### `sdkconfig.h` parsing algorithm

When `$OPENMAC_CONFIG_DIR/sdkconfig.h` is present on disk, `build.rs` emits `cargo:rerun-if-changed` for that file and applies four deterministic parsing steps:

1. Resets all `50` entries in `bools` to `false`, because ESP-IDF omits disabled boolean options from `sdkconfig.h` rather than writing `#define CONFIG_X 0`.
2. Scans every line matching `#define CONFIG_*`, skipping symbols lacking a value.
3. Parses quoted values (`"..."`) into `strs`, hexadecimal integers (`0x` or `0X`, stripping trailing `u`, `U`, `l`, `L` suffixes) into `ints`, and signed decimal integers (also stripping `u/U/l/L`) into `bools` (`n != 0`) or `ints`.
4. Emits `pub const CONFIG_*: bool | i64 | &str` items into `$OUT_DIR/sdkconfig.rs` in sorted `BTreeMap` order while skipping duplicates already emitted in an earlier map.

By storing integers and strings in separate sorted maps (`BTreeMap<String, ...>`), generated `sdkconfig.rs` output stays byte-for-byte deterministic across rebuilds and avoids invalid Rust syntax when Kconfig switches between boolean and numeric representations across ESP-IDF updates.

## Bindgen ESP-IDF header pipeline

On `xtensa-*` and `riscv32*` targets, CMake passes `OPENMAC_IDF_INCLUDE_FILE` containing every semicolon-delimited ESP-IDF header directory used by the build. When that file exists, `build.rs` activates `cargo:rustc-cfg=openmac_has_idf_bindings` and invokes `generate_idf_bindings()`.

### Clang toolchain discovery and wrapper header

If `LIBCLANG_PATH` is unset or empty, `ensure_libclang_path()` checks `$HOME/.espup/esp-clang` before starting `bindgen::Builder`. `build.rs` selects Clang's cross-compilation triple cleanly by Cargo `TARGET`:

| Cargo `TARGET` | Clang `--target` argument | Chip family |
| --- | --- | --- |
| `xtensa-esp32-none-elf` | `--target=xtensa-esp32-none-elf` | Original ESP32 Xtensa LX6 |
| `xtensa-esp32s3-none-elf` | `--target=xtensa-esp32s3-none-elf` | ESP32-S3 Xtensa LX7 |
| `riscv32imac-unknown-none-elf` | `--target=riscv32` | Future RISC-V ESP32 variants |

`$OUT_DIR/idf_wrapper.h` aggregates public and private ESP-IDF headers so Rust crates receive exact ABI struct layouts and enum values without writing manual C shims:

- **Core ESP-IDF & ROM**: `sdkconfig.h`, `esp_err.h`, `esp_intr_alloc.h`, `esp_timer.h`, `esp_heap_caps.h`, `esp_log.h`, `esp_rom_sys.h`, `esp_rom_gpio.h`, `esp_rom_crc.h`, `esp_system.h`, `esp_sleep.h`, `nvs.h`, `driver/gpio.h`, `hal/efuse_hal.h`.
- **Wi-Fi, PHY & private hardware**: `esp_wifi_types.h`, `esp_wifi.h`, `esp_phy_init.h`, `esp_phy.h`, `esp_mac.h`, `esp_private/esp_sleep_internal.h`, `esp_private/periph_ctrl.h`, `esp_private/adc_share_hw_ctrl.h`, `esp_private/regi2c_ctrl.h`, `esp_private/sar_periph_ctrl.h`, `esp_private/esp_gpio_reserve.h`.
- **SoC register & target ROM headers**: `soc/gpio_sig_map.h`, `soc/interrupts.h`, `soc/periph_defs.h`, `soc/rtc_cntl_reg.h`, `soc/rtc_periph.h`, `soc/soc_caps.h`, plus `esp32/rom/ets_sys.h` + `soc/dport_reg.h` (ESP32) or `esp32s3/rom/ets_sys.h` + `soc/syscon_reg.h` (ESP32-S3).
- **Concurrency & networking**: `sys/lock.h`, `xtensa_api.h`, `freertos/FreeRTOS.h`, `freertos/task.h`, `freertos/queue.h`, `freertos/semphr.h`, `lwip/inet.h`, `lwip/sockets.h`.

Because `bindgen` omits C preprocessor macros built from bit-shift expressions or target casts, `idf_wrapper.h` defines four `static const uint32_t` bridge symbols consumed by `openmac-phy/src/init.rs`:

```c title="Static macro-bridging constants generated in idf_wrapper.h"
static const uint32_t OPENMAC_RTC_CNTL_WIFI_FORCE_PD = RTC_CNTL_WIFI_FORCE_PD;
static const uint32_t OPENMAC_RTC_CNTL_WIFI_FORCE_ISO = RTC_CNTL_WIFI_FORCE_ISO;
static const uint32_t OPENMAC_MODEM_RESET_FIELD_WHEN_PU = MODEM_RESET_FIELD_WHEN_PU;
static const uint32_t OPENMAC_RESET_REASON_CORE_DEEP_SLEEP = RESET_REASON_CORE_DEEP_SLEEP;
```

### Curated `bindgen` allowlists

To keep `$OUT_DIR/idf_bindings.rs` small and `#![no_std]` (`use_core()`, `ctypes_prefix("core::ffi")`, `generate_comments(false)`, `layout_tests(false)`), `build.rs` restricts codegen via three explicit regex allowlists:

| Allowlist | Bound ESP-IDF / FreeRTOS / lwIP symbols |
| --- | --- |
| `allowlist_function` | Timers & logging (`esp_timer_*`, `esp_log_write`, `esp_rom_delay_us`, `ets_delay_us`), interrupts & GPIO (`esp_intr_*`, `esp_rom_route_intr_matrix`, `gpio_config`, `esp_rom_gpio_connect_out_signal`, `esp_gpio_is_reserved`, `xt_set_interrupt_handler`, `xt_ints_on`), analogue/power (`regi2c_*`, `sar_periph_ctrl_pwdet_power_*`, `temperature_sensor_power_*`, `temp_sensor_get_raw_value`, `adc2_wifi_acquire`, `wifi_bt_common_module_*`, `periph_module_*`), eFuse & NVS (`efuse_hal_*`, `esp_efuse_mac_get_default`, `esp_read_mac`, `esp_deep_sleep_register_phy_hook`, `esp_rom_get_reset_reason`, `esp_reset_reason`, `nvs_*`), locks & heap (`_lock_acquire/release`, `heap_caps_*`), FreeRTOS (`xPort*`, `vPort*`, `xTask*`, `ulTaskGenericNotifyTake`, `xQueue*`, `uxQueue*`, `_frxt_setup_switch`), and sockets/CRC (`esp_rom_crc32_le`, `lwip_socket`, `lwip_sendto`, `lwip_close`, `ip4addr_aton`). |
| `allowlist_type` | `esp_err_t`, `esp_log_level_t`, `esp_timer_*`, `esp_reset_reason_t`, `esp_phy_*`, `esp_mac_type_t`, `intr_handle*`, `gpio_*`, `nvs_*`, `_lock_t`, `portMUX_TYPE`, `spinlock_t`, `TaskHandle_t`, `QueueHandle_t`, `SemaphoreHandle_t`, `BaseType_t`, `UBaseType_t`, `TickType_t`, `eNotifyAction`, `wifi_csi_*`, `sockaddr*`, `in_addr`, `socklen_t`, `periph_*`, `xt_handler`. |
| `allowlist_var` | `ESP_OK`, `ESP_FAIL`, `ESP_ERR_*`, `ESP_RST_BROWNOUT`, `ESP_INTR_FLAG_*`, `ESP_MAC_*`, `OPENMAC_*`, `MALLOC_CAP_*`, `portTICK_PERIOD_MS`, `configTICK_RATE_HZ`, `pdTRUE`, `pdFALSE`, `AF_INET`, `SOCK_DGRAM`, `IPPROTO_UDP`, `eIncrement`, `PERIPH_WIFI_MODULE`, `PERIPH_BT_MODULE`, `ETS_*_INTR_SOURCE`, `ETS_WMAC_INUM`, `PHY_MODEM_*`, `RTC_CNTL_DIG_*`, `SYSCON_WIFI_RST_EN_REG`, `DPORT_CORE_RST_EN_REG`, `ANT_SEL0_IDX`, `SOC_PM_*`, `SOC_PHY_*`, `SOC_DEEP_SLEEP_SUPPORTED`, `NVS_READONLY`, `NVS_READWRITE`, `GPIO_*`. |

`build.rs` reads each line in `OPENMAC_IDF_INCLUDE_FILE`, splits on `;`, skips non-existent directories, prepends `OPENMAC_CONFIG_DIR` when set, and supplies every valid path as `-I<dir>` to libclang.

| Consuming crate | Primary `openmac_idf_sys::raw` dependencies |
| --- | --- |
| `openmac-phy` | `regi2c_*`, `sar_periph_ctrl_*`, `temperature_sensor_*`, `efuse_hal_*`, `nvs_*`, `esp_timer_*`, `esp_deep_sleep_register_phy_hook`, `OPENMAC_*` macros. |
| `openmac-hal` | `xPortEnterCriticalTimeout`, `vPortExitCritical`, `xPortInIsrContext`, `esp_intr_alloc`, `ETS_WIFI_MAC_INTR_SOURCE`, `PERIPH_WIFI_MODULE`, `wifi_csi_*`. |
| `openmac-ble` | `ETS_RWBLE_INTR_SOURCE`, `ETS_BT_BB_INTR_SOURCE`, `PERIPH_BT_MODULE`, `esp_intr_alloc`, `xTask*`, `xQueue*`. |
| `openmac-sdr` | `heap_caps_calloc`, `MALLOC_CAP_SPIRAM`, `MALLOC_CAP_8BIT`, `esp_timer_get_time`, `esp_rom_delay_us`. |
| `openmac-wifi` | `xQueue*`, `xTaskGenericNotify`, `ulTaskGenericNotifyTake`, `lwip_socket`, `lwip_sendto`, `ip4addr_aton`, `sockaddr_in`. |

## Unified 32-bit MMIO and host mocks

`rust/openmac-idf-sys/src/mmio.rs` exposes five `#[inline(always)]` unsafe 32-bit accessors annotated with `#[cfg_attr(target_arch = "xtensa", link_section = ".iram1.openmac")]` so interrupt service routines and critical sections run reliably even during SPI flash write or cache-disable operations.

| Function | Signature | Target execution | Host test execution |
| --- | --- | --- | --- |
| `read32` | `unsafe fn read32(addr: u32) -> u32` | `core::ptr::read_volatile(addr as *const u32)`. | Looks up `addr` in `thread_local` `MOCK.regs` (returns `0` if unwritten). |
| `write32` | `unsafe fn write32(addr: u32, val: u32)` | `core::ptr::write_volatile(addr as *mut u32, val)`. | Inserts `(addr, val)` into `MOCK.regs` and appends `(addr, val)` to `MOCK.writes`. |
| `set_bits32` | `unsafe fn set_bits32(addr: u32, mask: u32)` | Reads `addr`, ORs `mask`, writes back. | Calls `read32` then `write32`, logging the write. |
| `clear_bits32` | `unsafe fn clear_bits32(addr: u32, mask: u32)` | Reads `addr`, clears `!mask`, writes back. | Calls `read32` then `write32`, logging the write. |
| `rmw32` | `unsafe fn rmw32(addr: u32, clear_mask: u32, set_mask: u32)` | Writes `(read32(addr) & !clear_mask) | set_mask`. | Calls `read32` then `write32`, logging the write. |

:::warning Never use RMW helpers on W1C status clear registers
`set_bits32`, `clear_bits32`, and `rmw32` read the register first and write back unchanged bits. For Write-1-to-Clear (W1C) interrupt registers in `openmac-hal` or `openmac-ble`, always call `write32(addr, bits_to_clear)` directly so unrelated pending flags are not cleared accidentally.
:::

On host test targets (`not(any(target_arch = "xtensa", target_os = "none"))`), `mmio::host_mock` wraps `MockMmio { regs: BTreeMap<u32, u32>, writes: Vec<(u32, u32)> }` inside a `thread_local!` `RefCell`. Because every thread owns an independent mock register map and ordered write vector, `cargo test` runs hardware unit suites in parallel without cross-test interference:

| Host helper | Behaviour |
| --- | --- |
| `mock_reset()` | Clears both `regs` and `writes` before starting a unit test. |
| `mock_set_reg(addr, val)` | Pre-populates a simulated hardware status word without appending to `writes`. |
| `mock_get_reg(addr)` | Reads current mock state without recording a bus transaction. |
| `mock_writes()` | Clones the full chronological `Vec<(u32, u32)>` sequence of register writes emitted by code under test. |

Placing `read32`, `write32`, `set_bits32`, `clear_bits32`, and `rmw32` inside `.iram1.openmac` with `#[inline(always)]` guarantees zero SPI-flash cache dependencies when Wi-Fi MAC interrupts (`wifi_interrupt_handler`), [[term:BLE]] timing ISRs, or `openmac-phy` RX gain updates execute concurrently with flash NVS commits.

```rust title="Host unit test verification using mmio::host_mock"
mmio::mock_reset();
unsafe {
    mmio::write32(0x6003_3000, 0x1234_5678);
    mmio::set_bits32(0x6003_3000, 0x8000_0000);
    mmio::clear_bits32(0x6003_3000, 0x0000_0008);
    assert_eq!(mmio::read32(0x6003_3000), 0x9234_5670);
}
assert_eq!(mmio::mock_writes().len(), 3);
```

## FreeRTOS Spinlock and time helpers

`rust/openmac-idf-sys/src/rtos.rs` provides minimal `#![no_std]` FreeRTOS ABI wrappers avoiding `alloc` or `std` dependencies.

### `Spinlock` binary compatibility

`Spinlock` wraps `UnsafeCell<[u32; 2]>` with `#[repr(C)]`, matching ESP-IDF's `portMUX_TYPE` (`spinlock_t`: `{ owner: u32, count: u32 }`). `Spinlock::new()` is a `const fn` initialising `[0xB33F_FFFF, 0]`, identical to ESP-IDF's `SPINLOCK_INITIALIZER`.

- On firmware builds (`openmac_has_idf_bindings`), `enter()` and `exit()` reside in `.iram1.openmac` and invoke `xPortEnterCriticalTimeout(..., -1)` (infinite spin wait, interrupt level masked) and `vPortExitCritical(...)`.
- On host builds without IDF bindings, both `enter()` and `exit()` compile to zero-cost no-ops so callers can share identical guard code on Linux.

```rust title="ABI-compatible Spinlock layout in rust/openmac-idf-sys/src/rtos.rs"
#[repr(C)]
pub struct Spinlock {
    inner: UnsafeCell<[u32; 2]>,
}

unsafe impl Sync for Spinlock {}

impl Spinlock {
    pub const fn new() -> Self {
        Self { inner: UnsafeCell::new([0xB33F_FFFF, 0]) }
    }
}
```

### Delays, microsecond clock, and queue constants

`rtos.rs` exports two timing helpers and six FreeRTOS constants used directly by `openmac-hal`, `openmac-phy`, and `openmac-sdr`:

- **`delay_us(us: u32)`**: Placed in `.iram1.openmac`; forwards to `esp_rom_delay_us(us)` when IDF bindings are present and compiles cleanly to a discarded argument on host targets.
- **`time_us() -> i64`**: Reads `esp_timer_get_time()` on hardware and reads `MOCK_TIME_US` (`AtomicI64`, `Ordering::Relaxed`) on host tests, controlled deterministically through `mock_set_time_us(us)`.
- **FreeRTOS queue constants**: `QUEUE_TYPE_BASE = 0`, `QUEUE_TYPE_MUTEX = 1`, `QUEUE_TYPE_BINARY_SEMAPHORE = 3`, `QUEUE_SEND_TO_BACK = 0`, `PD_FALSE = 0`, and `PD_TRUE = 1`.

## PHY override hooks (`override_hooks.rs`)

`rust/openmac-phy/src/override_hooks.rs` replaces ESP-IDF's `components/esp_phy/src/phy_override.c`, connecting analogue I2C locking, SAR power detectors, internal temperature sensors, and eFuse queries from `openmac-phy` back into ESP-IDF shared drivers via `openmac_idf_sys::raw`.

| C-ABI symbol (`override_hooks.rs`) | Placement | Backing IDF driver / Behaviour |
| --- | --- | --- |
| `include_esp_phy_override()` | `.text` | Empty C-ABI linker anchor forcing `override_hooks.o` linkage when referenced. |
| `set_xpd_sar(en: bool)` | `.text` | Swaps `S_WIFI_ADC_XPD_FLAG` (`AtomicBool`) and calls `sar_periph_ctrl_pwdet_power_acquire()` or `release()` only on state change. |
| `phy_i2c_enter_critical()` | `.iram1.openmac` | Calls `regi2c_enter_critical()` to serialise analogue I2C access with Wi-Fi/ADC tasks. |
| `phy_i2c_exit_critical()` | `.iram1.openmac` | Calls `regi2c_exit_critical()`. |
| `phy_set_pwdet_power(en: bool)` | `.text` | Guarded by `CONFIG_SOC_TEMP_SENSOR_SUPPORTED`; tracks `S_WIFI_PWDET_XPD_FLAG` (`AtomicBool`) around `sar_periph_ctrl_pwdet_power_*`. |
| `phy_set_tsens_power(en: bool)` | `.iram1.openmac` | Guarded by `CONFIG_SOC_TEMP_SENSOR_SUPPORTED`; tracks `S_WIFI_TSENS_XPD_FLAG` around `temperature_sensor_power_acquire()`/`release()`. |
| `phy_get_tsens_value() -> i16` | `.text` | Returns `temp_sensor_get_raw_value(null_mut())` when `CONFIG_SOC_TEMP_SENSOR_SUPPORTED` is set, or `0` otherwise. |
| `esp_phy_efuse_get_mac(mac: *mut u8)` | `.text` | Forwards to `efuse_hal_get_mac(mac)`. |
| `esp_phy_efuse_get_chip_ver_pkg() -> u32` | `.text` | Returns `efuse_hal_get_chip_ver_pkg()` (`0` if IDF bindings absent). |

```rust title="Idempotent atomic power-rail guards in rust/openmac-phy/src/override_hooks.rs"
#[cfg_attr(target_arch = "xtensa", link_section = ".dram1.openmac")]
static S_WIFI_ADC_XPD_FLAG: AtomicBool = AtomicBool::new(false);
#[cfg_attr(target_arch = "xtensa", link_section = ".dram1.openmac")]
static S_WIFI_PWDET_XPD_FLAG: AtomicBool = AtomicBool::new(false);
#[cfg_attr(target_arch = "xtensa", link_section = ".dram1.openmac")]
static S_WIFI_TSENS_XPD_FLAG: AtomicBool = AtomicBool::new(false);
```

Storing those three power booleans in `.dram1.openmac` and gating transitions with `AtomicBool::swap(en, Ordering::Relaxed) == en` guarantees idempotency: repeated `enable` or `disable` calls from `esp32s3::cal` never over-increment or underflow ESP-IDF's SAR or temperature-sensor reference counts. Calling `phy_i2c_enter_critical()` and `phy_i2c_exit_critical()` from `.iram1.openmac` ensures Wi-Fi/ADC analogue I2C locking remains safe across flash cache suspension.

:::see-also
- [[phy-hal/overview|PHY and Mask ROM overview]]
- [[phy-hal/esp32s3-phy-and-rom|ESP32-S3 PHY and mask ROM]]
- [[phy-hal/esp32-phy-and-rom|ESP32 PHY and mask ROM]]
- [[develop/build-and-test|Build and test]]
:::
