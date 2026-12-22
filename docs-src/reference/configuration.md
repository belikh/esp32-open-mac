---
title: Configuration reference
summary: Kconfig symbols, sdkconfig defaults, partition layout, build environment variables, SVD patch registers, and ESPHome options.
section: reference
order: 10
icon: sliders
audience: developers
status: stable
---

Set startup firmware options through `idf.py menuconfig`, `sdkconfig.defaults*`, environment variables, or ESPHome YAML. All Kconfig symbols below are verified against `main/Kconfig` and `components/*/Kconfig`.

## OpenMAC Kconfig options

`main/Kconfig` defines the project configuration menu under `OpenMAC Network & Mesh Configuration`. The files `components/80211_mac_rust/Kconfig`, `components/wifi_provisioning/Kconfig`, and `components/wpa_supplicant/Kconfig` define no symbols.

### General Wi-Fi and crypto

| Option | Type | Default | Description |
| --- | --- | --- | --- |
| `OPENMAC_DEFAULT_MODE` (choice) | choice | `CONFIG_OPENMAC_MODE_MESH=y` | Kconfig choice emitting `CONFIG_OPENMAC_MODE_MESH`, `CONFIG_OPENMAC_MODE_STA`, `CONFIG_OPENMAC_MODE_AP`, or `CONFIG_OPENMAC_MODE_APSTA`. |
| `CONFIG_OPENMAC_MESH_CHANNEL` | int (1 to 13) | `1` | Initial 2.4 GHz primary channel at startup. |
| `CONFIG_OPENMAC_HT_ENABLE` | bool | `y` | Enables 802.11n HT capabilities, MCS0 to MCS7 rate control, and HT IEs. |
| `CONFIG_OPENMAC_HT40_ENABLE` | bool | `n` | Enables 40 MHz HT40 bandwidth when `OPENMAC_HT_ENABLE` is set. |
| `CONFIG_OPENMAC_AMPDU_ENABLE` | bool | `y` | Enables TX A-MPDU aggregation and RX Block Ack reordering when `OPENMAC_HT_ENABLE` is set. |
| `CONFIG_OPENMAC_HW_CRYPTO_ENABLE` | bool | `y` | Uses hardware CCMP-128 key slots for unicast STA and SoftAP data with software fallback. Four-address mesh data always uses software CCMP. |
| `CONFIG_OPENMAC_BENCH_CLI` | bool | `y` | Enables the non-blocking serial and remote bench CLI parser. |

### 802.11s mesh

| Option | Type | Default | Description |
| --- | --- | --- | --- |
| `CONFIG_OPENMAC_MESH_ID` | string | `"openmac-mesh"` | Mesh ID (up to 32 bytes) advertised in beacons and matched during peering. |
| `CONFIG_OPENMAC_MESH_SAE_ENABLE` | bool | `y` | Enables IEEE 802.11s [[term:SAE]] Group 19 authentication, [[term:AMPE]] AES-SIV, and [[term:CCMP-128]]. |
| `CONFIG_OPENMAC_MESH_PASSPHRASE` | string | `"openmac-test-mesh"` | Pre-shared SAE passphrase. Depends on `OPENMAC_MESH_SAE_ENABLE`. Override before deployment. |
| `CONFIG_OPENMAC_MESH_H2E` | bool | `y` | Uses SAE Hash-to-Element when initiating peering while accepting Hunting-and-Pecking peers. Depends on `OPENMAC_MESH_SAE_ENABLE`. |
| `CONFIG_OPENMAC_MESH_PMF_ENABLE` | bool | `y` | Enables [[term:PMF]] with CCMP-128 for unicast and BIP-CMAC-128 for broadcast HWMP frames. Depends on `OPENMAC_MESH_SAE_ENABLE`. |
| `CONFIG_OPENMAC_MESH_BEACON_INTERVAL_TU` | int (20 to 1000) | `100` | Mesh beacon interval in TU (`1 TU = 1024 us`). |
| `CONFIG_OPENMAC_MESH_ROOT_MODE` | bool | `n` | Advertises proactive [[term:HWMP]] Root Announcements ([[term:RANN]]). |
| `CONFIG_OPENMAC_MESH_RANN_INTERVAL_MS` | int (500 to 60000) | `5000` | Interval between proactive RANN frames in milliseconds. Depends on `OPENMAC_MESH_ROOT_MODE`. |
| `OPENMAC_MESH_IP_MODE` (choice) | choice | `CONFIG_OPENMAC_MESH_STATIC_IP=y` | Kconfig choice emitting `CONFIG_OPENMAC_MESH_STATIC_IP` or `CONFIG_OPENMAC_MESH_DHCP`. `sdkconfig.defaults` sets `CONFIG_OPENMAC_MESH_DHCP=y`. |
| `CONFIG_OPENMAC_MESH_IP` | string | `"192.168.10.2"` | Static IPv4 address for the mesh netif. Depends on `OPENMAC_MESH_STATIC_IP`. |
| `CONFIG_OPENMAC_MESH_NETMASK` | string | `"255.255.255.0"` | Static IPv4 netmask for the mesh netif. Depends on `OPENMAC_MESH_STATIC_IP`. |
| `CONFIG_OPENMAC_MESH_GATEWAY` | string | `"192.168.10.1"` | Static IPv4 gateway for the mesh netif. Depends on `OPENMAC_MESH_STATIC_IP`. |
| `CONFIG_OPENMAC_MESH_PING_TARGET` | string | `""` | Optional IPv4 address pinged automatically when the mesh link comes up. Empty disables self-test ping. |
| `CONFIG_OPENMAC_MESH_PING_COUNT` | int (0 to 1000) | `20` | ICMP echo count per ping session (`0` for infinite). |
| `CONFIG_OPENMAC_MESH_PING_INTERVAL_MS` | int (50 to 10000) | `500` | Interval between ICMP echo requests in milliseconds. |

### Default STA and SoftAP

| Option | Type | Default | Description |
| --- | --- | --- | --- |
| `CONFIG_OPENMAC_STA_SSID` | string | `"openmac-sta"` | Default station SSID. |
| `CONFIG_OPENMAC_STA_PASSPHRASE` | string | `""` | Default station passphrase. Empty selects open authentication. |
| `OPENMAC_STA_AUTH` (choice) | choice | `CONFIG_OPENMAC_STA_AUTH_AUTO=y` | Kconfig choice emitting `CONFIG_OPENMAC_STA_AUTH_AUTO`, `OPENMAC_STA_AUTH_OPEN`, `OPENMAC_STA_AUTH_WPA2`, or `OPENMAC_STA_AUTH_WPA3`. |
| `CONFIG_OPENMAC_STA_AUTO_CONNECT` | bool | `n` | Connects STA automatically at boot in STA or AP+STA mode. |
| `CONFIG_OPENMAC_AP_SSID` | string | `"esp32-open-mac"` | Default SoftAP SSID. |
| `CONFIG_OPENMAC_AP_PASSPHRASE` | string | `""` | Default SoftAP passphrase. Empty selects open authentication. |
| `OPENMAC_AP_AUTH` (choice) | choice | `CONFIG_OPENMAC_AP_AUTH_OPEN=y` | Kconfig choice emitting `CONFIG_OPENMAC_AP_AUTH_OPEN` or `CONFIG_OPENMAC_AP_AUTH_WPA2`. |

### Coexistence, BLE, and PTI

| Option | Type | Default | Description |
| --- | --- | --- | --- |
| `CONFIG_OPENMAC_BLE_ENABLE` | bool | `y` on S3, `n` otherwise | Enables the pure-Rust RW-BLE 5.0 controller. Stays idle at boot until started via CLI or API. |
| `CONFIG_OPENMAC_COEX_PTI_ENABLE` | bool | `y` on S3, `n` otherwise | Programs ESP32-S3 hardware [[term:PTI]] registers for RX, auto-ACK, idle, and per-frame TX arbitration. |
| `OPENMAC_COEX_PREFER` (choice) | choice | `CONFIG_OPENMAC_COEX_PREFER_BALANCE=y` | Kconfig choice emitting `CONFIG_OPENMAC_COEX_PREFER_BALANCE`, `WIFI`, or `BT`. Depends on `ESP_COEX_SW_COEXIST_ENABLE`. |
| `CONFIG_OPENMAC_COEX_BLE_SELF_TEST` | bool | `n` | Starts a VHCI BLE advertiser and scanner self-test. Depends on `IDF_TARGET_ESP32S3 && BT_ENABLED && BT_CONTROLLER_ONLY`. |

### OTA and remote control

| Option | Type | Default | Description |
| --- | --- | --- | --- |
| `CONFIG_OPENMAC_OTA_ENABLE` | bool | `y` | Starts the HTTP/1.1 A/B OTA and remote CLI server. |
| `CONFIG_OPENMAC_OTA_PORT` | int (1 to 65535) | `8080` | TCP port for the OTA and remote command server. |
| `CONFIG_OPENMAC_OTA_TOKEN` | string | `""` | Optional `X-OTA-Token` secret checked in constant time on `POST /ota`, `/ota/confirm`, `/cmd`, and `/reboot`. |
| `CONFIG_OPENMAC_OTA_CONFIRM_DELAY_S` | int (3 to 120) | `8` | Delay after IP up before calling `esp_ota_mark_app_valid_cancel_rollback()`. |

:::warning
Change `CONFIG_OPENMAC_MESH_PASSPHRASE` from `openmac-test-mesh` and set `CONFIG_OPENMAC_OTA_TOKEN` before you deploy hardware outside an isolated bench.
:::

## Component Kconfig options

### Bluetooth stub (`components/bt/Kconfig`)

| Option | Type | Default | Description |
| --- | --- | --- | --- |
| `CONFIG_BT_ENABLED` | bool | `n` | Disables the proprietary Espressif Bluetooth stack. OpenMAC uses `openmac-ble`. |
| `CONFIG_BT_CONTROLLER_ONLY` | bool | `n` | Legacy controller-only flag. Depends on `BT_ENABLED`. |

### PHY (`components/esp_phy/Kconfig`)

All symbols below apply when `CONFIG_ESP_PHY_ENABLED` is `y` (default `y` if `SOC_PHY_SUPPORTED`).

| Option | Type | Default | Description |
| --- | --- | --- | --- |
| `CONFIG_ESP_PHY_CALIBRATION_AND_DATA_STORAGE` | bool | `y` | Stores PHY calibration data in NVS. |
| `CONFIG_ESP_PHY_INIT_DATA_IN_PARTITION` | bool | `n` | Loads PHY init data from the `phy_init` partition instead of embedding it. |
| `CONFIG_ESP_PHY_DEFAULT_INIT_IF_INVALID` | bool | `n` | Restores default PHY init data if partition data fails checks. Depends on `ESP_PHY_INIT_DATA_IN_PARTITION`. |
| `CONFIG_ESP_PHY_MAX_WIFI_TX_POWER` | int (10 to 20) | `20` | Maximum Wi-Fi TX power in dBm. Mirrored by hidden `CONFIG_ESP_PHY_MAX_TX_POWER`. |
| `CONFIG_ESP_PHY_MAC_BB_PD` | bool | `n` | Powers down MAC and baseband when PHY is disabled. Depends on `SOC_PM_SUPPORT_MAC_BB_PD && FREERTOS_USE_TICKLESS_IDLE`. |
| `CONFIG_ESP_PHY_REDUCE_TX_POWER` | bool | `n` | Reduces TX power on brownout reset. Depends on `ESP_BROWNOUT_DET`. |
| `CONFIG_ESP_PHY_ENABLE_USB` | bool | `y` on C3/S3/USB console | Keeps the USB PHY active when Wi-Fi initialises. |
| `ESP_PHY_CALIBRATION_MODE` (choice) / `CONFIG_ESP_PHY_CALIBRATION_MODE` | choice / int | `PARTIAL` (`0`) | Kconfig choice emitting `CONFIG_ESP_PHY_RF_CAL_PARTIAL` (`0`), `NONE` (`1`), or `FULL` (`2`), mirrored by integer `CONFIG_ESP_PHY_CALIBRATION_MODE`. |
| `CONFIG_ESP_PHY_IMPROVE_RX_11B` | bool | `n` | Trades OFDM RX sensitivity for stronger 802.11b reception. |
| `CONFIG_ESP_PHY_PLL_TRACK_PERIOD_MS` | int | `1000` | PLL tracking period in milliseconds. |
| `CONFIG_ESP_PHY_PLL_TRACK_DEBUG` | bool | `n` | Logs PLL tracking events. |
| `CONFIG_ESP_PHY_RECORD_USED_TIME` | bool | `n` | Tracks total PHY active time. |
| `CONFIG_ESP_PHY_IRAM_OPT` | bool | `y` | Places frequent PHY functions in IRAM. |
| `CONFIG_ESP_PHY_DEBUG` | bool | `n` | Enables experimental PHY debug sub-options. |
| `CONFIG_ESP_PHY_DISABLE_PLL_TRACK` | bool | `n` | Disables periodic PLL tracking. Depends on `ESP_PHY_DEBUG`. |

### Wi-Fi (`components/esp_wifi/Kconfig`)

Hidden symbols `CONFIG_ESP_WIFI_ENABLED` and `CONFIG_ESP32_WIFI_ENABLED` default to `y` on Wi-Fi targets. `CONFIG_ESP_WIFI_NAN_ENABLE` and `CONFIG_ESP_WIFI_ENTERPRISE_SUPPORT` default to `n`.

| Option | Type | Default | Description |
| --- | --- | --- | --- |
| `CONFIG_ESP_WIFI_STATIC_RX_BUFFER_NUM` | int (2 to 25) | `10` (or `16` with PSRAM) | Maximum static RX buffers. |
| `CONFIG_ESP_WIFI_DYNAMIC_RX_BUFFER_NUM` | int (0 to 128 or 1024) | `32` | Maximum dynamic RX buffers (upper limit 1024 when `LWIP_WND_SCALE` is set). |
| `ESP_WIFI_TX_BUFFER` (choice) / `CONFIG_ESP_WIFI_TX_BUFFER_TYPE` | choice / int | `DYNAMIC` (`1`) | Kconfig choice emitting `CONFIG_ESP_WIFI_STATIC_TX_BUFFER` (`0`) or `CONFIG_ESP_WIFI_DYNAMIC_TX_BUFFER` (`1`), mirrored by `CONFIG_ESP_WIFI_TX_BUFFER_TYPE`. |
| `CONFIG_ESP_WIFI_STATIC_TX_BUFFER_NUM` | int (1 to 64) | `16` | Static TX buffer count. Depends on `ESP_WIFI_STATIC_TX_BUFFER`. |
| `CONFIG_ESP_WIFI_CACHE_TX_BUFFER_NUM` | int (0 to 128) | `32` | Cache TX buffer count when PSRAM Wi-Fi allocation is forced. |
| `CONFIG_ESP_WIFI_DYNAMIC_TX_BUFFER_NUM` | int (1 to 128) | `32` | Dynamic TX buffer count. Depends on `ESP_WIFI_DYNAMIC_TX_BUFFER`. |
| `ESP_WIFI_MGMT_RX_BUFFER` (choice) / `CONFIG_ESP_WIFI_DYNAMIC_RX_MGMT_BUF` | choice / int | `STATIC` (`0`) | Kconfig choice emitting `CONFIG_ESP_WIFI_STATIC_RX_MGMT_BUFFER` (`0`) or `CONFIG_ESP_WIFI_DYNAMIC_RX_MGMT_BUFFER` (`1`), mirrored by `CONFIG_ESP_WIFI_DYNAMIC_RX_MGMT_BUF`. |
| `CONFIG_ESP_WIFI_RX_MGMT_BUF_NUM_DEF` | int (1 to 10) | `5` | Maximum RX management buffers. |
| `CONFIG_ESP_WIFI_CSI_ENABLED` | bool | `n` | Exposes Kconfig flag for [[term:CSI]]. The `openmac-csi` crate handles live ESP32-S3 capture. |
| `CONFIG_ESP_WIFI_AMPDU_TX_ENABLED` | bool | `y` | Enables Wi-Fi A-MPDU TX. |
| `CONFIG_ESP_WIFI_TX_BA_WIN` | int (2 to 32) | `6` | TX Block Ack window size. |
| `CONFIG_ESP_WIFI_AMPDU_RX_ENABLED` | bool | `y` | Enables Wi-Fi A-MPDU RX. |
| `CONFIG_ESP_WIFI_RX_BA_WIN` | int (2 to 32) | `6` (or `16` with PSRAM) | RX Block Ack window size. |
| `CONFIG_ESP_WIFI_AMSDU_TX_ENABLED` | bool | `n` | Enables A-MSDU TX when `CACHE_TX_BUFFER_NUM >= 2`. |
| `CONFIG_ESP_WIFI_NVS_ENABLED` | bool | `y` | Stores Wi-Fi configuration in NVS. |
| `ESP_WIFI_TASK_CORE_ID` (choice) | choice | `CORE_0` | Kconfig choice emitting `CONFIG_ESP_WIFI_TASK_PINNED_TO_CORE_0` or `CONFIG_ESP_WIFI_TASK_PINNED_TO_CORE_1` on dual-core chips. |
| `CONFIG_ESP_WIFI_SOFTAP_BEACON_MAX_LEN` | int (752 to 1256) | `752` | Maximum SoftAP beacon length in bytes. |
| `CONFIG_ESP_WIFI_MGMT_SBUF_NUM` | int (6 to 32) | `32` | Management short buffer count. |
| `CONFIG_ESP_WIFI_IRAM_OPT` | bool | `y` | Places Wi-Fi hot paths in IRAM (`n` on ESP32 with BT and PSRAM). |
| `CONFIG_ESP_WIFI_RX_IRAM_OPT` | bool | `y` | Places Wi-Fi RX paths in IRAM (`n` on ESP32 with BT and PSRAM). |
| `CONFIG_ESP_WIFI_ENABLE_WPA3_SAE` | bool | `y` | Enables WPA3-Personal SAE. |
| `CONFIG_ESP_WIFI_ENABLE_SAE_H2E` | bool | `y` | Enables SAE Hash-to-Element. |
| `CONFIG_ESP_WIFI_SOFTAP_SAE_SUPPORT` | bool | `y` | Enables WPA3-SAE on SoftAP. |
| `CONFIG_ESP_WIFI_ENABLE_WPA3_OWE_STA` | bool | `y` | Enables Opportunistic Wireless Encryption on STA. |
| `CONFIG_ESP_WIFI_SLP_IRAM_OPT` | bool | `n` | Enables sleep-path IRAM placement. |
| `CONFIG_ESP_WIFI_SLP_DEFAULT_MIN_ACTIVE_TIME` | int (8 to 60) | `50` | Minimum sleep active time in milliseconds. |
| `CONFIG_ESP_WIFI_SLP_DEFAULT_MAX_ACTIVE_TIME` | int (10 to 60) | `10` | Maximum sleep keep-alive time in seconds. |
| `CONFIG_ESP_WIFI_STA_DISCONNECTED_PM_ENABLE` | bool | `y` | Enables power management while STA is disconnected. |
| `CONFIG_ESP_WIFI_GCMP_SUPPORT` | bool | `n` | Enables GCMP support where silicon supports it. |
| `CONFIG_ESP_WIFI_GMAC_SUPPORT` | bool | `n` | Enables GMAC support. |
| `CONFIG_ESP_WIFI_SOFTAP_SUPPORT` | bool | `y` | Enables SoftAP support. |
| `CONFIG_ESP_WIFI_ENHANCED_LIGHT_SLEEP` | bool | `n` | Enables modem automatic beacon reception during light sleep. |
| `CONFIG_ESP_WIFI_ESPNOW_MAX_ENCRYPT_NUM` | int (0 to 17) | `7` | Maximum encrypted ESP-NOW peers. |
| `CONFIG_ESP_WIFI_MBEDTLS_CRYPTO` | bool | `y` | Uses MbedTLS crypto APIs. |

## `sdkconfig.defaults` files

Pass `sdkconfig.defaults` paired with the target overlay via `-D SDKCONFIG_DEFAULTS`.

### Shared (`sdkconfig.defaults`)

| Key | Value | Purpose |
| --- | --- | --- |
| `CONFIG_OPENMAC_MODE_MESH` | `y` | Boots in 802.11s mesh mode. |
| `CONFIG_OPENMAC_MESH_DHCP` | `y` | Uses DHCP client on the mesh netif. |
| `CONFIG_PARTITION_TABLE_CUSTOM` | `y` | Enables `partitions.csv`. |
| `CONFIG_PARTITION_TABLE_CUSTOM_FILENAME` | `"partitions.csv"` | Dual-slot A/B OTA layout. |
| `CONFIG_BOOTLOADER_APP_ROLLBACK_ENABLE` | `y` | Rolls back unconfirmed OTA images on reboot. |
| `CONFIG_APP_NO_BLOBS` | `y` | Disables all proprietary Espressif archives. |
| `CONFIG_BT_ENABLED` | `n` | Disables proprietary Bluetooth. |
| `CONFIG_ESP_COEX_SW_COEXIST_ENABLE` | `n` | Disables proprietary software coexistence. |
| `CONFIG_ESP_WIFI_ENABLED` | `y` | Exposes ESP-IDF Wi-Fi headers and netif glue. |
| `CONFIG_ESP32_WIFI_ENABLED` | `y` | Keeps legacy symbol enabled for IDF v5.5.2. |
| `CONFIG_ESP_WIFI_SOFTAP_SUPPORT` | `y` | Builds SoftAP support. |
| `CONFIG_ESP_PHY_CALIBRATION_AND_DATA_STORAGE` | `y` | Stores RF calibration in NVS. |
| `CONFIG_MBEDTLS_ECP_DP_SECP256R1_ENABLED` | `y` | Required for SAE Group 19. |
| `CONFIG_MBEDTLS_CMAC_C` | `y` | Required for BIP-CMAC-128 and AES-SIV. |
| `CONFIG_MBEDTLS_CCM_C` | `y` | Required for CCMP-128. |
| `CONFIG_MBEDTLS_HKDF_C` | `y` | Required for key derivation. |
| `CONFIG_ESP_MAIN_TASK_STACK_SIZE` | `4096` | Sets `app_main` stack size in bytes. |
| `CONFIG_FREERTOS_HZ` | `1000` | Sets 1 kHz tick for the 2 ms A-MPDU deadline. |

### ESP32-S3 (`sdkconfig.defaults.esp32s3`)

| Key | Value | Purpose |
| --- | --- | --- |
| `CONFIG_IDF_TARGET` | `"esp32s3"` | Selects Xtensa ESP32-S3 target. |
| `CONFIG_ESPTOOLPY_FLASHSIZE_16MB` | `y` | Sets 16 MB flash size. |
| `CONFIG_PARTITION_TABLE_CUSTOM` | `y` | Uses `partitions.csv`. |
| `CONFIG_PARTITION_TABLE_CUSTOM_FILENAME` | `"partitions.csv"` | Selects custom table path. |
| `CONFIG_ESP_CONSOLE_USB_SERIAL_JTAG` | `y` | Uses native USB Serial/JTAG console. |
| `CONFIG_ESP_PHY_ENABLE_USB` | `y` | Keeps USB PHY active alongside Wi-Fi. |
| `CONFIG_ESP_DEFAULT_CPU_FREQ_MHZ_240` | `y` | Runs CPU at 240 MHz for SDR decimation. |
| `CONFIG_SPIRAM` | `y` | Enables optional external [[term:PSRAM]]. |
| `CONFIG_SPIRAM_MODE_OCT` | `y` | Uses Octal PSRAM mode (ESP32-S3R8). |
| `CONFIG_SPIRAM_SPEED_80M` | `y` | Clocks Octal PSRAM at 80 MHz. |
| `CONFIG_SPIRAM_BOOT_INIT` | `y` | Initialises PSRAM during boot. |
| `CONFIG_SPIRAM_IGNORE_NOTFOUND` | `y` | Boots cleanly on boards without PSRAM. |
| `CONFIG_SPIRAM_USE_MALLOC` | `y` | Exposes PSRAM through `malloc` and `heap_caps`. |
| `CONFIG_SPIRAM_MALLOC_ALWAYSINTERNAL` | `128` | Keeps allocations up to 128 bytes in internal DRAM. |
| `CONFIG_SPIRAM_MALLOC_RESERVE_INTERNAL` | `32768` | Reserves 32 KiB of internal DRAM for DMA and IRAM users. |
| `CONFIG_SPIRAM_TRY_ALLOCATE_WIFI_LWIP` | `y` | Allows Wi-Fi and lwIP buffers in PSRAM when available. |
| `CONFIG_FREERTOS_TASK_CREATE_ALLOW_EXT_MEM` | `n` | Keeps FreeRTOS task stacks in internal DRAM. |
| `CONFIG_APP_NO_BLOBS` | `y` | Enforces zero proprietary blobs. |
| `CONFIG_BT_ENABLED` | `n` | Disables proprietary Bluetooth. |
| `CONFIG_ESP_COEX_SW_COEXIST_ENABLE` | `n` | Disables proprietary software coexistence. |

### Classic ESP32 (`sdkconfig.defaults.esp32`)

| Key | Value | Purpose |
| --- | --- | --- |
| `CONFIG_IDF_TARGET` | `"esp32"` | Selects Xtensa ESP32 target. |
| `CONFIG_ESPTOOLPY_FLASHSIZE_4MB` | `y` | Sets 4 MB flash size (fits `ota_0` and `ota_1`). |
| `CONFIG_ESP_CONSOLE_UART_DEFAULT` | `y` | Uses default UART0 console. |
| `CONFIG_APP_NO_BLOBS` | `y` | Enforces zero proprietary blobs. |
| `CONFIG_BT_ENABLED` | `n` | Disables proprietary Bluetooth. |
| `CONFIG_ESP_COEX_SW_COEXIST_ENABLE` | `n` | Disables proprietary software coexistence. |

## Partition table (`partitions.csv`)

Both targets share one dual-slot A/B OTA layout fitting in 4 MB or larger flash:

| Name | Type | SubType | Offset | Size | Purpose |
| --- | --- | --- | --- | --- | --- |
| `nvs` | `data` | `nvs` | `0x9000` | `0x6000` (24 KiB) | Wi-Fi calibration, SoftSIM profile (`openmac_sim`), and NVS storage. |
| `otadata` | `data` | `ota` | `0xf000` | `0x2000` (8 KiB) | Active OTA slot selector and rollback state. |
| `phy_init` | `data` | `phy` | `0x11000` | `0x1000` (4 KiB) | Reserved PHY init data partition. |
| `ota_0` | `app` | `ota_0` | `0x20000` | `0x1f0000` (1,984 KiB) | Primary application image slot. |
| `ota_1` | `app` | `ota_1` | `0x210000` | `0x1f0000` (1,984 KiB) | Secondary application image slot. |

## NVS namespaces and keys

Firmware components store calibration data and optional SoftSIM profiles inside the `nvs` partition (`0x9000`, 24 KiB):

| Namespace | Key | Type / max size | Owner | Purpose |
| --- | --- | --- | --- | --- |
| `phy` | `cal_version` | `u32` | `openmac-phy/src/init.rs` | Stores `phy_get_rf_cal_version() & !(1 << 16)` to validate RF calibration data. |
| `phy` | `cal_mac` | `blob` (`6` bytes) | `openmac-phy/src/init.rs` | Stores eFuse default STA MAC bound to stored calibration data. |
| `phy` | `cal_data` | `blob` | `openmac-phy/src/init.rs` | Stores `EspPhyCalibrationData` when `CONFIG_ESP_PHY_CALIBRATION_AND_DATA_STORAGE=y`. |
| `openmac_sim` | `profile` | `blob` (`<= 192` bytes TLV) | `openmac-app/src/lte_cli.rs` | Persists the operator-loaded SoftSIM profile (`lte sim save`, erased by `lte sim clear`). |

`app_main()` in `rust/openmac-app/src/main_app.rs` erases and reinitialises the `nvs` partition automatically if `nvs_flash_init()` returns `ESP_ERR_NVS_NO_FREE_PAGES` or `ESP_ERR_NVS_NEW_VERSION_FOUND`. See [[lte/softsim-and-crypto|SoftSIM and crypto]] for the TLV tag format.

## Cargo features and CMake selection

`components/80211_mac_rust/CMakeLists.txt` drives Cargo through `ExternalProject_Add` using `-Zbuild-std=core` and `--release`:

| Target or CMake toggle | Cargo flags passed to `openmac-firmware` | Resulting SRAM reservation |
| --- | --- | --- |
| `IDF_TARGET=esp32s3`, `OPENMAC_ENABLE_APP=ON` | `--features app,reserve-two-banks` | `0x3fcc_0000..0x3fce_0000` (128 KiB Banks 1 and 2) |
| `IDF_TARGET=esp32`, `OPENMAC_ENABLE_APP=ON` | `--features app` | None (legacy ESP32 has no SDR dump engine) |
| Standalone `openmac-sdr` with `reserve-all-banks` | `--features reserve-all-banks` | `0x3fcb_0000..0x3fce_0000` (192 KiB Banks 0, 1, and 2) |
| Host or lab build with `tx-lab` | `--features tx-lab` | Enables `DAC_TRIG_REG` MMIO and baseband modulators |

Check [[develop/tx-lab-and-ci|TX lab gating and CI]] for how `openmac-app`'s default `tx-lab` feature interacts with `openmac-firmware`, and run the ELF symbol gate before releasing binaries.

## Environment variables

CMake (`components/80211_mac_rust/CMakeLists.txt`) and Cargo build scripts read these variables:

| Variable | Default | Used by | Purpose |
| --- | --- | --- | --- |
| `IDF_PATH` | ESP-IDF export | CMake, `openmac-crypto` | Root directory of ESP-IDF v5.5.2 (also supplies MbedTLS sources for host tests). |
| `OPENMAC_CONFIG_DIR` | `<build>/config` | `build.rs` in 5 crates | Directory containing generated `sdkconfig.h` for exact bindgen ABI layout and config constants. |
| `OPENMAC_IDF_TARGET` | `IDF_TARGET` | `build.rs` in 6 crates | Target chip name (`esp32` or `esp32s3`) driving `cfg(openmac_target_esp32s3)`. |
| `OPENMAC_IDF_INCLUDE_FILE` | `<comp_build>/idf_include_dirs.txt` | `openmac-app`, `openmac-crypto`, `openmac-idf-sys`, `openmac-wifi` | Newline/semicolon-separated include directories passed to `bindgen`. |
| `OPENMAC_WORKSPACE_DIR` | repo root | `components/80211_mac_rust/CMakeLists.txt` | Overrides the Cargo workspace path during external CMake builds. |
| `OPENMAC_ENABLE_APP` | `ON` (CMake var) | `CMakeLists.txt` | Adds the `app` Cargo feature plus `app_update` and `esp_app_format` dependencies. |
| `LIBCLANG_PATH` | `$HOME/.espup/esp-clang` | `build.rs` with `bindgen` | Points `bindgen` to `libclang` (auto-falls back to `espup`'s `esp-clang` directory). |
| `CARGO_BUILD_TARGET` | `xtensa-<target>-none-elf` | CMake | Rust target triple passed to `cargo +esp build`. |
| `CARGO_BUILD_TARGET_DIR` | `<comp_build>/target` | CMake | Output directory for `libopenmac_firmware.a`. |
| `CARGO_INCREMENTAL` | Cargo default (`1` debug) | Developer / CI | Set `CARGO_INCREMENTAL=0` to cut `/tmp` or disk usage during host and Xtensa builds. |
| `JUPITER_DESIGN_DIR` | unset | `jupiter-docs` | Path to downloaded `belikh/design` release assets (`vendor/design`). |
| `ESP_IDF_VERSION` | `v5.5.2` | `.github/workflows/ci.yml` | Pins ESP-IDF clone tag in CI. |

## SVD patch (`esp32-wifi.yaml`)

`esp32-wifi.yaml` is an `svdtools` patch applied against `../svd/svd/esp32.svd` (`svd patch esp32-wifi.yaml`). It adds two undocumented peripherals at base address `0x3ff73000`:

| Peripheral | Offset | Width / Fields | Description |
| --- | --- | --- | --- |
| `MAC_RX_FILTER_BANK` | `0x0000` (slot 0, slot 1 `+0x8`) | `0x400` each | Contains `BSSID_FILTER_ADDR_FIRST` (`0x0`), `BSSID_FILTER_ADDR_LAST` (`0x4`, `ADDR[15:0]`), mask registers (`0x20`, `0x24` with `ENABLE[16]`), and matching `MAC_FILTER_ADDR_*` (`0x40` to `0x64`). |
| `WIFI_MAC.PLCP0` | `0x0d20` | `DMA_ADDR[19:0]` | Lower 20 bits of TX DMA descriptor address. |
| `WIFI_MAC.PLCP1` | `0x1258` | `LEN[11:0]`, `RATE[16:12]`, `IS_80211_N[25]` | Frame length, PHY rate (`wifi_phy_rate_t`), and 802.11n flag. |
| `WIFI_MAC.PLCP2` | `0x125c` | 32-bit RW | Secondary PLCP descriptor word. |
| `WIFI_MAC.DURATION` | `0x1268` | 32-bit RW | Frame duration register. |
| `WIFI_MAC.WIFI_INT_STATUS` | `0x1c48` | 32-bit RO | Wi-Fi peripheral interrupt status. |
| `WIFI_MAC.WIFI_INT_CLEAR` | `0x1c4c` | 32-bit WO | Wi-Fi peripheral interrupt clear. |

## ESPHome `openmac_wifi` options

The external component in [belikh/esphome-components](https://github.com/belikh/esphome-components) (`components/openmac_wifi/__init__.py`) supports `esp32` and `esp32s3` with `framework.type: esp-idf`. Sample configs sit in `esphome/esp32s3-openmac.yaml` and `esphome/esp32-openmac.yaml`. Both pin `framework.version: 5.5.2` and set `CONFIG_APP_NO_BLOBS: "y"`.

| Option | Type | Default | Description |
| --- | --- | --- | --- |
| `path` | string | unset | Local path to an `esp32-open-mac` checkout containing `components/esp_wifi`. |
| `repo` | string | `https://github.com/belikh/esp32-open-mac.git` | Git repository cloned when `path` is omitted. |
| `ref` | string | `main` | Git branch or tag checked out when `path` is omitted. |
| `mode` | enum | `STA` | Boot mode: `STA`, `AP`, `APSTA`, or `MESH`. |
| `channel` | int (1 to 13) | `1` | Initial primary 2.4 GHz channel. |
| `ht` | bool | `true` | Sets `CONFIG_OPENMAC_HT_ENABLE`. |
| `ht40` | bool | `false` | Sets `CONFIG_OPENMAC_HT40_ENABLE`. |
| `ampdu` | bool | `true` | Sets `CONFIG_OPENMAC_AMPDU_ENABLE`. |
| `hw_crypto` | bool | `true` | Sets `CONFIG_OPENMAC_HW_CRYPTO_ENABLE`. |
| `coex_pti` | bool | `true` (S3) / `false` (ESP32) | Sets `CONFIG_OPENMAC_COEX_PTI_ENABLE`. |
| `mesh_id` | string | `"openmac-mesh"` | Mesh ID passed to `set_mesh_config()`. |
| `mesh_passphrase` | string | `""` | Mesh SAE passphrase passed to `set_mesh_config()`. |
| `mesh_root` | bool | `false` | Enables HWMP root role in `set_mesh_config()`. |

The component forces `CONFIG_APP_NO_BLOBS=y`, `CONFIG_BT_ENABLED=n`, `CONFIG_ESP_COEX_SW_COEXIST_ENABLE=n`, `CONFIG_OPENMAC_BENCH_CLI=n`, and the MbedTLS options required by SAE/CCMP/BIP.

## Kconfig to `rs_openmac_cfg_t` runtime mapping

At boot, `openmac-wifi/src/wifi_init.rs` and `openmac-app/src/main_app.rs` translate build-time `sdkconfig` constants into `rs_openmac_cfg_t` before starting `rust_mac_task()`:

| `sdkconfig` symbol | `rs_openmac_cfg_t` field | Runtime effect |
| --- | --- | --- |
| `OPENMAC_DEFAULT_MODE` (choice) | `mode` (`RS_MODE_MESH\|STA\|AP\|APSTA`) | Selects initial virtual interface set from `CONFIG_OPENMAC_MODE_MESH\|STA\|AP\|APSTA`. |
| `CONFIG_OPENMAC_MESH_CHANNEL` | `channel` (`1..=13`) | Tunes primary 2.4 GHz channel before `esp_wifi_start()`. |
| `CONFIG_OPENMAC_HT_ENABLE` / `HT40_ENABLE` | `ht_enabled`, `bandwidth` (`RS_BW_20\|40`) | Enables MCS0..7 rate control and HT40 above/below offset. |
| `CONFIG_OPENMAC_AMPDU_ENABLE` | `ampdu_enabled` | Enables TX A-MPDU collector and RX Block Ack sessions. |
| `CONFIG_OPENMAC_HW_CRYPTO_ENABLE` | `hw_crypto_enabled` | Enables 16-slot hardware CCMP-128 key table for STA/AP unicast. |
| `CONFIG_OPENMAC_MESH_*` | `mesh_id`, `mesh_passphrase`, `mesh_sae_enable`, `mesh_h2e_enable`, `mesh_pmf_enable`, `mesh_is_root` | Configures SAE Group 19, AMPE AES-SIV, BIP-CMAC-128, and HWMP RANN. |
| `CONFIG_OPENMAC_STA_*` / `AP_*` | `sta_*`, `ap_*` | Seeds default STA/SoftAP SSIDs, passphrases, and auth modes. |

## Disabled ESP-IDF options required by OpenMAC

| `sdkconfig` symbol | Required value | Why it must stay off or unset |
| --- | --- | --- |
| `CONFIG_APP_NO_BLOBS` | `y` | Prevents ESP-IDF CMake from linking closed binary wireless archives. |
| `CONFIG_BT_ENABLED` | `n` | Excludes Espressif `libbtdm_app.a` so `openmac-ble` drives RW-BLE directly. |
| `CONFIG_ESP_COEX_SW_COEXIST_ENABLE` | `n` | Excludes `libcoexist.a` so `openmac-coex` owns hardware PTI registers. |
| `CONFIG_LWIP_PPP_SUPPORT` | unset | Unset in target defaults; `lte0` registers custom raw L3 IPv4 instead of PPP. |
| `CONFIG_FREERTOS_TASK_CREATE_ALLOW_EXT_MEM` | `n` | Keeps FreeRTOS task stacks in internal DRAM for SPI flash/PSRAM cache safety. |

:::see-also
- [[guides/esphome|ESPHome integration]]
- [[reference/cli-commands|CLI commands]]
- [[reference/registers-and-errors|Registers and error lookup]]
- [[sdr/regs-and-bank-reservation|SDR registers and bank reservation]]
- [[develop/build-and-test|Build and test]]
- [[develop/tx-lab-and-ci|TX lab gating and CI]]
:::
