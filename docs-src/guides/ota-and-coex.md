---
title: OTA updates and BLE coexistence
summary: Push SHA-256 verified A/B firmware updates with automatic rollback and understand ESP32-S3 hardware PTI coexistence between Wi-Fi and BLE.
section: guides
order: 30
icon: upload
audience: users
status: stable
---

Push firmware updates over Wi-Fi or 802.11s mesh using `tools/ota_flash.py` and the Rust HTTP server in `rust/openmac-app/src/ota_server.rs`. On ESP32-S3, hardware [[term:PTI]] registers arbitrate radio access between the pure-Rust Wi-Fi [[term:MAC]] and [[term:BLE]] 5.0 controller with zero proprietary coexistence blobs.

## Dual-slot A/B OTA updates

`partitions.csv` allocates two `0x1f0000` (1,984 KiB) application slots (`ota_0` at `0x20000`, `ota_1` at `0x210000`) plus `otadata` at `0xf000`. `sdkconfig.defaults` enables `CONFIG_BOOTLOADER_APP_ROLLBACK_ENABLE=y`, so an image that fails to confirm after reboot reverts to the previous slot.

After one USB flash installs `partitions.csv`, the OTA task listens on TCP port `8080` (`CONFIG_OPENMAC_OTA_PORT`).

| Method and path | Auth header | Purpose |
| --- | --- | --- |
| `GET /status` | None | Returns JSON with MAC, `node_id`, running partition, version, 16-hex-char SHA-256 prefix, `pending_verify`, uptime, `free_dma`, `csi_enabled`, and BLE counters. |
| `GET /ble/scan` | None | Returns JSON snapshot of passive BLE scan state, packet count, and discovered devices. |
| `POST /ota` | `X-OTA-Token` if set | Stops Aquila [[term:CSI]] streaming, verifies magic byte `0xE9` and optional `X-OTA-SHA256`, writes the inactive slot, sets the boot partition, and reboots after 350 ms. |
| `POST /ota/confirm` | `X-OTA-Token` if set | Calls `esp_ota_mark_app_valid_cancel_rollback()` immediately. |
| `POST /cmd` | `X-OTA-Token` if set | Executes one CLI command up to 159 bytes (`OTA_CMD_MAX_LEN`). Returns HTTP `501` if `CONFIG_OPENMAC_BENCH_CLI` is off. |
| `POST /reboot` | `X-OTA-Token` if set | Responds `200` and restarts the chip after 250 ms. |

When `CONFIG_OPENMAC_OTA_TOKEN` is non-empty, `check_auth_token()` validates `X-OTA-Token` in constant time (`openmac_ota_consttime_eq`). Leaving `CONFIG_OPENMAC_OTA_TOKEN` empty disables authentication for private bench testing.

### Verification and rollback flow

During `POST /ota`, the firmware requires `Content-Length`, rejects images larger than the inactive slot with HTTP `413`, and checks the ESP image magic byte `0xE9`. It hashes incoming bytes with MbedTLS SHA-256 and aborts with HTTP `400` (`sha256 mismatch`) if the digest differs from `X-OTA-SHA256` (64 hex characters).

On the next boot, `openmac_ota_server_start()` reads `ESP_OTA_IMG_PENDING_VERIFY` and sets `pending_verify=true`. After `openmac_ota_notify_ip_up()` fires, the server waits `CONFIG_OPENMAC_OTA_CONFIRM_DELAY_S` seconds (default `8`, range `3` to `120`) before confirming the image. You can confirm early with `POST /ota/confirm` or serial command `ota confirm`.

### Push an update with tools/ota_flash.py

1. Build `build_s3/esp32-open-mac.bin` with `idf.py`.
2. Run `tools/ota_flash.py` against the node IPv4 address (the examples below use `192.168.10.100` from the script help).
3. Wait for the tool to report `CONFIRMED` on the alternate partition.

```sh title="Push an A/B OTA update and run remote CLI commands"
python3 tools/ota_flash.py 192.168.10.100 --status
python3 tools/ota_flash.py 192.168.10.100 build_s3/esp32-open-mac.bin
python3 tools/ota_flash.py 192.168.10.100 build_s3/esp32-open-mac.bin --via root@openwrt
python3 tools/ota_flash.py 192.168.10.100 --cmd "csi status"
python3 tools/ota_flash.py 192.168.10.100 --reboot
```

| Flag | Default | Purpose |
| --- | --- | --- |
| `--port` | `8080` | Target OTA TCP port. |
| `--token` | Empty | Value sent in `X-OTA-Token`. |
| `--via` | None | SSH jump host (`user@host`) for forwarding over an intermediate router. |
| `--status` | Off | Queries `GET /status`, prints formatted JSON, and exits. |
| `--cmd` | None | Sends one CLI command via `POST /cmd`. |
| `--reboot` | Off | Restarts the node via `POST /reboot`. |
| `--wait-confirm` | `35` | Seconds to poll `GET /status` after reboot waiting for the new slot with `pending_verify=false`. |

`tools/ota_flash.py` refuses files missing the `0xE9` magic byte before contacting the node. For payloads over 4,096 bytes, it paces TCP writes in 4,096-byte chunks with a 10 ms pause between chunks. When updating mesh nodes behind an OpenWrt gateway, pass `--via user@router` so `tools/ota_flash.py` forwards HTTP requests over SSH without exposing port `8080` to the WAN. After rebooting into the new slot, it polls `GET /status` for up to `--wait-confirm` seconds (`35` s default) until `pending_verify` drops to `false`.

### HTTP error responses and `GET /status` fields

| HTTP status | Triggering endpoint | Cause and recovery |
| --- | --- | --- |
| `400 Bad Request` | `POST /ota` | Missing `Content-Length`, missing `0xE9` ESP magic byte, or `sha256 mismatch` against `X-OTA-SHA256`. |
| `401 Unauthorized` | `POST /ota`, `/ota/confirm`, `/cmd`, `/reboot` | `CONFIG_OPENMAC_OTA_TOKEN` is non-empty and `X-OTA-Token` header did not match in constant time. |
| `413 Payload Too Large` | `POST /ota` | Firmware `.bin` exceeds inactive `ota_0`/`ota_1` slot size (`0x1f0000` bytes). |
| `501 Not Implemented` | `POST /cmd` | Firmware was compiled with `CONFIG_OPENMAC_BENCH_CLI=n`. |

During `POST /ota`, the server calls `aquila_stream_stop()` before writing flash so CSI DMA traffic never competes with flash writes. `GET /status` reports `mac`, `node_id`, `partition`, `version`, `sha256` (first 8 bytes), `pending_verify`, `uptime_s`, `free_dma`, `csi_enabled`, `ota_port`, and live BLE counters (`ble_inited`, `ble_adv`, `ble_scan`, `ble_conn`, `ble_gatt_rx`, `ble_gatt_tx`).

## BLE 5.0 GATT and 802.11s coexistence

Both `sdkconfig.defaults.esp32s3` and `sdkconfig.defaults.esp32` set `CONFIG_BT_ENABLED=n` and `CONFIG_ESP_COEX_SW_COEXIST_ENABLE=n`. On ESP32-S3, `openmac-coex` and `openmac-ble` replace Espressif's binary coexistence and Bluetooth archives.

### Hardware PTI register policy

When `CONFIG_OPENMAC_COEX_PTI_ENABLE=y` (default `y` on ESP32-S3, `n` on ESP32), `openmac_coex_hal_init()` in `rust/openmac-hal/src/hwinit.rs` runs during Wi-Fi hardware init. It enables [[term:PTI]] control (`0x6003_5084` bit 1), sets RX active PTI to `0`, RX auto-ACK PTI to `12` (`0x6003_32ac`), and idle default Wi-Fi PTI to `1` (`0x6003_5094`).

Before each transmission, `rust/openmac-hal/src/hardware.rs` calls `openmac_coex_tx_prepare()` to program one of four TX hardware slots (`0x6003_3d04 - 8*slot` and `0x6003_42fc - 76*slot`).

| TX frame class | Fallback PTI | Duration (`dur_us`) |
| --- | --- | --- |
| Data and non-management frames | `10` | `0` |
| Beacon TX | `14` | `4000` |
| Probe Request | `14` | `4000` |
| Critical management (Auth, Deauth, Assoc, Reassoc, Action, Disassoc, Probe Resp) | `14` | `4000` |

`openmac_coex_get_stats()` currently returns zeroed defaults because arbitration runs purely in hardware registers without software slice counters.

### BLE controller arbitration

`CONFIG_OPENMAC_BLE_ENABLE` defaults to `y` on ESP32-S3 and stays idle until you invoke `ble` CLI commands or API calls. During `ble_hw_init()`, `rust/openmac-ble/src/hw.rs` calls `openmac_phy::btbb::coex_pti_v2()`, which programs the shared Wi-Fi/BLE arbiter registers (`0x6001_c080`, `0x6003_1530`, `0x6003_1150`, `0x6003_1048`, `0x6003_5084`, `0x6003_5098`, and `0x6003_509c`).

Both advertising (`CS[0]`, `FORMAT = 4`) and passive scanning (`CS[1]`, `FORMAT = 8`) set `PTI_EN = 1` (bit 10) in their control structures. The scheduler task schedules legacy advertising and scan events every `50` ms (`50_000` us) using Exchange Table priority `pti = 15`. The [[term:GATT]] server uses a fixed ATT MTU of `23` bytes (20-byte maximum notification payload) and default device name `OpenMAC-BLE`.

```text title="Verify BLE GATT alongside 802.11s mesh"
ble gatt on OpenMAC-BLE
ble status
```

Inspect `ble_adv`, `ble_conn`, `ble_gatt_rx`, `ble_gatt_tx`, `ble_skip_irq`, and `ble_err_irq` in `ble status` or `GET /status` to monitor radio contention.

`openmac_coex_pack_tx_plcp2_pti()` preserves bits `[3:0]` of `PLCP2`, and `openmac_coex_pack_tx_config_pti()` preserves bits `[27:0]` of `TX_CONFIG`. On the BLE side, `pack_et_entry()` clamps `pti` to `0..=15` (`BLE_PTI_MAX`) so priority values never spill into bit `12`. See [[wifi/coex-pti-and-crypto|Coex PTI and crypto]] and [[ble/rwble-registers-and-em|RW-BLE registers and Exchange Memory]] for full register bitfields.

:::warning
BLE advertising retunes the shared [[term:RFPLL]] roughly every 50 ms. Run `ble gatt off` (or `ble adv off`) before off-channel SDR or LTE captures, then restore `sdr freq 2412` and restart BLE afterward.
:::

:::see-also
- [[guides/ble|BLE 5.0 peripheral and GATT]]
- [[guides/modes|Operating modes and OpenWrt mesh]]
- [[guides/sdr-and-lte|SDR capture and LTE]]
- [[wifi/coex-pti-and-crypto|Coex PTI and crypto]]
- [[ble/overview|BLE 5.0 overview]]
- [[reference/configuration|Configuration reference]]
:::
