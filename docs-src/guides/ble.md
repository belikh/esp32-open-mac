---
title: BLE controller and GATT server
summary: Run the pure-Rust RW-BLE 5.0 controller, passive scanner, and connectable GATT server on ESP32-S3, and disable it before off-channel SDR or LTE captures.
section: guides
order: 30
icon: bolt
audience: developers
status: stable
---

`openmac-ble` runs a pure-Rust RW-BLE 5.0 controller, passive scanner, and connectable GATT peripheral on ESP32-S3 with zero `libbtbb.a` or `libbtdm_app.a` blobs.

:::warning Shared RFPLL contention
The BLE scheduler runs advertising or scan events every `50 ms`, which retunes the shared ESP32-S3 RFPLL. Run `ble gatt off` (and `ble adv off` or `ble scan off` if active) before off-channel SDR, LTE, or radio captures such as `lte mib`, `lte sib`, `rc scan`, or `elrs scan`. Leaving BLE active corrupts off-channel capture timing and frequency lock.
:::

## Silicon scope and bring-up

Hardware BLE control compiles for ESP32-S3 only (`openmac_target_esp32s3`). On legacy ESP32 or host targets, `openmac_ble_init()`, `openmac_ble_adv_start()`, and `openmac_ble_gatt_start()` return `-1`.

`ble_hw_init()` allocates zero DMA RAM until you run `ble init`, `ble adv on`, `ble scan on`, or `ble gatt on`. On first call it runs these steps:

1. Enables the BT power domain, resets `PERIPH_BT_MODULE`, and enables the BT PHY modem.
2. Runs pure-Rust baseband initialisation (`bt_bb_v2_init_cmplx(1)`, `bt_bb_v2_recorrect()`, `bt_bb_corr_set()`) and hardware [[term:PTI]] coexistence (`coex_pti_v2()`).
3. Reads the Bluetooth address from eFuse (falling back to the default MAC plus `2` in the last byte).
4. Resets the RW-BLE core, allocates Exchange Memory, writes RF timing registers, and seeds the whitening PRNG.
5. Installs the IRAM interrupt handler `rwble_isr` on `ETS_RWBLE_INTR_SOURCE` and enables RX, TX, end, skip, and error interrupts.

The `openmac_ble` scheduler task uses a `3584`-byte stack at priority `23` on Core 0. It sleeps for `5 ms` while connected and `10 ms` while idle, triggering advertising or scan events every `50 ms` (`50_000 us`).

## Start the GATT server

1. Start connectable advertising with a custom name (defaults to `OpenMAC-BLE` when omitted).

   ```text title="Start the GATT peripheral"
   ble gatt on OpenMAC-BLE
   ```

   The console prints `ble gatt on: 0` on success.

2. Check initialisation, advertising, connection counters, and IRQ counters.

   ```text title="Inspect BLE status"
   ble status
   ```

   `ble status` prints `inited`, `ver`, `mac`, `adv`, `scan`, `conn`, `conn_cnt`, `conn_evt`, `conn_rx`, `conn_tx`, `gatt_rx`, `gatt_tx`, `events`, `scan_pkts`, `scan_devs`, `tx_irq`, `rx_irq`, `end_irq`, `skip_irq`, `err_irq`, `err_stat`, and `fsm_err`.

3. Once a BLE central connects and enables notifications on the Telemetry CCCD (`0x000a`), push a notification (up to 20 bytes).

   ```text title="Send a GATT notification"
   ble notify ready-1
   ```

   The console prints `ble notify: 0`.

4. Stop advertising and drop any active connection before running SDR or LTE captures.

   ```text title="Stop the GATT peripheral"
   ble gatt off
   ```

   The console prints `ble gatt off: ok`.

## CLI commands

| Command | Arguments | Effect |
| --- | --- | --- |
| `ble status` | none | Print controller version, MAC, active modes, connection counters, GATT counters, and RW-BLE IRQ counts. |
| `ble init` | none | Initialise RW-BLE hardware, Exchange Memory, Coex PTI, and IRAM ISR without starting RF events. |
| `ble adv on` | `[name]` | Start non-connectable `ADV_NONCONN_IND` advertising on channels 37, 38, and 39 (default `OpenMAC-BLE`). |
| `ble adv off` | none | Stop advertising. |
| `ble gatt on` | `[name]` | Start connectable `ADV_IND` plus `SCAN_RSP` advertising for the GATT server (default `OpenMAC-BLE`). |
| `ble gatt off` | none | Stop advertising and disconnect any active peripheral link. |
| `ble notify` | `<text>` | Update Telemetry (max 20 bytes) and send ATT notification `0x1b` if a central subscribed. |
| `ble scan on` | none | Start passive 1M PHY scanning (`15 ms` window, `BLE_SCAN_WIN_HS = 48`). |
| `ble scan off` | none | Stop passive scanning. |
| `ble scan list` | none | Print up to `16` discovered devices (`MAX_SCAN_DEVICES = 16`, name length capped at `28` bytes). |

Advertising payloads cap at `31` bytes (`BLE_ADV_MAX_PAYLOAD = 31`). Because flags take `3` bytes and the Local Name header takes `2` bytes, the advertised name truncates at `26` bytes. In connectable mode, `SCAN_RSP` advertises the 128-bit OpenMAC service UUID.

## GATT attribute table

`rust/openmac-ble/src/gatt.rs` fixes `ATT_MTU` at `23` bytes. Every ATT response plus its 4-byte L2CAP header (`CID 0x0004`) fits inside one 27-byte BLE 1M Data Channel PDU without TX fragmentation.

| Handle | UUID | Description and properties |
| --- | --- | --- |
| `0x0001` | `0x1800` | GAP Primary Service (`0x0001..0x0005`). |
| `0x0003` | `0x2a00` | Device Name (Read, default `OpenMAC-BLE`, max `22` bytes). |
| `0x0005` | `0x2a01` | Appearance (Read, `0x0000`). |
| `0x0006` | `0x1801` | GATT Primary Service. |
| `0x0007` | `4f50454e-4d41-4300-0001-000000000001` | OpenMAC Primary Service (`0x0007..0x000c`). |
| `0x0009` | `4f50454e-4d41-4300-0002-000000000001` | Telemetry (Read, Notify, default `OpenMAC-S3 rust-ble`, max `20` bytes). |
| `0x000a` | `0x2902` | Telemetry CCCD (Read, Write; write `0x0001` to enable notifications). |
| `0x000c` | `4f50454e-4d41-4300-0003-000000000001` | Control/Echo (Read, WriteNoRsp, Write, default `ready`, max `20` bytes). |

When a central writes to Control (`0x000c`) while subscribed to Telemetry notifications, the server builds an `ack:<data>` notification (up to `16` bytes of `<data>`, `20` bytes total) and sends it on handle `0x0009`. Writes to Telemetry CCCD (`0x000a`) must be `2` bytes: `0x0001` enables Notify, `0x0000` disables Notify, and Indicate (`0x0002`) is rejected because handle `0x0009` supports Notify only.

## Switch between BLE and SDR or LTE

Use this sequence whenever you run off-channel SDR, LTE, or multi-protocol scans while BLE is active:

1. Stop BLE scheduling so the RFPLL stays parked on your target frequency.

   ```text title="Stop BLE before SDR or LTE capture"
   ble gatt off
   ```

2. Run your capture or scan commands (for example `lte mib 2160 30` or `rc scan 2440 20`).

3. Tune back to your Wi-Fi channel and restart BLE advertising.

   ```text title="Restore 2.4 GHz channel and BLE GATT"
   sdr freq 2412
   ble gatt on OpenMAC-BLE
   ```

`ble_sched_task` remains parked when both advertising and scanning are off, so no background RF retunes occur.

## Coexistence, TX power, and error diagnostics

`openmac-ble` isolates Core 1 CLI callers from Core 0 Exchange Memory DMA:

- **Cross-core staging:** `ble adv on` and `ble scan on` stage parameters under `S_ADV_CFG_LOCK` (`S_ADV_RECONFIG_PENDING`, `S_SCAN_RECONFIG_PENDING`) and signal Core 0 via `ble_notify_sched_task()`.
- **LLCP queue reservation:** `TxQueue` holds `16` packets and reserves `4` slots (`TXQ_RESERVED_SLOTS`) strictly for `TxPrio::Control` (LLCP `LLID = 3` and ATT responses). Heavy `ble notify` traffic caps at `12` slots and returns `-3` rather than dropping link-control PDUs.
- **TX power clamping:** `openmac_ble_set_tx_power()` defaults to index `9` (`+3 dBm`, max `15`) and clamps against `CONFIG_ESP_PHY_MAX_WIFI_TX_POWER` on Core 0.
- **FSM recovery:** If `rwble_isr` captures `INT_ERROR`, `ble_sched_task` runs up to `MAX_FSM_RECOVERIES` (`8`) resets (`conn_force_teardown_on_error`, `reset_rx_ring_cursor`, `ble_recover_fsm`) automatically.

See [[ble/overview|BLE 5.0 overview]], [[ble/connections-and-llcp|Connections and LLCP]], and [[ble/gatt-server-and-c-api|GATT server and C API]] for internal structs and Exchange Memory layout.

:::see-also
- [[ble/overview|BLE 5.0 overview]]
- [[ble/rwble-registers-and-em|RW-BLE registers and Exchange Memory]]
- [[ble/connections-and-llcp|Connections and LLCP]]
- [[ble/gatt-server-and-c-api|GATT server and C API]]
- [[guides/ota-and-coex|OTA updates and coexistence]]
- [[guides/sdr-and-lte|SDR capture and LTE receiver]]
- [[reference/cli-commands|CLI commands]]
:::
