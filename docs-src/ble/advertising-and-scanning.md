---
title: Advertising, scanning, and scheduler
summary: Legacy 1M advertising PDU encoding, Control Structure chaining, advDelay PRNG jitter, Core 1 staging, passive scanning, and the Core 0 unified scheduler.
section: ble
order: 30
icon: signal
audience: developers
status: stable
---

`rust/openmac-ble/src/adv.rs` and `rust/openmac-ble/src/scan.rs` drive legacy 1M advertising on `CS[0]`, passive 1M scanning on `CS[1]`, and unified event scheduling inside Core 0 `ble_sched_task`.

## Legacy advertising modes and PDU encoding

Advertising and scanning share the standard BLE primary advertising channel constants: `BLE_ADV_ACCESS_ADDRESS = 0x8e89_bed6`, `BLE_ADV_CRC_INIT = 0x0055_5555`, and `BLE_ADV_MAX_PAYLOAD = 31`. Three legacy PDU types are packed by `pack_adv_txph`:

| Constant | Value | Role | Descriptor chaining |
| --- | --- | --- | --- |
| `BLE_PDU_ADV_IND` | `0x00` | Connectable undirected advertising (`ble gatt on`). | `TXDESC[0]` links to `TXDESC[1]`. |
| `BLE_PDU_ADV_NONCONN_IND` | `0x02` | Non-connectable beacon advertising (`ble adv on`). | `TXDESC[0].txptr = 0` (single packet). |
| `BLE_PDU_SCAN_RSP` | `0x04` | Scan response holding `OPENMAC_SVC_UUID`. | `TXDESC[1]` loops back to `TXDESC[0]`. |

`build_adv_ad_payload(name, out)` writes a 3-byte Flags AD structure (`[0x02, 0x01, 0x06]`: LE General Discoverable and BR/EDR Not Supported) followed by a Local Name AD structure when `name` is non-empty. Because Flags uses `3` bytes and the Local Name length/type header uses `2` bytes, `max_name` is `26` bytes (`BLE_ADV_MAX_PAYLOAD - 5`).

- If `name.len() <= 26`, the AD type is `0x09` (Complete Local Name) and the total payload length is `5 + name.len()`.
- If `name.len() > 26`, the name truncates to `26` bytes, the AD type changes to `0x08` (Shortened Local Name), and the length byte at `out[3]` is `27` (`31` bytes total).

For the default name `"OpenMAC-BLE"` (`11` bytes), `build_adv_ad_payload` produces `16` AD bytes (`[0x02, 0x01, 0x06, 0x0c, 0x09, b"OpenMAC-BLE"..]`) and `pack_adv_txph(BLE_PDU_ADV_NONCONN_IND, false, 16)` sets `txphadv = (22 << 8) | 0x02`. Passing a `40`-byte string caps at `31` AD bytes with `out[3] = 27`, `out[4] = 0x08`, and `txphadv >> 8 = 37`.

### Verified AD payload and `txphadv` encodings

| Input / mode | AD bytes (`<= 31` B) | AD type | `txphadv` (`u16`) | Over-the-air PDU length (`AdvA + AD`) |
| --- | --- | --- | --- | --- |
| `""` (empty slice) | `[0x02, 0x01, 0x06]` (`3` B) | Flags only | `0x0902` (non-conn) | `9` B (`6 + 3`) |
| `"OpenMAC-BLE"` (`ADV_NONCONN_IND`) | `[0x02, 0x01, 0x06, 0x0c, 0x09, ...]` (`16` B) | Complete (`0x09`) | `0x1602` | `22` B (`6 + 16`) |
| `"OpenMAC-BLE"` (`ADV_IND`) | `[0x02, 0x01, 0x06, 0x0c, 0x09, ...]` (`16` B) | Complete (`0x09`) | `0x1600` | `22` B (`6 + 16`) |
| `40`-byte name (`"0123...9"`) | `[0x02, 0x01, 0x06, 0x1b, 0x08, ...]` (`31` B) | Shortened (`0x08`) | `0x2502` | `37` B (`6 + 31`) |
| `SCAN_RSP` (`OPENMAC_SVC_UUID`) | `[0x11, 0x07, 0x01, 0x00, ..., 0x4f]` (`18` B) | 128-bit UUID (`0x07`) | `0x1804` | `24` B (`6 + 18`) |

In connectable mode (`openmac_ble_gatt_start`), `build_scan_rsp_payload(out)` writes an `18`-byte `SCAN_RSP` payload (`[17, 0x07, OPENMAC_SVC_UUID..]`) containing the 128-bit OpenMAC GATT Service UUID (`0x07` = Complete List of 128-bit Service Class UUIDs).

```text title="Over-the-air legacy 1M advertising frame assembled by RW-BLE hardware"
+--------------+------------------+--------------------+--------------------+------------+
| Header (2 B) | AdvA (6 B)       | AD Payload (0..31B)| Hardware Whitening | CRC (3 B)  |
| from txphadv | CS[0].BDADDR LSB | EM_ADV_DATA / RSP  | seed = channel     | 0x00555555 |
+--------------+------------------+--------------------+--------------------+------------+
```

`pack_adv_txph(pdu_type, tx_add_random, ad_len)` clamps `ad_len` to `31` bytes before adding `6` for the hardware-prepended `AdvA` from `CS[0].BDADDR`. That guarantees the `txphadv` length field (`[15:8]`) never exceeds `37` even if a caller passes `u8::MAX`.

## Advertising Control Structure and descriptor chaining

`configure_adv_cs_and_txdesc(ad, connectable)` runs on Core 0 to populate `EM_ADV_DATA` (`0x1c00`), `EM_SCAN_RSP` (`0x2000`), `TXDESC[0..1]`, and `CS[0]`.

1. Copy `ad` bytes via `ptr::write_volatile` into `pools.adv_buf`.
2. If `connectable` is `true`, copy the 18-byte `SCAN_RSP` into `pools.scan_rsp_buf`, write `TXDESC[1]` (`txptr = txdesc_em_offset(0)`, `txphadv = pack_adv_txph(BLE_PDU_SCAN_RSP, false, 18)`, `txdataptr = EM_SCAN_RSP_OFFSET`), and set `tx0_next = txdesc_em_offset(1)`. Otherwise set `tx0_next = 0`.
3. Write `TXDESC[0]` with `txptr = tx0_next` (bit `15` `TXDONE = 0` so hardware transmits immediately), `txphadv` for `ADV_IND` or `ADV_NONCONN_IND`, and `txdataptr = EM_ADV_DATA_OFFSET`.
4. Clear `CS[0]` and write its operating fields.

| `CS[0]` field | Value | Effect |
| --- | --- | --- |
| `CNTL` | `CS_FORMAT_LDC_ADV \| (1 << 10)` (`0x0404`) | Low Duty Cycle Legacy Advertising (`0x04`) with `PTI_EN` enabled. |
| `LINKCNTL` | `0x0800` (`set_adv_linkcntl(0, false)`) | Public `TxAdd = 0`, `linklbl = 0`, hardware link control active. |
| `THRCNTL_RATECNTL` | `0x0000` | 1M PHY TX and RX rates. |
| `BDADDR[0..2]` | Reversed `bd_addr` | Local address stored LSB-first for over-the-air `AdvA`. |
| `SYNCWORD` | `0x8e89_bed6` | Standard BLE advertising Access Address. |
| `CRCINIT` | `0x0055_5555` | Standard BLE advertising 24-bit CRC seed. |
| `FILTPOL_RALCNTL` | `0x0000` | Accept `SCAN_REQ` and `CONNECT_IND` from any peer. |
| `HOPCNTL` | `0x8027` | Frequency hopping enabled (`FH_EN`), starting channel `39` (`0x27`). |
| `TXRXCNTL` | `ble_get_tx_power()` | Clamped 4-bit hardware TX power index (`0..=15`). |
| `TXDESCPTR` | `txdesc_em_offset(0)` (`0x1400`) | Byte EM offset of `TXDESC[0]`. |
| `ADV_LEGACY` | `0x0008` (`set_adv_legacy(true)`) | Legacy advertising PDU mode. |
| `ADVCHMAP` | `0x07` (bits `[7:5] = 0x0e0`) | Transmit across all three primary channels: `37`, `38`, and `39`. |

RW-BLE advances `CS[0].HOPCNTL` and sets `TXDONE` (`0x8000`) in `TXDESC` pointers as an advertising event completes across primary channels `37` (`2402` MHz), `38` (`2426` MHz), and `39` (`2480` MHz). In connectable mode, chaining `TXDESC[0] -> TXDESC[1] -> TXDESC[0]` ensures the hardware still has a valid `ADV_IND` and `SCAN_RSP` pair available on every subsequent channel within the same event if a peer sends `SCAN_REQ` on channel `37`, `38`, or `39`.

Before every new advertising event, `ble_sched_task` therefore clears `TXDONE` by writing `TXDESC[0].txptr` (and `TXDESC[1].txptr` when connectable), restores `CS[0].set_txdescptr(0x1400)`, and resets `CS[0].set_hopcntl(0x8027)`.

```text title="Connectable vs non-connectable TXDESC[0..1] state transitions per event"
Non-connectable (ADV_NONCONN_IND):
  CS[0].TXDESCPTR -> TXDESC[0] (txptr = 0x0000, txdataptr = 0x1c00)
                     |-- TX on ch 37, 38, 39 -> HW sets TXDONE (0x8000)

Connectable (ADV_IND + SCAN_RSP):
  CS[0].TXDESCPTR -> TXDESC[0] (txptr = 0x140e -> TXDESC[1], txdataptr = 0x1c00)
                        ^                                |
                        |------- (SCAN_REQ RX) ----------v
                     TXDESC[1] (txptr = 0x1400 -> TXDESC[0], txdataptr = 0x2000)
```

Each scheduled advertising Exchange Table slot sets `dur_hs = 16` (`5 ms`) when `connectable` is `true` to leave margin for `SCAN_REQ`/`SCAN_RSP` and `CONNECT_IND` reception across all three channels, or `dur_hs = 8` (`2.5 ms`) for non-connectable beacons. Both modes pass `BLE_PTI_ADV` (`10`) to `ble_schedule_et`.

## Advertising interval jitter and Core 1 staging

Bluetooth Core Spec Vol 6 Part B §4.4.2.2.1 requires a pseudo-random `advDelay` between `0` and `10 ms` added to the fixed advertising interval (`advInterval`) so multiple advertisers do not collide persistently. `openmac-ble` sets `BLE_ADV_INTERVAL_BASE_US = 50_000` (`50 ms`) and `BLE_ADV_DELAY_MAX_US = 10_000` (`10 ms`).

`next_adv_delay_us(state: &mut u32) -> u32` generates the jitter using a deterministic xorshift32 PRNG seeded on `ble_sched_task` startup from `(esp_timer_get_time() as u32) ^ 0xa5a5_5a5a`:

```rust title="xorshift32 advDelay generator (rust/openmac-ble/src/adv.rs)"
pub fn next_adv_delay_us(state: &mut u32) -> u32 {
    let mut x = *state;
    if x == 0 {
        x = 0x6d2b_79f5;
    }
    x ^= x << 13;
    x ^= x >> 17;
    x ^= x << 5;
    *state = x;
    x % (BLE_ADV_DELAY_MAX_US + 1)
}
```

If `state` ever starts at `0`, the non-zero fallback `0x6d2b_79f5` prevents a fixed-point zero lock. Across `10,000` iterations verified in `rust/openmac-ble/tests/ble_hw.rs`, output values span `0..=10_000` microseconds uniformly, producing advertising periods between `50.0 ms` and `60.0 ms`.

Core 1 callers never touch `CS[0]` or `TXDESC[0..1]` directly. Calling `openmac_ble_adv_start(name)` or `openmac_ble_gatt_start(name)` executes a staged handoff through `StagedAdvConfig`:

1. Ensure hardware bring-up via `ble_hw_init()`.
2. Read up to `64` bytes from the C string `name` (falling back to `b"OpenMAC-BLE"` if `name` is null or its first byte is `0`).
3. If `connectable` is `true`, update `GattServer` Device Name (`<= 22` bytes) via `gatt_set_device_name()`. Because `GattServer.device_name` is `22` bytes and `build_adv_ad_payload` supports `26` bytes, names of `23..=26` bytes appear in full inside `ADV_IND` while truncating to `22` bytes on `ATT_READ_REQ` of `HANDLE_GAP_NAME_VAL`.
4. Build the `<= 31`-byte AD payload via `build_adv_ad_payload()`.
5. Acquire `S_ADV_CFG_LOCK`, copy `(ad, ad_len, connectable)` into `S_STAGED_ADV`, release the lock, and set `S_ADV_RECONFIG_PENDING = true`.
6. Start Core 0 `openmac_ble` if stopped, store `S_ADV_CONNECTABLE` and `S_ADV_ACTIVE`, and wake Core 0 via `ble_notify_sched_task()`.

Calling `openmac_ble_adv_start` or `openmac_ble_gatt_start` with a new name while advertising is already running updates `S_STAGED_ADV` safely under `S_ADV_CFG_LOCK` and defers descriptor updates until the current `ET` finishes. Core 0 applies `S_STAGED_ADV` only when `last_adv_et` is `None` or `et_is_finished(pools, idx)` returns `true` (`((extab0 >> 3) & 0x07) >= 3`). That guarantees DMA descriptors and `CS[0]` change exclusively between completed hardware events. If only TX power changed (`S_TX_POWER_DIRTY`), Core 0 updates `CS[0].set_txrxcntl(...)` in place without rewriting descriptors.

When `S_ADV_RECONFIG_PENDING` runs, Core 0 also clears `S_TX_POWER_DIRTY` because `configure_adv_cs_and_txdesc` reads the latest `ble_get_tx_power()` index directly. If `ad_len == 0` in `S_STAGED_ADV`, Core 0 skips descriptor programming without mutating `CS[0]`.

### Staged reconfiguration and power-update paths

| Core 1 trigger | Flag set | Core 0 condition (`ble_sched_task`) | Applied registers / descriptors |
| --- | --- | --- | --- |
| `openmac_ble_adv_start` / `gatt_start` | `S_ADV_RECONFIG_PENDING` | `adv_on && last_adv_et.map_or(true, et_is_finished)` | Copies `S_STAGED_ADV`, writes `EM_ADV_DATA`, `EM_SCAN_RSP`, `TXDESC[0..1]`, and `CS[0]`; clears `S_TX_POWER_DIRTY`. |
| `openmac_ble_set_tx_power` | `S_TX_POWER_DIRTY` | `adv_on && !S_ADV_RECONFIG_PENDING && et_is_finished` | Updates `CS[0].TXRXCNTL` (`words[12]`) in place with `ble_get_tx_power() & 0x0f`. |
| `openmac_ble_scan_start` | `S_SCAN_RECONFIG_PENDING` | Inside `ble_scan_schedule_window` (`et_is_finished`) | Runs `configure_scan_cs(BLE_SCAN_WIN_HS)` on `CS[1]`, then advances `S_SCAN_CH_IDX`. |

Stopping modes also behave asymmetrically by design: `openmac_ble_adv_stop()` clears `S_ADV_ACTIVE` and `S_ADV_CONNECTABLE` without disturbing an existing `CS[2]` connection, whereas `openmac_ble_gatt_stop()` additionally calls `conn_request_disconnect()` to send `LL_TERMINATE_IND` and tear down any active peripheral link.

## Passive 1M scanning and AD name extraction

Calling `openmac_ble_scan_start()` runs `ble_hw_init()`, clears `S_SCAN_TABLE` under `S_SCAN_LOCK`, resets `S_SCAN_PKTS` to `0`, sets `S_SCAN_RECONFIG_PENDING = true`, starts `openmac_ble` if needed, sets `S_SCAN_ACTIVE = true`, and wakes Core 0.

On Core 0, `ble_scan_schedule_window(et_idx, start_hs)` applies any pending `configure_scan_cs(BLE_SCAN_WIN_HS)` between scan windows, advances `S_SCAN_CH_IDX` across `[0x8025, 0x8026, 0x8027]` (primary channels `37`, `38`, `39`), and schedules `CS[1]` for `BLE_SCAN_WIN_HS = 48` half-slots (`48 * 312.5 us = 15 ms`) at `BLE_PTI_SCAN = 7`.

| `CS[1]` field | Value | Effect |
| --- | --- | --- |
| `CNTL` | `CS_FORMAT_PASSIVE_SCAN \| CS_CNTL_RXBCN \| (1 << 10)` (`0x0428`) | Passive legacy scan (`0x08`), `RXBCN` bit `5`, `PTI_EN` bit `10`. |
| `LINKCNTL` | `0x0801` (`set_adv_linkcntl(1, false)`) | Sets hardware `rxlinklbl = 1` on all scanned packets. |
| `THRCNTL_RATECNTL` | `0x1000` | `RXTHR = 1 << 12`, 1M PHY RX. |
| `BDADDR[0..2]` | `bd_addr` | Local BT address programmed from `bd_addr_ref()`. |
| `SYNCWORD` | `0x8e89_bed6` | Advertising Access Address. |
| `CRCINIT` | `0x0055_5555` | Advertising 24-bit CRC seed. |
| `FILTPOL_RALCNTL` | `0x0000` | Promiscuous advertiser acceptance (no whitelist filtering). |
| `HOPCNTL` | `0x8025..=0x8027` | Rotated per scan window across channels `37`, `38`, and `39`. |
| `RXWINCNTL` | `0x8000 \| 48` (`0x8030`) | Wide RX window in half-slots (`48 * 312.5 us = 15 ms`). |
| `MAXRXTIME` | `48` (`BLE_SCAN_WIN_HS`) | Maximum RX window duration in half-slots. |

## Scan RX parsing and device table

Each received packet whose `rxlinklbl` is `1` while `S_SCAN_ACTIVE` is `true` and `(rxstat & 0x006f) == 0` routes from `ble_drain_rx()` to `ingest_scan_rx(rxphadv, rxchass, raw)`.

`parse_legacy_adv_rx` validates the header before reading the payload buffer:

1. Check `pdu_type = rxphadv & 0x000f` is one of `0` (`ADV_IND`), `2` (`ADV_NONCONN_IND`), `4` (`SCAN_RSP`), or `6` (`ADV_SCAN_IND`); reject extended PDUs such as `0x07` (`ADV_EXT_IND`).
2. Extract `payload_len = (rxphadv >> 8) & 0x00ff` and verify `6 <= payload_len <= 37` and `payload_len <= buf.len()`.
3. Reverse the first `6` payload bytes (`[buf[5], buf[4], buf[3], buf[2], buf[1], buf[0]]`) from over-the-air LSB-first `AdvA` into standard MSB-first `BleScanEntry.addr`.
4. Read `addr_random = (rxphadv & (1 << 6)) != 0`, `rssi = (rxchass & 0x00ff) as u8 as i8`, and `channel = ((rxchass >> 8) & 0x003f) as u8`.
5. Call `parse_ad_name(&buf[6..payload_len], &mut out.name)`.

Casting `(rxchass & 0x00ff) as u8 as i8` preserves hardware's signed two's-complement dBm reading without sign-extension bugs on `u16`. In `scan_ad_name_and_legacy_rx_parsing` (`rust/openmac-ble/tests/ble_hw.rs`), a `22`-byte `ADV_IND` packet with `rxphadv = (22 << 8) | (1 << 6) | 0x00`, `rxchass = (37 << 8) | ((-52i8) as u8 as u16)`, and on-air `AdvA = [0xf2, 0x02, 0xcf, 0x9f, 0xc1, 0x14]` decodes to `addr = [0x14, 0xc1, 0x9f, 0xcf, 0x02, 0xf2]`, `addr_random = true`, `pdu_type = 0`, `rssi = -52`, `channel = 37`, and `name = "OpenMAC-BLE"`.

`parse_ad_name` walks length-prefixed AD structures (`[len, ad_type, val..]`), stopping safely if `len == 0` or `pos + 1 + len > ad.len()`. If both a Shortened Local Name (`0x08`) and a Complete Local Name (`0x09`) appear in the same packet, Complete Local Name (`0x09`) overwrites the shortened value and stops the scan; any name longer than `MAX_SCAN_NAME_LEN = 28` bytes caps at `28` bytes.

`ScanTable` holds up to `MAX_SCAN_DEVICES = 16` distinct `(addr, addr_random)` peers under `S_SCAN_LOCK`, storing each peer in a `#[repr(C)]` `BleScanEntry`:

| `BleScanEntry` field | Type | Contents |
| --- | --- | --- |
| `addr` | `[u8; 6]` | MSB-first peer Bluetooth address. |
| `addr_random` | `bool` | True if `TxAdd` bit (`1 << 6` in `rxphadv`) is set (`rnd` vs `pub`). |
| `pdu_type` | `u8` | Last seen legacy PDU type (`0`, `2`, `4`, or `6`). |
| `rssi` | `i8` | Last RSSI in dBm (`rxchass[7:0]`). |
| `channel` | `u8` | RF channel index (`rxchass[13:8]`). |
| `count` | `u32` | Saturating packet count for this peer. |
| `name_len` | `u8` | Length of `name` (`0..=28`). |
| `name` | `[u8; 28]` | Raw UTF-8/ASCII local name bytes (not null-terminated). |

When an existing peer is seen again, `upsert` updates `rssi`, `channel`, and `pdu_type`, increments `count` with `saturating_add(1)`, and preserves a previously captured name if the new packet carries `name_len == 0` (such as an `ADV_IND` arriving without a name after an earlier `SCAN_RSP`).

`openmac_ble_scan_start()` clears `ScanTable` under `S_SCAN_LOCK` and zeros `S_SCAN_PKTS` before setting `S_SCAN_ACTIVE = true`, preventing stale devices from an earlier session from mixing into fresh results. Conversely, `openmac_ble_scan_stop()` clears only `S_SCAN_ACTIVE`, leaving the up-to-16 captured records intact so `ble scan list` and `/ble/scan` can inspect them after scanning stops. Calling `openmac_ble_scan_snapshot(out, max)` returns `0` immediately when `out` is null or `max == 0`, and otherwise copies `tbl.len.min(max)` entries atomically under `S_SCAN_LOCK`. Both `main_app.rs` (for `ble scan list`) and `ota_server.rs` (for `/ble/scan`) clamp `name_len` to `28` and sanitise control bytes outside `0x20..=0x7e` before formatting.

### Scan parser and table boundary behaviour

| Input condition | Function | Result |
| --- | --- | --- |
| `pdu_type` outside `{0, 2, 4, 6}` (e.g. `0x07` `ADV_EXT_IND`) | `parse_legacy_adv_rx` | Returns `false`; packet ignored without touching `ScanTable`. |
| `payload_len < 6`, `> 37`, or `> buf.len()` | `parse_legacy_adv_rx` | Returns `false`; prevents out-of-bounds `AdvA` or AD read. |
| `ad[pos] == 0` or `pos + 1 + len > ad.len()` | `parse_ad_name` | Stops scanning AD stream cleanly and returns `best_len` found so far. |
| `0x08` (Shortened) followed by `0x09` (Complete) | `parse_ad_name` | `0x09` overwrites `out[..]` and breaks early (`best_len = n`). |
| `0x09` followed by `0x08` | `parse_ad_name` | `0x09` already broke early; `0x08` only writes when `best_len == 0`. |
| Local Name length `> 28` bytes | `parse_ad_name` | Copies first `28` bytes (`val.len().min(MAX_SCAN_NAME_LEN)`). |
| `ScanTable.len == 16` and new peer arrives | `ScanTable::upsert` | Drops the 17th distinct peer without evicting existing entries. |
| Same `addr` with different `addr_random` bit | `ScanTable::upsert` | Treated as a separate entry because key compares both `addr` and `addr_random`. |

## Unified Core 0 scheduler and RX dispatch protection

When both advertising (`CS[0]`) and scanning (`CS[1]`) are enabled without an active connection, `ble_sched_task` alternates between them on Core 0 using `do_adv = adv_on && (!scan_on || (tick & 1) == 0)`. Each pass checks `now_us.wrapping_sub(last_sched_us) >= min_period` (`50..60 ms` for advertising, `50 ms` for scanning), verifies `last_*_et` finished in `ET`, samples `(now_hs, _)` with `ble_try_read_time()`, and schedules `target_hs = (now_hs + 4) & SLOTCLK_MASK` (`1.25 ms` lead) on `next_et_idx()`.

| Active flags (`adv_on`, `scan_on`) | Parity (`tick & 1`) | Scheduled `CS` | `min_period` | `dur_hs` | PTI |
| --- | --- | --- | --- | --- | --- |
| `(true, false)` | any | `CS[0]` (ADV) | `50_000 + advDelay` us | `8` (`2.5 ms`) or `16` (`5 ms`) | `10` |
| `(false, true)` | any | `CS[1]` (Scan) | `50_000` us | `48` (`15 ms`) | `7` |
| `(true, true)` | `0` (even) | `CS[0]` (ADV) | `50_000 + advDelay` us | `8` or `16` | `10` |
| `(true, true)` | `1` (odd) | `CS[1]` (Scan) | `50_000` us | `48` (`15 ms`) | `7` |

Because `tick` increments by `1` whenever either an advertising event or a scan window is pushed to `ACTSCHCNTL`, enabling both modes interleaves one advertising event and one `15 ms` scan window across consecutive `50 ms` ticks. Note `next_et_idx()` advances a wrapping `AtomicU8` modulo `EM_ET_COUNT = 16`, so consecutive advertising and scanning slots never collide inside the Exchange Table. Each advertising trigger increments `S_ADV_EVENTS`, while each valid decoded packet on `CS[1]` increments `S_SCAN_PKTS`.

Scheduling `target_hs = now_hs.wrapping_add(4) & SLOTCLK_MASK` provides `4` half-slots (`1.25 ms`, or `2500` half-microseconds) of lead time ahead of the current hardware clock, well above the `350`-half-microsecond hardware prefetch requirement in `TIMGENCNTL`. Setting `target_hus = 0` aligns every advertising event and passive scan window cleanly onto a `312.5 us` half-slot boundary.

If `ble_try_read_time()` returns `None` (clock sample timeout), `ble_sched_task` skips scheduling on that wake-up without advancing `tick` or `last_sched_us`, retrying on the next `10 ms` tick or interrupt wake-up.

If `S_FSM_ERROR_PENDING` becomes `true` while advertising or scanning is active, `ble_sched_task` resets `last_adv_et = None` and `last_scan_et = None` after `ble_recover_fsm()` completes and sets `S_ADV_RECONFIG_PENDING = true` (when `S_ADV_ACTIVE` is true) and `S_SCAN_RECONFIG_PENDING = true` (when `S_SCAN_ACTIVE` is true). Re-arming both pending flags forces Core 0 to reload `CS[0]`, `TXDESC[0..1]`, and `CS[1]` into the freshly reset Exchange Memory before kicking `ACTSCHCNTL` again.

If a peripheral connection completes during an advertising event, `is_connected()` becomes `true` and `ble_sched_task` switches immediately to calling `conn_tick()` with a `5 ms` wait loop, suspending both `CS[0]` advertising and `CS[1]` scanning until disconnection.

During passive scanning on `CS[1]`, the RW-BLE receiver hears every over-the-air legacy PDU on channels `37`, `38`, and `39`, including third-party `CONNECT_IND` packets addressed to other devices. `ble_drain_rx()` in `rust/openmac-ble/src/conn.rs` passes every descriptor through `classify_rx_packet()`:

- Packets tagged `rxlinklbl == 1` (`CS[1]` passive scan) can return only `RxDispatchAction::ScanRx` or `RxDispatchAction::Ignore`; they never enter `on_connect_ind`.
- Packets tagged `rxlinklbl == 0` (`CS[0]` advertiser) enter `on_connect_ind` only when `!connected && adv_active && adv_connectable`, `(rxstat & 0x006f) == 0`, `(rxph & 0x000f) == 0x05`, `pdu_len == 34`, `parse_connect_ind` passes, and `connect_ind_matches_local_addr` confirms the reversed `AdvA` matches local `bd_addr`.

That link-label separation prevents passive scanning from hijacking third-party connections and prevents ghost connections after `openmac_ble_gatt_stop()` clears `S_ADV_ACTIVE` and `S_ADV_CONNECTABLE`.

:::see-also
- [[ble/overview|BLE 5.0 controller overview]]
- [[ble/rwble-registers-and-em|RW-BLE registers and Exchange Memory]]
- [[ble/connections-and-llcp|Connections, timing, and LLCP]]
- [[guides/ble|BLE controller and GATT server]]
:::
