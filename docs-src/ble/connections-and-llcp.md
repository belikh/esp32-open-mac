---
title: Connections, timing, and LLCP
summary: Unified RX ring draining, CONNECT_IND validation, anchor timing arithmetic, CSA#1 channel hopping, LLCP-reserved TX queuing, and graceful teardown on CS[2].
section: ble
order: 40
icon: link
audience: developers
status: stable
---

`rust/openmac-ble/src/conn.rs` implements the BLE 5.0 Peripheral (Slave) Link Layer over `CS[2]` (`CS_FORMAT_SLAVE_CONN = 0x03`), managing `RXDESC[0..10]` dispatch, `CONNECT_IND` anchor calculations, CSA#1 hopping, the 16-slot `TxQueue`, and LLCP control procedures.

## Unified RX ring drain and dispatch classifier

All three controller roles (`CS[0]` advertising, `CS[1]` passive scanning, and `CS[2]` peripheral connections) share the single 10-descriptor circular `RXDESC[0..10]` ring at `EM_RXDESC_OFFSET = 0x1000`. At the start of every `ble_sched_task` wake-up, Core 0 runs `ble_drain_rx()` using cursor `S_RX_CUR`.

1. Read `rxptr` via `ptr::read_volatile`; stop immediately if `(rxptr & 0x8000) == 0` because hardware still owns that descriptor.
2. Emit `fence(Ordering::Acquire)` so CPU loads observe DMA writes completed before hardware set `RXDONE` (`0x8000`).
3. Read `rxstat`, `rxphadv`, `rxchass`, `rxclknsync0`, `rxclknsync1`, `rxfcntsync`, `rxlinklbl & 0x1f`, and copy `min(pdu_len, 64)` bytes from `pools.rx_bufs[cur]`.
4. Emit `fence(Ordering::Release)`, write `rxstat = 0`, write `rxptr = rxdesc_em_offset((cur + 1) % 10)` to hand the descriptor back to hardware immediately, and advance `S_RX_CUR`.
5. Pass `(linklbl, rxstat, rxph, pdu_len, payload, ...)` to `classify_rx_packet()` and invoke the matching handler.

Recycling the `RXDESC` entry before running `on_connect_ind` or `on_data_rx` prevents a slow callback from stalling the hardware RX ring under burst traffic.

| `rxlinklbl & 0x1f` | Source `ControlStruct` | Required conditions | `RxDispatchAction` |
| --- | --- | --- | --- |
| `0` | `CS[0]` advertiser | `!connected && adv_active && adv_connectable && (rxstat & 0x006f) == 0 && (rxph & 0x000f) == 0x05 && pdu_len == 34`, valid `parse_connect_ind`, and `connect_ind_matches_local_addr`. | `ConnectInd` (else `Ignore`) |
| `1` | `CS[1]` passive scan | `scan_active && (rxstat & 0x006f) == 0`. | `ScanRx` (else `Ignore`) |
| `2` | `CS[2]` connection | `connected`. | `DataRx` (else `Ignore`) |
| `3..=31` | Unused `CS` slots | Any. | `Ignore` |

`connect_ind_matches_local_addr(adv_a, local_bd_addr)` compares the 6-byte over-the-air LSB-first `AdvA` (`adv_a[0..6]`) against reversed MSB-first eFuse `bd_addr` (`local_bd_addr[5..0]`). Any mismatch, non-connectable state, or RX error bit in `rxstat & 0x006f` (Sync, RXTime, Length, CRC, or MIC error) rejects the packet cleanly.

## `CONNECT_IND` parsing and validation

A valid BLE `CONNECT_IND` payload (`PDU type 0x05`, Bluetooth Core Spec Vol 6 Part B §2.3.3.1) is `34` bytes long. `parse_connect_ind(buf)` extracts all fields into `ConnectIndParams`:

| Byte offset | Length | `ConnectIndParams` field | Wire encoding and validation |
| --- | --- | --- | --- |
| `0..6` | `6` | `init_a` | Initiator (Central) address, LSB-first. |
| `6..12` | `6` | `adv_a` | Advertiser (local Peripheral) address, LSB-first. |
| `12..16` | `4` | `aa` | Little-endian 32-bit Access Address (`aa != 0`). |
| `16..19` | `3` | `crc_init` | 24-bit little-endian `CRCInit` (`buf[16..19]`). |
| `19` | `1` | `win_size_hs` | `WinSize * 4` (`1.25 ms` units converted to `312.5 us` half-slots). |
| `20..22` | `2` | `win_offset_hs` | `WinOffset.saturating_mul(4)` half-slots. |
| `22..24` | `2` | `interval_hs` | `Interval * 4` (`Interval` must be `6..=3200`, i.e., `7.5 ms..=4.0 s`). |
| `24..26` | `2` | `latency` | Peripheral latency in connection events. |
| `26..28` | `2` | `timeout_hs` | `Timeout * 32` (`10 ms` units to half-slots; `Timeout` must be `10..=3200`, i.e., `100 ms..=32.0 s`). |
| `28..33` | `5` | `chm` | 37-bit data channel map (`chm[4] & 0xe0 == 0` and at least `2` bits set). |
| `33` (`[4:0]`) | `5 bits` | `hop` | Hop increment (`5..=16` required). |
| `33` (`[7:5]`) | `3 bits` | `sca` | Central Sleep Clock Accuracy index (`0..=7`). |

Rejecting `aa == 0`, out-of-range `interval`/`timeout`/`hop`, non-zero bits `[39:37]` of `ChM`, or fewer than `2` active data channels prevents malformed over-the-air packets from driving divide-by-zero or out-of-bounds connection schedules.

In `connect_ind_parser_and_anchor_math` (`rust/openmac-ble/tests/ble_hw.rs`), a `34`-byte `CONNECT_IND` carrying `AA = 0x5065_5dab`, `CRCInit = 0x0011_2233`, `WinSize = 2` (`2.5 ms`), `WinOffset = 4` (`5 ms`), `Interval = 24` (`30 ms`), `Timeout = 200` (`2000 ms`), all `37` channels enabled, and `buf[33] = (3 << 5) | 9` produces `win_size_hs = 8`, `win_offset_hs = 16`, `interval_hs = 96`, `timeout_hs = 6400`, `hop = 9`, and `sca = 3`. Setting `hop = 4` or setting upper bit `chm[4] = 0x3f` causes `parse_connect_ind` to return `None`.

## Connection anchor timing, window capping, and clock wrap

Once `CONNECT_IND` passes validation, `on_connect_ind` computes Event 0's exact hardware schedule across four pure `const fn` helpers verified in `rust/openmac-ble/tests/ble_hw.rs`:

1. `rx_sync_to_anchor(rxclknsync0, rxclknsync1, rxfcntsync)` recovers the packet preamble start `(sync_hs, sync_hus)`. Because `RADIOTXRXTIM0.RXPATHDLY = 4` and 1M preamble plus Access Address takes `40 us`, hardware latches sync `44 us` (`88` half-us) after preamble start. Subtracting `88 + fine` from `624` and borrowing `625` half-us across 28-bit `SLOTCLK_MASK` yields the preamble start time.
2. `first_conn_anchor(sync_hs, sync_hus, win_offset_hs, win_size_hs)` adds `connect_req_dur_tab[0] = 352 us` (`704` half-us for the 44-byte `CONNECT_IND` frame at 1 Mbps) plus `transmitWindowDelay = 1.25 ms` (`4` half-slots) plus `win_offset_hs + win_size_hs / 2`, placing the nominal anchor at the centre of the transmit window.
3. `cap_conn_half_win_us(raw_half_win_us, interval_hs)` computes `raw_half_win_us = win_size_hs * 625 / 4 + 150` and clamps it to `[150, min(8000, interval_us / 2 - 151)]` so an RX listening window never exceeds `8 ms` or collides with the next connection event on short intervals such as `7.5 ms` (`24` half-slots).
4. `offset_anchor_minus_hus(anchor_hs, anchor_hus, half_win_us * 2)` shifts the Exchange Table start edge earlier by `2 * half_win_us` half-microseconds (one `half_win_us` in microseconds). Hardware opens RX before `win_offset` and listens for `2 * half_win_us` total around the anchor via `pack_rxwincntl_us(half_win_us)`.

### Worked anchor-timing traces

Host unit tests in `rust/openmac-ble/tests/ble_hw.rs` verify these boundary cases step by step:

| Calculation | Inputs | Result | Timing meaning |
| --- | --- | --- | --- |
| `rx_sync_to_anchor` | `rxclknsync = 0`, `fine = 600` | `(0x0fff_ffff, 561)` | `624 - 88 - 600 = -64`; borrows `1` half-slot (`+625` hus) wrapping `SLOTCLK` to `0x0fff_ffff`. |
| `first_conn_anchor` | `sync = (100, 10)`, `win_offset = 16`, `win_size = 8` | `(125, 89)` | `10 + 704 = 714` -> `+1` hs, `89` hus; `100 + 1 + 4 + 16 + 4 = 125` hs. |
| `offset_anchor_minus_hus` | `anchor = (125, 89)`, `half_win = 1400 us` (`2800` hus) | `(120, 414)` | `2800 / 625 = 4` hs, rem `300` hus; opens `150 us` (`300` hus) before `(121, 89)`. |
| `pack_rxwincntl_us` | `half_win = 1400 us` | `1400` (`0x0578`) | `<= 8191`, encoded directly in microseconds (`2 * 1400 = 2800 us` window). |
| `pack_rxwincntl_us` | `half_win = 9000 us` | `0x801d` (`0x8000 \| 29`) | `> 8191`, switches to half-slot mode: `(18_000 + 624) / 625 = 29` half-slots. |
| `cap_conn_half_win_us` | `raw = 8000 us`, `interval = 24 hs` (`7.5 ms`) | `<= 3599` (`>= 150`) | Clamped below `(7500 / 2) - 150 = 3600` so adjacent `7.5 ms` events never overlap. |

RW-BLE hardware requires at least `350` half-microseconds (`175 us`) of prefetch lead when `ACTSCHCNTL` is kicked (`r_sch_prog_ble_push_hack`). `on_connect_ind` and `conn_tick` enforce a stricter `450`-half-microsecond (`225 us`) guard via `time_is_at_least_future(now_hs, now_hus, et_hs, et_hus, 450)`, skipping forward by `interval_hs` increments (up to `6` on initial connect, `64` in `conn_tick`, or `16` after a connection update) until the next `ET` start falls safely in the future.

When `on_connect_ind` skips Event 0 (`evt_cnt < 6`) because `win_offset_hs` is too tight for the current `now_hs`, each skipped iteration increments `evt_cnt` by `1`, adds `params.interval_hs` to `anchor_hs`, advances `unmapped = csa1_next_unmapped(unmapped, params.hop, 1)`, and recomputes `(et_hs, et_hus)` via `offset_anchor_minus_hus`. It then writes the resulting `evt_cnt` into `CS[2].EVTCNT` (`words[40]`) and `unmapped` into `CS[2].HOPCNTL` so the peripheral joins at the exact channel and event counter expected by the central.

During subsequent connection events in `conn_tick`, Core 0 estimates cumulative crystal drift as `drift_us = intervals_since_sync * intv * 313 / 1000` (roughly `±500 ppm` per interval). While unsynced (`!st.synced`), `raw_half_win` keeps `(win_size_hs * 625 / 4) + 150 + drift_us`; once `on_data_rx` latches a clean packet (`(rxstat & 0x0009) == 0`) on an event, `st.synced` becomes `true`, `intervals_since_sync` resets to `0`, and `raw_half_win` narrows to `200 + drift_us` microseconds.

### Anchor drift and resynchronisation progression

| Link phase | `st.synced` | `intervals_since_sync` | `raw_half_win` (us) | Next action |
| --- | --- | --- | --- | --- |
| Initial `CONNECT_IND` | `false` | `0` | `(win_size_hs * 625 / 4) + 150` | Opens `150 us` early around Event 0 transmit window. |
| Empty / missed events | `false` or `true` | Incremented by `evt_inc` | Previous base `+ drift_us` (capped at `8000`) | Widens listening window to track `±500 ppm` clock drift. |
| First clean RX (`rxstat & 0x0009 == 0`) | `true` | Reset to `0` (`event_rx_synced = true`) | `200 + drift_us` | Re-latches `anchor_hs/hus` from `rxclknsync0..1`/`rxfcntsync`. |
| Connection update instant | Reset `false` | Reset to `0` | `(new_win_size_hs * 625 / 4) + 150` | Shifts `anchor_hs` by `win_offset_hs + win_size_hs / 2`. |
| No valid RX past `timeout_hs` | Any | Any | none | `supervision_timed_out` triggers `teardown_connection()`. |

Supervision timeout uses 28-bit wrap-safe modular comparison:

```rust title="Wrap-safe supervision timeout check (rust/openmac-ble/src/conn.rs)"
pub const fn supervision_timed_out(now_hs: u32, last_valid_rx_hs: u32, timeout_hs: u32) -> bool {
    let diff = now_hs.wrapping_sub(last_valid_rx_hs) & SLOTCLK_MASK;
    diff < 0x0800_0000 && diff >= timeout_hs
}
```

Checking `diff < 0x0800_0000` ensures that if `now_hs` sits slightly behind `last_valid_rx_hs` (for example after `SLOTCLK` wraps past `0x0fff_ffff`), unsigned subtraction does not produce `0x0fff_fffb` and trigger a false timeout.

| `now_hs` | `last_valid_rx_hs` | `timeout_hs` | `(now_hs - last_valid_rx_hs) & 0x0fff_ffff` | `supervision_timed_out` |
| --- | --- | --- | --- | --- |
| `1000` | `1005` | `3200` | `0x0fff_fffb` (`>= 0x0800_0000`) | `false` (clock behind last RX) |
| `4200` | `1000` | `3200` | `3200` | `true` (`1.0 s` elapsed) |
| `50` | `0x0fff_ffcd` (`mask - 50`) | `3200` | `101` | `false` (wrapped across `2^28`) |
| `3200` | `0x0fff_ffcd` (`mask - 50`) | `3200` | `3251` | `true` (wrapped across `2^28`) |

## Connection state lifecycle (`ConnState`)

Core 0 tracks all live peripheral state inside `S_CONN` (`ConnState`) without heap allocation:

| `ConnState` field | Type | Initial value on `CONNECT_IND` | Update / teardown behaviour |
| --- | --- | --- | --- |
| `params` | `ConnectIndParams` | Parsed from `CONNECT_IND` | Updated in place at `pending_chm` or `pending_upd` instant. |
| `anchor_hs`, `anchor_hus` | `u32`, `u16` | Event 0 nominal centre | Re-latched on first `(rxstat & 0x0009) == 0` packet per event (`on_data_rx`). |
| `synced` | `bool` | `false` | Set `true` on clean RX; reset `false` on connection parameter update. |
| `event_rx_synced` | `bool` | `false` | Ensures only the first valid packet per event updates `anchor_hs/hus`. |
| `intervals_since_sync` | `u32` | `0` | Incremented per scheduled interval; drives `drift_us` growth until RX sync. |
| `last_valid_rx_hs` | `u32` | `now_hs` | Updated on `(rxstat & 0x006f) == 0` in `on_data_rx`; tested by `supervision_timed_out`. |
| `conn_evt_cnt` | `u16` | `evt_cnt` (`0` or skipped) | Incremented by `evt_inc` (`1..=64`) per `conn_tick` step; matches LLCP instants. |
| `unmapped_ch` | `u8` | `0` (`+ hop` if skipped) | Advanced via `csa1_next_unmapped(unmapped, hop, evt_inc)`. |
| `sched_et_idx` | `usize` | `et_idx` | Polled in `conn_tick` until `((ET[idx].extab0 >> 3) & 0x07) >= 3`. |
| `tx_prod` | `usize` | `0` | Alternates `0` / `1` across `TXDESC[2]` and `TXDESC[3]`. |
| `version_sent` | `bool` | `false` | Guarantees `LL_VERSION_IND` reply sends at most once per connection. |
| `terminate_rx` | `bool` | `false` | Set by `LL_TERMINATE_IND`; triggers immediate `teardown_connection()` at event end. |
| `disconnect_evts` | `u8` | `0` | Counts events after local `S_DISCONNECT_PENDING`; caps graceful drain at `3` events. |
| `pending_chm` | `PendingChMap` | `active = false` | Holds `[u8; 5]` channel map and 16-bit `instant` from `LL_CHANNEL_MAP_IND`. |
| `pending_upd` | `PendingConnUpd` | `active = false` | Holds new window, interval, latency, timeout, and `instant` from `LL_CONNECTION_UPDATE_IND`. |

## Slave Control Structure (`CS[2]`) and CSA#1 hopping

`configure_slave_conn_cs(&mut cs, &params, initial_unmapped_ch, rxwin_cntl)` populates `CS[2]` once when `CONNECT_IND` arrives:

| `CS[2]` word / field | Value | Meaning |
| --- | --- | --- |
| `CNTL` (`0`) | `0x0403` | `CS_FORMAT_SLAVE_CONN` (`0x03`) \| `PTI_EN` (`1 << 10`). |
| `LINKCNTL` (`1`) | `0x0802` | `linklbl = 2` (matches `classify_rx_packet`), hardware `SN`/`NESN` reset to `0`. |
| `THRCNTL_RATECNTL` (`2`) | `0x1100` | `RXTHR = 1`, `TXTHR = 1`, 1M PHY. |
| `SYNCWORD` (`6..=7`) | `params.aa` | Connection Access Address from `CONNECT_IND`. |
| `CRCINIT` (`8..=9`) | `params.crc_init` | Connection 24-bit `CRCInit`. |
| `HOPCNTL` (`11`) | `0x8000 \| (hop << 8) \| unmapped` | Enables hardware channel selection and stores `lastUnmappedChannel`. |
| `TXRXCNTL` (`12`) | `ble_get_tx_power()` | Clamped 4-bit TX power index (`0..=15`). |
| `RXWINCNTL` (`13`) | `rxwin_cntl` | Initial half-window from `pack_rxwincntl_us`. |
| `TXDESCPTR` (`14`) | `txdesc_em_offset(2)` (`0x141c`) | Points hardware to `TXDESC[2..3]` ping-pong ring. |
| `CHMAP` (`17..=19`) | `params.chm` | 37-bit active data channel bitmask. |
| `MAXRXBYTE` (`20`) | `64` | Maximum RX payload limit per PDU. |
| `CONN_MAXRXTIME` (`21`) | `0` | Unbounded within `ET` event duration (`dur_hs`). |
| `EVTCNT` (`40`) | `evt_cnt` | Initial `connEventCount` (`0` unless Event 0 had to skip). |

Because RW-BLE hardware adds `hop` modulo `37` to `HOPCNTL[5:0]` at event start (`lastUnmappedChannel`), `on_connect_ind` initialises `unmapped = 0` when `evt_cnt == 0` so Event 0 uses `(0 + hop) % 37` per Core Spec Vol 6 Part B §4.5.8.2. For subsequent events, `csa1_next_unmapped(last_unmapped, hop, evt_inc)` computes `(last_unmapped + hop * evt_inc) % 37`.

Between connection events in `conn_tick`, Core 0 updates only `HOPCNTL`, `RXWINCNTL`, and `EVTCNT` (plus `CHMAP` on channel-map instant or `TXRXCNTL` when `S_TX_POWER_DIRTY` is set). It never overwrites `LINKCNTL` (`SN`/`NESN` sequence bits) or `TXDESCPTR`, allowing hardware to maintain acknowledgement state and ring pointers across events.

Each connection event is scheduled on `CS[2]` via `ble_schedule_et(et_idx, 2, et_hs, et_hus, dur_hs, BLE_PTI_CONN)` with `BLE_PTI_CONN = 14` and `dur_hs = ((half_win_us * 2) / 312 + 8).max(16)`. If `conn_tick` ever needs more than `64` event skips to reach a future `450`-hus lead (indicating severe clock stall), it calls `teardown_connection()` instead of wrapping `connEventCount`.

### Verified `CS[2]` snapshot and `pack_data_txph` words

`slave_conn_cs_and_data_txph_packing` in `rust/openmac-ble/tests/ble_hw.rs` verifies the exact `ControlStruct` words written for `AA = 0x1234_5678`, `CRCInit = 0x00cc_bbaa`, all `37` data channels, `hop = 7`, and `rxwin_cntl = 0x8008`:

| `ControlStruct` word | Hex value | Decoded meaning |
| --- | --- | --- |
| `words[0..=2]` | `0x0403`, `0x0802`, `0x1100` | `SLAVE_CONN \| PTI_EN`, `LINK_EN \| linklbl=2`, `RXTHR=1 \| TXTHR=1`. |
| `words[6..=9]` | `0x5678`, `0x1234`, `0xbbaa`, `0x00cc` | Access Address (`0x1234_5678`) and `CRCInit` (`0x00cc_bbaa`). |
| `words[11]` | `0x8707` | `FH_EN (0x8000) \| (hop=7 << 8) \| unmapped=7`. |
| `words[13..=14]` | `0x8008`, `0x141c` | `rxwincntl = 0x8008` and `txdesc_em_offset(2) = 0x141c`. |
| `words[17..=20]` | `0xffff`, `0xffff`, `0x001f`, `64` | Full 37-channel map and `MAXRXBYTE = 64`. |
| `words[40]` | `0x0000` | Initial `EVTCNT = 0`. |

Data-channel TX headers follow `pack_data_txph(llid, md, len)`: `pack_data_txph(2, false, 11)` encodes `0x0b02` (`L2CAP Start`, `MD = 0`, `11` bytes), and `pack_data_txph(3, true, 9)` encodes `0x0913` (`LLCP Control`, `MD = 1`, `9` bytes).

## Data channel TX ring and LLCP-reserved queue

Outgoing BLE Data Channel PDUs travel through a two-stage pipeline: `TxQueue` (a 16-entry circular software FIFO protected by `S_TXQ_LOCK`) and `TXDESC[2..3]` (a 2-descriptor circular hardware ping-pong ring backed by `EM_CONN_TXBUF0_OFFSET = 0x2040` and `EM_CONN_TXBUF1_OFFSET = 0x2080`).

`TxQueue` stores `[TxPdu; 16]` where each `TxPdu` holds `llid: u8`, `len: u8`, and `data: [u8; 27]`, enforcing priority tail reservation (`TXQ_CAP = 16`, `TXQ_RESERVED_SLOTS = 4`, `TXQ_NORMAL_LIMIT = 12`):

- `TxPrio::Notification` (unsolicited GATT notifications) accepts items only while `count < 12`.
- `TxPrio::Control` (LLCP `LLID = 3` control responses, `LL_TERMINATE_IND`, and ATT replies) can use all `16` slots.
- Payloads larger than `27` bytes are always rejected; failed enqueues increment `S_CONN_TX_DROPS` (`OpenmacBleStatus.conn_tx_drops`).

Reserving the top `4` slots prevents burst telemetry notifications from ever blocking an `LL_VERSION_IND`, `LL_CHANNEL_MAP_IND`, `LL_TERMINATE_IND`, or `ATT_WRITE_RSP` exchange.

```text title="TxQueue 16-slot capacity and priority reservation (rust/openmac-ble/src/conn.rs)"
Slots: [ 0 .. 11 ] (TXQ_NORMAL_LIMIT = 12) | [ 12 .. 15 ] (TXQ_RESERVED_SLOTS = 4)
  TxPrio::Notification -> accepted while len < 12; 13th returns false (+S_CONN_TX_DROPS)
  TxPrio::Control      -> accepted across all 16 slots (len < TXQ_CAP = 16)
```

In `tx_queue_llcp_reservation_and_notification_backpressure`, filling `12` notifications followed by `4` control PDUs (`LL_TERMINATE_IND`, `ATT_WRITE_RSP`, `LL_PING_RSP`, `LL_FEATURE_RSP`) drains in strict FIFO order without overtaking or dropping any control frame, while a 17th push or any payload `> 27` bytes returns `false`.

Inside `pump_tx(st)`, Core 0 inspects up to `2` descriptors starting at `st.tx_prod & 1`:

```text title="Two-slot Data Channel TXDESC[2..3] ping-pong ring (rust/openmac-ble/src/conn.rs)"
TXDESC[2] (0x141c) <---> TXDESC[3] (0x142a)
  txdataptr: 0x2040        txdataptr: 0x2080
  TXDONE (bit 15):         TXDONE (bit 15):
    1 -> Core 0 fills PDU    0 -> RW-BLE transmits
    0 -> handed to HW        1 -> HW marks completed
```

1. Read `txptr` of `TXDESC[2 + slot]`. If `(cur_ptr & 0x8000) == 0`, hardware still owns the descriptor, so stop.
2. Emit `fence(Ordering::Acquire)` and pop one `TxPdu` from `S_TXQ` under `S_TXQ_LOCK`, recording `more_data = !q.is_empty()`.
3. Volatile-copy `pdu.len` bytes into `scan_rsp_buf + 0x40 + slot * 0x40`, set `txdataptr = 0x2040 + slot * 0x40`, and set `txphadv = pack_data_txph(pdu.llid, more_data, pdu.len)`.
4. Emit `fence(Ordering::Release)`, write `txptr = txdesc_em_offset(2 + (slot ^ 1))` (clearing `TXDONE` bit `15`), flip `st.tx_prod ^= 1`, and increment `S_CONN_TX_PKTS`.

Because `CS[2].TXDESCPTR` stays pinned to `0x141c` (`TXDESC[2]`) at connect time and `st.tx_prod` alternates `0` and `1`, `TXDESC[2]` and `TXDESC[3]` form a closed 2-slot ping-pong ring. Clearing `TXDONE` (`0x8000`) on `txptr` only after `fence(Ordering::Release)` guarantees hardware never reads half-written `txphadv` or `EM_CONN_TXBUF` bytes. Setting `MD` (`More Data`, bit `4`) when `!q.is_empty()` signals the central to keep the connection event open for the second slot or subsequent packet.

On RX inside `on_data_rx`, hardware status bits in `RxDesc.rxstat` govern anchor tracking, duplicate suppression, and payload routing:

| `rxstat` mask | Condition tested | Action in `on_data_rx` |
| --- | --- | --- |
| `(rxstat & 0x0009) == 0` | Valid Sync + CRC and `!st.event_rx_synced` | Latches `rx_sync_to_anchor` into `st.anchor_hs/hus`, sets `st.synced = true`, resets `intervals_since_sync = 0`. |
| `(rxstat & 0x006f) != 0` | Sync, RXTime, Length, CRC, or MIC error | Drops packet immediately without refreshing `last_valid_rx_hs`. |
| `(rxstat & 0x0010) != 0` | `NESNERR` (peer retransmitted duplicate PDU) | Refreshes `last_valid_rx_hs` but drops duplicate before LLCP/GATT delivery. |
| Clean non-duplicate | `llid == 3` vs `llid == 1 \| 2` | Routes `llid == 3` to `handle_llcp_pdu`, `1 \| 2` to `gatt_handle_acl_rx`, then calls `pump_tx(st)`. |

## LLCP control procedures and teardown

`handle_llcp_pdu(pdu, version_sent, out_rsp)` handles BLE 5.0 Link Layer Control PDUs (`LLID = 3`) and returns an `LlcpAction`. Validated wire layouts for every supported opcode appear below:

| Opcode | PDU | Wire bytes and field validation | `LlcpAction` |
| --- | --- | --- | --- |
| `0x00` | `LL_CONNECTION_UPDATE_IND` | `12` B: `[0]=0x00`, `[1]=WinSize`, `[2..4]=WinOffset`, `[4..6]=Interval (6..=3200)`, `[6..8]=Latency`, `[8..10]=Timeout (10..=3200)`, `[10..12]=Instant`. | `ScheduleConnUpdate` (or `None` if invalid) |
| `0x01` | `LL_CHANNEL_MAP_IND` | `8` B: `[0]=0x01`, `[1..6]=ChM` (`chm[4] &= 0x1f`, `>= 2` bits set), `[6..8]=Instant`. | `ScheduleChMapUpdate` (or `None` if invalid) |
| `0x02` | `LL_TERMINATE_IND` | `>= 1` B (`[0]=0x02`, `[1]=ErrorCode`); sets `st.terminate_rx = true`. | `Terminate` |
| `0x08` | `LL_FEATURE_REQ` | Replies with `9`-byte `LL_FEATURE_RSP`: `[0x09, 0, 0, 0, 0, 0, 0, 0, 0]` (basic unencrypted 1M BLE). | `Reply(9)` |
| `0x0c` | `LL_VERSION_IND` | Replies once per link with `6` B: `[0x0c, 0x09, 0xff, 0xff, 0x01, 0x00]` (BLE 5.0 `0x09`) and sets `*version_sent = true`. | `Reply(6)` once, then `None` |
| `0x12` | `LL_PING_REQ` | Replies with `1`-byte `LL_PING_RSP`: `[0x13]`. | `Reply(1)` |
| `0x14` | `LL_LENGTH_REQ` | Replies with `9`-byte `LL_LENGTH_RSP`: `[0x15, 27, 0, 0x48, 0x01, 27, 0, 0x48, 0x01]` (`27` B / `328 us`). | `Reply(9)` |
| Other | Unknown opcode | Replies with `2`-byte `LL_UNKNOWN_RSP`: `[0x07, op]`. | `Reply(2)` |

When `st.pending_chm.active` is set, `conn_tick` checks `conn_evt_cnt.wrapping_sub(instant) < 0x8000` and applies `cs.set_chmap(&chm)` cleanly before scheduling that event.

When `st.pending_upd.active` hits `instant` (`diff = conn_evt_cnt.wrapping_sub(instant) < 0x8000`), `conn_tick` handles the transition even if `conn_tick` skipped one or more events past `instant` (`diff > 0`):

1. Recover the old anchor at the exact instant via `anchor_at_inst = next_hs.wrapping_sub(diff * old_intv) & SLOTCLK_MASK`.
2. Replace `params.win_size_hs`, `params.interval_hs` (`>= 24`), `params.latency`, and `params.timeout_hs` (`>= 320`).
3. Compute the new anchor `next_hs = (anchor_at_inst + win_offset_hs + win_size_hs / 2 + diff * new_intv) & SLOTCLK_MASK`, store it into `st.anchor_hs`, reset `st.intervals_since_sync = 0`, and set `st.synced = false`.
4. Recompute `half_win_us` from the new `win_size_hs` and `interval_hs`, shift `(et_hs, et_hus)` earlier by `half_win_us * 2`, and advance up to `16` new intervals if needed until `time_is_at_least_future(now_hs, now_hus, et_hs, et_hus, 450)` holds.

Validating `LL_CONNECTION_UPDATE_IND` (`interval` `6..=3200`, `timeout` `10..=3200`, `len >= 12`) and `LL_CHANNEL_MAP_IND` (`>= 2` active channels, `len >= 8`, `chm[4] & 0x1f`) inside `handle_llcp_pdu` ensures malformed central requests never corrupt `CS[2]` timing or divide/shift bounds.

| LLCP test payload | Validation rule | Expected `LlcpAction` |
| --- | --- | --- |
| `[0x01, 0x00, 0, 0, 0, 0, 0x10, 0x00]` | `0` active channels (`< 2`). | `LlcpAction::None` (rejected). |
| `[0x01, 0x04, 0, 0, 0, 0, 0x10, 0x00]` | `1` active channel (`< 2`). | `LlcpAction::None` (rejected). |
| `[0x01, 0x03, 0, 0, 0, 0xe0, 0x20, 0x00]` | `2` active channels; upper `3` bits `0xe0` masked to `0x00`. | `ScheduleChMapUpdate { chm: [0x03, 0, 0, 0, 0x00], instant: 0x0020 }`. |
| `LL_CONNECTION_UPDATE_IND` (`interval = 0, 5, 3201` or `timeout = 9, 3201`) | Outside `6..=3200` interval or `10..=3200` timeout. | `LlcpAction::None` (rejected). |
| `LL_CONNECTION_UPDATE_IND` (`interval = 6, timeout = 10, win_size = 2`) | Minimum valid boundary. | `ScheduleConnUpdate { win_size_hs: 8, interval_hs: 24, timeout_hs: 320, .. }`. |
| `LL_CONNECTION_UPDATE_IND` (`interval = 3200, timeout = 3200, win_size = 2`) | Maximum valid boundary. | `ScheduleConnUpdate { win_size_hs: 8, interval_hs: 12_800, timeout_hs: 102_400, .. }`. |

Graceful local disconnect via `openmac_ble_gatt_stop()` calls `conn_request_disconnect()`:

1. Atomically set `S_DISCONNECT_PENDING = true` and enqueue `LL_TERMINATE_IND` (`[0x02, 0x13]`, Remote User Terminated Connection) with `TxPrio::Control` so `TXQ` reservation guarantees space.
2. Wake Core 0 via `ble_notify_sched_task()`.
3. In `conn_tick`, wait until either `disconnect_evts >= 2 && tx_ring_idle(pools)` (`TXDESC[2..3]` both have `TXDONE = 1` and `TxQueue` is empty) or `disconnect_evts >= 3`.
4. Run `teardown_connection()`: clear `S_CONNECTED` and `S_DISCONNECT_PENDING`, write `0x8000 | txdesc_em_offset(...)` into `TXDESC[2..3]` so stale PDUs never leak onto a future connection, clear `S_TXQ`, and call `gatt_reset_connection()`.

:::see-also
- [[ble/overview|BLE 5.0 controller overview]]
- [[ble/rwble-registers-and-em|RW-BLE registers and Exchange Memory]]
- [[ble/advertising-and-scanning|Advertising, scanning, and scheduler]]
- [[ble/gatt-server-and-c-api|GATT server, ATT, and C ABI]]
:::
