---
title: A-MPDU aggregation and rate control
summary: Fixed-capacity Block Ack session tables, RX reordering scoreboard, non-dropping TX A-MPDU collector with BAR recovery, and Minstrel-style MCS0-MCS7 rate control.
section: wifi
order: 40
icon: sliders
audience: developers
status: stable
---

`components/80211_mac_rust/rust_crate/src/ampdu.rs` and `rate.rs` implement `#![no_std]` IEEE 802.11n frame aggregation, Block Ack (`BA`) session management, and per-peer dynamic MCS rate selection. Every pool and state table uses fixed-size arrays with zero-sentinel initialisation so static runtimes land in `.bss` with zero heap allocation.

## Block Ack targets and static budgets

Compile-time feature flags shrink session and buffer counts on classic ESP32 (`openmac_target_esp32`) while expanding them on ESP32-S3. All TX and RX A-MPDU slots cap individual MPDUs at `1600` bytes (`MAX_AMPDU_FRAME_LEN`).

| Constant | ESP32-S3 | Classic ESP32 | Meaning |
| --- | --- | --- | --- |
| `MAX_BA_SESSIONS` | `8` | `4` | Concurrent TX and RX Block Ack sessions per `BaSessionTable`. |
| `MAX_BA_WIN_SIZE` | `8` | `8` | Maximum reordering scoreboard window size (`8` MPDUs). |
| `DEFAULT_BA_WIN_SIZE` | `8` | `8` | Default negotiated BA buffer window when request omits size. |
| `MAX_AMPDU_FRAME_LEN` | `1600` | `1600` | Maximum 802.11 MPDU/MSDU byte length per pooled subframe. |
| `RX_REORDER_POOL_SIZE` | `12` | `8` | Shared `1600` B RX out-of-order frame buffer slots (`RxReorderPool`). |
| `TX_AMPDU_QUEUE_COUNT` | `4` | `2` | Concurrent `(peer_mac, tid)` TX A-MPDU queues. |
| `TX_AMPDU_POOL_SIZE` | `8` | `8` | Shared `1600` B TX subframe slots in `TxAmpduCollector`. |
| `DEFAULT_ADDBA_TIMEOUT_US` | `500_000` | `500_000` | Timeout before resetting an unanswered ADDBA Request (`500 ms`). |
| `DEFAULT_REORDER_TIMEOUT_US` | `100_000` | `100_000` | Gap aging flush threshold for missing RX MPDUs (`100 ms`). |
| `MAX_AMPDU_FLUSH_RETRIES` | `4` | `4` | Hardware TX batch retries before dropping a stalled A-MPDU queue. |
| `MAX_AMPDU_QUEUE_AGE_US` | `20_000` | `20_000` | Maximum queue age (`20 ms`) before dropping a stalled batch. |

Both `RxReorderBuffer` (`EMPTY_SLOT = 0`, storing `pool_idx + 1`) and `TxAmpduCollector` rely on zero as their free sentinel. Calling `clear()` uses `core::ptr::write_bytes(..., 0, 1)` to reset tens of kilobytes directly in place without overflowing the 8 KB Rust MAC task stack.

## Sequence arithmetic and Block Ack wire codecs

All sequence number tracking wraps modulo `4096` (`SEQ_MOD = 4096`, `SEQ_MASK = 0x0FFF`). Five inline helpers implement IEEE 802.11 half-space ordering:

- `seq_add(a, b)`: computes `(a + b) & 0x0FFF`.
- `seq_sub(a, b)`: computes modular forward distance `(a - b) & 0x0FFF`.
- `seq_lt(a, b)`: returns `true` when `0 < seq_sub(b, a) < 2048`.
- `seq_le(a, b)`: returns `true` when `a == b` or `seq_lt(a, b)`.
- `seq_in_window(seq, win_start, win_size)`: returns `true` when `seq_sub(seq, win_start) < win_size`.

`frame.rs` parses and serialises IEEE 802.11 Block Ack Control frames (`ControlFrame`) and Management Action frames (`BlockAckAction`, category `ACTION_CAT_BLOCK_ACK = 3`).

### Control frames: Compressed BAR and BA

| Variant / field | Wire size / value | Bit / byte layout |
| --- | --- | --- |
| `ControlFrame::BlockAckReq` | `20` B (`FC_STYPE_CTRL_BAR = 8`) | `FrameCtrl(2) + Duration(2) + RA(6) + TA(6) + bar_control(2) + starting_seq_ctrl(2)`. |
| `ControlFrame::BlockAck` | `28` B (`FC_STYPE_CTRL_BA = 9`) | `FrameCtrl(2) + Duration(2) + RA(6) + TA(6) + ba_control(2) + starting_seq_ctrl(2) + bitmap(8)`. |
| `compressed_bar(ra, ta, tid, ssn)` | `bar_control = ((tid & 0x0F) << 12) \| 0x0004` | Sets Compressed Bitmap bit `2` and packs `ssn << 4` in `starting_seq_ctrl`. |
| `compressed_ba(ra, ta, tid, ssn, bitmap)` | `ba_control = ((tid & 0x0F) << 12) \| 0x0004` | Writes an 8-byte little-endian 64-frame acknowledgement bitmap (`bitmap`). |

`ControlFrame` also exposes `tid()`, `starting_seq_num()`, `ba_is_acked(bitmap, ssn, seq)`, and `ba_set_acked(bitmap, ssn, seq)`. `ampdu.rs` defines matching parameter bitfield helpers:

- `encode_ba_param_set(amsdu, immediate_ba, tid, win_size)`: bit `0` A-MSDU permitted, bit `1` Immediate BA, bits `[5:2]` TID, bits `[15:6]` buffer size (`decode_ba_param_set` unpacks all four).
- `encode_ssc(ssn)` / `decode_ssc(ssc)`: stores the 12-bit Starting Sequence Number in bits `[15:4]` with fragment number `0`.
- `encode_delba_param_set(is_initiator, tid)` / `decode_delba_param_set(val)`: bit `11` marks originator (`1`) vs recipient (`0`), bits `[15:12]` hold TID.
- `encode_compressed_ba_control(tid)`: sets Compressed Bitmap (`0x0004`) and shifts `tid` into bits `[15:12]`.

### Block Ack Action frames and status codes

| Variant | Action value (`body[1]`) | Payload layout (excluding 24-byte MAC header) | Constants |
| --- | --- | --- | --- |
| `BlockAckAction::AddbaReq` | `ACTION_BA_ADDBA_REQ` (`0`) | `Category(3) + Action(0) + dialog_token(1) + ba_param_set(2) + timeout(2) + starting_seq_ctrl(2)` (`9` B). | `BA_STATUS_SUCCESS = 0`, `BA_STATUS_DECLINED = 37`. |
| `BlockAckAction::AddbaResp` | `ACTION_BA_ADDBA_RESP` (`1`) | `Category(3) + Action(1) + dialog_token(1) + status_code(2) + ba_param_set(2) + timeout(2)` (`9` B). | Non-zero `dialog_token` matched against TX `AddbaSent`. |
| `BlockAckAction::Delba` | `ACTION_BA_DELBA` (`2`) | `Category(3) + Action(2) + delba_param_set(2) + reason_code(2)` (`6` B). | `BA_REASON_END_BA = 37`, `BA_REASON_TIMEOUT = 39`. |

## BaSessionTable lifecycle and RX reordering

`BaSessionTable` maintains separate TX originator (`TxBaSession` array, state `TxBaState`: `Idle`, `AddbaSent`, `Established`, `Disabled`) and RX recipient (`RxBaSession` array, state `RxBaState`: `Idle`, `Established`) tables alongside one shared `RxReorderPool<RX_REORDER_POOL_SIZE>`. A single global `mgmt_seq` counter provides fallback sequence numbers for non-BA and management frames.

### Typed session outputs

| Type | Emitter | Fields |
| --- | --- | --- |
| `AddbaReqParams` | `initiate_addba()` | `peer_mac`, `tid`, `dialog_token`, `win_size`, `ssn`, `timeout_tu`, `amsdu_supported`, `immediate_ba`. |
| `AddbaRespParams` | `handle_addba_request()` | `peer_mac`, `tid`, `dialog_token`, `status_code`, `win_size`, `timeout_tu`, `amsdu_supported`, `immediate_ba`, `should_setup_hw`. |
| `DelbaParams` | DELBA frame parameters | `peer_mac`, `tid`, `is_initiator`, `reason_code`. |
| `BarParams` | `ControlFrame` BAR parameters | `peer_mac`, `tid`, `ssn`. |
| `BlockAckParams` | `handle_bar()` | `peer_mac`, `tid`, `ssn`, `bitmap: u64`. |
| `BaAckSummary` | `process_tx_ba_bitmap()` | `ssn`, `bitmap`, `acked_count`, `missing_count`, `missing_seqs: [u16; MAX_BA_WIN_SIZE]`. |
| `AmpduTickEvent` | `ampdu_tick()` | `RxSessionExpired { peer_mac, tid }`, `TxSessionExpired { peer_mac, tid }`, `TxAddbaTimedOut { peer_mac, tid }`. |

### TX originator ADDBA and sequence allocation

1. `initiate_addba(peer_mac, tid, requested_win_size, timeout_tu, now_us)` validates `tid < 8` and unicast non-zero `peer_mac`, ignores duplicates while `AddbaSent`, `Established`, or `Disabled`, allocates a non-zero wrapping `dialog_token`, snapshots `ssn = next_seq`, and transitions the slot to `TxBaState::AddbaSent`.
2. `handle_addba_response()` requires matching `(peer_mac, tid, dialog_token)` in `AddbaSent`. If `status_code == BA_STATUS_SUCCESS` (`0`) and `negotiated_win_size > 0`, it clamps `win_size` to `1..=MAX_BA_WIN_SIZE` and enters `TxBaState::Established`; otherwise it enters `TxBaState::Disabled` so handshake loops stop until `reset_disabled_tx()` runs.
3. `assign_tx_seq_at(&peer_mac, tid, now_us)` allocates monotonic 12-bit sequence numbers per `(peer_mac, tid)` while refreshing `last_activity_us`, falling back to `assign_mgmt_seq()` if all `MAX_BA_SESSIONS` TX slots are full.
4. `process_tx_ba_bitmap(peer_mac, tid, ssn, bitmap, now_us)` inspects `0..win_size` bits in a received Compressed BA bitmap (`ControlFrame::BlockAck`) and populates `BaAckSummary` with acknowledged counts and any missing sequence numbers.
5. `handle_delba_rx(peer_mac, tid, is_initiator)` follows IEEE 802.11 direction rules: `is_initiator == true` calls `teardown_rx()` (so callers run `io.hw_ba_rx_teardown`), while `is_initiator == false` calls `teardown_tx()` back to `TxBaState::Idle` while preserving `next_seq`.

### RX recipient scoreboard and hardware agreement offload

When `handle_addba_request()` accepts an incoming ADDBA Request for unicast `peer_mac` and `tid < 8`, it frees any prior `RxReorderBuffer` slots, clamps `win_size` to `1..=8` (defaulting `0` to `DEFAULT_BA_WIN_SIZE = 8`), initialises `RxReorderBuffer::new(ssn, win_size)`, sets `RxBaState::Established`, and sets `should_setup_hw = true`. Callers immediately invoke `io.hw_ba_rx_setup(&peer_mac, tid, ssn, win_size)` so WDEV programs one of its `8` hardware RX BA agreement slots (`WIFI_MAC_RX_BA_AGREEMENT_BASE`) to reply with hardware Compressed Block Acks during A-MPDU reception. The SoftAP path uses `hw_ba_rx_setup_vif()` with an explicit VIF index, and `ApConfig::ampdu_rx_hw` (default `true`) can suppress the hardware arm while still answering ADDBA with SUCCESS for software reorder experiments.

:::note MeshAp runs single-MPDU
In `OperatingMode::MeshAp` the SoftAP VIF is built with `ampdu_enabled = false`, so client ADDBA requests are declined with `BA_STATUS_DECLINED`. Bench verification on the dual-ESP32-S3 rig (Dec 2026) showed A-MPDU cannot work in this mode:

1. With the hardware RX BA engine armed (`ba_hwfail=0`), DL A-MPDU delivered, but the first uplink A-MPDU burst wedged `WIFI_MAC_RX_AGG_CTRL` against `WIFI_RX_SNIFFER_CTRL` bit 15 (the 4-addr mesh RX bypass requires it). ACKs stopped, both iperf directions collapsed to 0.01 Mbps, and the client was dropped (`ap_stas=0`). Keeping the mesh VIF single-MPDU does not avoid the wedge.
2. The software reorder fallback is unavailable: the S3 radio does not deliver A-MPDU subframes to the RX path when RX AGG is un-armed. The AP-side `rxdata` counter stayed frozen through a full 10 s uplink run while the client aggregated and stalled.
3. A pure-AP control (no mesh VIF, no sniffer bits, hardware RX BA armed) ran A-MPDU clean, but moved uplink UDP only from 3.14 to 3.49 Mbps and collapsed uplink TCP to 0.17 Mbps. At ~3.5 Mbps the client emits one frame per ~3.3 ms, wider than the collector's 2 ms flush age, so batches never exceed one subframe. The ceiling is the client TX side, not airtime.
:::

Incoming QoS unicast MPDUs route through `receive_mpdu()` (`RxReorderBuffer::insert()`), returning one of six `ReorderOutcome` variants:

- `ReorderOutcome::NoSession`: no active `RxBaState::Established` entry exists for `(peer_mac, tid)`.
- `ReorderOutcome::DroppedTooLarge`: frame exceeds `MAX_AMPDU_FRAME_LEN` (`1600` B).
- `ReorderOutcome::Duplicate`: `seq_sub(seq, win_start) >= 2048` (stale) or the target ring slot already holds a packet.
- `ReorderOutcome::Delivered { count }`: exact expected frame (`diff == 0`) or window-advancing frame delivered `count` MPDUs in order. Exact expected frames bypass `RxReorderPool` completely, invoke `deliver(seq, payload)`, advance `head` and `win_start`, and drain contiguous buffered followers via `flush_contiguous()`.
- `ReorderOutcome::Buffered`: frame arrived in `[win_start + 1, win_start + win_size)` while waiting for an earlier gap; allocates a slot in `RxReorderPool`, starts `gap_since_us = now_us` if not already waiting, and waits.
- `ReorderOutcome::PoolExhausted`: `RxReorderPool` already holds `RX_REORDER_POOL_SIZE` frames across active sessions.

When a frame arrives ahead of the window (`diff >= win_size` and `< 2048`), `insert()` advances `win_start` forward by `diff - (win_size - 1)` per IEEE 802.11 §10.24.7.6.2, delivering any buffered frames crossed by `advance_one()` before inserting or delivering the new frame.

### BAR advancement, bitmap building, and aging ticks

When a peer transmits a Compressed Block Ack Request (`ControlFrame::BlockAckReq`), `handle_bar()` invokes `RxReorderBuffer::process_bar()`. If `bar_ssn` is ahead of `win_start`, `process_bar()` advances the scoreboard window to `bar_ssn` (delivering any buffered MPDUs below `bar_ssn` in sequence order), constructs a 64-bit `BlockAckParams` bitmap via `build_ba_bitmap(bar_ssn)`, and lets the caller send `ControlFrame::compressed_ba()`.

`build_ba_bitmap(anchor_ssn)` checks `ahead = seq_sub(win_start, anchor_ssn)`. When `ahead < 64`, it sets bit `0` at `anchor_ssn`, marks bits `0..ahead` as `1` (already delivered before `win_start`), and sets bit `ahead + off` for every occupied reorder slot at `off in 0..win_size`. When `ahead >= 64`, it anchors at `win_start` directly.

### RxReorderBuffer state and query methods

`RxReorderBuffer` stores `win_start: u16`, `head: u8`, `win_size: u8`, `slots: [u8; MAX_BA_WIN_SIZE]`, `has_gap: bool`, and `gap_since_us: i64`. Active sessions also track `timeout_tu`, `last_activity_us`, `peer_mac`, `tid`, and `state` inside `RxBaSession` and `TxBaSession`.

`BaSessionTable` exposes helper methods consumed across MLME state machines and diagnostics: `is_tx_ba_established()`, `rx_state()`, `next_tx_seq()`, `assign_mgmt_seq()`, `reset_disabled_tx()`, `teardown_tx()`, `teardown_rx()`, `remove_peer()`, and `rx_pool_used()`.

On every `ampdu_tick(now_us, reorder_timeout_us, addba_timeout_us, on_deliver, on_event)` call:

1. Each established RX session calls `flush_aged()`. If `has_gap` is true and `now_us - gap_since_us >= reorder_timeout_us` (`100_000` us default), `flush_aged()` advances past empty leading slots to the first occupied slot, delivers that slot and all contiguous followers, and recalculates `has_gap` from any remaining holes.
2. Any established RX or TX session with `timeout_tu > 0` inactive for `>= timeout_tu * 1024` us expires and emits `AmpduTickEvent::RxSessionExpired` or `AmpduTickEvent::TxSessionExpired`.
3. Any TX session stuck in `TxBaState::AddbaSent` for `>= addba_timeout_us` (`500_000` us default) returns to `TxBaState::Idle` and emits `AmpduTickEvent::TxAddbaTimedOut`.

### Stack-safe BaRxScratch demux pattern

Because `StaCore`, `ApCore`, and `MeshFwd` receive tagged MPDUs (`1` byte `(iface_tag << 4) | hw_crypto_bits` prefix + raw 802.11 MPDU) inside `receive_mpdu()` closures, allocating `8 * 1600` B reorder output arrays on the stack would blow the ESP32 task stack. Instead, `InfraStack` and `MeshStack` embed one `BaRxScratch` (`#[repr(C)]`, `tagged: [u8; MAX_AMPDU_FRAME_LEN]`, `mpdus: [([u8; MAX_AMPDU_FRAME_LEN], u16); MAX_BA_WIN_SIZE]`) directly in `.bss`. Both `receive_mpdu` and `handle_bar` copy released frames into `scratch.mpdus` inside the closure, then replay `deliver_data_mpdu()` iteratively without holding simultaneous `&mut ba` borrows.

## Non-dropping TxAmpduCollector and BAR recovery

`TxAmpduCollector` aggregates eligible unicast QoS data frames into contiguous batches before calling `MacBackendIo::tx_ampdu_batch()`.

### Eligibility and uniformity rules

`submit_frame(ba_table, io, peer_mac, tid, is_qos_data, req, now_us)` sends immediately via `io.tx_80211()` (`TxSubmitOutcome::SentSingle`) whenever:

- `!is_qos_data` or `tid >= 8`,
- `peer_mac` is multicast/broadcast or `ZERO_MAC`,
- `req.payload.len() > MAX_AMPDU_FRAME_LEN` (`1600` B), or
- `!ba_table.is_tx_ba_established(&peer_mac, tid)` (falls back to single MPDU TX before ADDBA completes).

For established HT QoS streams, `submit_frame()` checks uniformity against any active `(peer_mac, tid)` queue. If `rate`, `crypto_key_slot`, or `flags & !RS_TX_FLAG_AMPDU` differs from the existing queue head, it flushes the existing queue first (`flush_queue_idx`). All subframes in an A-MPDU batch therefore share exact hardware rate, bandwidth, and CCMP key slot settings.

If no pool slot or queue slot is available, `submit_frame()` flushes the oldest active queue (`oldest_active_queue()` by `created_us`) to reclaim slots. Once the subframe is copied into `TxPoolSlot`, if `count >= min(tx_win_size, RS_AMPDU_MAX_SUBFRAMES_USIZE)` (`8`), `submit_frame()` flushes immediately and returns `TxSubmitOutcome::FlushedBatch(n)`; otherwise it returns `TxSubmitOutcome::Queued(count)`.

### Stall retention and Compressed BAR recovery

When `flush_queue_idx()` submits a batch via `io.tx_ampdu_batch()` and hardware rings are full (`Err(())`), dropping subframes right away would advance the originator's sequence numbers beyond the peer's `RxReorderBuffer::win_start`, freezing delivery for `100 ms` until `DEFAULT_REORDER_TIMEOUT_US` expires.

Instead, `TxAmpduCollector` retains the queued frames inside `TxPoolSlot` entries and increments `flush_retries`:

1. Subsequent calls to `submit_frame()`, `flush_expired(io, now_us)`, or `flush_all(io)` retry `io.tx_ampdu_batch()`.
2. Only when `flush_retries >= MAX_AMPDU_FLUSH_RETRIES` (`4`) or `now_us - created_us >= MAX_AMPDU_QUEUE_AGE_US` (`20_000` us) does `flush_queue_idx()` release the pool slots, increment `dropped_batches` and `dropped_subframes`, and enqueue `(peer_mac, tid)` in `pending_bars`.
3. `StaCore`, `ApCore`, `MeshFwd`, and `MacRuntime::tick()` drain `ampdu_tx.pop_pending_bar()` and call `send_compressed_bar(ba_table, peer_mac, own_mac, tid, io)`, transmitting a `6 Mbps` `ControlFrame::compressed_bar` carrying `ba_table.next_tx_seq(&peer_mac, tid)` so the peer immediately slides its RX reorder window forward.

`flush_expired()` flushes any queue older than `max_age_us`, and `MacRuntime::tick()` runs `flush_expired(io, now_us, 4_000)` every tick. Calling `MacBackendIo::tx_ampdu_batch()` supplies `RS_TX_FLAG_AMPDU` on each request, enabling WDEV hardware A-MPDU aggregation across the batch.

### TxAmpduCollector queues and lifecycle helpers

Each `TxAmpduQueue` inside `TxAmpduCollector` records `active`, `peer_mac`, `tid`, `rate`, `flags`, `crypto_key_slot`, `created_us`, `flush_retries`, `count`, and `slot_indices: [u8; MAX_BA_WIN_SIZE]`. Diagnostic and cleanup entry points include `queued_count()`, `total_queued()`, `flush_queue()`, `flush_all()`, `remove_peer()`, `dropped_batches()`, `dropped_subframes()`, and `clear()`.

A lone pending frame is flushed immediately at the end of a `rust_mac_task()` iteration whenever `rs_mac_event_queue_depth() == 0`. Interactive ping and low-rate TCP traffic therefore avoid waiting for `max_age_us`, while saturated queues accumulate full `8`-subframe batches.

## Minstrel-style dynamic rate control

`PeerRateTable` (`rate.rs`) tracks up to `MAX_RATE_PEERS = 16` neighbours with `DEFAULT_LINK_FAIL_THRESHOLD = 5` consecutive non-probe failures. All state lives in fixed `[PeerRateState; 16]` and `[RateStats; 25]` arrays.

### Fixed rates and bitrate table

Control, management, and multicast frames use helper functions instead of per-peer probing:

- `mgmt_rate()`: `PHY_RATE_6M` (`0x0B`), `ht40 = false`, `sgi = false`, `mcs = None`.
- `bcast_rate()`: `PHY_RATE_1M_L` (`0x00`), `ht40 = false`, `sgi = false`, `mcs = None`.
- `bcast_rate_ofdm()`: `PHY_RATE_6M` (`0x0B`), `ht40 = false`, `sgi = false`, `mcs = None` (used when CCK is disallowed).
- `rate_decision_from_code(phy_rate, allow_ht40)`: translates any `wifi_phy_rate_t` code into a `RateDecision`.

`bitrate_kbps(phy_rate, ht40)` supplies the nominal physical bitrates (in kbps) driving expected throughput calculations across `NUM_RATE_SLOTS = 25` slots:

| Rate code | Slot | Legacy / HT20 LGI (kbps) | HT40 LGI (kbps) | HT20 SGI (kbps) | HT40 SGI (kbps) |
| --- | --- | --- | --- | --- | --- |
| `1M_L` | `0` | `1_000` | `N/A` | `N/A` | `N/A` |
| `2M_L` / `2M_S` | `1` | `2_000` | `N/A` | `N/A` | `N/A` |
| `5M_L` / `5M_S` | `2` | `5_500` | `N/A` | `N/A` | `N/A` |
| `6M` / `9M` | `3` / `17` | `6_000` / `9_000` | `N/A` | `N/A` | `N/A` |
| `11M_L` / `11M_S` | `4` | `11_000` | `N/A` | `N/A` | `N/A` |
| `12M` / `18M` | `5` / `18` | `12_000` / `18_000` | `N/A` | `N/A` | `N/A` |
| `24M` / `36M` | `6` / `19` | `24_000` / `36_000` | `N/A` | `N/A` | `N/A` |
| `48M` / `54M` | `7` / `8` | `48_000` / `54_000` | `N/A` | `N/A` | `N/A` |
| `MCS0` | `9` / `20` | `6_500` | `13_500` | `7_200` | `15_000` |
| `MCS1` | `10` / `21` | `13_000` | `27_000` | `14_400` | `30_000` |
| `MCS2` | `11` / `22` | `19_500` | `40_500` | `21_700` | `45_000` |
| `MCS3` | `12` / `23` | `26_000` | `54_000` | `28_900` | `60_000` |
| `MCS4` | `13` / `24` | `39_000` | `81_000` | `43_300` | `90_000` |
| `MCS5` | `14` / `25` (`17..24` packed) | `52_000` | `108_000` | `57_800` | `120_000` |
| `MCS6` | `15` / packed | `58_500` | `121_500` | `65_000` | `135_000` |
| `MCS7` | `16` / packed | `65_000` | `135_000` | `72_200` | `150_000` |

`NUM_RATE_SLOTS = 25` stores canonical slots `0..=16` (`1M_L..54M`, `MCS0_LGI..MCS7_LGI`), `17` (`MCS0_SGI`), and `18..=24` (`MCS1_SGI..MCS7_SGI`); `9M`, `18M`, `36M` remain outside the three 9/10-step ladders and map via `bitrate_kbps()`. Short-preamble CCK codes (`2M_S`, `5M_S`, `11M_S`) normalise onto canonical slots `1`, `2`, and `4`.

### Rate ladders and peer capability selection

Each peer tracks negotiated `PeerRateCaps` (`ht_capable`, `ht40_capable`, `sgi_20`, `sgi_40`) and `ht40_active = caps.ht_capable && caps.ht40_capable && local_ht40`. Active ladder selection resolves as follows:

| Ladder | Trigger | Ordered slot indices | Rates traversed |
| --- | --- | --- | --- |
| `LEGACY_LADDER` (`9`) | `!caps.ht_capable` | `[0, 1, 2, 3, 4, 5, 6, 7, 8]` | `1M`, `2M`, `5.5M`, `6M`, `11M`, `12M`, `24M`, `48M`, `54M`. |
| `HT_LGI_LADDER` (`10`) | `ht_capable`, SGI inactive for current BW | `[0, 3, 9, 10, 11, 12, 13, 14, 15, 16]` | `1M`, `6M`, `MCS0..MCS7` Long GI. |
| `HT_SGI_LADDER` (`10`) | `ht_capable` and `(ht40 && sgi_40) \|\| (!ht40 && sgi_20)` | `[0, 3, 9, 18, 19, 20, 21, 22, 23, 24]` | `1M`, `6M`, `MCS0_LGI`, `MCS1_SGI..MCS7_SGI`. |

### RSSI seeding and throughput metric

When `PeerRateTable::upsert_peer()` inserts a peer or observes a PHY mode change, `PeerRateState::seed_from_rssi()` picks a conservative starting ladder index from RSSI. It sets the starting slot's `ewma_prob = 8_000` (80.00%) and assigns `5_000` (50.00%) to every lower rung so fallback is immediate while higher MCS rungs require active probing:

| RSSI threshold | HT initial rate | Legacy initial rate |
| --- | --- | --- |
| `>= -55 dBm` | `MCS5` (ladder index `7`) | `24M` (`>= -60 dBm`, index `6`) |
| `>= -64 dBm` | `MCS4` (index `6`) | `6M` (`>= -75 dBm`, index `3`) |
| `>= -72 dBm` | `MCS3` (index `5`) | `6M` (`>= -75 dBm`, index `3`) |
| `>= -78 dBm` | `MCS2` (index `4`) | `2M` (`>= -83 dBm`, index `1`) |
| `>= -84 dBm` | `MCS1` (index `3`) | `1M` (`< -83 dBm`, index `0`) |
| `< -84 dBm` | `MCS0` (index `2`) | `1M` (index `0`) |

For any slot `i`, `RateStats::expected_throughput_kbps(phy_rate, ht40)` evaluates:

```text
((bitrate_kbps(phy_rate, ht40) * ewma_prob) / 10_000) * 16 / (16 + retry_penalty)
```

On every ACKed frame, the slot sample probability is `10_000 / (retry_count + 1)`, and on every failed frame it is `0`. `ewma_prob` updates with `alpha = 0.25` (`(3 * old + sample) / 4`), while `retry_penalty` tracks an `alpha = 0.25` EWMA of `min(retry_count * 4, 255)`.

### PeerRateState and RateStats fields

Each `PeerRateState` slot inside `PeerRateTable` maintains fixed per-peer counters with no dynamic allocations:

| Struct | Fields | Purpose |
| --- | --- | --- |
| `PeerRateCaps` | `ht_capable`, `ht40_capable`, `sgi_20`, `sgi_40` | Selects `LEGACY_LADDER`, `HT_LGI_LADDER`, or `HT_SGI_LADDER` and `ht40_active`. |
| `RateStats` | `ewma_prob` (`0..=10_000`), `attempts`, `successes`, `total_retries`, `consec_failures`, `retry_penalty` (`0..=255`) | Accumulates per-slot EWMA probability and retry cost for throughput comparison. |
| `TxRateFeedback` | `peer_found`, `link_failed`, `newly_failed`, `consec_failures`, `current_rate: RateDecision` | Signals consecutive loss thresholds (`newly_failed` triggers HWMP `PERR`). |
| `PeerRateState` | `active`, `mac`, `caps`, `ht40_active`, `last_rssi`, `last_seen_us`, `tx_counter`, `probe_counter`, `probe_active`, `probe_rate`, `current_ladder_idx`, `consec_failures`, `link_failed`, `stats: [RateStats; 25]` | Tracks probing cadence, current rung, failure streaks, and LRU timestamp (`last_seen_us`). |

### 10% probing, step-down, and peer eviction

`PeerRateTable::select_rate(&peer_mac, now_us)` routes multicast/broadcast MACs to `bcast_rate()` and unknown unicast MACs to `mgmt_rate()`. For tracked peers, `PeerRateState::select_rate()` chooses the highest-throughput ladder slot up to `ladder.len() - 1` (clamped at `<= current_ladder_idx` while `consec_failures > 0` so probing pauses during interference). Every 10th TX (`tx_counter % 10 == 9`) when `consec_failures == 0`, it probes one step higher (`cur_idx + 1`) four out of five times, or one step lower (`cur_idx - 1`) every fifth probe (`probe_counter % 5 == 4`), recording `probe_active = true` and `probe_rate`.

When `PeerRateTable::record_tx_status()` (or `record_tx_outcome()`) processes `TxOutcome`:

1. On `acked == true`, `consec_failures` resets to `0`, `link_failed` clears, and `current_ladder_idx` moves to whichever slot now offers the highest `expected_throughput_kbps`.
2. On `!acked && probe_active && probe_rate == rate`, the loss came from an exploratory probe, so `consec_failures`, `link_failed`, and `current_ladder_idx` remain untouched.
3. On non-probe loss (`!acked`), `consec_failures` increments; if it reaches `link_fail_threshold` (`5`), `TxRateFeedback::link_failed` and `newly_failed` turn `true` (used by 802.11s mesh to drop dead links and emit HWMP `PERR`).
4. Whenever `slot.consec_failures >= 2`, `retry_count >= 2`, or `peer.consec_failures >= 2`, `record_tx_status()` caps that slot's `ewma_prob` at `500` (5%) and steps `current_ladder_idx` down by `1` (or `2` when `peer.consec_failures >= 4`).

If `PeerRateTable::upsert_peer()` is called when all `16` peer slots are occupied, it scans `last_seen_us` across all active peers and evicts the stalest neighbour before inserting the new entry. `PeerRateTable` also exposes `set_link_fail_threshold()`, `link_fail_threshold()`, `peer_count()`, `remove_peer()`, `get_peer()`, `update_rx_rssi()`, `is_link_failed()`, and `active_peer_info()` (returning `(mac, current_rate, last_rssi, consec_failures)`).

`rate.rs` provides pure helpers `is_ht_rate()`, `is_sgi_rate()`, and `mcs_of_rate()` plus `PeerRateState::current_rate()` and `update_caps()`. `PeerRateTable::upsert_peer()` silently ignores `ZERO_MAC` and multicast MACs (`mac[0] & 0x01 != 0`) so broadcast or malformed addresses never consume one of the `16` tracked neighbour slots.

:::see-also
- [[wifi/hal-dma-and-tx-hardening|HAL DMA rings and TX hardening]]
- [[wifi/sta-ap-and-rsna|STA, SoftAP, AP+STA, and RSNA]]
- [[wifi/mesh-80211s|IEEE 802.11s encrypted mesh]]
:::
