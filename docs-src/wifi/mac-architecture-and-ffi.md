---
title: MAC architecture, pools, and FFI
summary: C-ABI structs, compile-time layout assertions, 12-frame smart pool, queue reservation, MacBackendIo trait, snapshot seqlock, and frame.rs wire codecs.
section: wifi
order: 20
icon: code
audience: developers
status: stable
---

`components/80211_mac_rust/include/80211_mac_interface.h`, `ffi.rs`, `types.rs`, `interface.rs`, `frame.rs`, and `lib.rs` define the binary boundary, zero-alloc frame codecs, and runtime event loop between the pure-Rust 802.11 MAC, `openmac-hal`, `openmac-wifi`, and `openmac-app`.

Every cross-layer call passes through fixed-capacity DMA pools, bounded FreeRTOS queues, or a seqlock-protected query snapshot with zero dynamic heap allocation inside protocol state machines.

## C ABI structures and layout assertions

`ffi.rs` imports `bindgen` output from `80211_mac_interface.h` into `crate::ffi::sys` and enforces compile-time size assertions on `wifi_pkt_rx_ctrl_openmac_t`. Because ESP32-S3 and classic ESP32 pack different bitfields for `noise_floor` and antenna metadata, the header selects target-specific padding via `sdkconfig.h`.

| Struct or enum | Size / bounds | Target invariant | Purpose |
| --- | --- | --- | --- |
| `wifi_pkt_rx_ctrl_openmac_t` | `48` B (S3) / `28` B (ESP32) | Asserted via `const _` in `ffi.rs` | Hardware RX radio metadata header (`rssi`, `rate`, `mcs`, `cwb`, `sgi`, `timestamp`, `sig_len`, `rx_state`). |
| `dma_list_item` | `12` B (`packed`) | `size: 12`, `length: 12`, `_unknown: 6`, `has_data: 1`, `owner: 1` + `packet` + `next` | WDEV RX and TX scatter-gather DMA descriptor. |
| `rs_smart_frame_t` | `payload_size = 2352` B | `payload` in internal DMA SRAM | TX frame descriptor carrying `rate`, `flags`, `crypto_key_slot`, `tid`, `tx_retries_limit`, and `tx_ctx`. |
| `rs_tx_ampdu_batch_t` | Up to `RS_AMPDU_MAX_SUBFRAMES` (`8`) | `count` in `1..=8` | Batched HT A-MPDU descriptor passing `frames[8]`, `tid`, `flags`, `crypto_key_slot`, `rate`, and `tx_ctx`. |
| `rs_tx_status_t` | `peer_mac[6]`, `rate`, `flags`, `retry_count`, `acked`, `tx_ctx` | Posted only when `RS_TX_FLAG_REPORT_STATUS` is set | Hardware TX completion feedback driving `PeerRateTable`. |
| `rs_openmac_cfg_t` | `mode`, `channel`, `bandwidth`, STA/AP/Mesh fields | Populated by `openmac_wifi_get_runtime_cfg` or Kconfig fallback | Unified runtime configuration snapshot polled on init and `RS_MAC_CMD_UPDATE_CFG`. |
| `rs_mac_cmd_t` | `cmd`, `mode`, `channel`, `bw`, `mac[6]`, `reason_code`, `active_scan` | Depth `16` (`MAC_CMD_QUEUE_DEPTH`) | Asynchronous control command sent from `openmac-wifi` or CLI to `rust_mac_task`. |
| `rs_rx_frame_t` | `payload`, `payload_length`, `payload_size`, `rate`, `rssi` | Tagged `rustbindgen nocopy` | Non-copy handle struct for RX frame metadata. |
| `rs_wifi_scan_record_t` | `bssid[6]`, `ssid[33]`, `channel`, `second_chan`, `rssi`, `authmode`, `ht_capable`, `ht40_capable` | Exported in `lib.rs` and mirrored in `openmac-wifi` | C-ABI scan result and connected AP summary. |

TX flags defined in `80211_mac_interface.h` control hardware slot behaviour on every frame or A-MPDU batch:

| Constant | Value | Effect in `openmac-hal` |
| --- | --- | --- |
| `RS_TX_FLAG_NONE` | `0x00` | Normal unicast transmission waiting for 802.11 ACK (`MAC_TX_PLCP0_ACK_WAIT_BIT`). |
| `RS_TX_FLAG_NO_ACK` | `0x01` | Clears ACK wait for broadcast, multicast, and Probe Request frames. |
| `RS_TX_FLAG_HT40` | `0x02` | Sets the `CBW40` bit (bit `7`) in `MAC_TX_HT_SIG` when `is_ht != 0`. |
| `RS_TX_FLAG_AMPDU` | `0x04` | Enables A-MPDU formatting, `MAC_TX_PLCP0_BA_WAIT_BIT`, and `S_AMPDU_STAGE` delimiter copy. |
| `RS_TX_FLAG_HW_ENCRYPT` | `0x08` | Programs `crypto_key_slot` (`0..15`) into `MAC_TX_PLCP1[21:17]`; clears to `0x1f` when unset. |
| `RS_TX_FLAG_REPORT_STATUS` | `0x10` | Requests `c_post_tx_status()` completion delivery to `RUST_MAC_EVENT_QUEUE`. |

Hardware RX crypto offload returns `rs_rx_hw_crypto_status_t` from `openmac_hw_dma_get_hw_crypto_status()` (`RS_RX_CRYPTO_NONE = 0`, `RS_RX_CRYPTO_HW_OK = 1`, `RS_RX_CRYPTO_HW_KEY_MISS = 2`, `RS_RX_CRYPTO_HW_MIC_ERR = 3`). `rust_crate::types::RxCryptoStatus` mirrors those four variants directly.

### Rust type wrappers in types.rs

`types.rs` wraps C-ABI enums and structs into idiomatic Rust types with automatic `From` conversions and RAII cleanup:

| Rust type | Backing C enum or struct | Key invariants |
| --- | --- | --- |
| `OperatingMode` | `rs_operating_mode_t` | `Mesh`, `Sta`, `Ap`, `ApSta`. |
| `ChannelBandwidth` | `rs_chan_bw_t` | `Bw20`, `Bw40Above`, `Bw40Below`. |
| `AuthMode` | `rs_auth_mode_t` | `Open`, `Wpa2Psk`, `Wpa3Sae`, `Wpa2Wpa3Psk`. |
| `KeyCipher` | `rs_key_cipher_t` | `None`, `Ccmp128`, `Tkip`, `BipCmac128`. |
| `MacCommandKind` / `MacCommand` | `rs_mac_cmd_type_t` / `rs_mac_cmd_t` | `None`, `SetMode`, `Start`, `Stop`, `StaConnect`, `StaDisconnect`, `ScanStart`, `ScanStop`, `SetChannel`, `DeauthSta`, `UpdateCfg`. |
| `OpenMacConfig` | `rs_openmac_cfg_t` | Clamps `channel` (`1..=13`) and length fields (`<= 32` SSID/mesh ID, `<= 64` passphrases); zeroes all three passphrases in `Drop`. |
| `PeerKeyInfo` | Internal key record | Stores `slot`, `cipher`, `key: [u8; 16]`, `pn`, `is_pairwise`; calls `ffi::zeroize_bytes(&mut self.key)` and clears `pn = 0` on `Drop`. |
| `RxFrameMeta` | `wifi_pkt_rx_ctrl_openmac_t` | Holds `rssi`, `rate`, `mcs`, `sig_mode`, `cwb`, `sgi`, `channel`, `secondary_channel`, `filter_match`, `timestamp_us`, `hw_crypto`. |
| `TxFrameRequest<'a>` / `TxOutcome` | `rs_smart_frame_t` / `rs_tx_status_t` | Borrows payload slice for TX; carries `tx_ctx: usize` back through completion. |

## 12-frame smart pool and DMA memory pools

`interface.rs` replaces `80211_mac_interface.c` in pure Rust. Calling `interface_init()` (invoked by `c_mac_task()` before `rust_mac_task()`) is idempotent via `INIT_DONE` (`AtomicBool`) and allocates all DMA-facing buffers once at startup.

| Pool | Capacity | Element size | Memory capability | Mutex |
| --- | --- | --- | --- | --- |
| `SMART_FRAME_LIST` | `12` (`NUM_TX_SMART_FRAME_BUFFERS`) | `rs_smart_frame_t` + `2352` B (`IEEE80211_MAX_FRAME_LEN`) | `MALLOC_CAP_DMA \| MALLOC_CAP_INTERNAL` | `SMART_FRAME_MUX` |
| `TX_STATUS_POOL` | `16` (`NUM_TX_STATUS_BUFFERS`) | `rs_tx_status_t` | Static `.bss` (`SyncCell`) | `TX_STATUS_MUX` |
| `MAC_RX_FRAME_LIST` | `4` (`NUM_RX_BUFFERS`) | `2304` B (`IEEE80211_MAX_PAYLOAD_LEN`) | `MALLOC_CAP_DMA \| MALLOC_CAP_INTERNAL` | `RX_FRAME_MUX` |

Every DMA allocation passes through `assert_internal_dma_ptr()`, which panics if the pointer is null, unaligned (`addr & 0x3 != 0`), or outside internal SRAM (`(addr & 0xfff0_0000) == 0x3fc0_0000` on ESP32-S3, `0x3ff0_0000` on ESP32).

### Smart frame allocation and double-free guard

When `rs_get_smart_frame(size_required)` locates a free slot with `payload_size >= size_required`, it marks `in_use = true` under `SMART_FRAME_MUX` and calls `reset_smart_frame_metadata()`. Resetting sets `payload_length = 0`, `rate = 0`, `flags = RS_TX_FLAG_NONE`, `crypto_key_slot = RS_CRYPTO_KEY_SLOT_NONE` (`0xff`), `tid = 0`, `tx_retries_limit = 7`, and `tx_ctx = null`.

Both `rs_recycle_tx_smart_frame()` and `c_recycle_tx_smart_frame()` scan `SMART_FRAME_LIST` for a matching pointer and call `abort()` if the frame is already free or belongs to an unknown address. That invariant turns silent pool corruption or double-free bugs into an immediate crash on the test bench. The same abort check guards `c_recycle_mac_rx_frame()` on `MAC_RX_FRAME_LIST`.

### Four-byte FCS reservation

WDEV TX hardware computes and appends the 4-byte CRC32 Frame Check Sequence (`IEEE80211_FCS_LEN = 4`) on the wire, but its TX descriptor length field (`payload_length`) must include those 4 bytes. `populate_smart_frame()` in `types.rs` checks `len.checked_add(4)` against `(*smart).payload_size`, copies the 802.11 frame body, zeroes the trailing 4 bytes (`ptr::write_bytes(..., 0, 4)`), and sets `payload_length = len + 4`.

`HardwareBackendIo::tx_ampdu_batch()` allocates one `rs_smart_frame_t` per subframe (`1..=8`). If any allocation fails mid-batch, it immediately recycles all previously allocated frames in that partial batch before returning `Err(())`, preventing smart-pool leaks during queue contention.

### Target vs host stub compilation

`interface.rs` splits into `pub mod device` (`#[cfg(any(target_arch = "xtensa", target_os = "none"))]`) and `pub mod host_stubs` (`#[cfg(not(...))]`). Under `cargo test` on Linux, `host_stubs` supplies deterministic `rs_*` C symbols (`iface_1_mac_addr = 02:00:00:00:01:01`, `iface_2_mac_addr = 02:00:00:00:01:02`, `SystemTime`-backed `rs_get_time_us()`) so `rust_crate` unit and integration tests link without FreeRTOS or hardware SRAM.

## Event and command queues

`interface_init()` creates two FreeRTOS base queues:

- `RUST_MAC_EVENT_QUEUE`: depth `64` (`MAC_EVENT_QUEUE_DEPTH`), carrying `RustMacEventQueueItem` (`ptr`, `rs_event_type_t`, `len`).
- `MAC_CMD_QUEUE`: depth `16` (`MAC_CMD_QUEUE_DEPTH`), carrying `rs_mac_cmd_t` value payloads.

Four event types flow through `RUST_MAC_EVENT_QUEUE`:

| `rs_event_type_t` | Producer | Payload pointer | Recycled by |
| --- | --- | --- | --- |
| `EVENT_TYPE_MAC_TX_DATA_FRAME` (`0`) | `c_transmit_data_frame()` | Heap `[iface_u8, eth_frame...]` (`len + 1`) | `rs_recycle_mac_tx_data()` (`free`) |
| `EVENT_TYPE_MAC_FREE_RX_DATA` (`1`) | Unused enum slot | N/A | N/A |
| `EVENT_TYPE_PHY_RX_DATA` (`2`) | `c_hand_rx_to_mac_stack()` | `*mut dma_list_item` | `rs_recycle_dma_item()` |
| `EVENT_TYPE_PHY_TX_STATUS` (`3`) | `c_post_tx_status()` | `*mut rs_tx_status_t` from `TX_STATUS_POOL` | `rs_recycle_tx_status()` |

### TX queue reserve and OOM accounting

`c_transmit_data_frame()` enforces `MAC_EVENT_QUEUE_TX_RESERVE = 16`. Whenever `uxQueueSpacesAvailable(q) <= 16`, it rejects new outbound netif packets immediately and returns `false`, which propagates back to lwIP via `esp_wifi_internal_tx()` as `OPENMAC_ESP_ERR_NO_MEM`.

Reserving 16 slots guarantees that `EVENT_TYPE_PHY_RX_DATA` and `EVENT_TYPE_PHY_TX_STATUS` completions from Core 0 hardware always have queue space even during sustained UDP or iperf TX floods. If `malloc(1 + len)` fails, `NETIF_TX_OOM_DROPS` increments atomically; if `c_hand_rx_to_mac_stack()` finds the queue full, `RX_QUEUE_DROP_COUNT` increments and the DMA item is recycled immediately.

`c_post_tx_status()` allocates an entry from the 16-slot `TX_STATUS_POOL`. If `xQueueGenericSend` fails, it recycles the status slot back to `TX_STATUS_POOL` before returning.

## Zero-alloc wire codecs in frame.rs

All IEEE 802.11 Management, Control, Data, HT, and 802.11s Mesh wire parsing and serialisation runs through `frame.rs` (`BufReader` and `BufWriter`) with bounds checking on every read and write and zero heap allocation.

`FrameError` defines six deterministic error variants returned by every parser and builder: `BufferTooSmall`, `UnexpectedEof`, `InvalidHeader`, `InvalidLength`, `InvalidElement`, and `Unsupported`.

### MAC header, LLC/SNAP, and CCMP helpers

`BufReader` and `BufWriter` back every codec with bounds-checked helpers (`read_u8`, `read_le16`, `read_be16`, `read_le32`, `read_le64`, `read_be64`, `read_array`, `read_slice`, `write_u8`, `write_le16`, `write_be16`, `write_le64`, `write_be64`, `write_bytes`, `write_ie_raw`). All MAC modules share `MacHeader` (`24`, `26`, `30`, or `32` bytes), which parses and emits Management frames, 3-address Data/QoS-Data frames, and 4-address Mesh Data frames (`ToDS = 1 && FromDS = 1`). `MacHeader::parse()` rejects non-zero protocol version (`(fc & FC_PVER_MASK) != 0`) and `FrameType::Ctrl` frames (which use `ControlFrame::parse()`).

- `fc_make(frame_type, subtype, flags)` and `seq_ctrl_make(seq_num, frag_num)` construct 16-bit Frame Control (`FC_TODS`, `FC_FROMDS`, `FC_MOREFRAG`, `FC_RETRY`, `FC_PWRMGT`, `FC_MOREDATA`, `FC_PROTECTED`, `FC_ORDER`) and Sequence Control fields.
- `LlcSnap` (`WIRE_LEN = 8`) validates and emits `[0xAA, 0xAA, 0x03, 0x00, 0x00, 0x00]` plus big-endian EtherType (`ETHERTYPE_IPV4 = 0x0800`, `ETHERTYPE_ARP = 0x0806`, `ETHERTYPE_IPV6 = 0x86DD`, `ETHERTYPE_PAE = 0x888E`).
- `ccmp_write_hdr()` encodes `(pn, key_id)` with `ExtIV` (`0x20`) set in byte `3` (`PN0, PN1, 0x00, (key_id << 6) | 0x20, PN2..PN5`), and `ccmp_parse_hdr()` rejects headers missing the `ExtIV` bit.
- `write_hw_ccmp_tx_frame()` forces `protected_frame = true`, writes `MacHeader`, inserts the 8-byte CCMP PN header, copies `plaintext_body`, and reserves 8 trailing zero bytes for hardware MIC insertion.

### Management and control frame codecs

| Codec type (`frame.rs`) | Frame subtype / role | Serialised fields |
| --- | --- | --- |
| `BeaconFrame` | `FC_STYPE_BEACON` (`8`) / `PROBE_RESP` (`5`) | `timestamp`, `beacon_interval`, `capability`, `ssid`, `supp_rates`, `ext_rates`, `channel`, `tim`, `rsn`, `rsnx`, `ht_cap`, `ht_op`, `csa`, `ext_csa`, `mesh_id`, `mesh_config`, `mesh_csa_params`. |
| `ProbeReqFrame` | `FC_STYPE_PROBE_REQ` (`4`) | `ssid`, `supp_rates`, `ext_rates`, `ht_cap`, `mesh_id`. |
| `AssocReqFrame` | `FC_STYPE_ASSOC_REQ` (`0`) / `REASSOC_REQ` (`2`) | `capability`, `listen_interval`, optional `current_ap`, `ssid`, `supp_rates`, `ext_rates`, `rsn`, `rsnx`, `ht_cap`. |
| `AssocRespFrame` | `FC_STYPE_ASSOC_RESP` (`1`) / `REASSOC_RESP` (`3`) | `capability`, `status_code`, `aid`, `supp_rates`, `ext_rates`, `ht_cap`, `ht_op`. |
| `AuthFrame` | `FC_STYPE_AUTH` (`11`) | `Open { auth_seq, status_code }`, `SaeCommit(SaeCommitFrame)`, `SaeConfirm(SaeConfirmFrame)`. |
| `DeauthFrame` | `FC_STYPE_DEAUTH` (`12`) / `DISASSOC` (`10`) | `reason_code`, optional trailing `mmie: Option<(MmieIe, usize)>` offset for BIP-CMAC-128 verification. |
| `ControlFrame` | `FC_STYPE_CTRL_BAR` (`8`) / `CTRL_BA` (`9`) | `BlockAckReq` (`20` B) and `BlockAck` (`28` B) with `compressed_bar()`, `compressed_ba()`, `ba_is_acked()`, `ba_set_acked()`. |
| `BlockAckAction` | `ACTION_CAT_BLOCK_ACK` (`3`) | `AddbaReq` (`0`), `AddbaResp` (`1`), and `Delba` (`2`). |

### Information Element registry

`IeIter` walks raw IE slices without allocation, setting `has_error() == true` on truncated length fields or overflowing element lengths.

| Constant | Value | Codec struct | Wire size / bounds |
| --- | --- | --- | --- |
| `EID_SSID` | `0` | `SsidIe` | `0..=32` bytes (`SSID_MAX_LEN`). |
| `EID_SUPP_RATES` / `EID_EXT_SUPP_RATES` | `1` / `50` | `SuppRatesIe` / `ExtRatesIe` | `1..=8` / `1..=32` rate bytes. |
| `EID_DS_PARAMS` | `3` | Channel byte | `1` byte (`1..=13`). |
| `EID_TIM` | `5` | `TimIe` | `4..=254` bytes (`dtim_count`, `dtim_period`, `bitmap_control`, `partial_virtual_bitmap`). |
| `EID_CSA` / `EID_EXT_CSA` | `37` / `60` | `CsaIe` / `ExtCsaIe` | `3` bytes / `4` bytes (adds `new_operating_class`). |
| `EID_HT_CAP` / `EID_HT_OP` | `45` / `61` | `HtCapIe` / `HtOpIe` | `26` bytes (`HT_CAP_*`, `mcs_set`) / `22` bytes (`SecondaryChanOffset`). |
| `EID_RSN` / `EID_RSNX` | `48` / `244` | `RsnIe` / `RsnxIe` | Version `1`, `CIPHER_CCMP_128` (`0x000FAC04`), `AKM_PSK` (`02`), `AKM_SAE` (`08`), `MFPR`/`MFPC`, `PMKID`, `CIPHER_BIP_CMAC_128` (`06`), `RSNX_CAP_SAE_H2E` (`0x20`). |
| `EID_MMIE` | `76` | `MmieIe` | `16` bytes (`key_id: u16`, `ipn: [u8; 6]`, `mic: [u8; 8]`). |
| `EID_MESH_CONFIG` / `EID_MESH_ID` | `113` / `114` | `MeshConfigIe` / `MeshIdIe` | `7` bytes (HWMP/Airtime/SAE flags) / `0..=32` bytes. |
| `EID_MPM` / `EID_MESH_CSA_PARAMS` | `117` / `118` | `MpmIe` / `MeshCsaParamsIe` | `4..=24` bytes / `6` bytes (`ttl`, `flags`, `reason_code`, `precedence`). |
| `EID_RANN` / `PREQ` / `PREP` / `PERR` | `126` / `130` / `131` / `132` | `RannIe` / `PreqIe` / `PrepIe` / `PerrIe` | `21` B RANN; up to `20` PREQ targets; up to `19` PERR destinations. |
| `EID_PXU` / `EID_PXUC` | `137` / `138` | `PxuIe` / `PxucIe` | Up to `32` proxied MACs (`PXU_MAX_ADDRS`); `8` B PXUC. |
| `EID_AMPE` / `EID_MIC` | `139` / `140` | `AmpeBody` | AES-SIV ciphertext (`selected_pairwise_cipher`, nonces, `AmpeMgtk`, `AmpeIgtk`) + `16` B MIC. |
| `EID_EXTENSION` | `255` | SAE extended IEs | `EID_EXT_PASSWORD_ID` (`33`), `REJECTED_GROUPS` (`92`), `ANTI_CLOGGING_TOKEN` (`93`), `AKM_SUITE_SELECTOR` (`114`). |

## MacBackendIo trait and event loop

All MAC modules (`StaCore`, `ApCore`, `MeshNode`, `TxAmpduCollector`) are generic over `IO: MacBackendIo` (`types.rs`). On target firmware, `rust_mac_task()` instantiates `HardwareBackendIo`, which delegates directly to `sys::rs_*` C-ABI functions. On Linux hosts, `cargo test` supplies deterministic `SimIo` implementations that route frames between multiple virtual nodes in memory.

`MacBackendIo` exposes `22` methods grouped across five capabilities:

| Group | Trait method signatures (`types.rs`) | Hardware backend target |
| --- | --- | --- |
| Timing & RNG | `now_us(&self) -> i64`, `fill_random(&mut self, out: &mut [u8])` | `rs_get_time_us`, `rs_crypto_fill_random`. |
| Frame TX & netif | `tx_80211(&mut self, req: TxFrameRequest<'_>)`, `tx_ampdu_batch(&mut self, reqs: &[TxFrameRequest<'_>], tid, flags, key_slot, rate, tx_ctx)`, `rx_to_netif(&mut self, iface, eth_frame)`, `mark_iface_up()`, `mark_iface_down()` | `rs_transmit_80211_frame`, `rs_transmit_ampdu_batch`, `rs_rx_mac_frame`, `rs_mark_iface_up/down`. |
| Radio & RX filters | `change_channel_ex(&mut self, ch, bw)`, `set_operating_mode(&mut self, mode)`, `filters_set_scanning()`, `filters_set_client()`, `filters_set_ap()`, `filters_set_mesh()` | `rs_change_channel_ex`, `rs_set_operating_mode`, `rs_filters_set_*`. |
| Hardware offload | `hw_crypto_set_key(slot, mac, cipher, key, pairwise) -> bool`, `hw_crypto_clear_key(slot)`, `hw_ba_rx_setup(mac, tid, ssn, win_size) -> bool`, `hw_ba_rx_teardown(mac, tid)` | `rs_hw_crypto_*`, `rs_hw_ba_rx_*`. |
| Diagnostics & coex | `get_iface_mac(&self, iface)`, `post_wifi_event(&mut self, event_id, data)`, `notify_coex_tbtt(&mut self)`, `log(&self, level, tag, msg)` | `rs_get_iface_mac`, `rs_post_wifi_event`, `rs_notify_coex_tbtt`, `rs_log`. |

### Frame capability, status, and reason codes (`frame.rs`)

`frame.rs` centralises IEEE 802.11 capability bits, status codes, and deauthentication reason codes shared by STA, SoftAP, and Mesh:

| Category | Constants and numeric values | Usage |
| --- | --- | --- |
| Capabilities | `CAP_ESS = 0x0001`, `CAP_PRIVACY = 0x0010`, `CAP_SHORT_PREAMBLE = 0x0020`, `CAP_SPECTRUM_MGMT = 0x0100`, `CAP_SHORT_SLOT_TIME = 0x0400` | Fixed Capability field in Beacons, Probe Responses, and Assoc frames. |
| Status codes | `STATUS_SUCCESS = 0`, `STATUS_UNSPECIFIED_FAILURE = 1`, `STATUS_ANTI_CLOGGING_TOKEN_REQ = 76`, `STATUS_UNSUPPORTED_GROUP = 77`, `STATUS_SAE_HASH_TO_ELEMENT = 126` | Auth and Association response validation. |
| Reason codes | `REASON_UNSPECIFIED = 1`, `DEAUTH_LEAVING = 3`, `DISASSOC_INACTIVITY = 4`, `CLASS2_NONAUTH = 6`, `CLASS3_NONASSOC = 7`, `INVALID_IE = 13`, `MIC_FAILURE = 14`, `MESH_PEERING_CANCELLED = 52`, `MESH_MAX_RETRIES = 53`, `MESH_NO_FORWARDING_PATH = 62` | Deauth/Disassoc frames, MPM Close, and HWMP `PERR`. |
| Cipher & AKM suites | `CIPHER_CCMP_128 = 0x000F_AC04`, `CIPHER_BIP_CMAC_128 = 0x000F_AC06`, `AKM_PSK = 0x000F_AC02`, `AKM_SAE = 0x000F_AC08` | Big-endian 4-byte OUI+suite identifiers inside `RsnIe`. |

### Runtime storage placement

`rust_mac_task()` starts after `wifi_hardware_task` marks `S_HW_READY = true`. On ESP32-S3, it calls `heap_caps_calloc(1, size_of::<MacRuntime<HardwareBackendIo>>(), MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT)` and falls back to `MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT` if PSRAM allocation returns null. On classic ESP32 and host builds, it zeroes `STATIC_MAC_RUNTIME` in `.dram0.bss` in place.

`init_runtime_from_c()` reads `rs_get_runtime_cfg()`, initialises `MacRuntime`, starts the runtime automatically if `mode == OperatingMode::Mesh` or `sta_auto_connect` is true, and publishes the initial query snapshot.

`MacRuntime` exposes six primary dispatch methods over `StackStorage<IO>`:

- `handle_command(&mut self, cmd: MacCommand, now_us: i64, io: &mut IO)`: switches `ActiveKind::Mesh` vs `Infra` on `SetMode`, dispatches `Start`, `Stop`, `StaConnect`, `StaDisconnect`, `ScanStart`, `ScanStop`, `SetChannel`, `DeauthSta`, and reloads `OpenMacConfig` on `UpdateCfg`.
- `on_rx_frame(&mut self, frame, meta, hw_crypto_status, now_us, io)`: forwards frames to `MeshNode::on_rx_frame()` or demultiplexes STA/AP traffic across `StaCore` and `ApCore`.
- `on_tx_netif(&mut self, iface, eth_frame, now_us, io)`: routes `MESH_1` to `MeshNode::on_tx_ethernet()`, `STA_1` to `StaCore::on_tx_ethernet()`, and `AP_2` to `ApCore::on_tx_ethernet()`.
- `on_tx_status(&mut self, status, now_us, io)`: feeds `TxOutcome` acknowledgements to `MeshNode::on_tx_status()`, `StaCore::on_tx_status()`, or `ApCore::on_tx_status()`.
- `tick(&mut self, now_us, io)`: advances timers, flushes expired A-MPDU queues (`4_000` us ceiling in Infra mode), and syncs AP channel to STA in `AP+STA`.
- `tx_pending(&self)` / `flush_tx_aggregation(&mut self, io)`: reports queued subframes and flushes lone batches immediately when `RUST_MAC_EVENT_QUEUE` is empty.

### Event loop cadence and WDT discipline

Each iteration of `rust_mac_task()` runs five stages in sequence:

1. `poll_commands_from_c()` drains all pending `rs_mac_cmd_t` items from `MAC_CMD_QUEUE`. If `MacCommandKind::UpdateCfg` arrives, it reloads `rs_openmac_cfg_t` before invoking `rt.handle_command()`.
2. `rs_get_next_mac_event_raw(20, ...)` blocks up to `20 ms` waiting for the next event. For `EVENT_TYPE_PHY_RX_DATA`, `rust_mac_task` accepts `rx_state` values `0x00`, `0x40`, `0x44`, `0x05`, and `0x10` (clean RX or hardware crypto key miss awaiting software decryption) with `sig_len` in `20..=1796`, strips the 4-byte FCS (`frame_len = sig_len - 4`), and passes the frame to `rt.on_rx_frame()`. Unexpected `rx_state` errors are logged rate-limited via `log_bad_rx_state()`.
3. `rt.tick(now_us, &mut io)` drives A-MPDU aging flush (`AMPDU_FLUSH_AGE_US = 2_000`), pending Compressed BAR transmissions (`pop_pending_bar()`), Block Ack reorder aging, and STA/AP/Mesh state timers.
4. Immediate lone-subframe flush: if `rt.tx_pending()` is true and `rs_mac_event_queue_depth() == 0`, `rt.flush_tx_aggregation(&mut io)` flushes queued A-MPDU subframes immediately instead of waiting for the 20 ms idle poll timeout. Under heavy load where `rs_mac_event_queue_depth() > 0`, subframes continue batching up to 8 per A-MPDU.
5. Periodic maintenance runs `rs_request_tx_pwctrl_background()` every `1_000_000` us (`PWCTRL_INTERVAL_US`), logs `log_periodic_stats()` every `10_000_000` us (`STATS_LOG_INTERVAL_US`), and yields for `1 ms` via `ffi::task_yield_or_delay(1)` whenever `consecutive_events >= 32` for `>= 100 ms` or `consecutive_events >= 512`. That yield prevents `rs_wifi` (priority `22`, Core `0`) from starving `IDLE0` and triggering `task_wdt` during saturated UDP/TCP runs.

## Lock-free seqlock query snapshot

External callers (`openmac-wifi` API getters and CLI `status` commands) execute on Core 1 or other tasks and cannot touch `MacRuntime` directly without risking race conditions or blocking `rs_wifi`. `lib.rs` solves this with `QUERY_SNAPSHOT` (`SnapshotCell`), a static `.bss` seqlock wrapper around `MacQuerySnapshot`.

`publish_snapshot()` runs after commands, on idle timeouts, and at least every `20_000` us (`20 ms`):

1. Increments `QUERY_SNAPSHOT.seq` to an odd number (`seq.wrapping_add(1) | 1`) followed by `fence(Ordering::Release)`.
2. Writes `channel`, `bw`, `sta_connected`, `sta_rssi`, `sta_ap`, `scan_count`, `scan_records[..16]`, `ap_sta_count`, `ap_sta_macs[..8]`, and `ap_sta_rssis[..8]`.
3. Increments `QUERY_SNAPSHOT.seq` to the next even number (`seq.wrapping_add(2) & !1`) with `Ordering::Release`.

Readers use `read_snapshot_with()`, spinning briefly if `seq` is odd, performing volatile field reads, executing `fence(Ordering::Acquire)`, and retrying if `s1 != s2`. Six `#[no_mangle] pub extern "C"` functions expose this snapshot to `openmac-wifi`:

| C-ABI query symbol | Signature | Data returned |
| --- | --- | --- |
| `rs_mac_get_scan_ap_num` | `() -> u16` | Number of cached AP records (`0..=16`). |
| `rs_mac_get_scan_records` | `(out_records, max_count) -> u16` | Copies up to `min(scan_count, max_count)` `rs_wifi_scan_record_t` items. |
| `rs_mac_sta_get_ap_info` | `(out_record) -> bool` | Writes `sta_ap` and returns `true` when `sta_connected != 0`. |
| `rs_mac_sta_get_rssi` | `(out_rssi) -> bool` | Writes `sta_rssi` and returns `true` when connected. |
| `rs_mac_get_channel` | `(out_primary, out_bw) -> bool` | Reads live primary channel and `rs_chan_bw_t`. |
| `rs_mac_ap_get_sta_count` / `mac` | `() -> u8` / `(idx, out_mac, out_rssi) -> bool` | Lists associated SoftAP clients (`0..ap_sta_count`). |

## Constant-time and zeroisation FFI helpers

`ffi.rs` provides `ct_eq(a, b)` using `core::ptr::read_volatile` over every byte so the compiler cannot short-circuit timing checks on MICs, SAE scalars, or auth tokens. `zeroize_bytes(buf)` delegates to `sys::rs_crypto_zeroize()` in `openmac-crypto` (backed by `mbedtls_platform_zeroize`), and `OpenMacConfig`, `StaConfig`, `ApConfig`, `MeshConfig`, and `PeerKeyInfo` all zeroise their passphrase and key arrays in `Drop`. `ffi::log_msg(level, tag, msg)` formats fixed stack buffers (`32`-byte tag, `192`-byte message) and forwards them to `sys::rs_log` with zero heap allocation.

:::see-also
- [[wifi/overview|Wi-Fi 802.11 subsystem overview]]
- [[wifi/hal-dma-and-tx-hardening|HAL DMA rings and TX hardening]]
- [[wifi/esp-wifi-shim-and-netif|esp_wifi C-ABI shim and netif driver]]
:::
