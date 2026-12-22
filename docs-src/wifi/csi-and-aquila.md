---
title: CSI capture and Aquila streaming
summary: ESP32-S3 CSI register bitfields, inline DMA compaction, hardware CFO decoding, IRAM RX gain latching, Aquila rate limiter, and AQCI v1.1 streaming internals.
section: wifi
order: 80
icon: pulse
audience: developers
status: stable
---

`openmac-csi` (`rust/openmac-csi/src/{csi,stream}.rs`) captures unsmoothed Channel State Information (`CSI`), hardware Carrier Frequency Offset (`CFO`), per-frame RX AGC gain, and microsecond timing from ESP32-S3 WDEV and baseband registers, and streams `AQCI` v1.1 UDP datagrams from the `aquila_csi` FreeRTOS task.

On classic ESP32 targets (`!IS_ESP32S3`), `openmac_csi_set_config()`, `openmac_csi_set_enable()`, `openmac_csi_register_cb()`, `openmac_csi_register_ext_cb()`, and `aquila_stream_set_gain_lock()` return `ESP_ERR_NOT_SUPPORTED`, and `openmac_csi_is_enabled()` returns `false`. For serial CLI usage and capture recipes, see [[guides/csi-sensing|CSI sensing and Aquila streaming]].

## ESP32-S3 MAC and baseband CSI registers

`apply_csi_hw_registers_locked()` under `CSI_MUX` (`Spinlock`) writes seven ESP32-S3 hardware registers matching `wifi_csi_config_t`:

| Constant in `csi.rs` | Address | Bitfield layout | Configuration mapping |
| --- | --- | --- | --- |
| `S3_MAC_CSI_EN_REG` | `0x6003_309c` | Bit `23` (`S3_MAC_CSI_EN_BIT`) | Master CSI DMA capture enable when `CSI_ENABLED == true`. |
| `S3_MAC_DMA_INT_ENA_REG` | `0x6003_3c34` | Bit `3` (`S3_MAC_DMA_INT_RX_START`) | Enables RX-start interrupt so `wifi_interrupt_handler` latches RX gain early. |
| `S3_MAC_ACK_CSI_REG0` / `REG1` | `0x6003_3100` / `3104` | Bit `29` (`S3_MAC_ACK_CSI_BIT`) | Enables CSI capture on ACK frames when `dump_ack_en == true`. |
| `S3_BB_CSI_CFG_REG` | `0x6001_cd0c` | `[0]` `htltf_en`, `[1]` `lltf_en`, `[2]` `stbc_htltf2_en`, `[3]` `manu_scale`, `[7:4]` `shift` | Selects LTF sub-blocks and manual bit-shift (`shift <= 15`). |
| `S3_BB_CHAN_FILT_REG0` / `REG1` | `0x6001_cd04` / `cd08` | Bit `28` (`S3_BB_CHAN_FILT_DIS_BIT`), preserves `[2:0]` | Set when `channel_filter_en == false` to disable subcarrier smoothing. |
| `S3_BB_LTF_MERGE_REG` | `0x6001_c074` | Bit `13` (`S3_BB_LTF_MERGE_DIS_BIT`) | Set when `ltf_merge_en == false` to keep L-LTF and HT-LTF unmerged. |
| `PHY_S3_BB_RX_GAIN_LIVE_REG` | `0x6001_c06c` | Bits `[7:0]` | Sampled inside `.iram1.openmac` by `openmac_csi_isr_latch_rx_gain()`. |

Whenever `openmac-hal` retunes channels (`change_channel_to_ex()`), `platform::phy_set_chan_and_agc()` invokes `phy_s3_reapply_rx_gain()` followed by `openmac_csi_reapply_hw_config()`. That callback guarantees channel switches never wipe bits in `0x6001_cd04..cd0c` or `0x6003_309c`.

### Bitwise config mapping in apply_csi_hw_registers_locked

`openmac_csi_set_config(config)` validates `config != null && config.shift <= 15` (`ESP_ERR_INVALID_ARG` otherwise) and stores `wifi_csi_config_t` fields under `CSI_MUX`. When `CSI_ENABLED == true`, `apply_csi_hw_registers_locked()` translates every boolean and integer flag into exact register operations:

| `wifi_csi_config_t` field | Target register | Exact bit mutation |
| --- | --- | --- |
| `CSI_ENABLED` | `0x6003_309c` (`S3_MAC_CSI_EN_REG`) | Sets/clears bit `23` (`S3_MAC_CSI_EN_BIT`). |
| `CSI_ENABLED` | `0x6003_3c34` (`S3_MAC_DMA_INT_ENA_REG`) | Sets bit `3` (`S3_MAC_DMA_INT_RX_START`) when enabled so `ISR_LATCHED_RX_GAIN` captures early gain. |
| `dump_ack_en` | `0x6003_3100` & `0x6003_3104` | Sets/clears bit `29` (`S3_MAC_ACK_CSI_BIT`) on both ACK CSI control registers. |
| `htltf_en` / `lltf_en` / `stbc_htltf2_en` / `manu_scale` / `shift` | `0x6001_cd0c` (`S3_BB_CSI_CFG_REG`) | RMW clears `[7:0]` and writes `(htltf_en) \| (lltf_en << 1) \| (stbc_htltf2_en << 2) \| (manu_scale << 3) \| ((shift & 0x0f) << 4)`. |
| `channel_filter_en` | `0x6001_cd04` & `0x6001_cd08` | When `false`, sets bit `28` (`S3_BB_CHAN_FILT_DIS_BIT`) while preserving `[2:0]`; clears bit `28` when `true`. |
| `ltf_merge_en` | `0x6001_c074` (`S3_BB_LTF_MERGE_REG`) | Sets bit `13` (`S3_BB_LTF_MERGE_DIS_BIT`) when `false`; clears bit `13` when `true`. |

### Exported C-ABI surface in csi.rs

`csi.rs` exposes `14` `extern "C"` functions across pure host-testable helpers and Xtensa device routines:

| Symbol | Signature summary / availability | Validation and behaviour |
| --- | --- | --- |
| `openmac_csi_len_align(raw_len)` | Host + device (`u16 -> u16`) | Rounds non-zero `raw_len` up to 4-byte boundary `(raw_len + 3) & !3`. |
| `openmac_csi_check_first_word_invalid(words)` | Host + device (`bool`) | Returns `false` (ESP32-S3 hardware lacks classic ESP32 word-0 glitch). |
| `openmac_csi_extract_cfo_hz(words)` | Host + device (`*const u32 -> i32`) | Returns `0` on null pointer; decodes `words[4]` per `sig_mode` and `rate`. |
| `openmac_csi_compute_phy_flags(words)` | Host + device (`*const u32 -> u16`) | Returns `0` on null pointer; maps `words[0..2]` into `OPENMAC_PHY_FLAG_*`. |
| `openmac_csi_extract_from_dma_buf(...)` | Host + device (`bool`) | Extracts CSI + metadata and compacts DMA payload in place. |
| `openmac_csi_set_config(config)` | Device (`*const wifi_csi_config_t -> esp_err_t`) | Rejects null or `shift > 15` with `ESP_ERR_INVALID_ARG`; applies registers if active. |
| `openmac_csi_set_enable(enable)` | Device (`bool -> esp_err_t`) | Updates `CSI_ENABLED` and writes all seven MAC/BB CSI registers. |
| `openmac_csi_register_cb(cb, ctx)` | Device (`wifi_csi_cb_t -> esp_err_t`) | Registers standard ESP-IDF CSI callback and context pointer. |
| `openmac_csi_register_ext_cb(cb, ctx)` | Device (`openmac_csi_ext_cb_t -> esp_err_t`) | Registers zero-copy `*const openmac_csi_packet_t` Aquila callback. |
| `openmac_csi_is_enabled()` | Device (`.iram1.openmac` -> `bool`) | Fast lock-free load of `CSI_ENABLED` guarded by `IS_ESP32S3`. |
| `openmac_csi_reapply_hw_config()` | Device (`()`) | Re-applies hardware registers after PHY channel tune if `CSI_ENABLED`. |
| `openmac_csi_isr_latch_rx_gain()` | Device (`.iram1.openmac`) | Latches `0x6001_c06c & 0xff` on `S3_MAC_DMA_INT_RX_START` interrupt. |
| `openmac_csi_note_tx_us(tx_time_us)` | Device (`i64`) | Records last TX slot timestamp for `relay_turnaround_us`. |
| `openmac_csi_process_rx_dma_item(...)` | Device (`*mut dma_list_item, u8, rs_chan_bw_t`) | Extracts packet, fills gain/time/turnaround, fires `EXT_CB` and `IDF_CB`. |

## Inline DMA compaction and metadata extraction

When CSI DMA capture is active, WDEV embeds raw CSI bytes inside the RX DMA buffer between the first `11` words (`44` bytes = `OPENMAC_CSI_RX_CTRL_PREFIX_B`) of `wifi_pkt_rx_ctrl_openmac_t` and `Word 11` (`sig_len` and `rx_state`). Without compaction, `rx_ctrl` Word 11 and the 802.11 MPDU shift out of alignment.

```text title="ESP32-S3 RX DMA buffer layout before and after compaction"
Before: [rx_ctrl Words 0..10 (44 B)] [CSI bytes (csi_len_raw, padded to 4 B)] [Word 11 (4 B)] [MPDU + FCS]
After:  [rx_ctrl Words 0..10 (44 B)] [Word 11 (4 B)] [MPDU + FCS]   (new_dma_len = 44 + tail_len)
```

`openmac_csi_extract_from_dma_buf(dma_buf, dma_len, out_new_dma_len, out_pkt)` runs inside `openmac-hal`'s `handle_rx_messages()` before `should_accept_rx_frame()`:

1. Unaligned `Words 0..10` load: calls `read_le32_unaligned()` for the `11` prefix words (`44` bytes).
2. Length check: reads `csi_len_raw = ((words[7] >> 8) & 0x3ff)` (`<= OPENMAC_CSI_MAX_BYTES = 640`) and computes `csi_len_aligned = (raw + 3) & !3`. If `csi_len_raw == 0` or `48 + csi_len_aligned > dma_len`, it leaves the buffer intact and returns `false`.
3. Tail `Word 11` load: reads `words[11]` from `tail_offset = 44 + csi_len_aligned`.
4. Metadata and MPDU extraction: copies `csi_len_raw` signed bytes into `out_pkt.csi_buf`, populates `rx_ctrl` RF fields, and extracts `frame_ctrl0`, `rx_mac` (`+4`), `tx_mac` (`+10`), and `rx_seq` (`+22`) from the MPDU starting at `tail_offset + 4` bounded by `min(sig_len, tail_len - 4)`.
5. Overlapping `memmove`: shifts `[Word 11 + MPDU + FCS]` (`tail_len` bytes) down to offset `44` via `ptr::copy` and returns `44 + tail_len` through `out_new_dma_len`, letting `handle_rx_messages()` shrink `(*item).set_length(new_len)` before handing the buffer to `rust_mac_task`.

Boundary checks ensure descriptor integrity even on malformed frames: if `out_pkt` is null or `csi_len_raw > 640` (`OPENMAC_CSI_MAX_BYTES`), `openmac_csi_extract_from_dma_buf()` still performs the `memmove` compaction and updates `*out_new_dma_len`, while returning `false` so downstream `should_accept_rx_frame()` always reads an aligned `48`-byte header. Calling `openmac_csi_len_align(0)` returns `0`, and `openmac_csi_check_first_word_invalid()` returns `false` across all ESP32-S3 frames.

### openmac_csi_packet_t layout and WifiCsiInfo mapping

Inside `openmac_csi_extract_from_dma_buf()`, raw hardware fields unpack directly from little-endian descriptor `words[0..11]`:

| Word index | Bit shift and mask | Extracted field |
| --- | --- | --- |
| `words[0]` | `[7:0]` (`i8`), `[12:8]`, `[15:14]` | `rssi`, `rate`, and `sig_mode` (`0` 11b/g, `1` HT, `3` VHT). |
| `words[1]` | `[6:0]`, `bit 7`, `bit 25`, `[29:28]`, `bit 30`, `bit 31` | `mcs`, `cwb`, `not_sounding`, `stbc`, `fec_coding`, and `sgi`. |
| `words[2]` | `[19:16]` and `[23:20]` | `channel` and `secondary_channel`. |
| `words[3]` / `words[4]` / `words[5]` | Full 32-bit, CFO field, `[7:0]` (`i8`) | `hw_timestamp_us`, `cfo_hz`, and `noise_floor`. |
| `words[7]` / `words[11]` | `(w7 >> 8) & 0x3ff` / `w11 & 0xfff` | `csi_len` (`0..=640`) and `sig_len` (compacted MPDU+FCS length). |

| Field in `openmac_csi_packet_t` | Type | Source bits / calculation |
| --- | --- | --- |
| `csi_buf` / `csi_len` | `[i8; 640]` / `u16` | Raw subcarrier I/Q stream copied from offset `44`. |
| `tx_mac` / `rx_mac` | `[u8; 6]` / `[u8; 6]` | `MPDU[10..16]` (`Addr2`) and `MPDU[4..10]` (`Addr1`). |
| `frame_ctrl0` / `rx_seq` | `u8` / `u16` | `MPDU[0]` and little-endian `MPDU[22..24]`. |
| `rssi` / `noise_floor` | `i8` / `i8` | `words[0] & 0xff` and `words[5] & 0xff`. |
| `rate` / `sig_mode` | `u8` / `u8` | `(words[0] >> 8) & 0x1f` and `(words[0] >> 14) & 0x03`. |
| `mcs` / `cwb` | `u8` / `bool` | `words[1] & 0x7f` and `((words[1] >> 7) & 0x01) != 0`. |
| `channel` / `secondary_channel` | `u8` / `u8` | `(words[2] >> 16) & 0x0f` and `(words[2] >> 20) & 0x0f` (backfilled from HAL if zero). |
| `bandwidth_mhz` | `u8` | `40` when `cwb` is true, else `20`. |
| `hw_timestamp_us` / `device_time_us` | `u32` / `u64` | `words[3]` hardware RX timestamp and `esp_timer_get_time()`. |
| `cfo_hz` / `phy_flags` | `i32` / `u16` | Scaled hardware frequency offset and `OPENMAC_PHY_FLAG_*` bitfield. |
| `rx_gain_db_q4` / `relay_turnaround_us` | `i16` / `u32` | Latched AGC gain (`idx * 16`) and TX-to-RX delta (`<= 1_000_000` us). |
| `first_word_invalid` | `bool` | Always `false` on ESP32-S3. |

### CFO scaling, PHY flags, and RX gain precedence

`openmac_csi_extract_cfo_hz()` decodes `words[4]` differently for HT/OFDM and 802.11b frames:

- HT or OFDM (`sig_mode != 0 || rate >= 8`): extracts 10-bit signed `((w4 >> 10) & 0x3ff)` (`raw > 511 => raw -= 1024`) and scales `(raw * 16000) / 13` Hz (`~1230.77` Hz per LSB).
- 802.11b CCK (`sig_mode == 0 && rate < 8`): sign-extends 16-bit `(w4 & 0xffff)` and scales `(raw * 1000) / 48` Hz (`~20.83` Hz per LSB).

`openmac_csi_compute_phy_flags()` packs seven indicators from `words[0..2]` into `phy_flags`:

| Constant | Bit | Condition from `words[0..2]` |
| --- | --- | --- |
| `OPENMAC_PHY_FLAG_HT` | `1 << 0` | `sig_mode == 1` |
| `OPENMAC_PHY_FLAG_SECONDARY_PRESENT` | `1 << 1` | `cwb != 0 \|\| secondary_channel != 0` |
| `OPENMAC_PHY_FLAG_STBC` | `1 << 2` | `stbc != 0` (`(w1 >> 28) & 0x03`) |
| `OPENMAC_PHY_FLAG_LDPC` | `1 << 3` | `fec_coding != 0` (`(w1 >> 30) & 0x01`) |
| `OPENMAC_PHY_FLAG_SHORT_GI` | `1 << 4` | `sgi != 0` (`(w1 >> 31) & 0x01`) |
| `OPENMAC_PHY_FLAG_SOUNDING_NDP` | `1 << 5` | `sig_mode == 1 && not_sounding == 0` (`(w1 >> 25) & 0x01`) |
| `OPENMAC_PHY_FLAG_VHT` | `1 << 7` | `sig_mode == 3` |

`openmac_csi_process_rx_dma_item()` resolves `rx_gain_db_q4 = gain_idx * 16` by checking forced RX gain (`phy_s3_is_rx_gain_forced`), then ISR-latched gain (`ISR_RX_GAIN_VALID` captured on `RX_START` before post-frame AGC unlock), and finally `phy_s3_get_rx_gain()`.

It also reconciles channel metadata and relay latency before callback invocation:

- Channel backfill: if hardware `words[2]` reports `scratch.channel == 0`, it substitutes `current_channel`; if `scratch.secondary_channel == 0 && current_bw != RS_BW_20`, it writes `1` (`RS_BW_40_ABOVE`) or `2` (`RS_BW_40_BELOW`).
- Turnaround window: measures `now_us - LAST_TX_TIME_US` (`openmac_csi_note_tx_us()`) and stores `relay_turnaround_us` when within `0..=1_000_000` us (`0` outside that 1 s window).

It then invokes `EXT_CB` (`openmac_csi_ext_cb_t`) outside `CSI_MUX`, followed by `IDF_CB` (`wifi_csi_cb_t`) using a `WifiCsiInfo` (`#[repr(C)]`) wrapper populated with `rx_ctrl`, `mac = tx_mac`, `dmac = rx_mac`, `buf = csi_buf`, `len = csi_len`, `hdr = payload`, `payload`, `payload_len = rx_ctrl.sig_len()`, and `rx_seq`.

### WifiCsiInfo C-layout and IRAM safety

| Field (`WifiCsiInfo` / `wifi_csi_info_t`) | Type | Populated from |
| --- | --- | --- |
| `rx_ctrl` | `wifi_pkt_rx_ctrl_openmac_t` | Copied directly from compacted `(*pkt).rx_ctrl`. |
| `mac` / `dmac` | `[u8; 6]` / `[u8; 6]` | `scratch.tx_mac` (`Addr2`) and `scratch.rx_mac` (`Addr1`). |
| `first_word_invalid` | `bool` | `scratch.first_word_invalid` (`false` on ESP32-S3). |
| `buf` / `len` | `*mut i8` / `u16` | Points to `CSI_SCRATCH.csi_buf` (`scratch.csi_len` bytes). |
| `hdr` / `payload` / `payload_len` | `*mut u8` / `*mut u8` / `u16` | Points to compacted `(*pkt).payload` (`rx_ctrl.sig_len()`). |
| `rx_seq` | `u16` | Little-endian Sequence Control copied from `MPDU[22..24]`. |

`openmac_csi_is_enabled()` and `openmac_csi_isr_latch_rx_gain()` sit inside `.iram1.openmac` with zero heap or lock acquisition inside the ISR. Because `wifi_interrupt_handler` calls `openmac_csi_isr_latch_rx_gain()` whenever `S3_MAC_DMA_INT_RX_START` (`bit 3` of `0x6003_3c34`) fires, the gain read from `0x6001_c06c & 0xff` captures the preamble AGC setting before hardware resets gain at frame completion.

### Ring memory ordering and AQCI field types

`aquila_csi_ext_callback()` checks `STREAM_RUNNING.load(Ordering::Relaxed)`, acquires `RING_MUX`, verifies `(head + 1) % 4 != tail`, writes `RingSlot`, commits `RING_HEAD.store(next_head, Ordering::Release)`, and notifies `aquila_csi`. `pop_ring_slot()` loads `RING_HEAD` with `Ordering::Acquire` before copying `RingSlot` and advancing `RING_TAIL` with `Ordering::Release`.

When `aquila_encode_aqci_v11()` encodes frames, it validates non-null `frame` and `out_buf`, returns `0` if `n_subcarriers > AQCI_MAX_DIRECTED_SC` (`706`) or `out_cap < 44 + 2 * n + 16`, writes `AQCI_WIRE_MAJOR = 1` and `AQCI_WIRE_MINOR_DIRECTED = 1`, `AQCI_MSG_TYPE_CSI = 1`, `AQCI_SC_FORMAT_INT8_IQ = 1`, and `AQCI_BAND_2G4 = 0`, and emits interleaved signed I/Q bytes between the 44-byte prefix and 16-byte trailer.

## Aquila streaming engine and AQCI v1.1 encoder

`stream.rs` isolates `wifi_hardware` (priority `23`, Core `0`) from blocking lwIP `lwip_sendto()` calls by buffering filtered `openmac_csi_packet_t` records inside a 4-slot static ring (`AQUILA_RING_SLOTS = 4`) under `RING_MUX` and waking `aquila_csi` (stack `4096` B, priority `4`, `tskNO_AFFINITY`) via `xTaskGenericNotify`.

### Subcarrier slice selection

`aquila_select_csi_slice()` extracts the relevant HT-LTF I/Q segment from `pkt.csi_buf`:

| Frame type | `csi_len` | Byte offset | `n_subcarriers` | `subcarrier_offset` | `bandwidth_mhz` |
| --- | --- | --- | --- | --- | --- |
| HT40 (`sig_mode == 1 && cwb`) | `>= 384` | `128` | `128` | `-64` | `40` |
| HT40 (`sig_mode == 1 && cwb`) | `== 256` | `0` | `128` | `-64` | `40` |
| HT20 (`sig_mode == 1 && !cwb`) | `>= 256` | `128` | `64` | `-32` | `20` |
| HT20 (`sig_mode == 1 && !cwb`) | `== 128` | `0` | `64` | `-32` | `20` |
| Non-HT legacy | `== 128` | `0` | `64` | `-32` | `20` |
| Fallback | any even length | `0` | `csi_len / 2` | `-(n_sc / 2)` | `20` or `40` |

### Per-peer and global rate limiting

`aquila_rate_limiter_t` (`peers: [aquila_rl_entry_t; 8]`, `last_global_us`, `peer_min_us`, `global_min_us`) enforces `AQUILA_DEFAULT_GLOBAL_MIN_US = 15_000` us between any two UDP transmissions and `AQUILA_DEFAULT_PEER_MIN_US = 40_000` us per transmitter `tx_node_id = (mac[4] << 8) | mac[5]` (`aquila_node_id_from_mac()`).

`aquila_rl_allow()` rejects packets immediately if `now_us - last_global_us < global_min_us`. When all `8` `aquila_rl_entry_t` entries belong to active peers, it evicts the oldest `last_sent_us` slot so transient stations never block active anchors. Rate-limited frames increment `RATE_DROPS`, while full-ring drops increment `RING_DROPS`.

### AQCI v1.1 wire layout and frame structure

`aquila_encode_aqci_v11(frame, out_buf, out_cap)` serialises `aquila_aqci_v11_frame_t` into little-endian UDP payloads up to `AQCI_MAX_DATAGRAM_LEN = 1472` bytes (`AQCI_MAX_DIRECTED_SC = 706` subcarriers max):

| Region | Offset | Size (B) | Exact field encoding |
| --- | --- | --- | --- |
| Wire Header (`AQCI_HEADER_LEN`) | `0..16` | `16` | `"AQCI"`, `major=1`, `minor=1`, `msg_type=1`, `sc_fmt=1`, `node_id(u16)`, `payload_len = 28 + 2*n(u16)`, `band(0)`, `channel`, `bandwidth_mhz`, `flags` (`FIRST_WORD_INV=0x01 \| LOOP_CCW=0x02`). |
| Fixed Body (`AQCI_BODY_FIXED_LEN`) | `16..44` | `28` | `sequence(u64)`, `device_time_us(u64)`, `boot_epoch(u16)`, `subcarrier_offset(i16)`, `n_subcarriers(u16)`, `rssi_dbm(i8)`, `noise_floor_dbm(i8)`, `phy_flags(u16)`, `reserved=0(u16)`. |
| I/Q Samples | `44..44+2*n` | `2 * n` | Interleaved signed `int8` `(I, Q)` pairs per subcarrier. |
| Directed Trailer (`AQCI_DIRECTED_TRAILER_LEN`) | `44+2*n..` | `16` | `tx_node_id(u16)`, `rx_gain_db_q4(i16)`, `cfo_hz(i32)`, `relay_turnaround_us(u32)`, `sweep_id(u32)`. |

### Control API, probe frames, sweep scheduler, and telemetry formats

`stream.rs` exports `17` C-ABI symbols across host encoders (`aquila_node_id_from_mac`, `aquila_encode_aqci_v11`, `aquila_select_csi_slice`, `aquila_rl_init`, `aquila_rl_allow`) and device stream controllers (`aquila_stream_start`, `stop`, `set_gain_lock`, `set_sweep`, `set_loop_ccw`, `set_rate_limit`, `set_filter`, `set_ht_only`, `set_beacon_ms`, `request_dump`, `send_probe`, `print_status`).

### Ring buffer, modes, and filter predicates

`RingSlot` packs `{ pkt: openmac_csi_packet_t, sweep_id: u32, loop_ccw: bool }` inside the `4`-slot `RING` array guarded by `RING_MUX` (`Spinlock`). When `aquila_csi_ext_callback()` receives a frame, it enforces `aquila_filter_mode_t`:

- `AQUILA_FILTER_ALL` (`0`): accepts every extracted CSI frame regardless of modulation or subtype.
- `AQUILA_FILTER_HT` (`1`): drops frames whose `sig_mode != 1` (`802.11b/g`).
- `AQUILA_FILTER_PROBE` (`2`): accepts only HT Data-Null probe frames (`sig_mode == 1 && frame_ctrl0 == 0x48`).

Sweeps follow `aquila_sweep_mode_t`: `AQUILA_SWEEP_OFF` (`0`), `AQUILA_SWEEP_HT20` (`1`), and `AQUILA_SWEEP_HT40` (`2`). When `aquila_stream_stop()` runs, it clears `STREAM_RUNNING` with `Release` ordering and signals `aquila_csi` via `xTaskGenericNotify` so the task closes `UDP_FD`, clears `UDP_ENABLED`, nulls `STREAM_TASK`, and deletes itself with `vTaskDelete(null)`.

1. UDP startup (`aquila_stream_start(ip, port)`): defaults `port == 0` to `AQCI_DEFAULT_UDP_PORT` (`9100`), parses IPv4 via `ip4addr_aton()`, opens an `AF_INET`/`SOCK_DGRAM` lwIP socket, configures `wifi_csi_config_t` with `lltf_en = true`, `htltf_en = true`, `ltf_merge_en = false`, and `channel_filter_en = false`, spawns `aquila_csi` if absent, registers `aquila_csi_ext_callback`, and calls `esp_wifi_set_csi(true)`.
2. Data-Null probe frames (`send_one_probe_frame` / `aquila_stream_send_probe`): allocates a smart frame, builds a `28`-byte Data-Null header (`fc0 = 0x48`, `fc1 = 0x00`, `Addr1 = ff:ff:ff:ff:ff:ff`, `Addr2 = Addr3 = iface_1_mac_addr`, 12-bit `seq_idx` shifted at bytes `22..24`), selects `rate = 0x10` (HT MCS0), sets `RS_TX_FLAG_NO_ACK` (plus `RS_TX_FLAG_HT40` if requested), and loops up to `32` frames at `15 ms` intervals.
3. RFPLL sweeps and beacons (`aquila_stream_task`): wakes every `5 ms` (`ulTaskGenericNotifyTake`), emits optional beacon probes at `BEACON_INTERVAL_MS` (`>= 10 ms` when enabled), and steps `openmac_hw_change_channel_ex()` every `AQUILA_SWEEP_DWELL_MS = 40 ms` across `HT20_HOPS` (`1, 4, 7, 10, 13`) or `HT40_HOPS` (`(5, BELOW), (9, BELOW), (13, BELOW)`), incrementing `SWEEP_ID` at wrap.
4. Diagnostics (`print_aqci_dump` and `aquila_stream_print_status`): emits one `CSI seq=... dir=CW|CCW tx=...` summary line followed by `AQCI_HEX ...` per armed dump frame, while `print_status` prints `csi status: enabled=%d rx=%lu drops=%lu rate_drops=%lu udp_sent=%lu filter=%s beacon=%lums rate=%lu/%lums sweep=%d sweep_id=%lu loop=%s gain=%s(%u) free_dma=%lu B`.

Serial dump lines emit `seq`, `ch`, `bw`, `sig`, `mcs`, `raw_len`, `n_sc`, `nz` (non-zero I/Q byte count over `2 * n_sc`), `rssi`, `nf`, `gain_q4`, `cfo`, `hw_ts`, `turn`, `sweep`, `dir` (`CW` or `CCW`), and `tx` MAC address, followed by uppercase ASCII hex of the full UDP datagram under `AQCI_HEX`. That hex framing allows single-wire USB-JTAG scripts to capture and validate binary AQCI v1.1 frames without an active Wi-Fi AP or UDP receiver.

### Error handling across host and target callers

`openmac_csi_extract_from_dma_buf()`, `openmac_csi_len_align()`, `openmac_csi_extract_cfo_hz()`, `openmac_csi_compute_phy_flags()`, `aquila_node_id_from_mac()`, `aquila_select_csi_slice()`, `aquila_encode_aqci_v11()`, and `aquila_rl_init()` / `aquila_rl_allow()` all execute unconditionally in pure `#![no_std]` code on both Xtensa firmware and Linux host builds. That shared compilation model guarantees wire encoders and bitfield decoders cannot drift between `cargo test` verification and deployed ESP32-S3 binaries.

### Runtime Aquila control functions

The remaining exported setters in `stream.rs` mutate atomic streaming state safely across CLI or HTTP command tasks without stopping capture:

| Exported function | Parameter rules / bounds | Side effects and console line |
| --- | --- | --- |
| `aquila_stream_set_gain_lock(enable, idx)` | ESP32-S3 only (`ESP_ERR_NOT_SUPPORTED` on ESP32) | Calls `phy_s3_force_rx_gain(enable, idx)` and prints `csi gain: locked\|auto (idx=..., max=...)`. |
| `aquila_stream_set_sweep(mode)` | `AQUILA_SWEEP_OFF/HT20/HT40` | Stores `SWEEP_MODE` atomic and prints active hop set. |
| `aquila_stream_set_loop_ccw(ccw)` | `bool` | Updates `LOOP_CCW` controlling `AQCI_FLAG_LOOP_CCW` (`0x02`) in the wire header. |
| `aquila_stream_set_rate_limit(peer_ms, global_ms)` | Milliseconds (`* 1000` -> us) | Updates `PEER_MIN_US` / `GLOBAL_MIN_US` and re-initialises `RL`. |
| `aquila_stream_set_filter(mode)` / `set_ht_only(b)` | `ALL` (`0`), `HT` (`1`), `PROBE` (`2`) | Updates `FILTER_MODE` checked inside `aquila_csi_ext_callback()`. |
| `aquila_stream_set_beacon_ms(ms)` | `0` disables; `1..=9` clamps to `10 ms` | Sets periodic Data-Null beacon interval in `BEACON_INTERVAL_MS`. |
| `aquila_stream_request_dump(count)` | `0` defaults to `5` frames | Sets `DUMP_REMAINING` atomic countdown for serial `CSI` + `AQCI_HEX` output. |
| `aquila_stream_send_probe(ht40, count)` | `0 -> 1`, `> 32 -> 32` | Sends HT20/HT40 MCS0 Data-Null frames spaced by `15 ms` (`vTaskDelay`); returns `ESP_FAIL` if zero queued. |
| `aquila_stream_print_status()` | None | Queries live AGC state plus `heap_caps_get_free_size(MALLOC_CAP_DMA \| INTERNAL)` and prints `csi status: ...`. |

:::see-also
- [[guides/csi-sensing|CSI sensing and Aquila streaming]]
- [[wifi/hal-dma-and-tx-hardening|HAL DMA rings and TX hardening]]
- [[phy-hal/esp32s3-phy-and-rom|ESP32-S3 PHY and mask ROM]]
:::
