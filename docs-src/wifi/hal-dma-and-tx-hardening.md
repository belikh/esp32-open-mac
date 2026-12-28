---
title: HAL DMA rings and TX hardening
summary: ESP32-S3 and ESP32 WDEV register maps, hwinit boot sequence, RX DMA chain, slot-0 priority TX reservation, zero-loss IRQ handling, BA retries, and channel-switch quiesce.
section: wifi
order: 30
icon: bolt
audience: developers
status: stable
---

`openmac-hal` (`rust/openmac-hal/src/{regs,hwinit,hardware}.rs`) drives the ESP32-S3 and ESP32 Wi-Fi MAC/WDEV hardware directly without `libpp.a`. It manages MAC initialisation, RX DMA descriptor recycling, 16-slot hardware CCMP-128 key tables, 8-slot RX Block Ack hardware sessions, and a hardened multi-slot TX DMA engine.

::diagram wifi-tx-ampdu-coex Wi-Fi transmit pipeline from the 12-frame smart pool and TxAmpduCollector through slot-0 priority arbitration, PTI packing, and zero-loss W1C reclaim

## Target register map and constants

`regs.rs` switches base addresses, strides, and ring capacities at compile time via `openmac_idf_sys::IS_ESP32S3`.

| Parameter or register | ESP32-S3 value | Classic ESP32 value | Role |
| --- | --- | --- | --- |
| `RX_BUFFER_SIZE` / `RX_BUFFER_AMOUNT` | `2304` B / `10` | `1800` B / `24` | Internal SRAM RX DMA ring capacity (`2304` B holds max MPDU plus 640 B CSI). |
| `TX_SLOT_CNT` / `TX_SLOT_MASK` | `4` / `0x0f` | `5` / `0x1f` | Hardware TX queue slots and completion bitmask. |
| `TX_SLOT_TIMEOUT_US` | `500_000` us | `500_000` us | Hard ceiling before `reclaim_tx_errors_and_timeouts()` aborts a wedged TX slot. |
| `AMPDU_STAGE_BUF_SIZE` | `1624` B | `1624` B | Per-subframe staging buffer size (`4 x 8` slots allocated on S3). |
| `DMA_SRAM_ADDR_PREFIX` | `0x3fc0_0000` | `0x3ff0_0000` | Masked against `DMA_SRAM_ADDR_MASK` (`0xfff0_0000`) by `assert_dma_internal_ptr()`. |
| `MAC_TX_PLCP0_BASE` (stride `-8`) | `0x6003_3d08` | `0x3ff7_3d20` | Head DMA pointer `[19:0]`, ACK wait (`1<<24`), BA wait (`1<<25`), arm bits `[31:30]`. |
| `WIFI_TX_CONFIG_BASE` (stride `-8`) | `0x6003_3d04` | `0x3ff7_3d1c` | TX enable (`1<<25`), backoff `[21:12]`, timeout (`0x1f4`), S3 PTI `pti_a` `[31:28]`. |
| `MAC_TX_PLCP1_BASE` (slot stride) | `0x6003_42f8` (`-76`) | `0x3ff7_4258` (`-60`) | Length `[11:0]`, PHY rate `[16:12]`, HW crypto slot `[21:17]`, HT flag `[25]`. |
| `MAC_TX_PLCP2_BASE` | `0x6003_42fc` | `0x3ff7_425c` | S3 A-MPDU mode `[3:0]` + PTI/duration `[31:4]`; ESP32 A-MPDU `[4] \| 0x20`. |
| `MAC_TX_HT_SIG_BASE` | `0x6003_4300` | `0x3ff7_4260` | MCS `[2:0]`, `CBW40` `[7]`, HT length `[23:8]`, A-MPDU `[27]`, SGI `[31]`. |
| `MAC_TX_HT_UNKNOWN_BASE` | `0x6003_4310` | `0x3ff7_4264` | S3 length `[18:0]`, subframe mode `[23:22]`, rate `[30:28]`; ESP32 `[15:0]` + `0x90000`/`0x50000`. |
| `MAC_TX_PTI_BASE` / `DURATION` / `PMD` | `0x6003_4314` / `4318` / `4320` | `0x3ff7_4268` (`DUR`) / `4270` (`PMD`) | Rate class (`[13:6]`), TX duration, and completion PMD status `[15:12]`. |
| `MAC_TX_BA_BM1` / `BM0` / `HDR` | `0x6003_4324` / `4328` / `4334` | `0x3ff7_4274` / `4278` / `4284` | Hardware-captured 64-bit Block Ack bitmap and `SSN` `[11:0]` after A-MPDU TX. |
| `WIFI_DMA_INT_STATUS` / `CLR` | `0x6003_3c3c` / `3c40` | `0x3ff7_3c48` / `3c4c` | WDEV DMA interrupt cause and W1C clear register. |
| `WIFI_PWR_INT_STATUS` / `CLR` | `0x6003_5118` / `511c` | `0x3ff7_5118` / `511c` | Wi-Fi power interrupt status and W1C clear register. |
| `WIFI_TXQ_GET` / `CLR_STATE_ERROR` | `0x6003_3ca8` / `3ca4` | `0x3ff7_3cc0` / `3cbc` | TX slot error bits (`1<<s`) and DMA error bits (`1<<(16+s)`). |
| `WIFI_TXQ_GET` / `CLR_STATE_COMPLETE` | `0x6003_3cb0` / `3cac` | `0x3ff7_3cc8` / `3cc4` | TX slot completion bits (`0..TX_SLOT_CNT-1`), W1C clear. |
| `WIFI_CRYPTO_BASE_ADDR` / key table | `0x6003_3800` / `0x6003_4400` | `0x3ff7_3800` / `0x3ff7_4400` | Verified crypto map (bench-confirmed): ctrl at base+`0x00`/`0x04`, valid bitmap at base+`0x14`, key table at base+`0xC00` with `0x28` stride per slot. |
| `WIFI_MAC_HT40_CTRL` | `0x6003_32b8` | `0x3ff7_32b8` | `HT40_EN` (`1<<0`), `HT_MODE` (`1<<1`), `HT40_SEC_BELOW` (`1<<2`). |
| `WIFI_MAC_RX_BA_AGREEMENT_BASE` | `0x6003_3274` (`-36` stride) | `0x3ff7_3250` (`-32` stride) | 8 hardware RX Block Ack scoreboard slots (`HW_BA_RX_HW_SLOTS = 8`). |
| `MAC_CTRL_REG` | `0x6003_3ca0` | `0x3ff7_3cb8` | MAC pause/reset bits (`0x00ff_1000` S3, `0x17ff` ESP32) polled during channel changes. |

TX slot registers count downward from their bases by `slot * stride` (`8` bytes on `PLCP0`/`TX_CONFIG`, `76` bytes on S3 `PLCP1..BA_HDR`, and `60` bytes on ESP32).

### RX hardware control header and descriptor formats

`wifi_pkt_rx_ctrl_openmac_t` (`48` B on ESP32-S3, `28` B on classic ESP32) precedes every received MPDU inside DMA buffers, wrapped alongside `payload[0]` by `wifi_promiscuous_pkt_openmac_t`:

| Bitfield | Width | Source word / target notes |
| --- | --- | --- |
| `rssi`, `rate`, `sig_mode`, `filter_match`, `mcs`, `cwb` | `8`, `5`, `2`, `2`, `7`, `1` b | Common radio metadata across ESP32 and ESP32-S3 (`Words 0..1`). |
| `smoothing`, `not_sounding`, `aggregation`, `stbc`, `fec_coding`, `sgi` | `1`, `1`, `1`, `2`, `1`, `1` b | 802.11n PHY receiver decoding flags (`Word 1`). |
| `noise_floor` (`signed`) | `8` b | Located in `Word 1` on classic ESP32 and `Word 5` on ESP32-S3 (`ant:1` bit sits in `Word 7` on S3). |
| `ampdu_cnt`, `channel`, `secondary_channel`, `timestamp` | `8`, `4`, `4`, `32` b | Frame count, primary/secondary RF channel, and hardware microsecond TSF (`Words 1..3`). |
| `sig_len`, `rx_state` | `12`, `8` b | Final descriptor `Word 11`: MPDU+FCS length (`sig_len`) and MAC RX status (`rx_state`). |

Every circular RX and TX scatter-gather element uses the packed 12-byte `dma_list_item`: `size: 12`, `length: 12`, `_unknown: 6`, `has_data: 1`, `owner: 1`, `*packet`, and `*next`. Helper functions `tx_slot_err_mask(s)` (`(1 << s) | (1 << (16 + s))`) and `mac_tx_pmd_status(pmd)` (`(pmd >> 12) & 0x0f`) decode slot error causes and completion results.

## Boot initialisation and TSF reset

`wifi_hardware_task` runs pinned to Core 0 at priority `23` (`6144`-byte stack). Before signalling `S_HW_READY`, it creates `HARDWARE_EVENT_QUEUE` (depth `RX_BUFFER_AMOUNT + 16`), creates the counting semaphore `RX_QUEUE_RESOURCES` (initial and max count `RX_BUFFER_AMOUNT`), pre-allocates `S_AMPDU_STAGE` on ESP32-S3, and invokes `hwinit()`. External tasks can block on `openmac_hw_wait_ready(timeout_ms)`, which polls `S_HW_READY` in `10 ms` steps.

`hwinit()` acquires ADC2 via `adc2_wifi_acquire()`, powers on the Wi-Fi/BT power domain (`esp_wifi_bt_power_domain_on`), clocks the Wi-Fi module (`wifi_module_enable`), enables PHY (`esp_phy_enable(PHY_MODEM_WIFI)` + `phy_wifi_enable_set(1)`), and resets the peripheral (`periph_module_reset(PERIPH_WIFI_MODULE)`). It then executes target-specific MAC register setup before calling `hal_mac_tsf_reset_openmac(0)`.

### Target init sequence in hal_init_s3 and hal_init_esp32

| Step | ESP32-S3 register writes | Classic ESP32 register writes | Function |
| --- | --- | --- | --- |
| WDEV soft reset | Set `0x6003_3d14` bit `1`; spin on bit `0` | Clear `0x3ff7_3c00` bits `0xf0` | Resets MAC state before register programming. |
| Interrupt W1C clear | Disable `0x6003_3c34 = 0`; clear `3c40`, `3ca4`, `3cac = 0xffff_ffff` | Disable `0x3ff7_3c44 = 0`; clear `3c4c`, `3cbc`, `3cc4 = 0xffff_ffff` | Clears stale DMA, error, and completion flags. |
| RX policy & ACK setup | `0x6003_30d8 + 4*i` (`\|= 0x40 & !0x20`), `3100..310c`, `3118` (`27 << 20`) | `0x3ff7_30d8 + 4*i`, `3100..310c`, `3118` (`27 << 20`) | Enables control/ACK policy and NAV/IFS limits. |
| IFS / timing registers | `0x6003_3c10..3c18` (`0xf0`), `3c54`, `3c5c`, `3c60` | `0x3ff7_3c10..3c18` (`0xf0`) | Sets SIFS/DIFS, slot timing, and TX/RX timeouts. |
| DMA upper prefix | `0x6003_3c64` upper bits `= 0x3fc0_0000` | Implicit `0x3ff0_0000` | Supplies upper 12 bits of S3 internal SRAM DMA pointers. |
| Hardware BA defaults | `0x6003_3120..316c`, `311c` (`(63<<8)\|126`), `309c` bit `27` | `0x3ff7_3120..316c`, `311c`, `309c` bit `27` | Configures default Block Ack scoreboards and `win_size = 63`. |
| EDCA & crypto zero | `0x6003_3404..3418`, `0x6003_3800..3840 = 0` | `0x3ff7_3404..3418`, `0x3ff7_3800..3840 = 0` | Initialises WMM queues and clears all crypto registers. |
| Enable DMA IRQs & RX | `0x6003_3c34 = 0x19a8_79e0`, `3c6c` bit `28`, `309c` `[15:0] \|= 0x201` + bit `20`, `openmac_coex_hal_init()` | `0x3ff7_3c44 = 0x19a8_79e0`, `309c`, `ic_enable_rx_esp32()` (`3084` bit `31`) | Arms DMA interrupts, RX engine, and S3 PTI arbiter. |

`hal_mac_tsf_reset_openmac(mode)` writes TSF timer registers (`0x6003_500c..5034` on S3, `0x3ff7_500c..5034` on ESP32): mode `0` loads `time_us()` into `0x..5010`/`5014` and arms `0x..5034` bits `[31:30]`, while mode `1` (invoked by `filters_set_ap_mode`) zeroes both TSF timers and enables `0x..5028` and `0x..5034`.

## Hardware queue and event dispatch

`wifi_hardware_task` drains `HARDWARE_EVENT_QUEUE` (`HardwareQueueEntry`), which multiplexes eight `HardwareQueueEntryType` variants over a tagged `HardwareQueueContent` union:

| Variant | Enqueued by | Payload | Action in `wifi_hardware_task` |
| --- | --- | --- | --- |
| `Rx` (`0`) | `wifi_interrupt_handler` (ISR) | `interrupt_received: u32` | Merges DMA cause, returns `RX_QUEUE_RESOURCES` token, drives `handle_rx_messages()`. |
| `Tx` (`1`) | Reserved enum slot | `packet`, `len` | Unused (`submit_tx_frames` programs TX slots directly). |
| `ChangeChannel` (`2`) | `openmac_hw_change_channel_ex()` | `channel: u8`, `bw: rs_chan_bw_t` | Runs `change_channel_to_ex(cc.channel, cc.bw)`. |
| `TxPwctrl` (`3`) | `request_tx_pwctrl_background()` | None | Calls `tx_pwctrl_background(1, 0)`. |
| `CoexStart`..`CoexStatus` (`4..7`) | `request_coex_*()` (task or ISR) | Optional `connected: bool` | Invokes `openmac_coex_handle_*_event()`. |

After `hwinit()`, `wifi_hardware_task` calls `openmac_coex_init()`, routes both `ETS_WIFI_MAC_INTR_SOURCE` and `ETS_WIFI_PWR_INTR_SOURCE` (S3) to `ETS_WMAC_INUM` on Core 0 via `setup_interrupt()`, builds the circular RX DMA chain, disables RX filters until a mode configures them, tunes the initial channel via `change_channel_to_ex()`, sets `S_HW_READY = true`, and spawns `rs_wifi`.

## RX DMA ring, filters, and frame admission

`setup_rx_chain()` allocates `RX_BUFFER_AMOUNT` descriptors (`10` on S3, `24` on ESP32) and `RX_BUFFER_SIZE` buffers in internal DMA SRAM, linking them into `RX_CHAIN_BEGIN..RX_CHAIN_LAST` with `owner = 1`, `has_data = 0`, and `size = length = RX_BUFFER_SIZE`. Writing `WIFI_BASE_RX_DSCR` (`0x6003_3088` / `0x3ff7_3088`) and pulsing bit `0` of `WIFI_MAC_BITMASK_084` (`update_rx_chain()`) arms the DMA engine.

When `wifi_hardware_task` receives `0x0100_4024` in the DMA interrupt cause, `handle_rx_messages()` walks `RX_CHAIN_BEGIN` while `(*begin).has_data() != 0`, processing up to `RX_BUFFER_AMOUNT` descriptors per pass:

1. Passes each descriptor to `openmac_csi_process_rx_dma_item()` to extract CSI metadata and compact the buffer length.
2. Evaluates `should_accept_rx_frame()`. It drops frames shorter than `24` bytes (`28` bytes for Management and Data frames) and drops non-multicast frames whose RA misses `iface_1_mac_addr` (plus `iface_2_mac_addr` in AP or AP+STA). It accepts only `BAR` (`8`) and `BA` (`9`) Control frames, rejects 4-address Data outside `RS_MODE_MESH`, and rejects 3-address unicast Data inside `RS_MODE_MESH`.
3. Hands accepted descriptors to `c_hand_rx_to_mac_stack()` or recycles rejected descriptors immediately via `rs_recycle_dma_item()`.

`rs_recycle_dma_item()` resets `length = size`, `has_data = 0`, `owner = 1`, `next = null`, appends the item to `*RX_CHAIN_LAST`, and pulses `update_rx_chain()`. If `WIFI_NEXT_RX_DSCR == WIFI_NEXT_RX_DSCR_IDLE` (`0x0` on S3, `0x3ff0_0000` on ESP32), it reconstructs the last consumed descriptor pointer (combining `WIFI_RX_DSCR_UPPER_BITS` `[31:20]` with `WIFI_LAST_RX_DSCR` `[19:0]` on S3) and restarts `WIFI_BASE_RX_DSCR` so the hardware RX engine never stalls after a ring-empty event. Fatal DMA error bits (`0x60_0000`) trigger `recover_rx_chain()`.

### Hardware MAC, BSSID, and RX policy filters

Four exported filter functions configure the two hardware address/BSSID filter slots (`0` and `1`) under `WIFI_MAC_ADDR_SLOT_0` (`0x6003_3040`) and `WIFI_BSSID_FILTER_ADDR_SLOT_0` (`0x6003_3000`):

- `filters_set_scanning_mode(iface, own_mac)`: sets MAC and BSSID filters to `own_mac`, enables both, enables RX policy bits `0x110` (`WIFI_RX_POLICY_SLOT_0`), and clears mesh sniffer flags outside mesh mode.
- `filters_set_client_mode(iface, own_mac, bssid)`: enables MAC filter on `own_mac` and BSSID filter on `bssid` with RX policy disabled.
- `filters_set_ap_mode(iface, bssid)`: enables MAC filter on `bssid`, disables BSSID filter, resets TSF via `hal_mac_tsf_reset_openmac(1)`, and enables RX (`0x6003_3084` bit `31`).
- `filters_set_mesh_mode(iface, own_mac)`: enables MAC filter on `own_mac`, disables BSSID filter, clears bit `1` of `WIFI_RX_POLICY_SLOT_0`, sets `0x110`, and programs `WIFI_RX_SNIFFER_CTRL` (`(1 << 15) | 0xe0`) so 4-address frames pass hardware filtering.

## Hardware crypto key slots and RX BA scoreboard

`openmac-hal` manages both the 16-slot hardware CCMP-128 key table and the 8-slot hardware RX Block Ack scoreboard under dedicated spinlocks (`S_HW_CRYPTO_MUX`, `S_BA_RX_MUX`).

### Key table layout and firmware gating

`openmac_hw_crypto_set_key(slot, mac, cipher, key, is_pairwise)` accepts `slot < 16` and `RS_KEY_CIPHER_CCMP_128`, but returns `false` on every firmware (Xtensa) target: hardware CCMP is gated off until the ESP32-S3 RX arming is proven on silicon, and every runtime path uses software `ccmp_encrypt_frame()` / `ccmp_decrypt_frame()` instead. Host unit tests exercise the register programming below against the ESP-IDF-verified layout.

The layout was recovered by disassembling the ESP-IDF driver (`libpp.a`: `hal_crypto.o`, `wDev_Insert_KeyEntry`, `mac_tx_set_plcp1`) for both targets and read back on the bench via the `crypto probe` CLI. A historical layout at base+`0x80` with `0x20` stride matches nothing on silicon: writes there read back zero.

| Offset (slot base = `WIFI_CRYPTO_KEY_TABLE_BASE + slot * 0x28`) | Contents |
| --- | --- |
| `+0x00` | MAC low 4 bytes, little-endian word. |
| `+0x04` | `mac[4] \| (mac[5] << 8) \| (4 << 18)`: MAC high 2 bytes plus cipher field `4` (CCMP-128 per `wifi_cipher_type_t`) in bits `[20:18]`. |
| `+0x08..+0x14` | 16-byte TK as four little-endian words (zeroed on stack after write). |
| `+0x18..+0x24` | Remaining slot words, written `0` for CCMP-128. |

A one-shot engine init (`hw_crypto_init_locked`) runs before the first key write. It gives ctrl regs base+`0x00`/`0x04` the `hal_crypto_enable` values `0x0003_0103` / `0x1003_0103`; `0x0003_0000` alone leaves bits `0`, `1` and `8` unset. State regs base+`0x08..0x10` are masked with `0xffc0_003f`, and base+`0x40` gets `0x19` OR-ed in. Base+`0x40` is not a slot mask. The key write then sets the per-slot valid bit at `WIFI_CRYPTO_BASE_ADDR + 0x14`, bit `slot`; ESP-IDF `hal_crypto_is_key_valid` reads this bitmap.

Two bench findings drove the gate (dual-ESP32-S3, Dec 2026):

- ESP32-S3 WDEV does not encrypt TX data frames from the key table. With the table, valid bit and engine init all verified by readback, hardware TX emitted Protected frames as raw passthrough; the AP peer captured `mic=0000000000000000` plus a plaintext LLC/SNAP payload. ESP-IDF's own net80211 software-encrypts TX (`ieee80211_output` -> `ccmp_encap` -> `ccmp_encrypt` callback) and `StaCore` follows that policy: it never arms `hw_ptk_slot`, so data TX is always software CCMP-128.
- Hardware RX decryption did not arm with any register combination derived from the blob (init only, init plus enable, table plus valid bit plus enable): RX frames arrived as ciphertext with `rx_state == 0`. The pure-software build associates, leases and passes traffic instantly on the same bench, isolating the failure to RX arming. Open unknowns: `hal_crypto_enable` argument semantics, ctrl0 vs ctrl1 selection, the `0x200` feature bit, and the base+`0xC2c` "using key" register.

`openmac_hw_dma_get_hw_crypto_status(item)` classifies encrypted RX frames (`fc1 & 0x40 != 0`):

- Returns `RS_RX_CRYPTO_NONE` in mesh mode, on 4-address or multicast frames, or on `rx_state == 0` if `TA` does not match an active pairwise slot.
- Returns `RS_RX_CRYPTO_HW_OK` when `rx_state == 0` and `TA` matches an active pairwise key slot.
- Returns `RS_RX_CRYPTO_HW_KEY_MISS` when `rx_state` equals `0x40`, `0x44`, `0x05`, or `0x10` (allowing `StaCore` or `ApCore` to run software `ccmp_decrypt_frame()`).
- Returns `RS_RX_CRYPTO_HW_MIC_ERR` for all other non-zero `rx_state` error values.

### 8-slot hardware RX Block Ack table

`openmac_hw_ba_rx_setup(peer_mac, tid, ssn, win_size)` tracks up to `16` sessions in `S_BA_RX_SESSIONS` and programs the first `8` slots (`HW_BA_RX_HW_SLOTS`) into hardware (`WIFI_MAC_RX_BA_AGREEMENT_BASE - slot * stride`):

| Offset | Register field | Value written by `hw_ba_rx_program_slot()` |
| --- | --- | --- |
| `+0x00` | Control | Cleared bit `31` before setup; armed with `0xc000_0005 \| ((tid & 0x0f) << 12)`. |
| `+0x04` | Peer MAC high + VIF | `mac[4] \| (mac[5] << 8) \| ((S_RX_BA_IF_IDX & 0x03) << 16)`. |
| `+0x08` | Peer MAC low | `mac[0..4]` little-endian `u32`. |
| `+0x0c` | SSN and window | `(ssn & 0x0fff) \| ((win_size & 0x7f) << 13)`. |
| `+0x10..+0x14` | Bitmap words | Initialised to `0` (`hw_ba_rx_clear_slot` resets and pulses bit `31` before zeroing). |

## TX slot programming and hardening

The transmit path uses a fixed array of `TX_SLOT_CNT` (`4` on S3, `5` on ESP32) `TxHardwareSlot` descriptors in `.dram1.openmac` protected by `TX_SLOTS_MUX`. Each slot owns `dma: [dma_list_item; 16]` (`AMPDU_MAX_SUBFRAMES * 2`), `ampdu_hdr: [[u8; 8]; 8]`, `frames: [*mut rs_smart_frame_t; 8]`, `in_use`, `is_ampdu`, `last_tx_was_ampdu`, `tx_start_us`, `retries_done`, `retries_limit`, `dma_desc_count`, `frame_count`, `phy_rate`, `is_ht40`, `crypto_slot`, and `coex_req_event`.

### Platform bindings in hardware.rs

`platform` inside `hardware.rs` isolates all FreeRTOS, PHY, and target IRQ routines behind `#[inline(always)]` wrappers so `hardware.rs` compiles on both Xtensa firmware and Linux hosts:

- Queue and semaphore bindings: `queue_create`, `sem_create_counting`, `queue_send_to_back`, `queue_send_from_isr` (`.iram1.openmac`), `queue_receive`, `sem_take_from_isr` (`.iram1.openmac`), `sem_give_from_isr` (`.iram1.openmac`), `sem_give`, `in_isr_context`, `yield_from_isr`, `dma_malloc`, `start_mac_task` (`rs_wifi`, priority `22`, Core `0`, `24576` B stack on S3 / `16384` B on ESP32).
- PHY and interrupt routing: `setup_wifi_interrupt()` routes `ETS_WIFI_MAC_INTR_SOURCE` (plus `WIFI_PWR_INTR_SOURCE` on ESP32-S3) to `ETS_WMAC_INUM` on Core `0`; `phy_set_chan_and_agc()` brackets `init_mac()` inside `ram_disable_wifi_agc()` / `ram_enable_wifi_agc()` on S3 (or `disable_wifi_agc()` / `enable_wifi_agc()` on ESP32) before re-applying S3 RX gain and CSI registers.
- Coex and CSI hooks: forwards TX/RX timestamps and events directly to `openmac_csi_isr_latch_rx_gain()`, `openmac_csi_note_tx_us()`, `openmac_csi_process_rx_dma_item()`, and `openmac_coex_*`.

### High-priority slot 0 reservation

`is_high_priority_tx_frame()` prevents heavy TCP or UDP data streams from filling all hardware TX slots and starving beacons, authentication frames, Block Ack control frames, or EAPOL 4-way handshake messages:

- Single-MPDU (`count == 1`, `RS_TX_FLAG_AMPDU` clear) Management (`ftype == 0`) and Control (`ftype == 1`) frames qualify as high priority.
- Single-MPDU Data frames (`ftype == 2`) carrying unencrypted LLC/SNAP EAPOL (`aa aa 03 00 00 00 88 8e` at offset `24` or `26` for QoS) or PTK-encrypted EAPOL (`RS_TX_FLAG_REPORT_STATUS | RS_TX_FLAG_NO_ACK` both clear) also qualify as high priority.

`submit_tx_frames()` starts its free-slot scan at `slot = 0` only when `is_high_priority_tx_frame()` returns `true` (or `TX_SLOT_CNT <= 1`). All normal data MPDUs and A-MPDU batches start scanning at `slot = 1`, leaving slot `0` exclusively available for control and handshake traffic.

### Invalid hardware crypto slot guard

When `RS_TX_FLAG_HW_ENCRYPT` is clear (for example on software-encrypted 802.11s 4-address frames or software-encrypted Group/Management frames that already set `FC.Protected = 1`), `program_tx_slot_hw()` writes `hw_key_slot = 0x1f` (the invalid slot index) into `MAC_TX_PLCP1[21:17]`, selecting "no hardware key match" for the frame. Bench capture on ESP32-S3 showed WDEV does not encrypt TX data frames from the key table at all. Protected frames with a valid key and slot requested go out as passthrough with a zero MIC, so the field never arms TX encryption on this silicon. The historically documented double-encryption behaviour was never observed.

### A-MPDU staging and two-descriptor fallback

For HT A-MPDU transmissions (`is_ampdu && is_ht != 0`), `program_tx_slot_hw()` uses the pre-allocated `S_AMPDU_STAGE[slot][i]` `1624`-byte buffers on ESP32-S3 whenever every subframe fits within `AMPDU_STAGE_BUF_SIZE` (`payload_length + 8 <= 1624`). It writes the 8-byte ESP32-S3 A-MPDU delimiter header (`payload_length & 0x3fff` in word `0`, `0` in word `1`) followed by the subframe payload, then links `sl.dma[0..count]` with `_unknown = 0x20` and `has_data = 1` on the final descriptor.

If staging buffers are null (classic ESP32) or a frame exceeds `1616` bytes, `program_tx_slot_hw()` falls back automatically to two DMA descriptors per subframe: `sl.dma[i * 2]` pointing to `sl.ampdu_hdr[i]` (`4` bytes on ESP32, `8` on S3) and `sl.dma[i * 2 + 1]` pointing to `f.payload`.

Before arming `MAC_TX_PLCP0` bits `[31:30]`, `submit_tx_frames()` programs `openmac_coex_tx_prepare()`, checks `S_TX_PAUSED` under `TX_SLOTS_MUX`, clears W1C error and complete bits for that slot, executes `tx_dma_memory_barrier()` (`fence(SeqCst)` plus Xtensa `memw`), writes `0xc000_0000` to `tx_plcp0_addr(slot)`, and records `openmac_csi_note_tx_us(now)`.

### Zero TX interrupt loss and W1C clearing

On Xtensa hardware, `WIFI_TXQ_CLR_STATE_COMPLETE`, `WIFI_TXQ_CLR_STATE_ERROR`, and `WIFI_DMA_INT_CLR` are write-1-to-clear (`W1C`) registers. Writing back a read-modify-write value would accidentally acknowledge unrelated slots or pending interrupts. `openmac-hal` isolates every clear behind `clear_tx_complete_w1c()`, `clear_tx_error_w1c()`, and `clear_dma_int_w1c()`, writing only the handled bitmask.

Three mechanisms ensure no TX completion or error interrupt is ever dropped:

1. In `wifi_interrupt_handler()`, if `RX_QUEUE_RESOURCES` or `HARDWARE_EVENT_QUEUE` is full, the ISR runs `PENDING_DMA_INT_CAUSE.fetch_or(cause, Ordering::Release)` instead of discarding `cause`.
2. In `wifi_hardware_task`, `pending_cause` swaps `PENDING_DMA_INT_CAUSE` both before and after `queue_receive(50 ms)` so causes latched during wakeup are merged immediately.
3. `wifi_hardware_task` calls `process_tx_complete()` unconditionally on every loop iteration, regardless of `pending_cause`, and calls `reclaim_tx_errors_and_timeouts()` whenever error bits (`0x8_0000 | 0x100`) fire or at least every `5_000` us (`5 ms`).

### Block Ack bitmap verification and retry engine

Inside `process_tx_complete()`, A-MPDU completions read `MAC_TX_BA_HDR` (`SSN` in `[11:0]`), `MAC_TX_BA_BM0`, and `MAC_TX_BA_BM1` to reconstruct the 64-bit Block Ack bitmap (`ba_bm`).

- If `ba_bm == 0`, zero subframes were acknowledged, so `tx_failed` becomes `true` and the entire batch enters retry.
- If `ba_bm != 0`, `process_tx_complete()` checks each queued subframe's 12-bit sequence number (`payload[22..24] >> 4`) against `ba_ssn` (`diff = seq.wrapping_sub(ba_ssn) & 0x0fff`). Subframes with bit `diff` set (or strictly older than `ba_ssn` within half-modulus `2048`) are immediately recycled; unacknowledged subframes stay in `sl.frames[0..keep_cnt]` and trigger `ba_partial_retry = true` (incrementing `S_TX_BA_RETRY_COUNT`).

When retrying (`(tx_failed && !slot_dma_err && !no_ack && retries_done < retries_limit) || ba_partial_retry`):

1. `slot_dma_err` (`err & (1 << (16 + slot))`) skips retry immediately because a DMA descriptor error will not recover by re-arming.
2. Every remaining subframe has the IEEE 802.11 `FC.Retry` bit (`0x08` in `payload[1]`) set.
3. Contention window backoff is calculated as `((time_us ^ (slot * 37) ^ (retries_done * 13)) & ((1 << cw_exp) - 1))`, where `cw_exp = (retries_done + 3).min(8)` (scaling CW from `7` up to `255`).
4. Single-frame retries drop `is_ampdu` to `false` inside `program_tx_slot_hw()` so a lone retried frame transmits as a standard MPDU. When `ba_partial_retry`, `last_tx_was_ampdu`, or a single-frame A-MPDU fallback applies, the slot registers are reprogrammed via `program_tx_slot_hw()` and `coex_tx_prepare()`. Otherwise, `owner = 1` is restored across `dma_desc_count` descriptors and `WIFI_TX_CONFIG` backoff bits `[21:12]` are updated.
5. Error/complete W1C bits are cleared, `tx_dma_memory_barrier()` runs, and `tx_plcp0_addr(slot)` is re-armed.

Stuck slots where `WIFI_TXQ_GET_STATE_COMPLETE` never rises are aborted by `reclaim_tx_errors_and_timeouts()` whenever `err != 0` with an idle PLCP (`(plcp0 & 0xc000_0000) == 0`), a DMA error bit, or `age_us > TX_SLOT_TIMEOUT_US` (`500_000` us). Reclaim clears `WIFI_TX_CONFIG_TX_EN_BIT`, clears `tx_plcp0` arm bits, clears W1C status, releases the `coex_req_event` token, reports `acked = false`, and recycles all `rs_smart_frame_t` buffers.

## Channel-switch quiesce and host test harness

`change_channel_to_ex(primary_channel, bw)` validates `1..=13` (`Bw40Above` requires `<= 9`, `Bw40Below` requires `>= 5`) and prevents TX/channel races with a five-step quiesce sequence:

1. Sets `S_TX_PAUSED.store(true, Ordering::Release)` so `submit_tx_frames()` rejects new TX submissions immediately.
2. Runs `quiesce_tx_slots_for_channel_switch()`, polling `process_tx_complete()` up to `20` times at `1 ms` intervals until every active slot drains; any slot still active after 20 ms is aborted, cleared, reported unacked, and recycled.
3. Calls `deinit_mac()` (`MAC_CTRL_REG` bits `0x00ff_1000` on S3, `0x17ff` on ESP32), spinning until the MAC idle status bits (`0x6000` on S3, `0x2000` on ESP32) clear.
4. Writes `WIFI_MAC_HT40_CTRL` (`WIFI_MAC_HT_MODE_BIT` plus `HT40_EN` and optional `HT40_SEC_BELOW`), then invokes `platform::phy_set_chan_and_agc()` (`chip_v7_set_chan`, `ram_disable_wifi_agc`, `init_mac`, `ram_enable_wifi_agc`, `phy_s3_reapply_rx_gain`, and `openmac_csi_reapply_hw_config()`).
5. Updates `S_CURRENT_CHANNEL` / `S_CURRENT_BW`, clears `S_TX_PAUSED`, and notifies `openmac_coex_on_channel_change()`.

To avoid excessive PHY calibration overhead under high packet rates, `process_tx_complete()` rate-limits `tx_pwctrl_background(1, 0)` by timestamp (`now_us - LAST_PWCTRL_US >= 500_000` us) rather than per-packet counters.

On host builds (`cargo test`), `openmac-hal` compiles `platform::HOST_MOCK` (`HostMockState` tracking queue entries, PHY channel calls, AGC enable/disable calls, coex prepare/complete calls, recycled frames, and `RecordedTxStatus` records) and `host_test` helpers (`init_event_queue`, `pop_event_queue`, `take_pending_dma_int_cause`, `reset_tx_state`, `set_tx_paused`, `tx_slot_in_use`, `tx_slot_last_was_ampdu`, `tx_slot_rate`, `tx_slot_retries_done`, `tx_slot_dma_owner`, `tx_slot_dma_size`, `tx_slot_clear_dma_owner`, `reset_crypto_state`, `reset_ba_state`, `ba_rx_active_count`, `ba_rx_session`, `reset_ht40_saved`) over `openmac_idf_sys::mmio::mock_reset()`.

### Exported C-ABI surface in openmac-hal

`hardware.rs` and `hwinit.rs` expose the hardware entry points linked by `rust_crate` and `openmac-app`:

| Category | Exported `extern "C"` functions | Purpose |
| --- | --- | --- |
| Task & boot | `wifi_hardware_task`, `openmac_hw_wait_ready`, `hal_init_esp32`, `hal_mac_tsf_reset_esp32`, `hal_mac_tsf_reset_openmac`, `hwinit`, `ic_enable_rx_esp32`, `esp_wifi_internal_update_mac_time_openmac` | Hardware initialisation, Core 0 worker loop, and TSF timer setup/sync. |
| RX & TX DMA | `transmit_80211_frame`, `openmac_hw_transmit_ampdu_batch`, `rs_recycle_dma_item`, `openmac_hw_dma_get_hw_crypto_status`, `wifi_interrupt_handler` | Priority TX slot submission, A-MPDU batch submission, descriptor recycling, crypto status classification, and WMAC ISR. |
| Channel & coex | `openmac_hw_change_channel_ex`, `request_channel_change`, `openmac_hw_set_operating_mode`, `openmac_hw_get_operating_mode`, `request_tx_pwctrl_background`, `request_coex_start`, `request_coex_schm`, `request_coex_tbtt`, `request_coex_mesh_status` | Quiesced RF retunes, mode switches, background power calibration, and coex notifications. |
| Filters & offload | `set_bssid_filter`, `set_some_kind_of_rx_policy`, `filters_set_scanning_mode`, `filters_set_client_mode`, `filters_set_ap_mode`, `filters_set_mesh_mode`, `openmac_hw_crypto_set_key`, `openmac_hw_crypto_clear_key`, `openmac_hw_ba_rx_setup`, `openmac_hw_ba_rx_teardown` | Dual-slot WDEV MAC/BSSID filters, 16-slot CCMP tables, and 8-slot HW RX Block Ack agreements. |

:::see-also
- [[wifi/mac-architecture-and-ffi|MAC architecture, pools, and FFI]]
- [[wifi/ampdu-and-rate-control|A-MPDU aggregation and rate control]]
- [[wifi/coex-pti-and-crypto|Hardware PTI coexistence and cryptography]]
:::
