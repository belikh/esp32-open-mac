---
title: CSI sensing and Aquila streaming
summary: Capture unsmoothed ESP32-S3 CSI without blobs, lock RX AGC gain, read hardware CFO, run 80 MHz stepped-band sweeps, and stream AQCI v1.1 datagrams.
section: guides
order: 15
icon: pulse
audience: developers
status: stable
---

`esp32-open-mac` captures raw [[term:CSI]], per-frame [[term:AGC]] gain, hardware [[term:CFO]], and timestamps on ESP32-S3 with `CONFIG_APP_NO_BLOBS=y`. It streams Aquila [[term:AQCI]] v1.1 UDP datagrams on default port `9100` or prints hex-encoded frames over serial.

## Hardware registers and scope

CSI capture, fixed-gain RX lock, and hardware CFO readout are verified on live ESP32-S3 silicon. Legacy ESP32 returns `ESP_ERR_NOT_SUPPORTED` for CSI configuration, enable, callbacks, and gain lock.

`rust/openmac-csi/src/csi.rs` and `rust/openmac-phy/src/esp32s3/rx_gain.rs` drive the ESP32-S3 registers directly in pure Rust:

- MAC register `0x6003309c` bit 23 enables CSI DMA capture, and `0x60033c34` bit 3 enables the RX-start interrupt.
- MAC registers `0x60033100` and `0x60033104` bit 29 enable ACK CSI capture when `dump_ack_en` is set.
- Baseband register `0x6001cd0c` sets `htltf_en` (bit 0), `lltf_en` (bit 1), `stbc_htltf2_en` (bit 2), `manu_scale` (bit 3), and `shift` (bits `[7:4]`).
- Baseband registers `0x6001cd04` and `0x6001cd08` set bit 28 when `channel_filter_en` is `false` to bypass channel smoothing.
- Baseband register `0x6001c074` sets bit 13 when `ltf_merge_en` is `false` to disable LTF merging.
- Baseband register `0x6001c06c` bits `[7:0]` hold the live RX gain latched by `openmac_csi_isr_latch_rx_gain()` from `rust/openmac-hal/src/hardware.rs`.
- Baseband register `0x6001c02c` locks RX AGC gain with the index in bits `[31:24]` and force bit 23. Bits `[14:8]` report the maximum index (fallback `80`).
- Baseband register `0x6001cc00` forces manual FFT scaling with the value in bits `[27:20]` and enable bit 19.

`apply_rx_gain_hw` clears bit 23 before writing a new gain index, then sets bit 23 again so updates always re-latch.

For each RX DMA item (`RX_BUFFER_SIZE = 2304` on ESP32-S3, `1800` on ESP32), `openmac_csi_extract_from_dma_buf` reads the CSI length from `rx_ctrl` Word 7 bits `[17:8]`. It aligns that length up to a 4-byte boundary and copies up to `OPENMAC_CSI_MAX_BYTES` (`640` bytes) starting at offset `44`. It then compacts `rx_ctrl` Word 11 and the 802.11 MPDU back over the gap for the Rust [[term:MAC]].

## Timing and CFO without a sync wire

Each packet records local timing and frequency offsets from hardware registers, so receivers do not need a sync wire between nodes:

- `hw_timestamp_us` copies `rx_ctrl` Word 3 directly from the Wi-Fi MAC hardware counter.
- `device_time_us` reads `esp_timer_get_time()` in microseconds when the DMA item is processed.
- `relay_turnaround_us` measures elapsed microseconds since the last `openmac_csi_note_tx_us()` call, up to `1000000` us (otherwise `0`).
- `rx_gain_db_q4` stores `gain_idx * 16`. It prefers the forced lock index, then the ISR-latched live gain, then `phy_s3_get_rx_gain()`.
- `openmac_csi_extract_cfo_hz` decodes HT frames (`sig_mode != 0 || rate >= 8`) from signed 10-bit `rx_ctrl` Word 4 bits `[19:10]` at `16000 / 13` Hz per LSB. Legacy non-HT frames use signed 16-bit Word 4 bits `[15:0]` at `1000 / 48` Hz per LSB.

## Start capture and streaming

Run CSI commands on the serial bench console. Replace `<receiver-ip>` with your Aquila collector address.

1. Filter to HT Data-Null sounding probes and set the rate limits.

   ```text title="Configure probe filter and rate limits"
   csi filter probe
   csi rate 30 5
   ```

2. Start UDP streaming to port `9100`, lock RX AGC gain, and start periodic HT20 sounding beacons.

   ```text title="Start gain-locked AQCI v1.1 streaming"
   csi on <receiver-ip> 9100
   csi gain lock 40
   csi beacon 40
   ```

3. Verify packet counters, drops, gain state, and free internal DMA heap.

   ```text title="Inspect CSI status"
   csi status
   ```

   `csi status` prints one line with `enabled`, `rx`, `drops`, `rate_drops`, `udp_sent`, `filter`, `beacon`, `rate`, `sweep`, `sweep_id`, `loop`, `gain`, and `free_dma`.

4. To inspect packets without UDP, omit `<receiver-ip>` and arm a serial hex dump.

   ```text title="Dump five AQCI v1.1 frames to serial"
   csi on
   csi dump 5
   ```

   Each dumped frame prints a `CSI ...` summary line followed by `AQCI_HEX <hex bytes>`.

## CLI commands

| Command | Arguments | Default and effect |
| --- | --- | --- |
| `csi on` | `[ip] [port]` | Enable CSI capture. Omit `ip` for serial-only mode. Default `port` is `9100`. |
| `csi off` | none | Disable CSI, stop sweeps and beacons, clear `dump`, and stop the `aquila_csi` task. |
| `csi status` | none | Print capture counts, ring drops, rate drops, UDP count, sweep state, gain, and free DMA heap. |
| `csi dump` | `[n]` | Hex-dump the next `n` encoded `AQCI` v1.1 frames to serial (`0` or omitted defaults to `5`). |
| `csi gain` | `lock <idx>\|auto` | Lock ESP32-S3 RX AGC (clamped to `0..max_gain`, fallback max `80`) or restore auto gain. |
| `csi sweep` | `ht20\|ht40\|off` | Run the 5-hop HT20 or 3-hop HT40 RFPLL sweep at `40 ms` dwell, or stop hopping. |
| `csi loop` | `on\|off` | Set or clear the `loop_ccw` (`0x02`) header flag for bidirectional closure sweeps. |
| `csi rate` | `<peer_ms> [global_ms]` | Set minimum UDP send interval per TX peer and globally. Omitted `global_ms` uses `peer_ms / 2`. |
| `csi filter` | `probe\|ht\|all` | Keep only HT Data-Null frames (`0x48`), all HT frames (`sig_mode == 1`), or all frames (`all`). |
| `csi beacon` | `<ms>` | Send broadcast HT20 MCS0 Data-Null beacons every `<ms>` (`0` disables; `1..9` clamps to `10`). |
| `csi probe` | `[ht20\|ht40] [n]` | Send broadcast HT20 or HT40 MCS0 probes spaced by `15 ms` (default `ht20` and `4`, clamped `1..32`). |

`aquila_rate_limiter_t` tracks up to `8` TX peers (`AQUILA_RL_MAX_PEERS = 8`). Before you call `csi rate`, defaults are `40 ms` per peer and `15 ms` global.

## Stepped-band 80 MHz sweeps and CIR

`rust/openmac-csi/src/stream.rs` buffers captured packets in a 4-slot static ring (`AQUILA_RING_SLOTS = 4`). The `aquila_csi` FreeRTOS task (4096-byte stack, priority 4) pops each slot, selects the subcarrier slice, encodes `AQCI` v1.1, and transmits UDP.

`aquila_select_csi_slice` picks HT-LTF slices for HT frames (`sig_mode == 1`):

- HT20 (`cwb == false`) selects `64` subcarriers with `subcarrier_offset = -32` (starting at byte offset `128` when `csi_len >= 256`, or `0` when `csi_len == 128`).
- HT40 (`cwb == true`) selects `128` subcarriers with `subcarrier_offset = -64` (starting at byte offset `128` when `csi_len >= 384`, or `0` when `csi_len == 256`).

Two stepped-band plans sweep 80 MHz of the 2.4 GHz band with a `40 ms` dwell per hop (`AQUILA_SWEEP_DWELL_MS = 40`):

- `csi sweep ht20` hops across 5 HT20 channels: `1, 4, 7, 10, 13`.
- `csi sweep ht40` hops across 3 HT40-below channels: `5-, 9-, 13-`.

The task increments `sweep_id` every time `hop_idx` returns to `0`. Receivers stitch the subcarriers across one `sweep_id` and compute an inverse FFT to estimate the wideband [[term:CIR]].

### Sounding probes and beacon clamping

When passive background traffic is sparse, trigger explicit MCS0 HT Data-Null sounding frames on the transmitter or peer:

- `csi probe ht20 4` (or `ht40`) emits `1..=32` Data-Null frames spaced by `15 ms`.
- `csi beacon 40` schedules periodic HT20 Data-Null frames; non-zero intervals below `10 ms` clamp up to `10 ms` (`0` disables beacons).
- Run `csi gain lock 40` on the receiver before collecting training datasets so `rx_gain_db_q4` stays constant across frames (`0..=80` max index).

## AQCI v1.1 wire format

`aquila_encode_aqci_v11` writes little-endian `AQCI` v1.1 datagrams up to `1472` bytes (`AQCI_MAX_DATAGRAM_LEN`), capping subcarriers at `706` (`AQCI_MAX_DIRECTED_SC`).

| Region | Offset | Size | Fields |
| --- | --- | --- | --- |
| Header | `0` | `16` bytes | Magic `AQCI`, version `(1, 1)`, message type `1`, `int8` I/Q format `1`, `node_id` (`u16`), `payload_len` (`u16`), band (`0`), channel, bandwidth MHz, flags (`0x01` first-word invalid, `0x02` `loop_ccw`). |
| Fixed body | `16` | `28` bytes | `sequence` (`u64`), `device_time_us` (`u64`), `boot_epoch` (`u16`), `subcarrier_offset` (`i16`), `n_subcarriers` (`u16`), `rssi_dbm` (`i8`), `noise_floor_dbm` (`i8`), `phy_flags` (`u16`), reserved `0` (`u16`). |
| I/Q payload | `44` | `2 * n` bytes | Signed `int8` subcarrier pairs (`n` subcarriers). |
| Directed trailer | `44 + 2 * n` | `16` bytes | `tx_node_id` (`u16`), `rx_gain_db_q4` (`i16`), `cfo_hz` (`i32`), `relay_turnaround_us` (`u32`), `sweep_id` (`u32`). |

`aquila_node_id_from_mac` derives `node_id` and `tx_node_id` from the last two bytes of each MAC address (`(mac[4] << 8) | mac[5]`). `payload_len` equals `28 + 2 * n`.

### Decoding `AQCI` v1.1 on a collector

Collectors parsing UDP datagrams on port `9100` should apply four checks per packet:

1. Verify the 4-byte magic `"AQCI"`, `version = (1, 1)`, `msg_type = 1`, `iq_fmt = 1`, and `payload_len == 28 + 2 * n_subcarriers`.
2. Check `(flags & 0x01) != 0`; when set, the first 4-byte hardware CSI word was flagged invalid and zeroed during extraction.
3. Group packets by `(node_id, tx_node_id, sweep_id)` when stitching stepped-band `ht20` or `ht40` sweeps into a wideband [[term:CIR]]. Use `(flags & 0x02) != 0` (`loop_ccw`) to distinguish forward vs reverse loop closures.
4. Scale `rx_gain_db_q4` by `1/16` (`gain_idx * 16`) when normalising amplitude across captures, and check `relay_turnaround_us` (non-zero up to `1,000,000` us after a recent local TX).

See [[wifi/csi-and-aquila|CSI and Aquila]] for register bitfields, `rx_ctrl` byte offsets, and `S_CSI_CONFIG` behaviour.

## Rust and C ABI hooks

Firmware components and applications register callbacks through these exported symbols:

- `esp_wifi_set_csi_config()`, `esp_wifi_set_csi_rx_cb()`, and `esp_wifi_set_csi()` in `rust/openmac-wifi/src/wifi_api.rs` (header `components/esp_wifi/include/esp_wifi.h`).
- `openmac_csi_register_ext_cb()`, `openmac_csi_set_config()`, `openmac_csi_set_enable()`, and `openmac_csi_reapply_hw_config()` in `rust/openmac-csi/src/csi.rs` (header `main/csi.h`).
- `phy_s3_get_rx_gain()`, `phy_s3_get_max_rx_gain()`, `phy_s3_force_rx_gain()`, `phy_s3_reapply_rx_gain()`, `phy_s3_is_rx_gain_forced()`, and `phy_s3_force_fft_scale()` in `rust/openmac-phy/src/esp32s3/rx_gain.rs` (header `components/esp_phy/include/esp_private/phy_s3_rx_gain.h`).

`csi on` uses `aquila_stream_start()`, which calls `esp_wifi_set_csi_config()` with `lltf_en = true`, `htltf_en = true`, and the remaining flags `false`, then registers `aquila_csi_ext_callback`.

:::see-also
- [[guides/modes|Operating modes and CLI]]
- [[concepts/architecture|Architecture]]
- [[reference/cli-commands|CLI commands]]
- [[reference/crates|Rust workspace crates]]
:::
