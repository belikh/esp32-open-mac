---
title: CLI commands
summary: Complete serial, remote HTTP, and OTA command reference verified against rust/openmac-app/src/.
section: reference
order: 20
icon: terminal
audience: users
status: stable
---

Use these commands over the serial console (USB Serial/JTAG on ESP32-S3, UART0 on ESP32) or via `POST /cmd` on the HTTP OTA server. The line buffer holds `160` bytes (`159` characters), `split_args` parses up to `12` whitespace-separated tokens, and multi-protocol `radio_cli` handlers receive up to `8` tokens (`rust/openmac-app/src/main_app.rs`). Disable the parser by setting `CONFIG_OPENMAC_BENCH_CLI=n`.

## Input parser and remote HTTP execution

`openmac_cli_task` polls `getchar()` every `50 ms`, handles ASCII backspace (`0x08` and `0x7f`), executes on `\r` or `\n`, and ignores empty lines. Remote execution via `POST /cmd` calls `openmac_cli_exec_line()` with the same `160`-byte copy buffer after validating `X-OTA-Token` in constant time (`openmac_ota_consttime_eq`) whenever `CONFIG_OPENMAC_OTA_TOKEN` is non-empty.

| Property | Serial console (`openmac_cli_task`) | Remote HTTP (`POST /cmd`) |
| --- | --- | --- |
| Task core / stack | Core 1 (ESP32-S3) / `5,120` B | `openmac_ota` task / `5,120` B |
| Maximum line length | `159` bytes (`160` B NUL-terminated) | `159` bytes (`OTA_CMD_MAX_LEN`) |
| Maximum parsed tokens | `12` (`8` forwarded to `radio_cli`) | `12` (`8` forwarded to `radio_cli`) |
| Build guard | `CONFIG_OPENMAC_BENCH_CLI=y` | `CONFIG_OPENMAC_OTA_ENABLE=y` and `BENCH_CLI=y` |

## System and Wi-Fi

All Wi-Fi commands operate across `WIFI_STA_DEF`, `WIFI_AP_DEF`, and `OPENMAC_MESH` interfaces driven by `rust_crate` and `openmac-wifi`. See [[wifi/overview|Wi-Fi 802.11 overview]] and [[guides/modes|Operating modes and OpenWrt mesh]].

| Command | Arguments | Default | Effect |
| --- | --- | --- | --- |
| `help` | none | none | Prints the full command summary. |
| `status` | none | none | Prints mode, channel, secondary offset, STA link, AP client list, and netif IPv4 addresses. |
| `mac` | none | none | Prints STA/mesh and SoftAP MAC addresses. |
| `mode` | `<mesh [ch]\|sta\|ap\|apsta>` | `CONFIG_OPENMAC_MESH_CHANNEL` for `mesh` | Stops Wi-Fi, updates operating mode (and optional channel `1..=13` for `mesh`), then restarts Wi-Fi. |
| `start` | none | none | Calls `esp_wifi_start()`. |
| `stop` | none | none | Calls `esp_wifi_stop()`. |
| `sta` | `<ssid> [pass\|-] [open\|wpa2\|wpa3\|auto]` | open / `auto` | Configures STA SSID, password (`-` leaves blank), PMF capable, and auth threshold. |
| `connect` | none | none | Calls `esp_wifi_connect()`. |
| `disconnect` | none | none | Calls `esp_wifi_disconnect()`. |
| `ap` | `<ssid> [pass]` | Open, `max_connection=8`, `beacon_interval=100` | Configures SoftAP. Uses WPA2-PSK when `pass` is at least 8 bytes, otherwise Open. |
| `deauth` | `[aid]` | `0` | Calls `esp_wifi_deauth_sta(aid)`. |
| `scan` | `[ch]` | `0` (all channels) | Runs blocking active scan and prints up to 16 AP records. |
| `chan` / `csa` | `<1..13> [20\|40+\|40-]` | `20` | Calls `esp_wifi_set_channel()` with primary channel and optional HT40 offset. |
| `mesh` | `<id> [pass\|-] [root\|nonroot]` | blank pass, `nonroot` | Calls `openmac_wifi_set_mesh_mode()` with Mesh ID, SAE passphrase, and HWMP root flag. |
| `dhcp` | `<on\|off>` | none | Enables or disables DHCP client on the mesh netif. |
| `ip` | `<addr> <mask> <gw>` | none | Sets static IPv4 configuration on the mesh netif. |
| `ping` | `<ip> [count]` | `count=5`, `interval=500 ms` | Runs ICMP echo session (`64`-byte payload, `2000 ms` timeout) on STA or mesh netif. |
| `iperf` | `<-s\|-c <ip>> [-u] [-t <sec>]` or `stop` | TCP port `5001`, `10 s` client | Runs built-in TCP or UDP throughput server/client (`1460` B buffer) on `openmac_iperf` (`4096` B stack). |
| `reboot` | none | none | Delays `100 ms` and calls `esp_restart()`. |

Sample `status` and `scan` output shapes:

```text title="System and Wi-Fi output shapes"
mode=1 ch=1 sec=0
sta connected: ssid=openmac-sta bssid=xx:xx:xx:xx:xx:xx rssi=-48 auth=3 ht40=0
mesh netif: up=1 ip=192.168.10.100 gw=192.168.10.1
scan results (1):
  [0] ch= 1 rssi= -45 auth=3 ht40=0 ssid=openmac-sta (xx:xx:xx:xx:xx:xx)
```

### `iperf` flags and interval reporting

`iperf` parses up to four flags in any order: `-s` (server), `-c <ip>` (client IPv4 parsed via `ip4addr_aton`), `-u` (UDP instead of TCP), and `-t <sec>` (positive integer duration). Server mode waits for a TCP client (`listen(fd, 1)`) or first UDP packet, stops after `3` seconds of UDP silence once traffic begins, and prints one-second interval lines plus a final summary:

```text title="iperf interval and summary format"
iperf: TCP server listening on port 5001
[ 0- 1 s] 2621440 bytes  20.97 Mbps
[SUM] 26214400 bytes in 10.00 s  20.97 Mbps
```

Under UDP client mode, `openmac_iperf_task` writes big-endian 32-bit sequence number, elapsed seconds, and elapsed microseconds into bytes `0..12` of each `1,460`-byte datagram and delays `2 ms` on `ENOMEM` or `ENOBUFS`. Run `iperf stop` to set `S_IPERF_ABORT` and close sockets cleanly.

## OTA and HTTP endpoints

| Command | Arguments | Effect |
| --- | --- | --- |
| `ota status` | none | Prints active partition, app version, first 8 bytes of ELF SHA-256, `pending_verify`, and HTTP port. |
| `ota confirm` | none | Cancels automatic rollback for the running image. |

```text title="OTA status output"
ota status: partition=ota_0 version=1.0.0 sha256=0123456789abcdef pending_verify=0 port=8080
ota confirm: ESP_OK
```

When `CONFIG_OPENMAC_OTA_ENABLE=y`, `rust/openmac-app/src/ota_server.rs` serves HTTP/1.1 on `CONFIG_OPENMAC_OTA_PORT` (default `8080`). `POST` endpoints verify `X-OTA-Token` in constant time (`openmac_ota_consttime_eq`) when `CONFIG_OPENMAC_OTA_TOKEN` is non-empty.

| Method and path | Headers / body | Response |
| --- | --- | --- |
| `GET /status` | none | JSON with `mac`, `node_id`, `partition`, `version`, `date`, `time`, `sha256`, `pending_verify`, `uptime_s`, `free_dma`, `csi_enabled`, `ota_port`, and `ble_*` counters. |
| `GET /ble/scan` | none | JSON list of discovered BLE advertisers (`MAX_SCAN_DEVICES = 16`). |
| `POST /ota` | `Content-Length`, optional `X-OTA-SHA256`, raw `.bin` body | Verifies magic `0xE9` and SHA-256 if given, writes inactive OTA slot, sets boot partition, and reboots after `350 ms`. |
| `POST /ota/confirm` | optional `X-OTA-Token` | Calls `openmac_ota_confirm_valid()`, returns `{"ok":true}`. |
| `POST /cmd` | optional `X-OTA-Token`, plain CLI line body (`<= 159` B) | Runs `openmac_cli_exec_line()`. Returns HTTP `501` if `CONFIG_OPENMAC_BENCH_CLI=n`. |
| `POST /reboot` | optional `X-OTA-Token` | Returns `{"ok":true}`, waits `250 ms`, and restarts. |

## CSI (`openmac-csi`)

All `csi` subcommands run on ESP32-S3 and control inline [[term:CSI]] extraction plus [[term:AQCI]] v1.1 streaming. See [[wifi/csi-and-aquila|CSI sensing and Aquila streaming]].

| Command | Arguments | Default | Effect |
| --- | --- | --- | --- |
| `csi on` | `[ip] [port]` | serial-only if `ip` omitted, port `9100` | Starts CSI capture and optional AQCI v1.1 UDP streaming. |
| `csi off` | none | none | Stops CSI capture, sweeps, beacons, and `aquila_csi` task. |
| `csi status` | none | none | Prints packet counts, drops, filter, beacon interval, rate limits, sweep state, gain, and free DMA bytes. |
| `csi dump` | `[n]` | `5` | Arms serial `AQCI_HEX` dump for the next `n` frames. |
| `csi gain` | `lock <idx>` or `auto` | none | Locks ESP32-S3 RX [[term:AGC]] gain via `0x6001c02c` or restores automatic gain. |
| `csi sweep` | `ht20\|ht40\|off` | none | Steps RFPLL across 80 MHz (HT20 5-hop or HT40 3-hop) or stops sweeping. |
| `csi loop` | `on\|off` | none | Toggles the AQCI v1.1 `loop_ccw` flag (`0x02`). |
| `csi probe` | `[ht20\|ht40] [n]` | `ht20`, `4` (clamped `1..=32`) | Transmits `n` Data-Null sounding probes at MCS0 spaced by `15 ms`. |
| `csi rate` | `<peer_ms> [global_ms]` | `global_ms = peer_ms / 2` | Sets per-peer and global minimum UDP intervals. |
| `csi filter` | `probe\|ht\|all` | none | Filters captured frames to probes, HT frames, or all frames. |
| `csi beacon` | `<ms>` | none | Sets autonomous HT20 sounding beacon interval in ms (`1..=9` clamps to `10`). |

```text title="CSI output shapes"
csi on: ESP_OK
csi gain: locked (idx=40, max=80)
csi status: enabled=1 rx=120 drops=0 rate_drops=4 udp_sent=116 filter=all beacon=0ms rate=40/15ms sweep=0 sweep_id=0 loop=CW gain=auto(40) free_dma=59975 B
```

## BLE (`openmac-ble`)

BLE commands drive the pure-Rust RW-BLE 5.0 hardware controller on ESP32-S3. See [[ble/overview|BLE 5.0 overview]] and [[ble/gatt-server-and-c-api|GATT server and C API]].

| Command | Arguments | Default | Effect |
| --- | --- | --- | --- |
| `ble status` | none | none | Prints init state, RW-BLE version, BD address, adv/scan/connectable/conn flags, GATT counters, and IRQ stats. |
| `ble init` | none | none | Initialises the BLE controller, baseband, and Exchange Memory without starting RF events. |
| `ble adv` | `on [name]` or `off` | `OpenMAC-BLE` | Starts or stops non-connectable `ADV_NONCONN_IND` advertising. |
| `ble scan` | `on\|off\|list` | none | Starts/stops passive scanning or prints up to `16` discovered devices. |
| `ble gatt` | `on [name]` or `off` | `OpenMAC-BLE` | Starts or stops the connectable `ADV_IND` + [[term:GATT]] server. |
| `ble notify` | `<text>` | none | Updates Telemetry (`0x0009`, max `20` bytes) and queues an ATT notification (`0`/`-1`/`-2`/`-3`). |

:::warning
Run `ble gatt off` before off-channel `sdr`, `lte`, or multi-protocol captures. BLE advertising retunes the shared [[term:RFPLL]] roughly every `50 ms`.
:::

```text title="BLE output shapes"
ble: inited=1 ver=0x09001b00 mac=xx:xx:xx:xx:xx:xx adv=1 scan=0 connectable=1 conn=0 conn_cnt=0 conn_evt=0 conn_rx=0 conn_tx=0 gatt_rx=0 gatt_tx=0 events=41 scan_pkts=0 scan_devs=0 tx_irq=41 rx_irq=0 end_irq=41 skip_irq=0 err_irq=0 err_stat=0x00000000 fsm_err=0x00000000
ble scan: 1 devices
  xx:xx:xx:xx:xx:xx (rnd) rssi=-62 ch=37 pdu=0 cnt=3 name="Device"
```

## SDR (`openmac-sdr`)

`sdr` commands run on ESP32-S3 only; legacy ESP32 prints `sdr: ESP32-S3 target only`. See [[sdr/overview|SDR overview]] and [[sdr/tx-lab-and-dac|TX lab and DAC engine]].

### RX, tuning, CTDO, and diagnostic probes

| Command | Arguments | Default | Effect |
| --- | --- | --- | --- |
| `sdr status` | none | none | Prints init state, CPU clock, reserved bank range, bank safety flags, heap/PSRAM bounds, RF settings, and [[term:CTDO]] status. |
| `sdr freq` | `<mhz>` | none | Tunes RFPLL (with `FastLockCache`) and prints divider and SDM details. |
| `sdr sdm` | `<hz>` | none | Programs 24-bit fractional SDM directly in hertz. |
| `sdr fofs` | `<khz>` | none | Applies manual frequency offset in kHz. |
| `sdr gain` | `auto` or `<0..82>` | `auto` (idx `40`) | Restores AGC or locks gain index clamped to `0..=82`. |
| `sdr bw` | `<mhz>\|0` | none | Sets baseband LPF bandwidth (`0` restores auto/wide). |
| `sdr cap` | `[n] [0\|1\|6]` | `n=1024`, rate `0` (`80M`) | Captures `n` (min `256`) raw samples (`0=80M`, `1=40M`, `6=16M`) and reports statistics. |
| `sdr spec` | `[n] [0\|1\|6]` | `n=1024`, rate `0` (`80M`) | Runs burst capture plus Q15 FFT noise floor, peak offset, imbalance, and ASCII sparkline. |
| `sdr lte` | `<mhz> [dur]` | `dur=0` (crate default bursts) | Captures 1.02 ms PSRAM bursts for passive PSS/SSS detection and CTDO updates. |
| `sdr ring` | `[ms]` | `20` (min `2`) | Runs empirical Bank 2 ring ownership probe. |
| `sdr ctdo` | `[apply]` | status only | Prints CTDO status, or writes `corr_ppb` across `85` hardware frequency-memory slots when `apply` is given. |
| `sdr vco` | none | none | Sweeps RFPLL lock across `1800..=2900 MHz` in `50 MHz` steps. |
| `sdr probe` | `regs\|lanes\|ctrl\|coex\|deep` | none | Runs hardware register, lane, clock, mux, and coexistence diagnostic probes. |

### `sdr tx` subcommands (`tx-lab` gated)

When `feature = "tx-lab"` is disabled, any `sdr tx ...` invocation prints `sdr tx: disabled (rebuild openmac-app with feature tx-lab)`. When compiled with `tx-lab`, `main_app.rs` exposes five `sdr tx` commands:

| Command | Arguments | Clamping / defaults | Effect |
| --- | --- | --- | --- |
| `sdr tx status` | none | none | Prints active TX state, permit flags, reserved bank count, and `TxStats` counters. |
| `sdr tx stop` | none | none | Sets `TX_ABORT` (`openmac_sdr_tx_abort()`) to stop active multi-bank playback. |
| `sdr tx permit` | `show` \| `revoke` \| `<e> <s> <a> <k> [p]` | `p = 0` (`false`) | Prints or sets `TxPermit` (`explicit`, `shielded`, `authorised`, `ack`, `allow_above_min_power`) via `0`/`1` integers. |
| `sdr tx cw` | `<mhz> <tone_hz> <amp> [step] [rate]` | `amp` `0..=511`, `step` `0..=17` (`0`), `rate` `0=80M\|1=40M` (`0`) | Validates `TxPermit` and transmits a CW tone waveform via `TxFrontendGuard` and `DAC_TRIG_REG`. |
| `sdr tx twotone` | `<mhz> <t1_hz> <t2_hz> <amp> [step] [rate]` | `amp` `0..=511`, `step` `0..=17` (`0`), `rate` `0=80M\|1=40M` (`0`) | Validates `TxPermit` and transmits a two-tone waveform across reserved TX banks. |

Sample `sdr tx` output shapes (compiled with `tx-lab` vs RX-only default):

```text title="sdr tx permit and status output shapes"
sdr tx: disabled (rebuild openmac-app with feature tx-lab)
sdr tx permit: explicit=1 shielded=1 authorised=1 ack=1 allow_power=0
sdr tx: feature=tx-lab chip=V0 banks=2/2 permit=[e=1 s=1 a=1 k=1 p=0]
sdr tx stats: attempted=1 ok=1 timeout=0 abort=0 deny_permit=0 deny_bank=0 deny_pll=0 samples=32760
```

```text title="SDR RX and CTDO output shapes"
sdr: inited=1 cpu=240MHz reserved=0x3fcc0000..0x3fce0000 (128 KiB) safe=[b0:1 b1:1 b2:1]
sdr: bounds data_end=0x... bss_end=0x... iram_end=0x... free_int=59975 largest_int=31744 free_psram=... largest_psram=...
sdr: freq=2160 MHz fofs=0 kHz gain=auto(40) bw=0 MHz tx_lab=disabled (rx-only)
sdr: ctdo=LOCKED corr_ppb=7875 unc_ppb=... pci=151 freq=2160 MHz obs=...
sdr lte: HIT 2160 MHz pci=151 dup=FDD sf=0 pss=89.45 sss=93.63 snr=12.7dB pwr=...dB cfo=79Hz xtal=...ppb gain=40 ctdo=LOCKED(7875ppb)
sdr ctdo apply: corr_ppb=7875 delta_ppb=... -> 85 HW freq-mem slots updated
```

### `sdr probe` subcommands (read/capture only)

Every `sdr probe` mode executes without enabling RF transmit:

| Subcommand | Registers / capture size | What it inspects |
| --- | --- | --- |
| `sdr probe regs` | `0x6003_3d50..0x6003_3dfc` | Prints non-zero dump/DAC control registers plus `DUMP_CTRL`, `DUMP_WRITE_INDEX`, `DAC_TRIG`, and `DUMP_CONFIG`. |
| `sdr probe lanes` | `256` samples (`80 MS/s`) | Captures a single short burst to verify IQ sample packing and lane polarity. |
| `sdr probe ctrl` | `512` samples across `clk_div`/`src`/`mode` | Sweeps dump controller clock dividers (`0..7`), sources (`0..15`), and modes (`0..7`). |
| `sdr probe coex` | `512` samples (`80 MS/s`) | Verifies dump engine capture behaviour alongside coexistence and PTI register state. |
| `sdr probe deep` | Up to `1,024` samples (`cpu=240 MHz`) | Runs deeper diagnostic clock, bus, and mux checks without RF transmit. |

## LTE (`openmac-lte`)

`lte status`, `bands`, `netif`, `sim`, `detach`, and `loopback` run across targets. Live RF commands (`scan`, `mib`, `sib`, and RF `attach <mhz>`) require ESP32-S3 (`openmac_target_esp32s3`). See [[lte/lte0-netif-and-cli|lte0 netif and CLI]] and [[lte/modem-engine|Modem engine]].

| Command | Arguments | Default | Effect |
| --- | --- | --- | --- |
| `lte status` | none | none | Prints session mode, frequency, band, PCI, PLMN, TAC, cell ID, SIM flag, `tx_lab` status, `lte0` status, and heap/PSRAM headroom. |
| `lte bands` | none | none | Lists `B40`, `B41`, `B7`, `B1`, and `B3` (`SUPPORTED_BANDS`) DL/UL ranges, S3 RFPLL support, duplexer flags, and retune delta (`B38` is accepted by `lte scan` only). |
| `lte netif` | `status` or `init` | `status` | Prints or idempotently creates the raw L3 IPv4 `lte0` (`OPENMAC_LTE`) handle. |
| `lte sim` | `status\|save\|load [kv]\|clear` | `status` | Manages RAM and NVS (`openmac_sim`/`profile`) [[term:SoftSIM]] profiles. `k` and `opc` always print `<redacted>`. |
| `lte scan` | `[b40\|b41\|b38\|b7\|b1\|b3\|all] [step_mhz]` | `all`, band default `5 MHz` (`1..=20`) | Sweeps reachable ESP32-S3 LTE downlink bands on Core 1 (`180 s` timeout) and reports PSS/SSS/PBCH hits. |
| `lte mib` | `<mhz> [ms]` | `25` ms (clamped `1..=40`) | Runs up to 3 dual-bank ping-pong captures and decodes [[term:PBCH]]/[[term:MIB]]. |
| `lte sib` | `<mhz> [ms]` | `30` ms (clamped `1..=40`) | Decodes MIB, then attempts [[term:SIB1]]/[[term:SIB2]] decode when `dl_bw_prb <= 50`. |
| `lte attach` | `<mhz\|loopback> [apn]` | APN from SoftSIM or `"internet"` | Starts local `lte0` loopback session (`loopback`), or performs live RF MIB/SIB1/SIB2 cell selection and (`tx-lab`-gated) PRACH TX. |
| `lte detach` | none | none | Stops any active LTE session task, detaches bearer, and resets `lte0` to `down` / `0.0.0.0`. |
| `lte loopback` | `[netif] [apn]` | one-shot `lte_loop` | Runs on-device [[term:Milenage]], `AUTS` resync, [[term:EEA2]]/[[term:EIA2]], UDP, and TCP loopback (`ts35.207-set1`), or starts live `lte0` loopback with `netif`. |

Supported `lte sim load <kv>` keys in `openmac-lte/src/sim/profile.rs` are `iccid`, `imsi`, `plmn`, `k` (or `ki`), `opc`, `amf`, `sqn`, and `apn` (max `192` bytes TLV). CLI argument buffers holding secrets are zeroised after parsing.

### SoftSIM KV profile keys and validation rules

| Key | Accepted format | Constraints / defaults | TLV tag |
| --- | --- | --- | --- |
| `iccid` | ASCII digits | `18..=22` digits (optional) | `0x01` |
| `imsi` | ASCII digits | `6..=15` digits (required) | `0x02` |
| `plmn` | `MCC-MNC` or `MCCMNC` | `5` or `6` digits (`2`- or `3`-digit MNC, required) | `0x03` |
| `k` / `ki` | `32` hex characters | `16`-byte USIM subscriber key `K` (required) | `0x04` |
| `opc` | `32` hex characters | `16`-byte operator variant key `OPc` (or `OP` tag `0x06`) | `0x05` |
| `amf` | `4` hex characters | `2`-byte AMF (defaults to `0x8000` if omitted) | `0x07` |
| `sqn` | `0x...` hex, `12`-digit hex, or decimal | `48`-bit sequence number (`0x` prefix required for `1..=11` hex digits; `<= 0x0000_ffff_ffff_ffff`) | `0x08` |
| `apn` | ASCII string | Up to `64` bytes (`MAX_APN_LEN`, defaults to `"internet"` on attach) | `0x09` |

`lte sim save` fails with `BufferTooSmall` if the encoded TLV exceeds `192` bytes (`SIM_TLV_MAX_BYTES`), and `lte sim clear` drops and zeroises the RAM profile while erasing `openmac_sim/profile` in NVS.

### `lte scan` and `lte attach` output shapes

```text title="LTE band scan and attach output shapes"
lte scan: sweeping 1 band(s)...

MHz  | Band | PCI | BW    | Ports | SFN  | PLMN / Carrier           | TAC    | CellID    | SNR
-----+------+-----+-------+-------+------+--------------------------+--------+-----------+--------
2350 | B40  |  42 | 20PRB |     2 |  512 | 505-01 (Telstra, AU)     | 0x1234 | 0x0000101 | 11.4dB
lte scan: done (1 hits across 21 frequencies in 4820 ms)
lte attach: cell 2350 MHz pci=42 plmn=505-01 (Telstra, AU) tac=0x1234 cell_id=0x0000101 band=B40 barred=0
lte attach: RX-only build (tx-lab disabled); selected cell 505-01 (Telstra, AU) pci=42, PRACH TX not compiled — rebuild with --features tx-lab or run 'lte loopback netif'
```

```text title="LTE output shapes"
lte: state=IDLE freq=0MHz band=B0 pci=0 plmn=- tac=0x0000 cell_id=0x0000000
lte: sim_loaded=0 sim_plmn=- tx_lab=disabled (rx-only) sdr_ring=enabled reserved=0x3fcc0000..0x3fce0000 (128 KiB)
lte netif: if=lte0 key=OPENMAC_LTE stack=raw_l3_ipv4 inited=1 state=down bearer=-1 mtu=0 ip=0.0.0.0 gw=0.0.0.0 dl=0 ul=0 dl_q=0 ul_q=0 dl_drop=0 ul_drop=0
lte mib: OK 2160 MHz pci=151 bw=100PRB sfn=512 (msb8=128 mod4=0) ports=4 phich=norm/1/6 snr=7.6dB sf0_off=1234 cfo=79Hz overruns=0 tries=1 dt=420 ms cli_hwm=...
lte sib: bw=100PRB exceeds ESP32-S3 16 MS/s dump engine (PDCCH spans full BW; SIB decode unavailable on native hardware)
lte loopback: PASS plmn=001-01 (Test (3GPP/srsRAN), 3GPP) emm=... dt=34 ms resync=1 udp=200 B tcp=... B detach=1 task_hwm=... cli_hwm=...
```

## Multi-protocol radio (`elrs`, `rc`, `ism`, `dect`, `ntn`, `dvbt`)

All six command groups run live capture tasks on Core 1 (`RADIO_TASK_STACK = 16,384` bytes, `30 s` CLI timeout) backed by Octal PSRAM buffers on ESP32-S3. Native tuning is limited to `2000..=2800 MHz` (`tx-lab` stays off in `radio_cli.rs`). See [[multi-protocol/overview|Multi-protocol radio overview]].

| Group | Command | Arguments | Default | Effect |
| --- | --- | --- | --- | --- |
| `elrs` | `elrs status` | none | none | Prints native 2.4 GHz vs host-IQ-only sub-GHz support. |
| `elrs` | `elrs bands` | none | none | Lists 2.4 GHz, 915, 868, and 433 MHz band profiles. |
| `elrs` | `elrs scan` | `<mhz> [ms]` | `20` ms (`1..=40`) | Runs LoRa SF6 (`812.5 kHz`) and FLRC (`1.3M`) scan on `2400..=2483 MHz`. Rejects sub-GHz bands. |
| `rc` | `rc status` | none | none | Prints band (`2400..=2483 MHz`), max rate, and supported protocols. |
| `rc` | `rc scan` | `<mhz> [ms]` | `20` ms (`1..=40`) | Scans DSMX, FASST, AFHDS-2A, and FrSky D16 on `2400..=2483 MHz` using WDT-safe yielding. |
| `ism` | `ism status` | none | none | Prints band, [[term:ESB]]/ANT+ modes, and `tx_lab` flag. |
| `ism` | `ism esb` | `<mhz> [1\|2] [ms]` | `1` Mbps, `20` ms (max `5` bursts) | Captures raw 16 MS/s GFSK bursts for ESB (no pipe address hardcoded). |
| `ism` | `ism ant` | `[ch] [ms]` | `57` (`2457 MHz`), `20` ms (max `5` bursts) | Captures ANT+ channel `2400 + ch` MHz (no network key hardcoded). |
| `dect` | `dect status` | none | none | Reports `s3=0` and host-IQ-only status (`1880..=1930 MHz`). |
| `dect` | `dect bands` | none | none | Lists EU/US/NR+ DECT band spacing and carrier counts. |
| `dect` | `dect scan` | none | none | Prints `UNSUPPORTED` because `1880..=1930 MHz` sits below the `2.0 GHz` RFPLL lower bound. |
| `ntn` | `ntn status` | none | none | Prints `5/6` divider range, `n256_dl=1`, and L-band host-IQ status. |
| `ntn` | `ntn bands` | none | none | Lists `n256`, `n255`, Iridium, and Inmarsat/BGAN DL/UL flags. |
| `ntn` | `ntn orbit` | `<leo600\|leo1200\|meo8000\|geo> <freq_mhz>` | none | Prints altitude, speed, period, Doppler at `0` and `10` deg, RTT range, `T430`, and `k_off`. |
| `ntn` | `ntn scan` | `<mhz> [ms]` | `20` ms (`1..=40`) | Runs passive `n256` S-band (`2170..=2200 MHz`) MSS burst scan. Rejects L-band. |
| `dvbt` | `dvbt status` | none | none | Reports `s3_rf=0`, `baseband_fits_16msps=1`, and `tx_enabled=0`. |
| `dvbt` | `dvbt bands` | none | none | Lists VHF Band III, UHF, UHF-AU, and 6/7/8 MHz sample rates (`6.857`, `8.000`, `9.143 MS/s`). |
| `dvbt` | `dvbt scan` | none | none | Prints `UNSUPPORTED native RF` (requires external downconverter or host I/Q). |

```text title="Multi-protocol radio output shapes"
rc scan: OK 2440 MHz proto=AFHDS-2A tx_id=0x12345678 rssi=-52.3dBFS snr=14.2dB cfo=1200Hz ch_cnt=16 dt=221 ms hwm=...
elrs scan: UNSUPPORTED 915 MHz (902..=928 MHz sub-GHz is host-IQ only; outside ESP32-S3 2.0..=2.8 GHz RFPLL)
ntn orbit leo600 @ 2185 MHz: alt=600km speed=7557m/s period=5801s doppler_0deg=+/-...Hz doppler_10deg=+/-...Hz rtt=...ms t430=...s k_off=...ms
dvbt bands:
  BW=8MHz fs=9.143 MS/s fits_16msps=1
```

:::see-also
- [[guides/modes|Operating modes and CLI]]
- [[guides/sdr-and-lte|SDR and LTE]]
- [[guides/multi-protocol-radio|Multi-protocol radio]]
- [[reference/registers-and-errors|Registers and error lookup]]
:::
