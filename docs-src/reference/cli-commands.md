---
title: CLI commands
summary: Complete serial, remote HTTP, and OTA command reference verified against rust/openmac-app/src/.
section: reference
order: 20
icon: terminal
audience: users
status: stable
---

Use these commands over the serial console (USB Serial/JTAG on ESP32-S3, UART0 on ESP32) or via `POST /cmd` on the HTTP OTA server. Lines accept up to 159 characters and at most 8 space-separated arguments (`openmac-app/src/main_app.rs`). Disable the parser by setting `CONFIG_OPENMAC_BENCH_CLI=n`.

## System and Wi-Fi

| Command | Arguments | Default | Effect |
| --- | --- | --- | --- |
| `help` | none | none | Prints the full command summary. |
| `status` | none | none | Prints mode, channel, secondary offset, STA link, AP client list, and netif IPv4 addresses. |
| `mac` | none | none | Prints STA/mesh and SoftAP MAC addresses. |
| `mode` | `<mesh [ch]\|sta\|ap\|apsta>` | `CONFIG_OPENMAC_MESH_CHANNEL` for `mesh` | Stops Wi-Fi, updates operating mode (and optional channel 1 to 13 for `mesh`), then restarts Wi-Fi. |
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
| `ping` | `<ip> [count]` | `count=5`, `interval=500 ms` | Runs ICMP echo session (64-byte payload, 2000 ms timeout) on STA or mesh netif. |
| `iperf` | `<-s\|-c <ip>> [-u] [-t <sec>]` or `stop` | TCP port `5001`, `10 s` client | Runs built-in TCP or UDP throughput server/client (`1460` B buffer). |
| `reboot` | none | none | Delays 100 ms and calls `esp_restart()`. |

Sample `status` and `scan` output shapes:

```text title="System and Wi-Fi output shapes"
mode=1 ch=1 sec=0
sta connected: ssid=openmac-sta bssid=xx:xx:xx:xx:xx:xx rssi=-48 auth=3 ht40=0
mesh netif: up=1 ip=192.168.10.100 gw=192.168.10.1
scan results (1):
  [0] ch= 1 rssi= -45 auth=3 ht40=0 ssid=openmac-sta (xx:xx:xx:xx:xx:xx)
```

## OTA

| Command | Arguments | Effect |
| --- | --- | --- |
| `ota status` | none | Prints active partition, app version, first 8 bytes of ELF SHA-256, `pending_verify`, and HTTP port. |
| `ota confirm` | none | Cancels automatic rollback for the running image. |

Sample output shape:

```text title="OTA status output"
ota status: partition=ota_0 version=1.0.0 sha256=0123456789abcdef pending_verify=0 port=8080
ota confirm: ESP_OK
```

### HTTP OTA server endpoints

When `CONFIG_OPENMAC_OTA_ENABLE=y`, the device serves HTTP/1.1 on `CONFIG_OPENMAC_OTA_PORT` (default `8080`). `POST` endpoints verify `X-OTA-Token` in constant time when `CONFIG_OPENMAC_OTA_TOKEN` is non-empty.

| Method and path | Headers / body | Response |
| --- | --- | --- |
| `GET /status` | none | JSON with `mac`, `node_id`, `partition`, `version`, `date`, `time`, `sha256`, `pending_verify`, `uptime_s`, `free_dma`, `csi_enabled`, `ota_port`, and `ble_*` counters. |
| `GET /ble/scan` | none | JSON list of discovered BLE advertisers. |
| `POST /ota` | `Content-Length`, optional `X-OTA-SHA256`, raw `.bin` body | Writes inactive OTA slot, checks SHA-256 if provided, and sets boot partition. |
| `POST /ota/confirm` | optional `X-OTA-Token` | Calls `openmac_ota_confirm_valid()`, returns `{"ok":true}`. |
| `POST /cmd` | optional `X-OTA-Token`, plain CLI line body | Runs `openmac_cli_exec_line()`. |
| `POST /reboot` | optional `X-OTA-Token` | Returns `{"ok":true}`, waits 250 ms, and restarts. |

## CSI (`openmac-csi`)

All `csi` subcommands run on ESP32-S3 and control inline [[term:CSI]] extraction plus [[term:AQCI]] v1.1 streaming.

| Command | Arguments | Default | Effect |
| --- | --- | --- | --- |
| `csi on` | `[ip] [port]` | serial-only if `ip` omitted, port `9100` | Starts CSI capture and optional AQCI v1.1 UDP streaming. |
| `csi off` | none | none | Stops CSI capture and streaming. |
| `csi status` | none | none | Prints packet counts, drops, filter, beacon interval, rate limits, sweep state, gain, and free DMA bytes. |
| `csi dump` | `[n]` | `5` | Arms serial `AQCI_HEX` dump for the next `n` frames. |
| `csi gain` | `lock <idx>` or `auto` | none | Locks ESP32-S3 RX [[term:AGC]] gain via `0x6001c02c` or restores automatic gain. |
| `csi sweep` | `ht20\|ht40\|off` | none | Steps RFPLL across 80 MHz (HT20 5-hop or HT40 3-hop) or stops sweeping. |
| `csi loop` | `on\|off` | none | Toggles the AQCI v1.1 `loop_ccw` flag (`0x02`). |
| `csi probe` | `[ht20\|ht40] [n]` | `ht20`, `4` | Transmits `n` sounding probes at MCS0. |
| `csi rate` | `<peer_ms> [global_ms]` | `global_ms = peer_ms / 2` | Sets per-peer and global minimum UDP intervals. |
| `csi filter` | `probe\|ht\|all` | none | Filters captured frames to probes, HT frames, or all frames. |
| `csi beacon` | `<ms>` | none | Sets autonomous HT20 sounding beacon interval in milliseconds. |

Sample `csi` output shapes:

```text title="CSI output shapes"
csi on: ESP_OK
csi gain: locked (idx=40, max=...)
csi status: enabled=1 rx=120 drops=0 rate_drops=4 udp_sent=116 filter=all beacon=0ms rate=40/15ms sweep=0 sweep_id=0 loop=CW gain=auto(40) free_dma=59975 B
```

## BLE (`openmac-ble`)

BLE commands control the pure-Rust RW-BLE 5.0 hardware controller on ESP32-S3.

| Command | Arguments | Default | Effect |
| --- | --- | --- | --- |
| `ble status` | none | none | Prints init state, RW-BLE version, BD address, adv/scan/conn flags, GATT counters, and IRQ stats. |
| `ble init` | none | none | Initialises the BLE controller and baseband. |
| `ble adv` | `on [name]` or `off` | crate default name | Starts or stops BLE advertising. |
| `ble scan` | `on\|off\|list` | none | Starts/stops passive scanning or prints discovered devices. |
| `ble gatt` | `on [name]` or `off` | crate default name | Starts or stops the connectable [[term:GATT]] server. |
| `ble notify` | `<text>` | none | Sends a GATT notification string. |

:::warning
Run `ble gatt off` before off-channel `sdr` or `lte` captures. BLE advertising retunes the shared [[term:RFPLL]] roughly every 50 ms.
:::

Sample `ble` output shapes:

```text title="BLE output shapes"
ble: inited=1 ver=0x... mac=xx:xx:xx:xx:xx:xx adv=1 scan=0 conn=0 conn_cnt=0 conn_evt=0 conn_rx=0 conn_tx=0 gatt_rx=0 gatt_tx=0 events=41 scan_pkts=0 scan_devs=0 tx_irq=41 rx_irq=0 end_irq=41 skip_irq=0 err_irq=0 err_stat=0x00000000 fsm_err=0x00000000
ble scan: 1 devices
  xx:xx:xx:xx:xx:xx (rnd) rssi=-62 ch=37 pdu=0 cnt=3 name="Device"
```

## SDR (`openmac-sdr`)

`sdr` commands run on ESP32-S3 only. Other targets print `sdr: ESP32-S3 target only`.

| Command | Arguments | Default | Effect |
| --- | --- | --- | --- |
| `sdr status` | none | none | Prints init state, CPU clock, reserved bank range, bank safety flags, heap/PSRAM bounds, RF settings, and [[term:CTDO]] status. |
| `sdr freq` | `<mhz>` | none | Tunes RFPLL (with `FastLockCache`) and prints divider and SDM details. |
| `sdr sdm` | `<hz>` | none | Programs 24-bit fractional SDM directly in hertz. |
| `sdr fofs` | `<khz>` | none | Applies manual frequency offset in kHz. |
| `sdr gain` | `auto` or `<0..82>` | `auto` (idx `40`) | Restores AGC or locks gain index clamped to `0..=82`. |
| `sdr bw` | `<mhz>\|0` | none | Sets baseband LPF bandwidth (`0` restores auto/wide). |
| `sdr cap` | `[n] [0\|1\|6]` | `n=1024`, rate `0` (`80M`) | Captures `n` (min `256`) raw samples (`0=80M`, `1=40M`, `6=16M`) and reports stats. |
| `sdr spec` | `[n] [0\|1\|6]` | `n=1024`, rate `0` (`80M`) | Runs burst capture plus Q15 FFT noise floor, peak offset, imbalance, and ASCII sparkline. |
| `sdr lte` | `<mhz> [bursts]` | `bursts=32` (clamped `4..128`) | Captures 1.02 ms PSRAM bursts for passive PSS/SSS detection and CTDO updates. |
| `sdr ring` | `[ms]` | `20` (min `2`) | Runs empirical Bank 2 ring ownership probe. |
| `sdr ctdo` | `[apply]` | status only | Prints CTDO status, or writes `corr_ppb` across 85 hardware frequency-memory slots when `apply` is given. |
| `sdr vco` | none | none | Sweeps RFPLL lock across `1800..=2900 MHz` in 50 MHz steps. |
| `sdr probe` | `regs\|lanes\|ctrl\|coex\|deep` | none | Runs read-only or capture-only hardware register, lane, clock, mux, and coex probes. |

Sample `sdr` output shapes:

```text title="SDR output shapes"
sdr: inited=1 cpu=240MHz reserved=0x3fcc0000..0x3fce0000 (128 KiB) safe=[b0:1 b1:1 b2:1]
sdr: bounds data_end=0x... bss_end=0x... iram_end=0x... free_int=59975 largest_int=31744 free_psram=... largest_psram=...
sdr: freq=2160 MHz fofs=0 kHz gain=auto(40) bw=0 MHz tx_enabled=0 (rx-only)
sdr: ctdo=LOCKED corr_ppb=7875 unc_ppb=... pci=151 freq=2160 MHz obs=...
sdr lte: HIT 2160 MHz pci=151 dup=FDD sf=0 pss=89.45 sss=93.63 snr=12.7dB pwr=...dB cfo=79Hz xtal=...ppb gain=40 ctdo=LOCKED(7875ppb)
sdr ctdo apply: corr_ppb=7875 delta_ppb=... -> 85 HW freq-mem slots updated
```

## LTE (`openmac-lte`)

`lte mib` and `lte sib` run on ESP32-S3 only; `status`, `bands`, `netif`, `sim`, and `loopback` run across targets.

| Command | Arguments | Default | Effect |
| --- | --- | --- | --- |
| `lte status` | none | none | Prints ring status, reserved region, SIM loaded flag, `lte0` state, `tx_enabled=0`, and heap/PSRAM stats. |
| `lte bands` | none | none | Lists B1, B3, B7, B40, and B41 DL/UL ranges, S3 RFPLL support, and duplexer flags. |
| `lte netif` | `status` or `init` | `status` | Prints or idempotently creates the raw L3 IPv4 `lte0` (`OPENMAC_LTE`) handle. |
| `lte sim` | `status\|save\|load [kv]\|clear` | `status` | Manages RAM and NVS (`openmac_sim`/`profile`) [[term:SoftSIM]] profiles. `k` and `opc` always print redacted. |
| `lte mib` | `<mhz> [ms]` | `25` ms (clamped `1..=40`) | Runs up to 3 dual-bank ping-pong captures and decodes [[term:PBCH]]/[[term:MIB]]. |
| `lte sib` | `<mhz> [ms]` | `30` ms (clamped `1..=40`) | Decodes MIB, then attempts [[term:SIB1]]/SIB2 decode when `dl_bw_prb <= 50`. |
| `lte loopback` | none | none | Runs on-device [[term:Milenage]], `AUTS` resync, [[term:EEA2]]/[[term:EIA2]], UDP, and TCP echo loopback (`ts35.207-set1` lab vector). |

Supported `lte sim load <kv>` keys in `openmac-lte/src/sim/profile.rs` are `iccid`, `imsi`, `plmn`, `k` (or `ki`), `opc`, `amf`, `sqn`, and `apn` (max 192 bytes). CLI argument buffers holding secrets are zeroised after parsing.

Sample `lte` output shapes:

```text title="LTE output shapes"
lte: sdr_ring=enabled reserved=0x3fcc0000..0x3fce0000 (128 KiB) sim_loaded=0 netif=down tx_enabled=0 (rx-only)
lte netif: if=lte0 key=OPENMAC_LTE stack=raw_l3_ipv4 inited=1 state=down bearer=-1 mtu=0 ip=0.0.0.0 gw=0.0.0.0 dl=0 ul=0 dl_q=0 ul_q=0 dl_drop=0 ul_drop=0
lte mib: OK 2160 MHz pci=151 bw=100PRB sfn=512 (msb8=128 mod4=0) ports=4 phich=norm/1/6 snr=7.6dB sf0_off=1234 cfo=79Hz overruns=0 tries=1 dt=420 ms cli_hwm=...
lte mib [1/3]: FAIL (PBCH/MIB err=not_found after 14 tries; pci=246 cfo_hz=-716 pwr_db=-37.4 corr_ppb=... overruns=0 dt=... ms cli_hwm=...)
lte sib: bw=100PRB exceeds ESP32-S3 16 MS/s dump engine (PDCCH spans full BW; SIB decode unavailable on native hardware)
lte loopback: PASS (ts35.207-set1 lab vector) dt=34 ms resync=1 udp=... B tcp=... B detach=1 task_hwm=... cli_hwm=...
```

When `num_ant_ports >= 4`, `lte sib` prints `lte sib: using 4-port SFBC-FSTD PCFICH/PDCCH/PDSCH decode` and calls the 4-port SFBC-FSTD path in `openmac-lte/src/phy/pdcch_pdsch.rs`.

## Multi-protocol radio (`elrs`, `rc`, `ism`, `dect`, `ntn`, `dvbt`)

All six command groups run live capture tasks on Core 1 backed by Octal PSRAM buffers on ESP32-S3. Native tuning is limited to `2000..=2800 MHz` (`tx-lab` stays off everywhere).

### ELRS (`elrs`)

| Command | Arguments | Default | Effect |
| --- | --- | --- | --- |
| `elrs status` | none | none | Prints native 2.4 GHz vs host-IQ-only sub-GHz support. |
| `elrs bands` | none | none | Lists 2.4 GHz, 915, 868, and 433 MHz band profiles. |
| `elrs scan` | `<mhz> [ms]` | `20` ms (clamped `1..=40`) | Runs LoRa SF6 (812.5 kHz) and FLRC (1.3M) scan on `2400..=2483 MHz`. Rejects sub-GHz bands. |

### RC (`rc`)

| Command | Arguments | Default | Effect |
| --- | --- | --- | --- |
| `rc status` | none | none | Prints band (`2400..=2483 MHz`), max rate, and supported protocols. |
| `rc scan` | `<mhz> [ms]` | `20` ms (clamped `1..=40`) | Scans for DSMX, FASST, AFHDS-2A, and FrSky D16 on `2400..=2483 MHz`. |

### ISM 2.4 GHz (`ism`)

| Command | Arguments | Default | Effect |
| --- | --- | --- | --- |
| `ism status` | none | none | Prints band, [[term:ESB]]/ANT+ modes, and `tx_lab` flag. |
| `ism esb` | `<mhz> [1\|2] [ms]` | `1` Mbps, `20` ms (max 5 bursts) | Captures raw 16 MS/s GFSK bursts for ESB (no pipe address hardcoded). |
| `ism ant` | `[ch] [ms]` | `ANT_PLUS_RF_CHANNEL` (`57`), `20` ms (max 5 bursts) | Captures ANT+ channel `2400 + ch` MHz (no network key hardcoded). |

### DECT (`dect`)

| Command | Arguments | Effect |
| --- | --- | --- |
| `dect status` | none | Reports `s3=0` and host-IQ-only status (`1880..=1930 MHz`). |
| `dect bands` | none | Lists EU/US/NR+ DECT band spacing and carrier counts. |
| `dect scan` | none | Prints `UNSUPPORTED` because `1880..=1930 MHz` sits below the 2.0 GHz RFPLL lower bound. |

### NTN (`ntn`)

| Command | Arguments | Default | Effect |
| --- | --- | --- | --- |
| `ntn status` | none | none | Prints 5/6 divider range, `n256_dl=1`, and L-band host-IQ status. |
| `ntn bands` | none | none | Lists `n256`, `n255`, Iridium, and Inmarsat/BGAN DL/UL flags. |
| `ntn orbit` | `<leo600\|leo1200\|meo8000\|geo> <freq_mhz>` | none | Prints altitude, speed, period, Doppler at 0 and 10 deg, RTT range, `t430`, and `k_off`. |
| `ntn scan` | `<mhz> [ms]` | `20` ms (clamped `1..=40`) | Runs passive `n256` S-band (`2170..=2200 MHz`) MSS burst scan. Rejects L-band. |

### DVB-T (`dvbt`)

| Command | Arguments | Effect |
| --- | --- | --- |
| `dvbt status` | none | Reports `s3_rf=0`, `baseband_fits_16msps=1`, and `tx_enabled=0`. |
| `dvbt bands` | none | Lists VHF Band III, UHF, UHF-AU, and 6/7/8 MHz sample rates (`6.857`, `8.000`, `9.143 MS/s`). |
| `dvbt scan` | none | Prints `UNSUPPORTED native RF` (requires external downconverter or host I/Q). |

Sample multi-protocol output shapes:

```text title="Multi-protocol radio output shapes"
rc scan: OK 2440 MHz proto=AFHDS-2A tx_id=0x12345678 rssi=-52.3dBFS snr=14.2dB cfo=1200Hz ch_cnt=16 dt=221 ms hwm=...
elrs scan: UNSUPPORTED 915 MHz (902..=928 MHz sub-GHz is host-IQ only; outside ESP32-S3 2.0..=2.8 GHz RFPLL)
ntn orbit leo600 2185: alt=600km speed=7557m/s period=5801s doppler_0deg=+/-...Hz doppler_10deg=+/-...Hz rtt=...ms t430=...s k_off=...ms
dvbt bands:
  BW=8MHz fs=9.143 MS/s fits_16msps=1
```

:::see-also
- [[guides/modes|Operating modes and CLI]]
- [[guides/sdr-and-lte|SDR and LTE]]
- [[guides/multi-protocol-radio|Multi-protocol radio]]
:::
