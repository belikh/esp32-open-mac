---
title: Multi-protocol radio scanning
summary: Run receive-only CLI scans for ELRS, proprietary RC, Nordic ESB, ANT+, DECT, NTN, and DVB-T, with ESP32-S3 RFPLL and host-IQ limits.
section: guides
order: 40
icon: sliders
audience: developers
status: stable
---

Six zero-dependency `no_std` crates add receive-only CLI commands (`elrs`, `rc`, `ism`, `dect`, `ntn`, and `dvbt`) in `rust/openmac-app/src/radio_cli.rs`. Transmit helpers stay gated behind `tx-lab`, which is off by default.

## Native RFPLL and host-IQ limits

The ESP32-S3 RFPLL validates across `2000..=2800 MHz` (its `5/6` divider covers `2000..=2200 MHz`) with a `16 MS/s` baseband dump engine. Protocols outside that range keep their full DSP and framing in host-tested crates, and their CLI `scan` commands reject unsupported tuning.

| CLI | Crate | RF bands | ESP32-S3 native RF |
| --- | --- | --- | --- |
| `elrs` | `openmac-elrs` | `2400..=2483`, `902..=928`, `863..=870`, `433.05..=434.79 MHz` | `2.4 GHz` only; sub-GHz is host-IQ only. |
| `rc` | `openmac-rc` | `2400..=2483 MHz` | Supported (`<= 16 MS/s`). |
| `ism` | `openmac-ism24` | `2400..=2483 MHz` | Supported (ESB 1/2 Mbit/s, ANT+ 1 Mbit/s). |
| `dect` | `openmac-dect` | `1880..=1900`, `1920..=1930 MHz` | Host-IQ only (below `2000 MHz`). |
| `ntn` | `openmac-ntn` | `n256` S-band, `n255`/Iridium/Inmarsat L-band | `n256` DL (`2170..=2200 MHz`) only; UL and L-band are host-IQ only. |
| `dvbt` | `openmac-dvbt` | VHF `174..=230`, UHF `470..=862`, AU UHF `520..=820 MHz` | No native RF; `6.857/8.000/9.143 MS/s` baseband fits `16 MS/s` via external downconverter. |

All live scans run on a transient Core 1 task (`RADIO_TASK_STACK = 16384` bytes, `30 s` CLI wait timeout) with Octal PSRAM buffers. On non-ESP32-S3 builds, scans print `radio scan: ESP32-S3 target only`.

`openmac_sdr_pingpong_capture_1p92m` already negates `Q`, so `radio_cli.rs` copies ping-pong samples verbatim with `invert_q = false`. Raw Bank 2 `burst_capture_raw` leaves `I - jQ`, so `capture_raw_16m_iq` applies `q.saturating_neg()` before passing `invert_q = false` to demodulators.

## Prepare the radio

1. Stop BLE scheduling before scanning so 50 ms advertising events do not retune the RFPLL.

   ```text title="Stop BLE before scanning"
   ble gatt off
   ```

2. Run one of the protocol scan workflows below.

3. Restore your Wi-Fi channel and BLE peripheral when finished.

   ```text title="Restore 2.4 GHz channel and BLE"
   sdr freq 2412
   ble gatt on OpenMAC-BLE
   ```

## ExpressLRS (`elrs`)

Inspect supported bands and scan a `2.4 GHz` channel (duration defaults to `20 ms`, clamped to `1..=40 ms`):

```text title="Check ELRS bands and scan 2.4 GHz"
elrs status
elrs bands
elrs scan 2440 20
```

At `2400..=2483 MHz`, `elrs scan` runs two checks:

- Ping-pong `1.92 MS/s` capture resampled linearly to `1.625 MS/s` for LoRa CSS (`BW = 812.5 kHz`, `SF6`, `CR 4/7`).
- One raw `16 MS/s` Bank 2 burst resampled to `5.2 MS/s` for `1.3 Mbit/s` FLRC (`CR 1/2`).

The crate also supports LoRa `BW = 250 / 500 / 812.5 kHz` (`SF5..=SF8` on `2.4 GHz`, `SF5..=SF12` on sub-GHz) and FLRC `650 kbit/s`. Sub-GHz inputs (`433..=435`, `863..=870`, `902..=928 MHz`) print `elrs scan: UNSUPPORTED <mhz> MHz (... sub-GHz is host-IQ only; outside ESP32-S3 2.0..=2.8 GHz RFPLL)`.

## Proprietary 2.4 GHz RC (`rc`)

Scan across Flysky AFHDS-2A, FrSky ACCST D16 (`Rate300k`), Futaba FASST (`SevenCh`), and unbound DSMX (default `20 ms`, clamped `1..=40 ms`):

```text title="Scan 2.4 GHz RC protocols"
rc status
rc scan 2440 20
```

`rc scan` selects the highest-energy `2.0 ms` slice (`3840` samples at `1.92 MS/s`) and yields between protocol checks so `IDLE1` feeds the task watchdog. If no frame decodes, it captures one raw `16 MS/s` Bank 2 burst, boxcar-decimates by 4 to `4 MS/s`, and rescans. On the bench ESP32-S3, `rc scan 2440 20` completes in `221 ms`.

## Nordic ESB and ANT+ (`ism`)

Run raw GFSK scans for Nordic ESB (`1` or `2 Mbit/s`, default `1`) or ANT+ (default RF channel `57`, `2457 MHz`):

```text title="Scan Nordic ESB and ANT+"
ism status
ism esb 2440 1 3
ism ant 57 3
```

The CLI clamps `ms` to `1..=40`, and both `run_ism_esb` and `run_ism_ant` cap the burst count at `1..=5` raw `16 MS/s` Bank 2 bursts.

- `ism esb` runs raw GFSK demodulation (`200 kHz` deviation at `1 Mbit/s`, `320 kHz` at `2 Mbit/s`) with no pipe address configured. It reports RMS/peak dBFS, CFO, deviation, SNR, and bit count.
- `ism ant` runs `1 Mbit/s` GFSK decoding via `AntRx` with no hardcoded ANT+ network key. Without a matching key it reports `key_mismatch`, `crc_mismatch`, `csum_mismatch`, or `no_sync`.

Channels above `83` (`2483 MHz`) are rejected with `ism ant: UNSUPPORTED ch=...`.

## DECT (`dect`)

List regional band metadata and confirm the hardware refusal:

```text title="Inspect DECT band metadata"
dect status
dect bands
dect scan
```

All three entries in `openmac-dect/src/band.rs` use `1728 kHz` carrier spacing and set `esp32s3_supported = false`:

- EU DECT: `1880..=1900 MHz`, `10` carriers descending from `1897.344 MHz`.
- US DECT 6.0: `1920..=1930 MHz`, `5` carriers ascending from `1921.536 MHz`.
- DECT-2020 NR+: `1880..=1900 MHz`, `10` carriers (metadata only).

`dect scan` always prints `UNSUPPORTED (1880..=1930 MHz is outside ESP32-S3 native 2000..=2800 MHz RFPLL; host IQ only)`. The crate implements `1.152 Mbit/s` GFSK, 24-slot `10 ms` TDMA (`P32`), `R-CRC-16`, and `X-CRC-4` verified on host I/Q.

## MSS and 3GPP Rel-17 NTN (`ntn`)

Check bands, calculate orbital Doppler and RTT, or scan `n256` S-band downlink (`2170..=2200 MHz`, default `20 ms`, clamped `1..=40 ms`):

```text title="Calculate LEO Doppler and scan n256 downlink"
ntn status
ntn bands
ntn orbit leo600 2180
ntn scan 2180 20
```

`ntn orbit` accepts `leo600`, `leo1200`, `meo8000`, or `geo` with any carrier frequency in MHz. It prints altitude, orbital speed, period, upper-bound Doppler at `0` and `10` degrees elevation, service RTT range, `T430` validity, and typical `cellSpecificKoffset`.

Only `n256` S-band downlink (`2170..=2200 MHz`) fits the ESP32-S3 `5/6` RFPLL divider (`2000..=2200 MHz`). `ntn scan` captures `1.92 MS/s`, boxcar-decimates to `200 kS/s`, and runs `demodulate_ira_burst` (`Short16` preamble, `±40 kHz` Doppler search, `BCH(31,21)`). `n256` uplink (`1980..=2010 MHz`), `n255` L-band, Inmarsat/BGAN L-band (`DL 1525..=1559`, `UL 1626.5..=1660.5 MHz`), and Iridium (`1616..=1626.5 MHz`) are rejected as host-IQ only.

## COFDM and DVB-T (`dvbt`)

Inspect terrestrial band limits and baseband sample rates:

```text title="Inspect DVB-T bands and baseband rates"
dvbt status
dvbt bands
dvbt scan
```

VHF Band III (`174..=230 MHz`), UHF (`470..=862 MHz`), and Australian UHF (`520..=820 MHz`) sit outside the native `2000..=2800 MHz` RFPLL, so `dvbt scan` always prints `UNSUPPORTED native RF`. Baseband rates (`6.857 MS/s` for `6 MHz`, `8.000 MS/s` for `7 MHz`, `9.143 MS/s` for `8 MHz`) fit inside the `16 MS/s` dump engine behind an external VHF/UHF downconverter.

`openmac-dvbt` implements ETSI EN 300 744 `2K`/`8K` COFDM, TPS `BCH(67,53)`, punctured Viterbi (`1/2, 2/3, 3/4, 5/6, 7/8`), Forney (`I=12, M=17`), `RS(204,188)`, and MPEG-TS sync verified on host I/Q.

## Host-I/Q testing for out-of-band and TX DSP

Protocols outside the ESP32-S3 RFPLL window (`elrs` sub-GHz, `dect`, `ntn` L-band, and `dvbt` VHF/UHF) and all `tx-lab` modulators are tested on Linux hosts with synthetic or recorded I/Q slices:

```sh title="Run host-I/Q and tx-lab loopback tests per crate"
cargo test -p openmac-elrs --features tx-lab
cargo test -p openmac-rc --features tx-lab
cargo test -p openmac-ism24 --features tx-lab
cargo test -p openmac-dect --features tx-lab
cargo test -p openmac-ntn --features tx-lab
cargo test -p openmac-dvbt --features tx-lab
```

Enabling `tx-lab` in host tests exercises DAC10 scaling (`LoraModulator::modulate_scaled`, `FlrcModulator::modulate_scaled`, `openmac_ism24::gfsk::modulate_bits_scaled`, `openmac_dect::gfsk::modulate_bits_scaled`, `modulate_ira_burst`, `scale_to_iq16_dac10`), `invert_q` pre-compensation, and roundtrip CRC/FEC verification without touching hardware registers.

## Common errors

- `another radio scan is running`: one scan job holds `S_RADIO_RUNNING`. Wait for the previous scan to print its summary or hit the `30 s` timeout.
- `psram oom`: Octal PSRAM could not allocate the capture buffer. Reduce `ms` (for example `10` or `20`) or confirm PSRAM is enabled.
- `unavailable_single_bank`: the build lacks `reserve-two-banks` or static SRAM overlaps Banks 1 and 2. Rebuild with `reserve-two-banks`.
- `seam_overrun`: ping-pong Bank 1/Bank 2 drainage fell behind `16 MS/s`. Retry with BLE stopped (`ble gatt off`).
- `UNSUPPORTED ...`: the requested frequency sits outside the ESP32-S3 native RFPLL window (`2000..=2800 MHz`, or `2000..=2200 MHz` for `ntn`). Feed captured host I/Q to the crate tests instead.

:::see-also
- [[multi-protocol/overview|Multi-protocol radio overview]]
- [[multi-protocol/elrs|ELRS]]
- [[multi-protocol/rc-protocols|RC protocols]]
- [[multi-protocol/ism24-esb-and-ant|ISM 2.4 GHz ESB and ANT+]]
- [[multi-protocol/dect|DECT]]
- [[multi-protocol/ntn-satellite|NTN and MSS satellite]]
- [[multi-protocol/dvbt-cofdm|DVB-T COFDM]]
- [[guides/sdr-and-lte|SDR capture and LTE receiver]]
- [[reference/cli-commands|CLI commands]]
- [[develop/tx-lab-and-ci|TX lab gating and CI]]
:::
