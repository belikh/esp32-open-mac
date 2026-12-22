---
title: SDR capture and LTE receiver
summary: Capture gapless 16 MS/s to 1.92 MS/s I/Q bursts into PSRAM, lock CTDO crystal timing, decode live LTE MIB, inspect lte0, and run real-crypto loopback tests.
section: guides
order: 35
icon: signal
audience: developers
status: stable
---

`openmac-sdr` runs gapless dual-bank ping-pong I/Q capture at `16 MS/s` (resampled to `1.92 MS/s`) into 8 MB Octal PSRAM on ESP32-S3. `openmac-lte` adds passive cell search, CTDO crystal disciplining, live `PBCH/MIB` decoding, SoftSIM management, and an on-device Milenage/EEA2/EIA2/UDP/TCP loopback test.

:::warning Transmit paths disabled by default
All SDR and cellular transmit helpers stay gated behind the `tx-lab` Cargo feature, which is off by default (`tx_lab=disabled (rx-only)` in `sdr status` and `lte status`). Do not transmit on licensed or shared cellular spectrum.
:::

## Dual-bank ping-pong capture

`openmac-sdr/src/runtime.rs` reserves dump-engine SRAM banks through the `.reserved_memory_address` linker section:

| Cargo feature | Reserved range | Size | Capture support |
| --- | --- | --- | --- |
| default (none) | `0x3fcd0000..0x3fce0000` | `64 KiB` | Single Bank 2 burst only. |
| `reserve-two-banks` | `0x3fcc0000..0x3fce0000` | `128 KiB` | Dual-bank ping-pong (`Bank 2` and `Bank 1`). |
| `reserve-all-banks` | `0x3fcb0000..0x3fce0000` | `192 KiB` | All three banks (needed for 3-bank span capture). |

When 8 MB Octal PSRAM is present, `MacRuntime` moves off `.dram0.bss` into PSRAM (falling back to internal DRAM if absent). On the bench ESP32-S3R8 build, that leaves `59975` bytes of internal DRAM free (`31744` bytes largest block) and all three banks clear (`safe=[b0:1 b1:1 b2:1]`).

`openmac_sdr_pingpong_capture_1p92m` alternates Bank 2 (`0x3fcd0000`) and Bank 1 (`0x3fcc0000`) at `16 MS/s` for `1..=40 ms` (`PINGPONG_MAX_MS = 40`). An online `÷8` `Boxcar8Decimator` drains `2.0 MS/s` samples into PSRAM, then integer `24:25` Catmull-Rom interpolation outputs `1.92 MS/s` `[i, q]` pairs (signed 10-bit range `-512..=511`).

`DUMP_CONFIG_IQ` produces spectrally inverted baseband (`I - jQ`). The ping-pong capture path negates `q` once, so downstream demodulators pass `invert_q = false`.

Ping-pong return codes map to these errors: `-1` (`invalid_arg`), `-2` (`unavailable_single_bank`), `-3` (`psram_oom`), `-4` (`timeout`), and `-5` (`seam_overrun`).

## Check SDR status and tune

Run `sdr` commands on ESP32-S3 only (legacy ESP32 prints `sdr: ESP32-S3 target only`). Always stop BLE first so 50 ms advertising events do not retune the RFPLL.

```text title="Inspect SDR state and probe Bank 2 ownership"
ble gatt off
sdr status
sdr ring 20
```

`sdr status` prints four lines:

- `sdr: inited=... cpu=...MHz reserved=0x... safe=[b0:.. b1:.. b2:..]`
- `sdr: bounds data_end=... bss_end=... iram_end=... free_int=... largest_int=... free_psram=... largest_psram=...`
- `sdr: freq=... MHz fofs=... kHz gain=... bw=... MHz tx_lab=disabled (rx-only)` (prints `tx_lab=enabled permit=...` when built with `tx-lab`)
- `sdr: ctdo=... corr_ppb=... unc_ppb=... pci=... freq=... MHz obs=...`

| Command | Arguments | Effect |
| --- | --- | --- |
| `sdr status` | none | Print bank safety, SRAM/PSRAM headroom, LO settings, and CTDO lock state. |
| `sdr freq` | `<mhz>` | Tune the RFPLL using `FastLockCache`. |
| `sdr sdm` | `<hz>` | Set raw RFPLL SDM frequency in Hz. |
| `sdr fofs` | `<khz>` | Apply a fine frequency offset in kHz. |
| `sdr gain` | `auto\|<idx>` | Enable auto gain or lock manual gain (clamped to `0..=82`). |
| `sdr bw` | `<mhz>\|0` | Set baseband low-pass filter bandwidth (`0` resets). |
| `sdr cap` | `[n] [rate]` | Capture a raw burst (default `1024`, minimum `256`) and report statistics. |
| `sdr spec` | `[n] [rate]` | Capture a raw burst and report FFT spectrum peaks. |
| `sdr lte` | `<mhz> [dur]` | Run a passive PSS/SSS scan into PSRAM and feed observations to CTDO. |
| `sdr ring` | `[ms]` | Probe Bank 2 ring ownership (default `20 ms`, minimum `2 ms`). |
| `sdr ctdo` | `[apply]` | Print CTDO status, or apply `corr_ppb` to all `85` hardware frequency-memory slots. |
| `sdr vco` | none | Sweep VCO calibration states. |
| `sdr probe` | `regs\|lanes\|ctrl\|coex\|deep` | Dump diagnostic register and bus probes. |

## Lock CTDO without GPS or a sync wire

`openmac-sdr/src/ctdo.rs` implements a Carrier-Tower-Disciplined Oscillator (CTDO). It uses commercial LTE cells as stratum-1 frequency references with zero GPS, zero sync wire, and zero RF transmission.

1. Run a passive cell scan on a reachable LTE downlink frequency (for example `2160 MHz` Band 1).

   ```text title="Scan LTE downlink for CTDO observations"
   sdr lte 2160
   ```

2. Check `sdr status` for the CTDO state (`Unlocked`, `Acquiring`, `Locked`, or `Holdover`), `corr_ppb`, and `unc_ppb`. Corrections clamp to `±100000 ppb` (`±100 ppm`).

3. Apply the converged correction to the `85` hardware Wi-Fi/BLE frequency-memory slots (`PHY_FREQ_MEM_ENTRIES = 85`).

   ```text title="Apply CTDO crystal correction"
   sdr ctdo apply
   ```

   It prints `sdr ctdo apply: corr_ppb=<n> delta_ppb=<d> -> 85 HW freq-mem slots updated`.

## Decode live LTE MIB and SIB limits

`lte mib` and `lte sib` run on transient Core 1 tasks backed by Octal PSRAM. Both accept an optional duration in milliseconds (default `25 ms` for `mib`, `30 ms` for `sib`, capped at `40 ms`). `lte mib` retries up to `3` captures per invocation.

1. Stop BLE and run a live `PBCH/MIB` decode on a Band 1 carrier.

   ```text title="Decode live LTE MIB and inspect SIB limit"
   ble gatt off
   lte mib 2160 30
   lte sib 2160 30
   ```

2. Inspect the supported E-UTRA bands and return the radio to Wi-Fi and BLE when finished.

   ```text title="List bands and restore BLE"
   lte bands
   sdr freq 2412
   ble gatt on OpenMAC-BLE
   ```

On the Brisbane bench (ESP32-S3R8 rev v0.2, zero modem, zero blobs), `lte mib 2160 30` decodes live 4-port Band 1 FDD `PCI 151` on attempt 1 (`bw=100PRB`, `ports=4`, `phich=norm/1/6`, `snr=7.6dB`, `overruns=0`).

Three real hardware and implementation limits apply on native ESP32-S3:

- `PCI 151` and `PCI 246` are 20 MHz (`100 PRB`) cells. Their `PDCCH` spans beyond the `16 MS/s` dump engine, so `lte sib` refuses `dl_bw_prb > 50` and prints `lte sib: bw=100PRB exceeds ESP32-S3 16 MS/s dump engine (PDCCH spans full BW; SIB decode unavailable on native hardware)`.
- Weaker `2120 MHz PCI 246` (`-37.4 dBFS`) reports positive SNR after timing-slope derotation but misses `PBCH` at the bench antenna position.
- `openmac-lte` implements 1-port, 2-port SFBC, and 4-port SFBC-FSTD `PCFICH`/`PDCCH`/`PDSCH` decoding (`rust/openmac-lte/src/phy/pdcch_pdsch.rs`). On `<= 50 PRB` 4-port cells, `lte sib` prints `lte sib: using 4-port SFBC-FSTD PCFICH/PDCCH/PDSCH decode`. `6 PRB` cells scan up to `12` subframes at `1.92 MS/s`. Cells of `15`, `25`, and `50 PRB` attempt one unaligned `1.02 ms` raw Bank 2 burst.

## Supported LTE bands

The validated ESP32-S3 RFPLL window spans `2000..=2800 MHz` (`openmac-lte/src/ul/bands.rs`).

| Band | Duplex | DL (MHz) | UL (MHz) | S3 DL | S3 UL | Duplexer | Retune delta |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `B40` | TDD | `2300..2400` | `2300..2400` | Yes | Yes | No | `0 MHz` |
| `B41` | TDD | `2496..2690` | `2496..2690` | Yes | Yes | No | `0 MHz` |
| `B7` | FDD | `2620..2690` | `2500..2570` | Yes | Yes | Yes | `120 MHz` |
| `B1` | FDD | `2110..2170` | `1920..1980` | Yes | No | Yes | `190 MHz` |
| `B3` | FDD | `1805..1880` | `1710..1785` | No | No | Yes | `95 MHz` |

`openmac-sdr/src/lte_tables.rs` also tracks a partial Band 3 downlink subset (`1842..=1880 MHz`) reachable through the `5/6` LO divider, though `openmac-lte/src/ul/bands.rs` marks Band 3 outside the validated `2000..=2800 MHz` window.

## SoftSIM profiles and lte0 netif

Manage downloadable SoftSIM profiles (no credentials are hardcoded in the repository):

| Command | Effect |
| --- | --- |
| `lte sim status` | Print `loaded`, `nvs_saved`, IMSI, PLMN, AMF, SQN, APN, and ICCID (`k` and `opc` print as `<redacted>`). |
| `lte sim load <kv>` | Parse KV profile text (max `192 B`) into RAM and zeroise the raw CLI argument buffer immediately. |
| `lte sim load` | Load the saved TLV profile from NVS namespace `openmac_sim`, key `profile`. |
| `lte sim save` | Persist the active RAM profile to NVS namespace `openmac_sim`, key `profile`. |
| `lte sim clear` | Zeroise the RAM profile and erase the NVS key. |

Inspect or initialise the `lte0` interface (`if_key = OPENMAC_LTE`) with `lte netif status` and `lte netif init`.

1. Load a SoftSIM profile from KV text (`imsi`, `plmn`, `k`, `opc`, `sqn`, `amf`, `apn`) into RAM, inspect redacted status, and save to NVS (`openmac_sim`/`profile`):

   ```text title="Provision and persist a SoftSIM profile"
   lte sim load imsi=001010123456789,plmn=001-01,k=465b5ce8b199b49faa5f0a2ee238a6bc,opc=cd63cb71954a9f4e48a5994e37a02baf,apn=internet
   lte sim status
   lte sim save
   ```

2. Verify `k` and `opc` print as `<redacted>` in `lte sim status`, and erase both RAM and NVS storage with `lte sim clear` when finished.

`CONFIG_LWIP_PPP_SUPPORT` is unset in `sdkconfig`, so `ESP_NETIF_NETSTACK_DEFAULT_PPP` returns `ESP_ERR_NOT_SUPPORTED`. Instead, `rust/openmac-app/src/lte_netif.rs` registers a custom raw L3 IPv4 lwIP netstack (`stack=raw_l3_ipv4`, no PPP, no Ethernet or ARP framing). It allocates two `4 × 1500 B` FIFO rings (`6,000 B` each, `12,000 B` total) in PSRAM and validates IPv4 version, header length, `total_len`, and MTU (`20..=1500`).

`lte0` never starts DHCP or invents an address. It stays `down` and `0.0.0.0` until a real EPS bearer attaches, and rejects detached packets with `InvalidState`.

## On-device loopback self-test

Run the real-crypto protocol stack test without emitting RF:

```text title="Run on-device LTE loopback"
lte loopback
```

`lte loopback` launches a `12288`-byte task (`lte_loop`) using the `ts35.207-set1` lab vector. It verifies Milenage authentication, `AUTS` resynchronisation, `EEA2` ciphering, `EIA2` integrity, `200 B` UDP transfer, TCP transfer, and bearer detach. On the bench ESP32-S3 it finishes in `34 ms` with `tx_lab=disabled (rx-only)`.

## Band sweep, `lte0` loopback session, and `lte attach`

Use `lte scan` to sweep reachable ESP32-S3 LTE downlink bands, `lte loopback netif` to test live `lte0` ICMP echo reflection without RF, and `lte attach` (with `lte detach`) for cell-selection flows:

```text title="Sweep LTE bands and exercise local lte0 netif"
ble gatt off
lte scan all 5
lte loopback netif internet
lte status
lte detach
```

1. `lte scan [b40|b41|b38|b7|b1|b3|all] [step_mhz]` sweeps selected bands (default `all`, `5 MHz` step, clamped `1..=20`) on Core 1 (`180 s` timeout) and prints any PSS/SSS/PBCH hits.
2. `lte loopback netif [apn]` binds `FakeEnodeB` and `LteUe` onto `lte0`, brings `lte0` up, and reflects valid IPv4 ICMP Echo Requests via `reflect_icmp_echo()`.
3. `lte attach <mhz> [apn]` requires an active SoftSIM (`lte sim load ...`). On RX-only builds, it selects the cell and reports that PRACH TX is uncompiled. On `tx-lab` builds with an active `TxPermit`, it transmits PRACH Format `4` (1-bank) or Format `0` (3-bank) and monitors the RAR window without fabricating a bearer if no eNodeB responds.

## Shielded-lab `sdr tx` workflow (`tx-lab` builds only)

When firmware is built without `tx-lab`, `sdr tx status` prints `sdr tx: disabled (rebuild openmac-app with feature tx-lab)`. In a shielded lab build with a dummy load or attenuator, inspect `TxPermit`, authorise flags explicitly, run bounded CW or two-tone tests, and revoke the permit immediately afterward:

```text title="Authorise and revoke TxPermit in a shielded lab build"
sdr tx status
sdr tx permit show
sdr tx permit 1 1 1 1 0
sdr tx cw 2440 250000 300 0 0
sdr tx stop
sdr tx permit revoke
```

Passing `0` as the fifth `permit` flag keeps output power clamped to `TX_DEFAULT_POWER_STEP` (`0`). See [[sdr/tx-lab-and-dac|TX lab and DAC engine]] and [[develop/tx-lab-and-ci|TX lab gating and CI]] before enabling `tx-lab`.

:::see-also
- [[guides/ble|BLE controller and GATT server]]
- [[guides/multi-protocol-radio|Multi-protocol radio scanning]]
- [[sdr/overview|SDR overview]]
- [[sdr/tx-lab-and-dac|TX lab and DAC engine]]
- [[lte/modem-engine|LTE modem engine]]
- [[lte/lte0-netif-and-cli|lte0 netif and CLI]]
- [[concepts/lte-and-sdr-design|LTE and SDR design]]
- [[reference/cli-commands|CLI commands]]
- [[develop/troubleshooting|Troubleshooting]]
:::
