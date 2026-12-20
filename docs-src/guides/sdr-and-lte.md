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
All SDR and cellular transmit helpers stay gated behind the `tx-lab` Cargo feature, which is off by default (`tx_enabled=0`). Do not transmit on licensed or shared cellular spectrum.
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
- `sdr: freq=... MHz fofs=... kHz gain=... bw=... MHz tx_enabled=0 (rx-only)`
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

`CONFIG_LWIP_PPP_SUPPORT` is unset in `sdkconfig`, so `ESP_NETIF_NETSTACK_DEFAULT_PPP` returns `ESP_ERR_NOT_SUPPORTED`. Instead, `rust/openmac-app/src/lte_netif.rs` registers a custom raw L3 IPv4 lwIP netstack (`stack=raw_l3_ipv4`, no PPP, no Ethernet or ARP framing). It allocates two `4 × 1500 B` FIFO rings (`6,000 B` each, `12,000 B` total) in PSRAM and validates IPv4 version, header length, `total_len`, and MTU (`20..=1500`).

`lte0` never starts DHCP or invents an address. It stays `down` and `0.0.0.0` until a real EPS bearer attaches, and rejects detached packets with `InvalidState`.

## On-device loopback self-test

Run the real-crypto protocol stack test without emitting RF:

```text title="Run on-device LTE loopback"
lte loopback
```

`lte loopback` launches a `12288`-byte task (`lte_loop`) using the `ts35.207-set1` lab vector. It verifies Milenage authentication, `AUTS` resynchronisation, `EEA2` ciphering, `EIA2` integrity, `200 B` UDP transfer, TCP transfer, and bearer detach. On the bench ESP32-S3 it finishes in `34 ms` with `tx_enabled=0`.

:::see-also
- [[guides/ble|BLE controller and GATT server]]
- [[guides/multi-protocol-radio|Multi-protocol radio scanning]]
- [[concepts/lte-and-sdr-design|LTE and SDR design]]
- [[reference/cli-commands|CLI commands]]
- [[develop/troubleshooting|Troubleshooting]]
:::
