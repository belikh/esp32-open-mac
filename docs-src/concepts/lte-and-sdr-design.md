---
title: LTE and SDR design
summary: Signal pipeline, spectral inversion fix, CTDO crystal tracking, LTE PHY tables, raw L3 lte0 netstack, and tx-lab safety gates.
section: concepts
order: 30
icon: signal
audience: developers
status: stable
---

`openmac-sdr` captures gapless 16 MS/s baseband into ESP32-S3 SRAM banks and resamples it to 1.92 MS/s inside Octal [[term:PSRAM]]. `openmac-lte` decodes 1-, 2-, and 4-port LTE channels from that stream while keeping all transmit paths off by default behind `tx-lab`.

## Dual-bank ping-pong capture pipeline

The ESP32-S3 dump engine (`DUMP_CTRL_REG` at `0x60033d5c`) writes 32-bit packed 10-bit I/Q words into one 64 KiB SRAM bank at a time. `openmac-sdr` alternates Bank 2 (`0x3fcd0000`) and Bank 1 (`0x3fcc0000`) in circular 16,384-word mode at 16 MS/s.

Each bank visit targets `PINGPONG_THRESHOLD = 12,288` words (`768 us` at 16 MS/s, divisible by 8). Once `DUMP_WRITE_INDEX_REG` (`0x60033d60`) reaches that count, the CPU flips `SRAM_USAGE_3_REG` (`0x600c101c`) to hand the alternate bank to hardware before draining the finished bank.

::diagram sdr-pingpong-pipeline Dual-bank ping-pong capture pipeline from 16 MS/s baseband through IRAM SWAR Boxcar8 decimation and Catmull-Rom 24:25 resampling to 1.92 MS/s

`PingPongTracker` enforces disjoint start and end guard windows painted with `RING_SENTINEL` (`0xa5c33c5a`) modulo `16,384`. Compile-time assertions prove those windows never overlap, even under two consecutive late flips up to `PINGPONG_LATE_LIMIT = 960` words (`60 us`). Visit 0 allows `PINGPONG_START_BACKSCAN = 1,024` words (`64 us`) to locate its start after ISR delay. Exhausting that scan returns `PingPongStatus::StartMismatch`. Maximum contiguous capture length is `PINGPONG_MAX_MS = 40` ms.

To finish draining within `768 us`, `Boxcar8Decimator::push_raw_slice` lives in `.iram1.openmac` and uses branchless [[term:SWAR]] integer arithmetic. It XORs each 32-bit word with `IQ10_BIAS` (`0x00080200`), mapping signed 10-bit I and Q (`-512..=511`) into unsigned `0..=1023`. It sums eight samples in parallel without per-sample sign-extension shifts, subtracts `4096`, shifts right by 3, and writes packed `[oi, oq]` pairs at `2.0 MS/s` into PSRAM (`buf_2m`).

After hardware stops and registers restore, `resample_2m_to_1p92m_cubic` converts `2.0 MS/s` to `1.92 MS/s` (`24:25` ratio). It applies zero-float, zero-heap 4-point integer Catmull-Rom cubic interpolation with denominator `27,648` (`2 × 24³`).

## Spectral inversion fix

Live Band 1 reception on ESP32-S3 showed that `DUMP_CONFIG_IQ` delivers spectrally inverted baseband (`I - jQ`). The capture layer compensates by negating `Q` once.

During ping-pong capture, `Boxcar8Decimator` applies `(-sq + 4) >> 3` (clamped at `511`) when `invert_q = true`. Raw Bank 2 burst readers such as `openmac_sdr_lte_scan` call `s.q = s.q.saturating_neg()`. Downstream `openmac-lte` and `radio_cli.rs` demodulators consume `I + jQ` with `invert_q = false` so `Q` is never flipped twice.

## Closed-loop CTDO crystal tracking

[[term:CTDO]] (`rust/openmac-sdr/src/ctdo.rs`) disciplines the ESP32-S3 40 MHz crystal from passive commercial LTE observations. It needs zero GPS, zero sync wire, and zero RF transmit.

`CtdoState` progresses through `Unlocked`, `Acquiring`, `Locked`, and `Holdover`. Observations below `min_snr_db_x10 = 30` (`3.0 dB`), outside `±150,000` ppb, or with invalid PCI or frequency are rejected. A 7-sample median gate (`gate_base_ppb = 2,000`) drops outliers; five consecutive outliers re-seed the tracker after a large thermal shift or cold boot.

Accepted samples pass through Huber clipping (`huber_delta_ppb = 500`) into a Q8 EWMA filter (`ewma_alpha_q8 = 64`, gain `0.25`), clamped to `±100,000` ppb (`±100 ppm`). Locking requires `acquiring_obs = 4` observations and uncertainty at or below `1,000` ppb. After `60,000` ms without updates, the state enters `Holdover` with `50` ppb/min uncertainty growth.

Because `openmac_sdr_lte_scan` measures residual frequency error after applying the prior correction, it adds `corr` back to `o.xtal_ppb` before calling `st.ctdo.update()`. `period_5ms_cycles()` outputs a drift-corrected 5 ms `ccount` period for shared node timing. `sdr ctdo apply` writes the correction across all 85 hardware frequency-memory slots (`2400..=2484` MHz).

## Downlink LTE PHY and uplink tables

`openmac-lte/src/phy/pbch.rs` decodes `PBCH`/`MIB` across `1`, `2`, and `4` antenna ports using TS 36.212 CRC-16 masks `0x0000`, `0xffff`, and `0x5555`. It implements 1-port MRC, 2-port [[term:SFBC]] (Alamouti), and 4-port SFBC-[[term:FSTD]] across all four 40 ms scrambling phases.

`pdcch_pdsch.rs` extends SFBC-FSTD to `PCFICH`, `PDCCH`, and `PDSCH` using `O(1)`-stack `CrsSymEstimator` structs (~120 bytes each, supporting `6..=100 PRB`). `decode_pcfich_4port` uses ports `0,1` on symbol 0 and ports `2,3` on symbol 1. `blind_decode_pdcch_with_regs` handles `DCI 1A` and `DCI 1C` for 1, 2, or 4 ports while skipping all 4-port [[term:CRS]] resource elements. `demap_pdsch_llrs_4port` combines `(0,2)` and `(1,3)` pairs with scaled noise variance.

On the Brisbane bench, 20 MHz (`100 PRB`) `PCI 151` decodes 4-port `PBCH/MIB` from the central `6 PRB` (`1.92 MS/s`), because `PBCH` always fits in 1.4 MHz. Its full `PDCCH` spans wider than the 16 MS/s dump engine can sample, so `lte sib` refuses to fabricate a decode when `dl_bw_prb > 50`.

In `openmac-lte/src/ul/prach.rs`, Formats `0..=3` (`N_ZC = 839`) cover the full 838-entry ETSI TS 136 211 V8.9.0 Table 5.7.2-4 mapping (`0..=837`). Because every consecutive pair obeys `u_{2i+1} = 839 - u_{2i}`, `TABLE_5_7_2_4_EVEN: [u16; 419]` stores only even entries in `838` bytes of `.rodata`. Format `4` (`N_ZC = 139`) covers `0..=137` via closed-form Table 5.7.2-5 arithmetic. In `scfdma.rs`, all 30 rows of `PHI_24` match Table 5.5.1.2-2.

`pdcch_pdsch.rs` now carries the complete 3GPP TS 36.213 Table 7.1.7.2.1-1 `TBS_TABLE_BYTES` (`I_TBS = 0..=26`, `N_PRB = 1..=110`, up to `9,422` bytes in `5.94 KiB` `.rodata`). It adds piecewise max-log-MAP `64-QAM` soft LLR demapping, multi-code-block Turbo coding (`TURBO_MAX_K = 6144`) for 1,500-byte IPv4 transport blocks, `Dci0Grant` UL grants, and TDD `DwPTS` geometry (`0..=8` across UL/DL configs `0..=6`).

## Zero-heap `LteModem` and PLMN directory

`rust/openmac-lte/src/modem.rs` composes `LteUe`, `UlHarqScheduler`, `UlPowerControl`, `CellInfo`, and 3GPP supervision timers (`T300 = 1_000 ms`, `T301 = 1_000 ms`, `T3410 = 15_000 ms`, `T3411 = 10_000 ms`, `T3421 = 15_000 ms`, `INACTIVITY = 30_000 ms`) into one `#![no_std]` struct initialised in PSRAM via `LteModem::init_in_place()`.

- `bsr_index_for_bytes` encodes TS 36.321 Table 6.1.3.1-1 short [[term:BSR]] indices (`0..=63`), and `DEFAULT_DRB_PDU_BYTES = 140` fits a full `1,500`-byte IPv4 packet inside `11` [[term:RLC AM]] segments (`<= 16` slots).
- `stack/plmn.rs` maps MCC/MNC tuples through static `OPERATOR_TABLE` and formats labels via `format_plmn_label` without heap allocation.
- `UlHarqScheduler::plan_retune` schedules half-duplex FDD RFPLL retunes with `DEFAULT_FDD_RETUNE_LEAD_US = 150` us lead time.

See [[lte/modem-engine|Modem engine]] and [[lte/nas-emm-esm-and-plmn|NAS EMM, ESM, and PLMN]] for full state transitions and message codecs.

## Custom raw L3 IPv4 `lte0` netstack

`CONFIG_LWIP_PPP_SUPPORT` is disabled in `sdkconfig`, so ESP-IDF's default PPP netstack returns `ESP_ERR_NOT_SUPPORTED`. `rust/openmac-app/src/lte_netif.rs` registers a custom raw L3 IPv4 netstack instead of PPP or fake Ethernet framing.

::diagram lte0-raw-l3-path Data path for the raw L3 IPv4 lte0 interface across LteUe, PSRAM FIFO rings, StaticLteNetstackConfig, and lwIP

`StaticLteNetstackConfig` holds `init_fn: Some(lte_lwip_init)` and `input_fn: Some(lte_lwip_input)`. `lte_lwip_init` sets the interface name to `"lt"`, MTU to `1500`, `linkoutput` to `None`, and lwIP `netif->flags = 0` (no `NETIF_FLAG_ETHERNET`, no `NETIF_FLAG_ETHARP`). `base_cfg.flags = 0` disables DHCP, auto-up, GARP, and IPv6 autoconfig.

On downlink, `lte_lwip_input_inner` allocates a `PBUF_RAW` / `PBUF_RAM` packet buffer, copies raw IPv4 bytes with `pbuf_take`, and invokes `netif->input` directly. On uplink, `lte_lwip_output` linearises chained pbufs via `pbuf_copy_partial` into a 1,500-byte PSRAM scratch buffer (`S_LTE_TX_SCRATCH`) before calling `esp_netif_transmit`.

`LteNetifSink` sits in Octal PSRAM with two fixed `4 × 1,500 B` FIFO rings (`6,000` bytes each, `12,000` bytes total). `validate_ipv4_packet` requires version `4`, `20 <= IHL <= total_len <= bearer.mtu <= 1500`, and exact slice length equality. When no real EPS bearer is attached, `lte0` reports `down` and `0.0.0.0` and rejects packets with `LteError::InvalidState`.

Because `bindgen 0.69.5` emits forward-declared `struct netif` and anonymous-union `struct esp_netif_netstack_config` as empty `{ _address: u8 }` structs, `rust/openmac-app/build.rs` emits ABI-exact constants (`offsetof`, `sizeof`, and `_Alignof`). Compile-time assertions in `lte_netif.rs` verify `StaticLteNetstackConfig` size, alignment, and field offsets against those constants.

### End-to-end IPv4 packet flow over `lte0`

When an EPS bearer is active in loopback or RF attach mode, packets move between lwIP and `LteModem` with zero heap copies on the fast path:

1. **Uplink TX:** lwIP calls `lte_lwip_output()`, which linearises chained pbufs via `pbuf_copy_partial` into `S_LTE_TX_SCRATCH` (`1,500` B in PSRAM) and pushes the IPv4 frame into `LteNetifSink`'s `4 × 1,500` B uplink ring after `validate_ipv4_packet()`.
2. **L2/L1 Uplink:** `LteModem` pops the IPv4 frame, encapsulates PDCP (`EEA2`/`EIA2`), segments into `140`-byte `RLC AM` PDUs, updates short `BSR`, and feeds `UlHarqScheduler` (`RV_SEQUENCE = [0, 2, 3, 1]`). Under `lte loopback netif`, `FakeEnodeB` or `reflect_icmp_echo()` replies directly.
3. **Downlink RX:** Decoded transport blocks pass CRC-24A/B checks, reassemble through `RLC AM`, decipher through PDCP, validate IPv4 length, and enter `LteNetifSink`'s `4 × 1,500` B downlink ring.
4. **lwIP Delivery:** `lte_lwip_input_inner()` allocates a `PBUF_RAM` (`PBUF_RAW`), copies bytes with `pbuf_take`, and invokes `netif->input`.

## `tx-lab` boundary and DAC depth limit

All hardware transmit helpers stay gated behind Cargo feature `tx-lab`, which defaults to off in both `openmac-sdr` and `openmac-lte`. Default firmware builds contain zero transmit MMIO code (`TX_LAB_HW_SYMS=0`).

In `openmac-lte/src/ul/mod.rs`, `TxPermitToken` has no public constructor outside `#[cfg(any(test, feature = "tx-lab"))]`. In `openmac-sdr/src/tx_lab.rs`, `TxPermit::default()` denies every flag:

- Inside the 2.4 GHz ISM band (`2400..=2483` MHz), `explicit_tx_enabled` must be `true`.
- Outside `2400..=2483` MHz, `explicit_tx_enabled`, `shielded_lab_confirmed`, `band_authorised`, and `operator_ack` must all be `true`.
- Output power clamps to `TX_DEFAULT_POWER_STEP` (`0`, weakest of the 18-step `TX_POWER_LADDER`) unless `allow_above_min_power` is `true`.

Hardware playback on `DAC_TRIG_REG` (`0x60033d64`) supports `40 MS/s` and `80 MS/s` across three 64 KiB SRAM banks (`0x3fcd0000`, `0x3fcc0000`, `0x3fcb0000`). Each bank accepts at most `TX_SAMPLES_MAX = 16,380` complex samples (leaving 4 guard words). A chained three-bank frame caps at `3 × 16,380 = 49,140` samples (`1.2285 ms` at `40 MS/s`, `0.61425 ms` at `80 MS/s`), with `TX_ARM_GUARD_US = 20` us arm lead and `TX_DEFAULT_SEAM_CYCLES = 84` CPU cycles between banks at 240 MHz.

:::see-also
- [[guides/sdr-and-lte|SDR and LTE receiver]]
- [[sdr/overview|SDR overview]]
- [[sdr/tx-lab-and-dac|TX lab and DAC engine]]
- [[lte/overview|LTE stack overview]]
- [[lte/modem-engine|Modem engine]]
- [[concepts/architecture|Architecture]]
- [[reference/crates|Crate reference]]
- [[develop/tx-lab-and-ci|TX lab gating and CI]]
:::
