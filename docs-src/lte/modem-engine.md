---
title: LteUe, LteModem Engine, Timers, and FakeEnodeB Loopback
summary: End-to-end LTE state machines (LteUe and LteModem), trait abstractions, in-place PSRAM initialisation, 3GPP timers, HARQ/DCI integration, Short BSR, and FakeEnodeB UDP/TCP loopback verification.
section: lte
order: 70
icon: cpu
---

`LteModem` (`rust/openmac-lte/src/modem.rs`) orchestrates the full LTE Release 8/9 UE lifecycle by pairing `LteUe` (`stack/ue.rs`) protocol state, `UlHarqScheduler` (`ul/harq.rs`) subframe timing, `UlPowerControl`, 3GPP supervision timers (`ModemTimers`), and `FakeEnodeB` (`stack/loopback.rs`) bench verification behind zero-allocation interfaces (`stack/traits.rs`). Both `LteUe` and `LteModem` support `init_in_place` initialisation directly inside caller-allocated PSRAM or static memory so embedded tasks never stage multi-kilobyte state structs on the ESP32-S3 stack.

For downlink control-channel grant decoding (`DCI` Format 0) and uplink [[term:HARQ]] mechanics, read [[lte/pdcch-pdsch-and-tdd]] and [[lte/uplink-phy-and-harq]]. For `lte0` OS ring integration and `lte loopback` bench orchestration, read [[lte/lte0-netif-and-cli]].

## Trait Abstractions (`stack/traits.rs`)

`rust/openmac-lte/src/stack/traits.rs` decouples protocol state machines in `stack/ue.rs` and `modem.rs` from concrete crypto primitives (`sim/`), `USIM` profiles (`sim_adapter.rs`), and IP network interfaces (`lte_netif.rs` or `LoopbackSink`).

### Core Data Types and Enums

| Item | Variants / Fields | Role |
|---|---|---|
| `Direction` | `Uplink = 0`, `Downlink = 1` | Selects `EIA2`/`EEA2` direction bit across PDCP and NAS |
| `CipherAlgo` | `Eea0`, `Eea1`, `Eea2`, `Eea3` | Negotiated AS and NAS cipher algorithm (`EEA0` null, `EEA2` AES-CTR) |
| `IntegrityAlgo` | `Eia0`, `Eia1`, `Eia2`, `Eia3` | Negotiated AS and NAS integrity algorithm (`EIA2` AES-CMAC) |
| `PlmnId` | `{ mcc: [u8; 3], mnc: [u8; 3], mnc_len: u8 }` | 2-digit or 3-digit MNC with `encode_tbcd` / `decode_tbcd` |
| `MibInfo` | Decoded `PBCH` carrier bandwidth, PHICH, and SFN parameters | Seeds cell timing and bandwidth bounds |
| `BearerInfo` | `{ ipv4: [u8; 4], dns1: [u8; 4], gw: [u8; 4], mtu: u16, eps_bearer_id: u8 }` | Default EPS bearer networking parameters delivered to the active interface |
| `RrcConfig` | SRB1 RLC AM parameters and SR configuration fields | Derived from `RrcConnectionSetup` and `SIB2` |
| `AuthOutcome` | `Success { res, res_len, ck, ik, sqn_xor_ak }`, `SyncFailure { auts }` | Separates valid USIM `RES`/`CK`/`IK` from `AUTS` `SQN` resynchronisation |

### Security, Authentication, and IP Sink Traits

```rust
pub trait PdcpSecurity {
    fn crypt_eea2(&self, count: u32, bearer: u8, direction: Direction, key: &[u8; 16], data: &mut [u8]) -> LteResult<()>;
    fn mac_eia2(&self, count: u32, bearer: u8, direction: Direction, key: &[u8; 16], message: &[u8]) -> LteResult<[u8; 4]>;
}

pub trait NasSecurity {
    fn crypt_nas(&self, algo: CipherAlgo, count: u32, bearer: u8, direction: Direction, key: &[u8; 16], data: &mut [u8]) -> LteResult<()>;
    fn mac_nas(&self, algo: IntegrityAlgo, count: u32, bearer: u8, direction: Direction, key: &[u8; 16], message: &[u8]) -> LteResult<[u8; 4]>;
    fn derive_asme(&self, ck: &[u8; 16], ik: &[u8; 16], plmn: PlmnId, sqn_xor_ak: &[u8; 6], out_k_asme: &mut [u8; 32]) -> LteResult<()>;
    fn derive_nas_keys(&self, k_asme: &[u8; 32], cipher: CipherAlgo, integrity: IntegrityAlgo, out_k_enc: &mut [u8; 16], out_k_int: &mut [u8; 16]) -> LteResult<()>;
    fn derive_enb_key(&self, k_asme: &[u8; 32], ul_nas_count: u32, out_k_enb: &mut [u8; 32]) -> LteResult<()>;
    fn derive_as_keys(&self, k_enb: &[u8; 32], cipher: CipherAlgo, integrity: IntegrityAlgo, out_k_rrc_enc: &mut [u8; 16], out_k_rrc_int: &mut [u8; 16], out_k_up_enc: &mut [u8; 16]) -> LteResult<()>;
}

pub trait UsimAuth {
    fn imsi(&self) -> &[u8];
    fn authenticate(&mut self, rand: &[u8; 16], autn: &[u8; 16]) -> LteResult<AuthOutcome>;
}

pub trait IpSink {
    fn on_dl_ipv4(&mut self, packet: &[u8]) -> LteResult<()>;
    fn poll_ul_ipv4(&mut self, out: &mut [u8]) -> LteResult<Option<usize>>;
}
```

Separating `PdcpSecurity` and `NasSecurity` allows the stateless unit struct `SimCrypto` (`sim_adapter.rs`) to supply hardware-independent `EEA2`/`EIA2` crypto and `TS 33.401` key derivation while unit tests inject fault scenarios deterministically. `zeroize_bytes(buf: &mut [u8])` provides volatile byte-scrubbing used by `LteUe` and `SoftUsim` (`sim_adapter.rs` uses `sim::crypto::zeroize` on `SoftUsim` and `ZeroizingKey`).

## Protocol Engine (`LteUe` in `stack/ue.rs`)

`LteUe` coordinates RRC signalling, Layer 2 framing (`Mac`, `RlcAmEntity`, `PdcpSrbEntity`, `PdcpDrbEntity`), NAS EMM/ESM exchanges, and user-plane IPv4 routing across seven protocol states (`UeState`).

### Buffer Caps and `UeState` Transitions

| Constant | Value | Purpose |
|---|---|---|
| `DEFAULT_SRB_PDU_BYTES` | `200` | Default SRB1 MAC SDU polling budget when `LteUe` runs standalone |
| `MAX_IP_FRAME_LEN` | `1500` | Maximum IPv4 packet exchanged through `IpSink` and `PdcpDrbEntity` |
| `MAX_SRB_SDU_LEN` | `320` | Maximum UPER or NAS container SDU queued on SRB1 |

`UeState` progresses linearly through initial attach and resets cleanly on release or detach:

1. **`Idle`**: Initial state with zeroed session keys and inactive bearers. Calling `select_cell(...)` binds `CellInfo`, initialises L2 entities, and moves to `CellSelected`.
2. **`CellSelected`**: Cell MIB, [[term:SIB1]], and [[term:SIB2]] parameters loaded; `build_rrc_connection_request(...)` emits the 6-byte `UL-CCCH-Message` (`RrcConnectionRequest`).
3. **`RrcConnecting`**: Waiting for `on_rar(...)` contention resolution and `DL-CCCH` `RrcConnectionSetup`.
4. **`RrcConnected`**: `SRB1` `RLC AM` and `PdcpSrbEntity` are armed. `LteUe` transmits `RrcConnectionSetupComplete` carrying `AttachRequest` (with `PdnConnectivityRequest`).
5. **`NasAuthenticating`**: Processing `AuthenticationRequest` via `UsimAuth`; handles both `AuthOutcome::Success` (`AuthenticationResponse`) and `AuthOutcome::SyncFailure` (`EMM_CAUSE_SYNCH_FAILURE = 21` with `AUTS`).
6. **`NasSecured`**: `NasSecurityModeCommand` (`SHT = 0x03`, `replayed_ue_net_cap` checked) and `RrcSecurityModeCommand` (`K_RRC_int`, `K_RRC_enc`, `K_UP_enc` activated) completed; awaiting `RrcConnectionReconfiguration` carrying `AttachAccept` and `DrbToAddMod`.
7. **`Attached(BearerInfo)`**: Default EPS bearer (`DRB1`) active (`PdcpDrbEntity` + `RlcAmEntity`), bearer metadata exposed via `bearer()`. `send_ul_ipv4` and `initiate_detach` operate from this state.

### Key Zeroisation and Contiguous Slot Backpressure

`LteUe` holds symmetric ciphering and integrity keys internally. Its `Drop` implementation calls `zeroize_keys` automatically using `zeroize_bytes`, scrubbing session keys whenever a modem task ends or tears down an attached session.

Before calling `ip_sink.poll_ul_ipv4(out)`, `LteUe::poll_ul_mac_pdu` inspects `RlcAmEntity::has_contiguous_tx_slots(required)` for a worst-case `1500`-byte MTU packet (`6` contiguous `256`-byte `RLC AM` slots). If fewer than six contiguous TX slots remain free in the 16-slot `RLC AM` ring, `LteUe` skips draining `ip_sink` for that poll cycle, preventing an IPv4 packet from being popped out of `lte0` only to fail `enqueue_sdu` with `LteError::BufferTooSmall`.

## Full Modem State Machine (`LteModem` in `modem.rs`)

`LteModem` wraps `LteUe`, `ModemTimers`, `UlHarqScheduler`, `UlPowerControl`, and `ModemStats` into a hardware-agnostic 10-state modem driver suited for both physical SDR operation (`lte_cli.rs`) and deterministic unit tests (`FakeEnodeB`).

::diagram lte-modem-state-machine Ten-state LteModemState lifecycle from Idle through Attached to Detaching with 3GPP timer recovery, key zeroisation, and the lte0 IPv4 bridge.

### The 10 `LteModemState` Variants

`LteModemState::as_str(&self) -> &'static str` exposes fixed lowercase/label strings for CLI `lte status` reporting across all ten states:

| State | Entry trigger | Exit / Error transitions |
|---|---|---|
| `Idle` | `init_in_place` / `T301` or `T3421` expiry / completed detach | `start_scan()` -> `Scanning`; `select_cell_from_broadcast()` -> `CellSelected` |
| `Scanning` | `start_scan()` | Valid cell capture (`MIB` + `SIB1` + `SIB2`) -> `CellSelected` |
| `CellSelected` | `select_cell_from_broadcast(cell_info)` | `start_random_access()` -> `RandomAccess` (arms `T300`) |
| `RandomAccess` | `start_random_access()` | `on_rar(...)` matching `RAPID` -> `RrcConnecting`; `T300` expiry -> `CellSelected` |
| `RrcConnecting` | Matching `MacRar` received | `RrcConnectionSetup` decoded via `on_dl_mac_pdu` -> `RrcConnected` (stops `T300`, starts `T3410`) |
| `RrcConnected` | `RrcConnectionSetupComplete` queued | `AuthenticationRequest` -> `NasAuthenticating`; `NasSecurityModeCommand` (lab bypass) -> `NasSecured` |
| `NasAuthenticating` | `AuthenticationRequest` processed | `NasSecurityModeCommand` -> `NasSecured`; `T3410` expiry or `AttachReject` -> `CellSelected` + `T3411` |
| `NasSecured` | `NasSecurityModeComplete` + `RrcSecurityModeComplete` | `RrcConnectionReconfiguration` + `AttachAccept` -> `Attached(BearerInfo)` |
| `Attached(BearerInfo)` | Bearer `DRB1` active | `initiate_detach()` -> `Detaching` (arms `T3421`); `Inactivity` `30 s` or RLF -> `recover_to_cell_selected()` |
| `Detaching` | `initiate_detach()` | Network `RrcConnectionRelease` / `DetachRequest` ack -> `Idle`; `T3421` expiry -> `Idle` |

### Default Timers (`ModemTimers`) and Radio Defaults

| Constant | Default value | 3GPP / Modem Role |
|---|---|---|
| `DEFAULT_DRB_PDU_BYTES` | `140` B | Default user-plane DRB polling budget before grant-sized adaptation |
| `DEFAULT_T300_MS` | `1_000` ms | RRC Connection Request supervision (overridden by `SIB2` `T300_T301_TABLE` on cell select) |
| `DEFAULT_T301_MS` | `1_000` ms | RRC Re-establishment supervision (expiry drops all keys to `Idle`) |
| `DEFAULT_T3410_MS` | `15_000` ms | NAS Attach Request supervision (`TS 24.301` Section 10.2) |
| `DEFAULT_T3411_MS` | `10_000` ms | Attach failure backoff wait in `CellSelected` before retry |
| `DEFAULT_T3421_MS` | `15_000` ms | Detach procedure supervision (`T3421` expiry forces clean transition to `Idle`) |
| `DEFAULT_INACTIVITY_MS` | `30_000` ms | Data-plane inactivity guard while `Attached` (`recover_to_cell_selected`) |
| `DEFAULT_FDD_RETUNE_LEAD_US` | `150` us | Default FDD RFPLL retune lead window fed to `UlHarqScheduler::plan_retune` |
| `DEFAULT_POWER_CONTROL` | `p_cmax = 23.0`, `p0 = -85.0`, `alpha = 0.8`, `accum = true` | Initial open/closed-loop uplink power control state |

`LteModem::tick(now_ms: u64)` converts the elapsed `now_ms - last_tick_ms` interval into millisecond decrements inside `ModemTimers::tick(delta_ms)` (supporting both FreeRTOS `esp_timer` reads and deterministic host unit-test timestamps). When a timer flag fires, `LteModem` executes the corresponding recovery transition automatically, zeroising session keys via `recover_to_cell_selected` or `reset_to_idle` / `Idle` without returning a value.

### Random Access, Grants, BSR, and `tx-lab` Hooks

1. **Cell selection and `SIB2` timer override**: `select_cell_from_broadcast(cell_info, mib, sib1_bytes, sib2_bytes)` (valid from `Idle` or `Scanning`) decodes `SIB1` and `SIB2`, configures `UlHarqScheduler`, and overrides `T300`/`T301` in `ModemTimers`. It also resets `last_preamble_id`, `last_ul_grant`, `last_dci0`, `pending_sr`, `pending_bsr_bytes`, and `power_ctrl.reset_tpc()`.
2. **PRACH initiation (`start_random_access` and `synthesize_prach_iq`)**: `start_random_access(preamble_id, now_ms)` builds `PrachRequest` (`format = prach_format_for_config_index(sib2.prach_config_index, is_tdd)`, `preamble_id`, `config`, `root_u`, `cyclic_shift_c_v`, `attempt`, `started_ms`). It increments `prach_attempts`, updates `last_preamble_id` and `last_tick_ms`, stops `T3411`, arms `T300`, and transitions to `RandomAccess` (also permitting retries while in `RandomAccess`). Under `tx-lab`, `synthesize_prach_iq(req, scale, scratch: &mut PrachTxScratch, dac_out, permit)` synthesises the `1.92 MS/s` preamble waveform and scales it via `scale_and_clip_to_dac10`.
3. **Buffer Status Reporting (`BSR_UPPER_BYTES` and `bsr_index_for_bytes`)**: When `poll_ul_mac_pdu` runs in `Attached` or `RrcConnected`, `LteModem` measures queued RLC/IP bytes, maps them via `bsr_index_for_bytes(bytes)` against the 63-entry `3GPP TS 36.321` Table 6.1.3.1-1 array `BSR_UPPER_BYTES: [u32; 63]`, and multiplexes `LCID_UL_SHORT_BSR` (`MacShortBsr`) ahead of payload slices.
4. **DCI0 Grants, PHICH, and Subframe Modulation**: `on_dci0_ul_grant(dci0: Dci0Grant, abs_sf)` converts a decoded `Dci0Grant` (`DCI` Format 0) through `dci0_to_ul_grant` into `UlGrant` and passes it to `UlHarqScheduler::on_ul_grant`. `on_phich(rx_abs_sf, ack)` feeds `(sfn, sf, ack)` into `UlHarqScheduler::on_phich` for synchronous ACK/NACK feedback. `poll_scheduled_ul_tx(abs_sf)` polls due transmissions, returning `ScheduledUlTx` with `RetunePlan`; under `tx-lab`, `modulate_ul_subframe` builds the full `PUSCH` `SC-FDMA` waveform and scales it via `scale_and_clip_to_dac10`.

`ModemStats` tracks 13 cumulative counters continuously across the modem lifetime for `lte status` diagnostics: `prach_attempts`, `rar_received`, `rrc_setups`, `nas_auth_ok`, `nas_auth_sync_retries`, `dl_mac_pdus`, `ul_mac_pdus`, `dl_ip_packets`, `ul_ip_packets`, `bsr_sent`, `sr_triggered`, `rlf_count`, and `detach_count`.

### BSR Index Mapping (`BSR_UPPER_BYTES`) and PRACH/DCI Translation

`modem.rs` bridges physical-layer formats and MAC reporting without floating-point or dynamic tables:

- **`bsr_index_for_bytes(bytes: u32) -> u8`**: Scans `BSR_UPPER_BYTES: [u32; 63]` (`3GPP TS 36.321` Table 6.1.3.1-1) to find the smallest buffer-size index `0..=62` whose upper threshold satisfies `bytes <= BSR_UPPER_BYTES[idx]`, returning `63` whenever queued RLC/IPv4 data exceeds `150,000` bytes (`0 -> 0`, `10 -> 1`, `11 -> 2`, `1500 -> 33`, `150_000 -> 62`, `150_001 -> 63`).
- **`prach_format_for_config_index(prach_config_index: u8, is_tdd: bool) -> PrachFormat`**: Maps `SIB2`'s 6-bit `prach-ConfigIndex` (`0..=63`) onto `PrachFormat::Format0..=Format3` (`FDD`: `0..=15 -> F0`, `16..=31 -> F1`, `32..=47 -> F2`, `>= 48 -> F3`) or `Format0..=Format4` (`TDD`: `0..=19 -> F0`, `20..=29 -> F1`, `30..=39 -> F2`, `40..=47 -> F3`, `48..=57 -> F4`, `_ -> F0`).
- **`dci0_to_ul_grant(dci: &Dci0Grant) -> UlGrant`**: Converts `Dci0Grant` resource allocation (`prb_start`, `prb_len`), `mcs` (including explicit `rv_idx` `1/2/3` for `MCS 29..=31`), `ndi`, `tpc`, and `ul_index` decoded by `phy::pdcch_pdsch` into `ul::harq::UlGrant` for `UlHarqScheduler::on_ul_grant`.

### Timer Expiry and Radio Link Recovery (`recover_to_cell_selected`)

`LteModem::recover_to_cell_selected(&mut self)` (private helper called by `tick` on `T300`, `T3410`, or `inactivity` expiry) falls back from connected/auth states to `CellSelected` without restarting cell search:

1. Snapshots cached `mib`, `sib1`, and `sib2` from `LteUe`.
2. Calls `self.ue.reset_to_idle()`, zeroising all active NAS and AS symmetric keys and tearing down `SRB1` and `DRB1` state.
3. Clears `pending_sr`, `pending_bsr_bytes`, `last_preamble_id`, `last_ul_grant`, and `last_dci0`, resets `power_ctrl.reset_tpc()`, re-selects the cached cell inside `LteUe`, and sets `LteModemState::CellSelected` (arming `T3411` `10,000 ms` backoff after `T300`/`T3410` timeout).
4. On `T301` expiry (`reset_to_idle`) or `T3421` (`detach`) expiry, `LteModem` drops session state completely and transitions to `Idle`.

### In-Place Construction (`init_in_place`) for PSRAM Task Safety

`LteUe`, `LteModem`, and `FakeEnodeB` each embed multiple `RlcAmEntity` instances (`16 x 256`-byte TX and RX slot buffers per radio bearer), NAS work buffers, and HARQ state totaling several tens of kilobytes per struct. Constructing any of those structs by value via Rust `-> Self` return on ESP32-S3 would copy multi-kilobyte temporaries across `12–20 KB` FreeRTOS task stacks (`LOOPBACK_TASK_STACK`, `SESSION_TASK_STACK`) and overflow immediately.

Calling `LteUe::init_in_place`, `LteModem::init_in_place`, or `FakeEnodeB::init_in_place` against a `*mut T` pointer inside `Box::new_uninit()` (PSRAM heap) or static `.bss` storage uses `core::ptr::write_bytes` and targeted field writes, keeping stack frame usage during modem instantiation under a few hundred bytes.

## Bench Verification Engine (`FakeEnodeB` in `stack/loopback.rs`)

`rust/openmac-lte/src/stack/loopback.rs` implements a self-contained in-memory eNodeB, MME, and PDN echo peer (`FakeEnodeB`) used by unit tests and the on-device `lte loopback` bench command without live RF transmission.

### `FakeEnodeB` Configuration and Handshake Loop

`FakeEnodeBConfig::lab_default()` seeds a valid `001-01` (`ts35.207-set1`) cell with `Band 40` / FDD defaults, `CellInfo`, `Sib1`, `Sib2`, `RAND`/`AUTN` challenge vectors derived from the matching subscriber key `K`/`OPc`, and assigned bearer parameters (`BearerInfo`).

Calling `FakeEnodeB::init_in_place` prepares the peer in PSRAM/static storage:

1. `broadcast_sibs()`: exposes encoded `SIB1` and `SIB2` payloads for initial `LteModem::select_cell_from_broadcast` setup.
2. `take_pending_rar()`: emits the `7`-byte `MacRar` matching `LteModem`'s PRACH preamble ID, Temporary C-RNTI, and Msg3 `UlGrant`.
3. `on_ul_mac_pdu` / `poll_dl_mac_pdu`: drives the full over-the-air protocol stack identically to live network operation:
   - Demuxes `UL-CCCH` (`RrcConnectionRequest`) -> emits `RrcConnectionSetup`
   - Decodes `RrcConnectionSetupComplete` -> `AttachRequest` (`PdnConnectivityRequest`) -> triggers `AuthenticationRequest`
   - Verifies `AuthenticationResponse` `XRES` (or updates `SQN` on `EMM_CAUSE_SYNCH_FAILURE = 21` `AUTS` resync) -> emits `NasSecurityModeCommand` (`SHT = 0x03`)
   - Validates `NasSecurityModeComplete` (`SHT = 0x04`) -> issues `RrcSecurityModeCommand` (`EIA2`/`EEA2`) -> emits `RrcConnectionReconfiguration` carrying `AttachAccept`, `ActivateDefaultEpsBearerContextRequest`, and `DrbToAddMod`
   - Accepts `AttachComplete` + `RrcConnectionReconfigurationComplete` and activates the PDN echo engine

### IPv4, UDP, and TCP Loopback Support

Inside `stack/loopback.rs`, `FakeEnodeB` provides RFC-compliant IPv4 header checksums (`ipv4_checksum`), L4 pseudo-header checksums (`l4_checksum`), UDP datagram codecs (`encode_ipv4_udp` / `decode_ipv4_udp`), and TCP state handling (`TcpHeader`, flags `TCP_FIN`..`TCP_ACK`, `encode_ipv4_tcp` / `decode_ipv4_tcp`):

- **UDP echo**: Inbound UDP datagrams arriving over `DRB1` (`PdcpDrbEntity` -> `RlcAmEntity` -> `MAC`) have their source/destination IPs and ports swapped, valid IPv4/UDP checksums recomputed, and echo replies queued onto the downlink `DRB1` TX ring.
- **TCP handshake, echo, and close**: Tracks `SYN` -> `SYN-ACK`, `PSH-ACK` payload reflection with monotonic sequence/ack numbering, and `FIN` teardown, letting `lte loopback` verify full multi-segment `RLC AM` PDCP ciphered user-plane transfers end-to-end on real ESP32-S3 silicon.

```text
End-to-End Bench Sequence: LteModem <-> FakeEnodeB
LteModem (UE)                                 FakeEnodeB (eNodeB + MME + Echo)
  ├─ start_random_access() [RandomAccess]       ├─ broadcast_sibs() -> SIB1 + SIB2
  │   └─ PRACH Preamble (ID 7) ────────────────>│
  │<── MacRar (TC-RNTI, TA, UL Grant) ──────────┤  take_pending_rar()
  ├─ RrcConnectionRequest [RrcConnecting] ─────>│  on_ul_mac_pdu()
  │<── RrcConnectionSetup (SRB1) ───────────────┤  poll_dl_mac_pdu()
  ├─ RrcSetupComplete + AttachRequest ─────────>│  [RrcConnected]
  │<── DlInfoTransfer(AuthRequest) ─────────────┤  [NasAuthenticating]
  ├─ UlInfoTransfer(AuthResponse / AUTS) ──────>│  SoftUsim::authenticate()
  │<── DlInfoTransfer(NasSecurityModeCmd 0x03) ─┤  check replayed_ue_net_cap
  ├─ UlInfoTransfer(NasSecurityModeCmp 0x04) ──>│  [NasSecured]
  │<── RrcSecurityModeCommand (EIA2/EEA2) ──────┤
  ├─ RrcSecurityModeComplete (EIA2 only) ──────>│
  │<── RrcReconfig(DRB1) + AttachAccept ────────┤
  ├─ RrcReconfigComplete + AttachComplete ─────>│  [Attached(BearerInfo)]
  ├─ DRB1 IPv4 UDP/TCP datagram ───────────────>│  swap IPs/ports, recompute CRC
  │<── DRB1 IPv4 echo reply ────────────────────┤  deliver to IpSink / lte0
  ├─ initiate_detach() [Detaching, T3421] ─────>│  RrcConnectionRelease -> [Idle]
```

## Deep Reference: BSR Schedule, Timers, and `modem_e2e.rs` Verification

### `BSR_UPPER_BYTES` Threshold Table (`3GPP TS 36.321`)

`bsr_index_for_bytes(bytes: u32) -> u8` maps queued RLC/PDCP byte occupancy onto 6-bit MAC Short/Long BSR indices (`0..=63`) without heap tables using the static 63-entry `BSR_UPPER_BYTES` ceiling schedule:

| BSR index range | Upper byte bounds (`BSR_UPPER_BYTES[idx]`) | Resolution |
|---|---|---|
| `0` | `0` bytes | Empty buffer |
| `1..=10` | `10, 12, 14, 17, 19, 22, 26, 31, 36, 42` | Fine `2–6` B steps for SRB1/VoIP/small TCP ACKs |
| `11..=20` | `49, 57, 67, 78, 91, 107, 125, 146, 171, 200` | Moderate `7–29` B logarithmic progression |
| `21..=33` | `234, 274, 321, 376, 440, 515, 603, 706, 826, 967, 1132, 1326, 1552` | Covers `1500`-byte MTU packets cleanly (`1500 -> index 33`) |
| `34..=48` | `1817` up to `13904` | Multi-packet burst backlog |
| `49..=62` | `16274` up to `150_000` | High-throughput buffer saturation (`150_000 -> index 62`) |
| `63` | `> 150_000` bytes | Overflow sentinel beyond `BSR_UPPER_BYTES[62]` |

### `ModemTimers` State Transitions and RLF Matrix

| Timer | Armed by | Cleared by | Expiry action |
|---|---|---|---|
| `T300` (`1_000 ms` or `SIB2`) | `start_random_access()` | `RrcConnectionSetup` decoded (`on_dl_mac_pdu`) | `recover_to_cell_selected()`, increments `rlf_count` |
| `T301` (`1_000 ms` or `SIB2`) | RRC re-establishment attempt | RRC re-establishment success | Zeroises all keys -> transitions to `Idle` |
| `T3410` (`15_000 ms`) | `RrcConnectionSetupComplete` (`AttachRequest`) | `AttachAccept` or `AttachReject` | `recover_to_cell_selected()` + arms `T3411` (`10_000 ms`) |
| `T3411` (`10_000 ms`) | Attach failure / `T3410` timeout | New `start_random_access()` or expiry | Backoff delay before next attach retry |
| `T3421` (`15_000 ms`) | `initiate_detach()` | Network `DetachRequest` ack / `RrcConnectionRelease` | Zeroises session keys -> transitions cleanly to `Idle` |
| `Inactivity` (`30_000 ms`) | Entering `Attached(BearerInfo)` (reset on TX/RX activity) | Detach or `Idle` reset | `recover_to_cell_selected()` releasing stale DRB1 bearer |

### End-to-End Test Suites (`modem_e2e.rs` and `full_e2e.rs`)

Two integration test files exercise `LteModem` across full FDD, TDD, real cryptography, and `tx-lab` physical waveforms:

| Test function | Verified behaviour |
|---|---|
| `full_attach_emm_info_1500b_mtu_and_clean_detach_telstra_fdd` | In-place `LteModem::init_in_place` -> `505-01` Telstra FDD (`8` HARQ procs, `N_TA_OFFSET_FDD = 0`) -> `SQN` resync `AUTS` retry -> `EmmInformation` live operator override (`"Telstra Mobile AU"`) -> `1500`-byte MTU traffic -> verified key memory presence -> zeroised memory on detach |
| `tdd_band40_cell_selection_harq_and_t300_recovery` | Band 40 TDD Config 2 (`2` HARQ procs, `N_TA_OFFSET_TDD = 624`, `delta_mhz = 0`) -> simulated radio loss (`T300` `1000 ms` expiry -> `rlf_count = 1` + `T3411`) -> retry attach -> `Dci0Grant` (`sf 3 -> sf 7`, `k_PUSCH = 4`) -> `T3421` clean detach to `Idle` |
| `modem_timers_t3410_and_bsr_index_table` | `ModemTimers::tick` ms countdown precision and `BSR_UPPER_BYTES` boundary checks (`0, 10, 11, 1500, 150_000, 150_001`) |
| `tx_lab_prach_and_pusch_dac10_waveforms_roundtrip` | `tx-lab` `PrachTxScratch` + `synthesize_prach_iq` (`-511..=511`) matched back via `detect_prach_preamble` (`preamble_id = 19`) and `modulate_ul_subframe` `PUSCH` roundtrip |
| `full_real_crypto_attach_resync_udp_tcp_and_detach` (`full_e2e.rs`) | Real IQ `PBCH` + `SIB1`/`SIB2` `DCI 1C` decode feeding directly into `LteUe` + `FakeEnodeB` real-crypto attach, `AUTS` resync, UDP/TCP echo, and detach |

### `LteModem` State Preconditions and Postconditions

Every external hook on `LteModem` enforces strict `LteModemState` preconditions (`LteError::InvalidState` on out-of-order calls) so upper CLI tasks or drivers cannot corrupt session keys or HARQ queues:

| Method (`modem.rs`) | Valid `LteModemState`(s) | Resulting state / return | Side effects |
|---|---|---|---|
| `start_scan()` | `Idle`, `Scanning` | `Scanning` | Moves into RF scan state while preserving cumulative `ModemStats` |
| `select_cell_from_broadcast(...)` | `Idle`, `Scanning` | `CellSelected` | Decodes `SIB1`/`SIB2`, configures `UlHarqScheduler`, updates `T300`/`T301` |
| `start_random_access(preamble_id, now_ms)` | `CellSelected`, `RandomAccess` | `RandomAccess` + `PrachRequest` | Arms `T300`, increments `attempt` and `prach_attempts` |
| `on_rar(rar, grant, abs_sf, msg3_out)` | `RandomAccess` | `RrcConnecting` + `msg3_len` | Validates `RAPID`, sets `TC-RNTI` + `N_TA`, encodes `RrcConnectionRequest` |
| `on_dl_mac_pdu(dl_mac, usim, nas_sec, pdcp_sec, sink)` | `RrcConnecting` .. `Detaching` | Advances through `RrcConnected` -> `Attached` -> `Idle` | Demuxes `LCID`, applies `MacTimingAdvance`, drives `LteUe` + `ModemTimers` |
| `poll_ul_mac_pdu(usim, nas_sec, pdcp_sec, sink, out_mac)` | `RrcConnected` .. `Detaching` | `Option<usize>` MAC PDU length | Multiplexes `MacShortBsr` (`LCID 29`) + `SRB1` / `DRB1` segments |
| `on_dci0_ul_grant(grant, abs_sf)` | Any connected/RRC state | `Ok(())` | Translates `Dci0Grant` -> `UlGrant` -> `UlHarqScheduler::on_ul_grant` |
| `on_phich(rx_abs_sf, ack)` | `RrcConnected` .. `Attached` | `Ok(Option<ScheduledUlTx>)` | Drives HARQ ACK/NACK RV cycle (`[0, 2, 3, 1]`) |
| `poll_scheduled_ul_tx(abs_sf)` | `RrcConnected` .. `Attached` | `Option<ScheduledUlTx>` | Returns `ScheduledUlTx` with `RetunePlan` and `ta_total_ts` |
| `initiate_detach(switch_off, nas_sec, pdcp_sec)` | `Attached(BearerInfo)` | `Detaching` (`switch_off` queues switch-off request) | Increments `detach_count`, arms detach timer, queues `DetachRequest` |
| `tick(now_ms)` | Any | `()` | Advances `ModemTimers`; triggers `recover_to_cell_selected()` or `Idle` on expiry |

### `FakeEnodeB` Internal Checksum and TCP Echo Engine (`stack/loopback.rs`)

Inside `FakeEnodeB`, user-plane IPv4 packets decoded from `DRB1` traverse pure-Rust RFC checksum and transport handlers without `std::net`:

- **`ipv4_checksum(hdr: &[u8]) -> u16`** and **`l4_checksum(src, dst, proto, payload) -> u16`**: Fold 16-bit big-endian words with ones-complement carry addition across the IPv4 header or 12-byte IPv4 pseudo-header (`src || dst || 0 || proto || len`), returning the inverted 16-bit checksum.
- **UDP echo (`encode_ipv4_udp` / `decode_ipv4_udp`)**: Extracts source/destination ports and payload length, builds a mirrored IPv4/UDP datagram with swapped endpoints, and pushes it back into downlink `DRB1`.
- **TCP echo state machine (`TcpHeader`, `TCP_FIN..=TCP_ACK`)**: Parses 20-byte base TCP headers (`encode_ipv4_tcp` / `decode_ipv4_tcp`), replies `SYN` (`0x02`) with `SYN | ACK` (`0x12`), echoes `PSH | ACK` (`0x18`) payloads back with incremented `ack_num`, and terminates cleanly on `FIN | ACK` (`0x11`).
- **`FakeEnodeBConfig::lab_default()`**: Seeds `001-01` PLMN (`Test (3GPP/srsRAN)`), `ts35.207-set1` `K`/`OPc` credentials, and matching cell/bearer defaults (`IPv4`, `DNS`, `GW`, `MTU = 1500`) so `lte loopback` and `tests/stack_loopback.rs` run deterministically with zero external configuration.

### `LteUe` Protocol State Progression (`stack/ue.rs`)

Beneath `LteModem`, `LteUe` tracks finer-grained protocol invariants inside `UeState` so RRC, NAS, and DRB entities remain synchronised across retransmissions:

| `UeState` | Armed L2 / Security entities | Accepted DL / Emitted UL PDUs |
|---|---|---|
| `Idle` | None (keys zeroised) | Only `select_cell()` accepted |
| `CellSelected` | `SIB1` + `SIB2` + `CellInfo` loaded | Emits `RrcConnectionRequest` (`6 B` `UL-CCCH`); transitions on `build_rrc_connection_request` or `on_rar` |
| `RrcConnecting` | `TC-RNTI` armed, waiting Contention Resolution + `RrcConnectionSetup` | Decodes `DL-CCCH` `RrcConnectionSetup`, arms `SRB1` `RlcAmEntity` + `PdcpSrbEntity` |
| `RrcConnected` | `SRB1` active (`EEA0`/`EIA0` initial) | Emits `RrcConnectionSetupComplete` + `AttachRequest` (`PdnConnectivityRequest`); accepts `AuthenticationRequest` or `NasSecurityModeCommand` |
| `NasAuthenticating` | `UsimAuth` active (`K_ASME` pending) | Validates `RAND`/`AUTN`; emits `AuthenticationResponse` (`RES`) or `AuthenticationFailure` (`20`/`21` + `AUTS`) |
| `NasSecured` | `K_NAS_enc`, `K_NAS_int`, `K_eNB` -> `K_RRC_*` / `K_UP_*` derived | Verifies `NasSecurityModeCommand` (`SHT = 0x03`, `replayed_ue_net_cap`), completes `RrcSecurityModeCommand` (`EIA2`), accepts `RrcConnectionReconfiguration` + `AttachAccept` |
| `Attached(BearerInfo)` | `DRB1` (`PdcpDrbEntity` + `RlcAmEntity`) + `IpSink` active | Exchanges encrypted `IPv4` frames (`poll_ul_mac_pdu` with `6`-slot check), handles `EmmInformation`, initiates `DetachRequest` |

Calling `LteUe::poll_ul_mac_pdu` checks `SRB1` control queues (`STATUS` PDUs and NAS/RRC responses) ahead of `DRB1` user-plane queues, guaranteeing control-plane acknowledgements and RLC retransmissions are never starved by saturated `IPv4` socket traffic.

### `ModemStats` Operational Counters (`modem.rs`)

`LteModem::stats(&self) -> &ModemStats` exposes 13 counters accumulated across cell scans, attach retries, HARQ cycles, and user-plane transfers without dynamic allocation: `prach_attempts`, `rar_received`, `rrc_setups`, `nas_auth_ok`, `nas_auth_sync_retries`, `dl_mac_pdus`, `ul_mac_pdus`, `dl_ip_packets`, `ul_ip_packets`, `bsr_sent`, `sr_triggered`, `rlf_count`, and `detach_count`.

### `PrachRequest` and `tx-lab` Baseband Scratch Sizing

Under `tx-lab`, `LteModem::synthesize_prach_iq` and `LteModem::modulate_ul_subframe` keep internal modem structs small by borrowing transient DSP buffers from `PrachTxScratch` and `PuschTxScratch`:

- **`PrachRequest`**: Bundles `preamble_id: u8`, `format: PrachFormat`, `config: PrachConfig`, `root_u: u16`, `cyclic_shift_c_v: u16`, `attempt: u32`, and `started_ms: u64` produced by `start_random_access`.
- **`PrachTxScratch<'a>`**: Supplies five caller-owned slices (`zc_fd` length `PRACH_N_ZC_LONG = 839` or `139`, `fft_work`, `dft_work`, `sym_out` length `1536` or `256`, and `bb_samples` length `total_samples_1p92m`), allowing `LteModem` itself to remain free of `1536`-element float arrays.
- **`DEFAULT_SRB_PDU_BYTES` (`200`) vs `DEFAULT_DRB_PDU_BYTES` (`140`)**: `LteUe::poll_ul_mac_pdu` defaults to `200`-byte `SRB1` polls (`MAX_SRB_SDU_LEN = 320`), while `LteModem` defaults to `140`-byte `DRB1` frames (or dynamically sized `ul_grant` transport blocks) paired with `MacShortBsr` (`LCID 29`) buffer-status headers.

### `FakeEnodeB` Internal L2 Dispatch Path (`stack/loopback.rs`)

Because `FakeEnodeB` exercises the exact `mac_demux_pdu` / `RlcAmEntity` / `PdcpSrbEntity` / `PdcpDrbEntity` pipeline as a live base station, every uplink and downlink transport block traverses the same L2 framing code:

```text
FakeEnodeB::on_ul_mac_pdu(ul_mac)
  ├─ mac_demux_pdu(UlSch) -> strips MacShortBsr / MacPhr CEs
  ├─ LCID_CCCH (0) -> decode RrcConnectionRequest -> queue RrcConnectionSetup
  ├─ LCID_SRB1 (1) -> RlcAmEntity -> PdcpSrbEntity -> UPER DCCH -> NAS EMM/ESM
  │     ├─ AttachRequest -> queue AuthenticationRequest (or SQN resync retry)
  │     ├─ AuthResponse  -> verify XRES -> queue NasSecurityModeCommand (0x03)
  │     ├─ NasSMC Cmp    -> queue RrcSecurityModeCommand + RrcReconfig (AttachAccept)
  │     └─ DetachRequest -> queue RrcConnectionRelease
  └─ LCID_DRB (3)  -> RlcAmEntity -> PdcpDrbEntity -> IPv4 UDP/TCP echo -> DL queue
```

Keeping `FakeEnodeB` symmetric on `RLC AM` `STATUS` polling guarantees multi-segment `1500`-byte IPv4 flows test realistic `ACK_SN` and `NACK_SN` recovery rather than bypassing Layer 2 segmentation.

### `SQN` Resynchronisation Recovery and `UeConfig` Defaults

When an MME/HSS sequence counter lags behind `SqnWindow`, `LteModem` completes resynchronisation transparently inside a single `NasAuthenticating` state cycle:

1. First `AuthenticationRequest` fails `SqnWindow` verification (`AuthOutcome::SyncFailure`), prompting `LteUe` to send `AuthenticationFailure` (`EMM_CAUSE_SYNCH_FAILURE = 21`) with the 14-byte `AUTS` parameter and increment `ModemStats::nas_auth_sync_retries`.
2. `FakeEnodeB` (or a live HSS) decodes `SQN_MS ^ AK*` and `MAC-S` via `RESYNC_AMF = [0x00, 0x00]`, advances its network `SQN`, and emits a fresh `AuthenticationRequest` within `T3410`.
3. Second `AuthenticationRequest` succeeds (`AuthOutcome::Success`), deriving `K_ASME` and advancing straight into `NasSecurityModeCommand`.

`UeConfig::default()` seeds standard Release 8/9 UE network capabilities (`EEA0`/`EEA2`, `EIA0`/`EIA2`) and accepts custom APNs via `.with_apn(b"...")`, rejecting lengths exceeding `MAX_APN_LEN = 64` cleanly with `LteError::InvalidArg`.
