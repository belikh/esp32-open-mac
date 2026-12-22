---
title: SoftSIM, Milenage AKA, and LTE Cryptographic Primitives
summary: Constant-time AES-128, RFC 4493 CMAC, SHA-256 KDF, EEA2/EIA2 stream ciphers and MACs, 3GPP TS 35.206 Milenage with 32-slot SQN windowing, and redacted NVS SIM profiles.
section: lte
order: 80
icon: key
---

`openmac_lte::sim` and `openmac_lte::sim_adapter` provide a self-contained pure-Rust SoftSIM and LTE Release 8/9 cryptographic stack with zero external dependencies, zero heap allocations, redacted debug formatting, and automatic key zeroisation on drop. Together they supply EPS Authentication and Key Agreement (`AKA` / [[term:Milenage]]), 3GPP key derivation (`K_ASME` -> `K_NAS_*` / `K_eNB` -> `K_RRC_*` / `K_UP_*`), [[term:EEA2]] confidentiality, and [[term:EIA2]] integrity verification for both `LteModem` and `FakeEnodeB`.

The `ts35.207-set1` profile built into `lte loopback` is a public 3GPP `TS 35.207` test vector (`Test Set 1`); zero real subscriber keys, `IMSI` values, or operator credentials exist anywhere in the repository.

For how `LteUe` and `stack::nas` enforce `K_NAS_*` and `K_RRC_*` / `K_UP_*` boundaries, read [[lte/nas-emm-esm-and-plmn]] and [[lte/rrc-uper-codecs]]. For `lte sim` CLI provisioning into encrypted NVS, read [[lte/lte0-netif-and-cli]].

## Pure-Rust Block Cipher, CMAC, and SHA-256 Core (`sim/crypto.rs`)

`rust/openmac-lte/src/sim/crypto.rs` implements all symmetric primitives needed by `Milenage`, 3GPP KDFs, and LTE security layers inside stack-only structs that scrub internal state in `Drop`:

### Symmetric Primitives and Memory Hygiene

- **`ct_eq(a: &[u8], b: &[u8]) -> bool`**: Performs branchless bytewise XOR reduction across matching slice lengths so `OPc` validation, `MAC-A` / `XMAC` comparison, and `EIA2` `MAC-I` checks run in constant time without early-exit timing leaks.
- **`zeroize(buf: &mut [u8])`**: Writes zeros across secret byte buffers using `core::ptr::write_volatile` paired with a compiler fence so optimising LLVM passes never elide secret scrubbing before `Drop` finishes.
- **`Aes128`**: Builds the AES forward S-box via a `const fn build_sbox()` lookup table (`256` bytes in `.rodata`) instead of stack or heap allocation, expands the 11 round keys during construction, and scrubs all expanded round keys in `Drop`.
- **`Aes128Cmac` (`RFC 4493`)**: Derives `K1` and `K2` subkeys via `cmac_double` (left shift by 1 bit with conditional XOR by `0x87` when MSB is set), processes 16-byte blocks streaming across `update()` without buffering full messages, pads partial final blocks with `0x80 || 0x00*`, and scrubs `k1`, `k2`, `state`, and `buf` on `Drop`.
- **`Sha256` and `HmacSha256`**: Streaming SHA-256 and HMAC-SHA-256 (`RFC 2104` with 64-byte block key padding) driving the 3GPP Generic Bootstrapping / EPS Key Derivation Function (`kdf`).

### Subkey Generation and Partial-Block Padding in `Aes128Cmac`

`Aes128Cmac` implements `RFC 4493` over arbitrary-length streams without allocating a full-message staging buffer:

1. **Subkey derivation (`k1`, `k2`)**: Encrypts the 16-byte zero block `L = AES_K(0^128)`. `cmac_double` shifts `L` left by 1 bit and conditionally XORs the least-significant byte with `0x87` (`Rb`) if the top bit of `L` was `1`, producing `k1`, and applies `cmac_double(k1)` to derive `k2`.
2. **Streaming blocks (`update`)**: Feeds incoming bytes into a 16-byte internal block buffer. Whenever 16 bytes fill and more bytes arrive later, `Aes128Cmac` XORs the block into `state` and runs `AES_K(state)`.
3. **Finalisation (`finish`)**: If the last block contains an exact `16` bytes (`n > 0`), it XORs the block with `k1`. Otherwise (empty stream or partial final block `0..=15` bytes), it appends `0x80` followed by zero padding to `16` bytes and XORs with `k2` before running the final `AES_K(state)` transform.
4. **Scrubbing (`Drop`)**: Zeroises `k1`, `k2`, `state`, and the 16-byte staging buffer via volatile writes on scope exit.

### `EEA2` Encryption (`128-EEA2`, `TS 33.401` Section B.1.3)

`eea2(count: u32, bearer: u8, direction: u8, key: &[u8; 16], buf: &mut [u8]) -> Result<(), LteError>` implements AES-128 in Counter (`CTR`) mode for both PDCP (`bearer = drb_id - 1` or `srb_id - 1`) and NAS (`bearer = 0`):

```text
EEA2 128-Bit AES-CTR Initial Counter Block (T0)
Bytes  0..4:  COUNT (32-bit big-endian)
Byte   4:     [ BEARER (5 bits, 0..=31) | DIRECTION (1 bit) | 00 (2 bits) ]
Bytes  5..8:  0x000000
Bytes  8..16: 0x00000000_00000000 (big-endian 64-bit block counter i = 0, 1, 2...)
```

`eea2` rejects `bearer > 31` or `direction > 1` with `LteError::InvalidArg`. For each 16-byte chunk (and any trailing partial block), it encrypts the counter block with `Aes128`, sets the 64-bit block counter across bytes `8..16` (starting at `0`, incrementing `1` per 16-byte block), and XORs keystream bytes in place over `buf`.

### `EIA2` Integrity (`128-EIA2`, `TS 33.401` Section B.2.3)

`eia2(count: u32, bearer: u8, direction: u8, key: &[u8; 16], data: &[u8]) -> Result<[u8; 4], LteError>` computes a 32-bit `MAC-I` / `NAS-MAC` using `Aes128Cmac` over an 8-byte header prepended to `data`:

```text
EIA2 AES-128-CMAC Input Stream
[ COUNT (4B BE) | (BEARER << 3) | (DIRECTION << 2) (1B) | 0x00 0x00 0x00 (3B) | data... ]
Output: First 4 bytes (most significant 32 bits) of 16-byte CMAC tag
```

Using `Aes128Cmac::update` twice (once on the 8-byte header, once on `data`), `eia2` computes integrity tags over arbitrary `PDCP` or `NAS` frames without allocating or copying payload slices into a combined scratch buffer.

### 3GPP `TS 33.401` Key Hierarchy and KDF Derivations

```text
3GPP EPS Key Derivation Chain (sim/crypto.rs)
USIM (K, OPc, RAND, SQN, AMF)
  │  Milenage -> CK (16B), IK (16B), AK (6B), RES (8B)
  ▼
derive_k_asme(CK, IK, SN_id, SQN ^ AK)  [FC = 0x10]
  │
  ├──> derive_k_nas_enc(K_ASME, alg_id) [FC = 0x15, ALG_TYPE_NAS_ENC = 0x01]
  ├──> derive_k_nas_int(K_ASME, alg_id) [FC = 0x15, ALG_TYPE_NAS_INT = 0x02]
  │
  └──> derive_k_enb(K_ASME, ul_nas_count) [FC = 0x11]
         │
         ├──> derive_k_rrc_enc(K_eNB, alg_id) [FC = 0x15, ALG_TYPE_RRC_ENC = 0x03]
         ├──> derive_k_rrc_int(K_eNB, alg_id) [FC = 0x15, ALG_TYPE_RRC_INT = 0x04]
         ├──> derive_k_up_enc(K_eNB, alg_id)  [FC = 0x15, ALG_TYPE_UP_ENC  = 0x05]
         └──> derive_k_up_int(K_eNB, alg_id)  [FC = 0x15, ALG_TYPE_UP_INT  = 0x06]
```

| Symbol | `FC` / `alg_type` | Inputs & `TS 33.401` encoding |
|---|---|---|
| `kdf(key, s)` | Generic `TS 33.220` | `HMAC-SHA-256(key, s)` returning 32-byte derived key |
| `derive_k_asme` | `FC = 0x10` | Key `CK \|\| IK` (`32` B); parameters `SN_id` (3-byte TBCD PLMN) + `L0 = 0x0003`, `SQN ^ AK` (`6` B) + `L1 = 0x0006` |
| `derive_k_enb` | `FC = 0x11` | Key `K_ASME` (`32` B); parameters `ul_nas_count` (`4` B BE) + `L0 = 0x0004` |
| `derive_alg_key` | `FC = 0x15` | Key `parent_key` (`32` B); parameters `alg_type` (`1` B) + `L0 = 0x0001`, `alg_id` (`1` B) + `L1 = 0x0001`; returns low `16` bytes (`&derived[16..32]`) |
| `EEA0` / `EEA1` / `EEA2` | `0` / `1` / `2` | Algorithm ID constants fed into `derive_alg_key` (`EEA2 = 2`, `EIA2 = 2`) |
| `ALG_TYPE_*` | `0x01..=0x06` | `NAS_ENC=0x01`, `NAS_INT=0x02`, `RRC_ENC=0x03`, `RRC_INT=0x04`, `UP_ENC=0x05`, `UP_INT=0x06` |

## Milenage AKA and SQN Window Protection (`sim/milenage.rs`)

`rust/openmac-lte/src/sim/milenage.rs` implements the `3GPP TS 35.206` Milenage algorithm (`f1`, `f1*`, `f2`, `f3`, `f4`, `f5`, `f5*`) plus the `3GPP TS 33.102` Appendix C sequence-number replay protection window (`SqnWindow`).

### Milenage Functions (`f1`–`f5*`) and Constant Definitions

Given subscriber key `K` (`16` bytes), operator variant `OPc` (`16` bytes, derived via `compute_opc(k, op) = AES_K(OP) ^ OP` when only `OP` is provisioned), and network challenge `(RAND, AUTN)`:

```text
AUTN (16 Bytes) Decomposition
[ SQN ^ AK (6B) | AMF (2B) | MAC-A (8B) ]
  └─ Notice EPS separation bit rule (authenticate_eps):
     autn[6] & 0x80 MUST equal 1 (bit 0 of AMF = 1 for EPS AKA)
```

`Milenage` evaluates the standard five rotation constants (`r1 = 64 bits`, `r2 = 0`, `r3 = 32`, `r4 = 64`, `r5 = 96`) and `c1..c5` XOR constants around `TEMP = AES_K(RAND ^ OPc)`:

- **`f2345(rand) -> MilenageF2345`**: Produces 8-byte `RES` (`f2`, `IN` = `TEMP ^ OPc ^ c2`), 16-byte cipher key `CK` (`f3`), 16-byte integrity key `IK` (`f4`), and 6-byte anonymity key `AK` (`f5`).
- **`f1(rand, sqn, amf) -> [u8; 8]`**: Computes 8-byte network authentication code `XMAC-A` over `IN1 = SQN || AMF || SQN || AMF` (`6` + `2` + `6` + `2` bytes), which is compared in constant time (`ct_eq`) against `autn[8..16]` (`MAC-A`).
- **`f5_star(rand) -> [u8; 6]` and `f1_star(rand, sqn_ms, resync_amf)`**: Computes resynchronisation anonymity key `AK*` (`c5`, `r5`) and `MAC-S` using `RESYNC_AMF = [0x00, 0x00]` (`TS 33.102` Section 6.3.3) to assemble the 14-byte `AUTS` (`(SQN_MS ^ AK*) || MAC-S`) via `build_auts` whenever `SQN` validation fails.

### EPS Separation Bit Check (`authenticate_eps`)

3GPP `TS 33.401` Section 6.1.1 mandates that EPS AKA challenges set the AMF separation bit (`bit 7` of `AMF` byte `0`, i.e., `autn[6] & 0x80 != 0`) so 2G/3G GSM/UMTS challenge vectors (which leave `AMF` MSB `0` and omit `SN_id` binding) cannot be replayed against LTE EPS AKA contexts. `Milenage::authenticate_eps` enforces `autn[6] & 0x80 != 0` explicitly before returning `K_ASME`, rejecting legacy non-EPS `AUTN` headers cleanly.

### 32-Slot Sequence Number Window (`SqnWindow`)

`SqnWindow` guards against replayed `AuthenticationRequest` vectors per `3GPP TS 33.102` Appendix C.3 using a 48-bit `SQN = (SEQ << 5) | IND` split into a 43-bit sequence number `SEQ` and a 5-bit array index `IND`:

| Constant | Value | Meaning |
|---|---|---|
| `SQN_MAX` | `0x0000_FFFF_FFFF_FFFF` | Maximum 48-bit `SQN` value (`2^48 - 1`) |
| `SQN_IND_BITS` | `5` | Number of trailing array index bits (`IND = sqn & 31`) |
| `SQN_IND_SLOTS` | `32` | Number of parallel `SEQ` buckets (`SQN_MS[0..32]`) |
| `SQN_IND_MASK` | `31` | Bitmask extracting `IND` (`0..=31`) |
| `SQN_DELTA` | `1 << 28` | Maximum allowed jump between incoming `SQN` and `SQN_MAX` |
| `SQN_LIMIT_L` | `32` | Age-out wraparound threshold (`L`) separating stale vs fresh `SEQ` values |

Each slot stores its highest seen `SEQ` plus a 32-bit `seen_mask: u32`. Tracking `seen_mask` solves an important boundary condition on fresh SIM cards: if a slot starts at `0`, `SEQ = 0` must be accepted **once** on first authentication and then rejected on any subsequent replay of `SQN = 0`. Without `seen_mask`, distinguishing "never seen" from "saw `SEQ = 0`" would either reject valid initial `SQN = 0` challenges or permit infinite replay of `SQN = 0`.

```text
Milenage Block Diagram (f1 / f1* / f2 / f3 / f4 / f5 / f5*)
RAND (16B) ──► XOR OPc ──► AES_K ──► TEMP (16B)
                                       │
  ┌────────────────────────────────────┴──────────────────────┐
  ▼                                                           ▼
f1 / f1*: IN1 = SQN||AMF||SQN||AMF                          f2..f5*:
  TEMP ^ rot(IN1 ^ OPc, r1) ^ c1 -> AES_K -> ^ OPc          rot(TEMP ^ OPc, r_i) ^ c_i
  -> bytes 0..8 = MAC-A (f1), bytes 8..16 = MAC-S (f1*)      -> AES_K -> ^ OPc -> RES/CK/IK/AK/AK*
```

### `SqnWindow` Replay and Wraparound Rules

`SqnWindow` checks incoming `sqn = (seq << 5) | ind` (`ind = sqn & SQN_IND_MASK`) against `slots[ind]` and `sqn_max = max_i((slots[i] << 5) | i)` using `3GPP TS 33.102` Appendix C.3 criteria:

1. **First-use `SEQ = 0` tracking**: Each of the `32` slots (`SQN_IND_SLOTS = 32`) tracks its own bit in `seen_mask: u32`. An incoming `sqn` targeting slot `ind` with `seq == 0` is accepted when `(seen_mask & (1 << ind)) == 0`, then sets bit `ind` in `seen_mask` so duplicate `SQN = 0` challenges fail immediately.
2. **Jump ceiling (`SQN_DELTA = 1 << 28`)**: If `sqn > sqn_max` and `sqn - sqn_max > SQN_DELTA`, the network challenge jumped ahead by more than `2^28` sequences (`~268 million`) relative to `USIM` state and triggers `SqnSyncFailure` (`AUTS`).
3. **Age limit (`SQN_LIMIT_L = 32`)**: If `sqn <= sqn_max` and `sqn_max - sqn > SQN_LIMIT_L`, the vector sits outside the 32-step age-out horizon even if slot `ind` has not yet advanced, triggering `SqnSyncFailure`.
4. **In-slot monotonicity**: When slot `ind` already saw `seen_mask` bit `ind` set, `seq` must satisfy `seq > slots[ind]`; equal or lower `seq` in the same slot triggers `SqnSyncFailure`.

When `authenticate_with_window` rejects an out-of-window `SQN` while `XMAC-A == MAC-A` proves the challenge originated from the HSS possessing `K`, it returns `MilenageResult::SqnSyncFailure { auts }` (`Drop` zeroises intermediate keys) using `sqn_max` across the 32 slots so `LteUe` can request resynchronisation (`EMM_CAUSE_SYNCH_FAILURE = 21`).

## SIM Profile Parsing, Redaction, and SoftSIM Adapter (`sim/profile.rs` & `sim_adapter.rs`)

`rust/openmac-lte/src/sim/profile.rs` stores provisioned USIM identity, keys, and default APN in `SimProfile`, supporting both human-readable key-value strings (`parse_kv`) and compact binary TLV blobs (`parse_tlv`, `parse_tlv_hex`) sized to fit NVS under `SIM_TLV_MAX_BYTES = 192` bytes.

### `SimProfile` Bounds, TLV Tags, and Validation

| Constant / Tag | Value | Field / Limit |
|---|---|---|
| `MIN_IMSI_LEN` / `MAX_IMSI_LEN` | `6` / `15` | ASCII decimal IMSI digits |
| `MIN_ICCID_LEN` / `MAX_ICCID_LEN` | `18` / `22` | Optional ICCID digit length |
| `MAX_APN_LEN` | `64` | Default APN string length |
| `DEFAULT_AMF` | `[0x80, 0x00]` | Default EPS-enabled AMF (`separation bit = 1`) |
| `tlv_tag::ICCID` (`1`) .. `tlv_tag::APN` (`9`) | `1..=9` | Binary TLV field tags (`IMSI`, `K`, `OPc`, `OP`, `AMF`, `PLMN`, `SQN`, `APN`, `ICCID`) |

Key provisioning and validation rules in `SimProfile`:

- **`OP` vs `OPc` handling**: If only `OP` (`16` bytes) is supplied without `OPc`, `SimProfile` computes `opc = Milenage::compute_opc(&k, &op)` during construction. If **both** `OP` and `OPc` are supplied, it computes `derived_opc` from `K` and `OP` and checks `ct_eq(&derived_opc, &supplied_opc)`, returning an error if they mismatch so operator provisioning typos cannot silently break AKA.
- **Redacted `Display` and `Debug`**: Implementing both `fmt::Display` and `fmt::Debug` manually ensures that printing or logging a `SimProfile` displays only `imsi`, `plmn`, `apn`, and `[REDACTED]` placeholders for `k` and `opc`, preventing secret leakage into UART consoles or crash dumps.
- **`Drop` zeroisation**: Scrubs `k` and `opc` unconditionally on drop.
- **`Plmn`**: Converts between `SimProfile` MCC/MNC fields and the 3-byte TBCD serving-network ID (`to_sn_id` / `from_sn_id`), bridged to `stack::traits::PlmnId` via `plmn_to_stack_id` in `sim_adapter.rs`.

### `SimCrypto`, `SoftUsim`, and `ZeroizingKey<N>` (`sim_adapter.rs`)

`rust/openmac-lte/src/sim_adapter.rs` bridges `openmac_lte::sim` onto the protocol engine's `stack::traits`:

- **`ZeroizingKey<const N: usize>`**: Fixed stack wrapper around `[u8; N]` that implements `Drop` via `zeroize_bytes`, ensuring temporary key buffers created during key derivation cannot linger on stack frames after return.
- **`SimCrypto`**: Zero-sized stateless unit struct (`pub struct SimCrypto;`, `#[derive(Clone, Copy, Debug, Default)]`) with no key fields and no `Drop`, implementing `PdcpSecurity` (`crypt_eea2`, `mac_eia2`) and `NasSecurity` (`crypt_nas`, `mac_nas`, `derive_asme`, `derive_nas_keys`, `derive_enb_key`, `derive_as_keys`) directly over `eea2`, `eia2`, and `kdf` while zeroising transient derived key arrays before returning. Long-lived derived cipher and integrity keys are owned and scrubbed on drop by `LteUe`.
- **`SoftUsim`**: Wraps `Milenage`, `imsi`, and 48-bit anti-replay watermark `sqn: u64` (`authenticate_eps(rand, autn, self.sqn)`), implementing `UsimAuth` (`imsi`, `authenticate(&mut self, rand, autn) -> LteResult<AuthOutcome>`). Its `Drop` implementation scrubs `imsi` bytes and resets `sqn`, while `Milenage::Drop` scrubs `AES-128` round keys and `OPc`.

### Binary TLV Wire Layout (`parse_tlv` / `parse_tlv_hex`)

Each entry inside the NVS profile blob (`<= SIM_TLV_MAX_BYTES = 192` bytes) encodes `[ tag (1B) | len (1B) | value (len B) ]` sequentially using `tlv_tag` IDs `1..=9` (`ICCID` through `APN`). Keeping secrets in compact TLV instead of ASCII text cuts NVS flash footprint roughly in half while skipping unknown forward-compatible tags when `len` stays within buffer bounds.

### Public `ts35.207-set1` Test Vector and `lte loopback`

For self-contained hardware and host verification without commercial SIM cards, `lte loopback` (`lte_cli.rs`) constructs a matched pair of `SimProfile` / `SoftUsim` / `FakeEnodeB` instances seeded from the public 3GPP `TS 35.207` Test Set 1 keys, `001-01` PLMN (`3GPP Test`), and an ephemeral local APN. That test vector verifies `Milenage` `f1`–`f5`, `K_ASME`/`K_eNB` derivation, `EEA2`/`EIA2` ciphering, and `SqnWindow` rollover on real silicon while leaving zero live subscriber credentials in firmware images.

### NVS Storage and CLI Argument Scrubbing (`lte_cli.rs`)

On ESP32-S3 (`rust/openmac-app/src/lte_cli.rs`), `cli_handle_lte_sim` implements `lte sim status | save | load [kv] | clear`. Running `lte sim load <kv>` parses secrets into `SimProfile` and scrubs all argument slices starting at index `3` via `zeroize_cli_args`. Calling `lte sim save` serialises the active RAM profile into compact binary TLV (`<= SIM_TLV_MAX_BYTES = 192` bytes) under NVS namespace `NVS_SIM_NS = "openmac_sim"` and key `NVS_SIM_KEY = "profile"`. Scrubbing the parsed argv slices removes raw hex `K`, `OP`, and `OPc` strings from UART/console scratch buffers immediately.

## Internal Constants, Key Parsing Rules, and Standards Verification (`sim_milenage.rs`)

### `Aes128` Key Schedule and `RCON` Constants

`Aes128` implements FIPS 197 AES-128 without heap allocation or static mutable tables:

- **`build_sbox()`**: Evaluates the `GF(2^8)` multiplicative inverse (`x^8 + x^4 + x^3 + x + 1`, `0x11B`) plus the FIPS 197 affine transformation inside a `const fn`, placing the 256-byte forward S-box in flash `.rodata`.
- **`RCON`**: Stores the 10 standard round constants `[0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36]` to expand the 16-byte master key into 11 16-byte round keys (`[u32; 44]` words) inside the struct.
- **`SubBytes` / `ShiftRows` / `MixColumns` / `AddRoundKey`**: Executes encryption forward only (AES-CTR `EEA2`, AES-CMAC `EIA2`, and `Milenage` `f1`–`f5*` require only the forward AES cipher, saving flash by omitting inverse S-box and `InvMixColumns` tables).
- **`Drop`**: Scrubs all 44 `u32` expanded round-key words via volatile writes on drop.

### `Milenage` Rotation Offsets (`r1..r5`) and XOR Constants (`c1..c5`)

Per 3GPP `TS 35.206` Section 4.1, `Milenage` applies fixed bit rotations (`rot(x, r)` cyclic left rotation over 128-bit blocks) and 128-bit XOR masks (`c1..c5`) around `TEMP = AES_K(RAND ^ OPc)`:

| Function | Outputs | Bit rotation `r_i` | XOR constant `c_i` (128-bit hex) |
|---|---|---|---|
| `f1` / `f1*` | `MAC-A` (bytes `0..8`) / `MAC-S` (bytes `8..16`) | `r1 = 64` bits (`8`-byte swap) | `c1 = 0x00...00` (all zeros) |
| `f2` / `f5` | `RES` (`8..16`) / `AK` (`0..6`) | `r2 = 0` bits | `c2 = 0x00...01` (bit `0` set) |
| `f3` | `CK` (`0..16`, cipher key) | `r3 = 32` bits (`4`-byte shift) | `c3 = 0x00...02` (bit `1` set) |
| `f4` | `IK` (`0..16`, integrity key) | `r4 = 64` bits (`8`-byte shift) | `c4 = 0x00...04` (bit `2` set) |
| `f5*` | `AK*` (`0..6`, resync anonymity key) | `r5 = 96` bits (`12`-byte shift) | `c5 = 0x00...08` (bit `3` set) |

`f1` and `f1*` build `IN1 = SQN || AMF || SQN || AMF` (`16` bytes), rotate `(IN1 ^ OPc)` by `r1 = 64`, XOR with `TEMP ^ c1`, encrypt with `AES_K`, and XOR `OPc` once more before slicing `MAC-A` or `MAC-S`. Because `TEMP = AES_K(RAND ^ OPc)` depends only on `RAND`, `f2345` computes `f2`, `f3`, `f4`, and `f5` from one shared `TEMP` encryption plus four AES calls, while `f1` reuses the cached `TEMP` value.

### `SimProfile::parse_kv` Accepted Keys and Validation Rules

`SimProfile::parse_kv` parses line- or whitespace-delimited `key = value` records (`#` comment lines supported, whitespace allowed inside hex keys such as `465b5ce8 b199b49f ...`) regardless of field ordering:

| KV key(s) | Format & validation | Default / Notes |
|---|---|---|
| `imsi` | `6..=15` ASCII decimal digits | Mandatory; non-digits or bad length return `LteError::ParseError` |
| `iccid` | `18..=22` ASCII decimal digits | Optional; validated cleanly when supplied |
| `plmn` or `mcc` + `mnc` | `"001-01"` / `"310-260"` or separate numeric tags | Mandatory; encodes 3-byte `to_sn_id()` TBCD bytes |
| `k` / `ki` | `32` hex characters (`16` bytes) | Mandatory; odd-length or non-hex returns `ParseError` |
| `op` and/or `opc` | `32` hex characters (`16` bytes) | Requires at least one; providing `op` before `k` still computes `opc`; mismatching `op` + `opc` fails `ct_eq` -> `ParseError` |
| `amf` | `4` hex characters (`2` bytes) | Defaults to `DEFAULT_AMF = [0x80, 0x00]` |
| `sqn` | Decimal integer or `0x`-prefixed / raw hex up to 48 bits | Clamped against `SQN_MAX = 0x0000_FFFF_FFFF_FFFF` |
| `apn` | ASCII APN string (`<= 64` bytes) | Stored cleanly inside fixed byte array |

### Official Standards Test Vectors (`tests/sim_milenage.rs`)

The host test suite in `rust/openmac-lte/tests/sim_milenage.rs` cross-checks every primitive against published cryptographic test vectors:

| Test function (`sim_milenage.rs`) | Reference specification & vectors covered |
|---|---|
| `ct_eq_and_zeroize_behaviour` | Constant-time equality across equal, mismatched, and unequal-length slices plus volatile `zeroize` verification |
| `aes128_fips197_and_ts35207_vectors` | FIPS 197 Appendix B cipher vectors plus `TS 35.207` Section 3 Rijndael Test Sets `1` through `6` |
| `aes128_cmac_rfc_4493_all_vectors` | All 4 `RFC 4493` test cases (`0`, `16`, `40`, and `64` bytes) plus streaming byte-by-byte `Aes128Cmac::update` check |
| `sha256_fips_180_4_and_hmac_rfc_4231_vectors` | FIPS 180-4 SHA-256 vectors and all 7 `RFC 4231` HMAC-SHA-256 official test cases |
| `eea2_ts33401_annex_c1_test_sets_1_to_4` | `3GPP TS 33.401` Annex C.1 `128-EEA2` Sets `1..=4` masked bit-accurately down to partial final bytes |
| `eia2_ts33401_annex_c2_byte_aligned_sets_2_and_5` | `3GPP TS 33.401` Annex C.2 `128-EIA2` byte-aligned `MAC-I` vectors (`Sets 2` and `5`) |
| `kdf_ts33401_annex_a_derivation_and_domain_separation` | `TS 33.401` Annex A `K_ASME`, `K_eNB`, and `ALG_TYPE` `0x01..=0x06` domain separation |
| `milenage_ts35207_all_six_test_sets` | All 6 `3GPP TS 35.207` Test Sets (`compute_opc`, `f1`, `f1*`, `f2`, `f3`, `f4`, `f5`, `f5*`) |
| `milenage_auth_failures_and_sqn_resync_window` | Bit tampering (`MAC-A`, `AMF`, `SQN^AK`, `RAND` -> `AuthFailed`), `AUTS` recovery, `SQN_DELTA` (`2^28`), `SQN_MAX + 1`, and `SqnWindow` (`SQN = 0` once + out-of-order `IND` slots within `L = 32`) |
| `sim_profile_kv_tlv_validation_and_redaction` | `op` auto-derivation, `op`/`opc` mismatch detection, KV/TLV hex round-trips, malformed error rejection, and `Display`/`Debug` secret redaction |

### `kdf` Framing (`TS 33.220`) and `sim_adapter.rs` Key Lifecycle

`kdf(key: &[u8], s: &[u8]) -> [u8; 32]` delegates directly to `HmacSha256`, formatting parameter slices `S = FC || P0 || L0 || P1 || L1 ...` with big-endian 2-byte length tags (`u16::to_be_bytes`) per `3GPP TS 33.220` Annex B.2:

```text
3GPP KDF Parameter String Format (TS 33.220 Annex B.2)
┌────────┬────────────────┬──────────┬────────────────┬──────────┐
│ FC(1B) │ P0 (L0 bytes)  │ L0 (2B)  │ P1 (L1 bytes)  │ L1 (2B)  │
└────────┴────────────────┴──────────┴────────────────┴──────────┘
derive_k_asme: FC = 0x10, key = CK || IK (32B), P0 = SN_id (3B), P1 = SQN^AK (6B)
derive_k_enb:  FC = 0x11, key = K_ASME (32B),    P0 = ul_nas_count (4B BE)
derive_alg_key:FC = 0x15, key = parent (32B),    P0 = alg_type (1B), P1 = alg_id (1B)
```

Using explicit `L0` and `L1` length fields prevents canonicalisation collisions between distinct `(P0, P1)` inputs. Meanwhile, `derive_alg_key` assigns unique `alg_type` bytes (`0x01..=0x06`) across NAS, RRC, and user-plane keys so compromising one 16-byte key never exposes sibling keys or `K_ASME` / `K_eNB`.

Inside `sim_adapter.rs`, `ZeroizingKey<const N: usize>` wraps transient key slices in volatile `Drop` guards, `SimCrypto` (unit struct with no internal state or `Drop`) implements `PdcpSecurity` (`crypt_eea2`, `mac_eia2`) and `NasSecurity` (`crypt_nas`, `mac_nas`, and `derive_*` methods scrubbing local key buffers via `zeroize`), and `SoftUsim` tracks `imsi`, `Milenage`, and `sqn: u64`. Dropping `SoftUsim` or `LteUe` runs volatile `zeroize` passes across embedded identities and key arrays, guaranteeing session credentials vanish deterministically at detach, `RLF`, or task teardown.

### Binary TLV Field Bounds (`SimProfile::parse_tlv`)

`SimProfile::parse_tlv` enforces strict tag-length invariants (`<= SIM_TLV_MAX_BYTES = 192`) so corrupted NVS flash blobs fail cleanly with `LteError::ParseError` instead of panicking:

| TLV Tag ID (`tlv_tag`) | Required / max byte length | Validation rule |
| --- | --- | --- |
| `tlv_tag::ICCID` (`1`) | `18..=22` bytes | ASCII decimal digits `'0'..='9'` |
| `tlv_tag::IMSI` (`2`) | `6..=15` bytes | Mandatory; ASCII decimal digits `'0'..='9'` |
| `tlv_tag::PLMN` (`3`) | `3` bytes | 3-byte TBCD `to_sn_id()` decoded via `Plmn::from_sn_id` |
| `tlv_tag::K` (`4`) | `16` bytes exact | Mandatory 128-bit subscriber root key |
| `tlv_tag::OPC` (`5`) | `16` bytes exact | Optional if `OP` (`tag 6`) present; verified via `ct_eq` if both supplied |
| `tlv_tag::OP` (`6`) | `16` bytes exact | Computes `OPc` if `OPC` omitted |
| `tlv_tag::AMF` (`7`) | `2` bytes exact | Defaults to `DEFAULT_AMF = [0x80, 0x00]` if omitted |
| `tlv_tag::SQN` (`8`) | `6` bytes exact | 48-bit big-endian initial `SQN` (`sqn_from_bytes`) |
| `tlv_tag::APN` (`9`) | `1..=64` bytes | Default PDN APN (`MAX_APN_LEN = 64`) |

### `Sha256` and `HmacSha256` Streaming Design

`Sha256` implements `FIPS 180-4` using a `64`-entry `u32` `K` round-constant table in `.rodata` flash and an 8-word state `[u32; 8]` plus a 64-byte internal block buffer. `HmacSha256` pads or hashes arbitrary-length keys (`key.len() > 64` reduces via `sha256(key)`) against `ipad = 0x36` and `opad = 0x5C` blocks, and scrubs inner/outer key pads on `Drop` via `zeroize`. Together with `Aes128`, `Aes128Cmac`, and `Milenage`, the complete `sim` crate uses zero heap allocation and adds zero external crate dependencies to `openmac-lte`.

### `SqnWindow` Mathematical Acceptance Rules

For each incoming `48`-bit `SQN = (SEQ << 5) | IND` (`IND = sqn & 31`, `SEQ = sqn >> 5`):

1. **First-use check**: If `(seen_mask & (1 << ind)) == 0`, slot `ind` has never accepted a challenge; any `SEQ` inside `[0, SQN_DELTA]` relative to `sqn_max` succeeds (`SQN = 0` works once) and sets bit `ind`.
2. **Same-slot strict increase**: If bit `ind` is already set, `seq` must be strictly greater than `slots[ind]` (equal or lower `seq` triggers `SqnSyncFailure`).
3. **Age horizon & forward jump**: Regardless of `IND`, `sqn` is rejected with `SqnSyncFailure` whenever `sqn_max - sqn > SQN_LIMIT_L` (`32` steps behind global maximum) or `sqn - sqn_max > SQN_DELTA` (`2^28` forward jump), returning `AUTS` built from `sqn_max` (`RESYNC_AMF = [0x00, 0x00]`).

### Key Handshake Trace Through `SoftUsim` and `SimCrypto`

Walking one full authentication and cipher activation sequence traces how `sim_adapter.rs` connects `sim/` to `LteUe`:

```text
1. AuthenticationRequest(RAND, AUTN)
   └─ SoftUsim::authenticate(rand, autn) -> LteResult<AuthOutcome>
       ├─ Calls Milenage::authenticate_eps(rand, autn, self.sqn)
       ├─ Checks autn[6] & 0x80 != 0 (EPS separation bit) + constant-time XMAC-A == MAC-A
       └─ Success -> outputs AuthOutcome::Success { res, res_len: 8, ck, ik, sqn_xor_ak }
          └─ SimCrypto::derive_asme(ck, ik, plmn, sqn_xor_ak, out_k_asme) [`FC = 0x10`]

2. NasSecurityModeCommand(cipher_algo, integrity_algo, ksi, replayed_ue_net_cap)
   └─ SimCrypto::derive_nas_keys(k_asme, cipher, integrity, out_k_enc, out_k_int)
   └─ SimCrypto::mac_nas verifies 4-byte MAC over [SN || body] (`SHT = 0x03`)
   └─ SimCrypto::crypt_nas + mac_nas seal NasSecurityModeComplete (`SHT = 0x04`)

3. RrcSecurityModeCommand(cipher_algo, integrity_algo)
   └─ SimCrypto::derive_enb_key(k_asme, ul_nas_count, out_k_enb) [`FC = 0x11`]
   └─ SimCrypto::derive_as_keys(k_enb, cipher, integrity, k_rrc_enc, k_rrc_int, k_up_enc)
   └─ PdcpSrbEntity checks EIA2 MAC-I (`mac_eia2`) without ciphering RrcSecurityModeComplete (`36.331` §5.3.4)
   └─ Enables EEA2 (`crypt_eea2`) on SRB1 immediately after transmitting RrcSecurityModeComplete
```

`ZeroizingKey` guards transient `[u8; N]` EPS key buffers and `MilenageResult::drop` scrubs intermediate `res`, `ck`, `ik`, and `auts` arrays so partial auth failures (`AuthFailed` or `SqnSyncFailure`) scrub temporary stack buffers cleanly when returning from `SoftUsim::authenticate`.

### Supported Algorithm IDs (`EEA0..EEA2`, `EIA0..EIA2`)

`sim/crypto.rs` supports null security (`EEA0 = 0`, `EIA0 = 0`) and AES-128 security (`EEA2 = 2`, `EIA2 = 2`), rejecting `EEA1 = 1` / `EIA1 = 1` (SNOW 3G) and `EEA3` / `EIA3` (ZUC) cleanly with `LteError::Unsupported`:

| Algorithm constant | Spec | Mode / Behaviour in `openmac-lte` |
|---|---|---|
| `EEA0` (`0`) / `EIA0` (`0`) | `TS 33.401` | Null confidentiality (no-op buffer) / null integrity (`0x0000_0000` `MAC-I` on test flows) |
| `EEA1` (`1`) / `EIA1` (`1`) | SNOW 3G | Rejected with `LteError::Unsupported` (`LteUe` does not advertise `EEA1`/`EIA1` bits) |
| `EEA2` (`2`) / `EIA2` (`2`) | AES-128 | Full `128-EEA2` AES-CTR stream cipher + `128-EIA2` AES-CMAC `MAC-I` |

Because `AttachRequest` UE Network Capabilities advertise only `EEA0`/`EEA2` and `EIA0`/`EIA2` support, standards-compliant eNodeBs and MMEs never select `SNOW 3G` or `ZUC` during NAS or AS Security Mode negotiation.

### `SimProfile::parse_kv` Rejection Matrix (`tests/sim_milenage.rs`)

Malformed provisioning inputs fail deterministically with `LteError::ParseError` before any NVS write occurs (`sim_profile_kv_tlv_validation_and_redaction`):

| Invalid input pattern | Returned error | Prevention invariant |
|---|---|---|
| Neither `op` nor `opc` supplied | `LteError::ParseError` | Prevents silent zeroed `OPc` defaults |
| Both `op` and `opc` supplied with `derived_opc != opc` | `LteError::ParseError` | Catches mismatched key pairs at provision time |
| `k` / `ki` shorter than `32` hex digits, odd hex length, or non-hex byte | `LteError::ParseError` | Prevents truncated or garbage AES keys |
| `imsi` shorter than `6` digits (`< MIN_IMSI_LEN`) or non-ASCII-digit | `LteError::ParseError` | Guards BCD encoder (`encode_imsi_eps_id`) |
| Invalid `mcc` / `mnc` or invalid `plmn` syntax | `LteError::ParseError` | Ensures valid 3-byte `to_sn_id()` TBCD binding |

### `SoftUsim` and `SimCrypto` Trait Surface (`sim_adapter.rs`)

`sim_adapter.rs` bridges pure-Rust `sim` primitives onto the protocol state machine via minimal, key-scrubbing adapters:

| Adapter (`sim_adapter.rs`) | Traits implemented | Methods / state protected |
|---|---|---|
| `SoftUsim` | `UsimAuth` + `Drop` | Stores `imsi`, `Milenage`, and 48-bit `sqn: u64`; `Drop` zeroises `imsi` and `sqn` (`Milenage` scrubs `K` and `OPc`) |
| `SimCrypto` | `PdcpSecurity` + `NasSecurity` | Stateless unit struct (`0` B) dispatching `crypt_eea2`/`mac_eia2`, `crypt_nas`/`mac_nas`, and `derive_*` |
| `ZeroizingKey<const N: usize>` | `Drop` | Stack guard calling volatile `zeroize_bytes` when transient `CK`, `IK`, `K_ASME`, or `K_eNB` buffers leave scope |
| `plmn_to_stack_id(&Plmn)` | Pure converter | Translates `sim::profile::Plmn` directly into `stack::traits::PlmnId` |

### Static Stack Footprint of `sim` Cryptographic Contexts

Every primitive in `openmac_lte::sim::crypto` runs cleanly inside ESP32-S3 task stacks without heap allocation:

| Struct (`sim/crypto.rs`) | Embedded stack / state bytes | Flash `.rodata` dependencies |
|---|---|---|
| `Aes128` | `176` B (`[u32; 44]` round keys, scrubbed on `Drop`) | `SBOX` (`256` B), `RCON` (`10` B) |
| `Aes128Cmac` | `~224` B (`Aes128` + `k1`, `k2`, `state`, `buf`, `pos`) | Uses `Aes128` tables (`0` extra `.rodata`) |
| `Sha256` | `~108` B (`state: [u32; 8]`, `buf: [u8; 64]`, `len: u64`, `pos`) | `64 x u32` round constants (`256` B) |
| `HmacSha256` | `~240` B (inner + outer `Sha256` + key pads, zeroised on `Drop`) | Uses `Sha256` tables |
| `Milenage` | `~368` B (`Aes128`, `opc: [u8; 16]`, scrubbed on `Drop`) | Uses `Aes128` tables |
