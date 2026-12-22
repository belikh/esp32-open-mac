---
title: NAS EMM, ESM, Security Envelopes, and PLMN Lookup
summary: 3GPP TS 24.301 EPS Mobility and Session Management codecs, 4-byte EIA2 MAC and EEA2 NAS security wrapping, PCO bearer extraction, GSM-7/UCS-2 network names, and the 45-entry PLMN operator registry.
section: lte
order: 60
icon: globe
---

`openmac_lte::stack::nas` and `openmac_lte::stack::plmn` implement the LTE Non-Access Stratum control plane (`3GPP TS 24.301`) and operator registry inside fixed static buffers with zero heap allocation. Every attach, authentication, security mode, bearer activation, detach, tracking-area update, and operator-name decode executes inside `NAS_WORK_MAX = 260` bytes of stack or scratch storage.

For how [[term:RRC]] transports `NasContainer` payloads across `SRB1` and `SRB2`, read [[lte/rrc-uper-codecs]]. For `Milenage` authentication and `K_ASME` / `K_NAS_*` derivation invoked during [[term:EMM]] handshakes, read [[lte/softsim-and-crypto]].

## Protocol Discriminators, Security Headers, and Bounds

Every LTE [[term:NAS]] message starts with a 1-byte protocol discriminator and security header nibble (`TS 24.301` Section 9.2):

```text
Byte 0 (Plain NAS Message, SHT = 0x00)
┌───────────────────────────┬───────────────────────────┐
│ EPS Bearer ID / SHT=0x00  │ Protocol Discriminator    │
│ (4 bits; 0x0 for EMM)     │ (0x7 = EMM, 0x2 = ESM)    │
└───────────────────────────┴───────────────────────────┘

Bytes 0..6 (Security Protected EMM Message, SHT = 0x01..=0x04)
┌───────────────────────────┬───────────────────────────┐
│ Security Header Type (4b) │ PD_EMM (0x7)              │  Byte 0
├───────────────────────────┴───────────────────────────┤
│ 32-bit NAS Message Authentication Code (MAC, EIA2)    │  Bytes 1..5
├───────────────────────────────────────────────────────┤
│ 8-bit NAS Sequence Number (SN, low 8 bits of COUNT)   │  Byte 5
├───────────────────────────────────────────────────────┤
│ Plain or EEA2-Ciphered Inner NAS PDU                  │  Bytes 6..N
└───────────────────────────────────────────────────────┘
```

### Constants and Capacity Caps (`stack/nas.rs`)

| Constant | Value | Purpose |
|---|---|---|
| `PD_ESM` | `0x02` | EPS Session Management protocol discriminator (`TS 24.007`) |
| `PD_EMM` | `0x07` | EPS Mobility Management protocol discriminator |
| `SHT_PLAIN` | `0x00` | Unprotected plain NAS message (`SN` and `MAC` absent) |
| `SHT_INTEGRITY_PROTECTED` | `0x01` | Integrity-protected only (`EIA2` `MAC` verified, payload plaintext) |
| `SHT_INTEGRITY_AND_CIPHERED` | `0x02` | Integrity-protected (`EIA2`) and ciphered (`EEA2`) under active keys |
| `SHT_INTEGRITY_NEW_EPS_CTX` | `0x03` | Integrity-protected with new EPS security context (`NasSecurityModeCommand`) |
| `SHT_INTEGRITY_CIPHERED_NEW_EPS_CTX` | `0x04` | Integrity-protected and ciphered with new EPS context (`NasSecurityModeComplete`) |
| `EMM_CAUSE_MAC_FAILURE` | `20` | USIM `Milenage` `XMAC != MAC` rejection cause in `AuthenticationFailure` |
| `EMM_CAUSE_SYNCH_FAILURE` | `21` | USIM `SQN` window rejection cause carrying 14-octet `AUTS` |
| `MAX_APN_LEN` | `64` | Maximum Access Point Name length in ASCII or DNS-label encoding |
| `MAX_ESM_LEN` | `160` | Embedded `ESM Message Container` capacity inside `AttachRequest` / `AttachAccept` |
| `MAX_NETWORK_NAME_LEN` | `64` | Maximum decoded operator full/short name bytes in `EmmInformation` |
| `NAS_WORK_MAX` | `260` | Fixed working buffer size for `wrap_nas_security` / `unwrap_nas_security` |

## NAS Security Envelope (`wrap_nas_security` / `unwrap_nas_security`)

`wrap_nas_security` and `unwrap_nas_security` mediate all ciphering and integrity checks through the `NasSecurity` trait (`stack/traits.rs`), keeping `nas.rs` independent of specific cipher primitives:

1. **Plain messages (`SHT_PLAIN = 0x00`)**: `wrap_nas_security` passes the plain NAS PDU directly without appending a 5-byte `MAC || SN` header. `unwrap_nas_security` accepts plain messages only for initial unprotected EMM exchanges (`IdentityRequest`, `AuthenticationRequest`, `AttachReject`, `DetachRequest`, or plain pre-context `NasSecurityModeCommand` when testing plain lab flows); post-security unprotected PDUs are rejected cleanly at the `LteUe` state gate.
2. **Integrity-only messages (`SHT = 0x01` and `SHT = 0x03`)**: `wrap_nas_security` writes `[ (sht << 4) | PD_EMM, 0, 0, 0, 0, sn ]`, appends the plain NAS PDU starting at offset `6`, computes the 4-byte `EIA2` NAS `MAC` over `[sn || inner_pdu]` using `NasSecurity::mac_nas(algo, count, 0, dir, ...)` (`bearer = 0` per `TS 33.401` Section B.2.1), and patches bytes `1..5`.
3. **Integrity + ciphered messages (`SHT = 0x02` and `SHT = 0x04`)**: `wrap_nas_security` encrypts bytes `6..N` in place using `NasSecurity::crypt_nas(algo, count, 0, dir, ...)` (`EEA2`, `bearer = 0`) **before** computing the 4-byte `EIA2` `MAC` over `[sn || ciphertext]`. Notice this order is the **inverse** of PDCP SRB ordering: LTE NAS applies cipher-then-MAC (`Enc` then `Int`), whereas LTE PDCP SRBs apply MAC-then-cipher (`Int` then `Enc`).
4. **Sequence wrapping and verification failure**: `unwrap_nas_security` derives candidate `COUNT` from the 8-bit `SN` and the caller's 24-bit uplink/downlink `nas_count` overflow bits, verifies the 4-byte `MAC` via `EIA2`, and only decrypts bytes `6..N` after `MAC` validation succeeds. On `MAC` mismatch, `unwrap_nas_security` returns `LteError::AuthFailed` without mutating caller `COUNT` state.

```text
NAS Envelope vs PDCP SRB Protection Order
NAS  (TS 24.301):  Encrypt(plain_nas) -> Compute MAC(SN || ciphered_nas)
PDCP (TS 36.323):  Compute MAC-I(HDR || plain_sdu) -> Encrypt(plain_sdu || MAC-I)
```

### NAS `COUNT` Estimation and Overflow Tracking

LTE NAS messages carry only an 8-bit `SN` (`0..=255`) inside bytes `5` of a security-protected envelope, while `EIA2` and `EEA2` require a full 24-bit `COUNT` (`(overflow << 8) | SN`, `TS 33.401` Section 4.4.3.1):

1. `wrap_nas_security` uses the caller's outgoing `ul_nas_count` directly, increments it monotonically per protected message, and wraps only the 8-bit `SN` field on the wire while preserving the upper 16 overflow bits across `256`-message rollovers.
2. `unwrap_nas_security` estimates the 24-bit `COUNT` overflow epoch from the received 8-bit `SN` relative to `dl_nas_count`, handling `255 -> 0` wrap boundaries cleanly. It validates the 4-byte `EIA2` `MAC` first and commits `dl_nas_count` only after authentication succeeds.
3. Passing a corrupted or spoofed ciphertext returns `LteError::AuthFailed` with zero mutation to `dl_nas_count`, blocking counter-desynchronisation denial-of-service attempts.

`SHT_INTEGRITY_NEW_EPS_CTX` (`0x03`) and `SHT_INTEGRITY_CIPHERED_NEW_EPS_CTX` (`0x04`) signal transitions across an NAS Security Mode Command handshake. When the network transmits `NasSecurityModeCommand`, it sets `SHT = 0x03` so the UE validates the message using the newly derived `K_NAS_int` before ciphering begins. When the UE replies with `NasSecurityModeComplete`, it uses `SHT = 0x04` so both `K_NAS_int` and `K_NAS_enc` protect the confirmation payload carrying the full `IMEISV` or security capabilities.

## EMM Message Catalogue and Structs

`NasMessage` encapsulates every supported [[term:EMM]] and [[term:ESM]] control message decoded or emitted by `LteUe` and `FakeEnodeB`:

| Message ID | Variant / Struct | Direction | Security context rules & fields |
|---|---|---|---|
| `0x41` | `MSG_ATTACH_REQUEST` (`AttachRequest`) | UL | EPS attach type, `KSI`, EPS Mobile ID (IMSI or `Guti`), UE network capabilities, embedded `ESM` container (`PdnConnectivityRequest`) |
| `0x42` | `MSG_ATTACH_ACCEPT` (`AttachAccept`) | DL | EPS attach result, `T3412` value, `TAI` list, embedded `ESM` container (`ActivateDefaultEpsBearerContextRequest`), optional `Guti` (`0x50`) |
| `0x43` | `MSG_ATTACH_COMPLETE` (`AttachComplete`) | UL | Embedded `ESM` container (`ActivateDefaultEpsBearerContextAccept`) |
| `0x44` | `MSG_ATTACH_REJECT` (`AttachReject`) | DL | `EMM` cause byte + optional `ESM` reject container |
| `0x45` | `MSG_DETACH_REQUEST` (`DetachRequest`) | UL / DL | Switch-off flag + detach type + `KSI` + `Guti` or IMSI |
| `0x48` | `MSG_TAU_REQUEST` (`TauRequest`) | UL | Update type (`TA updating`), `KSI`, old `Guti`, last visited `TAI` |
| `0x49` | `MSG_TAU_ACCEPT` (`TauAccept`) | DL | Update result, optional `T3412`, optional new `Guti`, optional `TAI` list |
| `0x4A` | `MSG_TAU_COMPLETE` (`TauComplete`) | UL | Empty body acknowledgement confirming `Guti` reallocation |
| `0x52` | `MSG_AUTHENTICATION_REQUEST` (`AuthenticationRequest`) | DL | `KSI_ASME`, 16-byte `RAND`, 16-byte `AUTN` (`SQN ^ AK || AMF || MAC`) |
| `0x53` | `MSG_AUTHENTICATION_RESPONSE` (`AuthenticationResponse`) | UL | 4..16-byte `RES` parameter (`Milenage` returns 8-byte `RES`) |
| `0x55` | `MSG_IDENTITY_REQUEST` (`IdentityRequest`) | DL | Requested identity type (`IMSI`, `IMEI`, `IMEISV`, `TMSI`) |
| `0x56` | `MSG_IDENTITY_RESPONSE` (`IdentityResponse`) | UL | BCD-packed `IMSI`, `IMEI`, or `IMEISV` mobile identity |
| `0x5C` | `MSG_AUTHENTICATION_FAILURE` (`AuthenticationFailure`) | UL | `EMM` cause (`20` MAC failure, `21` Synch failure) + optional 14-byte `AUTS` |
| `0x5D` | `MSG_SECURITY_MODE_COMMAND` (`NasSecurityModeCommand`) | DL | Selected `cipher_algo` + `integrity_algo`, `ksi`, `replayed_ue_net_cap`, `replayed_ue_net_cap_len` |
| `0x60` | `MSG_EMM_STATUS` (`EmmStatus`) | UL / DL | Diagnostic `EMM` cause code |
| `0x61` | `MSG_EMM_INFORMATION` (`EmmInformation`) | DL | Optional full/short network name (`GSM-7` / `UCS-2`), local time zone, universal time |

### `NasSecurityModeCommand` Replay Verification

`NasSecurityModeCommand` prevents bidding-down attacks on cryptographic algorithms per `3GPP TS 24.301` Section 5.4.3.4:

```rust
pub struct NasSecurityModeCommand {
    pub cipher_algo: CipherAlgo,
    pub integrity_algo: IntegrityAlgo,
    pub ksi: u8,
    pub replayed_ue_net_cap: [u8; 13],
    pub replayed_ue_net_cap_len: u8,
}
```

When `LteUe` receives `NasSecurityModeCommand`, it compares `replayed_ue_net_cap[..replayed_ue_net_cap_len]` byte-for-byte against the exact UE network capability octets transmitted earlier inside `AttachRequest`. If an active intermediary alters `AttachRequest` capabilities to force weaker ciphering (`EEA0`), the eNodeB or MME echo in `replayed_ue_net_cap` mismatches the UE's local copy, causing `LteUe` to reject the command instead of activating compromised NAS keys.

Notice the distinction from `RrcSecurityModeCommand` (`stack/uper.rs`): `NasSecurityModeCommand` carries `ksi` and `replayed_ue_net_cap`, operates at `EMM` (`0x5D`), and activates `K_NAS_int` and `K_NAS_enc`, whereas `RrcSecurityModeCommand` carries only AS `cipher_algo` and `integrity_algo` over `SRB1` and activates `K_RRC_int`, `K_RRC_enc`, and `K_UP_enc`.

### Attach and Authentication Sequence Mechanics

```text
Attach and Authentication Exchange Sequence (EMM + Piggybacked ESM)
UE (LteUe / stack::nas)                     Network (MME / FakeEnodeB)
  │                                               │
  ├─ AttachRequest (IMSI/Guti, KSI, Caps) ───────>│
  │   └─ ESM: PdnConnectivityRequest (APN, IPv4)  │
  │                                               │
  │<── AuthenticationRequest (KSI, RAND, AUTN) ───┤
  ├─ SoftUsim::authenticate_eps(RAND, AUTN)       │
  │   ├─ Success -> AuthenticationResponse(RES) ─>│
  │   ├─ MAC fail -> AuthenticationFailure(20) ──>│
  │   └─ SQN sync -> AuthenticationFailure(21,AUTS)>│
  │                                               │
  │<── NasSecurityModeCommand (SHT=0x03, KSI,     │
  │      Cipher/Int algos, Replayed UE Net Caps) ─┤
  ├─ Verify replayed_ue_net_cap + MAC             │
  ├─ NasSecurityModeComplete (SHT=0x04) ─────────>│
  │                                               │
  │<── AttachAccept (SHT=0x02, Guti, TAI list) ───┤
  │    └─ ESM: ActivateDefaultEpsBearerContextReq │
  │         (QCI=9, IPv4, PCO: DNS1, GW, MTU)     │
  ├─ AttachComplete (SHT=0x02) ──────────────────>│
  │    └─ ESM: ActivateDefaultEpsBearerContextAcc │
```

Beyond the attach and bearer setup handshake, `stack/nas.rs` supports `IdentityRequest` / `IdentityResponse` (used when an MME requests IMSI after an unknown `Guti`), `TauRequest` / `TauAccept` / `TauComplete` (tracking area updates), `DetachRequest` (UE-initiated or network-initiated tear-down), and `EmmStatus` diagnostics.

When `AuthenticationRequest` fails inside `SoftUsim::authenticate_eps`, `LteUe` emits `AuthenticationFailure` (`0x5C`) branching by failure reason:

- `EMM_CAUSE_MAC_FAILURE` (`20`): Signals that the network `MAC-A` failed verification against subscriber key `K` and omits any resynchronisation IE, preserving existing keys.
- `EMM_CAUSE_SYNCH_FAILURE` (`21`): Attaches the 14-octet `AUTS` parameter (`SQN_MS ^ AK* || MAC-S`) produced by `Milenage`, letting the HSS re-align its `SQN` window and reissue `AuthenticationRequest`.

## Mobile Identity, GUTI, and Network Name Codecs

`stack/nas.rs` implements compact binary BCD, TBCD, GSM 7-bit packed, UCS-2, and DNS-label helpers required by LTE NAS Information Elements (`IEs`).

### BCD IMSI and `Guti` (`0xF6`) Encoding

- **`encode_bcd_mobile_id` / `decode_bcd_mobile_id` and `encode_imsi_eps_id` / `decode_imsi_eps_id`**: Pack 6-to-15 ASCII IMSI digits into nibbles (`TS 24.301` Section 9.9.3.12). Byte `0` stores `[ digit_1 (4b) | odd_even_flag (1b) | type_of_id = 1 (3b) ]`. Subsequent octets pack two BCD digits per byte (`low nibble = earlier digit, high nibble = later digit`). An even IMSI length pads the final high nibble with `0xF`, whereas an odd IMSI length fills every nibble completely.
- **`Guti` (`11` bytes, `0xF6` format)**: Encodes the 11-byte EPS Globally Unique Temporary Identifier (`type = 6` `GUTI`, `0xF6` header byte, 3-byte TBCD `PlmnId`, 2-byte big-endian `MMEGI`, 1-byte `MMEC`, and 4-byte `M-TMSI`). `AttachAccept` can allocate an optional `Guti` so subsequent `TauRequest` or re-attach flows identify the UE without transmitting its permanent IMSI over the air.

```text
11-Byte EPS GUTI Mobile Identity (0xF6 Header Format)
Byte 0:      [ 0xF6 ]  (spare/odd-even=0xF | type_of_id=6 GUTI)
Bytes 1..4:  [ MCC2|MCC1 | MNC3/F|MCC3 | MNC2|MNC1 ] (3B TBCD PLMN)
Bytes 4..6:  [ MMEGI (2B big-endian) ]
Byte 6:      [ MMEC (1B) ]
Bytes 7..11: [ M-TMSI (4B big-endian) ]
```

### `EmmInformation` Network Name Decoding (`GSM-7` and `UCS-2`)

When an MME sends `EmmInformation` (`0x61`), full and short network name IEs store operator strings using 7-bit packed GSM default alphabet (`coding_scheme = 0`) or 16-bit big-endian UCS-2 (`coding_scheme = 1`). A 1-byte header precedes the string with extension bit, coding scheme, CI flag, and 3-bit spare-bits count:

- `encode_gsm7_packed` / `decode_gsm7_packed`: Packs 7-bit septets across consecutive octets (`TS 23.038` Section 6.1.2.1), using the 3-bit spare-bits count in the Network Name header to discard trailing padding bits in the final byte instead of emitting spurious `@` (`0x00`) characters.
- `decode_network_name_ie`: Selects `GSM-7` decoding when `coding_scheme == 0` or converts big-endian UCS-2 code units to UTF-8 when `coding_scheme == 1`, clamping output safely to `MAX_NETWORK_NAME_LEN = 64`.

```text
GSM 7-Bit Septet Packing Across Octet Boundaries (TS 23.038)
Septet 0: bits 6..0 -> Byte 0 bits 6..0
Septet 1: bit 0     -> Byte 0 bit 7;   bits 6..1 -> Byte 1 bits 5..0
Septet 2: bits 1..0 -> Byte 1 bits 7..6; bits 6..2 -> Byte 2 bits 4..0
```

## ESM Session Messages and Protocol Configuration Options (PCO)

EPS Session Management (`PD_ESM = 0x02`) piggybacks inside `AttachRequest`, `AttachAccept`, and `AttachComplete` via `ESM Message Container` octets, allowing LTE to authenticate and bring up the default IPv4 PDN bearer in one round trip instead of two separate handshakes.

| Message ID | Struct | Key fields |
|---|---|---|
| `0xD0` (`MSG_PDN_CONNECTIVITY_REQUEST`) | `PdnConnectivityRequest` | Procedure Transaction ID (`PTI`), Request Type (`Initial attach = 1`), PDN Type (`IPv4 = 1`), optional `APN`, `PCO` (`DNS` request containers) |
| `0xC1` (`MSG_ACTIVATE_DEFAULT_BEARER_REQ`) | `ActivateDefaultEpsBearerContextRequest` | Linked EPS Bearer ID (`5..=15`), `PTI`, `QCI = 9` EPS QoS, decoded `APN`, PDN Address (`IPv4`, 4 bytes), `PCO` (`0x27`) extracted `dns1`, `gw`, and `mtu` |
| `0xC2` (`MSG_ACTIVATE_DEFAULT_BEARER_ACCEPT`) | `ActivateDefaultEpsBearerContextAccept` | EPS Bearer ID (`5..=15`) + `PTI` echo confirming user-plane readiness |

### DNS-Label APN Encoding

In `3GPP TS 24.301` Section 9.9.4.1, Access Point Names use RFC 1035 DNS length-prefixed labels rather than dot-separated ASCII strings. `encode_apn_dns_labels` splits `"telstra.iph"` into `[7, b't', ..., b'a', 3, b'i', b'p', b'h']`, rejecting labels `> 63` bytes or empty components, while `decode_apn_dns_labels` restores dot-delimited strings within `MAX_APN_LEN = 64`.

### Protocol Configuration Options (`IEI 0x27`)

Inside `ActivateDefaultEpsBearerContextRequest`, the optional `PCO` IE (`IEI = 0x27`) begins with `[ ext=1 | spare(4b)=0 | config_protocol=0 (PPP for IP) ]`, followed by a sequence of `(Container ID: u16, Len: u8, Body: [u8; Len])` records. `ActivateDefaultEpsBearerContextRequest::decode` scans container IDs and extracts IPv4 bearer networking parameters consumed by `BearerInfo` and `lte0`:

| Container ID | Meaning extracted in `nas.rs` | Destination field |
|---|---|---|
| `0x000D` | IPv4 Primary DNS Server Address (`4` bytes) | `BearerInfo::dns1` |
| `0x000A` | IPv4 Gateway Address container (`4` bytes) | `BearerInfo::gw` |
| `0x0010` | IPv4 Link MTU (`2` bytes big-endian) | `BearerInfo::mtu` (defaults to `1500` if omitted) |

`ActivateDefaultEpsBearerContextRequest::decode` scans container IDs and skips unknown vendor or protocol records inside `0x27` safely by advancing past each `(id, len)` pair without aborting attach decoding. If `0x000A` is absent, `BearerInfo::gw` retains `[0, 0, 0, 0]` so `lte0` can fall back cleanly, while `0x000D` populates `BearerInfo::dns1` directly.

## PLMN Representation and the 45-Entry Operator Registry

`rust/openmac-lte/src/stack/traits.rs` defines `PlmnId::new(mcc: [u8; 3], mnc: [u8; 3], mnc_len: u8)` with TBCD byte encoding (`encode_tbcd` / `decode_tbcd` per `TS 24.008` Section 10.5.1.13). In LTE NAS messages and `Guti` headers, a 3-byte PLMN packs digits `[MCC2 | MCC1]`, `[MNC3_or_F | MCC3]`, and `[MNC2 | MNC1]`. A 2-digit MNC (`mnc_len = 2`, such as Australian carriers) sets the high nibble of byte `1` to `0xF` (ignoring `mnc[2]`), whereas a 3-digit MNC (`mnc_len = 3`) stores `MNC3` there instead so 2-digit `01` and 3-digit `001` remain distinct.

`rust/openmac-lte/src/stack/plmn.rs` maps `&PlmnId` descriptors via `OPERATOR_TABLE: &[OperatorInfo]` (`45` entries), `lookup_operator(plmn: &PlmnId) -> Option<OperatorInfo>` (returning `OperatorInfo` by value), and zero-heap `format_plmn_label(&plmn, &mut out_buf) -> usize`:

### `OPERATOR_TABLE` Complete Coverage (`45` Entries)

| Region / Group | Operators covered in `OPERATOR_TABLE` |
|---|---|
| Australia | Telstra (`505-01`, `505-71`, `505-72`), Optus (`505-02`, `505-90`), Vodafone (`505-03`), Hutchison (`505-06`), AAPT (`505-14`) |
| New Zealand | One NZ (`530-01`), Spark (`530-05`), 2degrees (`530-24`) |
| United States | T-Mobile (`310-260`), AT&T (`310-410`), Verizon (`311-480`), FirstNet (`313-100`) |
| United Kingdom | O2 (`234-10`), Vodafone (`234-15`), Three (`234-20`), EE (`234-30`, `234-33`) |
| Canada | Telus (`302-220`), Freedom Mobile (`302-490`), Bell (`302-610`), Rogers (`302-720`) |
| Germany | Telekom (`262-01`), Vodafone (`262-02`), O2 (`262-03`, `262-07`) |
| France | Orange (`208-01`), SFR (`208-10`), Free Mobile (`208-15`), Bouygues Telecom (`208-20`) |
| Japan | NTT Docomo (`440-10`), Rakuten Mobile (`440-11`), SoftBank (`440-20`), KDDI au (`440-50`, `440-51`) |
| Singapore | Singtel (`525-01`), M1 (`525-03`), StarHub (`525-05`), Simba (`525-10`) |
| 3GPP Test & Lab | `001-01` (`Test (3GPP/srsRAN)`), `001-001` (`Test (3GPP)`), `999-70` (`Open5GS Lab`), `999-99` (`Private Lab`) |

`lookup_operator(&plmn)` ignores `mnc[2]` when `mnc_len == 2`, preserving exact distinction between 2-digit `001-01` and 3-digit `001-001` 3GPP test networks when formatted via `format_plmn_label(&plmn, &mut buf)` (for example `"505-01 (Telstra, AU)"`). Unknown PLMNs (`lookup_operator(&plmn) == None`) format as bare MCC-MNC strings (`"505-99"`) without failing `lte scan` or `lte attach`.

## Error Handling and Wire-Validation Rules

`stack/nas.rs` checks slice length, protocol discriminator, header length, and IE length prefixes before copying any field, mapping every malformed payload to `LteError`:

| Condition | Returned error | Stack module behaviour |
|---|---|---|
| Input slice shorter than fixed EMM/ESM header (`< 2` or `< 6` bytes) | `LteError::BufferTooShort` | Rejects PDU before reading message type or `SN` |
| Unsupported or mismatched protocol discriminator (`!= PD_EMM` / `!= PD_ESM`) | `LteError::Unsupported` | Prevents cross-layer confusion between EMM and ESM decoders |
| Truncated `IMSI`, `Guti`, `APN`, `PCO`, or `ESM` container length | `LteError::ParseError` / `BufferTooShort` | Prevents out-of-bounds reads or partial bearer state writes |
| `EIA2` NAS `MAC` check failure in `unwrap_nas_security` | `LteError::AuthFailed` | Preserves current `nas_count` and rejects spoofed or mis-keyed frames |
| `replayed_ue_net_cap` mismatch in `NasSecurityModeCommand` | `LteError::AuthFailed` | Blocks cipher/integrity algorithm downgrade by intermediate relays |
| Output buffer overflow during `AttachRequest` / `wrap_nas_security` | `LteError::BufferTooSmall` / `InvalidArg` | Enforces `NAS_WORK_MAX = 260` and `MAX_ESM_LEN = 160` caps safely |

## Detailed IE Framing and Standards Verification (`rrc_nas_3gpp.rs`)

### `AttachRequest` and `AttachAccept` Optional IE Handling

Commercial networks vary significantly in which optional Information Elements appear inside `AttachRequest` (`0x41`) and `AttachAccept` (`0x42`). `stack/nas.rs` parses fixed mandatory headers first (`EPS Attach Result`, `T3412`, `TAI List`, `ESM Message Container`) and then scans trailing optional TLV/TV IEs cleanly without requiring a fixed IE subset:

- **`AttachRequest` (`0x41`)**: Encodes `[ EPS Attach Type (4b) | NAS KSI (4b) ]`, EPS Mobile Identity (`encode_imsi_eps_id` or 11-byte `Guti`), UE Network Capability (`EEA0/1/2` + `EIA0/1/2` support masks, mirrored later by `NasSecurityModeCommand::replayed_ue_net_cap`), and the `ESM` message container carrying `PdnConnectivityRequest`.
- **`AttachAccept` (`0x42`)**: Decodes `T3412` GPRS timer, Tracking Area Identity (`TAI`) list, embedded `ActivateDefaultEpsBearerContextRequest`, and optional trailing IEs (`Guti` `0xF6`, `PLMN List`, `Emergency Number List`, `EPS Network Feature Support`, or `Additional Update Result`), skipping unknown optional TLV/TV tags by length descriptor.
- **`TauRequest` (`0x48`) / `TauAccept` (`0x49`) / `TauComplete` (`0x4A`)**: Handles `Guti` and `TAI` updates when moving tracking areas or testing mobility procedures (`rrc_nas_3gpp.rs`).
- **`IdentityRequest` (`0x55`) / `IdentityResponse` (`0x56`)**: Replies with BCD-packed `IMSI`, `IMEI`, or `IMEISV` when the MME challenges an unrecognised temporary identity.
- **`AttachReject` (`0x44`) / `DetachRequest` (`0x45`)**: Extracts the `EMM` cause code so `LteUe` and `LteModem` release session keys cleanly and trigger `T3411` or `Idle` recovery.

### `Guti`, `EmmInformation`, and `rrc_nas_3gpp.rs` Coverage

Host integration tests in `rust/openmac-lte/tests/rrc_nas_3gpp.rs` and `rust/openmac-lte/tests/stack_loopback.rs` validate wire conformance across commercial edge cases:

- **PLMN formatting (`plmn_directory_lookup_and_zero_heap_formatting`)**: Verifies all regional carriers in `OPERATOR_TABLE` plus `001-01`, `001-001`, `999-70`, and `999-99`, confirms zero-allocation `format_plmn_label(&plmn, &mut buf)` formatting, and ensures 2-digit MNC lookups ignore dirty padding in `mnc[2]`.
- **`EmmInformation` GSM-7 & UCS-2 (`encode_gsm7_packed` / `decode_network_name_ie`)**: Verifies full-name and short-name septet packing across arbitrary byte boundaries (no phantom `@` characters from trailing spare bits) as well as big-endian UCS-2 UTF-16 conversion, feeding live operator strings into `LteModem::operator_name()`.
- **`TS 23.003` DNS-label APN wire format (`nas_apn_dns_label_wire_format_ts23003`)**: Asserts exact length-prefixed DNS label bytes on wire encode/decode and rejection of malformed multi-dot or oversized labels.
- **Security envelope & replay rules (`nas_codecs_and_security_wrapper`)**: Tests plain vs integrity-only (`SHT = 0x01`/`0x03`) vs integrity-plus-ciphered (`SHT = 0x02`/`0x04`) envelopes, 8-bit `SN` wraparound into 24-bit `COUNT`, `AuthFailed` counter preservation on MAC tampering, and null-cipher (`EEA0`/`EIA0`) fallback tests.

### Complete EMM/ESM Message Type Registry (`stack/nas.rs`)

| Hex constant | Symbol (`stack/nas.rs`) | Protocol (`PD`) | Purpose |
|---|---|---|---|
| `0x41` | `MSG_ATTACH_REQUEST` | `PD_EMM` (`0x07`) | Initial EPS attach with IMSI/`Guti` + UE caps + `PdnConnectivityRequest` |
| `0x42` | `MSG_ATTACH_ACCEPT` | `PD_EMM` (`0x07`) | Attach grant + `TAI` list + `T3412` + optional `Guti` + `ActivateDefaultEpsBearerContextRequest` |
| `0x43` | `MSG_ATTACH_COMPLETE` | `PD_EMM` (`0x07`) | Confirms attach + `ActivateDefaultEpsBearerContextAccept` |
| `0x44` | `MSG_ATTACH_REJECT` | `PD_EMM` (`0x07`) | Attach failure reporting `EMM` cause byte |
| `0x45` | `MSG_DETACH_REQUEST` | `PD_EMM` (`0x07`) | UE or MME detach request (`switch_off` flag + detach type) |
| `0x48` | `MSG_TAU_REQUEST` | `PD_EMM` (`0x07`) | Tracking Area Update carrying old `Guti` + last visited `TAI` |
| `0x49` | `MSG_TAU_ACCEPT` | `PD_EMM` (`0x07`) | TAU confirmation with optional reallocated `Guti` and `TAI` list |
| `0x4A` | `MSG_TAU_COMPLETE` | `PD_EMM` (`0x07`) | UE confirmation after `Guti` reallocation in `TAU` |
| `0x52` | `MSG_AUTHENTICATION_REQUEST` | `PD_EMM` (`0x07`) | HSS `KSI_ASME`, `RAND` (`16 B`), `AUTN` (`16 B`) |
| `0x53` | `MSG_AUTHENTICATION_RESPONSE` | `PD_EMM` (`0x07`) | USIM `RES` (`8 B` for `Milenage`) |
| `0x55` | `MSG_IDENTITY_REQUEST` | `PD_EMM` (`0x07`) | Network identity query (`IMSI`, `IMEI`, `IMEISV`, `TMSI`) |
| `0x56` | `MSG_IDENTITY_RESPONSE` | `PD_EMM` (`0x07`) | BCD-encoded identity reply |
| `0x5C` | `MSG_AUTHENTICATION_FAILURE` | `PD_EMM` (`0x07`) | `EMM_CAUSE_MAC_FAILURE` (`20`) or `EMM_CAUSE_SYNCH_FAILURE` (`21` + `AUTS`) |
| `0x5D` | `MSG_SECURITY_MODE_COMMAND` | `PD_EMM` (`0x07`) | Selects `EEA`/`EIA`, `ksi`, and verifies `replayed_ue_net_cap` |
| `0x60` | `MSG_EMM_STATUS` | `PD_EMM` (`0x07`) | Peer protocol diagnostic `EMM` cause report |
| `0x61` | `MSG_EMM_INFORMATION` | `PD_EMM` (`0x07`) | Live operator full/short name (`GSM-7` / `UCS-2`) and time zone |
| `0xC1` | `MSG_ACTIVATE_DEFAULT_BEARER_REQ` | `PD_ESM` (`0x02`) | `QCI = 9` default bearer `IPv4` + `PCO` (`0x27`: `DNS1`, `GW`, `MTU`) |
| `0xC2` | `MSG_ACTIVATE_DEFAULT_BEARER_ACCEPT` | `PD_ESM` (`0x02`) | Confirms default EPS bearer activation (`PTI` + `EBI`) |
| `0xD0` | `MSG_PDN_CONNECTIVITY_REQUEST` | `PD_ESM` (`0x02`) | Requests `IPv4` PDN connection with DNS-label `APN` |

### TBCD `PlmnId` Byte-Packing Examples (`encode_tbcd` / `decode_tbcd`)

`encode_tbcd` packs each 3-digit `MCC` and 2-digit or 3-digit `MNC` into 3 network bytes using 24.008 nibble swaps (`[MCC2|MCC1]`, `[MNC3_or_F|MCC3]`, `[MNC2|MNC1]`):

```text
2-Digit MNC Example: Telstra 505-01 (mnc_len = 2)
  Byte 0 = 0x05  (MCC2=0 | MCC1=5)
  Byte 1 = 0xF5  (MNC3=F | MCC3=5)   <- 0xF filler marks 2-digit MNC
  Byte 2 = 0x10  (MNC2=1 | MNC1=0)

3-Digit MNC Example: 3GPP Test 001-001 (mnc_len = 3) vs 001-01 (mnc_len = 2)
  001-01  -> [ 0x00, 0xF1, 0x10 ]   (mnc_len = 2, byte 1 high nibble = 0xF)
  001-001 -> [ 0x00, 0x11, 0x00 ]   (mnc_len = 3, MNC3=1 in byte 1 high nibble)
```

Because `decode_tbcd` reads `mnc_len = 2` whenever `byte[1] >> 4 == 0xF` and `mnc_len = 3` otherwise, `001-01` and `001-001` never collide inside `Guti`, `AttachAccept` TAI lists, or `OPERATOR_TABLE`.

### Security Header Dispatch & Error Isolation (`wrap_nas_security` / `unwrap_nas_security`)

Every protected EMM PDU processed inside `NAS_WORK_MAX = 260` bytes obeys deterministic envelope offset rules:

| Envelope format (`byte[0] >> 4`) | Header bytes | Inner payload (`6..N`) | Key selection & failure action |
|---|---|---|---|
| `SHT_PLAIN` (`0x00`) | `byte[0]` (`PD_EMM` or `PD_ESM`) | Plaintext NAS message from `byte[1]` | Allowed only before NAS security activation (`IdentityRequest`, `AuthRequest`, `AttachReject`) |
| `SHT_INTEGRITY_PROTECTED` (`0x01`) | `byte[0]` + `MAC` (`4 B`) + `SN` (`1 B`) | Plaintext inner NAS PDU (`byte[6..N]`) | Verifies `EIA2` over `[SN \|\| inner_pdu]` using active `K_NAS_int` |
| `SHT_INTEGRITY_AND_CIPHERED` (`0x02`) | `byte[0]` + `MAC` (`4 B`) + `SN` (`1 B`) | `EEA2`-encrypted inner PDU (`byte[6..N]`) | Verifies `EIA2` over `[SN \|\| ciphertext]`, then decrypts with active `K_NAS_enc` |
| `SHT_INTEGRITY_NEW_EPS_CTX` (`0x03`) | `byte[0]` + `MAC` (`4 B`) + `SN` (`1 B`) | Plaintext `NasSecurityModeCommand` | Activates newly derived `K_NAS_int` and resets DL `nas_count` after `MAC` verify |
| `SHT_INTEGRITY_CIPHERED_NEW_EPS_CTX` (`0x04`) | `byte[0]` + `MAC` (`4 B`) + `SN` (`1 B`) | `EEA2`-encrypted `NasSecurityModeComplete` | Seals UL confirmation with new `K_NAS_enc` + `K_NAS_int` at `ul_nas_count = 0` |

### `ActivateDefaultEpsBearerContextRequest` `PCO` Extraction Loop

Inside `ActivateDefaultEpsBearerContextRequest::decode`, Protocol Configuration Options (`IEI = 0x27`) unpack as consecutive variable-length containers inside `PPP` (`config_protocol = 0`):

```text
IEI 0x27: [ len (1B) | 0x80 (ext=1, PPP=0) | Container Loop... ]
  Loop while offset + 3 <= pco_end:
    id  = u16::from_be_bytes(pco[offset..offset + 2])
    clen = pco[offset + 2] as usize
    body = &pco[offset + 3..offset + 3 + clen]
    match id {
      0x000D if clen == 4 => bearer.dns1.copy_from_slice(body),
      0x000A if clen == 4 => bearer.gw.copy_from_slice(body),
      0x0010 if clen == 2 => bearer.mtu = u16::from_be_bytes([body[0], body[1]]),
      _                   => skip unrecognised vendor / protocol container,
    }
```

Checking `offset + 3 + clen <= pco_end` on every iteration prevents out-of-bounds panics on truncated `PCO` responses from commercial EPCs.

### `DetachRequest` and `IdentityRequest` Edge Flows

Both mobility teardown and temporary-identity recovery execute cleanly inside `LteUe` without dynamic buffers:

- **`DetachRequest` (`0x45`)**: Supports both normal detach (`switch_off = false`, awaiting network `DetachAccept` or `RrcConnectionRelease` guarded by `T3421`) and switch-off detach (`switch_off = true`, allowing immediate local key zeroisation and `Idle` transition). Network-initiated `DetachRequest` drops active bearers immediately.
- **`IdentityRequest` (`0x55`) -> `IdentityResponse` (`0x56`)**: When an MME queries subscriber identity during `Attach` or `TAU` (for example after losing an old `Guti` mapping), `LteUe` encodes its USIM `IMSI` via `encode_imsi_eps_id` and transmits `IdentityResponse` inside `UlInformationTransfer`.
