---
title: RRC UPER Codecs and Layer 2 (MAC, RLC, PDCP)
summary: Zero-allocation ITU-T X.691 UPER bit codecs for LTE SIB1, SIB2, CCCH, and DCCH messages, paired with MAC multiplexing, RLC TM/UM/AM segmentation, and PDCP EEA2/EIA2 protection.
section: lte
order: 50
icon: code
---

`openmac_lte::stack::uper` and `openmac_lte::stack::l2` implement the LTE Access Stratum control and user-plane framing layers (`3GPP TS 36.331`, `36.321`, `36.322`, and `36.323`) with zero heap allocation. Every encoder and decoder writes into caller-owned fixed arrays or slices so `LteUe` and `LteModem` operate inside static PSRAM or stack allocations on ESP32-S3.

For [[term:NAS]] session encapsulation carried inside `RrcConnectionSetupComplete`, `DlInformationTransfer`, and `UlInformationTransfer`, read [[lte/nas-emm-esm-and-plmn]]. For how `PdcpSrbEntity` and `PdcpDrbEntity` bind to `SimCrypto`, read [[lte/softsim-and-crypto]] and [[lte/modem-engine]].

## Zero-Allocation UPER Bit Codec Engine

ASN.1 Unaligned Packed Encoding Rules (`ITU-T X.691` [[term:UPER]]) pack fields down to single-bit boundaries with MSB-first network bit order inside each byte. Unlike aligned PER, [[term:UPER]] inserts zero padding bits between constrained integers, extension bitmaps, or length determinants, except before octet strings that invoke octet alignment or inside byte-aligned `OCTET STRING` payloads themselves.

`rust/openmac-lte/src/stack/uper.rs` exposes `BitWriter<'a>` and `BitReader<'a>` directly over mutable and immutable byte slices (`&mut [u8]` and `&[u8]`) without `Vec` or allocator calls.

### Core Bitstream Primitives

| Primitive | Encoding rule (`X.691` UPER) | Bounds / Notes |
|---|---|---|
| `write_constrained_uint` / `read_constrained_uint` | `ceil(log2(max - min + 1))` unsigned bits representing `val - min` | `val == min == max` writes `0` bits |
| `write_constrained_int` / `read_constrained_int` | Signed offset `(val - min)` mapped into `[0, max - min]` | Supports negative LTE radio thresholds (`q-RxLevMin`) |
| `write_normally_small_uint` / `read_normally_small_uint` | `0` + 6-bit value for `0..=63`; `1` + semi-constrained length for `>= 64` | Used for extension choice indices and open-type counts |
| `write_length_determinant` / `read_length_determinant` | `0xxxxxxx` (`7` bits) for `len < 128`; `10xxxxxx xxxxxxxx` (`14` bits) for `128..16384` | Rejects lengths `>= 16384` fragmentation blocks |
| `write_octet_string` / `read_octet_string` | Constrained or unconstrained length determinant followed by raw payload bytes | Enforces slice capacity and `MAX_NAS_CONTAINER_LEN` |
| `skip_sequence_extensions` | Reads extension bitmap and skips trailing open-type extension fields | Preserves forward compatibility with Rel-10+ SIB broadcasts |

Every read operation tracks `bit_pos` against `buf.len() * 8`. It returns `LteError::BufferTooShort` or `LteError::ParseError` (and `LteError::InvalidArg` / `BufferTooSmall` on output slice bounds) if a malformed broadcast truncates mid-field. Because LTE commercial networks broadcast Release 10 through Release 17 `SEQUENCE` extensions inside `SIB1` and `SIB2`, `skip_sequence_extensions` prevents unknown trailing extensions from breaking Release 8/9 attachment flows.

```text
BitWriter / BitReader X.691 Constrained Bit Packing (MSB-First)
Byte 0: [ b7 b6 b5 b4 | b3 b2 b1 b0 ]   bit_pos 0..8
Byte 1: [ b7 b6 b5 b4 | b3 b2 b1 b0 ]   bit_pos 8..16
Example: 3-bit value (min=0, max=5 -> range 6 -> 3 bits)
         followed by 10-bit uint (min=0, max=1023)
-> packed seamlessly across byte boundary at bit_pos=3 without byte padding.
```

### Length Determinant, Open Types, and Extension Skipping Rules

ASN.1 `UPER` relies on length determinants and extension addition markers whenever a `SEQUENCE` or `OCTET STRING` can grow across 3GPP releases:

1. **Constrained integers (`min..=max`)**: Range `R = max - min + 1` requires `k = ceil(log2(R))` bits when `R >= 2` and zero bits when `R == 1`. Values outside `[min, max]` return `LteError::InvalidArg` on encode or `LteError::ParseError` on decode before writing or advancing `bit_pos`.
2. **Normally small non-negative integers**: Values `0..=63` pack into `7` bits (`0` flag followed by `6`-bit unsigned integer). Values `>= 64` set the leading bit to `1` and append a semi-constrained whole number, covering `SEQUENCE` extension field counts and large choice indices.
3. **Unconstrained length determinants**: Values `0..=127` encode into a single octet (`0xxxxxxx`). Values `128..=16383` encode into two octets (`10xxxxxx xxxxxxxx`). Fragmented lengths `>= 16384` are rejected with `LteError::ParseError` because LTE RRC PDUs never exceed a single transport block or NAS container.
4. **Open-type `SEQUENCE` extensions**: When an extensible `SEQUENCE` sets its 1-bit extension marker (`1`), the decoder reads a `normally_small_uint` extension count `N` (number of additions minus one) and an `N`-bit presence bitmap. For each flagged bit, `skip_sequence_extensions` consumes the open-type octet length and trailing payload bytes.

This mechanism allows `Sib1::decode` and `Sib2::decode` to skip Release 10–17 optional additions (such as `sib1-v890-IEs`, `nonCriticalExtension`, or multi-band lists) while leaving `bit_pos` aligned on subsequent top-level fields.

### Container and List Caps

| Constant | Value | Scope |
|---|---|---|
| `MAX_PLMN_LIST` | `6` | Maximum `PLMN-IdentityInfo` entries decoded in `Sib1` (`TS 36.331` `maxPLMN-r11` / Rel-8 `6`) |
| `MAX_NAS_CONTAINER_LEN` | `256` | Fixed buffer bound inside `NasContainer` for `DedicatedInfoNAS` octets |

## System Information Codecs (SIB1 and SIB2)

BCCH System Information blocks arrive over `DL-SCH` using [[term:PDSCH]] scheduled by `SI-RNTI` (`0xFFFF`). `uper.rs` provides full round-trip encode and decode codecs for [[term:SIB1]] and [[term:SIB2]].

### SIB1 Structure and MCC Inheritance

[[term:SIB1]] carries operator [[term:PLMN]] identities, tracking area code (`TAC`), 28-bit cell identity, cell barring flags, minimum RX level, scheduling info for subsequent SI messages, and optional TDD configuration.

```text
BCCH-DL-SCH-Message (SIB1)
├── extension marker (1b) + choice index (SIB1 = 0)
├── cellAccessRelatedInfo
│   ├── plmn-IdentityList (1..=6 entries)
│   │   ├── plmn-Identity { optional mcc [3 digits], mnc [2..3 digits] }
│   │   └── cellReservedForOperatorUse (1b)
│   ├── trackingAreaCode (16b)
│   ├── cellIdentity (28b)
│   ├── cellBarred (1b), intraFreqReselection (1b), csg-Indication (1b)
│   └── optional csg-Identity (27b if present)
├── cellSelectionInfo { q-RxLevMin (-70..-22 -> 6b), optional q-RxLevMinOffset (1..8) }
├── optional p-Max (-30..33 -> 6b)
├── freqBandIndicator (1..64 -> 6b)
├── schedulingInfoList (SiPeriodicity, sib-MappingInfo)
├── optional tdd-Config (TddSib1Config)
├── si-WindowLength (SiWindowLength enum -> 3b)
└── systemInfoValueTag (0..31 -> 5b)
```

In 3GPP `TS 36.331`, the second and subsequent entries in `plmn-IdentityList` may omit the `mcc` field (`OPTIONAL`), indicating inheritance from the first entry's Mobile Country Code. `Sib1::decode` tracks the first decoded MCC and populates omitted `mcc` fields automatically so multi-PLMN shared RAN broadcasts resolve every `PlmnIdentityInfo` cleanly.

`Sib1` helper constructors and scheduling enumerations include:

- `Sib1::new_fdd(...)`: builds a baseline FDD `Sib1` descriptor with `tdd_config: None` and valid scheduling defaults for lab cells and unit tests.
- `TddSib1Config { subframe_assignment: u8, special_subframe_pattern: u8 }`: encodes the 3-bit `subframeAssignment` (`sa0..=sa6`) and 4-bit `specialSubframePatterns` (`ssp0..=ssp8`) consumed by `ul::bands` and `ul::harq`.
- `SiWindowLength`: `Ms1`, `Ms2`, `Ms5`, `Ms10`, `Ms15`, `Ms20`, `Ms40`.
- `SiPeriodicity`: `Rf8`, `Rf16`, `Rf32`, `Rf64`, `Rf128`, `Rf256`, `Rf512` (radio frames, `80 ms` to `5120 ms`).

### SIB2 Timers, Constants, and Radio Resource Configuration

[[term:SIB2]] delivers [[term:PRACH]] parameters (`rootSequenceIndex`, `prach-ConfigInfo`, `zeroCorrelationZoneConfig`, `highSpeedFlag`, `prach-FreqOffset`), uplink carrier bandwidth, access barring, and RRC connection timers. `Sib2` maps ASN.1 enumerated indices through the exact 3GPP `TS 36.331` constant lookup tables stored in `uper.rs`:

| Table constant | Length | Mapped millisecond / count values |
|---|---|---|
| `T300_T301_TABLE` | `8` | `[100, 200, 300, 400, 600, 1000, 1500, 2000]` ms |
| `T310_TABLE` | `7` | `[0, 50, 100, 200, 500, 1000, 2000]` ms |
| `T311_TABLE` | `7` | `[1000, 3000, 5000, 10000, 15000, 20000, 30000]` ms |
| `N310_TABLE` | `8` | `[1, 2, 3, 4, 6, 8, 10, 20]` consecutive out-of-sync indications |
| `N311_TABLE` | `8` | `[1, 2, 3, 4, 5, 6, 8, 10]` consecutive in-sync indications |

```text
BCCH-DL-SCH-Message (SIB2 radioResourceConfigCommon & ue-TimersAndConstants)
├── extension marker (1b) + choice index (SIB2 = 1)
├── optional ac-BarringInfo (presence bitmap + Mo-Data / Mo-Signalling barring)
├── radioResourceConfigCommon
│   ├── rach-ConfigCommon (preambleInitialReceivedTargetPower, maxHARQ-Msg3Tx)
│   ├── bcch-Config (modificationPeriodCoeff)
│   ├── pcch-Config (defaultPagingCycle, nB)
│   ├── prach-Config (rootSequenceIndex 0..837, prach-ConfigInfo)
│   │   ├── prach-ConfigIndex (0..63), highSpeedFlag (1b)
│   │   └── zeroCorrelationZoneConfig (0..15), prach-FreqOffset (0..94)
│   ├── pdsch-ConfigCommon, pusch-ConfigCommon, pucch-ConfigCommon
│   └── optional soundingRS-UL-ConfigCommon, uplinkPowerControlCommon
├── ue-TimersAndConstants (T300, T301, T310, N310, T311, N311 indices)
├── freqInfo { optional ul-CarrierFreq (0..65535), optional ul-Bandwidth, additionalSpectrumEmission }
└── optional mbsfn-SubframeConfigList + timeAlignmentTimerCommon
```

Live commercial networks commonly include optional `ac-BarringInfo`, `soundingRS-UL-ConfigCommon`, and `mbsfn-SubframeConfigList` IEs ahead of `ul-CarrierFreq` and `ul-Bandwidth`. `Sib2::decode` consumes optional bitmaps and sub-IEs precisely rather than assuming minimal test layouts, preventing bit-slip on field captures. For instance, if `ac-BarringInfo` is present, its `ac-BarringForEmergency` boolean and optional `ac-BarringForMO-Signalling` / `ac-BarringForMO-Data` structures (`ac-BarringFactor`, `ac-BarringTime`, `ac-BarringForSpecialAC` 5-bit mask) are parsed bit-by-bit before advancing to `radioResourceConfigCommon`. Similarly, variable-length `mbsfn-SubframeConfigList` entries (`radioframeAllocationPeriod`, `radioframeAllocationOffset`, 1-frame or 4-frame `subframeAllocation` bitmap) are skipped cleanly ahead of `timeAlignmentTimerCommon`.

## RRC Connection and Security Message Codecs

`stack/uper.rs` separates unencrypted `CCCH` signalling (carried over `RLC` Transparent Mode with `LCID = 0`) from `DCCH` signalling (carried over `RLC` Acknowledged Mode with `LCID = 1` or `2`).

### CCCH Messages (`LCID_CCCH = 0`)

- `STmsi { mmec: u8, m_tmsi: u32 }` and `InitialUeIdentity::{STmsi(STmsi), RandomValue([u8; 5])}`: encodes the 40-bit `InitialUE-Identity` (`1` bit choice plus `8b mmec + 32b m-tmsi` or `40b` random draw).
- `EstablishmentCause`: `Emergency = 0`, `HighPriorityAccess = 1`, `MtAccess = 2`, `MoSignalling = 3`, `MoData = 4`, `DelayTolerantAccess = 5`.
- `RrcConnectionRequest`: encodes `UL-CCCH-Message` (`c1` choice `rrcConnectionRequest`) into `RrcConnectionRequest::ENCODED_LEN = 6` bytes (`48` bits exact: extension/choice bits + 40-bit `InitialUE-Identity` + 3-bit `EstablishmentCause` + 1-bit `spare`). Fixed 6-byte length matches standard 56-bit or 72-bit Msg3 `UL-SCH` grant budgets after adding the 2-byte `MAC` subheader.
- `RrcConnectionSetup`: encodes `DL-CCCH-Message` carrying `rrc_transaction_id`, `SRB1` RLC AM timers (`srb1_t_poll_retransmit_ms`, `srb1_t_reordering_ms`, `srb1_max_retx_threshold`), and physical-layer `sr_config_index` for scheduling requests on `PUCCH`.

### DCCH Messages (`LCID_SRB1 = 1` / `LCID_SRB2 = 2`)

Both uplink (`UlDcchMessage`) and downlink (`DlDcchMessage`) DCCH envelopes dispatch by ASN.1 `c1` choice index:

| Message type | Direction | Logical channel | Key carried state |
|---|---|---|---|
| `RrcConnectionSetupComplete` | UL | `DCCH` (`SRB1`) | `rrc_transaction_id`, selected PLMN index, `NasContainer` (`AttachRequest` + `PDNConnectivityRequest`) |
| `RrcSecurityModeCommand` | DL | `DCCH` (`SRB1`) | `rrc_transaction_id`, AS `cipher_algo: CipherAlgo`, AS `integrity_algo: IntegrityAlgo` |
| `RrcSecurityModeComplete` | UL | `DCCH` (`SRB1`) | `rrc_transaction_id` (integrity-protected under `EIA2`, unencrypted response; ciphering starts after) |
| `RrcConnectionReconfiguration` | DL | `DCCH` (`SRB1`) | `rrc_transaction_id`, optional `NasContainer` (`AttachAccept`), `DrbToAddMod` list |
| `RrcConnectionReconfigurationComplete` | UL | `DCCH` (`SRB1`) | `rrc_transaction_id` |
| `DlInformationTransfer` | DL | `DCCH` (`SRB1`/`SRB2`) | `rrc_transaction_id`, `NasContainer` (`AuthenticationRequest`, `NasSecurityModeCommand`, `EmmInformation`) |
| `UlInformationTransfer` | UL | `DCCH` (`SRB1`/`SRB2`) | `NasContainer` (`AuthenticationResponse`, `AuthenticationFailure`, `NasSecurityModeComplete`, `AttachComplete`) |
| `RrcConnectionRelease` | DL | `DCCH` (`SRB1`) | `rrc_transaction_id`, `ReleaseCause::{LoadBalancingTauRequired=0, Other=1, CsFallbackHighPriority=2}` |

`DrbToAddMod { eps_bearer_id, drb_id, pdcp_sn_12bit, rlc_am, logical_channel_id }` configures user-plane bearers (`LCID 3..=10`), letting `LteUe` and `LteModem` activate `PdcpDrbEntity` (7-bit or 12-bit SN) and `RlcAmEntity` immediately upon receiving `RrcConnectionReconfiguration`.

### `RrcSecurityModeCommand` vs `NasSecurityModeCommand`

Two identically named procedures ("Security Mode Command") exist at different layers of LTE and carry distinct structs in `openmac-lte`:

| Property | `RrcSecurityModeCommand` (`stack/uper.rs`) | `NasSecurityModeCommand` (`stack/nas.rs`) |
|---|---|---|
| Layer & transport | Access Stratum (`RRC`, `UPER` over `SRB1`) | Non-Access Stratum (`EMM` `0x5D` over `DlInformationTransfer`) |
| Security keys activated | `K_RRC_int` (`EIA2`), `K_RRC_enc`, `K_UP_enc` (`EEA2`) | `K_NAS_int` (`EIA2`), `K_NAS_enc` (`EEA2`) |
| KSI field | Absent (AS keys derive from `K_eNB`) | Carries `ksi` (`eKSI`) selecting active `K_ASME` |
| Replayed UE capability | Absent | Carries `replayed_ue_net_cap` + `replayed_ue_net_cap_len` for anti-bidding verification |
| Response ciphering rule | `RrcSecurityModeComplete` is integrity-protected only (`EEA0`); ciphering begins on subsequent PDUs | `NasSecurityModeComplete` is both integrity-protected and ciphered (`SHT = 0x04`) |

Keeping `RrcSecurityModeCommand` and `NasSecurityModeCommand` separate prevents AS key-derivation logic from reading NAS fields or skipping NAS capability replay verification. For NAS `SHT` and capability replay details, read [[lte/nas-emm-esm-and-plmn]].

## Layer 2 Framing (`stack/l2.rs`)

`rust/openmac-lte/src/stack/l2.rs` implements [[term:MAC]], RLC (TM, UM, AM), and PDCP (SRB and DRB) in one contiguous file so L2 headers, SDU segmentation, and cipher/integrity counts execute without heap buffers.

### MAC Multiplexing and Logical Channel IDs

LTE MAC PDUs place zero or more variable-length subheaders ahead of concatenated MAC Control Elements (CEs) and MAC SDUs, followed by optional padding. `MacDirection::{DlSch, UlSch}` is mandatory during decoding because LCID values `28`, `29`, and `30` carry completely different Control Elements on downlink versus uplink (`3GPP TS 36.321` Tables 6.2.1-1 and 6.2.1-2):

| LCID | Decimal | `MacDirection::DlSch` | `MacDirection::UlSch` |
|---|---|---|---|
| `00000` | `0` | `LCID_CCCH` (TM SDU) | `LCID_CCCH` (TM SDU) |
| `00001` | `1` | `LCID_SRB1` (AM SDU) | `LCID_SRB1` (AM SDU) |
| `00010` | `2` | `LCID_SRB2` (AM SDU) | `LCID_SRB2` (AM SDU) |
| `00011..=01010` | `3..=10` | `LCID_DRB_MIN..=LCID_DRB_MAX` | `LCID_DRB_MIN..=LCID_DRB_MAX` |
| `11010` | `26` | Reserved | `LCID_UL_PHR` (`MacPhr`, 1 byte) |
| `11011` | `27` | Activation/Deactivation (unused) | `LCID_UL_CRNTI` (2 bytes C-RNTI) |
| `11100` | `28` | `LCID_DL_CONTENTION_RES` (6 bytes UE Contention Resolution ID) | `LCID_UL_TRUNC_BSR` (`MacShortBsr`, 1 byte) |
| `11101` | `29` | `LCID_DL_TA_CMD` (`MacTimingAdvance`, 1 byte) | `LCID_UL_SHORT_BSR` (`MacShortBsr`, 1 byte) |
| `11110` | `30` | `LCID_DL_DRX_CMD` (0 bytes) | `LCID_UL_LONG_BSR` (`MacLongBsr`, 3 bytes) |
| `11111` | `31` | `LCID_PADDING` | `LCID_PADDING` |

```text
MAC Subheader (Variable-Length R/R/E/LCID[/F/L])
┌───┬───┬───┬───────────────┐
│ R │ R │ E │   LCID (5b)   │  1 byte (CE, last SDU, or Padding)
└───┴───┴───┴───────────────┘
If SDU and not last subheader (E=1):
┌───┬───────────────────────────────────┐
│ F │   L (7b if F=0, 15b if F=1)       │  +1 byte (F=0) or +2 bytes (F=1)
└───┴───────────────────────────────────┘
```

- `mac_mux_pdu`: serialises up to `MAX_MAC_SDUS = 8` CEs and SDU slices (`MacSduSlice`) into a fixed transport block buffer, inserting `F = 0` (`7`-bit length `< 128`) or `F = 1` (`15`-bit length `>= 128`) subheaders automatically and filling trailing slack with `LCID_PADDING = 31` (`0x1F`) subheader/zeroes. When a single byte of slack exists at the head, it emits a single-byte padding subheader ahead of the final subheader per `TS 36.321`.
- `mac_demux_pdu`: parses subheaders according to `MacDirection`, validates bounds before reading payload octets, extracts typed CE structs (`MacTimingAdvance`, `MacShortBsr`, `MacLongBsr`, `MacPhr`, contention-resolution 6-byte slice), and yields up to `MAX_MAC_SDUS = 8` `MacSduSlice` descriptors.

### MAC Control Element Binary Formats

Each MAC Control Element carries a fixed-size body determined solely by its 5-bit LCID and link direction (`MacDirection`). Zero length bytes (`F`/`L`) appear after a CE subheader:

| Struct (`stack/l2.rs`) | Direction | LCID | Length (bytes) | Bit layout & semantics |
|---|---|---|---|---|
| `MacTimingAdvance` | `DlSch` | `29` | `1` | `[ R(2b)=00 \| Timing Advance Command (6b) ]` (`0..=63`, neutral `31`) |
| `MacShortBsr` | `UlSch` | `29` (`28` trunc) | `1` | `[ LCG ID (2b, 0..=3) \| Buffer Size index (6b, 0..=63) ]` |
| `MacLongBsr` | `UlSch` | `30` | `3` | Four packed 6-bit Buffer Size fields (`LCG0 \| LCG1 \| LCG2 \| LCG3`) across `24` bits |
| `MacPhr` | `UlSch` | `26` | `1` | `[ R(2b)=00 \| Power Headroom (6b, 0..=63 -> -23..=+40 dB) ]` |
| Contention Resolution ID | `DlSch` | `28` | `6` | Exact 48-bit echo of UE `UL-CCCH-Message` (`RrcConnectionRequest`) |
| `C-RNTI` MAC CE | `UlSch` | `27` | `2` | Big-endian 16-bit assigned Cell RNTI (`0x0001..=0xFFF3`) |

`MacShortBsr` encodes buffer occupancy via the 3GPP `TS 36.321` Table 6.1.3.1-1 logarithmic ceiling scale (`BSR_UPPER_BYTES` in `modem.rs`, covering `0` bytes at index `0` up to `> 150,000` bytes at index `63`). When `LteModem` queues `DRB` or `SRB` bytes, it muxes `LCID_UL_SHORT_BSR` ahead of payload slices so the eNodeB scheduler sees remaining queue depth in the same subframe.

### Random Access Response (`MacRar`)

`MacRar` decodes the 7-byte (`MacRar::SINGLE_LEN = 7`) `RA-RNTI` [[term:MAC]] payload containing one 1-byte `RAPID` subheader (`E/T/RAPID`) and one 6-byte RAR body:

```text
Byte 0:   [ E | T=1 | RAPID (6b preamble ID) ]
Byte 1..2:[ R(1b) | Timing Advance Command (11b, 0..=1282) ]
Byte 2..5:[ UL Grant (20b: hopping, RB, MCS, TPC, CSI/UL delay) ]
Byte 5..6:[ Temporary C-RNTI (16b) ]
```

`MacRar::encode_single` and `MacRar::decode_matching` verify the expected `RAPID` preamble ID (returning `None` or ignoring non-matching backoff/other-UE subheaders across multi-RAR DL transport blocks) and unpack `timing_advance`, `ul_grant`, and `tc_rnti`.

Note the `T` type bit in byte `0` of a MAC RAR subheader (`TS 36.321` Section 6.2.2): `T = 1` identifies a RAPID subheader followed by a 6-byte RAR body, while `T = 0` identifies a 1-byte Backoff Indicator (`BI`) subheader with no body. Multi-UE RAR PDUs may place a `BI` subheader ahead of several `T = 1` subheaders before listing the contiguous 6-byte RAR payloads in order. `decode_matching` skips non-matching RAPID payloads (plus any preceding `BI` subheader) before extracting the target `timing_advance`, `ul_grant`, and `tc_rnti`.

### RLC Transparent, Unacknowledged, and Acknowledged Mode

`stack/l2.rs` implements all three 3GPP `TS 36.322` modes:

- **Transparent Mode (`rlc_tm_encode`, `rlc_tm_decode`)**: passes `CCCH` SDUs unchanged with zero header overhead (`RrcConnectionRequest`, `RrcConnectionSetup`, paging/BCCH).
- **Unacknowledged Mode (`UmSnLen::{Bits5, Bits10}`, `rlc_um_encode`, `rlc_um_decode`)**: prepends a 1-byte (`5`-bit SN) or 2-byte (`10`-bit SN) `UMD` PDU header carrying Framing Info `FI` (`FI_COMPLETE = 0b00`, `FI_FIRST_OK_LAST_SEG = 0b01`, `FI_FIRST_SEG_LAST_OK = 0b10`, `FI_BOTH_SEG = 0b11`), `E` extension flag, and `SN`.
- **Acknowledged Mode (`RlcAmEntity`)**: powers `SRB1`, `SRB2`, and `RLC AM` DRBs (`LCID 1..=10`) inside fixed in-place ring buffers (`RLC_AM_SLOTS = 16`, `RLC_AM_MAX_SEG_DATA = 256` bytes per slot, 10-bit sequence modulus `RLC_AM_SN_MOD = 1024`, up to `RLC_STATUS_MAX_NACKS = 16` NACK entries in `RlcStatusPdu`).

#### `RlcAmEntity` Segmentation, Retransmission, and In-Place Init

Because embedding multiple `16 x 256`-byte TX/RX slot arrays inside `LteUe` exceeds ESP32-S3 stack frames, `RlcAmEntity::init_in_place(ptr)` zeroes and initialises structs directly inside PSRAM or static storage without constructing temporary stack copies.

`RlcAmEntity` maintains separate TX and RX state:

1. **TX queue and SDU segmentation (`enqueue_sdu`, `has_contiguous_tx_slots`, `poll_tx`)**: `enqueue_sdu` stores PDCP PDU chunks up to `RLC_AM_MAX_SEG_DATA` (`256` B) per slot across the 16-slot TX buffer. `poll_tx(max_pdu_bytes)` emits `AMD` PDUs (and splits oversized slots via `FI` `0b00..=0b11` and resegmentation `SO` offsets when `RF = 1` under tighter retx grants). Checking `has_contiguous_tx_slots(required)` before draining `IpSink` ensures multi-segment 1500-byte packets are never partially dropped mid-enqueue.
2. **Polling (`P` bit) and `STATUS` reports (`build_status_pdu`, `process_status_pdu`)**: Sets `P = 1` when the TX buffer drains or retransmission occurs, prompting the peer to return an `RLC` Control `STATUS` PDU (`D/C = 0`, `CPT = 000`) carrying `ACK_SN` plus up to `RLC_STATUS_MAX_NACKS = 16` `NACK_SN` ranges. `process_status_pdu` frees all slots strictly below `ACK_SN` (modulo `1024`) outside explicit `NACK_SN` entries and marks NACKed slots for immediate priority retransmission ahead of new SDUs.
3. **RX reassembly (`receive_amd`, `drain_reassembled`)**: Accepts out-of-order `AMD` PDUs into the 16-slot RX window relative to `vr_r`, tracks `FI` segment boundaries (`FI_COMPLETE`, `FI_FIRST_OK_LAST_SEG`, `FI_FIRST_SEG_LAST_OK`, `FI_BOTH_SEG`), advances `vr_r` / `vr_h`, triggers status feedback on gaps or `P = 1`, and yields complete reassembled SDUs via `drain_reassembled`.

```text
RLC AMD Data PDU (RF = 0, D/C = 1)
┌─────┬────┬────┬─────┬───────┬───┬───────┐
│D/C=1│RF=0│ P  │FI(2)│ E(1b) │SN │SN(8b) │  2 bytes fixed AMD header
│     │    │    │     │       │hi │  lo   │  + optional LIs if E=1
└─────┴────┴────┴─────┴───────┴───┴───────┘
RLC STATUS Control PDU (D/C = 0)
┌─────┬───────┬───────────┬─────────────────────┐
│D/C=0│CPT=000│ ACK_SN_hi │ ACK_SN_lo | E1 | .. │  + 0..16 NACK_SN entries
└─────┴───────┴───────────┴─────────────────────┘
```

### PDCP Signalling and Data Radio Bearers

PDCP (`3GPP TS 36.323`) sits directly above `RlcAmEntity` and manages sequence numbering, Hyper Frame Number (`HFN`) extension, `EIA2` integrity `MAC-I` tagging, and `EEA2` encryption through the `PdcpSecurity` trait (`stack/traits.rs`).

#### `PdcpSrbEntity` (`SRB1` / `SRB2`)

- Sequence format: 1-byte header carrying 3 zero reserved bits and a `5`-bit PDCP `SN` (`0..=31`), paired with a `27`-bit `HFN` to form the 32-bit `COUNT = (HFN << 5) | SN`.
- Scratch limit: operates entirely inside a fixed `PDCP_SRB_WORK_MAX = 512`-byte buffer (`header || plain_sdu || 4-byte MAC-I`).
- **TX protection (`tx_protect`)**: Computes the 4-byte `MAC-I` via `PdcpSecurity::mac_eia2(count, bearer, Direction::Uplink, k_int, header_and_sdu)` over `[header, plain_sdu]`, appends `MAC-I`, and encrypts `[plain_sdu || MAC-I]` in place with `PdcpSecurity::crypt_eea2(...)` while leaving the 1-byte `SN` header unencrypted (`3GPP TS 36.323` Section 5.6). Increments `tx_next_sn` (incrementing `tx_hfn` on 5-bit wrap).
- **RX verification (`rx_unprotect`)**: Infers `COUNT` from the incoming 5-bit `SN` and `rx_hfn` (accounting for wrap boundaries), decrypts `[payload || MAC-I]` in place, and computes expected `MAC-I` over `[header, decrypted_sdu]`. If `MAC-I` fails constant-time comparison, it returns `LteError::AuthFailed` without committing the updated `rx_hfn` or `rx_next_sn`, blocking replay and desynchronisation attacks.

#### `PdcpDrbEntity` (`DRB` IP Bearers)

- Sequence format: `DrbSnLen::Bits7` (1-byte header: `D/C=1 | 7-bit SN`, 25-bit `HFN`) or `DrbSnLen::Bits12` (2-byte header: `D/C=1 | R(3b) | 12-bit SN`, 20-bit `HFN`), selected by `RrcConnectionReconfiguration` (`DrbToAddMod::pdcp_sn_12bit`).
- Protection: User-plane DRBs apply `EEA2` encryption over the IP packet payload (`bearer = drb_id - 1`) without appending `MAC-I` (`3GPP TS 36.323` uses `0`-byte integrity on LTE user plane). Both `tx_protect` and `rx_unprotect` handle SN rollover cleanly into `tx_hfn` and `rx_hfn` across continuous TCP/UDP streams up to `1500`-byte MTU packets.

### End-to-End L2 Encapsulation Budget

Tracing a 1500-byte IPv4 packet through `PdcpDrbEntity`, `RlcAmEntity`, and `mac_mux_pdu` shows why each framing layer imposes specific overhead ceilings:

| Layer | Encapsulation step | Per-PDU overhead | Notes |
|---|---|---|---|
| IPv4 SDU | Input from `lte0` or loopback sink | `1500` B max | Bounded by `MAX_IP_FRAME_LEN = 1500` (`LTE_NETIF_MTU_MAX`) |
| PDCP (`DRB`) | Prepend 1-byte (`7b` SN) or 2-byte (`12b` SN) header; `EEA2` cipher | `+1` or `+2` B | No 4-byte `MAC-I` on user-plane DRBs; `1502` B PDCP PDU max |
| RLC (`AM`) | Segment into `<= 256` B `AMD` slots; prepend 2-byte header (`+ LIs`) | `+2` B/segment | Requires `6` contiguous `256` B slots for a `1502` B SDU (`6 * 256 = 1536` B) |
| MAC (`UL-SCH`) | Prepend `1..3` B subheader + optional `1` B `MacShortBsr` (`LCID 29`) | `+2..4` B | Bounded by `DEFAULT_DRB_PDU_BYTES = 140` or scheduled UL grant TBS |

When grant sizes fall below `1500` bytes (such as `DEFAULT_DRB_PDU_BYTES = 140` in default bench loopback mode), `RlcAmEntity::poll_tx` emits multiple `138`-byte `RLC` `AMD` segments across successive polls using `FI = 0b01` (start), `0b11` (middle), and `0b10` (end). The receiving `RlcAmEntity` buffers out-of-order segments until `FI` closes cleanly, delivers the `1501`-byte or `1502`-byte PDCP PDU from `drain_reassembled`, and hands it to `PdcpDrbEntity::rx_unprotect` to recover the exact 1500-byte IPv4 frame.

## Error Semantics and Boundary Validation

Both `stack/uper.rs` and `stack/l2.rs` surface errors strictly through `LteError` (`rust/openmac-lte/src/error.rs`) with zero `unwrap()` or panic paths on untrusted radio input:

| `LteError` variant | Trigger in `stack/uper.rs` | Trigger in `stack/l2.rs` |
|---|---|---|
| `InvalidArg` | Out-of-range integer (`val < min`), NAS container `> 256` B, invalid SN length | `mac_mux_pdu` slice count `> 8`, empty buffer passed to `rlc_tm_encode`, invalid LCID |
| `BufferTooShort` | Bitstream exhausted mid-IE before `bit_pos` finishes decoding | Truncated MAC subheader length or incomplete RLC `AMD` / `STATUS` header |
| `ParseError` | Invalid ASN.1 choice index, fragmented length `>= 16384`, malformed `SIB1`/`SIB2` | Unknown extension framing or invalid RLC control header formatting |
| `BufferTooSmall` | Output slice too small for encoded UPER PDU, or `Sib1` PLMN count exceeding `6` | `RlcAmEntity::enqueue_sdu` wraparound or insufficient contiguous slots (`RLC_AM_SLOTS = 16`) |
| `AuthFailed` | Not raised by stateless UPER codecs | `PdcpSrbEntity::rx_unprotect` when computed 32-bit `EIA2` `MAC-I` mismatches trailer |
| `Unsupported` | Non-standard RRC release choice outside supported Release 8/9 messages | Reserved MAC LCID outside `0..=10` and `26..=31`, or unsupported `CPT != 000` RLC control PDU |

## Protocol Details: RLC Window Guards, PDCP Wraparound, and UPER Bit Widths

### `RlcAmEntity` Slot Ring & Wraparound Safety (`stack_loopback.rs`)

Each `RlcAmEntity` holds `RLC_AM_SLOTS = 16` TX slots and `16` RX slots of `RLC_AM_MAX_SEG_DATA = 256` bytes across a `10`-bit sequence space (`RLC_AM_SN_MOD = 1024`):

```text
16-Slot RLC AM TX Ring Buffer (slot = sn % 16)
  vt_a (oldest un-ACKed SN) ──► [ slot 0: SN 0 (un-ACKed) ]  <- wraparound guard blocks SN 16!
                                  [ slot 1: SN 1 (ACKed)    ]
                                  ...
  vt_s (next transmit SN)     ──► [ slot 15: SN 15          ]
  enqueue_sdu() checks: (vt_s - vt_a) mod 1024 + needed_slots <= 16
  -> Returns Err(LteError::BufferTooSmall) without advancing vt_s if slot 0 is occupied!
```

Testing out-of-order segment loss in `rlc_am_enqueue_refuses_wraparound_slot_overwrite` confirms that dropping `SN 0` while acknowledging `SN 1..=15` leaves `vt_a = 0` pinned; attempting a 17th `enqueue_sdu` returns `LteError::BufferTooSmall` without overwriting slot `0` or mutating `vt_s`.

### `PdcpSrbEntity` and `PdcpDrbEntity` `COUNT` Rollover and Null Algorithms

Both PDCP entities reconstruct the 32-bit cryptographic `COUNT` from compressed wire SN headers (`5`-bit for SRB, `7`-bit or `12`-bit for DRB) using monotonic window rules (`TS 36.323` Section 5.1.2):

- **SRB (`5`-bit `SN`, `27`-bit `HFN`)**: `COUNT = (hfn << 5) | sn`. On RX, if incoming `sn` drops sharply below `rx_next_sn` past half the `32`-entry window (`rx_next_sn - sn > 16`), `rx_hfn` increments provisionally; if `MAC-I` verification fails (`LteError::AuthFailed`), the provisional `rx_hfn` and `rx_next_sn` are discarded so spoofed wrapped packets never desynchronise future traffic.
- **DRB (`DrbSnLen::Bits7` or `Bits12`)**: Uses `128`-entry (`7`-bit) or `4096`-entry (`12`-bit) SN rollover tracking into `25`-bit or `20`-bit `HFN` counters across continuous IPv4 traffic.
- **Null algorithm mode (`EEA0` / `EIA0`)**: Verified directly by `pdcp_and_e2e_attach_support_eea0_and_eia0` (`tests/stack_loopback.rs`), where `PdcpSrbEntity` leaves plaintext intact and appends 4 zero bytes `[0, 0, 0, 0]` as `MAC-I` while `PdcpDrbEntity` transmits unencrypted `IPv4` frames after the 1- or 2-byte SN header.

### `SIB1` and `SIB2` Core `UPER` Bit-Width Summary

| IE / Field | Container | UPER Bit Width / Rule | Target field (`stack/uper.rs`) |
|---|---|---|---|
| `plmn-IdentityList` count | `SIB1` | `1..=6` (`3`-bit constrained uint offset by `-1`) | `Sib1::plmn_list` |
| `trackingAreaCode` | `SIB1` | `16` bits (`BIT STRING SIZE(16)`) | `Sib1::tac` |
| `cellIdentity` | `SIB1` | `28` bits (`BIT STRING SIZE(28)`) | `Sib1::cell_id` |
| `q-RxLevMin` | `SIB1` | `-70..=-22` (`6` bits, offset `+70`) | `Sib1::q_rx_lev_min` |
| `freqBandIndicator` | `SIB1` | `1..=64` (`6` bits, offset `-1`) | `Sib1::freq_band_indicator` |
| `rootSequenceIndex` | `SIB2` | `0..=837` (`10` bits) | `Sib2::root_seq_index` |
| `prach-ConfigIndex` | `SIB2` | `0..=63` (`6` bits) | `Sib2::prach_config_index` |
| `zeroCorrelationZoneConfig` | `SIB2` | `0..=15` (`4` bits) | `Sib2::zero_correlation_zone` |
| `prach-FreqOffset` | `SIB2` | `0..=94` (`7` bits) | `Sib2::prach_freq_offset` |
| `t300` / `t301` / `t310` / `t311` | `SIB2` | `3`-bit enumerated index -> `T300_T301_TABLE` .. `T311_TABLE` | `ModemTimers` overrides |

### `RrcConnectionSetup`, `Reconfiguration`, and `Release` Field Summary

Each `CCCH` / `DCCH` control codec in `stack/uper.rs` extracts the exact parameters required by `LteUe` and `LteModem` while skipping trailing release extensions:

| Message struct | Key decoded fields | Effect on `LteUe` / `LteModem` |
|---|---|---|
| `RrcConnectionSetup` | `rrc_transaction_id`, `srb1_t_poll_retransmit_ms`, `srb1_t_reordering_ms`, `srb1_max_retx_threshold`, `sr_config_index` | Arms `SRB1` `RlcAmEntity` + `PdcpSrbEntity`, advances state to `RrcConnected` |
| `RrcSecurityModeCommand` | `rrc_transaction_id`, `cipher_algo`, `integrity_algo` | Derives `K_RRC_int`/`enc` & `K_UP_enc`, authenticates via `EIA2`, queues `RrcSecurityModeComplete` |
| `RrcConnectionReconfiguration` | `rrc_transaction_id`, optional `NasContainer`, `DrbToAddMod` list | Applies `AttachAccept` + activates `DRB1` (`PdcpDrbEntity` `7b`/`12b` SN + `RlcAmEntity`) |
| `RrcConnectionRelease` | `rrc_transaction_id`, `ReleaseCause` (`LoadBalancingTauRequired`, `Other`, `CsFallbackHighPriority`) | Tears down active `DRB1`/`SRB1` bearers, zeroises keys, returns `LteModem` to `Idle` |

### `FI` Segmentation Flags & `MAC` Slack-Padding Rules

Both `rlc_um_encode`/`decode` and `RlcAmEntity` share `3GPP TS 36.322` Section 6.2.2.6 Framing Info (`FI`) bits alongside `mac_mux_pdu`'s 1-byte vs multi-byte padding rules:

| Field / Value | Meaning | Handling in `stack/l2.rs` |
|---|---|---|
| `FI_COMPLETE` (`0b00`) | First byte starts an SDU; last byte ends an SDU | Complete SDU delivered directly on `drain_reassembled` |
| `FI_FIRST_OK_LAST_SEG` (`0b01`) | First byte starts an SDU; tail is segmented | Opens reassembly buffer for following `0b11` / `0b10` segments |
| `FI_FIRST_SEG_LAST_OK` (`0b10`) | Head is continuation; last byte ends the SDU | Closes buffered SDU and flushes complete PDCP PDU |
| `FI_BOTH_SEG` (`0b11`) | Both head and tail are mid-SDU segments | Appends middle segment into active SDU reassembly state |
| `MAC` 1-byte slack | Only 1 unused byte remains before transport block end | Emits one leading `LCID_PADDING` (`0x1F`) subheader (`E = 1`) ahead of the final subheader |
| `MAC` `>= 2`-byte slack | Two or more trailing bytes unused | Clears `E = 0` on last SDU subheader, writes `LCID_PADDING` (`0x1F`), and zero-fills remainder |
