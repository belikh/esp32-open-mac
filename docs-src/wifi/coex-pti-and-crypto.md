---
title: Hardware PTI coexistence and cryptography
summary: ESP32-S3 hardware PTI register packing, TX priority policy, MbedTLS C-FFI bindings, T-table AES, AES-SIV, CCMP-128, BIP-CMAC-128, and SAE Group 19.
section: wifi
order: 70
icon: shield
audience: developers
status: stable
---

`openmac-coex` (`rust/openmac-coex/src/{coex,pti}.rs`) arbitrates the shared 2.4 GHz radio between Wi-Fi and Bluetooth on ESP32-S3 through hardware Packet Traffic Arbitration (`PTI`) registers. Pairwise and mesh cryptography lives across `rust/openmac-crypto/src/lib.rs` and `components/80211_mac_rust/rust_crate/src/crypto.rs`, combining MbedTLS bindings with `#![no_std]` key derivation, ciphers, and Group 19 SAE.

## Hardware PTI coexistence on ESP32-S3

Both ESP32 and ESP32-S3 defaults set `CONFIG_ESP_COEX_SW_COEXIST_ENABLE=n`. On ESP32-S3 with `CONFIG_OPENMAC_COEX_PTI_ENABLE=y`, `openmac_coex_hal_init()` replaces Espressif's `libcoexist.a` by programming hardware PTI registers directly inside the WDEV and coexistence register blocks. When running on classic ESP32 or with `CONFIG_OPENMAC_COEX_PTI_ENABLE=n`, `s3_pti_enabled()` returns `false` and MMIO writes become no-ops while host statistics counters remain testable.

| Register constant | Address | Bits programmed | Initial / policy value |
| --- | --- | --- | --- |
| `COEX_S3_PTI_CTRL_REG` | `0x6003_5084` | Bit `1` (`0x2`) | Enables hardware PTI arbitration (`openmac_hal_coex_pti_init`). |
| `COEX_S3_RX_PTI_REG` | `0x6003_32ac` | `[3:0]` `rx_active_pti`, `[7:4]` `rx_ack_pti` | Active RX `0`, auto-ACK `12` (`OPENMAC_COEX_PTI_FALLBACK_RX_ACK`). |
| `COEX_S3_DEFAULT_PTI_REG` | `0x6003_5094` | `[11:8]` `default_pti`, `[15:12]` `rx_beacon_pti` | Idle default `1` (`OPENMAC_COEX_PTI_FALLBACK_DEFAULT`). |
| `COEX_S3_RX_BCN_SUB_REG` | `0x6003_5090` | `[3:0]` beacon sub-PTI | Written by `openmac_hal_set_rx_beacon_pti()`. |
| `COEX_S3_RX_BCN_CLR_REG` | `0x6003_5088` | Bit `0` (`0x1`) | Clears active RX beacon PTI boost via `openmac_hal_clear_rx_beacon_pti()`. |
| `COEX_S3_TX_CONFIG_BASE_ADDR` | `0x6003_3d04 - 8*slot` | `[31:28]` `pti_a` (preserves `[27:0]`) | Packed by `openmac_coex_pack_tx_config_pti()`. |
| `COEX_S3_TX_PLCP2_BASE_ADDR` | `0x6003_42fc - 76*slot` | `[7:4]` `pti_d`, `[11:8]` `pti_c`, `[15:12]` `pti_b`, `[19:16]` `pti_e`, `[31:20]` `dur_us` | Preserves bits `[3:0]` (A-MPDU enable) via `openmac_coex_pack_tx_plcp2_pti()`. |

### PTI event constants, TX classification, and register packing

`openmac-coex` defines `8` PTI event IDs (`OPENMAC_COEX_EVT_WIFI_*`), `8` 4-bit fallback priority levels (`OPENMAC_COEX_PTI_FALLBACK_*`), and `4` Wi-Fi state flags (`OPENMAC_COEX_WIFI_STAT_*`):

| Constant group | Symbol | Value | Purpose |
| --- | --- | --- | --- |
| Default / RX PTI levels | `DEFAULT` / `CONNLESS` / `NORMAL` | `1` / `8` / `10` | Idle baseline (`EVT=15`), connectionless (`38`), and normal Data TX (`1`). |
| RX / TX boost levels | `BEACON_RX` / `RX_ACK` / `BEACON_TX` / `PROBE_REQ` / `CRITICAL_MGMT` | `12` / `12` / `14` / `14` / `14` | Elevated hardware arbitration tiers (`EVT=2`, `3`, `4`, `39`, `40`). |
| Management durations | `OPENMAC_COEX_TX_MGMT_DUR_US` / `REQ_CAP_US` | `4000` / `20000` us | Management TX arbitration window and maximum request cap. |
| Status bitmasks | `STAT_CONNECTING` / `SCANNING` / `CONN` / `CONNLESS` | `0x0001` / `0x0002` / `0x0004` / `0x0040` | Wi-Fi link activity state flags (`OPENMAC_COEX_WIFI_STAT_*`). |

Before arming any hardware TX slot (`0..3`), `openmac-hal` invokes `openmac_coex_tx_prepare(slot, frame, len, &mut req_evt)`. `openmac_coex_classify_tx_frame()` parses Frame Control byte `0` (`ftype = (fc0 >> 2) & 0x03`, `subtype = (fc0 >> 4) & 0x0f`) into `openmac_coex_tx_policy_t` (`tx_class`, `pti_event`, `req_event`, `fallback_pti`, `tx_dur_us`):

During `openmac_coex_hal_init()`, `openmac-coex` enables `0x6003_5084` bit `1`, writes RX active `0` and auto-ACK `12` (`OPENMAC_COEX_PTI_FALLBACK_RX_ACK`), writes idle default `1` (`OPENMAC_COEX_PTI_FALLBACK_DEFAULT`), sets `COEX_ACTIVE = true`, and increments `COEX_STARTS`. Host and HAL code call `openmac_coex_init(initial_channel)` idempotently so duplicate initialisation leaves `COEX_STARTS` at `1`.

| `openmac_coex_tx_class_t` | Matched frames | `pti_event` | `req_event` | `fallback_pti` | `tx_dur_us` |
| --- | --- | --- | --- | --- | --- |
| `OPENMAC_COEX_TX_DATA` (`0`) | Data, Control, or `< 2` B | `1` (`WIFI_NORMAL`) | `0` | `10` | `0` |
| `OPENMAC_COEX_TX_BEACON` (`1`) | Mgmt subtype `8` (Beacon) | `4` (`WIFI_BEACON_TX`) | `0` | `14` | `4000` |
| `OPENMAC_COEX_TX_PROBE_REQ` (`2`) | Mgmt subtype `4` (Probe Req) | `39` (`WIFI_PROBE_REQ`) | `39` | `14` | `4000` |
| `OPENMAC_COEX_TX_CRITICAL_MGMT` (`3`) | Assoc/Reassoc (`0..3`), Probe Resp (`5`), Disassoc (`10`), Auth (`11`), Deauth (`12`), Action (`13`) | `40` (`WIFI_CRITICAL_MGMT`) | `40` | `14` | `4000` |

Other management subtypes also map to `OPENMAC_COEX_TX_CRITICAL_MGMT` with `pti_event = 40`, `fallback_pti = 14`, `tx_dur_us = 4000`, and `req_event = 0`. Next, `openmac_coex_compute_tx_pti(base_pti, frame_pti, dur_us, out)` fills `openmac_coex_tx_pti_regs_t`, clamping 4-bit priorities (`pti_a = min(base_pti, frame_pti)`, `pti_b..pti_e = frame_pti`) and capping `dur_us` at `0x0fff` (`4095` us).

`openmac_coex_pack_tx_plcp2_pti()` preserves bits `[3:0]` (`orig_plcp2 & 0x0000_000f`) while writing `pti_d..pti_e` and `dur_us`. That mask leaves the hardware A-MPDU enable bit configured by `program_tx_slot_hw()` untouched, preventing PTI updates from disabling 802.11n aggregation.

### Complete C-ABI surface and atomic boost tracking

`coex.rs` and `pti.rs` export `18` `extern "C"` functions matching `main/coex.c` and `main/coex_pti.c`:

| Layer | Exported `extern "C"` symbols | Behaviour |
| --- | --- | --- |
| HAL PTI accessors (`coex.rs`) | `openmac_hal_coex_pti_init`, `openmac_hal_set_rx_active_pti`, `openmac_hal_set_rx_ack_pti`, `openmac_hal_set_wifi_default_pti`, `openmac_hal_set_rx_beacon_pti`, `openmac_hal_clear_rx_beacon_pti`, `openmac_hal_set_tx_pti` | Low-level MMIO register RMW helpers across `0x6003_32ac..0x6003_5094`. |
| Runtime hooks (`coex.rs`) | `openmac_coex_hal_init`, `openmac_coex_init`, `openmac_coex_on_channel_change`, `openmac_coex_tx_prepare`, `openmac_coex_tx_complete`, `openmac_coex_set_mesh_connected`, `openmac_coex_handle_start_event`, `openmac_coex_handle_schm_event`, `openmac_coex_handle_status_event`, `openmac_coex_handle_tbtt_event`, `openmac_coex_watchdog_tick`, `openmac_coex_get_stats` | Initialise RX/default PTIs, classify/program TX slots (`0..3`), track atomic boosts, and fill `openmac_coex_stats_t`. |
| Pure bitpackers (`pti.rs`) | `openmac_coex_classify_tx_frame`, `openmac_coex_compute_tx_pti`, `openmac_coex_pack_tx_config_pti`, `openmac_coex_pack_tx_plcp2_pti`, `openmac_coex_pack_rx_pti`, `openmac_coex_pack_default_pti`, `openmac_coex_pack_rx_beacon_pti`, `openmac_coex_calc_schm_slice_us` | Stateless register bitfield encoders and `0x00ff_ffff`-clamped schedule slice calculator. |

Whenever `fallback_pti > 10` or `req_event != 0`, `openmac_coex_tx_prepare()` increments `COEX_TX_BOOSTS`. If `req_event != 0`, it also increments `COEX_INFLIGHT_BOOSTS`, which `openmac_coex_tx_complete(req_event)` decrements via lock-free `compare_exchange_weak` so completion, retry exhaustion, and channel-switch reclamation never underflow. `openmac_coex_get_stats()` returns `openmac_coex_stats_t { starts, wifi_slices, bt_slices, tx_boosts, active }`.

### Bitfield packing helpers in pti.rs

The eight pure C-ABI functions in `pti.rs` perform stateless masking and range clamping shared between target MMIO writes and Linux host tests:

| Helper (`pti.rs`) | Input arguments | Exact register / bit transformation |
| --- | --- | --- |
| `openmac_coex_pack_tx_config_pti` | `orig_tx_cfg`, `pti_a` | `(orig_tx_cfg & 0x0fff_ffff) \| ((pti_a & 0x0f) << 28)`. |
| `openmac_coex_pack_tx_plcp2_pti` | `orig_plcp2`, `pti_b..e`, `dur_us` | Keeps `orig_plcp2 & 0x0f`; packs `pti_d[7:4]`, `pti_c[11:8]`, `pti_b[15:12]`, `pti_e[19:16]`, `dur_us[31:20]`. |
| `openmac_coex_pack_rx_pti` | `orig_reg`, `rx_active_pti`, `rx_ack_pti` | Keeps `[31:8]`; sets `rx_active_pti[3:0]` and `rx_ack_pti[7:4]`. |
| `openmac_coex_pack_default_pti` | `orig_reg`, `default_pti` | Keeps bits outside `[11:8]`; writes `default_pti & 0x0f` at `[11:8]`. |
| `openmac_coex_pack_rx_beacon_pti` | `orig_reg`, `beacon_pti` | Keeps bits outside `[15:12]`; writes `beacon_pti & 0x0f` at `[15:12]`. |
| `openmac_coex_calc_schm_slice_us` | `duration`, `period`, `interval_us` | Multiplies `duration * period * interval_us` in `u64`, clamping at `0x00ff_ffff`. |

Runtime event hooks `openmac_coex_set_mesh_connected()`, `openmac_coex_handle_schm_event()`, `openmac_coex_handle_status_event()`, `openmac_coex_handle_tbtt_event()`, `openmac_coex_on_channel_change()`, and `openmac_coex_watchdog_tick()` are preserved as ABI symbols matching `main/coex.h`, while `openmac_coex_handle_start_event()` marks `COEX_ACTIVE = true` and increments `COEX_STARTS`.

## MbedTLS FFI layer in openmac-crypto

`rust/openmac-crypto/src/lib.rs` exports `14` `extern "C"` functions declared in `components/80211_mac_rust/openmac_crypto_ffi.h`. On Xtensa targets, `build.rs` generates Rust bindings over `12` MbedTLS headers (`aes.h`, `bignum.h`, `ccm.h`, `cipher.h`, `cmac.h`, `ctr_drbg.h`, `ecp.h`, `entropy.h`, `md.h`, `pkcs5.h`, `platform_util.h`, `sha256.h`) using `MBEDTLS_CONFIG_FILE="mbedtls/esp_config.h"` (`xtensa-esp32-none-elf` or `xtensa-esp32s3-none-elf`) and links ESP-IDF's `mbedtls` component.

On Linux host targets (`cargo test`), `build.rs` points `bindgen` at `$(IDF_PATH)/components/mbedtls/mbedtls` with `MBEDTLS_CONFIG_FILE="mbedtls_host_config.h"` and compiles the upstream MbedTLS C files via `compile_host_mbedtls()` so identical NIST and IEEE test vectors execute off-target without modifying any production primitives.

All integer-returning primitives use four shared return codes: `RS_CRYPTO_OK = 0`, `RS_CRYPTO_ERR_ARG = -1`, `RS_CRYPTO_ERR_INTERNAL = -2`, and `RS_CRYPTO_ERR_AUTH = -3`.

| FFI function (`openmac_crypto_ffi.h`) | MbedTLS backing primitive | Key constraints and validation |
| --- | --- | --- |
| `rs_crypto_fill_random(out, len)` | `mbedtls_entropy` + `mbedtls_ctr_drbg` (`"openmac-rs"`) | Splits large entropy draws into `MBEDTLS_CTR_DRBG_MAX_REQUEST` chunks. |
| `rs_crypto_sha256_vec(n, addr, len, out)` | `mbedtls_sha256_starts/update/finish` | Scatter-gather SHA-256 producing a `32`-byte digest. |
| `rs_crypto_hmac_sha256_vec(...)` | `mbedtls_md_hmac_*` (`MBEDTLS_MD_SHA256`) | Accepts zero-length keys via a static `1`-byte dummy pointer. |
| `rs_crypto_hmac_sha1_vec(...)` | `mbedtls_md_hmac_*` (`MBEDTLS_MD_SHA1`) | Backs WPA2 `PRF-X` and `HMAC-SHA1-128` EAPOL MICs (`20`-byte out). |
| `rs_crypto_pbkdf2_hmac_sha1(...)` | `mbedtls_pkcs5_pbkdf2_hmac_ext` | Requires `iterations > 0`; returns `OK` immediately for `out_len == 0`. |
| `rs_crypto_aes_cmac_128_vec(...)` | `mbedtls_cipher_cmac_*` (`AES_128_ECB`) | Vectored 128-bit AES-CMAC used by BIP-CMAC-128 (`MMIE`). |
| `rs_crypto_aes_ccm_encrypt(...)` | `mbedtls_ccm_encrypt_and_tag` (`AES-128`) | Parameterised nonce, AAD, plaintext, and tag (`8` B tag for CCMP). |
| `rs_crypto_aes_ccm_decrypt(...)` | `mbedtls_ccm_auth_decrypt` (`AES-128`) | Maps `MBEDTLS_ERR_CCM_AUTH_FAILED` directly to `RS_CRYPTO_ERR_AUTH` (`-3`). |
| `rs_crypto_p256_scalar_mul(k, pt, out)` | `mbedtls_ecp_mul` (`SECP256R1`) | Validates `1 <= k < N`; multiplies curve generator `G` when `point_xy == NULL`. |
| `rs_crypto_p256_point_add(p, q, out)` | `mbedtls_ecp_muladd` (`1*P + 1*Q`) | Verifies both uncompressed `64`-byte points before addition. |
| `rs_crypto_p256_point_is_on_curve(pt)` | `mbedtls_ecp_check_pubkey` | Prepends `0x04` tag and verifies P-256 curve membership. |
| `rs_crypto_p256_solve_y_sq(x, y2, qr, y)` | `mbedtls_mpi` modular arithmetic (`P`) | Evaluates `x^3 - 3x + B mod P`, Euler QR flag, and `(P+1)/4` square root. |
| `rs_crypto_mod_add` / `mod_mul` | `mbedtls_mpi_add_mpi` / `mul_mpi` + `mod_mpi` | Constant-format big-endian 32-byte arithmetic modulo `P` or `N`. |
| `rs_crypto_zeroize(buf, len)` | `mbedtls_platform_zeroize` | Non-optimisable memory wipe for cryptographic buffers. |

## RAII key containers, replay counters, and T-table AES

`rust_crate/src/crypto.rs` defines seven `CryptoError` variants (`InvalidArg`, `BufferTooSmall`, `AuthFailed`, `Replay`, `Unsupported`, `SilentDiscard`, `CryptoBackend`) and encloses all secret buffers inside RAII types (`Key16`, `Key32`, `Key48`, `Key64`, and `SecretBytes<N>`). Each type implements `Drop` via `ffi::zeroize_bytes()`, `PartialEq` via volatile `ffi::ct_eq()`, and `Debug` as `[REDACTED]`.

`ReplayCounter` tracks a 48-bit monotonic `Option<u64>` packet number. `check(pn)` rejects `pn <= last_pn` with `CryptoError::Replay`, and callers invoke `commit(pn)` only after decryption and MIC validation pass. Outbound engines increment TX sequence counters via `next_ccmp_pn(&mut pn)`, which refuses to increment past `CCMP_MAX_PN` (`0xFFFF_FFFF_FFFE`, `2^48 - 2`) to prevent 48-bit AES-CCM nonce reuse.

### T-table AES block cipher and key derivation

`AesCipher` implements `128`, `192`, and `256`-bit keys (`10`, `12`, and `14` rounds) and scrubs its `rk: [u32; 60]` round-key array with volatile writes in `Drop`. `encrypt_block()` looks up a compile-time `1 KiB` `AES_TE0: [u32; 256]` table combined with word rotations, eliminating per-byte S-box and MixColumns loops. That optimisation reduces block cost from ~8,000 CPU cycles down to compact table lookups, removing the throughput bottleneck that previously held software CCMP on 802.11s mesh near 1 Mbps on a 160 MHz Xtensa core.

The CCM wrappers in `rust/openmac-crypto` route Xtensa firmware through ESP-IDF Mbed TLS. With `CONFIG_MBEDTLS_HARDWARE_AES=y`, `esp_config.h` selects `MBEDTLS_AES_ALT`, so CCM uses the ESP32/ESP32-S3 AES peripheral for AES block operations. This is distinct from the Wi-Fi MAC key-slot offload, which remains disabled because the current RX path is not reliable. Host and non-Xtensa builds keep the zero-allocation software CCM implementation, which processes complete blocks with unaligned word loads/stores and supports exact in-place operation.

Five `#![no_std]` key-derivation and wrapping primitives sit above MbedTLS and `AesCipher`:

- `hkdf_extract()` and `hkdf_expand()`: RFC 5869 SHA-256 extract and multi-block expand.
- `sha256_prf_bits()` and `sha256_prf()`: IEEE 802.11-2020 §12.7.1.7.2 `KDF-Hash-Len` (`counter_le16 || label || context || out_bits_le16`).
- `prf_sha1()`: legacy WPA2 `PRF-X` (`label || 0x00 || context || counter_u8`).
- `aes_key_wrap()` and `aes_key_unwrap()`: RFC 3394 key wrap with `AES_KW_DEFAULT_IV = [0xA6; 8]` verified via `ct_eq()` before releasing unwrapped key data.
- `aes_siv_encrypt()` and `aes_siv_decrypt()`: RFC 5297 AES-SIV-CMAC (`32`, `48`, or `64`-byte keys) using `aes_s2v()` (`gf128_dbl`, `aes_cmac_any`) and `aes_ctr_crypt()` (clearing bits `31` and `63` of the synthetic IV `V`). Under `aes_s2v()`, `S = DBL(S) ^ CMAC(K1, AD_i)` chains every AAD vector before branching on plaintext length (`>= 16` XORs the end with `K1`, `< 16` pads and XORs `DBL(S)`).

`aes_key_wrap()` and `aes_key_unwrap()` validate aligned 8-byte blocks (`plain.len() >= 16`, `wrapped.len() >= 24`, six 64-bit mixing rounds), wiping `out` before returning `CryptoError::AuthFailed` whenever the integrity check fails.

Mesh AMPE derives its `32`-byte `AEK` (`ampe_derive_aek`) and `16`-byte `MTK` (`ampe_derive_mtk`) using `AKM_SAE_WIRE = [0x00, 0x0F, 0xAC, 0x08]` and lexicographically ordered addresses, nonces, and link IDs:

- `ampe_derive_aek()`: feeds a `16`-byte `SecretBytes` context (`AKM_SAE_WIRE(4) || min_mac(6) || max_mac(6)`) into `sha256_prf(pmk, "AEK Derivation", ...)`.
- `ampe_derive_mtk()`: feeds an `84`-byte `SecretBytes` context (`min_nonce(32) || max_nonce(32) || min_link_id(2) || max_link_id(2) || AKM_SAE_WIRE(4) || min_mac(6) || max_mac(6)`) into `sha256_prf(pmk, "Temporal Key Derivation", ...)`.

## CCMP-128, BIP-CMAC-128, and SAE Group 19

### CCMP-128 frame construction and verification

`ccmp_build_aad()` constructs the `22..=30`-byte IEEE 802.11 AAD (`CCMP_AAD_MAX_LEN = 30`) from raw headers. For Data frames it masks subtype bits `[6:4]` (`hdr[0] & 0x8F`), whereas Management frames retain all subtype bits; it forces `Protected = 1` (`hdr[1] & 0x47 | 0x40`), copies `Addr1..Addr3`, preserves only the 4-bit fragment number in Sequence Control, appends optional `Addr4`, and retains QoS TID bits `[3:0]`.

| AAD byte offset | Field encoded | Mask / condition |
| --- | --- | --- |
| `0..2` | Frame Control (`fc0`, `fc1`) | Data masks `fc0 & 0x8F`; Mgmt keeps `fc0`; both set `(fc1 & 0x47) \| 0x40`. |
| `2..20` | `Addr1` (`6`), `Addr2` (`6`), `Addr3` (`6`) | Copied verbatim from MAC header bytes `4..22`. |
| `20..22` | Sequence Control (`seq_ctrl`) | `[hdr[22] & 0x0F, 0x00]` (masks 12-bit sequence number, retains 4-bit fragment number). |
| `22..28` | Optional `Addr4` (`6` B) | Appended only when `ToDS = 1 && FromDS = 1` (4-address Mesh Data). |
| `+2` | Optional QoS Control (`2` B) | Appended for QoS Data frames as `[qos[0] & 0x0F, 0x00]`. |

`ccmp_build_nonce()` packs `[priority | (is_mgmt << 4), A2[0..6], PN[5..0]]` (`CCMP_NONCE_LEN = 13`). `ccmp_encrypt_frame()` prepends the 8-byte CCMP header (`PN0, PN1, 0, (ExtIV=0x20)|(key_id<<6), PN2..PN5`) and delegates AEAD encryption to `rs_crypto_aes_ccm_encrypt`. `ccmp_decrypt_frame()` checks the replay window before decryption, wipes outputs on tag mismatch, commits `pn` on success, and returns `CcmpDecryptInfo { hdr_len, plain_len, pn, key_id }`.

`bip_cmac_128_sign()` and `bip_cmac_128_verify()` protect broadcast/multicast `Deauth` and `Disassoc` frames with `MmieIe` (`EID_MMIE = 76`, `MMIE_LEN = 16`, `key_id`, 6-byte little-endian `IPN`, and an 8-byte AES-CMAC-128 tag computed over `20`-byte BIP AAD, frame body, and zeroed MIC). `bip_compute_mic()` constructs the 20-byte BIP AAD as `[mgmt_frame[0], mgmt_frame[1] & 0x47, mgmt_frame[4..22]]`, requires `mmie_frame_offset >= 24 && mmie_frame_offset + 18 == mgmt_frame.len()`, and `bip_cmac_128_verify()` validates `key_id`, checks and commits `ReplayCounter` (`IPN`), and compares the truncated 8-byte MIC via `ct_eq()`.

### NIST P-256 curve parameters and SAE Dragonfly

`SaeContext` executes IEEE 802.11-2020 §12.4 SAE Dragonfly over NIST P-256 (`SAE_GROUP_P256 = 19`) across four states in `SaeState`: `Nothing`, `Committed`, `Confirmed`, and `Accepted`. Five big-endian 32-byte constants parameterise constant-time field reductions, Simplified SWU mapping (`P256_Z = -10 mod P`), modular inversion (`P256_P_MINUS_2`), and 48-byte `HKDF` expansion reduction (`P256_R256_MOD_P = 2^256 mod P`), alongside `P256_P`, `P256_N`, `P256_N_MINUS_1`, `P256_A`, and `P256_B`.

PWE derivation supports both modern and legacy stations:

1. Hash-to-Element (`p256_derive_pwe_h2e`): computes `pwd_seed = HKDF-Extract(ssid_or_mesh_id, passphrase)`, expands 48-byte `u1` (`"SAE Hash to Element u1 P1"`) and `u2` (`"SAE Hash to Element u2 P2"`), reduces each modulo `P` via `mod_reduce_48_p()` (computing `(val[..16] * P256_R256_MOD_P + val[16..48]) mod P`), maps both points via constant-time Simplified SWU (`p256_sswu`), sums `P1 + P2`, and multiplies by `val = (HKDF-Extract(None, max(MAC) || min(MAC)) mod (N - 1)) + 1`.
2. Hunting-and-Pecking (`p256_derive_pwe_hp`): always executes at least `40` iterations (`counter = 1..=40`, capping at `200` if no quadratic residue has appeared yet). After finding a valid `x`, `ct_select_slice()` swaps `passphrase` for random `stub_pw` bytes across remaining loop iterations so execution latency never leaks passphrase-dependent loop counts.

Inside `p256_derive_pwe_hp()`, every `x_cand` first tests `ct_lt_be(&x_cand, &P256_P)` and replaces out-of-range candidates with zero before `p256_solve_y_sq_qr_only()` checks quadratic residue status. After the loop terminates, `p256_solve_y_sq()` and `mod_neg()` select `y1` or `P - y1` in constant time based on parity (`pwd_seed[31] & 0x01 == y1[31] & 0x01`).

During the four-message exchange, `prepare_commit()` draws secret scalars `rand_s` and `mask_s`, setting `own_scalar = (rand_s + mask_s) mod N` and `own_element = -(mask_s * PWE)`. `process_commit()` enforces `group == 19`, returns `CryptoError::SilentDiscard` for reflected peer commits (`ct_eq` on scalar and element), checks `1 < scalar < N` and P-256 curve membership, computes shared EC point `K = rand_s * (peer_scalar * PWE + peer_element)`, hashes `keyseed = HMAC-SHA256(0^32, K.x)`, and expands `kck || pmk` via `sha256_prf(keyseed, "SAE KCK and PMK", (own_scalar + peer_scalar) mod N)` while taking the MSB 16 bytes of `own_scalar + peer_scalar mod N` as `pmkid`.

`build_confirm()` increments `send_confirm` (or sets `0xFFFF` on `is_reconfirm`) and authenticates `(send_confirm || own_scalar || own_element || peer_scalar || peer_element)` under `kck`. `verify_confirm()` enforces monotonic `peer_rc` (`CryptoError::Replay`), checks the peer HMAC tag with `ct_eq()`, and promotes `state` to `SaeState::Accepted`. Calling `SaeContext::clear()` (or dropping `SaeContext`) invokes `ffi::zeroize_bytes()` across `pwe`, `sae_rand`, scalars, elements, `kck`, `pmk`, and `pmkid`.

### Cryptographic sizes, SAE structs, and P-256 domain constants

| Constant / Type (`crypto.rs`) | Value / Layout | Scope |
| --- | --- | --- |
| `SHA1_LEN` / `SHA256_LEN` / `AES_128_KEY_LEN` | `20` / `32` / `16` B | Core digest and AES-128 key widths. |
| `AES_SIV_IV_LEN` / `AMPE_AEK_LEN` / `AMPE_MTK_LEN` | `16` / `32` / `16` B | AES-SIV synthetic IV (`EID_MIC`) and AMPE keys (`AKM_SAE_WIRE = [0x00, 0x0F, 0xAC, 0x08]`). |
| `CCMP_AAD_MAX_LEN` / `NONCE_LEN` / `MAX_PN` | `30` B / `13` B / `0xFFFF_FFFF_FFFE` | IEEE 802.11 AAD cap (4-addr QoS+Mesh), CCM nonce, and PN wrap guard. |
| `SAE_KEY_LEN` / `SAE_PMKID_LEN` / `SAE_GROUP_P256` | `32` B / `16` B / `19` | P-256 scalar/key width, PMKID slice, and IANA group ID. |
| `SaeCommitData` | `status_code`, `group`, `is_h2e`, `token_len`, `token[64]`, `has_scalar_elem`, `scalar[32]`, `element[64]` | Parsed/serialised Commit state passed between `SaeContext` and `AuthFrame::SaeCommit` (`STATUS_SUCCESS = 0`, `ANTI_CLOGGING_TOKEN_REQ = 76`, `UNSUPPORTED_GROUP = 77`, `SAE_HASH_TO_ELEMENT = 126`). |
| `SaeConfirmData` | `status_code`, `send_confirm`, `confirm[32]` | Confirm counter (`1..=0xFFFF`) and HMAC-SHA256 tag. |
| `SaeContext` | `state`, `group`, `h2e`, `send_confirm`, `peer_rc`, `sync`, `pwe`, `sae_rand`, `own_scalar`, `own_element`, `peer_scalar`, `peer_element`, `kck`, `pmk`, `pmkid` | Stateful Group 19 Dragonfly session shared across WPA3-SAE STA and 802.11s Mesh. |
| `P256_*` constants | `P256_P`, `P256_N`, `P256_N_MINUS_1`, `P256_A`, `P256_B`, `P256_Z` (`-10 mod P`), `P256_P_MINUS_2`, `P256_R256_MOD_P` | Big-endian 32-byte constants driving `mod_add()`, `mod_mul()`, `mod_pow()`, `mod_neg()`, `be_sub_raw()`, and `mod_reduce_48_p()`. |

### Wire SAE framing and software vs hardware crypto handoff

`AuthFrame` (`frame.rs`) serialises `SaeCommitData` (`auth_alg = 3`, `auth_seq = 1`) and `SaeConfirmData` (`auth_alg = 3`, `auth_seq = 2`):

- Commit body: writes `group = 19` (`u16`), optional anti-clogging `token` (`<= 64` bytes when `status_code == 76`), `own_scalar` (`32` B), and `own_element` (`64` B). Rejected groups return `STATUS_UNSUPPORTED_GROUP` (`77`) without scalar or element fields.
- Confirm body: writes `send_confirm` (`u16`) followed by the `32`-byte HMAC-SHA256 tag.

Across the MAC data plane, every unicast and group data frame is encrypted and decrypted in software (`ccmp_encrypt_frame()` / `ccmp_decrypt_frame()`). The hardware key-table path (`openmac_hw_crypto_set_key()`, `16` pairwise slots, ESP-IDF-verified register layout) is gated off on firmware targets. Bench evidence shows ESP32-S3 WDEV does not encrypt TX frames from the key table, and hardware RX decryption did not arm with any derived register combination. See [[wifi/hal-dma-and-tx-hardening|HAL DMA rings and TX hardening]]. The runtime still treats `RS_RX_CRYPTO_HW_KEY_MISS` (`2`) as the software-fallback trigger whenever the hardware RX path reports a key miss. Broadcast GTK traffic, protected Management frames, and 4-address 802.11s mesh frames stay in software CCMP-128 and BIP-CMAC-128 unconditionally.

:::see-also
- [[wifi/hal-dma-and-tx-hardening|HAL DMA rings and TX hardening]]
- [[wifi/sta-ap-and-rsna|STA, SoftAP, AP+STA, and RSNA]]
- [[wifi/mesh-80211s|IEEE 802.11s encrypted mesh]]
- [[guides/ota-and-coex|OTA updates and BLE coexistence]]
:::
