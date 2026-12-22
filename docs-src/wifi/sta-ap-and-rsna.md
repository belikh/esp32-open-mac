---
title: STA, SoftAP, AP+STA, and RSNA
summary: Station MLME state machine, SoftAP 8-client engine, concurrent AP+STA channel synchronisation, WPA2-PSK/WPA3-SAE RSNA 4-way handshakes, and PMF enforcement.
section: wifi
order: 50
icon: lock
audience: developers
status: stable
---

`components/80211_mac_rust/rust_crate/src/sta.rs`, `ap.rs`, and `rsna.rs` implement IEEE 802.11 infrastructure Station (`STA`), SoftAP (`AP`), concurrent `AP+STA`, and WPA2-PSK / WPA3-SAE key management in `#![no_std]` Rust with zero heap allocation.

In `RS_MODE_STA`, `RS_MODE_AP`, and `RS_MODE_APSTA`, `MacRuntime` groups `StaCore`, `ApCore`, `PeerRateTable`, `BaSessionTable`, `TxAmpduCollector`, and `BaRxScratch` inside `InfraStack<IO>`. This layout lets the STA and SoftAP virtual interfaces share one rate table and one Block Ack engine without duplicating static pools. Standalone test harnesses can alternatively instantiate `StaNode<IO>` or `ApNode<IO>` directly.

## Station MLME state machine

`StaCore` (`sta.rs`) tracks scanning, anti-downgrade AKM selection, HT20/HT40 bandwidth inference, authentication, association, RSNA 4-way handshake, and beacon supervision across seven `StaState` states: `Stopped`, `Idle`, `Scanning`, `Authenticating`, `Associating`, `FourWayHandshake`, and `Connected`.

| Parameter | Constant | Value | Role |
| --- | --- | --- | --- |
| Scan cache capacity | `STA_MAX_SCAN_RESULTS` | `16` | Maximum cached `ScanResult` entries (evicts weakest RSSI when full). |
| Multi-channel dwell | `SCAN_DWELL_US` | `130_000` | Per-channel dwell (`130 ms`) across channels `1..=13`. |
| Single-channel dwell | `SCAN_SINGLE_DWELL_US` | `150_000` | Dwell (`150 ms`) when `start_scan` targets one channel. |
| Probe Request delays | `SCAN_PROBE_DELAY_US` / `SECOND` | `25_000` / `85_000` | Deferred active Probe Request offsets so `change_channel_ex` completes first. |
| Handshake timer / limit | `HANDSHAKE_RETRY_US` / `MAX` | `500_000` / `5` | Retransmit period (`500 ms`, up to `5` retries) across Auth, Assoc, and 4-Way. |
| Beacon timeout | `BEACON_TIMEOUT_US` | `6_000_000` | Triggers `WIFI_REASON_BEACON_TIMEOUT` (`200`) after `6 s` without AP traffic. |
| Max MSDU payload | `STA_MAX_PAYLOAD_LEN` | `1520` | Ethernet payload cap accepted by `on_tx_ethernet()`. |

### StaConfig, ScanResult, and StaStats layout

`StaConfig` implements `Drop` via `ffi::zeroize_bytes(&mut self.passphrase)` so passphrases are wiped when the configuration drops. Its runtime mirror comes from `StaConfig::from_runtime(&OpenMacConfig, own_mac)`:

| Field | Default / source | Purpose |
| --- | --- | --- |
| `own_mac` / `hw_filter_slot` / `hw_crypto_slot` | `ZERO_MAC` / `0` / `0` | Station MAC, hardware RX filter slot, and pairwise CCMP key slot. |
| `netif_iface` | `STA_1_MAC_INTERFACE_TYPE` | Logical `esp_netif` target for up/down signalling and RX Ethernet delivery. |
| `ssid` / `ssid_len` | `[0; 32]` / `0` | Target infrastructure SSID (up to `32` bytes). |
| `passphrase` / `passphrase_len` | `[0; 64]` / `0` | ASCII PSK/SAE credential (zeroised on `Drop`). |
| `bssid` / `bssid_set` | `ZERO_MAC` / `false` | Optional target BSSID lock when multiple APs share an SSID. |
| `auth_mode` / `pmf_capable` / `pmf_required` | `Open` / `true` / `false` | Requested authentication policy and IEEE 802.11w PMF settings. |
| `auto_connect` / `channel` / `bandwidth` | `false` / `1` / `Bw20` | Initial channel clamped to `1..=13` and preferred HT width. |
| `ht_enabled` / `ampdu_enabled` / `hw_crypto_enabled` | `true` / `true` / `true` | Feature switches controlling HT IEs, ADDBA, and WDEV CCMP offload. |
| `ba_win_size` / `link_fail_threshold` | `8` / `5` | Block Ack reorder buffer limit and consecutive TX failure trigger. |

Each discovered BSS updates a `ScanResult` record storing `valid`, `bssid`, `ssid`, `ssid_len`, `channel`, `secondary_channel` (`SecondaryChanOffset`), `rssi`, `authmode`, `pmf_capable`, `pmf_required`, `sae_h2e`, `ht_capable`, `ht40_capable`, `sgi_20`, `sgi_40`, `beacon_interval`, and `last_seen_us`.

`StaStats` accumulates `16` `u32` diagnostics counters exported via runtime snapshots: `scan_runs`, `probe_req_tx`, `beacons_rx`, `auth_tx`, `assoc_tx`, `eapol_rx`, `eapol_tx`, `tx_data`, `rx_data`, `rx_decrypt_errors`, `pmf_errors`, `downgrade_rejects`, `disconnects`, `addba_tx`, `addba_rx`, and `ba_rx_reordered`.

### Deferred scanning and anti-downgrade AP selection

When `start_scan(active, target_channel, now_us, io)` runs, `StaCore` queues `change_channel_ex(scan_current_ch, Bw20)` and sets the hardware filter via `filters_set_scanning(0, &own_mac)`. Active `ProbeReqFrame` transmissions are deferred inside `tick()` until `25 ms` (`SCAN_PROBE_DELAY_US`) and `85 ms` (`SCAN_SECOND_PROBE_DELAY_US`) after entering each channel so `wifi_hardware_task` completes its RF tune before slot `0` transmits.

`record_scan_result()` parses incoming `BeaconFrame` and `ProbeRespFrame` bodies (`SuppRatesIe`, `ExtRatesIe`, `DsParamsIe`, `RsnIe`, `RsnxIe`, `HtCapIe`, `HtOpIe`). It sets `sae_h2e` whenever `RsnxIe` advertises `RSNX_CAP_SAE_H2E` (`0x20`), extracts `PeerRateCaps` via `extract_ht_rate_caps()`, and infers `secondary_channel`.

If `connect()` is called before any matching BSS exists in `scan_results`, `StaCore` sets `connect_after_scan = true` and performs a full active scan across channels `1..=13`. On scan completion, `find_matching_ap()` picks the strongest-RSSI matching AP and evaluates `select_akm_for_ap()`:

- `AuthMode::Wpa3Sae` accepts only `Wpa3Sae` or `Wpa2Wpa3Psk` beacons advertising `pmf_capable = true`, returning `WIFI_REASON_NO_AP_FOUND_W_COMPATIBLE_SECURITY` (`210`) otherwise.
- `AuthMode::Wpa2Wpa3Psk` selects `RsnaAkm::Wpa3Sae` whenever the AP advertises SAE and PMF, falling back to `RsnaAkm::Wpa2Psk` only on WPA2-only APs.
- `AuthMode::Wpa2Psk` rejects Open or WPA3-only APs and honours local `pmf_required`.
- `AuthMode::Open` requires unencrypted Open beacons.

### Station authentication, association, and 4-way flow

In `begin_auth_with_ap()`, `StaCore` derives `wpa2_pmk` via `derive_wpa2_pmk()` for PSK connections, computes `active_bw` (`Bw40Above`, `Bw40Below`, or `Bw20`) using `infer_ap_bandwidth()`, switches radio channel and client filter (`filters_set_client`), and enters `StaState::Authenticating`.

For `RsnaAkm::Wpa3Sae`, `send_auth_step()` allocates `Wpa3SaeSta` and starts Group 19 SAE (preferring H2E whenever the AP advertised `sae_h2e`). `on_rx_frame_tagged()` feeds `FC_STYPE_AUTH` responses into `Wpa3SaeSta::on_rx_auth_body()`, driving `SendSaeCommit` (`SAE_SEQ_COMMIT = 1`), `SendSaeConfirm` (`SAE_SEQ_CONFIRM = 2`), and `SaeAccepted`. On a `500 ms` handshake timeout, `retry_auth_frame()` re-emits the current Commit or Confirm frame with its active SAE scalars preserved.

Once `AssocRespFrame` or Reassociation Response returns `STATUS_SUCCESS` (`0`):

1. `StaCore` saves `aid`, updates `target_ap` HT capabilities (`ht40_capable`, `sgi_20`, `sgi_40`) from the response `HtCapIe` and `HtOpIe`, and selects the next phase by `negotiated_akm`.
2. Open connections invoke `complete_connection()` immediately, setting `port_authorized = true`, entering `StaState::Connected`, calling `io.mark_iface_up()`, posting `WIFI_EVENT_STA_CONNECTED`, and sending TX `AddbaReq` if HT and A-MPDU are active.
3. `Wpa2Psk` instantiates `StaRsna` and moves to `StaState::FourWayHandshake`; `Wpa3Sae` advances straight to `FourWayHandshake` using the already-seeded `wpa3_sta` session.
4. When `handle_eapol_rx()` receives `StaRsnaOutput::SendM4AndInstall`, it transmits M4 unencrypted first (`send_eapol_frame(frame, false, io)`), installs `ptk.tk` into `hw_crypto_slot = 0` (`KeyCipher::Ccmp128`, falling back to software CCMP if hardware slot assignment fails), installs `gtk` and optional `igtk`, zeroes all replay counters, and invokes `complete_connection()`.
5. When `SendGroupM2AndUpdate` arrives during Group Key rotation, `StaCore` first runs `ampdu_tx.flush_queue(&bssid, 0, io)` and drains any resulting BARs so encrypted `Group Key M2` leaves in strict CCMP Packet Number (`PN`) order, then swaps `gtk` and resets `gtk_rx_replay`.

### Station RX/TX data path and PMF protection

Incoming `FC_TYPE_CTRL` BAR and BA frames hit `on_rx_frame_tagged()` before `MacHeader::parse()`. Valid BAR frames from `target_ap.bssid` run `ba.handle_bar()` into `BaRxScratch`, replay released MPDUs through `deliver_data_mpdu()`, and reply with `ControlFrame::compressed_ba()`. QoS unicast data frames targeting `own_mac` enter `ba.receive_mpdu()` with a leading tag byte `(iface_tag << 4) | hw_crypto_bits` whenever `RxBaState::Established` holds.

`deliver_data_mpdu()` enforces five guards before lifting payloads up to `esp_netif`:

1. Drops frames flagged `RxCryptoStatus::HwMicErr` and increments `rx_decrypt_errors`.
2. Verifies `!hdr.to_ds && hdr.from_ds`, `hdr.addr2 == target_ap.bssid`, and destination unicast/multicast scope, dropping reflected multicast packets where `hdr.addr3 == own_mac`.
3. Validates `ccmp_parse_hdr` and `rx_replay[tid]` / `gtk_rx_replay[tid]` when `hw_crypto_status == HwOk`, or runs software `ccmp_decrypt_frame()` otherwise.
4. Rejects unencrypted frames when `negotiated_akm.is_some()` except `ETHERTYPE_PAE` (`0x888E`) EAPOL frames before or during rekeying.
5. Extracts `LlcSnap`, passes `ETHERTYPE_PAE` frames (`hdr.addr1 == own_mac`) to `handle_eapol_rx()`, requires `port_authorized == true` for all other protocols, reconstructs an Ethernet II header `[DA(6)][SA(6)][EtherType(2)]`, and calls `io.rx_to_netif()`.

On TX, `on_tx_ethernet()` drops frames unless `Connected && port_authorized`, enforces `payload.len() <= 1520`, assigns TX sequence via `ba.assign_tx_seq_at(&bssid, 0, now_us)`, selects unicast AP rate via `rates.select_rate(&bssid, now_us)` even for broadcast/multicast destination addresses (because `Addr1 == BSSID` over the air), writes `MacHeader::data_3addr` + `LlcSnap` + payload, selects hardware CCMP (`write_hw_ccmp_tx_frame` + `RS_TX_FLAG_HW_ENCRYPT`) or software `ccmp_encrypt_frame()`, submits via `ampdu_tx.submit_frame()`, and drains `pop_pending_bar()`.

When `pmf_active && port_authorized` holds, `StaCore` drops unprotected unicast `FC_STYPE_DEAUTH`, `FC_STYPE_DISASSOC`, and `FC_STYPE_ACTION` frames. It verifies unicast management frames with `ccmp_decrypt_frame()` (`mgmt_rx_replay`) and broadcast Deauth/Disassoc MMIE tags with `bip_cmac_128_verify()` (`igtk`, `igtk_rx_replay`).

### StaCore tick timers and StaNode wrapper

`StaCore::tick()` advances multi-channel scanning (`1..=13`), enforces `HANDSHAKE_RETRY_US` (`500_000` us, `5` attempts) across `Authenticating`, `Associating`, and `FourWayHandshake`, and tears down silent links after `BEACON_TIMEOUT_US` (`6_000_000` us). `disconnect_internal()` optionally sends a Deauth frame (`REASON_DEAUTH_LEAVING`), clears `hw_ptk_slot`, removes `target_ap.bssid` from `rates`, `ba`, and `ampdu_tx`, tears down HW RX BA slots (`0..8`), brings `STA_1_MAC_INTERFACE_TYPE` down, and posts `WIFI_EVENT_STA_DISCONNECTED`.

`StaNode<IO>` embeds `StaCore`, `PeerRateTable`, `BaSessionTable`, `TxAmpduCollector`, and `BaRxScratch`, delegating `init()`, `start()`, `stop()`, `start_scan()`, `stop_scan()`, `connect()`, `disconnect()`, `on_rx_frame()`, `on_tx_ethernet()`, `on_tx_status()`, and `tick()`.

For QoS Block Ack negotiation, `StaCore::handle_ba_action()` processes incoming `AddbaReq` (programming `io.hw_ba_rx_setup()` and returning `AddbaResp`), `AddbaResp`, and `Delba` (calling `io.hw_ba_rx_teardown()` when `is_initiator == true`).

### Station events and reason codes

`StaCore` serialises packed `#[repr(C)]` event payloads directly into `io.post_wifi_event()`:

| Constant / Struct | Numeric ID | Fields (`#[repr(C)]`) |
| --- | --- | --- |
| `WIFI_EVENT_SCAN_DONE` / `WifiEventScanDone` | `1` | `status: u32`, `number: u8`, `scan_id: u8`, `_pad: [u8; 2]`. |
| `WIFI_EVENT_STA_START` / `WIFI_EVENT_STA_STOP` | `2` / `3` | Empty payload. |
| `WIFI_EVENT_STA_CONNECTED` / `WifiEventStaConnected` | `4` | `ssid[32]`, `ssid_len: u8`, `bssid[6]`, `channel: u8`, `authmode: u32`, `aid: u16`, `_pad[2]`. |
| `WIFI_EVENT_STA_DISCONNECTED` / `WifiEventStaDisconnected` | `5` | `ssid[32]`, `ssid_len: u8`, `bssid[6]`, `reason: u8`, `rssi: i8`. |
| `WIFI_EVENT_HOME_CHANNEL_CHANGE` | `45` | Posted on channel/bandwidth changes (`IDF_AUTH_*`: `0`, `3`, `6`, `7`). |

Reason constants posted in `WifiEventStaDisconnected` and `disconnect_internal()` are `WIFI_REASON_UNSPECIFIED` (`1`), `WIFI_REASON_DEAUTH_LEAVING` (`3`), `WIFI_REASON_4WAY_HANDSHAKE_TIMEOUT` (`15`), `WIFI_REASON_BEACON_TIMEOUT` (`200`), `WIFI_REASON_NO_AP_FOUND` (`201`), `WIFI_REASON_AUTH_FAIL` (`202`), `WIFI_REASON_ASSOC_FAIL` (`203`), `WIFI_REASON_HANDSHAKE_TIMEOUT` (`204`), and `WIFI_REASON_NO_AP_FOUND_W_COMPATIBLE_SECURITY` (`210`).

## SoftAP engine

`ApCore` (`ap.rs`) manages an Open or WPA2-PSK access point supporting up to `MAX_AP_CLIENTS = 8` concurrent stations with AIDs `1..=8`, per-client sequence counters, hardware or software CCMP encryption, and intra-BSS L2 bridging.

| Parameter | Constant / value | Role |
| --- | --- | --- |
| Client limit | `MAX_AP_CLIENTS = 8` | Fixed `ApClient` array and clamp ceiling for `ap_max_connections`. |
| Max MSDU payload | `AP_MAX_PAYLOAD_LEN = 1520` | Ethernet payload limit accepted by `on_tx_ethernet()` and `deliver_data_mpdu()`. |
| Idle timeout | `CLIENT_IDLE_TIMEOUT_US = 60_000_000` | Inactive clients are disassociated after `60 s` (`REASON_DISASSOC_INACTIVITY = 4`). |
| Handshake timer / max | `HANDSHAKE_RETRY_US = 500_000` / `5` | Retransmits M1 or `ApRsna::retransmit_m3()` up to `5` times (`500 ms` cadence). |
| AP events (`wifi_event_t`) | `12`, `13`, `14`, `15`, `47` | `AP_START`, `AP_STOP`, `AP_STACONNECTED`, `AP_STADISCONNECTED`, `AP_WRONG_PASSWORD`. |

### ApConfig, ApClient, and ApStats layout

`ApConfig::from_runtime(&OpenMacConfig, own_mac, is_apsta)` selects `hw_filter_slot = 1` and `hw_crypto_slot_base = 1` in `AP+STA` mode (or `0` in standalone AP mode), binds `netif_iface = AP_2_MAC_INTERFACE_TYPE`, defaults `beacon_interval_tu = 100` if zero, clamps `max_connections` to `1..=8`, and wipes `passphrase` via `Drop`.

Each `ApClient` slot (`ApClientState`: `Idle`, `Authenticated`, `Associated`, `Authorized`) stores `in_use`, `mac`, `aid`, `mgmt_seq`, `rsna: Option<ApRsna>`, `ptk: Option<Ptk>`, `hw_key_slot: Option<u8>`, `tx_pn`, `rx_replay: [ReplayCounter; 16]`, `mgmt_tx_pn`, `mgmt_rx_replay`, `pmf_active`, `rate_caps: PeerRateCaps`, `last_seen_us`, `last_rssi`, `handshake_last_tx_us`, and `handshake_retries`.

`ApStats` exports `14` `u32` counters: `beacons_tx`, `probe_resp_tx`, `auth_rx`, `assoc_rx`, `eapol_tx`, `eapol_rx`, `tx_data`, `rx_data`, `intra_bss_fwd`, `rx_decrypt_errors`, `wrong_password_events`, `addba_tx`, `addba_rx`, and `ba_rx_reordered`.

### Beaconing, client admission, and intra-BSS forwarding

On `ApCore::start()`, the AP derives `pmk` when secured, generates fresh `16`-byte `GTK` (`key_id = 1`) and `IGTK` (`key_id = 4`) via `fill_random()`, optionally applies channel/BW when `set_channel == true`, programs `filters_set_ap()`, brings up `AP_2_MAC_INTERFACE_TYPE`, and posts `WIFI_EVENT_AP_START` (`12`). Inside `tick()`, every `max(beacon_interval_tu, 20) * 1024` us triggers `io.notify_coex_tbtt()` before sending a broadcast Beacon containing `SSID` (empty if `ssid_hidden`), `SuppRatesIe`, `ExtRatesIe`, `DsParamsIe`, `TimIe` (advancing `dtim_count % dtim_period`), optional `RsnIe::wpa2_psk(true, false)`, and HT20/HT40 IEs.

Client state progression and data forwarding follow five rules:

1. `handle_auth()` accepts `AuthFrame::Open { auth_seq: 1 }`, responding with `STATUS_UNSUPPORTED_AUTH_ALG` (`13`) for shared-key attempts or `STATUS_AP_TOO_MANY_STAS` (`17`) when all slots are busy. Re-authentication by an existing client tears down prior `ba`, `ampdu_tx`, `rates`, and `hw_ba_rx_teardown` state across all `8` TIDs and clears its `hw_key_slot` before resetting replay counters.
2. `handle_assoc_req()` verifies client authentication (sending `DeauthFrame` with `REASON_CLASS2_FRAME_FROM_NONAUTH` if absent), validates SSID and `RsnIe` (`AKM_PSK` + `CIPHER_CCMP_128`, else `REASON_INVALID_IE` or `STATUS_INVALID_AKMP = 43`), records `pmf_active = rsn.mfpc()`, assigns `aid`, and calls `authorize_client()` immediately (Open) or starts `ApRsna::start_4way()` (WPA2-PSK).
3. On M2 `RsnaError::MicMismatch`, `handle_eapol_from_client()` increments `wrong_password_events`, posts `WIFI_EVENT_AP_WRONG_PASSWORD` (`47`, `WifiEventApWrongPassword { mac }`), and disconnects the client with `REASON_MIC_FAILURE`.
4. On M4 success, `ApCore` programs `hw_crypto_slot_base + idx` (when `< 16`) via `io.hw_crypto_set_key()`, zeroes `tx_pn` and `rx_replay`, transitions the client to `Authorized`, posts `WIFI_EVENT_AP_STACONNECTED` (`14`, `WifiEventApStaConnected { mac, aid, is_mesh_child: false }`), upserts the client in `PeerRateTable`, and sends TX `AddbaReq` if HT and A-MPDU are active.
5. In `deliver_data_mpdu()`, authorised `ToDS` multicast frames bridge both upward via `rx_to_netif()` and back onto the air via `send_broadcast_data()` (GTK-encrypted at `bcast_rate()`) whenever `authorized_count() > 1`. Unicast `ToDS` frames whose `Addr3` matches another local authorised client go directly out via `send_unicast_to_client()` (`intra_bss_fwd`) without looping through lwIP.

`ApCore::deauth_sta()` accepts either a specific client MAC or `BROADCAST_MAC`, sending protected (`ccmp_encrypt_frame` when `pmf_active && Authorized`) or open `DeauthFrame` packets, clearing `hw_key_slot`, cleaning `rates`, `ba`, and `ampdu_tx`, tearing down HW RX BA, and posting `WIFI_EVENT_AP_STADISCONNECTED` for authorised clients. `ApCore::tick()` periodically evicts clients exceeding `CLIENT_IDLE_TIMEOUT_US` (`60 s`) with `REASON_DISASSOC_INACTIVITY` and retries stalled M1/M3 handshakes up to `5` times at `500 ms` intervals.

## Concurrent AP+STA demux and channel sync

In `OperatingMode::ApSta`, `MacRuntime` activates `StaCore` (`iface_1_mac_addr`, filter slot `0`, hardware crypto slot `0`) alongside `ApCore` (`iface_2_mac_addr`, filter slot `1`, hardware crypto slots `1..=8`) inside `InfraStack<IO>`. Both interfaces share one RFPLL, one `PeerRateTable`, one `BaSessionTable`, and one `TxAmpduCollector`.

`MacRuntime::on_rx_frame()` dispatches every received frame deterministically across both virtual interfaces:

- Control frames (`FC_TYPE_CTRL`) route by Receiver Address (`RA`): `sta_mac` feeds `StaCore`, `ap_mac` feeds `ApCore`.
- Data frames (`FC_TYPE_DATA`) route by DS direction: `!to_ds && from_ds` feeds `StaCore`, while `to_ds && !from_ds` feeds `ApCore`.
- Management frames route by subtype and destination: Beacons, Probe Responses, and Assoc/Reassoc Responses go to `StaCore`; Probe Requests and Assoc/Reassoc Requests go to `ApCore`; Auth, Deauth, Disassoc, and Action frames check `addr1` (`sta_mac` or `BROADCAST_MAC` -> `StaCore`; `ap_mac` -> `ApCore`).

On every `MacRuntime::tick()`, `sync_ap_channel_to_sta()` monitors `sta.state == StaState::Connected && !sta.is_scanning()`. Whenever `sta.active_channel` or `sta.active_bw` diverges from `ap.cfg`, it immediately updates `ap.cfg.channel` and `ap.cfg.bandwidth` in place so SoftAP beacons track the upstream AP channel without disconnecting local clients.

## RSNA EAPOL-Key and WPA3-SAE engine

`rsna.rs` implements the IEEE 802.11i / 802.11-2020 EAPOL-Key framing, 4-Way Handshake (`StaRsna`, `ApRsna`), Group Key Handshake, and `Wpa3SaeSta` coordinator.

| Symbol / Constant | Value | Role |
| --- | --- | --- |
| `EAPOL_PROTO_VER_1` / `VER_2` | `1` / `2` | Supported EAPOL protocol versions (`EAPOL_TYPE_KEY = 3`, `EAPOL_KEY_DESC_RSN = 2`). |
| `EAPOL_HEADER_LEN` / `FIXED_LEN` / `MAX` | `4` / `95` / `384` B | 4-byte EAPOL header + 95-byte fixed RSN Key Descriptor (`EapolFrameBuf`). |
| `EAPOL_MIC_OFFSET` / `EAPOL_MIC_LEN` | `81` / `16` B | Slice zeroed before `compute_eapol_mic()` calculation. |
| `KEY_INFO_DESC_VER_WPA2_AES` | `2` (`0x0002`) | Selects `prf_sha1` (`PRF-384`) PTK derivation and `HMAC-SHA1-128` MIC. |
| `KEY_INFO_DESC_VER_WPA3_SAE` | `0` (`0x0000`) | Selects `sha256_prf` (`KDF-384`) PTK derivation and `HMAC-SHA256-128` MIC. |
| `KDE_EID` / `KDE_OUI_RSN` | `0xDD` / `[0x00, 0x0F, 0xAC]` | RSN KDE container: `KDE_TYPE_GTK = 1`, `KDE_TYPE_PMKID = 4`, `KDE_TYPE_IGTK = 9`. |

### Error variants and EAPOL-Key frame parsing

`RsnaError` surfaces `9` structured failure states: `MalformedFrame`, `BufferTooSmall`, `InvalidState`, `InvalidKeyInfo`, `ReplayDetected`, `MicMismatch`, `DowngradeRejected`, `MissingRequiredKey`, `SaeRejected(u16)`, and `Crypto(CryptoError)`. `EapolKeyFrame::parse()` validates the EAPOL header, checks `packet_type == 3`, checks `descriptor_type == 2`, ensures `EAPOL_KEY_FIXED_LEN + key_data_len <= body_len`, and exposes zero-copy helpers `desc_version()`, `is_pairwise()`, `is_install()`, `is_ack()`, `is_mic()`, `is_secure()`, and `is_enc_key_data()`.

| EAPOL-Key exchange step | `KEY_INFO_*` flags set | `key_nonce` | Key Data contents (plaintext or AES-KW) |
| --- | --- | --- | --- |
| 4-Way M1 (AP -> STA) | `PAIRWISE \| KEY_ACK \| desc_ver` | `ANonce` | Empty (`len = 0`). |
| 4-Way M2 (STA -> AP) | `PAIRWISE \| KEY_MIC \| desc_ver` | `SNonce` | STA RSN IE (+ `PMKID` KDE for SAE). |
| 4-Way M3 (AP -> STA) | `PAIRWISE \| INSTALL \| KEY_ACK \| KEY_MIC \| SECURE \| ENC_KEY_DATA` | `ANonce` | AES-KW(`KEK`): `AP RSN IE \|\| GTK KDE \|\| optional IGTK KDE`. |
| 4-Way M4 (STA -> AP) | `PAIRWISE \| KEY_MIC \| SECURE \| desc_ver` | Zero | Empty (`len = 0`). |
| Group M1 (AP -> STA) | `KEY_ACK \| KEY_MIC \| SECURE \| ENC_KEY_DATA` | Zero | AES-KW(`KEK`): rotated `GTK KDE`. |
| Group M2 (STA -> AP) | `KEY_MIC \| SECURE \| desc_ver` | Zero | Empty (`len = 0`). |

### Key derivation, padding, and 4-way transitions

Key containers `Ptk` (`kck`, `kek`, `tk`), `GtkKey`, `IgtkKey`, and `SecretBytes` redact debug output and zeroise memory on drop. Key material progresses through five phases:

1. PMK selection: WPA2-PSK invokes `derive_wpa2_pmk(passphrase, ssid)` (`pbkdf2_hmac_sha1`, `4096` iterations, `32` bytes), whereas WPA3-SAE consumes `sae.pmk` (`32` B) and `sae.pmkid` (`16` B) after SAE Confirm verification.
2. PTK derivation: `derive_ptk()` orders `(AA, SPA)` lexicographically and `(ANonce, SNonce)` lexicographically inside a `76`-byte `SecretBytes` context, expanding `48` bytes (`KCK[16] || KEK[16] || TK[16]`) via `prf_sha1` (WPA2) or `sha256_prf` (WPA3) under `"Pairwise key expansion"`.
3. M1 validation and M2 build (`StaRsna`): verifies `desc_version == expected_desc_version()` (`DowngradeRejected` on mismatch) and `replay_counter > last_rx_replay` (`ReplayDetected`). It generates `snonce` once per session, derives `ptk`, encodes its association RSN IE (plus `PMKID` KDE for `Wpa3Sae`), and writes M2 with `KCK` MIC.
4. M2 validation and M3 build (`ApRsna`): derives `ptk`, checks the M2 MIC with `ct_eq()`, validates the STA RSN IE, and packs `AP RSN IE || GTK KDE || optional IGTK KDE`. It pads Key Data to a `>= 16`-byte multiple of `8` with `0xDD 0x00...` per IEEE 802.11 §12.7.2, wraps it via RFC 3394 `aes_key_wrap()`, bumps `replay_counter`, and signs M3. Calling `retransmit_m3()` in `SentM3` rebuilds M3 with an incremented `replay_counter` while keeping `anonce` and `ptk`.
5. M3 validation and M4 build (`StaRsna`): verifies `ct_eq(&frame.key_nonce, &self.anonce)`, validates M3 MIC, decrypts Key Data with `aes_key_unwrap`, walks `KdeIter` (stopping at `0xDD` padding and tracking `GTK`, `IGTK`, and `RSN IE`), enforces `MFPC | MFPR` for `Wpa3Sae` plus `IGTK` presence whenever `pmf_required`, emits `StaRsnaOutput::SendM4AndInstall`, and enters `StaRsnaState::Established` where subsequent M1 Group Key rotations produce `SendGroupM2AndUpdate`.

### Wpa3SaeSta coordination and KDE tag formats

`Wpa3SaeSta` combines `SaeContext` authentication with `StaRsna` key exchange inside a single state tracker (`Wpa3SaeState`: `Idle`, `Committed`, `Confirmed`, `SaeAccepted`, `FourWay`, `Established`):

- `start_sae(h2e, rng)` prepares SAE Commit with SSID and enters `Committed`. `on_rx_auth_body()` drives peer Commit validation (handling anti-clogging token retries and H2E to H&P fallback) and `Wpa3AuthAction::SendSaeConfirm`, emitting `Wpa3AuthAction::SaeAccepted { pmk, pmkid }` once Confirm succeeds.
- `start_4way()` instantiates `StaRsna` using `RsnaAkm::Wpa3Sae` (`KEY_INFO_DESC_VER_WPA3_SAE = 0`), passing `sae.pmk` and `sae.pmkid`, and routes M1..M4 and Group M1/M2 frames through `on_rx_eapol()`.
- `KdeIter` decodes `EID = 0xDD` containers carrying `KDE_OUI_RSN = [0x00, 0x0F, 0xAC]`: `KDE_TYPE_GTK` (`1`, `key_id[1:0]` + `tx` bit + `GTK[16]`), `KDE_TYPE_PMKID` (`4`, `16` B PMKID), and `KDE_TYPE_IGTK` (`9`, `key_id: u16` + `ipn[6]` + `IGTK[16]`), stopping cleanly at IEEE 802.11 padding (`tag = 0xDD, len = 0`).

`ApNode<IO>` wraps `ApCore`, `PeerRateTable`, `BaSessionTable`, `TxAmpduCollector`, and `BaRxScratch` for standalone SoftAP host tests mirroring `StaNode<IO>`.

## Wire management and data codecs

Infrastructure and RSNA modules share zero-copy readers and writers in `components/80211_mac_rust/rust_crate/src/frame.rs`:

- `BeaconFrame`: parses and serialises `timestamp`, `beacon_interval`, `capability`, `SsidIe`, `SuppRatesIe`, `ExtRatesIe`, `DsParamsIe`, `TimIe`, `RsnIe`, `RsnxIe`, `HtCapIe`, `HtOpIe`, CSA/ExtCSA IEs, and optional mesh IEs.
- `ProbeReqFrame`, `AssocReqFrame`, and `AssocRespFrame`: handle active scan probes, AID/capability negotiation (`is_reassoc`), and HT capability extraction.
- `AuthFrame`: discriminates `Open { auth_seq, status_code }`, `SaeCommit(SaeCommitFrame)`, and `SaeConfirm(SaeConfirmFrame)` while verifying SAE length bounds and optional anti-clogging token presence (`STATUS_ANTI_CLOGGING_TOKEN_REQ = 76`).
- `DeauthFrame`: extracts `reason_code` plus optional trailing `MMIE` offset for `bip_cmac_128_verify()` verification of broadcast Deauth/Disassoc frames.

:::see-also
- [[wifi/ampdu-and-rate-control|A-MPDU aggregation and rate control]]
- [[wifi/coex-pti-and-crypto|Hardware PTI coexistence and cryptography]]
- [[wifi/mesh-80211s|IEEE 802.11s encrypted mesh]]
- [[guides/modes|Operating modes and OpenWrt mesh]]
:::
