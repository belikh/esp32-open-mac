---
title: Registers and error lookup
summary: Cross-subsystem MMIO base-address index, silicon mask ROM entry points, SRAM regions, and unified error-enum lookup linking to subsystem references.
section: reference
order: 35
icon: database
audience: developers
status: stable
---

Use this index to locate MMIO peripheral base addresses, mask ROM tables, SRAM bank ranges, and error enums across all crates in `esp32-open-mac`. Every register table links to the subsystem page that owns its bitfield layout and sequencing rules.

## Peripheral MMIO base addresses

ESP32-S3 maps Wi-Fi MAC, baseband, RW-BLE, and coexistence blocks in the `0x6000_0000` peripheral bus. Legacy ESP32 maps the Wi-Fi MAC and WDEV block at `0x3ff7_3000`.

| Subsystem | Register block | ESP32-S3 base / address | Legacy ESP32 address | Detailed bitfields |
| --- | --- | --- | --- | --- |
| Wi-Fi MAC RX filter | BSSID and MAC filter bank | `0x6003_3000..0x6003_309c` | `0x3ff7_3000..0x3ff7_309c` | [[wifi/hal-dma-and-tx-hardening]] |
| Wi-Fi RX DMA & BA table | RX ring pointers, policy, BA table | `0x6003_3084..0x6003_32b8` | `0x3ff7_3084..0x3ff7_32b8` | [[wifi/hal-dma-and-tx-hardening]] |
| Wi-Fi crypto engine | Hardware CCMP key table (`16 × 0x20` slots at `+0x80`) and control | `0x6003_3800..0x6003_3a80` | `0x3ff7_3800..0x3ff7_3a80` | [[wifi/coex-pti-and-crypto]] |
| Wi-Fi DMA IRQ & MAC ctrl | `MAC_CTRL_REG`, TXQ error/complete, DMA INT | `0x6003_3c3c..0x6003_3cb0` | `0x3ff7_3c48..0x3ff7_3cc8` | [[wifi/hal-dma-and-tx-hardening]] |
| Wi-Fi TX slot queue | `WIFI_TX_CONFIG`, `PLCP0..2`, `HT_SIG`, `BA_BM` | `0x6003_3d04..0x6003_4334` | `0x3ff7_3d1c..0x3ff7_4284` | [[wifi/hal-dma-and-tx-hardening]] |
| Wi-Fi power IRQ | `WIFI_PWR_INT_STATUS` and `CLR` | `0x6003_5118..0x6003_511c` | `0x3ff7_5118..0x3ff7_511c` | [[wifi/hal-dma-and-tx-hardening]] |
| Coex PTI arbiter | `PTI_CTRL`, `RX_BCN`, `DEFAULT_PTI`, `RX_PTI` | `0x6003_5084..0x6003_509c`, `0x6003_32ac` | Not supported | [[wifi/coex-pti-and-crypto]] |
| Baseband AGC & FFT | `AGC_FORCE`, `AGC_LIVE`, `FFT_SCALE`, `LTF_MERGE` | `0x6001_c02c..0x6001_c074`, `0x6001_cc00` | Not supported | [[wifi/csi-and-aquila]] |
| Baseband CSI & filter | `CHAN_FILT0/1`, `BB_CSI_CFG` | `0x6001_cd04..0x6001_cd0c` | Not supported | [[wifi/csi-and-aquila]] |
| PHY frequency memory | `PHY_FREQ_MEM_*` and busy sequencer | `0x6000_e0c0..0x6000_e168` | Not applicable | [[phy-hal/rfpll-calibration-and-btbb]] |
| RW-BLE 5.0 core | `RWBLECNTL`, `VERSION`, `SLOTCLK`, `FSMERR` | `0x6003_1000..0x6003_1300` | Not supported | [[ble/rwble-registers-and-em]] |
| RW-BLE EMI MMU | Exchange Memory slots `0..47` and `48..55` | `0x6003_1204..0x6003_12fc` | Not supported | [[ble/rwble-registers-and-em]] |
| SDR dump & DAC engine | `DUMP_CTRL`, `DUMP_WRITE_INDEX`, `DAC_TRIG`, `DUMP_CONFIG` | `0x6003_3d5c..0x6003_3d90` | Not supported | [[sdr/regs-and-bank-reservation]] |
| Sensitive SRAM mux | `SENSITIVE_INTERNAL_SRAM_USAGE_3_REG` | `0x600c_101c` | Not supported | [[sdr/regs-and-bank-reservation]] |

`esp32-wifi.yaml` also documents the legacy `0x3ff7_3000` `MAC_RX_FILTER_BANK` and `WIFI_MAC` SVD patch entries for host tooling. See [[reference/configuration|Configuration reference]] for the SVD register offsets.

::graphic rule/end

## Silicon mask ROM & internal SRAM regions

Both chips bind to fixed mask ROM tables during boot and override mutable slots in RAM. On ESP32-S3, `openmac-sdr` also reserves 64 KiB internal SRAM banks starting from Bank 2 downward.

| Region or symbol | Target | Address range or entry | Size | Owner page |
| --- | --- | --- | --- | --- |
| `phy_get_romfuncs()` | ESP32-S3 | `0x4000_5c58` | 165-slot `PhyRomFuncs` (`0x000..0x290`) | [[phy-hal/esp32s3-phy-and-rom]] |
| `g_phyFuns_instance` | ESP32-S3 | `0x3fcef3d8` (`phy_param` `0x2e4` B) | 30 RAM overrides | [[phy-hal/esp32s3-phy-and-rom]] |
| `phy_get_romfuncs()` | ESP32 | `0x4000_4100` | 107-slot `PhyEsp32RomFuncs` (`0x1ac` B) | [[phy-hal/esp32-phy-and-rom]] |
| `rom_phyFuns` / `g_phyFuns_instance` | ESP32 | `0x3ffae0c0` / `0x3ffae0c4` | Pointer + struct instance | [[phy-hal/esp32-phy-and-rom]] |
| Internal DMA SRAM prefix | ESP32-S3 / ESP32 | `0x3fc0_0000` / `0x3ff0_0000` | `DMA_SRAM_ADDR_MASK = 0xfff0_0000` | [[wifi/mac-architecture-and-ffi]] |
| SDR Dump Bank 2 (`BankSelect::Bank0`) | ESP32-S3 | `0x3fcd_0000..0x3fce_0000` | 64 KiB (default reserved) | [[sdr/regs-and-bank-reservation]] |
| SDR Dump Bank 1 (`BankSelect::Bank1`) | ESP32-S3 | `0x3fcc_0000..0x3fcd_0000` | 64 KiB (`reserve-two-banks`) | [[sdr/regs-and-bank-reservation]] |
| SDR Dump Bank 0 (`BankSelect::Bank2`) | ESP32-S3 | `0x3fcb_0000..0x3fcc_0000` | 64 KiB (`reserve-all-banks`) | [[sdr/regs-and-bank-reservation]] |
| DIRAM I/D bounds | ESP32-S3 | `0x3fc8_8000` DRAM / `0x4037_8000..0x403c_b700` IRAM | Checked via `SramBounds` | [[sdr/regs-and-bank-reservation]] |

Notice the bank naming convention across RX and TX: `DUMP_BANK2_BASE` (`0x3fcd_0000`) is the first reserved 64 KiB block (`BankSelect::Bank0` in `tx_lab.rs`, `usage_bit = 1 << 2`), while `DUMP_BANK0_BASE` (`0x3fcb_0000`) requires `reserve-all-banks` (`BankSelect::Bank2`, `usage_bit = 1 << 0`). See [[sdr/tx-lab-and-dac|TX lab and DAC engine]] for the TX bank mapping.

::graphic rule/end

## Wi-Fi MAC, crypto, and shim errors

The 802.11 MAC crate (`rust_crate`) and `openmac-wifi` C-ABI shim return typed Rust errors internally and standard ESP-IDF `esp_err_t` codes at C boundaries.

### `CryptoError` (`components/80211_mac_rust/rust_crate/src/crypto.rs`)

| Variant | Meaning | Subsystem reference |
| --- | --- | --- |
| `InvalidArg` | Null pointer, zero-length buffer, or invalid key length. | [[wifi/coex-pti-and-crypto]] |
| `BufferTooSmall` | Output slice cannot fit the encrypted frame or MIC tag. | [[wifi/coex-pti-and-crypto]] |
| `AuthFailed` | AES-CCM, AES-SIV, or BIP-CMAC-128 tag verification failed. | [[wifi/coex-pti-and-crypto]] |
| `Replay` | Received PN or IPN was not strictly greater than the peer watermark. | [[wifi/coex-pti-and-crypto]] |
| `Unsupported` | Cipher suite or group key configuration is not implemented. | [[wifi/coex-pti-and-crypto]] |
| `SilentDiscard` | Malformed CCMP header or unencrypted data frame discarded per 802.11 rules. | [[wifi/coex-pti-and-crypto]] |
| `CryptoBackend` | Underlying `openmac-crypto` MbedTLS call returned an error. | [[wifi/coex-pti-and-crypto]] |

### `FrameError` & `RxCryptoStatus` (`frame.rs`, `types.rs`)

| Enum | Variants | Context | Subsystem reference |
| --- | --- | --- | --- |
| `FrameError` | `BufferTooSmall`, `UnexpectedEof`, `InvalidHeader`, `InvalidLength`, `InvalidElement`, `Unsupported` | 802.11 management/data codec parse and build failures | [[wifi/mac-architecture-and-ffi]] |
| `RxCryptoStatus` | `None`, `HwOk`, `HwKeyMiss`, `HwMicErr` | Hardware CCMP RX offload status reported by `openmac-hal` | [[wifi/hal-dma-and-tx-hardening]] |

### 802.11 MAC C-ABI enums & TX flags (`80211_mac_interface.h`)

| Enum or bitmask | Values / flags | Owner reference |
| --- | --- | --- |
| `RS_TX_FLAG_*` | `NONE = 0x00`, `NO_ACK = 0x01`, `HT40 = 0x02`, `AMPDU = 0x04`, `HW_ENCRYPT = 0x08`, `REPORT_STATUS = 0x10` | [[wifi/hal-dma-and-tx-hardening]] |
| `rs_mac_interface_type_t` | `STA_1 = 0`, `STA_2 = 1`, `AP_1 = 2`, `AP_2 = 3`, `MESH_1 = 4` | [[wifi/esp-wifi-shim-and-netif]] |
| `rs_event_type_t` | `MAC_TX_DATA_FRAME = 0`, `MAC_FREE_RX_DATA = 1`, `PHY_RX_DATA = 2`, `PHY_TX_STATUS = 3` | [[wifi/mac-architecture-and-ffi]] |
| `rs_operating_mode_t` | `RS_MODE_MESH = 0`, `RS_MODE_STA = 1`, `RS_MODE_AP = 2`, `RS_MODE_APSTA = 3` | [[wifi/sta-ap-and-rsna]] |
| `rs_auth_mode_t` | `OPEN = 0`, `WPA2_PSK = 1`, `WPA3_SAE = 2`, `WPA2_WPA3_PSK = 3` | [[wifi/sta-ap-and-rsna]] |
| `rs_key_cipher_t` | `NONE = 0`, `CCMP_128 = 1`, `TKIP = 2`, `BIP_CMAC_128 = 3` | [[wifi/coex-pti-and-crypto]] |
| `rs_chan_bw_t` | `RS_BW_20 = 0`, `RS_BW_40_ABOVE = 1`, `RS_BW_40_BELOW = 2` | [[wifi/ampdu-and-rate-control]] |

### `RsnaError` (`components/80211_mac_rust/rust_crate/src/rsna.rs`)

| Variant | Meaning | Subsystem reference |
| --- | --- | --- |
| `MalformedFrame` | Truncated EAPOL-Key, SAE commit/confirm, or AMPE frame. | [[wifi/sta-ap-and-rsna]] |
| `BufferTooSmall` | Caller buffer too small to encode handshake reply. | [[wifi/sta-ap-and-rsna]] |
| `InvalidState` | Handshake message arrived out of order for current STA/AP/mesh state. | [[wifi/sta-ap-and-rsna]] |
| `InvalidKeyInfo` | EAPOL-Key descriptor flags, version, or KDE length failed validation. | [[wifi/sta-ap-and-rsna]] |
| `ReplayDetected` | EAPOL-Key replay counter did not advance past the last accepted frame. | [[wifi/sta-ap-and-rsna]] |
| `MicMismatch` | EAPOL-Key MIC or SAE confirm verification failed. | [[wifi/sta-ap-and-rsna]] |
| `DowngradeRejected` | Peer RSN capabilities attempted to strip PMF or downgrade AKM. | [[wifi/sta-ap-and-rsna]] |
| `MissingRequiredKey` | Missing PMK, PTK, GTK, or IGTK for requested operation. | [[wifi/sta-ap-and-rsna]] |
| `SaeRejected(u16)` | Peer rejected SAE commit or confirm with IEEE 802.11 status code. | [[wifi/sta-ap-and-rsna]] |
| `Crypto(CryptoError)` | Wrapped cryptographic failure from key derivation or AEAD. | [[wifi/sta-ap-and-rsna]] |

### `openmac-wifi` and `openmac-csi` `esp_err_t` codes

| Constant | Returned by | Cause | Reference |
| --- | --- | --- | --- |
| `OPENMAC_ESP_ERR_WIFI_NOT_INIT` | `esp_wifi_*`, `esp_wifi_80211_tx` | Wi-Fi driver has not called `esp_wifi_init()`. | [[wifi/esp-wifi-shim-and-netif]] |
| `OPENMAC_ESP_ERR_WIFI_NOT_STARTED` | `esp_wifi_80211_tx`, `esp_wifi_connect` | `esp_wifi_start()` has not been called yet. | [[wifi/esp-wifi-shim-and-netif]] |
| `OPENMAC_ESP_ERR_WIFI_NOT_STOPPED` | Mode/init teardown paths | Operation requires `esp_wifi_stop()` first. | [[wifi/esp-wifi-shim-and-netif]] |
| `OPENMAC_ESP_ERR_WIFI_IF` | `esp_wifi_80211_tx`, `esp_wifi_set_config` | Interface is neither STA nor AP. | [[wifi/esp-wifi-shim-and-netif]] |
| `OPENMAC_ESP_ERR_NO_MEM` | `esp_wifi_80211_tx`, `esp_wifi_internal_tx`, `aquila_stream_start` | 12-frame smart pool exhausted or TX queue rejected frame. | [[wifi/hal-dma-and-tx-hardening]] |
| `ESP_ERR_NOT_SUPPORTED` | `openmac-csi` on ESP32, `lte0` PPP check | Hardware feature unavailable on target or disabled in `sdkconfig`. | [[wifi/csi-and-aquila]] |

### ESP-IDF numeric `esp_err_t` codes checked in Rust

| Symbol | Value | Checked by | Reference |
| --- | --- | --- | --- |
| `ESP_OK` | `0` | All ESP-IDF C-ABI shims (`esp_wifi_*`, `lte_netif`, `ota_server`, `openmac-phy`) | [[wifi/esp-wifi-shim-and-netif]] |
| `ESP_FAIL` | `-1` | `openmac-phy` NVS version/MAC checks, `openmac-ble` init/notify stubs | [[phy-hal/rfpll-calibration-and-btbb]] |
| `ESP_ERR_NO_MEM` | `0x101` | `openmac-wifi`, `openmac-csi`, `openmac-app/lte_netif.rs`, `ota_server.rs` | [[wifi/hal-dma-and-tx-hardening]] |
| `ESP_ERR_INVALID_ARG` | `0x102` | `openmac-wifi`, `openmac-csi`, `openmac-app/mac.rs`, `lte_netif.rs` | [[lte/lte0-netif-and-cli]] |
| `ESP_ERR_INVALID_STATE` | `0x103` | `openmac-wifi`, `openmac-app/lte_netif.rs` (detached `lte0` TX) | [[lte/lte0-netif-and-cli]] |
| `ESP_ERR_NOT_FOUND` | `0x105` | `openmac-wifi` scan/config lookup | [[wifi/esp-wifi-shim-and-netif]] |
| `ESP_ERR_NOT_SUPPORTED` | `0x106` | `openmac-csi` (ESP32), `openmac-wifi`, `lte_netif` PPP refusal | [[wifi/csi-and-aquila]] |
| `ESP_ERR_NVS_NOT_FOUND` | `0x1102` | `openmac-app/lte_cli.rs` (`lte sim clear` / `load`) | [[lte/softsim-and-crypto]] |
| `ESP_ERR_NVS_NO_FREE_PAGES` / `NEW_VERSION_FOUND` | `0x110d` / `0x1110` | `main_app.rs` (`nvs_flash_init` auto-erase recovery) | [[start/install]] |

::graphic rule/end

## BLE controller & ATT error codes

`openmac-ble` reports standard Bluetooth Core Specification ATT error codes on the wire and signed integers on the C ABI.

### `ATT` error codes (`rust/openmac-ble/src/gatt.rs`)

| Constant | Hex | Meaning | Subsystem reference |
| --- | --- | --- | --- |
| `ATT_ERR_INVALID_HANDLE` | `0x01` | Attribute handle is `0x0000` or outside `0x0001..=0x000c`. | [[ble/gatt-server-and-c-api]] |
| `ATT_ERR_WRITE_NOT_PERMITTED` | `0x03` | Client attempted to write a read-only GAP/GATT/Telemetry handle. | [[ble/gatt-server-and-c-api]] |
| `ATT_ERR_INVALID_PDU` | `0x04` | ATT PDU length did not match the opcode format. | [[ble/gatt-server-and-c-api]] |
| `ATT_ERR_REQUEST_NOT_SUPPORTED` | `0x06` | Unsupported ATT opcode (for example Prepare Write or Signed Write). | [[ble/gatt-server-and-c-api]] |
| `ATT_ERR_INVALID_OFFSET` | `0x07` | Read offset exceeded attribute value length (`ATT_MTU = 23`). | [[ble/gatt-server-and-c-api]] |
| `ATT_ERR_ATTRIBUTE_NOT_FOUND` | `0x0a` | No matching attribute in requested handle range. | [[ble/gatt-server-and-c-api]] |
| `ATT_ERR_INVALID_ATTR_VAL_LEN` | `0x0d` | Write length invalid (such as CCCD length != 2 or > 20 B control write). | [[ble/gatt-server-and-c-api]] |
| `ATT_ERR_UNSUPPORTED_GROUP_TYPE` | `0x10` | Read By Group Type UUID was neither `0x2800` nor `0x2801`. | [[ble/gatt-server-and-c-api]] |

### `openmac_ble_gatt_notify` return codes

| Code | Condition | Subsystem reference |
| --- | --- | --- |
| `0` | Notification queued in `TxQueue` and Core 0 scheduler woken. | [[ble/connections-and-llcp]] |
| `-1` | No active BLE connection (`!connected`). | [[ble/gatt-server-and-c-api]] |
| `-2` | Central has not written `0x0001` to Telemetry CCCD (`0x000a`). | [[ble/gatt-server-and-c-api]] |
| `-3` | Notification queue full (`TXQ_NORMAL_LIMIT = 12` slots, reserving 4 for LLCP). | [[ble/connections-and-llcp]] |

::graphic rule/end

## SDR capture & TX lab errors

`openmac-sdr` defines `SdrError` for LO/hardware operations, `RingStatus`/`PingPongStatus` for capture integrity, and integer C-ABI return codes for `openmac_sdr_pingpong_capture_1p92m`.

### `SdrError` (`rust/openmac-sdr/src/lib.rs`)

| Variant | Cause | Subsystem reference |
| --- | --- | --- |
| `UnsupportedTarget` | Function invoked on non-ESP32-S3 silicon or non-Xtensa host target. | [[sdr/overview]] |
| `InvalidArg` | Sample count, rate, frequency, or buffer slice out of bounds. | [[sdr/regs-and-bank-reservation]] |
| `NotReady` | SDR hardware not initialised or `RadioSessionGuard` busy. | [[sdr/overview]] |
| `BankUnavailable` | Static `.data`/`.bss`/`.iram` overlaps required SRAM dump bank. | [[sdr/regs-and-bank-reservation]] |
| `Timeout` | Hardware dump completion, DAC `DONE`, or calibration poll exceeded limit. | [[sdr/pingpong-rx-and-dsp]] |
| `IntegrityFailed` | Unwritten `RING_SENTINEL` or `BURST_SENTINEL` word detected after capture. | [[sdr/pingpong-rx-and-dsp]] |
| `PllOutOfWindow` | Requested frequency lies outside ESP32-S3 RFPLL lock range (`1842..=2800` MHz). | [[sdr/lo-fastlock-and-ctdo]] |
| `TxForbidden` | `TxPermit` validation failed or `tx-lab` feature is disabled. | [[sdr/tx-lab-and-dac]] |
| `ParseError` | CLI or diagnostic input could not be parsed. | [[sdr/overview]] |

### `RingStatus`, `PingPongStatus`, and C-ABI codes

| Enum / code | Variants or values | Subsystem reference |
| --- | --- | --- |
| `RingStatus` & `PingPongStatus` | `Ok`, `Late`, `AgeExceeded`, `StartMismatch`, `EndNotFound`, `LengthInvalid` | [[sdr/pingpong-rx-and-dsp]] |
| `openmac_sdr_pingpong_capture_1p92m` | `>= 0` (samples written), `-1` (`invalid_arg`), `-2` (`unavailable_single_bank`), `-3` (`psram_oom`), `-4` (`timeout`), `-5` (`seam_overrun`) | [[sdr/pingpong-rx-and-dsp]] |

::graphic rule/end

## LTE stack errors (`LteError`)

`openmac-lte/src/error.rs` uses one unified `LteError` enum across downlink PHY, uplink PHY, SoftSIM, RRC UPER, NAS EMM/ESM, `LteModem`, and `lte0` netif validation.

| Variant | Layer / cause | Subsystem reference |
| --- | --- | --- |
| `InvalidArg` | Out-of-range bandwidth, MCS, PRACH root, or malformed IPv4 header on `lte0`. | [[lte/lte0-netif-and-cli]] |
| `BufferTooShort` | Truncated UPER, NAS, RLC, or MAC PDU input slice. | [[lte/rrc-uper-codecs]] |
| `BufferTooSmall` | Output slice too small for encoded UPER, NAS, or TLV record. | [[lte/nas-emm-esm-and-plmn]] |
| `CrcMismatch` | PBCH CRC-16, PDCCH RNTI CRC-16, or Turbo code-block CRC-24A/B mismatch. | [[lte/downlink-phy-and-pbch]] |
| `AuthFailed` | Milenage `MAC` mismatch or NAS/PDCP `EIA2` integrity tag failure. | [[lte/softsim-and-crypto]] |
| `SqnSyncFailure` | USIM `SQN` window check failed; caller must build `AUTS` resync token. | [[lte/softsim-and-crypto]] |
| `Unsupported` | Cell BW `> 50 PRB` for native SIB, unsupported EARFCN/band, or unsupported IE. | [[lte/pdcch-pdsch-and-tdd]] |
| `NotFound` | PSS/SSS, PBCH, PCFICH, PDCCH grant, or PLMN directory entry not found. | [[lte/pdcch-pdsch-and-tdd]] |
| `InvalidState` | `LteModem` or `LteUe` rejected unexpected message, or `lte0` packet sent while detached. | [[lte/modem-engine]] |
| `ParseError` | Malformed SoftSIM TLV/KV profile or ASN.1 UPER bitfield value. | [[lte/softsim-and-crypto]] |

### LTE protocol state machines, NAS causes, and band checks

| Symbol | Values / constants | Reference |
| --- | --- | --- |
| `UeState` (`ue.rs`) | `Idle`, `CellSelected`, `RrcConnecting`, `RrcConnected`, `NasAuthenticating`, `NasSecured`, `Attached(BearerInfo)` | [[lte/modem-engine]] |
| `LteModemState` (`modem.rs`) | `Idle`, `Scanning`, `CellSelected`, `RandomAccess`, `RrcConnecting`, `RrcConnected`, `NasAuthenticating`, `NasSecured`, `Attached(BearerInfo)`, `Detaching` | [[lte/modem-engine]] |
| `EMM` cause constants (`nas.rs`) | `EMM_CAUSE_MAC_FAILURE = 20`, `EMM_CAUSE_SYNCH_FAILURE = 21` | [[lte/nas-emm-esm-and-plmn]] |
| `AttachBandCheck` (`lte_cli.rs`) | `SupportedTdd`, `HalfDuplexFdd`, `UnsupportedUl`, `UnknownBand` | [[lte/lte0-netif-and-cli]] |

::graphic rule/end

## Multi-protocol radio error enums

Each crate under `multi-protocol` exports its own `no_std` error enum without heap allocation.

| Crate | Error enum | Key variants | Subsystem reference |
| --- | --- | --- | --- |
| `openmac-elrs` | `ElrsError` | `HardwareBandUnsupported`, `UnsupportedConfig`, `FrequencyOutOfRange`, `InvalidArg`, `BufferTooShort`, `BufferTooSmall`, `SyncNotFound`, `CrcMismatch`, `FecFailure`, `UidMismatch`, `InvalidState` | [[multi-protocol/elrs]] |
| `openmac-rc` | `RcError` | `InvalidConfig`, `InvalidFrequency`, `InvalidRate`, `BufferTooShort`, `SyncNotFound`, `CrcMismatch`, `InvalidLength`, `InvalidFrame`, `TxNotPermitted`, `UnsupportedChannel` | [[multi-protocol/rc-protocols]] |
| `openmac-ism24` | `GfskError` | `SampleRateTooLow`, `InvalidDeviation`, `UnsupportedBitRate`, `InvalidBt`, `InvalidAmplitude`, `InputTooShort`, `BufferTooSmall` | [[multi-protocol/ism24-esb-and-ant]] |
| `openmac-ism24` | `EsbError` | `InvalidAddressLen`, `InvalidPayloadLen`, `InvalidRfChannel`, `PipeTableFull`, `NoSync`, `Truncated`, `CrcMismatch`, `DuplicatePacket`, `Gfsk(GfskError)`, `BufferTooSmall`, `InvalidTxState` | [[multi-protocol/ism24-esb-and-ant]] |
| `openmac-ism24` | `AntError` | `NoSync`, `Truncated`, `ChecksumMismatch`, `CrcMismatch`, `NetworkKeyMismatch`, `InvalidNetworkSlot`, `InvalidRfChannel`, `InvalidPage`, `BurstError`, `BufferTooSmall`, `Gfsk(GfskError)` | [[multi-protocol/ism24-esb-and-ant]] |
| `openmac-dect` | `DectBandError`, `DectGfskError`, `MacError`, `TdmaError` | `UnsupportedByEsp32S3`, `SampleRateTooLow`, `InvalidAmplitude`, `InvalidSlotIndex`, `NoSync`, `UnexpectedChannel` | [[multi-protocol/dect]] |
| `openmac-ntn` | `NtnError` | `UnsupportedHardwareBand`, `InvalidConfig`, `InvalidOrbit`, `InvalidGeometry`, `InvalidSib19`, `BufferTooSmall`, `BitStreamEof`, `InvalidRange`, `SyncNotFound`, `FecUncorrectable`, `InvalidBurst`, `ValidityExpired`, `TxNotPermitted` | [[multi-protocol/ntn-satellite]] |
| `openmac-dvbt` | `DvbtError` | `InvalidArg`, `UnsupportedBand`, `RsUncorrectable`, `TpsBchUncorrectable`, `TpsSyncInvalid`, `SyncNotFound`, `PilotSyncLost`, `TsSyncLost`, `TxForbidden` | [[multi-protocol/dvbt-cofdm]] |

::graphic rule/end

## C-ABI exported symbol index

Rust crates expose `#[no_mangle] extern "C"` symbols across the ESP-IDF headers and CMake targets so applications, lwIP, and `rust_crate` link without any `.c` files.

### 802.11 MAC FFI (`components/80211_mac_rust/rust_crate/src/`)

| Source file | Exported symbols | Header / consumer |
| --- | --- | --- |
| `interface.rs` | `interface_init`, `rs_get_next_mac_event_raw`, `rs_mac_event_queue_depth`, `rs_get_time_us`, `rs_task_yield_or_delay`, `rs_task_delay_ms`, `rs_get_mac_rx_frame`, `rs_rx_mac_frame`, `c_recycle_mac_rx_frame`, `rs_get_smart_frame`, `c_recycle_tx_smart_frame`, `rs_recycle_tx_smart_frame`, `rs_transmit_80211_frame`, `rs_tx_smart_frame`, `rs_transmit_ampdu_batch`, `c_post_tx_status`, `rs_recycle_tx_status`, `rs_dma_get_hw_crypto_status`, `c_hand_rx_to_mac_stack`, `rs_mark_iface_up`, `rs_mark_iface_down`, `rs_recycle_mac_tx_data`, `rs_change_channel`, `rs_change_channel_ex`, `rs_filters_set_scanning`, `rs_filters_set_client_with_bssid`, `rs_filters_set_ap_mode`, `rs_filters_set_mesh_mode`, `rs_hw_crypto_set_key`, `rs_hw_crypto_clear_key`, `rs_hw_ba_rx_setup`, `rs_hw_ba_rx_teardown`, `rs_set_operating_mode`, `rs_get_iface_mac`, `rs_get_runtime_cfg`, `c_push_mac_command`, `rs_poll_mac_command`, `rs_post_wifi_event`, `rs_log`, `rs_request_tx_pwctrl_background`, `rs_notify_coex_tbtt`, `c_transmit_data_frame`, `c_mac_task`, `rs_recycle_dma_item` | `components/80211_mac_rust/include/80211_mac_interface.h`, `openmac-hal`, `openmac-wifi` |
| `lib.rs` | `rust_mac_task`, `rs_mac_get_channel`, `rs_mac_get_scan_ap_num`, `rs_mac_get_scan_records`, `rs_mac_sta_get_ap_info`, `rs_mac_sta_get_rssi`, `rs_mac_ap_get_sta_count`, `rs_mac_ap_get_sta_mac` | `openmac-wifi` |

See [[wifi/mac-architecture-and-ffi|MAC architecture and FFI]] for parameter types and pool ownership contracts.

### HAL, Coex PTI, CSI, and Crypto (`rust/openmac-{hal,coex,csi,crypto}/`)

| Crate / module | Exported symbols | Consumer / reference |
| --- | --- | --- |
| `openmac-hal/hardware.rs` | `wifi_hardware_task`, `wifi_interrupt_handler`, `transmit_80211_frame`, `openmac_hw_transmit_ampdu_batch`, `openmac_hw_change_channel_ex`, `request_channel_change`, `request_tx_pwctrl_background`, `request_coex_start`, `request_coex_schm`, `request_coex_tbtt`, `request_coex_mesh_status`, `openmac_hw_wait_ready`, `openmac_hw_set_operating_mode`, `openmac_hw_get_operating_mode`, `openmac_hw_crypto_set_key`, `openmac_hw_crypto_clear_key`, `openmac_hw_dma_get_hw_crypto_status`, `openmac_hw_ba_rx_setup`, `openmac_hw_ba_rx_teardown`, `set_bssid_filter`, `set_some_kind_of_rx_policy`, `filters_set_scanning_mode`, `filters_set_client_mode`, `filters_set_ap_mode`, `filters_set_mesh_mode` | [[wifi/hal-dma-and-tx-hardening]] |
| `openmac-hal/hwinit.rs` | `hwinit`, `hal_init_esp32`, `ic_enable_rx_esp32`, `hal_mac_tsf_reset_openmac`, `hal_mac_tsf_reset_esp32`, `esp_wifi_internal_update_mac_time_openmac` | [[wifi/hal-dma-and-tx-hardening]] |
| `openmac-coex/coex.rs` | `openmac_coex_hal_init`, `openmac_coex_init`, `openmac_coex_on_channel_change`, `openmac_coex_tx_prepare`, `openmac_coex_tx_complete`, `openmac_coex_set_mesh_connected`, `openmac_coex_handle_start_event`, `openmac_coex_handle_schm_event`, `openmac_coex_handle_status_event`, `openmac_coex_handle_tbtt_event`, `openmac_coex_watchdog_tick`, `openmac_coex_get_stats`, `openmac_hal_coex_pti_init`, `openmac_hal_set_rx_active_pti`, `openmac_hal_set_rx_ack_pti`, `openmac_hal_set_wifi_default_pti`, `openmac_hal_set_rx_beacon_pti`, `openmac_hal_clear_rx_beacon_pti`, `openmac_hal_set_tx_pti` | [[wifi/coex-pti-and-crypto]] |
| `openmac-coex/pti.rs` | `openmac_coex_classify_tx_frame`, `openmac_coex_compute_tx_pti`, `openmac_coex_pack_tx_config_pti`, `openmac_coex_pack_tx_plcp2_pti`, `openmac_coex_pack_rx_pti`, `openmac_coex_pack_default_pti`, `openmac_coex_pack_rx_beacon_pti`, `openmac_coex_calc_schm_slice_us` | [[wifi/coex-pti-and-crypto]] |
| `openmac-csi/csi.rs` | `openmac_csi_len_align`, `openmac_csi_check_first_word_invalid`, `openmac_csi_extract_cfo_hz`, `openmac_csi_compute_phy_flags`, `openmac_csi_extract_from_dma_buf`, `openmac_csi_set_config`, `openmac_csi_set_enable`, `openmac_csi_register_cb`, `openmac_csi_register_ext_cb`, `openmac_csi_is_enabled`, `openmac_csi_reapply_hw_config`, `openmac_csi_isr_latch_rx_gain`, `openmac_csi_note_tx_us`, `openmac_csi_process_rx_dma_item` | [[wifi/csi-and-aquila]] |
| `openmac-csi/stream.rs` | `aquila_node_id_from_mac`, `aquila_encode_aqci_v11`, `aquila_select_csi_slice`, `aquila_rl_init`, `aquila_rl_allow`, `aquila_stream_start`, `aquila_stream_stop`, `aquila_stream_set_gain_lock`, `aquila_stream_set_sweep`, `aquila_stream_set_loop_ccw`, `aquila_stream_set_rate_limit`, `aquila_stream_set_filter`, `aquila_stream_set_ht_only`, `aquila_stream_set_beacon_ms`, `aquila_stream_request_dump`, `aquila_stream_send_probe`, `aquila_stream_print_status` | [[wifi/csi-and-aquila]] |
| `openmac-crypto/lib.rs` | `rs_crypto_fill_random`, `rs_crypto_sha256_vec`, `rs_crypto_hmac_sha256_vec`, `rs_crypto_hmac_sha1_vec`, `rs_crypto_pbkdf2_hmac_sha1`, `rs_crypto_aes_cmac_128_vec`, `rs_crypto_aes_ccm_encrypt`, `rs_crypto_aes_ccm_decrypt`, `rs_crypto_p256_scalar_mul`, `rs_crypto_p256_point_add`, `rs_crypto_p256_point_is_on_curve`, `rs_crypto_p256_solve_y_sq`, `rs_crypto_mod_add`, `rs_crypto_mod_mul`, `rs_crypto_zeroize` | [[wifi/coex-pti-and-crypto]] |

### PHY, Wi-Fi Shim, BLE, and Application (`rust/openmac-{phy,wifi,ble,app,firmware}/`)

| Crate / module | Exported symbols | Consumer / reference |
| --- | --- | --- |
| `openmac-phy/init.rs` | `phy_enter_critical`, `phy_exit_critical`, `esp_phy_rf_get_on_ts`, `esp_phy_common_clock_enable`, `esp_phy_common_clock_disable`, `esp_wifi_bt_power_domain_on`, `esp_wifi_bt_power_domain_off`, `esp_wifi_power_domain_on`, `esp_wifi_power_domain_off`, `esp_phy_modem_init`, `esp_phy_modem_deinit`, `esp_phy_get_init_data`, `esp_phy_release_init_data`, `esp_phy_load_cal_data_from_nvs`, `esp_phy_store_cal_data_to_nvs`, `esp_phy_erase_cal_data_in_nvs`, `esp_phy_load_cal_and_init`, `esp_phy_enable`, `esp_phy_disable`, `esp_phy_update_country_info`, `phy_get_lock` | [[phy-hal/overview]] |
| `openmac-phy/common.rs` | `phy_enabled_modem_contains`, `phy_set_modem_flag`, `phy_clr_modem_flag`, `phy_get_modem_flag`, `phy_ant_need_update`, `phy_ant_clr_update_flag`, `phy_track_pll_pause`, `phy_track_pll_is_paused`, `phy_track_pll`, `phy_track_pll_init`, `phy_track_pll_deinit`, `phy_ant_update`, `esp_phy_set_ant_gpio`, `esp_phy_get_ant_gpio`, `esp_phy_set_ant`, `esp_phy_get_ant` | [[phy-hal/overview]] |
| `openmac-phy/btbb.rs` | `coex_pti_v2`, `bt_bb_v2_init_cmplx`, `bt_bb_v2_recorrect`, `bt_bb_corr_set`, `bt_bb_filter_sel`, `bt_bb_dpo_set`, `bt_bb_restart_set`, `bt_bb_target_set`, `bt_bb_detect_set`, `bt_agc_gain_max`, `bt_bb_gain_set`, `bt_bb_v2_rx_rssi_thresh`, `bt_bb_v2_rx_set`, `bt_bb_v2_tx_set`, `bt_bb_v2_version`, `bt_bb_tx_cca_set`, `force_coex_timer0_wifi_v2`, `force_coex_timer0_wifi_pti_v2`, `force_coex_timer1_bt_v2`, `force_coex_timer1_bt_pti_v2`, `force_coex_timer11_bt_v2`, `force_coex_timer11_bt_pti_v2`, `bt_set_chn`, `bt_bb_set_rx_sense`, `ieee802154_set_rx_sense`, `bt_bb_set_max_gain`, `esp_btbb_enable`, `esp_btbb_disable` | [[phy-hal/rfpll-calibration-and-btbb]] |
| `openmac-phy/override_hooks.rs` | `include_esp_phy_override`, `set_xpd_sar`, `phy_i2c_enter_critical`, `phy_i2c_exit_critical`, `phy_set_pwdet_power`, `phy_set_tsens_power`, `phy_get_tsens_value`, `esp_phy_efuse_get_mac`, `esp_phy_efuse_get_chip_ver_pkg` | [[phy-hal/overview]] |
| `openmac-wifi/wifi_api.rs` | `esp_wifi_init`, `esp_wifi_deinit`, `esp_wifi_set_mode`, `esp_wifi_get_mode`, `esp_wifi_set_config`, `esp_wifi_get_config`, `esp_wifi_start`, `esp_wifi_stop`, `esp_wifi_connect`, `esp_wifi_disconnect`, `esp_wifi_scan_start`, `esp_wifi_scan_get_ap_records`, `esp_wifi_set_channel`, `esp_wifi_get_channel`, `esp_wifi_80211_tx`, `esp_wifi_set_csi_config`, `esp_wifi_set_csi_rx_cb`, `esp_wifi_set_csi`, `esp_wifi_internal_tx`, `openmac_wifi_set_mesh_mode`, `openmac_wifi_deliver_rx_internal` (85 symbols total) | [[wifi/esp-wifi-shim-and-netif]] |
| `openmac-wifi/wifi_default.rs` & `wifi_netif.rs` | `esp_netif_create_default_wifi_sta`, `esp_netif_create_default_wifi_ap`, `esp_netif_create_default_wifi_mesh`, `esp_wifi_create_if_driver`, `esp_wifi_destroy_if_driver`, `esp_wifi_get_if_mac`, `esp_wifi_register_if_rxcb` | [[wifi/esp-wifi-shim-and-netif]] |
| `openmac-ble/{adv,scan,gatt,hw}.rs` | `openmac_ble_init`, `openmac_ble_adv_start`, `openmac_ble_adv_stop`, `openmac_ble_gatt_start`, `openmac_ble_gatt_stop`, `openmac_ble_get_status`, `openmac_ble_gatt_notify`, `openmac_ble_set_tx_power`, `openmac_ble_scan_start`, `openmac_ble_scan_stop`, `openmac_ble_scan_snapshot` | [[ble/gatt-server-and-c-api]] |
| `openmac-app/{main_app,mac,ota_server}.rs` & `openmac-firmware` | `app_main`, `openmac_ensure_hw_started`, `openmac_cli_exec_line`, `openmac_init_mac_addresses`, `openmac_netif_start`, `openmac_netif_up`, `openmac_netif_down`, `openmac_netif_receive`, `openmac_mesh_set_dhcp`, `openmac_mesh_set_static_ip`, `openmac_ping_host`, `openmac_ota_server_start`, `openmac_ota_confirm_valid` | [[concepts/architecture]] |

::graphic rule/end

## NVS and flash layout summary

| Storage | Identifier / offset | Size / limit | Owner | Reference |
| --- | --- | --- | --- | --- |
| Flash `nvs` | `0x9000` | `24 KiB` (`0x6000`) | Wi-Fi, `phy`, `openmac_sim` | [[reference/configuration]] |
| Flash `otadata` | `0xf000` | `8 KiB` (`0x2000`) | ESP-IDF A/B OTA bootloader | [[guides/ota-and-coex]] |
| Flash `phy_init` | `0x11000` | `4 KiB` (`0x1000`) | Optional PHY init partition | [[reference/configuration]] |
| Flash `ota_0` / `ota_1` | `0x20000` / `0x210000` | `1,984 KiB` (`0x1f0000`) each | Application slots | [[start/install]] |
| NVS `phy` | `cal_version`, `cal_mac`, `cal_data` | `u32` + `6 B` + cal blob | `openmac-phy/src/init.rs` | [[phy-hal/rfpll-calibration-and-btbb]] |
| NVS `openmac_sim` | `profile` | Max `192 B` TLV | `openmac-app/src/lte_cli.rs` | [[lte/softsim-and-crypto]] |

::graphic rule/end

## Interrupt vectors and FreeRTOS task allocation

Time-critical Wi-Fi and BLE interrupt handlers execute from internal IRAM (`.iram1.openmac`) pinned to Core 0, while LTE, SDR, and multi-protocol DSP tasks run on Core 1 with PSRAM-allocated buffers so Xtensa `ccount` reads stay on one core.

| Interrupt or task | Core / priority | Stack / section | Owner | Reference |
| --- | --- | --- | --- | --- |
| `wifi_interrupt_handler` (`ETS_WIFI_MAC_INTR_SOURCE`, `ETS_WIFI_PWR_INTR_SOURCE`) | Core 0 (`ETS_WMAC_INUM`) | `.iram1.openmac` | `openmac-hal/src/hardware.rs` | [[wifi/hal-dma-and-tx-hardening]] |
| `rwble_isr` (`ETS_RWBLE_INTR_SOURCE`) | Core 0 (`ESP_INTR_FLAG_IRAM`) | `.iram1.openmac` | `openmac-ble/src/hw.rs` | [[ble/rwble-registers-and-em]] |
| `wifi_hardware` | Core 0 / `23` | `6,144` B DRAM | `openmac-app/src/main_app.rs` | [[concepts/architecture]] |
| `openmac_ble` (`ble_sched_task`) | Core 0 / `23` | `3,584` B DRAM | `openmac-ble/src/adv.rs` | [[ble/advertising-and-scanning]] |
| `rs_wifi` (`rust_mac_task`) | Core 0 / `22` | `24,576` B (S3) / `16,384` B (ESP32) | `openmac-hal` / `rust_crate` | [[wifi/mac-architecture-and-ffi]] |
| `openmac_cli` | Core 1 (S3) / `4` | `5,120` B DRAM | `openmac-app/src/main_app.rs` | [[reference/cli-commands]] |
| `openmac_ota` | Any / `4` | `5,120` B DRAM | `openmac-app/src/ota_server.rs` | [[guides/ota-and-coex]] |
| `aquila_csi` | Any / `4` | `4,096` B DRAM | `openmac-csi/src/stream.rs` | [[wifi/csi-and-aquila]] |
| `openmac_iperf` | Any / `4` | `4,096` B DRAM | `openmac-app/src/main_app.rs` | [[guides/modes]] |
| `lte_loop`, `lte_mib`, `lte_sib` | Core 1 / `4` | `12,288` / `18,432` / `20,480` B | `openmac-app/src/lte_cli.rs` | [[lte/lte0-netif-and-cli]] |
| `radio_scan` | Core 1 (S3) / `4` | `16,384` B | `openmac-app/src/radio_cli.rs` | [[multi-protocol/overview]] |

## C-ABI header and component map

Each ESP-IDF component directory keeps only C headers, Kconfig definitions, and CMake shims wired to Rust staticlib symbols:

| Header / file | Declares | Implemented in Rust by |
| --- | --- | --- |
| `components/80211_mac_rust/include/80211_mac_interface.h` | `rs_mac_interface_type_t`, `rs_openmac_cfg_t`, `wifi_pkt_rx_ctrl_openmac_t`, `rs_*` / `c_*` hooks | `rust_crate/src/interface.rs`, `openmac-hal`, `openmac-wifi` |
| `components/80211_mac_rust/openmac_crypto_ffi.h` | `rs_crypto_*` SHA-256, HMAC, PBKDF2, CMAC, CCM, and NIST P-256 helpers | `openmac-crypto/src/lib.rs` |
| `components/esp_wifi/include/esp_wifi.h` | Standard ESP-IDF `esp_wifi_*`, `esp_wifi_80211_tx`, CSI, and netif APIs | `openmac-wifi/src/{wifi_api,wifi_default,wifi_init,wifi_netif}.rs` |
| `components/esp_phy/include/esp_private/phy_s3_rx_gain.h` | `phy_s3_get_rx_gain`, `phy_s3_force_rx_gain`, `phy_s3_force_fft_scale` | `openmac-phy/src/esp32s3/rx_gain.rs` |
| `main/csi.h` | `openmac_csi_*` and `aquila_*` CSI/AQCI v1.1 streamer exports | `openmac-csi/src/{csi,stream}.rs` |

::graphic rule/end

## Cross-subsystem hardware pools, rings, and limits

| Subsystem | Resource / constant | Value / capacity | Target scope | Reference |
| --- | --- | --- | --- | --- |
| Wi-Fi MAC | `NUM_TX_SMART_FRAME_BUFFERS` | `12` × `2,352` B (`IEEE80211_MAX_FRAME_LEN`) | Internal DMA RAM | [[wifi/mac-architecture-and-ffi]] |
| Wi-Fi MAC | `MAC_EVENT_QUEUE_DEPTH` / `TX_RESERVE` | `64` total (`16` TX status reserved) | Both targets | [[wifi/mac-architecture-and-ffi]] |
| Wi-Fi MAC | `TX_AMPDU_QUEUE_COUNT` / `MAX_BA_SESSIONS` | `4` / `8` (S3), `2` / `4` (ESP32) | Both targets | [[wifi/ampdu-and-rate-control]] |
| Wi-Fi HAL | `TX_SLOT_CNT` / `TX_SLOT_TIMEOUT_US` | `4` (S3) or `5` (ESP32) / `500,000` us | Both targets | [[wifi/hal-dma-and-tx-hardening]] |
| Wi-Fi HAL | `HW_CRYPTO_MAX_SLOTS` / `HW_BA_RX_HW_SLOTS` | `16` key slots / `8` RX BA slots | Both targets | [[wifi/coex-pti-and-crypto]] |
| Wi-Fi CSI | `OPENMAC_CSI_MAX_BYTES` / `AQUILA_RING_SLOTS` | `640` B / `4` slots (`8` RL peers) | ESP32-S3 | [[wifi/csi-and-aquila]] |
| BLE 5.0 | `EM_SLOT_COUNT` / `EM_CS` / `EM_RXDESC` / `EM_TXDESC` | `56` EMI slots / `12` CS / `10` RX / `8` TX | ESP32-S3 | [[ble/rwble-registers-and-em]] |
| BLE 5.0 | `TXQ_CAP` / `TXQ_RESERVED_SLOTS` / `ATT_MTU` | `16` total (`4` LLCP) / `23` B | ESP32-S3 | [[ble/connections-and-llcp]] |
| SDR RX | `PINGPONG_THRESHOLD` / `PINGPONG_MAX_MS` | `12,288` words (`768` us) / `40` ms | ESP32-S3 | [[sdr/pingpong-rx-and-dsp]] |
| SDR LO | `FastLockCache` / `PHY_FREQ_MEM_ENTRIES` | `4` slots (`300` us default) / `85` entries | ESP32-S3 | [[sdr/lo-fastlock-and-ctdo]] |
| SDR TX | `TX_SAMPLES_MAX` / `TX_ZERO_TAIL_SAMPLES` | `16,380` per bank (`49,140` 3-bank) / `4` | ESP32-S3 (`tx-lab`) | [[sdr/tx-lab-and-dac]] |
| LTE PHY | `TBS_TABLE_BYTES` / `TURBO_MAX_K` | `1..=110 PRB` (`9,422` B max) / `6,144` bits | All targets | [[lte/pdcch-pdsch-and-tdd]] |
| LTE Stack | `PacketRing<4>` DL/UL (`lte0`) / `RLC_AM_SLOTS` | `2 × 6,000` B PSRAM / `16` slots | PSRAM / `no_std` | [[lte/lte0-netif-and-cli]] |

:::see-also
- [[reference/crates|Workspace crates]]
- [[reference/cli-commands|CLI commands]]
- [[develop/tx-lab-and-ci|TX lab gating and CI]]
- [[develop/troubleshooting|Troubleshooting]]
:::
