//! Target-specific Wi-Fi MAC / WDEV register definitions for ESP32 and ESP32-S3.

use openmac_idf_sys::IS_ESP32S3;

pub const RX_BUFFER_SIZE: usize = if IS_ESP32S3 { 3968 } else { 1800 };
pub const RX_BUFFER_AMOUNT: usize = if IS_ESP32S3 { 20 } else { 24 };
pub const TX_SLOT_CNT: usize = if IS_ESP32S3 { 4 } else { 5 };
pub const TX_SLOT_MASK: u32 = if IS_ESP32S3 { 0x0f } else { 0x1f };

pub const TX_SLOT_TIMEOUT_US: i64 = 500_000;
/// Safe cap on hardware crypto key slots until ESP32/ESP32-S3 registers past slot 16
/// are verified on bench hardware.
pub const HW_CRYPTO_MAX_SLOTS: usize = 16;
/// Upstream ESP32 key-table slot count (`25`).
///
/// Kept separate from [`HW_CRYPTO_MAX_SLOTS`] (`16`) pending silicon verification of
/// register behaviour beyond slot 16 on ESP32 and ESP32-S3. Do not raise
/// `HW_CRYPTO_MAX_SLOTS` without bench verification.
pub const HW_CRYPTO_ESP32_UPSTREAM_SLOTS: usize = 25;
/// Hardware key-table cipher field (`bits [20:18]`) for CCMP-128, matching
/// ESP-IDF `hal_crypto_set_key_entry`'s `wifi_cipher_type_t` encoding.
pub const HW_CRYPTO_CIPHER_CCMP_128: u32 = 4;
/// Key-table cipher field for GCMP-128; hardware use remains bench-unverified.
pub const HW_CRYPTO_CIPHER_GCMP_128: u32 = 5;
/// Key-table cipher field for GCMP-256; hardware use remains bench-unverified.
pub const HW_CRYPTO_CIPHER_GCMP_256: u32 = 5;
/// Key-length marker used by ESP-IDF for 256-bit GCMP keys (word1 bit 26).
pub const HW_CRYPTO_GCMP_256_KEY_LENGTH_BIT: u32 = 1 << 26;
pub const HW_BA_RX_MAX_SESSIONS: usize = 16;
pub const HW_BA_RX_HW_SLOTS: usize = 8;
pub const HW_DEFAULT_TX_RETRIES: u8 = 7;
pub const HW_MAX_TX_RETRIES: u8 = 15;
pub const AMPDU_STAGE_BUF_SIZE: usize = 1624;

pub const MAC_TX_PLCP0_BASE: u32 = if IS_ESP32S3 { 0x6003_3d08 } else { 0x3ff7_3d20 };
pub const MAC_TX_PLCP0_STRIDE: u32 = 8; // -2 words = -8 bytes
pub const WIFI_TX_CONFIG_BASE: u32 = if IS_ESP32S3 { 0x6003_3d04 } else { 0x3ff7_3d1c };
pub const WIFI_TX_CONFIG_STRIDE: u32 = 8;

pub const MAC_TX_PLCP1_BASE: u32 = if IS_ESP32S3 { 0x6003_42f8 } else { 0x3ff7_4258 };
pub const MAC_TX_PLCP2_BASE: u32 = if IS_ESP32S3 { 0x6003_42fc } else { 0x3ff7_425c };
pub const MAC_TX_HT_SIG_BASE: u32 = if IS_ESP32S3 { 0x6003_4300 } else { 0x3ff7_4260 };
pub const MAC_TX_HT_UNKNOWN_BASE: u32 = if IS_ESP32S3 { 0x6003_4310 } else { 0x3ff7_4264 };
pub const MAC_TX_PTI_BASE: u32 = 0x6003_4314;
pub const MAC_TX_DURATION_BASE: u32 = if IS_ESP32S3 { 0x6003_4318 } else { 0x3ff7_4268 };
pub const MAC_TX_PMD_BASE: u32 = if IS_ESP32S3 { 0x6003_4320 } else { 0x3ff7_4270 };
pub const MAC_TX_BA_BM1_BASE: u32 = if IS_ESP32S3 { 0x6003_4324 } else { 0x3ff7_4274 };
pub const MAC_TX_BA_BM0_BASE: u32 = if IS_ESP32S3 { 0x6003_4328 } else { 0x3ff7_4278 };
pub const MAC_TX_BA_HDR_BASE: u32 = if IS_ESP32S3 { 0x6003_4334 } else { 0x3ff7_4284 };
pub const MAC_TX_SLOT_STRIDE: u32 = if IS_ESP32S3 { 0x13 * 4 } else { 0x0f * 4 }; // 76 vs 60 bytes

pub const WIFI_DMA_INT_STATUS: u32 = if IS_ESP32S3 { 0x6003_3c3c } else { 0x3ff7_3c48 };
pub const WIFI_DMA_INT_CLR: u32 = if IS_ESP32S3 { 0x6003_3c40 } else { 0x3ff7_3c4c };
pub const WIFI_PWR_INT_STATUS: u32 = if IS_ESP32S3 { 0x6003_5118 } else { 0x3ff7_5118 };
pub const WIFI_PWR_INT_CLR: u32 = if IS_ESP32S3 { 0x6003_511c } else { 0x3ff7_511c };

pub const WIFI_MAC_BITMASK_084: u32 = if IS_ESP32S3 { 0x6003_3084 } else { 0x3ff7_3084 };
pub const WIFI_BASE_RX_DSCR: u32 = if IS_ESP32S3 { 0x6003_3088 } else { 0x3ff7_3088 };
pub const WIFI_NEXT_RX_DSCR: u32 = if IS_ESP32S3 { 0x6003_308c } else { 0x3ff7_308c };
pub const WIFI_LAST_RX_DSCR: u32 = if IS_ESP32S3 { 0x6003_3090 } else { 0x3ff7_3090 };
pub const WIFI_RX_DSCR_UPPER_BITS: u32 = 0x6003_3c64;
pub const WIFI_NEXT_RX_DSCR_IDLE: u32 = if IS_ESP32S3 { 0x3fc0_0000 } else { 0x3ff0_0000 };

pub const WIFI_MAC_RX_AGG_CTRL: u32 = if IS_ESP32S3 { 0x6003_309c } else { 0x3ff7_309c };
pub const WIFI_RX_POLICY_SLOT_0: u32 = if IS_ESP32S3 { 0x6003_30d8 } else { 0x3ff7_30d8 };
pub const WIFI_RX_SNIFFER_CTRL: u32 = if IS_ESP32S3 { 0x6003_30e4 } else { 0x3ff7_30e4 };
pub const WIFI_MAC_BA_WIN_CFG: u32 = if IS_ESP32S3 { 0x6003_311c } else { 0x3ff7_311c };
pub const WIFI_MAC_BA_TABLE_BASE: u32 = if IS_ESP32S3 { 0x6003_3120 } else { 0x3ff7_3120 };
pub const WIFI_MAC_HT40_CTRL: u32 = if IS_ESP32S3 { 0x6003_32b8 } else { 0x3ff7_32b8 };

// Hardware crypto register layout — ground truth recovered by disassembling
// the ESP-IDF driver (components/esp_wifi/lib/<target>/libpp.a, hal_crypto.o)
// for BOTH targets and bench-confirmed on ESP32-S3:
//   base+0x00 / base+0x04 : per-interface crypto control, init value 0x0003_0000
//   base+0x08 / +0x0c / +0x10 : engine state, initialised to 0
//   base+0x14 : per-slot key-valid bitmap (bit N = slot N programmed)
//   base+0x40 : misc control, hal_crypto_init ORs 0x19 into it (NOT a slot mask)
//   base+0xC00 : key table, 0x28 (40-byte, 10-word) stride per slot:
//       word0 = MAC low 4 bytes (LE)
//       word1 = MAC high 2 bytes | cipher field << 18
//               (cipher field = wifi_cipher_type_t & 7 for plain ciphers;
//                CCMP-128 = 4; TKIP_CCMP(5) and GCMP256(9) use special forms)
//       words2..9 = raw key bytes (LE words; CCMP-128 uses the first 4)
//   base+0xC2c : bits[31:30] = "using key" index (read-only status)
// The historical base+0x80 / 0x20-stride contiguous layout matched nothing on
// silicon: with a key "installed" there, `crypto probe` read back 0x00000000
// and sentinel write/readback failed on every slot, so hardware TX produced
// frames that failed standard CCMP MIC verification (total MeshAp uplink loss).
pub const WIFI_CRYPTO_BASE_ADDR: u32 = if IS_ESP32S3 { 0x6003_3800 } else { 0x3ff7_3800 };
/// Legacy name kept for the diagnostic slot probe and host tests. NOT a slot
/// mask: hardware crypto control lives at base+0x00/+0x04 (see above).
pub const WIFI_CRYPTO_CTRL_REG: u32 = if IS_ESP32S3 { 0x6003_3840 } else { 0x3ff7_3840 };
pub const WIFI_CRYPTO_KEY_TABLE_BASE: u32 = if IS_ESP32S3 { 0x6003_4400 } else { 0x3ff7_4400 };
pub const WIFI_CRYPTO_KEY_SLOT_STRIDE: u32 = 0x28;
/// Offset of the per-slot key-valid bitmap from [`WIFI_CRYPTO_BASE_ADDR`].
pub const WIFI_CRYPTO_KEY_VALID_OFF: u32 = 0x14;
/// Value written to base+0x00/+0x04 by `hal_crypto_init`.
pub const WIFI_CRYPTO_INIT_CTRL_VAL: u32 = 0x0003_0000;
/// Crypto-enable values `hal_crypto_enable` writes to the per-interface ctrl
/// registers (recovered from wDev_Insert_KeyEntry -> hal_crypto_enable):
/// ctrl0 (iface 0) gets bit 0/1/8 added (0x0003_0103); the iface-1 form
/// additionally sets bit 28 (0x1003_0103). Bit 9 (0x200) is an optional
/// feature flag the ESP-IDF caller passes per-connection; omitted here.
/// After the ctrl write, `hal_crypto_enable` masks base+0x10 with
/// 0xffc0_003f and clears ctrl bit 30 (bit 31 is only set on the a3==4
/// special path, not used for plain CCMP).
pub const WIFI_CRYPTO_ENABLE_CTRL_STA: u32 = 0x0003_0103;
pub const WIFI_CRYPTO_ENABLE_CTRL_AP: u32 = 0x1003_0103;
pub const WIFI_CRYPTO_ENABLE_STATE10_MASK: u32 = 0xffc0_003f;
/// Value ORed into base+0x40 by `hal_crypto_init`.
pub const WIFI_CRYPTO_INIT_MISC_VAL: u32 = 0x19;
/// Cipher field value (word1 bits[20:18]) for CCMP-128.
pub const HW_CRYPTO_CIPHER_FIELD_CCMP_128: u32 = HW_CRYPTO_CIPHER_CCMP_128;

pub const WIFI_TXQ_GET_STATE_ERROR: u32 = if IS_ESP32S3 { 0x6003_3ca8 } else { 0x3ff7_3cc0 };
pub const WIFI_TXQ_CLR_STATE_ERROR: u32 = if IS_ESP32S3 { 0x6003_3ca4 } else { 0x3ff7_3cbc };
pub const WIFI_TXQ_GET_STATE_COMPLETE: u32 = if IS_ESP32S3 { 0x6003_3cb0 } else { 0x3ff7_3cc8 };
pub const WIFI_TXQ_CLR_STATE_COMPLETE: u32 = if IS_ESP32S3 { 0x6003_3cac } else { 0x3ff7_3cc4 };

pub const WIFI_MAC_ADDR_SLOT_0: u32 = if IS_ESP32S3 { 0x6003_3040 } else { 0x3ff7_3040 };
pub const WIFI_MAC_ADDR_ACK_ENABLE_SLOT_0: u32 = if IS_ESP32S3 { 0x6003_3064 } else { 0x3ff7_3064 };
pub const WIFI_BSSID_FILTER_ADDR_SLOT_0: u32 = if IS_ESP32S3 { 0x6003_3000 } else { 0x3ff7_3000 };

pub const MAC_CTRL_REG: u32 = if IS_ESP32S3 { 0x6003_3ca0 } else { 0x3ff7_3cb8 };
pub const DMA_SRAM_ADDR_MASK: u32 = 0xfff0_0000;
pub const DMA_SRAM_ADDR_PREFIX: u32 = if IS_ESP32S3 { 0x3fc0_0000 } else { 0x3ff0_0000 };

pub const WIFI_MAC_RX_BA_AGREEMENT_BASE: u32 = if IS_ESP32S3 { 0x6003_3274 } else { 0x3ff7_3250 };
pub const WIFI_MAC_RX_BA_AGREEMENT_STRIDE: u32 = if IS_ESP32S3 { 36 } else { 32 };

pub const MAC_TX_PLCP0_ACK_WAIT_BIT: u32 = 1 << 24;
pub const MAC_TX_PLCP0_BA_WAIT_BIT: u32 = 1 << 25;
pub const WIFI_TX_CONFIG_DEFAULT_TIMEOUT: u32 = 0x0000_01f4;
pub const WIFI_TX_CONFIG_BACKOFF_SHIFT: u32 = 12;
pub const WIFI_TX_CONFIG_BACKOFF_MASK: u32 = 0x3ff << WIFI_TX_CONFIG_BACKOFF_SHIFT;
pub const WIFI_TX_CONFIG_TX_EN_BIT: u32 = 1 << 25;

pub const WIFI_MAC_HT40_EN_BIT: u32 = 1 << 0;
pub const WIFI_MAC_HT_MODE_BIT: u32 = 1 << 1;
pub const WIFI_MAC_HT40_SEC_BELOW_BIT: u32 = 1 << 2;

#[inline(always)]
pub const fn tx_slot_err_mask(s: u32) -> u32 {
    (1 << s) | (1 << (16 + s))
}

#[inline(always)]
pub const fn mac_tx_pmd_status(pmd: u32) -> u32 {
    (pmd >> 12) & 0x0f
}

/// Cipher identifiers mapped by [`hw_cipher_mode_id`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HwCipher {
    Ccmp128,
    Gcmp128,
    Gcmp256,
}

/// Returns the hardware key-table cipher field (`bits [20:18]`) for `cipher`.
///
/// Only [`HwCipher::Ccmp128`] (`4`) is currently enabled in
/// `openmac_hw_crypto_set_key`. GCMP-256 also requires
/// [`HW_CRYPTO_GCMP_256_KEY_LENGTH_BIT`]; neither GCMP variant is enabled for live MMIO.
#[inline(always)]
pub const fn hw_cipher_mode_id(cipher: HwCipher) -> u32 {
    match cipher {
        HwCipher::Ccmp128 => HW_CRYPTO_CIPHER_CCMP_128,
        HwCipher::Gcmp128 => HW_CRYPTO_CIPHER_GCMP_128,
        HwCipher::Gcmp256 => HW_CRYPTO_CIPHER_GCMP_256,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hw_crypto_slot_constants_keep_safe_cap() {
        assert_eq!(HW_CRYPTO_MAX_SLOTS, 16);
        assert_eq!(HW_CRYPTO_ESP32_UPSTREAM_SLOTS, 25);
        const {
            assert!(HW_CRYPTO_MAX_SLOTS < HW_CRYPTO_ESP32_UPSTREAM_SLOTS);
        }
    }

    #[test]
    fn hw_cipher_field_maps_ccmp_and_gcmp() {
        assert_eq!(hw_cipher_mode_id(HwCipher::Ccmp128), 4);
        assert_eq!(hw_cipher_mode_id(HwCipher::Gcmp128), 5);
        assert_eq!(hw_cipher_mode_id(HwCipher::Gcmp256), 5);
        assert_eq!(HW_CRYPTO_GCMP_256_KEY_LENGTH_BIT, 1 << 26);
    }
}
