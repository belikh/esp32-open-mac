//! SoftSIM crypto, 3GPP TS 35.206 Milenage, TS 33.401 KDF, and profile loader.
//!
//! Pure-Rust, `#![no_std]` compatible, zero external dependencies, zero heap
//! allocations, and zero hardcoded subscriber credentials.

pub mod crypto;
pub mod milenage;
pub mod profile;

pub use crypto::{
    aes128_cmac, aes128_encrypt_block, ct_eq, derive_alg_key, derive_k_asme, derive_k_enb,
    derive_k_nas_enc, derive_k_nas_int, derive_k_rrc_enc, derive_k_rrc_int, derive_k_up_enc,
    derive_k_up_int, eea2, eia2, hmac_sha256, kdf, sha256, zeroize, Aes128, Aes128Cmac,
    HmacSha256, Sha256, ALG_TYPE_NAS_ENC, ALG_TYPE_NAS_INT, ALG_TYPE_RRC_ENC, ALG_TYPE_RRC_INT,
    ALG_TYPE_UP_ENC, ALG_TYPE_UP_INT, EEA0, EEA1, EEA2, EIA0, EIA1, EIA2,
};
pub use milenage::{
    sqn_from_bytes, sqn_to_bytes, Milenage, MilenageF2345, MilenageResult, SqnWindow, RESYNC_AMF,
    SQN_DELTA, SQN_IND_BITS, SQN_IND_MASK, SQN_IND_SLOTS, SQN_LIMIT_L, SQN_MAX,
};
pub use profile::{tlv_tag, Plmn, SimProfile, DEFAULT_AMF, MAX_APN_LEN, MAX_ICCID_LEN, MAX_IMSI_LEN};
