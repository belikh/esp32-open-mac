#![no_std]

#[cfg(feature = "alloc")]
extern crate alloc;
#[cfg(any(test, feature = "std"))]
extern crate std;

pub mod auth;
pub mod ble;
pub mod messages;
pub mod wifi;

#[cfg(feature = "crypto")]
pub use auth::OpenmacCryptoVerifier;
pub use auth::{is_valid_scalar_p256_n, DroneAuthVerifier, P256_N};
pub use ble::{find_ble_odid, parse_ble_ad_odid, BleOdidFrame, ODID_BLE_APP_CODE, ODID_BLE_UUID_PRIMARY, ODID_BLE_UUID_ALT};
pub use messages::{
    parse_frame, parse_message_pack, parse_single_message, AuthAssembler, AuthMessage,
    AuthPageData, BasicIdMessage, LocationMessage, OdidMessage, OperatorIdMessage, SelfIdMessage,
    SystemMessage,
};
#[cfg(feature = "alloc")]
pub use messages::parse_message_pack_vec;
pub use wifi::{
    find_vendor_ie_odid, parse_nan_sdf_action, parse_vendor_ie, WifiOdidFrame,
    ODID_NAN_SERVICE_ID, ODID_WIFI_OUI, ODID_WIFI_OUI_TYPE, WFA_NAN_OUI, WFA_NAN_OUI_TYPE_SDF,
};

/// Size of a single encoded ASTM F3411-22a OpenDroneID message.
pub const ODID_MESSAGE_SIZE: usize = 25;
/// Maximum number of sub-messages permitted in a MessagePack (`0xF`) frame.
pub const ODID_MAX_PACK_MESSAGES: usize = 10;
/// Maximum number of Authentication message pages (`0..=15`).
pub const ODID_MAX_AUTH_PAGES: usize = 16;
/// Authentication data bytes carried in page 0.
pub const ODID_AUTH_PAGE0_DATA_SIZE: usize = 17;
/// Authentication data bytes carried in pages `1..=15`.
pub const ODID_AUTH_PAGE_DATA_SIZE: usize = 23;
/// Maximum total reassembled Authentication data length (`17 + 15 * 23 = 362`).
pub const ODID_MAX_AUTH_DATA_SIZE: usize =
    ODID_AUTH_PAGE0_DATA_SIZE + (ODID_MAX_AUTH_PAGES - 1) * ODID_AUTH_PAGE_DATA_SIZE;

/// Errors returned by OpenDroneID transport, message parsing, and authentication helpers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DroneIdError {
    /// Input buffer ended before the declared length.
    Truncated,
    /// MessagePack declared `single_msg_size != 25`.
    InvalidMessageSize(u8),
    /// MessagePack declared `msg_count == 0` or `msg_count > 10`.
    InvalidPackCount(u8),
    /// A MessagePack (`0xF`) appeared nested inside another MessagePack (forbidden).
    NestedMessagePack,
    /// Message type nibble is invalid or unexpected in this context.
    InvalidMessageType(u8),
    /// Auth page number or `last_page_index` is outside `0..=15` or exceeds declared last page.
    InvalidAuthPage(u8),
    /// Auth page 0 declared length exceeds capacity of `last_page_index`.
    AuthLengthOverflow,
    /// Auth payload cannot be read because one or more pages are still missing.
    AuthIncomplete,
    /// Transport frame did not contain an OpenDroneID record.
    NotFound,
    /// ECDSA signature scalar `r` or `s` is outside `1..n`.
    InvalidSignature,
    /// Public key point is not on NIST P-256.
    InvalidPublicKey,
    /// Underlying crypto backend returned an error code.
    CryptoError(i32),
    /// Caller-supplied output slice is too small.
    BufferTooSmall,
}
