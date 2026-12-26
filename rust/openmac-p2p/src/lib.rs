#![no_std]

#[cfg(feature = "alloc")]
extern crate alloc;
#[cfg(any(test, feature = "std"))]
extern crate std;

pub mod action;
pub mod attrs;
pub mod go_neg;
pub mod ie;
pub mod peer_table;

pub use action::{
    encode_p2p_action, parse_p2p_action, parse_p2p_action_reassembled, P2pActionFrame,
    P2pActionSubtype, P2P_ACTION_HEADER_LEN, PUBLIC_ACTION_CATEGORY,
    PUBLIC_ACTION_VENDOR_SPECIFIC,
};
pub use attrs::{
    encode_attr, parse_attr, AttrIter, ChannelEntry, ChannelList, DeviceInfo, DeviceType,
    GroupId, GroupInfo, GroupOwnerIntent, ListenChannel, OperatingChannel, P2pAttr,
    P2pCapability, P2pClientInfoDescriptor, P2pConfigTimeout, P2pStatus, RawAttr,
    MAX_CHANNELS_PER_ENTRY, MAX_CHANNEL_ENTRIES, MAX_DEVICE_NAME_LEN, MAX_GROUP_CLIENTS,
    MAX_SECONDARY_DEV_TYPES, MAX_SSID_LEN, P2P_ATTR_CAPABILITY, P2P_ATTR_CHANNEL_LIST,
    P2P_ATTR_CONFIG_TIMEOUT, P2P_ATTR_DEVICE_ID, P2P_ATTR_DEVICE_INFO, P2P_ATTR_GROUP_ID,
    P2P_ATTR_GROUP_INFO, P2P_ATTR_GROUP_OWNER_INTENT, P2P_ATTR_INTENDED_INTERFACE_ADDR,
    P2P_ATTR_LISTEN_CHANNEL, P2P_ATTR_MINOR_REASON_CODE, P2P_ATTR_OPERATING_CHANNEL,
    P2P_ATTR_STATUS,
};
pub use go_neg::{
    resolve_go_role, select_common_channel, GoNegConfig, GoNegEvent, GoNegFsm, GoNegResponse,
    GoNegState, P2pRole,
};
pub use ie::{
    encode_p2p_ie, encode_p2p_ies, find_p2p_ies, parse_p2p_ie, reassemble_p2p_ies, P2pIeIter,
    P2P_IE_HEADER_LEN, P2P_IE_MAX_PAYLOAD_LEN, P2P_OUI, P2P_OUI_TYPE, P2P_VENDOR_IE_ID,
};
pub use peer_table::{
    GroupEntry, GroupTable, PeerEntry, PeerRole, PeerTable,
};

/// Errors returned by Wi-Fi Direct (P2P) IE, action frame, attribute, FSM, and table operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum P2pError {
    /// Input buffer ended before the declared length.
    Truncated,
    /// Caller-supplied output buffer is too small.
    BufferTooSmall,
    /// Information Element ID is not `0xDD` (Vendor Specific).
    InvalidElementId(u8),
    /// OUI or OUI type did not match Wi-Fi Direct (`50:6F:9A`, `0x09`).
    InvalidOui,
    /// Public Action category or action field did not match Vendor Specific Public Action.
    InvalidActionHeader,
    /// P2P Public Action OUI subtype is unrecognised.
    InvalidSubtype(u8),
    /// P2P attribute length does not match the attribute specification.
    InvalidAttributeLength { id: u8, len: u16 },
    /// P2P attribute value is out of range or structurally invalid.
    InvalidAttributeValue { id: u8 },
    /// Group Owner Intent value exceeded 15.
    InvalidGoIntent(u8),
    /// SSID length exceeded 32 octets.
    InvalidSsidLength(usize),
    /// Device name length exceeded `MAX_DEVICE_NAME_LEN`.
    InvalidDeviceNameLength(usize),
    /// Nested WPS TLV inside Device Info or Group Info is malformed.
    InvalidWpsTlv,
    /// Requested record or P2P IE was not found.
    NotFound,
    /// Fixed-capacity table or list is full.
    TableFull,
    /// FSM received an unexpected frame or event in the current state.
    InvalidState,
    /// Dialog token in response/confirm did not match the active transaction.
    DialogTokenMismatch,
    /// GO Negotiation failed with a P2P status code.
    NegotiationFailed(P2pStatus),
    /// Active GO Negotiation transaction timed out.
    Timeout,
}
