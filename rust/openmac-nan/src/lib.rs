//! Clean-room `no_std` Wi-Fi Aware / NAN (Neighbour Awareness Networking)
//! protocol foundations.
//!
//! Provides:
//! - NAN Sync Beacon Vendor IE (`0xDD`, OUI `50:6F:9A:13`) and Service Discovery
//!   Frame (SDF) Public Action (`0x04, 0x09, 50:6F:9A:13`) codecs.
//! - Zero-copy NAN attribute / TLV parsing and encoding for Master Indication,
//!   Cluster, Service ID List, Service Descriptor (`SDA`), Service Descriptor
//!   Extension (`SDEA`), NDP, Availability, and Device Capability.
//! - Publish/Subscribe service discovery matching (6-byte service ID, matching
//!   filters, and SRF Bloom filter stubs).
//! - Cluster ID and Master Rank election FSM with wraparound-safe beacon ageing.
//! - Fixed-capacity NDP (NAN Data Path) peer/session table with expiry and
//!   strict state transitions.
//!
//! All RX parsing routines are panic-free and reject malformed or truncated
//! frames cleanly via [`NanError`].

#![no_std]

#[cfg(feature = "alloc")]
extern crate alloc;
#[cfg(any(test, feature = "std"))]
extern crate std;

pub mod attr;
pub mod cluster;
pub mod discovery;
pub mod frame;
pub mod ndp;

pub use attr::{
    AttrIter, AvailabilityAttr, AvailabilityEntry, AvailabilityEntryIter, ClusterAttr,
    DeviceCapabilityAttr, MasterIndicationAttr, NanAttr, NdpAttr, NdpStatus, NdpType, SdaAttr,
    SdeaAttr, SdeaControl, ServiceControl, ServiceControlType, ServiceIdIter, ServiceIdListAttr,
    ATTR_ID_AVAILABILITY, ATTR_ID_CLUSTER, ATTR_ID_DEVICE_CAPABILITY, ATTR_ID_MASTER_INDICATION,
    ATTR_ID_NDP, ATTR_ID_SDA, ATTR_ID_SDEA, ATTR_ID_SERVICE_ID_LIST,
};
pub use cluster::{ClusterElectionFsm, ClusterId, ElectionEvent, MasterRank, NanRole};
pub use discovery::{
    BloomFilter, DiscoveryMatch, DiscoveryMatcher, MatchingFilterIter, ServiceEntry, ServiceId,
    ServiceRole,
};
pub use frame::{
    encode_nan_ie, encode_sdf_action, find_nan_ie, parse_nan_ie, parse_sdf_action,
    parse_sync_beacon, SyncBeacon, NAN_DEFAULT_CHANNEL_2G, NAN_DEFAULT_CHANNEL_5G_HIGH,
    NAN_DEFAULT_CHANNEL_5G_LOW, NAN_DW_DURATION_TU, NAN_DW_INTERVAL_TU, NAN_OUI, NAN_OUI_TYPE_IE,
    NAN_OUI_TYPE_SDF, NAN_PUBLIC_ACTION_CATEGORY, NAN_PUBLIC_ACTION_VENDOR,
    WIFI_IE_VENDOR_SPECIFIC,
};
pub use ndp::{NdpEvent, NdpSession, NdpState, NdpTable};

/// Errors returned by NAN frame parsing, encoding, discovery, and session management.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NanError {
    /// Input buffer ended before the declared header or TLV length.
    Truncated,
    /// Caller-supplied output buffer is too small to hold the encoded frame or TLV.
    BufferTooSmall,
    /// Frame or IE did not carry the expected NAN category, action, or OUI prefix.
    NotNanFrame,
    /// Attribute length field did not match the attribute's fixed or minimum format.
    InvalidAttributeLength,
    /// Service ID List length was not a multiple of 6 bytes.
    InvalidServiceIdListLength,
    /// Attribute contained a reserved or unrecognised enum/control value.
    InvalidFieldValue,
    /// Cluster ID did not start with the NAN cluster prefix `50:6F:9A:01`.
    InvalidClusterId,
    /// Matching filter or SRF field exceeded its container bounds.
    InvalidFilter,
    /// Fixed-capacity table (discovery or NDP sessions) is full.
    TableFull,
    /// Duplicate entry already exists in the table.
    DuplicateEntry,
    /// Requested session or service entry was not found.
    NotFound,
    /// Received NDP frame is invalid for the session's current state.
    InvalidNdpState,
}
