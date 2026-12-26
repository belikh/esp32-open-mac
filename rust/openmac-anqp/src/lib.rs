#![no_std]
#![forbid(unsafe_code)]
#![cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)
)]

//! Clean-room `no_std` Passpoint / Hotspot 2.0 (IEEE 802.11u) ANQP & GAS crate.
//!
//! Provides zero-allocation parsers and encoders for:
//! - IEEE 802.11u / HS 2.0 Information Elements (`107`, `108`, `111`, `221` `50:6F:9A:10`)
//! - GAS Initial / Comeback Request & Response Public Action frames
//! - Core ANQP and HS 2.0 Vendor-Specific ANQP elements
//! - Passpoint credential/profile matching (OI, NAI realm, 3GPP PLMN, domain)

#[cfg(feature = "alloc")]
extern crate alloc;
#[cfg(any(test, feature = "std"))]
extern crate std;

pub mod anqp;
pub mod gas;
pub mod ie;
pub mod matcher;

pub use anqp::{
    decode_anqp_payload, encode_3gpp_cellular_network, encode_anqp_element,
    encode_domain_name_list, encode_hs20_anqp, encode_hs20_connection_capability,
    encode_hs20_operator_friendly_name, encode_hs20_wan_metrics, encode_ip_addr_type_availability,
    encode_nai_realm_list, encode_network_auth_type, encode_query_list, encode_roaming_consortium,
    encode_venue_name, parse_anqp_element, parse_hs20_anqp, AnqpElement, AnqpElementIter,
    AuthParam, AuthParamIter, ConnCapIter, ConnectionCapability, DomainNameIter, Duple, DupleIter,
    EapMethod, EapMethodIter, Hs20AnqpHeader, Hs20WanMetrics, IpAddrTypeAvailability,
    Ipv4Availability, Ipv6Availability, LinkStatus, NaiRealmEntry, NaiRealmIter, NetworkAuthType,
    NetworkAuthTypeEntry, NetworkAuthTypeIter, OiIter, ParsedAnqpElement, Plmn, PlmnIter,
    PortStatus, QueryListIter, VenueName, ANQP_3GPP_CELLULAR_NETWORK, ANQP_CAPABILITY_LIST,
    ANQP_DOMAIN_NAME, ANQP_IP_ADDR_TYPE_AVAILABILITY, ANQP_NAI_REALM, ANQP_NETWORK_AUTH_TYPE,
    ANQP_QUERY_LIST, ANQP_ROAMING_CONSORTIUM, ANQP_VENDOR_SPECIFIC, ANQP_VENUE_NAME,
    HS20_ANQP_OUI_TYPE, HS20_CAPABILITY_LIST, HS20_CONNECTION_CAPABILITY,
    HS20_OPERATOR_FRIENDLY_NAME, HS20_QUERY_LIST, HS20_WAN_METRICS,
};
pub use gas::{
    encode_gas_comeback_request, encode_gas_comeback_response, encode_gas_initial_request,
    encode_gas_initial_response, parse_gas_frame, GasComebackRequest, GasComebackResponse,
    GasFrame, GasInitialRequest, GasInitialResponse, GAS_COMEBACK_REQUEST, GAS_COMEBACK_RESPONSE,
    GAS_INITIAL_REQUEST, GAS_INITIAL_RESPONSE, PUBLIC_ACTION_CATEGORY,
    STATUS_ADV_RESPONSE_TIMEOUT, STATUS_ADV_SERVER_NOT_REACHABLE, STATUS_QUERY_RESPONSE_TOO_LARGE,
    STATUS_SUCCESS, STATUS_TRANSMISSION_FAILURE,
};
pub use ie::{
    find_hs20_indication, find_ie, AccessNetworkType, AdvertisementProtocolId,
    AdvertisementProtocolIe, AdvertisementProtocolTuple, AdvertisementProtocolTupleIter,
    Hs20IndicationIe, IeIter, InterworkingIe, RawIe, RoamingConsortiumIe, VenueInfo,
    HS20_INDICATION_OUI_TYPE, IE_ADVERTISEMENT_PROTOCOL, IE_INTERWORKING, IE_ROAMING_CONSORTIUM,
    IE_VENDOR_SPECIFIC, WFA_OUI,
};
pub use matcher::{
    match_domain, match_oi, match_plmn, match_profile, match_profile_against_rc_ie,
    match_realm_list, MatchPriority, MatchReason, MatchResult, PasspointProfile,
};

/// Errors returned by IEEE 802.11u / HS 2.0 IE, GAS, and ANQP codecs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AnqpError {
    /// Input slice ended before the required or declared length.
    Truncated,
    /// Caller-supplied output buffer is too small for the encoded bytes.
    BufferTooSmall,
    /// Element or frame body length is invalid for its type.
    InvalidLength,
    /// IE element ID did not match the expected ID.
    InvalidElementId(u8),
    /// Public Action category was not `0x04` (Public).
    InvalidActionCategory(u8),
    /// GAS Public Action code was not `10..=13`.
    InvalidActionCode(u8),
    /// Vendor OUI or OUI type did not match the WFA HS 2.0 signature.
    InvalidOui,
    /// Embedded value or sub-field was outside the valid range.
    InvalidValue,
    /// Trailing bytes remained after a fixed-length or length-delimited structure.
    TrailingBytes,
    /// A BCD digit in a 3GPP PLMN was not `0..=9` (or `0xF` where permitted).
    InvalidBcdDigit,
    /// ANQP payload or list length had an odd number of bytes where pairs were expected.
    UnalignedLength,
    /// Roaming Consortium OI length was `0` or exceeded `15`.
    InvalidOiLength(u8),
}
