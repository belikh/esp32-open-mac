//! Clean-room pure-Rust LTE L2/L3 protocol stack and host loopback harness.
//!
//! Layers:
//! - `traits`: narrow `PdcpSecurity`, `NasSecurity`, `UsimAuth`, and `IpSink` boundaries.
//! - `plmn`: MCC/MNC carrier directory and zero-heap PLMN label formatting.
//! - `uper`: ASN.1 UPER bit reader/writer and 3GPP TS 36.331 `SIB1`/`SIB2`/RRC codecs.
//! - `l2`: `MAC` (DL/UL subheaders + RAR), `RLC` (TM/UM/AM + `STATUS`), and `PDCP` (SRB/DRB).
//! - `nas`: 3GPP TS 24.301 EMM/ESM codecs and security-protected wrapper.
//! - `ue`: strict `LteUe` Attach/data-plane state machine.
//! - `loopback`: in-memory fake-eNodeB / MME / PGW peer and IPv4/UDP/TCP packet codecs.

pub mod l2;
pub mod loopback;
pub mod nas;
pub mod plmn;
pub mod traits;
pub mod ue;
pub mod uper;

pub use l2::{
    decode_contention_res_ce, encode_contention_res_ce, mac_demux_pdu, mac_mux_pdu,
    rlc_tm_decode, rlc_tm_encode, rlc_um_decode, rlc_um_encode, DrbSnLen, MacDirection,
    MacLongBsr, MacPhr, MacRar, MacSduSlice, MacShortBsr, MacTimingAdvance, PdcpDrbEntity,
    PdcpSrbEntity, RarUlGrant20, RlcAmEntity, RlcStatusPdu, UmSnLen, LCID_DL_CONTENTION_RES,
};
pub use loopback::{
    decode_ipv4_tcp, decode_ipv4_udp, encode_ipv4_tcp, encode_ipv4_udp, ipv4_checksum, l4_checksum,
    FakeEnodeB, FakeEnodeBConfig, Ipv4TcpView, Ipv4UdpView, TcpHeader, TCP_ACK, TCP_FIN, TCP_PSH,
    TCP_RST, TCP_SYN,
};
pub use nas::{
    decode_bcd_mobile_id, decode_gsm7_packed, decode_imsi_eps_id, decode_network_name_ie,
    encode_bcd_mobile_id, encode_gsm7_packed, encode_imsi_eps_id, unwrap_nas_security,
    wrap_nas_security, ActivateDefaultEpsBearerContextAccept,
    ActivateDefaultEpsBearerContextRequest, AttachAccept, AttachComplete, AttachReject,
    AttachRequest, AttachRequestGuti, AuthenticationFailure, AuthenticationRequest,
    AuthenticationResponse, DetachRequest, EmmInformation, EmmStatus, Guti, IdentityRequest,
    IdentityResponse, NasMessage, NasSecurityModeCommand, PdnConnectivityRequest, TauAccept,
    TauRequest, EMM_CAUSE_EPS_SERVICES_NOT_ALLOWED, EMM_CAUSE_ILLEGAL_UE,
    EMM_CAUSE_IMSI_UNKNOWN_IN_HSS, EMM_CAUSE_MAC_FAILURE, EMM_CAUSE_SYNCH_FAILURE,
    EMM_CAUSE_UE_ID_CANNOT_BE_DERIVED, MAX_NETWORK_NAME_LEN, MSG_ATTACH_REJECT,
    MSG_AUTHENTICATION_REJECT, MSG_DETACH_ACCEPT, MSG_EMM_INFORMATION, MSG_EMM_STATUS,
    MSG_IDENTITY_REQUEST, MSG_IDENTITY_RESPONSE, MSG_TAU_ACCEPT, MSG_TAU_COMPLETE, MSG_TAU_REQUEST,
    SHT_INTEGRITY_AND_CIPHERED, SHT_INTEGRITY_CIPHERED_NEW_EPS_CTX, SHT_INTEGRITY_NEW_EPS_CTX,
    SHT_PLAIN,
};
pub use plmn::{format_plmn_label, lookup_operator, OperatorInfo, OPERATOR_TABLE};
pub use traits::{
    zeroize_bytes, AuthOutcome, BearerInfo, CipherAlgo, Direction, IntegrityAlgo, IpSink, MibInfo,
    NasSecurity, PdcpSecurity, PlmnId, RrcConfig, UsimAuth,
};
pub use ue::{LteUe, UeConfig, UeState, DEFAULT_SRB_PDU_BYTES, MAX_IP_FRAME_LEN};
pub use uper::{
    BcchDlSchMessage, BitReader, BitWriter, DlCcchMessage, DlDcchMessage, DlInformationTransfer,
    DrbToAddMod, EstablishmentCause, InitialUeIdentity, NasContainer, PlmnIdentityInfo,
    ReleaseCause, RrcConnectionReconfiguration, RrcConnectionReconfigurationComplete,
    RrcConnectionReject, RrcConnectionRelease, RrcConnectionRequest, RrcConnectionSetup,
    RrcConnectionSetupComplete, RrcSecurityModeCommand, RrcSecurityModeComplete, STmsi,
    SiPeriodicity, SiWindowLength, Sib1, Sib2, SrsUlConfigCommon, TddSib1Config, UlDcchMessage,
    UlInformationTransfer,
};
