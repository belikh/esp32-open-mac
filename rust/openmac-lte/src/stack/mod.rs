//! Clean-room pure-Rust LTE L2/L3 protocol stack and host loopback harness.
//!
//! Layers:
//! - `traits`: narrow `PdcpSecurity`, `NasSecurity`, `UsimAuth`, and `IpSink` boundaries.
//! - `uper`: ASN.1 UPER bit reader/writer and `SIB1`/`SIB2`/RRC codecs.
//! - `l2`: `MAC` (DL/UL subheaders + RAR), `RLC` (TM/UM/AM + `STATUS`), and `PDCP` (SRB/DRB).
//! - `nas`: 3GPP TS 24.301 EMM/ESM codecs and security-protected wrapper.
//! - `ue`: strict `LteUe` Attach/data-plane state machine.
//! - `loopback`: in-memory fake-eNodeB / MME / PGW peer and IPv4/UDP/TCP packet codecs.

pub mod l2;
pub mod loopback;
pub mod nas;
pub mod traits;
pub mod ue;
pub mod uper;

pub use l2::{
    mac_demux_pdu, mac_mux_pdu, rlc_tm_decode, rlc_tm_encode, rlc_um_decode, rlc_um_encode,
    DrbSnLen, MacDirection, MacLongBsr, MacPhr, MacRar, MacSduSlice, MacShortBsr, MacTimingAdvance,
    PdcpDrbEntity, PdcpSrbEntity, RlcAmEntity, RlcStatusPdu, UmSnLen,
};
pub use loopback::{
    decode_ipv4_tcp, decode_ipv4_udp, encode_ipv4_tcp, encode_ipv4_udp, ipv4_checksum, l4_checksum,
    FakeEnodeB, FakeEnodeBConfig, Ipv4TcpView, Ipv4UdpView, TcpHeader, TCP_ACK, TCP_FIN, TCP_PSH,
    TCP_RST, TCP_SYN,
};
pub use nas::{
    decode_imsi_eps_id, encode_imsi_eps_id, unwrap_nas_security, wrap_nas_security,
    ActivateDefaultEpsBearerContextAccept, ActivateDefaultEpsBearerContextRequest, AttachAccept,
    AttachComplete, AttachRequest, AuthenticationFailure, AuthenticationRequest,
    AuthenticationResponse, DetachRequest, Guti, NasMessage, NasSecurityModeCommand,
    PdnConnectivityRequest, EMM_CAUSE_MAC_FAILURE, EMM_CAUSE_SYNCH_FAILURE,
    SHT_INTEGRITY_AND_CIPHERED, SHT_INTEGRITY_CIPHERED_NEW_EPS_CTX, SHT_INTEGRITY_NEW_EPS_CTX,
    SHT_PLAIN,
};
pub use traits::{
    zeroize_bytes, AuthOutcome, BearerInfo, CipherAlgo, Direction, IntegrityAlgo, IpSink, MibInfo,
    NasSecurity, PdcpSecurity, PlmnId, RrcConfig, UsimAuth,
};
pub use ue::{LteUe, UeConfig, UeState, DEFAULT_SRB_PDU_BYTES, MAX_IP_FRAME_LEN};
pub use uper::{
    BitReader, BitWriter, DlDcchMessage, DlInformationTransfer, DrbToAddMod, EstablishmentCause,
    InitialUeIdentity, NasContainer, PlmnIdentityInfo, ReleaseCause,
    RrcConnectionReconfiguration, RrcConnectionReconfigurationComplete, RrcConnectionRelease,
    RrcConnectionRequest, RrcConnectionSetup, RrcConnectionSetupComplete, RrcSecurityModeCommand,
    RrcSecurityModeComplete, STmsi, SiPeriodicity, SiWindowLength, Sib1, Sib2, UlDcchMessage,
    UlInformationTransfer,
};
