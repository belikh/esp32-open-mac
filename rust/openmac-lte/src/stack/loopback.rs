//! In-memory fake-eNodeB / MME / PGW loopback peer and real IPv4/UDP/TCP codecs.
//!
//! Every control and user-plane byte traverses the exact same UPER, MAC, RLC AM,
//! PDCP, NAS, and RFC 1071 checksum logic as the UE — zero mock shortcuts.

use crate::stack::l2::{
    mac_demux_pdu, mac_mux_pdu, rlc_tm_decode, rlc_tm_encode, DrbSnLen, MacDirection, MacRar,
    MacSduSlice, PdcpDrbEntity, PdcpSrbEntity, RlcAmEntity, LCID_CCCH, LCID_DRB_MIN, LCID_SRB1,
    MAX_MAC_SDUS,
};
use crate::stack::nas::{
    unwrap_nas_security, wrap_nas_security, ActivateDefaultEpsBearerContextRequest, AttachAccept,
    AuthenticationRequest, Guti, NasMessage, NasSecurityModeCommand, EMM_CAUSE_SYNCH_FAILURE,
    SHT_INTEGRITY_AND_CIPHERED, SHT_INTEGRITY_NEW_EPS_CTX,
};
use crate::stack::traits::{
    zeroize_bytes, BearerInfo, CipherAlgo, Direction, IntegrityAlgo, MibInfo, NasSecurity,
    PdcpSecurity, PlmnId,
};
use crate::stack::ue::MAX_IP_FRAME_LEN;
use crate::stack::uper::{
    DlInformationTransfer, DrbToAddMod, NasContainer, PlmnIdentityInfo,
    RrcConnectionReconfiguration, RrcConnectionRequest, RrcConnectionSetup,
    RrcSecurityModeCommand, SiPeriodicity, SiWindowLength, Sib1, Sib2, UlDcchMessage,
    MAX_PLMN_LIST,
};
use crate::{LteError, LteResult};

pub const IP_PROTO_TCP: u8 = 6;
pub const IP_PROTO_UDP: u8 = 17;

pub const TCP_FIN: u8 = 0x01;
pub const TCP_SYN: u8 = 0x02;
pub const TCP_RST: u8 = 0x04;
pub const TCP_PSH: u8 = 0x08;
pub const TCP_ACK: u8 = 0x10;

/// RFC 1071 ones'-complement internet checksum over `bytes`.
pub fn ipv4_checksum(bytes: &[u8]) -> u16 {
    let mut sum = 0u32;
    let mut i = 0usize;
    while i + 1 < bytes.len() {
        sum += u16::from_be_bytes([bytes[i], bytes[i + 1]]) as u32;
        i += 2;
    }
    if i < bytes.len() {
        sum += (bytes[i] as u32) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

/// Computes a TCP or UDP checksum including the IPv4 pseudo-header.
pub fn l4_checksum(src_ip: [u8; 4], dst_ip: [u8; 4], proto: u8, l4_bytes: &[u8]) -> u16 {
    let mut sum = 0u32;
    sum += u16::from_be_bytes([src_ip[0], src_ip[1]]) as u32;
    sum += u16::from_be_bytes([src_ip[2], src_ip[3]]) as u32;
    sum += u16::from_be_bytes([dst_ip[0], dst_ip[1]]) as u32;
    sum += u16::from_be_bytes([dst_ip[2], dst_ip[3]]) as u32;
    sum += proto as u32;
    sum += l4_bytes.len() as u32;
    let mut i = 0usize;
    while i + 1 < l4_bytes.len() {
        sum += u16::from_be_bytes([l4_bytes[i], l4_bytes[i + 1]]) as u32;
        i += 2;
    }
    if i < l4_bytes.len() {
        sum += (l4_bytes[i] as u32) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

fn write_ipv4_header(src_ip: [u8; 4], dst_ip: [u8; 4], proto: u8, total_len: usize, out: &mut [u8]) {
    out[0] = 0x45; // IPv4, IHL=5 (20 B)
    out[1] = 0;
    out[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
    out[4..6].copy_from_slice(&0x1234u16.to_be_bytes());
    out[6..8].copy_from_slice(&0x4000u16.to_be_bytes()); // DF
    out[8] = 64;
    out[9] = proto;
    out[10..12].copy_from_slice(&[0, 0]);
    out[12..16].copy_from_slice(&src_ip);
    out[16..20].copy_from_slice(&dst_ip);
    let csum = ipv4_checksum(&out[..20]);
    out[10..12].copy_from_slice(&csum.to_be_bytes());
}

fn validate_ipv4_header(pkt: &[u8]) -> LteResult<([u8; 4], [u8; 4], u8, usize, usize)> {
    if pkt.len() < 20 || (pkt[0] >> 4) != 4 {
        return Err(LteError::ParseError);
    }
    let ihl = ((pkt[0] & 0x0F) as usize) * 4;
    if ihl < 20 || pkt.len() < ihl {
        return Err(LteError::ParseError);
    }
    let total_len = u16::from_be_bytes([pkt[2], pkt[3]]) as usize;
    if total_len < ihl || total_len > pkt.len() {
        return Err(LteError::ParseError);
    }
    if ipv4_checksum(&pkt[..ihl]) != 0 {
        return Err(LteError::CrcMismatch);
    }
    let src = [pkt[12], pkt[13], pkt[14], pkt[15]];
    let dst = [pkt[16], pkt[17], pkt[18], pkt[19]];
    Ok((src, dst, pkt[9], ihl, total_len))
}

/// Decoded view of an IPv4/UDP packet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ipv4UdpView<'a> {
    pub src_ip: [u8; 4],
    pub dst_ip: [u8; 4],
    pub src_port: u16,
    pub dst_port: u16,
    pub payload: &'a [u8],
}

/// Encodes a complete IPv4 + UDP datagram with valid header and UDP checksums.
pub fn encode_ipv4_udp(
    src_ip: [u8; 4],
    dst_ip: [u8; 4],
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
    out: &mut [u8],
) -> LteResult<usize> {
    let udp_len = 8 + payload.len();
    let total_len = 20 + udp_len;
    if total_len > u16::MAX as usize || out.len() < total_len {
        return Err(LteError::BufferTooSmall);
    }
    write_ipv4_header(src_ip, dst_ip, IP_PROTO_UDP, total_len, out);
    let u = &mut out[20..total_len];
    u[0..2].copy_from_slice(&src_port.to_be_bytes());
    u[2..4].copy_from_slice(&dst_port.to_be_bytes());
    u[4..6].copy_from_slice(&(udp_len as u16).to_be_bytes());
    u[6..8].copy_from_slice(&[0, 0]);
    u[8..udp_len].copy_from_slice(payload);
    let mut csum = l4_checksum(src_ip, dst_ip, IP_PROTO_UDP, u);
    if csum == 0 {
        csum = 0xFFFF;
    }
    u[6..8].copy_from_slice(&csum.to_be_bytes());
    Ok(total_len)
}

/// Parses and checksum-verifies an IPv4 + UDP datagram.
pub fn decode_ipv4_udp<'a>(packet: &'a [u8]) -> LteResult<Ipv4UdpView<'a>> {
    let (src_ip, dst_ip, proto, ihl, total_len) = validate_ipv4_header(packet)?;
    if proto != IP_PROTO_UDP || total_len < ihl + 8 {
        return Err(LteError::ParseError);
    }
    let u = &packet[ihl..total_len];
    let udp_len = u16::from_be_bytes([u[4], u[5]]) as usize;
    if udp_len < 8 || udp_len > u.len() {
        return Err(LteError::ParseError);
    }
    let udp_slice = &u[..udp_len];
    if u16::from_be_bytes([udp_slice[6], udp_slice[7]]) != 0
        && l4_checksum(src_ip, dst_ip, IP_PROTO_UDP, udp_slice) != 0
    {
        return Err(LteError::CrcMismatch);
    }
    Ok(Ipv4UdpView {
        src_ip,
        dst_ip,
        src_port: u16::from_be_bytes([udp_slice[0], udp_slice[1]]),
        dst_port: u16::from_be_bytes([udp_slice[2], udp_slice[3]]),
        payload: &udp_slice[8..],
    })
}

/// TCP segment header fields.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TcpHeader {
    pub src_port: u16,
    pub dst_port: u16,
    pub seq: u32,
    pub ack: u32,
    pub flags: u8,
    pub window: u16,
}

/// Decoded view of an IPv4/TCP segment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ipv4TcpView<'a> {
    pub src_ip: [u8; 4],
    pub dst_ip: [u8; 4],
    pub header: TcpHeader,
    pub payload: &'a [u8],
}

/// Encodes a complete IPv4 + TCP segment with valid header and TCP checksums.
pub fn encode_ipv4_tcp(
    src_ip: [u8; 4],
    dst_ip: [u8; 4],
    header: TcpHeader,
    payload: &[u8],
    out: &mut [u8],
) -> LteResult<usize> {
    let tcp_len = 20 + payload.len();
    let total_len = 20 + tcp_len;
    if total_len > u16::MAX as usize || out.len() < total_len {
        return Err(LteError::BufferTooSmall);
    }
    write_ipv4_header(src_ip, dst_ip, IP_PROTO_TCP, total_len, out);
    let t = &mut out[20..total_len];
    t[0..2].copy_from_slice(&header.src_port.to_be_bytes());
    t[2..4].copy_from_slice(&header.dst_port.to_be_bytes());
    t[4..8].copy_from_slice(&header.seq.to_be_bytes());
    t[8..12].copy_from_slice(&header.ack.to_be_bytes());
    t[12] = 0x50; // data offset = 5 (20 bytes)
    t[13] = header.flags;
    t[14..16].copy_from_slice(&header.window.to_be_bytes());
    t[16..18].copy_from_slice(&[0, 0]);
    t[18..20].copy_from_slice(&[0, 0]);
    t[20..tcp_len].copy_from_slice(payload);
    let csum = l4_checksum(src_ip, dst_ip, IP_PROTO_TCP, t);
    t[16..18].copy_from_slice(&csum.to_be_bytes());
    Ok(total_len)
}

/// Parses and checksum-verifies an IPv4 + TCP segment.
pub fn decode_ipv4_tcp<'a>(packet: &'a [u8]) -> LteResult<Ipv4TcpView<'a>> {
    let (src_ip, dst_ip, proto, ihl, total_len) = validate_ipv4_header(packet)?;
    if proto != IP_PROTO_TCP || total_len < ihl + 20 {
        return Err(LteError::ParseError);
    }
    let t = &packet[ihl..total_len];
    let data_off = ((t[12] >> 4) as usize) * 4;
    if data_off < 20 || data_off > t.len() {
        return Err(LteError::ParseError);
    }
    if l4_checksum(src_ip, dst_ip, IP_PROTO_TCP, t) != 0 {
        return Err(LteError::CrcMismatch);
    }
    Ok(Ipv4TcpView {
        src_ip,
        dst_ip,
        header: TcpHeader {
            src_port: u16::from_be_bytes([t[0], t[1]]),
            dst_port: u16::from_be_bytes([t[2], t[3]]),
            seq: u32::from_be_bytes([t[4], t[5], t[6], t[7]]),
            ack: u32::from_be_bytes([t[8], t[9], t[10], t[11]]),
            flags: t[13],
            window: u16::from_be_bytes([t[14], t[15]]),
        },
        payload: &t[data_off..],
    })
}

/// Configuration for the in-memory fake-eNodeB / MME / PGW loopback peer.
#[derive(Clone, Copy, Debug)]
pub struct FakeEnodeBConfig {
    pub mib: MibInfo,
    pub sib1: Sib1,
    pub sib2: Sib2,
    pub assigned_c_rnti: u16,
    pub bearer: BearerInfo,
    pub guti: Guti,
    pub cipher_algo: CipherAlgo,
    pub integrity_algo: IntegrityAlgo,
    pub simulate_sqn_mismatch_once: bool,
    pub rand_challenge: [u8; 16],
    pub autn_stale: [u8; 16],
    pub autn_fresh: [u8; 16],
    pub expected_res: [u8; 8],
    pub expected_res_len: u8,
    pub expected_auts: [u8; 14],
    pub ck: [u8; 16],
    pub ik: [u8; 16],
    pub sqn_xor_ak: [u8; 6],
    pub mac_mtu: usize,
}

impl FakeEnodeBConfig {
    /// Returns a deterministic synthetic RFC-style lab configuration (no real subscriber secrets).
    pub fn lab_default() -> Self {
        let plmn = PlmnId::new([0, 0, 1], [0, 1, 0], 2);
        let mut plmn_list = [PlmnIdentityInfo::default(); MAX_PLMN_LIST];
        plmn_list[0] = PlmnIdentityInfo {
            plmn,
            cell_reserved_for_operator_use: false,
        };
        Self {
            mib: MibInfo {
                dl_bw_prb: 6,
                sfn: 42,
                num_ant_ports: 1,
            },
            sib1: Sib1 {
                plmn_list,
                plmn_count: 1,
                tac: 0x0001,
                cell_id: 0x0123_456,
                cell_barred: false,
                intra_freq_reselection_allowed: true,
                freq_band_indicator: 3,
                si_window_length_ms: SiWindowLength::Ms20,
                si_periodicity_rf: SiPeriodicity::Rf16,
                q_rx_lev_min: -64,
                tdd_config: None,
                system_info_value_tag: 0,
            },
            sib2: Sib2 {
                ul_earfcn: Some(19_575),
                ul_bw_prb: 6,
                prach_config_index: 3,
                root_seq_index: 0,
                high_speed_flag: false,
                zero_correlation_zone: 1,
                prach_freq_offset: 2,
                t300_ms: 1000,
                t301_ms: 1000,
                t310_ms: 1000,
                t311_ms: 10000,
                n310: 10,
                n311: 1,
            },
            assigned_c_rnti: 0x1234,
            bearer: BearerInfo {
                ipv4: [10, 45, 0, 2],
                dns1: [10, 45, 0, 1],
                gw: [10, 45, 0, 1],
                mtu: 1500,
                eps_bearer_id: 5,
            },
            guti: Guti {
                plmn,
                mme_group_id: 0x0001,
                mme_code: 0x01,
                m_tmsi: 0xCAFE_BABE,
            },
            cipher_algo: CipherAlgo::Eea2,
            integrity_algo: IntegrityAlgo::Eia2,
            simulate_sqn_mismatch_once: false,
            rand_challenge: [0x23; 16],
            autn_stale: [0xA0; 16],
            autn_fresh: [0xB1; 16],
            expected_res: [0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58],
            expected_res_len: 8,
            expected_auts: [0xD4; 14],
            ck: [0x33; 16],
            ik: [0x44; 16],
            sqn_xor_ak: [0x10, 0x20, 0x30, 0x40, 0x50, 0x60],
            mac_mtu: 140,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum EnbPhase {
    Idle,
    AwaitingSetupComplete,
    AwaitingAuthResponse,
    AwaitingNasSmcComplete,
    AwaitingRrcSmcComplete,
    AwaitingReconfigComplete,
    Attached,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TcpState {
    Listen,
    SynReceived,
    Established,
}

/// In-memory fake eNodeB + MME + PGW (UDP echo + TCP handshake/echo server).
pub struct FakeEnodeB {
    cfg: FakeEnodeBConfig,
    phase: EnbPhase,
    sent_stale_auth: bool,
    pub resync_received: bool,
    pub detach_received: bool,
    pending_ccch: [u8; 32],
    pending_ccch_len: usize,
    pending_rar: [u8; MacRar::SINGLE_LEN],
    has_pending_rar: bool,
    srb1_pdcp: PdcpSrbEntity,
    drb1_pdcp: PdcpDrbEntity,
    srb1_rlc: RlcAmEntity,
    drb1_rlc: RlcAmEntity,
    ul_nas_count: u32,
    dl_nas_count: u32,
    k_asme: [u8; 32],
    k_enb: [u8; 32],
    k_nas_enc: [u8; 16],
    k_nas_int: [u8; 16],
    k_rrc_enc: [u8; 16],
    k_rrc_int: [u8; 16],
    k_up_enc: [u8; 16],
    ue_net_cap: [u8; 4],
    ue_net_cap_len: u8,
    tcp_state: TcpState,
    server_seq: u32,
    client_next_seq: u32,
}

impl Drop for FakeEnodeB {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.k_asme);
        zeroize_bytes(&mut self.k_enb);
        zeroize_bytes(&mut self.k_nas_enc);
        zeroize_bytes(&mut self.k_nas_int);
        zeroize_bytes(&mut self.k_rrc_enc);
        zeroize_bytes(&mut self.k_rrc_int);
        zeroize_bytes(&mut self.k_up_enc);
    }
}

impl FakeEnodeB {
    pub const fn new(cfg: FakeEnodeBConfig) -> Self {
        Self {
            cfg,
            phase: EnbPhase::Idle,
            sent_stale_auth: false,
            resync_received: false,
            detach_received: false,
            pending_ccch: [0u8; 32],
            pending_ccch_len: 0,
            pending_rar: [0u8; MacRar::SINGLE_LEN],
            has_pending_rar: false,
            srb1_pdcp: PdcpSrbEntity::new(1),
            drb1_pdcp: PdcpDrbEntity::new(1, DrbSnLen::Bits12),
            srb1_rlc: RlcAmEntity::new(),
            drb1_rlc: RlcAmEntity::new(),
            ul_nas_count: 0,
            dl_nas_count: 0,
            k_asme: [0u8; 32],
            k_enb: [0u8; 32],
            k_nas_enc: [0u8; 16],
            k_nas_int: [0u8; 16],
            k_rrc_enc: [0u8; 16],
            k_rrc_int: [0u8; 16],
            k_up_enc: [0u8; 16],
            ue_net_cap: [0u8; 4],
            ue_net_cap_len: 0,
            tcp_state: TcpState::Listen,
            server_seq: 0x1000_0000,
            client_next_seq: 0,
        }
    }

    /// Initialises a `FakeEnodeB` directly in caller-allocated memory (e.g. PSRAM) without
    /// constructing ~17 KiB of RLC AM buffers on the stack.
    ///
    /// # Safety
    /// `dst` must be properly aligned, non-null, and valid for writes of `size_of::<Self>()` bytes.
    pub unsafe fn init_in_place(dst: *mut Self, cfg: FakeEnodeBConfig) {
        core::ptr::write_bytes(dst, 0, 1);
        core::ptr::write(core::ptr::addr_of_mut!((*dst).cfg), cfg);
        core::ptr::write(core::ptr::addr_of_mut!((*dst).phase), EnbPhase::Idle);
        core::ptr::write(
            core::ptr::addr_of_mut!((*dst).srb1_pdcp),
            PdcpSrbEntity::new(1),
        );
        core::ptr::write(
            core::ptr::addr_of_mut!((*dst).drb1_pdcp),
            PdcpDrbEntity::new(1, DrbSnLen::Bits12),
        );
        RlcAmEntity::init_in_place(core::ptr::addr_of_mut!((*dst).srb1_rlc));
        RlcAmEntity::init_in_place(core::ptr::addr_of_mut!((*dst).drb1_rlc));
        core::ptr::write(core::ptr::addr_of_mut!((*dst).tcp_state), TcpState::Listen);
        core::ptr::write(core::ptr::addr_of_mut!((*dst).server_seq), 0x1000_0000);
    }

    pub fn is_attached(&self) -> bool {
        self.phase == EnbPhase::Attached
    }

    pub fn broadcast_sibs(
        &self,
        out_sib1: &mut [u8],
        out_sib2: &mut [u8],
    ) -> LteResult<(MibInfo, usize, usize)> {
        let s1 = self.cfg.sib1.encode(out_sib1)?;
        let s2 = self.cfg.sib2.encode(out_sib2)?;
        Ok((self.cfg.mib, s1, s2))
    }

    pub fn take_pending_rar(&mut self) -> Option<[u8; MacRar::SINGLE_LEN]> {
        if self.has_pending_rar {
            self.has_pending_rar = false;
            Some(self.pending_rar)
        } else {
            None
        }
    }

    /// Receives an uplink MAC UL-SCH PDU from `LteUe`.
    pub fn on_ul_mac_pdu<P: PdcpSecurity, N: NasSecurity>(
        &mut self,
        ul_mac: &[u8],
        pdcp_sec: &P,
        nas_sec: &N,
    ) -> LteResult<()> {
        let empty = MacSduSlice {
            lcid: 0,
            payload: &[],
        };
        let mut items = [empty; MAX_MAC_SDUS];
        let count = mac_demux_pdu(MacDirection::UlSch, ul_mac, &mut items)?;
        for item in items.iter().take(count) {
            match item.lcid {
                LCID_CCCH => {
                    let req_bytes = rlc_tm_decode(item.payload);
                    let _req = RrcConnectionRequest::decode(req_bytes)?;
                    let rar = MacRar {
                        rapid: 7,
                        timing_advance: 12,
                        ul_grant: 0x01_2345,
                        tc_rnti: self.cfg.assigned_c_rnti,
                    };
                    rar.encode_single(&mut self.pending_rar)?;
                    self.has_pending_rar = true;
                    let setup = RrcConnectionSetup {
                        rrc_transaction_id: 0,
                        srb1_t_poll_retransmit_ms: 45,
                        srb1_t_reordering_ms: 35,
                        srb1_max_retx_threshold: 8,
                        sr_config_index: Some(10),
                    };
                    self.pending_ccch_len = setup.encode(&mut self.pending_ccch)?;
                    self.phase = EnbPhase::AwaitingSetupComplete;
                }
                LCID_SRB1 => {
                    if RlcAmEntity::is_control_pdu(item.payload) {
                        let _ = self.srb1_rlc.process_status_pdu(item.payload)?;
                    } else {
                        let mut sdu = [0u8; 320];
                        if let Some(len) = self.srb1_rlc.receive_amd(item.payload, &mut sdu)? {
                            self.handle_srb1_pdcp(&sdu[..len], pdcp_sec, nas_sec)?;
                            while let Some(more) = self.srb1_rlc.drain_reassembled(&mut sdu)? {
                                self.handle_srb1_pdcp(&sdu[..more], pdcp_sec, nas_sec)?;
                            }
                        }
                    }
                }
                LCID_DRB_MIN => {
                    if RlcAmEntity::is_control_pdu(item.payload) {
                        let _ = self.drb1_rlc.process_status_pdu(item.payload)?;
                    } else {
                        let mut pdcp_pdu = [0u8; MAX_IP_FRAME_LEN + 2];
                        if let Some(len) = self.drb1_rlc.receive_amd(item.payload, &mut pdcp_pdu)? {
                            self.handle_drb1_pdcp(&pdcp_pdu[..len], pdcp_sec)?;
                            while let Some(more) = self.drb1_rlc.drain_reassembled(&mut pdcp_pdu)? {
                                self.handle_drb1_pdcp(&pdcp_pdu[..more], pdcp_sec)?;
                            }
                        }
                    }
                }
                _ => {}
            }
        }
        Ok(())
    }

    fn handle_srb1_pdcp<P: PdcpSecurity, N: NasSecurity>(
        &mut self,
        pdcp_pdu: &[u8],
        pdcp_sec: &P,
        nas_sec: &N,
    ) -> LteResult<()> {
        let mut rrc_buf = [0u8; 320];
        let rrc_len = self.srb1_pdcp.rx_unprotect(
            pdcp_pdu,
            Direction::Uplink,
            &self.k_rrc_enc,
            &self.k_rrc_int,
            pdcp_sec,
            &mut rrc_buf,
        )?;
        match UlDcchMessage::decode(&rrc_buf[..rrc_len])? {
            UlDcchMessage::RrcConnectionSetupComplete(done) => {
                if self.phase != EnbPhase::AwaitingSetupComplete {
                    return Err(LteError::InvalidState);
                }
                let NasMessage::AttachRequest(attach) =
                    NasMessage::decode(done.dedicated_info_nas.as_slice())?
                else {
                    return Err(LteError::ParseError);
                };
                self.ue_net_cap = attach.ue_net_cap;
                self.ue_net_cap_len = attach.ue_net_cap_len;
                let autn = if self.cfg.simulate_sqn_mismatch_once && !self.sent_stale_auth {
                    self.sent_stale_auth = true;
                    self.cfg.autn_stale
                } else {
                    self.cfg.autn_fresh
                };
                let auth_req = NasMessage::AuthenticationRequest(AuthenticationRequest {
                    ksi: 0,
                    rand: self.cfg.rand_challenge,
                    autn,
                });
                let mut nas_buf = [0u8; 64];
                let nas_len = auth_req.encode(&mut nas_buf)?;
                self.queue_dl_info_transfer(&nas_buf[..nas_len], pdcp_sec)?;
                self.phase = EnbPhase::AwaitingAuthResponse;
            }
            UlDcchMessage::UlInformationTransfer(uit) => {
                self.handle_ul_nas(uit.dedicated_info_nas.as_slice(), pdcp_sec, nas_sec)?;
            }
            UlDcchMessage::SecurityModeComplete(_) => {
                if self.phase != EnbPhase::AwaitingRrcSmcComplete {
                    return Err(LteError::InvalidState);
                }
                // Now enable SRB1 ciphering and DRB1 ciphering for subsequent messages.
                self.srb1_pdcp.enable_cipher();
                self.drb1_pdcp.enable_cipher();
                // Send security-protected `AttachAccept` inside `RrcConnectionReconfiguration`.
                let accept = NasMessage::AttachAccept(AttachAccept {
                    guti: Some(self.cfg.guti),
                    tai_plmn: self.cfg.sib1.plmn_list[0].plmn,
                    tai_tac: self.cfg.sib1.tac,
                    t3412: 0x20,
                    esm_activate_bearer: ActivateDefaultEpsBearerContextRequest {
                        eps_bearer_id: self.cfg.bearer.eps_bearer_id,
                        pti: 1,
                        apn: [0u8; 64],
                        apn_len: 0,
                        bearer: self.cfg.bearer,
                    },
                });
                let mut plain = [0u8; 192];
                let plen = accept.encode(&mut plain)?;
                let mut prot = [0u8; 224];
                let prot_len = wrap_nas_security(
                    SHT_INTEGRITY_AND_CIPHERED,
                    self.cfg.cipher_algo,
                    self.cfg.integrity_algo,
                    self.dl_nas_count,
                    Direction::Downlink,
                    &self.k_nas_enc,
                    &self.k_nas_int,
                    &plain[..plen],
                    nas_sec,
                    &mut prot,
                )?;
                self.dl_nas_count = self.dl_nas_count.wrapping_add(1);
                let reconf = RrcConnectionReconfiguration {
                    rrc_transaction_id: 1,
                    drb_to_add: Some(DrbToAddMod {
                        eps_bearer_id: self.cfg.bearer.eps_bearer_id,
                        drb_id: 1,
                        pdcp_sn_12bit: true,
                        rlc_am: true,
                        logical_channel_id: LCID_DRB_MIN,
                    }),
                    dedicated_info_nas: NasContainer::from_slice(&prot[..prot_len])?,
                };
                let mut rrc_out = [0u8; 256];
                let rrc_len = reconf.encode(&mut rrc_out)?;
                self.queue_dl_srb1(&rrc_out[..rrc_len], pdcp_sec)?;
                self.phase = EnbPhase::AwaitingReconfigComplete;
            }
            UlDcchMessage::RrcConnectionReconfigurationComplete(_) => {
                if self.phase != EnbPhase::AwaitingReconfigComplete {
                    return Err(LteError::InvalidState);
                }
                self.phase = EnbPhase::Attached;
            }
        }
        Ok(())
    }

    fn handle_ul_nas<P: PdcpSecurity, N: NasSecurity>(
        &mut self,
        nas_bytes: &[u8],
        pdcp_sec: &P,
        nas_sec: &N,
    ) -> LteResult<()> {
        if nas_bytes.is_empty() {
            return Err(LteError::BufferTooShort);
        }
        let sht = nas_bytes[0] >> 4;
        let mut plain_buf = [0u8; 128];
        let payload = if sht != 0 {
            let (_s, next_ul, plen) = unwrap_nas_security(
                self.cfg.cipher_algo,
                self.cfg.integrity_algo,
                self.ul_nas_count,
                Direction::Uplink,
                &self.k_nas_enc,
                &self.k_nas_int,
                nas_bytes,
                nas_sec,
                &mut plain_buf,
            )?;
            self.ul_nas_count = next_ul;
            &plain_buf[..plen]
        } else {
            nas_bytes
        };

        match NasMessage::decode(payload)? {
            NasMessage::AuthenticationFailure(fail) => {
                if self.phase != EnbPhase::AwaitingAuthResponse
                    || fail.emm_cause != EMM_CAUSE_SYNCH_FAILURE
                    || fail.auts != Some(self.cfg.expected_auts)
                {
                    return Err(LteError::AuthFailed);
                }
                self.resync_received = true;
                // Re-challenge with fresh AUTN after SQN resynchronisation.
                let auth_req = NasMessage::AuthenticationRequest(AuthenticationRequest {
                    ksi: 0,
                    rand: self.cfg.rand_challenge,
                    autn: self.cfg.autn_fresh,
                });
                let mut out = [0u8; 64];
                let len = auth_req.encode(&mut out)?;
                self.queue_dl_info_transfer(&out[..len], pdcp_sec)?;
            }
            NasMessage::AuthenticationResponse(resp) => {
                if self.phase != EnbPhase::AwaitingAuthResponse {
                    return Err(LteError::InvalidState);
                }
                if resp.res_len != self.cfg.expected_res_len
                    || resp.res[..resp.res_len as usize]
                        != self.cfg.expected_res[..self.cfg.expected_res_len as usize]
                {
                    return Err(LteError::AuthFailed);
                }
                let plmn = self.cfg.sib1.plmn_list[0].plmn;
                nas_sec.derive_asme(
                    &self.cfg.ck,
                    &self.cfg.ik,
                    plmn,
                    &self.cfg.sqn_xor_ak,
                    &mut self.k_asme,
                )?;
                nas_sec.derive_nas_keys(
                    &self.k_asme,
                    self.cfg.cipher_algo,
                    self.cfg.integrity_algo,
                    &mut self.k_nas_enc,
                    &mut self.k_nas_int,
                )?;
                let smc = NasMessage::SecurityModeCommand(NasSecurityModeCommand {
                    cipher_algo: self.cfg.cipher_algo,
                    integrity_algo: self.cfg.integrity_algo,
                    ksi: 0,
                    replayed_ue_net_cap: self.ue_net_cap,
                    replayed_ue_net_cap_len: self.ue_net_cap_len,
                });
                let mut plain = [0u8; 32];
                let plen = smc.encode(&mut plain)?;
                let mut prot = [0u8; 40];
                let prot_len = wrap_nas_security(
                    SHT_INTEGRITY_NEW_EPS_CTX,
                    self.cfg.cipher_algo,
                    self.cfg.integrity_algo,
                    self.dl_nas_count,
                    Direction::Downlink,
                    &self.k_nas_enc,
                    &self.k_nas_int,
                    &plain[..plen],
                    nas_sec,
                    &mut prot,
                )?;
                self.dl_nas_count = self.dl_nas_count.wrapping_add(1);
                self.queue_dl_info_transfer(&prot[..prot_len], pdcp_sec)?;
                self.phase = EnbPhase::AwaitingNasSmcComplete;
            }
            NasMessage::SecurityModeComplete => {
                if self.phase != EnbPhase::AwaitingNasSmcComplete {
                    return Err(LteError::InvalidState);
                }
                // Initial AS key derivation uses UL NAS COUNT 0 (matching UE before SMC increment).
                nas_sec.derive_enb_key(&self.k_asme, 0, &mut self.k_enb)?;
                nas_sec.derive_as_keys(
                    &self.k_enb,
                    self.cfg.cipher_algo,
                    self.cfg.integrity_algo,
                    &mut self.k_rrc_enc,
                    &mut self.k_rrc_int,
                    &mut self.k_up_enc,
                )?;
                self.srb1_pdcp
                    .set_algorithms(self.cfg.cipher_algo, self.cfg.integrity_algo);
                self.drb1_pdcp.set_cipher_algo(self.cfg.cipher_algo);
                self.srb1_pdcp.enable_integrity();
                let rrc_smc = RrcSecurityModeCommand {
                    rrc_transaction_id: 0,
                    cipher_algo: self.cfg.cipher_algo,
                    integrity_algo: self.cfg.integrity_algo,
                };
                let mut rrc_out = [0u8; 8];
                let rrc_len = rrc_smc.encode(&mut rrc_out)?;
                self.queue_dl_srb1(&rrc_out[..rrc_len], pdcp_sec)?;
                self.phase = EnbPhase::AwaitingRrcSmcComplete;
            }
            NasMessage::AttachComplete(_) => {
                // AttachComplete acknowledged; DRB1 user plane stays active.
            }
            NasMessage::DetachRequest(_) => {
                self.detach_received = true;
                self.phase = EnbPhase::Idle;
            }
            _ => return Err(LteError::InvalidState),
        }
        Ok(())
    }

    fn handle_drb1_pdcp<P: PdcpSecurity>(
        &mut self,
        pdcp_pdu: &[u8],
        pdcp_sec: &P,
    ) -> LteResult<()> {
        let mut ip_in = [0u8; MAX_IP_FRAME_LEN];
        let ip_len = self.drb1_pdcp.rx_unprotect(
            pdcp_pdu,
            Direction::Uplink,
            &self.k_up_enc,
            pdcp_sec,
            &mut ip_in,
        )?;
        let pkt = &ip_in[..ip_len];
        let (_, _, proto, _, _) = validate_ipv4_header(pkt)?;
        let mut reply = [0u8; MAX_IP_FRAME_LEN];
        match proto {
            IP_PROTO_UDP => {
                let udp = decode_ipv4_udp(pkt)?;
                let rlen = encode_ipv4_udp(
                    udp.dst_ip,
                    udp.src_ip,
                    udp.dst_port,
                    udp.src_port,
                    udp.payload,
                    &mut reply,
                )?;
                self.queue_dl_ipv4(&reply[..rlen], pdcp_sec)?;
            }
            IP_PROTO_TCP => {
                let tcp = decode_ipv4_tcp(pkt)?;
                let h = tcp.header;
                match (self.tcp_state, h.flags) {
                    (TcpState::Listen, f) if (f & TCP_SYN) != 0 && (f & TCP_ACK) == 0 => {
                        self.client_next_seq = h.seq.wrapping_add(1);
                        let syn_ack = TcpHeader {
                            src_port: h.dst_port,
                            dst_port: h.src_port,
                            seq: self.server_seq,
                            ack: self.client_next_seq,
                            flags: TCP_SYN | TCP_ACK,
                            window: 4096,
                        };
                        self.server_seq = self.server_seq.wrapping_add(1);
                        self.tcp_state = TcpState::SynReceived;
                        let rlen = encode_ipv4_tcp(
                            tcp.dst_ip,
                            tcp.src_ip,
                            syn_ack,
                            &[],
                            &mut reply,
                        )?;
                        self.queue_dl_ipv4(&reply[..rlen], pdcp_sec)?;
                    }
                    (TcpState::SynReceived, f) if (f & TCP_ACK) != 0 && tcp.payload.is_empty() => {
                        self.tcp_state = TcpState::Established;
                    }
                    (TcpState::Established, f)
                        if (f & TCP_ACK) != 0 && !tcp.payload.is_empty() =>
                    {
                        self.client_next_seq = h.seq.wrapping_add(tcp.payload.len() as u32);
                        let resp = TcpHeader {
                            src_port: h.dst_port,
                            dst_port: h.src_port,
                            seq: self.server_seq,
                            ack: self.client_next_seq,
                            flags: TCP_PSH | TCP_ACK,
                            window: 4096,
                        };
                        self.server_seq = self.server_seq.wrapping_add(tcp.payload.len() as u32);
                        let rlen = encode_ipv4_tcp(
                            tcp.dst_ip,
                            tcp.src_ip,
                            resp,
                            tcp.payload,
                            &mut reply,
                        )?;
                        self.queue_dl_ipv4(&reply[..rlen], pdcp_sec)?;
                    }
                    (TcpState::Established, f) if (f & TCP_FIN) != 0 => {
                        self.client_next_seq = h.seq.wrapping_add(1);
                        let fin_ack = TcpHeader {
                            src_port: h.dst_port,
                            dst_port: h.src_port,
                            seq: self.server_seq,
                            ack: self.client_next_seq,
                            flags: TCP_FIN | TCP_ACK,
                            window: 4096,
                        };
                        self.tcp_state = TcpState::Listen;
                        let rlen = encode_ipv4_tcp(
                            tcp.dst_ip,
                            tcp.src_ip,
                            fin_ack,
                            &[],
                            &mut reply,
                        )?;
                        self.queue_dl_ipv4(&reply[..rlen], pdcp_sec)?;
                    }
                    _ => {}
                }
            }
            _ => {}
        }
        Ok(())
    }

    fn queue_dl_info_transfer<P: PdcpSecurity>(
        &mut self,
        nas_bytes: &[u8],
        pdcp_sec: &P,
    ) -> LteResult<()> {
        let dit = DlInformationTransfer {
            rrc_transaction_id: 0,
            dedicated_info_nas: NasContainer::from_slice(nas_bytes)?,
        };
        let mut rrc_out = [0u8; 320];
        let rrc_len = dit.encode(&mut rrc_out)?;
        self.queue_dl_srb1(&rrc_out[..rrc_len], pdcp_sec)
    }

    fn queue_dl_srb1<P: PdcpSecurity>(&mut self, rrc_sdu: &[u8], pdcp_sec: &P) -> LteResult<()> {
        let mut pdcp_buf = [0u8; 328];
        let pdcp_len = self.srb1_pdcp.tx_protect(
            rrc_sdu,
            Direction::Downlink,
            &self.k_rrc_enc,
            &self.k_rrc_int,
            pdcp_sec,
            &mut pdcp_buf,
        )?;
        self.srb1_rlc.enqueue_sdu(&pdcp_buf[..pdcp_len], self.cfg.mac_mtu)?;
        Ok(())
    }

    fn queue_dl_ipv4<P: PdcpSecurity>(&mut self, pkt: &[u8], pdcp_sec: &P) -> LteResult<()> {
        let mut pdcp_buf = [0u8; MAX_IP_FRAME_LEN + 2];
        let pdcp_len = self.drb1_pdcp.tx_protect(
            pkt,
            Direction::Downlink,
            &self.k_up_enc,
            pdcp_sec,
            &mut pdcp_buf,
        )?;
        self.drb1_rlc.enqueue_sdu(&pdcp_buf[..pdcp_len], self.cfg.mac_mtu)?;
        Ok(())
    }

    /// Emits the next pending downlink MAC DL-SCH PDU (`CCCH`, `SRB1`, or `DRB1`).
    pub fn poll_dl_mac_pdu(&mut self, out_mac: &mut [u8]) -> LteResult<Option<usize>> {
        if self.pending_ccch_len > 0 {
            let mut tm = [0u8; 32];
            let tm_len = rlc_tm_encode(&self.pending_ccch[..self.pending_ccch_len], &mut tm)?;
            self.pending_ccch_len = 0;
            let len = mac_mux_pdu(
                MacDirection::DlSch,
                &[MacSduSlice {
                    lcid: LCID_CCCH,
                    payload: &tm[..tm_len],
                }],
                0,
                out_mac,
            )?;
            return Ok(Some(len));
        }
        let mut seg = [0u8; 300];
        if let Some(n) = self.srb1_rlc.build_status_pdu(&mut seg)? {
            let len = mac_mux_pdu(
                MacDirection::DlSch,
                &[MacSduSlice {
                    lcid: LCID_SRB1,
                    payload: &seg[..n],
                }],
                0,
                out_mac,
            )?;
            return Ok(Some(len));
        }
        if let Some((_sn, n)) = self.srb1_rlc.poll_tx(&mut seg)? {
            let len = mac_mux_pdu(
                MacDirection::DlSch,
                &[MacSduSlice {
                    lcid: LCID_SRB1,
                    payload: &seg[..n],
                }],
                0,
                out_mac,
            )?;
            return Ok(Some(len));
        }
        if let Some(n) = self.drb1_rlc.build_status_pdu(&mut seg)? {
            let len = mac_mux_pdu(
                MacDirection::DlSch,
                &[MacSduSlice {
                    lcid: LCID_DRB_MIN,
                    payload: &seg[..n],
                }],
                0,
                out_mac,
            )?;
            return Ok(Some(len));
        }
        if let Some((_sn, n)) = self.drb1_rlc.poll_tx(&mut seg)? {
            let len = mac_mux_pdu(
                MacDirection::DlSch,
                &[MacSduSlice {
                    lcid: LCID_DRB_MIN,
                    payload: &seg[..n],
                }],
                0,
                out_mac,
            )?;
            return Ok(Some(len));
        }
        Ok(None)
    }
}
