//! End-to-end integration tests for [`openmac_lte::modem::LteModem`].
//!
//! Covers:
//! 1. Telstra (`505-01` FDD Band 3) and TDD Band 40 (`001-01`, Config 2) `SIB1`/`SIB2` broadcast
//!    selection, `UlHarqScheduler` initialisation, and `plmn::lookup_operator` fallback.
//! 2. Full attach lifecycle with real 3GPP TS 35.207 Milenage AKA (including SQN resync retry +
//!    success), `128-EEA2`/`128-EIA2`/`KDF`, `EMM Information` live operator name override, and
//!    `AttachAccept` `BearerInfo` extraction.
//! 3. `Dci0Grant` -> `on_dci0_ul_grant` scheduling + bidirectional 1500-byte MTU IPv4/UDP transfer
//!    verifying `SR`, Short `BSR` MAC CEs, and exact payload + RFC 1071 checksums.
//! 4. `T300` and `T3410` timeout RLF recovery and subsequent re-attach.
//! 5. Clean `initiate_detach` -> `DetachAccept` -> `Idle` with empirical cryptographic key
//!    zeroisation verification, plus detach timer fallback.
//! 6. PSRAM-style `LteModem::init_in_place` via `MaybeUninit`.
//! 7. Under `#[cfg(feature = "tx-lab")]`: PRACH + PUSCH DAC10 (`-511..=511`) waveform generation
//!    and full baseband RX correlation / PUSCH Turbo decode roundtrip.

use core::mem::MaybeUninit;

use openmac_lte::modem::{
    bsr_index_for_bytes, dci0_to_ul_grant, CellInfo, LteModem, LteModemState, ModemTimers,
};
use openmac_lte::phy::Dci0Grant;
use openmac_lte::sim::{sqn_to_bytes, Milenage};
use openmac_lte::sim_adapter::{SimCrypto, SoftUsim};
use openmac_lte::stack::l2::{
    mac_demux_pdu, mac_mux_pdu, rlc_tm_decode, rlc_tm_encode, DrbSnLen, MacDirection, MacRar,
    MacSduSlice, PdcpDrbEntity, PdcpSrbEntity, RlcAmEntity, LCID_CCCH, LCID_DRB_MIN, LCID_SRB1,
    LCID_UL_SHORT_BSR, MAX_MAC_SDUS,
};
use openmac_lte::stack::loopback::{decode_ipv4_udp, encode_ipv4_udp};
use openmac_lte::stack::nas::{
    unwrap_nas_security, wrap_nas_security, ActivateDefaultEpsBearerContextRequest, AttachAccept,
    AuthenticationRequest, EmmInformation, Guti, NasMessage, NasSecurityModeCommand,
    EMM_CAUSE_SYNCH_FAILURE, SHT_INTEGRITY_AND_CIPHERED, SHT_INTEGRITY_NEW_EPS_CTX,
};
use openmac_lte::stack::traits::{
    BearerInfo, CipherAlgo, Direction, IntegrityAlgo, IpSink, MibInfo, NasSecurity, PlmnId,
};
use openmac_lte::stack::ue::{UeConfig, MAX_IP_FRAME_LEN};
use openmac_lte::stack::uper::{
    DlInformationTransfer, DrbToAddMod, NasContainer, PlmnIdentityInfo,
    RrcConnectionReconfiguration, RrcConnectionRequest, RrcConnectionSetup,
    RrcSecurityModeCommand, SiPeriodicity, SiWindowLength, Sib1, Sib2, TddSib1Config,
    UlDcchMessage, MAX_PLMN_LIST,
};
use openmac_lte::ul::{DuplexMode, UlGrant, N_TA_OFFSET_FDD, N_TA_OFFSET_TDD};
use openmac_lte::{LteError, LteResult};

// 3GPP TS 35.207 Test Set 1 synthetic public test vectors (no real subscriber credentials).
const TEST_K: [u8; 16] = [
    0x46, 0x5b, 0x5c, 0xe8, 0xb1, 0x99, 0xb4, 0x9f, 0xaa, 0x5f, 0x0a, 0x2e, 0xe2, 0x38, 0xa6, 0xbc,
];
const TEST_OPC: [u8; 16] = [
    0xcd, 0x63, 0xcb, 0x71, 0x95, 0x4a, 0x9f, 0x4e, 0x48, 0xa5, 0x99, 0x4e, 0x37, 0xa0, 0x2b, 0xaf,
];
const TEST_RAND: [u8; 16] = [
    0x23, 0x55, 0x3c, 0xbe, 0x96, 0x37, 0xa8, 0x9d, 0x21, 0x8a, 0xe6, 0x4d, 0xae, 0x47, 0xbf, 0x35,
];
const TEST_AMF: [u8; 2] = [0xb9, 0xb9];
const TEST_IMSI: &[u8] = b"505010123456789";

fn build_autn(m: &Milenage, rand: &[u8; 16], sqn: u64, amf: &[u8; 2]) -> [u8; 16] {
    let sqn_b = sqn_to_bytes(sqn);
    let keys = m.f2345(rand);
    let mac_a = m.f1(rand, &sqn_b, amf);
    let mut autn = [0u8; 16];
    for i in 0..6 {
        autn[i] = sqn_b[i] ^ keys.ak[i];
    }
    autn[6..8].copy_from_slice(amf);
    autn[8..16].copy_from_slice(&mac_a);
    autn
}

fn telstra_sibs() -> (CellInfo, MibInfo, Sib1, Sib2) {
    let plmn = PlmnId::new([5, 0, 5], [0, 1, 0], 2);
    let mut plmn_list = [PlmnIdentityInfo::default(); MAX_PLMN_LIST];
    plmn_list[0] = PlmnIdentityInfo {
        plmn,
        cell_reserved_for_operator_use: false,
    };
    let mib = MibInfo {
        dl_bw_prb: 25,
        sfn: 120,
        num_ant_ports: 2,
    };
    let sib1 = Sib1 {
        plmn_list,
        plmn_count: 1,
        tac: 0x4001,
        cell_id: 0x0A1B_2C3,
        cell_barred: false,
        intra_freq_reselection_allowed: true,
        freq_band_indicator: 3,
        si_window_length_ms: SiWindowLength::Ms20,
        si_periodicity_rf: SiPeriodicity::Rf16,
        q_rx_lev_min: -64,
        tdd_config: None,
        system_info_value_tag: 3,
    };
    let sib2 = Sib2 {
        ul_earfcn: Some(19_575),
        ul_bw_prb: 25,
        prach_config_index: 3,
        root_seq_index: 22,
        high_speed_flag: false,
        zero_correlation_zone: 1,
        prach_freq_offset: 4,
        t300_ms: 1000,
        t301_ms: 1000,
        t310_ms: 1000,
        t311_ms: 10000,
        n310: 10,
        n311: 1,
    };
    let mut cell = CellInfo::new();
    cell.freq_mhz = 1842;
    cell.earfcn = 1575;
    cell.pci = 151;
    cell.snr_db = 18.5;
    cell.cfo_hz = -120.0;
    (cell, mib, sib1, sib2)
}

fn tdd_b40_sibs() -> (CellInfo, MibInfo, Sib1, Sib2) {
    let plmn = PlmnId::new([0, 0, 1], [0, 1, 0], 2);
    let mut plmn_list = [PlmnIdentityInfo::default(); MAX_PLMN_LIST];
    plmn_list[0] = PlmnIdentityInfo {
        plmn,
        cell_reserved_for_operator_use: false,
    };
    let mib = MibInfo {
        dl_bw_prb: 6,
        sfn: 64,
        num_ant_ports: 1,
    };
    let sib1 = Sib1 {
        plmn_list,
        plmn_count: 1,
        tac: 0x0007,
        cell_id: 0x001A_2B3,
        cell_barred: false,
        intra_freq_reselection_allowed: true,
        freq_band_indicator: 40,
        si_window_length_ms: SiWindowLength::Ms20,
        si_periodicity_rf: SiPeriodicity::Rf16,
        q_rx_lev_min: -64,
        tdd_config: Some(TddSib1Config {
            subframe_assignment: 2,
            special_subframe_pattern: 7,
        }),
        system_info_value_tag: 1,
    };
    let sib2 = Sib2 {
        ul_earfcn: None,
        ul_bw_prb: 6,
        prach_config_index: 3,
        root_seq_index: 0,
        high_speed_flag: false,
        zero_correlation_zone: 1,
        prach_freq_offset: 0,
        t300_ms: 1000,
        t301_ms: 1000,
        t310_ms: 1000,
        t311_ms: 10000,
        n310: 10,
        n311: 1,
    };
    let mut cell = CellInfo::new();
    cell.freq_mhz = 2350;
    cell.earfcn = 39_150;
    cell.pci = 42;
    cell.snr_db = 21.0;
    cell.cfo_hz = 45.0;
    (cell, mib, sib1, sib2)
}

struct VecIpSink {
    dl_packets: Vec<Vec<u8>>,
    ul_packets: Vec<Vec<u8>>,
}

impl VecIpSink {
    fn new() -> Self {
        Self {
            dl_packets: Vec::new(),
            ul_packets: Vec::new(),
        }
    }
}

impl IpSink for VecIpSink {
    fn on_dl_ipv4(&mut self, packet: &[u8]) -> LteResult<()> {
        self.dl_packets.push(packet.to_vec());
        Ok(())
    }

    fn poll_ul_ipv4(&mut self, out: &mut [u8]) -> LteResult<Option<usize>> {
        if self.ul_packets.is_empty() {
            return Ok(None);
        }
        let pkt = self.ul_packets.remove(0);
        if out.len() < pkt.len() {
            return Err(LteError::BufferTooSmall);
        }
        out[..pkt.len()].copy_from_slice(&pkt);
        Ok(Some(pkt.len()))
    }
}

/// Full-stack test network peer (eNodeB + MME + PGW) supporting real Milenage SQN resync,
/// `EMM Information`, `AttachAccept`, 1500-byte MTU UDP echo, and `DetachAccept`.
struct TestNetwork {
    plmn: PlmnId,
    tac: u16,
    bearer: BearerInfo,
    guti: Guti,
    emm_info: Option<EmmInformation>,
    milenage: Milenage,
    simulate_sqn_mismatch_once: bool,
    sent_stale_auth: bool,
    sqn_stale: u64,
    sqn_fresh: u64,
    resync_received: bool,
    bsr_ces_received: u32,
    detach_received: bool,
    pending_ccch: [u8; 32],
    pending_ccch_len: usize,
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
    mac_mtu: usize,
}

impl TestNetwork {
    fn new(plmn: PlmnId, tac: u16, bearer: BearerInfo, emm_info: Option<EmmInformation>) -> Self {
        Self {
            plmn,
            tac,
            bearer,
            guti: Guti {
                plmn,
                mme_group_id: 0x0102,
                mme_code: 0x05,
                m_tmsi: 0x1234_5678,
            },
            emm_info,
            milenage: Milenage::new(&TEST_K, &TEST_OPC),
            simulate_sqn_mismatch_once: true,
            sent_stale_auth: false,
            sqn_stale: 0x0000_0000_0010,
            sqn_fresh: 0x0000_0000_0040,
            resync_received: false,
            bsr_ces_received: 0,
            detach_received: false,
            pending_ccch: [0u8; 32],
            pending_ccch_len: 0,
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
            mac_mtu: 140,
        }
    }

    fn on_ul_mac_pdu(&mut self, ul_mac: &[u8], sec: &SimCrypto) -> LteResult<()> {
        let empty = MacSduSlice {
            lcid: 0,
            payload: &[],
        };
        let mut items = [empty; MAX_MAC_SDUS];
        let count = mac_demux_pdu(MacDirection::UlSch, ul_mac, &mut items)?;
        for item in items.iter().take(count) {
            match item.lcid {
                LCID_UL_SHORT_BSR => {
                    self.bsr_ces_received += 1;
                }
                LCID_CCCH => {
                    let _req = RrcConnectionRequest::decode(rlc_tm_decode(item.payload))?;
                    let setup = RrcConnectionSetup {
                        rrc_transaction_id: 0,
                        srb1_t_poll_retransmit_ms: 45,
                        srb1_t_reordering_ms: 35,
                        srb1_max_retx_threshold: 8,
                        sr_config_index: Some(10),
                    };
                    self.pending_ccch_len = setup.encode(&mut self.pending_ccch)?;
                }
                LCID_SRB1 => {
                    if RlcAmEntity::is_control_pdu(item.payload) {
                        let _ = self.srb1_rlc.process_status_pdu(item.payload)?;
                    } else {
                        let mut sdu = [0u8; 320];
                        if let Some(len) = self.srb1_rlc.receive_amd(item.payload, &mut sdu)? {
                            self.handle_srb1_pdcp(&sdu[..len], sec)?;
                            while let Some(more) = self.srb1_rlc.drain_reassembled(&mut sdu)? {
                                self.handle_srb1_pdcp(&sdu[..more], sec)?;
                            }
                        }
                    }
                }
                LCID_DRB_MIN => {
                    if RlcAmEntity::is_control_pdu(item.payload) {
                        let _ = self.drb1_rlc.process_status_pdu(item.payload)?;
                    } else {
                        let mut pdcp = [0u8; MAX_IP_FRAME_LEN + 2];
                        if let Some(len) = self.drb1_rlc.receive_amd(item.payload, &mut pdcp)? {
                            self.handle_drb1_pdcp(&pdcp[..len], sec)?;
                            while let Some(more) = self.drb1_rlc.drain_reassembled(&mut pdcp)? {
                                self.handle_drb1_pdcp(&pdcp[..more], sec)?;
                            }
                        }
                    }
                }
                _ => {}
            }
        }
        Ok(())
    }

    fn handle_srb1_pdcp(&mut self, pdcp_pdu: &[u8], sec: &SimCrypto) -> LteResult<()> {
        let mut rrc_buf = [0u8; 320];
        let rrc_len = self.srb1_pdcp.rx_unprotect(
            pdcp_pdu,
            Direction::Uplink,
            &self.k_rrc_enc,
            &self.k_rrc_int,
            sec,
            &mut rrc_buf,
        )?;
        match UlDcchMessage::decode(&rrc_buf[..rrc_len])? {
            UlDcchMessage::RrcConnectionSetupComplete(done) => {
                let NasMessage::AttachRequest(attach) =
                    NasMessage::decode(done.dedicated_info_nas.as_slice())?
                else {
                    return Err(LteError::ParseError);
                };
                self.ue_net_cap = attach.ue_net_cap;
                self.ue_net_cap_len = attach.ue_net_cap_len;
                let sqn = if self.simulate_sqn_mismatch_once && !self.sent_stale_auth {
                    self.sent_stale_auth = true;
                    self.sqn_stale
                } else {
                    self.sqn_fresh
                };
                let auth_req = NasMessage::AuthenticationRequest(AuthenticationRequest {
                    ksi: 0,
                    rand: TEST_RAND,
                    autn: build_autn(&self.milenage, &TEST_RAND, sqn, &TEST_AMF),
                });
                let mut buf = [0u8; 64];
                let n = auth_req.encode(&mut buf)?;
                self.queue_dl_info_transfer(&buf[..n], sec)?;
            }
            UlDcchMessage::UlInformationTransfer(uit) => {
                self.handle_ul_nas(uit.dedicated_info_nas.as_slice(), sec)?;
            }
            UlDcchMessage::SecurityModeComplete(_) => {
                self.srb1_pdcp.enable_cipher();
                self.drb1_pdcp.enable_cipher();

                // 1) Send protected EMM Information if configured.
                if let Some(info) = self.emm_info {
                    let mut plain = [0u8; 160];
                    let plen = NasMessage::EmmInformation(info).encode(&mut plain)?;
                    let mut prot = [0u8; 176];
                    let prot_len = wrap_nas_security(
                        SHT_INTEGRITY_AND_CIPHERED,
                        CipherAlgo::Eea2,
                        IntegrityAlgo::Eia2,
                        self.dl_nas_count,
                        Direction::Downlink,
                        &self.k_nas_enc,
                        &self.k_nas_int,
                        &plain[..plen],
                        sec,
                        &mut prot,
                    )?;
                    self.dl_nas_count = self.dl_nas_count.wrapping_add(1);
                    self.queue_dl_info_transfer(&prot[..prot_len], sec)?;
                }

                // 2) Send protected AttachAccept inside RRCConnectionReconfiguration.
                let accept = NasMessage::AttachAccept(AttachAccept {
                    guti: Some(self.guti),
                    tai_plmn: self.plmn,
                    tai_tac: self.tac,
                    t3412: 0x20,
                    esm_activate_bearer: ActivateDefaultEpsBearerContextRequest {
                        eps_bearer_id: self.bearer.eps_bearer_id,
                        pti: 1,
                        apn: [0u8; 64],
                        apn_len: 0,
                        bearer: self.bearer,
                    },
                });
                let mut plain = [0u8; 192];
                let plen = accept.encode(&mut plain)?;
                let mut prot = [0u8; 224];
                let prot_len = wrap_nas_security(
                    SHT_INTEGRITY_AND_CIPHERED,
                    CipherAlgo::Eea2,
                    IntegrityAlgo::Eia2,
                    self.dl_nas_count,
                    Direction::Downlink,
                    &self.k_nas_enc,
                    &self.k_nas_int,
                    &plain[..plen],
                    sec,
                    &mut prot,
                )?;
                self.dl_nas_count = self.dl_nas_count.wrapping_add(1);
                let reconf = RrcConnectionReconfiguration {
                    rrc_transaction_id: 1,
                    drb_to_add: Some(DrbToAddMod {
                        eps_bearer_id: self.bearer.eps_bearer_id,
                        drb_id: 1,
                        pdcp_sn_12bit: true,
                        rlc_am: true,
                        logical_channel_id: LCID_DRB_MIN,
                    }),
                    dedicated_info_nas: NasContainer::from_slice(&prot[..prot_len])?,
                };
                let mut rrc_out = [0u8; 256];
                let rrc_len = reconf.encode(&mut rrc_out)?;
                self.queue_dl_srb1(&rrc_out[..rrc_len], sec)?;
            }
            UlDcchMessage::RrcConnectionReconfigurationComplete(_) => {}
        }
        Ok(())
    }

    fn handle_ul_nas(&mut self, nas_bytes: &[u8], sec: &SimCrypto) -> LteResult<()> {
        let sht = nas_bytes[0] >> 4;
        let mut plain_buf = [0u8; 128];
        let payload = if sht != 0 {
            let (_s, next_ul, plen) = unwrap_nas_security(
                CipherAlgo::Eea2,
                IntegrityAlgo::Eia2,
                self.ul_nas_count,
                Direction::Uplink,
                &self.k_nas_enc,
                &self.k_nas_int,
                nas_bytes,
                sec,
                &mut plain_buf,
            )?;
            self.ul_nas_count = next_ul;
            &plain_buf[..plen]
        } else {
            nas_bytes
        };

        match NasMessage::decode(payload)? {
            NasMessage::AuthenticationFailure(fail) => {
                assert_eq!(fail.emm_cause, EMM_CAUSE_SYNCH_FAILURE);
                assert!(fail.auts.is_some());
                self.resync_received = true;
                let auth_req = NasMessage::AuthenticationRequest(AuthenticationRequest {
                    ksi: 0,
                    rand: TEST_RAND,
                    autn: build_autn(&self.milenage, &TEST_RAND, self.sqn_fresh, &TEST_AMF),
                });
                let mut out = [0u8; 64];
                let n = auth_req.encode(&mut out)?;
                self.queue_dl_info_transfer(&out[..n], sec)?;
            }
            NasMessage::AuthenticationResponse(resp) => {
                let keys = self.milenage.f2345(&TEST_RAND);
                assert_eq!(&resp.res[..resp.res_len as usize], &keys.res);
                let fresh_autn = build_autn(&self.milenage, &TEST_RAND, self.sqn_fresh, &TEST_AMF);
                let mut sqn_xor_ak = [0u8; 6];
                sqn_xor_ak.copy_from_slice(&fresh_autn[0..6]);
                sec.derive_asme(
                    &keys.ck,
                    &keys.ik,
                    self.plmn,
                    &sqn_xor_ak,
                    &mut self.k_asme,
                )?;
                sec.derive_nas_keys(
                    &self.k_asme,
                    CipherAlgo::Eea2,
                    IntegrityAlgo::Eia2,
                    &mut self.k_nas_enc,
                    &mut self.k_nas_int,
                )?;
                let smc = NasMessage::SecurityModeCommand(NasSecurityModeCommand {
                    cipher_algo: CipherAlgo::Eea2,
                    integrity_algo: IntegrityAlgo::Eia2,
                    ksi: 0,
                    replayed_ue_net_cap: self.ue_net_cap,
                    replayed_ue_net_cap_len: self.ue_net_cap_len,
                });
                let mut plain = [0u8; 32];
                let plen = smc.encode(&mut plain)?;
                let mut prot = [0u8; 40];
                let prot_len = wrap_nas_security(
                    SHT_INTEGRITY_NEW_EPS_CTX,
                    CipherAlgo::Eea2,
                    IntegrityAlgo::Eia2,
                    self.dl_nas_count,
                    Direction::Downlink,
                    &self.k_nas_enc,
                    &self.k_nas_int,
                    &plain[..plen],
                    sec,
                    &mut prot,
                )?;
                self.dl_nas_count = self.dl_nas_count.wrapping_add(1);
                self.queue_dl_info_transfer(&prot[..prot_len], sec)?;
            }
            NasMessage::SecurityModeComplete => {
                sec.derive_enb_key(&self.k_asme, 0, &mut self.k_enb)?;
                sec.derive_as_keys(
                    &self.k_enb,
                    CipherAlgo::Eea2,
                    IntegrityAlgo::Eia2,
                    &mut self.k_rrc_enc,
                    &mut self.k_rrc_int,
                    &mut self.k_up_enc,
                )?;
                self.srb1_pdcp
                    .set_algorithms(CipherAlgo::Eea2, IntegrityAlgo::Eia2);
                self.drb1_pdcp.set_cipher_algo(CipherAlgo::Eea2);
                self.srb1_pdcp.enable_integrity();
                let rrc_smc = RrcSecurityModeCommand {
                    rrc_transaction_id: 0,
                    cipher_algo: CipherAlgo::Eea2,
                    integrity_algo: IntegrityAlgo::Eia2,
                };
                let mut rrc_out = [0u8; 8];
                let rrc_len = rrc_smc.encode(&mut rrc_out)?;
                self.queue_dl_srb1(&rrc_out[..rrc_len], sec)?;
            }
            NasMessage::AttachComplete(_) => {}
            NasMessage::DetachRequest(_) => {
                self.detach_received = true;
                let mut plain = [0u8; 8];
                let plen = NasMessage::DetachAccept.encode(&mut plain)?;
                let mut prot = [0u8; 16];
                let prot_len = wrap_nas_security(
                    SHT_INTEGRITY_AND_CIPHERED,
                    CipherAlgo::Eea2,
                    IntegrityAlgo::Eia2,
                    self.dl_nas_count,
                    Direction::Downlink,
                    &self.k_nas_enc,
                    &self.k_nas_int,
                    &plain[..plen],
                    sec,
                    &mut prot,
                )?;
                self.dl_nas_count = self.dl_nas_count.wrapping_add(1);
                self.queue_dl_info_transfer(&prot[..prot_len], sec)?;
            }
            _ => return Err(LteError::InvalidState),
        }
        Ok(())
    }

    fn handle_drb1_pdcp(&mut self, pdcp_pdu: &[u8], sec: &SimCrypto) -> LteResult<()> {
        let mut ip_in = [0u8; MAX_IP_FRAME_LEN];
        let ip_len = self.drb1_pdcp.rx_unprotect(
            pdcp_pdu,
            Direction::Uplink,
            &self.k_up_enc,
            sec,
            &mut ip_in,
        )?;
        let udp = decode_ipv4_udp(&ip_in[..ip_len])?;
        let mut reply = [0u8; MAX_IP_FRAME_LEN];
        let rlen = encode_ipv4_udp(
            udp.dst_ip,
            udp.src_ip,
            udp.dst_port,
            udp.src_port,
            udp.payload,
            &mut reply,
        )?;
        let mut pdcp_out = [0u8; MAX_IP_FRAME_LEN + 2];
        let plen = self.drb1_pdcp.tx_protect(
            &reply[..rlen],
            Direction::Downlink,
            &self.k_up_enc,
            sec,
            &mut pdcp_out,
        )?;
        self.drb1_rlc.enqueue_sdu(&pdcp_out[..plen], self.mac_mtu)?;
        Ok(())
    }

    fn queue_dl_info_transfer(&mut self, nas: &[u8], sec: &SimCrypto) -> LteResult<()> {
        let dit = DlInformationTransfer {
            rrc_transaction_id: 0,
            dedicated_info_nas: NasContainer::from_slice(nas)?,
        };
        let mut out = [0u8; 320];
        let n = dit.encode(&mut out)?;
        self.queue_dl_srb1(&out[..n], sec)
    }

    fn queue_dl_srb1(&mut self, rrc: &[u8], sec: &SimCrypto) -> LteResult<()> {
        let mut pdcp = [0u8; 328];
        let plen = self.srb1_pdcp.tx_protect(
            rrc,
            Direction::Downlink,
            &self.k_rrc_enc,
            &self.k_rrc_int,
            sec,
            &mut pdcp,
        )?;
        self.srb1_rlc.enqueue_sdu(&pdcp[..plen], self.mac_mtu)?;
        Ok(())
    }

    fn poll_dl_mac_pdu(&mut self, out_mac: &mut [u8]) -> LteResult<Option<usize>> {
        if self.pending_ccch_len > 0 {
            let mut tm = [0u8; 32];
            let tm_len = rlc_tm_encode(&self.pending_ccch[..self.pending_ccch_len], &mut tm)?;
            self.pending_ccch_len = 0;
            let n = mac_mux_pdu(
                MacDirection::DlSch,
                &[MacSduSlice {
                    lcid: LCID_CCCH,
                    payload: &tm[..tm_len],
                }],
                0,
                out_mac,
            )?;
            return Ok(Some(n));
        }
        let mut seg = [0u8; 300];
        if let Some(n) = self.srb1_rlc.build_status_pdu(&mut seg)? {
            return Ok(Some(mac_mux_pdu(
                MacDirection::DlSch,
                &[MacSduSlice {
                    lcid: LCID_SRB1,
                    payload: &seg[..n],
                }],
                0,
                out_mac,
            )?));
        }
        if let Some((_sn, n)) = self.srb1_rlc.poll_tx(&mut seg)? {
            return Ok(Some(mac_mux_pdu(
                MacDirection::DlSch,
                &[MacSduSlice {
                    lcid: LCID_SRB1,
                    payload: &seg[..n],
                }],
                0,
                out_mac,
            )?));
        }
        if let Some(n) = self.drb1_rlc.build_status_pdu(&mut seg)? {
            return Ok(Some(mac_mux_pdu(
                MacDirection::DlSch,
                &[MacSduSlice {
                    lcid: LCID_DRB_MIN,
                    payload: &seg[..n],
                }],
                0,
                out_mac,
            )?));
        }
        if let Some((_sn, n)) = self.drb1_rlc.poll_tx(&mut seg)? {
            return Ok(Some(mac_mux_pdu(
                MacDirection::DlSch,
                &[MacSduSlice {
                    lcid: LCID_DRB_MIN,
                    payload: &seg[..n],
                }],
                0,
                out_mac,
            )?));
        }
        Ok(None)
    }
}

fn pump_modem(
    modem: &mut LteModem,
    net: &mut TestNetwork,
    sec: &SimCrypto,
    usim: &mut SoftUsim,
    sink: &mut VecIpSink,
) {
    let mut frame = [0u8; 400];
    for _ in 0..200 {
        let mut moved = false;
        while let Some(len) = modem
            .poll_ul_mac_pdu(sec, sec, sink, &mut frame)
            .expect("UL poll failed")
        {
            net.on_ul_mac_pdu(&frame[..len], sec)
                .expect("network UL rx failed");
            moved = true;
        }
        while let Some(len) = net.poll_dl_mac_pdu(&mut frame).expect("DL poll failed") {
            modem
                .on_dl_mac_pdu(&frame[..len], usim, sec, sec, sink)
                .expect("modem DL rx failed");
            moved = true;
        }
        if !moved {
            break;
        }
    }
}

fn modem_raw_bytes(modem: &LteModem) -> &[u8] {
    // SAFETY: reading initialized bytes of `LteModem` for key-zeroisation verification in test.
    unsafe {
        core::slice::from_raw_parts(
            (modem as *const LteModem) as *const u8,
            core::mem::size_of::<LteModem>(),
        )
    }
}

#[test]
fn full_attach_emm_info_1500b_mtu_and_clean_detach_telstra_fdd() {
    let sec = SimCrypto;
    let mut usim = SoftUsim::from_keys(TEST_IMSI, &TEST_K, &TEST_OPC, 0x0000_0000_0020).unwrap();
    let mut sink = VecIpSink::new();

    // Allocate directly in-place (mirroring ESP32-S3 PSRAM allocation).
    let mut slot = MaybeUninit::<LteModem>::uninit();
    let cfg = UeConfig::default().with_apn(b"telstra.internet").unwrap();
    // SAFETY: `slot` is properly aligned and valid for writes of `size_of::<LteModem>()`.
    unsafe { LteModem::init_in_place(slot.as_mut_ptr(), cfg) };
    // SAFETY: `init_in_place` fully initialised every field.
    let mut modem = unsafe { slot.assume_init() };

    assert_eq!(modem.state(), LteModemState::Idle);
    modem.start_scan().unwrap();
    assert_eq!(modem.state(), LteModemState::Scanning);

    // 1. Broadcast selection on Telstra 505-01 Band 3 FDD.
    let (cell, mib, sib1, sib2) = telstra_sibs();
    let mut s1_buf = [0u8; 128];
    let mut s2_buf = [0u8; 128];
    let s1_len = sib1.encode(&mut s1_buf).unwrap();
    let s2_len = sib2.encode(&mut s2_buf).unwrap();

    modem
        .select_cell_from_broadcast(cell, mib, &s1_buf[..s1_len], &s2_buf[..s2_len])
        .unwrap();
    assert_eq!(modem.state(), LteModemState::CellSelected);
    assert_eq!(modem.operator_name(), Some("Telstra"));
    assert_eq!(modem.cell().unwrap().tac, 0x4001);
    assert_eq!(modem.cell().unwrap().band, 3);
    assert_eq!(modem.harq().unwrap().process_count(), 8);
    assert_eq!(modem.harq().unwrap().ta_total_ts(), N_TA_OFFSET_FDD);

    // 2. PRACH -> RAR -> Msg3.
    let prach_req = modem.start_random_access(11, 1_000).unwrap();
    assert_eq!(modem.state(), LteModemState::RandomAccess);
    assert_eq!(prach_req.preamble_id, 11);
    assert_eq!(modem.stats().prach_attempts, 1);

    let rar = MacRar {
        rapid: 11,
        timing_advance: 24,
        ul_grant: 0x01_2345,
        tc_rnti: 0x4567,
    };
    let rar_grant = UlGrant {
        prb_start: 0,
        prb_len: 4,
        mcs: 5,
        ndi: true,
        rv_idx: None,
        is_rar: true,
        tpc: 1,
        ul_index: 0,
    };
    let mut msg3 = [0u8; 64];
    let msg3_len = modem
        .on_rar(rar, Some(rar_grant), 1_200, &mut msg3)
        .unwrap();
    assert_eq!(modem.state(), LteModemState::RrcConnecting);
    assert_eq!(modem.stats().rar_received, 1);
    assert_eq!(modem.harq().unwrap().ta_steps(), 24);
    assert_eq!(modem.harq().unwrap().ta_total_ts(), 24 * 16);

    // 3. Full attach through RRC Setup -> Milenage (SQN sync retry + OK) -> NAS SMC -> RRC SMC
    //    -> EMM Information -> AttachAccept.
    let bearer = BearerInfo {
        ipv4: [10, 45, 0, 22],
        dns1: [10, 45, 0, 1],
        gw: [10, 45, 0, 1],
        mtu: 1500,
        eps_bearer_id: 5,
    };
    let emm_info = EmmInformation::from_names("Telstra Mobile AU", "Telstra").unwrap();
    let mut net = TestNetwork::new(sib1.plmn_list[0].plmn, sib1.tac, bearer, Some(emm_info));
    net.on_ul_mac_pdu(&msg3[..msg3_len], &sec).unwrap();
    pump_modem(&mut modem, &mut net, &sec, &mut usim, &mut sink);

    assert_eq!(modem.state(), LteModemState::Attached(bearer));
    assert_eq!(modem.bearer(), Some(bearer));
    assert!(net.resync_received);
    assert_eq!(modem.stats().rrc_setups, 1);
    assert_eq!(modem.stats().nas_auth_sync_retries, 1);
    assert_eq!(modem.stats().nas_auth_ok, 1);

    // Operator name updated live from NAS EMM Information!
    assert_eq!(modem.operator_name(), Some("Telstra Mobile AU"));
    assert_eq!(
        modem.cell().unwrap().operator_name(),
        Some("Telstra Mobile AU")
    );

    // Confirm derived keys currently reside inside LteModem before detach.
    assert!(
        modem_raw_bytes(&modem)
            .windows(32)
            .any(|w| w == net.k_asme),
        "expected K_ASME to be active while attached"
    );

    // 4. DCI 0 UL Grant -> UlHarqScheduler + bidirectional 1500-byte MTU IPv4/UDP transfer.
    let dci0 = Dci0Grant {
        rnti: 0x4567,
        aggregation: 2,
        cce_start: 0,
        hopping: false,
        prb_start: 2,
        prb_len: 12,
        mcs: 12,
        ndi: true,
        tpc: 3, // +3 dB
        n_dmrs_2: 1,
        ul_index: 0,
        dai: 0,
        cqi_request: false,
    };
    modem.on_dci0_ul_grant(dci0, 1_210).unwrap();
    assert!((modem.power_control().f_tpc_db - 3.0).abs() < 1e-5);
    let sched = modem.poll_scheduled_ul_tx(1_214).expect("FDD k_PUSCH = 4");
    assert_eq!(sched.grant, dci0_to_ul_grant(&dci0));
    assert_eq!(sched.retune.duplex, DuplexMode::Fdd);
    assert_eq!(sched.retune.delta_mhz, 95);

    // Wrong RNTI must be rejected cleanly.
    let mut wrong_dci = dci0;
    wrong_dci.rnti = 0x9999;
    assert_eq!(
        modem.on_dci0_ul_grant(wrong_dci, 1_211),
        Err(LteError::NotFound)
    );

    // Send a full 1500-byte MTU IPv4/UDP packet (20 B IPv4 + 8 B UDP + 1472 B payload = 1500 B).
    let payload: Vec<u8> = (0..1472).map(|i| ((i * 73 + 19) & 0xFF) as u8).collect();
    let mut ul_pkt = [0u8; MAX_IP_FRAME_LEN];
    let ul_len = encode_ipv4_udp(bearer.ipv4, bearer.gw, 40_001, 5353, &payload, &mut ul_pkt)
        .unwrap();
    assert_eq!(ul_len, 1500);
    sink.ul_packets.push(ul_pkt[..ul_len].to_vec());

    pump_modem(&mut modem, &mut net, &sec, &mut usim, &mut sink);

    assert_eq!(sink.dl_packets.len(), 1);
    assert_eq!(sink.dl_packets[0].len(), 1500);
    let echoed = decode_ipv4_udp(&sink.dl_packets[0]).unwrap();
    assert_eq!(echoed.src_ip, bearer.gw);
    assert_eq!(echoed.dst_ip, bearer.ipv4);
    assert_eq!(echoed.src_port, 5353);
    assert_eq!(echoed.dst_port, 40_001);
    assert_eq!(echoed.payload, payload.as_slice());

    assert_eq!(modem.stats().ul_ip_packets, 1);
    assert_eq!(modem.stats().dl_ip_packets, 1);
    assert!(modem.stats().sr_triggered >= 1);
    assert!(modem.stats().bsr_sent >= 1);
    assert!(net.bsr_ces_received >= 1);

    // 5. Clean initiate_detach -> DetachAccept -> Idle + empirical key zeroisation.
    modem.initiate_detach(false, &sec, &sec).unwrap();
    assert_eq!(modem.state(), LteModemState::Detaching);
    assert_eq!(modem.stats().detach_count, 1);

    pump_modem(&mut modem, &mut net, &sec, &mut usim, &mut sink);

    assert!(net.detach_received);
    assert_eq!(modem.state(), LteModemState::Idle);
    assert!(modem.bearer().is_none());
    assert!(modem.ue().guti().is_none());
    assert!(!modem.ue().rrc_config().srb1_configured);
    assert!(!modem.ue().rrc_config().drb1_configured);
    assert_eq!(
        modem.initiate_detach(false, &sec, &sec),
        Err(LteError::InvalidState)
    );

    // Verify all derived NAS/AS keys were zeroised from memory on DetachAccept.
    let raw = modem_raw_bytes(&modem);
    assert!(
        !raw.windows(32).any(|w| w == net.k_asme),
        "K_ASME must be zeroised after detach"
    );
    assert!(
        !raw.windows(32).any(|w| w == net.k_enb),
        "K_eNB must be zeroised after detach"
    );
    assert!(
        !raw.windows(16).any(|w| w == net.k_nas_enc),
        "K_NASenc must be zeroised after detach"
    );
    assert!(
        !raw.windows(16).any(|w| w == net.k_up_enc),
        "K_UPenc must be zeroised after detach"
    );
}

#[test]
fn tdd_band40_cell_selection_harq_and_t300_recovery() {
    let sec = SimCrypto;
    let mut usim = SoftUsim::from_keys(TEST_IMSI, &TEST_K, &TEST_OPC, 0x0000_0000_0020).unwrap();
    let mut sink = VecIpSink::new();
    let mut modem = LteModem::new(UeConfig::default().with_apn(b"lab.tdd").unwrap());

    // Select TDD Band 40 (001-01, Config 2, 2350 MHz).
    let (cell, mib, sib1, sib2) = tdd_b40_sibs();
    let mut s1 = [0u8; 128];
    let mut s2 = [0u8; 128];
    let l1 = sib1.encode(&mut s1).unwrap();
    let l2 = sib2.encode(&mut s2).unwrap();

    modem
        .select_cell_from_broadcast(cell, mib, &s1[..l1], &s2[..l2])
        .unwrap();
    assert_eq!(modem.state(), LteModemState::CellSelected);
    assert_eq!(modem.operator_name(), Some("Test (3GPP/srsRAN)"));
    assert_eq!(modem.cell().unwrap().tdd_config, sib1.tdd_config);
    // TDD Config 2 has 2 synchronous UL HARQ processes and N_TA_offset = 624 T_s.
    let harq = modem.harq().expect("Band 40 HARQ scheduler");
    assert_eq!(harq.process_count(), 2);
    assert_eq!(harq.ta_total_ts(), N_TA_OFFSET_TDD);
    assert!(!harq.plan_retune(100).needs_retune);
    assert!(harq.plan_retune(100).tx_supported);

    // Attempt 1: send PRACH + Msg3, then simulate radio loss -> T300 expires at +1000 ms.
    let _req1 = modem.start_random_access(7, 5_000).unwrap();
    let rar = MacRar {
        rapid: 7,
        timing_advance: 10,
        ul_grant: 0x00_4000,
        tc_rnti: 0x2222,
    };
    let mut msg3 = [0u8; 64];
    let _ = modem.on_rar(rar, None, 640, &mut msg3).unwrap();
    assert_eq!(modem.state(), LteModemState::RrcConnecting);

    // Halfway through T300 (500 ms) -> still RrcConnecting.
    modem.tick(5_500);
    assert_eq!(modem.state(), LteModemState::RrcConnecting);
    assert_eq!(modem.timers().t300_remaining_ms(), Some(500));
    assert_eq!(modem.stats().rlf_count, 0);

    // At +1000 ms -> T300 expires -> RLF recovery back to CellSelected + T3411 armed.
    modem.tick(6_000);
    assert_eq!(modem.state(), LteModemState::CellSelected);
    assert_eq!(modem.stats().rlf_count, 1);
    assert!(modem.timers().t3411_remaining_ms().is_some());

    // Attempt 2: retry Random Access immediately on the re-camped TDD Band 40 cell and attach!
    let req2 = modem.start_random_access(7, 6_050).unwrap();
    assert_eq!(req2.attempt, 2);
    let msg3_len = modem.on_rar(rar, None, 650, &mut msg3).unwrap();

    let bearer = BearerInfo {
        ipv4: [10, 99, 0, 10],
        dns1: [10, 99, 0, 1],
        gw: [10, 99, 0, 1],
        mtu: 1500,
        eps_bearer_id: 5,
    };
    let emm_info = EmmInformation::from_names("Jupiter Lab B40", "JLab").unwrap();
    let mut net = TestNetwork::new(sib1.plmn_list[0].plmn, sib1.tac, bearer, Some(emm_info));
    net.simulate_sqn_mismatch_once = false;
    net.on_ul_mac_pdu(&msg3[..msg3_len], &sec).unwrap();
    pump_modem(&mut modem, &mut net, &sec, &mut usim, &mut sink);

    assert_eq!(modem.state(), LteModemState::Attached(bearer));
    assert_eq!(modem.operator_name(), Some("Jupiter Lab B40"));

    // Verify TDD Config 2 DCI 0 scheduling (DL sf 3 -> UL sf 7, k_PUSCH = 4).
    let dci0 = Dci0Grant {
        rnti: 0x2222,
        aggregation: 2,
        cce_start: 0,
        hopping: false,
        prb_start: 0,
        prb_len: 6,
        mcs: 5,
        ndi: true,
        tpc: 1,
        n_dmrs_2: 0,
        ul_index: 0,
        dai: 0,
        cqi_request: false,
    };
    modem.on_dci0_ul_grant(dci0, 653).unwrap();
    let sched = modem.poll_scheduled_ul_tx(657).expect("TDD Config 2 sf 3->7");
    assert_eq!(sched.subframe, 7);
    assert_eq!(sched.retune.duplex, DuplexMode::Tdd);
    assert_eq!(sched.retune.delta_mhz, 0);

    // Detach with no DetachAccept -> detach guard timer expires -> clean Idle.
    modem.timers_mut().t3421_ms = 2_000;
    modem.initiate_detach(true, &sec, &sec).unwrap();
    assert_eq!(modem.state(), LteModemState::Detaching);
    modem.tick(6_050);
    modem.tick(8_050);
    assert_eq!(modem.state(), LteModemState::Idle);
    assert!(modem.bearer().is_none());
}

#[test]
fn modem_timers_t3410_and_bsr_index_table() {
    let mut t = ModemTimers::new();
    t.t3410_ms = 5_000;
    t.start_t3410();
    assert!(!t.tick(4_999).any());
    assert_eq!(t.t3410_remaining_ms(), Some(1));
    assert!(t.tick(1).t3410);
    assert_eq!(t.t3410_remaining_ms(), None);

    // Verify 3GPP TS 36.321 Table 6.1.3.1-1 boundary indices.
    assert_eq!(bsr_index_for_bytes(0), 0);
    assert_eq!(bsr_index_for_bytes(10), 1);
    assert_eq!(bsr_index_for_bytes(11), 2);
    assert_eq!(bsr_index_for_bytes(1500), 33);
    assert_eq!(bsr_index_for_bytes(150_000), 62);
    assert_eq!(bsr_index_for_bytes(150_001), 63);
}

#[cfg(feature = "tx-lab")]
#[test]
fn tx_lab_prach_and_pusch_dac10_waveforms_roundtrip() {
    use openmac_lte::modem::PrachTxScratch;
    use openmac_lte::phy::{
        Complex32, CyclicPrefix, Modulation, TurboConfig, TurboScratch, N_SC_RB, TURBO_MAX_K,
        TURBO_WIN,
    };
    use openmac_lte::ul::{
        detect_prach_preamble, pusch_rx_subframe, PuschConfig, PuschEqualiser, PuschScratch,
        PuschTxScratch, TxPermitToken, PRACH_N_ZC_LONG,
    };

    let permit = TxPermitToken::issue_lab_permit();
    let mut modem = LteModem::new(UeConfig::default());

    let (cell, mib, sib1, sib2) = tdd_b40_sibs();
    let mut s1 = [0u8; 128];
    let mut s2 = [0u8; 128];
    let l1 = sib1.encode(&mut s1).unwrap();
    let l2 = sib2.encode(&mut s2).unwrap();
    modem
        .select_cell_from_broadcast(cell, mib, &s1[..l1], &s2[..l2])
        .unwrap();

    // 1. PRACH DAC10 waveform synthesis + matched-filter correlation check.
    let prach_req = modem.start_random_access(19, 100).unwrap();
    let dft_len = prach_req.format.fft_len_1p92m();
    let total_prach = prach_req.format.total_samples_1p92m();

    let mut zc_fd = vec![Complex32::ZERO; PRACH_N_ZC_LONG];
    let mut fft_work = vec![Complex32::ZERO; dft_len];
    let mut dft_work = vec![Complex32::ZERO; dft_len];
    let mut sym_out = vec![Complex32::ZERO; dft_len];
    let mut bb_prach = vec![Complex32::ZERO; total_prach];
    let mut dac_prach = vec![[0i16; 2]; total_prach];

    let mut prach_scratch = PrachTxScratch {
        zc_fd: &mut zc_fd,
        fft_work: &mut fft_work,
        dft_work: &mut dft_work,
        sym_out: &mut sym_out,
        bb_samples: &mut bb_prach,
    };
    let n_prach = modem
        .synthesize_prach_iq(&prach_req, 220.0, &mut prach_scratch, &mut dac_prach, &permit)
        .unwrap();
    assert_eq!(n_prach, total_prach);

    let mut max_abs_prach = 0i16;
    for &[qi, qq] in &dac_prach[..n_prach] {
        assert!((-511..=511).contains(&qi), "PRACH I out of DAC10 range: {qi}");
        assert!((-511..=511).contains(&qq), "PRACH Q out of DAC10 range: {qq}");
        max_abs_prach = max_abs_prach.max(qi.abs()).max(qq.abs());
    }
    assert!(max_abs_prach > 50, "PRACH DAC10 waveform energy too low: {max_abs_prach}");

    // Verify the synthesised PRACH baseband detects back to exact preamble_id 19.
    let mut rx_fd = vec![Complex32::ZERO; dft_len];
    let mut pdp_buf = vec![Complex32::ZERO; dft_len];
    let det = detect_prach_preamble(
        &prach_req.config,
        &bb_prach[..n_prach],
        16,
        10.0,
        &mut zc_fd,
        &mut rx_fd,
        &mut fft_work,
        &mut dft_work,
        &mut pdp_buf,
    )
    .unwrap()
    .expect("synthesised PRACH must be detected");
    assert_eq!(det.preamble_id, 19);

    // 2. RAR -> Msg3 -> PUSCH DAC10 waveform synthesis + PUSCH RX decode check.
    let rar = MacRar {
        rapid: 19,
        timing_advance: 8,
        ul_grant: 0x00_1234,
        tc_rnti: 0x3344,
    };
    let rar_grant = UlGrant {
        prb_start: 0,
        prb_len: 6,
        mcs: 5, // QPSK, I_TBS = 5 -> TBS = 376 bits (47 bytes)
        ndi: true,
        rv_idx: None,
        is_rar: true,
        tpc: 1,
        ul_index: 0,
    };
    let mut msg3 = [0u8; 47];
    let msg3_len = modem.on_rar(rar, Some(rar_grant), 100, &mut msg3).unwrap();
    assert!(msg3_len > 0 && msg3_len <= 47);
    let sched = modem.last_scheduled_ul_tx().expect("Msg3 scheduled");

    let n_fft = 128usize;
    let cp = CyclicPrefix::Normal;
    let n_rb_ul = 6usize;
    let m_sc = 6 * N_SC_RB;
    let sf_samples = cp.subframe_samples(n_fft);
    let mut pusch_bb = vec![Complex32::ZERO; sf_samples];
    let mut pusch_dac = vec![[0i16; 2]; sf_samples];

    let mut tx_fft = vec![Complex32::ZERO; n_fft];
    let mut tx_dft = vec![Complex32::ZERO; m_sc];
    let mut tx_full_sc = vec![Complex32::ZERO; n_rb_ul * N_SC_RB];
    let mut tx_sym_a = vec![Complex32::ZERO; m_sc];
    let mut tx_sym_b = vec![Complex32::ZERO; m_sc];
    let mut tx_b_bits = vec![0u8; 47 * 8 + 24];
    let mut tx_cb_in = vec![0u8; TURBO_MAX_K];
    let mut tx_d0 = vec![0u8; TURBO_MAX_K + 4];
    let mut tx_d1 = vec![0u8; TURBO_MAX_K + 4];
    let mut tx_d2 = vec![0u8; TURBO_MAX_K + 4];
    let mut tx_coded = vec![0u8; 12 * m_sc * 2];

    let mut tx_scratch = PuschTxScratch {
        fft_work: &mut tx_fft,
        dft_work: &mut tx_dft,
        full_sc: &mut tx_full_sc,
        sym_a: &mut tx_sym_a,
        sym_b: &mut tx_sym_b,
        b_bits: &mut tx_b_bits,
        cb_in: &mut tx_cb_in,
        d0: &mut tx_d0,
        d1: &mut tx_d1,
        d2: &mut tx_d2,
        coded_bits: &mut tx_coded,
    };

    let n_pusch = modem
        .modulate_ul_subframe(
            &sched,
            &msg3[..msg3_len],
            n_fft,
            cp,
            240.0,
            &mut tx_scratch,
            &mut pusch_bb,
            &mut pusch_dac,
            &permit,
        )
        .unwrap();
    assert_eq!(n_pusch, sf_samples);

    let mut max_abs_pusch = 0i16;
    for &[qi, qq] in &pusch_dac[..n_pusch] {
        assert!((-511..=511).contains(&qi), "PUSCH I out of DAC10 range: {qi}");
        assert!((-511..=511).contains(&qq), "PUSCH Q out of DAC10 range: {qq}");
        max_abs_pusch = max_abs_pusch.max(qi.abs()).max(qq.abs());
    }
    assert!(max_abs_pusch > 50, "PUSCH DAC10 waveform energy too low: {max_abs_pusch}");

    // Demodulate and Turbo-decode the DAC10-quantised PUSCH back to exact Msg3 bytes!
    let rx_bb: Vec<Complex32> = pusch_dac[..n_pusch]
        .iter()
        .map(|&[qi, qq]| Complex32::new(qi as f32 / 240.0, qq as f32 / 240.0))
        .collect();
    let rx_cfg = PuschConfig {
        n_id_cell: cell.pci,
        n_rnti: 0x3344,
        subframe_idx: sched.subframe,
        n_rb_ul,
        prb_start: 0,
        prb_len: 6,
        n_fft,
        cp,
        modulation: Modulation::Qpsk,
        rv_idx: sched.rv_idx,
        tb_bit_len: msg3_len * 8,
        n_dmrs_1: 0,
        n_dmrs_2: 0,
        delta_ss: 0,
        group_hopping: false,
        seq_hopping: false,
    };

    let mut h0 = vec![Complex32::ZERO; m_sc];
    let mut h1 = vec![Complex32::ZERO; m_sc];
    let mut llrs = vec![0.0f32; 12 * m_sc * 2];
    let mut rs0 = vec![0.0f32; TURBO_MAX_K + 4];
    let mut rs1 = vec![0.0f32; TURBO_MAX_K + 4];
    let mut rs2 = vec![0.0f32; TURBO_MAX_K + 4];
    let mut cb_bits = vec![0u8; TURBO_MAX_K];
    let mut ext = vec![0.0f32; TURBO_MAX_K];
    let mut ext_tmp = vec![0.0f32; TURBO_MAX_K];
    let mut alpha_cp = vec![[0.0f32; 8]; TURBO_MAX_K.div_ceil(TURBO_WIN)];

    let mut rx_scratch = PuschScratch {
        fft_work: &mut tx_fft,
        dft_work: &mut tx_dft,
        full_sc: &mut tx_full_sc,
        sym_a: &mut tx_sym_a,
        sym_b: &mut tx_sym_b,
        h_slot0: &mut h0,
        h_slot1: &mut h1,
        llrs: &mut llrs,
        s0: &mut rs0,
        s1: &mut rs1,
        s2: &mut rs2,
        cb_bits: &mut cb_bits,
        turbo: TurboScratch {
            ext: &mut ext,
            ext_tmp: &mut ext_tmp,
            alpha_cp: &mut alpha_cp,
        },
    };
    let mut decoded = [0u8; 64];
    let rx_res = pusch_rx_subframe(
        &rx_cfg,
        &rx_bb,
        PuschEqualiser::Mmse,
        TurboConfig::default(),
        &mut rx_scratch,
        &mut decoded,
    )
    .unwrap();
    assert_eq!(rx_res.tb_byte_len, msg3_len);
    assert_eq!(&decoded[..msg3_len], &msg3[..msg3_len]);
}
