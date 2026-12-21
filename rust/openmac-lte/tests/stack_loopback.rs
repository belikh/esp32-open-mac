//! Host loopback verification suite for `openmac-lte::stack`.
//!
//! Uses deterministic no-secret test adapters implementing `PdcpSecurity`,
//! `NasSecurity`, and `UsimAuth` so the stack can be verified independently of
//! `crate::sim` while firmware integration binds real AES-128/CMAC/Milenage/KDF.

use openmac_lte::stack::l2::{
    mac_demux_pdu, mac_mux_pdu, rlc_tm_decode, rlc_tm_encode, rlc_um_decode, rlc_um_encode,
    DrbSnLen, MacDirection, MacLongBsr, MacPhr, MacRar, MacSduSlice, MacShortBsr, MacTimingAdvance,
    PdcpDrbEntity, PdcpSrbEntity, RlcAmEntity, RlcStatusPdu, UmSnLen, FI_COMPLETE, LCID_CCCH,
    LCID_DL_TA_CMD, LCID_DRB_MIN, LCID_SRB1, LCID_UL_CRNTI, LCID_UL_LONG_BSR, LCID_UL_PHR,
    LCID_UL_SHORT_BSR, MAX_MAC_SDUS,
};
use openmac_lte::stack::loopback::{
    decode_ipv4_tcp, decode_ipv4_udp, encode_ipv4_tcp, encode_ipv4_udp, FakeEnodeB,
    FakeEnodeBConfig, TcpHeader, TCP_ACK, TCP_FIN, TCP_PSH, TCP_SYN,
};
use openmac_lte::stack::nas::{
    decode_imsi_eps_id, encode_imsi_eps_id, unwrap_nas_security, wrap_nas_security,
    ActivateDefaultEpsBearerContextAccept, ActivateDefaultEpsBearerContextRequest, AttachAccept,
    AttachComplete, AttachRequest, AuthenticationFailure, AuthenticationRequest,
    AuthenticationResponse, DetachRequest, Guti, NasMessage, NasSecurityModeCommand,
    PdnConnectivityRequest, EMM_CAUSE_SYNCH_FAILURE, SHT_INTEGRITY_AND_CIPHERED,
};
use openmac_lte::stack::traits::{
    AuthOutcome, BearerInfo, CipherAlgo, Direction, IntegrityAlgo, IpSink, MibInfo, NasSecurity,
    PdcpSecurity, PlmnId, UsimAuth,
};
use openmac_lte::stack::ue::{LteUe, UeConfig, UeState, MAX_IP_FRAME_LEN};
use openmac_lte::stack::uper::{
    BitReader, BitWriter, DlInformationTransfer, DrbToAddMod, EstablishmentCause,
    InitialUeIdentity, NasContainer, PlmnIdentityInfo, ReleaseCause,
    RrcConnectionReconfiguration, RrcConnectionReconfigurationComplete, RrcConnectionRelease,
    RrcConnectionRequest, RrcConnectionSetup, RrcConnectionSetupComplete, RrcSecurityModeCommand,
    RrcSecurityModeComplete, STmsi, SiPeriodicity, SiWindowLength, Sib1, Sib2,
    UlInformationTransfer, MAX_PLMN_LIST,
};
use openmac_lte::{LteError, LteResult};

/// Deterministic test-only stream/MAC adapter (not cryptographic; real EEA2/EIA2/KDF live in `crate::sim`).
struct TestSec;

impl TestSec {
    fn keystream_byte(key: &[u8; 16], count: u32, bearer: u8, dir: Direction, idx: usize) -> u8 {
        let mut x = (count as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15)
            ^ ((bearer as u64) << 40)
            ^ ((dir.as_u8() as u64) << 48)
            ^ (idx as u64).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        for (i, &k) in key.iter().enumerate() {
            x ^= (k as u64) << ((i % 8) * 8);
            x = x.rotate_left(7).wrapping_add(0x94D0_49BB_1331_11EB);
        }
        (x ^ (x >> 32)) as u8
    }

    fn tag4(key: &[u8; 16], count: u32, bearer: u8, dir: Direction, msg: &[u8]) -> [u8; 4] {
        let mut h = 0xCBF2_9CE4_8422_2325u64
            ^ ((count as u64) << 16)
            ^ ((bearer as u64) << 8)
            ^ (dir.as_u8() as u64);
        for &k in key {
            h ^= k as u64;
            h = h.wrapping_mul(0x1000_0000_1B3);
        }
        for &b in msg {
            h ^= b as u64;
            h = h.wrapping_mul(0x1000_0000_1B3);
        }
        let folded = (h ^ (h >> 32)) as u32;
        folded.to_be_bytes()
    }

    fn mix32(domain: u8, parts: &[&[u8]], out: &mut [u8; 32]) {
        let mut h = 0xA076_1D64_78BD_642Fu64 ^ (domain as u64);
        for part in parts {
            h = h.wrapping_mul(0x1000_0000_1B3) ^ (part.len() as u64);
            for &b in *part {
                h ^= b as u64;
                h = h.wrapping_mul(0x1000_0000_1B3);
            }
        }
        for (i, slot) in out.iter_mut().enumerate() {
            h = h.wrapping_add(0x9E37_79B9_7F4A_7C15).rotate_left(13) ^ (i as u64);
            *slot = (h ^ (h >> 29)) as u8;
        }
    }
}

impl PdcpSecurity for TestSec {
    fn crypt_eea2(
        &self,
        count: u32,
        bearer: u8,
        direction: Direction,
        key: &[u8; 16],
        data: &mut [u8],
    ) -> LteResult<()> {
        for (i, b) in data.iter_mut().enumerate() {
            *b ^= Self::keystream_byte(key, count, bearer, direction, i);
        }
        Ok(())
    }

    fn mac_eia2(
        &self,
        count: u32,
        bearer: u8,
        direction: Direction,
        key: &[u8; 16],
        message: &[u8],
    ) -> LteResult<[u8; 4]> {
        Ok(Self::tag4(key, count, bearer, direction, message))
    }
}

impl NasSecurity for TestSec {
    fn crypt_nas(
        &self,
        algo: CipherAlgo,
        count: u32,
        bearer: u8,
        direction: Direction,
        key: &[u8; 16],
        data: &mut [u8],
    ) -> LteResult<()> {
        if algo == CipherAlgo::Eea0 {
            return Ok(());
        }
        self.crypt_eea2(count, bearer, direction, key, data)
    }

    fn mac_nas(
        &self,
        algo: IntegrityAlgo,
        count: u32,
        bearer: u8,
        direction: Direction,
        key: &[u8; 16],
        message: &[u8],
    ) -> LteResult<[u8; 4]> {
        if algo == IntegrityAlgo::Eia0 {
            return Ok([0; 4]);
        }
        self.mac_eia2(count, bearer, direction, key, message)
    }

    fn derive_asme(
        &self,
        ck: &[u8; 16],
        ik: &[u8; 16],
        plmn: PlmnId,
        sqn_xor_ak: &[u8; 6],
        out_k_asme: &mut [u8; 32],
    ) -> LteResult<()> {
        let tbcd = plmn.encode_tbcd()?;
        Self::mix32(0x10, &[ck, ik, &tbcd, sqn_xor_ak], out_k_asme);
        Ok(())
    }

    fn derive_nas_keys(
        &self,
        k_asme: &[u8; 32],
        cipher: CipherAlgo,
        integrity: IntegrityAlgo,
        out_k_enc: &mut [u8; 16],
        out_k_int: &mut [u8; 16],
    ) -> LteResult<()> {
        let mut tmp = [0u8; 32];
        Self::mix32(0x15, &[k_asme, &[1, cipher as u8]], &mut tmp);
        out_k_enc.copy_from_slice(&tmp[..16]);
        Self::mix32(0x15, &[k_asme, &[2, integrity as u8]], &mut tmp);
        out_k_int.copy_from_slice(&tmp[..16]);
        Ok(())
    }

    fn derive_enb_key(
        &self,
        k_asme: &[u8; 32],
        ul_nas_count: u32,
        out_k_enb: &mut [u8; 32],
    ) -> LteResult<()> {
        Self::mix32(0x11, &[k_asme, &ul_nas_count.to_be_bytes()], out_k_enb);
        Ok(())
    }

    fn derive_as_keys(
        &self,
        k_enb: &[u8; 32],
        cipher: CipherAlgo,
        integrity: IntegrityAlgo,
        out_k_rrc_enc: &mut [u8; 16],
        out_k_rrc_int: &mut [u8; 16],
        out_k_up_enc: &mut [u8; 16],
    ) -> LteResult<()> {
        let mut tmp = [0u8; 32];
        Self::mix32(0x15, &[k_enb, &[3, cipher as u8]], &mut tmp);
        out_k_rrc_enc.copy_from_slice(&tmp[..16]);
        Self::mix32(0x15, &[k_enb, &[4, integrity as u8]], &mut tmp);
        out_k_rrc_int.copy_from_slice(&tmp[..16]);
        Self::mix32(0x15, &[k_enb, &[5, cipher as u8]], &mut tmp);
        out_k_up_enc.copy_from_slice(&tmp[..16]);
        Ok(())
    }
}

/// Test-only USIM adapter matching `FakeEnodeBConfig::lab_default()`.
struct TestUsim {
    imsi: &'static [u8],
    cfg: FakeEnodeBConfig,
}

impl UsimAuth for TestUsim {
    fn imsi(&self) -> &[u8] {
        self.imsi
    }

    fn authenticate(&mut self, rand: &[u8; 16], autn: &[u8; 16]) -> LteResult<AuthOutcome> {
        if rand != &self.cfg.rand_challenge {
            return Err(LteError::AuthFailed);
        }
        if autn == &self.cfg.autn_stale {
            return Ok(AuthOutcome::SyncFailure {
                auts: self.cfg.expected_auts,
            });
        }
        if autn == &self.cfg.autn_fresh {
            return Ok(AuthOutcome::Success {
                res: self.cfg.expected_res,
                res_len: self.cfg.expected_res_len,
                ck: self.cfg.ck,
                ik: self.cfg.ik,
                sqn_xor_ak: self.cfg.sqn_xor_ak,
            });
        }
        Err(LteError::AuthFailed)
    }
}

struct TestIpSink {
    dl_packets: Vec<Vec<u8>>,
    ul_packets: Vec<Vec<u8>>,
}

impl TestIpSink {
    fn new() -> Self {
        Self {
            dl_packets: Vec::new(),
            ul_packets: Vec::new(),
        }
    }
}

impl IpSink for TestIpSink {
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

fn pump_until_quiet(
    ue: &mut LteUe,
    enb: &mut FakeEnodeB,
    sec: &TestSec,
    usim: &mut TestUsim,
    sink: &mut TestIpSink,
) {
    let mut frame = [0u8; 400];
    for _ in 0..200 {
        let mut moved = false;
        while let Some(len) = ue
            .poll_ul_mac_pdu(sec, sink, &mut frame, 140)
            .expect("UL poll failed")
        {
            enb.on_ul_mac_pdu(&frame[..len], sec, sec)
                .expect("eNodeB UL rx failed");
            moved = true;
        }
        while let Some(len) = enb.poll_dl_mac_pdu(&mut frame).expect("DL poll failed") {
            ue.on_dl_mac_pdu(&frame[..len], sec, sec, usim, sink)
                .expect("UE DL rx failed");
            moved = true;
        }
        if !moved {
            break;
        }
    }
}

#[test]
fn uper_sib1_sib2_and_rrc_roundtrips() {
    // BitWriter/BitReader unaligned check + length determinant > 127.
    let mut raw = [0u8; 64];
    let mut w = BitWriter::new(&mut raw);
    w.write_bool(true).unwrap();
    w.write_constrained_uint(5, 1, 6).unwrap();
    w.write_bits(0xAB_CD, 16).unwrap();
    w.write_length_determinant(300).unwrap();
    let n = w.finish().unwrap();
    let mut r = BitReader::new(&raw[..n]);
    assert!(r.read_bool().unwrap());
    assert_eq!(r.read_constrained_uint(1, 6).unwrap(), 5);
    assert_eq!(r.read_bits(16).unwrap(), 0xAB_CD);
    assert_eq!(r.read_length_determinant().unwrap(), 300);

    // SIB1 with both 2-digit and 3-digit MNC.
    let mut plmn_list = [PlmnIdentityInfo::default(); MAX_PLMN_LIST];
    plmn_list[0] = PlmnIdentityInfo {
        plmn: PlmnId::new([5, 0, 5], [0, 1, 0], 2),
        cell_reserved_for_operator_use: false,
    };
    plmn_list[1] = PlmnIdentityInfo {
        plmn: PlmnId::new([3, 1, 0], [4, 1, 0], 3),
        cell_reserved_for_operator_use: true,
    };
    let sib1 = Sib1 {
        plmn_list,
        plmn_count: 2,
        tac: 0x1A2B,
        cell_id: 0x0ABC_DEF,
        cell_barred: false,
        intra_freq_reselection_allowed: true,
        freq_band_indicator: 3,
        si_window_length_ms: SiWindowLength::Ms40,
        si_periodicity_rf: SiPeriodicity::Rf64,
        q_rx_lev_min: -64,
        tdd_config: None,
        system_info_value_tag: 7,
    };
    let mut buf = [0u8; 320];
    let len = sib1.encode(&mut buf).unwrap();
    assert_eq!(Sib1::decode(&buf[..len]).unwrap(), sib1);

    // SIB2 roundtrip with and without optional ul_earfcn.
    let sib2 = Sib2 {
        ul_earfcn: Some(19_575),
        ul_bw_prb: 50,
        prach_config_index: 12,
        root_seq_index: 837,
        high_speed_flag: false,
        zero_correlation_zone: 11,
        prach_freq_offset: 6,
        t300_ms: 1000,
        t301_ms: 400,
        t310_ms: 2000,
        t311_ms: 30000,
        n310: 20,
        n311: 1,
    };
    let len = sib2.encode(&mut buf).unwrap();
    assert_eq!(Sib2::decode(&buf[..len]).unwrap(), sib2);
    let mut sib2_no_earfcn = sib2;
    sib2_no_earfcn.ul_earfcn = None;
    let len = sib2_no_earfcn.encode(&mut buf).unwrap();
    assert_eq!(Sib2::decode(&buf[..len]).unwrap(), sib2_no_earfcn);

    // RrcConnectionRequest exact 48-bit (6-byte) wire format.
    let req_rand = RrcConnectionRequest {
        ue_identity: InitialUeIdentity::RandomValue([0xDE, 0xAD, 0xBE, 0xEF, 0x42]),
        establishment_cause: EstablishmentCause::MoSignalling,
    };
    let len = req_rand.encode(&mut buf).unwrap();
    assert_eq!(len, 6);
    assert_eq!(RrcConnectionRequest::decode(&buf[..len]).unwrap(), req_rand);

    let req_stmsi = RrcConnectionRequest {
        ue_identity: InitialUeIdentity::STmsi(STmsi {
            mmec: 0x17,
            m_tmsi: 0x0102_0304,
        }),
        establishment_cause: EstablishmentCause::MoData,
    };
    let len = req_stmsi.encode(&mut buf).unwrap();
    assert_eq!(len, 6);
    assert_eq!(RrcConnectionRequest::decode(&buf[..len]).unwrap(), req_stmsi);

    // Remaining RRC messages roundtrip.
    let setup = RrcConnectionSetup {
        rrc_transaction_id: 2,
        srb1_t_poll_retransmit_ms: 45,
        srb1_t_reordering_ms: 35,
        srb1_max_retx_threshold: 8,
        sr_config_index: Some(15),
    };
    let len = setup.encode(&mut buf).unwrap();
    assert_eq!(RrcConnectionSetup::decode(&buf[..len]).unwrap(), setup);

    let setup_done = RrcConnectionSetupComplete {
        rrc_transaction_id: 2,
        selected_plmn_identity: 1,
        dedicated_info_nas: NasContainer::from_slice(&[0x07, 0x41, 0xAA, 0x55]).unwrap(),
    };
    let len = setup_done.encode(&mut buf).unwrap();
    assert_eq!(
        RrcConnectionSetupComplete::decode(&buf[..len]).unwrap(),
        setup_done
    );

    let smc = RrcSecurityModeCommand {
        rrc_transaction_id: 1,
        cipher_algo: CipherAlgo::Eea2,
        integrity_algo: IntegrityAlgo::Eia2,
    };
    let len = smc.encode(&mut buf).unwrap();
    assert_eq!(RrcSecurityModeCommand::decode(&buf[..len]).unwrap(), smc);

    let smc_done = RrcSecurityModeComplete {
        rrc_transaction_id: 1,
    };
    let len = smc_done.encode(&mut buf).unwrap();
    assert_eq!(
        RrcSecurityModeComplete::decode(&buf[..len]).unwrap(),
        smc_done
    );

    let reconf = RrcConnectionReconfiguration {
        rrc_transaction_id: 3,
        drb_to_add: Some(DrbToAddMod {
            eps_bearer_id: 5,
            drb_id: 1,
            pdcp_sn_12bit: true,
            rlc_am: true,
            logical_channel_id: 3,
        }),
        dedicated_info_nas: NasContainer::from_slice(&[0x27, 0x01, 0x02]).unwrap(),
    };
    let len = reconf.encode(&mut buf).unwrap();
    assert_eq!(
        RrcConnectionReconfiguration::decode(&buf[..len]).unwrap(),
        reconf
    );

    let reconf_done = RrcConnectionReconfigurationComplete {
        rrc_transaction_id: 3,
    };
    let len = reconf_done.encode(&mut buf).unwrap();
    assert_eq!(
        RrcConnectionReconfigurationComplete::decode(&buf[..len]).unwrap(),
        reconf_done
    );

    let rel = RrcConnectionRelease {
        rrc_transaction_id: 0,
        release_cause: ReleaseCause::CsFallbackHighPriority,
    };
    let len = rel.encode(&mut buf).unwrap();
    assert_eq!(RrcConnectionRelease::decode(&buf[..len]).unwrap(), rel);

    let dit = DlInformationTransfer {
        rrc_transaction_id: 1,
        dedicated_info_nas: NasContainer::from_slice(&[1, 2, 3, 4, 5]).unwrap(),
    };
    let len = dit.encode(&mut buf).unwrap();
    assert_eq!(DlInformationTransfer::decode(&buf[..len]).unwrap(), dit);

    let uit = UlInformationTransfer {
        dedicated_info_nas: NasContainer::from_slice(&[9, 8, 7]).unwrap(),
    };
    let len = uit.encode(&mut buf).unwrap();
    assert_eq!(UlInformationTransfer::decode(&buf[..len]).unwrap(), uit);
}

#[test]
fn mac_mux_demux_and_rar() {
    let ta = [MacTimingAdvance { tag_id: 1, ta: 42 }.to_byte()];
    let long_sdu = [0x5Au8; 160];
    let short_sdu = [0x33u8; 12];
    let mut pdu = [0u8; 256];
    let len = mac_mux_pdu(
        MacDirection::DlSch,
        &[
            MacSduSlice {
                lcid: LCID_DL_TA_CMD,
                payload: &ta,
            },
            MacSduSlice {
                lcid: LCID_SRB1,
                payload: &long_sdu,
            },
            MacSduSlice {
                lcid: LCID_DRB_MIN,
                payload: &short_sdu,
            },
        ],
        7,
        &mut pdu,
    )
    .unwrap();
    let empty = MacSduSlice {
        lcid: 0,
        payload: &[],
    };
    let mut items = [empty; MAX_MAC_SDUS];
    let count = mac_demux_pdu(MacDirection::DlSch, &pdu[..len], &mut items).unwrap();
    assert_eq!(count, 3);
    assert_eq!(items[0].lcid, LCID_DL_TA_CMD);
    assert_eq!(MacTimingAdvance::from_byte(items[0].payload[0]).ta, 42);
    assert_eq!(MacTimingAdvance::from_byte(items[0].payload[0]).tag_id, 1);
    assert_eq!(items[1].lcid, LCID_SRB1);
    assert_eq!(items[1].payload, &long_sdu[..]);
    assert_eq!(items[2].lcid, LCID_DRB_MIN);
    assert_eq!(items[2].payload, &short_sdu[..]);

    // UL-SCH fixed CEs: PHR, C-RNTI, Short BSR, Long BSR + CCCH + 1-byte padding.
    let phr = [MacPhr { ph: 37 }.to_byte()];
    let crnti = 0x1A2Bu16.to_be_bytes();
    let sbsr = [MacShortBsr {
        lcg_id: 2,
        buffer_size: 19,
    }
    .to_byte()];
    let lbsr = MacLongBsr {
        bs: [5, 17, 33, 63],
    }
    .to_bytes();
    let ccch = [0x48, 0x01, 0x02, 0x03, 0x04, 0x05];
    let mut ul_pdu = [0u8; 256];
    let len = mac_mux_pdu(
        MacDirection::UlSch,
        &[
            MacSduSlice {
                lcid: LCID_UL_PHR,
                payload: &phr,
            },
            MacSduSlice {
                lcid: LCID_UL_CRNTI,
                payload: &crnti,
            },
            MacSduSlice {
                lcid: LCID_UL_SHORT_BSR,
                payload: &sbsr,
            },
            MacSduSlice {
                lcid: LCID_UL_LONG_BSR,
                payload: &lbsr,
            },
            MacSduSlice {
                lcid: LCID_CCCH,
                payload: &ccch,
            },
        ],
        1,
        &mut ul_pdu,
    )
    .unwrap();
    let count = mac_demux_pdu(MacDirection::UlSch, &ul_pdu[..len], &mut items).unwrap();
    assert_eq!(count, 5);
    assert_eq!(MacPhr::from_byte(items[0].payload[0]).ph, 37);
    assert_eq!(items[1].payload, &crnti);
    assert_eq!(MacShortBsr::from_byte(items[2].payload[0]).lcg_id, 2);
    assert_eq!(MacShortBsr::from_byte(items[2].payload[0]).buffer_size, 19);
    assert_eq!(
        MacLongBsr::from_bytes([
            items[3].payload[0],
            items[3].payload[1],
            items[3].payload[2]
        ])
        .bs,
        [5, 17, 33, 63]
    );
    assert_eq!(items[4].payload, &ccch);

    // Single RAR roundtrip + multi-RAR with Backoff Indicator.
    let rar = MacRar {
        rapid: 19,
        timing_advance: 0x051A,
        ul_grant: 0x0A_BCDE,
        tc_rnti: 0x4567,
    };
    let mut rar_buf = [0u8; 32];
    let rlen = rar.encode_single(&mut rar_buf).unwrap();
    assert_eq!(rlen, 7);
    assert_eq!(MacRar::decode_matching(&rar_buf[..rlen], Some(19)).unwrap(), rar);
    assert_eq!(
        MacRar::decode_matching(&rar_buf[..rlen], Some(20)),
        Err(LteError::NotFound)
    );
    // Multi-RAR: Backoff Indicator (E=1, T=0) + RAPID 3 (E=1, T=1) + RAPID 19 (E=0, T=1).
    let mut multi = [0u8; 15];
    multi[0] = 0x80 | 0x05; // BI=5
    multi[1] = 0x80 | 0x40 | 3; // RAPID 3
    multi[2] = 0x40 | 19; // RAPID 19
    multi[3..9].copy_from_slice(&[0x11; 6]);
    multi[9..15].copy_from_slice(&rar_buf[1..7]);
    assert_eq!(MacRar::decode_matching(&multi, Some(19)).unwrap(), rar);
}

#[test]
fn rlc_tm_um_and_am_loss_retransmit() {
    let mut buf = [0u8; 128];
    let n = rlc_tm_encode(b"bcch-bytes", &mut buf).unwrap();
    assert_eq!(rlc_tm_decode(&buf[..n]), b"bcch-bytes");

    let n = rlc_um_encode(UmSnLen::Bits5, FI_COMPLETE, 27, b"um5", &mut buf).unwrap();
    let v5 = rlc_um_decode(UmSnLen::Bits5, &buf[..n]).unwrap();
    assert_eq!((v5.fi, v5.sn, v5.payload), (FI_COMPLETE, 27, b"um5".as_slice()));

    let n = rlc_um_encode(UmSnLen::Bits10, FI_COMPLETE, 777, b"um10", &mut buf).unwrap();
    let v10 = rlc_um_decode(UmSnLen::Bits10, &buf[..n]).unwrap();
    assert_eq!((v10.fi, v10.sn, v10.payload), (FI_COMPLETE, 777, b"um10".as_slice()));

    // RLC AM fragmentation, drop segments 1 and 3, STATUS NACK, retransmit, and reassembly.
    let mut tx = RlcAmEntity::new();
    let mut rx = RlcAmEntity::new();
    let sdu: Vec<u8> = (0..500u32).map(|i| ((i * 37) ^ 0xA5) as u8).collect();
    let segs = tx.enqueue_sdu(&sdu, 102).unwrap(); // 100 B payload per segment => 5 segments
    assert_eq!(segs, 5);

    let mut seg_buf = [0u8; 128];
    let mut out_sdu = [0u8; 600];
    let mut delivered = None;
    for i in 0..segs {
        let (_sn, slen) = tx.poll_tx(&mut seg_buf).unwrap().unwrap();
        if i == 1 || i == 3 {
            continue; // simulate RF erasure of segments 1 and 3
        }
        assert!(rx.receive_amd(&seg_buf[..slen], &mut out_sdu).unwrap().is_none());
    }
    assert!(rx.needs_status());
    let status_len = rx.build_status_pdu(&mut seg_buf).unwrap().unwrap();
    let status = RlcStatusPdu::decode(&seg_buf[..status_len]).unwrap();
    assert_eq!(status.ack_sn, 5);
    assert_eq!(&status.nack_sns[..status.nack_count], &[1, 3]);

    assert_eq!(tx.process_status_pdu(&seg_buf[..status_len]).unwrap(), 2);
    while let Some((_sn, slen)) = tx.poll_tx(&mut seg_buf).unwrap() {
        if let Some(dlen) = rx.receive_amd(&seg_buf[..slen], &mut out_sdu).unwrap() {
            delivered = Some(out_sdu[..dlen].to_vec());
        }
    }
    assert_eq!(delivered.as_deref(), Some(sdu.as_slice()));
    // Final ACK clears sender TX window cleanly.
    let final_status_len = rx.build_status_pdu(&mut seg_buf).unwrap().unwrap();
    assert_eq!(tx.process_status_pdu(&seg_buf[..final_status_len]).unwrap(), 0);
    assert_eq!(tx.vt_a(), tx.vt_s());

    // Verify 10-bit SN wraparound across 1022..1023 -> 0..5.
    for i in 0..1030u16 {
        let payload = i.to_be_bytes();
        assert_eq!(tx.enqueue_sdu(&payload, 100).unwrap(), 1);
        let (_sn, slen) = tx.poll_tx(&mut seg_buf).unwrap().unwrap();
        let dlen = rx.receive_amd(&seg_buf[..slen], &mut out_sdu).unwrap().unwrap();
        assert_eq!(&out_sdu[..dlen], &payload);
        if i % 8 == 7 || i == 1029 {
            let st_len = rx.build_status_pdu(&mut seg_buf).unwrap().unwrap();
            assert_eq!(tx.process_status_pdu(&seg_buf[..st_len]).unwrap(), 0);
        }
    }
    assert_eq!(tx.vt_s(), 1035 % 1024);
    assert_eq!(rx.vr_r(), 1035 % 1024);
}

#[test]
fn pdcp_srb_drb_hfn_rollover_and_integrity_reject() {
    let sec = TestSec;
    let k_enc = [0x12u8; 16];
    let k_int = [0x34u8; 16];
    let mut srb_tx = PdcpSrbEntity::new(1);
    let mut srb_rx = PdcpSrbEntity::new(1);
    srb_tx.enable_integrity();
    srb_tx.enable_cipher();
    srb_rx.enable_integrity();
    srb_rx.enable_cipher();

    // Transmit 40 PDUs so 5-bit SN rolls over from 31 -> 0 and HFN bumps 0 -> 1.
    let mut pdu = [0u8; 64];
    let mut plain = [0u8; 64];
    for seq in 0..40u8 {
        let msg = [0xAA, seq, seq.wrapping_mul(3)];
        let plen = srb_tx
            .tx_protect(&msg, Direction::Uplink, &k_enc, &k_int, &sec, &mut pdu)
            .unwrap();
        let rlen = srb_rx
            .rx_unprotect(&pdu[..plen], Direction::Uplink, &k_enc, &k_int, &sec, &mut plain)
            .unwrap();
        assert_eq!(&plain[..rlen], &msg);
    }
    assert_eq!(srb_tx.tx_count(), 40);
    assert_eq!(srb_rx.rx_count(), 40);

    // Tampered ciphertext and tampered MAC-I must fail with AuthFailed without advancing COUNT.
    let plen = srb_tx
        .tx_protect(b"integrity-check", Direction::Uplink, &k_enc, &k_int, &sec, &mut pdu)
        .unwrap();
    let count_before = srb_rx.rx_count();
    let mut bad = pdu;
    bad[2] ^= 0x01;
    assert_eq!(
        srb_rx.rx_unprotect(&bad[..plen], Direction::Uplink, &k_enc, &k_int, &sec, &mut plain),
        Err(LteError::AuthFailed)
    );
    assert_eq!(srb_rx.rx_count(), count_before);
    let mut bad_mac = pdu;
    bad_mac[plen - 1] ^= 0x80;
    assert_eq!(
        srb_rx.rx_unprotect(
            &bad_mac[..plen],
            Direction::Uplink,
            &k_enc,
            &k_int,
            &sec,
            &mut plain
        ),
        Err(LteError::AuthFailed)
    );
    assert_eq!(srb_rx.rx_count(), count_before);

    // DRB 7-bit SN rollover across 127 -> 0.
    let mut drb7_tx = PdcpDrbEntity::new(1, DrbSnLen::Bits7);
    let mut drb7_rx = PdcpDrbEntity::new(1, DrbSnLen::Bits7);
    drb7_tx.enable_cipher();
    drb7_rx.enable_cipher();
    for seq in 0..135u16 {
        let payload = seq.to_be_bytes();
        let plen = drb7_tx
            .tx_protect(&payload, Direction::Downlink, &k_enc, &sec, &mut pdu)
            .unwrap();
        let rlen = drb7_rx
            .rx_unprotect(&pdu[..plen], Direction::Downlink, &k_enc, &sec, &mut plain)
            .unwrap();
        assert_eq!(&plain[..rlen], &payload);
    }
    assert_eq!(drb7_tx.tx_count(), 135);
    assert_eq!(drb7_rx.rx_count(), 135);

    // DRB 12-bit SN rollover across 4095 -> 0.
    let mut drb12_tx = PdcpDrbEntity::new(1, DrbSnLen::Bits12);
    let mut drb12_rx = PdcpDrbEntity::new(1, DrbSnLen::Bits12);
    drb12_tx.enable_cipher();
    drb12_rx.enable_cipher();
    for seq in 0..4100u16 {
        let payload = seq.to_be_bytes();
        let plen = drb12_tx
            .tx_protect(&payload, Direction::Uplink, &k_enc, &sec, &mut pdu)
            .unwrap();
        let rlen = drb12_rx
            .rx_unprotect(&pdu[..plen], Direction::Uplink, &k_enc, &sec, &mut plain)
            .unwrap();
        assert_eq!(&plain[..rlen], &payload);
    }
    assert_eq!(drb12_tx.tx_count(), 4100);
    assert_eq!(drb12_rx.rx_count(), 4100);
}

#[test]
fn nas_codecs_and_security_wrapper() {
    // Odd (15-digit) and even (14-digit) IMSI EPS identity roundtrips.
    let mut id_buf = [0u8; 9];
    let mut out_imsi = [0u8; 15];
    for imsi in [b"001010123456789".as_slice(), b"50501123456789".as_slice()] {
        let n = encode_imsi_eps_id(imsi, &mut id_buf).unwrap();
        assert_eq!(n, 8);
        let m = decode_imsi_eps_id(&id_buf[..n], &mut out_imsi).unwrap();
        assert_eq!(&out_imsi[..m], imsi);
    }

    let plmn = PlmnId::new([0, 0, 1], [0, 1, 0], 2);
    let guti = Guti {
        plmn,
        mme_group_id: 0x0002,
        mme_code: 0x05,
        m_tmsi: 0xDEAD_BEEF,
    };
    let mut buf = [0u8; 192];
    let mut imsi = [0u8; 15];
    imsi.copy_from_slice(b"001010123456789");
    let messages = [
        NasMessage::AttachRequest(AttachRequest {
            ksi: 7,
            attach_type: 1,
            imsi,
            imsi_len: 15,
            ue_net_cap: [0xE0, 0xE0, 0, 0],
            ue_net_cap_len: 2,
            esm_pdn_req: PdnConnectivityRequest::with_apn(b"internet").unwrap(),
        }),
        NasMessage::AuthenticationRequest(AuthenticationRequest {
            ksi: 0,
            rand: [0x11; 16],
            autn: [0x22; 16],
        }),
        NasMessage::AuthenticationResponse(AuthenticationResponse {
            res: [0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0, 0, 0, 0, 0, 0, 0, 0],
            res_len: 8,
        }),
        NasMessage::AuthenticationFailure(AuthenticationFailure {
            emm_cause: EMM_CAUSE_SYNCH_FAILURE,
            auts: Some([0x44; 14]),
        }),
        NasMessage::SecurityModeCommand(NasSecurityModeCommand {
            cipher_algo: CipherAlgo::Eea2,
            integrity_algo: IntegrityAlgo::Eia2,
            ksi: 0,
            replayed_ue_net_cap: [0xE0, 0xE0, 0, 0],
            replayed_ue_net_cap_len: 2,
        }),
        NasMessage::SecurityModeComplete,
        NasMessage::AttachAccept(AttachAccept {
            guti: Some(guti),
            tai_plmn: plmn,
            tai_tac: 1,
            t3412: 0x20,
            esm_activate_bearer: ActivateDefaultEpsBearerContextRequest {
                eps_bearer_id: 5,
                pti: 1,
                apn: [0u8; 64],
                apn_len: 0,
                bearer: BearerInfo {
                    ipv4: [10, 45, 0, 2],
                    dns1: [8, 8, 8, 8],
                    gw: [10, 45, 0, 1],
                    mtu: 1460,
                    eps_bearer_id: 5,
                },
            },
        }),
        NasMessage::AttachComplete(AttachComplete {
            esm_accept: ActivateDefaultEpsBearerContextAccept {
                eps_bearer_id: 5,
                pti: 1,
            },
        }),
        NasMessage::DetachRequest(DetachRequest {
            switch_off: true,
            detach_type: 1,
            guti: Some(guti),
        }),
    ];
    for msg in messages {
        let len = msg.encode(&mut buf).unwrap();
        assert_eq!(NasMessage::decode(&buf[..len]).unwrap(), msg);
    }

    // Security-protected NAS wrap/unwrap across SQN 254 -> 257 and tampered MAC reject.
    let sec = TestSec;
    let k_enc = [0xAA; 16];
    let k_int = [0xBB; 16];
    let mut prot = [0u8; 64];
    let mut plain = [0u8; 64];
    let mut rx_count = 254u32;
    for tx_count in 254..258u32 {
        let plen = wrap_nas_security(
            SHT_INTEGRITY_AND_CIPHERED,
            CipherAlgo::Eea2,
            IntegrityAlgo::Eia2,
            tx_count,
            Direction::Downlink,
            &k_enc,
            &k_int,
            b"\x07\x5Etest",
            &sec,
            &mut prot,
        )
        .unwrap();
        let (sht, next, mlen) = unwrap_nas_security(
            CipherAlgo::Eea2,
            IntegrityAlgo::Eia2,
            rx_count,
            Direction::Downlink,
            &k_enc,
            &k_int,
            &prot[..plen],
            &sec,
            &mut plain,
        )
        .unwrap();
        assert_eq!(sht, SHT_INTEGRITY_AND_CIPHERED);
        assert_eq!(&plain[..mlen], b"\x07\x5Etest");
        rx_count = next;
    }
    assert_eq!(rx_count, 258);
    prot[2] ^= 0xFF;
    assert_eq!(
        unwrap_nas_security(
            CipherAlgo::Eea2,
            IntegrityAlgo::Eia2,
            rx_count,
            Direction::Downlink,
            &k_enc,
            &k_int,
            &prot[..12],
            &sec,
            &mut plain,
        ),
        Err(LteError::AuthFailed)
    );
}

#[test]
fn ue_fsm_rejects_out_of_order_transitions() {
    let sec = TestSec;
    let mut ue = LteUe::new(UeConfig::default());
    let mut buf = [0u8; 64];
    assert_eq!(ue.build_rrc_connection_request(&mut buf), Err(LteError::InvalidState));
    assert_eq!(ue.on_rar(&[0; 7], None), Err(LteError::InvalidState));
    assert_eq!(ue.send_ul_ipv4(&[0x45; 20], &sec, 140), Err(LteError::InvalidState));

    // Barred cell must be rejected.
    let mut cfg = FakeEnodeBConfig::lab_default();
    cfg.sib1.cell_barred = true;
    let mut s1 = [0u8; 64];
    let mut s2 = [0u8; 64];
    let l1 = cfg.sib1.encode(&mut s1).unwrap();
    let l2 = cfg.sib2.encode(&mut s2).unwrap();
    assert_eq!(
        ue.select_cell(cfg.mib, &s1[..l1], &s2[..l2]),
        Err(LteError::InvalidState)
    );
    assert_eq!(ue.state(), UeState::Idle);
}

#[test]
fn e2e_attach_with_sqn_resync_and_udp_tcp_roundtrip() {
    let mut cfg = FakeEnodeBConfig::lab_default();
    cfg.simulate_sqn_mismatch_once = true;
    let mut enb = FakeEnodeB::new(cfg);
    let sec = TestSec;
    let mut usim = TestUsim {
        imsi: b"001010123456789",
        cfg,
    };
    let mut ue = LteUe::new(UeConfig::default().with_apn(b"internet").unwrap());
    let mut sink = TestIpSink::new();

    // 1. Cell selection from real UPER SIB1/SIB2.
    let mut s1 = [0u8; 64];
    let mut s2 = [0u8; 64];
    let (mib, l1, l2) = enb.broadcast_sibs(&mut s1, &mut s2).unwrap();
    ue.select_cell(mib, &s1[..l1], &s2[..l2]).unwrap();
    assert_eq!(ue.state(), UeState::CellSelected);

    // 2. RRC Connection Request (CCCH) + RAR -> TC-RNTI.
    let mut mac_buf = [0u8; 128];
    let mlen = ue.build_rrc_connection_request(&mut mac_buf).unwrap();
    assert_eq!(ue.state(), UeState::RrcConnecting);
    enb.on_ul_mac_pdu(&mac_buf[..mlen], &sec, &sec).unwrap();
    let rar = enb.take_pending_rar().expect("expected RAR");
    assert_eq!(ue.on_rar(&rar, Some(7)).unwrap(), cfg.assigned_c_rnti);

    // 3. Complete full Attach (including SQN mismatch -> AUTS resync -> retry -> NAS SMC -> RRC SMC -> DRB1).
    pump_until_quiet(&mut ue, &mut enb, &sec, &mut usim, &mut sink);
    assert_eq!(ue.auth_sync_failures(), 1);
    assert!(enb.resync_received);
    assert!(enb.is_attached());
    let bearer = ue.bearer().expect("UE must be attached with BearerInfo");
    assert_eq!(bearer, cfg.bearer);
    assert_eq!(ue.state(), UeState::Attached(cfg.bearer));

    // 4. Real IPv4 + UDP echo (400-byte payload forces multi-segment RLC AM over encrypted DRB1).
    let ue_ip = bearer.ipv4;
    let peer_ip = [10, 45, 0, 1];
    let udp_payload: Vec<u8> = (0..400u16).map(|i| (i & 0xFF) as u8).collect();
    let mut pkt = [0u8; MAX_IP_FRAME_LEN];
    let udp_len = encode_ipv4_udp(ue_ip, peer_ip, 50000, 5353, &udp_payload, &mut pkt).unwrap();
    sink.ul_packets.push(pkt[..udp_len].to_vec());
    pump_until_quiet(&mut ue, &mut enb, &sec, &mut usim, &mut sink);

    assert_eq!(sink.dl_packets.len(), 1);
    let rx_udp_buf = sink.dl_packets.remove(0);
    let rx_udp = decode_ipv4_udp(&rx_udp_buf).unwrap();
    assert_eq!(rx_udp.src_ip, peer_ip);
    assert_eq!(rx_udp.dst_ip, ue_ip);
    assert_eq!(rx_udp.src_port, 5353);
    assert_eq!(rx_udp.dst_port, 50000);
    assert_eq!(rx_udp.payload, udp_payload.as_slice());

    // Confirm corrupted IPv4 checksum is rejected.
    pkt[10] ^= 0xFF;
    assert_eq!(decode_ipv4_udp(&pkt[..udp_len]), Err(LteError::CrcMismatch));

    // 5. Real IPv4 + TCP 3-way handshake, PSH+ACK echo, and FIN+ACK close over DRB1.
    let syn_len = encode_ipv4_tcp(
        ue_ip,
        peer_ip,
        TcpHeader {
            src_port: 49152,
            dst_port: 8080,
            seq: 1000,
            ack: 0,
            flags: TCP_SYN,
            window: 4096,
        },
        &[],
        &mut pkt,
    )
    .unwrap();
    sink.ul_packets.push(pkt[..syn_len].to_vec());
    pump_until_quiet(&mut ue, &mut enb, &sec, &mut usim, &mut sink);
    let syn_ack_buf = sink.dl_packets.remove(0);
    let syn_ack = decode_ipv4_tcp(&syn_ack_buf).unwrap();
    assert_eq!(syn_ack.header.flags, TCP_SYN | TCP_ACK);
    assert_eq!(syn_ack.header.ack, 1001);

    let server_ack = syn_ack.header.seq.wrapping_add(1);
    let ack_len = encode_ipv4_tcp(
        ue_ip,
        peer_ip,
        TcpHeader {
            src_port: 49152,
            dst_port: 8080,
            seq: 1001,
            ack: server_ack,
            flags: TCP_ACK,
            window: 4096,
        },
        &[],
        &mut pkt,
    )
    .unwrap();
    sink.ul_packets.push(pkt[..ack_len].to_vec());
    pump_until_quiet(&mut ue, &mut enb, &sec, &mut usim, &mut sink);

    let tcp_msg = b"openmac-lte pure-rust tcp loopback payload!";
    let data_len = encode_ipv4_tcp(
        ue_ip,
        peer_ip,
        TcpHeader {
            src_port: 49152,
            dst_port: 8080,
            seq: 1001,
            ack: server_ack,
            flags: TCP_PSH | TCP_ACK,
            window: 4096,
        },
        tcp_msg,
        &mut pkt,
    )
    .unwrap();
    sink.ul_packets.push(pkt[..data_len].to_vec());
    pump_until_quiet(&mut ue, &mut enb, &sec, &mut usim, &mut sink);
    let echo_buf = sink.dl_packets.remove(0);
    let echo = decode_ipv4_tcp(&echo_buf).unwrap();
    assert_eq!(echo.header.flags, TCP_PSH | TCP_ACK);
    assert_eq!(echo.payload, tcp_msg);
    assert_eq!(echo.header.ack, 1001 + tcp_msg.len() as u32);

    let fin_len = encode_ipv4_tcp(
        ue_ip,
        peer_ip,
        TcpHeader {
            src_port: 49152,
            dst_port: 8080,
            seq: 1001 + tcp_msg.len() as u32,
            ack: echo.header.seq.wrapping_add(tcp_msg.len() as u32),
            flags: TCP_FIN | TCP_ACK,
            window: 4096,
        },
        &[],
        &mut pkt,
    )
    .unwrap();
    sink.ul_packets.push(pkt[..fin_len].to_vec());
    pump_until_quiet(&mut ue, &mut enb, &sec, &mut usim, &mut sink);
    let fin_ack_buf = sink.dl_packets.remove(0);
    let fin_ack = decode_ipv4_tcp(&fin_ack_buf).unwrap();
    assert_eq!(fin_ack.header.flags, TCP_FIN | TCP_ACK);

    // 6. Clean security-protected DetachRequest.
    ue.initiate_detach(false, &sec, &sec).unwrap();
    pump_until_quiet(&mut ue, &mut enb, &sec, &mut usim, &mut sink);
    assert!(enb.detach_received);

    // Confirm unused MibInfo import stays clean via field check.
    let _ = MibInfo {
        dl_bw_prb: mib.dl_bw_prb,
        sfn: mib.sfn,
        num_ant_ports: mib.num_ant_ports,
    };
}

#[test]
fn rlc_am_enqueue_refuses_wraparound_slot_overwrite() {
    let mut tx = RlcAmEntity::new();
    let mut rx = RlcAmEntity::new();
    let mut seg = [0u8; 160];
    let mut out = [0u8; 256];

    // Enqueue 16 single-segment SDUs filling all 16 ring slots (SN 0..15).
    for i in 0..16u8 {
        assert_eq!(tx.enqueue_sdu(&[i, i.wrapping_add(1)], 100).unwrap(), 1);
    }
    // Transmit all 16, but drop SN 0 at RX so slot 0 remains un-ACKed (vt_a == 0).
    for i in 0..16u8 {
        let (sn, slen) = tx.poll_tx(&mut seg).unwrap().unwrap();
        assert_eq!(sn, i as u16);
        if i == 0 {
            continue;
        }
        let _ = rx.receive_amd(&seg[..slen], &mut out).unwrap();
    }
    // Trying to enqueue another SDU must fail because slot (16 % 16) == 0 is still occupied!
    let vt_s_before = tx.vt_s();
    assert_eq!(tx.enqueue_sdu(b"overflow", 100), Err(LteError::BufferTooSmall));
    assert_eq!(tx.vt_s(), vt_s_before);
}

#[test]
fn ue_poll_ul_does_not_drop_ip_packet_when_rlc_window_full() {
    let cfg = FakeEnodeBConfig::lab_default();
    let mut enb = FakeEnodeB::new(cfg);
    let sec = TestSec;
    let mut usim = TestUsim {
        imsi: b"001010123456789",
        cfg,
    };
    let mut ue = LteUe::new(UeConfig::default().with_apn(b"internet").unwrap());
    let mut sink = TestIpSink::new();

    let mut s1 = [0u8; 64];
    let mut s2 = [0u8; 64];
    let (mib, l1, l2) = enb.broadcast_sibs(&mut s1, &mut s2).unwrap();
    ue.select_cell(mib, &s1[..l1], &s2[..l2]).unwrap();
    let mut mac_buf = [0u8; 128];
    let mlen = ue.build_rrc_connection_request(&mut mac_buf).unwrap();
    enb.on_ul_mac_pdu(&mac_buf[..mlen], &sec, &sec).unwrap();
    let rar = enb.take_pending_rar().unwrap();
    ue.on_rar(&rar, Some(7)).unwrap();
    pump_until_quiet(&mut ue, &mut enb, &sec, &mut usim, &mut sink);
    let bearer = ue.bearer().unwrap();

    // Fill DRB1 RLC TX ring using direct send_ul_ipv4 without delivering STATUS ACKs from eNodeB.
    let mut pkt = [0u8; MAX_IP_FRAME_LEN];
    let udp_len = encode_ipv4_udp(bearer.ipv4, [10, 45, 0, 1], 40000, 5353, &[0xAB; 300], &mut pkt).unwrap();
    let mut enqueued = 0usize;
    while ue.send_ul_ipv4(&pkt[..udp_len], &sec, 100).is_ok() {
        enqueued += 1;
    }
    assert!(enqueued > 0);

    // Queue another IPv4 packet in IpSink; polling UL while RLC window is full must NOT dequeue it!
    sink.ul_packets.push(pkt[..udp_len].to_vec());
    let mut frame = [0u8; 256];
    let _ = ue.poll_ul_mac_pdu(&sec, &mut sink, &mut frame, 100).unwrap();
    assert_eq!(sink.ul_packets.len(), 1, "IPv4 packet must not be dequeued and dropped on full RLC window");
}

#[test]
fn pdcp_and_e2e_attach_support_eea0_and_eia0() {
    let sec = TestSec;
    let k_enc = [0x11u8; 16];
    let k_int = [0x22u8; 16];

    // SRB with EEA0 + EIA0: plaintext passes unchanged and MAC-I is 4 zero bytes.
    let mut srb_tx = PdcpSrbEntity::new(1);
    let mut srb_rx = PdcpSrbEntity::new(1);
    srb_tx.set_algorithms(CipherAlgo::Eea0, IntegrityAlgo::Eia0);
    srb_rx.set_algorithms(CipherAlgo::Eea0, IntegrityAlgo::Eia0);
    srb_tx.enable_integrity();
    srb_tx.enable_cipher();
    srb_rx.enable_integrity();
    srb_rx.enable_cipher();
    let msg = b"null-algo-srb";
    let mut pdu = [0u8; 64];
    let mut plain = [0u8; 64];
    let plen = srb_tx.tx_protect(msg, Direction::Uplink, &k_enc, &k_int, &sec, &mut pdu).unwrap();
    assert_eq!(&pdu[1..1 + msg.len()], msg);
    assert_eq!(&pdu[plen - 4..plen], &[0, 0, 0, 0]);
    let rlen = srb_rx.rx_unprotect(&pdu[..plen], Direction::Uplink, &k_enc, &k_int, &sec, &mut plain).unwrap();
    assert_eq!(&plain[..rlen], msg);

    // DRB with EEA0: payload stays plaintext on the wire.
    let mut drb_tx = PdcpDrbEntity::new(1, DrbSnLen::Bits12);
    let mut drb_rx = PdcpDrbEntity::new(1, DrbSnLen::Bits12);
    drb_tx.set_cipher_algo(CipherAlgo::Eea0);
    drb_rx.set_cipher_algo(CipherAlgo::Eea0);
    drb_tx.enable_cipher();
    drb_rx.enable_cipher();
    let dlen = drb_tx.tx_protect(b"plain-ip", Direction::Uplink, &k_enc, &sec, &mut pdu).unwrap();
    assert_eq!(&pdu[2..dlen], b"plain-ip");
    let drlen = drb_rx.rx_unprotect(&pdu[..dlen], Direction::Uplink, &k_enc, &sec, &mut plain).unwrap();
    assert_eq!(&plain[..drlen], b"plain-ip");

    // Full UE <-> FakeEnodeB attach + UDP echo with EEA0 / EIA0 negotiated.
    let mut cfg = FakeEnodeBConfig::lab_default();
    cfg.cipher_algo = CipherAlgo::Eea0;
    cfg.integrity_algo = IntegrityAlgo::Eia0;
    let mut enb = FakeEnodeB::new(cfg);
    let mut usim = TestUsim {
        imsi: b"001010123456789",
        cfg,
    };
    let mut ue = LteUe::new(UeConfig::default().with_apn(b"ims.mnc001.mcc001.gprs").unwrap());
    let mut sink = TestIpSink::new();
    let mut s1 = [0u8; 64];
    let mut s2 = [0u8; 64];
    let (mib, l1, l2) = enb.broadcast_sibs(&mut s1, &mut s2).unwrap();
    ue.select_cell(mib, &s1[..l1], &s2[..l2]).unwrap();
    let mut mac_buf = [0u8; 128];
    let mlen = ue.build_rrc_connection_request(&mut mac_buf).unwrap();
    enb.on_ul_mac_pdu(&mac_buf[..mlen], &sec, &sec).unwrap();
    ue.on_rar(&enb.take_pending_rar().unwrap(), Some(7)).unwrap();
    pump_until_quiet(&mut ue, &mut enb, &sec, &mut usim, &mut sink);
    assert!(enb.is_attached());

    let bearer = ue.bearer().unwrap();
    let mut pkt = [0u8; MAX_IP_FRAME_LEN];
    let ulen = encode_ipv4_udp(bearer.ipv4, [10, 45, 0, 1], 50001, 5353, b"eea0-ping", &mut pkt).unwrap();
    sink.ul_packets.push(pkt[..ulen].to_vec());
    pump_until_quiet(&mut ue, &mut enb, &sec, &mut usim, &mut sink);
    assert_eq!(sink.dl_packets.len(), 1);
    assert_eq!(decode_ipv4_udp(&sink.dl_packets[0]).unwrap().payload, b"eea0-ping");
}

#[test]
fn nas_apn_dns_label_wire_format_ts23003() {
    let mut buf = [0u8; 128];

    // Single-label APN "internet" -> IEI 0x28, len 9, \x08internet
    let req1 = PdnConnectivityRequest::with_apn(b"internet").unwrap();
    let n1 = req1.encode(&mut buf).unwrap();
    assert_eq!(&buf[n1 - 11..n1], b"\x28\x09\x08internet");
    assert_eq!(PdnConnectivityRequest::decode(&buf[..n1]).unwrap(), req1);

    // Multi-label dotted APN -> \x03ims\x06mnc001\x06mcc001\x04gprs
    let req2 = PdnConnectivityRequest::with_apn(b"ims.mnc001.mcc001.gprs").unwrap();
    let n2 = req2.encode(&mut buf).unwrap();
    let expected = b"\x28\x17\x03ims\x06mnc001\x06mcc001\x04gprs";
    assert_eq!(&buf[n2 - expected.len()..n2], expected);
    assert_eq!(PdnConnectivityRequest::decode(&buf[..n2]).unwrap(), req2);

    // Malformed leading/double dot APN rejected.
    let bad = PdnConnectivityRequest::with_apn(b"a..b").unwrap();
    assert_eq!(bad.encode(&mut buf), Err(LteError::InvalidArg));
}
