//! Roundtrip symmetry tests for TDD Config 1 UPER, L2 MAC/RAR, NAS, and `TddUeFrameDriver`.

use openmac_lte::modem::{
    tdd_cfg1_is_srs_shortened_ul, tdd_cfg1_ul_symbols, tdd_sf0_offset_from_pss, TddUeFrameDriver,
    TddUePhase, TddUeTxAction,
};
use openmac_lte::stack::l2::MAX_MAC_SDUS;
use openmac_lte::stack::uper::MAX_PLMN_LIST;
use openmac_lte::stack::{
    decode_contention_res_ce, encode_contention_res_ce, mac_demux_pdu, mac_mux_pdu,
    AttachReject, AttachRequestGuti, BcchDlSchMessage, CipherAlgo, DlCcchMessage, EmmInformation,
    Guti, IdentityRequest, IdentityResponse, IntegrityAlgo, MacDirection, MacRar, MacSduSlice,
    NasContainer, NasMessage, PdnConnectivityRequest, PlmnId, PlmnIdentityInfo, RarUlGrant20,
    RrcConnectionReconfiguration, RrcConnectionReconfigurationComplete, RrcConnectionReject,
    RrcConnectionSetup, RrcSecurityModeCommand, RrcSecurityModeComplete, SiPeriodicity,
    SiWindowLength, Sib1, Sib2, SrsUlConfigCommon, TddSib1Config, LCID_DL_CONTENTION_RES,
};

fn lab_plmn() -> PlmnId {
    PlmnId::new([0, 0, 1], [0, 1, 0], 2)
}

fn lab_sib1_tdd() -> Sib1 {
    let mut plmn_list = [PlmnIdentityInfo::default(); MAX_PLMN_LIST];
    plmn_list[0] = PlmnIdentityInfo {
        plmn: lab_plmn(),
        cell_reserved_for_operator_use: false,
    };
    Sib1 {
        plmn_list,
        plmn_count: 1,
        tac: 0x0001,
        cell_id: 0x0012_345,
        cell_barred: false,
        intra_freq_reselection_allowed: true,
        freq_band_indicator: 40,
        si_window_length_ms: SiWindowLength::Ms10,
        si_periodicity_rf: SiPeriodicity::Rf8,
        q_rx_lev_min: -64,
        tdd_config: Some(TddSib1Config {
            subframe_assignment: 1,
            special_subframe_pattern: 0,
        }),
        system_info_value_tag: 3,
    }
}

fn lab_sib2_tdd() -> Sib2 {
    Sib2 {
        ul_earfcn: None,
        ul_bw_prb: 6,
        prach_config_index: 0,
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
    }
}

#[test]
fn uper_sib1_sib2_srs_and_bcch_roundtrip() {
    let mut buf = [0u8; 128];

    // SIB1 TDD Config 1 SSP 0
    let sib1 = lab_sib1_tdd();
    let msg1 = BcchDlSchMessage::Sib1(sib1);
    let n1 = msg1.encode(&mut buf).unwrap();
    assert_eq!(BcchDlSchMessage::decode(&buf[..n1]).unwrap(), msg1);

    // SIB2 with SRS bw7 / sc2 / simultaneous ACK/NACK
    let sib2 = lab_sib2_tdd();
    let srs = SrsUlConfigCommon::TDD_CFG1_BW7_SC2;
    let n2 = sib2.encode_with_srs(Some(srs), &mut buf).unwrap();
    let (dec_s2, dec_srs) = Sib2::decode_with_srs(&buf[..n2]).unwrap();
    assert_eq!(dec_s2, sib2);
    assert_eq!(dec_srs, Some(srs));
    // Backward-compatible Sib2::decode must still succeed on setup(1).
    assert_eq!(Sib2::decode(&buf[..n2]).unwrap(), sib2);
    // BcchDlSchMessage wrapper roundtrip.
    assert_eq!(
        BcchDlSchMessage::decode(&buf[..n2]).unwrap(),
        BcchDlSchMessage::Sib2(sib2, Some(srs))
    );

    // SIB2 with SRS released
    let n3 = sib2.encode(&mut buf).unwrap();
    assert_eq!(Sib2::decode_with_srs(&buf[..n3]).unwrap(), (sib2, None));
}

#[test]
fn uper_dl_ccch_and_rrc_roundtrip() {
    let mut buf = [0u8; 64];

    let rej = DlCcchMessage::RrcConnectionReject(RrcConnectionReject { wait_time_s: 5 });
    let n = rej.encode(&mut buf).unwrap();
    assert_eq!(DlCcchMessage::decode(&buf[..n]).unwrap(), rej);

    let setup = DlCcchMessage::RrcConnectionSetup(RrcConnectionSetup {
        rrc_transaction_id: 2,
        srb1_t_poll_retransmit_ms: 45,
        srb1_t_reordering_ms: 35,
        srb1_max_retx_threshold: 8,
        sr_config_index: Some(17),
    });
    let n = setup.encode(&mut buf).unwrap();
    assert_eq!(DlCcchMessage::decode(&buf[..n]).unwrap(), setup);

    let smc = RrcSecurityModeCommand {
        rrc_transaction_id: 1,
        cipher_algo: CipherAlgo::Eea2,
        integrity_algo: IntegrityAlgo::Eia2,
    };
    let n = smc.encode(&mut buf).unwrap();
    assert_eq!(RrcSecurityModeCommand::decode(&buf[..n]).unwrap(), smc);

    let smc_ok = RrcSecurityModeComplete {
        rrc_transaction_id: 1,
    };
    let n = smc_ok.encode(&mut buf).unwrap();
    assert_eq!(RrcSecurityModeComplete::decode(&buf[..n]).unwrap(), smc_ok);

    let reconf = RrcConnectionReconfiguration {
        rrc_transaction_id: 3,
        drb_to_add: None,
        dedicated_info_nas: NasContainer::from_slice(&[0x07, 0x42, 0x01]).unwrap(),
    };
    let n = reconf.encode(&mut buf).unwrap();
    assert_eq!(
        RrcConnectionReconfiguration::decode(&buf[..n]).unwrap(),
        reconf
    );

    let reconf_ok = RrcConnectionReconfigurationComplete {
        rrc_transaction_id: 3,
    };
    let n = reconf_ok.encode(&mut buf).unwrap();
    assert_eq!(
        RrcConnectionReconfigurationComplete::decode(&buf[..n]).unwrap(),
        reconf_ok
    );
}

#[test]
fn l2_rar_ul_grant20_and_contention_res_ce_roundtrip() {
    for prb_start in 0u8..6 {
        for prb_len in 1u8..=(6 - prb_start) {
            let g = RarUlGrant20::from_alloc(6, prb_start, prb_len, 4, 3, false).unwrap();
            let bits = g.to_bits().unwrap();
            assert!(bits <= 0x000F_FFFF);
            let dec = RarUlGrant20::from_bits(bits).unwrap();
            assert_eq!(dec, g);
            assert_eq!(dec.decode_alloc(6).unwrap(), (prb_start, prb_len));
        }
    }

    // Contention Resolution Identity MAC CE (LCID 0x1C = 28)
    let id = [0xDE, 0xAD, 0xBE, 0xEF, 0x01, 0x02];
    let mut ce = [0u8; 6];
    assert_eq!(encode_contention_res_ce(&id, &mut ce).unwrap(), 6);
    assert_eq!(decode_contention_res_ce(&ce).unwrap(), id);

    let mut pdu = [0u8; 32];
    let n = mac_mux_pdu(
        MacDirection::DlSch,
        &[MacSduSlice {
            lcid: LCID_DL_CONTENTION_RES,
            payload: &ce,
        }],
        0,
        &mut pdu,
    )
    .unwrap();
    let empty = MacSduSlice {
        lcid: 0,
        payload: &[],
    };
    let mut out = [empty; MAX_MAC_SDUS];
    let cnt = mac_demux_pdu(MacDirection::DlSch, &pdu[..n], &mut out).unwrap();
    assert_eq!(cnt, 1);
    assert_eq!(out[0].lcid, LCID_DL_CONTENTION_RES);
    assert_eq!(decode_contention_res_ce(out[0].payload).unwrap(), id);
}

#[test]
fn nas_tdd_messages_symmetric_roundtrip() {
    let mut buf = [0u8; 192];
    let guti = Guti {
        plmn: lab_plmn(),
        mme_group_id: 0x0001,
        mme_code: 0x02,
        m_tmsi: 0x1234_5678,
    };
    let cases = [
        NasMessage::IdentityRequest(IdentityRequest { id_type: 1 }),
        NasMessage::IdentityResponse(IdentityResponse::from_digits(1, b"001010000000001").unwrap()),
        NasMessage::AttachReject(AttachReject { emm_cause: 2 }),
        NasMessage::AuthenticationReject,
        NasMessage::DetachAccept,
        NasMessage::EmmInformation(EmmInformation::from_names("Jupiter Lab", "JLab").unwrap()),
        NasMessage::AttachRequestGuti(AttachRequestGuti {
            ksi: 0,
            attach_type: 1,
            guti,
            ue_net_cap: [0xF0, 0xF0, 0, 0],
            ue_net_cap_len: 2,
            esm_pdn_req: PdnConnectivityRequest::with_apn(b"lab").unwrap(),
        }),
    ];
    for msg in cases {
        let n = msg.encode(&mut buf).unwrap();
        assert_eq!(NasMessage::decode(&buf[..n]).unwrap(), msg);
    }
}

#[test]
fn tdd_ue_frame_driver_sf0_offset_and_attach_sequence() {
    assert_eq!(tdd_sf0_offset_from_pss(2_204, false), 0);
    assert_eq!(tdd_sf0_offset_from_pss(11_804, true), 0);
    assert_eq!(tdd_sf0_offset_from_pss(2_204 + 500, false), 500);
    assert_eq!(tdd_sf0_offset_from_pss(100, false), 19_200 - 2_104);

    assert!(tdd_cfg1_is_srs_shortened_ul(3));
    assert!(tdd_cfg1_is_srs_shortened_ul(8));
    assert!(!tdd_cfg1_is_srs_shortened_ul(2));
    assert!(!tdd_cfg1_is_srs_shortened_ul(7));
    assert_eq!(tdd_cfg1_ul_symbols(3), 13);
    assert_eq!(tdd_cfg1_ul_symbols(7), 14);

    let mut drv = TddUeFrameDriver::new();
    let ue_id = [1, 2, 3, 4, 5, 6];
    drv.lock_from_pss(2_704, false);
    assert_eq!(drv.sf0_offset, 500);
    drv.start_attach(7, ue_id);

    // Odd SFN SF 3 must NOT transmit PRACH.
    assert_eq!(drv.step_subframe(1, 3), TddUeTxAction::None);
    // Even SFN SF 3 transmits PRACH Msg1.
    assert_eq!(
        drv.step_subframe(2, 3),
        TddUeTxAction::PrachMsg1 { rapid: 7 }
    );
    assert_eq!(drv.phase, TddUePhase::WaitRarMsg2);

    // RAR in even SFN 2, SF 9 schedules Msg3 in odd SFN 3, SF 7.
    let grant = RarUlGrant20::from_alloc(6, 1, 2, 2, 3, false).unwrap();
    let rar = MacRar {
        rapid: 7,
        timing_advance: 0,
        ul_grant: grant.to_bits().unwrap(),
        tc_rnti: 0x0041,
    };
    let target = drv.on_rar_received(2, 9, &rar).unwrap();
    assert_eq!(target, 37); // SFN 3, SF 7
    assert_eq!(
        drv.step_subframe(3, 7),
        TddUeTxAction::PuschMsg3 {
            mcs: 2,
            prb_start: 1,
            prb_len: 2,
            shortened_srs: false,
        }
    );
    assert!(drv.on_contention_resolution(&ue_id));
    assert_eq!(drv.phase, TddUePhase::Connected);
    drv.mark_attached();
    assert_eq!(drv.phase, TddUePhase::Attached);
}
