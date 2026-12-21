//! Host unit tests for ESP32-S3 RW-BLE 5.0 Exchange Memory, EMI MMU, and ADV packing.

use core::mem::size_of;
use openmac_ble::{
    build_adv_ad_payload, build_scan_rsp_payload, cap_conn_half_win_us, clamp_ble_tx_power_idx,
    classify_rx_packet, configure_slave_conn_cs, connect_ind_matches_local_addr, cs_em_ptr_words,
    csa1_next_unmapped, decode_em_base, em_base_reg, encode_em_base, first_conn_anchor,
    handle_llcp_pdu, next_adv_delay_us, offset_anchor_minus_hus, openmac_ble_gatt_notify,
    pack_adv_txph, pack_data_txph, pack_et_entry, pack_rxwincntl_us, parse_ad_name,
    parse_connect_ind, parse_legacy_adv_rx, rx_sync_to_anchor, rxdesc_em_offset,
    supervision_timed_out, time_is_at_least_future, txdesc_em_offset, BleScanEntry, ControlStruct,
    EtEntry, GattServer, LlcpAction, RxDesc, RxDispatchAction, TxDesc, TxPrio, TxQueue,
    ATT_ERROR_RSP, ATT_ERR_ATTRIBUTE_NOT_FOUND, ATT_ERR_INVALID_ATTR_VAL_LEN,
    ATT_ERR_INVALID_HANDLE, ATT_ERR_REQUEST_NOT_SUPPORTED, ATT_ERR_UNSUPPORTED_GROUP_TYPE,
    ATT_EXCHANGE_MTU_REQ, ATT_EXCHANGE_MTU_RSP, ATT_FIND_BY_TYPE_VALUE_REQ,
    ATT_FIND_BY_TYPE_VALUE_RSP, ATT_FIND_INFO_REQ, ATT_FIND_INFO_RSP, ATT_HANDLE_VALUE_NTF,
    ATT_READ_BY_GROUP_TYPE_REQ, ATT_READ_BY_GROUP_TYPE_RSP, ATT_READ_BY_TYPE_REQ,
    ATT_READ_BY_TYPE_RSP, ATT_READ_REQ, ATT_READ_RSP, ATT_WRITE_REQ, ATT_WRITE_RSP,
    BLE_ADV_DELAY_MAX_US, BLE_ADV_MAX_PAYLOAD, BLE_PDU_ADV_NONCONN_IND, BLE_PTI_ADV, BLE_PTI_CONN,
    BLE_PTI_SCAN, CS_FORMAT_LDC_ADV, HANDLE_CTL_VAL, HANDLE_GAP_NAME_VAL, HANDLE_MAX,
    HANDLE_OPENMAC_SVC, HANDLE_TEL_CCCD, HANDLE_TEL_VAL, L2CAP_CID_LE_SIGNALING,
    MAX_SCAN_NAME_LEN, OPENMAC_SVC_UUID, TXQ_CAP, TXQ_NORMAL_LIMIT,
};

#[test]
fn hardware_descriptor_sizes_match_rwble_v9() {
    assert_eq!(size_of::<EtEntry>(), 16);
    assert_eq!(size_of::<ControlStruct>(), 90);
    assert_eq!(size_of::<TxDesc>(), 14);
    assert_eq!(size_of::<RxDesc>(), 20);
}

#[test]
fn emi_mmu_register_addresses_and_encoding_roundtrip() {
    assert_eq!(em_base_reg(0), 0x6003_1204);
    assert_eq!(em_base_reg(1), 0x6003_1208);
    assert_eq!(em_base_reg(47), 0x6003_12c0);
    assert_eq!(em_base_reg(48), 0x6003_12e0);
    assert_eq!(em_base_reg(55), 0x6003_12fc);

    for &(em_off, ptr) in &[
        (0x0000u16, 0x3fc9_1000u32),
        (0x0400, 0x3fc9_2000),
        (0x0c00, 0x3fc9_3400),
        (0x1000, 0x3fc9_4004),
        (0x7800, 0x3fca_0000),
    ] {
        let reg = encode_em_base(em_off, ptr);
        assert_eq!(decode_em_base(reg), (em_off, ptr));
    }
    // Verify 0x0400 sets bit 26 exactly as in r_emi_em_base_init
    assert_eq!(encode_em_base(0x0400, 0x3fc0_0000), 1 << 26);
}

#[test]
fn et_cs_and_txdesc_packing() {
    assert_eq!(cs_em_ptr_words(0), 0x200);
    assert_eq!(cs_em_ptr_words(1), 0x200 + 45);
    assert_eq!(txdesc_em_offset(0), 0x1400);
    assert_eq!(txdesc_em_offset(2), 0x1400 + 28);
    assert_eq!(rxdesc_em_offset(0), 0x1000);
    assert_eq!(rxdesc_em_offset(3), 0x1000 + 60);

    let et = pack_et_entry(0, 0x0123_4567, 100, 8, 15);
    assert_eq!(et.extab0, 0x7802); // sch_prio1=15, status=0 (READY), mode=2 (BLE)
    assert_eq!(et.rawstp0, 0x4567);
    assert_eq!(et.rawstp1, 0x0123);
    assert_eq!(et.finestp, 524); // 624 - 100
    assert_eq!(et.csptr, 0x0200);
    assert_eq!(et.priobw, 0x8008); // half-slot unit bit 15 | 8 half-slots
    assert_eq!(et.priolvl, 0x0f0f);
    assert_eq!(et.pti_prio, 15 << 8);

    let mut cs = ControlStruct::default();
    cs.set_cntl(CS_FORMAT_LDC_ADV | (1 << 10));
    cs.set_adv_linkcntl(0, false);
    cs.set_bdaddr(&[0x11, 0x22, 0x33, 0x44, 0x55, 0x66]);
    cs.set_syncword(0x8e89_bed6);
    cs.set_crcinit(0x0055_5555);
    cs.set_adv_legacy(true);
    cs.set_advchmap(0x07);
    assert_eq!(cs.words[0], 0x0404);
    assert_eq!(cs.words[1], 0x0800);
    // LSB-first on-air AdvA from MSB-first eFuse MAC [0x11, 0x22, 0x33, 0x44, 0x55, 0x66]
    assert_eq!(cs.words[3], 0x5566);
    assert_eq!(cs.words[4], 0x3344);
    assert_eq!(cs.words[5], 0x1122);
    assert_eq!(cs.words[6], 0xbed6);
    assert_eq!(cs.words[7], 0x8e89);
    assert_eq!(cs.words[8], 0x5555);
    assert_eq!(cs.words[9], 0x0055);
    assert_eq!(cs.words[16], 0x0008);
    assert_eq!(cs.words[19], 0x00e0);
}

#[test]
fn adv_ad_payload_and_header_encoding() {
    let mut buf = [0u8; BLE_ADV_MAX_PAYLOAD];
    let len = build_adv_ad_payload(b"OpenMAC-BLE", &mut buf);
    assert_eq!(len, 3 + 2 + 11);
    assert_eq!(&buf[0..3], &[0x02, 0x01, 0x06]);
    assert_eq!(&buf[3..5], &[12, 0x09]);
    assert_eq!(&buf[5..16], b"OpenMAC-BLE");

    // TXDESC header length includes 6-byte AdvA
    let txph = pack_adv_txph(BLE_PDU_ADV_NONCONN_IND, false, len as u8);
    assert_eq!(txph & 0x0f, 0x02);
    assert_eq!(txph & (1 << 6), 0);
    assert_eq!(txph >> 8, (len as u16) + 6);

    // Oversized name truncates cleanly to 31 bytes total with Shortened Local Name (0x08)
    let long_len = build_adv_ad_payload(b"0123456789012345678901234567890123456789", &mut buf);
    assert_eq!(long_len, BLE_ADV_MAX_PAYLOAD);
    assert_eq!(buf[3], 27); // 1 type byte + 26 name bytes
    assert_eq!(buf[4], 0x08);
}

#[test]
fn scan_ad_name_and_legacy_rx_parsing() {
    // Complete local name overrides shortened local name
    let ad = [
        0x02, 0x01, 0x06, // Flags
        0x04, 0x08, b'S', b'h', b't', // Shortened Local Name
        0x05, 0x09, b'T', b'e', b's', b't', // Complete Local Name
    ];
    let mut name = [0u8; MAX_SCAN_NAME_LEN];
    let nlen = parse_ad_name(&ad, &mut name);
    assert_eq!(&name[..nlen], b"Test");

    // Truncated AD structure stops cleanly without panicking
    let bad_ad = [0x09, 0x09, b'A', b'B'];
    assert_eq!(parse_ad_name(&bad_ad, &mut name), 0);

    // Build a full legacy ADV_IND payload: 6-byte LSB-first AdvA + AD payload
    let mut pkt = [0u8; 37];
    pkt[0..6].copy_from_slice(&[0xf2, 0x02, 0xcf, 0x9f, 0xc1, 0x14]);
    let mut ad_buf = [0u8; BLE_ADV_MAX_PAYLOAD];
    let ad_len = build_adv_ad_payload(b"OpenMAC-BLE", &mut ad_buf);
    pkt[6..6 + ad_len].copy_from_slice(&ad_buf[..ad_len]);

    let rxphadv = (((6 + ad_len) as u16) << 8) | (1 << 6) | 0x00; // ADV_IND, Random
    let rssi_raw = (-52i8) as u8 as u16;
    let rxchass = (37u16 << 8) | rssi_raw;

    let mut entry = BleScanEntry::default();
    assert!(parse_legacy_adv_rx(rxphadv, rxchass, &pkt, &mut entry));
    assert_eq!(entry.addr, [0x14, 0xc1, 0x9f, 0xcf, 0x02, 0xf2]);
    assert!(entry.addr_random);
    assert_eq!(entry.pdu_type, 0);
    assert_eq!(entry.rssi, -52);
    assert_eq!(entry.channel, 37);
    assert_eq!(&entry.name[..entry.name_len as usize], b"OpenMAC-BLE");

    // Reject non-legacy PDU type (0x07 = ADV_EXT_IND) and too-short payload
    assert!(!parse_legacy_adv_rx((10u16 << 8) | 0x07, rxchass, &pkt, &mut entry));
    assert!(!parse_legacy_adv_rx((4u16 << 8) | 0x00, rxchass, &pkt, &mut entry));
}

#[test]
fn connect_ind_parser_and_anchor_math() {
    let mut ci = [0u8; 34];
    ci[0..6].copy_from_slice(&[0xf8, 0xf4, 0x89, 0x71, 0xa4, 0xe4]); // InitA
    ci[6..12].copy_from_slice(&[0xf2, 0x02, 0xcf, 0x9f, 0xc1, 0x14]); // AdvA
    ci[12..16].copy_from_slice(&0x5065_5dabu32.to_le_bytes()); // AA
    ci[16..19].copy_from_slice(&[0x33, 0x22, 0x11]); // CRCInit = 0x112233
    ci[19] = 2; // WinSize = 2.5 ms = 8 hs
    ci[20..22].copy_from_slice(&4u16.to_le_bytes()); // WinOffset = 5 ms = 16 hs
    ci[22..24].copy_from_slice(&24u16.to_le_bytes()); // Interval = 30 ms = 96 hs
    ci[24..26].copy_from_slice(&0u16.to_le_bytes()); // Latency = 0
    ci[26..28].copy_from_slice(&200u16.to_le_bytes()); // Timeout = 2000 ms = 6400 hs
    ci[28..33].copy_from_slice(&[0xff, 0xff, 0xff, 0xff, 0x1f]); // All 37 channels
    ci[33] = (3 << 5) | 9; // SCA=3, Hop=9

    let p = parse_connect_ind(&ci).expect("valid CONNECT_IND");
    assert_eq!(p.aa, 0x5065_5dab);
    assert_eq!(p.crc_init, 0x0011_2233);
    assert_eq!(p.win_size_hs, 8);
    assert_eq!(p.win_offset_hs, 16);
    assert_eq!(p.interval_hs, 96);
    assert_eq!(p.timeout_hs, 6400);
    assert_eq!(p.hop, 9);
    assert_eq!(p.sca, 3);

    // Invalid hop / interval / upper chm bits rejected
    let mut bad = ci;
    bad[33] = 4; // hop < 5
    assert!(parse_connect_ind(&bad).is_none());
    let mut bad2 = ci;
    bad2[32] = 0x3f; // bit 37 set
    assert!(parse_connect_ind(&bad2).is_none());

    // rx_sync_to_anchor borrow across half-slot boundary (calibrated 44 us = 88 hus)
    let (hs, hus) = rx_sync_to_anchor(0x0000, 0x0000, 600);
    assert_eq!(hs, 0x0fff_ffff);
    assert_eq!(hus, (624 - 88 - 600 + 625) as u16);

    // first_conn_anchor: adds 704 hus (352 us CONNECT_IND) + 4 + win_offset + win_size/2 (centre)
    let (t_hs, t_hus) = first_conn_anchor(100, 10, 16, 8);
    assert_eq!(t_hs, 100 + 1 + 4 + 16 + 4);
    assert_eq!(t_hus, (10 + 704 - 625) as u16);

    // offset_anchor_minus_hus shifts ET start to win_offset - 150 us
    let half_win_us = (8u32 * 625) / 4 + 150; // 1400 us
    let (et_hs, et_hus) = offset_anchor_minus_hus(t_hs, t_hus, half_win_us * 2);
    // Window opens at (121, 89); 150 us = 300 hus earlier is (120, 89 - 300 + 625) = (120, 414)
    assert_eq!((et_hs, et_hus), (120, 414));
    assert_eq!(pack_rxwincntl_us(half_win_us), 1400);
    assert_eq!(pack_rxwincntl_us(9000), 0x8000 | ((18_000 + 624) / 625));

    // Prefetch lead check (>= 450 hus)
    assert!(!time_is_at_least_future(100, 200, 100, 600, 450));
    assert!(time_is_at_least_future(100, 200, 101, 30, 450));

    // CSA#1 unmapped channel wraps mod 37
    assert_eq!(csa1_next_unmapped(0, 9, 1), 9);
    assert_eq!(csa1_next_unmapped(30, 9, 1), 2);
    assert_eq!(csa1_next_unmapped(0, 9, 5), 8);
}

#[test]
fn slave_conn_cs_and_data_txph_packing() {
    let mut ci = [0u8; 34];
    ci[12..16].copy_from_slice(&0x1234_5678u32.to_le_bytes());
    ci[16..19].copy_from_slice(&[0xaa, 0xbb, 0xcc]);
    ci[19] = 2;
    ci[22..24].copy_from_slice(&24u16.to_le_bytes());
    ci[26..28].copy_from_slice(&200u16.to_le_bytes());
    ci[28..33].copy_from_slice(&[0xff, 0xff, 0xff, 0xff, 0x1f]);
    ci[33] = 7;
    let p = parse_connect_ind(&ci).unwrap();

    let mut cs = ControlStruct::default();
    configure_slave_conn_cs(&mut cs, &p, 7, 0x8008);
    assert_eq!(cs.words[0], 0x0403);
    assert_eq!(cs.words[1], 0x0802);
    assert_eq!(cs.words[2], 0x1100);
    assert_eq!(cs.words[6], 0x5678);
    assert_eq!(cs.words[7], 0x1234);
    assert_eq!(cs.words[8], 0xbbaa);
    assert_eq!(cs.words[9], 0x00cc);
    assert_eq!(cs.words[11], 0x8707);
    assert_eq!(cs.words[13], 0x8008);
    assert_eq!(cs.words[14], txdesc_em_offset(2));
    assert_eq!(cs.words[17], 0xffff);
    assert_eq!(cs.words[18], 0xffff);
    assert_eq!(cs.words[19], 0x001f);
    assert_eq!(cs.words[20], 64);
    assert_eq!(cs.words[40], 0);

    assert_eq!(pack_data_txph(2, false, 11), (11 << 8) | 0x02);
    assert_eq!(pack_data_txph(3, true, 9), (9 << 8) | 0x13);

    let mut sr = [0u8; BLE_ADV_MAX_PAYLOAD];
    assert_eq!(build_scan_rsp_payload(&mut sr), 18);
    assert_eq!(sr[0], 17);
    assert_eq!(sr[1], 0x07);
    assert_eq!(&sr[2..18], &OPENMAC_SVC_UUID);
}

#[test]
fn llcp_state_machine_responses() {
    let mut ver_sent = false;
    let mut rsp = [0u8; 27];

    assert_eq!(
        handle_llcp_pdu(&[0x08, 0, 0, 0, 0, 0, 0, 0, 0], &mut ver_sent, &mut rsp),
        LlcpAction::Reply(9)
    );
    assert_eq!(rsp[0], 0x09);

    assert_eq!(
        handle_llcp_pdu(&[0x0c, 0x0b, 0x02, 0x00, 0x01, 0x00], &mut ver_sent, &mut rsp),
        LlcpAction::Reply(6)
    );
    assert_eq!(rsp[0], 0x0c);
    assert_eq!(rsp[1], 0x09);
    // Second LL_VERSION_IND does not re-send
    assert_eq!(
        handle_llcp_pdu(&[0x0c, 0x0b, 0x02, 0x00, 0x01, 0x00], &mut ver_sent, &mut rsp),
        LlcpAction::None
    );

    assert_eq!(handle_llcp_pdu(&[0x12], &mut ver_sent, &mut rsp), LlcpAction::Reply(1));
    assert_eq!(rsp[0], 0x13);

    assert_eq!(
        handle_llcp_pdu(&[0x14, 251, 0, 0x48, 0x08, 251, 0, 0x48, 0x08], &mut ver_sent, &mut rsp),
        LlcpAction::Reply(9)
    );
    assert_eq!(rsp[0], 0x15);

    assert_eq!(handle_llcp_pdu(&[0x02, 0x13], &mut ver_sent, &mut rsp), LlcpAction::Terminate);

    assert_eq!(handle_llcp_pdu(&[0x16, 0x03, 0x03], &mut ver_sent, &mut rsp), LlcpAction::Reply(2));
    assert_eq!(&rsp[..2], &[0x07, 0x16]);
}

#[test]
fn gatt_server_full_bluez_discovery_and_rw_notify() {
    fn wrap_att(att: &[u8]) -> Vec<u8> {
        let mut v = Vec::with_capacity(4 + att.len());
        v.extend_from_slice(&(att.len() as u16).to_le_bytes());
        v.extend_from_slice(&0x0004u16.to_le_bytes());
        v.extend_from_slice(att);
        v
    }

    let mut gatt = GattServer::new();
    let mut rsp = [0u8; 27];
    let mut ntf = [0u8; 27];

    // 1. Exchange MTU Req -> Rsp (23)
    let (rlen, nlen) = gatt.handle_acl_pdu(2, &wrap_att(&[ATT_EXCHANGE_MTU_REQ, 0x00, 0x02]), &mut rsp, &mut ntf);
    assert_eq!(nlen, 0);
    assert_eq!(rsp[4], ATT_EXCHANGE_MTU_RSP);
    assert_eq!(u16::from_le_bytes([rsp[5], rsp[6]]), 23);
    assert_eq!(rlen, 4 + 3);

    // 2. Read By Group Type (0x2800): pass 1 returns GAP (0x1800) + GATT (0x1801)
    let (rlen, _) = gatt.handle_acl_pdu(
        2,
        &wrap_att(&[ATT_READ_BY_GROUP_TYPE_REQ, 0x01, 0x00, 0xff, 0xff, 0x00, 0x28]),
        &mut rsp,
        &mut ntf,
    );
    assert_eq!(rsp[4], ATT_READ_BY_GROUP_TYPE_RSP);
    assert_eq!(rsp[5], 6); // 2+2+2
    assert_eq!(rlen, 4 + 2 + 12);

    // Pass 2 starting at 0x0007 returns custom 128-bit OpenMAC service
    let (rlen, _) = gatt.handle_acl_pdu(
        2,
        &wrap_att(&[ATT_READ_BY_GROUP_TYPE_REQ, 0x07, 0x00, 0xff, 0xff, 0x00, 0x28]),
        &mut rsp,
        &mut ntf,
    );
    assert_eq!(rsp[4], ATT_READ_BY_GROUP_TYPE_RSP);
    assert_eq!(rsp[5], 20); // 2+2+16
    assert_eq!(rlen, 4 + 2 + 20);
    assert_eq!(&rsp[10..26], &OPENMAC_SVC_UUID);

    // Pass 3 starting at 0x000D returns ATTRIBUTE_NOT_FOUND
    let (_, _) = gatt.handle_acl_pdu(
        2,
        &wrap_att(&[ATT_READ_BY_GROUP_TYPE_REQ, 0x0d, 0x00, 0xff, 0xff, 0x00, 0x28]),
        &mut rsp,
        &mut ntf,
    );
    assert_eq!(rsp[4], ATT_ERROR_RSP);
    assert_eq!(rsp[8], ATT_ERR_ATTRIBUTE_NOT_FOUND);

    // 3. Read By Type (0x2803) inside custom service discovers Telemetry (128-bit char decl, 21 B entry)
    let (rlen, _) = gatt.handle_acl_pdu(
        2,
        &wrap_att(&[ATT_READ_BY_TYPE_REQ, 0x07, 0x00, 0x0c, 0x00, 0x03, 0x28]),
        &mut rsp,
        &mut ntf,
    );
    assert_eq!(rsp[4], ATT_READ_BY_TYPE_RSP);
    assert_eq!(rsp[5], 21);
    assert_eq!(rlen, 4 + 23);

    // 4. Find Info discovers CCCD 0x2902 at handle 0x000A
    let (_, _) = gatt.handle_acl_pdu(
        2,
        &wrap_att(&[ATT_FIND_INFO_REQ, 0x0a, 0x00, 0x0a, 0x00]),
        &mut rsp,
        &mut ntf,
    );
    assert_eq!(rsp[4], ATT_FIND_INFO_RSP);
    assert_eq!(rsp[5], 0x01); // 16-bit UUID format
    assert_eq!(u16::from_le_bytes([rsp[6], rsp[7]]), HANDLE_TEL_CCCD);
    assert_eq!(u16::from_le_bytes([rsp[8], rsp[9]]), 0x2902);

    // 5. Read Device Name & Telemetry
    let (rlen, _) = gatt.handle_acl_pdu(
        2,
        &wrap_att(&[ATT_READ_REQ, HANDLE_GAP_NAME_VAL as u8, 0x00]),
        &mut rsp,
        &mut ntf,
    );
    assert_eq!(rsp[4], ATT_READ_RSP);
    assert_eq!(&rsp[5..rlen], b"OpenMAC-BLE");

    let (rlen, _) = gatt.handle_acl_pdu(
        2,
        &wrap_att(&[ATT_READ_REQ, HANDLE_TEL_VAL as u8, 0x00]),
        &mut rsp,
        &mut ntf,
    );
    assert_eq!(rsp[4], ATT_READ_RSP);
    assert_eq!(&rsp[5..rlen], b"OpenMAC-S3 rust-ble");

    // 6. Write CCCD = 0x0001 -> Write Rsp
    let (_, nlen) = gatt.handle_acl_pdu(
        2,
        &wrap_att(&[ATT_WRITE_REQ, HANDLE_TEL_CCCD as u8, 0x00, 0x01, 0x00]),
        &mut rsp,
        &mut ntf,
    );
    assert_eq!(rsp[4], ATT_WRITE_RSP);
    assert_eq!(nlen, 0);
    assert!(gatt.notify_enabled());

    // 7. Write Control = "ping" -> Write Rsp + Notification "ack:ping", then Read back "ping"
    let (_, nlen) = gatt.handle_acl_pdu(
        2,
        &wrap_att(&[ATT_WRITE_REQ, HANDLE_CTL_VAL as u8, 0x00, b'p', b'i', b'n', b'g']),
        &mut rsp,
        &mut ntf,
    );
    assert_eq!(rsp[4], ATT_WRITE_RSP);
    assert_eq!(ntf[4], ATT_HANDLE_VALUE_NTF);
    assert_eq!(u16::from_le_bytes([ntf[5], ntf[6]]), HANDLE_TEL_VAL);
    assert_eq!(&ntf[7..nlen], b"ack:ping");

    let (rlen, _) = gatt.handle_acl_pdu(
        2,
        &wrap_att(&[ATT_READ_REQ, HANDLE_CTL_VAL as u8, 0x00]),
        &mut rsp,
        &mut ntf,
    );
    assert_eq!(rsp[4], ATT_READ_RSP);
    assert_eq!(&rsp[5..rlen], b"ping");

    // 8. Find By Type Value (0x06) discovers custom 128-bit OpenMAC service range [0x0007..0x000C]
    let mut fbtv = vec![ATT_FIND_BY_TYPE_VALUE_REQ, 0x01, 0x00, 0xff, 0xff, 0x00, 0x28];
    fbtv.extend_from_slice(&OPENMAC_SVC_UUID);
    let (rlen, _) = gatt.handle_acl_pdu(2, &wrap_att(&fbtv), &mut rsp, &mut ntf);
    assert_eq!(rsp[4], ATT_FIND_BY_TYPE_VALUE_RSP);
    assert_eq!(rlen, 4 + 5);
    assert_eq!(u16::from_le_bytes([rsp[5], rsp[6]]), HANDLE_OPENMAC_SVC);
    assert_eq!(u16::from_le_bytes([rsp[7], rsp[8]]), HANDLE_CTL_VAL);

    // 9. L2CAP LE Signaling (CID 0x0005) request receives Command Reject (0x01)
    let sig_req = [
        0x0a, 0x00, // L2CAP length = 10
        0x05, 0x00, // CID = 0x0005
        0x14, 0x42, 0x06, 0x00, // LE Credit Based Conn Req, id=0x42, len=6
        0x80, 0x00, 0x04, 0x00, 0x17, 0x00,
    ];
    let (rlen, _) = gatt.handle_acl_pdu(2, &sig_req, &mut rsp, &mut ntf);
    assert_eq!(rlen, 4 + 6);
    assert_eq!(u16::from_le_bytes([rsp[2], rsp[3]]), L2CAP_CID_LE_SIGNALING);
    assert_eq!(&rsp[4..10], &[0x01, 0x42, 0x02, 0x00, 0x00, 0x00]);
}

#[test]
fn pack_et_entry_clamps_pti_to_4_bits() {
    assert_eq!(BLE_PTI_SCAN, 7);
    assert_eq!(BLE_PTI_ADV, 10);
    assert_eq!(BLE_PTI_CONN, 14);

    let et_over = pack_et_entry(2, 100, 0, 16, 20);
    assert_eq!(et_over.pti_prio, 15 << 8);
    assert_eq!(et_over.pti_prio & 0xf000, 0);

    let et_max = pack_et_entry(0, 100, 0, 8, 255);
    assert_eq!(et_max.pti_prio, 15 << 8);

    let et_scan = pack_et_entry(1, 100, 0, 48, BLE_PTI_SCAN);
    assert_eq!(et_scan.pti_prio, 7 << 8);
}

#[test]
fn pack_adv_txph_clamps_ad_len_to_31() {
    let ok = pack_adv_txph(BLE_PDU_ADV_NONCONN_IND, false, 31);
    assert_eq!(ok >> 8, 37);

    let over = pack_adv_txph(BLE_PDU_ADV_NONCONN_IND, false, 50);
    assert_eq!(over >> 8, 37);

    let max_u8 = pack_adv_txph(BLE_PDU_ADV_NONCONN_IND, true, u8::MAX);
    assert_eq!(max_u8 >> 8, 37);
    assert_eq!(max_u8 & (1 << 6), 1 << 6);
    assert_eq!(max_u8 & 0x0f, BLE_PDU_ADV_NONCONN_IND as u16);
}

#[test]
#[should_panic(expected = "EMI slot index out of range")]
fn em_base_reg_rejects_out_of_range_slot() {
    let _ = em_base_reg(56);
}

#[test]
#[should_panic(expected = "CS index out of range")]
fn cs_em_ptr_words_rejects_out_of_range_cs() {
    let _ = cs_em_ptr_words(12);
}

#[test]
fn tx_queue_llcp_reservation_and_notification_backpressure() {
    let mut q = TxQueue::new();
    assert!(q.is_empty());

    // Fill all normal notification slots (12 of 16)
    for i in 0..TXQ_NORMAL_LIMIT {
        assert!(q.push_with_prio(2, &[i as u8], TxPrio::Notification));
    }
    assert_eq!(q.len(), TXQ_NORMAL_LIMIT);

    // 13th notification must be rejected (last 4 slots reserved for LLCP/ATT responses)
    assert!(!q.push_with_prio(2, &[0xee], TxPrio::Notification));
    assert_eq!(q.len(), TXQ_NORMAL_LIMIT);

    // LLCP control & ATT responses can still use all 4 reserved tail slots
    assert!(q.push_with_prio(3, &[0x02, 0x13], TxPrio::Control));
    assert!(q.push_with_prio(2, &[0x01, 0x00, 0x04, 0x00, 0x13], TxPrio::Control));
    assert!(q.push_with_prio(3, &[0x13], TxPrio::Control));
    assert!(q.push_with_prio(3, &[0x09, 0, 0, 0, 0, 0, 0, 0, 0], TxPrio::Control));
    assert_eq!(q.len(), TXQ_CAP);

    // 17th item is rejected even for Control
    assert!(!q.push_with_prio(3, &[0x13], TxPrio::Control));

    // Oversized payload (> 27 bytes) rejected
    let big = [0u8; 28];
    q.clear();
    assert!(!q.push_with_prio(2, &big, TxPrio::Control));
    assert!(q.is_empty());

    // Re-test FIFO order across normal + reserved slots
    for i in 0..TXQ_NORMAL_LIMIT {
        assert!(q.push_with_prio(2, &[i as u8], TxPrio::Notification));
    }
    assert!(q.push_with_prio(3, &[0xaa, 0xbb], TxPrio::Control));
    for i in 0..TXQ_NORMAL_LIMIT {
        let pdu = q.pop().unwrap();
        assert_eq!(pdu.llid, 2);
        assert_eq!(pdu.data[0], i as u8);
    }
    let ctrl = q.pop().unwrap();
    assert_eq!(ctrl.llid, 3);
    assert_eq!(&ctrl.data[..ctrl.len as usize], &[0xaa, 0xbb]);
    assert!(q.is_empty());
}

#[test]
fn rx_dispatch_prevents_passive_scan_hijack_and_ghost_connections() {
    let local_mac = [0x14, 0xc1, 0x9f, 0xcf, 0x02, 0xf2];
    let mut ci = [0u8; 34];
    ci[0..6].copy_from_slice(&[0xf8, 0xf4, 0x89, 0x71, 0xa4, 0xe4]); // InitA
    // Reversed local MAC = on-air LSB-first AdvA
    ci[6..12].copy_from_slice(&[0xf2, 0x02, 0xcf, 0x9f, 0xc1, 0x14]);
    ci[12..16].copy_from_slice(&0x5065_5dabu32.to_le_bytes());
    ci[16..19].copy_from_slice(&[0x33, 0x22, 0x11]);
    ci[19] = 2;
    ci[22..24].copy_from_slice(&24u16.to_le_bytes());
    ci[26..28].copy_from_slice(&200u16.to_le_bytes());
    ci[28..33].copy_from_slice(&[0xff, 0xff, 0xff, 0xff, 0x1f]);
    ci[33] = 7;

    let rxph_ci = (34u16 << 8) | 0x05;

    assert!(connect_ind_matches_local_addr(
        &[0xf2, 0x02, 0xcf, 0x9f, 0xc1, 0x14],
        &local_mac
    ));
    assert!(!connect_ind_matches_local_addr(&local_mac, &local_mac));

    // 1. Passive scan (linklbl = 1) must NEVER trigger ConnectInd even on valid CONNECT_IND
    assert_eq!(
        classify_rx_packet(1, 0, rxph_ci, 34, &ci, false, true, true, true, &local_mac),
        RxDispatchAction::ScanRx
    );
    // Passive scan inactive -> Ignore
    assert_eq!(
        classify_rx_packet(1, 0, rxph_ci, 34, &ci, false, true, true, false, &local_mac),
        RxDispatchAction::Ignore
    );

    // 2. Advertiser (linklbl = 0) accepts CONNECT_IND matching local BD_ADDR when connectable
    assert_eq!(
        classify_rx_packet(0, 0, rxph_ci, 34, &ci, false, true, true, true, &local_mac),
        RxDispatchAction::ConnectInd
    );

    // 3. Third-party CONNECT_IND with different AdvA on linklbl = 0 is rejected
    let mut third_party_ci = ci;
    third_party_ci[6] ^= 0x01;
    assert_eq!(
        classify_rx_packet(
            0,
            0,
            rxph_ci,
            34,
            &third_party_ci,
            false,
            true,
            true,
            false,
            &local_mac
        ),
        RxDispatchAction::Ignore
    );

    // 4. Ghost connections prevented after gatt_stop (adv_active = false or adv_connectable = false)
    assert_eq!(
        classify_rx_packet(0, 0, rxph_ci, 34, &ci, false, false, true, false, &local_mac),
        RxDispatchAction::Ignore
    );
    assert_eq!(
        classify_rx_packet(0, 0, rxph_ci, 34, &ci, false, true, false, false, &local_mac),
        RxDispatchAction::Ignore
    );
    // Already connected -> linklbl = 0 ignored
    assert_eq!(
        classify_rx_packet(0, 0, rxph_ci, 34, &ci, true, true, true, false, &local_mac),
        RxDispatchAction::Ignore
    );
    // CRC/RX error in rxstat -> rejected
    assert_eq!(
        classify_rx_packet(0, 0x0008, rxph_ci, 34, &ci, false, true, true, false, &local_mac),
        RxDispatchAction::Ignore
    );

    // 5. Data channel (linklbl = 2) only dispatched when connected
    assert_eq!(
        classify_rx_packet(2, 0, 0x0002, 0, &[], true, false, false, false, &local_mac),
        RxDispatchAction::DataRx
    );
    assert_eq!(
        classify_rx_packet(2, 0, 0x0002, 0, &[], false, true, true, true, &local_mac),
        RxDispatchAction::Ignore
    );
}

#[test]
fn llcp_channel_map_and_conn_update_validation() {
    let mut ver_sent = false;
    let mut rsp = [0u8; 27];

    // LL_CHANNEL_MAP_IND with 0 active channels -> rejected
    assert_eq!(
        handle_llcp_pdu(&[0x01, 0, 0, 0, 0, 0, 0x10, 0x00], &mut ver_sent, &mut rsp),
        LlcpAction::None
    );
    // LL_CHANNEL_MAP_IND with 1 active channel -> rejected
    assert_eq!(
        handle_llcp_pdu(&[0x01, 0x04, 0, 0, 0, 0, 0x10, 0x00], &mut ver_sent, &mut rsp),
        LlcpAction::None
    );
    // LL_CHANNEL_MAP_IND with 2 active channels -> accepted (upper 3 bits masked)
    assert_eq!(
        handle_llcp_pdu(&[0x01, 0x03, 0, 0, 0, 0xe0, 0x20, 0x00], &mut ver_sent, &mut rsp),
        LlcpAction::ScheduleChMapUpdate {
            chm: [0x03, 0, 0, 0, 0x00],
            instant: 0x0020,
        }
    );

    // LL_CONNECTION_UPDATE_IND bounds: interval 6..=3200, timeout 10..=3200
    let make_upd = |interval: u16, timeout: u16| -> [u8; 12] {
        let mut p = [0u8; 12];
        p[0] = 0x00;
        p[1] = 2; // win_size
        p[2..4].copy_from_slice(&0u16.to_le_bytes());
        p[4..6].copy_from_slice(&interval.to_le_bytes());
        p[6..8].copy_from_slice(&0u16.to_le_bytes());
        p[8..10].copy_from_slice(&timeout.to_le_bytes());
        p[10..12].copy_from_slice(&10u16.to_le_bytes());
        p
    };

    assert_eq!(handle_llcp_pdu(&make_upd(0, 100), &mut ver_sent, &mut rsp), LlcpAction::None);
    assert_eq!(handle_llcp_pdu(&make_upd(5, 100), &mut ver_sent, &mut rsp), LlcpAction::None);
    assert_eq!(handle_llcp_pdu(&make_upd(3201, 100), &mut ver_sent, &mut rsp), LlcpAction::None);
    assert_eq!(handle_llcp_pdu(&make_upd(24, 9), &mut ver_sent, &mut rsp), LlcpAction::None);
    assert_eq!(handle_llcp_pdu(&make_upd(24, 3201), &mut ver_sent, &mut rsp), LlcpAction::None);

    assert_eq!(
        handle_llcp_pdu(&make_upd(6, 10), &mut ver_sent, &mut rsp),
        LlcpAction::ScheduleConnUpdate {
            win_size_hs: 8,
            win_offset_hs: 0,
            interval_hs: 24,
            latency: 0,
            timeout_hs: 320,
            instant: 10,
        }
    );
    assert_eq!(
        handle_llcp_pdu(&make_upd(3200, 3200), &mut ver_sent, &mut rsp),
        LlcpAction::ScheduleConnUpdate {
            win_size_hs: 8,
            win_offset_hs: 0,
            interval_hs: 12_800,
            latency: 0,
            timeout_hs: 102_400,
            instant: 10,
        }
    );
}

#[test]
fn conn_half_win_cap_and_supervision_wrap() {
    // 7.5 ms interval (24 hs = 7500 us): half_win_us < (7500 / 2) - 150 = 3600
    let capped_short = cap_conn_half_win_us(8000, 24);
    assert!(capped_short < (7500 / 2) - 150);
    assert!(capped_short >= 150);

    // 30 ms interval (96 hs = 30000 us): capped at 8000 us
    assert_eq!(cap_conn_half_win_us(12_000, 96), 8000);
    assert_eq!(cap_conn_half_win_us(500, 96), 500);

    // Supervision timeout with 28-bit SLOTCLK wrap
    let mask = 0x0fff_ffffu32;
    assert!(!supervision_timed_out(1000, 1005, 3200)); // now slightly behind last_rx -> no false timeout
    assert!(!supervision_timed_out(1000, 900, 3200));
    assert!(supervision_timed_out(4200, 1000, 3200));
    // Across 28-bit wrap boundary
    assert!(!supervision_timed_out(50, mask - 50, 3200));
    assert!(supervision_timed_out(3200, mask - 50, 3200));
}

#[test]
fn adv_delay_stays_within_ble_spec_range() {
    let mut state = 0u32;
    let mut min_seen = u32::MAX;
    let mut max_seen = 0u32;
    for _ in 0..10_000 {
        let d = next_adv_delay_us(&mut state);
        assert!(d <= BLE_ADV_DELAY_MAX_US);
        min_seen = min_seen.min(d);
        max_seen = max_seen.max(d);
    }
    assert!(min_seen < 500);
    assert!(max_seen > 9_500);
}

#[test]
fn tx_power_clamping_and_cs_txrxcntl_mask() {
    assert_eq!(clamp_ble_tx_power_idx(9, 20), 9);
    assert_eq!(clamp_ble_tx_power_idx(15, 20), 14); // +18 dBm <= 20 dBm (+21 dBm exceeds 20)
    assert_eq!(clamp_ble_tx_power_idx(255, 21), 15);
    assert_eq!(clamp_ble_tx_power_idx(12, 0), 8); // 0 dBm = idx 8
    assert_eq!(clamp_ble_tx_power_idx(5, -30), 0);

    let mut cs = ControlStruct::default();
    cs.set_txrxcntl(0xffff);
    assert_eq!(cs.read_word(12), 0x000f);
}

#[test]
fn gatt_cccd_handle_length_and_group_type_errors() {
    fn wrap_att(att: &[u8]) -> Vec<u8> {
        let mut v = Vec::with_capacity(4 + att.len());
        v.extend_from_slice(&(att.len() as u16).to_le_bytes());
        v.extend_from_slice(&0x0004u16.to_le_bytes());
        v.extend_from_slice(att);
        v
    }

    let mut gatt = GattServer::new();
    let mut rsp = [0u8; 27];
    let mut ntf = [0u8; 27];

    // 1. CCCD write with len != 2 (1 byte and 3 bytes) -> ATT_ERR_INVALID_ATTR_VAL_LEN (0x0d)
    let _ = gatt.handle_acl_pdu(
        2,
        &wrap_att(&[ATT_WRITE_REQ, HANDLE_TEL_CCCD as u8, 0x00, 0x01]),
        &mut rsp,
        &mut ntf,
    );
    assert_eq!(rsp[4], ATT_ERROR_RSP);
    assert_eq!(rsp[8], ATT_ERR_INVALID_ATTR_VAL_LEN);
    assert!(!gatt.notify_enabled());

    let _ = gatt.handle_acl_pdu(
        2,
        &wrap_att(&[ATT_WRITE_REQ, HANDLE_TEL_CCCD as u8, 0x00, 0x01, 0x00, 0x00]),
        &mut rsp,
        &mut ntf,
    );
    assert_eq!(rsp[4], ATT_ERROR_RSP);
    assert_eq!(rsp[8], ATT_ERR_INVALID_ATTR_VAL_LEN);
    assert!(!gatt.notify_enabled());

    // 2. CCCD write with unsupported Indication bit 0x0002 -> ATT_ERR_REQUEST_NOT_SUPPORTED (0x06)
    let _ = gatt.handle_acl_pdu(
        2,
        &wrap_att(&[ATT_WRITE_REQ, HANDLE_TEL_CCCD as u8, 0x00, 0x02, 0x00]),
        &mut rsp,
        &mut ntf,
    );
    assert_eq!(rsp[4], ATT_ERROR_RSP);
    assert_eq!(rsp[8], ATT_ERR_REQUEST_NOT_SUPPORTED);
    assert!(!gatt.notify_enabled());

    // 3. Control write with len > 20 (21 bytes) -> ATT_ERR_INVALID_ATTR_VAL_LEN (0x0d)
    let mut long_write = vec![ATT_WRITE_REQ, HANDLE_CTL_VAL as u8, 0x00];
    long_write.extend_from_slice(&[b'x'; 21]);
    let _ = gatt.handle_acl_pdu(2, &wrap_att(&long_write), &mut rsp, &mut ntf);
    assert_eq!(rsp[4], ATT_ERROR_RSP);
    assert_eq!(rsp[8], ATT_ERR_INVALID_ATTR_VAL_LEN);
    assert_eq!(gatt.control_value(), b"ready");

    // 4. Write to handle 0 or > HANDLE_MAX -> ATT_ERR_INVALID_HANDLE (0x01)
    let _ = gatt.handle_acl_pdu(
        2,
        &wrap_att(&[ATT_WRITE_REQ, 0x00, 0x00, 0x01]),
        &mut rsp,
        &mut ntf,
    );
    assert_eq!(rsp[4], ATT_ERROR_RSP);
    assert_eq!(rsp[8], ATT_ERR_INVALID_HANDLE);

    let bad_h = (HANDLE_MAX + 1).to_le_bytes();
    let _ = gatt.handle_acl_pdu(
        2,
        &wrap_att(&[ATT_WRITE_REQ, bad_h[0], bad_h[1], 0x01]),
        &mut rsp,
        &mut ntf,
    );
    assert_eq!(rsp[4], ATT_ERROR_RSP);
    assert_eq!(rsp[8], ATT_ERR_INVALID_HANDLE);

    // 5. ATT_READ_BY_GROUP_TYPE_REQ with non-grouping UUID (0x2803) -> ATT_ERR_UNSUPPORTED_GROUP_TYPE (0x10)
    let _ = gatt.handle_acl_pdu(
        2,
        &wrap_att(&[ATT_READ_BY_GROUP_TYPE_REQ, 0x01, 0x00, 0xff, 0xff, 0x03, 0x28]),
        &mut rsp,
        &mut ntf,
    );
    assert_eq!(rsp[4], ATT_ERROR_RSP);
    assert_eq!(rsp[8], ATT_ERR_UNSUPPORTED_GROUP_TYPE);

    // Secondary Service (0x2801) is a valid grouping type -> ATT_ERR_ATTRIBUTE_NOT_FOUND (0x0a)
    let _ = gatt.handle_acl_pdu(
        2,
        &wrap_att(&[ATT_READ_BY_GROUP_TYPE_REQ, 0x01, 0x00, 0xff, 0xff, 0x01, 0x28]),
        &mut rsp,
        &mut ntf,
    );
    assert_eq!(rsp[4], ATT_ERROR_RSP);
    assert_eq!(rsp[8], ATT_ERR_ATTRIBUTE_NOT_FOUND);

    // 6. openmac_ble_gatt_notify returns -1 when disconnected
    let rc = unsafe { openmac_ble_gatt_notify(c"hello".as_ptr()) };
    assert_eq!(rc, -1);
}
