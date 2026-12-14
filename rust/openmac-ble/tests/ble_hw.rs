//! Host unit tests for ESP32-S3 RW-BLE 5.0 Exchange Memory, EMI MMU, and ADV packing.

use core::mem::size_of;
use openmac_ble::{
    build_adv_ad_payload, cs_em_ptr_words, decode_em_base, em_base_reg, encode_em_base,
    pack_adv_txph, pack_et_entry, parse_ad_name, parse_legacy_adv_rx, rxdesc_em_offset,
    txdesc_em_offset, BleScanEntry, ControlStruct, EtEntry, RxDesc, TxDesc, BLE_ADV_MAX_PAYLOAD,
    BLE_PDU_ADV_NONCONN_IND, CS_FORMAT_LDC_ADV, MAX_SCAN_NAME_LEN,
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

    // Oversized name truncates cleanly to 31 bytes total
    let long_len = build_adv_ad_payload(b"0123456789012345678901234567890123456789", &mut buf);
    assert_eq!(long_len, BLE_ADV_MAX_PAYLOAD);
    assert_eq!(buf[3], 27); // 1 type byte + 26 name bytes
    assert_eq!(buf[4], 0x09);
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
