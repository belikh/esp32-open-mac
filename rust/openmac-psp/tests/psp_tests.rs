use openmac_psp::{
    encode_ibss_beacon, encode_ibss_data_header, encode_sony_ie, find_sony_ie,
    parse_ibss_beacon, parse_ibss_data_header, parse_sony_ie, IbssBeacon, IeIter, PeerEntry,
    PeerTable, ProductCode, PspError, PspIeFlags, PspIeType, PspMode, PspSsid, PspVendorIe,
    RoomName, WifiHeader, CAP_IBSS, CAP_SHORT_PREAMBLE, FC_SUBTYPE_BEACON, FC_TYPE_MGMT,
};

const PEER_MAC_1: [u8; 6] = [0x02, 0x01, 0x4A, 0x00, 0x00, 0x01];
const PEER_MAC_2: [u8; 6] = [0x02, 0x01, 0x4A, 0x00, 0x00, 0x02];
const BSSID: [u8; 6] = [0x02, 0x01, 0x4A, 0xAA, 0xBB, 0xCC];
const BCAST_MAC: [u8; 6] = [0xFF; 6];

#[test]
fn ssid_round_trip_and_validation() {
    let raw = b"PSP_AULUS10041Lobby1";
    let ssid = PspSsid::parse(raw).unwrap();
    assert_eq!(ssid.mode, PspMode::AdHoc);
    assert_eq!(ssid.product_code.as_bytes(), b"ULUS10041");
    assert_eq!(ssid.room_name.as_bytes(), b"Lobby1");

    let mut out = [0u8; 32];
    let n = ssid.encode(&mut out).unwrap();
    assert_eq!(&out[..n], raw);

    // System prefix with empty room name.
    let sys = PspSsid::parse(b"PSP_SULES00125").unwrap();
    assert_eq!(sys.mode, PspMode::System);
    assert!(sys.room_name.is_empty());

    // Invalid prefix, short SSID, and bad product code.
    assert_eq!(PspSsid::parse(b"NOTPSP_1234567"), Err(PspError::NotPspFrame));
    assert_eq!(PspSsid::parse(b"PSP_A123"), Err(PspError::NotPspFrame));
    assert_eq!(
        PspSsid::parse(b"PSP_AULUS-0041"),
        Err(PspError::InvalidProductCode)
    );
}

#[test]
fn sony_ie_round_trip_and_rejection() {
    let ie = PspVendorIe {
        ie_type: PspIeType::Beacon,
        version: 1,
        flags: PspIeFlags(PspIeFlags::HOSTING | PspIeFlags::IN_GAME),
        channel: 1,
        product_code: ProductCode::parse(b"NPJH50043").unwrap(),
        peer_count: 2,
        max_peers: 4,
        room_name: RoomName::parse(b"Quest01").unwrap(),
    };

    let mut buf = [0u8; 64];
    let n = encode_sony_ie(&ie, &mut buf).unwrap();
    let parsed = parse_sony_ie(&buf[..n]).unwrap();
    assert_eq!(parsed, ie);
    assert!(parsed.flags.is_hosting());
    assert!(!parsed.flags.is_locked());
    assert!(parsed.flags.in_game());

    for cut in 0..n {
        assert!(parse_sony_ie(&buf[..cut]).is_err());
    }

    let mut bad = buf;
    bad[2] = 0xFF;
    assert_eq!(parse_sony_ie(&bad[..n]), Err(PspError::NotPspFrame));

    let mut bad = buf;
    bad[8] = 15;
    assert_eq!(parse_sony_ie(&bad[..n]), Err(PspError::InvalidChannel));

    let mut bad = buf;
    bad[18] = 5; // peer_count > max_peers
    assert_eq!(
        parse_sony_ie(&bad[..n]),
        Err(PspError::InvalidFieldValue)
    );
}

#[test]
fn ibss_beacon_and_data_framing() {
    let ssid = PspSsid::parse(b"PSP_AULUS10041Room7").unwrap();
    let vendor_ie = PspVendorIe {
        ie_type: PspIeType::Beacon,
        version: 1,
        flags: PspIeFlags(PspIeFlags::HOSTING),
        channel: 6,
        product_code: ssid.product_code,
        peer_count: 1,
        max_peers: 8,
        room_name: ssid.room_name,
    };
    let beacon = IbssBeacon {
        header: WifiHeader {
            frame_control: WifiHeader::make_frame_control(FC_TYPE_MGMT, FC_SUBTYPE_BEACON, 0),
            duration_us: 0,
            addr1: BCAST_MAC,
            addr2: PEER_MAC_1,
            addr3: BSSID,
            seq_ctrl: 0x0010,
        },
        timestamp_us: 123_456,
        beacon_interval_tu: 100,
        capability: CAP_IBSS | CAP_SHORT_PREAMBLE,
        ssid,
        vendor_ie: Some(vendor_ie),
    };

    let mut buf = [0u8; 160];
    let n = encode_ibss_beacon(&beacon, &mut buf).unwrap();
    let parsed = parse_ibss_beacon(&buf[..n]).unwrap();
    assert_eq!(parsed, beacon);

    // Every truncated prefix must fail cleanly, except the exact boundary
    // right after the SSID IE where the optional vendor IE is simply absent.
    let ssid_only_len = 24 + 12 + 2 + b"PSP_AULUS10041Room7".len();
    for cut in 0..n {
        if cut == ssid_only_len {
            let ssid_only = parse_ibss_beacon(&buf[..cut]).unwrap();
            assert!(ssid_only.vendor_ie.is_none());
        } else {
            assert!(parse_ibss_beacon(&buf[..cut]).is_err());
        }
    }

    // Missing IBSS capability bit must be rejected.
    let mut bad = buf;
    bad[34] &= !(CAP_IBSS as u8);
    assert_eq!(parse_ibss_beacon(&bad[..n]), Err(PspError::NotIbssFrame));

    // IBSS data header round-trip.
    let mut data_buf = [0u8; 40];
    let hdr_len =
        encode_ibss_data_header(PEER_MAC_2, PEER_MAC_1, BSSID, 0x0030, 100, &mut data_buf).unwrap();
    data_buf[hdr_len..hdr_len + 4].copy_from_slice(b"test");
    let (hdr, body) = parse_ibss_data_header(&data_buf[..hdr_len + 4]).unwrap();
    assert!(hdr.is_ibss_ds_flags());
    assert_eq!(hdr.addr1, PEER_MAC_2);
    assert_eq!(hdr.addr2, PEER_MAC_1);
    assert_eq!(hdr.addr3, BSSID);
    assert_eq!(body, b"test");

    // Setting ToDS bit must cause rejection.
    data_buf[1] |= 0x01;
    assert_eq!(
        parse_ibss_data_header(&data_buf[..hdr_len + 4]),
        Err(PspError::NotIbssFrame)
    );
}

#[test]
fn ie_iter_rejects_truncated_chain() {
    let mut iter = IeIter::new(&[0xDD, 0x10, 0x00, 0x01]);
    assert_eq!(iter.next(), Some(Err(PspError::Truncated)));
    assert_eq!(iter.next(), None);

    assert_eq!(find_sony_ie(&[0xDD, 0x10, 0x00]), Err(PspError::Truncated));
}

#[test]
fn peer_table_upsert_filter_capacity_and_expiry() {
    let code = ProductCode::parse(b"ULUS10041").unwrap();
    let room = RoomName::parse(b"Room1").unwrap();
    let mut table: PeerTable<2> = PeerTable::new();

    let p1 = PeerEntry {
        mac: PEER_MAC_1,
        bssid: BSSID,
        product_code: code,
        room_name: room,
        channel: 1,
        rssi_dbm: -45,
        flags: PspIeFlags(PspIeFlags::HOSTING),
        last_seen_ms: 100,
    };
    let p2 = PeerEntry {
        mac: PEER_MAC_2,
        last_seen_ms: 500,
        ..p1
    };
    let p3 = PeerEntry {
        mac: [0x02, 0x01, 0x4A, 0x00, 0x00, 0x03],
        last_seen_ms: 600,
        ..p1
    };

    table.upsert(p1).unwrap();
    table.upsert(p2).unwrap();
    assert_eq!(table.len(), 2);
    assert_eq!(table.count_in_room(code, room), 2);
    assert_eq!(table.upsert(p3), Err(PspError::TableFull));

    // Expire p1 only.
    assert_eq!(table.expire(1_200, 1_000), 1);
    assert_eq!(table.len(), 1);
    assert!(table.find(&PEER_MAC_1).is_none());
    assert!(table.find(&PEER_MAC_2).is_some());

    // Invalid channel rejected.
    let bad = PeerEntry { channel: 0, ..p3 };
    assert_eq!(table.upsert(bad), Err(PspError::InvalidChannel));
}
