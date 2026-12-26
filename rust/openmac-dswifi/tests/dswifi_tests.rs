use openmac_dswifi::{
    encode_client_reply_frame, encode_host_mp_frame, encode_nintendo_ie, find_nintendo_ie,
    parse_client_reply_frame, parse_host_mp_frame, parse_nintendo_ie, BeaconFlags, BeaconSync,
    ClientReplyFrame, ClientTable, DsChannel, DsWifiError, GameId, HostMpFrame, NintendoBeaconIe,
    PlayerSlots, RoomTable, WifiFrameHeader, DS_CHANNELS, DS_CLIENT_REPLY_ADDR,
    DS_HOST_BROADCAST_ADDR, FC_SUBTYPE_DATA, FC_TYPE_DATA,
};

const HOST_MAC: [u8; 6] = [0x02, 0x09, 0xBF, 0x00, 0x00, 0x01];
const CLIENT_MAC_1: [u8; 6] = [0x02, 0x09, 0xBF, 0x00, 0x00, 0x11];
const CLIENT_MAC_2: [u8; 6] = [0x02, 0x09, 0xBF, 0x00, 0x00, 0x12];

#[test]
fn channel_mapping_and_rotation() {
    assert_eq!(DS_CHANNELS.len(), 3);
    assert_eq!(DsChannel::from_number(1), Ok(DsChannel::Ch1));
    assert_eq!(DsChannel::from_number(7), Ok(DsChannel::Ch7));
    assert_eq!(DsChannel::from_number(13), Ok(DsChannel::Ch13));
    assert_eq!(DsChannel::from_number(6), Err(DsWifiError::InvalidChannel));
    assert_eq!(DsChannel::Ch1.frequency_mhz(), 2412);
    assert_eq!(DsChannel::Ch7.frequency_mhz(), 2442);
    assert_eq!(DsChannel::Ch13.frequency_mhz(), 2472);
    assert_eq!(DsChannel::Ch1.next(), DsChannel::Ch7);
    assert_eq!(DsChannel::Ch7.next(), DsChannel::Ch13);
    assert_eq!(DsChannel::Ch13.next(), DsChannel::Ch1);
}

#[test]
fn nintendo_ie_round_trip_and_scan() {
    let mut slots = PlayerSlots::EMPTY;
    slots.set(0).unwrap();
    slots.set(2).unwrap();
    assert_eq!(slots.count(), 2);
    assert_eq!(slots.first_free_client_slot(4), Some(1));

    let ie = NintendoBeaconIe {
        game_id: GameId::PICTOCHAT,
        stream_code: 0x1234,
        cmd_data_size: 64,
        reply_data_size: 32,
        flags: BeaconFlags(BeaconFlags::ENTRY_PERMITTED | BeaconFlags::PICTOCHAT),
        max_players: 16,
        player_slots: slots,
        host_name: b"Room A",
    };

    let mut buf = [0u8; 64];
    // Prepend a dummy SSID IE (tag 0, len 2).
    buf[0..4].copy_from_slice(&[0x00, 0x02, b'D', b'S']);
    let written = encode_nintendo_ie(&ie, &mut buf[4..]).unwrap();
    let parsed = parse_nintendo_ie(&buf[4..4 + written]).unwrap();
    assert_eq!(parsed, ie);
    assert!(parsed.flags.entry_permitted());
    assert!(parsed.flags.is_pictochat());
    assert!(!parsed.flags.in_game());

    let found = find_nintendo_ie(&buf[..4 + written]).unwrap();
    assert_eq!(found, ie);
}

#[test]
fn nintendo_ie_rejects_truncated_and_malformed() {
    let ie = NintendoBeaconIe {
        game_id: GameId::new(*b"ABCD"),
        stream_code: 1,
        cmd_data_size: 16,
        reply_data_size: 8,
        flags: BeaconFlags(BeaconFlags::ENTRY_PERMITTED),
        max_players: 4,
        player_slots: PlayerSlots(1),
        host_name: b"Host",
    };
    let mut buf = [0u8; 64];
    let len = encode_nintendo_ie(&ie, &mut buf).unwrap();

    // Every truncated prefix must return an error cleanly.
    for cut in 0..len {
        assert!(parse_nintendo_ie(&buf[..cut]).is_err());
    }

    // Wrong tag ID.
    let mut bad = buf;
    bad[0] = 0x01;
    assert_eq!(parse_nintendo_ie(&bad[..len]), Err(DsWifiError::NotDsFrame));

    // Wrong OUI.
    let mut bad = buf;
    bad[2] = 0xFF;
    assert_eq!(parse_nintendo_ie(&bad[..len]), Err(DsWifiError::NotDsFrame));

    // Out-of-range max players.
    let mut bad = buf;
    bad[17] = 17;
    assert_eq!(
        parse_nintendo_ie(&bad[..len]),
        Err(DsWifiError::InvalidFieldValue)
    );
}

#[test]
fn host_and_client_frame_round_trip() {
    let host_hdr = WifiFrameHeader {
        frame_control: WifiFrameHeader::make_frame_control(FC_TYPE_DATA, FC_SUBTYPE_DATA, 0x00),
        duration_us: 1200,
        addr1: DS_HOST_BROADCAST_ADDR,
        addr2: HOST_MAC,
        addr3: HOST_MAC,
        seq_ctrl: 0x0010,
    };
    let host_frame = HostMpFrame {
        header: host_hdr,
        flags: 0x01,
        aid_mask: 0b0000_0110,
        seq_id: 0x0042,
        payload: b"ping-ds",
    };
    let mut buf = [0u8; 128];
    let n = encode_host_mp_frame(&host_frame, &mut buf).unwrap();
    let decoded = parse_host_mp_frame(&buf[..n]).unwrap();
    assert_eq!(decoded, host_frame);

    for cut in 0..n {
        assert!(parse_host_mp_frame(&buf[..cut]).is_err());
    }
    // Unexpected trailing byte must be rejected.
    buf[n] = 0xEE;
    assert_eq!(
        parse_host_mp_frame(&buf[..n + 1]),
        Err(DsWifiError::InvalidPayloadLength)
    );

    let client_hdr = WifiFrameHeader {
        frame_control: WifiFrameHeader::make_frame_control(FC_TYPE_DATA, FC_SUBTYPE_DATA, 0x00),
        duration_us: 400,
        addr1: DS_CLIENT_REPLY_ADDR,
        addr2: CLIENT_MAC_1,
        addr3: HOST_MAC,
        seq_ctrl: 0x0020,
    };
    let client_frame = ClientReplyFrame {
        header: client_hdr,
        flags: 0x00,
        aid: 1,
        payload: b"pong",
    };
    let n = encode_client_reply_frame(&client_frame, &mut buf).unwrap();
    let decoded = parse_client_reply_frame(&buf[..n]).unwrap();
    assert_eq!(decoded, client_frame);

    for cut in 0..n {
        assert!(parse_client_reply_frame(&buf[..cut]).is_err());
    }
    // Unexpected trailing byte must be rejected.
    buf[n] = 0xEE;
    assert_eq!(
        parse_client_reply_frame(&buf[..n + 1]),
        Err(DsWifiError::InvalidPayloadLength)
    );

    // Invalid AID 0 must be rejected.
    let mut bad = buf;
    bad[25] = 0;
    assert_eq!(
        parse_client_reply_frame(&bad[..n]),
        Err(DsWifiError::InvalidFieldValue)
    );
}

#[test]
fn beacon_sync_room_and_client_tables() {
    let mut sync = BeaconSync::new();
    assert!(!sync.is_synced());
    sync.on_beacon(HOST_MAC, 10_000, 1_000, 100);
    assert!(sync.is_synced());
    assert_eq!(sync.offset_us(), 9_000);
    assert_eq!(sync.estimate_host_tsf_us(2_000), Some(11_000));
    assert!(!sync.is_beacon_lost(100_000, 2));
    assert!(sync.is_beacon_lost(300_000, 2));

    let ie = NintendoBeaconIe {
        game_id: GameId::new(*b"TEST"),
        stream_code: 9,
        cmd_data_size: 32,
        reply_data_size: 16,
        flags: BeaconFlags(BeaconFlags::ENTRY_PERMITTED),
        max_players: 4,
        player_slots: PlayerSlots(1),
        host_name: b"",
    };

    let mut rooms: RoomTable<1> = RoomTable::new();
    rooms
        .upsert(HOST_MAC, DsChannel::Ch7, &ie, -52, 100)
        .unwrap();
    assert_eq!(rooms.len(), 1);
    assert_eq!(
        rooms.upsert(CLIENT_MAC_1, DsChannel::Ch1, &ie, -60, 120),
        Err(DsWifiError::TableFull)
    );
    assert_eq!(rooms.count_by_game(GameId::new(*b"TEST")), 1);
    assert_eq!(rooms.expire(2_500, 1_000), 1);
    assert!(rooms.is_empty());

    let mut clients: ClientTable<2> = ClientTable::new(3).unwrap();
    let aid1 = clients.join_or_refresh(CLIENT_MAC_1, -48, 100).unwrap();
    let aid2 = clients.join_or_refresh(CLIENT_MAC_2, -55, 110).unwrap();
    assert_eq!(aid1, 1);
    assert_eq!(aid2, 2);
    assert_eq!(clients.client_poll_mask(), 0b0110);
    assert_eq!(
        clients.join_or_refresh([0x02, 0x09, 0xBF, 0x00, 0x00, 0x13], -50, 120),
        Err(DsWifiError::TableFull)
    );
    assert_eq!(clients.expire(1_105, 1_000), 1);
    assert_eq!(clients.len(), 1);
    assert!(clients.find_by_aid(1).is_none());
    assert!(clients.find_by_aid(2).is_some());
}
