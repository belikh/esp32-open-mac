use openmac_p2p::{
    encode_attr, encode_p2p_action, encode_p2p_ie, encode_p2p_ies, find_p2p_ies, parse_attr,
    parse_p2p_action, parse_p2p_action_reassembled, parse_p2p_ie, reassemble_p2p_ies,
    resolve_go_role, select_common_channel, AttrIter, ChannelList, DeviceInfo, DeviceType,
    GoNegConfig, GoNegEvent, GoNegFsm, GoNegResponse, GoNegState, GroupEntry, GroupId, GroupInfo,
    GroupOwnerIntent, GroupTable, ListenChannel, OperatingChannel, P2pActionSubtype, P2pAttr,
    P2pCapability, P2pClientInfoDescriptor, P2pConfigTimeout, P2pError, P2pRole, P2pStatus,
    PeerEntry, PeerRole, PeerTable, P2P_ATTR_CAPABILITY, P2P_ATTR_DEVICE_ID,
    P2P_ATTR_GROUP_OWNER_INTENT, P2P_ATTR_STATUS, P2P_IE_MAX_PAYLOAD_LEN,
};

const TEST_MAC_A: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];
const TEST_MAC_B: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x02];
const TEST_MAC_C: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x03];
const TEST_IF_A: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x01, 0x01];
const TEST_IF_B: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x01, 0x02];
const WPS_OUI: [u8; 4] = [0x00, 0x50, 0xF2, 0x04];

fn sample_channel_list(channels: &[u8]) -> ChannelList {
    let mut list = ChannelList {
        country: [b'A', b'U', 0x04],
        ..ChannelList::default()
    };
    list.push_entry(81, channels).unwrap();
    list
}

fn sample_go_config(intent: u8, tie_breaker: bool, channels: &[u8]) -> GoNegConfig {
    GoNegConfig {
        local_device_addr: TEST_MAC_A,
        local_intended_addr: TEST_IF_A,
        go_intent: GroupOwnerIntent::new(intent, tie_breaker).unwrap(),
        config_timeout: P2pConfigTimeout {
            go_config_timeout: 100,
            client_config_timeout: 20,
        },
        operating_channel: OperatingChannel {
            country: [b'A', b'U', 0x04],
            operating_class: 81,
            channel: 6,
        },
        channel_list: sample_channel_list(channels),
        group_id: Some(GroupId::new(TEST_MAC_A, b"DIRECT-AB-test").unwrap()),
        timeout_ms: 5000,
    }
}

#[test]
fn roundtrip_all_typed_attributes() {
    let mut channels = ChannelList {
        country: [b'A', b'U', 0x04],
        ..ChannelList::default()
    };
    channels.push_entry(81, &[1, 6, 11]).unwrap();
    channels.push_entry(115, &[36, 40, 44, 48]).unwrap();

    let mut dev_info = DeviceInfo {
        device_addr: TEST_MAC_A,
        config_methods: 0x0080,
        primary_device_type: DeviceType {
            category: 10,
            oui: WPS_OUI,
            sub_category: 1,
        },
        secondary_count: 1,
        ..DeviceInfo::default()
    };
    dev_info.secondary_device_types[0] = DeviceType {
        category: 6,
        oui: WPS_OUI,
        sub_category: 2,
    };
    dev_info.set_device_name(b"openmac-peer").unwrap();

    let mut client = P2pClientInfoDescriptor {
        device_addr: TEST_MAC_B,
        interface_addr: TEST_IF_B,
        device_caps: P2pCapability::DEV_CAP_SERVICE_DISCOVERY,
        config_methods: 0x0008,
        primary_device_type: DeviceType {
            category: 1,
            oui: WPS_OUI,
            sub_category: 1,
        },
        ..P2pClientInfoDescriptor::default()
    };
    client.set_device_name(b"client-1").unwrap();
    let mut group_info = GroupInfo::default();
    group_info.push_client(client).unwrap();

    let attrs = [
        P2pAttr::Status(P2pStatus::FailNoCommonChannels),
        P2pAttr::MinorReasonCode(3),
        P2pAttr::Capability(P2pCapability {
            device_caps: P2pCapability::DEV_CAP_CONCURRENT_OP
                | P2pCapability::DEV_CAP_INVITATION_PROC,
            group_caps: P2pCapability::GROUP_CAP_GROUP_OWNER
                | P2pCapability::GROUP_CAP_PERSISTENT_GROUP,
        }),
        P2pAttr::DeviceId(TEST_MAC_A),
        P2pAttr::GroupOwnerIntent(GroupOwnerIntent::new(7, true).unwrap()),
        P2pAttr::ConfigurationTimeout(P2pConfigTimeout {
            go_config_timeout: 50,
            client_config_timeout: 30,
        }),
        P2pAttr::ListenChannel(ListenChannel {
            country: [b'A', b'U', 0x04],
            operating_class: 81,
            channel: 1,
        }),
        P2pAttr::IntendedInterfaceAddress(TEST_IF_A),
        P2pAttr::ChannelList(channels),
        P2pAttr::DeviceInfo(dev_info),
        P2pAttr::GroupInfo(group_info),
        P2pAttr::GroupId(GroupId::new(TEST_MAC_A, b"DIRECT-XY-demo").unwrap()),
        P2pAttr::OperatingChannel(OperatingChannel {
            country: [b'A', b'U', 0x04],
            operating_class: 81,
            channel: 6,
        }),
    ];

    let mut stream = [0u8; 512];
    let mut offset = 0usize;
    for attr in &attrs {
        let mut single = [0u8; 256];
        let n = encode_attr(attr, &mut single).unwrap();
        let raw = AttrIter::new(&single[..n]).next().unwrap().unwrap();
        let decoded = parse_attr(raw).unwrap();
        assert_eq!(&decoded, attr);
        stream[offset..offset + n].copy_from_slice(&single[..n]);
        offset += n;
    }

    let decoded_all: Vec<P2pAttr> = AttrIter::new(&stream[..offset])
        .map(|r| parse_attr(r.unwrap()).unwrap())
        .collect();
    assert_eq!(decoded_all.len(), attrs.len());
    assert_eq!(decoded_all.as_slice(), &attrs);
}

#[test]
fn attribute_parser_rejects_malformed_inputs() {
    assert_eq!(
        GroupOwnerIntent::new(16, false),
        Err(P2pError::InvalidGoIntent(16))
    );
    assert_eq!(
        GroupOwnerIntent::from_byte(0x20),
        Err(P2pError::InvalidGoIntent(16))
    );

    let bad_status = [P2P_ATTR_STATUS, 2, 0, 0, 0];
    let raw = AttrIter::new(&bad_status).next().unwrap().unwrap();
    assert_eq!(
        parse_attr(raw),
        Err(P2pError::InvalidAttributeLength {
            id: P2P_ATTR_STATUS,
            len: 2
        })
    );

    let bad_cap = [P2P_ATTR_CAPABILITY, 1, 0, 0x01];
    let raw = AttrIter::new(&bad_cap).next().unwrap().unwrap();
    assert_eq!(
        parse_attr(raw),
        Err(P2pError::InvalidAttributeLength {
            id: P2P_ATTR_CAPABILITY,
            len: 1
        })
    );

    let bad_mac = [P2P_ATTR_DEVICE_ID, 5, 0, 1, 2, 3, 4, 5];
    let raw = AttrIter::new(&bad_mac).next().unwrap().unwrap();
    assert_eq!(
        parse_attr(raw),
        Err(P2pError::InvalidAttributeLength {
            id: P2P_ATTR_DEVICE_ID,
            len: 5
        })
    );

    let bad_goi = [P2P_ATTR_GROUP_OWNER_INTENT, 1, 0, 0xFE];
    let raw = AttrIter::new(&bad_goi).next().unwrap().unwrap();
    assert_eq!(parse_attr(raw), Err(P2pError::InvalidGoIntent(127)));

    // Truncated TLV header and length overflow
    assert_eq!(
        AttrIter::new(&[0x00, 0x01]).next(),
        Some(Err(P2pError::Truncated))
    );
    assert_eq!(
        AttrIter::new(&[0x00, 0xFF, 0xFF, 0x01]).next(),
        Some(Err(P2pError::Truncated))
    );
    assert_eq!(
        GroupId::new(TEST_MAC_A, &[b'a'; 33]),
        Err(P2pError::InvalidSsidLength(33))
    );

    // BufferTooSmall must leave caller buffer completely untouched.
    let mut short_buf = [0xAAu8; 5]; // >= 3-byte TLV header, < 9-byte DeviceId attr
    assert_eq!(
        encode_attr(&P2pAttr::DeviceId(TEST_MAC_A), &mut short_buf),
        Err(P2pError::BufferTooSmall)
    );
    assert_eq!(short_buf, [0xAAu8; 5]);
}

#[test]
fn vendor_ie_single_fragmented_and_mixed_stream() {
    let payload = [0x00, 0x01, 0x00, 0x00, 0x01, 0x01, 0x00, 0x02];
    let mut ie = [0u8; 32];
    let n = encode_p2p_ie(&payload, &mut ie).unwrap();
    assert_eq!(parse_p2p_ie(&ie[..n]).unwrap(), &payload);

    // Wrong element ID and wrong OUI
    let mut bad = ie;
    bad[0] = 0x30;
    assert_eq!(parse_p2p_ie(&bad[..n]), Err(P2pError::InvalidElementId(0x30)));
    bad = ie;
    bad[5] = 0x10;
    assert_eq!(parse_p2p_ie(&bad[..n]), Err(P2pError::InvalidOui));

    // Fragmentation across two Vendor IEs (> 251 bytes)
    let large: Vec<u8> = (0u8..=255).chain(0u8..44).collect();
    assert!(large.len() > P2P_IE_MAX_PAYLOAD_LEN);
    let mut encoded = [0u8; 400];
    let enc_len = encode_p2p_ies(&large, &mut encoded).unwrap();
    assert_eq!(find_p2p_ies(&encoded[..enc_len]).count(), 2);

    let mut reassembled = [0u8; 400];
    let got_len = reassemble_p2p_ies(&encoded[..enc_len], &mut reassembled).unwrap();
    assert_eq!(&reassembled[..got_len], large.as_slice());

    // Stream with an unrelated IE (SSID) before a P2P IE
    let mut mixed = vec![0x00, 0x04, b't', b'e', b's', b't'];
    mixed.extend_from_slice(&ie[..n]);
    let got_len = reassemble_p2p_ies(&mixed, &mut reassembled).unwrap();
    assert_eq!(&reassembled[..got_len], &payload);

    // No P2P IE present
    assert_eq!(
        reassemble_p2p_ies(&[0x00, 0x02, b'h', b'i'], &mut reassembled),
        Err(P2pError::NotFound)
    );
}

#[test]
fn action_frame_all_subtypes_and_truncation_sweep() {
    let subtypes = [
        P2pActionSubtype::GoNegotiationRequest,
        P2pActionSubtype::GoNegotiationResponse,
        P2pActionSubtype::GoNegotiationConfirmation,
        P2pActionSubtype::InvitationRequest,
        P2pActionSubtype::InvitationResponse,
        P2pActionSubtype::DeviceDiscoverabilityRequest,
        P2pActionSubtype::DeviceDiscoverabilityResponse,
        P2pActionSubtype::ProvisionDiscoveryRequest,
        P2pActionSubtype::ProvisionDiscoveryResponse,
    ];

    let mut attrs = [0u8; 16];
    let mut alen = 0usize;
    alen += encode_attr(&P2pAttr::Status(P2pStatus::Success), &mut attrs[alen..]).unwrap();
    alen += encode_attr(&P2pAttr::DeviceId(TEST_MAC_A), &mut attrs[alen..]).unwrap();

    for (i, subtype) in subtypes.iter().enumerate() {
        let mut frame = [0u8; 128];
        let flen = encode_p2p_action(*subtype, i as u8 + 1, &attrs[..alen], &mut frame).unwrap();

        let parsed = parse_p2p_action(&frame[..flen]).unwrap();
        assert_eq!(parsed.subtype, *subtype);
        assert_eq!(parsed.dialog_token, i as u8 + 1);

        let mut out_attrs = [0u8; 64];
        let (st, tok, n) = parse_p2p_action_reassembled(&frame[..flen], &mut out_attrs).unwrap();
        assert_eq!(st, *subtype);
        assert_eq!(tok, i as u8 + 1);
        assert_eq!(&out_attrs[..n], &attrs[..alen]);

        // Exhaustive truncation sweep: no panics at any cut length.
        for cut in 0..flen {
            let _ = parse_p2p_action(&frame[..cut]);
            let _ = parse_p2p_action_reassembled(&frame[..cut], &mut out_attrs);
        }
    }

    assert_eq!(
        parse_p2p_action(&[0x04, 0x09, 0x50, 0x6F, 0x9A, 0x09, 0x09, 0x01]),
        Err(P2pError::InvalidSubtype(9))
    );
    assert_eq!(
        parse_p2p_action(&[0x05, 0x09, 0x50, 0x6F, 0x9A, 0x09, 0x00, 0x01]),
        Err(P2pError::InvalidActionHeader)
    );
}

#[test]
fn go_negotiation_role_resolution_and_fsm() {
    let i7_0 = GroupOwnerIntent::new(7, false).unwrap();
    let i7_1 = GroupOwnerIntent::new(7, true).unwrap();
    let i10_0 = GroupOwnerIntent::new(10, false).unwrap();
    let i15_0 = GroupOwnerIntent::new(15, false).unwrap();
    let i15_1 = GroupOwnerIntent::new(15, true).unwrap();

    assert_eq!(resolve_go_role(i10_0, i7_0), Ok(P2pRole::GroupOwner));
    assert_eq!(resolve_go_role(i7_0, i10_0), Ok(P2pRole::Client));
    assert_eq!(resolve_go_role(i7_1, i7_0), Ok(P2pRole::GroupOwner));
    assert_eq!(resolve_go_role(i7_0, i7_1), Ok(P2pRole::Client));
    assert_eq!(resolve_go_role(i7_0, i7_0), Err(P2pStatus::FailInvalidParams));
    assert_eq!(resolve_go_role(i15_0, i15_1), Err(P2pStatus::FailBothIntent15));

    // Common channel selection
    let local_ch = sample_channel_list(&[1, 6, 11]);
    let peer_ch = sample_channel_list(&[6, 11]);
    assert_eq!(select_common_channel(&local_ch, &peer_ch).unwrap().channel, 6);
    assert_eq!(select_common_channel(&local_ch, &sample_channel_list(&[13])), None);

    // Full Requester/Responder handshake (equal intent, tie-breaker flipped by responder)
    let mut req_fsm = GoNegFsm::new(sample_go_config(7, false, &[1, 6, 11]));
    let mut resp_cfg = sample_go_config(7, false, &[6, 11]);
    resp_cfg.local_device_addr = TEST_MAC_B;
    resp_cfg.local_intended_addr = TEST_IF_B;
    resp_cfg.group_id = Some(GroupId::new(TEST_MAC_B, b"DIRECT-BA-resp").unwrap());
    let mut resp_fsm = GoNegFsm::new(resp_cfg);

    let ev1 = req_fsm.start_request(TEST_MAC_B, 42, 1000).unwrap();
    assert_eq!(ev1, GoNegEvent::SendRequest { dialog_token: 42 });

    let ev2 = resp_fsm
        .on_rx_request(
            TEST_MAC_A,
            42,
            i7_0,
            TEST_IF_A,
            &sample_channel_list(&[1, 6, 11]),
            1010,
        )
        .unwrap();
    let op_ch = match ev2 {
        GoNegEvent::SendResponse {
            status: P2pStatus::Success,
            role: Some(P2pRole::GroupOwner),
            operating_channel: Some(ch),
            ..
        } => ch,
        other => panic!("unexpected responder event: {other:?}"),
    };
    assert_eq!(op_ch.channel, 6);

    // Dialog token mismatch must be rejected
    assert_eq!(
        req_fsm.on_rx_response(&GoNegResponse {
            peer_addr: TEST_MAC_B,
            dialog_token: 99,
            status: P2pStatus::Success,
            peer_intent: i7_1,
            peer_intended_addr: TEST_IF_B,
            operating_channel: op_ch,
            group_id: None,
        }),
        Err(P2pError::DialogTokenMismatch)
    );

    let ev3 = req_fsm
        .on_rx_response(&GoNegResponse {
            peer_addr: TEST_MAC_B,
            dialog_token: 42,
            status: P2pStatus::Success,
            peer_intent: i7_1,
            peer_intended_addr: TEST_IF_B,
            operating_channel: op_ch,
            group_id: resp_cfg.group_id,
        })
        .unwrap();
    assert_eq!(
        ev3,
        GoNegEvent::SendConfirmation {
            dialog_token: 42,
            status: P2pStatus::Success,
            role: Some(P2pRole::Client),
            operating_channel: Some(op_ch),
        }
    );

    let ev4 = resp_fsm
        .on_rx_confirmation(TEST_MAC_A, 42, P2pStatus::Success, None)
        .unwrap();
    assert_eq!(
        ev4,
        GoNegEvent::Completed {
            role: P2pRole::GroupOwner,
            operating_channel: op_ch,
            peer_intended_addr: TEST_IF_A,
            group_id: resp_cfg.group_id,
        }
    );

    // Timeout handling
    req_fsm.reset();
    req_fsm.start_request(TEST_MAC_B, 1, 100).unwrap();
    assert_eq!(req_fsm.poll_timeout(5099), Ok(()));
    assert_eq!(req_fsm.poll_timeout(5100), Err(P2pError::Timeout));
    assert!(matches!(req_fsm.state(), GoNegState::Failed { .. }));
}

#[test]
fn peer_and_group_tables_bounds_and_expiry() {
    let mut peers: PeerTable<2> = PeerTable::new();
    let mut a = PeerEntry::new(TEST_MAC_A, 1000);
    a.set_device_name(b"node-a").unwrap();
    a.role = PeerRole::GroupOwner;
    let b = PeerEntry::new(TEST_MAC_B, 3000);
    let c = PeerEntry::new(TEST_MAC_C, 4000);

    peers.upsert(a).unwrap();
    peers.upsert(b).unwrap();
    assert_eq!(peers.len(), 2);
    assert_eq!(peers.upsert(c), Err(P2pError::TableFull));

    // Update existing succeeds even when full
    let mut a_upd = a;
    a_upd.rssi = -55;
    peers.upsert(a_upd).unwrap();
    assert_eq!(peers.get(&TEST_MAC_A).unwrap().rssi, -55);

    // Expire peers older than 2000 ms at now = 4000 ms (removes A at 1000, keeps B at 3000)
    assert_eq!(peers.prune_expired(4000, 2000), 1);
    assert!(peers.get(&TEST_MAC_A).is_none());
    assert!(peers.get(&TEST_MAC_B).is_some());
    assert!(peers.remove(&TEST_MAC_B).is_some());
    assert!(peers.is_empty());

    // Group table bounds & client limits
    let mut groups: GroupTable<1, 2> = GroupTable::new();
    let gid = GroupId::new(TEST_MAC_A, b"DIRECT-G1").unwrap();
    let op_ch = OperatingChannel {
        country: [b'A', b'U', 0x04],
        operating_class: 81,
        channel: 1,
    };
    let mut entry = GroupEntry::new(gid, TEST_IF_A, op_ch, 1000);
    entry.add_client(TEST_MAC_B).unwrap();
    entry.add_client(TEST_MAC_B).unwrap(); // idempotent
    entry.add_client(TEST_MAC_C).unwrap();
    assert_eq!(entry.client_count(), 2);
    assert_eq!(entry.add_client(TEST_IF_B), Err(P2pError::TableFull));
    assert!(entry.remove_client(&TEST_MAC_B));
    assert_eq!(entry.client_count(), 1);

    groups.upsert(entry).unwrap();
    let gid2 = GroupId::new(TEST_MAC_B, b"DIRECT-G2").unwrap();
    assert_eq!(
        groups.upsert(GroupEntry::new(gid2, TEST_IF_B, op_ch, 1000)),
        Err(P2pError::TableFull)
    );
    assert_eq!(groups.prune_expired(6000, 4000), 1);
    assert!(groups.is_empty());
}
