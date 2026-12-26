use openmac_nan::{
    encode_nan_ie, encode_sdf_action, find_nan_ie, parse_nan_ie, parse_sdf_action,
    parse_sync_beacon, AttrIter, AvailabilityAttr, BloomFilter, ClusterAttr, ClusterElectionFsm,
    ClusterId, DiscoveryMatcher, ElectionEvent, MasterIndicationAttr, MasterRank, NanAttr,
    NanError, NanRole, NdpAttr, NdpEvent, NdpState, NdpStatus, NdpTable, NdpType, SdaAttr,
    SdeaAttr, SdeaControl, ServiceControl, ServiceControlType, ServiceEntry, ServiceId,
    ServiceIdListAttr, ServiceRole, SyncBeacon, DeviceCapabilityAttr, NAN_DEFAULT_CHANNEL_2G,
    NAN_DW_INTERVAL_TU,
};

const TEST_MAC_A: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];
const TEST_MAC_B: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x02];
const TEST_NDI_A: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x01, 0x0A];
const TEST_NDI_B: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x01, 0x0B];
const TEST_SID_1: ServiceId = ServiceId([0x88, 0x69, 0x19, 0x9D, 0x92, 0x09]);
const TEST_SID_2: ServiceId = ServiceId([0x11, 0x22, 0x33, 0x44, 0x55, 0x66]);

#[test]
fn sync_beacon_roundtrip_and_errors() {
    let cluster = ClusterId::from_suffix(0x1234);
    let mi = MasterIndicationAttr {
        master_preference: 2,
        random_factor: 100,
    };
    let ca = ClusterAttr {
        anchor_master_rank: MasterRank::new(2, 100, TEST_MAC_A).to_u64(),
        hop_count: 1,
        anchor_master_beacon_tx_time: 512,
    };

    let mut attrs = [0u8; 64];
    let mut off = mi.encode_tlv(&mut attrs).unwrap();
    off += ca.encode_tlv(&mut attrs[off..]).unwrap();

    let beacon = SyncBeacon {
        cluster_id: cluster,
        timestamp_us: 0x0102_0304_0506_0708,
        beacon_interval_tu: NAN_DW_INTERVAL_TU,
        capability: 0x0401,
        attrs: &attrs[..off],
    };

    let mut buf = [0u8; 128];
    let written = beacon.encode_body(&attrs[..off], &mut buf).unwrap();
    let parsed = parse_sync_beacon(*cluster.as_bytes(), &buf[..written]).unwrap();
    assert_eq!(parsed.cluster_id, cluster);
    assert_eq!(parsed.timestamp_us, 0x0102_0304_0506_0708);
    assert_eq!(parsed.beacon_interval_tu, NAN_DW_INTERVAL_TU);
    assert_eq!(parsed.capability, 0x0401);

    let mut iter = parsed.attr_iter();
    assert_eq!(iter.next(), Some(Ok(NanAttr::MasterIndication(mi))));
    assert_eq!(iter.next(), Some(Ok(NanAttr::Cluster(ca))));
    assert_eq!(iter.next(), None);

    // Invalid cluster prefix rejected.
    assert_eq!(
        parse_sync_beacon(TEST_MAC_A, &buf[..written]),
        Err(NanError::InvalidClusterId)
    );
    // Truncated body rejected.
    assert_eq!(
        parse_sync_beacon(*cluster.as_bytes(), &buf[..8]),
        Err(NanError::Truncated)
    );
    // Missing NAN IE rejected.
    let no_nan_ie = [0u8; 12];
    assert_eq!(
        parse_sync_beacon(*cluster.as_bytes(), &no_nan_ie),
        Err(NanError::NotNanFrame)
    );
}

#[test]
fn nan_ie_find_skips_other_ies() {
    let mut nan_ie = [0u8; 32];
    let mi = MasterIndicationAttr {
        master_preference: 5,
        random_factor: 7,
    };
    let mut attr_buf = [0u8; 8];
    let alen = mi.encode_tlv(&mut attr_buf).unwrap();
    let nan_len = encode_nan_ie(&attr_buf[..alen], &mut nan_ie).unwrap();

    // Prepend an SSID IE (id 0, len 3) and a non-NAN Vendor IE (id 0xDD, len 4).
    let mut ies = [0u8; 64];
    ies[0..5].copy_from_slice(&[0x00, 0x03, b'a', b'b', b'c']);
    ies[5..11].copy_from_slice(&[0xDD, 0x04, 0x00, 0x50, 0xF2, 0x01]);
    ies[11..11 + nan_len].copy_from_slice(&nan_ie[..nan_len]);

    let payload = find_nan_ie(&ies[..11 + nan_len]).unwrap();
    assert_eq!(payload, &attr_buf[..alen]);

    // Direct parse errors.
    assert_eq!(parse_nan_ie(&[0xDD]), Err(NanError::Truncated));
    assert_eq!(
        parse_nan_ie(&[0x00, 0x04, 0, 0, 0, 0]),
        Err(NanError::NotNanFrame)
    );
    assert_eq!(
        parse_nan_ie(&[0xDD, 0x03, 0x50, 0x6F, 0x9A]),
        Err(NanError::Truncated)
    );
    assert_eq!(
        parse_nan_ie(&[0xDD, 0x10, 0x50, 0x6F, 0x9A, 0x13]),
        Err(NanError::Truncated)
    );
    let _ = NAN_DEFAULT_CHANNEL_2G;
}

#[test]
fn sdf_action_roundtrip_and_malformed_rejection() {
    let sda = SdaAttr {
        service_id: TEST_SID_1,
        instance_id: 1,
        requestor_instance_id: 0,
        service_control: ServiceControl::from_flags(
            ServiceControlType::Publish,
            true,
            true,
            true,
            false,
            true,
        ),
        binding_bitmap: Some(0x00AA),
        matching_filter: Some(&[0x03, b'f', b'o', b'o']),
        service_response_filter: Some(&[0x02, 0xFF]),
        service_info: Some(b"hello"),
    };

    let mut attrs = [0u8; 64];
    let alen = sda.encode_tlv(&mut attrs).unwrap();

    let mut frame = [0u8; 80];
    let flen = encode_sdf_action(&attrs[..alen], &mut frame).unwrap();
    assert_eq!(&frame[..6], &[0x04, 0x09, 0x50, 0x6F, 0x9A, 0x13]);

    let body = parse_sdf_action(&frame[..flen]).unwrap();
    let mut it = AttrIter::new(body);
    assert_eq!(it.next(), Some(Ok(NanAttr::Sda(sda))));
    assert_eq!(it.next(), None);

    // Reject truncated and wrong-OUI SDF headers.
    assert_eq!(parse_sdf_action(&frame[..5]), Err(NanError::Truncated));
    let mut bad = frame;
    bad[5] = 0x10;
    assert_eq!(parse_sdf_action(&bad[..flen]), Err(NanError::NotNanFrame));
}

#[test]
fn all_attributes_roundtrip_and_bounds_checks() {
    let mut buf = [0u8; 160];
    let mut off = 0;

    let ids = [TEST_SID_1, TEST_SID_2];
    off += ServiceIdListAttr::encode_tlv(&ids, &mut buf[off..]).unwrap();

    let sdea = SdeaAttr {
        instance_id: 7,
        control: SdeaControl(
            SdeaControl::DATA_PATH_REQUIRED
                | SdeaControl::SECURITY_REQUIRED
                | SdeaControl::QOS_REQUIRED
                | SdeaControl::RANGE_LIMIT_PRESENT
                | SdeaControl::SERVICE_UPDATE_INDICATOR_PRESENT,
        ),
        range_limit: Some((10, 20)),
        service_update_indicator: Some(4),
        service_info: Some(b"ext"),
    };
    off += sdea.encode_tlv(&mut buf[off..]).unwrap();

    let dev_cap = DeviceCapabilityAttr {
        map_id: 1,
        committed_dw_info: 0x0011,
        supported_bands: 0x06,
        operation_mode: 0x02,
        num_antennas: 0x11,
        max_channel_switch_time: 500,
        capabilities: 0x03,
    };
    off += dev_cap.encode_tlv(&mut buf[off..]).unwrap();

    let ndp = NdpAttr {
        dialog_token: 3,
        ndp_type: NdpType::Response,
        status: NdpStatus::Accepted,
        reason_code: 0,
        initiator_ndi: TEST_NDI_A,
        ndp_id: 9,
        ndp_control: NdpAttr::CTRL_CONFIRM_REQUIRED
            | NdpAttr::CTRL_SECURITY_PRESENT
            | NdpAttr::CTRL_PUBLISH_ID_PRESENT
            | NdpAttr::CTRL_RESPONDER_NDI_PRESENT
            | NdpAttr::CTRL_SPECIFIC_INFO_PRESENT,
        publish_id: Some(12),
        responder_ndi: Some(TEST_NDI_B),
        ndp_specific_info: Some(&[0xDE, 0xAD]),
    };
    off += ndp.encode_tlv(&mut buf[off..]).unwrap();

    // Availability with one valid 4-byte entry: len=4 (LE), entry_ctrl=0x0001 (LE), body=[0xAA, 0xBB].
    let avail_entries = [0x04, 0x00, 0x01, 0x00, 0xAA, 0xBB];
    let avail = AvailabilityAttr {
        sequence_id: 5,
        attribute_control: 0x0002,
        raw_entries: &avail_entries,
    };
    off += avail.encode_tlv(&mut buf[off..]).unwrap();

    let mut it = AttrIter::new(&buf[..off]);
    match it.next() {
        Some(Ok(NanAttr::ServiceIdList(list))) => {
            assert_eq!(list.len(), 2);
            let mut sids = list.iter();
            assert_eq!(sids.next(), Some(TEST_SID_1));
            assert_eq!(sids.next(), Some(TEST_SID_2));
            assert_eq!(sids.next(), None);
        }
        other => panic!("expected ServiceIdList, got {other:?}"),
    }
    assert_eq!(it.next(), Some(Ok(NanAttr::Sdea(sdea))));
    assert_eq!(it.next(), Some(Ok(NanAttr::DeviceCapability(dev_cap))));
    assert_eq!(it.next(), Some(Ok(NanAttr::Ndp(ndp))));
    match it.next() {
        Some(Ok(NanAttr::Availability(a))) => {
            assert_eq!(a.map_id(), 2);
            let mut entries = a.entries();
            let e = entries.next().unwrap().unwrap();
            assert_eq!(e.entry_control, 0x0001);
            assert_eq!(e.body, &[0xAA, 0xBB]);
            assert!(entries.next().is_none());
        }
        other => panic!("expected Availability, got {other:?}"),
    }
    assert!(it.next().is_none());

    // Malformed TLV length exceeding buffer.
    let overflow_tlv = [0x00, 0xFF, 0xFF, 0x01];
    let mut bad_it = AttrIter::new(&overflow_tlv);
    assert_eq!(bad_it.next(), Some(Err(NanError::Truncated)));
    assert_eq!(bad_it.next(), None);

    // Invalid Service ID list length (not a multiple of 6).
    let bad_sid_list = [0x02, 0x05, 0x00, 1, 2, 3, 4, 5];
    assert_eq!(
        AttrIter::new(&bad_sid_list).next(),
        Some(Err(NanError::InvalidServiceIdListLength))
    );

    // Invalid NDP type nibble.
    let bad_ndp = [0x01, 0x0F, 0x00, 0, 0, 0, 0, 0, 0, 1, 0];
    assert_eq!(NdpAttr::parse(&bad_ndp), Err(NanError::InvalidFieldValue));

    // Availability entry length < 2 rejected.
    let bad_avail = AvailabilityAttr {
        sequence_id: 1,
        attribute_control: 0,
        raw_entries: &[0x01, 0x00, 0xAA],
    };
    assert_eq!(
        bad_avail.entries().next(),
        Some(Err(NanError::InvalidAttributeLength))
    );

    // Unknown attribute preserved verbatim.
    let unknown_tlv = [0xFE, 0x02, 0x00, 0x11, 0x22];
    assert_eq!(
        AttrIter::new(&unknown_tlv).next(),
        Some(Ok(NanAttr::Unknown {
            id: 0xFE,
            data: &[0x11, 0x22]
        }))
    );
}

#[test]
fn discovery_matching_and_bloom_filter_stub() {
    let mut matcher: DiscoveryMatcher<4> = DiscoveryMatcher::new();
    let pub_entry = ServiceEntry::new(
        ServiceRole::Publish,
        1,
        TEST_SID_1,
        &[0x03, b'a', b'b', b'c', 0x00],
    )
    .unwrap();
    matcher.register(pub_entry).unwrap();
    assert_eq!(
        matcher.register(pub_entry),
        Err(NanError::DuplicateEntry)
    );

    // Matching subscribe with wildcard at index 0 and exact second entry.
    let sub_sda = SdaAttr {
        service_id: TEST_SID_1,
        instance_id: 42,
        requestor_instance_id: 0,
        service_control: ServiceControl::from_flags(
            ServiceControlType::Subscribe,
            true,
            false,
            false,
            false,
            false,
        ),
        binding_bitmap: None,
        matching_filter: Some(&[0x00, 0x02, b'x', b'y']),
        service_response_filter: None,
        service_info: None,
    };
    let matched = matcher.match_sda(TEST_MAC_B, &sub_sda).unwrap().unwrap();
    assert_eq!(matched.local_instance_id, 1);
    assert_eq!(matched.peer_instance_id, 42);
    assert_eq!(matched.peer_mac, TEST_MAC_B);

    // Non-matching filter rejected cleanly.
    let mismatch_sda = SdaAttr {
        matching_filter: Some(&[0x03, b'x', b'y', b'z']),
        ..sub_sda
    };
    assert_eq!(matcher.match_sda(TEST_MAC_B, &mismatch_sda), Ok(None));

    // Same role (Publish vs Publish) does not match.
    let same_role = SdaAttr {
        service_control: ServiceControl::from_flags(
            ServiceControlType::Publish,
            false,
            false,
            false,
            false,
            false,
        ),
        ..sub_sda
    };
    assert_eq!(matcher.match_sda(TEST_MAC_B, &same_role), Ok(None));

    // Truncated matching filter returns InvalidFilter.
    let bad_filter = SdaAttr {
        matching_filter: Some(&[0x05, b'a', b'b']),
        ..sub_sda
    };
    assert_eq!(
        matcher.match_sda(TEST_MAC_B, &bad_filter),
        Err(NanError::InvalidFilter)
    );

    // Bloom filter stub parsing & checks.
    let all_ones = [0x02u8, 0xFF, 0xFF, 0xFF, 0xFF];
    let bf = BloomFilter::from_srf(&all_ones).unwrap();
    assert!(bf.include);
    assert_eq!(bf.index, 0);
    assert!(bf.might_contain_mac(TEST_MAC_A));

    let all_zeros = [0x04u8, 0x00, 0x00, 0x00, 0x00];
    let bf_empty = BloomFilter::from_srf(&all_zeros).unwrap();
    assert!(!bf_empty.include);
    assert_eq!(bf_empty.index, 1);
    assert!(!bf_empty.might_contain_mac(TEST_MAC_A));

    // MAC-list SRF rejected by BloomFilter::from_srf.
    assert_eq!(
        BloomFilter::from_srf(&[0x01, 0xFF]),
        Err(NanError::InvalidFieldValue)
    );
}

#[test]
fn cluster_election_merge_and_timeout_wraparound() {
    let low_rank = MasterRank::new(1, 10, TEST_MAC_A);
    let high_rank = MasterRank::new(10, 50, TEST_MAC_B);
    assert!(high_rank > low_rank);

    let cluster_a = ClusterId::from_suffix(0x0001);
    let cluster_b = ClusterId::from_suffix(0x0002);

    let mut fsm = ClusterElectionFsm::new(low_rank, cluster_a, u32::MAX - 100);
    assert_eq!(fsm.role(), NanRole::AnchorMaster);

    // Merge into higher-ranked neighbour cluster.
    let ca_high = ClusterAttr {
        anchor_master_rank: high_rank.to_u64(),
        hop_count: 1,
        anchor_master_beacon_tx_time: u32::MAX - 50,
    };
    let mi_high = MasterIndicationAttr {
        master_preference: 10,
        random_factor: 50,
    };
    let ev = fsm.on_sync_beacon(cluster_b, &ca_high, &mi_high, TEST_MAC_B, u32::MAX - 50);
    assert_eq!(
        ev,
        ElectionEvent::ClusterMerged {
            new_cluster: cluster_b
        }
    );
    assert_eq!(fsm.cluster_id(), cluster_b);
    assert_eq!(fsm.hop_count(), 2);
    assert_eq!(fsm.role(), NanRole::NonMasterSync);

    // Lower-ranked cluster beacon is ignored.
    let ca_low = ClusterAttr {
        anchor_master_rank: low_rank.to_u64(),
        hop_count: 0,
        anchor_master_beacon_tx_time: 10,
    };
    let mi_low = MasterIndicationAttr {
        master_preference: 1,
        random_factor: 10,
    };
    assert_eq!(
        fsm.on_sync_beacon(cluster_a, &ca_low, &mi_low, TEST_MAC_A, 10),
        ElectionEvent::NoChange
    );

    // Timeout wraps cleanly across u32::MAX and promotes local device back to Anchor Master.
    fsm.set_am_timeout_tu(200);
    assert_eq!(fsm.tick(100), ElectionEvent::NoChange);
    assert_eq!(fsm.tick(200), ElectionEvent::PromotedToAnchorMaster);
    assert_eq!(fsm.role(), NanRole::AnchorMaster);
    assert_eq!(fsm.hop_count(), 0);
}

#[test]
fn ndp_table_lifecycle_and_expiry() {
    let mut table: NdpTable<2> = NdpTable::with_local_ndi(TEST_NDI_B);
    table.set_default_ttl_ms(1_000);
    assert_eq!(table.local_ndi(), Some(TEST_NDI_B));

    // Inbound request missing or mismatching local responder_ndi is rejected.
    let missing_ndi = NdpAttr {
        dialog_token: 1,
        ndp_type: NdpType::Request,
        status: NdpStatus::Continued,
        reason_code: 0,
        initiator_ndi: TEST_NDI_A,
        ndp_id: 1,
        ndp_control: NdpAttr::CTRL_CONFIRM_REQUIRED,
        publish_id: Some(5),
        responder_ndi: None,
        ndp_specific_info: None,
    };
    assert_eq!(
        table.on_rx_ndp(TEST_MAC_A, TEST_SID_1, &missing_ndi, 90),
        Err(NanError::InvalidFieldValue)
    );
    let wrong_ndi = NdpAttr {
        responder_ndi: Some(TEST_NDI_A),
        ..missing_ndi
    };
    assert_eq!(
        table.on_rx_ndp(TEST_MAC_A, TEST_SID_1, &wrong_ndi, 95),
        Err(NanError::InvalidFieldValue)
    );

    // Inbound request matching local responder_ndi is accepted.
    let req = NdpAttr {
        responder_ndi: Some(TEST_NDI_B),
        ..missing_ndi
    };
    assert_eq!(
        table.on_rx_ndp(TEST_MAC_A, TEST_SID_1, &req, 100),
        Ok(NdpEvent::Requested {
            initiator_ndi: TEST_NDI_A,
            ndp_id: 1
        })
    );
    assert_eq!(
        table.on_rx_ndp(TEST_MAC_A, TEST_SID_1, &req, 110),
        Err(NanError::DuplicateEntry)
    );

    // Response -> Confirm -> Active.
    let resp = NdpAttr {
        ndp_type: NdpType::Response,
        status: NdpStatus::Continued,
        responder_ndi: Some(TEST_NDI_B),
        ..req
    };
    assert_eq!(
        table.on_rx_ndp(TEST_MAC_A, TEST_SID_1, &resp, 200),
        Ok(NdpEvent::Responded {
            initiator_ndi: TEST_NDI_A,
            ndp_id: 1
        })
    );

    // Invalid second Response rejected.
    assert_eq!(
        table.on_rx_ndp(TEST_MAC_A, TEST_SID_1, &resp, 210),
        Err(NanError::InvalidNdpState)
    );

    let confirm = NdpAttr {
        ndp_type: NdpType::Confirm,
        status: NdpStatus::Accepted,
        ..resp
    };
    assert_eq!(
        table.on_rx_ndp(TEST_MAC_A, TEST_SID_1, &confirm, 300),
        Ok(NdpEvent::Activated {
            initiator_ndi: TEST_NDI_A,
            ndp_id: 1
        })
    );
    assert_eq!(table.active_count(), 1);
    assert_eq!(table.get(TEST_NDI_A, 1).unwrap().state, NdpState::Active);

    // Fill second slot; third should fail with TableFull.
    table
        .initiate(2, 2, TEST_NDI_B, TEST_MAC_B, TEST_SID_2, true, false, 1_000)
        .unwrap();
    assert_eq!(
        table.initiate(3, 3, TEST_NDI_B, TEST_MAC_B, TEST_SID_2, false, false, 1_000),
        Err(NanError::TableFull)
    );

    // Expire only session 1 (last activity 300, TTL 1000, now 1400).
    assert_eq!(table.expire(1_400), 1);
    assert!(table.get(TEST_NDI_A, 1).is_none());
    assert!(table.get(TEST_NDI_B, 2).is_some());

    // Explicit terminate.
    table.terminate(TEST_NDI_B, 2).unwrap();
    assert!(table.is_empty());
}
