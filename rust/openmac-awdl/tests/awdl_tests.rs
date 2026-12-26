use openmac_awdl::{
    encode_action_frame, parse_action_frame, AwdlError, AwdlFrameHeader, AwdlVersion,
    ChannelEntry, ChannelSequence, ChannelSequenceState, DataPathFlags, DataPathState,
    ElectionConfig, ElectionDecision, ElectionParams, ElectionParamsV2, ElectionRole,
    ElectionState, FrameSubtype, ParsedTlv, PeerTable, ServiceParameters, ServiceRequest,
    ServiceResponse, SyncParams, TlvEncoder, TlvType, VersionInfo, AWDL_ACTION_CATEGORY,
    AWDL_FRAME_HEADER_LEN, AWDL_OUI, AWDL_OUI_TYPE, DEFAULT_PEER_TIMEOUT_US, MAX_CHAN_SEQ_LEN,
};

const MAC_A: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];
const MAC_B: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x02];
const MAC_C: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x03];

#[test]
fn frame_header_roundtrip_psf_and_mif() {
    for subtype in [FrameSubtype::Psf, FrameSubtype::Mif] {
        let hdr = AwdlFrameHeader::new(subtype, 0x1234, 0x5678);
        let mut buf = [0u8; 64];
        let written = encode_action_frame(&hdr, &[0x11, 0x02, 0x00, 0x10, 0x02], &mut buf)
            .expect("encode should succeed");
        assert_eq!(written, AWDL_FRAME_HEADER_LEN + 5);

        let parsed = parse_action_frame(&buf[..written]).expect("parse should succeed");
        assert_eq!(parsed.header, hdr);
        assert_eq!(parsed.header.version.major(), 1);
        assert_eq!(parsed.header.version.minor(), 0);
        let mut tlvs = parsed.tlvs();
        let raw = tlvs.next().expect("one tlv").expect("valid tlv");
        assert_eq!(raw.tlv_type, TlvType::Version as u8);
        assert_eq!(raw.value, &[0x10, 0x02]);
        assert!(tlvs.next().is_none());
    }
}

#[test]
fn frame_header_rejects_malformed_and_truncated() {
    assert_eq!(parse_action_frame(&[]), Err(AwdlError::Truncated));
    assert_eq!(
        parse_action_frame(&[0x7F; AWDL_FRAME_HEADER_LEN - 1]),
        Err(AwdlError::Truncated)
    );

    let mut bad_cat = [0u8; AWDL_FRAME_HEADER_LEN];
    bad_cat[0] = 0x05;
    assert_eq!(
        parse_action_frame(&bad_cat),
        Err(AwdlError::InvalidCategory(0x05))
    );

    let mut bad_oui = [0u8; AWDL_FRAME_HEADER_LEN];
    bad_oui[0] = AWDL_ACTION_CATEGORY;
    bad_oui[1..4].copy_from_slice(&[0x00, 0x50, 0xF2]);
    assert_eq!(
        parse_action_frame(&bad_oui),
        Err(AwdlError::InvalidOui([0x00, 0x50, 0xF2]))
    );

    let mut bad_type = [0u8; AWDL_FRAME_HEADER_LEN];
    bad_type[0] = AWDL_ACTION_CATEGORY;
    bad_type[1..4].copy_from_slice(&AWDL_OUI);
    bad_type[4] = 0x09;
    assert_eq!(
        parse_action_frame(&bad_type),
        Err(AwdlError::InvalidOuiType(0x09))
    );

    let mut bad_subtype = [0u8; AWDL_FRAME_HEADER_LEN];
    bad_subtype[0] = AWDL_ACTION_CATEGORY;
    bad_subtype[1..4].copy_from_slice(&AWDL_OUI);
    bad_subtype[4] = AWDL_OUI_TYPE;
    bad_subtype[6] = 0x07;
    assert_eq!(
        parse_action_frame(&bad_subtype),
        Err(AwdlError::InvalidSubtype(0x07))
    );

    let hdr = AwdlFrameHeader::new(FrameSubtype::Mif, 1, 2);
    let mut small = [0u8; 4];
    assert_eq!(
        encode_action_frame(&hdr, &[], &mut small),
        Err(AwdlError::BufferTooSmall)
    );
}

#[test]
fn tlv_iterator_handles_truncated_and_overflow_lengths() {
    let hdr = AwdlFrameHeader::new(FrameSubtype::Psf, 0, 0);
    let mut buf = [0u8; 32];
    // Truncated TLV header (only 2 bytes).
    let n = encode_action_frame(&hdr, &[0x04, 0x01], &mut buf).unwrap();
    let frame = parse_action_frame(&buf[..n]).unwrap();
    let mut it = frame.tlvs();
    assert_eq!(it.next(), Some(Err(AwdlError::Truncated)));
    assert_eq!(it.next(), None);

    // Declared TLV length exceeds remaining buffer.
    let n = encode_action_frame(&hdr, &[0x04, 0xFF, 0xFF, 0x00], &mut buf).unwrap();
    let frame = parse_action_frame(&buf[..n]).unwrap();
    let mut it = frame.tlvs();
    assert_eq!(it.next(), Some(Err(AwdlError::Truncated)));
    assert_eq!(it.next(), None);
}

#[test]
fn all_typed_tlvs_roundtrip() {
    let sync = SyncParams {
        next_aw_channel: 6,
        tx_down_counter: 12,
        master_channel: 6,
        guard_time: 0,
        aw_period: 16,
        af_period: 110,
        flags: 0x0001,
        aw_ext_length: 16,
        aw_common_length: 16,
        remaining_aw_length: 8,
        min_ext_count: 3,
        max_ext_count_unicast: 3,
        max_ext_count_multicast: 3,
        max_ext_count_af: 3,
        master_address: MAC_A,
    };

    let election = ElectionParams {
        flags: 0,
        id: 0x0412,
        distance_to_master: 1,
        reserved: 0,
        top_master_addr: MAC_A,
        top_master_metric: 500,
        self_metric: 250,
        pad: 0,
    };

    let election_v2 = ElectionParamsV2 {
        master_addr: MAC_A,
        sync_addr: MAC_B,
        top_master_counter: 7,
        distance_to_master: 2,
        master_metric: 500,
        self_metric: 200,
    };

    let chanseq = ChannelSequence::from_simple_channels(&[6, 44, 6, 149]).unwrap();

    let dps = DataPathState {
        flags: DataPathFlags::COUNTRY_CODE
            | DataPathFlags::SOCIAL_CHANNELS
            | DataPathFlags::INFRA_BSSID
            | DataPathFlags::INFRA_CHANNEL
            | DataPathFlags::P2P_ADDRESS,
        country_code: Some(*b"AU"),
        social_channels: Some(0x0007),
        infra_bssid: Some(MAC_C),
        infra_channel: Some(36),
        p2p_address: Some(MAC_B),
    };

    let version = VersionInfo {
        version: AwdlVersion::new(1, 0),
        device_class: 2,
    };

    let sreq = ServiceRequest {
        record_type: 0x0C,
        service_id: 0x0042,
        query: b"_airdrop._tcp",
    };

    let sresp = ServiceResponse {
        instance_name: b"phone._airdrop._tcp",
        record_type: 0x10,
        service_id: 0x0042,
        data: b"flags=1",
    };

    let sparams = ServiceParameters {
        sui: 9,
        raw: &[0xDE, 0xAD],
    };

    let mut tlv_buf = [0u8; 512];
    let mut enc = TlvEncoder::new(&mut tlv_buf);
    sync.encode(&mut enc).unwrap();
    election.encode(&mut enc).unwrap();
    election_v2.encode(&mut enc).unwrap();
    chanseq.encode(&mut enc).unwrap();
    dps.encode(&mut enc).unwrap();
    version.encode(&mut enc).unwrap();
    sreq.encode(&mut enc).unwrap();
    sresp.encode(&mut enc).unwrap();
    sparams.encode(&mut enc).unwrap();
    enc.write_raw(0xEE, &[1, 2, 3]).unwrap();

    let mut frame_buf = [0u8; 600];
    let hdr = AwdlFrameHeader::new(FrameSubtype::Mif, 100, 200);
    let n = encode_action_frame(&hdr, enc.finish(), &mut frame_buf).unwrap();
    let frame = parse_action_frame(&frame_buf[..n]).unwrap();

    let mut decoded = [None; 10];
    for (slot, item) in decoded.iter_mut().zip(frame.tlvs()) {
        *slot = Some(ParsedTlv::decode(item.unwrap()).unwrap());
    }

    assert_eq!(decoded[0], Some(ParsedTlv::SynchronizationParameters(sync)));
    assert_eq!(decoded[1], Some(ParsedTlv::ElectionParameters(election)));
    assert_eq!(
        decoded[2],
        Some(ParsedTlv::ElectionParametersV2(election_v2))
    );
    assert_eq!(decoded[3], Some(ParsedTlv::ChannelSequence(chanseq)));
    assert_eq!(decoded[4], Some(ParsedTlv::DataPathState(dps)));
    assert_eq!(decoded[5], Some(ParsedTlv::Version(version)));
    assert_eq!(decoded[6], Some(ParsedTlv::ServiceRequest(sreq)));
    assert_eq!(decoded[7], Some(ParsedTlv::ServiceResponse(sresp)));
    assert_eq!(decoded[8], Some(ParsedTlv::ServiceParameters(sparams)));
    assert_eq!(
        decoded[9],
        Some(ParsedTlv::Unknown {
            tlv_type: 0xEE,
            value: &[1, 2, 3],
        })
    );
}

#[test]
fn channel_sequence_encoding_1_and_bounds() {
    let mut entries = [ChannelEntry::default(); MAX_CHAN_SEQ_LEN];
    entries[0] = ChannelEntry {
        op_class: 81,
        channel: 6,
    };
    entries[1] = ChannelEntry {
        op_class: 115,
        channel: 44,
    };
    let seq = ChannelSequence {
        encoding: 1,
        duplicate_count: 0,
        step_count: 3,
        fill_channel: 6,
        len: 2,
        entries,
    };
    let mut buf = [0u8; 64];
    let mut enc = TlvEncoder::new(&mut buf);
    seq.encode(&mut enc).unwrap();
    let frame_tlv = openmac_awdl::TlvIter::new(enc.finish()).next().unwrap().unwrap();
    let decoded = ChannelSequence::decode(frame_tlv.value).unwrap();
    assert_eq!(decoded, seq);

    // Reject empty and oversized channel sequences.
    assert_eq!(
        ChannelSequence::from_simple_channels(&[]),
        Err(AwdlError::InvalidChannelSequenceLen(0))
    );
    assert_eq!(
        ChannelSequence::from_simple_channels(&[6; MAX_CHAN_SEQ_LEN + 1]),
        Err(AwdlError::InvalidChannelSequenceLen(MAX_CHAN_SEQ_LEN + 1))
    );
}

#[test]
fn malformed_tlvs_fail_cleanly() {
    assert!(SyncParams::decode(&[0u8; 10]).is_err());
    assert!(ElectionParams::decode(&[0u8; 20]).is_err());
    assert!(ElectionParamsV2::decode(&[0u8; 23]).is_err());
    assert!(VersionInfo::decode(&[0x10]).is_err());
    assert!(ChannelSequence::decode(&[0x00, 0x05, 0, 0, 0, 0, 6]).is_err());
    assert!(ChannelSequence::decode(&[0x20, 0x00, 0, 0, 0, 0]).is_err());
    assert!(DataPathState::decode(&[DataPathFlags::INFRA_BSSID as u8, 0, 1, 2]).is_err());
    assert!(ServiceResponse::decode(&[0x10, 0x00, b'a']).is_err());
}

#[test]
fn election_state_machine_promotes_adopts_and_expires() {
    let mut state = ElectionState::new(ElectionConfig::new(MAC_A, 100), 1_000);
    assert_eq!(state.role(), ElectionRole::TopMaster);
    assert_eq!(state.next_tx_subtype(), FrameSubtype::Mif);

    // Lower-metric peer is ignored.
    let weaker = ElectionParams {
        flags: 0,
        id: 0x0412,
        distance_to_master: 0,
        reserved: 0,
        top_master_addr: MAC_B,
        top_master_metric: 50,
        self_metric: 50,
        pad: 0,
    };
    assert_eq!(
        state.observe_peer(MAC_B, &weaker, 2_000),
        ElectionDecision::Unchanged
    );

    // Higher-metric direct peer becomes top master (distance 1 -> Master).
    let stronger = ElectionParams {
        flags: 0,
        id: 0x0412,
        distance_to_master: 0,
        reserved: 0,
        top_master_addr: MAC_B,
        top_master_metric: 200,
        self_metric: 200,
        pad: 0,
    };
    assert_eq!(
        state.observe_peer(MAC_B, &stronger, 3_000),
        ElectionDecision::MasterChanged {
            top_master: MAC_B,
            sync_master: MAC_B,
            distance: 1,
        }
    );
    assert_eq!(state.role(), ElectionRole::Master);
    assert_eq!(state.top_master(), MAC_B);

    // Equal metric, higher MAC wins tie via relay (distance 2 -> NonMaster).
    let tie_higher_mac = ElectionParams {
        flags: 0,
        id: 0x0412,
        distance_to_master: 1,
        reserved: 0,
        top_master_addr: MAC_C,
        top_master_metric: 200,
        self_metric: 150,
        pad: 0,
    };
    assert_eq!(
        state.observe_peer(MAC_C, &tie_higher_mac, 4_000),
        ElectionDecision::MasterChanged {
            top_master: MAC_C,
            sync_master: MAC_C,
            distance: 2,
        }
    );
    assert_eq!(state.role(), ElectionRole::NonMaster);
    assert_eq!(state.next_tx_subtype(), FrameSubtype::Psf);

    // Master expiry promotes self back to TopMaster.
    assert_eq!(state.tick(5_000, 10_000), ElectionDecision::Unchanged);
    assert_eq!(state.tick(15_000, 10_000), ElectionDecision::SelfPromoted);
    assert_eq!(state.role(), ElectionRole::TopMaster);
    assert_eq!(state.top_master(), MAC_A);
    assert_eq!(state.distance_to_master(), 0);
}

#[test]
fn channel_sequence_state_steps_and_wraps() {
    let seq = ChannelSequence::from_simple_channels(&[6, 44, 149]).unwrap();
    let mut state = ChannelSequenceState::new(seq, 16, 64, 0).unwrap();
    let dur = state.slot_duration_us();
    assert_eq!(dur, 64 * 1024);
    assert_eq!(state.current_channel(), 6);
    assert_eq!(state.advance(dur - 1), None);
    assert_eq!(state.advance(dur), Some(44));
    assert_eq!(state.advance(dur * 2), Some(149));
    assert_eq!(state.advance(dur * 3), Some(6));
    assert_eq!(state.slot_index(), 0);

    state.sync_to_slot(4, dur * 3);
    assert_eq!(state.slot_index(), 1);
    assert_eq!(state.current_channel(), 44);
}

#[test]
fn peer_table_bounds_and_expiry() {
    let mut table: PeerTable<2> = PeerTable::new(DEFAULT_PEER_TIMEOUT_US);
    assert!(table.is_empty());

    // Reject invalid MAC addresses (zero and multicast).
    assert_eq!(
        table.upsert([0; 6], -50, 0, None, None, None),
        Err(AwdlError::InvalidMacAddress)
    );
    assert_eq!(
        table.upsert([0x01, 0, 0, 0, 0, 1], -50, 0, None, None, None),
        Err(AwdlError::InvalidMacAddress)
    );

    table.upsert(MAC_A, -50, 1_000, None, None, None).unwrap();
    table.upsert(MAC_B, -60, 2_000_000, None, None, None).unwrap();
    assert_eq!(table.len(), 2);

    // Table full before expiry.
    assert_eq!(
        table.upsert(MAC_C, -70, 3_000_000, None, None, None),
        Err(AwdlError::PeerTableFull)
    );

    // After MAC_A expires, MAC_C reclaims its slot.
    let now = 1_000 + DEFAULT_PEER_TIMEOUT_US;
    table.upsert(MAC_C, -70, now, None, None, None).unwrap();
    assert_eq!(table.len(), 2);
    assert!(table.get(MAC_A).is_none());
    assert!(table.get(MAC_B).is_some());
    assert!(table.get(MAC_C).is_some());

    // Explicit remove and expire.
    assert!(table.remove(MAC_B).is_some());
    assert_eq!(table.len(), 1);
    assert_eq!(table.expire(now + DEFAULT_PEER_TIMEOUT_US), 1);
    assert!(table.is_empty());
}
