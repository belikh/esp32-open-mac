use openmac_tdma::{
    compute_guard_time_us, crc16_ccitt, encode_poll_frame, encode_tlv, encode_vendor_ie,
    is_within_guard_window, parse_airmax_summary, parse_nstreme_summary, parse_poll_frame,
    parse_vendor_ie, propagation_delay_ns, round_trip_delay_ns, AirMaxTag, GuardTimeParams,
    JitterEstimator, NstremeTag, PollCancel, PollFrame, PollGrant, PollReport, PollSync, SlotRole,
    SlotState, SlotTable, SuperframeConfig, TdmaError, VendorIeIter, VendorProtocol,
    MIKROTIK_NSTREME_IE_TYPE, MIKROTIK_NV2_IE_TYPE, MIKROTIK_OUI, UBNT_AIRMAX_IE_TYPE,
    UBNT_OUI_ALT, UBNT_OUI_LEGACY, WIFI_IE_VENDOR_SPECIFIC,
};

const PEER_A: [u8; 6] = [0x02, 0x10, 0x20, 0x30, 0x40, 0x50];
const PEER_B: [u8; 6] = [0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0x01];

#[test]
fn airmax_vendor_ie_and_tlv_round_trip() {
    let mut payload = [0u8; 64];
    let mut pos = 0;
    pos += encode_tlv(AirMaxTag::Version.to_byte(), &[2], &mut payload[pos..]).unwrap();
    pos += encode_tlv(AirMaxTag::Mode.to_byte(), &[2], &mut payload[pos..]).unwrap();
    pos += encode_tlv(
        AirMaxTag::SlotDurationUs.to_byte(),
        &500u32.to_be_bytes(),
        &mut payload[pos..],
    )
    .unwrap();
    pos += encode_tlv(
        AirMaxTag::SuperframeSlots.to_byte(),
        &16u16.to_be_bytes(),
        &mut payload[pos..],
    )
    .unwrap();
    pos += encode_tlv(
        AirMaxTag::StationCount.to_byte(),
        &4u16.to_be_bytes(),
        &mut payload[pos..],
    )
    .unwrap();
    pos += encode_tlv(AirMaxTag::PollingEnabled.to_byte(), &[1], &mut payload[pos..]).unwrap();
    pos += encode_tlv(
        AirMaxTag::MaxAggregateBytes.to_byte(),
        &4096u16.to_be_bytes(),
        &mut payload[pos..],
    )
    .unwrap();

    let mut ie_buf = [0u8; 128];
    let n = encode_vendor_ie(UBNT_OUI_LEGACY, UBNT_AIRMAX_IE_TYPE, &payload[..pos], &mut ie_buf)
        .unwrap();
    let (ie, rest) = parse_vendor_ie(&ie_buf[..n]).unwrap();
    assert!(rest.is_empty());
    assert_eq!(ie.protocol, VendorProtocol::UbiquitiAirMax);
    assert_eq!(ie.oui, UBNT_OUI_LEGACY);

    let summary = parse_airmax_summary(ie.payload).unwrap();
    assert_eq!(summary.version, Some(2));
    assert_eq!(summary.mode, Some(2));
    assert_eq!(summary.slot_duration_us, Some(500));
    assert_eq!(summary.superframe_slots, Some(16));
    assert_eq!(summary.station_count, Some(4));
    assert_eq!(summary.polling_enabled, Some(true));
    assert_eq!(summary.max_aggregate_bytes, Some(4096));

    // Alternate Ubiquiti OUI is also classified as AirMAX
    let n2 = encode_vendor_ie(UBNT_OUI_ALT, UBNT_AIRMAX_IE_TYPE, &[], &mut ie_buf).unwrap();
    let (ie2, _) = parse_vendor_ie(&ie_buf[..n2]).unwrap();
    assert_eq!(ie2.protocol, VendorProtocol::UbiquitiAirMax);
}

#[test]
fn nstreme_and_nv2_vendor_ie_parsing() {
    let mut payload = [0u8; 64];
    let mut pos = 0;
    pos += encode_tlv(NstremeTag::Version.to_byte(), &[1], &mut payload[pos..]).unwrap();
    pos += encode_tlv(
        NstremeTag::Flags.to_byte(),
        &0x0003u16.to_be_bytes(),
        &mut payload[pos..],
    )
    .unwrap();
    pos += encode_tlv(NstremeTag::FramingPolicy.to_byte(), &[3], &mut payload[pos..]).unwrap();
    pos += encode_tlv(
        NstremeTag::FramingLimit.to_byte(),
        &3200u16.to_be_bytes(),
        &mut payload[pos..],
    )
    .unwrap();
    pos += encode_tlv(
        NstremeTag::TdmaPeriodUs.to_byte(),
        &2000u32.to_be_bytes(),
        &mut payload[pos..],
    )
    .unwrap();
    pos += encode_tlv(
        NstremeTag::CellRadiusKm.to_byte(),
        &10u16.to_be_bytes(),
        &mut payload[pos..],
    )
    .unwrap();
    pos += encode_tlv(NstremeTag::PollingPriority.to_byte(), &[5], &mut payload[pos..]).unwrap();

    let mut stream = [0u8; 128];
    let mut off = 0;
    // Prepend a non-vendor SSID IE to verify VendorIeIter skips it
    stream[off] = 0x00;
    stream[off + 1] = 2;
    stream[off + 2] = b'A';
    stream[off + 3] = b'P';
    off += 4;
    off += encode_vendor_ie(
        MIKROTIK_OUI,
        MIKROTIK_NSTREME_IE_TYPE,
        &payload[..pos],
        &mut stream[off..],
    )
    .unwrap();
    off += encode_vendor_ie(MIKROTIK_OUI, MIKROTIK_NV2_IE_TYPE, &[], &mut stream[off..]).unwrap();

    let mut iter = VendorIeIter::new(&stream[..off]);
    let first = iter.next().unwrap();
    assert_eq!(first.protocol, VendorProtocol::MikroTikNstreme);
    let summary = parse_nstreme_summary(first.payload).unwrap();
    assert_eq!(summary.version, Some(1));
    assert_eq!(summary.flags, Some(0x0003));
    assert_eq!(summary.framing_policy, Some(3));
    assert_eq!(summary.framing_limit, Some(3200));
    assert_eq!(summary.tdma_period_us, Some(2000));
    assert_eq!(summary.cell_radius_km, Some(10));
    assert_eq!(summary.polling_priority, Some(5));

    let second = iter.next().unwrap();
    assert_eq!(second.protocol, VendorProtocol::MikroTikNv2);
    assert!(iter.next().is_none());
}

#[test]
fn vendor_ie_rejects_malformed_and_truncated() {
    assert_eq!(parse_vendor_ie(&[]), Err(TdmaError::Truncated));
    assert_eq!(parse_vendor_ie(&[0x00, 4, 0, 0, 0, 0]), Err(TdmaError::NotVendorIe));
    assert_eq!(
        parse_vendor_ie(&[WIFI_IE_VENDOR_SPECIFIC, 3, 0, 0, 0]),
        Err(TdmaError::Truncated)
    );
    // Truncated TLV value
    assert_eq!(parse_airmax_summary(&[0x03, 4, 0, 1]), Err(TdmaError::Truncated));
    // Wrong TLV value length
    assert_eq!(
        parse_airmax_summary(&[0x03, 2, 0, 1]),
        Err(TdmaError::InvalidTlvLength)
    );
    assert_eq!(
        parse_nstreme_summary(&[0x05, 1, 0]),
        Err(TdmaError::InvalidTlvLength)
    );
}

#[test]
fn superframe_slot_table_operations() {
    let cfg = SuperframeConfig {
        superframe_duration_us: 10_000,
        slot_duration_us: 1_000,
        guard_time_us: 100,
        num_slots: 10,
    };
    let mut table: SlotTable<16> = SlotTable::new(cfg).unwrap();
    assert_eq!(table.config().usable_slot_us(), 900);
    assert_eq!(table.assigned_count(), 0);

    table.assign_slot(0, SlotRole::Control, None, 10).unwrap();
    table.assign_slot(1, SlotRole::Uplink, Some(PEER_A), 5).unwrap();
    table.assign_slot(2, SlotRole::Downlink, Some(PEER_B), 5).unwrap();
    assert_eq!(table.assigned_count(), 3);
    assert_eq!(table.utilisation_permille(), 300);

    // Double assign rejected
    assert_eq!(
        table.assign_slot(1, SlotRole::Uplink, Some(PEER_B), 1),
        Err(TdmaError::SlotBusy)
    );
    // Out-of-range rejected
    assert_eq!(table.get_slot(10), Err(TdmaError::SlotOutOfRange));

    table.mark_active(1, 1200).unwrap();
    let s1 = table.get_slot(1).unwrap();
    assert_eq!(s1.state, SlotState::Active);
    assert_eq!(s1.airtime_used_us, 900); // clamped to usable duration
    assert_eq!(s1.offset_us, 1_000);

    table.mark_missed(2).unwrap();
    assert_eq!(table.get_slot(2).unwrap().state, SlotState::Missed);

    assert_eq!(table.slot_for_time_us(0), Some(0));
    assert_eq!(table.slot_for_time_us(2_500), Some(2));
    assert_eq!(table.slot_for_time_us(13_100), Some(3)); // wraps around superframe

    table.release_slot(1).unwrap();
    assert_eq!(table.get_slot(1).unwrap().state, SlotState::Free);
    table.clear();
    assert_eq!(table.assigned_count(), 0);

    let bad_cfg = SuperframeConfig {
        superframe_duration_us: 1_000,
        slot_duration_us: 500,
        guard_time_us: 500,
        num_slots: 2,
    };
    assert_eq!(
        SlotTable::<8>::new(bad_cfg).err(),
        Some(TdmaError::InvalidSuperframeConfig)
    );
}

#[test]
fn poll_frame_codec_all_variants_and_crc() {
    assert_eq!(crc16_ccitt(b"123456789"), 0x29B1);

    let frames = [
        PollFrame::Grant(PollGrant {
            seq: 1,
            superframe_id: 42,
            slot_index: 3,
            target_mac: PEER_A,
            start_offset_us: 3_000,
            tx_duration_us: 850,
            max_bytes: 1500,
            flags: 0x05,
        }),
        PollFrame::Report(PollReport {
            seq: 2,
            superframe_id: 42,
            slot_index: 3,
            station_mac: PEER_A,
            queue_depth_bytes: 8192,
            queue_packets: 12,
            rssi_dbm: -64,
            snr_db: 28,
            last_rx_delta_us: -7,
            flags: 0x01,
        }),
        PollFrame::Sync(PollSync {
            seq: 3,
            superframe_id: 43,
            ap_timestamp_us: 1_234_567_890_123,
            superframe_duration_us: 10_000,
            slot_duration_us: 1_000,
            guard_time_us: 100,
            num_slots: 10,
        }),
        PollFrame::Cancel(PollCancel {
            seq: 4,
            superframe_id: 43,
            slot_index: 3,
            target_mac: PEER_B,
            reason: 2,
        }),
    ];

    let mut buf = [0u8; 64];
    for frame in frames {
        let n = encode_poll_frame(&frame, &mut buf).unwrap();
        let decoded = parse_poll_frame(&buf[..n]).unwrap();
        assert_eq!(decoded, frame);

        // Flip a bit and verify CRC mismatch
        let mut corrupted = buf;
        corrupted[n - 1] ^= 0x01;
        assert_eq!(parse_poll_frame(&corrupted[..n]), Err(TdmaError::CrcMismatch));

        // Truncate and verify clean rejection
        assert_eq!(parse_poll_frame(&buf[..n - 1]), Err(TdmaError::Truncated));
    }

    assert_eq!(parse_poll_frame(&[0, 0, 0, 0]), Err(TdmaError::InvalidPollHeader));
    assert_eq!(
        parse_poll_frame(&[0x54, 0x44, 0x01, 0xFF]),
        Err(TdmaError::UnknownPollFrameType)
    );
}

#[test]
fn propagation_delay_guard_time_and_jitter_estimator() {
    // 300 m -> ~1 us one-way, ~2 us RTT
    assert_eq!(propagation_delay_ns(300), 1_000);
    assert_eq!(round_trip_delay_ns(300), 2_000);
    assert_eq!(propagation_delay_ns(1_500), 5_000);

    let params = GuardTimeParams {
        max_distance_m: 3_000,    // 20 us RTT
        clock_drift_ppm: 40,      // over 100 ms -> 4 us
        sync_interval_us: 100_000,
        max_jitter_us: 10,
        rx_tx_turnaround_us: 16,
        safety_margin_us: 5,
    };
    assert_eq!(compute_guard_time_us(&params), Ok(55));
    assert!(is_within_guard_window(1_040, 1_000, 55));
    assert!(!is_within_guard_window(1_060, 1_000, 55));

    let mut est = JitterEstimator::new();
    for sample in [0, 10, -6, 12, -4, 8] {
        est.update(sample);
    }
    assert_eq!(est.sample_count(), 6);
    assert_eq!(est.max_jitter_us(), 12);
    assert!(est.jitter_us() > 0);
    est.reset();
    assert_eq!(est.sample_count(), 0);
    assert_eq!(est.jitter_us(), 0);
}
