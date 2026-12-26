use openmac_ocb::{
    channel_to_center_freq_mhz, decode_psid, encode_llc_snap, encode_ocb_header, encode_psid,
    encode_timing_advertisement_ie, encode_wsmp, is_its_59ghz_channel, is_wildcard_bssid,
    parse_llc_snap, parse_ocb_header, parse_timing_advertisement_ie, parse_wsmp,
    validate_rx_frame, validate_tx_frame, validate_wsmp_payload, Bandwidth, ChannelDescriptor,
    OcbDataHeader, OcbError, OcbFrameKind, OcbValidationPolicy, TimingAdvertisement, WsmpHeader,
    FC_FROM_DS, FC_PROTECTED, FC_TO_DS, IE_TIME_ADVERTISEMENT, TIME_VALUE_UTC_TIME, WILDCARD_BSSID,
    WSMP_ETHERTYPE,
};

const SA: [u8; 6] = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
const DA: [u8; 6] = [0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF];
const UNICAST_DA: [u8; 6] = [0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE];

#[test]
fn wildcard_bssid_helper() {
    assert!(is_wildcard_bssid(&WILDCARD_BSSID));
    assert!(!is_wildcard_bssid(&SA));
}

#[test]
fn bandwidth_and_channel_descriptors() {
    assert_eq!(Bandwidth::Bw5MHz.mhz(), 5);
    assert_eq!(Bandwidth::Bw10MHz.mhz(), 10);
    assert_eq!(Bandwidth::Bw20MHz.mhz(), 20);
    assert_eq!(Bandwidth::Bw10MHz.slot_time_us(), 13);
    assert_eq!(Bandwidth::Bw10MHz.sifs_us(), 32);
    assert_eq!(Bandwidth::Bw10MHz.difs_us(), 58);

    let cch = ChannelDescriptor::ch178_cch();
    assert_eq!(cch.validate(), Ok(()));
    assert!(is_its_59ghz_channel(178));
    assert!(!is_its_59ghz_channel(179));
    assert_eq!(channel_to_center_freq_mhz(178), Some(5890));
    assert_eq!(channel_to_center_freq_mhz(1), Some(2412));
    assert_eq!(channel_to_center_freq_mhz(14), Some(2484));
    assert_eq!(channel_to_center_freq_mhz(0), None);

    let bad_freq = ChannelDescriptor::new(178, 5800, Bandwidth::Bw10MHz, 180, 20);
    assert_eq!(bad_freq.validate(), Err(OcbError::InvalidFrequency));

    let bad_power = ChannelDescriptor::new(178, 5890, Bandwidth::Bw10MHz, 180, 60);
    assert_eq!(bad_power.validate(), Err(OcbError::InvalidTxPower));
}

#[test]
fn ocb_data_and_qos_header_round_trip() {
    let data = OcbDataHeader::new_data(DA, SA, 0x0ABC);
    assert_eq!(data.kind(), Some(OcbFrameKind::Data));
    assert_eq!(data.sequence_number(), 0x0ABC);
    assert_eq!(data.fragment_number(), 0);
    assert!(data.has_wildcard_bssid());
    assert!(data.is_broadcast_da());
    assert!(data.is_multicast_da());

    let mut buf = [0u8; 64];
    let n = encode_ocb_header(&data, &mut buf).unwrap();
    assert_eq!(n, 24);
    buf[n..n + 4].copy_from_slice(&[1, 2, 3, 4]);
    let (parsed, rest) = parse_ocb_header(&buf[..n + 4]).unwrap();
    assert_eq!(parsed, data);
    assert_eq!(rest, &[1, 2, 3, 4]);

    let qos = OcbDataHeader::new_qos_data(UNICAST_DA, SA, 42, 6);
    assert_eq!(qos.kind(), Some(OcbFrameKind::QoSData));
    assert_eq!(qos.tid(), Some(6));
    assert!(!qos.is_broadcast_da());
    assert!(!qos.is_multicast_da());

    let qn = encode_ocb_header(&qos, &mut buf).unwrap();
    assert_eq!(qn, 26);
    let (qparsed, qrest) = parse_ocb_header(&buf[..qn]).unwrap();
    assert_eq!(qparsed, qos);
    assert!(qrest.is_empty());
}

#[test]
fn ocb_header_rejects_truncated_and_non_data() {
    assert_eq!(parse_ocb_header(&[]), Err(OcbError::Truncated));
    assert_eq!(parse_ocb_header(&[0u8; 23]), Err(OcbError::Truncated));

    let mut qos_trunc = [0u8; 24];
    qos_trunc[0] = 0x88; // QoS Data
    assert_eq!(parse_ocb_header(&qos_trunc), Err(OcbError::Truncated));

    let mut mgmt = [0u8; 24];
    mgmt[0] = 0x80; // Beacon
    assert_eq!(parse_ocb_header(&mgmt), Err(OcbError::UnsupportedFrameType));
}

#[test]
fn llc_snap_wsmp_round_trip() {
    let mut buf = [0u8; 16];
    let n = encode_llc_snap(WSMP_ETHERTYPE, &mut buf).unwrap();
    assert_eq!(n, 8);
    buf[8..10].copy_from_slice(&[0xDE, 0xAD]);
    let (et, rest) = parse_llc_snap(&buf[..10]).unwrap();
    assert_eq!(et, WSMP_ETHERTYPE);
    assert_eq!(rest, &[0xDE, 0xAD]);

    assert_eq!(parse_llc_snap(&[0u8; 7]), Err(OcbError::Truncated));
    assert_eq!(parse_llc_snap(&[0x01; 8]), Err(OcbError::InvalidLlcSnap));
}

#[test]
fn psid_encoding_and_decoding() {
    let cases: [u32; 4] = [0x20, 0x8001, 0xC0_1234, 0xE012_3456];
    for psid in cases {
        let mut buf = [0u8; 4];
        let n = encode_psid(psid, &mut buf).unwrap();
        let (decoded, dlen) = decode_psid(&buf[..n]).unwrap();
        assert_eq!(decoded, psid);
        assert_eq!(dlen, n);
    }
    assert_eq!(encode_psid(0x80, &mut [0u8; 4]), Err(OcbError::InvalidPsid));
    assert_eq!(decode_psid(&[0xF0, 0, 0, 0]), Err(OcbError::InvalidPsid));
    assert_eq!(decode_psid(&[0x80]), Err(OcbError::Truncated));
}

#[test]
fn wsmp_codec_round_trip_and_errors() {
    let hdr = WsmpHeader {
        version: 3,
        subtype: 0,
        tpid: 0,
        channel_number: Some(178),
        data_rate_500kbps: Some(12),
        tx_power_dbm: Some(20),
        psid: 0x20,
    };
    let payload = b"CAM-HEARTBEAT";
    let mut buf = [0u8; 128];
    let n = encode_wsmp(&hdr, payload, &mut buf).unwrap();
    let (parsed, body) = parse_wsmp(&buf[..n]).unwrap();
    assert_eq!(parsed, hdr);
    assert_eq!(body, payload);

    // Truncated input
    assert_eq!(parse_wsmp(&buf[..n - 1]), Err(OcbError::Truncated));
    // Trailing garbage
    assert_eq!(parse_wsmp(&buf[..n + 1]), Err(OcbError::PayloadLengthMismatch));
    // Unsupported version
    let mut bad_ver = buf;
    bad_ver[0] = 0x02;
    assert_eq!(parse_wsmp(&bad_ver[..n]), Err(OcbError::UnsupportedWsmpVersion));
    // Small output buffer
    assert_eq!(encode_wsmp(&hdr, payload, &mut [0u8; 4]), Err(OcbError::BufferTooSmall));
}

#[test]
fn timing_advertisement_ie_round_trip() {
    let minimal = TimingAdvertisement {
        timing_capabilities: 0,
        time_value: None,
        time_error: None,
        time_update_counter: None,
    };
    let mut buf = [0u8; 32];
    let n = encode_timing_advertisement_ie(&minimal, &mut buf).unwrap();
    assert_eq!(n, 3);
    assert_eq!(buf[0], IE_TIME_ADVERTISEMENT);
    let (parsed, rest) = parse_timing_advertisement_ie(&buf[..n]).unwrap();
    assert_eq!(parsed, minimal);
    assert!(rest.is_empty());

    let full = TimingAdvertisement {
        timing_capabilities: TIME_VALUE_UTC_TIME,
        time_value: Some([1, 2, 3, 4, 5, 6, 7, 8, 9, 10]),
        time_error: Some([0x11, 0x22, 0x33, 0x44, 0x55]),
        time_update_counter: Some(7),
    };
    let fn_len = encode_timing_advertisement_ie(&full, &mut buf).unwrap();
    assert_eq!(fn_len, 19);
    let (fparsed, _) = parse_timing_advertisement_ie(&buf[..fn_len]).unwrap();
    assert_eq!(fparsed, full);

    assert_eq!(
        parse_timing_advertisement_ie(&[0x00, 1, 0]),
        Err(OcbError::InvalidTimingAdvertisement)
    );
    assert_eq!(
        parse_timing_advertisement_ie(&[IE_TIME_ADVERTISEMENT, 5, 0, 0, 0, 0, 0]),
        Err(OcbError::InvalidTimingAdvertisement)
    );
}

#[test]
fn stateless_tx_rx_validation_rules() {
    let policy = OcbValidationPolicy::strict_its();
    let cch = ChannelDescriptor::ch178_cch();
    let hdr = OcbDataHeader::new_qos_data(DA, SA, 1, 5);

    assert_eq!(validate_tx_frame(&hdr, &cch, 64, &policy), Ok(()));

    // Bandwidth disallowed under strict_its (10 MHz only)
    let bw20 = ChannelDescriptor::new(36, 5180, Bandwidth::Bw20MHz, 115, 20);
    assert_eq!(
        validate_tx_frame(&hdr, &bw20, 64, &policy),
        Err(OcbError::InvalidBandwidth)
    );
    assert_eq!(
        validate_tx_frame(&hdr, &bw20, 64, &OcbValidationPolicy::all_bandwidths()),
        Ok(())
    );

    // Non-wildcard BSSID rejected
    let mut bad_bssid = hdr;
    bad_bssid.addr3 = SA;
    assert_eq!(
        validate_tx_frame(&bad_bssid, &cch, 64, &policy),
        Err(OcbError::NonWildcardBssid)
    );

    // ToDS / FromDS rejected
    let mut ds = hdr;
    ds.frame_control |= FC_TO_DS;
    assert_eq!(
        validate_tx_frame(&ds, &cch, 64, &policy),
        Err(OcbError::InvalidDsFlags)
    );
    ds.frame_control = hdr.frame_control | FC_FROM_DS;
    assert_eq!(
        validate_tx_frame(&ds, &cch, 64, &policy),
        Err(OcbError::InvalidDsFlags)
    );

    // Protected frame rejected under strict_its
    let mut prot = hdr;
    prot.frame_control |= FC_PROTECTED;
    assert_eq!(
        validate_tx_frame(&prot, &cch, 64, &policy),
        Err(OcbError::ProtectedFrameNotAllowed)
    );

    // RX validation round-trip
    let mut frame = [0u8; 64];
    let hlen = encode_ocb_header(&hdr, &mut frame).unwrap();
    frame[hlen..hlen + 8].copy_from_slice(&[0xAA, 0xAA, 0x03, 0, 0, 0, 0x88, 0xDC]);
    let rx = validate_rx_frame(&frame[..hlen + 8], &cch, &policy).unwrap();
    assert_eq!(rx.header, hdr);
    assert_eq!(rx.body.len(), 8);

    // WSMP payload size limit
    let wsmp = WsmpHeader::new(0x20);
    assert_eq!(validate_wsmp_payload(&wsmp, &[0u8; 100], &policy), Ok(()));
    assert_eq!(
        validate_wsmp_payload(&wsmp, &[0u8; 1401], &policy),
        Err(OcbError::FrameTooLarge)
    );
}
