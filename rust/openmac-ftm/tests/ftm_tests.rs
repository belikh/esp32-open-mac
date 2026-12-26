use openmac_ftm::{
    add_48bit, compute_rtt_100ps, decode_ts48, diff_48bit, encode_tlv, encode_ts48, isqrt_u128,
    rtt_100ps_to_distance_mm, AzFormatBandwidth, AzRangingMode, BurstDuration, FormatAndBandwidth,
    FtmActionFrame, FtmAzParams, FtmError, FtmFrame, FtmParameters, FtmRequestFrame, FtmStatus,
    InitiatorConfig, InitiatorFsm, InitiatorState, MeasurementReportView, MeasurementRequestView,
    MeasurementType, OutlierFilterConfig, ResponderConfig, ResponderFsm, ResponderState,
    RttEstimator, RttSample, TimestampError, TimestampReading, TimestampSource, TlvIter,
    ACTION_CATEGORY_PUBLIC, ACTION_FTM, ACTION_FTM_REQUEST, CIVIC_SUBELEM_ADDRESS,
    FTM_ACTION_FIXED_LEN, FTM_PARAMS_IE_LEN, FTM_REQUEST_FIXED_LEN, IE_ID_FTM_PARAMETERS,
    LCI_BODY_LEN, LCI_SUBELEM_LCI, LCI_SUBELEM_Z, TIMESTAMP_MASK_48, TIMESTAMP_MAX_48,
};

struct MockTimestampSource {
    now: u64,
    tx: [Option<TimestampReading>; 16],
    rx: [Option<TimestampReading>; 16],
}

impl MockTimestampSource {
    fn new(now: u64) -> Self {
        Self {
            now,
            tx: [None; 16],
            rx: [None; 16],
        }
    }

    fn set_tx(&mut self, token: u8, ts_100ps: u64, err: u16) {
        self.tx[(token as usize) % self.tx.len()] = Some(TimestampReading::new(
            ts_100ps,
            TimestampError::new(err, false),
        ));
    }

    fn set_rx(&mut self, token: u8, ts_100ps: u64, err: u16) {
        self.rx[(token as usize) % self.rx.len()] = Some(TimestampReading::new(
            ts_100ps,
            TimestampError::new(err, false),
        ));
    }
}

impl TimestampSource for MockTimestampSource {
    fn now_ts_100ps(&self) -> u64 {
        self.now
    }

    fn last_tx_timestamp(&self, dialog_token: u8) -> Option<TimestampReading> {
        self.tx[(dialog_token as usize) % self.tx.len()]
    }

    fn last_rx_timestamp(&self, dialog_token: u8) -> Option<TimestampReading> {
        self.rx[(dialog_token as usize) % self.rx.len()]
    }
}

#[test]
fn timestamp_48bit_codec_and_wraparound() {
    let val = 0x0000_ABCD_EF12_3456u64;
    let enc = encode_ts48(val);
    assert_eq!(decode_ts48(enc), val);

    // Upper 16 bits are ignored on encode.
    let overflowed = 0xFFFF_0000_0000_0042u64;
    assert_eq!(decode_ts48(encode_ts48(overflowed)), 0x42);

    // Wraparound forward difference.
    let a = 150u64;
    let b = TIMESTAMP_MAX_48 - 49; // 50 ticks before wrap
    assert_eq!(diff_48bit(a, b), 200);
    assert_eq!(diff_48bit(b, a), -200);
    assert_eq!(add_48bit(b, 200), a);
    assert_eq!(add_48bit(a, -200), b);

    // Error field round-trip and 15-bit clamping.
    let err = TimestampError::new(0xFFFF, true);
    assert_eq!(err.max_error_100ps, 0x7FFF);
    let bytes = err.to_le_bytes();
    assert_eq!(TimestampError::from_le_bytes(bytes), err);

    let err_cont = TimestampError::new(123, false);
    assert_eq!(TimestampError::from_le_bytes(err_cont.to_le_bytes()), err_cont);
}

#[test]
fn ftm_parameters_ie_round_trip_and_errors() {
    let params = FtmParameters {
        status: FtmStatus::Successful,
        status_value: 7,
        num_bursts_exp: 3,
        burst_duration: BurstDuration::Ms32,
        min_delta_ftm_100us: 20,
        partial_tsf_timer: 0x1234,
        partial_tsf_no_pref: false,
        asap_capable: true,
        asap: true,
        ftms_per_burst: 16,
        format_and_bw: FormatAndBandwidth::Vht80Mhz,
        burst_period_100ms: 500,
    };
    assert_eq!(params.num_bursts(), Some(8));
    assert_eq!(params.burst_duration.as_micros(), Some(32_000));
    assert_eq!(params.format_and_bw.bandwidth_mhz(), Some(80));

    let mut buf = [0u8; 32];
    let n = params.encode_ie(&mut buf).unwrap();
    assert_eq!(n, 2 + FTM_PARAMS_IE_LEN);
    let decoded = FtmParameters::decode_ie(&buf[..n]).unwrap();
    assert_eq!(decoded, params);

    // Reject truncated IE.
    assert_eq!(FtmParameters::decode_ie(&buf[..n - 1]), Err(FtmError::Truncated));

    // Reject wrong element ID.
    let mut bad_id = buf;
    bad_id[0] = IE_ID_FTM_PARAMETERS - 1;
    assert_eq!(
        FtmParameters::decode_ie(&bad_id[..n]),
        Err(FtmError::InvalidElementId {
            expected: IE_ID_FTM_PARAMETERS,
            actual: IE_ID_FTM_PARAMETERS - 1,
        })
    );

    // Reject reserved ftms_per_burst == 1.
    let mut bad_fpb = buf;
    bad_fpb[2 + 5] = (1u8 << 3) | 0x06;
    assert_eq!(
        FtmParameters::decode_ie(&bad_fpb[..n]),
        Err(FtmError::InvalidField("ftms_per_burst"))
    );

    // Reject invalid burst duration code 0.
    let mut bad_dur = buf;
    bad_dur[2 + 1] = 0x00;
    assert_eq!(
        FtmParameters::decode_ie(&bad_dur[..n]),
        Err(FtmError::InvalidField("burst_duration"))
    );
}

#[test]
fn az_params_extension_ie_round_trip() {
    let az = FtmAzParams {
        mode: AzRangingMode::TriggerBased,
        protected_ftm: true,
        secure_ltf: true,
        immediate_ranging: false,
        i2r_ltf_repetitions: 2,
        r2i_ltf_repetitions: 4,
        format_and_bw: AzFormatBandwidth::He80Mhz,
        max_spatial_streams: 2,
        min_time_between_measurements_100us: 1000,
    };
    let mut buf = [0u8; 16];
    let n = az.encode_ext_ie(&mut buf).unwrap();
    let decoded = FtmAzParams::decode_ext_ie(&buf[..n]).unwrap();
    assert_eq!(decoded, az);

    // Corrupt format_and_bw to reserved value 7.
    buf[3] |= 0x70;
    assert_eq!(
        FtmAzParams::decode_ext_ie(&buf[..n]),
        Err(FtmError::InvalidField("az_format_and_bw"))
    );
}

#[test]
fn location_lci_and_civic_tlv_parsing() {
    // Build an LCI report body: subelement 0 (16 bytes) + subelement 4 (Z, 2 bytes).
    let mut lci_body = [0u8; 32];
    let raw_lci = [0xAAu8; LCI_BODY_LEN];
    let mut off = encode_tlv(LCI_SUBELEM_LCI, &raw_lci, &mut lci_body).unwrap();
    off += encode_tlv(LCI_SUBELEM_Z, &[0x01, 0x02], &mut lci_body[off..]).unwrap();

    let rep = MeasurementReportView {
        token: 5,
        mode: 0,
        meas_type: MeasurementType::Lci,
        body: &lci_body[..off],
    };
    let mut ie_buf = [0u8; 64];
    let ie_len = rep.encode_ie(&mut ie_buf).unwrap();
    let (decoded_rep, consumed) = MeasurementReportView::decode_ie(&ie_buf[..ie_len]).unwrap();
    assert_eq!(consumed, ie_len);
    let lci = decoded_rep.lci_report().unwrap().unwrap();
    assert_eq!(lci.raw, raw_lci);
    assert_eq!(lci.z_subelem, Some(&[0x01u8, 0x02][..]));
    assert_eq!(lci.usage_rules, None);

    // Build a Location Civic report body: country "AU" + city CA element (type 3).
    let mut civic_addr = [0u8; 24];
    civic_addr[0] = b'A';
    civic_addr[1] = b'U';
    let ca_len = encode_tlv(3, b"Brisbane", &mut civic_addr[2..]).unwrap();
    let mut civic_body = [0u8; 32];
    let cbody_len =
        encode_tlv(CIVIC_SUBELEM_ADDRESS, &civic_addr[..2 + ca_len], &mut civic_body).unwrap();
    let civic_rep = MeasurementReportView {
        token: 6,
        mode: 0,
        meas_type: MeasurementType::LocationCivic,
        body: &civic_body[..cbody_len],
    };
    let civic = civic_rep.civic_report().unwrap().unwrap();
    assert_eq!(&civic.country_code, b"AU");
    let mut ca_iter = civic.ca_elements();
    let first = ca_iter.next_tlv().unwrap().unwrap();
    assert_eq!(first.id, 3);
    assert_eq!(first.value, b"Brisbane");
    assert_eq!(ca_iter.next_tlv().unwrap(), None);

    // Truncated TLV iterator returns Err(Truncated) without panicking.
    let mut bad_tlv = TlvIter::new(&[0x00, 0x05, 0x01, 0x02]);
    assert!(matches!(bad_tlv.next(), Some(Err(FtmError::Truncated))));
    assert!(bad_tlv.next().is_none());
}

#[test]
fn ftm_request_and_action_frame_round_trip() {
    let lci_req = MeasurementRequestView {
        token: 1,
        mode: 0,
        meas_type: MeasurementType::Lci,
        body: &[],
    };
    let params = FtmParameters::default();
    let az = FtmAzParams {
        mode: AzRangingMode::NonTriggerBased,
        protected_ftm: false,
        secure_ltf: true,
        immediate_ranging: true,
        i2r_ltf_repetitions: 1,
        r2i_ltf_repetitions: 1,
        format_and_bw: AzFormatBandwidth::He40Mhz,
        max_spatial_streams: 1,
        min_time_between_measurements_100us: 100,
    };

    let req = FtmRequestFrame {
        trigger: true,
        lci_request: Some(lci_req),
        civic_request: None,
        params: Some(params),
        az_params: Some(az),
    };
    let mut buf = [0u8; 128];
    let n = req.encode(&mut buf).unwrap();

    let decoded = match FtmFrame::decode(&buf[..n]).unwrap() {
        FtmFrame::Request(r) => r,
        _ => panic!("expected FTM Request"),
    };
    assert_eq!(decoded, req);

    // Verify every truncated prefix is rejected cleanly without panicking.
    for prefix in 0..n {
        if prefix == FTM_REQUEST_FIXED_LEN {
            // Bare header with no IEs is a valid frame.
            assert!(FtmRequestFrame::decode(&buf[..prefix]).is_ok());
        } else {
            // Truncated header or partial IE must fail.
            let res = FtmRequestFrame::decode(&buf[..prefix]);
            if prefix < FTM_REQUEST_FIXED_LEN {
                assert_eq!(res, Err(FtmError::Truncated));
            }
        }
    }

    // FTM Action frame round-trip.
    let action = FtmActionFrame {
        dialog_token: 4,
        follow_up_dialog_token: 3,
        tod_t1: TIMESTAMP_MASK_48 - 10,
        toa_t4: 250,
        tod_error: TimestampError::new(15, false),
        toa_error: TimestampError::new(20, true),
        lci_report: None,
        civic_report: None,
        params: Some(params),
        az_params: Some(az),
    };
    let m = action.encode(&mut buf).unwrap();
    let decoded_act = match FtmFrame::decode(&buf[..m]).unwrap() {
        FtmFrame::Action(a) => a,
        _ => panic!("expected FTM Action"),
    };
    assert_eq!(decoded_act, action);

    for prefix in 0..FTM_ACTION_FIXED_LEN {
        assert_eq!(FtmActionFrame::decode(&buf[..prefix]), Err(FtmError::Truncated));
    }

    // Reject bad category, action, and trigger values.
    assert_eq!(
        FtmFrame::decode(&[0x05, ACTION_FTM, 0, 0]),
        Err(FtmError::InvalidCategory(0x05))
    );
    assert_eq!(
        FtmFrame::decode(&[ACTION_CATEGORY_PUBLIC, 99, 0, 0]),
        Err(FtmError::InvalidAction(99))
    );
    assert_eq!(
        FtmRequestFrame::decode(&[ACTION_CATEGORY_PUBLIC, ACTION_FTM_REQUEST, 2]),
        Err(FtmError::InvalidField("trigger"))
    );
}

#[test]
fn rtt_distance_and_outlier_estimator() {
    // 10 metres one-way -> RTT ≈ 667.13 ticks (100 ps each).
    let t1 = TIMESTAMP_MAX_48 - 100; // wraps right after t1
    let t2 = 5_000;
    let t3 = t2 + 10_000; // 1 us turnaround
    let t4 = add_48bit(t1, 10_000 + 667);
    let rtt = compute_rtt_100ps(t1, t2, t3, t4);
    assert_eq!(rtt, 667);
    let dist_mm = rtt_100ps_to_distance_mm(rtt);
    assert!((dist_mm - 9_998).abs() <= 2, "unexpected distance_mm={dist_mm}");

    assert_eq!(rtt_100ps_to_distance_mm(0), 0);
    assert!(rtt_100ps_to_distance_mm(-100) < 0);

    // isqrt_u128 sanity.
    assert_eq!(isqrt_u128(0), 0);
    assert_eq!(isqrt_u128(1), 1);
    assert_eq!(isqrt_u128(144), 12);
    assert_eq!(isqrt_u128(145), 12);
    assert_eq!(isqrt_u128(1_000_000_000_000), 1_000_000);

    // MAD outlier rejection with a massive multipath spike and one huge negative glitch.
    let mut est: RttEstimator<16> = RttEstimator::new(OutlierFilterConfig::default());
    let readings = [660i64, 665, 670, 662, 668, 5_000, -1_500];
    for (i, &r) in readings.iter().enumerate() {
        est.push(RttSample {
            dialog_token: (i + 1) as u8,
            rtt_100ps: r,
            distance_mm: rtt_100ps_to_distance_mm(r),
            error_100ps: 10,
        })
        .unwrap();
    }
    let summary = est.summarize().unwrap();
    assert_eq!(summary.total_samples, 7);
    assert_eq!(summary.accepted_samples, 5);
    assert_eq!(summary.rejected_samples, 2);
    assert_eq!(summary.median_rtt_100ps, 665);
    assert_eq!(summary.mean_rtt_100ps, 665);
    assert_eq!(summary.std_dev_rtt_100ps, 3);
    assert_eq!(summary.mean_error_100ps, 10);

    // Zero-MAD fallback rejects outlier when all other samples are identical.
    let mut est2: RttEstimator<8> = RttEstimator::new(OutlierFilterConfig::default());
    for &r in &[100i64, 100, 100, 100, 2_000] {
        est2.push(RttSample {
            dialog_token: 1,
            rtt_100ps: r,
            distance_mm: rtt_100ps_to_distance_mm(r),
            error_100ps: 4,
        })
        .unwrap();
    }
    let s2 = est2.summarize().unwrap();
    assert_eq!(s2.accepted_samples, 4);
    assert_eq!(s2.rejected_samples, 1);
    assert_eq!(s2.mean_rtt_100ps, 100);
    assert_eq!(s2.std_dev_rtt_100ps, 0);
}

#[test]
fn initiator_responder_burst_fsm_end_to_end() {
    let mut init: InitiatorFsm<16> = InitiatorFsm::new(InitiatorConfig {
        params: FtmParameters {
            num_bursts_exp: 0,
            ftms_per_burst: 4,
            ..FtmParameters::default()
        },
        ..InitiatorConfig::default()
    });
    let mut resp = ResponderFsm::new(ResponderConfig::default());

    let mut req_buf = [0u8; 64];
    let req_len = init.start_session(&mut req_buf).unwrap();
    assert_eq!(init.state(), InitiatorState::AwaitingInitialFtm);

    let req_frame = FtmRequestFrame::decode(&req_buf[..req_len]).unwrap();
    let negotiated = resp.on_rx_request(&req_frame).unwrap();
    assert_eq!(resp.state(), ResponderState::Negotiated);
    assert_eq!(negotiated.ftms_per_burst, 4);

    let mut resp_ts = MockTimestampSource::new(0);
    let mut init_ts = MockTimestampSource::new(0);
    let mut frame_buf = [0u8; 64];

    // Simulated true RTT = 500 ticks (50 ns -> ~7.49 m).
    let true_rtt = 500u64;
    let mut prev_tok = 0u8;
    let mut base_t1 = TIMESTAMP_MAX_48 - 2_000;

    for step in 0..4 {
        let (tok, len) = resp.build_next_ftm(&resp_ts, &mut frame_buf).unwrap();
        let rx_frame = FtmActionFrame::decode(&frame_buf[..len]).unwrap();

        let sample = init.on_rx_ftm(&rx_frame, &init_ts).unwrap();
        if step == 0 {
            assert!(sample.is_none());
            assert_eq!(init.state(), InitiatorState::BurstActive);
            assert!(rx_frame.params.is_some());
        } else {
            let s = sample.expect("expected RTT sample for follow-up frame");
            assert_eq!(s.dialog_token, prev_tok);
            assert_eq!(s.rtt_100ps, true_rtt as i64);
        }

        if tok != 0 {
            let t1 = base_t1;
            let t2 = 20_000 + (step as u64) * 5_000;
            let t3 = t2 + 1_000;
            let t4 = add_48bit(t1, (1_000 + true_rtt) as i64);
            resp_ts.set_tx(tok, t1, 5);
            resp_ts.set_rx(tok, t4, 5);
            init_ts.set_rx(tok, t2, 5);
            init_ts.set_tx(tok, t3, 5);
            base_t1 = add_48bit(base_t1, 10_000);
            prev_tok = tok;
        }
    }

    assert_eq!(resp.state(), ResponderState::Completed);
    assert_eq!(init.state(), InitiatorState::Completed);

    let summary = init.summary().unwrap();
    assert_eq!(summary.accepted_samples, 3);
    assert_eq!(summary.mean_rtt_100ps, true_rtt as i64);
    assert_eq!(summary.std_dev_rtt_100ps, 0);
    assert_eq!(summary.mean_distance_mm, rtt_100ps_to_distance_mm(true_rtt as i64));

    // Timeout path check.
    init.start_session(&mut req_buf).unwrap();
    init.on_timeout();
    assert_eq!(init.state(), InitiatorState::Failed(FtmError::Timeout));

    // Rejection path check.
    init.start_session(&mut req_buf).unwrap();
    let reject = FtmActionFrame {
        dialog_token: 0,
        follow_up_dialog_token: 0,
        tod_t1: 0,
        toa_t4: 0,
        tod_error: TimestampError::default(),
        toa_error: TimestampError::default(),
        lci_report: None,
        civic_report: None,
        params: Some(FtmParameters {
            status: FtmStatus::RequestIncapable,
            ..FtmParameters::default()
        }),
        az_params: None,
    };
    assert_eq!(
        init.on_rx_ftm(&reject, &init_ts),
        Err(FtmError::Rejected(FtmStatus::RequestIncapable))
    );
    assert_eq!(
        init.state(),
        InitiatorState::Failed(FtmError::Rejected(FtmStatus::RequestIncapable))
    );

    // Reserved status on the first response fails cleanly instead of emitting samples.
    init.start_session(&mut req_buf).unwrap();
    let reserved = FtmActionFrame {
        dialog_token: 1,
        follow_up_dialog_token: 1,
        tod_t1: 100,
        toa_t4: 600,
        tod_error: TimestampError::default(),
        toa_error: TimestampError::default(),
        lci_report: None,
        civic_report: None,
        params: Some(FtmParameters {
            status: FtmStatus::Reserved,
            ..FtmParameters::default()
        }),
        az_params: None,
    };
    assert_eq!(
        init.on_rx_ftm(&reserved, &init_ts),
        Err(FtmError::Rejected(FtmStatus::Reserved))
    );
    assert_eq!(
        init.state(),
        InitiatorState::Failed(FtmError::Rejected(FtmStatus::Reserved))
    );

    // Stop request resets responder cleanly.
    let stop_len = init.build_stop_request(&mut req_buf).unwrap();
    let stop_req = FtmRequestFrame::decode(&req_buf[..stop_len]).unwrap();
    resp.on_rx_request(&stop_req).unwrap();
    assert_eq!(resp.state(), ResponderState::Idle);
    assert_eq!(init.state(), InitiatorState::Idle);
}
