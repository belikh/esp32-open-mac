use openmac_sensing::{
    amplitude_variance, clean_subcarriers, doppler_dft_energy, format_mqtt_room_json,
    select_top_snr_subcarrier, temporal_correlation, AqciFrameView, BreathingConfig,
    BreathingEstimator, CleanOptions, FeatureExtractor, FrameFeatures, Gesture, GestureClassifier,
    PresenceConfig, PresenceDetector, PresenceReport, PresenceState, SensingError,
    AQCI_BODY_FIXED_LEN, AQCI_DIRECTED_TRAILER_LEN, AQCI_FLAG_FIRST_WORD_INV, AQCI_HEADER_LEN,
    AQCI_MAX_DIRECTED_SC, AQCI_MSG_TYPE_CSI, AQCI_SC_FORMAT_INT8_IQ, AQCI_WIRE_MAJOR,
    AQCI_WIRE_MINOR_DIRECTED, DOPPLER_DFT_16, DOPPLER_DFT_32,
};

fn build_aqci_frame(
    n_sc: u16,
    flags: u8,
    bw_mhz: u8,
    sc_offset: i16,
    rx_gain_db_q4: i16,
    iq: &[(i8, i8)],
) -> Vec<u8> {
    let iq_bytes = (n_sc as usize) * 2;
    let payload_len = AQCI_BODY_FIXED_LEN + iq_bytes;
    let total = AQCI_HEADER_LEN + payload_len + AQCI_DIRECTED_TRAILER_LEN;
    let mut buf = vec![0u8; total];
    buf[0..4].copy_from_slice(b"AQCI");
    buf[4] = AQCI_WIRE_MAJOR;
    buf[5] = AQCI_WIRE_MINOR_DIRECTED;
    buf[6] = AQCI_MSG_TYPE_CSI;
    buf[7] = AQCI_SC_FORMAT_INT8_IQ;
    buf[8..10].copy_from_slice(&0x1234u16.to_le_bytes());
    buf[10..12].copy_from_slice(&(payload_len as u16).to_le_bytes());
    buf[12] = 0; // 2.4 GHz
    buf[13] = 6; // channel 6
    buf[14] = bw_mhz;
    buf[15] = flags;
    buf[16..24].copy_from_slice(&42u64.to_le_bytes());
    buf[24..32].copy_from_slice(&1_234_567u64.to_le_bytes());
    buf[32..34].copy_from_slice(&7u16.to_le_bytes());
    buf[34..36].copy_from_slice(&(sc_offset as u16).to_le_bytes());
    buf[36..38].copy_from_slice(&n_sc.to_le_bytes());
    buf[38] = (-58i8) as u8;
    buf[39] = (-92i8) as u8;
    buf[40..42].copy_from_slice(&0x0001u16.to_le_bytes());
    for (i, &(re, im)) in iq.iter().take(n_sc as usize).enumerate() {
        buf[44 + i * 2] = re as u8;
        buf[44 + i * 2 + 1] = im as u8;
    }
    let tr = 44 + iq_bytes;
    buf[tr..tr + 2].copy_from_slice(&0xBEEFu16.to_le_bytes());
    buf[tr + 2..tr + 4].copy_from_slice(&(rx_gain_db_q4 as u16).to_le_bytes());
    buf[tr + 4..tr + 8].copy_from_slice(&(-125i32).to_le_bytes());
    buf[tr + 8..tr + 12].copy_from_slice(&950u32.to_le_bytes());
    buf[tr + 12..tr + 16].copy_from_slice(&99u32.to_le_bytes());
    buf
}

#[test]
fn aqci_parse_valid_and_trailer_fields() {
    let mut iq = vec![(10i8, 5i8); 64];
    iq[32] = (30, -40);
    let raw = build_aqci_frame(64, AQCI_FLAG_FIRST_WORD_INV, 20, -32, 16 * 20, &iq);
    let view = AqciFrameView::parse(&raw).expect("valid frame");
    assert_eq!(view.node_id, 0x1234);
    assert_eq!(view.sequence, 42);
    assert_eq!(view.device_time_us, 1_234_567);
    assert_eq!(view.channel, 6);
    assert_eq!(view.bandwidth_mhz, 20);
    assert!(view.first_word_invalid);
    assert!(!view.loop_ccw);
    assert_eq!(view.n_subcarriers, 64);
    assert_eq!(view.rssi_dbm, -58);
    assert_eq!(view.tx_node_id, 0xBEEF);
    assert_eq!(view.rx_gain_db_q4, 320);
    assert_eq!(view.cfo_hz, -125);
    assert_eq!(view.relay_turnaround_us, 950);
    assert_eq!(view.sweep_id, 99);
    assert_eq!(view.subcarrier(32), Some((30, -40)));
    assert_eq!(view.subcarrier(64), None);
}

#[test]
fn aqci_rejects_bad_magic_and_invalid_lengths() {
    let mut raw = build_aqci_frame(4, 0, 20, -2, 0, &[(1, 2); 4]);
    raw[0] = b'X';
    assert_eq!(AqciFrameView::parse(&raw), Err(SensingError::BadMagic));

    assert_eq!(
        AqciFrameView::parse(&raw[..10]),
        Err(SensingError::Truncated)
    );

    // n_subcarriers = 0
    let mut zero_sc = build_aqci_frame(1, 0, 20, 0, 0, &[(1, 1)]);
    zero_sc[36..38].copy_from_slice(&0u16.to_le_bytes());
    assert_eq!(
        AqciFrameView::parse(&zero_sc),
        Err(SensingError::InvalidSubcarrierCount(0))
    );

    // n_subcarriers > 706
    let mut too_many = build_aqci_frame(1, 0, 20, 0, 0, &[(1, 1)]);
    too_many[36..38].copy_from_slice(&(AQCI_MAX_DIRECTED_SC + 1).to_le_bytes());
    assert_eq!(
        AqciFrameView::parse(&too_many),
        Err(SensingError::InvalidSubcarrierCount(
            AQCI_MAX_DIRECTED_SC + 1
        ))
    );

    // Payload length mismatch
    let mut bad_len = build_aqci_frame(4, 0, 20, -2, 0, &[(1, 1); 4]);
    bad_len[10..12].copy_from_slice(&99u16.to_le_bytes());
    assert!(matches!(
        AqciFrameView::parse(&bad_len),
        Err(SensingError::PayloadLengthMismatch { .. })
    ));

    // Trailing extra byte
    let mut extra = build_aqci_frame(4, 0, 20, -2, 0, &[(1, 1); 4]);
    extra.push(0);
    assert!(matches!(
        AqciFrameView::parse(&extra),
        Err(SensingError::PayloadLengthMismatch { .. })
    ));
}

#[test]
fn aqci_first_word_invalid_single_subcarrier_no_oob() {
    let raw = build_aqci_frame(1, AQCI_FLAG_FIRST_WORD_INV, 20, 1, 0, &[(50, -50)]);
    let view = AqciFrameView::parse(&raw).unwrap();
    let mut amp = [99.0f32; 1];
    let mut phase = [99.0f32; 1];
    let n = clean_subcarriers(&view, &CleanOptions::default(), &mut amp, &mut phase).unwrap();
    assert_eq!(n, 1);
    assert_eq!(amp[0], 0.0);
    assert_eq!(phase[0], 0.0);
}

#[test]
fn aqci_cleaning_agc_phase_slope_and_hampel() {
    // 16 subcarriers with linear phase slope + 1 huge amplitude spike.
    let mut iq = Vec::new();
    for i in 0..16i32 {
        let angle = 0.25 * i as f32;
        let mag = if i == 8 { 120.0 } else { 20.0 };
        iq.push(((mag * angle.cos()) as i8, (mag * angle.sin()) as i8));
    }
    let raw_0db = build_aqci_frame(16, 0, 0, -8, 0, &iq);
    let raw_20db = build_aqci_frame(16, 0, 0, -8, 16 * 20, &iq);
    let v0 = AqciFrameView::parse(&raw_0db).unwrap();
    let v20 = AqciFrameView::parse(&raw_20db).unwrap();

    let opts = CleanOptions {
        null_dc_and_guard: false,
        apply_agc_norm: true,
        remove_phase_slope: true,
        hampel_window_radius: 2,
        hampel_sigma: 3.0,
    };

    let mut amp0 = [0.0f32; 16];
    let mut ph0 = [0.0f32; 16];
    let mut amp20 = [0.0f32; 16];
    let mut ph20 = [0.0f32; 16];
    clean_subcarriers(&v0, &opts, &mut amp0, &mut ph0).unwrap();
    clean_subcarriers(&v20, &opts, &mut amp20, &mut ph20).unwrap();

    // 20 dB higher rx_gain should scale normalised amplitude down by ~10x.
    let ratio = amp0[3] / amp20[3];
    assert!((ratio - 10.0).abs() < 0.2, "expected ~10x AGC ratio, got {ratio}");

    // Linear phase slope removed: residuals should stay tiny.
    for &p in &ph0 {
        assert!(p.abs() < 0.2, "residual phase too large: {p}");
    }
    // Hampel replaces spike at index 8 (120) close to surrounding (~20).
    assert!(
        amp0[8] < 40.0,
        "expected Hampel to clamp spike at 8, got {}",
        amp0[8]
    );
}

#[test]
fn zero_variance_csi_has_no_nans() {
    let const_sig = [5.0f32; 32];
    assert_eq!(amplitude_variance(&const_sig), 0.0);
    assert_eq!(temporal_correlation(&const_sig, &const_sig), 0.0);
    assert_eq!(temporal_correlation(&[], &[]), 0.0);

    let mut bins16 = [0.0f32; DOPPLER_DFT_16];
    doppler_dft_energy(&const_sig[..16], &mut bins16).unwrap();
    for &b in &bins16 {
        assert!(b.is_finite() && b >= 0.0);
    }

    let mut bins32 = [0.0f32; DOPPLER_DFT_32];
    doppler_dft_energy(&const_sig, &mut bins32).unwrap();
    assert_eq!(
        doppler_dft_energy(&const_sig, &mut [0.0; 10]),
        Err(SensingError::InvalidArg)
    );

    let mut ext = FeatureExtractor::<16, 8>::new();
    let mut feats = FrameFeatures::default();
    for _ in 0..20 {
        feats = ext.push_frame(&[4.0; 8]);
    }
    assert!(feats.mean_variance.is_finite() && feats.mean_variance == 0.0);
    assert!(feats.temporal_corr.is_finite() && feats.temporal_corr == 0.0);
    assert!(feats.doppler_centroid.is_finite() && feats.doppler_centroid == 0.0);
    assert!(feats.doppler_asymmetry.is_finite() && feats.doppler_asymmetry == 0.0);
}

#[test]
fn presence_hysteresis_and_motion_suppresses_breathing() {
    let mut det = PresenceDetector::new(PresenceConfig {
        static_var_threshold: 0.05,
        moving_var_threshold: 1.0,
        moving_doppler_threshold: 0.2,
        confirm_frames: 3,
        ..PresenceConfig::default()
    });

    let empty = FrameFeatures::default();
    let (st, _, d) = det.update(&empty, -60);
    assert_eq!(st, PresenceState::Empty);
    assert!(d.is_finite() && d > 0.1);

    let static_f = FrameFeatures {
        mean_variance: 0.2,
        temporal_corr: 0.9,
        ..FrameFeatures::default()
    };
    // Single/double frames must not prematurely transition.
    assert_eq!(det.update(&static_f, -60).0, PresenceState::Empty);
    assert_eq!(det.update(&static_f, -60).0, PresenceState::Empty);
    let (st, conf, _) = det.update(&static_f, -60);
    assert_eq!(st, PresenceState::OccupiedStatic);
    assert!(conf > 0 && conf <= 1000);

    // Feed clean 0.25 Hz (15 BPM) respiration sine at 5 Hz during OccupiedStatic.
    let mut breath = BreathingEstimator::new(BreathingConfig {
        sample_rate_hz: 5.0,
        low_hz: 0.1,
        high_hz: 0.5,
        min_autocorr: 0.35,
    });
    let mut last_bpm = None;
    for i in 0..160 {
        let t = i as f32 / 5.0;
        let s = 10.0 + 0.5 * (core::f32::consts::TAU * 0.25 * t).sin();
        last_bpm = breath.push(s, PresenceState::OccupiedStatic);
    }
    let bpm_x10 = last_bpm.expect("should detect 15 BPM breathing");
    assert!(
        (bpm_x10 as i32 - 150).abs() <= 15,
        "expected ~150 (15.0 BPM), got {bpm_x10}"
    );

    // Macro-motion must immediately suppress breathing output.
    assert_eq!(breath.push(15.0, PresenceState::OccupiedMoving), None);
    assert_eq!(breath.last_bpm_x10(), None);

    // Empty room also suppresses.
    assert_eq!(breath.push(10.0, PresenceState::Empty), None);

    assert_eq!(
        select_top_snr_subcarrier(&[0.0, 0.5, 0.1], &[10.0, 2.0, 10.0]),
        Some(2)
    );
}

#[test]
fn gesture_classifier_distinguishes_patterns() {
    let mut clf = GestureClassifier::default();
    let swipe = FrameFeatures {
        doppler_dynamic_energy: 0.8,
        doppler_asymmetry: 0.85,
        doppler_centroid: 0.5,
        ..FrameFeatures::default()
    };
    let mut g = Gesture::None;
    for _ in 0..5 {
        g = clf.classify(&swipe);
    }
    assert_eq!(g, Gesture::SwipeLeftRight);

    clf.reset();
    // Push/pull burst: low baseline then single strong symmetric spike.
    for e in [0.1, 0.1, 0.1, 2.0] {
        g = clf.classify(&FrameFeatures {
            doppler_dynamic_energy: e,
            doppler_asymmetry: 0.05,
            doppler_centroid: 0.02,
            ..FrameFeatures::default()
        });
    }
    assert_eq!(g, Gesture::PushPull);

    clf.reset();
    // Step/wave: multiple rhythmic peaks.
    for e in [0.1, 0.7, 0.1, 0.8, 0.1, 0.75] {
        g = clf.classify(&FrameFeatures {
            doppler_dynamic_energy: e,
            doppler_asymmetry: 0.1,
            doppler_centroid: 0.05,
            ..FrameFeatures::default()
        });
    }
    assert_eq!(g, Gesture::StepWave);
}

#[test]
fn mqtt_room_json_escaping_and_tiny_buffer() {
    let report = PresenceReport {
        id: "esp\"1\\\n\x07",
        name: "Living\tRoom\x08\x0c\r",
        state: PresenceState::OccupiedStatic,
        distance_m: 2.346,
        rssi_dbm: -61,
        motion: false,
        breathing_bpm_x10: Some(145),
        confidence_permille: 850,
    };
    let mut buf = [0u8; 256];
    let n = format_mqtt_room_json(&report, &mut buf).unwrap();
    let json = core::str::from_utf8(&buf[..n]).unwrap();
    assert_eq!(
        json,
        "{\"id\":\"esp\\\"1\\\\\\n\\u0007\",\"name\":\"Living\\tRoom\\b\\f\\r\",\"distance\":2.35,\"rssi\":-61,\"presence\":\"occupied_static\",\"motion\":false,\"breathing_bpm\":14.5,\"confidence\":0.850}"
    );

    let mut tiny = [0u8; 8];
    assert!(matches!(
        format_mqtt_room_json(&report, &mut tiny),
        Err(SensingError::BufferTooSmall { .. })
    ));

    let empty_report = PresenceReport {
        breathing_bpm_x10: None,
        state: PresenceState::Empty,
        ..report
    };
    let n2 = format_mqtt_room_json(&empty_report, &mut buf).unwrap();
    assert!(core::str::from_utf8(&buf[..n2])
        .unwrap()
        .contains("\"breathing_bpm\":null"));
}
