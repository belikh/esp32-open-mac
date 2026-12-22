use openmac_droneid::{
    find_ble_odid, find_vendor_ie_odid, is_valid_scalar_p256_n, parse_ble_ad_odid, parse_frame,
    parse_message_pack, parse_nan_sdf_action, parse_single_message, parse_vendor_ie,
    AuthAssembler, AuthMessage, AuthPageData, DroneIdError, OdidMessage, ODID_BLE_APP_CODE,
    ODID_MESSAGE_SIZE, ODID_NAN_SERVICE_ID, ODID_WIFI_OUI, ODID_WIFI_OUI_TYPE, P256_N,
    WFA_NAN_OUI, WFA_NAN_OUI_TYPE_SDF,
};

fn make_basic_id(id: &[u8]) -> [u8; ODID_MESSAGE_SIZE] {
    let mut b = [0u8; ODID_MESSAGE_SIZE];
    b[0] = 0x02; // type 0x0, version 2
    b[1] = 0x12; // id_type 1, ua_type 2
    let n = id.len().min(20);
    b[2..2 + n].copy_from_slice(&id[..n]);
    b
}

fn make_location() -> [u8; ODID_MESSAGE_SIZE] {
    let mut b = [0u8; ODID_MESSAGE_SIZE];
    b[0] = 0x12; // type 0x1, version 2
    b[1] = 0x20 | 0x02; // airborne, ew_dir=1
    b[2] = 90; // + 180 = 270 deg
    b[3] = 40; // 10.0 m/s
    b[4] = (-4i8) as u8; // -2.0 m/s
    b[5..9].copy_from_slice(&(-274_698_000i32).to_le_bytes()); // Brisbane lat
    b[9..13].copy_from_slice(&(1_530_251_000i32).to_le_bytes()); // Brisbane lon
    b[13..15].copy_from_slice(&2100u16.to_le_bytes()); // 50.0 m
    b[15..17].copy_from_slice(&2200u16.to_le_bytes()); // 100.0 m
    b[17..19].copy_from_slice(&2060u16.to_le_bytes()); // 30.0 m
    b[19] = 0x34; // horiz=4, vert=3
    b[20] = 0xA3; // speed=3 (low nibble), baro=10 (high nibble)
    b[21..23].copy_from_slice(&1234u16.to_le_bytes()); // 123.4 s
    b[23] = 0x02;
    b
}

#[test]
fn parse_all_message_types_and_reserved() {
    let mut out = [OdidMessage::Reserved {
        msg_type: 0,
        raw: [0; 24],
    }; 4];

    // BasicId
    let basic = make_basic_id(b"AU-DRONE-1234");
    assert_eq!(parse_frame(&basic, &mut out).unwrap(), 1);
    match out[0] {
        OdidMessage::BasicId(m) => {
            assert_eq!(m.id_type, 1);
            assert_eq!(m.ua_type, 2);
            assert_eq!(&m.uas_id[..13], b"AU-DRONE-1234");
        }
        _ => panic!("expected BasicId"),
    }

    // Location
    let loc = make_location();
    match parse_single_message(&loc).unwrap() {
        OdidMessage::Location(m) => {
            assert_eq!(m.lat_e7, -274_698_000);
            assert_eq!(m.lon_e7, 1_530_251_000);
            assert_eq!(m.track_deg(), 270);
            assert!((m.speed_mps() - 10.0).abs() < 1e-4);
            assert!((m.vert_speed_mps() + 2.0).abs() < 1e-4);
            assert!((m.pressure_alt_m() - 50.0).abs() < 1e-4);
            assert!((m.geodetic_alt_m() - 100.0).abs() < 1e-4);
            assert!((m.height_m() - 30.0).abs() < 1e-4);
            assert_eq!(m.horiz_accuracy, 4);
            assert_eq!(m.vert_accuracy, 3);
            assert_eq!(m.speed_accuracy, 3);
            assert_eq!(m.baro_accuracy, 10);
            assert!((m.timestamp_s().unwrap() - 123.4).abs() < 1e-3);
        }
        _ => panic!("expected Location"),
    }

    // SelfId (0x3)
    let mut self_id = [0u8; 25];
    self_id[0] = 0x32;
    self_id[1] = 0;
    self_id[2..9].copy_from_slice(b"Survey1");
    assert!(matches!(
        parse_single_message(&self_id).unwrap(),
        OdidMessage::SelfId(_)
    ));

    // System (0x4)
    let mut sys = [0u8; 25];
    sys[0] = 0x42;
    sys[1] = 0x05; // loc_type=1, class=1
    sys[2..6].copy_from_slice(&(-274_700_000i32).to_le_bytes());
    sys[6..10].copy_from_slice(&(1_530_250_000i32).to_le_bytes());
    sys[10..12].copy_from_slice(&3u16.to_le_bytes());
    sys[12] = 5; // 50 m radius
    sys[13..15].copy_from_slice(&2240u16.to_le_bytes()); // 120 m ceiling
    sys[15..17].copy_from_slice(&2000u16.to_le_bytes()); // 0 m floor
    match parse_single_message(&sys).unwrap() {
        OdidMessage::System(m) => {
            assert_eq!(m.area_count, 3);
            assert_eq!(m.area_radius_m, 50);
            assert!((m.area_ceiling_m() - 120.0).abs() < 1e-4);
            assert!((m.area_floor_m() - 0.0).abs() < 1e-4);
        }
        _ => panic!("expected System"),
    }

    // OperatorId (0x5)
    let mut op = [0u8; 25];
    op[0] = 0x52;
    op[2..9].copy_from_slice(b"OP-9988");
    assert!(matches!(
        parse_single_message(&op).unwrap(),
        OdidMessage::OperatorId(_)
    ));

    // Reserved 0x6..=0xE
    for t in 0x6u8..=0xE {
        let mut r = [0u8; 25];
        r[0] = (t << 4) | 2;
        r[1] = t;
        match parse_single_message(&r).unwrap() {
            OdidMessage::Reserved { msg_type, raw } => {
                assert_eq!(msg_type, t);
                assert_eq!(raw[0], t);
            }
            _ => panic!("expected Reserved for 0x{t:x}"),
        }
    }
}

#[test]
fn message_pack_valid_and_rejects_nested_and_bad_sizes() {
    let mut pack = Vec::new();
    pack.extend_from_slice(&[0xF2, 25, 2]);
    pack.extend_from_slice(&make_basic_id(b"DRONE1"));
    pack.extend_from_slice(&make_location());

    let mut out = [OdidMessage::Reserved {
        msg_type: 0,
        raw: [0; 24],
    }; 10];
    let n = parse_message_pack(&pack, &mut out).unwrap();
    assert_eq!(n, 2);

    // Wrong single_msg_size
    let mut bad_size = pack.clone();
    bad_size[1] = 24;
    assert_eq!(
        parse_message_pack(&bad_size, &mut out),
        Err(DroneIdError::InvalidMessageSize(24))
    );

    // Count > 10
    let mut bad_count = pack.clone();
    bad_count[2] = 11;
    assert_eq!(
        parse_message_pack(&bad_count, &mut out),
        Err(DroneIdError::InvalidPackCount(11))
    );

    // Count == 0
    bad_count[2] = 0;
    assert_eq!(
        parse_message_pack(&bad_count, &mut out),
        Err(DroneIdError::InvalidPackCount(0))
    );

    // Nested 0xF inside 0xF must be rejected without recursion.
    let mut nested = vec![0xF2, 25, 1];
    let mut inner = [0u8; 25];
    inner[0] = 0xF2;
    nested.extend_from_slice(&inner);
    assert_eq!(
        parse_message_pack(&nested, &mut out),
        Err(DroneIdError::NestedMessagePack)
    );
}

#[test]
fn auth_assembler_out_of_order_and_overflow_checks() {
    let mut asm = AuthAssembler::new();

    // Push page 1 BEFORE page 0.
    let p1 = AuthMessage {
        proto_version: 2,
        auth_type: 1,
        page_number: 1,
        page: AuthPageData::Continuation { data: [0xBB; 23] },
    };
    asm.push(&p1).unwrap();
    assert!(!asm.is_complete());
    assert_eq!(asm.assembled_data(), Err(DroneIdError::AuthIncomplete));

    // Reject page 0 with last_page_index=0 when page 1 already arrived.
    let bad_p0 = AuthMessage {
        proto_version: 2,
        auth_type: 1,
        page_number: 0,
        page: AuthPageData::Page0 {
            last_page_index: 0,
            length: 10,
            timestamp: 100,
            data: [0xAA; 17],
        },
    };
    assert_eq!(asm.push(&bad_p0), Err(DroneIdError::InvalidAuthPage(0)));

    // Reject length overflow.
    let overflow_p0 = AuthMessage {
        proto_version: 2,
        auth_type: 1,
        page_number: 0,
        page: AuthPageData::Page0 {
            last_page_index: 1,
            length: 50, // > 17 + 23 = 40
            timestamp: 100,
            data: [0xAA; 17],
        },
    };
    assert_eq!(
        asm.push(&overflow_p0),
        Err(DroneIdError::AuthLengthOverflow)
    );

    // Valid page 0 completes assembly.
    let p0 = AuthMessage {
        proto_version: 2,
        auth_type: 1,
        page_number: 0,
        page: AuthPageData::Page0 {
            last_page_index: 1,
            length: 30,
            timestamp: 999,
            data: [0xAA; 17],
        },
    };
    asm.push(&p0).unwrap();
    assert!(asm.is_complete());
    let data = asm.assembled_data().unwrap();
    assert_eq!(data.len(), 30);
    assert!(data[..17].iter().all(|&b| b == 0xAA));
    assert!(data[17..30].iter().all(|&b| b == 0xBB));

    // Reject page >= 16.
    let bad_page = AuthMessage {
        proto_version: 2,
        auth_type: 1,
        page_number: 16,
        page: AuthPageData::Continuation { data: [0; 23] },
    };
    assert_eq!(asm.push(&bad_page), Err(DroneIdError::InvalidAuthPage(16)));

    // New Page 0 with a different timestamp must clear stale continuation pages.
    let new_p0 = AuthMessage {
        proto_version: 2,
        auth_type: 1,
        page_number: 0,
        page: AuthPageData::Page0 {
            last_page_index: 1,
            length: 30,
            timestamp: 1000,
            data: [0xCC; 17],
        },
    };
    asm.push(&new_p0).unwrap();
    assert!(!asm.is_complete());
    assert_eq!(asm.assembled_data(), Err(DroneIdError::AuthIncomplete));

    let new_p1 = AuthMessage {
        proto_version: 2,
        auth_type: 1,
        page_number: 1,
        page: AuthPageData::Continuation { data: [0xDD; 23] },
    };
    asm.push(&new_p1).unwrap();
    assert!(asm.is_complete());
    let data2 = asm.assembled_data().unwrap();
    assert!(data2[..17].iter().all(|&b| b == 0xCC));
    assert!(data2[17..30].iter().all(|&b| b == 0xDD));
}

#[test]
fn ble_and_wifi_parsers_handle_valid_and_truncated_frames() {
    let basic = make_basic_id(b"BLE-UAV");

    // BLE AD with Flags + Service Data 0xFFFA.
    let mut ad = vec![0x02, 0x01, 0x06];
    ad.push(1 + 2 + 1 + 1 + 25); // AD len
    ad.push(0x16);
    ad.extend_from_slice(&[0xFA, 0xFF]);
    ad.push(ODID_BLE_APP_CODE);
    ad.push(7); // counter
    ad.extend_from_slice(&basic);

    let f = find_ble_odid(&ad).unwrap();
    assert_eq!(f.uuid, 0xFFFA);
    assert_eq!(f.counter, 7);
    assert_eq!(f.payload, &basic);

    // 0xFFFC rejected unless flag enabled.
    let mut ad_alt = ad.clone();
    ad_alt[5] = 0xFC;
    assert_eq!(find_ble_odid(&ad_alt), Err(DroneIdError::NotFound));
    assert_eq!(parse_ble_ad_odid(&ad_alt, true).unwrap().uuid, 0xFFFC);

    // Truncated BLE AD.
    assert_eq!(
        parse_ble_ad_odid(&ad[..ad.len() - 5], false),
        Err(DroneIdError::Truncated)
    );

    // Wi-Fi Vendor IE.
    let mut ie = vec![0xDD, 5 + 25];
    ie.extend_from_slice(&ODID_WIFI_OUI);
    ie.push(ODID_WIFI_OUI_TYPE);
    ie.push(9);
    ie.extend_from_slice(&basic);

    let wf = parse_vendor_ie(&ie).unwrap();
    assert_eq!(wf.counter, 9);
    assert_eq!(wf.payload, &basic);

    let mut chained = vec![0x00, 0x04, b't', b'e', b's', b't'];
    chained.extend_from_slice(&ie);
    assert_eq!(find_vendor_ie_odid(&chained).unwrap().counter, 9);
    assert_eq!(
        parse_vendor_ie(&ie[..6]),
        Err(DroneIdError::Truncated)
    );

    // Wi-Fi NaN SDF Action frame (Wi-Fi Aware service_control = 0x10: Service Info Present).
    let mut sda = Vec::new();
    sda.extend_from_slice(&ODID_NAN_SERVICE_ID);
    sda.push(1); // instance id
    sda.push(0); // requestor id
    sda.push(0x10); // bit 4: service_info_present
    sda.push(26); // info len = counter + 25B msg
    sda.push(12); // counter
    sda.extend_from_slice(&basic);

    let mut nan = vec![0x04, 0x09];
    nan.extend_from_slice(&WFA_NAN_OUI);
    nan.push(WFA_NAN_OUI_TYPE_SDF);
    nan.push(0x03); // SDA attr
    nan.extend_from_slice(&(sda.len() as u16).to_le_bytes());
    nan.extend_from_slice(&sda);

    let nf = parse_nan_sdf_action(&nan).unwrap();
    assert_eq!(nf.counter, 12);
    assert_eq!(nf.payload, &basic);
    assert_eq!(
        parse_nan_sdf_action(&nan[..nan.len() - 3]),
        Err(DroneIdError::Truncated)
    );

    // Wi-Fi NaN SDF with Binding Bitmap (0x40), Matching Filter (0x04), SRF (0x08), and Service Info (0x10).
    let mut sda_full = Vec::new();
    sda_full.extend_from_slice(&ODID_NAN_SERVICE_ID);
    sda_full.push(2); // instance id
    sda_full.push(0); // requestor id
    sda_full.push(0x40 | 0x04 | 0x08 | 0x10);
    sda_full.extend_from_slice(&[0x01, 0x02]); // 2B binding bitmap
    sda_full.extend_from_slice(&[2, 0xAA, 0xBB]); // matching filter (len 2)
    sda_full.extend_from_slice(&[3, 0x11, 0x22, 0x33]); // SRF (len 3)
    sda_full.push(26); // info len = counter + 25B msg
    sda_full.push(15); // counter
    sda_full.extend_from_slice(&basic);

    let mut nan_full = vec![0x04, 0x09];
    nan_full.extend_from_slice(&WFA_NAN_OUI);
    nan_full.push(WFA_NAN_OUI_TYPE_SDF);
    nan_full.push(0x03);
    nan_full.extend_from_slice(&(sda_full.len() as u16).to_le_bytes());
    nan_full.extend_from_slice(&sda_full);

    let nf2 = parse_nan_sdf_action(&nan_full).unwrap();
    assert_eq!(nf2.counter, 15);
    assert_eq!(nf2.payload, &basic);
}

#[test]
fn scalar_bounds_check() {
    assert!(!is_valid_scalar_p256_n(&[0; 32]));
    assert!(!is_valid_scalar_p256_n(&P256_N));
    let mut one = [0u8; 32];
    one[31] = 1;
    assert!(is_valid_scalar_p256_n(&one));
}

#[cfg(feature = "crypto")]
#[test]
fn ecdsa_p256_verifier_accepts_valid_and_rejects_tampered_and_invalid() {
    use openmac_droneid::auth::mod_inv_p256_n;
    use openmac_droneid::{DroneAuthVerifier, OpenmacCryptoVerifier};

    // Derive a deterministic keypair Q = d*G and signature (r, s) for msg using openmac-crypto.
    let mut d = [0u8; 32];
    d[31] = 7;
    let mut k = [0u8; 32];
    k[31] = 11;
    let msg = b"ASTM-F3411-22a-test-message";

    let mut pubkey = [0u8; 64];
    let mut r_pt = [0u8; 64];
    let mut z = [0u8; 32];
    let mut rd = [0u8; 32];
    let mut zrd = [0u8; 32];
    let mut s = [0u8; 32];

    unsafe {
        assert_eq!(
            openmac_crypto::rs_crypto_p256_scalar_mul(
                d.as_ptr(),
                core::ptr::null(),
                pubkey.as_mut_ptr()
            ),
            0
        );
        assert_eq!(
            openmac_crypto::rs_crypto_p256_scalar_mul(
                k.as_ptr(),
                core::ptr::null(),
                r_pt.as_mut_ptr()
            ),
            0
        );
        let addrs = [msg.as_ptr()];
        let lens = [msg.len()];
        assert_eq!(
            openmac_crypto::rs_crypto_sha256_vec(1, addrs.as_ptr(), lens.as_ptr(), z.as_mut_ptr()),
            0
        );
        let r_bytes = &r_pt[..32];
        assert_eq!(
            openmac_crypto::rs_crypto_mod_mul(
                r_bytes.as_ptr(),
                d.as_ptr(),
                P256_N.as_ptr(),
                rd.as_mut_ptr()
            ),
            0
        );
        assert_eq!(
            openmac_crypto::rs_crypto_mod_add(
                z.as_ptr(),
                rd.as_ptr(),
                P256_N.as_ptr(),
                zrd.as_mut_ptr()
            ),
            0
        );
        let k_inv = mod_inv_p256_n(&k).unwrap();
        assert_eq!(
            openmac_crypto::rs_crypto_mod_mul(
                k_inv.as_ptr(),
                zrd.as_ptr(),
                P256_N.as_ptr(),
                s.as_mut_ptr()
            ),
            0
        );
    }

    let mut sig = [0u8; 64];
    sig[..32].copy_from_slice(&r_pt[..32]);
    sig[32..64].copy_from_slice(&s);

    let verifier = OpenmacCryptoVerifier;
    assert_eq!(verifier.verify_ecdsa_p256(msg, &sig, &pubkey), Ok(true));

    // 1-bit tampered message -> Ok(false)
    let mut bad_msg = msg.to_vec();
    bad_msg[0] ^= 0x01;
    assert_eq!(
        verifier.verify_ecdsa_p256(&bad_msg, &sig, &pubkey),
        Ok(false)
    );

    // 1-bit tampered signature -> Ok(false)
    let mut bad_sig = sig;
    bad_sig[10] ^= 0x01;
    assert_eq!(verifier.verify_ecdsa_p256(msg, &bad_sig, &pubkey), Ok(false));

    // r == 0, s == 0, r == n, s == n rejected
    let mut zero_r = sig;
    zero_r[..32].fill(0);
    assert_eq!(
        verifier.verify_ecdsa_p256(msg, &zero_r, &pubkey),
        Err(DroneIdError::InvalidSignature)
    );
    let mut zero_s = sig;
    zero_s[32..].fill(0);
    assert_eq!(
        verifier.verify_ecdsa_p256(msg, &zero_s, &pubkey),
        Err(DroneIdError::InvalidSignature)
    );
    let mut eq_n_r = sig;
    eq_n_r[..32].copy_from_slice(&P256_N);
    assert_eq!(
        verifier.verify_ecdsa_p256(msg, &eq_n_r, &pubkey),
        Err(DroneIdError::InvalidSignature)
    );
    let mut eq_n_s = sig;
    eq_n_s[32..].copy_from_slice(&P256_N);
    assert_eq!(
        verifier.verify_ecdsa_p256(msg, &eq_n_s, &pubkey),
        Err(DroneIdError::InvalidSignature)
    );

    // Off-curve public key rejected
    let mut bad_pub = pubkey;
    bad_pub[63] ^= 0x01;
    assert_eq!(
        verifier.verify_ecdsa_p256(msg, &sig, &bad_pub),
        Err(DroneIdError::InvalidPublicKey)
    );
}
