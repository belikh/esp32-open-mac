use openmac_wapi::{
    constant_time_eq, encode_eth_wai_frame, encode_sms4_header, encode_wapi_ie, encode_wai_packet,
    find_wapi_ie, parse_eth_wai_frame, parse_sms4_header, parse_wai_header, parse_wai_packet,
    parse_wapi_ie, split_sms4_frame, AccessAuthRequest, AccessAuthResponse, AkmSuite,
    AuthActivation, CertAuthRequest, CertAuthResponse, CipherSuite, MulticastKeyAnnounce,
    MulticastKeyResponse, PacketNumber, PreAuthStart, ReplayWindow, Sms4Header, StaKeyRequest,
    UnicastKeyConfirm, UnicastKeyRequest, UnicastKeyResponse, WaiAction, WaiConfig, WaiEvent,
    WaiFsm, WaiHeader, WaiPacket, WaiPayload, WaiRole, WaiState, WaiSubtype, WapiAuthMode,
    WapiCapabilities, WapiCrypto, WapiError, WapiIeBuilder, SMS4_HEADER_LEN, SMS4_KEY_LEN,
    SMS4_MIC_LEN, SMS4_PN_LEN, WAI_ADDID_LEN, WAI_AUTH_ID_LEN, WAI_BKID_LEN, WAI_ETHERTYPE,
    WAI_HEADER_LEN, WAI_KAID_LEN, WAI_MIC_LEN, WAI_MORE_FRAG_BIT, WAI_NONCE_LEN, WAPI_IE_ID,
    WAPI_IE_VERSION,
};

/// Test-only deterministic stub implementing `WapiCrypto` to exercise FSM state
/// transitions without bundling cryptographic primitives into the crate.
struct StubCrypto {
    rng_seed: u8,
}

impl StubCrypto {
    const fn new(seed: u8) -> Self {
        Self { rng_seed: seed }
    }
}

impl WapiCrypto for StubCrypto {
    fn sms4_ofb_crypt(
        &mut self,
        _key: &[u8; SMS4_KEY_LEN],
        _iv: &[u8; SMS4_PN_LEN],
        _data: &mut [u8],
    ) -> Result<(), WapiError> {
        Ok(())
    }

    fn sms4_cbc_mac(
        &mut self,
        _key: &[u8; SMS4_KEY_LEN],
        _header: &[u8],
        _payload: &[u8],
        out_mic: &mut [u8; SMS4_MIC_LEN],
    ) -> Result<(), WapiError> {
        out_mic.fill(0xAB);
        Ok(())
    }

    fn hmac_sha256(
        &mut self,
        _key: &[u8],
        _data: &[u8],
        out: &mut [u8; 32],
    ) -> Result<(), WapiError> {
        out.fill(0xCD);
        Ok(())
    }

    fn kdf(
        &mut self,
        key: &[u8],
        label: &[u8],
        context: &[u8],
        out: &mut [u8],
    ) -> Result<(), WapiError> {
        for (i, slot) in out.iter_mut().enumerate() {
            let k = key.get(i % key.len().max(1)).copied().unwrap_or(0);
            let l = label.get(i % label.len().max(1)).copied().unwrap_or(0);
            let c = context.get(i % context.len().max(1)).copied().unwrap_or(0);
            *slot = k ^ l ^ c ^ (i as u8);
        }
        Ok(())
    }

    fn derive_bk_from_psk(
        &mut self,
        psk: &[u8],
        addid: &[u8; WAI_ADDID_LEN],
        out_bk: &mut [u8; SMS4_KEY_LEN],
    ) -> Result<(), WapiError> {
        self.kdf(psk, b"PSK-BK", addid, out_bk)
    }

    fn fill_random(&mut self, out: &mut [u8]) -> Result<(), WapiError> {
        for slot in out.iter_mut() {
            self.rng_seed = self.rng_seed.wrapping_add(17);
            *slot = self.rng_seed;
        }
        Ok(())
    }
}

#[test]
fn wapi_ie_roundtrip_with_and_without_bkids() {
    let akms = [AkmSuite::Cert, AkmSuite::Psk];
    let ciphers = [CipherSuite::Sms4];
    let bkids = [[0x11u8; 16], [0x22u8; 16]];
    let builder = WapiIeBuilder {
        version: WAPI_IE_VERSION,
        akm_suites: &akms,
        unicast_ciphers: &ciphers,
        multicast_cipher: CipherSuite::Sms4,
        capabilities: WapiCapabilities::default().with_pre_auth(true),
        bkids: Some(&bkids),
    };

    let mut buf = [0u8; 128];
    let written = encode_wapi_ie(&builder, &mut buf).unwrap();
    assert_eq!(buf[0], WAPI_IE_ID);
    assert_eq!(buf[1] as usize + 2, written);

    let (parsed, consumed) = parse_wapi_ie(&buf[..written]).unwrap();
    assert_eq!(consumed, written);
    assert_eq!(parsed.version, 1);
    assert_eq!(parsed.akm_count(), 2);
    assert!(parsed.supports_akm(AkmSuite::Cert));
    assert!(parsed.supports_akm(AkmSuite::Psk));
    assert_eq!(parsed.unicast_cipher_count(), 1);
    assert!(parsed.supports_unicast_cipher(CipherSuite::Sms4));
    assert_eq!(parsed.multicast_cipher, CipherSuite::Sms4);
    assert!(parsed.capabilities.pre_auth());
    assert!(parsed.has_bkid_field);
    assert_eq!(parsed.bkid_count(), 2);
    let mut it = parsed.bkids();
    assert_eq!(it.next(), Some([0x11u8; 16]));
    assert_eq!(it.next(), Some([0x22u8; 16]));
    assert_eq!(it.next(), None);

    // Without optional BKID field
    let simple = WapiIeBuilder::new(&[AkmSuite::Psk]);
    let w2 = encode_wapi_ie(&simple, &mut buf).unwrap();
    let (p2, c2) = parse_wapi_ie(&buf[..w2]).unwrap();
    assert_eq!(c2, w2);
    assert!(!p2.has_bkid_field);
    assert_eq!(p2.bkid_count(), 0);
    assert!(!p2.capabilities.pre_auth());
}

#[test]
fn wapi_ie_scan_and_reject_malformed() {
    let mut stream = [0u8; 64];
    // Prepend a dummy SSID IE (ID 0, len 3)
    stream[0] = 0;
    stream[1] = 3;
    stream[2..5].copy_from_slice(b"abc");
    let ie_len = encode_wapi_ie(&WapiIeBuilder::new(&[AkmSuite::Psk]), &mut stream[5..]).unwrap();
    let found = find_wapi_ie(&stream[..5 + ie_len]).unwrap();
    assert!(found.supports_akm(AkmSuite::Psk));

    // Wrong element ID
    assert_eq!(parse_wapi_ie(&stream[..5]), Err(WapiError::NotWapiIe));
    // Empty buffer
    assert_eq!(parse_wapi_ie(&[]), Err(WapiError::Truncated));
    // Truncated body
    assert_eq!(
        parse_wapi_ie(&stream[5..5 + ie_len - 1]),
        Err(WapiError::Truncated)
    );
    // Unsupported version
    let mut bad_ver = stream[5..5 + ie_len].to_vec();
    bad_ver[2] = 2;
    assert_eq!(parse_wapi_ie(&bad_ver), Err(WapiError::UnsupportedVersion));
    // Truncated stream in find_wapi_ie stops cleanly
    assert!(find_wapi_ie(&[0, 10, 1, 2]).is_none());
}

#[test]
fn wai_all_subtypes_roundtrip() {
    let payloads = [
        WaiPayload::PreAuthStart(PreAuthStart {
            flag: 0x01,
            data: &[1, 2, 3],
        }),
        WaiPayload::StaKeyRequest(StaKeyRequest {
            flag: 0x02,
            peer_mac: [0xAA; 6],
            nonce: [0x11; WAI_NONCE_LEN],
            key_data: &[0x44, 0x55],
        }),
        WaiPayload::AuthActivation(AuthActivation {
            flag: 0x03,
            auth_id: [0x22; WAI_AUTH_ID_LEN],
            local_asu_id: b"ASU",
            ae_id: b"AE",
            ecdh_param: &[0x01, 0x02],
        }),
        WaiPayload::AccessAuthRequest(AccessAuthRequest {
            flag: 0x04,
            auth_id: [0x33; WAI_AUTH_ID_LEN],
            asue_nonce: [0x44; WAI_NONCE_LEN],
            key_data: &[0x09],
            asue_id: b"ASUE",
            ae_id: b"AE",
            asue_cert: &[0xDE, 0xAD],
            ecdh_param: &[0xBE, 0xEF],
            signature: &[0xFE, 0xED],
        }),
        WaiPayload::AccessAuthResponse(AccessAuthResponse {
            flag: 0x05,
            asue_nonce: [0x44; WAI_NONCE_LEN],
            ae_nonce: [0x55; WAI_NONCE_LEN],
            access_result: 0,
            asue_key_data: &[1],
            ae_key_data: &[2],
            ae_id: b"AE",
            asue_id: b"ASUE",
            cert_result: &[0x00, 0x01],
            signature: &[0xCA, 0xFE],
        }),
        WaiPayload::CertAuthRequest(CertAuthRequest {
            addid: [0x66; WAI_ADDID_LEN],
            ae_nonce: [0x55; WAI_NONCE_LEN],
            asue_nonce: [0x44; WAI_NONCE_LEN],
            asue_cert: &[1, 2],
            ae_cert: &[3, 4],
            trusted_asu_list: &[5],
            signature: &[6, 7],
        }),
        WaiPayload::CertAuthResponse(CertAuthResponse {
            addid: [0x66; WAI_ADDID_LEN],
            ae_nonce: [0x55; WAI_NONCE_LEN],
            asue_nonce: [0x44; WAI_NONCE_LEN],
            cert_result: 0,
            asu_signature: &[8, 9],
            ae_signature: &[10, 11],
        }),
        WaiPayload::UnicastKeyRequest(UnicastKeyRequest {
            flag: 0,
            bkid: [0x77; WAI_BKID_LEN],
            uskid: 0,
            addid: [0x66; WAI_ADDID_LEN],
            ae_challenge: [0x88; WAI_NONCE_LEN],
        }),
        WaiPayload::UnicastKeyResponse(UnicastKeyResponse {
            flag: 0,
            bkid: [0x77; WAI_BKID_LEN],
            uskid: 0,
            addid: [0x66; WAI_ADDID_LEN],
            asue_challenge: [0x99; WAI_NONCE_LEN],
            ae_challenge: [0x88; WAI_NONCE_LEN],
            wapi_ie: &[WAPI_IE_ID, 2, 1, 0],
            mic: [0xAA; WAI_MIC_LEN],
        }),
        WaiPayload::UnicastKeyConfirm(UnicastKeyConfirm {
            flag: 0,
            bkid: [0x77; WAI_BKID_LEN],
            uskid: 0,
            addid: [0x66; WAI_ADDID_LEN],
            asue_challenge: [0x99; WAI_NONCE_LEN],
            wapi_ie: &[WAPI_IE_ID, 2, 1, 0],
            mic: [0xBB; WAI_MIC_LEN],
        }),
        WaiPayload::MulticastKeyAnnounce(MulticastKeyAnnounce {
            flag: 0,
            msk_id: 1,
            uskid: 0,
            addid: [0x66; WAI_ADDID_LEN],
            data_pn: [0x01; WAI_KAID_LEN],
            key_announcement_id: [0x02; WAI_KAID_LEN],
            encrypted_key: &[0xCC; 16],
            mic: [0xDD; WAI_MIC_LEN],
        }),
        WaiPayload::MulticastKeyResponse(MulticastKeyResponse {
            flag: 0,
            msk_id: 1,
            uskid: 0,
            addid: [0x66; WAI_ADDID_LEN],
            key_announcement_id: [0x02; WAI_KAID_LEN],
            mic: [0xEE; WAI_MIC_LEN],
        }),
    ];

    let mut wai_buf = [0u8; 512];
    let mut eth_buf = [0u8; 540];
    for (seq, payload) in payloads.iter().enumerate() {
        let len = encode_wai_packet(seq as u16, 0, WAI_MORE_FRAG_BIT, payload, &mut wai_buf)
            .unwrap();
        let parsed = parse_wai_packet(&wai_buf[..len]).unwrap();
        assert_eq!(parsed.header.subtype, payload.subtype());
        assert_eq!(parsed.header.packet_seq, seq as u16);
        assert!(parsed.header.has_more_fragments());
        assert_eq!(parsed.header.length as usize, len);
        assert_eq!(parsed.payload, *payload);

        // Also verify Ethernet II EtherType 0x88B4 wrapper
        let dst = [0x01, 0x02, 0x03, 0x04, 0x05, 0x06];
        let src = [0x11, 0x12, 0x13, 0x14, 0x15, 0x16];
        let eth_len = encode_eth_wai_frame(dst, src, &wai_buf[..len], &mut eth_buf).unwrap();
        assert_eq!(u16::from_be_bytes([eth_buf[12], eth_buf[13]]), WAI_ETHERTYPE);
        let eth = parse_eth_wai_frame(&eth_buf[..eth_len]).unwrap();
        assert_eq!(eth.dst_mac, dst);
        assert_eq!(eth.src_mac, src);
        assert_eq!(eth.wai_bytes, &wai_buf[..len]);

        // Truncated packet must fail cleanly without panicking
        assert!(parse_wai_packet(&wai_buf[..len - 1]).is_err());
    }
}

#[test]
fn wai_header_rejects_invalid_fields() {
    assert_eq!(parse_wai_header(&[]), Err(WapiError::Truncated));
    assert_eq!(parse_wai_header(&[0; 11]), Err(WapiError::Truncated));

    let mut hdr = [0u8; WAI_HEADER_LEN];
    hdr[0..2].copy_from_slice(&2u16.to_be_bytes());
    hdr[2] = 1;
    hdr[3] = 3;
    hdr[6..8].copy_from_slice(&(WAI_HEADER_LEN as u16).to_be_bytes());
    assert_eq!(parse_wai_header(&hdr), Err(WapiError::UnsupportedVersion));

    hdr[0..2].copy_from_slice(&1u16.to_be_bytes());
    hdr[2] = 9;
    assert_eq!(parse_wai_header(&hdr), Err(WapiError::InvalidWaiType));

    hdr[2] = 1;
    hdr[3] = 99;
    assert_eq!(parse_wai_header(&hdr), Err(WapiError::InvalidSubtype));

    hdr[3] = 3;
    hdr[6..8].copy_from_slice(&4u16.to_be_bytes());
    assert_eq!(parse_wai_header(&hdr), Err(WapiError::InvalidLength));

    assert_eq!(
        parse_eth_wai_frame(&[0u8; 14]),
        Err(WapiError::NotWaiFrame)
    );
    assert_eq!(WaiSubtype::from_u8(0), Err(WapiError::InvalidSubtype));
    assert_eq!(WaiSubtype::from_u8(13), Err(WapiError::InvalidSubtype));
}

#[test]
fn sms4_header_and_replay_window() {
    let pn = PacketNumber::from_u128(0x0102_0304_0506_0709);
    let hdr = Sms4Header::new(1, pn);
    let mut buf = [0u8; SMS4_HEADER_LEN + 5 + SMS4_MIC_LEN];
    let wrote = encode_sms4_header(&hdr, &mut buf).unwrap();
    assert_eq!(wrote, SMS4_HEADER_LEN);
    buf[SMS4_HEADER_LEN..SMS4_HEADER_LEN + 5].copy_from_slice(b"hello");
    buf[SMS4_HEADER_LEN + 5..].fill(0xFE);

    let parsed = parse_sms4_header(&buf).unwrap();
    assert_eq!(parsed, hdr);
    let (h, payload, mic) = split_sms4_frame(&buf).unwrap();
    assert_eq!(h, hdr);
    assert_eq!(payload, b"hello");
    assert_eq!(mic, [0xFE; SMS4_MIC_LEN]);

    // Invalid key index (> 1) rejected
    buf[0] = 2;
    assert_eq!(parse_sms4_header(&buf), Err(WapiError::InvalidFieldValue));
    // Non-zero reserved byte rejected
    buf[0] = 1;
    buf[1] = 0x01;
    assert_eq!(parse_sms4_header(&buf), Err(WapiError::InvalidFieldValue));
    buf[1] = 0x00;
    // Truncated frame rejected
    assert_eq!(
        split_sms4_frame(&buf[..SMS4_HEADER_LEN + SMS4_MIC_LEN - 1]),
        Err(WapiError::Truncated)
    );

    // `with_initial_pn` treats the initial PN as already consumed.
    let seeded = ReplayWindow::with_initial_pn(PacketNumber::from_u128(5), Some(true));
    assert_eq!(
        seeded.check(PacketNumber::from_u128(5)),
        Err(WapiError::ReplayDetected)
    );
    assert_eq!(seeded.check(PacketNumber::from_u128(7)), Ok(()));

    // Replay window with odd-only unicast parity
    let mut win = ReplayWindow::new(Some(true));
    assert_eq!(
        win.check_and_accept(PacketNumber::from_u128(2)),
        Err(WapiError::InvalidPnParity)
    );
    assert!(win.check_and_accept(PacketNumber::from_u128(1)).is_ok());
    assert_eq!(
        win.check_and_accept(PacketNumber::from_u128(1)),
        Err(WapiError::ReplayDetected)
    );
    assert_eq!(
        win.check_and_accept(PacketNumber::from_u128(3)),
        Ok(())
    );
    assert_eq!(
        PacketNumber::from_u128(u128::MAX).next_multicast(),
        None
    );
    assert_eq!(
        PacketNumber::from_u128(1).next_unicast(),
        Some(PacketNumber::from_u128(3))
    );
    assert!(constant_time_eq(&[1, 2, 3], &[1, 2, 3]));
    assert!(!constant_time_eq(&[1, 2, 3], &[1, 2, 4]));
    assert!(!constant_time_eq(&[1, 2], &[1, 2, 3]));
}

#[test]
fn fsm_psk_handshake_and_rekeying() {
    let addid = [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 1, 2, 3, 4, 5, 6];
    let psk = b"test-wapi-psk-secret";
    let mut crypto = StubCrypto::new(1);
    let mut ae = WaiFsm::new(WaiConfig::new(WaiRole::Ae, WapiAuthMode::Psk, addid));
    let mut asue = WaiFsm::new(WaiConfig::new(WaiRole::Asue, WapiAuthMode::Psk, addid));

    ae.derive_base_key(&mut crypto, psk).unwrap();
    asue.derive_base_key(&mut crypto, psk).unwrap();
    assert_eq!(ae.bkid(), asue.bkid());
    assert_eq!(ae.state(), WaiState::BaseKeyReady);

    // 1. AE starts Unicast Key Negotiation
    assert_eq!(
        ae.step(WaiEvent::Start, &mut crypto).unwrap(),
        WaiAction::SendUnicastKeyRequest
    );
    let ureq = WaiPacket {
        header: WaiHeader::new(WaiSubtype::UnicastKeyRequest, ae.packet_seq(), 0),
        payload: WaiPayload::UnicastKeyRequest(UnicastKeyRequest {
            flag: 0,
            bkid: *ae.bkid(),
            uskid: ae.uskid(),
            addid,
            ae_challenge: *ae.ae_nonce(),
        }),
    };
    assert_eq!(
        asue.step(WaiEvent::RxPacket(ureq), &mut crypto).unwrap(),
        WaiAction::SendUnicastKeyResponse
    );

    // 2. ASUE responds -> AE confirms (with armed MIC verification)
    let mic = [0x5A; WAI_MIC_LEN];
    ae.set_expected_mic(mic);
    let uresp = WaiPacket {
        header: WaiHeader::new(WaiSubtype::UnicastKeyResponse, asue.packet_seq(), 0),
        payload: WaiPayload::UnicastKeyResponse(UnicastKeyResponse {
            flag: 0,
            bkid: *asue.bkid(),
            uskid: asue.uskid(),
            addid,
            asue_challenge: *asue.asue_nonce(),
            ae_challenge: *asue.ae_nonce(),
            wapi_ie: &[],
            mic,
        }),
    };
    assert_eq!(
        ae.step(WaiEvent::RxPacket(uresp), &mut crypto).unwrap(),
        WaiAction::SendUnicastKeyConfirm
    );

    // 3. ASUE receives Confirm -> installs unicast key
    asue.set_expected_mic(mic);
    let uconf = WaiPacket {
        header: WaiHeader::new(WaiSubtype::UnicastKeyConfirm, ae.packet_seq(), 0),
        payload: WaiPayload::UnicastKeyConfirm(UnicastKeyConfirm {
            flag: 0,
            bkid: *ae.bkid(),
            uskid: ae.uskid(),
            addid,
            asue_challenge: *asue.asue_nonce(),
            wapi_ie: &[],
            mic,
        }),
    };
    assert_eq!(
        asue.step(WaiEvent::RxPacket(uconf), &mut crypto).unwrap(),
        WaiAction::InstallUnicastKey { uskid: 0 }
    );
    assert_eq!(ae.state(), WaiState::MulticastKeyPending);
    assert_eq!(asue.state(), WaiState::MulticastKeyPending);

    // 4. Multicast key announcement
    assert_eq!(
        ae.step(WaiEvent::Start, &mut crypto).unwrap(),
        WaiAction::SendMulticastKeyAnnounce
    );
    let mann = WaiPacket {
        header: WaiHeader::new(WaiSubtype::MulticastKeyAnnounce, ae.packet_seq(), 0),
        payload: WaiPayload::MulticastKeyAnnounce(MulticastKeyAnnounce {
            flag: 0,
            msk_id: ae.msk_id(),
            uskid: ae.uskid(),
            addid,
            data_pn: [0; WAI_KAID_LEN],
            key_announcement_id: *ae.key_announcement_id(),
            encrypted_key: &[0u8; 16],
            mic,
        }),
    };
    asue.set_expected_mic(mic);
    assert_eq!(
        asue.step(WaiEvent::RxPacket(mann), &mut crypto).unwrap(),
        WaiAction::SendMulticastKeyResponse
    );
    let mresp = WaiPacket {
        header: WaiHeader::new(WaiSubtype::MulticastKeyResponse, asue.packet_seq(), 0),
        payload: WaiPayload::MulticastKeyResponse(MulticastKeyResponse {
            flag: 0,
            msk_id: asue.msk_id(),
            uskid: asue.uskid(),
            addid,
            key_announcement_id: *asue.key_announcement_id(),
            mic,
        }),
    };
    ae.set_expected_mic(mic);
    assert_eq!(
        ae.step(WaiEvent::RxPacket(mresp), &mut crypto).unwrap(),
        WaiAction::InstallMulticastKey { msk_id: 0 }
    );
    assert_eq!(ae.state(), WaiState::Authenticated);
    assert_eq!(asue.state(), WaiState::Authenticated);

    // 5. Multicast rekeying toggles msk_id
    assert_eq!(
        ae.step(WaiEvent::TriggerMulticastRekey, &mut crypto)
            .unwrap(),
        WaiAction::SendMulticastKeyAnnounce
    );
    assert_eq!(ae.msk_id(), 1);
    // Reject mismatched MIC on MulticastKeyResponse
    ae.set_expected_mic([0x11; WAI_MIC_LEN]);
    let bad_mresp = WaiPacket {
        header: WaiHeader::new(WaiSubtype::MulticastKeyResponse, 10, 0),
        payload: WaiPayload::MulticastKeyResponse(MulticastKeyResponse {
            flag: 0,
            msk_id: ae.msk_id(),
            uskid: ae.uskid(),
            addid,
            key_announcement_id: *ae.key_announcement_id(),
            mic: [0x22; WAI_MIC_LEN],
        }),
    };
    assert_eq!(
        ae.step(WaiEvent::RxPacket(bad_mresp), &mut crypto),
        Err(WapiError::MicMismatch)
    );

    // 6. Replayed unicast rekey request in Authenticated state is rejected
    let replay_ureq = WaiPacket {
        header: WaiHeader::new(WaiSubtype::UnicastKeyRequest, 1, 0),
        payload: WaiPayload::UnicastKeyRequest(UnicastKeyRequest {
            flag: 0,
            bkid: *asue.bkid(),
            uskid: 1,
            addid,
            ae_challenge: [0x33; WAI_NONCE_LEN],
        }),
    };
    assert_eq!(
        asue.step(WaiEvent::RxPacket(replay_ureq), &mut crypto),
        Err(WapiError::ReplayDetected)
    );
    // Fresh rekey request with strictly newer packet_seq is accepted
    let fresh_ureq = WaiPacket {
        header: WaiHeader::new(WaiSubtype::UnicastKeyRequest, 2, 0),
        payload: WaiPayload::UnicastKeyRequest(UnicastKeyRequest {
            flag: 0,
            bkid: *asue.bkid(),
            uskid: 1,
            addid,
            ae_challenge: [0x44; WAI_NONCE_LEN],
        }),
    };
    assert_eq!(
        asue.step(WaiEvent::RxPacket(fresh_ureq), &mut crypto).unwrap(),
        WaiAction::SendUnicastKeyResponse
    );
    assert_eq!(asue.state(), WaiState::RekeyingUnicast);
}

#[test]
fn fsm_cert_flow_and_retry_exhaustion() {
    let addid = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12];
    let mut crypto = StubCrypto::new(7);
    let mut ae = WaiFsm::new(WaiConfig::new(WaiRole::Ae, WapiAuthMode::Cert, addid));
    let mut asue = WaiFsm::new(WaiConfig::new(WaiRole::Asue, WapiAuthMode::Cert, addid));

    assert_eq!(
        ae.step(WaiEvent::Start, &mut crypto).unwrap(),
        WaiAction::SendAuthActivation
    );
    let act = WaiPacket {
        header: WaiHeader::new(WaiSubtype::AuthActivation, ae.packet_seq(), 0),
        payload: WaiPayload::AuthActivation(AuthActivation {
            flag: 0,
            auth_id: *ae.auth_id(),
            local_asu_id: b"ASU",
            ae_id: b"AE",
            ecdh_param: &[],
        }),
    };
    assert_eq!(
        asue.step(WaiEvent::RxPacket(act), &mut crypto).unwrap(),
        WaiAction::SendAccessAuthRequest
    );
    let aareq = WaiPacket {
        header: WaiHeader::new(WaiSubtype::AccessAuthRequest, asue.packet_seq(), 0),
        payload: WaiPayload::AccessAuthRequest(AccessAuthRequest {
            flag: 0,
            auth_id: *asue.auth_id(),
            asue_nonce: *asue.asue_nonce(),
            key_data: &[],
            asue_id: b"ASUE",
            ae_id: b"AE",
            asue_cert: &[],
            ecdh_param: &[],
            signature: &[],
        }),
    };
    assert_eq!(
        ae.step(WaiEvent::RxPacket(aareq), &mut crypto).unwrap(),
        WaiAction::SendCertAuthRequest
    );
    let ca_resp = WaiPacket {
        header: WaiHeader::new(WaiSubtype::CertAuthResponse, 3, 0),
        payload: WaiPayload::CertAuthResponse(CertAuthResponse {
            addid,
            ae_nonce: [0x99; WAI_NONCE_LEN],
            asue_nonce: *asue.asue_nonce(),
            cert_result: 0,
            asu_signature: &[],
            ae_signature: &[],
        }),
    };
    assert_eq!(
        ae.step(WaiEvent::RxPacket(ca_resp), &mut crypto).unwrap(),
        WaiAction::SendAccessAuthResponse
    );
    let aaresp = WaiPacket {
        header: WaiHeader::new(WaiSubtype::AccessAuthResponse, ae.packet_seq(), 0),
        payload: WaiPayload::AccessAuthResponse(AccessAuthResponse {
            flag: 0,
            asue_nonce: *asue.asue_nonce(),
            ae_nonce: *ae.ae_nonce(),
            access_result: 0,
            asue_key_data: &[],
            ae_key_data: &[],
            ae_id: b"AE",
            asue_id: b"ASUE",
            cert_result: &[],
            signature: &[],
        }),
    };
    assert_eq!(
        asue.step(WaiEvent::RxPacket(aaresp), &mut crypto).unwrap(),
        WaiAction::None
    );
    assert_eq!(ae.state(), WaiState::BaseKeyReady);
    assert_eq!(asue.state(), WaiState::BaseKeyReady);
    assert_eq!(ae.bkid(), asue.bkid());

    // Exhaust retries on AE after starting unicast key negotiation
    assert_eq!(
        ae.step(WaiEvent::Start, &mut crypto).unwrap(),
        WaiAction::SendUnicastKeyRequest
    );
    for _ in 0..3 {
        assert_eq!(
            ae.step(WaiEvent::Timeout, &mut crypto).unwrap(),
            WaiAction::SendUnicastKeyRequest
        );
    }
    assert_eq!(
        ae.step(WaiEvent::Timeout, &mut crypto).unwrap(),
        WaiAction::AuthFailed(WapiError::RetryLimitExceeded)
    );
    assert_eq!(ae.state(), WaiState::Failed);
    assert_eq!(
        ae.step(WaiEvent::Reset, &mut crypto).unwrap(),
        WaiAction::None
    );
    assert_eq!(ae.state(), WaiState::Idle);
}
