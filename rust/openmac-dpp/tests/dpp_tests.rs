use openmac_dpp::{
    encode_attr, encode_channel_attr, encode_dpp_action, encode_group_attr, encode_status_attr,
    encode_u8_attr, is_dpp_action, parse_dpp_action, parse_dpp_uri, AttrIter, DppAttr,
    DppCapabilities, DppChannel, DppCrypto, DppCryptoSuite, DppError, DppFrameType, DppFsm,
    DppFsmConfig, DppRole, DppState, DppStatus, DppUriChannel, DPP_ACTION_HEADER_LEN,
    DPP_ATTR_CONFIG_OBJECT, DPP_ATTR_CONFIG_REQUEST, DPP_ATTR_CONN_STATUS,
    DPP_ATTR_FINITE_CYCLIC_GROUP, DPP_ATTR_I_BOOTSTRAP_KEY_HASH, DPP_ATTR_I_CAPABILITIES,
    DPP_ATTR_I_NONCE, DPP_ATTR_I_PROTOCOL_KEY, DPP_ATTR_R_BOOTSTRAP_KEY_HASH,
    DPP_ATTR_STATUS, DPP_ATTR_WRAPPED_DATA, DPP_BOOTSTRAP_HASH_LEN, DPP_GROUP_P256,
    DPP_NONCE_LEN, MAX_URI_CHANNELS,
};

/// Deterministic test-only backend implementing [`DppCrypto`].
struct MockCrypto {
    nonce_seed: u8,
    proto_key_tag: u8,
}

impl MockCrypto {
    fn new(nonce_seed: u8, proto_key_tag: u8) -> Self {
        Self {
            nonce_seed,
            proto_key_tag,
        }
    }
}

impl DppCrypto for MockCrypto {
    type Error = ();

    fn hash_bootstrap_key(
        &mut self,
        pub_key: &[u8],
        out: &mut [u8; DPP_BOOTSTRAP_HASH_LEN],
    ) -> Result<(), Self::Error> {
        for (i, b) in out.iter_mut().enumerate() {
            *b = pub_key.get(i % pub_key.len().max(1)).copied().unwrap_or(0) ^ (i as u8);
        }
        Ok(())
    }

    fn generate_nonce(&mut self, out: &mut [u8]) -> Result<(), Self::Error> {
        for (i, b) in out.iter_mut().enumerate() {
            *b = self.nonce_seed.wrapping_add(i as u8);
        }
        self.nonce_seed = self.nonce_seed.wrapping_add(17);
        Ok(())
    }

    fn generate_protocol_key(&mut self, pub_out: &mut [u8]) -> Result<usize, Self::Error> {
        let len = 33;
        if pub_out.len() < len {
            return Err(());
        }
        pub_out[0] = 0x02;
        for b in &mut pub_out[1..len] {
            *b = self.proto_key_tag;
        }
        Ok(len)
    }

    fn derive_shared_secret(
        &mut self,
        peer_pub: &[u8],
        secret_out: &mut [u8],
    ) -> Result<usize, Self::Error> {
        let len = 32;
        if secret_out.len() < len || peer_pub.len() < 2 {
            return Err(());
        }
        // Commutative toy mix so Initiator and Responder derive the same secret.
        let mixed = peer_pub[1] ^ self.proto_key_tag;
        for (i, b) in secret_out[..len].iter_mut().enumerate() {
            *b = mixed.wrapping_add(i as u8);
        }
        Ok(len)
    }

    fn wrap(
        &mut self,
        key: &[u8],
        _aad: &[u8],
        plaintext: &[u8],
        out: &mut [u8],
    ) -> Result<usize, Self::Error> {
        let total = plaintext.len() + 4;
        if out.len() < total || key.is_empty() {
            return Err(());
        }
        for (i, (&p, d)) in plaintext.iter().zip(out.iter_mut()).enumerate() {
            *d = p ^ key[i % key.len()];
        }
        out[plaintext.len()..total].copy_from_slice(&[0xA5, 0x5A, 0xC3, 0x3C]);
        Ok(total)
    }

    fn unwrap(
        &mut self,
        key: &[u8],
        _aad: &[u8],
        ciphertext: &[u8],
        out: &mut [u8],
    ) -> Result<usize, Self::Error> {
        if ciphertext.len() < 4 || key.is_empty() {
            return Err(());
        }
        let body = &ciphertext[..ciphertext.len() - 4];
        let tag = &ciphertext[ciphertext.len() - 4..];
        if tag != [0xA5, 0x5A, 0xC3, 0x3C] || out.len() < body.len() {
            return Err(());
        }
        for (i, (&c, d)) in body.iter().zip(out.iter_mut()).enumerate() {
            *d = c ^ key[i % key.len()];
        }
        Ok(body.len())
    }

    fn compute_auth_tag(
        &mut self,
        key: &[u8],
        data: &[u8],
        out: &mut [u8],
    ) -> Result<usize, Self::Error> {
        let len = 16;
        if out.len() < len || key.is_empty() || data.is_empty() {
            return Err(());
        }
        for (i, b) in out[..len].iter_mut().enumerate() {
            *b = key[i % key.len()] ^ data[i % data.len()];
        }
        Ok(len)
    }

    fn verify_auth_tag(&self, expected: &[u8], received: &[u8]) -> bool {
        if expected.len() != received.len() {
            return false;
        }
        let mut diff = 0u8;
        for (&a, &b) in expected.iter().zip(received.iter()) {
            diff |= a ^ b;
        }
        diff == 0
    }
}

#[test]
fn frame_roundtrip_all_suites_and_types() {
    let suites = [
        DppCryptoSuite::P256Sha256,
        DppCryptoSuite::P384Sha384,
        DppCryptoSuite::P521Sha512,
        DppCryptoSuite::BrainpoolP256r1Sha256,
        DppCryptoSuite::BrainpoolP384r1Sha384,
        DppCryptoSuite::BrainpoolP512r1Sha512,
    ];
    let types = [
        DppFrameType::AuthRequest,
        DppFrameType::AuthResponse,
        DppFrameType::AuthConfirm,
        DppFrameType::PeerDiscoveryRequest,
        DppFrameType::PeerDiscoveryResponse,
        DppFrameType::ConfigResult,
        DppFrameType::ConnectionStatusResult,
        DppFrameType::PresenceAnnouncement,
        DppFrameType::ReconfigAnnouncement,
        DppFrameType::ReconfigAuthRequest,
        DppFrameType::ReconfigAuthResponse,
        DppFrameType::ReconfigAuthConfirm,
    ];
    let payload = [0x01, 0x02, 0x03, 0x04];
    let mut buf = [0u8; 64];

    for suite in suites {
        for ft in types {
            let n = encode_dpp_action(suite, ft, &payload, &mut buf).unwrap();
            assert_eq!(n, DPP_ACTION_HEADER_LEN + payload.len());
            assert!(is_dpp_action(&buf[..n]));
            let parsed = parse_dpp_action(&buf[..n]).unwrap();
            assert_eq!(parsed.crypto_suite, suite);
            assert_eq!(parsed.frame_type, ft);
            assert_eq!(parsed.attrs, &payload);
        }
    }
}

#[test]
fn frame_rejects_malformed_headers() {
    assert_eq!(parse_dpp_action(&[]), Err(DppError::Truncated));
    assert_eq!(parse_dpp_action(&[0x04, 0x09, 0x50]), Err(DppError::Truncated));
    assert!(!is_dpp_action(&[0x04, 0x09, 0x50]));

    let bad_cat = [0x05, 0x09, 0x50, 0x6F, 0x9A, 0x1A, 0x01, 0x00];
    assert_eq!(parse_dpp_action(&bad_cat), Err(DppError::InvalidActionHeader));

    let bad_oui = [0x04, 0x09, 0x00, 0x11, 0x22, 0x1A, 0x01, 0x00];
    assert_eq!(parse_dpp_action(&bad_oui), Err(DppError::InvalidOui));

    let bad_oui_type = [0x04, 0x09, 0x50, 0x6F, 0x9A, 0x13, 0x01, 0x00];
    assert_eq!(parse_dpp_action(&bad_oui_type), Err(DppError::InvalidOui));

    let bad_suite = [0x04, 0x09, 0x50, 0x6F, 0x9A, 0x1A, 0x99, 0x00];
    assert_eq!(
        parse_dpp_action(&bad_suite),
        Err(DppError::InvalidCryptoSuite(0x99))
    );

    let bad_type = [0x04, 0x09, 0x50, 0x6F, 0x9A, 0x1A, 0x01, 0xFE];
    assert_eq!(
        parse_dpp_action(&bad_type),
        Err(DppError::InvalidFrameType(0xFE))
    );

    let mut tiny = [0u8; 4];
    assert_eq!(
        encode_dpp_action(DppCryptoSuite::P256Sha256, DppFrameType::AuthRequest, &[], &mut tiny),
        Err(DppError::BufferTooSmall)
    );
}

#[test]
fn tlv_attr_roundtrip_and_malformed_rejection() {
    let mut buf = [0u8; 256];
    let mut off = 0usize;

    off += encode_status_attr(DppStatus::Ok, &mut buf[off..]).unwrap();
    off += encode_attr(DPP_ATTR_I_BOOTSTRAP_KEY_HASH, &[0xAA; 32], &mut buf[off..]).unwrap();
    off += encode_attr(DPP_ATTR_R_BOOTSTRAP_KEY_HASH, &[0xBB; 32], &mut buf[off..]).unwrap();
    off += encode_attr(DPP_ATTR_I_NONCE, &[0x11; 16], &mut buf[off..]).unwrap();
    off += encode_u8_attr(
        DPP_ATTR_I_CAPABILITIES,
        DppCapabilities::CONFIGURATOR,
        &mut buf[off..],
    )
    .unwrap();
    off += encode_group_attr(DPP_GROUP_P256, &mut buf[off..]).unwrap();
    off += encode_channel_attr(
        DppChannel {
            operating_class: 81,
            channel: 6,
        },
        &mut buf[off..],
    )
    .unwrap();
    off += encode_attr(DPP_ATTR_WRAPPED_DATA, &[1, 2, 3], &mut buf[off..]).unwrap();
    off += encode_attr(DPP_ATTR_CONFIG_REQUEST, b"{}", &mut buf[off..]).unwrap();
    off += encode_attr(DPP_ATTR_CONFIG_OBJECT, b"{}", &mut buf[off..]).unwrap();
    off += encode_attr(DPP_ATTR_CONN_STATUS, &[0x00], &mut buf[off..]).unwrap();
    off += encode_attr(0x1FFF, &[0xDE, 0xAD], &mut buf[off..]).unwrap();

    let items: std::vec::Vec<_> = AttrIter::new(&buf[..off]).collect::<Result<_, _>>().unwrap();
    assert_eq!(items.len(), 12);
    assert_eq!(items[0], DppAttr::Status(DppStatus::Ok));
    assert_eq!(items[1], DppAttr::InitiatorBootstrapKeyHash(&[0xAA; 32]));
    assert_eq!(items[2], DppAttr::ResponderBootstrapKeyHash(&[0xBB; 32]));
    assert_eq!(items[3], DppAttr::InitiatorNonce(&[0x11; 16]));
    assert_eq!(
        items[4],
        DppAttr::InitiatorCapabilities(DppCapabilities::configurator())
    );
    assert_eq!(items[5], DppAttr::FiniteCyclicGroup(DPP_GROUP_P256));
    assert_eq!(
        items[6],
        DppAttr::Channel(DppChannel {
            operating_class: 81,
            channel: 6
        })
    );
    assert_eq!(items[7], DppAttr::WrappedData(&[1, 2, 3]));
    assert_eq!(items[8], DppAttr::ConfigRequest(b"{}"));
    assert_eq!(items[9], DppAttr::ConfigObject(b"{}"));
    assert_eq!(items[10], DppAttr::ConnectionStatus(&[0x00]));
    assert!(matches!(items[11], DppAttr::Unknown(raw) if raw.id == 0x1FFF));

    // Truncated TLV header.
    assert!(matches!(
        AttrIter::new(&[0x00, 0x10]).next(),
        Some(Err(DppError::Truncated))
    ));
    // Declared length exceeds remaining bytes.
    assert!(matches!(
        AttrIter::new(&[0x04, 0x10, 0xFF, 0xFF, 0x01]).next(),
        Some(Err(DppError::Truncated))
    ));
    // Invalid status value.
    let bad_status = [0x00, 0x10, 0x01, 0x00, 0xFE];
    assert!(matches!(
        AttrIter::new(&bad_status).next(),
        Some(Err(DppError::InvalidAttributeValue { id: DPP_ATTR_STATUS }))
    ));
    // Wrong fixed length for finite cyclic group.
    let bad_group = [0x12, 0x10, 0x01, 0x00, 0x13];
    assert!(matches!(
        AttrIter::new(&bad_group).next(),
        Some(Err(DppError::InvalidAttributeLength {
            id: DPP_ATTR_FINITE_CYCLIC_GROUP,
            len: 1
        }))
    ));
}

#[test]
fn uri_parser_valid_and_invalid() {
    let uri = parse_dpp_uri(
        "DPP:C:81/1,6,11,115/36;M:020000000001;V:2;I:bench-sensor;X:ignored;K:MDkwEwYHKoZIzj0;;",
    )
    .unwrap();
    assert_eq!(
        uri.channel_list(),
        &[
            DppUriChannel {
                operating_class: 81,
                channel: 1
            },
            DppUriChannel {
                operating_class: 81,
                channel: 6
            },
            DppUriChannel {
                operating_class: 81,
                channel: 11
            },
            DppUriChannel {
                operating_class: 115,
                channel: 36
            },
        ]
    );
    assert_eq!(uri.mac, Some([0x02, 0x00, 0x00, 0x00, 0x00, 0x01]));
    assert_eq!(uri.version, Some(2));
    assert_eq!(uri.info, Some("bench-sensor"));
    assert_eq!(uri.public_key_b64, "MDkwEwYHKoZIzj0");

    assert_eq!(parse_dpp_uri("C:81/1;K:abc;;"), Err(DppError::InvalidUri));
    assert_eq!(parse_dpp_uri("DPP:K:abc"), Err(DppError::InvalidUri));
    assert_eq!(parse_dpp_uri("DPP:C:81/1;;"), Err(DppError::InvalidUri));
    assert_eq!(
        parse_dpp_uri("DPP:M:1234;K:abc;;"),
        Err(DppError::InvalidUri)
    );
    assert_eq!(
        parse_dpp_uri("DPP:C:6;;K:abc;;"),
        Err(DppError::InvalidUri)
    );

    // Overflow fixed channel list capacity cleanly.
    let mut too_many = std::string::String::from("DPP:C:81/1");
    for ch in 2..=(MAX_URI_CHANNELS + 2) {
        too_many.push(',');
        too_many.push_str(&ch.to_string());
    }
    too_many.push_str(";K:abc;;");
    assert_eq!(parse_dpp_uri(&too_many), Err(DppError::TooManyChannels));
}

#[test]
fn fsm_full_onboarding_handshake() {
    let i_hash = [0x11; DPP_BOOTSTRAP_HASH_LEN];
    let r_hash = [0x22; DPP_BOOTSTRAP_HASH_LEN];

    let mut initiator = DppFsm::new(DppFsmConfig {
        role: DppRole::Initiator,
        crypto_suite: DppCryptoSuite::P256Sha256,
        capabilities: DppCapabilities::configurator(),
        local_bootstrap_hash: i_hash,
        peer_bootstrap_hash: Some(r_hash),
        channel: Some(DppChannel {
            operating_class: 81,
            channel: 6,
        }),
    });
    let mut responder = DppFsm::new(DppFsmConfig {
        role: DppRole::Responder,
        crypto_suite: DppCryptoSuite::P256Sha256,
        capabilities: DppCapabilities::enrollee(),
        local_bootstrap_hash: r_hash,
        peer_bootstrap_hash: None,
        channel: None,
    });

    let mut i_crypto = MockCrypto::new(0x10, 0x3A);
    let mut r_crypto = MockCrypto::new(0x40, 0x5B);
    let mut wire = [0u8; 512];

    // Presence Announcement.
    let n = responder.build_presence_announcement(&mut wire).unwrap();
    let ann = parse_dpp_action(&wire[..n]).unwrap();
    assert_eq!(ann.frame_type, DppFrameType::PresenceAnnouncement);

    // 1. Auth Request: Initiator -> Responder.
    let n = initiator.build_auth_request(&mut i_crypto, &mut wire).unwrap();
    assert_eq!(initiator.state(), DppState::AuthRequestSent);
    responder.handle_auth_request(&mut r_crypto, &wire[..n]).unwrap();
    assert_eq!(responder.state(), DppState::AuthRequestReceived);
    assert_eq!(
        responder.peer_capabilities(),
        Some(DppCapabilities::configurator())
    );

    // 2. Auth Response: Responder -> Initiator.
    let n = responder.build_auth_response(&mut r_crypto, &mut wire).unwrap();
    assert_eq!(responder.state(), DppState::AuthResponseSent);
    initiator.handle_auth_response(&mut i_crypto, &wire[..n]).unwrap();
    assert_eq!(initiator.state(), DppState::Authenticated);
    assert_eq!(
        initiator.peer_capabilities(),
        Some(DppCapabilities::enrollee())
    );

    // 3. Auth Confirm: Initiator -> Responder.
    let n = initiator.build_auth_confirm(&mut i_crypto, &mut wire).unwrap();
    responder.handle_auth_confirm(&mut r_crypto, &wire[..n]).unwrap();
    assert_eq!(responder.state(), DppState::Authenticated);

    // 4. Config Result: Responder -> Initiator.
    let n = responder
        .build_config_result(&mut r_crypto, DppStatus::Ok, &mut wire)
        .unwrap();
    assert_eq!(responder.state(), DppState::Configured);
    let status = initiator
        .handle_config_result(&mut i_crypto, &wire[..n])
        .unwrap();
    assert_eq!(status, DppStatus::Ok);
    assert_eq!(initiator.state(), DppState::Configured);

    // Reset returns FSM to Idle cleanly.
    initiator.reset();
    assert_eq!(initiator.state(), DppState::Idle);
    assert_eq!(initiator.peer_capabilities(), None);
}

#[test]
fn fsm_rejects_mismatched_bootstrap_hash_and_bad_nonce_length() {
    let mut responder = DppFsm::new(DppFsmConfig {
        role: DppRole::Responder,
        crypto_suite: DppCryptoSuite::P256Sha256,
        capabilities: DppCapabilities::enrollee(),
        local_bootstrap_hash: [0x22; DPP_BOOTSTRAP_HASH_LEN],
        peer_bootstrap_hash: None,
        channel: None,
    });
    let mut r_crypto = MockCrypto::new(1, 2);

    let mut attrs = [0u8; 256];
    let mut off = 0;
    off += encode_attr(DPP_ATTR_R_BOOTSTRAP_KEY_HASH, &[0x99; 32], &mut attrs[off..]).unwrap();
    off += encode_attr(DPP_ATTR_I_BOOTSTRAP_KEY_HASH, &[0x11; 32], &mut attrs[off..]).unwrap();
    off += encode_attr(DPP_ATTR_I_PROTOCOL_KEY, &[0x02; 33], &mut attrs[off..]).unwrap();
    off += encode_attr(DPP_ATTR_I_NONCE, &[0x01; DPP_NONCE_LEN], &mut attrs[off..]).unwrap();
    off += encode_u8_attr(DPP_ATTR_I_CAPABILITIES, 0x02, &mut attrs[off..]).unwrap();

    let mut wire = [0u8; 256];
    let n = encode_dpp_action(
        DppCryptoSuite::P256Sha256,
        DppFrameType::AuthRequest,
        &attrs[..off],
        &mut wire,
    )
    .unwrap();

    assert_eq!(
        responder.handle_auth_request(&mut r_crypto, &wire[..n]),
        Err(DppError::BootstrapKeyMismatch)
    );
    assert_eq!(responder.state(), DppState::Failed(DppStatus::NoMatch));
}
