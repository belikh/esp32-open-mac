//! Official standards vector verification for `openmac_lte::sim`:
//! - FIPS 197 AES-128 & 3GPP TS 35.207 §3 Rijndael Test Sets 1–6
//! - RFC 4493 AES-128-CMAC (all 4 official examples + streaming check)
//! - FIPS 180-4 SHA-256 & RFC 4231 HMAC-SHA256 (all 7 official test cases)
//! - 3GPP TS 33.401 Annex C.1 `128-EEA2` (Test Sets 1–4)
//! - 3GPP TS 33.401 Annex C.2 `128-EIA2` (byte-aligned Test Sets 2 and 5)
//! - 3GPP TS 33.401 Annex A `KDF` (`K_ASME`, `K_eNB`, `K_NAS*`, `K_RRC*`, `K_UP*`)
//! - 3GPP TS 35.207 Test Sets 1–6 (`compute_opc`, `f1`, `f1*`, `f2`, `f3`, `f4`, `f5`, `f5*`)
//! - 3GPP TS 33.102 Annex C `SQN` freshness window, `AUTS` resync, and `SimProfile`

use openmac_lte::sim::crypto::{
    aes128_cmac, aes128_encrypt_block, ct_eq, derive_alg_key, derive_k_asme, derive_k_enb,
    derive_k_nas_enc, derive_k_nas_int, derive_k_rrc_enc, derive_k_rrc_int, derive_k_up_enc,
    derive_k_up_int, eea2, eia2, hmac_sha256, kdf, sha256, zeroize, Aes128Cmac, HmacSha256,
    Sha256, ALG_TYPE_NAS_ENC, ALG_TYPE_NAS_INT, ALG_TYPE_RRC_ENC, ALG_TYPE_RRC_INT,
    ALG_TYPE_UP_ENC, ALG_TYPE_UP_INT, EEA0, EEA1, EEA2, EIA0, EIA1, EIA2,
};
use openmac_lte::sim::milenage::{
    sqn_from_bytes, sqn_to_bytes, Milenage, MilenageResult, SqnWindow, RESYNC_AMF, SQN_DELTA,
    SQN_MAX,
};
use openmac_lte::sim::profile::{tlv_tag, Plmn, SimProfile, DEFAULT_AMF};
use openmac_lte::LteError;

fn hex(s: &str) -> Vec<u8> {
    let clean: Vec<u8> = s.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    assert!(clean.len() % 2 == 0, "odd hex length in test vector");
    clean
        .chunks_exact(2)
        .map(|pair| {
            let hi = (pair[0] as char).to_digit(16).expect("hex") as u8;
            let lo = (pair[1] as char).to_digit(16).expect("hex") as u8;
            (hi << 4) | lo
        })
        .collect()
}

fn hex_arr<const N: usize>(s: &str) -> [u8; N] {
    let v = hex(s);
    assert_eq!(v.len(), N, "expected {} bytes for vector {}", N, s);
    let mut out = [0u8; N];
    out.copy_from_slice(&v);
    out
}

fn to_hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut out, "{:02x}", b);
    }
    out
}

fn build_autn(m: &Milenage, rand: &[u8; 16], sqn: &[u8; 6], amf: &[u8; 2]) -> [u8; 16] {
    let keys = m.f2345(rand);
    let mac_a = m.f1(rand, sqn, amf);
    let mut autn = [0u8; 16];
    for i in 0..6 {
        autn[i] = sqn[i] ^ keys.ak[i];
    }
    autn[6..8].copy_from_slice(amf);
    autn[8..16].copy_from_slice(&mac_a);
    autn
}

fn assert_masked_eq(actual: &[u8], expected: &[u8], bit_len: usize, label: &str) {
    let full_bytes = bit_len / 8;
    let rem_bits = bit_len % 8;
    assert_eq!(actual.len(), expected.len(), "{label}: length mismatch");
    assert_eq!(
        &actual[..full_bytes],
        &expected[..full_bytes],
        "{label}: full bytes mismatch"
    );
    if rem_bits != 0 {
        let mask = 0xffu8 << (8 - rem_bits);
        assert_eq!(
            actual[full_bytes] & mask,
            expected[full_bytes] & mask,
            "{label}: final partial byte mismatch (rem_bits={rem_bits})"
        );
    }
}

#[test]
fn ct_eq_and_zeroize_behaviour() {
    let a = [0x11u8, 0x22, 0x33, 0x44];
    let b = [0x11u8, 0x22, 0x33, 0x44];
    let c = [0x11u8, 0x22, 0x33, 0x45];
    let d = [0x11u8, 0x22, 0x33];

    assert!(ct_eq(&a, &b));
    assert!(!ct_eq(&a, &c));
    assert!(!ct_eq(&a, &d));
    assert!(ct_eq(&[], &[]));

    let mut secret = [0xde, 0xad, 0xbe, 0xef, 0xca, 0xfe];
    zeroize(&mut secret);
    assert_eq!(secret, [0u8; 6]);
}

#[test]
fn aes128_fips_197_and_ts35207_vectors() {
    // FIPS 197 Appendix B.
    let key = hex_arr::<16>("2b7e1516 28aed2a6 abf71588 09cf4f3c");
    let pt = hex_arr::<16>("3243f6a8 885a308d 313198a2 e0370734");
    let ct = hex_arr::<16>("3925841d 02dc09fb dc118597 196a0b32");
    assert_eq!(aes128_encrypt_block(&key, &pt), ct);

    // FIPS 197 Appendix C.1.
    let key = hex_arr::<16>("00010203 04050607 08090a0b 0c0d0e0f");
    let pt = hex_arr::<16>("00112233 44556677 8899aabb ccddeeff");
    let ct = hex_arr::<16>("69c4e0d8 6a7b0430 d8cdb780 70b4c55a");
    assert_eq!(aes128_encrypt_block(&key, &pt), ct);

    // 3GPP TS 35.207 V19.0.0 §3.3–3.8 Rijndael Test Sets 1–6.
    let sets = [
        (
            "465b5ce8 b199b49f aa5f0a2e e238a6bc",
            "ee36f7cf 037d37d3 692f7f03 99e7949a",
            "9e2980c5 9739da67 b136355e 3cede6a2",
        ),
        (
            "0396eb31 7b6d1c36 f19c1c84 cd6ffd16",
            "93cc3640 c5d6a521 d81235bd 0882bf0a",
            "009a9e09 96561525 f611667b bf79e226",
        ),
        (
            "fec86ba6 eb707ed0 8905757b 1bb44b8f",
            "8f7a8f0d 108b7f2d 97a53eac c1d958d9",
            "5d9bce85 4decaf0d a93d28b7 e35f608c",
        ),
        (
            "9e5944ae a94b8116 5c82fbf9 f32db751",
            "68c98bbf ab628ec1 adf2a3d9 0c34a751",
            "db2944cc e8e683cd 03fff199 31a12135",
        ),
        (
            "4ab1deb0 5ca6ceb0 51fc98e7 7d026a84",
            "a840b1dd 60249aa3 22016b4b 31daf3b8",
            "02bffada 7137c492 c00e8452 d8c76eaa",
        ),
        (
            "6c38a116 ac280c45 4f59332e e35c8c4f",
            "d66789ef f5996b9c ffd89e0a 77148657",
            "bdf226fe cf9ff996 1e5c2621 b764efb1",
        ),
    ];
    for (idx, (k, p, c)) in sets.iter().enumerate() {
        assert_eq!(
            aes128_encrypt_block(&hex_arr::<16>(k), &hex_arr::<16>(p)),
            hex_arr::<16>(c),
            "TS 35.207 Rijndael test set {}",
            idx + 1
        );
    }
}

#[test]
fn aes128_cmac_rfc_4493_all_vectors() {
    let key = hex_arr::<16>("2b7e1516 28aed2a6 abf71588 09cf4f3c");
    let cases = [
        ("", "bb1d6929 e9593728 7fa37d12 9b756746"),
        (
            "6bc1bee2 2e409f96 e93d7e11 7393172a",
            "070a16b4 6b4d4144 f79bdd9d d04a287c",
        ),
        (
            "6bc1bee2 2e409f96 e93d7e11 7393172a \
             ae2d8a57 1e03ac9c 9eb76fac 45af8e51 \
             30c81c46 a35ce411",
            "dfa66747 de9ae630 30ca3261 1497c827",
        ),
        (
            "6bc1bee2 2e409f96 e93d7e11 7393172a \
             ae2d8a57 1e03ac9c 9eb76fac 45af8e51 \
             30c81c46 a35ce411 e5fbc119 1a0a52ef \
             f69f2445 df4f9b17 ad2b417b e66c3710",
            "51f0bebf 7e3b9d92 fc497417 79363cfe",
        ),
    ];

    for (idx, (msg_hex, mac_hex)) in cases.iter().enumerate() {
        let msg = hex(msg_hex);
        let expected = hex_arr::<16>(mac_hex);
        assert_eq!(aes128_cmac(&key, &msg), expected, "RFC 4493 example {}", idx + 1);

        // Verify streaming byte-by-byte produces identical output.
        let mut cmac = Aes128Cmac::new(&key);
        for chunk in msg.chunks(1) {
            cmac.update(chunk);
        }
        assert_eq!(
            cmac.finalize(),
            expected,
            "RFC 4493 streaming example {}",
            idx + 1
        );
    }
}

#[test]
fn sha256_fips_180_4_and_hmac_rfc_4231_vectors() {
    // FIPS 180-4 SHA-256 vectors.
    assert_eq!(
        sha256(b""),
        hex_arr::<32>("e3b0c442 98fc1c14 9afbf4c8 996fb924 27ae41e4 649b934c a495991b 7852b855")
    );
    assert_eq!(
        sha256(b"abc"),
        hex_arr::<32>("ba7816bf 8f01cfea 414140de 5dae2223 b00361a3 96177a9c b410ff61 f20015ad")
    );
    let long = b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
    let expected_long =
        hex_arr::<32>("248d6a61 d20638b8 e5c02693 0c3e6039 a33ce459 64ff2167 f6ecedd4 19db06c1");
    assert_eq!(sha256(long), expected_long);

    let mut streamed = Sha256::new();
    for chunk in long.chunks(7) {
        streamed.update(chunk);
    }
    assert_eq!(streamed.finalize(), expected_long);

    // RFC 4231 HMAC-SHA256 Test Cases 1–7.
    let tc1_key = vec![0x0bu8; 20];
    let tc1_exp = hex_arr::<32>("b0344c61 d8db3853 5ca8afce af0bf12b 881dc200 c9833da7 26e9376c 2e32cff7");
    assert_eq!(hmac_sha256(&tc1_key, b"Hi There"), tc1_exp);

    let tc2_exp = hex_arr::<32>("5bdcc146 bf60754e 6a042426 089575c7 5a003f08 9d273983 9dec58b9 64ec3843");
    assert_eq!(hmac_sha256(b"Jefe", b"what do ya want for nothing?"), tc2_exp);

    let tc3_key = vec![0xaau8; 20];
    let tc3_data = vec![0xddu8; 50];
    let tc3_exp = hex_arr::<32>("773ea91e 36800e46 854db8eb d09181a7 2959098b 3ef8c122 d9635514 ced565fe");
    assert_eq!(hmac_sha256(&tc3_key, &tc3_data), tc3_exp);

    let tc4_key: Vec<u8> = (0x01u8..=0x19u8).collect();
    let tc4_data = vec![0xcdu8; 50];
    let tc4_exp = hex_arr::<32>("82558a38 9a443c0e a4cc8198 99f2083a 85f0faa3 e578f807 7a2e3ff4 6729665b");
    assert_eq!(hmac_sha256(&tc4_key, &tc4_data), tc4_exp);

    let tc5_key = vec![0x0cu8; 20];
    let tc5_mac = hmac_sha256(&tc5_key, b"Test With Truncation");
    assert_eq!(&tc5_mac[..16], &hex("a3b61674 73100ee0 6e0c796c 2955552b")[..]);

    let tc6_key = vec![0xaau8; 131];
    let tc6_data = b"Test Using Larger Than Block-Size Key - Hash Key First";
    let tc6_exp = hex_arr::<32>("60e43159 1ee0b67f 0d8a26aa cbf5b77f 8e0bc621 3728c514 0546040f 0ee37f54");
    assert_eq!(hmac_sha256(&tc6_key, tc6_data), tc6_exp);

    let tc7_data = b"This is a test using a larger than block-size key and a larger than block-size data. The key needs to be hashed before being used by the HMAC algorithm.";
    let tc7_exp = hex_arr::<32>("9b09ffa7 1b942fcb 27635fbc d5b0e944 bfdc6364 4f071393 8a7f5153 5c3a35e2");
    assert_eq!(hmac_sha256(&tc6_key, tc7_data), tc7_exp);

    let mut mac = HmacSha256::new(&tc6_key);
    for chunk in tc7_data.chunks(13) {
        mac.update(chunk);
    }
    assert_eq!(mac.finalize(), tc7_exp);
}

#[test]
fn eea2_ts33401_annex_c1_test_sets_1_to_4() {
    struct Eea2Vec {
        name: &'static str,
        key: &'static str,
        count: u32,
        bearer: u8,
        direction: u8,
        bit_len: usize,
        plaintext: &'static str,
        ciphertext: &'static str,
    }

    // Official 3GPP TS 33.401 V19.2.0 Annex C.1.1–C.1.4.
    let vectors = [
        Eea2Vec {
            name: "C.1.1 Test Set 1",
            key: "d3c5d592 327fb11c 4035c668 0af8c6d1",
            count: 0x398a_59b4,
            bearer: 0x15,
            direction: 1,
            bit_len: 253,
            plaintext: "981ba682 4c1bfb1a b4854720 29b71d80 8ce33e2c c3c0b5fc 1f3de8a6 dc66b1f0",
            ciphertext: "e9fed8a6 3d155304 d71df20b f3e82214 b20ed7da d2f233dc 3c22d7bd eeed8e78",
        },
        Eea2Vec {
            name: "C.1.2 Test Set 2",
            key: "2bd6459f 82c440e0 952c4910 4805ff48",
            count: 0xc675_a64b,
            bearer: 0x0c,
            direction: 1,
            bit_len: 798,
            plaintext: "7ec61272 743bf161 4726446a 6c38ced1 66f6ca76 eb543004 4286346c ef130f92 \
                        922b0345 0d3a9975 e5bd2ea0 eb55ad8e 1b199e3e c4316020 e9a1b285 e7627953 \
                        59b7bdfd 39bef4b2 484583d5 afe082ae e638bf5f d5a60619 3901a08f 4ab41aab \
                        9b134880",
            ciphertext: "59616053 53c64bdc a15b195e 288553a9 10632506 d6200aa7 90c4c806 c99904cf \
                         2445cc50 bb1cf168 a4967373 4e081b57 e324ce52 59c0e78d 4cd97b87 0976503c \
                         0943f2cb 5ae8f052 c7b7d392 239587b8 956086bc ab188360 42e2e6ce 42432a17 \
                         105c53d0",
        },
        Eea2Vec {
            name: "C.1.3 Test Set 3",
            key: "0a8b6bd8 d9b08b08 d64e32d1 817777fb",
            count: 0x544d_49cd,
            bearer: 0x04,
            direction: 0,
            bit_len: 310,
            plaintext: "fd40a41d 370a1f65 74509568 7d47ba1d 36d2349e 23f64439 2c8ea9c4 9d40c132 \
                        71aff264 d0f24800",
            ciphertext: "75750d37 b4bba2a4 dedb3423 5bd68c66 45acdaac a48138a3 b0c471e2 a7041a57 \
                         6423d292 7287f000",
        },
        Eea2Vec {
            name: "C.1.4 Test Set 4",
            key: "aa1f95ae a533bcb3 2eb63bf5 2d8f831a",
            count: 0x72d8_c671,
            bearer: 0x10,
            direction: 1,
            bit_len: 1022,
            plaintext: "fb1b96c5 c8badfb2 e8e8edfd e78e57f2 ad81e741 03fc430a 534dcc37 afcec70e \
                        1517bb06 f27219da e49022dd c47a068d e4c9496a 951a6b09 edbdc864 c7adbd74 \
                        0ac50c02 2f3082ba fd22d781 97c5d508 b977bca1 3f32e652 e74ba728 576077ce \
                        628c535e 87dc6077 ba07d290 68590c8c b5f1088e 082cfa0e c961302d 69cf3d44",
            ciphertext: "dfb440ac b3773549 efc04628 aeb8d815 6275230b dc690d94 b00d8d95 f28c4b56 \
                         307f60f4 ca55eba6 61ebba72 ac808fa8 c49e2678 8ed04a5d 606cb418 de74878b \
                         9a22f8ef 29590bc4 eb57c9fa f7c41524 a885b897 9c423f2f 8f8e0592 a9879201 \
                         be7ff977 7a162ab8 10feb324 ba74c4c1 56e04d39 09720965 3ac33e5a 5f2d8864",
        },
    ];

    for v in &vectors {
        let key = hex_arr::<16>(v.key);
        let pt = hex(v.plaintext);
        let expected_ct = hex(v.ciphertext);
        let mut buf = pt.clone();

        eea2(v.count, v.bearer, v.direction, &key, &mut buf).unwrap();
        assert_masked_eq(&buf, &expected_ct, v.bit_len, v.name);

        // Encrypting ciphertext again recovers the original plaintext.
        eea2(v.count, v.bearer, v.direction, &key, &mut buf).unwrap();
        assert_eq!(buf, pt, "{}: decrypt round-trip", v.name);
    }

    // Parameter bounds validation.
    let key = [0u8; 16];
    let mut data = [0u8; 4];
    assert_eq!(eea2(0, 32, 0, &key, &mut data), Err(LteError::InvalidArg));
    assert_eq!(eea2(0, 0, 2, &key, &mut data), Err(LteError::InvalidArg));
}

#[test]
fn eia2_ts33401_annex_c2_byte_aligned_sets_2_and_5() {
    // Official 3GPP TS 33.401 V19.2.0 Annex C.2.2 (64-bit, single exact block -> K1).
    let ik2 = hex_arr::<16>("d3c5d592 327fb11c 4035c668 0af8c6d1");
    let msg2 = hex("484583d5 afe082ae");
    assert_eq!(
        eia2(0x398a_59b4, 0x1a, 1, &ik2, &msg2).unwrap(),
        hex_arr::<4>("b93787e6")
    );

    // Official 3GPP TS 33.401 V19.2.0 Annex C.2.5 (768-bit, 7 blocks -> K2).
    let ik5 = hex_arr::<16>("83fd23a2 44a74cf3 58da3019 f1722635");
    let msg5 = hex(
        "35c68716 633c66fb 750c2668 65d53c11 ea05b1e9 fa49c839 8d48e1ef a5909d39 \
         47902837 f5ae96d5 a05bc8d6 1ca8dbef 1b13a4b4 abfe4fb1 006045b6 74bb5472 \
         9304c382 be53a5af 05556176 f6eaa2ef 1d05e4b0 83181ee6 74cda5a4 85f74d7a",
    );
    assert_eq!(
        eia2(0x36af_6144, 0x0f, 1, &ik5, &msg5).unwrap(),
        hex_arr::<4>("e657e182")
    );

    // Parameter bounds validation.
    assert_eq!(eia2(0, 32, 0, &ik2, &msg2), Err(LteError::InvalidArg));
    assert_eq!(eia2(0, 0, 2, &ik2, &msg2), Err(LteError::InvalidArg));
}

#[test]
fn kdf_ts33401_annex_a_derivation_and_domain_separation() {
    let ck = hex_arr::<16>("b40ba9a3 c58b2a05 bbf0d987 b21bf8cb");
    let ik = hex_arr::<16>("f769bcd7 51044604 12767271 1c6d3441");
    let plmn = Plmn::parse("505-01").unwrap();
    let sn_id = plmn.to_sn_id();
    assert_eq!(sn_id, [0x05, 0xf5, 0x10]);
    assert_eq!(Plmn::from_sn_id(&sn_id).unwrap(), plmn);

    let plmn3 = Plmn::parse("310-410").unwrap();
    assert_eq!(plmn3.to_sn_id(), [0x13, 0x00, 0x14]);
    assert_eq!(Plmn::from_sn_id(&[0x13, 0x00, 0x14]).unwrap(), plmn3);

    let sqn_xor_ak = hex_arr::<6>("55f328b4 3577");

    // Cross-check derive_k_asme against explicit HMAC-SHA256(CK||IK, 0x10||P0||0x0003||P1||0x0006).
    let mut ck_ik = [0u8; 32];
    ck_ik[..16].copy_from_slice(&ck);
    ck_ik[16..32].copy_from_slice(&ik);
    let mut s = vec![0x10u8];
    s.extend_from_slice(&sn_id);
    s.extend_from_slice(&3u16.to_be_bytes());
    s.extend_from_slice(&sqn_xor_ak);
    s.extend_from_slice(&6u16.to_be_bytes());
    let expected_kasme = hmac_sha256(&ck_ik, &s);

    let k_asme = derive_k_asme(&ck, &ik, &sn_id, &sqn_xor_ak);
    assert_eq!(k_asme, expected_kasme);
    assert_eq!(kdf(&ck_ik, 0x10, &[&sn_id, &sqn_xor_ak]).unwrap(), expected_kasme);

    // Cross-check derive_k_enb against explicit FC=0x11 construction.
    let ul_nas_count = 0x0000_0005u32;
    let mut s_enb = vec![0x11u8];
    s_enb.extend_from_slice(&ul_nas_count.to_be_bytes());
    s_enb.extend_from_slice(&4u16.to_be_bytes());
    let k_enb = derive_k_enb(&k_asme, ul_nas_count);
    assert_eq!(k_enb, hmac_sha256(&k_asme, &s_enb));

    // Cross-check algorithm key truncation (128 LSBs -> full[16..32]).
    let nas_enc = derive_k_nas_enc(&k_asme, EEA2).unwrap();
    let expected_nas_enc = hmac_sha256(&k_asme, &[0x15, ALG_TYPE_NAS_ENC, 0x00, 0x01, EEA2, 0x00, 0x01]);
    assert_eq!(nas_enc, expected_nas_enc[16..32]);

    let nas_int = derive_k_nas_int(&k_asme, EIA2).unwrap();
    let expected_nas_int = hmac_sha256(&k_asme, &[0x15, ALG_TYPE_NAS_INT, 0x00, 0x01, EIA2, 0x00, 0x01]);
    assert_eq!(nas_int, expected_nas_int[16..32]);

    let rrc_enc = derive_k_rrc_enc(&k_enb, EEA2).unwrap();
    let expected_rrc_enc = hmac_sha256(&k_enb, &[0x15, ALG_TYPE_RRC_ENC, 0x00, 0x01, EEA2, 0x00, 0x01]);
    assert_eq!(rrc_enc, expected_rrc_enc[16..32]);

    let rrc_int = derive_k_rrc_int(&k_enb, EIA2).unwrap();
    let expected_rrc_int = hmac_sha256(&k_enb, &[0x15, ALG_TYPE_RRC_INT, 0x00, 0x01, EIA2, 0x00, 0x01]);
    assert_eq!(rrc_int, expected_rrc_int[16..32]);

    let up_enc = derive_k_up_enc(&k_enb, EEA2).unwrap();
    let expected_up_enc = hmac_sha256(&k_enb, &[0x15, ALG_TYPE_UP_ENC, 0x00, 0x01, EEA2, 0x00, 0x01]);
    assert_eq!(up_enc, expected_up_enc[16..32]);

    let up_int = derive_k_up_int(&k_enb, EIA2).unwrap();
    let expected_up_int = hmac_sha256(&k_enb, &[0x15, ALG_TYPE_UP_INT, 0x00, 0x01, EIA2, 0x00, 0x01]);
    assert_eq!(up_int, expected_up_int[16..32]);

    // Check algorithm IDs 0/1/2 produce distinct keys and invalid args fail.
    let keys = [
        nas_enc,
        nas_int,
        rrc_enc,
        rrc_int,
        up_enc,
        up_int,
        derive_k_nas_enc(&k_asme, EEA0).unwrap(),
        derive_k_nas_enc(&k_asme, EEA1).unwrap(),
        derive_k_nas_int(&k_asme, EIA0).unwrap(),
        derive_k_nas_int(&k_asme, EIA1).unwrap(),
    ];
    for i in 0..keys.len() {
        for j in (i + 1)..keys.len() {
            assert_ne!(keys[i], keys[j], "derived key collision at ({i}, {j})");
        }
    }

    assert_eq!(derive_alg_key(&k_asme, 0x00, EEA2), Err(LteError::InvalidArg));
    assert_eq!(derive_alg_key(&k_asme, 0x07, EEA2), Err(LteError::InvalidArg));
    assert_eq!(derive_alg_key(&k_asme, ALG_TYPE_NAS_ENC, 0x10), Err(LteError::InvalidArg));
}

#[test]
fn milenage_ts35207_all_six_test_sets() {
    struct Ts35207Vec {
        set: u8,
        k: &'static str,
        rand: &'static str,
        sqn: &'static str,
        amf: &'static str,
        op: &'static str,
        opc: &'static str,
        f1: &'static str,
        f1_star: &'static str,
        f2: &'static str,
        f3: &'static str,
        f4: &'static str,
        f5: &'static str,
        f5_star: &'static str,
    }

    // Verbatim from ETSI TS 135 207 V19.0.0 (3GPP TS 35.207) Test Sets 1–6.
    let sets = [
        Ts35207Vec {
            set: 1,
            k: "465b5ce8 b199b49f aa5f0a2e e238a6bc",
            rand: "23553cbe 9637a89d 218ae64d ae47bf35",
            sqn: "ff9bb4d0 b607",
            amf: "b9b9",
            op: "cdc202d5 123e20f6 2b6d676a c72cb318",
            opc: "cd63cb71 954a9f4e 48a5994e 37a02baf",
            f1: "4a9ffac3 54dfafb3",
            f1_star: "01cfaf9e c4e871e9",
            f2: "a54211d5 e3ba50bf",
            f3: "b40ba9a3 c58b2a05 bbf0d987 b21bf8cb",
            f4: "f769bcd7 51044604 12767271 1c6d3441",
            f5: "aa689c64 8370",
            f5_star: "451e8bec a43b",
        },
        Ts35207Vec {
            set: 2,
            k: "0396eb31 7b6d1c36 f19c1c84 cd6ffd16",
            rand: "c00d6031 03dcee52 c4478119 494202e8",
            sqn: "fd8eef40 df7d",
            amf: "af17",
            op: "ff53bade 17df5d4e 793073ce 9d7579fa",
            opc: "53c15671 c60a4b73 1c55b4a4 41c0bde2",
            f1: "5df5b318 07e258b0",
            f1_star: "a8c016e5 1ef4a343",
            f2: "d3a628ed 988620f0",
            f3: "58c433ff 7a7082ac d424220f 2b67c556",
            f4: "21a8c1f9 29702adb 3e738488 b9f5c5da",
            f5: "c4778399 5f72",
            f5_star: "30f11970 61c1",
        },
        Ts35207Vec {
            set: 3,
            k: "fec86ba6 eb707ed0 8905757b 1bb44b8f",
            rand: "9f7c8d02 1accf4db 213ccff0 c7f71a6a",
            sqn: "9d027759 5ffc",
            amf: "725c",
            op: "dbc59adc b6f9a0ef 735477b7 fadf8374",
            opc: "1006020f 0a478bf6 b699f15c 062e42b3",
            f1: "9cabc3e9 9baf7281",
            f1_star: "95814ba2 b3044324",
            f2: "8011c48c 0c214ed2",
            f3: "5dbdbb29 54e8f3cd e665b046 179a5098",
            f4: "59a92d3b 476a0443 487055cf 88b2307b",
            f5: "33484dc2 136b",
            f5_star: "deacdd84 8cc6",
        },
        Ts35207Vec {
            set: 4,
            k: "9e5944ae a94b8116 5c82fbf9 f32db751",
            rand: "ce83dbc5 4ac0274a 157c17f8 0d017bd6",
            sqn: "0b604a81 eca8",
            amf: "9e09",
            op: "223014c5 806694c0 07ca1eee f57f004f",
            opc: "a64a507a e1a2a98b b88eb421 0135dc87",
            f1: "74a58220 cba84c49",
            f1_star: "ac2cc74a 96871837",
            f2: "f365cd68 3cd92e96",
            f3: "e203edb3 971574f5 a94b0d61 b816345d",
            f4: "0c4524ad eac041c4 dd830d20 854fc46b",
            f5: "f0b9c08a d02e",
            f5_star: "6085a86c 6f63",
        },
        Ts35207Vec {
            set: 5,
            k: "4ab1deb0 5ca6ceb0 51fc98e7 7d026a84",
            rand: "74b0cd60 31a1c833 9b2b6ce2 b8c4a186",
            sqn: "e880a1b5 80b6",
            amf: "9f07",
            op: "2d16c5cd 1fdf6b22 383584e3 bef2a8d8",
            opc: "dcf07cbd 51855290 b92a07a9 891e523e",
            f1: "49e785dd 12626ef2",
            f1_star: "9e857903 36bb3fa2",
            f2: "5860fc1b ce351e7e",
            f3: "7657766b 373d1c21 38f307e3 de9242f9",
            f4: "1c42e960 d89b8fa9 9f2744e0 708ccb53",
            f5: "31e11a60 9118",
            f5_star: "fe2555e5 4aa9",
        },
        Ts35207Vec {
            set: 6,
            k: "6c38a116 ac280c45 4f59332e e35c8c4f",
            rand: "ee6466bc 96202c5a 557abbef f8babf63",
            sqn: "414b9822 2181",
            amf: "4464",
            op: "1ba00a1a 7c6700ac 8c3ff3e9 6ad08725",
            opc: "3803ef53 63b947c6 aaa225e5 8fae3934",
            f1: "078adfb4 88241a57",
            f1_star: "80246b8d 0186bcf1",
            f2: "16c8233f 05a0ac28",
            f3: "3f8c7587 fe8e4b23 3af676ae de30ba3b",
            f4: "a7466cc1 e6b2a133 7d49d3b6 6e95d7b4",
            f5: "45b0f69a b06c",
            f5_star: "1f53cd2b 1113",
        },
    ];

    for ts in &sets {
        let k = hex_arr::<16>(ts.k);
        let rand = hex_arr::<16>(ts.rand);
        let sqn = hex_arr::<6>(ts.sqn);
        let amf = hex_arr::<2>(ts.amf);
        let op = hex_arr::<16>(ts.op);
        let expected_opc = hex_arr::<16>(ts.opc);

        assert_eq!(Milenage::compute_opc(&k, &op), expected_opc, "Set {} OPc", ts.set);

        let m = Milenage::from_op(&k, &op);
        assert_eq!(m.f1(&rand, &sqn, &amf), hex_arr::<8>(ts.f1), "Set {} f1", ts.set);
        assert_eq!(
            m.f1_star(&rand, &sqn, &amf),
            hex_arr::<8>(ts.f1_star),
            "Set {} f1*",
            ts.set
        );

        let keys = m.f2345(&rand);
        assert_eq!(keys.res, hex_arr::<8>(ts.f2), "Set {} f2", ts.set);
        assert_eq!(keys.ck, hex_arr::<16>(ts.f3), "Set {} f3", ts.set);
        assert_eq!(keys.ik, hex_arr::<16>(ts.f4), "Set {} f4", ts.set);
        assert_eq!(keys.ak, hex_arr::<6>(ts.f5), "Set {} f5", ts.set);
        assert_eq!(m.f5_star(&rand), hex_arr::<6>(ts.f5_star), "Set {} f5*", ts.set);

        // Full authenticate success path.
        let autn = build_autn(&m, &rand, &sqn, &amf);
        let sqn_u64 = sqn_from_bytes(&sqn);
        match m.authenticate(&rand, &autn, sqn_u64 - 1).unwrap() {
            MilenageResult::AuthSuccess {
                res,
                ck,
                ik,
                new_sqn,
            } => {
                assert_eq!(res, hex_arr::<8>(ts.f2));
                assert_eq!(ck, hex_arr::<16>(ts.f3));
                assert_eq!(ik, hex_arr::<16>(ts.f4));
                assert_eq!(new_sqn, sqn_u64);
            }
            MilenageResult::SqnSyncFailure { .. } => panic!("Set {} unexpected resync", ts.set),
        }

        // EPS separation bit check (sets 1, 2, 4, 5 have MSB=1; sets 3, 6 have MSB=0).
        let eps_res = m.authenticate_eps(&rand, &autn, sqn_u64 - 1);
        if (amf[0] & 0x80) != 0 {
            assert!(matches!(eps_res, Ok(MilenageResult::AuthSuccess { .. })));
        } else {
            assert!(matches!(eps_res, Err(LteError::AuthFailed)));
        }
    }
}

#[test]
fn milenage_auth_failures_and_sqn_resync_window() {
    let k = hex_arr::<16>("465b5ce8 b199b49f aa5f0a2e e238a6bc");
    let op = hex_arr::<16>("cdc202d5 123e20f6 2b6d676a c72cb318");
    let rand = hex_arr::<16>("23553cbe 9637a89d 218ae64d ae47bf35");
    let amf = [0x80u8, 0x00u8];
    let m = Milenage::from_op(&k, &op);

    // MAC-A, AMF, SQN^AK, and RAND tampering must all fail with AuthFailed.
    let sqn_ok = sqn_to_bytes(0x0000_0000_0100);
    let autn = build_autn(&m, &rand, &sqn_ok, &amf);
    for byte_idx in [0usize, 6, 7, 15] {
        let mut tampered = autn;
        tampered[byte_idx] ^= 0x01;
        assert!(matches!(
            m.authenticate(&rand, &tampered, 0x20),
            Err(LteError::AuthFailed)
        ));
    }
    let mut bad_rand = rand;
    bad_rand[0] ^= 0x80;
    assert!(matches!(
        m.authenticate(&bad_rand, &autn, 0x20),
        Err(LteError::AuthFailed)
    ));

    // Replayed SQN triggers SqnSyncFailure with valid AUTS using dummy AMF* = 0x0000.
    let sqn_ms = 0x0000_0000_0240u64;
    let autn_stale = build_autn(&m, &rand, &sqn_to_bytes(0x0000_0000_0240), &amf);
    match m.authenticate(&rand, &autn_stale, sqn_ms).unwrap() {
        MilenageResult::SqnSyncFailure { auts } => {
            let ak_star = m.f5_star(&rand);
            let mut decoded_sqn = [0u8; 6];
            for i in 0..6 {
                decoded_sqn[i] = auts[i] ^ ak_star[i];
            }
            assert_eq!(sqn_from_bytes(&decoded_sqn), sqn_ms);
            let expected_mac_s = m.f1_star(&rand, &decoded_sqn, &RESYNC_AMF);
            assert_eq!(&auts[6..14], &expected_mac_s);
        }
        MilenageResult::AuthSuccess { .. } => panic!("expected SQN sync failure on replay"),
    }

    // Forward jump beyond SQN_DELTA (2^28) in SEQ triggers SqnSyncFailure.
    let huge_sqn = ((SQN_DELTA + 1) << 5) + 0x20;
    let autn_huge = build_autn(&m, &rand, &sqn_to_bytes(huge_sqn), &amf);
    assert!(matches!(
        m.authenticate(&rand, &autn_huge, 0x20).unwrap(),
        MilenageResult::SqnSyncFailure { .. }
    ));

    // SQN above 48-bit range is rejected.
    assert!(matches!(
        m.authenticate(&rand, &autn, SQN_MAX + 1),
        Err(LteError::InvalidArg)
    ));

    // 32-slot IND/SEQ sliding window: SQN=0 works once, replay of SQN=0 fails,
    // out-of-order IND slot within L=32 succeeds, same IND replay fails.
    let mut win = SqnWindow::new();
    let autn_zero = build_autn(&m, &rand, &sqn_to_bytes(0), &amf);
    assert!(matches!(
        m.authenticate_with_window(&rand, &autn_zero, &mut win).unwrap(),
        MilenageResult::AuthSuccess { new_sqn: 0, .. }
    ));
    assert!(matches!(
        m.authenticate_with_window(&rand, &autn_zero, &mut win).unwrap(),
        MilenageResult::SqnSyncFailure { .. }
    ));

    let sqn_high = (10u64 << 5) | 1; // SEQ=10, IND=1
    let autn_high = build_autn(&m, &rand, &sqn_to_bytes(sqn_high), &amf);
    assert!(matches!(
        m.authenticate_with_window(&rand, &autn_high, &mut win).unwrap(),
        MilenageResult::AuthSuccess { new_sqn, .. } if new_sqn == sqn_high
    ));

    let sqn_ooo = (8u64 << 5) | 2; // SEQ=8, IND=2 (within L=32)
    let autn_ooo = build_autn(&m, &rand, &sqn_to_bytes(sqn_ooo), &amf);
    assert!(matches!(
        m.authenticate_with_window(&rand, &autn_ooo, &mut win).unwrap(),
        MilenageResult::AuthSuccess { new_sqn, .. } if new_sqn == sqn_high
    ));
    // Replaying IND=2 SEQ=8 fails.
    assert!(matches!(
        m.authenticate_with_window(&rand, &autn_ooo, &mut win).unwrap(),
        MilenageResult::SqnSyncFailure { .. }
    ));
}

#[test]
fn sim_profile_kv_tlv_validation_and_redaction() {
    // Official TS 35.207 Test Set 1 credentials (synthetic public test data only).
    let k_hex = "465b5ce8b199b49faa5f0a2ee238a6bc";
    let op_hex = "cdc202d5123e20f62b6d676ac72cb318";
    let opc_hex = "cd63cb71954a9f4e48a5994e37a02baf";

    // op= before k= must still auto-compute opc accurately.
    let kv_with_op = format!(
        "# Synthetic test profile (TS 35.207 Test Set 1)\n\
         ICCID = 89001012345678901234\n\
         imsi = 001010123456789\n\
         plmn = 001-01\n\
         op = {op_hex}\n\
         k = 465b5ce8 b199b49f aa5f0a2e e238a6bc\n\
         sqn = 0x000000000020\n\
         apn = internet.test\n"
    );
    let profile = SimProfile::parse_kv(&kv_with_op).unwrap();
    assert_eq!(profile.iccid_str(), "89001012345678901234");
    assert_eq!(profile.imsi_str(), "001010123456789");
    assert_eq!(profile.plmn, Plmn::parse("001-01").unwrap());
    assert_eq!(profile.k, hex_arr::<16>(k_hex));
    assert_eq!(profile.opc, hex_arr::<16>(opc_hex));
    assert_eq!(profile.amf, DEFAULT_AMF);
    assert_eq!(profile.sqn, 0x20);
    assert_eq!(profile.apn_str(), "internet.test");

    // Verify Display and Debug never leak k or opc.
    let display_out = format!("{profile}");
    let debug_out = format!("{profile:?}");
    for rendered in [&display_out, &debug_out] {
        assert!(rendered.contains("001010123456789"));
        assert!(rendered.contains("89001012345678901234"));
        assert!(rendered.contains("001-01"));
        assert!(rendered.contains("internet.test"));
        assert!(rendered.contains("32") || rendered.contains("000000000020"));
        let lower = rendered.to_ascii_lowercase();
        for secret_chunk in [
            &k_hex[..8],
            &k_hex[8..16],
            &opc_hex[..8],
            &opc_hex[8..16],
            &op_hex[..8],
        ] {
            assert!(
                !lower.contains(secret_chunk),
                "secret fragment leaked in formatted profile: {rendered}"
            );
        }
    }

    // Profile with mcc/mnc and matching op + opc succeeds; mismatch fails.
    let kv_both_ok = format!(
        "imsi=505010000000001\nmcc=505\nmnc=01\nki={k_hex}\nop={op_hex}\nopc={opc_hex}\namf=b9b9\nsqn=ff9bb4d0b607\n"
    );
    let p2 = SimProfile::parse_kv(&kv_both_ok).unwrap();
    assert_eq!(p2.amf, [0xb9, 0xb9]);
    assert_eq!(p2.sqn, 0xff9b_b4d0_b607);
    assert_eq!(p2.plmn.to_sn_id(), [0x05, 0xf5, 0x10]);

    let kv_both_bad = format!(
        "imsi=505010000000001\nmcc=505\nmnc=01\nk={k_hex}\nop={op_hex}\nopc=00000000000000000000000000000000\n"
    );
    assert!(matches!(
        SimProfile::parse_kv(&kv_both_bad),
        Err(LteError::ParseError)
    ));

    // Binary + hex TLV round-trip.
    let mut tlv = Vec::new();
    let push_tlv = |buf: &mut Vec<u8>, tag: u8, val: &[u8]| {
        buf.push(tag);
        buf.push(val.len() as u8);
        buf.extend_from_slice(val);
    };
    push_tlv(&mut tlv, tlv_tag::ICCID, b"89001012345678901234");
    push_tlv(&mut tlv, tlv_tag::IMSI, b"001010123456789");
    push_tlv(&mut tlv, tlv_tag::PLMN, &Plmn::parse("001-01").unwrap().to_sn_id());
    push_tlv(&mut tlv, tlv_tag::K, &hex(k_hex));
    push_tlv(&mut tlv, tlv_tag::OP, &hex(op_hex));
    push_tlv(&mut tlv, tlv_tag::AMF, &[0x80, 0x00]);
    push_tlv(&mut tlv, tlv_tag::SQN, &sqn_to_bytes(0x20));
    push_tlv(&mut tlv, tlv_tag::APN, b"internet.test");
    let p_tlv = SimProfile::parse_tlv_hex(&to_hex_lower(&tlv)).unwrap();
    assert_eq!(p_tlv.imsi_str(), profile.imsi_str());
    assert_eq!(p_tlv.iccid_str(), profile.iccid_str());
    assert_eq!(p_tlv.plmn, profile.plmn);
    assert_eq!(p_tlv.k, profile.k);
    assert_eq!(p_tlv.opc, profile.opc);
    assert_eq!(p_tlv.amf, profile.amf);
    assert_eq!(p_tlv.sqn, profile.sqn);
    assert_eq!(p_tlv.apn_str(), profile.apn_str());

    // Malformed / invalid inputs must fail with ParseError.
    let bad_cases = [
        // Missing opc/op
        format!("imsi=001010123456789\nplmn=001-01\nk={k_hex}\n"),
        // Short k
        format!("imsi=001010123456789\nplmn=001-01\nk=465b5ce8\nopc={opc_hex}\n"),
        // Odd-length hex
        format!("imsi=001010123456789\nplmn=001-01\nk={k_hex}a\nopc={opc_hex}\n"),
        // Non-hex char
        format!("imsi=001010123456789\nplmn=001-01\nk=zz5b5ce8b199b49faa5f0a2ee238a6bc\nopc={opc_hex}\n"),
        // Short IMSI
        format!("imsi=12345\nplmn=001-01\nk={k_hex}\nopc={opc_hex}\n"),
        // Non-digit IMSI
        format!("imsi=00101012345678a\nplmn=001-01\nk={k_hex}\nopc={opc_hex}\n"),
        // Bad MCC/MNC
        format!("imsi=001010123456789\nmcc=50\nmnc=01\nk={k_hex}\nopc={opc_hex}\n"),
        format!("imsi=001010123456789\nmcc=505\nmnc=1\nk={k_hex}\nopc={opc_hex}\n"),
        // Unknown key
        format!("imsi=001010123456789\nplmn=001-01\nk={k_hex}\nopc={opc_hex}\nbogus=1\n"),
        // Bad ICCID
        format!("iccid=12345\nimsi=001010123456789\nplmn=001-01\nk={k_hex}\nopc={opc_hex}\n"),
        // APN containing space
        format!("imsi=001010123456789\nplmn=001-01\nk={k_hex}\nopc={opc_hex}\napn=bad apn\n"),
        // SQN overflow (> 48 bits)
        format!("imsi=001010123456789\nplmn=001-01\nk={k_hex}\nopc={opc_hex}\nsqn=0x1000000000000\n"),
    ];
    for (idx, bad) in bad_cases.iter().enumerate() {
        assert!(
            matches!(SimProfile::parse_kv(bad), Err(LteError::ParseError)),
            "bad case {idx} should fail"
        );
    }
}
