//! 3GPP TS 36.331 ASN.1 UPER, TS 24.301 NAS EMM/ESM, and PLMN directory test suite.

use openmac_lte::stack::l2::{
    mac_demux_pdu, mac_mux_pdu, MacDirection, MacSduSlice, PdcpSrbEntity, RlcAmEntity, LCID_SRB1,
    MAX_MAC_SDUS,
};
use openmac_lte::stack::loopback::{FakeEnodeB, FakeEnodeBConfig};
use openmac_lte::stack::nas::{
    decode_gsm7_packed, decode_network_name_ie, encode_gsm7_packed,
    ActivateDefaultEpsBearerContextRequest, AttachAccept, AttachReject, EmmInformation, EmmStatus,
    Guti, IdentityRequest, IdentityResponse, NasMessage, TauAccept, TauRequest, MAX_APN_LEN,
    MSG_ATTACH_ACCEPT, MSG_ATTACH_REJECT, MSG_DETACH_ACCEPT, MSG_EMM_INFORMATION, MSG_EMM_STATUS,
    MSG_IDENTITY_REQUEST, MSG_IDENTITY_RESPONSE, MSG_TAU_ACCEPT, MSG_TAU_COMPLETE, MSG_TAU_REQUEST,
    PD_EMM, PD_ESM,
};
use openmac_lte::stack::plmn::{format_plmn_label, lookup_operator};
use openmac_lte::stack::traits::{
    AuthOutcome, BearerInfo, CipherAlgo, Direction, IntegrityAlgo, IpSink, NasSecurity,
    PdcpSecurity, PlmnId, UsimAuth,
};
use openmac_lte::stack::ue::{LteUe, UeConfig, UeState};
use openmac_lte::stack::uper::{
    BitWriter, DlInformationTransfer, NasContainer, ReleaseCause,
    RrcConnectionReconfigurationComplete, RrcConnectionRelease, RrcConnectionSetupComplete,
    RrcSecurityModeCommand, RrcSecurityModeComplete, SiPeriodicity, SiWindowLength, Sib1, Sib2,
    TddSib1Config, UlDcchMessage, UlInformationTransfer,
};
use openmac_lte::{LteError, LteResult};

#[test]
fn plmn_directory_lookup_and_zero_heap_formatting() {
    let cases = [
        (PlmnId::new([5, 0, 5], [0, 1, 0], 2), "Telstra", "AU", "505-01 (Telstra, AU)"),
        (PlmnId::new([5, 0, 5], [0, 2, 0], 2), "Optus", "AU", "505-02 (Optus, AU)"),
        (PlmnId::new([5, 0, 5], [0, 3, 0], 2), "Vodafone", "AU", "505-03 (Vodafone, AU)"),
        (PlmnId::new([5, 0, 5], [0, 6, 0], 2), "Hutchison", "AU", "505-06 (Hutchison, AU)"),
        (PlmnId::new([5, 0, 5], [1, 4, 0], 2), "AAPT", "AU", "505-14 (AAPT, AU)"),
        (PlmnId::new([5, 0, 5], [7, 1, 0], 2), "Telstra", "AU", "505-71 (Telstra, AU)"),
        (PlmnId::new([5, 0, 5], [7, 2, 0], 2), "Telstra", "AU", "505-72 (Telstra, AU)"),
        (PlmnId::new([5, 0, 5], [9, 0, 0], 2), "Optus", "AU", "505-90 (Optus, AU)"),
        (PlmnId::new([5, 3, 0], [0, 1, 0], 2), "One NZ", "NZ", "530-01 (One NZ, NZ)"),
        (PlmnId::new([5, 3, 0], [0, 5, 0], 2), "Spark", "NZ", "530-05 (Spark, NZ)"),
        (PlmnId::new([5, 3, 0], [2, 4, 0], 2), "2degrees", "NZ", "530-24 (2degrees, NZ)"),
        (PlmnId::new([3, 1, 0], [2, 6, 0], 3), "T-Mobile", "US", "310-260 (T-Mobile, US)"),
        (PlmnId::new([3, 1, 0], [4, 1, 0], 3), "AT&T", "US", "310-410 (AT&T, US)"),
        (PlmnId::new([3, 1, 1], [4, 8, 0], 3), "Verizon", "US", "311-480 (Verizon, US)"),
        (PlmnId::new([3, 1, 3], [1, 0, 0], 3), "FirstNet", "US", "313-100 (FirstNet, US)"),
        (PlmnId::new([2, 3, 4], [1, 0, 0], 2), "O2", "GB", "234-10 (O2, GB)"),
        (PlmnId::new([2, 3, 4], [1, 5, 0], 2), "Vodafone", "GB", "234-15 (Vodafone, GB)"),
        (PlmnId::new([2, 3, 4], [2, 0, 0], 2), "Three", "GB", "234-20 (Three, GB)"),
        (PlmnId::new([2, 3, 4], [3, 0, 0], 2), "EE", "GB", "234-30 (EE, GB)"),
        (PlmnId::new([2, 3, 4], [3, 3, 0], 2), "EE", "GB", "234-33 (EE, GB)"),
        (PlmnId::new([3, 0, 2], [7, 2, 0], 3), "Rogers", "CA", "302-720 (Rogers, CA)"),
        (PlmnId::new([2, 6, 2], [0, 1, 0], 2), "Telekom", "DE", "262-01 (Telekom, DE)"),
        (PlmnId::new([2, 0, 8], [0, 1, 0], 2), "Orange", "FR", "208-01 (Orange, FR)"),
        (PlmnId::new([4, 4, 0], [1, 0, 0], 2), "NTT Docomo", "JP", "440-10 (NTT Docomo, JP)"),
        (PlmnId::new([5, 2, 5], [0, 1, 0], 2), "Singtel", "SG", "525-01 (Singtel, SG)"),
        (
            PlmnId::new([0, 0, 1], [0, 1, 0], 2),
            "Test (3GPP/srsRAN)",
            "3GPP",
            "001-01 (Test (3GPP/srsRAN), 3GPP)",
        ),
        (
            PlmnId::new([0, 0, 1], [0, 0, 1], 3),
            "Test (3GPP)",
            "3GPP",
            "001-001 (Test (3GPP), 3GPP)",
        ),
        (
            PlmnId::new([9, 9, 9], [7, 0, 0], 2),
            "Open5GS Lab",
            "LAB",
            "999-70 (Open5GS Lab, LAB)",
        ),
        (
            PlmnId::new([9, 9, 9], [9, 9, 0], 2),
            "Private Lab",
            "LAB",
            "999-99 (Private Lab, LAB)",
        ),
    ];

    let mut buf = [0u8; 64];
    for (plmn, expected_name, expected_country, expected_label) in cases {
        let info = lookup_operator(&plmn).expect("expected known PLMN");
        assert_eq!(info.name, expected_name);
        assert_eq!(info.country, expected_country);
        let n = format_plmn_label(&plmn, &mut buf);
        assert_eq!(core::str::from_utf8(&buf[..n]).unwrap(), expected_label);
    }

    // Unknown PLMN formats without carrier suffix.
    let unknown = PlmnId::new([5, 0, 5], [9, 9, 0], 2);
    assert!(lookup_operator(&unknown).is_none());
    let n = format_plmn_label(&unknown, &mut buf);
    assert_eq!(&buf[..n], b"505-99");

    // 2-digit MNC lookup ignores unused mnc[2] digit.
    let telstra_dirty_pad = PlmnId::new([5, 0, 5], [0, 1, 9], 2);
    assert_eq!(lookup_operator(&telstra_dirty_pad).unwrap().name, "Telstra");

    // Truncation into a tiny buffer never panics.
    let mut tiny = [0u8; 8];
    let n = format_plmn_label(&PlmnId::new([5, 0, 5], [0, 1, 0], 2), &mut tiny);
    assert_eq!(n, 8);
    assert_eq!(&tiny[..n], b"505-01 (");
}

#[test]
fn sib1_3gpp_ts36331_fdd_telstra_wire_vector() {
    // Bit-exact 3GPP TS 36.331 BCCH-DL-SCH-Message -> SIB1 wire vector:
    // FDD Telstra 505-01, TAC=0x3201, CellID=0x0512301, notBarred, intraFreqAllowed,
    // q-RxLevMin=-64 (-128 dBm), q-RxLevMinOffset=2, p-Max=23, Band 3,
    // schedulingInfoList=[{rf16, [sibType3]}, {rf32, [sibType5, sibType19(ext)]}],
    // si-WindowLength=ms20, systemInfoValueTag=5, nonCriticalExtension present.
    let wire: [u8; 20] = [
        0x68, 0x54, 0x14, 0x03, 0x32, 0x01, 0x05, 0x12, 0x30, 0x19, 0x18, 0xEA, 0x10, 0x48, 0x40,
        0x84, 0x28, 0x0A, 0x58, 0x00,
    ];
    let sib1 = Sib1::decode(&wire).unwrap();
    assert_eq!(sib1.plmn_count, 1);
    assert_eq!(sib1.plmn_list[0].plmn, PlmnId::new([5, 0, 5], [0, 1, 0], 2));
    assert!(!sib1.plmn_list[0].cell_reserved_for_operator_use);
    assert_eq!(sib1.tac, 0x3201);
    assert_eq!(sib1.cell_id, 0x0512_301);
    assert!(!sib1.cell_barred);
    assert!(sib1.intra_freq_reselection_allowed);
    assert_eq!(sib1.q_rx_lev_min, -64);
    assert_eq!(sib1.freq_band_indicator, 3);
    assert_eq!(sib1.si_periodicity_rf, SiPeriodicity::Rf16);
    assert_eq!(sib1.tdd_config, None);
    assert_eq!(sib1.si_window_length_ms, SiWindowLength::Ms20);
    assert_eq!(sib1.system_info_value_tag, 5);
}

#[test]
fn sib1_3gpp_ts36331_tdd_band40_srsran_wire_vector() {
    // Bit-exact 3GPP TS 36.331 BCCH-DL-SCH-Message -> SIB1 wire vector:
    // TDD Band 40 srsRAN 001-01, TAC=0x0007, CellID=0x0019B01, notBarred, intraFreqAllowed,
    // q-RxLevMin=-65, tdd-Config={sa2, ssp7}, schedulingInfoList=[{rf8, []}],
    // si-WindowLength=ms20, systemInfoValueTag=12, nonCriticalExtension present.
    let wire: [u8; 16] = [
        0x58, 0x40, 0x04, 0x03, 0x00, 0x07, 0x00, 0x19, 0xB0, 0x18, 0x16, 0x70, 0x00, 0x27, 0xAC,
        0x00,
    ];
    let sib1 = Sib1::decode(&wire).unwrap();
    assert_eq!(sib1.plmn_count, 1);
    assert_eq!(sib1.plmn_list[0].plmn, PlmnId::new([0, 0, 1], [0, 1, 0], 2));
    assert_eq!(sib1.tac, 0x0007);
    assert_eq!(sib1.cell_id, 0x0019_B01);
    assert!(!sib1.cell_barred);
    assert!(sib1.intra_freq_reselection_allowed);
    assert_eq!(sib1.q_rx_lev_min, -65);
    assert_eq!(sib1.freq_band_indicator, 40);
    assert_eq!(sib1.si_periodicity_rf, SiPeriodicity::Rf8);
    assert_eq!(
        sib1.tdd_config,
        Some(TddSib1Config {
            subframe_assignment: 2,
            special_subframe_pattern: 7,
        })
    );
    assert_eq!(sib1.si_window_length_ms, SiWindowLength::Ms20);
    assert_eq!(sib1.system_info_value_tag, 12);

    // Re-encoding this TDD SIB1 must roundtrip cleanly.
    let mut enc = [0u8; 32];
    let n = sib1.encode(&mut enc).unwrap();
    assert_eq!(Sib1::decode(&enc[..n]).unwrap(), sib1);
}

#[test]
fn sib1_multi_plmn_omitted_mcc_inheritance_and_barred_flags() {
    // Construct a 2-PLMN shared tower SIB1 (505-02 Optus + 505-03 Vodafone with omitted MCC on entry 1,
    // entry 1 reserved for operator use, cellBarred=barred, intraFreqReselection=notAllowed,
    // csg-Identity present).
    let mut buf = [0u8; 48];
    let mut w = BitWriter::new(&mut buf);
    w.write_bits(0b01, 2).unwrap(); // c1 -> sib1
    w.write_bits(0b000, 3).unwrap(); // pMax=0, tdd=0, nonCrit=0
    w.write_bool(true).unwrap(); // csg-Identity present
    w.write_constrained_uint(2, 1, 6).unwrap(); // 2 PLMNs
    // Entry 0: 505-02, notReserved (1)
    w.write_bool(true).unwrap(); // mcc present
    for d in [5u32, 0, 5] {
        w.write_constrained_uint(d, 0, 9).unwrap();
    }
    w.write_bool(false).unwrap(); // 2-digit MNC
    for d in [0u32, 2] {
        w.write_constrained_uint(d, 0, 9).unwrap();
    }
    w.write_bool(true).unwrap(); // notReserved
    // Entry 1: omitted MCC (inherits 505), MNC 03, reserved (0)
    w.write_bool(false).unwrap(); // mcc absent!
    w.write_bool(false).unwrap(); // 2-digit MNC
    for d in [0u32, 3] {
        w.write_constrained_uint(d, 0, 9).unwrap();
    }
    w.write_bool(false).unwrap(); // reservedForOperatorUse = reserved(0)
    w.write_bits(0x4005, 16).unwrap(); // TAC
    w.write_bits(0x0ABC_123, 28).unwrap(); // CellID
    w.write_bool(false).unwrap(); // cellBarred = barred(0)
    w.write_bool(true).unwrap(); // intraFreqReselection = notAllowed(1)
    w.write_bool(true).unwrap(); // csg-Indication = true
    w.write_bits(0x0555_5555, 27).unwrap(); // csg-Identity (27 bits)
    w.write_bool(false).unwrap(); // q-RxLevMinOffset absent
    w.write_constrained_int(-50, -70, -22).unwrap();
    w.write_constrained_uint(28, 1, 64).unwrap(); // Band 28 (APT700 AU)
    w.write_constrained_uint(1, 1, 32).unwrap(); // 1 SI message
    w.write_constrained_uint(SiPeriodicity::Rf32 as u32, 0, 6).unwrap();
    w.write_constrained_uint(0, 0, 31).unwrap();
    w.write_constrained_uint(SiWindowLength::Ms10 as u32, 0, 6).unwrap();
    w.write_constrained_uint(31, 0, 31).unwrap();
    let len = w.finish().unwrap();

    let sib1 = Sib1::decode(&buf[..len]).unwrap();
    assert_eq!(sib1.plmn_count, 2);
    assert_eq!(sib1.plmn_list[0].plmn, PlmnId::new([5, 0, 5], [0, 2, 0], 2));
    assert!(!sib1.plmn_list[0].cell_reserved_for_operator_use);
    assert_eq!(sib1.plmn_list[1].plmn, PlmnId::new([5, 0, 5], [0, 3, 0], 2));
    assert!(sib1.plmn_list[1].cell_reserved_for_operator_use);
    assert_eq!(sib1.tac, 0x4005);
    assert_eq!(sib1.cell_id, 0x0ABC_123);
    assert!(sib1.cell_barred);
    assert!(!sib1.intra_freq_reselection_allowed);
    assert_eq!(sib1.q_rx_lev_min, -50);
    assert_eq!(sib1.freq_band_indicator, 28);
    assert_eq!(sib1.si_periodicity_rf, SiPeriodicity::Rf32);
    assert_eq!(sib1.si_window_length_ms, SiWindowLength::Ms10);
    assert_eq!(sib1.system_info_value_tag, 31);

    // Helper constructor check.
    let fdd = Sib1::new_fdd(
        PlmnId::new([5, 0, 5], [0, 1, 0], 2),
        0x1001,
        0x0012_345,
        28,
        SiWindowLength::Ms20,
        SiPeriodicity::Rf16,
    );
    let mut enc = [0u8; 32];
    let n = fdd.encode(&mut enc).unwrap();
    assert_eq!(Sib1::decode(&enc[..n]).unwrap(), fdd);
    // Verify TAC sits at exact TS 36.331 offset bytes 4..6 for 1-PLMN 2-digit-MNC FDD SIB1.
    assert_eq!(&enc[4..6], &[0x10, 0x01]);
}

#[test]
fn sib2_3gpp_ts36331_with_barring_srs_setup_extensions_and_mbsfn() {
    // Build a complex live-tower TS 36.331 SystemInformation carrying SIB2 with:
    // - ac-BarringInfo (both MO-Signalling and MO-Data present)
    // - RACH preamblesGroupAConfig present
    // - SoundingRS-UL-ConfigCommon = setup (with srs-MaxUpPts present)
    // - RadioResourceConfigCommonSIB Rel-10 open-type extension addition
    // - UE-TimersAndConstants Rel-13 open-type extension addition
    // - freqInfo with ul-CarrierFreq and ul-Bandwidth present
    // - mbsfn-SubframeConfigList with 2 entries (oneFrame + fourFrames)
    let mut buf = [0u8; 96];
    let mut w = BitWriter::new(&mut buf);
    w.write_bits(0b00, 2).unwrap(); // BCCH-DL-SCH: c1(0) -> systemInformation(0)
    w.write_bit(false).unwrap(); // criticalExtensions -> r8
    w.write_bool(false).unwrap(); // nonCriticalExtension absent
    w.write_constrained_uint(2, 1, 32).unwrap(); // 2 SIBs in SI (sib2 + sib3)
    w.write_bit(false).unwrap(); // CHOICE ext=0
    w.write_constrained_uint(0, 0, 9).unwrap(); // sib2

    // SIB2 header: ext=1, ac-BarringInfo=1, mbsfn=1
    w.write_bit(true).unwrap();
    w.write_bool(true).unwrap();
    w.write_bool(true).unwrap();

    // ac-BarringInfo: moSig=1, moData=1, emergency=false, 2x 12-bit configs
    w.write_bool(true).unwrap();
    w.write_bool(true).unwrap();
    w.write_bool(false).unwrap();
    w.write_bits(0xABC, 12).unwrap();
    w.write_bits(0xDEF, 12).unwrap();

    // RadioResourceConfigCommonSIB: ext=1 (Rel-10 extension addition at end!)
    w.write_bit(true).unwrap();
    // rach-ConfigCommon: ext=0, groupA=1
    w.write_bit(false).unwrap();
    w.write_bool(true).unwrap();
    w.write_constrained_uint(15, 0, 15).unwrap(); // n64
    // preamblesGroupAConfig: ext=0, size=10, msgSize=2, pwrOffset=4
    w.write_bit(false).unwrap();
    w.write_constrained_uint(10, 0, 14).unwrap();
    w.write_constrained_uint(2, 0, 3).unwrap();
    w.write_constrained_uint(4, 0, 7).unwrap();
    // powerRamping + ra-Supervision + maxHARQ
    w.write_bits(0b10_0101, 6).unwrap();
    w.write_constrained_uint(7, 0, 10).unwrap();
    w.write_bits(0b111_101, 6).unwrap();
    w.write_constrained_uint(5, 1, 8).unwrap();
    // bcch (2b) + pcch (5b)
    w.write_bits(0b01, 2).unwrap();
    w.write_bits(0b10_010, 5).unwrap();
    // prach-ConfigSIB
    w.write_constrained_uint(612, 0, 837).unwrap(); // rootSequenceIndex
    w.write_constrained_uint(19, 0, 63).unwrap(); // prach-ConfigIndex
    w.write_bool(true).unwrap(); // highSpeedFlag
    w.write_constrained_uint(12, 0, 15).unwrap(); // zeroCorrelationZoneConfig
    w.write_constrained_uint(42, 0, 94).unwrap(); // prach-FreqOffset
    // pdsch-ConfigCommon
    w.write_constrained_int(15, -60, 50).unwrap();
    w.write_constrained_uint(1, 0, 3).unwrap();
    // pusch-ConfigCommon (11b + 10b)
    w.write_constrained_uint(2, 1, 4).unwrap();
    w.write_bit(true).unwrap();
    w.write_constrained_uint(10, 0, 98).unwrap();
    w.write_bool(true).unwrap();
    w.write_bool(false).unwrap();
    w.write_constrained_uint(3, 0, 29).unwrap();
    w.write_bool(false).unwrap();
    w.write_constrained_uint(2, 0, 7).unwrap();
    // pucch-ConfigCommon
    w.write_constrained_uint(1, 0, 2).unwrap();
    w.write_constrained_uint(2, 0, 98).unwrap();
    w.write_constrained_uint(0, 0, 7).unwrap();
    w.write_constrained_uint(36, 0, 2047).unwrap();
    // soundingRS-UL-ConfigCommon = setup(1): srs-MaxUpPts=1, bw=3, sf=4, ackNack=true
    w.write_bit(true).unwrap();
    w.write_bool(true).unwrap();
    w.write_bits(0b011_0100_1, 8).unwrap();
    // uplinkPowerControlCommon
    w.write_constrained_int(-100, -126, 24).unwrap();
    w.write_constrained_uint(7, 0, 7).unwrap();
    w.write_constrained_int(-115, -127, -96).unwrap();
    w.write_constrained_uint(1, 0, 2).unwrap();
    w.write_constrained_uint(1, 0, 2).unwrap();
    w.write_constrained_uint(1, 0, 3).unwrap();
    w.write_constrained_uint(1, 0, 2).unwrap();
    w.write_constrained_uint(1, 0, 2).unwrap();
    w.write_constrained_int(2, -1, 6).unwrap();
    // ul-CyclicPrefixLength
    w.write_bit(false).unwrap();
    // RadioResourceConfigCommonSIB extension addition: bitmap len=1 (0 + 000000), bit=1, 2-byte open type
    w.write_bit(false).unwrap();
    w.write_bits(0, 6).unwrap();
    w.write_bit(true).unwrap();
    w.write_octet_string(&[0xAA, 0x55]).unwrap();

    // ue-TimersAndConstants: ext=1 + timers + 1-byte open-type extension
    w.write_bit(true).unwrap();
    w.write_constrained_uint(5, 0, 7).unwrap(); // t300 = 1000ms
    w.write_constrained_uint(3, 0, 7).unwrap(); // t301 = 400ms
    w.write_constrained_uint(5, 0, 6).unwrap(); // t310 = 1000ms
    w.write_constrained_uint(6, 0, 7).unwrap(); // n310 = 10
    w.write_constrained_uint(3, 0, 6).unwrap(); // t311 = 10000ms
    w.write_constrained_uint(0, 0, 7).unwrap(); // n311 = 1
    // UE-TimersAndConstants extension addition: bitmap len=1, bit=1, 1-byte open type
    w.write_bit(false).unwrap();
    w.write_bits(0, 6).unwrap();
    w.write_bit(true).unwrap();
    w.write_octet_string(&[0x42]).unwrap();

    // freqInfo: ul-CarrierFreq=1 (19400), ul-Bandwidth=1 (n100 -> 5), addSpecEmission=1
    w.write_bool(true).unwrap();
    w.write_bool(true).unwrap();
    w.write_constrained_uint(19_400, 0, 65_535).unwrap();
    w.write_constrained_uint(5, 0, 5).unwrap();
    w.write_constrained_uint(1, 1, 32).unwrap();

    // mbsfn-SubframeConfigList: 2 entries
    w.write_constrained_uint(2, 1, 8).unwrap();
    // Entry 0: oneFrame (6b)
    w.write_constrained_uint(2, 0, 5).unwrap();
    w.write_constrained_uint(1, 0, 7).unwrap();
    w.write_bit(false).unwrap();
    w.write_bits(0b101010, 6).unwrap();
    // Entry 1: fourFrames (24b)
    w.write_constrained_uint(3, 0, 5).unwrap();
    w.write_constrained_uint(2, 0, 7).unwrap();
    w.write_bit(true).unwrap();
    w.write_bits(0xAB_CDEF, 24).unwrap();

    // timeAlignmentTimerCommon = infinity(7)
    w.write_constrained_uint(7, 0, 7).unwrap();
    // trailing SIB2 extensions / SIB3 bytes
    w.write_bits(0xFF, 8).unwrap();
    let len = w.finish().unwrap();

    let sib2 = Sib2::decode(&buf[..len]).unwrap();
    assert_eq!(sib2.root_seq_index, 612);
    assert_eq!(sib2.prach_config_index, 19);
    assert!(sib2.high_speed_flag);
    assert_eq!(sib2.zero_correlation_zone, 12);
    assert_eq!(sib2.prach_freq_offset, 42);
    assert_eq!(sib2.t300_ms, 1000);
    assert_eq!(sib2.t301_ms, 400);
    assert_eq!(sib2.t310_ms, 1000);
    assert_eq!(sib2.n310, 10);
    assert_eq!(sib2.t311_ms, 10000);
    assert_eq!(sib2.n311, 1);
    assert_eq!(sib2.ul_earfcn, Some(19_400));
    assert_eq!(sib2.ul_bw_prb, 100);

    // Roundtrip encode/decode including omitted ul_earfcn + omitted ul_bw_prb (0).
    let mut sib2_omitted = sib2;
    sib2_omitted.ul_earfcn = None;
    sib2_omitted.ul_bw_prb = 0;
    let mut enc = [0u8; 64];
    let n = sib2_omitted.encode(&mut enc).unwrap();
    assert_eq!(Sib2::decode(&enc[..n]).unwrap(), sib2_omitted);
}

#[test]
fn rrc_ts36331_c1_and_critical_extensions_wire_headers() {
    let mut buf = [0u8; 64];

    // SecurityModeCommand: c1(0) + 6(0110) + tid=1(01) + critExt.c1(0) + r8(00)
    // + nonCritExt(0) + smcExt(0) + cipherExt(0) + EEA2(010) + intExt(0) + EIA2(010)
    // = 0_0110_01_0 00_0_0_0_010 0_010_0000 = 0x32 0x02 0x20
    let smc = RrcSecurityModeCommand {
        rrc_transaction_id: 1,
        cipher_algo: CipherAlgo::Eea2,
        integrity_algo: IntegrityAlgo::Eia2,
    };
    let n = smc.encode(&mut buf).unwrap();
    assert_eq!(&buf[..n], &[0x32, 0x02, 0x20]);
    assert_eq!(RrcSecurityModeCommand::decode(&buf[..n]).unwrap(), smc);

    // SecurityModeComplete: c1(0) + 5(0101) + tid=1(01) + r8(0) + nonCritExt(0)
    // = 0_0101_01_0 0_0000000 = 0x2A 0x00
    let smc_done = RrcSecurityModeComplete {
        rrc_transaction_id: 1,
    };
    let n = smc_done.encode(&mut buf).unwrap();
    assert_eq!(&buf[..n], &[0x2A, 0x00]);
    assert_eq!(RrcSecurityModeComplete::decode(&buf[..n]).unwrap(), smc_done);

    // RRCConnectionReconfigurationComplete: c1(0) + 2(0010) + tid=2(10) + r8(0) + nonCritExt(0)
    // = 0_0010_10_0 0_0000000 = 0x14 0x00
    let rec_done = RrcConnectionReconfigurationComplete {
        rrc_transaction_id: 2,
    };
    let n = rec_done.encode(&mut buf).unwrap();
    assert_eq!(&buf[..n], &[0x14, 0x00]);
    assert_eq!(
        RrcConnectionReconfigurationComplete::decode(&buf[..n]).unwrap(),
        rec_done
    );

    // RRCConnectionRelease: c1(0) + 5(0101) + tid=0(00) + c1(0) + r8(00) + opt(000) + other(01)
    // = 0_0101_00_0 00_000_01_0 = 0x28 0x02
    let rel = RrcConnectionRelease {
        rrc_transaction_id: 0,
        release_cause: ReleaseCause::Other,
    };
    let n = rel.encode(&mut buf).unwrap();
    assert_eq!(&buf[..n], &[0x28, 0x02]);
    assert_eq!(RrcConnectionRelease::decode(&buf[..n]).unwrap(), rel);

    // RRCConnectionSetupComplete, DLInformationTransfer, ULInformationTransfer roundtrip.
    let setup_done = RrcConnectionSetupComplete {
        rrc_transaction_id: 3,
        selected_plmn_identity: 1,
        dedicated_info_nas: NasContainer::from_slice(&[0x07, 0x41, 0x71]).unwrap(),
    };
    let n = setup_done.encode(&mut buf).unwrap();
    assert_eq!(
        RrcConnectionSetupComplete::decode(&buf[..n]).unwrap(),
        setup_done
    );

    let dit = DlInformationTransfer {
        rrc_transaction_id: 2,
        dedicated_info_nas: NasContainer::from_slice(&[0x07, 0x55, 0x01]).unwrap(),
    };
    let n = dit.encode(&mut buf).unwrap();
    assert_eq!(DlInformationTransfer::decode(&buf[..n]).unwrap(), dit);

    let uit = UlInformationTransfer {
        dedicated_info_nas: NasContainer::from_slice(&[0x07, 0x56, 0x08]).unwrap(),
    };
    let n = uit.encode(&mut buf).unwrap();
    assert_eq!(UlInformationTransfer::decode(&buf[..n]).unwrap(), uit);
}

#[test]
fn nas_ts24301_attach_accept_wire_format_and_optional_ies() {
    let plmn = PlmnId::new([5, 0, 5], [0, 1, 0], 2);
    let guti = Guti {
        plmn,
        mme_group_id: 0x8001,
        mme_code: 0x02,
        m_tmsi: 0xCAFE_1234,
    };
    let mut apn = [0u8; MAX_APN_LEN];
    apn[..12].copy_from_slice(b"telstra.iphn");
    let accept = AttachAccept {
        guti: Some(guti),
        tai_plmn: plmn,
        tai_tac: 0x3201,
        t3412: 0x54,
        esm_activate_bearer: ActivateDefaultEpsBearerContextRequest {
            eps_bearer_id: 5,
            pti: 1,
            apn,
            apn_len: 12,
            bearer: BearerInfo {
                ipv4: [10, 128, 42, 7],
                dns1: [1, 1, 1, 1],
                gw: [10, 128, 42, 1],
                mtu: 1460,
                eps_bearer_id: 5,
            },
        },
    };

    let mut wire = [0u8; 192];
    let len = NasMessage::AttachAccept(accept).encode(&mut wire).unwrap();

    // Verify exact TS 24.301 §8.2.1 mandatory prefix bytes:
    assert_eq!(wire[0], PD_EMM);
    assert_eq!(wire[1], MSG_ATTACH_ACCEPT);
    assert_eq!(wire[2], 0x01); // EPS attach result
    assert_eq!(wire[3], 0x54); // T3412
    assert_eq!(wire[4], 6); // TAI list LV length
    assert_eq!(wire[5], 0x00); // TAI list type 00, 1 element
    assert_eq!(&wire[6..9], &[0x05, 0xF5, 0x10]); // 505-01 TBCD
    assert_eq!(&wire[9..11], &[0x32, 0x01]); // TAC 0x3201

    // Verify embedded ESM ActivateDefaultEpsBearerContextRequest TS 24.301 §8.3.6 layout:
    let esm_len = u16::from_be_bytes([wire[11], wire[12]]) as usize;
    let esm = &wire[13..13 + esm_len];
    assert_eq!(esm[0], (5 << 4) | PD_ESM);
    assert_eq!(esm[1], 1); // PTI
    assert_eq!(esm[2], 0xC1); // Activate Default EPS Bearer Context Request
    assert_eq!(&esm[3..5], &[0x01, 0x09]); // EPS QoS LV: len=1, QCI=9
    assert_eq!(esm[5], 13); // APN LV len: \x07telstra\x04iphn = 13 bytes
    assert_eq!(&esm[6..19], b"\x07telstra\x04iphn");
    assert_eq!(&esm[19..25], &[5, 0x01, 10, 128, 42, 7]); // PDN Address LV

    // Verify GUTI TLV (IEI 0x50) follows ESM container.
    let guti_off = 13 + esm_len;
    assert_eq!(wire[guti_off], 0x50);
    assert_eq!(wire[guti_off + 1], 11);

    // Roundtrip decode check.
    assert_eq!(
        NasMessage::decode(&wire[..len]).unwrap(),
        NasMessage::AttachAccept(accept)
    );

    // Append real-MME optional IEs (T3402 0x17, T3423 0x59, T3412-ext 0x5E, EPS NW feat 0x64, AddUpdateRes 0xF0)
    // and ensure decoder parses cleanly.
    let mut with_opts = wire[..len].to_vec();
    with_opts.extend_from_slice(&[
        0x17, 0x2C, // T3402 (TV)
        0x59, 0x36, // T3423 (TV)
        0x5E, 0x01, 0x45, // T3412 extended value (TLV)
        0x64, 0x01, 0x01, // EPS network feature support (TLV)
        0xF0, // Additional update result (1-byte TV)
    ]);
    assert_eq!(
        NasMessage::decode(&with_opts).unwrap(),
        NasMessage::AttachAccept(accept)
    );

    // AttachAccept without GUTI (optional IE omitted).
    let mut no_guti = accept;
    no_guti.guti = None;
    let n2 = NasMessage::AttachAccept(no_guti).encode(&mut wire).unwrap();
    assert_eq!(
        NasMessage::decode(&wire[..n2]).unwrap(),
        NasMessage::AttachAccept(no_guti)
    );
}

#[test]
fn nas_ts24301_emm_information_gsm7_and_ucs2_carrier_names() {
    // 1. Verify exact TS 23.038 GSM 7-bit packed bytes for "Telstra" (7 chars -> 7 bytes, 7 spare bits).
    let mut packed = [0u8; 32];
    let (plen, spare) = encode_gsm7_packed("Telstra", &mut packed).unwrap();
    assert_eq!(plen, 7);
    assert_eq!(spare, 7);
    assert_eq!(&packed[..plen], &[0xD4, 0x32, 0x7B, 0x4E, 0x97, 0x87, 0x01]);
    let mut decoded = [0u8; 32];
    let dlen = decode_gsm7_packed(&packed[..plen], spare, &mut decoded).unwrap();
    assert_eq!(&decoded[..dlen], b"Telstra");

    // 2. Roundtrip EMM Information with GSM 7-bit full name, short name, and timezone.
    let mut info = EmmInformation::from_names("Vodafone AU", "Voda").unwrap();
    info.local_time_zone = Some(0x04); // UTC+10 Brisbane (40 quarter-hours -> BCD 0x04)
    let mut wire = [0u8; 96];
    let n = NasMessage::EmmInformation(info).encode(&mut wire).unwrap();
    assert_eq!(wire[0], PD_EMM);
    assert_eq!(wire[1], MSG_EMM_INFORMATION);
    assert_eq!(wire[2], 0x43); // Full name IEI
    let NasMessage::EmmInformation(parsed) = NasMessage::decode(&wire[..n]).unwrap() else {
        panic!("expected EmmInformation");
    };
    assert_eq!(parsed.full_name_str(), Some("Vodafone AU"));
    assert_eq!(parsed.short_name_str(), Some("Voda"));
    assert_eq!(parsed.local_time_zone, Some(0x04));

    // 3. Decode real-format EMM Information carrying UCS-2 (coding_scheme = 001 -> header 0x90)
    // full name "Telstra 4G" and GSM 7-bit short name "Optus" + Universal Time (IEI 0x47).
    let ucs2_telstra: [u8; 21] = [
        0x90, // ext=1, coding_scheme=001 (UCS-2), addCI=0, spare=0
        0x00, b'T', 0x00, b'e', 0x00, b'l', 0x00, b's', 0x00, b't', 0x00, b'r', 0x00, b'a', 0x00,
        b' ', 0x00, b'4', 0x00, b'G',
    ];
    let mut name_out = [0u8; 64];
    let n_ucs2 = decode_network_name_ie(&ucs2_telstra, &mut name_out).unwrap();
    assert_eq!(&name_out[..n_ucs2], b"Telstra 4G");

    let (optus_len, optus_spare) = encode_gsm7_packed("Optus", &mut packed).unwrap();
    let mut raw_emm = vec![PD_EMM, MSG_EMM_INFORMATION];
    raw_emm.push(0x43);
    raw_emm.push(ucs2_telstra.len() as u8);
    raw_emm.extend_from_slice(&ucs2_telstra);
    raw_emm.push(0x45);
    raw_emm.push((1 + optus_len) as u8);
    raw_emm.push(0x80 | optus_spare);
    raw_emm.extend_from_slice(&packed[..optus_len]);
    raw_emm.extend_from_slice(&[0x47, 0x62, 0x21, 0x12, 0x22, 0x03, 0x00, 0x04]); // UT + LTZ
    let NasMessage::EmmInformation(parsed_ucs2) = NasMessage::decode(&raw_emm).unwrap() else {
        panic!("expected EmmInformation");
    };
    assert_eq!(parsed_ucs2.full_name_str(), Some("Telstra 4G"));
    assert_eq!(parsed_ucs2.short_name_str(), Some("Optus"));

    // 4. GSM 7-bit extension characters (€, [, ]) and special basic symbols (@, $, _).
    let (elen, espare) = encode_gsm7_packed("AT&T @10€ [AU]", &mut packed).unwrap();
    let mut ext_out = [0u8; 64];
    let edlen = decode_gsm7_packed(&packed[..elen], espare, &mut ext_out).unwrap();
    assert_eq!(core::str::from_utf8(&ext_out[..edlen]).unwrap(), "AT&T @10€ [AU]");
}

#[test]
fn nas_ts24301_identity_reject_detach_tau_and_status_messages() {
    let mut buf = [0u8; 96];

    // IdentityRequest (IMSI=1, IMEI=2)
    let id_req = NasMessage::IdentityRequest(IdentityRequest { id_type: 1 });
    let n = id_req.encode(&mut buf).unwrap();
    assert_eq!(&buf[..n], &[PD_EMM, MSG_IDENTITY_REQUEST, 0x01]);
    assert_eq!(NasMessage::decode(&buf[..n]).unwrap(), id_req);

    // IdentityResponse: 15-digit IMSI, 15-digit IMEI, and 16-digit IMEISV.
    for (id_type, digits) in [
        (1u8, b"505010123456789".as_slice()),
        (2u8, b"356938035643809".as_slice()),
        (3u8, b"3569380356438001".as_slice()),
    ] {
        let resp = NasMessage::IdentityResponse(
            IdentityResponse::from_digits(id_type, digits).unwrap(),
        );
        let n = resp.encode(&mut buf).unwrap();
        assert_eq!(buf[0], PD_EMM);
        assert_eq!(buf[1], MSG_IDENTITY_RESPONSE);
        let NasMessage::IdentityResponse(dec) = NasMessage::decode(&buf[..n]).unwrap() else {
            panic!("expected IdentityResponse");
        };
        assert_eq!(dec.id_type, id_type);
        assert_eq!(dec.digits_slice(), digits);
    }

    // AttachReject, DetachAccept, TauRequest, TauAccept, TauComplete, EmmStatus
    let plmn = PlmnId::new([5, 0, 5], [0, 1, 0], 2);
    let guti = Guti {
        plmn,
        mme_group_id: 0x0123,
        mme_code: 0x04,
        m_tmsi: 0x0102_0304,
    };
    let cases = [
        (
            NasMessage::AttachReject(AttachReject { emm_cause: 11 }),
            MSG_ATTACH_REJECT,
        ),
        (NasMessage::DetachAccept, MSG_DETACH_ACCEPT),
        (
            NasMessage::TauRequest(TauRequest {
                ksi: 2,
                update_type: 0x08, // active flag + TA updating
                old_guti: guti,
            }),
            MSG_TAU_REQUEST,
        ),
        (
            NasMessage::TauAccept(TauAccept {
                eps_update_result: 0,
                t3412: Some(0x2A),
                guti: Some(guti),
                tai_plmn: Some(plmn),
                tai_tac: Some(0x3201),
            }),
            MSG_TAU_ACCEPT,
        ),
        (NasMessage::TauComplete, MSG_TAU_COMPLETE),
        (
            NasMessage::EmmStatus(EmmStatus { emm_cause: 97 }),
            MSG_EMM_STATUS,
        ),
    ];
    for (msg, expected_type) in cases {
        let n = msg.encode(&mut buf).unwrap();
        assert_eq!(buf[0], PD_EMM);
        assert_eq!(buf[1], expected_type);
        assert_eq!(NasMessage::decode(&buf[..n]).unwrap(), msg);
    }

    // Invalid SIB1 (entry 0 with omitted MCC) rejected cleanly.
    let mut bad = [0u8; 16];
    let mut w = BitWriter::new(&mut bad);
    w.write_bits(0b01, 2).unwrap();
    w.write_bits(0b000, 3).unwrap();
    w.write_bool(false).unwrap();
    w.write_constrained_uint(1, 1, 6).unwrap();
    w.write_bool(false).unwrap(); // entry 0 missing MCC!
    let blen = w.finish().unwrap();
    assert_eq!(Sib1::decode(&bad[..blen]), Err(LteError::ParseError));
}

struct DummySec;
impl PdcpSecurity for DummySec {
    fn crypt_eea2(
        &self,
        _count: u32,
        _bearer: u8,
        _direction: Direction,
        _key: &[u8; 16],
        _data: &mut [u8],
    ) -> LteResult<()> {
        Ok(())
    }
    fn mac_eia2(
        &self,
        _count: u32,
        _bearer: u8,
        _direction: Direction,
        _key: &[u8; 16],
        _message: &[u8],
    ) -> LteResult<[u8; 4]> {
        Ok([0; 4])
    }
}
impl NasSecurity for DummySec {
    fn crypt_nas(
        &self,
        _algo: CipherAlgo,
        _count: u32,
        _bearer: u8,
        _direction: Direction,
        _key: &[u8; 16],
        _data: &mut [u8],
    ) -> LteResult<()> {
        Ok(())
    }
    fn mac_nas(
        &self,
        _algo: IntegrityAlgo,
        _count: u32,
        _bearer: u8,
        _direction: Direction,
        _key: &[u8; 16],
        _message: &[u8],
    ) -> LteResult<[u8; 4]> {
        Ok([0; 4])
    }
    fn derive_asme(
        &self,
        _ck: &[u8; 16],
        _ik: &[u8; 16],
        _plmn: PlmnId,
        _sqn_xor_ak: &[u8; 6],
        out: &mut [u8; 32],
    ) -> LteResult<()> {
        *out = [0x11; 32];
        Ok(())
    }
    fn derive_nas_keys(
        &self,
        _k_asme: &[u8; 32],
        _cipher: CipherAlgo,
        _integrity: IntegrityAlgo,
        out_enc: &mut [u8; 16],
        out_int: &mut [u8; 16],
    ) -> LteResult<()> {
        *out_enc = [0x22; 16];
        *out_int = [0x33; 16];
        Ok(())
    }
    fn derive_enb_key(
        &self,
        _k_asme: &[u8; 32],
        _ul_nas_count: u32,
        out_k_enb: &mut [u8; 32],
    ) -> LteResult<()> {
        *out_k_enb = [0x44; 32];
        Ok(())
    }
    fn derive_as_keys(
        &self,
        _k_enb: &[u8; 32],
        _cipher: CipherAlgo,
        _integrity: IntegrityAlgo,
        out_rrc_enc: &mut [u8; 16],
        out_rrc_int: &mut [u8; 16],
        out_up_enc: &mut [u8; 16],
    ) -> LteResult<()> {
        *out_rrc_enc = [0x55; 16];
        *out_rrc_int = [0x66; 16];
        *out_up_enc = [0x77; 16];
        Ok(())
    }
}

struct DummyUsim;
impl UsimAuth for DummyUsim {
    fn imsi(&self) -> &[u8] {
        b"505010123456789"
    }
    fn authenticate(&mut self, _rand: &[u8; 16], _autn: &[u8; 16]) -> LteResult<AuthOutcome> {
        Err(LteError::AuthFailed)
    }
}

struct NoopIpSink;
impl IpSink for NoopIpSink {
    fn on_dl_ipv4(&mut self, _packet: &[u8]) -> LteResult<()> {
        Ok(())
    }
    fn poll_ul_ipv4(&mut self, _out: &mut [u8]) -> LteResult<Option<usize>> {
        Ok(None)
    }
}

fn send_plain_dl_nas(
    ue: &mut LteUe,
    enb_pdcp: &mut PdcpSrbEntity,
    enb_rlc: &mut RlcAmEntity,
    msg: NasMessage,
    sec: &DummySec,
    usim: &mut DummyUsim,
    sink: &mut NoopIpSink,
) {
    let mut nas = [0u8; 128];
    let nlen = msg.encode(&mut nas).unwrap();
    let dit = DlInformationTransfer {
        rrc_transaction_id: 0,
        dedicated_info_nas: NasContainer::from_slice(&nas[..nlen]).unwrap(),
    };
    let mut rrc = [0u8; 160];
    let rlen = dit.encode(&mut rrc).unwrap();
    let mut pdcp = [0u8; 168];
    let plen = enb_pdcp
        .tx_protect(&rrc[..rlen], Direction::Downlink, &[0; 16], &[0; 16], sec, &mut pdcp)
        .unwrap();
    enb_rlc.enqueue_sdu(&pdcp[..plen], 200).unwrap();
    let mut seg = [0u8; 220];
    let mut mac = [0u8; 240];
    while let Some((_sn, slen)) = enb_rlc.poll_tx(&mut seg).unwrap() {
        let mlen = mac_mux_pdu(
            MacDirection::DlSch,
            &[MacSduSlice {
                lcid: LCID_SRB1,
                payload: &seg[..slen],
            }],
            0,
            &mut mac,
        )
        .unwrap();
        ue.on_dl_mac_pdu(&mac[..mlen], sec, sec, usim, sink).unwrap();
    }
}

#[test]
fn ue_handles_identity_request_emm_info_and_attach_reject() {
    let cfg = FakeEnodeBConfig::lab_default();
    let mut enb = FakeEnodeB::new(cfg);
    let sec = DummySec;
    let mut usim = DummyUsim;
    let mut sink = NoopIpSink;
    let mut ue = LteUe::new(UeConfig::default());

    let mut s1 = [0u8; 64];
    let mut s2 = [0u8; 64];
    let (mib, l1, l2) = enb.broadcast_sibs(&mut s1, &mut s2).unwrap();
    ue.select_cell(mib, &s1[..l1], &s2[..l2]).unwrap();
    let mut mac = [0u8; 240];
    let mlen = ue.build_rrc_connection_request(&mut mac).unwrap();
    enb.on_ul_mac_pdu(&mac[..mlen], &sec, &sec).unwrap();
    ue.on_rar(&enb.take_pending_rar().unwrap(), Some(7)).unwrap();
    // Deliver RRCConnectionSetup -> UE enters RrcConnected and queues SetupComplete (SRB1 SN=0).
    let dl_len = enb.poll_dl_mac_pdu(&mut mac).unwrap().unwrap();
    ue.on_dl_mac_pdu(&mac[..dl_len], &sec, &sec, &mut usim, &mut sink)
        .unwrap();
    assert_eq!(ue.state(), UeState::RrcConnected);

    // Track UE's UL SRB1 RLC/PDCP sequence numbers from SN=0 (SetupComplete).
    let mut ue_rx_rlc = RlcAmEntity::new();
    let mut ue_rx_pdcp = PdcpSrbEntity::new(1);
    while let Some(ulen) = ue.poll_ul_mac_pdu(&sec, &mut sink, &mut mac, 140).unwrap() {
        let empty = MacSduSlice {
            lcid: 0,
            payload: &[],
        };
        let mut items = [empty; MAX_MAC_SDUS];
        let cnt = mac_demux_pdu(MacDirection::UlSch, &mac[..ulen], &mut items).unwrap();
        for item in items.iter().take(cnt) {
            if item.lcid == LCID_SRB1 && !RlcAmEntity::is_control_pdu(item.payload) {
                let mut pdcp_sdu = [0u8; 256];
                if let Some(plen) = ue_rx_rlc.receive_amd(item.payload, &mut pdcp_sdu).unwrap() {
                    let mut rrc = [0u8; 256];
                    let _ = ue_rx_pdcp
                        .rx_unprotect(
                            &pdcp_sdu[..plen],
                            Direction::Uplink,
                            &[0; 16],
                            &[0; 16],
                            &sec,
                            &mut rrc,
                        )
                        .unwrap();
                }
            }
        }
    }

    // Use a fresh plain SRB1 PDCP/RLC TX pair to inject DL NAS messages to the UE.
    let mut enb_pdcp = PdcpSrbEntity::new(1);
    let mut enb_rlc = RlcAmEntity::new();

    // 1. IdentityRequest (IMSI) -> UE replies with IdentityResponse carrying USIM IMSI.
    send_plain_dl_nas(
        &mut ue,
        &mut enb_pdcp,
        &mut enb_rlc,
        NasMessage::IdentityRequest(IdentityRequest { id_type: 1 }),
        &sec,
        &mut usim,
        &mut sink,
    );
    let mut found_id_resp = false;
    while let Some(ulen) = ue.poll_ul_mac_pdu(&sec, &mut sink, &mut mac, 140).unwrap() {
        let empty = MacSduSlice {
            lcid: 0,
            payload: &[],
        };
        let mut items = [empty; MAX_MAC_SDUS];
        let cnt = mac_demux_pdu(MacDirection::UlSch, &mac[..ulen], &mut items).unwrap();
        for item in items.iter().take(cnt) {
            if item.lcid == LCID_SRB1 && !RlcAmEntity::is_control_pdu(item.payload) {
                let mut pdcp_sdu = [0u8; 256];
                if let Some(plen) = ue_rx_rlc.receive_amd(item.payload, &mut pdcp_sdu).unwrap() {
                    let mut rrc = [0u8; 256];
                    let rlen = ue_rx_pdcp
                        .rx_unprotect(
                            &pdcp_sdu[..plen],
                            Direction::Uplink,
                            &[0; 16],
                            &[0; 16],
                            &sec,
                            &mut rrc,
                        )
                        .unwrap();
                    if let UlDcchMessage::UlInformationTransfer(uit) =
                        UlDcchMessage::decode(&rrc[..rlen]).unwrap()
                    {
                        if let NasMessage::IdentityResponse(resp) =
                            NasMessage::decode(uit.dedicated_info_nas.as_slice()).unwrap()
                        {
                            assert_eq!(resp.id_type, 1);
                            assert_eq!(resp.digits_slice(), b"505010123456789");
                            found_id_resp = true;
                        }
                    }
                }
            }
        }
    }
    assert!(found_id_resp, "UE must reply with IdentityResponse");

    // 2. EmmInformation -> UE stores decoded carrier names without dropping connection.
    send_plain_dl_nas(
        &mut ue,
        &mut enb_pdcp,
        &mut enb_rlc,
        NasMessage::EmmInformation(EmmInformation::from_names("Telstra", "Telstra").unwrap()),
        &sec,
        &mut usim,
        &mut sink,
    );
    assert_eq!(ue.state(), UeState::RrcConnected);
    assert_eq!(ue.emm_info().unwrap().full_name_str(), Some("Telstra"));

    // 3. AttachReject -> UE resets cleanly back to Idle.
    send_plain_dl_nas(
        &mut ue,
        &mut enb_pdcp,
        &mut enb_rlc,
        NasMessage::AttachReject(AttachReject { emm_cause: 11 }),
        &sec,
        &mut usim,
        &mut sink,
    );
    assert_eq!(ue.state(), UeState::Idle);
    assert!(ue.emm_info().is_none());
}
