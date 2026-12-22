use openmac_counting::{
    classify_ble_mac, classify_wifi_mac, format_pax_json, oui, siphash_2_4, CountingError,
    MacClass, Observation, ObserveOutcome, PaxTracker, Pseudonymiser, RadioKind, TrackerConfig,
    MAX_SLOTS,
};

const SALT_A: [u8; 16] = [
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F,
];
const SALT_B: [u8; 16] = [0xA5; 16];

#[test]
fn siphash_2_4_matches_reference_vector() {
    // Official SipHash-2-4 test vector for 15-byte message [0x00..=0x0E] and key [0x00..=0x0F].
    let msg: [u8; 15] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14];
    assert_eq!(siphash_2_4(SALT_A, &msg), 0xa129_ca61_49be_45e5);

    let mut p = Pseudonymiser::new(SALT_A, 1);
    let t1 = p.pseudonymise(RadioKind::Wifi, [0xAA, 0xBB, 0xCC, 0x11, 0x22, 0x33]);
    p.rotate_epoch(SALT_B, 2);
    let t2 = p.pseudonymise(RadioKind::Wifi, [0xAA, 0xBB, 0xCC, 0x11, 0x22, 0x33]);
    assert_ne!(t1, t2);
}

#[test]
fn mac_classification_drops_multicast_and_detects_randomisation() {
    // Wi-Fi
    assert_eq!(
        classify_wifi_mac([0x01, 0x00, 0x5E, 0x00, 0x00, 0x01]),
        MacClass::Multicast
    );
    assert_eq!(
        classify_wifi_mac([0xFF; 6]),
        MacClass::Multicast
    );
    let global = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55];
    assert_eq!(classify_wifi_mac(global), MacClass::WifiGlobalOui);
    assert_eq!(oui(global, MacClass::WifiGlobalOui), Some([0x00, 0x11, 0x22]));

    let rand_wifi = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
    assert_eq!(classify_wifi_mac(rand_wifi), MacClass::WifiRandomisedLocal);
    assert!(MacClass::WifiRandomisedLocal.is_randomised());
    assert_eq!(oui(rand_wifi, MacClass::WifiRandomisedLocal), None);

    // BLE
    assert_eq!(
        classify_ble_mac([0x00, 0x11, 0x22, 0x33, 0x44, 0x55], false),
        MacClass::BlePublic
    );
    assert_eq!(
        classify_ble_mac([0x01, 0x11, 0x22, 0x33, 0x44, 0x55], false),
        MacClass::Multicast
    );
    assert_eq!(
        classify_ble_mac([0xC0, 0x11, 0x22, 0x33, 0x44, 0x55], true),
        MacClass::BleRandomStatic
    );
    assert_eq!(
        classify_ble_mac([0x40, 0x11, 0x22, 0x33, 0x44, 0x55], true),
        MacClass::BleResolvablePrivate
    );
    assert_eq!(
        classify_ble_mac([0x00, 0x11, 0x22, 0x33, 0x44, 0x55], true),
        MacClass::BleNonResolvablePrivate
    );
    assert!(!MacClass::Multicast.is_countable());
}

#[test]
fn tracker_coalesces_randomised_bursts_and_drops_multicast() {
    let mut tr = PaxTracker::new(TrackerConfig::default(), SALT_A, 1);

    // Multicast ignored.
    assert_eq!(
        tr.observe(&Observation {
            radio: RadioKind::Wifi,
            mac: [0x01, 0x00, 0x5E, 0x00, 0x00, 0xFB],
            ble_addr_random: false,
            rssi_dbm: -60,
            channel: 6,
            ts_ms: 1_000,
        }),
        ObserveOutcome::DroppedMulticast
    );

    // Randomised Wi-Fi burst across two different MACs with close RSSI, time, channel.
    assert_eq!(
        tr.observe(&Observation {
            radio: RadioKind::Wifi,
            mac: [0xDA, 0x11, 0x22, 0x33, 0x44, 0x01],
            ble_addr_random: false,
            rssi_dbm: -62,
            channel: 6,
            ts_ms: 2_000,
        }),
        ObserveOutcome::Inserted
    );
    assert_eq!(
        tr.observe(&Observation {
            radio: RadioKind::Wifi,
            mac: [0xDA, 0x99, 0x88, 0x77, 0x66, 0x02],
            ble_addr_random: false,
            rssi_dbm: -64,
            channel: 6,
            ts_ms: 2_800,
        }),
        ObserveOutcome::Coalesced
    );

    // Backwards timestamp must clamp cleanly without underflow.
    assert_eq!(
        tr.observe(&Observation {
            radio: RadioKind::Ble,
            mac: [0xC1, 0x22, 0x33, 0x44, 0x55, 0x66],
            ble_addr_random: true,
            rssi_dbm: -70,
            channel: 37,
            ts_ms: 100, // older than current 2_800!
        }),
        ObserveOutcome::Inserted
    );

    let snap = tr.snapshot(2_900);
    assert_eq!(snap.wifi_unique, 1);
    assert_eq!(snap.ble_unique, 1);
    assert_eq!(snap.total_unique, 2);
    assert_eq!(snap.randomised_coalesced, 1);
    assert_eq!(snap.multicast_dropped, 1);
    assert_eq!(snap.ts_ms, 2_900);
}

#[test]
fn sybil_flood_is_bounded_and_json_contains_no_raw_mac() {
    let mut tr = PaxTracker::new(
        TrackerConfig {
            window_ms: 600_000,
            coalesce_window_ms: 0,
            coalesce_rssi_delta_db: 0,
            coalesce_max_channel_delta: 0,
        },
        SALT_A,
        3,
    );

    let sample_mac = [0xDE, 0xAD, 0xBE, 0xEF, 0x12, 0x34];
    tr.observe(&Observation {
        radio: RadioKind::Wifi,
        mac: sample_mac,
        ble_addr_random: false,
        rssi_dbm: -55,
        channel: 1,
        ts_ms: 1_000,
    });

    for i in 1..(MAX_SLOTS + 60) {
        let mac = [0x02, (i >> 8) as u8, (i & 0xFF) as u8, 0xCA, 0xFE, 0x01];
        tr.observe(&Observation {
            radio: RadioKind::Wifi,
            mac,
            ble_addr_random: false,
            rssi_dbm: -60,
            channel: 11,
            ts_ms: 1_000 + i as u64 * 10,
        });
    }

    let snap = tr.snapshot(10_000);
    assert_eq!(snap.total_unique, MAX_SLOTS as u32);
    assert!(snap.saturated);
    assert_eq!(snap.table_evictions, 60);

    let mut buf = [0u8; 300];
    let n = format_pax_json(&snap, &mut buf).unwrap();
    let json = core::str::from_utf8(&buf[..n]).unwrap();
    let lower = json.to_ascii_lowercase();
    assert!(!lower.contains("deadbeef"));
    assert!(!lower.contains("de:ad"));
    assert!(!lower.contains("cafe"));

    // Tiny buffer rejected cleanly.
    let mut tiny = [0u8; 16];
    assert!(matches!(
        format_pax_json(&snap, &mut tiny),
        Err(CountingError::BufferTooSmall { .. })
    ));
}

#[test]
fn dwell_buckets_and_epoch_rotation() {
    let mut tr = PaxTracker::new(
        TrackerConfig {
            window_ms: 2_000_000,
            coalesce_window_ms: 0,
            coalesce_rssi_delta_db: 0,
            coalesce_max_channel_delta: 0,
        },
        SALT_A,
        1,
    );

    let devs: [([u8; 6], u64); 4] = [
        ([0x00, 0x10, 0x00, 0x00, 0x00, 0x01], 30_000),   // < 1m
        ([0x00, 0x10, 0x00, 0x00, 0x00, 0x02], 120_000),  // 1-5m
        ([0x00, 0x10, 0x00, 0x00, 0x00, 0x03], 600_000),  // 5-15m
        ([0x00, 0x10, 0x00, 0x00, 0x00, 0x04], 1_000_000), // > 15m
    ];
    // Insert all four devices at t = 1_000 first, then emit their final sightings in order.
    for &(mac, _) in &devs {
        tr.observe(&Observation {
            radio: RadioKind::Wifi,
            mac,
            ble_addr_random: false,
            rssi_dbm: -60,
            channel: 6,
            ts_ms: 1_000,
        });
    }
    for &(mac, dwell_ms) in &devs {
        tr.observe(&Observation {
            radio: RadioKind::Wifi,
            mac,
            ble_addr_random: false,
            rssi_dbm: -60,
            channel: 6,
            ts_ms: 1_000 + dwell_ms,
        });
    }

    let snap = tr.snapshot(1_001_000);
    assert_eq!(snap.dwell_buckets.under_1m, 1);
    assert_eq!(snap.dwell_buckets.from_1_to_5m, 1);
    assert_eq!(snap.dwell_buckets.from_5_to_15m, 1);
    assert_eq!(snap.dwell_buckets.over_15m, 1);
    assert_eq!(snap.dwell_mean_s, (30 + 120 + 600 + 1000) / 4);
    assert_eq!(snap.dwell_median_s, (120 + 600) / 2);

    tr.rotate_epoch(SALT_B, 2);
    let snap2 = tr.snapshot(1_002_000);
    assert_eq!(snap2.epoch, 2);
    assert_eq!(snap2.total_unique, 0);
}
