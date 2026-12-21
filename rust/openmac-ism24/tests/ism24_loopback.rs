//! Host IQ loopback and protocol verification suite for `openmac-ism24`.
//!
//! Exercises realistic channel impairments (`I - jQ` spectral inversion, CFO, AWGN, and
//! fractional timing offset) across both Nordic Enhanced ShockBurst (ESB) and ANT+.

use openmac_ism24::ant::{
    device_type, AntChannelConfig, AntError, AntFrameKind, AntNetworkKey, AntPeriodTracker, AntRx,
    BikePowerPage10, HeartRateData, SpeedCadenceData, ANT_OTA_SYNC, ANT_OTA_SYNC_ALT,
    ANT_PLUS_FREQ_MHZ, ANT_PLUS_RF_CHANNEL, ANT_SERIAL_SYNC, PERIOD_4HZ_TICKS, PERIOD_8HZ_TICKS,
    PERIOD_BIKE_POWER_TICKS, PERIOD_HR_TICKS, PERIOD_SPEED_CADENCE_TICKS,
};
use openmac_ism24::esb::{
    crc16_esb, crc8_esb, CrcMode, EsbAddress, EsbConfig, EsbDataRate, EsbError, EsbPcf, EsbRx,
    PayloadMode,
};
use openmac_ism24::gfsk::GfskConfig;
use openmac_ism24::{is_esp32s3_freq_supported, IqSample, ISM24_BAND, TX_LAB_ENABLED};

/// Deterministic xorshift64 PRNG for reproducible AWGN channel simulations.
struct Rng(u64);

impl Rng {
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn uniform(&mut self) -> f64 {
        ((self.next_u64() >> 11) as f64) / ((1u64 << 53) as f64)
    }

    fn gauss(&mut self) -> f64 {
        let u1 = self.uniform().max(1e-12);
        let u2 = self.uniform();
        (-2.0 * u1.ln()).sqrt() * (std::f64::consts::TAU * u2).cos()
    }
}

/// Apply CFO, fractional timing delay (linear interpolation), AWGN, and `I - jQ` inversion.
fn apply_channel(
    clean: &[IqSample],
    sample_rate_hz: u32,
    cfo_hz: f64,
    snr_db: f64,
    delay_samples: f64,
    invert_q: bool,
    seed: u64,
) -> Vec<IqSample> {
    let mut rng = Rng(seed);
    let sig_pow: f64 = clean
        .iter()
        .map(|s| (s.i as f64) * (s.i as f64) + (s.q as f64) * (s.q as f64))
        .sum::<f64>()
        / clean.len().max(1) as f64;
    let noise_std = (sig_pow / 10f64.powf(snr_db / 10.0) * 0.5).sqrt();
    let pad = delay_samples.ceil() as usize + 12;
    let total = clean.len() + pad;
    let mut out = Vec::with_capacity(total);

    for n in 0..total {
        let src_t = n as f64 - delay_samples;
        let (base_i, base_q) = if src_t < 0.0 || src_t >= (clean.len() - 1) as f64 {
            (0.0, 0.0)
        } else {
            let i0 = src_t.floor() as usize;
            let frac = src_t - i0 as f64;
            let a = clean[i0];
            let b = clean[i0 + 1];
            (
                a.i as f64 + frac * (b.i as f64 - a.i as f64),
                a.q as f64 + frac * (b.q as f64 - a.q as f64),
            )
        };
        let phi = std::f64::consts::TAU * cfo_hz * (n as f64 / sample_rate_hz as f64);
        let (s, c) = phi.sin_cos();
        let rot_i = base_i * c - base_q * s + rng.gauss() * noise_std;
        let rot_q = base_i * s + base_q * c + rng.gauss() * noise_std;
        let i_val = rot_i.clamp(i16::MIN as f64, i16::MAX as f64) as i16;
        let q_pos = rot_q.clamp(i16::MIN as f64, i16::MAX as f64) as i16;
        let q_val = if invert_q { q_pos.saturating_neg() } else { q_pos };
        out.push(IqSample::new(i_val, q_val));
    }
    out
}

/// Host-local Gaussian (`BT = 0.5`) modulator used so default RX-only builds still run IQ loopback.
fn host_modulate_gfsk(
    bits: &[u8],
    sample_rate_hz: u32,
    bit_rate_bps: u32,
    deviation_hz: u32,
) -> Vec<IqSample> {
    let sps = sample_rate_hz as f64 / bit_rate_bps as f64;
    let total = (bits.len() as f64 * sps).round() as usize;
    let alpha = std::f64::consts::PI * (2.0 / 2.0f64.ln()).sqrt() * 0.5;
    let dphase = std::f64::consts::TAU * (deviation_hz as f64 / sample_rate_hz as f64);
    let mut phase = 0.0f64;
    let mut out = Vec::with_capacity(total);

    for idx in 0..total {
        let u = (idx as f64 + 0.5) * (bit_rate_bps as f64 / sample_rate_hz as f64);
        let center = u.floor() as isize;
        let mut f_norm = 0.0f64;
        for d in -2..=2 {
            let bi = center + d;
            let bit = if bi < 0 {
                bits[0]
            } else if bi >= bits.len() as isize {
                bits[bits.len() - 1]
            } else {
                bits[bi as usize]
            };
            let sym = if bit != 0 { 1.0 } else { -1.0 };
            let t = u - (bi as f64 + 0.5);
            f_norm += sym * 0.5 * (erf_f64(alpha * (t + 0.5)) - erf_f64(alpha * (t - 0.5)));
        }
        phase += dphase * f_norm;
        let (s, c) = phase.sin_cos();
        out.push(IqSample::new((c * 16_000.0) as i16, (s * 16_000.0) as i16));
    }
    out
}

fn erf_f64(x: f64) -> f64 {
    let sign = if x < 0.0 { -1.0 } else { 1.0 };
    let ax = x.abs();
    let t = 1.0 / (1.0 + 0.327_591_1 * ax);
    let poly = (((((1.061_405_429 * t - 1.453_152_027) * t) + 1.421_413_741) * t
        - 0.284_496_736)
        * t
        + 0.254_829_592)
        * t;
    sign * (1.0 - poly * (-ax * ax).exp())
}

fn push_bits_msb(out: &mut Vec<u8>, val: u32, count: usize) {
    for shift in (0..count).rev() {
        out.push(((val >> shift) & 1) as u8);
    }
}

fn host_build_esb_bits(
    addr: &EsbAddress,
    pcf: EsbPcf,
    payload: &[u8],
    crc_mode: CrcMode,
) -> Vec<u8> {
    let mut bits = Vec::new();
    push_bits_msb(&mut bits, addr.preamble_byte() as u32, 8);
    for &b in addr.as_on_air_msb() {
        push_bits_msb(&mut bits, b as u32, 8);
    }
    let pcf9 = pcf.pack9();
    push_bits_msb(&mut bits, pcf9 as u32, 9);
    for &b in payload {
        push_bits_msb(&mut bits, b as u32, 8);
    }
    match crc_mode {
        CrcMode::None => {}
        CrcMode::Crc8 => push_bits_msb(&mut bits, crc8_esb(addr, pcf9, payload) as u32, 8),
        CrcMode::Crc16 => push_bits_msb(&mut bits, crc16_esb(addr, pcf9, payload) as u32, 16),
    }
    bits
}

fn xor_checksum(bytes: &[u8]) -> u8 {
    bytes.iter().fold(0u8, |acc, &b| acc ^ b)
}

fn ccitt_crc16(bytes: &[u8]) -> u16 {
    let mut crc = 0xFFFFu16;
    for &b in bytes {
        crc ^= (b as u16) << 8;
        for _ in 0..8 {
            crc = if (crc & 0x8000) != 0 {
                (crc << 1) ^ 0x1021
            } else {
                crc << 1
            };
        }
    }
    crc
}

fn host_build_ant_ota_bits(
    sync: u8,
    kind: AntFrameKind,
    burst_seq: u8,
    burst_last: bool,
    cfg: &AntChannelConfig,
    key: &AntNetworkKey,
    payload: &[u8; 8],
) -> Vec<u8> {
    let mut raw = [0u8; 20];
    raw[0] = if (sync & 0x80) != 0 { 0xAA } else { 0x55 };
    raw[1] = sync;
    raw[2] = ((kind as u8) << 6) | ((burst_last as u8) << 5) | (burst_seq & 0x1F);
    raw[3] = cfg.rf_channel;
    raw[4] = key.ota_tag();
    let dev = cfg.device_number.to_le_bytes();
    raw[5] = dev[0];
    raw[6] = dev[1];
    raw[7] = cfg.device_type;
    raw[8] = cfg.transmission_type;
    raw[9..17].copy_from_slice(payload);
    raw[17] = xor_checksum(&raw[1..17]);
    let crc = ccitt_crc16(&raw[1..18]).to_be_bytes();
    raw[18] = crc[0];
    raw[19] = crc[1];
    let mut bits = Vec::with_capacity(160);
    for b in raw {
        push_bits_msb(&mut bits, b as u32, 8);
    }
    bits
}

#[test]
fn band_metadata_and_default_rx_gate() {
    assert!(ISM24_BAND.esp32s3_supported);
    assert!(is_esp32s3_freq_supported(2400));
    assert!(is_esp32s3_freq_supported(ANT_PLUS_FREQ_MHZ));
    assert!(is_esp32s3_freq_supported(2483));
    assert!(!is_esp32s3_freq_supported(1880));
    assert!(!is_esp32s3_freq_supported(2484));
    assert_eq!(ANT_PLUS_RF_CHANNEL, 57);
    #[cfg(not(feature = "tx-lab"))]
    assert!(!TX_LAB_ENABLED);
    #[cfg(feature = "tx-lab")]
    assert!(TX_LAB_ENABLED);
}

#[test]
fn esb_rx_loopback_1m_and_2m_addr_widths_crc_modes_with_impairments() {
    let cases = [
        (
            EsbDataRate::Rate1Mbps,
            160_000u32,
            &[0x12u8, 0x34, 0x56][..], // 3B addr, MSB 0 -> preamble 0x55
            CrcMode::Crc8,
            PayloadMode::Dynamic,
            b"ESB3" as &[u8],
            35_000.0,
            2.37,
        ),
        (
            EsbDataRate::Rate1Mbps,
            250_000u32,
            &[0xA5u8, 0x5A, 0xC3, 0x3C][..], // 4B addr, MSB 1 -> preamble 0xAA
            CrcMode::Crc16,
            PayloadMode::Fixed(8),
            b"FIXEDLEN" as &[u8],
            -42_000.0,
            1.62,
        ),
        (
            EsbDataRate::Rate2Mbps,
            400_000u32,
            &[0xE7u8, 0x11, 0x22, 0x33, 0x44][..], // 5B addr, MSB 1 -> preamble 0xAA
            CrcMode::Crc16,
            PayloadMode::Dynamic,
            b"2M-DYNAMIC-PAYLOAD-TEST!" as &[u8],
            55_000.0,
            3.19,
        ),
    ];

    for (idx, (rate, dev_hz, addr_lsb, crc_mode, payload_mode, payload, cfo, delay)) in
        cases.into_iter().enumerate()
    {
        let addr = EsbAddress::from_register_lsb(addr_lsb).unwrap();
        let esb_cfg = EsbConfig {
            addr,
            payload_mode,
            crc_mode,
            rate,
            rf_channel: 42,
        };
        assert!(esb_cfg.esp32s3_supported());

        let (fs, bps, gfsk) = match rate {
            EsbDataRate::Rate1Mbps => (
                8_000_000u32,
                1_000_000u32,
                GfskConfig::esb_1m(8_000_000, dev_hz, true).unwrap(),
            ),
            EsbDataRate::Rate2Mbps => (
                16_000_000u32,
                2_000_000u32,
                GfskConfig::esb_2m(16_000_000, dev_hz, true).unwrap(),
            ),
        };
        let pcf = EsbPcf {
            length: payload.len() as u8,
            pid: (idx as u8) & 0x03,
            no_ack: false,
        };
        let bits = host_build_esb_bits(&addr, pcf, payload, crc_mode);
        let clean = host_modulate_gfsk(&bits, fs, bps, dev_hz);
        let noisy = apply_channel(&clean, fs, cfo, 20.0, delay, true, 0xCAFE_0001 + idx as u64);

        let mut rx = EsbRx::new(esb_cfg);
        let (frame, stats) = rx.decode_iq(&noisy, &gfsk).unwrap();
        assert_eq!(frame.payload(), payload);
        assert_eq!(frame.pcf.pid, pcf.pid);
        assert_eq!(frame.addr, addr);
        assert!(
            (stats.cfo_hz - cfo as i32).abs() < 25_000,
            "cfo est {} vs true {}",
            stats.cfo_hz,
            cfo
        );

        // Retransmitting the exact same (PID, CRC) must be rejected as a duplicate.
        assert_eq!(rx.decode_iq(&noisy, &gfsk), Err(EsbError::DuplicatePacket));
        assert_eq!(rx.stats().frames_ok, 1);
        assert_eq!(rx.stats().duplicates_dropped, 1);
    }
}

#[test]
fn esb_crc_and_noise_rejection() {
    let addr = EsbAddress::from_on_air_msb(&[0xD2, 0xF0, 0x99, 0x44, 0x11]).unwrap();
    let cfg = EsbConfig {
        addr,
        payload_mode: PayloadMode::Dynamic,
        crc_mode: CrcMode::Crc16,
        rate: EsbDataRate::Rate1Mbps,
        rf_channel: 10,
    };
    let mut rx = EsbRx::new(cfg);

    let mut bits = host_build_esb_bits(
        &addr,
        EsbPcf {
            length: 4,
            pid: 1,
            no_ack: false,
        },
        b"TEST",
        CrcMode::Crc16,
    );
    // Flip a payload bit so CRC-16 fails.
    bits[8 + 40 + 9 + 5] ^= 1;
    assert_eq!(rx.decode_bits(&bits), Err(EsbError::CrcMismatch));
    assert_eq!(rx.stats().crc_errors, 1);

    // Pure noise IQ must fail cleanly with NoSync.
    let mut rng = Rng(0x1234_5678_9ABC_DEF0);
    let noise: Vec<IqSample> = (0..1200)
        .map(|_| IqSample::new((rng.gauss() * 1500.0) as i16, (rng.gauss() * 1500.0) as i16))
        .collect();
    let gfsk = GfskConfig::esb_1m(8_000_000, 200_000, true).unwrap();
    assert!(rx.decode_iq(&noise, &gfsk).is_err());
}

#[test]
fn ant_ota_broadcast_ack_burst_and_profiles_rx_loopback() {
    let key = AntNetworkKey::new([0x10, 0x21, 0x32, 0x43, 0x54, 0x65, 0x76, 0x87]);
    let wrong_key = AntNetworkKey::new([0xFF; 8]);
    let gfsk = GfskConfig::ant_1m(8_000_000, true).unwrap();

    // Verify period tracker across standard 4 Hz (8192) & 8 Hz (4096) ticks.
    assert_eq!(PERIOD_4HZ_TICKS, 8192);
    assert_eq!(PERIOD_8HZ_TICKS, 4096);
    let mut tracker = AntPeriodTracker::new(PERIOD_4HZ_TICKS);
    assert_eq!(tracker.observe(0), 0);
    assert_eq!(tracker.observe(8192), 0);
    assert_eq!(tracker.observe(8192 * 3 + 12), 1); // 1 missed message
    assert_eq!(tracker.missed_events(), 1);
    assert_eq!(tracker.last_drift_ticks(), 12);

    // Heart Rate (0x78) Broadcast over 0xA6 sync with invert_q, CFO, AWGN, fractional delay.
    let hr_cfg = AntChannelConfig::ant_plus(1234, device_type::HEART_RATE, PERIOD_HR_TICKS);
    assert!(hr_cfg.esp32s3_supported());
    let hr_p0: [u8; 8] = [0x00, 0xFF, 0xFF, 0xFF, 0x00, 0x04, 10, 152]; // beat_time=1024, cnt=10, 152 bpm
    let hr_p4: [u8; 8] = [0x84, 0x05, 0x00, 0x04, 0x33, 0x07, 11, 154]; // toggle=1, page=4, prev=1024, cur=1843
    let mut ant_rx = AntRx::new(PERIOD_HR_TICKS);
    ant_rx.set_network_key(0, key).unwrap();

    for (i, payload) in [hr_p0, hr_p4].iter().enumerate() {
        let bits = host_build_ant_ota_bits(
            ANT_OTA_SYNC,
            AntFrameKind::Broadcast,
            0,
            false,
            &hr_cfg,
            &key,
            payload,
        );
        let clean = host_modulate_gfsk(&bits, 8_000_000, 1_000_000, 500_000);
        let impaired = apply_channel(&clean, 8_000_000, -45_000.0, 20.0, 2.41, true, 0xBEEF + i as u64);
        let (frame, _) = ant_rx.decode_ota_iq(&impaired, &gfsk).unwrap();
        assert_eq!(frame.sync, ANT_OTA_SYNC);
        assert_eq!(frame.kind, AntFrameKind::Broadcast);
        assert_eq!(frame.device_type, device_type::HEART_RATE);
    }
    let d0 = HeartRateData::decode(&hr_p0).unwrap();
    let d4 = HeartRateData::decode(&hr_p4).unwrap();
    assert_eq!(d0.computed_bpm, 152);
    assert_eq!(d4.page, 4);
    assert!(d4.page_change_toggle);
    assert_eq!(d4.rr_interval_ms(&d0), Some(799)); // (1843-1024)*1000/1024 = 799 ms
    assert_eq!(d4.page4_rr_ms(), Some(799));

    // Alternate 0x78 sync Acknowledged Bike Power (0x0B) page 0x10.
    let pwr_cfg = AntChannelConfig::ant_plus(5678, device_type::BIKE_POWER, PERIOD_BIKE_POWER_TICKS);
    let pwr_payload: [u8; 8] = [0x10, 42, 0x80 | 51, 90, 0x10, 0x27, 0xF4, 0x01]; // 500W, 90rpm
    let ack_bits = host_build_ant_ota_bits(
        ANT_OTA_SYNC_ALT,
        AntFrameKind::Acknowledged,
        0,
        false,
        &pwr_cfg,
        &key,
        &pwr_payload,
    );
    let ack_clean = host_modulate_gfsk(&ack_bits, 8_000_000, 1_000_000, 500_000);
    let ack_iq = apply_channel(&ack_clean, 8_000_000, 30_000.0, 20.0, 1.75, true, 0x9999);
    let (ack_frame, _) = ant_rx.decode_ota_iq(&ack_iq, &gfsk).unwrap();
    assert_eq!(ack_frame.sync, ANT_OTA_SYNC_ALT);
    assert_eq!(ack_frame.kind, AntFrameKind::Acknowledged);
    let bp = BikePowerPage10::decode(&ack_frame.payload).unwrap();
    assert_eq!(bp.instantaneous_power_w, 500);
    assert_eq!(bp.instantaneous_cadence_rpm, Some(90));
    let bp_prev = BikePowerPage10 {
        event_count: 40,
        pedal_power_raw: 0xFF,
        instantaneous_cadence_rpm: Some(88),
        accumulated_power_w: 0x2710 - 950,
        instantaneous_power_w: 475,
    };
    assert_eq!(bp.average_power_w(&bp_prev), Some(475));

    // Burst transfer (2 frames reassembled) + wrong network key rejection.
    let sc_cfg =
        AntChannelConfig::ant_plus(99, device_type::BIKE_SPEED_CADENCE, PERIOD_SPEED_CADENCE_TICKS);
    let b0 = [1u8, 2, 3, 4, 5, 6, 7, 8];
    let b1 = [9u8, 10, 11, 12, 13, 14, 15, 16];
    for (seq, last, pl) in [(0u8, false, &b0), (1u8, true, &b1)] {
        let bits = host_build_ant_ota_bits(
            ANT_OTA_SYNC,
            AntFrameKind::Burst,
            seq,
            last,
            &sc_cfg,
            &key,
            pl,
        );
        let clean = host_modulate_gfsk(&bits, 8_000_000, 1_000_000, 500_000);
        let iq = apply_channel(&clean, 8_000_000, 0.0, 30.0, 0.0, true, 0x7777 + seq as u64);
        let (f, _) = ant_rx.decode_ota_iq(&iq, &gfsk).unwrap();
        assert_eq!(f.kind, AntFrameKind::Burst);
    }
    assert_eq!(ant_rx.completed_burst(), &[1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16]);

    // Wrong key must be rejected cleanly.
    let bad_bits = host_build_ant_ota_bits(
        ANT_OTA_SYNC,
        AntFrameKind::Broadcast,
        0,
        false,
        &sc_cfg,
        &wrong_key,
        &b0,
    );
    let bad_clean = host_modulate_gfsk(&bad_bits, 8_000_000, 1_000_000, 500_000);
    let bad_iq = apply_channel(&bad_clean, 8_000_000, 0.0, 30.0, 0.0, true, 0x8888);
    assert_eq!(
        ant_rx.decode_ota_iq(&bad_iq, &gfsk),
        Err(AntError::NetworkKeyMismatch)
    );

    // Corrupted checksum/CRC must fail.
    let mut bad_crc = host_build_ant_ota_bits(
        ANT_OTA_SYNC,
        AntFrameKind::Broadcast,
        0,
        false,
        &hr_cfg,
        &key,
        &hr_p0,
    );
    bad_crc[8 * 10] ^= 1;
    assert_eq!(ant_rx.decode_ota_bits(&bad_crc), Err(AntError::ChecksumMismatch));

    // Serial 0xA4 checksum error check.
    let serial_bad = [ANT_SERIAL_SYNC, 0x01, 0x4E, 0x55, 0x00];
    assert_eq!(
        openmac_ism24::ant::parse_serial_msg(&serial_bad),
        Err(AntError::ChecksumMismatch)
    );
}

#[test]
fn ant_profiles_hr_pages_and_sc_rollover() {
    let p2 = [2u8, 0x20, 0x34, 0x12, 0x00, 0x08, 20, 140];
    let d2 = HeartRateData::decode(&p2).unwrap();
    assert_eq!(d2.page, 2);
    assert_eq!(d2.manufacturer_id, Some(0x20));
    assert_eq!(d2.serial_upper, Some(0x1234));

    let p3 = [3u8, 0x01, 0x0A, 0x55, 0x00, 0x0C, 21, 142];
    let d3 = HeartRateData::decode(&p3).unwrap();
    assert_eq!(d3.page, 3);
    assert_eq!(d3.hw_version, Some(0x01));
    assert_eq!(d3.sw_version, Some(0x0A));
    assert_eq!(d3.model_number, Some(0x55));

    let sc_prev = SpeedCadenceData {
        cadence_event_time_1024: 65_000,
        crank_rev_count: 65_535,
        speed_event_time_1024: 65_000,
        wheel_rev_count: 65_532,
    };
    let sc_cur = SpeedCadenceData {
        cadence_event_time_1024: 65_000u16.wrapping_add(1024),
        crank_rev_count: 65_535u16.wrapping_add(1),
        speed_event_time_1024: 65_000u16.wrapping_add(1024),
        wheel_rev_count: 65_532u16.wrapping_add(5),
    };
    let calc = sc_cur.compute_deltas(&sc_prev, 2096);
    assert_eq!(calc.crank_rev_delta, 1);
    assert_eq!(calc.cadence_rpm_x10, Some(600));
    assert_eq!(calc.wheel_rev_delta, 5);
    assert_eq!(calc.speed_mps_x100, Some(1048));
}

#[cfg(feature = "tx-lab")]
#[test]
fn tx_lab_esb_ack_payload_retry_fsm_and_ant_modulators() {
    use openmac_ism24::ant::{
        encode_bike_power_page10, encode_hr_data, encode_serial_msg, encode_speed_cadence,
        modulate_ota, parse_serial_msg, AntSerialMsg, MAX_SERIAL_DATA_LEN,
    };
    use openmac_ism24::esb::{EsbTx, EsbTxConfig, EsbTxState};
    use openmac_ism24::TxPermitToken;

    let tok = TxPermitToken::for_lab();
    let addr = EsbAddress::from_on_air_msb(&[0xE7, 0xAB, 0xCD, 0x12, 0x34]).unwrap();
    let cfg = EsbConfig {
        addr,
        payload_mode: PayloadMode::Dynamic,
        crc_mode: CrcMode::Crc16,
        rate: EsbDataRate::Rate2Mbps,
        rf_channel: 76,
    };
    let gfsk = GfskConfig::esb_2m(16_000_000, 400_000, true).unwrap();
    let mut tx = EsbTx::new(
        cfg,
        EsbTxConfig {
            max_retries: 2,
            retry_delay_us: 300,
            pid_start: 1,
        },
    )
    .unwrap();
    let mut rx = EsbRx::new(cfg);

    let mut tx_iq = vec![IqSample::default(); 4096];
    let (n, sent) = tx.modulate_packet(b"PING", false, &gfsk, &tok, &mut tx_iq).unwrap();
    let impaired = apply_channel(&tx_iq[..n], 16_000_000, 40_000.0, 22.0, 1.4, false, 0x5555);
    let (got, _) = rx.decode_iq(&impaired, &gfsk).unwrap();
    assert_eq!(got.payload(), b"PING");
    assert_eq!(got.pcf.pid, sent.pcf.pid);

    // Timeout triggers retry with identical PID/CRC; second timeout exhausts retries.
    assert!(matches!(tx.state(), EsbTxState::WaitAck { attempt: 0, .. }));
    assert_eq!(tx.on_timeout_tick(100, &tok).unwrap(), None);
    let retx = tx.on_timeout_tick(250, &tok).unwrap().unwrap();
    assert_eq!(retx.pcf.pid, sent.pcf.pid);
    assert_eq!(retx.crc, sent.crc);

    // Peer replies with ACK payload over IQ.
    let mut ack_iq = vec![IqSample::default(); 4096];
    let (na, _) = tx.modulate_ack(sent.pcf.pid, b"PONG", &gfsk, &tok, &mut ack_iq).unwrap();
    let mut ack_rx = EsbRx::new(cfg);
    let (ack_frame, _) = ack_rx.decode_iq(&ack_iq[..na], &gfsk).unwrap();
    tx.on_ack_received(&ack_frame).unwrap();
    match tx.state() {
        EsbTxState::Acked {
            ack_payload,
            ack_len,
            ..
        } => assert_eq!(&ack_payload[..*ack_len as usize], b"PONG"),
        other => panic!("unexpected state: {other:?}"),
    }

    // ANT+ profile encoders & modulate_ota roundtrip.
    let key = AntNetworkKey::new([1, 2, 3, 4, 5, 6, 7, 8]);
    let ant_cfg = AntChannelConfig::ant_plus(42, device_type::HEART_RATE, PERIOD_HR_TICKS);
    let ant_gfsk = GfskConfig::ant_1m(8_000_000, true).unwrap();
    let hr_bytes = encode_hr_data(&HeartRateData {
        page: 0,
        page_change_toggle: false,
        beat_time_1024: 2048,
        beat_count: 5,
        computed_bpm: 138,
        manufacturer_id: None,
        serial_upper: None,
        hw_version: None,
        sw_version: None,
        model_number: None,
        prev_beat_time_1024: None,
        manufacturer_specific: None,
    })
    .unwrap();
    let mut ant_iq = vec![IqSample::default(); 2048];
    let na = modulate_ota(
        ANT_OTA_SYNC,
        AntFrameKind::Broadcast,
        0,
        false,
        &ant_cfg,
        &key,
        &hr_bytes,
        &ant_gfsk,
        &tok,
        &mut ant_iq,
    )
    .unwrap();
    let mut ant_rx = AntRx::new(PERIOD_HR_TICKS);
    ant_rx.set_network_key(0, key).unwrap();
    let (rx_ant, _) = ant_rx.decode_ota_iq(&ant_iq[..na], &ant_gfsk).unwrap();
    assert_eq!(HeartRateData::decode(&rx_ant.payload).unwrap().computed_bpm, 138);

    // Check remaining tx-lab encoders compile and roundtrip cleanly.
    let bp_raw = encode_bike_power_page10(&BikePowerPage10 {
        event_count: 1,
        pedal_power_raw: 0xFF,
        instantaneous_cadence_rpm: Some(92),
        accumulated_power_w: 300,
        instantaneous_power_w: 300,
    });
    assert_eq!(BikePowerPage10::decode(&bp_raw).unwrap().instantaneous_power_w, 300);
    let sc_raw = encode_speed_cadence(&SpeedCadenceData {
        cadence_event_time_1024: 10,
        crank_rev_count: 20,
        speed_event_time_1024: 30,
        wheel_rev_count: 40,
    });
    assert_eq!(SpeedCadenceData::decode(&sc_raw).wheel_rev_count, 40);

    let mut data = [0u8; MAX_SERIAL_DATA_LEN];
    data[..2].copy_from_slice(&[0x00, 0x39]);
    let smsg = AntSerialMsg {
        msg_id: openmac_ism24::ant::msg_id::CHANNEL_RF_FREQ,
        data,
        len: 2,
    };
    let mut sbuf = [0u8; 16];
    let sn = encode_serial_msg(&smsg, &mut sbuf).unwrap();
    let (sp, _) = parse_serial_msg(&sbuf[..sn]).unwrap();
    assert_eq!(sp.data(), &[0x00, 0x39]);

    // Regression: encode_serial_msg rejects len > MAX_SERIAL_DATA_LEN without panicking.
    let bad_smsg = AntSerialMsg {
        msg_id: openmac_ism24::ant::msg_id::CHANNEL_RF_FREQ,
        data,
        len: (MAX_SERIAL_DATA_LEN as u8) + 1,
    };
    assert!(encode_serial_msg(&bad_smsg, &mut sbuf).is_err());

    // Regression: 0-byte ACK payload succeeds under PayloadMode::Fixed(8).
    let fixed_cfg = EsbConfig {
        payload_mode: PayloadMode::Fixed(8),
        ..cfg
    };
    let mut fixed_tx = EsbTx::new(
        fixed_cfg,
        EsbTxConfig {
            max_retries: 1,
            retry_delay_us: 250,
            pid_start: 2,
        },
    )
    .unwrap();
    let mut ack_bits = [0u8; openmac_ism24::esb::MAX_FRAME_BITS];
    assert!(fixed_tx.build_ack_bits(2, &[], &tok, &mut ack_bits).is_ok());

    // Regression: begin_tx does not mutate next_pid on invalid payload length or WaitAck error.
    assert_eq!(
        fixed_tx.begin_tx(b"BAD", false, &tok),
        Err(EsbError::InvalidPayloadLen)
    );
    let f_ok = fixed_tx.begin_tx(b"12345678", false, &tok).unwrap();
    assert_eq!(f_ok.pcf.pid, 2, "PID must remain 2 after failed begin_tx");
    assert_eq!(
        fixed_tx.begin_tx(b"12345678", false, &tok),
        Err(EsbError::InvalidTxState)
    );
    let (_, ack_f) = fixed_tx.build_ack_bits(f_ok.pcf.pid, &[], &tok, &mut ack_bits).unwrap();
    fixed_tx.on_ack_received(&ack_f).unwrap();
    let f_next = fixed_tx.begin_tx(b"12345678", false, &tok).unwrap();
    assert_eq!(f_next.pcf.pid, 3, "PID must advance only once after successful begin_tx");

    // Regression: GfskConfig rejects zero rate and modulate_bits_scaled rejects amplitude <= 0.
    assert!(GfskConfig::esb_1m(0, 160_000, false).is_err());
    let mut small = [IqSample::default(); 32];
    assert_eq!(
        openmac_ism24::gfsk::modulate_bits_scaled(&gfsk, &[0, 1], 0, &tok, &mut small),
        Err(openmac_ism24::gfsk::GfskError::InvalidAmplitude)
    );
}
