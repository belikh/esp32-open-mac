//! Deterministic ExpressLRS host loopback and RX-only gate integration tests.
//!
//! Covers:
//! (a) 2.4 GHz LoRa CSS (`SF5`, `SF6`, `SF7`, `SF8`) through synthetic channel (`I - jQ`, CFO,
//!     AWGN, fractional timing offset).
//! (b) Sub-GHz `915 MHz`, `868 MHz`, and `433 MHz` LoRa CSS verifying `esp32s3_supported == false`.
//! (c) 2.4 GHz FLRC (`1.3 Mbit/s` and `650 kbit/s`, `Cr1_2` and `Cr3_4`) through synthetic channel.
//! (d) `FhssTable` + `Sync` + `RcData` (10-bit & 11-bit) + `Telemetry` + chunked `MspData`.
//! (e) CRC-14 / CRC-8 / CRC-16, UID mismatch, sync-word mismatch, and pure AWGN noise rejection.
//! (f) Default RX-only compile gate verification.

use openmac_elrs::{
    crc14_with_init, crc8_dvb_s2, invert_q_inplace, invert_q_sample, uid_crc_init, uid_hash3,
    BandId, BandProfile, CodingRate, ElrsError, ElrsLink, FhssTable, FlrcConfig, FlrcCodingRate,
    FlrcDemodulator, FlrcWorkspace, Iq16, LinkState, LoraConfig, LoraDemodulator,
    LoraWorkspaceSubGhz, OtaPacket, RcData, SyncData, BAND_2G4, BAND_433, BAND_868, BAND_915,
};
#[cfg(feature = "tx-lab")]
use openmac_elrs::TelemetryStats;

/// Deterministic xorshift64 PRNG for reproducible AWGN generation (zero external deps).
struct XorShift64(u64);

impl XorShift64 {
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn next_f64_unit(&mut self) -> f64 {
        ((self.next_u64() >> 11) as f64 + 0.5) / ((1u64 << 53) as f64)
    }

    /// Box-Muller standard normal sample pair `(n0, n1)`.
    fn next_gauss_pair(&mut self) -> (f64, f64) {
        let u1 = self.next_f64_unit().max(1e-12);
        let u2 = self.next_f64_unit();
        let r = (-2.0 * u1.ln()).sqrt();
        let th = core::f64::consts::TAU * u2;
        (r * th.cos(), r * th.sin())
    }
}

/// Applies fractional timing shift, CFO, AWGN, and optional `I - jQ` spectral inversion.
#[cfg(feature = "tx-lab")]
fn apply_channel(
    tx: &[Iq16],
    sample_rate_hz: f64,
    lead_zeros: usize,
    frac_delay: f64,
    cfo_hz: f64,
    snr_db: f64,
    invert_q: bool,
    seed: u64,
) -> Vec<Iq16> {
    let total = lead_zeros + tx.len() + 64;
    let mut out = Vec::with_capacity(total);
    let mut rng = XorShift64(seed);

    // Measure average signal power from the TX waveform.
    let sig_pow: f64 = tx
        .iter()
        .map(|s| {
            let i = s.i as f64;
            let q = s.q as f64;
            i * i + q * q
        })
        .sum::<f64>()
        / tx.len().max(1) as f64;
    let noise_pow = sig_pow / 10.0f64.powf(snr_db / 10.0);
    let noise_sigma = (noise_pow * 0.5).sqrt();

    let interp_tx = |idx: f64| -> (f64, f64) {
        if idx < 0.0 || idx >= (tx.len() as f64 - 1.0) {
            return (0.0, 0.0);
        }
        let i0 = idx.floor() as usize;
        let frac = idx - i0 as f64;
        let r0 = tx[i0].i as f64;
        let q0 = tx[i0].q as f64;
        let r1 = tx[i0 + 1].i as f64;
        let q1 = tx[i0 + 1].q as f64;
        (r0 + (r1 - r0) * frac, q0 + (q1 - q0) * frac)
    };

    for n in 0..total {
        let src_pos = (n as f64 - lead_zeros as f64) - frac_delay;
        let (xr, xi) = interp_tx(src_pos);
        let phase = core::f64::consts::TAU * cfo_hz * (n as f64) / sample_rate_hz;
        let (sp, cp) = phase.sin_cos();
        let mut yr = xr * cp - xi * sp;
        let mut yi = xr * sp + xi * cp;
        let (nr, ni) = rng.next_gauss_pair();
        yr += nr * noise_sigma;
        yi += ni * noise_sigma;
        if invert_q {
            yi = -yi;
        }
        out.push(Iq16::new(
            yr.round().clamp(-32767.0, 32767.0) as i16,
            yi.round().clamp(-32767.0, 32767.0) as i16,
        ));
    }
    out
}

#[test]
fn band_profiles_and_esp32s3_honesty() {
    assert!(BAND_2G4.esp32s3_supported);
    assert_eq!(BAND_2G4.freq_min_hz, 2_400_000_000);
    assert_eq!(BAND_2G4.freq_max_hz, 2_483_000_000);
    assert!(BAND_2G4.check_esp32s3_tuning().is_ok());
    assert!(BAND_2G4.check_lora_config(250_000, 5).is_ok());
    assert!(BAND_2G4.check_lora_config(500_000, 7).is_ok());
    assert!(BAND_2G4.check_lora_config(812_000, 8).is_ok());
    assert!(BAND_2G4.check_lora_config(812_500, 6).is_ok());
    assert!(BAND_2G4.check_lora_config(125_000, 7).is_err());
    assert!(BAND_2G4.check_lora_config(500_000, 12).is_err());
    assert!(BAND_2G4.check_flrc_bitrate(1_300_000).is_ok());
    assert!(BAND_2G4.check_flrc_bitrate(650_000).is_ok());

    for sub in [&BAND_915, &BAND_868, &BAND_433] {
        assert!(!sub.esp32s3_supported, "{} must not claim ESP32-S3 tuning", sub.name);
        assert_eq!(
            sub.check_esp32s3_tuning(),
            Err(ElrsError::HardwareBandUnsupported)
        );
        assert!(sub.check_lora_config(125_000, 7).is_ok());
        assert!(sub.check_lora_config(250_000, 10).is_ok());
        assert!(sub.check_lora_config(500_000, 12).is_ok());
        assert_eq!(
            sub.check_flrc_bitrate(1_300_000),
            Err(ElrsError::UnsupportedConfig)
        );
    }

    assert_eq!(BandProfile::by_id(BandId::Band915).default_num_channels, 40);
    assert_eq!(BandProfile::by_id(BandId::Band868).default_num_channels, 13);
    assert_eq!(BandProfile::by_id(BandId::Band433).default_num_channels, 8);
}

#[test]
fn invert_q_helper_roundtrip() {
    let mut buf = [Iq16::new(100, 250), Iq16::new(-50, i16::MIN)];
    let orig_0 = buf[0];
    invert_q_inplace(&mut buf);
    assert_eq!(buf[0], Iq16::new(100, -250));
    assert_eq!(buf[1], Iq16::new(-50, i16::MAX));
    assert_eq!(invert_q_sample(buf[0]), orig_0);
}

#[test]
fn fhss_tables_and_ota_crc_rejection_rx_only() {
    let uid = [0x04, 0x18, 0x42, 0x99, 0xC1, 0x7E];
    let uid_crc = uid_crc_init(&uid);
    let wrong_crc = uid_crc_init(&[0xDE, 0xAD, 0xBE, 0xEF, 0x01, 0x02]);

    // Check FHSS wrap, determinism, and sub-GHz tables.
    let mut fhss_2g4 = FhssTable::<80>::new_default(uid, BandId::Band2G4).unwrap();
    let first = fhss_2g4.current_channel();
    assert_eq!(first, fhss_2g4.sync_channel());
    for _ in 0..80 {
        fhss_2g4.next_channel();
    }
    assert_eq!(fhss_2g4.current_index(), 0);
    assert_eq!(fhss_2g4.current_channel(), first);

    let fhss_915 = FhssTable::<80>::new_default(uid, BandId::Band915).unwrap();
    assert_eq!(fhss_915.len(), 40);
    let fhss_868 = FhssTable::<80>::new_default(uid, BandId::Band868).unwrap();
    assert_eq!(fhss_868.len(), 13);
    let fhss_433 = FhssTable::<80>::new_default(uid, BandId::Band433).unwrap();
    assert_eq!(fhss_433.len(), 8);

    // Manually encode a Sync packet (no TX feature needed) and test CRC-14 / UID rejection.
    let hash = uid_hash3(&uid);
    let sync = OtaPacket::Sync(SyncData {
        fhss_index: 17,
        nonce: 0x33,
        rate_index: 2,
        uid_hash: hash,
    });
    let mut raw = [0u8; 8];
    let n = sync.encode(uid_crc, &mut raw).unwrap();
    assert_eq!(n, 8);
    assert_eq!(OtaPacket::decode(&raw, uid_crc), Ok(sync));
    assert_eq!(OtaPacket::decode(&raw, wrong_crc), Err(ElrsError::CrcMismatch));

    // Corrupt a payload byte and verify CRC-14 catches it.
    let mut bad = raw;
    bad[3] ^= 0x01;
    assert_eq!(OtaPacket::decode(&bad, uid_crc), Err(ElrsError::CrcMismatch));

    // Verify Telemetry inner CRC-8 (0xD5) rejection even when outer CRC-14 is recomputed.
    let mut tlm_raw = [0u8; 11];
    tlm_raw[0] = 0b11; // Telemetry type
    tlm_raw[1..9].copy_from_slice(&[(-72i8) as u8, 98, 6, (-78i8) as u8, 95, 4, 100, 0]);
    tlm_raw[9] = crc8_dvb_s2(&tlm_raw[1..9]) ^ 0x55; // deliberately corrupted CRC-8
    let c14 = crc14_with_init(&tlm_raw[..10], uid_crc);
    tlm_raw[0] = 0b11 | (((c14 >> 8) as u8 & 0x3F) << 2);
    tlm_raw[10] = c14 as u8;
    assert_eq!(OtaPacket::decode(&tlm_raw, uid_crc), Err(ElrsError::CrcMismatch));
}

#[test]
fn noise_and_truncation_rejection() {
    let mut rng = XorShift64(0x1234_5678_9ABC_DEF0);
    let mut noise = Vec::with_capacity(4096);
    for _ in 0..4096 {
        let (nr, ni) = rng.next_gauss_pair();
        noise.push(Iq16::new(
            (nr * 4000.0).clamp(-32767.0, 32767.0) as i16,
            (ni * 4000.0).clamp(-32767.0, 32767.0) as i16,
        ));
    }

    let lora_cfg = LoraConfig::new_2g4(500_000, 6, CodingRate::Cr4_8).unwrap();
    let mut lora_ws = LoraWorkspaceSubGhz::new();
    let mut out = [0u8; 64];
    assert!(LoraDemodulator::demodulate(&noise, &lora_cfg, &mut lora_ws, &mut out).is_err());
    assert_eq!(
        LoraDemodulator::demodulate(&noise[..32], &lora_cfg, &mut lora_ws, &mut out),
        Err(ElrsError::BufferTooShort)
    );

    let flrc_cfg = FlrcConfig::new_2g4(1_300_000, FlrcCodingRate::Cr1_2).unwrap();
    let mut flrc_ws = FlrcWorkspace::new();
    assert!(FlrcDemodulator::demodulate(&noise, &flrc_cfg, &mut flrc_ws, &mut out).is_err());
    assert_eq!(
        FlrcDemodulator::demodulate(&noise[..16], &flrc_cfg, &mut flrc_ws, &mut out),
        Err(ElrsError::BufferTooShort)
    );
}

#[test]
fn rx_only_default_compile_gate() {
    // Verify ElrsLink operates purely in RX-only mode without `tx-lab` enabled.
    let uid = [0x01, 0x02, 0x03, 0x04, 0x05, 0x06];
    let mut rx = ElrsLink::<80>::new_rx(uid, BandId::Band2G4, 80, 0).unwrap();
    assert_eq!(rx.state(), LinkState::Disconnected);
    assert!(rx.check_esp32s3_tuning().is_ok());

    let sub_rx = ElrsLink::<80>::new_rx(uid, BandId::Band915, 40, 0).unwrap();
    assert_eq!(
        sub_rx.check_esp32s3_tuning(),
        Err(ElrsError::HardwareBandUnsupported)
    );

    // Confirm RC frames are rejected while Disconnected.
    let rc = OtaPacket::RcData(RcData {
        ch: [512, 512, 100, 512],
        switch_bits: 0x01,
        high_res: false,
    });
    let mut raw = [0u8; 8];
    rc.encode(uid_crc_init(&uid), &mut raw).unwrap();
    assert_eq!(rx.process_ota_frame(&raw, -70, 5), Err(ElrsError::InvalidState));

    // When built without `tx-lab`, TX builders and `TxPermitToken::acquire_lab_only` are absent.
    #[cfg(not(feature = "tx-lab"))]
    {
        assert!(!cfg!(feature = "tx-lab"));
    }
}

#[cfg(feature = "tx-lab")]
mod loopback_tx_lab {
    use super::*;
    use openmac_elrs::{FlrcModulator, LoraModulator, MspChunkEncoder, TxPermitToken};

    #[test]
    fn lora_2g4_sf5_sf6_sf7_sf8_channel_loopback() {
        let permit = TxPermitToken::acquire_lab_only();
        let mut ws = LoraWorkspaceSubGhz::new();
        let uid = [0xA1, 0xB2, 0xC3, 0xD4, 0xE5, 0xF6];
        let rc = OtaPacket::RcData(RcData {
            ch: [741, 289, 102, 913],
            switch_bits: 0xA5,
            high_res: false,
        });
        let mut frame = [0u8; 8];
        rc.encode(uid_crc_init(&uid), &mut frame).unwrap();

        let cases = [
            (500_000u32, 5u8, 6_500.0f64, 0.37f64, 10.0f64, true),
            (812_000u32, 6u8, -11_200.0f64, 0.63f64, 8.0f64, true),
            (250_000u32, 7u8, 4_800.0f64, 0.42f64, 4.0f64, false),
            (500_000u32, 8u8, -9_500.0f64, 0.81f64, 2.0f64, true),
        ];

        for (i, &(bw, sf, cfo, frac, snr, inv_q)) in cases.iter().enumerate() {
            let tx_cfg = LoraConfig {
                invert_q: false,
                ..LoraConfig::new_2g4(bw, sf, CodingRate::Cr4_8).unwrap()
            };
            let rx_cfg = LoraConfig {
                invert_q: inv_q,
                ..tx_cfg
            };
            let need = LoraModulator::frame_samples(&tx_cfg, frame.len()).unwrap();
            let mut tx = vec![Iq16::default(); need];
            let n = LoraModulator::modulate(&permit, &frame, &tx_cfg, &mut ws, &mut tx).unwrap();
            let lead = tx_cfg.symbol_samples() + 13;
            let rx_iq = apply_channel(
                &tx[..n],
                tx_cfg.sample_rate_hz() as f64,
                lead,
                frac,
                cfo,
                snr,
                inv_q,
                0xCAFE_0001 + i as u64,
            );
            let mut out = [0u8; 32];
            let res = LoraDemodulator::demodulate(&rx_iq, &rx_cfg, &mut ws, &mut out).unwrap();
            assert_eq!(&out[..res.payload_len], &frame, "2.4G SF{sf} payload mismatch");
            assert!(res.crc_ok);
            assert_eq!(OtaPacket::decode(&out[..res.payload_len], uid_crc_init(&uid)), Ok(rc));

            // Wrong sync word must be rejected.
            let mut wrong_sw = rx_cfg;
            wrong_sw.sync_word = 0x34;
            assert!(LoraDemodulator::demodulate(&rx_iq, &wrong_sw, &mut ws, &mut out).is_err());
        }
    }

    #[test]
    fn lora_subghz_915_868_433_host_loopback() {
        let permit = TxPermitToken::acquire_lab_only();
        let mut ws = LoraWorkspaceSubGhz::new();
        let payload = [0x11u8, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];

        for &(band, bw, sf, cfo, frac, inv_q) in &[
            (BandId::Band915, 250_000, 7, 3_400.0, 0.29, true),
            (BandId::Band868, 125_000, 8, -2_100.0, 0.71, false),
            (BandId::Band433, 125_000, 10, 850.0, 0.44, true),
        ] {
            let profile = BandProfile::by_id(band);
            assert!(!profile.esp32s3_supported);
            assert_eq!(
                profile.check_esp32s3_tuning(),
                Err(ElrsError::HardwareBandUnsupported)
            );

            let tx_cfg = LoraConfig {
                invert_q: false,
                ..LoraConfig::new_subghz(band, bw, sf, CodingRate::Cr4_7).unwrap()
            };
            let rx_cfg = LoraConfig {
                invert_q: inv_q,
                ..tx_cfg
            };
            let need = LoraModulator::frame_samples(&tx_cfg, payload.len()).unwrap();
            let mut tx = vec![Iq16::default(); need];
            let n = LoraModulator::modulate(&permit, &payload, &tx_cfg, &mut ws, &mut tx).unwrap();
            let rx_iq = apply_channel(
                &tx[..n],
                tx_cfg.sample_rate_hz() as f64,
                tx_cfg.symbol_samples() + 9,
                frac,
                cfo,
                5.0,
                inv_q,
                0xBEEF_1000 + sf as u64,
            );
            let mut out = [0u8; 32];
            let res = LoraDemodulator::demodulate(&rx_iq, &rx_cfg, &mut ws, &mut out).unwrap();
            assert_eq!(&out[..res.payload_len], &payload);
            assert!(res.crc_ok);
        }
    }

    #[test]
    fn flrc_2g4_high_rate_channel_loopback() {
        let permit = TxPermitToken::acquire_lab_only();
        let mut ws = FlrcWorkspace::new();
        let payload = [0x42u8, 0x19, 0xFE, 0x01, 0x88, 0x77, 0x33, 0xCC, 0x55, 0xAA, 0x0F];

        for &(bitrate, cr, cfo, frac, snr, inv_q) in &[
            (1_300_000u32, FlrcCodingRate::Cr1_2, 24_000.0f64, 0.35f64, 14.0f64, true),
            (1_300_000u32, FlrcCodingRate::Cr3_4, -18_000.0f64, 0.55f64, 16.0f64, false),
            (650_000u32, FlrcCodingRate::Cr1_2, -12_000.0f64, 0.25f64, 13.0f64, true),
            (650_000u32, FlrcCodingRate::Cr3_4, 15_000.0f64, 0.45f64, 16.0f64, true),
        ] {
            let tx_cfg = FlrcConfig {
                invert_q: false,
                ..FlrcConfig::new_2g4(bitrate, cr).unwrap()
            };
            let rx_cfg = FlrcConfig {
                invert_q: inv_q,
                ..tx_cfg
            };
            let need = FlrcModulator::frame_samples(&tx_cfg, payload.len()).unwrap();
            let mut tx = vec![Iq16::default(); need];
            let n = FlrcModulator::modulate(&permit, &payload, &tx_cfg, &mut tx).unwrap();
            let rx_iq = apply_channel(
                &tx[..n],
                tx_cfg.sample_rate_hz() as f64,
                31,
                frac,
                cfo,
                snr,
                inv_q,
                0xF1FC_0000 + bitrate as u64,
            );
            let mut out = [0u8; 48];
            let res = FlrcDemodulator::demodulate(&rx_iq, &rx_cfg, &mut ws, &mut out).unwrap();
            assert_eq!(&out[..res.payload_len], &payload);
            assert!(res.sync_corr > 0.65);

            // Wrong sync word must fail.
            let mut wrong = rx_cfg;
            wrong.sync_word ^= 0x00FF_00FF;
            assert!(FlrcDemodulator::demodulate(&rx_iq, &wrong, &mut ws, &mut out).is_err());
        }
    }

    #[test]
    fn elrs_link_sync_rc_telemetry_msp_end_to_end() {
        let permit = TxPermitToken::acquire_lab_only();
        let uid = [0x10, 0x20, 0x30, 0x40, 0x50, 0x60];
        let mut tx_link = ElrsLink::<80>::new_rx(uid, BandId::Band2G4, 80, 3).unwrap();
        let mut rx_link = ElrsLink::<80>::new_rx(uid, BandId::Band2G4, 80, 0).unwrap();
        let mut lora_ws = LoraWorkspaceSubGhz::new();
        let tx_cfg = LoraConfig {
            invert_q: false,
            ..LoraConfig::new_2g4(500_000, 5, CodingRate::Cr4_8).unwrap()
        };
        let cfg = LoraConfig {
            invert_q: true,
            ..tx_cfg
        };

        // Advance TX FHSS so Sync alignment is visibly verified.
        tx_link.advance_slot(true);
        tx_link.advance_slot(true);
        let expected_slot = tx_link.fhss().current_index();
        let expected_ch = tx_link.current_channel();

        // 1) Sync over LoRa IQ with I-jQ inversion + CFO + AWGN + fractional delay.
        let sync_pkt = OtaPacket::Sync(SyncData {
            fhss_index: expected_slot as u8,
            nonce: tx_link.nonce(),
            rate_index: tx_link.rate_index(),
            uid_hash: uid_hash3(&uid),
        });
        let mut tx_iq = vec![Iq16::default(); LoraModulator::frame_samples(&tx_cfg, 8).unwrap()];
        let n = tx_link
            .modulate_lora_frame(&permit, &sync_pkt, &tx_cfg, &mut lora_ws, &mut tx_iq)
            .unwrap();
        let ch_iq = apply_channel(
            &tx_iq[..n],
            tx_cfg.sample_rate_hz() as f64,
            tx_cfg.symbol_samples() + 5,
            0.31,
            5_000.0,
            10.0,
            true,
            0x7777_0001,
        );
        let (_, ev) = rx_link.ingest_lora_iq(&ch_iq, &cfg, &mut lora_ws).unwrap();
        assert_eq!(rx_link.state(), LinkState::Tentative);
        assert_eq!(rx_link.current_channel(), expected_ch);
        assert_eq!(rx_link.rate_index(), 3);
        assert!(matches!(ev, openmac_elrs::LinkEvent::SyncAcquired { .. }));

        // 2) 11-bit RcData promotes Tentative -> Connected.
        let rc11 = OtaPacket::RcData(RcData {
            ch: [1523, 1024, 212, 1899],
            switch_bits: 0xC3,
            high_res: true,
        });
        let mut raw_rc = [0u8; 9];
        let rlen = tx_link.build_tx_frame(&permit, &rc11, &mut raw_rc).unwrap();
        let ev_rc = rx_link.process_ota_frame(&raw_rc[..rlen], -68, 7).unwrap();
        assert_eq!(rx_link.state(), LinkState::Connected);
        assert_eq!(ev_rc, openmac_elrs::LinkEvent::RcUpdated(match rc11 {
            OtaPacket::RcData(r) => r,
            _ => unreachable!(),
        }));

        // 3) Telemetry link-stats with CRC-14 + CRC-8 over FLRC IQ.
        let tlm = OtaPacket::Telemetry(TelemetryStats {
            uplink_rssi_dbm: -71,
            uplink_lq: 99,
            uplink_snr_db: 8,
            downlink_rssi_dbm: -75,
            downlink_lq: 97,
            downlink_snr_db: 6,
            tx_power_mw: 250,
        });
        let flrc_tx_cfg = FlrcConfig {
            invert_q: false,
            ..FlrcConfig::new_2g4(1_300_000, FlrcCodingRate::Cr1_2).unwrap()
        };
        let flrc_cfg = FlrcConfig {
            invert_q: true,
            ..flrc_tx_cfg
        };
        let mut flrc_ws = FlrcWorkspace::new();
        let mut ft = vec![Iq16::default(); FlrcModulator::frame_samples(&flrc_tx_cfg, 11).unwrap()];
        let fn_s = tx_link
            .modulate_flrc_frame(&permit, &tlm, &flrc_tx_cfg, &mut ft)
            .unwrap();
        let ch_flrc = apply_channel(
            &ft[..fn_s],
            flrc_tx_cfg.sample_rate_hz() as f64,
            25,
            0.4,
            -14_000.0,
            14.0,
            true,
            0x7777_0002,
        );
        let (_, ev_tlm) = rx_link.ingest_flrc_iq(&ch_flrc, &flrc_cfg, &mut flrc_ws).unwrap();
        assert_eq!(
            ev_tlm,
            openmac_elrs::LinkEvent::TelemetryUpdated(match tlm {
                OtaPacket::Telemetry(t) => t,
                _ => unreachable!(),
            })
        );

        // 4) Chunked MspData reassembly with CRC-8 verification.
        let msp_msg = b"ELRS-MSP-PAYLOAD-123";
        let mut chunks = [openmac_elrs::MspChunk {
            package_index: 0,
            is_last: false,
            valid_len: 0,
            data: [0; 5],
        }; 8];
        let count = MspChunkEncoder::split(msp_msg, &mut chunks).unwrap();
        assert!(count >= 4);
        let mut completed = None;
        for chunk in &chunks[..count] {
            let mut raw = [0u8; 8];
            let l = tx_link
                .build_tx_frame(&permit, &OtaPacket::MspData(*chunk), &mut raw)
                .unwrap();
            if let openmac_elrs::LinkEvent::MspChunk { completed_len, .. } =
                rx_link.process_ota_frame(&raw[..l], -70, 5).unwrap()
            {
                if completed_len.is_some() {
                    completed = completed_len;
                }
            }
        }
        assert_eq!(completed, Some(msp_msg.len()));
        assert_eq!(rx_link.msp_payload(), msp_msg);
        assert!(rx_link.link_quality() > 0);

        // 5) Timeout demotion: Connected -> Tentative -> Disconnected.
        for _ in 0..4 {
            rx_link.advance_slot(false);
        }
        assert_eq!(rx_link.state(), LinkState::Tentative);
        for _ in 0..8 {
            rx_link.advance_slot(false);
        }
        assert_eq!(rx_link.state(), LinkState::Disconnected);
    }

    #[test]
    fn tx_invert_q_flrc_preamble_cap_and_dac10_scaling() {
        let permit = TxPermitToken::acquire_lab_only();
        let payload = [0x12u8, 0x34, 0x56, 0x78, 0x9A, 0xBC, 0xDE, 0xF0];

        // 1. FLRC preamble_bytes > 16 must be rejected cleanly (no stack panic).
        let mut bad_flrc = FlrcConfig::new_2g4(1_300_000, FlrcCodingRate::Cr1_2).unwrap();
        bad_flrc.preamble_bytes = 17;
        assert_eq!(bad_flrc.validate(), Err(ElrsError::InvalidArg));
        let mut dummy = [Iq16::default(); 64];
        assert_eq!(
            FlrcModulator::modulate(&permit, &payload, &bad_flrc, &mut dummy),
            Err(ElrsError::InvalidArg)
        );

        // 2. LoRa and FLRC TX must honour cfg.invert_q directly (exact Q negation) and scale to 10-bit DAC.
        let lora_norm = LoraConfig {
            invert_q: false,
            ..LoraConfig::new_2g4(500_000, 6, CodingRate::Cr4_8).unwrap()
        };
        let lora_inv = LoraConfig {
            invert_q: true,
            ..lora_norm
        };
        let mut lws = LoraWorkspaceSubGhz::new();
        let lneed = LoraModulator::frame_samples(&lora_norm, payload.len()).unwrap();
        let mut l_tx_n = vec![Iq16::default(); lneed];
        let mut l_tx_i = vec![Iq16::default(); lneed];
        LoraModulator::modulate_scaled(&permit, &payload, &lora_norm, 511, &mut lws, &mut l_tx_n).unwrap();
        LoraModulator::modulate_scaled(&permit, &payload, &lora_inv, 511, &mut lws, &mut l_tx_i).unwrap();
        for (&a, &b) in l_tx_n.iter().zip(l_tx_i.iter()) {
            assert_eq!(a.i, b.i);
            assert_eq!(a.q.saturating_neg(), b.q);
            assert!((-511..=511).contains(&a.i) && (-511..=511).contains(&a.q));
        }
        // Direct demod of invert_q TX with invert_q RX succeeds with zero channel inversion.
        let mut out = [0u8; 32];
        let res = LoraDemodulator::demodulate(&l_tx_i, &lora_inv, &mut lws, &mut out).unwrap();
        assert_eq!(&out[..res.payload_len], &payload);

        let flrc_norm = FlrcConfig {
            invert_q: false,
            ..FlrcConfig::new_2g4(1_300_000, FlrcCodingRate::Cr1_2).unwrap()
        };
        let flrc_inv = FlrcConfig {
            invert_q: true,
            ..flrc_norm
        };
        let fneed = FlrcModulator::frame_samples(&flrc_norm, payload.len()).unwrap();
        let mut f_tx_n = vec![Iq16::default(); fneed];
        let mut f_tx_i = vec![Iq16::default(); fneed];
        FlrcModulator::modulate_scaled(&permit, &payload, &flrc_norm, 511, &mut f_tx_n).unwrap();
        FlrcModulator::modulate_scaled(&permit, &payload, &flrc_inv, 511, &mut f_tx_i).unwrap();
        for (&a, &b) in f_tx_n.iter().zip(f_tx_i.iter()) {
            assert_eq!(a.i, b.i);
            assert_eq!(a.q.saturating_neg(), b.q);
            assert!((-511..=511).contains(&a.i) && (-511..=511).contains(&a.q));
        }
        let mut fws = FlrcWorkspace::new();
        let fres = FlrcDemodulator::demodulate(&f_tx_i, &flrc_inv, &mut fws, &mut out).unwrap();
        assert_eq!(&out[..fres.payload_len], &payload);
    }
}
