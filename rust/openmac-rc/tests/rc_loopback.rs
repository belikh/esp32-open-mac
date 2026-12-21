//! Host integration tests for `openmac-rc`.
//!
//! Default RX-only builds (`cargo test -p openmac-rc`) verify the band descriptor, hopping
//! sequences, compile-time RX-only gating, raw-frame CRC/failsafe checks, and scanner rejection
//! of silence/noise. Enabling `--features tx-lab` adds full deterministic end-to-end loopback
//! tests (TX -> spectral inversion `I - jQ` + CFO + AWGN + timing offset -> RX) for all four
//! protocols and `RcAutoScanner` at both `4 MS/s` and `16 MS/s`.

use openmac_rc::{
    afhds2a, dsmx,
    dsp::{crc16_ccitt, crc16_ccitt_seeded, invert_q_in_place, invert_q_sample},
    fasst, frsky, IqSample, RcAutoScanner, RcError, ISM_24_BAND,
};

#[test]
fn band_info_declares_esp32s3_2g4_support() {
    assert_eq!(ISM_24_BAND.min_freq_mhz, 2400);
    assert_eq!(ISM_24_BAND.max_freq_mhz, 2483);
    assert_eq!(ISM_24_BAND.max_iq_rate_hz, 16_000_000);
    assert!(ISM_24_BAND.esp32s3_supported);
    assert!(ISM_24_BAND.contains_mhz(2400));
    assert!(ISM_24_BAND.contains_mhz(2440));
    assert!(ISM_24_BAND.contains_mhz(2483));
    assert!(!ISM_24_BAND.contains_mhz(2399));
    assert!(!ISM_24_BAND.contains_mhz(2484));
    assert!(ISM_24_BAND.supports_rate_hz(16_000_000));
    assert!(!ISM_24_BAND.supports_rate_hz(0));
    assert!(!ISM_24_BAND.supports_rate_hz(20_000_000));

    let s = IqSample::new(1234, -5678);
    assert_eq!(invert_q_sample(s), IqSample::new(1234, 5678));
    let mut buf = [s, IqSample::new(-10, i16::MIN)];
    invert_q_in_place(&mut buf);
    assert_eq!(buf[0], IqSample::new(1234, 5678));
    assert_eq!(buf[1], IqSample::new(-10, i16::MAX));
}

#[test]
fn hopping_sequences_unique_deterministic_and_in_band() {
    let d1 = dsmx::generate_hop_table([0x01, 0x23, 0x45, 0x67]);
    let d2 = dsmx::generate_hop_table([0x01, 0x23, 0x45, 0x67]);
    let d3 = dsmx::generate_hop_table([0xFE, 0xDC, 0xBA, 0x98]);
    assert_eq!(d1.len(), 23);
    assert_eq!(d1, d2);
    assert_ne!(d1, d3);
    for (i, &ch) in d1.iter().enumerate() {
        assert!(ISM_24_BAND.contains_mhz(2400 + ch as u16));
        assert!(!d1[i + 1..].contains(&ch));
    }

    let f7 = fasst::generate_hop_table_7ch(0x1234_5678);
    let fm = fasst::generate_hop_table_multi(0x1234_5678);
    assert_eq!(f7.len(), 28);
    assert_eq!(fm.len(), 36);
    for (i, &ch) in f7.iter().enumerate() {
        assert!(ISM_24_BAND.contains_mhz(2400 + ch as u16));
        assert!(!f7[i + 1..].contains(&ch));
    }
    for (i, &ch) in fm.iter().enumerate() {
        assert!(ISM_24_BAND.contains_mhz(2400 + ch as u16));
        assert!(!fm[i + 1..].contains(&ch));
    }

    let a1 = afhds2a::generate_hop_table(0xAABB_CCDD);
    let a2 = afhds2a::generate_hop_table(0xAABB_CCDE);
    assert_eq!(a1.len(), 16);
    assert_ne!(a1, a2);
    for (i, &ch) in a1.iter().enumerate() {
        assert!(ISM_24_BAND.contains_mhz(2400 + ch as u16));
        assert!(!a1[i + 1..].contains(&ch));
    }

    let r1 = frsky::generate_hop_table(0x1973, 12);
    let r2 = frsky::generate_hop_table(0x1973, 13);
    assert_eq!(r1.len(), 47);
    assert_ne!(r1, r2);
    for (i, &ch) in r1.iter().enumerate() {
        assert!(ISM_24_BAND.contains_mhz(2400 + ch as u16));
        assert!(!r1[i + 1..].contains(&ch));
    }
}

#[test]
fn rx_only_scanner_rejects_noise_and_bad_params() {
    let scanner = RcAutoScanner::new(true);
    assert_eq!(
        scanner.scan(&[IqSample::zero(); 64], 4_000_000, 2399),
        Err(RcError::InvalidFrequency)
    );
    assert_eq!(
        scanner.scan(&[IqSample::zero(); 64], 20_000_000, 2440),
        Err(RcError::InvalidRate)
    );

    let silence = vec![IqSample::zero(); 12_000];
    assert_eq!(scanner.scan(&silence, 4_000_000, 2440).unwrap(), None);

    // Deterministic pseudo-noise.
    let mut rng: u64 = 0x9E37_79B9_7F4A_7C15;
    let mut noise = Vec::with_capacity(12_000);
    for _ in 0..12_000 {
        rng ^= rng << 13;
        rng ^= rng >> 7;
        rng ^= rng << 17;
        let i = (rng & 0x1FFF) as i16 - 4096;
        let q = ((rng >> 16) & 0x1FFF) as i16 - 4096;
        noise.push(IqSample::new(i, q));
    }
    assert_eq!(scanner.scan(&noise, 4_000_000, 2440).unwrap(), None);
}

#[test]
fn rx_only_raw_crc_rejection_across_all_protocols() {
    // AFHDS-2A bad CRC.
    let mut af_raw = [0u8; afhds2a::AFHDS2A_WIRE_LEN];
    af_raw[0] = afhds2a::Afhds2aPacketType::Sticks as u8;
    assert_eq!(afhds2a::decode_wire(&af_raw), Err(RcError::CrcMismatch));

    // FrSky D16 valid length + bad CRC.
    let mut fr_raw = [0u8; frsky::FRSKY_FRAME_LEN];
    fr_raw[0] = (frsky::FRSKY_FRAME_LEN - 1) as u8;
    let crc = crc16_ccitt(&fr_raw[..28]);
    fr_raw[28] = (crc >> 8) as u8;
    fr_raw[29] = crc as u8 ^ 0xFF;
    frsky::whiten_in_place(&mut fr_raw);
    assert_eq!(frsky::decode_wire(&fr_raw), Err(RcError::CrcMismatch));

    // DSMX wrong seed.
    let mut ds_raw = [0u8; dsmx::DSMX_WIRE_LEN];
    let mfg = [1, 2, 3, 4];
    let ds_crc = crc16_ccitt_seeded(&ds_raw[..16], dsmx::dsmx_crc_seed(mfg));
    ds_raw[16] = (ds_crc >> 8) as u8;
    ds_raw[17] = ds_crc as u8;
    assert!(dsmx::verify_wire_crc(&ds_raw, dsmx::dsmx_crc_seed(mfg)));
    assert!(!dsmx::verify_wire_crc(&ds_raw, dsmx::dsmx_crc_seed([1, 2, 3, 5])));

    // FASST bad CRC.
    let fa7 = [0u8; fasst::FASST_7CH_BYTES];
    assert_eq!(fasst::decode_7ch_bytes(&fa7), Err(RcError::CrcMismatch));
    let mut fam = [0u8; fasst::FASST_MULTI_BYTES];
    fam[4] = 0x80; // Multi mode bit set
    assert_eq!(fasst::decode_multi_half_bytes(&fam), Err(RcError::CrcMismatch));
}

#[cfg(feature = "tx-lab")]
mod loopback {
    use super::*;
    use openmac_rc::{
        afhds2a::{Afhds2aPacket, Afhds2aReceiver},
        dsmx::{DsmxBindPacket, DsmxPacket, DsmxReceiver, DsmxResolution, DsmxTelemetry},
        fasst::{FasstMode, FasstReceiver},
        frsky::{FrskyD16Frame, FrskyD16Receiver, FrskyRate, FrskyTelemetryDownlink},
        RcChannels, RcProtocol, TxPermitToken,
    };
    use std::f64::consts::PI;

    /// Deterministic PRNG producing approximate zero-mean unit Gaussian samples.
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
        fn next_unit(&mut self) -> f64 {
            ((self.next_u64() >> 11) as f64) / ((1u64 << 53) as f64)
        }
        fn next_gauss(&mut self) -> f64 {
            let u1 = self.next_unit().max(1e-12);
            let u2 = self.next_unit();
            (-2.0 * u1.ln()).sqrt() * (2.0 * PI * u2).cos()
        }
    }

    /// Apply realistic synthetic RF impairments independently using `f64`:
    /// - leading timing offset pad of `lead_pad` noise samples
    /// - carrier frequency offset `cfo_hz`
    /// - optional ESP32-S3 spectral inversion (`I - jQ`)
    /// - AWGN with per-component standard deviation `noise_std`
    /// - trailing pad of `tail_pad` samples
    fn apply_channel(
        clean: &[IqSample],
        sample_rate_hz: u32,
        cfo_hz: f64,
        noise_std: f64,
        lead_pad: usize,
        tail_pad: usize,
        apply_spectral_inversion: bool,
        seed: u64,
    ) -> Vec<IqSample> {
        let mut rng = Rng(seed);
        let mut out = Vec::with_capacity(lead_pad + clean.len() + tail_pad);
        let mut push_noisy = |i_f: f64, q_f: f64| {
            let ni = (i_f + rng.next_gauss() * noise_std)
                .round()
                .clamp(i16::MIN as f64, i16::MAX as f64) as i16;
            let nq = (q_f + rng.next_gauss() * noise_std)
                .round()
                .clamp(i16::MIN as f64, i16::MAX as f64) as i16;
            let s = IqSample::new(ni, nq);
            out.push(if apply_spectral_inversion {
                invert_q_sample(s)
            } else {
                s
            });
        };

        for _ in 0..lead_pad {
            push_noisy(0.0, 0.0);
        }
        let dphi = 2.0 * PI * cfo_hz / sample_rate_hz as f64;
        for (n, s) in clean.iter().enumerate() {
            let ang = dphi * n as f64 + 0.73; // arbitrary carrier phase offset
            let (sn, cs) = ang.sin_cos();
            let si = s.i as f64;
            let sq = s.q as f64;
            let ri = si * cs - sq * sn;
            let rq = si * sn + sq * cs;
            push_noisy(ri, rq);
        }
        for _ in 0..tail_pad {
            push_noisy(0.0, 0.0);
        }
        out
    }

    fn lab_permit(freq_mhz: u16) -> TxPermitToken {
        TxPermitToken::issue_lab_permit(true, true, true, freq_mhz).expect("lab permit")
    }

    #[test]
    fn dsmx_loopback_10bit_11bit_12ch_bind_telemetry_with_impairments() {
        let permit = lab_permit(2441);
        let mfg = [0x3A, 0x7C, 0x19, 0xE2];
        let vals12 = [
            0, 185, 412, 699, 1024, 1375, 1790, 2047, 512, 999, 1500, 333,
        ];
        let ch = RcChannels::from_slice(&vals12, false);
        let fs = 4_000_000u32;

        // 11-bit multi-packet (phase 0 + phase 1) over I - jQ, +35 kHz CFO, AWGN, lead pad.
        let w0 = dsmx::encode_channel_wire(mfg, DsmxResolution::Bit11, 0, false, 1, &ch, &permit)
            .unwrap();
        let w1 = dsmx::encode_channel_wire(mfg, DsmxResolution::Bit11, 1, true, 2, &ch, &permit)
            .unwrap();
        let mut iq0 = vec![IqSample::zero(); 5400];
        let n0 = dsmx::modulate_wire_iq(&w0, fs, 20_000, false, &permit, &mut iq0).unwrap();
        let rx0_iq = apply_channel(&iq0[..n0], fs, 35_000.0, 1800.0, 37, 25, true, 0xD101);

        let mut iq1 = vec![IqSample::zero(); 5400];
        let n1 = dsmx::modulate_wire_iq(&w1, fs, 20_000, false, &permit, &mut iq1).unwrap();
        let rx1_iq = apply_channel(&iq1[..n1], fs, -28_000.0, 1800.0, 53, 25, true, 0xD102);

        let mut rx = DsmxReceiver::new(mfg);
        let rep0 = rx.process_iq(&rx0_iq, fs, true).expect("DSMX phase 0");
        assert!(!rep0.channels.failsafe);
        assert!(!rx.multi_packet_complete());
        let rep1 = rx.process_iq(&rx1_iq, fs, true).expect("DSMX phase 1");
        assert!(rep1.channels.failsafe);
        assert!(rx.multi_packet_complete());
        assert_eq!(&rx.last_channels.values[..12], &vals12);
        assert!((rep0.cfo_hz - 35_000).abs() < 6_000, "cfo={}", rep0.cfo_hz);

        // Wrong mfg_id receiver must reject the frame.
        let mut wrong_rx = DsmxReceiver::new([0x3A, 0x7C, 0x19, 0xE3]);
        assert!(wrong_rx.process_iq(&rx0_iq, fs, true).is_err());

        // 10-bit loopback verifies exact 10-bit round-trip.
        let w10 = dsmx::encode_channel_wire(mfg, DsmxResolution::Bit10, 0, false, 4, &ch, &permit)
            .unwrap();
        let mut iq10 = vec![IqSample::zero(); 5400];
        let n10 = dsmx::modulate_wire_iq(&w10, fs, 20_000, false, &permit, &mut iq10).unwrap();
        let rx10_iq = apply_channel(&iq10[..n10], fs, -15_000.0, 1200.0, 19, 15, true, 0xD103);
        let mut rx10 = DsmxReceiver::new(mfg);
        let rep10 = rx10.process_iq(&rx10_iq, fs, true).expect("DSMX 10-bit");
        for i in 0..7 {
            assert_eq!(
                RcChannels::to_10bit(rep10.channels.values[i]),
                RcChannels::to_10bit(vals12[i])
            );
        }

        // Bind packet decoded by unbound receiver.
        let bind = DsmxBindPacket {
            mfg_id: mfg,
            num_channels: 12,
            resolution: DsmxResolution::Bit11,
            flags: 0x05,
        };
        let wb = dsmx::encode_bind_wire(&bind, &permit).unwrap();
        let mut iqb = vec![IqSample::zero(); 5400];
        let nb = dsmx::modulate_wire_iq(&wb, fs, 20_000, false, &permit, &mut iqb).unwrap();
        let rxb_iq = apply_channel(&iqb[..nb], fs, 20_000.0, 1200.0, 11, 15, true, 0xD104);
        let mut unbound = DsmxReceiver::unbound();
        let repb = unbound.process_iq(&rxb_iq, fs, true).expect("DSMX bind");
        assert_eq!(repb.packet, DsmxPacket::Bind(bind));
        assert_eq!(unbound.mfg_id(), Some(mfg));

        // Telemetry reply round-trip.
        let tlm = DsmxTelemetry {
            sensor_id: 0x7E,
            fades_a: 3,
            fades_b: 1,
            frame_losses: 0,
            holds: 0,
            rx_voltage_mv: 5040,
            rssi_pct: 92,
            flags: 0x01,
        };
        let wt = dsmx::encode_telemetry_wire(mfg, &tlm, &permit).unwrap();
        assert_eq!(dsmx::decode_wire(&wt, Some(mfg)).unwrap(), DsmxPacket::Telemetry(tlm));
    }

    #[test]
    fn fasst_loopback_7ch_and_multi_with_impairments() {
        let permit = lab_permit(2425);
        let tx_id = 0x8F42_11C9;
        let vals = [0, 320, 680, 1024, 1400, 1750, 2047, 888];
        let ch = RcChannels::from_slice(&vals, false);
        let fs = 2_000_000u32;

        // 7ch single frame (124 bits) over I - jQ, -22 kHz CFO, AWGN, timing offset.
        let b7 = fasst::encode_7ch_bytes(tx_id, false, false, 6, &ch, &permit).unwrap();
        let mut iq7 = vec![IqSample::zero(); 5000];
        let n7 = fasst::modulate_frame_iq(&b7, fs, 20_000, false, &permit, &mut iq7).unwrap();
        let rx7_iq = apply_channel(&iq7[..n7], fs, -22_000.0, 1400.0, 43, 30, true, 0xFA01);

        let mut rx7 = FasstReceiver::new(FasstMode::SevenCh);
        let rep7 = rx7.process_iq(&rx7_iq, fs, true).expect("FASST 7ch");
        assert_eq!(rep7.frame.tx_id(), tx_id);
        for i in 0..7 {
            assert_eq!(
                RcChannels::to_10bit(rep7.channels.values[i]),
                RcChannels::to_10bit(vals[i])
            );
        }
        assert!((rep7.cfo_hz - (-22_000)).abs() < 4_000, "cfo={}", rep7.cfo_hz);

        // Multi 8ch + DG1 + DG2 (two 100-bit half-frames) with failsafe on second half.
        let m0 = fasst::encode_multi_half_bytes(tx_id, 0, false, false, true, false, 1, &ch, &permit)
            .unwrap();
        let m1 = fasst::encode_multi_half_bytes(tx_id, 1, true, false, true, true, 2, &ch, &permit)
            .unwrap();
        let mut iqm0 = vec![IqSample::zero(); 4500];
        let nm0 = fasst::modulate_frame_iq(&m0, fs, 20_000, false, &permit, &mut iqm0).unwrap();
        let rxm0_iq = apply_channel(&iqm0[..nm0], fs, 18_000.0, 1400.0, 29, 25, true, 0xFA02);

        let mut iqm1 = vec![IqSample::zero(); 4500];
        let nm1 = fasst::modulate_frame_iq(&m1, fs, 20_000, false, &permit, &mut iqm1).unwrap();
        let rxm1_iq = apply_channel(&iqm1[..nm1], fs, -15_000.0, 1400.0, 61, 25, true, 0xFA03);

        let mut rxm = FasstReceiver::bound(FasstMode::Multi8Ch, tx_id);
        rxm.process_iq(&rxm0_iq, fs, true).expect("FASST Multi 0");
        assert!(!rxm.multi_complete());
        let repm1 = rxm.process_iq(&rxm1_iq, fs, true).expect("FASST Multi 1");
        assert!(rxm.multi_complete());
        assert!(repm1.channels.failsafe);
        assert_eq!(repm1.channels.digital, 0b11);
        assert_eq!(&rxm.last_channels.values[..8], &vals);
    }

    #[test]
    fn afhds2a_loopback_sticks_bind_telemetry_settings_with_impairments() {
        let permit = lab_permit(2455);
        let tx_id = 0x2468_ACE0;
        let rx_id = 0x1357_9BDF;
        let ch_us = [
            1000, 1075, 1150, 1225, 1300, 1400, 1500, 1550, 1620, 1700, 1780, 1850, 1925, 2000,
        ];
        let sticks = Afhds2aPacket::Sticks {
            tx_id,
            rx_id,
            channels_us: ch_us,
            failsafe: false,
            seq: 23,
        };
        let fs = 4_000_000u32;
        let wire = afhds2a::encode_wire(&sticks, &permit).unwrap();
        let mut iq = vec![IqSample::zero(); 3500];
        let n = afhds2a::modulate_wire_iq(&wire, fs, 20_000, false, &permit, &mut iq).unwrap();
        let rx_iq = apply_channel(&iq[..n], fs, 45_000.0, 1400.0, 31, 20, true, 0xAF01);

        let mut rx = Afhds2aReceiver::new();
        let rep = rx.process_iq(&rx_iq, fs, true).expect("AFHDS-2A sticks");
        assert_eq!(rep.packet, sticks);
        assert_eq!(rx.last_channels_us, ch_us);
        assert_eq!(rep.channels.values[0], 0);
        assert_eq!(rep.channels.values[13], 2047);
        assert!((rep.cfo_hz - 45_000).abs() < 8_000, "cfo={}", rep.cfo_hz);

        // Failsafe, Bind, Telemetry, Settings codecs.
        let fs_pkt = Afhds2aPacket::Sticks {
            tx_id,
            rx_id,
            channels_us: [1500; 14],
            failsafe: true,
            seq: 24,
        };
        assert_eq!(
            afhds2a::decode_wire(&afhds2a::encode_wire(&fs_pkt, &permit).unwrap()).unwrap(),
            fs_pkt
        );
        let bind = Afhds2aPacket::Bind {
            tx_id,
            rx_id,
            bind_phase: 2,
            rx_num: 4,
            hop_table: afhds2a::generate_hop_table(tx_id),
        };
        assert_eq!(
            afhds2a::decode_wire(&afhds2a::encode_wire(&bind, &permit).unwrap()).unwrap(),
            bind
        );
        let tlm = Afhds2aPacket::Telemetry {
            tx_id,
            rx_id,
            rssi: -62,
            snr_x2: 24,
            rx_voltage_mv: 5120,
            current_ma: 430,
            temp_dc: 275,
            altitude_cm: -120,
            sensor_count: 4,
        };
        assert_eq!(
            afhds2a::decode_wire(&afhds2a::encode_wire(&tlm, &permit).unwrap()).unwrap(),
            tlm
        );
        let settings = Afhds2aPacket::Settings {
            tx_id,
            rx_id,
            failsafe_hold_ms: 500,
            servo_freq_hz: 333,
            output_mode: 2,
            failsafe_mask: 0x00FF,
        };
        assert_eq!(
            afhds2a::decode_wire(&afhds2a::encode_wire(&settings, &permit).unwrap()).unwrap(),
            settings
        );
    }

    #[test]
    fn frsky_d16_loopback_all_rates_16ch_bind_telemetry_with_impairments() {
        let permit = lab_permit(2468);
        let tx_id = 0x5E21;
        let hop_offset = 19;
        let ch_lo = [0, 512, 1024, 1536, 2048, 2560, 3072, 4095];
        let ch_hi = [3900, 3400, 2900, 2400, 1900, 1400, 900, 100];
        let fs = 4_000_000u32;

        for rate in [FrskyRate::Rate200k, FrskyRate::Rate300k, FrskyRate::Rate400k] {
            let f0 = FrskyD16Frame::Channels {
                tx_id,
                rx_num: 5,
                hop_offset,
                half: 0,
                failsafe: false,
                seq: 3,
                channels_12bit: ch_lo,
                telemetry_hint: Some(FrskyTelemetryDownlink {
                    rssi: 88,
                    rx_bt_mv: 4950,
                    a2_mv: 12600,
                    sport_prim: 0x10,
                    sport_data_id: 0x0210,
                    sport_value: 0x1234,
                }),
            };
            let f1 = FrskyD16Frame::Channels {
                tx_id,
                rx_num: 5,
                hop_offset,
                half: 1,
                failsafe: true,
                seq: 4,
                channels_12bit: ch_hi,
                telemetry_hint: None,
            };
            let w0 = frsky::encode_wire(&f0, &permit).unwrap();
            let w1 = frsky::encode_wire(&f1, &permit).unwrap();
            let max_samples = 7000;
            let mut iq0 = vec![IqSample::zero(); max_samples];
            let n0 = frsky::modulate_wire_iq(&w0, rate, fs, 20_000, false, &permit, &mut iq0).unwrap();
            let rx0_iq = apply_channel(&iq0[..n0], fs, -30_000.0, 1400.0, 47, 25, true, 0xF001);

            let mut iq1 = vec![IqSample::zero(); max_samples];
            let n1 = frsky::modulate_wire_iq(&w1, rate, fs, 20_000, false, &permit, &mut iq1).unwrap();
            let rx1_iq = apply_channel(&iq1[..n1], fs, 25_000.0, 1400.0, 33, 25, true, 0xF002);

            let mut rx = FrskyD16Receiver::bound(rate, tx_id, hop_offset, 5);
            let rep0 = rx.process_iq(&rx0_iq, fs, true).expect("FrSky half 0");
            assert_eq!(rep0.frame, f0);
            assert!(!rx.both_halves_received());
            let rep1 = rx.process_iq(&rx1_iq, fs, true).expect("FrSky half 1");
            assert_eq!(rep1.frame, f1);
            assert!(rx.both_halves_received());
            assert!(rep1.channels.failsafe);
            assert_eq!(&rx.channels_12bit[..8], &ch_lo);
            assert_eq!(&rx.channels_12bit[8..16], &ch_hi);
            assert_eq!(rx.last_telemetry.unwrap().rssi, 88);
        }

        // Bind frame and telemetry downlink.
        let bind = FrskyD16Frame::Bind {
            tx_id,
            rx_num: 5,
            hop_offset,
            region_flags: 0x01,
        };
        assert_eq!(
            frsky::decode_wire(&frsky::encode_wire(&bind, &permit).unwrap()).unwrap(),
            bind
        );
        let tlm_dl = FrskyD16Frame::TelemetryDownlink {
            tx_id,
            rx_num: 5,
            hop_offset,
            telemetry: FrskyTelemetryDownlink {
                rssi: 79,
                rx_bt_mv: 5000,
                a2_mv: 11100,
                sport_prim: 0x10,
                sport_data_id: 0x0400,
                sport_value: 42,
            },
        };
        assert_eq!(
            frsky::decode_wire(&frsky::encode_wire(&tlm_dl, &permit).unwrap()).unwrap(),
            tlm_dl
        );
    }

    #[test]
    fn auto_scanner_detects_all_four_at_16msps() {
        let fs = 16_000_000u32;
        let freq = 2437u16;
        let permit = lab_permit(freq);

        // 1. AFHDS-2A at 16 MS/s.
        let af_tx = 0x1122_3344;
        let af_pkt = Afhds2aPacket::Sticks {
            tx_id: af_tx,
            rx_id: 0x5566_7788,
            channels_us: [1500; 14],
            failsafe: false,
            seq: 1,
        };
        let af_w = afhds2a::encode_wire(&af_pkt, &permit).unwrap();
        let mut af_iq = vec![IqSample::zero(); 14_000];
        let af_n = afhds2a::modulate_wire_iq(&af_w, fs, 20_000, false, &permit, &mut af_iq).unwrap();
        let af_ch = apply_channel(&af_iq[..af_n], fs, 30_000.0, 1200.0, 91, 60, true, 0xA1);
        let hit_af = RcAutoScanner::new(true)
            .scan(&af_ch, fs, freq)
            .unwrap()
            .expect("scan AFHDS-2A");
        assert_eq!(hit_af.protocol, RcProtocol::Afhds2a);
        assert_eq!(hit_af.channel, 37);
        assert_eq!(hit_af.freq_mhz, freq);
        assert_eq!(hit_af.tx_id, af_tx);
        assert!(hit_af.snr_db_x10 > 0);

        // 2. FrSky D16 at 16 MS/s.
        let fr_tx = 0x4A7Bu16;
        let fr_pkt = FrskyD16Frame::Channels {
            tx_id: fr_tx,
            rx_num: 1,
            hop_offset: 7,
            half: 0,
            failsafe: false,
            seq: 0,
            channels_12bit: [2048; 8],
            telemetry_hint: None,
        };
        let fr_w = frsky::encode_wire(&fr_pkt, &permit).unwrap();
        let mut fr_iq = vec![IqSample::zero(); 18_000];
        let fr_n =
            frsky::modulate_wire_iq(&fr_w, FrskyRate::Rate300k, fs, 20_000, false, &permit, &mut fr_iq)
                .unwrap();
        let fr_ch = apply_channel(&fr_iq[..fr_n], fs, -25_000.0, 1200.0, 113, 60, true, 0xA2);
        let hit_fr = RcAutoScanner::new(true)
            .scan(&fr_ch, fs, freq)
            .unwrap()
            .expect("scan FrSky");
        assert_eq!(hit_fr.protocol, RcProtocol::FrskyD16);
        assert_eq!(hit_fr.tx_id, fr_tx as u32);
        assert_eq!(hit_fr.channel, 37);

        // 3. FASST at 16 MS/s.
        let fa_tx = 0x7788_99AAu32;
        let ch = RcChannels::from_slice(&[200, 600, 1024, 1400, 1800, 1950, 100], false);
        let fa_w = fasst::encode_7ch_bytes(fa_tx, false, false, 2, &ch, &permit).unwrap();
        let mut fa_iq = vec![IqSample::zero(); 30_000];
        let fa_n = fasst::modulate_frame_iq(&fa_w, fs, 20_000, false, &permit, &mut fa_iq).unwrap();
        let fa_ch = apply_channel(&fa_iq[..fa_n], fs, 18_000.0, 1200.0, 145, 60, true, 0xA3);
        let hit_fa = RcAutoScanner::new(true)
            .scan(&fa_ch, fs, freq)
            .unwrap()
            .expect("scan FASST");
        assert_eq!(hit_fa.protocol, RcProtocol::Fasst);
        assert_eq!(hit_fa.tx_id, fa_tx);
        assert_eq!(hit_fa.channel, 37);

        // 4. DSMX bound data + blind bind at 16 MS/s.
        let mfg = [0xC1, 0xD2, 0xE3, 0xF4];
        let ds_w = dsmx::encode_channel_wire(mfg, DsmxResolution::Bit11, 0, false, 5, &ch, &permit)
            .unwrap();
        let mut ds_iq = vec![IqSample::zero(); 22_000];
        let ds_n = dsmx::modulate_wire_iq(&ds_w, fs, 20_000, false, &permit, &mut ds_iq).unwrap();
        let ds_ch = apply_channel(&ds_iq[..ds_n], fs, 24_000.0, 1500.0, 77, 60, true, 0xA4);
        let hit_ds = RcAutoScanner::new(true)
            .with_dsmx_mfg_id(mfg)
            .scan(&ds_ch, fs, freq)
            .unwrap()
            .expect("scan DSMX data");
        assert_eq!(hit_ds.protocol, RcProtocol::Dsmx);
        assert_eq!(hit_ds.tx_id, u32::from_be_bytes(mfg));
        assert_eq!(&hit_ds.channels.values[..7], &ch.values[..7]);

        let bind_w = dsmx::encode_bind_wire(
            &DsmxBindPacket {
                mfg_id: mfg,
                num_channels: 12,
                resolution: DsmxResolution::Bit11,
                flags: 0,
            },
            &permit,
        )
        .unwrap();
        let mut db_iq = vec![IqSample::zero(); 22_000];
        let db_n = dsmx::modulate_wire_iq(&bind_w, fs, 20_000, false, &permit, &mut db_iq).unwrap();
        let db_ch = apply_channel(&db_iq[..db_n], fs, -20_000.0, 1500.0, 63, 60, true, 0xA5);
        let hit_db = RcAutoScanner::new(true)
            .scan(&db_ch, fs, freq)
            .unwrap()
            .expect("scan DSMX bind blindly");
        assert_eq!(hit_db.protocol, RcProtocol::Dsmx);
        assert_eq!(hit_db.tx_id, u32::from_be_bytes(mfg));
    }

    #[test]
    fn find_and_read_skips_silence_and_decodes_weak_signal() {
        let fs = 4_000_000u32;
        let freq = 2450u16;
        let permit = lab_permit(freq);
        let tx_id = 0x55AA_1234;
        let pkt = Afhds2aPacket::Sticks {
            tx_id,
            rx_id: 0x2233_4455,
            channels_us: [1500; 14],
            failsafe: false,
            seq: 9,
        };
        let wire = afhds2a::encode_wire(&pkt, &permit).unwrap();
        let mut iq = vec![IqSample::zero(); 3500];
        // Amplitude = 10 (power = 100, ~ -34 dBFS on 10-bit IQ, -70 dBFS on 16-bit IQ).
        let n = afhds2a::modulate_wire_iq(&wire, fs, 10, false, &permit, &mut iq).unwrap();
        let mut padded = vec![IqSample::zero(); 2000];
        padded.extend_from_slice(&iq[..n]);
        padded.extend_from_slice(&[IqSample::zero(); 2000]);

        let mut rx = Afhds2aReceiver::new();
        let rep = rx.process_iq(&padded, fs, false).expect("weak AFHDS-2A");
        assert_eq!(rep.packet, pkt);

        let quiet = vec![IqSample::new(1, -1); 8000];
        assert!(rx.process_iq(&quiet, fs, false).is_err());
    }

    #[test]
    fn dsss_msk_exact_chip_phase_and_gfsk_erf_unit_area() {
        use openmac_rc::dsp::{dsss_modulate_pn64_words, gfsk_modulate_bytes, DsssConfig, GfskConfig};

        let permit = lab_permit(2440);

        // 1. Exact MSK +-pi/2 phase integration per chip across sps = 2, 4, 8.
        let words = [u64::MAX; 4]; // 256 consecutive +1 chips
        for sps in [2usize, 4, 8] {
            let cfg = DsssConfig {
                sample_rate_hz: (sps as u32) * 1_000_000,
                chip_rate_hz: 1_000_000,
                invert_q: false,
            };
            let mut iq = vec![IqSample::zero(); 256 * sps];
            let n = dsss_modulate_pn64_words(&words, &cfg, 16_000, &permit, &mut iq).unwrap();
            assert_eq!(n, 256 * sps);
            let mut total_phase = 0.0f64;
            for k in 1..n {
                let a = iq[k - 1];
                let b = iq[k];
                let re = a.i as f64 * b.i as f64 + a.q as f64 * b.q as f64;
                let im = a.i as f64 * b.q as f64 - a.q as f64 * b.i as f64;
                total_phase += im.atan2(re);
            }
            let expected = (n - 1) as f64 * (PI * 0.5 / sps as f64);
            let rel_err = ((total_phase - expected) / expected).abs();
            assert!(
                rel_err < 0.005,
                "sps={sps}: MSK phase error {:.3}% (got {total_phase:.3}, expected {expected:.3})",
                rel_err * 100.0
            );
        }

        // 2. Rect-convolved erf GFSK pulse preserves exact steady-state deviation on constant 1s.
        let bytes = [0xFFu8; 8]; // 64 consecutive '1' bits
        let fs = 4_000_000u32;
        let bit_rate = 500_000u32;
        let dev_hz = 180_000u32;
        let gcfg = GfskConfig {
            sample_rate_hz: fs,
            bit_rate_bps: bit_rate,
            deviation_hz: dev_hz,
            invert_q: false,
        };
        let mut gfsk_iq = vec![IqSample::zero(); 64 * 8];
        let n = gfsk_modulate_bytes(&bytes, &gcfg, 16_000, 5, true, &permit, &mut gfsk_iq).unwrap();
        // Measure average instantaneous frequency in the interior (skipping edge transient).
        let mut dphi_sum = 0.0f64;
        let mut count = 0usize;
        for k in 32..(n - 32) {
            let a = gfsk_iq[k - 1];
            let b = gfsk_iq[k];
            let re = a.i as f64 * b.i as f64 + a.q as f64 * b.q as f64;
            let im = a.i as f64 * b.q as f64 - a.q as f64 * b.i as f64;
            dphi_sum += im.atan2(re);
            count += 1;
        }
        let est_hz = (dphi_sum / count as f64) * (fs as f64) / (2.0 * PI);
        assert!(
            (est_hz - dev_hz as f64).abs() < 2_500.0,
            "GFSK steady-state deviation est={est_hz:.1} Hz vs {dev_hz} Hz"
        );
    }
}
