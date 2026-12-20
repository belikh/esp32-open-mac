use openmac_sdr::classifier::{
    classify_signal, detect_burst_edge, edge_time_ps, SignalClass, SAMPLE_PERIOD_PS_80MSPS,
};
use openmac_sdr::dsp::{
    apply_hann_window, crc32_ieee, crc32_update, default_iqs_shift, estimate_iq_imbalance,
    estimate_noise_floor_dbfs_x10, fft_q15, pack_iq_samples, power_spectrum_dbfs_x10,
    remove_dc_offset, sin_cos_q15, C16, Decimator,
};
use openmac_sdr::protocol::{
    cap20_byte_len, decode_cap20, decode_iqs1_frame, encode_cap16, encode_cap20, encode_iqs1_frame,
    parse_command, Iqs1Header, ProbeMode, SdrCommand, IQS1_FLAG_DROPPED, IQS1_FLAG_GAP,
    IQS1_HEADER_LEN, IQS1_MAGIC, IQS1_MAX_FRAME_LEN, IQS1_TRAILER_LEN,
};
use openmac_sdr::{IqSample, SdrError, SdrRate};

/// Deterministic xorshift64 PRNG for reproducible synthetic signals.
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

    /// Approximately Gaussian sample via sum of 6 uniform integers (mean 0, stddev `sigma`).
    fn gauss(&mut self, sigma: i32) -> i32 {
        let mut acc: i64 = 0;
        for _ in 0..6 {
            acc += (self.next_u64() & 0xffff) as i64 - 32_768;
        }
        // Stddev of sum of 6 Uniform(-32768, 32767) = sqrt(6/12) * 65536 = 46341.
        ((acc * sigma as i64) / 46_341) as i32
    }
}

fn gen_tone_c16(n: usize, bin: i32, amp: i32) -> Vec<C16> {
    let mut out = Vec::with_capacity(n);
    for idx in 0..n {
        let phase = ((idx as i64 * bin as i64) as u64).wrapping_mul(1u64 << 32) / n as u64;
        let cs = sin_cos_q15(phase as u32);
        out.push(C16 {
            i: ((cs.i as i32 * amp) >> 15) as i16,
            q: ((cs.q as i32 * amp) >> 15) as i16,
        });
    }
    out
}

fn gen_tone_iq10(n: usize, freq_hz: f64, fs_hz: f64, amp: f64) -> Vec<IqSample> {
    let mut out = Vec::with_capacity(n);
    for idx in 0..n {
        let ang = 2.0 * core::f64::consts::PI * freq_hz * idx as f64 / fs_hz;
        out.push(IqSample {
            i: (ang.cos() * amp).round() as i16,
            q: (ang.sin() * amp).round() as i16,
            gain: 32,
        });
    }
    out
}

#[test]
fn test_crc32_known_vector_and_incremental() {
    assert_eq!(crc32_ieee(b"123456789"), 0xCBF4_3926);
    assert_eq!(crc32_ieee(b""), 0x0000_0000);
    let partial = crc32_update(0, b"12345");
    assert_eq!(crc32_update(partial, b"6789"), 0xCBF4_3926);
}

#[test]
fn test_fft_tone_bin_accuracy_and_dc_removal() {
    let n = 1024;
    let target_bin = 73i32;
    let mut buf = gen_tone_c16(n, target_bin, 20_000);
    // Inject strong DC offset and verify removal restores zero mean.
    for s in &mut buf {
        s.i = s.i.saturating_add(4_500);
        s.q = s.q.saturating_sub(3_200);
    }
    let removed = remove_dc_offset(&mut buf);
    assert!((removed.i as i32 - 4_500).abs() <= 2);
    assert!((removed.q as i32 + 3_200).abs() <= 2);

    fft_q15(&mut buf).expect("FFT 1024 must succeed");
    let mut spec = vec![0i16; n];
    power_spectrum_dbfs_x10(&buf, &mut spec).unwrap();

    let (peak_bin, &peak_db) = spec.iter().enumerate().max_by_key(|&(_, v)| *v).unwrap();
    assert_eq!(peak_bin, target_bin as usize);
    assert!(peak_db > -60 && peak_db <= 0, "unexpected peak {peak_db}");
    assert!(
        spec[0] < peak_db - 400,
        "DC bin should be >40 dB below tone (dc={}, peak={})",
        spec[0],
        peak_db
    );
    // All four supported FFT sizes work; unsupported rejected.
    for sz in [256usize, 512, 1024, 2048] {
        let mut t = gen_tone_c16(sz, 11, 16_000);
        fft_q15(&mut t).unwrap();
        let mut p = vec![0i16; sz];
        power_spectrum_dbfs_x10(&t, &mut p).unwrap();
        let peak = p.iter().enumerate().max_by_key(|&(_, v)| *v).unwrap().0;
        assert_eq!(peak, 11);
    }
    let mut bad = vec![C16::zero(); 128];
    assert_eq!(fft_q15(&mut bad), Err(SdrError::InvalidArg));
}

#[test]
fn test_hann_window_sidelobe_suppression() {
    let n = 1024usize;
    // Non-integer bin (73.5) produces strong spectral leakage without windowing.
    let make_frac_tone = || -> Vec<C16> {
        let mut out = Vec::with_capacity(n);
        for idx in 0..n {
            let phase = (idx as f64 * 73.5 / n as f64) * 2.0 * core::f64::consts::PI;
            out.push(C16 {
                i: (phase.cos() * 20_000.0) as i16,
                q: (phase.sin() * 20_000.0) as i16,
            });
        }
        out
    };

    let mut rect = make_frac_tone();
    fft_q15(&mut rect).unwrap();
    let mut rect_db = vec![0i16; n];
    power_spectrum_dbfs_x10(&rect, &mut rect_db).unwrap();

    let mut hann = make_frac_tone();
    apply_hann_window(&mut hann);
    fft_q15(&mut hann).unwrap();
    let mut hann_db = vec![0i16; n];
    power_spectrum_dbfs_x10(&hann, &mut hann_db).unwrap();

    let rect_peak = rect_db[73].max(rect_db[74]);
    let hann_peak = hann_db[73].max(hann_db[74]);
    // Measure sidelobe 10 bins away (bin 83).
    let rect_rel = rect_db[83] - rect_peak;
    let hann_rel = hann_db[83] - hann_peak;
    assert!(
        hann_rel < rect_rel - 250,
        "Hann should suppress distant sidelobes >25 dB better (hann={hann_rel}, rect={rect_rel})"
    );
}

#[test]
fn test_iq_imbalance_estimator() {
    let n = 2048usize;
    let gain_q = 10f64.powf(1.5 / 20.0); // +1.5 dB on Q
    let phase_err_rad = 6.0f64.to_radians(); // +6.0 deg phase error
    let mut buf = Vec::with_capacity(n);
    for idx in 0..n {
        let ang = 2.0 * core::f64::consts::PI * 37.0 * idx as f64 / n as f64;
        buf.push(C16 {
            i: (ang.cos() * 18_000.0).round() as i16,
            q: ((ang + phase_err_rad).sin() * 18_000.0 * gain_q).round() as i16,
        });
    }
    let imb = estimate_iq_imbalance(&buf);
    assert!(
        (imb.gain_err_mdb - 1_500).abs() <= 40,
        "expected ~1500 mB, got {}",
        imb.gain_err_mdb
    );
    assert!(
        (imb.phase_err_ddeg - 60).abs() <= 3,
        "expected ~60 ddeg, got {}",
        imb.phase_err_ddeg
    );
}

#[test]
fn test_inband_noise_floor_ignores_80msps_filter_skirt() {
    let n = 1024usize;
    let mut spec = vec![-600i16; n];
    // Simulate outer 50% of 80 MS/s Nyquist dropping 25 dB below passband floor.
    for bin in (n / 4)..(3 * n / 4) {
        spec[bin] = -850;
    }
    // Add a narrowband signal spike inside the passband.
    spec[20] = -100;
    spec[21] = -80;

    let est = estimate_noise_floor_dbfs_x10(&spec, SdrRate::Msps80, 0);
    assert!(
        (est - (-600)).abs() <= 10,
        "in-band floor must ignore -85 dBFS skirts, got {est}"
    );
}

#[test]
fn test_decimator_antialias_fs4_shift_and_packing() {
    // 1. All supported ratios passband vs stopband anti-aliasing check.
    // Feed enough input samples (48 * decim) to flush the full FIR transient before measuring.
    let fs_in = 16_000_000.0;
    for decim in [64u16, 128, 256, 512, 1024] {
        let fs_out = fs_in / decim as f64;
        let in_len = 48usize * decim as usize;
        let pass_tone = gen_tone_iq10(in_len, 0.2 * fs_out, fs_in, 400.0);
        // Alias tone folds right onto 0.2 * fs_out (at fs_out + 0.2 * fs_out).
        let alias_tone = gen_tone_iq10(in_len, 1.2 * fs_out, fs_in, 400.0);

        let mut d_pass = Decimator::new(decim, false).unwrap();
        let mut d_alias = Decimator::new(decim, false).unwrap();
        let mut out_pass = vec![C16::zero(); 64];
        let mut out_alias = vec![C16::zero(); 64];
        let (_, np) = d_pass.process(&pass_tone, &mut out_pass);
        let (_, na) = d_alias.process(&alias_tone, &mut out_alias);
        assert!(np >= 40 && na == np, "decim={decim}: np={np}, na={na}");

        // Skip initial filter transient (first 24 produced samples).
        let start = 24;
        let p_pass: f64 = out_pass[start..np]
            .iter()
            .map(|s| s.mag_sq() as f64)
            .sum::<f64>()
            / (np - start) as f64;
        let p_alias: f64 = out_alias[start..na]
            .iter()
            .map(|s| s.mag_sq() as f64)
            .sum::<f64>()
            / (na - start) as f64;
        let rej_db = 10.0 * (p_pass / p_alias.max(1.0)).log10();
        assert!(
            rej_db > 45.0,
            "decim={decim}: alias rejection only {rej_db:.1} dB"
        );
    }

    // 2. Mode 2 (+fs/4 = +4 MHz shift) moves a -4 MHz signal to DC and rejects 0 Hz LO leakage.
    let lo_leak = gen_tone_iq10(8_192, 0.0, fs_in, 400.0);
    let wanted = gen_tone_iq10(8_192, -4_000_000.0, fs_in, 400.0);
    let mut d_lo = Decimator::new(64, true).unwrap();
    let mut d_want = Decimator::new(64, true).unwrap();
    let mut y_lo = vec![C16::zero(); 256];
    let mut y_want = vec![C16::zero(); 256];
    let (_, n_lo) = d_lo.process(&lo_leak, &mut y_lo);
    let (_, n_want) = d_want.process(&wanted, &mut y_want);
    let p_lo: f64 = y_lo[n_lo / 2..n_lo].iter().map(|s| s.mag_sq() as f64).sum();
    let p_want: f64 = y_want[n_want / 2..n_want]
        .iter()
        .map(|s| s.mag_sq() as f64)
        .sum();
    let lo_rej_db = 10.0 * (p_want / p_lo.max(1.0)).log10();
    assert!(
        lo_rej_db > 45.0,
        "mode 2 must suppress 0 Hz LO leakage by >45 dB, got {lo_rej_db:.1} dB"
    );

    // 3. Saturating 4-bit, 8-bit, and 16-bit packers.
    assert_eq!(default_iqs_shift(4), Some(11));
    assert_eq!(default_iqs_shift(8), Some(7));
    assert_eq!(default_iqs_shift(16), Some(0));
    assert_eq!(default_iqs_shift(12), None);

    let test_s = [
        C16::new(16_384, -16_384), // clips to +7/-8 at 4-bit, +127/-128 at 8-bit
        C16::new(2_048, -4_096),   // exact +1/-2 at shift 11
    ];
    let mut p4 = [0u8; 2];
    assert_eq!(pack_iq_samples(&test_s, 4, 11, &mut p4).unwrap(), 2);
    assert_eq!((p4[0] & 0x0f), 7);
    assert_eq!((p4[0] >> 4), (-8i8 as u8) & 0x0f);
    assert_eq!((p4[1] & 0x0f), 1);
    assert_eq!((p4[1] >> 4), (-2i8 as u8) & 0x0f);

    let mut p8 = [0u8; 4];
    assert_eq!(pack_iq_samples(&test_s, 8, 7, &mut p8).unwrap(), 4);
    assert_eq!(p8[0] as i8, 127);
    assert_eq!(p8[1] as i8, -128);
    assert_eq!(p8[2] as i8, 16);
    assert_eq!(p8[3] as i8, -32);

    let mut p16 = [0u8; 8];
    assert_eq!(pack_iq_samples(&test_s, 16, 0, &mut p16).unwrap(), 8);
    assert_eq!(i16::from_le_bytes([p16[0], p16[1]]), 16_384);
    assert_eq!(i16::from_le_bytes([p16[2], p16[3]]), -16_384);

    assert_eq!(Decimator::new(48, false).err(), Some(SdrError::InvalidArg));
}

#[test]
fn test_protocol_command_parser_valid_and_invalid() {
    assert_eq!(parse_command("INFO\n"), Ok(SdrCommand::Info));
    assert_eq!(parse_command("LIMITS?\r\n"), Ok(SdrCommand::Limits));
    assert_eq!(parse_command("RANGE?"), Ok(SdrCommand::Range));
    assert_eq!(parse_command("FREQ 2412"), Ok(SdrCommand::Freq { mhz: 2412 }));
    assert_eq!(parse_command("FOFS -250"), Ok(SdrCommand::Fofs { khz: -250 }));
    assert_eq!(parse_command("GAIN AUTO"), Ok(SdrCommand::GainAuto));
    assert_eq!(parse_command("GAIN 42"), Ok(SdrCommand::GainManual { idx: 42 }));
    assert_eq!(
        parse_command("GAIN MANUAL 17"),
        Ok(SdrCommand::GainManual { idx: 17 })
    );
    assert_eq!(parse_command("BW 20"), Ok(SdrCommand::Bw { mhz: 20 }));
    assert_eq!(parse_command("BW 0"), Ok(SdrCommand::Bw { mhz: 0 }));
    assert_eq!(
        parse_command("CAP 4096 0"),
        Ok(SdrCommand::Cap {
            samples: 4096,
            rate: SdrRate::Msps80
        })
    );
    assert_eq!(
        parse_command("CAP16 8192 1"),
        Ok(SdrCommand::Cap16 {
            samples: 8192,
            rate: SdrRate::Msps40
        })
    );
    assert_eq!(
        parse_command("CAP20 16380 6"),
        Ok(SdrCommand::Cap20 {
            samples: 16_380,
            rate: SdrRate::Msps16
        })
    );
    assert_eq!(
        parse_command("SPAN 46080 0"),
        Ok(SdrCommand::Span {
            samples: 46_080,
            rate: SdrRate::Msps80
        })
    );
    assert_eq!(
        parse_command("SPEC 500 1024 8 0"),
        Ok(SdrCommand::Spec {
            duration_ms: 500,
            fft_size: 1024,
            avg_count: 8,
            rate: SdrRate::Msps80,
            mode: 0
        })
    );
    assert_eq!(
        parse_command("IQS 1000 64 8 6"),
        Ok(SdrCommand::Iqs {
            duration_ms: 1000,
            decim: 64,
            bits: 8,
            rate: SdrRate::Msps16,
            shift: 7,
            mode: 0
        })
    );
    assert_eq!(
        parse_command("IQS 0 128 4 6 10 2"),
        Ok(SdrCommand::Iqs {
            duration_ms: 0,
            decim: 128,
            bits: 4,
            rate: SdrRate::Msps16,
            shift: 10,
            mode: 2
        })
    );
    assert_eq!(
        parse_command("LTE SCAN"),
        Ok(SdrCommand::LteScan { band: None })
    );
    assert_eq!(
        parse_command("LTE SCAN 3"),
        Ok(SdrCommand::LteScan { band: Some(3) })
    );
    assert_eq!(
        parse_command("LTE LOCK 2140"),
        Ok(SdrCommand::LteLock { mhz: 2140 })
    );
    assert_eq!(parse_command("CTDO"), Ok(SdrCommand::Ctdo));
    assert_eq!(
        parse_command("PROBE"),
        Ok(SdrCommand::Probe {
            mode: ProbeMode::All
        })
    );
    assert_eq!(
        parse_command("probe lanes"),
        Ok(SdrCommand::Probe {
            mode: ProbeMode::Lanes
        })
    );
    assert_eq!(
        parse_command("PROBE ctrl"),
        Ok(SdrCommand::Probe {
            mode: ProbeMode::Ctrl
        })
    );
    assert_eq!(
        parse_command("PROBE coex"),
        Ok(SdrCommand::Probe {
            mode: ProbeMode::Coex
        })
    );

    // Malformed and out-of-range rejections.
    for bad in [
        "",
        "   ",
        "UNKNOWN",
        "INFO extra",
        "FREQ 50",
        "FREQ 7000",
        "FREQ abc",
        "FOFS 1001",
        "FOFS -1001",
        "GAIN 999",
        "BW 100",
        "CAP 0 0",
        "CAP 16381 0",
        "CAP 1024 3",
        "SPAN 46081 0",
        "SPEC 100 300 4 0",
        "IQS 100 48 8 6",
        "IQS 100 64 12 6",
        "IQS 100 64 8 6 7 1",
        "IQS 100 64 8 6 16 0",
        "LTE SCAN 0",
        "LTE BAD",
        "PROBE bogus",
    ] {
        assert!(parse_command(bad).is_err(), "expected error for {bad:?}");
    }
}

#[test]
fn test_iqs1_frame_roundtrip_and_crc_check() {
    let header = Iqs1Header {
        seq: 42,
        sample_idx: 0x0123_4567_89ab_cdef,
        count: 4,
        bits: 8,
        flags: IQS1_FLAG_GAP | IQS1_FLAG_DROPPED,
        decim: 64,
        gain: 55,
        shift: 7,
    };
    let payload = [1u8, 2, 3, 4, 255, 128, 127, 0];
    let mut frame = [0u8; IQS1_MAX_FRAME_LEN];
    let n = encode_iqs1_frame(&header, &payload, &mut frame).unwrap();
    assert_eq!(n, IQS1_HEADER_LEN + payload.len() + IQS1_TRAILER_LEN);
    assert_eq!(&frame[0..4], &IQS1_MAGIC);

    let (dec_hdr, dec_payload) = decode_iqs1_frame(&frame[..n]).unwrap();
    assert_eq!(dec_hdr, header);
    assert_eq!(dec_payload, &payload);

    // Bit flip must trip CRC32 integrity error.
    frame[IQS1_HEADER_LEN + 2] ^= 0x01;
    assert_eq!(
        decode_iqs1_frame(&frame[..n]),
        Err(SdrError::IntegrityFailed)
    );
}

#[test]
fn test_cap16_and_cap20_roundtrip() {
    let samples = [
        IqSample {
            i: -512,
            q: 511,
            gain: 10,
        },
        IqSample {
            i: 0,
            q: -1,
            gain: 20,
        },
        IqSample {
            i: 123,
            q: -321,
            gain: 30,
        },
        IqSample {
            i: -256,
            q: 255,
            gain: 40,
        },
        IqSample {
            i: 511,
            q: -512,
            gain: 50,
        },
    ];
    let mut c16_buf = [0u8; 16];
    let (n16, crc16) = encode_cap16(&samples, &mut c16_buf).unwrap();
    assert_eq!(n16, 10);
    assert_eq!(crc16, crc32_ieee(&c16_buf[..n16]));
    assert_eq!(c16_buf[0] as i8, -128);
    assert_eq!(c16_buf[1] as i8, 127);

    // Exact 5 bytes per 2 samples, odd count = 13 bytes.
    assert_eq!(cap20_byte_len(4), 10);
    assert_eq!(cap20_byte_len(5), 13);
    let mut c20_buf = [0u8; 16];
    let (n20, crc20) = encode_cap20(&samples, &mut c20_buf).unwrap();
    assert_eq!(n20, 13);
    assert_eq!(crc20, crc32_ieee(&c20_buf[..n20]));

    let mut decoded = [IqSample::default(); 5];
    decode_cap20(&c20_buf[..n20], 5, &mut decoded).unwrap();
    for (orig, dec) in samples.iter().zip(decoded.iter()) {
        assert_eq!(orig.i, dec.i);
        assert_eq!(orig.q, dec.q);
    }
}

#[test]
fn test_signal_classifier_synthetic_waveforms() {
    let n = 1024usize;
    let mut rng = Rng(0xDEAD_BEEF_1234_5678);

    // 1. Pure low-level noise floor.
    let noise: Vec<C16> = (0..n)
        .map(|_| C16::new(rng.gauss(150) as i16, rng.gauss(150) as i16))
        .collect();
    let r_noise = classify_signal(&noise, SdrRate::Msps80, 50).unwrap();
    assert_eq!(
        r_noise.class,
        SignalClass::Noise,
        "noise report: {r_noise:?}"
    );

    // 2. CW tone at +6.25 MHz (bin 80 at 80 MS/s).
    let mut cw = gen_tone_c16(n, 80, 18_000);
    for s in &mut cw {
        s.i = s.i.saturating_add(rng.gauss(60) as i16);
        s.q = s.q.saturating_add(rng.gauss(60) as i16);
    }
    let r_cw = classify_signal(&cw, SdrRate::Msps80, 30).unwrap();
    assert_eq!(r_cw.class, SignalClass::CwTone, "cw report: {r_cw:?}");
    assert!((r_cw.peak_freq_offset_hz - 6_250_000).abs() <= 100_000);

    // 3. Flat-envelope BLE GFSK (~1 MHz FM deviation, 80 MS/s -> ~13 bins).
    let mut phase = 0.0f64;
    let mut ble = Vec::with_capacity(n);
    let mut bit_val = 1.0f64;
    for idx in 0..n {
        if idx % 80 == 0 {
            bit_val = if (rng.next_u64() & 1) == 0 { 1.0 } else { -1.0 };
        }
        // +/- 250 kHz deviation + 1.5 MHz carrier offset.
        phase += 2.0 * core::f64::consts::PI * (1_500_000.0 + bit_val * 250_000.0) / 80_000_000.0;
        ble.push(C16 {
            i: (phase.cos() * 14_000.0) as i16 + rng.gauss(30) as i16,
            q: (phase.sin() * 14_000.0) as i16 + rng.gauss(30) as i16,
        });
    }
    let r_ble = classify_signal(&ble, SdrRate::Msps80, 35).unwrap();
    assert_eq!(r_ble.class, SignalClass::BleGfsk, "ble report: {r_ble:?}");
    assert!(r_ble.env_cv_x100 <= 20);

    // 4. High-PAPR Wi-Fi OFDM (52 subcarriers spanning ~16.6 MHz at 80 MS/s).
    let mut ofdm = vec![C16::zero(); n];
    let subcarriers: Vec<f64> = (-26..=26)
        .filter(|&k| k != 0)
        .map(|_k| rng.next_u64() as f64 / u64::MAX as f64 * 2.0 * core::f64::consts::PI)
        .collect();
    for (t, sample) in ofdm.iter_mut().enumerate() {
        let mut re = 0.0f64;
        let mut im = 0.0f64;
        for (idx, &p0) in subcarriers.iter().enumerate() {
            let k = if idx < 26 { idx as i32 - 26 } else { idx as i32 - 25 };
            let f_hz = k as f64 * 312_500.0;
            let ang = p0 + 2.0 * core::f64::consts::PI * f_hz * t as f64 / 80_000_000.0;
            re += ang.cos();
            im += ang.sin();
        }
        sample.i = (re * 1_400.0).clamp(-32_767.0, 32_767.0) as i16 + rng.gauss(25) as i16;
        sample.q = (im * 1_400.0).clamp(-32_767.0, 32_767.0) as i16 + rng.gauss(25) as i16;
    }
    let r_ofdm = classify_signal(&ofdm, SdrRate::Msps80, 40).unwrap();
    assert_eq!(
        r_ofdm.class,
        SignalClass::WifiOfdm,
        "ofdm report: {r_ofdm:?}"
    );
    assert!(r_ofdm.papr_db_x10 >= 55);

    // 5. High-power wideband interferer filling the entire band.
    let wb: Vec<C16> = (0..n)
        .map(|_| C16::new(rng.gauss(7_000) as i16, rng.gauss(7_000) as i16))
        .collect();
    let r_wb = classify_signal(&wb, SdrRate::Msps80, 15).unwrap();
    assert_eq!(
        r_wb.class,
        SignalClass::WidebandInterferer,
        "wideband report: {r_wb:?}"
    );
}

#[test]
fn test_detect_burst_edge_and_tof_uncertainty() {
    let mut samples = vec![C16::new(10, -10); 256];
    // Smooth rising edge across sample 119 -> 120 -> 121 so interpolation lands sub-sample.
    samples[119] = C16::new(10, 0); // p = 100
    samples[120] = C16::new(100, 0); // p = 10_000 (crosses ~2000 at ~119.2)
    for s in &mut samples[121..180] {
        *s = C16::new(1000, 0); // p = 1_000_000
    }

    let edge = detect_burst_edge(&samples, SdrRate::Msps80, 100).expect("burst must be detected");
    assert_eq!(edge.sample_idx, 119);
    assert!(edge.frac_q16 > 0 && edge.frac_q16 < 65_535);
    assert!(
        edge.uncertainty_ps >= SAMPLE_PERIOD_PS_80MSPS / 8
            && edge.uncertainty_ps <= SAMPLE_PERIOD_PS_80MSPS
    );
    let t_ps = edge_time_ps(&edge, SdrRate::Msps80);
    assert!(
        t_ps > 119 * SAMPLE_PERIOD_PS_80MSPS as u64
            && t_ps < 120 * SAMPLE_PERIOD_PS_80MSPS as u64,
        "unexpected ToF arrival {t_ps} ps"
    );

    // Flat quiet buffer returns None.
    let quiet = vec![C16::new(5, 5); 256];
    assert!(detect_burst_edge(&quiet, SdrRate::Msps80, 100).is_none());
}
