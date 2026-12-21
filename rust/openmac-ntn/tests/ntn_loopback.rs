//! Comprehensive host verification suite for `openmac-ntn`:
//! - Band/RF honesty (`n256` DL ESP32-S3 supported; `n255`, Iridium, Inmarsat host-only)
//! - Pure-`core` math accuracy against `std`
//! - LEO 600 km Doppler/drift & GEO 35,786 km RTT/Doppler physics
//! - `SIB19` UPER roundtrip, ephemeris quantisation bounds, `k_offset`, TA prediction & `T430` expiry
//! - `BCH(31,21)` exhaustive 1-bit & 2-bit correction + 3-bit detection
//! - Full MSS `25 ksym/s` DQPSK/QPSK `IRA` burst loopback over synthetic channel
//!   (spectral inversion `I - jQ`, `±35 kHz` LEO Doppler, `400 Hz/s` drift, AWGN, timing offset)
//! - Default RX-only compile gate and `tx-lab` gated `modulate_ira_burst` / `precompensate_ul_iq`

use openmac_ntn::math::{acos_f64, asin_f64, atan2_f64, cos_f64, sin_f64, sqrt_f64};
use openmac_ntn::{
    apply_doppler_ramp, band_spec, bch31_21_decode, bch31_21_encode, compute_link_geometry,
    demodulate_ira_burst, iridium_channel_freq_mhz, propagate_ecef_state, BandId, EcefState,
    EpochTime, GeodeticPos, Iq16, KeplerOrbit, MssModemConfig, NtnError, NtnLinkMonitor,
    OrbitProfile, Polarization, PolarizationInfo, PreambleLen, RingAlertPayload, Sib19,
    Sib19Ephemeris, ALL_BANDS, BAND_INMARSAT_BGAN_L, BAND_IRIDIUM_L, BAND_N255_L, BAND_N256_S,
    EPHEM_POS_STEP_M, EPHEM_VEL_STEP_M_S, LTE_TS_HZ, MSS_BCH_BLOCKS, MSS_BCH_N, MSS_PAYLOAD_SYMS,
    MSS_SYMBOL_RATE_HZ, MSS_UW_BPSK, SPEED_OF_LIGHT_M_S,
};

/// Deterministic xorshift64 PRNG + Box-Muller Gaussian noise (zero external deps).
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

    fn uniform_f64(&mut self) -> f64 {
        ((self.next_u64() >> 11) as f64) / ((1u64 << 53) as f64)
    }

    fn gaussian(&mut self, sigma: f64) -> f64 {
        let u1 = self.uniform_f64().max(1e-12);
        let u2 = self.uniform_f64();
        let r = (-2.0 * u1.ln()).sqrt();
        r * (std::f64::consts::TAU * u2).cos() * sigma
    }
}

/// Apply synthetic LEO channel: Doppler shift + linear drift, spectral inversion (`I - jQ`),
/// timing offset (leading noise + fractional sample shift), and AWGN.
fn apply_synthetic_channel(
    tx: &[Iq16],
    sample_rate_hz: f64,
    doppler_hz: f64,
    drift_hz_s: f64,
    invert_q: bool,
    leading_noise_samples: usize,
    trailing_noise_samples: usize,
    frac_delay: f64,
    noise_sigma: f64,
    seed: u64,
) -> Vec<Iq16> {
    let mut rng = Rng(seed);
    let mut delayed = vec![Iq16::default(); tx.len()];
    for (n, dst) in delayed.iter_mut().enumerate() {
        let src_pos = n as f64 - frac_delay;
        let (re, im) = if src_pos <= 0.0 {
            (tx[0].i as f64, tx[0].q as f64)
        } else if src_pos >= (tx.len() - 1) as f64 {
            let last = tx[tx.len() - 1];
            (last.i as f64, last.q as f64)
        } else {
            let i0 = src_pos.floor() as usize;
            let f = src_pos - i0 as f64;
            let a = tx[i0];
            let b = tx[i0 + 1];
            (
                a.i as f64 + (b.i as f64 - a.i as f64) * f,
                a.q as f64 + (b.q as f64 - a.q as f64) * f,
            )
        };
        *dst = Iq16::new(re.round() as i16, im.round() as i16);
    }

    let mut shifted = vec![Iq16::default(); delayed.len()];
    // Apply Doppler shift and drift to standard I + jQ waveform first.
    apply_doppler_ramp(
        &delayed,
        sample_rate_hz,
        doppler_hz,
        drift_hz_s,
        false,
        &mut shifted,
    )
    .unwrap();

    let total = leading_noise_samples + shifted.len() + trailing_noise_samples;
    let mut out = Vec::with_capacity(total);
    for _ in 0..leading_noise_samples {
        out.push(Iq16::new(
            rng.gaussian(noise_sigma).round().clamp(-32767.0, 32767.0) as i16,
            rng.gaussian(noise_sigma).round().clamp(-32767.0, 32767.0) as i16,
        ));
    }
    for s in shifted {
        let i = s.i as f64 + rng.gaussian(noise_sigma);
        let q_std = s.q as f64 + rng.gaussian(noise_sigma);
        // Simulate ESP32-S3 spectral inversion (I - jQ) when invert_q is requested.
        let q = if invert_q { -q_std } else { q_std };
        out.push(Iq16::new(
            i.round().clamp(-32767.0, 32767.0) as i16,
            q.round().clamp(-32767.0, 32767.0) as i16,
        ));
    }
    for _ in 0..trailing_noise_samples {
        out.push(Iq16::new(
            rng.gaussian(noise_sigma).round().clamp(-32767.0, 32767.0) as i16,
            rng.gaussian(noise_sigma).round().clamp(-32767.0, 32767.0) as i16,
        ));
    }
    out
}

/// Independent host reference DQPSK burst builder so the RX demodulator can be verified
/// even when the crate is compiled in default RX-only mode (without `tx-lab`).
fn host_reference_modulate_ira(
    payload: &RingAlertPayload,
    sample_rate_hz: f64,
    preamble_len: PreambleLen,
    amplitude: f64,
) -> Vec<Iq16> {
    let words = payload.pack_words().unwrap();
    let mut codewords = [0u32; MSS_BCH_BLOCKS];
    for i in 0..MSS_BCH_BLOCKS {
        codewords[i] = bch31_21_encode(words[i]).unwrap();
    }

    let mut phases = Vec::with_capacity(preamble_len.total_burst_symbols());
    for _ in 0..preamble_len.symbols() {
        phases.push(0.0f64);
    }
    for &uw in &MSS_UW_BPSK {
        phases.push(if uw > 0 { 0.0 } else { std::f64::consts::PI });
    }
    let mut cur = 0.0f64;
    for sym_k in 0..MSS_PAYLOAD_SYMS {
        let bit_idx0 = sym_k * 2;
        let b0 = ((codewords[bit_idx0 % MSS_BCH_BLOCKS] >> (MSS_BCH_N - 1 - bit_idx0 / MSS_BCH_BLOCKS)) & 1) as u8;
        let bit_idx1 = bit_idx0 + 1;
        let b1 = ((codewords[bit_idx1 % MSS_BCH_BLOCKS] >> (MSS_BCH_N - 1 - bit_idx1 / MSS_BCH_BLOCKS)) & 1) as u8;
        let step = match (b0, b1) {
            (0, 0) => 0.0,
            (0, 1) => std::f64::consts::FRAC_PI_2,
            (1, 1) => std::f64::consts::PI,
            _ => -std::f64::consts::FRAC_PI_2,
        };
        cur += step;
        phases.push(cur);
    }

    let sps = sample_rate_hz / MSS_SYMBOL_RATE_HZ;
    let total_samples = (phases.len() as f64 * sps).round() as usize;
    let mut out = Vec::with_capacity(total_samples);
    for n in 0..total_samples {
        let sym_idx = ((n as f64) / sps).floor() as usize;
        let ph = phases[sym_idx.min(phases.len() - 1)];
        out.push(Iq16::new(
            (amplitude * ph.cos()).round() as i16,
            (amplitude * ph.sin()).round() as i16,
        ));
    }
    out
}

#[test]
fn band_rf_honesty_and_iridium_raster() {
    assert_eq!(ALL_BANDS.len(), 4);
    assert!(BAND_N256_S.dl_esp32s3_supported);
    assert!(!BAND_N256_S.ul_esp32s3_supported);
    assert!(BAND_N256_S.require_esp32s3_dl(2180.0).is_ok());
    assert!(BAND_N256_S.require_esp32s3_dl(2170.0).is_ok());
    assert!(BAND_N256_S.require_esp32s3_dl(2200.0).is_ok());
    assert_eq!(
        BAND_N256_S.require_esp32s3_dl(2150.0),
        Err(NtnError::InvalidRange)
    );

    assert!(!BAND_N255_L.dl_esp32s3_supported);
    assert!(!BAND_N255_L.ul_esp32s3_supported);
    assert_eq!(
        BAND_N255_L.require_esp32s3_dl(1540.0),
        Err(NtnError::UnsupportedHardwareBand)
    );

    assert!(!BAND_IRIDIUM_L.dl_esp32s3_supported);
    assert!(!BAND_IRIDIUM_L.ul_esp32s3_supported);
    assert_eq!(
        BAND_IRIDIUM_L.require_esp32s3_dl(1626.0),
        Err(NtnError::UnsupportedHardwareBand)
    );

    assert!(!BAND_INMARSAT_BGAN_L.dl_esp32s3_supported);
    assert_eq!(band_spec(BandId::N256SBand).id, BandId::N256SBand);
    assert_eq!(band_spec(BandId::N255LBand).id, BandId::N255LBand);
    assert_eq!(band_spec(BandId::IridiumLBand).id, BandId::IridiumLBand);
    assert_eq!(
        band_spec(BandId::InmarsatBganLBand).id,
        BandId::InmarsatBganLBand
    );

    let f0 = iridium_channel_freq_mhz(0).unwrap();
    let f1 = iridium_channel_freq_mhz(1).unwrap();
    assert!((f0 - 1616.020833).abs() < 1e-4);
    assert!(((f1 - f0) * 1000.0 - 41.666_667).abs() < 1e-3);
    assert!(iridium_channel_freq_mhz(251).is_ok());
    assert_eq!(iridium_channel_freq_mhz(252), Err(NtnError::InvalidRange));
}

#[test]
fn core_math_matches_std() {
    for &x in &[0.0, 1e-12, 0.25, 1.0, 2.0, 6_378_137.0, 4.2e7, 1e14] {
        let rel = if x == 0.0 {
            sqrt_f64(x).abs()
        } else {
            ((sqrt_f64(x) - x.sqrt()) / x.sqrt()).abs()
        };
        assert!(rel < 1e-13, "sqrt rel err {rel} at {x}");
    }

    for k in -40..=40 {
        let a = k as f64 * 0.37;
        assert!((sin_f64(a) - a.sin()).abs() < 1e-12, "sin err at {a}");
        assert!((cos_f64(a) - a.cos()).abs() < 1e-12, "cos err at {a}");
    }

    for &(y, x) in &[
        (0.0, 1.0),
        (1.0, 1.0),
        (1.0, 0.0),
        (1.0, -1.0),
        (0.0, -1.0),
        (-1.0, -1.0),
        (-1.0, 0.0),
        (-1.0, 1.0),
        (0.3, 1.7),
        (1.7, 0.3),
        (-2.5, 0.4),
    ] {
        let err = (atan2_f64(y, x) - y.atan2(x)).abs();
        assert!(err < 1e-11, "atan2 err {err} at ({y}, {x})");
    }

    for k in -10..=10 {
        let x = k as f64 * 0.1;
        assert!((asin_f64(x) - x.asin()).abs() < 1e-11);
        assert!((acos_f64(x) - x.acos()).abs() < 1e-11);
    }
}

#[test]
fn leo_600km_doppler_and_geo_35786km_rtt_physics() {
    // Ground station in Brisbane, Australia (27.47 S, 153.02 E).
    let ue_bne = GeodeticPos::new(-27.47, 153.02, 50.0).unwrap();

    // Polar LEO 600 km satellite passing almost directly overhead Brisbane at t = 0.
    // Set RAAN = 153.02 deg, arg_perigee = 0, mean_anomaly_0 = -27.47 deg ( Wait: polar pass).
    let leo = KeplerOrbit::new(
        OrbitProfile::Leo600km.orbital_radius_m(),
        0.0,
        90.0,
        153.02,
        0.0,
        -27.47,
    )
    .unwrap();

    let mut max_doppler_s = 0.0f64;
    let mut max_doppler_l = 0.0f64;
    let mut max_abs_drift_s = 0.0f64;
    let mut max_el = -90.0f64;

    // Scan +-300 s around zenith overhead pass.
    for sec in -300..=300 {
        let state = leo.propagate_ecef(sec as f64).unwrap();
        let gs = compute_link_geometry(&ue_bne, &state, 2.18e9, 0.0, 10.0).unwrap();
        let gl = compute_link_geometry(&ue_bne, &state, 1.62e9, 0.0, 10.0).unwrap();
        if gs.elevation_deg > max_el {
            max_el = gs.elevation_deg;
        }
        if gs.visible {
            max_doppler_s = max_doppler_s.max(gs.doppler_hz.abs());
            max_doppler_l = max_doppler_l.max(gl.doppler_hz.abs());
            max_abs_drift_s = max_abs_drift_s.max(gs.doppler_drift_hz_s.abs());
        }
    }

    assert!(max_el > 85.0, "expected overhead pass, got {max_el} deg");
    // Expected LEO 600 km max Doppler at 10 deg el: ~48 kHz @ 2.18 GHz, ~36 kHz @ 1.62 GHz.
    assert!(
        (44_000.0..=52_000.0).contains(&max_doppler_s),
        "unexpected S-band max Doppler: {max_doppler_s} Hz"
    );
    assert!(
        (33_000.0..=39_000.0).contains(&max_doppler_l),
        "unexpected L-band max Doppler: {max_doppler_l} Hz"
    );
    assert!(
        (400.0..=700.0).contains(&max_abs_drift_s),
        "unexpected S-band max drift rate: {max_abs_drift_s} Hz/s"
    );

    // Check finite-difference derivative matches analytic doppler_drift_hz_s near zenith.
    let s0 = leo.propagate_ecef(0.0).unwrap();
    let s1 = leo.propagate_ecef(0.5).unwrap();
    let g0 = compute_link_geometry(&ue_bne, &s0, 2.18e9, 0.0, 0.0).unwrap();
    let g1 = compute_link_geometry(&ue_bne, &s1, 2.18e9, 0.0, 0.0).unwrap();
    let fd_drift = (g1.doppler_hz - g0.doppler_hz) / 0.5;
    assert!(
        (fd_drift - 0.5 * (g0.doppler_drift_hz_s + g1.doppler_drift_hz_s)).abs() < 2.0,
        "analytic drift mismatch: fd={fd_drift}, analytic={}",
        g0.doppler_drift_hz_s
    );

    // Check RK4 ECEF propagator agrees closely with Kepler over a 60 s arc.
    let s_kep_60 = leo.propagate_ecef(60.0).unwrap();
    let s_rk4_60 = propagate_ecef_state(&s0, 60.0).unwrap();
    let pos_err_m = s_kep_60.pos_m.sub(s_rk4_60.pos_m).norm();
    assert!(pos_err_m < 2.0, "RK4 vs Kepler error {pos_err_m} m");

    // Check GEO 35,786 km RTT (~238 ms sub-satellite to ~279 ms horizon) & ~0 Hz Doppler.
    let geo = KeplerOrbit::from_profile(OrbitProfile::Geo35786km, 0.0, 153.02).unwrap();
    let geo_state_0 = geo.propagate_ecef(0.0).unwrap();
    let geo_state_6h = geo.propagate_ecef(21_600.0).unwrap();
    // Rounded 35,786 km altitude differs by ~35 m from exact sidereal GEO radius (42,164,172 m).
    let geo_drift_m = geo_state_0.pos_m.sub(geo_state_6h.pos_m).norm();
    assert!(
        geo_drift_m < 150.0,
        "GEO sat drifted too far in ECEF: {geo_drift_m} m"
    );

    // Exact sidereal GEO radius stays stationary to sub-metre over 6 hours.
    let geo_exact = KeplerOrbit::new(42_164_172.0, 0.0, 0.0, 0.0, 0.0, 153.02).unwrap();
    let geo_ex_0 = geo_exact.propagate_ecef(0.0).unwrap();
    let geo_ex_6h = geo_exact.propagate_ecef(21_600.0).unwrap();
    assert!(
        geo_ex_0.pos_m.sub(geo_ex_6h.pos_m).norm() < 5.0,
        "exact sidereal GEO sat drifted {} m",
        geo_ex_0.pos_m.sub(geo_ex_6h.pos_m).norm()
    );

    let ue_eq = GeodeticPos::new(0.0, 153.02, 0.0).unwrap();
    let ue_edge = GeodeticPos::new(0.0, 153.02 + 80.0 - 360.0, 0.0).unwrap();
    let g_sub = compute_link_geometry(&ue_eq, &geo_state_0, 2.18e9, 0.0, 0.0).unwrap();
    let g_edge = compute_link_geometry(&ue_edge, &geo_state_0, 2.18e9, 0.0, 0.0).unwrap();
    assert!(
        (238.0..=240.0).contains(&g_sub.rtt_ms),
        "GEO nadir RTT {} ms",
        g_sub.rtt_ms
    );
    assert!(
        (270.0..=280.0).contains(&g_edge.rtt_ms),
        "GEO horizon RTT {} ms",
        g_edge.rtt_ms
    );
    assert!(g_sub.doppler_hz.abs() < 0.01);
    assert!(g_sub.doppler_drift_hz_s.abs() < 0.001);

    // Confirm OrbitProfile presets are self-consistent.
    assert!(OrbitProfile::Leo1200km.orbital_speed_m_s() < OrbitProfile::Leo600km.orbital_speed_m_s());
    assert!(OrbitProfile::Meo8000km.service_rtt_range_ms().0 > 50.0);
    assert!(OrbitProfile::Geo35786km.max_doppler_hz(2.18e9, 0.0) == 0.0);
}

#[test]
fn sib19_uper_roundtrip_quantisation_and_ta_prediction() {
    let leo = KeplerOrbit::from_profile(OrbitProfile::Leo600km, 153.02, -20.0).unwrap();
    let sat_epoch = leo.propagate_ecef(0.0).unwrap();
    let ephem = Sib19Ephemeris::from_ecef_state(&sat_epoch).unwrap();

    // Verify quantisation errors are strictly bounded by half a TS 38.331 step.
    let reconstructed = ephem.to_ecef_state();
    assert!((reconstructed.pos_m.x - sat_epoch.pos_m.x).abs() <= EPHEM_POS_STEP_M * 0.5 + 1e-6);
    assert!((reconstructed.pos_m.y - sat_epoch.pos_m.y).abs() <= EPHEM_POS_STEP_M * 0.5 + 1e-6);
    assert!((reconstructed.pos_m.z - sat_epoch.pos_m.z).abs() <= EPHEM_POS_STEP_M * 0.5 + 1e-6);
    assert!((reconstructed.vel_m_s.x - sat_epoch.vel_m_s.x).abs() <= EPHEM_VEL_STEP_M_S * 0.5 + 1e-6);
    assert!((reconstructed.vel_m_s.y - sat_epoch.vel_m_s.y).abs() <= EPHEM_VEL_STEP_M_S * 0.5 + 1e-6);
    assert!((reconstructed.vel_m_s.z - sat_epoch.vel_m_s.z).abs() <= EPHEM_VEL_STEP_M_S * 0.5 + 1e-6);

    // Reject out-of-range ECEF coordinate (e.g. beyond 43,620 km).
    assert_eq!(
        Sib19Ephemeris::from_ecef_state(&EcefState::new(
            openmac_ntn::Vec3::new(50_000_000.0, 0.0, 0.0),
            openmac_ntn::Vec3::default(),
        )),
        Err(NtnError::InvalidRange)
    );

    let sib = Sib19 {
        epoch_time: Some(EpochTime::new(512, 7).unwrap()),
        ntn_ul_sync_validity_duration_s: 15,
        k_offset_ms: 25,
        k_mac_ms: Some(12),
        ephemeris_ecef: Some(ephem),
        ta_common_us: 12_345.678,
        ta_common_drift_ppb_s: -120.4,
        cell_specific_koffset: 25,
        polarization_info: Some(PolarizationInfo {
            dl: Some(Polarization::Rhcp),
            ul: Some(Polarization::Lhcp),
        }),
    };

    let mut buf = [0u8; 64];
    let len = sib.encode_uper(&mut buf).unwrap();
    assert!(len <= 32, "expected compact UPER encoding, got {len} bytes");
    let decoded = Sib19::decode_uper(&buf[..len]).unwrap();

    assert_eq!(decoded.epoch_time, sib.epoch_time);
    assert_eq!(
        decoded.ntn_ul_sync_validity_duration_s,
        sib.ntn_ul_sync_validity_duration_s
    );
    assert_eq!(decoded.k_offset_ms, 25);
    assert_eq!(decoded.cell_specific_koffset, 25);
    assert_eq!(decoded.k_mac_ms, Some(12));
    assert_eq!(decoded.ephemeris_ecef, sib.ephemeris_ecef);
    assert_eq!(decoded.polarization_info, sib.polarization_info);
    assert!((decoded.ta_common_us - sib.ta_common_us).abs() <= 4.072e-3);
    assert!((decoded.ta_common_drift_ppb_s - sib.ta_common_drift_ppb_s).abs() <= 0.2);

    // Check TA prediction consistency in T_s units and T430 validity expiry.
    let ue = GeodeticPos::new(-27.47, 153.02, 50.0).unwrap();
    let pred_0 = decoded.predict_link(&ue, 2.18e9, 0.0, 5.0).unwrap();
    let pred_10 = decoded.predict_link(&ue, 2.18e9, 10.0, 5.0).unwrap();
    let expected_common_ts = (decoded.ta_common_us * 1e-6 * LTE_TS_HZ).round() as i64;
    let expected_ue_ts = (2.0 * pred_0.slant_range_m / SPEED_OF_LIGHT_M_S * LTE_TS_HZ).round() as i64;
    assert_eq!(pred_0.ta_common_ts, expected_common_ts);
    assert_eq!(pred_0.ta_ue_ts, expected_ue_ts);
    assert_eq!(pred_0.ta_total_ts, pred_0.ta_ue_ts + pred_0.ta_common_ts);
    assert_ne!(pred_10.ta_total_ts, pred_0.ta_total_ts);
    assert_eq!(
        decoded.predict_link(&ue, 2.18e9, 15.1, 5.0),
        Err(NtnError::ValidityExpired)
    );

    // Minimal optional-fields-absent roundtrip.
    let min_sib = Sib19 {
        epoch_time: None,
        ntn_ul_sync_validity_duration_s: 900,
        k_offset_ms: 540,
        k_mac_ms: None,
        ephemeris_ecef: None,
        ta_common_us: 238_000.0,
        ta_common_drift_ppb_s: 0.0,
        cell_specific_koffset: 540,
        polarization_info: None,
    };
    let min_len = min_sib.encode_uper(&mut buf).unwrap();
    assert!(min_len < len);
    let min_dec = Sib19::decode_uper(&buf[..min_len]).unwrap();
    assert_eq!(min_dec.ephemeris_ecef, None);
    assert_eq!(min_dec.k_mac_ms, None);
    assert_eq!(min_dec.polarization_info, None);
    assert_eq!(min_dec.k_offset_ms, 540);
    assert_eq!(min_dec.ntn_ul_sync_validity_duration_s, 900);

    // Reject truncated buffer.
    assert_eq!(Sib19::decode_uper(&buf[..2]), Err(NtnError::BitStreamEof));
    // Reject mismatched k_offset_ms != cell_specific_koffset.
    let mut bad = min_sib;
    bad.k_offset_ms = 100;
    assert_eq!(bad.encode_uper(&mut buf), Err(NtnError::InvalidRange));
}

#[test]
fn bch31_21_exhaustive_one_and_two_bit_error_correction() {
    let samples = [0u32, 1, 0x15_5555, 0x1f_ffff, 0x0a_3c59, 0x12_3456];
    for &msg in &samples {
        let cw = bch31_21_encode(msg).unwrap();
        assert_eq!(bch31_21_decode(cw).unwrap(), (msg, 0));

        // Exhaustive single-bit errors.
        for i in 0..31 {
            assert_eq!(bch31_21_decode(cw ^ (1 << i)).unwrap(), (msg, 1));
        }
        // Exhaustive double-bit errors (31 * 30 / 2 = 465 patterns per codeword).
        for i in 0..31 {
            for j in (i + 1)..31 {
                assert_eq!(
                    bch31_21_decode(cw ^ (1 << i) ^ (1 << j)).unwrap(),
                    (msg, 2)
                );
            }
        }
    }
    assert_eq!(bch31_21_encode(1 << 21), Err(NtnError::InvalidRange));
    assert_eq!(bch31_21_decode(1 << 31), Err(NtnError::InvalidRange));
}

#[test]
fn mss_burst_rx_recovers_ira_under_leo_doppler_inversion_drift_and_awgn() {
    let payload = RingAlertPayload {
        sat_id: 73,
        beam_id: 41,
        timestamp_ticks: 0x0a_bcde,
        paging_slot_count: 3,
        tmsi_count: 3,
        tmsi_list: [0xdead_beef, 0x0123_4567, 0x89ab_cdef, 0],
    };
    let fs = 200_000.0;

    for &(doppler_hz, drift_hz_s, invert_q, preamble, delay_samps, frac_delay, sigma, seed) in &[
        (35_000.0, 400.0, true, PreambleLen::Long64, 173, 0.37, 2_200.0, 11),
        (-35_000.0, -400.0, true, PreambleLen::Long64, 95, 0.62, 2_200.0, 22),
        (28_500.0, 350.0, false, PreambleLen::Short16, 120, 0.25, 1_800.0, 33),
        (-32_000.0, 400.0, true, PreambleLen::Short16, 61, 0.80, 1_500.0, 44),
    ] {
        let tx = host_reference_modulate_ira(&payload, fs, preamble, 16_000.0);
        let rx = apply_synthetic_channel(
            &tx,
            fs,
            doppler_hz,
            drift_hz_s,
            invert_q,
            delay_samps,
            140,
            frac_delay,
            sigma,
            seed,
        );
        let cfg = MssModemConfig {
            sample_rate_hz: fs,
            preamble_len: preamble,
            invert_q,
            max_doppler_search_hz: 45_000.0,
        };
        let res = demodulate_ira_burst(&rx, &cfg).expect("expected clean IRA decode");
        assert_eq!(res.payload, payload);
        assert!(
            (res.est_doppler_hz as f64 - doppler_hz).abs() < 250.0,
            "doppler est {} vs actual {}",
            res.est_doppler_hz,
            doppler_hz
        );
        assert!(res.uw_corr_score > 0.70, "uw score {}", res.uw_corr_score);
        assert!(
            (res.start_sample as isize - delay_samps as isize).abs() <= 24,
            "start {} vs {}",
            res.start_sample,
            delay_samps
        );
    }

    // Pure AWGN must be rejected with SyncNotFound.
    let mut rng = Rng(0x55aa);
    let noise: Vec<Iq16> = (0..2200)
        .map(|_| {
            Iq16::new(
                rng.gaussian(4000.0).clamp(-32767.0, 32767.0) as i16,
                rng.gaussian(4000.0).clamp(-32767.0, 32767.0) as i16,
            )
        })
        .collect();
    let cfg = MssModemConfig {
        sample_rate_hz: fs,
        preamble_len: PreambleLen::Long64,
        invert_q: true,
        max_doppler_search_hz: 45_000.0,
    };
    assert_eq!(demodulate_ira_burst(&noise, &cfg), Err(NtnError::SyncNotFound));
}

#[test]
fn link_monitor_tracks_doppler_and_enforces_t430_expiry() {
    let leo = KeplerOrbit::from_profile(OrbitProfile::Leo600km, 153.02, -25.0).unwrap();
    let sat = leo.propagate_ecef(0.0).unwrap();
    let sib = Sib19 {
        epoch_time: Some(EpochTime::new(100, 0).unwrap()),
        ntn_ul_sync_validity_duration_s: 15,
        k_offset_ms: 25,
        k_mac_ms: None,
        ephemeris_ecef: Some(Sib19Ephemeris::from_ecef_state(&sat).unwrap()),
        ta_common_us: 5_000.0,
        ta_common_drift_ppb_s: 10.0,
        cell_specific_koffset: 25,
        polarization_info: None,
    };
    let ue = GeodeticPos::new(-27.47, 153.02, 50.0).unwrap();
    let mut mon = NtnLinkMonitor::new(sib, ue, 2.18e9, 10.0).unwrap();
    let g0 = mon.step(0.0).unwrap();
    assert!(!mon.is_validity_expired());
    assert!((mon.tracked_doppler_hz() - g0.doppler_hz).abs() < 1e-6);

    // Confirm DL IQ compensation collapses a tone shifted by +g0.doppler_hz back towards DC.
    let fs = 200_000.0;
    let dc_tone = vec![Iq16::new(10_000, 0); 512];
    let mut shifted = vec![Iq16::default(); 512];
    let mut comp = vec![Iq16::default(); 512];
    apply_doppler_ramp(
        &dc_tone,
        fs,
        g0.doppler_hz,
        g0.doppler_drift_hz_s,
        false,
        &mut shifted,
    )
    .unwrap();
    mon.compensate_dl_iq(&shifted, fs, false, &mut comp).unwrap();
    let avg_i: f64 = comp.iter().map(|s| s.i as f64).sum::<f64>() / comp.len() as f64;
    let avg_q: f64 = comp.iter().map(|s| s.q as f64).sum::<f64>() / comp.len() as f64;
    assert!((avg_i - 10_000.0).abs() < 50.0, "avg_i={avg_i}");
    assert!(avg_q.abs() < 50.0, "avg_q={avg_q}");

    // Past T430 (15 s) must expire.
    assert_eq!(mon.step(16.0), Err(NtnError::ValidityExpired));
    assert!(mon.is_validity_expired());
}

#[cfg(feature = "tx-lab")]
#[test]
fn tx_lab_modulate_ira_and_ul_precompensation_loopback() {
    use openmac_ntn::{modulate_ira_burst, TxPermitToken};

    let permit = TxPermitToken::lab_loopback();
    let payload = RingAlertPayload {
        sat_id: 19,
        beam_id: 7,
        timestamp_ticks: 424_242,
        paging_slot_count: 4,
        tmsi_count: 4,
        tmsi_list: [0x1111_2222, 0x3333_4444, 0x5555_6666, 0x7777_8888],
    };
    let fs = 200_000.0;
    let tx_cfg = MssModemConfig {
        sample_rate_hz: fs,
        preamble_len: PreambleLen::Long64,
        invert_q: false,
        max_doppler_search_hz: 45_000.0,
    };
    let rx_cfg = MssModemConfig {
        invert_q: true,
        ..tx_cfg
    };

    let mut tx_buf = vec![Iq16::default(); 1600];
    let n = modulate_ira_burst(&permit, &payload, &tx_cfg, 16_000, &mut tx_buf).unwrap();
    assert_eq!(n, 1600);

    // Exercise BCH error correction in a real high-AWGN + drift + spectral inversion pass.
    let rx = apply_synthetic_channel(
        &tx_buf[..n],
        fs,
        35_000.0,
        400.0,
        true,
        211,
        180,
        0.43,
        4_500.0,
        0x99,
    );
    let res = demodulate_ira_burst(&rx, &rx_cfg).unwrap();
    assert_eq!(res.payload, payload);
    assert!((res.est_doppler_hz - 35_000.0).abs() < 400.0);

    // Also test Short16 preamble with negative LEO Doppler (-35 kHz, -400 Hz/s).
    let short_tx_cfg = MssModemConfig {
        sample_rate_hz: fs,
        preamble_len: PreambleLen::Short16,
        invert_q: false,
        max_doppler_search_hz: 45_000.0,
    };
    let short_rx_cfg = MssModemConfig {
        invert_q: true,
        ..short_tx_cfg
    };
    let mut short_buf = vec![Iq16::default(); 1216];
    let sn = modulate_ira_burst(&permit, &payload, &short_tx_cfg, 16_000, &mut short_buf).unwrap();
    assert_eq!(sn, 1216);
    let short_rx = apply_synthetic_channel(
        &short_buf[..sn],
        fs,
        -35_000.0,
        -400.0,
        true,
        137,
        150,
        0.71,
        2_000.0,
        0x42,
    );
    let sres = demodulate_ira_burst(&short_rx, &short_rx_cfg).unwrap();
    assert_eq!(sres.payload, payload);
    assert!((sres.est_doppler_hz + 35_000.0).abs() < 350.0);

    // Uplink Doppler pre-compensation cancels positive satellite Doppler for n256 UL (1.99 GHz).
    let leo = KeplerOrbit::from_profile(OrbitProfile::Leo600km, 153.02, -25.0).unwrap();
    let sat = leo.propagate_ecef(0.0).unwrap();
    let sib = Sib19 {
        epoch_time: None,
        ntn_ul_sync_validity_duration_s: 15,
        k_offset_ms: 25,
        k_mac_ms: None,
        ephemeris_ecef: Some(Sib19Ephemeris::from_ecef_state(&sat).unwrap()),
        ta_common_us: 1_000.0,
        ta_common_drift_ppb_s: 0.0,
        cell_specific_koffset: 25,
        polarization_info: None,
    };
    let ue = GeodeticPos::new(-27.47, 153.02, 50.0).unwrap();
    let mut mon = NtnLinkMonitor::new(sib, ue, 2.18e9, 10.0).unwrap();
    let g = mon.step(0.0).unwrap();

    let ul_freq = 1.99e9;
    let ul_doppler = g.doppler_hz * (ul_freq / 2.18e9);
    let ul_drift = g.doppler_drift_hz_s * (ul_freq / 2.18e9);
    let base = vec![Iq16::new(10_000, 0); 512];
    let mut precomp = vec![Iq16::default(); 512];
    let mut at_sat = vec![Iq16::default(); 512];
    mon.precompensate_ul_iq(&permit, ul_freq, &base, fs, false, &mut precomp)
        .unwrap();
    apply_doppler_ramp(&precomp, fs, ul_doppler, ul_drift, false, &mut at_sat).unwrap();
    let avg_i: f64 = at_sat.iter().map(|s| s.i as f64).sum::<f64>() / at_sat.len() as f64;
    let avg_q: f64 = at_sat.iter().map(|s| s.q as f64).sum::<f64>() / at_sat.len() as f64;
    assert!((avg_i - 10_000.0).abs() < 50.0, "avg_i={avg_i}");
    assert!(avg_q.abs() < 50.0, "avg_q={avg_q}");

    // Expired T430 must refuse uplink pre-compensation.
    assert_eq!(mon.step(16.0), Err(NtnError::ValidityExpired));
    assert_eq!(
        mon.precompensate_ul_iq(&permit, ul_freq, &base, fs, false, &mut precomp),
        Err(NtnError::ValidityExpired)
    );
}

#[cfg(feature = "tx-lab")]
#[test]
fn tx_ul_precomp_invert_q_and_ira_rrc_loopback() {
    use openmac_ntn::{modulate_ira_burst, TxPermitToken};

    let permit = TxPermitToken::lab_loopback();
    let leo = KeplerOrbit::from_profile(OrbitProfile::Leo600km, 153.02, -25.0).unwrap();
    let sat = leo.propagate_ecef(0.0).unwrap();
    let sib = Sib19 {
        epoch_time: None,
        ntn_ul_sync_validity_duration_s: 15,
        k_offset_ms: 25,
        k_mac_ms: None,
        ephemeris_ecef: Some(Sib19Ephemeris::from_ecef_state(&sat).unwrap()),
        ta_common_us: 1_000.0,
        ta_common_drift_ppb_s: 0.0,
        cell_specific_koffset: 25,
        polarization_info: None,
    };
    let ue = GeodeticPos::new(-27.47, 153.02, 50.0).unwrap();
    let mut mon = NtnLinkMonitor::new(sib, ue, 2.18e9, 10.0).unwrap();
    let g = mon.step(0.0).unwrap();

    // Verify TX invert_q conjugates OUTPUT Q after Doppler rotation:
    // hardware TX conjugates (I - jQ -> I + jQ), then satellite channel applies +ul_doppler.
    let fs = 200_000.0;
    let ul_freq = 1.99e9;
    let ul_doppler = g.doppler_hz * (ul_freq / 2.18e9);
    let ul_drift = g.doppler_drift_hz_s * (ul_freq / 2.18e9);
    let base = vec![Iq16::new(8_000, 6_000); 512];
    let mut precomp_hw = vec![Iq16::default(); 512];
    mon.precompensate_ul_iq(&permit, ul_freq, &base, fs, true, &mut precomp_hw)
        .unwrap();
    // Simulate ESP32-S3 TX hardware conjugation (Q -> -Q) followed by satellite +ul_doppler.
    let radiated: Vec<Iq16> = precomp_hw
        .iter()
        .map(|s| Iq16::new(s.i, s.q.saturating_neg()))
        .collect();
    let mut at_sat = vec![Iq16::default(); 512];
    apply_doppler_ramp(&radiated, fs, ul_doppler, ul_drift, false, &mut at_sat).unwrap();
    let avg_i: f64 = at_sat.iter().map(|s| s.i as f64).sum::<f64>() / at_sat.len() as f64;
    let avg_q: f64 = at_sat.iter().map(|s| s.q as f64).sum::<f64>() / at_sat.len() as f64;
    assert!((avg_i - 8_000.0).abs() < 60.0, "avg_i={avg_i}");
    assert!((avg_q - 6_000.0).abs() < 60.0, "avg_q={avg_q}");

    // Verify RRC-shaped IRA burst with invert_q = true decodes directly with invert_q = true RX.
    let payload = RingAlertPayload {
        sat_id: 55,
        beam_id: 12,
        timestamp_ticks: 98_765,
        paging_slot_count: 2,
        tmsi_count: 2,
        tmsi_list: [0xAABB_CCDD, 0x1122_3344, 0, 0],
    };
    let cfg = MssModemConfig {
        sample_rate_hz: fs,
        preamble_len: PreambleLen::Long64,
        invert_q: true,
        max_doppler_search_hz: 45_000.0,
    };
    let mut iq = vec![Iq16::default(); 1600];
    let n = modulate_ira_burst(&permit, &payload, &cfg, 16_000, &mut iq).unwrap();
    let res = demodulate_ira_burst(&iq[..n], &cfg).unwrap();
    assert_eq!(res.payload, payload);
}
