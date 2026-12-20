//! Host unit and integration tests for `openmac_sdr::{lte_tables, lte_scan, ctdo}`.
//!
//! Uses an independent `f64` 3GPP TS 36.211 waveform generator (normal CP, FDD/TDD,
//! arbitrary CFO, DC offset, and AWGN) to avoid circular testing against the
//! `core`-only fixed-point receiver code.

use core::f64::consts::PI;

use openmac_sdr::ctdo::{
    drift_correction_us_per_sec_x1000, CtdoConfig, CtdoLockState, CtdoState, CTDO_MAX_CORR_PPB,
    CTDO_NVS_RECORD_LEN,
};
use openmac_sdr::lte_scan::{
    atan2_q16, decode_sss_factored, estimate_xtal_ppb, isqrt_u64, log10_db_x10,
    resample_2m_to_1p92m, scan_lte_1p92m, scan_lte_burst, LteCellObservation,
};
use openmac_sdr::lte_tables::{
    band_for_freq_mhz, earfcn_to_khz, earfcn_to_mhz, generate_sss, khz_to_earfcn, mhz_to_earfcn,
    pss_root_u, sin_cos_q15, sss_m0_m1, LteBand, LteDuplex, C_TILDE, FDD_SSS_TO_PSS_OFFSET,
    LTE_BANDS, NID1_COUNT, NID2_COUNT, PSS_FFT_LEN, PSS_FREQ_Q15, PSS_SUBCARRIERS, PSS_TD_Q15,
    SAMPLE_RATE_1P92M_HZ, SSS_M0_M1, S_TILDE, TDD_SSS_TO_PSS_OFFSET, Z_TILDE,
};
use openmac_sdr::{IqSample, SdrError, SdrRate};

/// Deterministic xorshift64 PRNG so tests are 100% reproducible.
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

    fn next_f64(&mut self) -> f64 {
        ((self.next_u64() >> 11) as f64) / ((1u64 << 53) as f64)
    }

    /// Approximate standard normal N(0, 1) via Box-Muller transform.
    fn next_gauss_pair(&mut self) -> (f64, f64) {
        let u1 = self.next_f64().max(1e-12);
        let u2 = self.next_f64();
        let r = (-2.0 * u1.ln()).sqrt();
        let theta = 2.0 * PI * u2;
        (r * theta.cos(), r * theta.sin())
    }
}

/// Independent textbook 3GPP TS 36.211 §6.11.1.1 PSS frequency sequence (`f64`).
fn ref_pss_freq_f64(nid2: u8) -> [(f64, f64); PSS_SUBCARRIERS] {
    let u = [25.0, 29.0, 34.0][nid2 as usize];
    let mut out = [(0.0, 0.0); PSS_SUBCARRIERS];
    for n in 0..PSS_SUBCARRIERS {
        let nf = n as f64;
        let phase = if n <= 30 {
            -PI * u * nf * (nf + 1.0) / 63.0
        } else {
            -PI * u * (nf + 1.0) * (nf + 2.0) / 63.0
        };
        out[n] = (phase.cos(), phase.sin());
    }
    out
}

/// Place 62 active subcarriers around DC into a 128-point IDFT (`f64`, unit energy/bin).
fn ofdm_sym_from_62(sub: &[(f64, f64); PSS_SUBCARRIERS], n_fft: usize) -> Vec<(f64, f64)> {
    let mut spectrum = vec![(0.0, 0.0); n_fft];
    for n in 0..31 {
        // Negative subcarriers -31..-1 sit at n_fft-31..n_fft.
        spectrum[n_fft - 31 + n] = sub[n];
    }
    for n in 31..62 {
        // Positive subcarriers +1..+31 sit at 1..=31.
        spectrum[n - 30] = sub[n];
    }
    let mut td = vec![(0.0, 0.0); n_fft];
    for t in 0..n_fft {
        let mut sr = 0.0;
        let mut si = 0.0;
        for (k, &(xr, xi)) in spectrum.iter().enumerate() {
            if xr == 0.0 && xi == 0.0 {
                continue;
            }
            let ang = 2.0 * PI * (k as f64) * (t as f64) / (n_fft as f64);
            let c = ang.cos();
            let s = ang.sin();
            sr += xr * c - xi * s;
            si += xr * s + xi * c;
        }
        td[t] = (sr / (n_fft as f64), si / (n_fft as f64));
    }
    td
}

/// Synthesise a complex LTE burst containing SSS + PSS with normal CP, CFO, DC, and AWGN.
#[allow(clippy::too_many_arguments)]
fn synth_lte_burst(
    pci: u16,
    subframe: u8,
    duplex: LteDuplex,
    sample_rate_hz: f64,
    total_samples: usize,
    pss_start_idx: usize,
    cfo_hz: f64,
    signal_amp: f64,
    noise_std: f64,
    dc_offset: (f64, f64),
    carrier_phase_rad: f64,
    seed: u64,
) -> Vec<IqSample> {
    let nid1 = (pci / 3) as u8;
    let nid2 = (pci % 3) as u8;
    let n_fft = ((sample_rate_hz / 15_000.0).round()) as usize;
    let cp_other = ((9.0 * sample_rate_hz) / 1_920_000.0).round() as usize;
    let cp_sym0 = ((10.0 * sample_rate_hz) / 1_920_000.0).round() as usize;
    let sss_to_pss = match duplex {
        LteDuplex::Fdd => n_fft + cp_other,
        LteDuplex::Tdd => n_fft + (cp_sym0 + n_fft) + (cp_other + n_fft) + cp_other,
    };
    let sss_start_idx = pss_start_idx - sss_to_pss;

    let pss_f = ref_pss_freq_f64(nid2);
    let pss_td = ofdm_sym_from_62(&pss_f, n_fft);
    let sss_bits = generate_sss(nid1, nid2, subframe).expect("valid SSS inputs");
    let mut sss_f = [(0.0, 0.0); PSS_SUBCARRIERS];
    for k in 0..PSS_SUBCARRIERS {
        sss_f[k] = (sss_bits[k] as f64, 0.0);
    }
    let sss_td = ofdm_sym_from_62(&sss_f, n_fft);

    // Scale OFDM symbol peak to desired amplitude independent of FFT size.
    let pss_peak = pss_td
        .iter()
        .map(|&(r, i)| (r * r + i * i).sqrt())
        .fold(0.0f64, f64::max)
        .max(1e-9);
    let norm_gain = signal_amp / pss_peak;
    let mut buf = vec![(0.0f64, 0.0f64); total_samples];

    // Write SSS with normal CP (symbol 5 in FDD or slot 1 sym 6 in TDD -> CP = cp_other).
    for i in 0..cp_other {
        let src = sss_td[n_fft - cp_other + i];
        let dst = sss_start_idx - cp_other + i;
        buf[dst] = (src.0 * norm_gain, src.1 * norm_gain);
    }
    for i in 0..n_fft {
        buf[sss_start_idx + i] = (sss_td[i].0 * norm_gain, sss_td[i].1 * norm_gain);
    }

    // Write PSS with normal CP (symbol 6 in FDD or slot 2 sym 2 in TDD -> CP = cp_other).
    for i in 0..cp_other {
        let src = pss_td[n_fft - cp_other + i];
        let dst = pss_start_idx - cp_other + i;
        buf[dst] = (src.0 * norm_gain, src.1 * norm_gain);
    }
    for i in 0..n_fft {
        buf[pss_start_idx + i] = (pss_td[i].0 * norm_gain, pss_td[i].1 * norm_gain);
    }

    // Apply constant RF phase, CFO, DC offset, and complex AWGN.
    let mut rng = Rng(seed);
    let mut out = Vec::with_capacity(total_samples);
    for (t, (sr, si)) in buf.into_iter().enumerate() {
        let theta = carrier_phase_rad + 2.0 * PI * cfo_hz * (t as f64) / sample_rate_hz;
        let c = theta.cos();
        let s = theta.sin();
        let rr = sr * c - si * s + dc_offset.0;
        let ri = sr * s + si * c + dc_offset.1;
        let (nr, ni) = rng.next_gauss_pair();
        let i_val = (rr + nr * noise_std).round().clamp(-512.0, 511.0) as i16;
        let q_val = (ri + ni * noise_std).round().clamp(-512.0, 511.0) as i16;
        out.push(IqSample {
            i: i_val,
            q: q_val,
            gain: 20,
        });
    }
    out
}

fn make_obs(pci: u16, rf_mhz: u32, xtal_ppb: i32, snr_db_x10: i16, pss_idx: usize, anchor: u32) -> LteCellObservation {
    LteCellObservation {
        rf_mhz,
        band: band_for_freq_mhz(rf_mhz),
        pci,
        nid1: (pci / 3) as u8,
        nid2: (pci % 3) as u8,
        subframe: 0,
        duplex: LteDuplex::Fdd,
        snr_db_x10,
        power_db_x10: -180,
        cfo_hz: (-(xtal_ppb as i64) * (rf_mhz as i64) / 1_000) as i32,
        xtal_ppb,
        pss_sample_idx: pss_idx,
        ccount_anchor: anchor,
        pss_corr_x10k: 8_500,
        sss_corr_x10k: 9_000,
    }
}

#[test]
fn pss_tables_match_3gpp_f64() {
    assert_eq!(pss_root_u(0), Some(25));
    assert_eq!(pss_root_u(1), Some(29));
    assert_eq!(pss_root_u(2), Some(34));
    assert_eq!(pss_root_u(3), None);

    for nid2 in 0..NID2_COUNT {
        let ref_f = ref_pss_freq_f64(nid2 as u8);
        for n in 0..PSS_SUBCARRIERS {
            let q = PSS_FREQ_Q15[nid2][n];
            let err_r = (q.re as f64 / 32_767.0 - ref_f[n].0).abs();
            let err_i = (q.im as f64 / 32_767.0 - ref_f[n].1).abs();
            assert!(err_r < 2e-4 && err_i < 2e-4, "PSS freq mismatch nid2={nid2} n={n}");
        }

        // Even symmetry: d_u(n) == d_u(61 - n) within Q15 rounding.
        for n in 0..31 {
            let a = PSS_FREQ_Q15[nid2][n];
            let b = PSS_FREQ_Q15[nid2][61 - n];
            assert!((a.re - b.re).abs() <= 2 && (a.im - b.im).abs() <= 2);
        }

        // Time-domain template matches IDFT / 16 and has zero DC mean.
        let td_ref = ofdm_sym_from_62(&ref_f, PSS_FFT_LEN);
        let mut sum_re = 0i64;
        let mut sum_im = 0i64;
        for t in 0..PSS_FFT_LEN {
            let q = PSS_TD_Q15[nid2][t];
            sum_re += q.re as i64;
            sum_im += q.im as i64;
            // td_ref is (1/128) * sum; our table is (1/16) * sum = 8 * td_ref.
            let exp_re = td_ref[t].0 * 8.0 * 32_768.0;
            let exp_im = td_ref[t].1 * 8.0 * 32_768.0;
            assert!(
                (q.re as f64 - exp_re).abs() < 12.0 && (q.im as f64 - exp_im).abs() < 12.0,
                "PSS TD mismatch nid2={nid2} t={t}: got ({}, {}) vs ({exp_re:.1}, {exp_im:.1})",
                q.re,
                q.im
            );
        }
        assert!(sum_re.abs() <= 16 && sum_im.abs() <= 16, "PSS TD mean must be ~0");
    }
}

#[test]
fn sss_tables_match_3gpp_and_all_168_unique() {
    // Balanced length-31 m-sequences each sum to -1.
    assert_eq!(S_TILDE.iter().map(|&v| v as i32).sum::<i32>(), -1);
    assert_eq!(C_TILDE.iter().map(|&v| v as i32).sum::<i32>(), -1);
    assert_eq!(Z_TILDE.iter().map(|&v| v as i32).sum::<i32>(), -1);

    // Every (m0, m1) pair for N_ID^(1) in 0..=167 is distinct with 0 <= m0 < m1 <= 30.
    let mut seen = std::collections::BTreeSet::new();
    for nid1 in 0..NID1_COUNT {
        let pair = sss_m0_m1(nid1 as u8).unwrap();
        assert_eq!(pair, SSS_M0_M1[nid1]);
        assert!(pair.0 < pair.1 && pair.1 <= 30);
        assert!(seen.insert(pair), "duplicate (m0, m1) at nid1={nid1}");
    }
    assert_eq!(sss_m0_m1(168), None);
    assert_eq!(sss_m0_m1(0), Some((0, 1)));
    assert_eq!(sss_m0_m1(29), Some((29, 30)));
    assert_eq!(sss_m0_m1(30), Some((0, 2)));
    assert_eq!(sss_m0_m1(167), Some((2, 9)));

    // Validation bounds on generate_sss.
    assert_eq!(generate_sss(168, 0, 0), None);
    assert_eq!(generate_sss(0, 3, 0), None);
    assert_eq!(generate_sss(0, 0, 1), None);
    assert!(generate_sss(0, 0, 0).is_some());
    assert!(generate_sss(167, 2, 5).is_some());
}

#[test]
fn trig_and_log_helpers_accurate() {
    for p in 0..=u16::MAX {
        let (s, c) = sin_cos_q15(p);
        let theta = 2.0 * PI * (p as f64) / 65_536.0;
        let es = (32_767.0 * theta.sin()).round() as i32;
        let ec = (32_767.0 * theta.cos()).round() as i32;
        assert!((s as i32 - es).abs() <= 2, "sin err at {p}");
        assert!((c as i32 - ec).abs() <= 2, "cos err at {p}");
    }

    // Check atan2_q16 across full circle.
    for deg in (-179..=180).step_by(3) {
        let rad = (deg as f64) * PI / 180.0;
        let x = (100_000.0 * rad.cos()).round() as i64;
        let y = (100_000.0 * rad.sin()).round() as i64;
        let got = atan2_q16(y, x) as i32;
        let exp = (rad * 32_768.0 / PI).round() as i32;
        let mut diff = (got - exp).abs();
        if diff > 32_768 {
            diff = 65_536 - diff;
        }
        assert!(diff <= 2, "atan2 err at {deg} deg: got {got}, exp {exp}");
    }

    assert_eq!(isqrt_u64(0), 0);
    assert_eq!(isqrt_u64(1), 1);
    assert_eq!(isqrt_u64(144), 12);
    assert_eq!(isqrt_u64(143), 11);
    assert_eq!(log10_db_x10(100, 1), 200);
    assert_eq!(log10_db_x10(1, 100), -200);
    assert_eq!(log10_db_x10(1, 1), 0);
    assert!((log10_db_x10(2, 1) - 30).abs() <= 1);
    assert!((log10_db_x10(10, 1) - 100).abs() <= 1);
}

#[test]
fn band_table_and_earfcn_roundtrip() {
    assert_eq!(LTE_BANDS.len(), 6);
    assert!(LteBand::Band1.uses_five_sixth_lo());
    assert!(LteBand::Band3.uses_five_sixth_lo());
    assert!(!LteBand::Band7.uses_five_sixth_lo());
    assert!(!LteBand::Band40.uses_five_sixth_lo());
    assert_eq!(LteBand::Band1.duplex(), LteDuplex::Fdd);
    assert_eq!(LteBand::Band40.duplex(), LteDuplex::Tdd);
    assert!(LteBand::Band1.au_carrier_note().contains("Brisbane"));
    assert!(LteBand::Band40.au_carrier_note().contains("Optus"));

    // Band 3 lower bound enforced at 1842 MHz (EARFCN 1570).
    assert_eq!(earfcn_to_khz(1200), None);
    assert_eq!(earfcn_to_khz(1569), None);
    assert_eq!(earfcn_to_khz(1570), Some((LteBand::Band3, 1_842_000)));
    assert_eq!(earfcn_to_mhz(1949), Some((LteBand::Band3, 1880)));
    assert_eq!(mhz_to_earfcn(LteBand::Band3, 1841), None);
    assert_eq!(mhz_to_earfcn(LteBand::Band3, 1842), Some(1570));

    // Round-trips across all 6 reachable bands.
    let cases = [
        (LteBand::Band1, 2140_000, 300),
        (LteBand::Band3, 1860_500, 1755),
        (LteBand::Band7, 2655_000, 3100),
        (LteBand::Band38, 2595_000, 38_000),
        (LteBand::Band40, 2350_000, 39_150),
        (LteBand::Band41, 2520_000, 39_890),
    ];
    for (band, khz, expected_earfcn) in cases {
        let earfcn = khz_to_earfcn(band, khz).unwrap();
        assert_eq!(earfcn, expected_earfcn);
        let (got_band, got_khz) = earfcn_to_khz(earfcn).unwrap();
        assert_eq!(got_khz, khz);
        assert!(got_band.contains_khz(khz));
    }

    assert_eq!(band_for_freq_mhz(2140), Some(LteBand::Band1));
    assert_eq!(band_for_freq_mhz(1842), Some(LteBand::Band3));
    assert_eq!(band_for_freq_mhz(1841), None);
    assert_eq!(band_for_freq_mhz(2650), Some(LteBand::Band7));
    assert_eq!(band_for_freq_mhz(2595), Some(LteBand::Band38));
    assert_eq!(band_for_freq_mhz(2350), Some(LteBand::Band40));
    assert_eq!(band_for_freq_mhz(2520), Some(LteBand::Band41));
    assert!(LteBand::Band41.contains_mhz(2650)); // Overlaps B7.
}

#[test]
fn estimate_xtal_ppb_sign_and_magnitude() {
    assert_eq!(estimate_xtal_ppb(0, 2_140_000_000), 0);
    assert_eq!(estimate_xtal_ppb(1_000, 0), 0);
    // Fast crystal (+10 ppm) -> negative baseband CFO (-21.4 kHz at 2140 MHz).
    assert_eq!(estimate_xtal_ppb(-21_400, 2_140_000_000), 10_000);
    // Slow crystal (-15 ppm) -> positive baseband CFO (+39.825 kHz at 2655 MHz).
    assert_eq!(estimate_xtal_ppb(39_825, 2_655_000_000), -15_000);
    // Rounding precision check.
    assert_eq!(estimate_xtal_ppb(-1, 2_000_000_000), 1); // 0.5 ppb rounds away from 0.
}

#[test]
fn decode_sss_factored_matches_direct() {
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
    for &(nid1, nid2, sf) in &[(0u8, 0u8, 0u8), (37, 1, 5), (134, 2, 0), (167, 2, 5)] {
        let sss = generate_sss(nid1, nid2, sf).unwrap();
        let mut eq = [(0i64, 0i64); PSS_SUBCARRIERS];
        // Apply arbitrary constant phase rotation + small noise.
        let phi = 0.73f64;
        let (sp, cp) = (phi.sin(), phi.cos());
        for k in 0..PSS_SUBCARRIERS {
            let (nr, ni) = rng.next_gauss_pair();
            let v = sss[k] as f64 * 1000.0;
            eq[k] = (
                (v * cp + nr * 80.0).round() as i64,
                (v * sp + ni * 80.0).round() as i64,
            );
        }

        let (f_nid1, f_sf, f_sq) = decode_sss_factored(&eq, nid2);

        // Brute-force direct 62-subcarrier correlation.
        let mut d_best = (0u8, 0u8, 0u128);
        for cand_nid1 in 0..NID1_COUNT {
            for &cand_sf in &[0u8, 5u8] {
                let d = generate_sss(cand_nid1 as u8, nid2, cand_sf).unwrap();
                let mut ar: i128 = 0;
                let mut ai: i128 = 0;
                for k in 0..PSS_SUBCARRIERS {
                    ar += eq[k].0 as i128 * d[k] as i128;
                    ai += eq[k].1 as i128 * d[k] as i128;
                }
                let sq = (ar * ar + ai * ai) as u128;
                if sq > d_best.2 {
                    d_best = (cand_nid1 as u8, cand_sf, sq);
                }
            }
        }
        assert_eq!((f_nid1, f_sf, f_sq), d_best);
        assert_eq!((f_nid1, f_sf), (nid1, sf));
    }
}

#[test]
fn detects_fdd_and_tdd_across_edge_pcis_and_large_cfo() {
    let cases = [
        // (pci, subframe, duplex, rf_mhz, cfo_hz, pss_idx, noise_std, dc)
        (0u16, 0u8, LteDuplex::Fdd, 2140u32, 0.0, 900usize, 18.0, (0.0, 0.0)),
        (37, 5, LteDuplex::Fdd, 2140, 12_345.0, 1050, 20.0, (12.0, -9.0)),
        (214, 0, LteDuplex::Fdd, 1860, -24_800.0, 1200, 18.0, (-7.0, 5.0)),
        (402, 5, LteDuplex::Tdd, 2350, 21_500.0, 1100, 16.0, (6.0, 4.0)),
        (503, 0, LteDuplex::Tdd, 2350, -18_750.0, 1300, 16.0, (0.0, 0.0)),
        // Very large crystal offset (~21 ppm at 2.14 GHz = 45 kHz).
        (123, 5, LteDuplex::Fdd, 2140, 45_000.0, 1000, 14.0, (3.0, -3.0)),
        (320, 0, LteDuplex::Fdd, 2655, -44_200.0, 1000, 14.0, (0.0, 0.0)),
    ];

    for (idx, &(pci, sf, duplex, rf_mhz, cfo_hz, pss_idx, noise_std, dc)) in cases.iter().enumerate() {
        let burst = synth_lte_burst(
            pci,
            sf,
            duplex,
            SAMPLE_RATE_1P92M_HZ as f64,
            2_048,
            pss_idx,
            cfo_hz,
            180.0,
            noise_std,
            dc,
            0.41 * (idx as f64),
            0xabc0_0001 + idx as u64,
        );
        let obs = scan_lte_1p92m(&burst, rf_mhz, 55_000)
            .expect("valid burst")
            .unwrap_or_else(|| panic!("missed cell pci={pci} duplex={duplex:?} cfo={cfo_hz}"));

        assert_eq!(obs.pci, pci, "wrong PCI for case {idx}");
        assert_eq!(obs.subframe, sf, "wrong subframe for case {idx}");
        assert_eq!(obs.duplex, duplex, "wrong duplex for case {idx}");
        assert_eq!(obs.band, band_for_freq_mhz(rf_mhz));
        assert_eq!(obs.ccount_anchor, 55_000);
        assert!(
            obs.pss_sample_idx.abs_diff(pss_idx) <= 1,
            "timing off: got {} vs {pss_idx}",
            obs.pss_sample_idx
        );
        let cfo_err = (obs.cfo_hz as f64 - cfo_hz).abs();
        assert!(
            cfo_err <= 250.0,
            "CFO error {cfo_err} Hz too large for pci={pci} target={cfo_hz} got={}",
            obs.cfo_hz
        );
        let exp_ppb = estimate_xtal_ppb(cfo_hz.round() as i32, rf_mhz as u64 * 1_000_000);
        assert!(
            (obs.xtal_ppb - exp_ppb).abs() <= 150,
            "xtal_ppb off: got {} vs {exp_ppb}",
            obs.xtal_ppb
        );
        assert!(obs.snr_db_x10 > 0, "expected positive SNR, got {}", obs.snr_db_x10);
        assert!(obs.pss_corr_x10k > 5_000);
        assert!(obs.sss_corr_x10k > 5_000);
    }

    // Confirm exact offset constants match 3GPP TS 36.211 normal CP layout.
    assert_eq!(FDD_SSS_TO_PSS_OFFSET, 137);
    assert_eq!(TDD_SSS_TO_PSS_OFFSET, 412);
}

#[test]
fn zero_false_positives_on_pure_noise_and_edge_inputs() {
    // Too short / zero freq rejected.
    let short = vec![IqSample::default(); 100];
    assert_eq!(scan_lte_1p92m(&short, 2140, 0), Err(SdrError::InvalidArg));
    let zeros = vec![IqSample::default(); 1024];
    assert_eq!(scan_lte_1p92m(&zeros, 0, 0), Err(SdrError::InvalidArg));
    // All-zero silence yields Ok(None).
    assert_eq!(scan_lte_1p92m(&zeros, 2140, 0), Ok(None));

    // 50 independent pure AWGN bursts with varying gain and DC offsets.
    let mut rng = Rng(0xdead_beef_cafe_babe);
    for burst_i in 0..50u32 {
        let noise_std = 10.0 + (burst_i as f64) * 3.0;
        let dc_i = ((burst_i % 9) as f64 - 4.0) * 15.0;
        let dc_q = (((burst_i / 3) % 7) as f64 - 3.0) * 15.0;
        let mut buf = Vec::with_capacity(2_048);
        for _ in 0..2_048 {
            let (nr, ni) = rng.next_gauss_pair();
            buf.push(IqSample {
                i: (dc_i + nr * noise_std).round().clamp(-512.0, 511.0) as i16,
                q: (dc_q + ni * noise_std).round().clamp(-512.0, 511.0) as i16,
                gain: 30,
            });
        }
        let res = scan_lte_1p92m(&buf, 2140, burst_i).expect("scan ok");
        assert!(
            res.is_none(),
            "false positive on pure noise burst {burst_i}: {res:?}"
        );
    }
}

#[test]
fn resampling_16m_to_1p92m_detects_lte_cell() {
    let pss_16m = 12_000usize;
    let pci = 214u16;
    let cfo_hz = 12_500.0;
    let burst_16m = synth_lte_burst(
        pci,
        0,
        LteDuplex::Fdd,
        16_000_000.0,
        20_000,
        pss_16m,
        cfo_hz,
        180.0,
        12.0,
        (5.0, -5.0),
        -1.1,
        0x51a0_1600,
    );
    let mut scratch = vec![IqSample::default(); 2_400];
    let obs = scan_lte_burst(&burst_16m, SdrRate::Msps16, 2140, 1234, &mut scratch)
        .expect("16 MS/s scan ok")
        .expect("LTE cell detected after 16->1.92 MS/s resampling");

    assert_eq!(obs.pci, pci);
    assert_eq!(obs.duplex, LteDuplex::Fdd);
    assert_eq!(obs.subframe, 0);
    assert!(
        (obs.cfo_hz as f64 - cfo_hz).abs() <= 250.0,
        "16 MS/s CFO off: got {} vs {cfo_hz} (pss_idx={}, snr={}, pss_corr={}, sss_corr={})",
        obs.cfo_hz,
        obs.pss_sample_idx,
        obs.snr_db_x10,
        obs.pss_corr_x10k,
        obs.sss_corr_x10k
    );
    assert!(
        obs.pss_sample_idx.abs_diff(pss_16m) <= 25,
        "16 MS/s sample idx off: {} vs {pss_16m}",
        obs.pss_sample_idx
    );

    // Unsupported capture rates return InvalidArg.
    assert_eq!(
        scan_lte_burst(&burst_16m, SdrRate::Msps40, 2140, 0, &mut scratch),
        Err(SdrError::InvalidArg)
    );
    assert_eq!(
        scan_lte_burst(&burst_16m, SdrRate::Msps80, 2140, 0, &mut scratch),
        Err(SdrError::InvalidArg)
    );
}

#[test]
fn resampling_boxcar_8_to_2m_to_1p92m_detects_lte_cell() {
    let pci = 139u16;
    let cfo_hz = -14_200.0;
    let burst_16m = synth_lte_burst(
        pci,
        5,
        LteDuplex::Fdd,
        16_000_000.0,
        16_000,
        9_600,
        cfo_hz,
        180.0,
        14.0,
        (6.0, -4.0),
        0.65,
        0x77b0_2026,
    );
    // Simulate runtime 8:1 boxcar decimator (16 MS/s -> 2.0 MS/s).
    let mut buf_2m = Vec::with_capacity(burst_16m.len() / 8);
    for chunk in burst_16m.chunks_exact(8) {
        let mut ai: i32 = 0;
        let mut aq: i32 = 0;
        for s in chunk {
            ai += s.i as i32;
            aq += s.q as i32;
        }
        buf_2m.push(((ai >> 3) as i16, (aq >> 3) as i16));
    }
    let mut buf_1p92m = vec![IqSample::default(); 2_000];
    let n = resample_2m_to_1p92m(&buf_2m, 42, &mut buf_1p92m);
    assert!(n >= 1_900);
    let obs = scan_lte_1p92m(&buf_1p92m[..n], 2660, 0)
        .expect("2->1.92 MS/s scan ok")
        .expect("LTE cell detected after 8:1 boxcar + 24:25 resample");
    assert_eq!(obs.pci, pci);
    assert_eq!(obs.duplex, LteDuplex::Fdd);
    assert_eq!(obs.subframe, 5);
    assert!(
        (obs.cfo_hz - cfo_hz as i32).abs() < 800,
        "cfo={} expected={}",
        obs.cfo_hz,
        cfo_hz
    );
}

#[test]
fn ctdo_convergence_outliers_holdover_epoch_and_nvs() {
    let mut ctdo = CtdoState::with_config(240, CtdoConfig::default_config());
    assert_eq!(ctdo.snapshot().state, CtdoLockState::Unlocked);
    assert_eq!(ctdo.predict_next_epoch_ccount(0), None);

    // Low-SNR observation rejected.
    let weak = make_obs(37, 2140, 12_340, 10, 500, 1_000);
    assert!(!ctdo.update(&weak, 1_000, SAMPLE_RATE_1P92M_HZ));
    assert_eq!(ctdo.snapshot().outlier_count, 1);
    assert_eq!(ctdo.snapshot().state, CtdoLockState::Unlocked);

    // Feed 6 consistent observations around +12_340 ppb.
    let period_expected = ((240i128 * 5_000i128 * (1_000_000_000i128 + 12_340i128) + 500_000_000i128)
        / 1_000_000_000i128) as u32;
    let samples = [12_300, 12_380, 12_320, 12_360, 12_330, 12_350];
    let mut anchor = 100_000u32;
    for (i, &ppb) in samples.iter().enumerate() {
        let obs = make_obs(37, 2140, ppb, 150, 0, anchor);
        assert!(ctdo.update(&obs, 2_000 + (i as u64) * 1_000, SAMPLE_RATE_1P92M_HZ));
        anchor = anchor.wrapping_add(period_expected * 200);
    }

    let snap = ctdo.snapshot();
    assert_eq!(snap.state, CtdoLockState::Locked);
    assert_eq!(snap.locked_pci, 37);
    assert_eq!(snap.locked_freq_mhz, 2140);
    assert_eq!(snap.obs_count, 6);
    assert!((snap.corr_ppb - 12_340).abs() <= 100, "corr_ppb={}", snap.corr_ppb);
    assert!(snap.uncertainty_ppb <= 500, "unc={}", snap.uncertainty_ppb);
    assert_eq!(ctdo.period_5ms_cycles(), period_expected);

    // Inject huge outliers -> rejected, corr_ppb unaffected.
    let bad_hi = make_obs(37, 2140, 28_000, 150, 0, anchor);
    let bad_lo = make_obs(37, 2140, -10_000, 150, 0, anchor);
    assert!(!ctdo.update(&bad_hi, 8_000, SAMPLE_RATE_1P92M_HZ));
    assert!(!ctdo.update(&bad_lo, 9_000, SAMPLE_RATE_1P92M_HZ));
    let after_outliers = ctdo.snapshot();
    assert_eq!(after_outliers.corr_ppb, snap.corr_ppb);
    assert_eq!(after_outliers.outlier_count, 3);
    assert_eq!(after_outliers.state, CtdoLockState::Locked);

    // Check ccount wrapping prediction near u32::MAX.
    let near_wrap = u32::MAX - 10_000;
    let obs_wrap = make_obs(37, 2140, 12_340, 150, 0, near_wrap);
    assert!(ctdo.update(&obs_wrap, 10_000, SAMPLE_RATE_1P92M_HZ));
    let predicted = ctdo.predict_next_epoch_ccount(near_wrap.wrapping_add(100)).unwrap();
    assert_eq!(predicted, near_wrap.wrapping_add(ctdo.period_5ms_cycles()));

    // Check holdover transition and uncertainty growth.
    let unc_before = ctdo.snapshot().uncertainty_ppb;
    ctdo.poll_holdover(10_000 + 60_000 + 120_000);
    let hold = ctdo.snapshot();
    assert_eq!(hold.state, CtdoLockState::Holdover);
    assert!(hold.uncertainty_ppb > unc_before);

    // Drift helper sign check: fast crystal (+10 ppm) -> -10.000 us/s correction.
    assert_eq!(drift_correction_us_per_sec_x1000(10_000), -10_000);
    assert_eq!(drift_correction_us_per_sec_x1000(-15_500), 15_500);

    // 16-byte CRC-protected NVS record round-trip and bit-flip rejection.
    let rec = ctdo.to_nvs_record();
    assert_eq!(rec.len(), CTDO_NVS_RECORD_LEN);
    let parsed = CtdoState::from_nvs_record(&rec).expect("valid CRC");
    assert_eq!(parsed.corr_ppb, hold.corr_ppb);
    assert_eq!(parsed.locked_pci, 37);
    assert_eq!(parsed.locked_freq_mhz, 2140);
    assert!(parsed.corr_ppb.abs() <= CTDO_MAX_CORR_PPB);

    let mut corrupt = rec;
    corrupt[5] ^= 0x01;
    assert_eq!(CtdoState::from_nvs_record(&corrupt), None);

    let mut warm = CtdoState::new(240);
    let warm_snap = warm.load_nvs_record(&rec, 500).expect("warm start ok");
    assert_eq!(warm_snap.state, CtdoLockState::Holdover);
    assert_eq!(warm_snap.corr_ppb, hold.corr_ppb);
    assert_eq!(warm.load_nvs_record(&corrupt, 500), Err(SdrError::IntegrityFailed));

    // Sustained step change re-seeds after max_consecutive_outliers (5).
    for i in 0..4u64 {
        let step = make_obs(214, 1860, -18_000, 160, 0, 1000);
        assert!(!ctdo.update(&step, 200_000 + i * 1_000, SAMPLE_RATE_1P92M_HZ));
    }
    let step5 = make_obs(214, 1860, -18_000, 160, 0, 1000);
    assert!(ctdo.update(&step5, 205_000, SAMPLE_RATE_1P92M_HZ));
    assert_eq!(ctdo.snapshot().state, CtdoLockState::Acquiring);
    assert_eq!(ctdo.snapshot().corr_ppb, -18_000);
    assert_eq!(ctdo.snapshot().locked_pci, 214);
}
