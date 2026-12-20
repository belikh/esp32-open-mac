//! Diagnostic and regression tests for `openmac_lte::phy::{crs, pbch}` covering:
//! - True 3GPP TS 36.211 §6.3.4.3 2-port SFBC and 4-port SFBC-FSTD (`ports 0..=3`)
//!   with distinct multipath channels per port and exact `10 dB` SNR calibration.
//! - Phase-slope-compensated SNR & channel interpolation under cyclic-prefix timing
//!   offsets (`tau = 3..7` samples early, reproducing the live `-20.8 dB` failure).
//! - Residual CFO error across `slot 1` symbols `0..=4`.
//! - `decode_mib_from_stream` across `30 ms` buffers containing interference bursts,
//!   CW tones, `Boxcar8` `sinc` passband droop, `±3`-sample jitter, and `PCI 151`/`246`.
//! - Pure AWGN rejection across `30 ms` buffers.

use openmac_lte::phy::{
    crs_v_offset, decode_mib_from_stream, decode_mib_from_subframe0, encode_pbch_bits,
    estimate_slot_channel, generate_crs_symbols, is_crs_re, ofdm_mod_symbol, sin_cos_f32,
    Complex32, CyclicPrefix, Mib, INV_SQRT2, PBCH_BITS_NORMAL, PBCH_PRB, PBCH_SC,
    SAMPLE_RATE_1P92M_HZ, SUBFRAME_SAMPLES_1P92M, TAU,
};
use openmac_lte::Iq16;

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

    fn next_uniform(&mut self) -> f32 {
        ((self.next_u64() >> 40) as f32) / ((1u32 << 24) as f32)
    }

    fn next_gauss(&mut self) -> f32 {
        let u1 = self.next_uniform().max(1.0e-7);
        let u2 = self.next_uniform();
        let r = (-2.0 * u1.ln()).sqrt();
        r * (TAU * u2).cos()
    }
}

/// Independent textbook 3GPP TS 36.211 §6.3.4.3 subframe-0 encoder for `1`, `2`, or `4` ports.
///
/// For `4` ports:
/// - Even pairs `(4i, 4i+1)` map to ports `(0, 2)`:
///   `y^(0)=[x0, x1]/sqrt(2)`, `y^(2)=[-x1*, x0*]/sqrt(2)`.
/// - Odd pairs `(4i+2, 4i+3)` map to ports `(1, 3)`:
///   `y^(1)=[x2, x3]/sqrt(2)`, `y^(3)=[-x3*, x2*]/sqrt(2)`.
/// Also populates CRS on `slot 1 sym 1` for ports `2` and `3`, asserting zero PBCH overlap.
fn synth_ts36211_pbch_subframe0(mib: &Mib, pci: u16, cp: CyclicPrefix) -> Vec<Vec<Complex32>> {
    let n_fft = 128usize;
    let sf_len = cp.subframe_samples(n_fft);
    let slot_len = cp.slot_samples(n_fft);
    let n_sym_slot = cp.symbols_per_slot();
    let chunk_bits = match cp {
        CyclicPrefix::Normal => PBCH_BITS_NORMAL,
        CyclicPrefix::Extended => 432,
    };

    let mut pbch_bits = [0u8; PBCH_BITS_NORMAL];
    encode_pbch_bits(mib, pci, cp, &mut pbch_bits[..chunk_bits]).unwrap();
    let n_qpsk = chunk_bits / 2;
    let mut qpsk = [Complex32::ZERO; PBCH_BITS_NORMAL / 2];
    for i in 0..n_qpsk {
        let b0 = pbch_bits[2 * i] as f32;
        let b1 = pbch_bits[2 * i + 1] as f32;
        qpsk[i] = Complex32::new(INV_SQRT2 * (1.0 - 2.0 * b0), INV_SQRT2 * (1.0 - 2.0 * b1));
    }

    let n_ports = mib.num_ant_ports as usize;
    let mut out = vec![vec![Complex32::ZERO; sf_len]; n_ports];
    let mut grids = vec![[Complex32::ZERO; PBCH_SC]; n_ports];
    let mut crs_buf = [Complex32::ZERO; 2 * PBCH_PRB];
    let mut fft_work = [Complex32::ZERO; 128];
    let mut pbch_idx = 0usize;
    let mut pair_idx = 0usize;

    for slot in 0..2u8 {
        for l in 0..n_sym_slot {
            for g in &mut grids {
                g.fill(Complex32::ZERO);
            }

            // Insert CRS for all active antenna ports (0..n_ports).
            for p in 0..n_ports {
                if let Some(v) = crs_v_offset(p as u8, slot, l as u8, cp) {
                    generate_crs_symbols(pci, slot, l as u8, cp, PBCH_PRB, &mut crs_buf).unwrap();
                    let k_off = (v + pci as usize % 6) % 6;
                    for m in 0..(2 * PBCH_PRB) {
                        grids[p][6 * m + k_off] = crs_buf[m];
                    }
                }
            }

            // Insert PBCH into slot 1, symbols 0..4, avoiding all 4-port CRS positions.
            if slot == 1 && l < 4 {
                if n_ports == 1 {
                    for k in 0..PBCH_SC {
                        if !is_crs_re(pci, 1, l as u8, k, 4, cp) {
                            grids[0][k] = qpsk[pbch_idx];
                            pbch_idx += 1;
                        }
                    }
                } else {
                    let mut k0 = 0usize;
                    let mut have_k0 = false;
                    for k in 0..PBCH_SC {
                        if is_crs_re(pci, 1, l as u8, k, 4, cp) {
                            continue;
                        }
                        if !have_k0 {
                            k0 = k;
                            have_k0 = true;
                        } else {
                            let (pa, pb) = if n_ports == 4 && (pair_idx & 1) == 1 {
                                (1usize, 3usize)
                            } else if n_ports == 4 {
                                (0usize, 2usize)
                            } else {
                                (0usize, 1usize)
                            };
                            let x0 = qpsk[pbch_idx];
                            let x1 = qpsk[pbch_idx + 1];
                            pbch_idx += 2;
                            // Ensure PBCH REs never overwrite CRS REs of any port (incl. 2 and 3).
                            for p in 0..n_ports {
                                assert_eq!(grids[p][k0], Complex32::ZERO);
                                assert_eq!(grids[p][k], Complex32::ZERO);
                            }
                            grids[pa][k0] = x0.scale(INV_SQRT2);
                            grids[pb][k0] = (-x1.conj()).scale(INV_SQRT2);
                            grids[pa][k] = x1.scale(INV_SQRT2);
                            grids[pb][k] = x0.conj().scale(INV_SQRT2);
                            have_k0 = false;
                            pair_idx += 1;
                        }
                    }
                    assert!(!have_k0);
                }
            }

            let off = (slot as usize) * slot_len + cp.symbol_offset_in_slot(n_fft, l);
            let cp_len = cp.cp_len(n_fft, l);
            for p in 0..n_ports {
                ofdm_mod_symbol(&grids[p], cp_len, PBCH_PRB, &mut fft_work, &mut out[p][off..])
                    .unwrap();
            }
        }
    }
    assert_eq!(pbch_idx, n_qpsk);
    out
}

/// Applies unit-average-power distinct 2-tap multipath channels per port and sums them.
fn apply_distinct_multipath(ports: &[Vec<Complex32>]) -> Vec<Complex32> {
    let taps: [[Complex32; 2]; 4] = [
        [Complex32::from_polar(0.95, 0.30), Complex32::from_polar(0.312, -1.10)],
        [Complex32::from_polar(0.94, -0.85), Complex32::from_polar(0.341, 0.95)],
        [Complex32::from_polar(0.96, 1.45), Complex32::from_polar(0.280, -0.45)],
        [Complex32::from_polar(0.93, -2.10), Complex32::from_polar(0.368, 2.05)],
    ];
    let n = ports[0].len();
    let mut out = vec![Complex32::ZERO; n];
    for (p, sig) in ports.iter().enumerate() {
        let [h0, h1] = taps[p];
        for i in 0..n {
            let mut y = sig[i] * h0;
            if i >= 1 {
                y += sig[i - 1] * h1;
            }
            out[i] += y;
        }
    }
    out
}

/// Applies the `Boxcar8` (`16 -> 2 MS/s`) `sinc` passband droop across `±540 kHz`
/// (exact frequency-domain tilt experienced on live ESP32-S3 ping-pong captures).
fn apply_boxcar8_droop_inplace(sf: &mut [Complex32]) {
    let n_fft = 128usize;
    let slot_len = CyclicPrefix::Normal.slot_samples(n_fft);
    let mut work = [Complex32::ZERO; 128];
    for slot in 0..2usize {
        for l in 0..7usize {
            let off = slot * slot_len + CyclicPrefix::Normal.symbol_offset_in_slot(n_fft, l);
            let cp_len = CyclicPrefix::Normal.cp_len(n_fft, l);
            work.copy_from_slice(&sf[off + cp_len..off + cp_len + n_fft]);
            openmac_lte::phy::fft_inplace(&mut work).unwrap();
            for bin in 0..n_fft {
                let signed_bin = if bin < n_fft / 2 {
                    bin as f32
                } else {
                    bin as f32 - n_fft as f32
                };
                let f_hz = signed_bin * 15_000.0;
                let gain = if f_hz.abs() < 1.0 {
                    1.0
                } else {
                    let num = (core::f32::consts::PI * f_hz / 2_000_000.0).sin();
                    let den = 8.0 * (core::f32::consts::PI * f_hz / 16_000_000.0).sin();
                    num / den
                };
                work[bin] = work[bin].scale(gain);
            }
            openmac_lte::phy::ifft_inplace(&mut work).unwrap();
            for i in 0..cp_len {
                sf[off + i] = work[n_fft - cp_len + i];
            }
            sf[off + cp_len..off + cp_len + n_fft].copy_from_slice(&work);
        }
    }
}

fn to_iq16_with_cfo_and_snr(
    tx: &[Complex32],
    cfo_hz: f32,
    snr_db: f32,
    scale: f32,
    rng: &mut Rng,
) -> Vec<Iq16> {
    // Unitary FFT scaling: unit-power CRS RE + complex AWGN variance N0 = 10^(-snr_db/10)
    // requires per-component Gaussian std-dev sigma = scale * sqrt(N0 / 2).
    let n0 = 10.0f32.powf(-snr_db / 10.0);
    let sigma = scale * (0.5 * n0).sqrt();
    tx.iter()
        .enumerate()
        .map(|(n, &s)| {
            let ph = TAU * cfo_hz * (n as f32) / SAMPLE_RATE_1P92M_HZ;
            let (sp, cp) = sin_cos_f32(ph);
            let re = (s.re * cp - s.im * sp) * scale + rng.next_gauss() * sigma;
            let im = (s.re * sp + s.im * cp) * scale + rng.next_gauss() * sigma;
            Iq16::new(
                re.clamp(-32767.0, 32767.0) as i16,
                im.clamp(-32767.0, 32767.0) as i16,
            )
        })
        .collect()
}

fn add_awgn(samples: &mut [Iq16], sigma: f32, rng: &mut Rng) {
    for s in samples.iter_mut() {
        let i = (s.i as f32 + rng.next_gauss() * sigma).clamp(-32767.0, 32767.0);
        let q = (s.q as f32 + rng.next_gauss() * sigma).clamp(-32767.0, 32767.0);
        *s = Iq16::new(i as i16, q as i16);
    }
}

#[test]
fn four_port_pbch_decodes_and_reports_accurate_snr_at_10db() {
    let mut rng = Rng(0x4004_2460_0151);
    let cases = [
        (246u16, 100u8, 2u8, 108u8, 2u8, 473.0f32),
        (151u16, 50u8, 1u8, 55u8, 0u8, 545.0f32),
    ];

    for (pci, bw_prb, phich_raw, sfn_msb8, sfn_mod4, cfo_hz) in cases {
        let mib = Mib {
            dl_bw_prb: bw_prb,
            phich_duration_extended: false,
            phich_resource_raw: phich_raw,
            sfn_msb8,
            sfn_mod4,
            num_ant_ports: 4,
            spare: 0,
        };
        let ports = synth_ts36211_pbch_subframe0(&mib, pci, CyclicPrefix::Normal);
        let mut combined = apply_distinct_multipath(&ports);
        apply_boxcar8_droop_inplace(&mut combined);

        let scale = 4000.0f32;
        let iq = to_iq16_with_cfo_and_snr(&combined, cfo_hz, 10.0, scale, &mut rng);

        // Verify direct subframe-0 decode and stream decode with SNR accuracy ±3 dB of 10 dB.
        assert_eq!(decode_mib_from_subframe0(&iq, pci, cfo_hz).unwrap(), mib);
        let res = decode_mib_from_stream(&iq, pci, cfo_hz).unwrap();
        assert_eq!(res.mib, mib);
        assert!(
            (res.snr_db - 10.0).abs() <= 3.0,
            "pci={pci} 4-port SNR={} dB outside 10±3 dB",
            res.snr_db
        );
    }
}

#[test]
fn crs_and_pbch_snr_stay_accurate_under_early_cp_timing_offsets() {
    let mut rng = Rng(0x2026_1220_0c90);
    let pci = 246u16;
    let mib = Mib {
        dl_bw_prb: 100,
        phich_duration_extended: false,
        phich_resource_raw: 2,
        sfn_msb8: 22,
        sfn_mod4: 2,
        num_ant_ports: 4,
        spare: 0,
    };
    let ports = synth_ts36211_pbch_subframe0(&mib, pci, CyclicPrefix::Normal);
    let combined = apply_distinct_multipath(&ports);

    // Prepend 16 samples so shifting the FFT window `tau` samples early stays inside the CP.
    let cp_lead = 16usize;
    let mut padded = vec![Complex32::ZERO; cp_lead + SUBFRAME_SAMPLES_1P92M];
    padded[cp_lead..].copy_from_slice(&combined);
    let scale = 4000.0f32;
    let iq = to_iq16_with_cfo_and_snr(&padded, 0.0, 10.0, scale, &mut rng);

    // Previously tau = 6 samples produced ~101 deg/CRS step -> naive SNR collapsed to -20.8 dB.
    for tau in [0usize, 3, 5, 6, 7] {
        let start = cp_lead - tau;
        let slice = &iq[start..start + SUBFRAME_SAMPLES_1P92M];
        let res = decode_mib_from_stream(slice, pci, 0.0)
            .unwrap_or_else(|e| panic!("tau={tau} failed: {e:?}"));
        assert_eq!(res.mib, mib, "tau={tau} mib mismatch");
        assert!(
            (res.snr_db - 10.0).abs() <= 3.0,
            "tau={tau} SNR={} dB outside 10±3 dB",
            res.snr_db
        );

        // Also check crs::estimate_slot_channel directly on slot 1 under the same timing offset.
        let slot_len = CyclicPrefix::Normal.slot_samples(128);
        let td: Vec<Complex32> = slice[slot_len..slot_len * 2]
            .iter()
            .map(|s| Complex32::new(s.i as f32, s.q as f32))
            .collect();
        let mut rx_grid = [Complex32::ZERO; 7 * PBCH_SC];
        let mut h_grid = [Complex32::ZERO; 7 * PBCH_SC];
        let mut work = [Complex32::ZERO; 128];
        openmac_lte::phy::ofdm_demod_slot(&td, CyclicPrefix::Normal, PBCH_PRB, &mut work, &mut rx_grid)
            .unwrap();
        let metrics =
            estimate_slot_channel(&rx_grid, pci, 1, 0, CyclicPrefix::Normal, PBCH_PRB, &mut h_grid)
                .unwrap();
        assert!(
            (metrics.snr_db - 10.0).abs() <= 3.0,
            "tau={tau} crs::estimate_slot_channel SNR={} dB outside 10±3 dB",
            metrics.snr_db
        );
    }
}

#[test]
fn textbook_2port_and_4port_handle_residual_cfo_error() {
    let mut rng = Rng(0x1510_0246_cf00);
    for (pci, ports, bw_prb, true_cfo, est_cfo) in [
        (151u16, 2u8, 50u8, 545.0f32, -255.0f32), // +800 Hz residual CFO error
        (246u16, 4u8, 100u8, -1040.0f32, -240.0f32), // -800 Hz residual CFO error
    ] {
        let mib = Mib {
            dl_bw_prb: bw_prb,
            phich_duration_extended: false,
            phich_resource_raw: 1,
            sfn_msb8: 199,
            sfn_mod4: 1,
            num_ant_ports: ports,
            spare: 0,
        };
        let tx_ports = synth_ts36211_pbch_subframe0(&mib, pci, CyclicPrefix::Normal);
        let mut combined = apply_distinct_multipath(&tx_ports);
        apply_boxcar8_droop_inplace(&mut combined);
        let iq = to_iq16_with_cfo_and_snr(&combined, true_cfo, 10.0, 4000.0, &mut rng);

        let res = decode_mib_from_stream(&iq, pci, est_cfo)
            .unwrap_or_else(|e| panic!("pci={pci} ports={ports} failed: {e:?}"));
        assert_eq!(res.mib, mib);
        assert!(
            (res.snr_db - 10.0).abs() <= 3.0,
            "pci={pci} ports={ports} SNR={} dB outside 10±3 dB",
            res.snr_db
        );
    }
}

#[test]
fn stream_scanner_30ms_survives_interference_cw_droop_and_jitter() {
    let mut rng = Rng(0x30_1920_0057_6000);
    let scale = 3500.0f32;
    let n0 = 10.0f32.powf(-10.0 / 10.0);
    let sigma = scale * (0.5 * n0).sqrt();
    let stream_len = 30 * SUBFRAME_SAMPLES_1P92M; // 30 ms (57,600 samples)

    for (pci, ports, bw_prb, cfo_hz, t0, jitter) in [
        (151u16, 4u8, 50u8, 545.0f32, 3 * SUBFRAME_SAMPLES_1P92M + 613, 3isize),
        (151u16, 2u8, 50u8, 545.0f32, 2 * SUBFRAME_SAMPLES_1P92M + 417, -3isize),
        (246u16, 4u8, 100u8, -710.0f32, 23 * SUBFRAME_SAMPLES_1P92M + 291, 2isize),
    ] {
        let mut stream = vec![Iq16::default(); stream_len];
        let base_mib = Mib {
            dl_bw_prb: bw_prb,
            phich_duration_extended: false,
            phich_resource_raw: 2,
            sfn_msb8: 77,
            sfn_mod4: 1,
            num_ant_ports: ports,
            spare: 0,
        };

        // Embed valid subframe-0 copies every 10 ms (with ±3-sample jitter relative to t0).
        let sf0_off = ((t0 as isize) + jitter) as usize;
        let mut k = 0usize;
        while sf0_off + k * 19_200 + SUBFRAME_SAMPLES_1P92M <= stream_len {
            let mut m = base_mib;
            m.sfn_mod4 = ((base_mib.sfn_mod4 as usize + k) & 3) as u8;
            let tx_ports = synth_ts36211_pbch_subframe0(&m, pci, CyclicPrefix::Normal);
            let mut combined = apply_distinct_multipath(&tx_ports);
            apply_boxcar8_droop_inplace(&mut combined);
            let start = sf0_off + k * 19_200;
            for (i, &s) in combined.iter().enumerate() {
                let ph = TAU * cfo_hz * ((start + i) as f32) / SAMPLE_RATE_1P92M_HZ;
                let (sp, cp) = sin_cos_f32(ph);
                let re = (s.re * cp - s.im * sp) * scale;
                let im = (s.re * sp + s.im * cp) * scale;
                stream[start + i] = Iq16::new(
                    re.clamp(-32767.0, 32767.0) as i16,
                    im.clamp(-32767.0, 32767.0) as i16,
                );
            }
            k += 1;
        }
        add_awgn(&mut stream, sigma, &mut rng);

        // Inject a huge broadband interfering impulse burst in [1 ms .. 2 ms].
        for s in &mut stream[SUBFRAME_SAMPLES_1P92M..2 * SUBFRAME_SAMPLES_1P92M] {
            s.i = (rng.next_gauss() * 22_000.0).clamp(-32767.0, 32767.0) as i16;
            s.q = (rng.next_gauss() * 22_000.0).clamp(-32767.0, 32767.0) as i16;
        }
        // Inject a strong pure CW tone burst in [10 ms .. 11.5 ms] (high CP correlation, zero excess).
        for (i, s) in stream[10 * SUBFRAME_SAMPLES_1P92M..10 * SUBFRAME_SAMPLES_1P92M + 2880]
            .iter_mut()
            .enumerate()
        {
            let (sp, cp) = sin_cos_f32(TAU * 135_000.0 * (i as f32) / SAMPLE_RATE_1P92M_HZ);
            *s = Iq16::new((26_000.0 * cp) as i16, (26_000.0 * sp) as i16);
        }

        let res = decode_mib_from_stream(&stream, pci, cfo_hz)
            .unwrap_or_else(|e| panic!("30ms stream pci={pci} ports={ports} failed: {e:?}"));
        assert_eq!(res.mib.dl_bw_prb, bw_prb);
        assert_eq!(res.mib.num_ant_ports, ports);
        assert_eq!(res.mib.sfn_msb8, base_mib.sfn_msb8);
        assert_eq!(res.mib.phich_resource_raw, base_mib.phich_resource_raw);
        let rel_mod = (res.subframe0_offset as isize - sf0_off as isize).rem_euclid(19_200);
        let dist = rel_mod.min(19_200 - rel_mod);
        assert!(
            dist <= 4,
            "pci={pci} ports={ports} off={} not aligned to {sf0_off} + k*19200 (dist={dist})",
            res.subframe0_offset
        );
        assert!(
            (res.snr_db - 10.0).abs() <= 3.0,
            "pci={pci} ports={ports} SNR={} dB outside 10±3 dB",
            res.snr_db
        );
    }
}

#[test]
fn pure_awgn_30ms_is_cleanly_rejected() {
    let mut rng = Rng(0xbad0_0000_0000_f00d);
    let len = 30 * SUBFRAME_SAMPLES_1P92M;
    for (pci, sigma) in [(151u16, 2000.0f32), (246u16, 8000.0f32)] {
        let mut noise = vec![Iq16::default(); len];
        add_awgn(&mut noise, sigma, &mut rng);
        assert!(
            decode_mib_from_stream(&noise, pci, 0.0).is_err(),
            "false positive on pure AWGN pci={pci} sigma={sigma}"
        );
    }
}
