//! Integration tests for `openmac_lte::phy` covering every LTE Release 8/9 DL PHY stage.

use openmac_lte::phy::*;
use openmac_lte::Iq16;

/// Deterministic xorshift64 PRNG for reproducible tests (no external crates).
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

    fn next_f32_uniform(&mut self) -> f32 {
        ((self.next_u64() >> 40) as f32) / ((1u32 << 24) as f32)
    }

    /// Standard normal `N(0, 1)` via Box-Muller transform.
    fn next_gauss(&mut self) -> f32 {
        let u1 = (self.next_f32_uniform()).max(1.0e-7);
        let u2 = self.next_f32_uniform();
        let r = (-2.0 * u1.ln()).sqrt();
        r * (core::f32::consts::TAU * u2).cos()
    }

    fn next_bit(&mut self) -> u8 {
        (self.next_u64() & 1) as u8
    }
}

fn add_awgn_iq16(samples: &mut [Iq16], sigma: f32, rng: &mut Rng) {
    for s in samples.iter_mut() {
        let ni = rng.next_gauss() * sigma;
        let nq = rng.next_gauss() * sigma;
        s.i = (s.i as f32 + ni).clamp(-32767.0, 32767.0) as i16;
        s.q = (s.q as f32 + nq).clamp(-32767.0, 32767.0) as i16;
    }
}

fn apply_cfo_and_quantise(
    tx: &[Complex32],
    cfo_hz: f32,
    sample_rate_hz: f32,
    scale: f32,
    out: &mut [Iq16],
) {
    for (n, &x) in tx.iter().enumerate() {
        let ph = core::f32::consts::TAU * cfo_hz * (n as f32) / sample_rate_hz;
        let rot = Complex32::from_polar(1.0, ph);
        let y = x * rot;
        out[n] = Iq16::new(
            (y.re * scale).clamp(-32767.0, 32767.0) as i16,
            (y.im * scale).clamp(-32767.0, 32767.0) as i16,
        );
    }
}

#[test]
fn gold_sequence_matches_independent_ts36211_definition() {
    // Independent textbook array-based Gold generator for c_init = 0x12345.
    let c_init = 0x12345u32;
    let total = GOLD_NC + 128;
    let mut x1 = vec![0u8; total + 31];
    let mut x2 = vec![0u8; total + 31];
    x1[0] = 1;
    for i in 0..31 {
        x2[i] = ((c_init >> i) & 1) as u8;
    }
    for n in 0..total {
        x1[n + 31] = x1[n + 3] ^ x1[n];
        x2[n + 31] = x2[n + 3] ^ x2[n + 2] ^ x2[n + 1] ^ x2[n];
    }

    let mut gold = GoldSeq::new(c_init);
    for n in 0..128 {
        let expected = x1[n + GOLD_NC] ^ x2[n + GOLD_NC];
        assert_eq!(gold.next_bit(), expected, "mismatch at Gold bit {n}");
    }

    // Verify skip() equivalence.
    let mut g2 = GoldSeq::new(c_init);
    g2.skip(47);
    for n in 47..95 {
        let expected = x1[n + GOLD_NC] ^ x2[n + GOLD_NC];
        assert_eq!(g2.next_bit(), expected, "mismatch after skip at bit {n}");
    }
}

#[test]
fn math_primitives_accurate_in_core() {
    for deg in -720..=720 {
        let x = (deg as f32) * core::f32::consts::PI / 180.0;
        let (s, c) = sin_cos_f32(x);
        assert!((s - x.sin()).abs() < 2.0e-5, "sin err at {deg} deg");
        assert!((c - x.cos()).abs() < 2.0e-5, "cos err at {deg} deg");
    }
    for &v in &[0.001f32, 0.25, 1.0, 2.0, 17.5, 1024.0, 1.0e5] {
        assert!((sqrt_f32(v) - v.sqrt()).abs() / v.sqrt() < 1.0e-5);
        assert!((log10_f32(v) - v.log10()).abs() < 2.0e-4);
    }
}

#[test]
fn fft_and_ofdm_roundtrip_all_standard_sizes() {
    let mut rng = Rng(0xfeed_face_cafe_babe);
    for &n_fft in &[128usize, 256, 512, 1024, 2048] {
        let mut buf = vec![Complex32::ZERO; n_fft];
        for x in &mut buf {
            *x = Complex32::new(rng.next_gauss(), rng.next_gauss());
        }
        let orig = buf.clone();
        fft_inplace(&mut buf).unwrap();
        ifft_inplace(&mut buf).unwrap();
        for i in 0..n_fft {
            assert!((buf[i].re - orig[i].re).abs() < 2.0e-4, "n_fft={n_fft} i={i}");
            assert!((buf[i].im - orig[i].im).abs() < 2.0e-4, "n_fft={n_fft} i={i}");
        }
    }

    // Slot OFDM mod -> demod at 1.92 MS/s (6 PRB, normal CP).
    let cp = CyclicPrefix::Normal;
    let n_rb = 6;
    let n_sc = n_rb * N_SC_RB;
    let n_sym = cp.symbols_per_slot();
    let mut grid = vec![Complex32::ZERO; n_sym * n_sc];
    for x in &mut grid {
        *x = Complex32::new(rng.next_gauss() * 0.5, rng.next_gauss() * 0.5);
    }
    let mut td = vec![Complex32::ZERO; cp.slot_samples(128)];
    let mut rx = vec![Complex32::ZERO; n_sym * n_sc];
    let mut work = [Complex32::ZERO; 128];
    ofdm_mod_slot(&grid, cp, n_rb, &mut work, &mut td).unwrap();
    ofdm_demod_slot(&td, cp, n_rb, &mut work, &mut rx).unwrap();
    for i in 0..grid.len() {
        assert!((rx[i].re - grid[i].re).abs() < 1.0e-4);
        assert!((rx[i].im - grid[i].im).abs() < 1.0e-4);
    }
}

#[test]
fn crs_channel_estimation_and_metrics_with_multipath_and_awgn() {
    let pci = 151u16; // Real Brisbane cell PCI reference.
    let cp = CyclicPrefix::Normal;
    let n_rb = 6;
    let n_sc = n_rb * N_SC_RB;
    let n_sym_slot = cp.symbols_per_slot();
    let mut tx_grid = vec![Complex32::ZERO; n_sym_slot * n_sc];
    let mut crs = [Complex32::ZERO; 12];
    for sym in [0usize, 4] {
        generate_crs_symbols(pci, 0, sym as u8, cp, n_rb, &mut crs).unwrap();
        let v = crs_v_offset(0, 0, sym as u8, cp).unwrap();
        let k_off = (v + pci as usize % 6) % 6;
        for m in 0..12 {
            tx_grid[sym * n_sc + 6 * m + k_off] = crs[m];
        }
    }

    // Smooth frequency-selective channel H(k) = 1.2*exp(j*0.4) + 0.25*exp(-j*2*pi*k/128).
    let mut rx_grid = vec![Complex32::ZERO; n_sym_slot * n_sc];
    let mut rng = Rng(42);
    let sigma = 0.05f32;
    for sym in 0..n_sym_slot {
        for k in 0..n_sc {
            let h = Complex32::from_polar(1.2, 0.4)
                + Complex32::from_polar(0.25, -core::f32::consts::TAU * (k as f32) / 128.0);
            let n = Complex32::new(rng.next_gauss() * sigma, rng.next_gauss() * sigma);
            rx_grid[sym * n_sc + k] = tx_grid[sym * n_sc + k] * h + n;
        }
    }

    let mut h_est = vec![Complex32::ZERO; n_sym_slot * n_sc];
    let metrics = estimate_slot_channel(&rx_grid, pci, 0, 0, cp, n_rb, &mut h_est).unwrap();
    assert!(metrics.snr_db > 12.0, "expected high SNR, got {}", metrics.snr_db);
    for k in 6..(n_sc - 6) {
        let h_true = Complex32::from_polar(1.2, 0.4)
            + Complex32::from_polar(0.25, -core::f32::consts::TAU * (k as f32) / 128.0);
        let err = (h_est[k] - h_true).norm();
        assert!(err < 0.25, "channel err {err} at k={k}");
    }
}

#[test]
fn crc16_crc24a_crc24b_roundtrip_and_error_detection() {
    let payload = b"123456789";
    // Standard CCITT-FALSE / XMODEM CRC-16 check value for "123456789" (init 0x0000) is 0x31C3.
    let c16 = crc16_bytes(payload);
    assert_eq!(c16, 0x31c3);

    let mut bits16 = Vec::new();
    for &b in payload {
        for s in (0..8).rev() {
            bits16.push((b >> s) & 1);
        }
    }
    assert_eq!(crc16_bits(&bits16), c16);
    for s in (0..16).rev() {
        bits16.push(((c16 >> s) & 1) as u8);
    }
    assert_eq!(crc16_bits(&bits16), 0);

    // CRC-24A and CRC-24B: appending the CRC produces zero remainder and flipping 1 bit breaks it.
    let c24a = crc24a_bytes(payload);
    let c24b = crc24b_bytes(payload);
    assert_ne!(c24a, c24b);

    for (poly, expected) in [(CRC24A_POLY, c24a), (CRC24B_POLY, c24b)] {
        let mut bits = Vec::new();
        for &b in payload {
            for s in (0..8).rev() {
                bits.push((b >> s) & 1);
            }
        }
        assert_eq!(crc24_bits(&bits, poly), expected);
        for s in (0..24).rev() {
            bits.push(((expected >> s) & 1) as u8);
        }
        assert_eq!(crc24_bits(&bits, poly), 0);
        bits[17] ^= 1;
        assert_ne!(crc24_bits(&bits, poly), 0);
    }
}

#[test]
fn tbcc_roundtrip_with_rate_matching_and_bit_errors() {
    let mut rng = Rng(0x1337_cafe);
    for &k in &[40usize, 37, 43, 60] {
        let mut msg = vec![0u8; k];
        for b in &mut msg {
            *b = rng.next_bit();
        }
        let mut d0 = vec![0u8; k];
        let mut d1 = vec![0u8; k];
        let mut d2 = vec![0u8; k];
        tbcc_encode(&msg, &mut d0, &mut d1, &mut d2).unwrap();

        let e_len = k * 4; // Repetition rate matching
        let mut v_scratch = vec![0u8; 3 * cc_subblock_rows(k) * CC_SUBBLOCK_COLS];
        let mut encoded = vec![0u8; e_len];
        rate_match_cc(&d0, &d1, &d2, &mut v_scratch, &mut encoded).unwrap();

        let mut llrs: Vec<f32> = encoded.iter().map(|&b| if b == 0 { 2.0 } else { -2.0 }).collect();
        // Inject 8 hard bit flips (~5% BER).
        for pos in [3, 19, 41, 67, 89, 113, 131, 149] {
            if pos < llrs.len() {
                llrs[pos] = -llrs[pos];
            }
        }
        let mut dec = vec![0u8; k];
        rate_dematch_and_decode_tbcc(&llrs, k, &mut dec).unwrap();
        assert_eq!(dec, msg, "TBCC failed for K={k}");
    }
}

#[test]
fn qpp_table_entries_are_exact_bijections() {
    assert!(!QPP_TABLE.is_empty());
    for &(k_u16, f1_u16, f2_u16) in QPP_TABLE {
        let k = k_u16 as usize;
        let f1 = f1_u16 as usize;
        let f2 = f2_u16 as usize;
        let mut seen = vec![false; k];
        for i in 0..k {
            let p = qpp_interleave_index(i, k, f1, f2);
            assert!(p < k && !seen[p], "non-bijective QPP entry K={k} f1={f1} f2={f2}");
            seen[p] = true;
        }
    }
    assert_eq!(qpp_params(6144), Some((263, 480)));
    assert_eq!(qpp_params(40), Some((3, 10)));
    assert_eq!(qpp_params(464), Some((247, 58)));
}

#[test]
fn turbo_roundtrip_noiseless_and_awgn() {
    let mut rng = Rng(0xabcd_ef01_2345_6789);
    for &(k, num_filler, eb_n0_db) in &[
        (40usize, 0usize, 100.0f32),
        (168, 0, 2.5),
        (352, 0, 2.2),
        (464, 0, 2.5),
        (512, 8, 2.5),
        (1024, 0, 2.0),
        (1504, 0, 2.5),
        (6144, 0, 100.0),
    ] {
        let mut bits = vec![0u8; k];
        for i in num_filler..k {
            bits[i] = rng.next_bit();
        }
        let d_len = k + 4;
        let mut d0 = vec![0u8; d_len];
        let mut d1 = vec![0u8; d_len];
        let mut d2 = vec![0u8; d_len];
        turbo_encode(&bits, &mut d0, &mut d1, &mut d2).unwrap();

        // Rate-match at ~1/2.5 code rate (exercise puncturing/circular wrap too).
        let e_len = k * 3 + 12;
        let mut tx_e = vec![0u8; e_len];
        rate_match_turbo(&d0, &d1, &d2, num_filler, 0, None, &mut tx_e).unwrap();

        let rate = ((k - num_filler) as f32) / (e_len as f32);
        let sigma = if eb_n0_db > 50.0 {
            0.0
        } else {
            let lin = 10.0f32.powf(eb_n0_db / 10.0);
            (1.0 / (2.0 * rate * lin)).sqrt()
        };
        let llr_var = if sigma > 0.0 { sigma * sigma } else { 0.25 };
        let rx_llrs: Vec<f32> = tx_e
            .iter()
            .map(|&b| {
                let x = if b == 0 { 1.0 } else { -1.0 };
                let y = x + rng.next_gauss() * sigma;
                2.0 * y / llr_var
            })
            .collect();

        let mut s0 = vec![0.0f32; d_len];
        let mut s1 = vec![0.0f32; d_len];
        let mut s2 = vec![0.0f32; d_len];
        rate_dematch_turbo(&rx_llrs, k, num_filler, 0, None, &mut s0, &mut s1, &mut s2).unwrap();

        let n_win = (k + TURBO_WIN - 1) / TURBO_WIN;
        let mut ext = vec![0.0f32; k];
        let mut ext_tmp = vec![0.0f32; k];
        let mut alpha_cp = vec![[0.0f32; 8]; n_win];
        let mut scratch = TurboScratch {
            ext: &mut ext,
            ext_tmp: &mut ext_tmp,
            alpha_cp: &mut alpha_cp,
        };
        let mut dec = vec![0u8; k];
        turbo_decode(
            &s0,
            &s1,
            &s2,
            k,
            TurboConfig {
                iterations: if eb_n0_db > 50.0 { 2 } else { 8 },
                extrinsic_scale: 0.75,
            },
            &mut scratch,
            &mut dec,
        )
        .unwrap();
        assert_eq!(dec, bits, "Turbo failed for K={k} filler={num_filler} Eb/N0={eb_n0_db} dB");
    }
}

#[test]
fn pbch_mib_full_iq_1port_and_2port_all_phases_cfo_awgn_multipath() {
    let mut rng = Rng(0x2026_1220);

    // 1. Test 1-port and 2-port across all 4 scrambling phases, CFO, AWGN, and 2-tap multipath.
    for &(pci, ports, bw_prb, cfo_hz) in &[
        (151u16, 1u8, 50u8, 120.0f32),
        (246u16, 2u8, 100u8, -180.0f32),
        (0u16, 2u8, 25u8, 95.0f32),
        (503u16, 1u8, 6u8, -60.0f32),
    ] {
        for phase in 0..4u8 {
            let mib = Mib {
                dl_bw_prb: bw_prb,
                phich_duration_extended: phase & 1 == 1,
                phich_resource_raw: phase,
                sfn_msb8: 0x93 ^ phase,
                sfn_mod4: phase,
                num_ant_ports: ports,
                spare: 0,
            };
            let mut p0 = vec![Complex32::ZERO; SUBFRAME_SAMPLES_1P92M];
            let mut p1 = vec![Complex32::ZERO; SUBFRAME_SAMPLES_1P92M];
            encode_pbch_subframe0(
                &mib,
                pci,
                CyclicPrefix::Normal,
                &mut p0,
                if ports == 2 { Some(&mut p1) } else { None },
            )
            .unwrap();

            // Pass through distinct 2-tap multipath channels per port.
            let mut combined = vec![Complex32::ZERO; SUBFRAME_SAMPLES_1P92M];
            let h0_0 = Complex32::from_polar(1.0, 0.35);
            let h0_1 = Complex32::from_polar(0.22, -1.1);
            let h1_0 = Complex32::from_polar(0.85, -0.75);
            let h1_1 = Complex32::from_polar(0.18, 0.9);
            for n in 0..SUBFRAME_SAMPLES_1P92M {
                let mut y = p0[n] * h0_0;
                if n >= 1 {
                    y += p0[n - 1] * h0_1;
                }
                if ports == 2 {
                    y += p1[n] * h1_0;
                    if n >= 1 {
                        y += p1[n - 1] * h1_1;
                    }
                }
                combined[n] = y;
            }

            let mut iq = vec![Iq16::default(); SUBFRAME_SAMPLES_1P92M];
            apply_cfo_and_quantise(&combined, cfo_hz, SAMPLE_RATE_1P92M_HZ, 6000.0, &mut iq);
            add_awgn_iq16(&mut iq, 900.0, &mut rng);

            let got = decode_mib_from_subframe0(&iq, pci, cfo_hz).unwrap();
            assert_eq!(got, mib, "PBCH mismatch pci={pci} ports={ports} phase={phase}");
            assert_eq!(got.sfn(), ((mib.sfn_msb8 as u16) << 2) | (phase as u16));
        }
    }

    // 2. Test decode_mib_from_stream with arbitrary mid-buffer subframe-0 offset (413 samples).
    let pci = 151u16;
    let mib = Mib {
        dl_bw_prb: 50,
        phich_duration_extended: false,
        phich_resource_raw: 1,
        sfn_msb8: 0x5a,
        sfn_mod4: 2,
        num_ant_ports: 2,
        spare: 0,
    };
    let mut p0 = vec![Complex32::ZERO; SUBFRAME_SAMPLES_1P92M];
    let mut p1 = vec![Complex32::ZERO; SUBFRAME_SAMPLES_1P92M];
    encode_pbch_subframe0(&mib, pci, CyclicPrefix::Normal, &mut p0, Some(&mut p1)).unwrap();
    let mut sf_iq = vec![Iq16::default(); SUBFRAME_SAMPLES_1P92M];
    let combined: Vec<Complex32> = p0.iter().zip(p1.iter()).map(|(&a, &b)| a + b.scale(0.8)).collect();
    apply_cfo_and_quantise(&combined, -80.0, SAMPLE_RATE_1P92M_HZ, 6000.0, &mut sf_iq);

    let lead = 413usize;
    let mut stream = vec![Iq16::default(); lead + SUBFRAME_SAMPLES_1P92M + 600];
    stream[lead..lead + SUBFRAME_SAMPLES_1P92M].copy_from_slice(&sf_iq);
    add_awgn_iq16(&mut stream, 300.0, &mut rng);

    let res = decode_mib_from_stream(&stream, pci, -80.0).unwrap();
    assert_eq!(res.mib, mib);
    assert!(
        (res.subframe0_offset as isize - lead as isize).abs() <= 2,
        "offset {} too far from {}",
        res.subframe0_offset,
        lead
    );

    // 3. Test 4-port CRC-16 mask detection at bit/LLR level.
    let mib4 = Mib {
        dl_bw_prb: 100,
        phich_duration_extended: false,
        phich_resource_raw: 2,
        sfn_msb8: 0x3c,
        sfn_mod4: 3,
        num_ant_ports: 4,
        spare: 0,
    };
    let mut bits4 = [0u8; PBCH_BITS_NORMAL];
    encode_pbch_bits(&mib4, 246, CyclicPrefix::Normal, &mut bits4).unwrap();
    let llrs4: Vec<f32> = bits4.iter().map(|&b| if b == 0 { 1.0 } else { -1.0 }).collect();
    assert_eq!(decode_pbch_llrs(&llrs4, 246, CyclicPrefix::Normal).unwrap(), mib4);

    // 4. Reject pure AWGN (zero false positives across stream scan).
    let mut noise_stream = vec![Iq16::default(); SUBFRAME_SAMPLES_1P92M * 3];
    add_awgn_iq16(&mut noise_stream, 2000.0, &mut rng);
    assert!(decode_mib_from_stream(&noise_stream, 151, 0.0).is_err());

    // 5. Mid-buffer subframe 0 located 3+ ms into capture (non-multiple-of-slot offset).
    let late_lead = 3 * SUBFRAME_SAMPLES_1P92M + 689;
    let mut late_stream = vec![Iq16::default(); late_lead + SUBFRAME_SAMPLES_1P92M + 500];
    late_stream[late_lead..late_lead + SUBFRAME_SAMPLES_1P92M].copy_from_slice(&sf_iq);
    add_awgn_iq16(&mut late_stream, 300.0, &mut rng);
    let late_res = decode_mib_from_stream(&late_stream, pci, -80.0).unwrap();
    assert_eq!(late_res.mib, mib);
    assert!(
        (late_res.subframe0_offset as isize - late_lead as isize).abs() <= 2,
        "late offset {} too far from {}",
        late_res.subframe0_offset,
        late_lead
    );

    // 6. Low-SNR PBCH decode (~0 dB per sample).
    let mut low_snr = vec![Iq16::default(); SUBFRAME_SAMPLES_1P92M];
    apply_cfo_and_quantise(&combined, 45.0, SAMPLE_RATE_1P92M_HZ, 6000.0, &mut low_snr);
    add_awgn_iq16(&mut low_snr, 4200.0, &mut rng);
    let got_low = decode_mib_from_subframe0(&low_snr, pci, 45.0).unwrap();
    assert_eq!(got_low, mib);
}

#[test]
fn pcfich_all_cfi_and_dci_50prb_roundtrip_and_sfbc_pdsch_demap() {
    let mut rng = Rng(0x9988_7766);
    let pci = 246u16;
    let cp = CyclicPrefix::Normal;

    // PCFICH CFI = 1, 2, 3 under AWGN.
    for cfi in 1..=3u8 {
        let mut syms = [Complex32::ZERO; 16];
        encode_pcfich_symbols(cfi, pci, 0, &mut syms).unwrap();
        let n_rb = 6;
        let n_sc = n_rb * N_SC_RB;
        let mut rx = vec![Complex32::ZERO; n_sc];
        let h = Complex32::from_polar(1.1, -0.5);
        let h_vec = vec![h; n_sc];
        let mut idx = 0usize;
        for &k0 in &pcfich_reg_starts(pci, n_rb) {
            for off in 0..6 {
                let k = (k0 + off) % n_sc;
                if is_crs_re(pci, 0, 0, k, 2, cp) {
                    continue;
                }
                rx[k] = syms[idx] * h
                    + Complex32::new(rng.next_gauss() * 0.25, rng.next_gauss() * 0.25);
                idx += 1;
            }
        }
        assert_eq!(decode_pcfich(&rx, &h_vec, None, pci, 0, n_rb, cp).unwrap(), cfi);
    }

    // 50 PRB DCI 1A & 1C encode/parse roundtrip.
    let mut bits = [0u8; 64];
    let g1a = DciGrant {
        format: DciFormat::Format1A,
        rnti: SI_RNTI,
        aggregation: 4,
        cce_start: 0,
        prb_start: 12,
        prb_len: 8,
        distributed: true,
        mcs: 5,
        harq_pid: 3,
        ndi: true,
        rv_idx: 2,
        tpc: 1,
        gap_value: 0,
    };
    let l1a = encode_dci_bits(&g1a, 50, &mut bits).unwrap();
    assert_eq!(l1a, 27);
    assert_eq!(parse_dci_bits(DciFormat::Format1A, &bits[..l1a], 50, SI_RNTI, 4, 0).unwrap(), g1a);

    let g1c = DciGrant {
        format: DciFormat::Format1C,
        rnti: SI_RNTI,
        aggregation: 4,
        cce_start: 0,
        prb_start: 8,
        prb_len: 12,
        distributed: true,
        mcs: 14, // 392 bits
        harq_pid: 0,
        ndi: false,
        rv_idx: 0,
        tpc: 0,
        gap_value: 1,
    };
    let l1c = encode_dci_bits(&g1c, 50, &mut bits).unwrap();
    assert_eq!(l1c, 13);
    assert_eq!(parse_dci_bits(DciFormat::Format1C, &bits[..l1c], 50, SI_RNTI, 4, 0).unwrap(), g1c);

    // 2-port SFBC PDSCH soft LLR demap + Turbo decode (QPSK and 16QAM).
    for (modulation, tbs_bits, mcs_tag) in [
        (Modulation::Qpsk, 208usize, 0u8),
        (Modulation::Qam16, 440usize, 1u8),
    ] {
        let n_rb = 6usize;
        let n_sc = n_rb * N_SC_RB;
        let n_sym_sf = cp.symbols_per_subframe();
        let bps = modulation.bits_per_symbol();
        let ctrl_syms = 3usize;
        let mut n_res = 0usize;
        for sym in ctrl_syms..n_sym_sf {
            let slot = (sym / 7) as u8;
            let l = (sym % 7) as u8;
            for k in 0..n_sc {
                if !is_crs_re(pci, slot, l, k, 2, cp) {
                    n_res += 1;
                }
            }
        }
        let e_len = n_res * bps;
        let mut tb = vec![0u8; (tbs_bits + 7) / 8];
        for (i, b) in tb.iter_mut().enumerate() {
            *b = 0x3cu8.wrapping_add((i as u8).wrapping_mul(19)).wrapping_add(mcs_tag);
        }
        let b_len = tbs_bits + 24;
        let (k_cb, filler) = select_code_block_size(b_len).unwrap();
        let mut in_bits = vec![0u8; k_cb];
        for i in 0..tbs_bits {
            in_bits[filler + i] = (tb[i >> 3] >> (7 - (i & 7))) & 1;
        }
        let crc = crc24a_bits(&in_bits[filler..filler + tbs_bits]);
        for i in 0..24 {
            in_bits[filler + tbs_bits + i] = ((crc >> (23 - i)) & 1) as u8;
        }
        let mut d0 = vec![0u8; k_cb + 4];
        let mut d1 = vec![0u8; k_cb + 4];
        let mut d2 = vec![0u8; k_cb + 4];
        turbo_encode(&in_bits, &mut d0, &mut d1, &mut d2).unwrap();
        let mut e_bits = vec![0u8; e_len];
        rate_match_turbo(&d0, &d1, &d2, filler, 0, None, &mut e_bits).unwrap();
        let mut gold = GoldSeq::new((SI_RNTI as u32) * 16_384 + 512 + pci as u32);
        for b in &mut e_bits {
            *b ^= gold.next_bit();
        }
        let mut mod_syms = Vec::with_capacity(n_res);
        for i in 0..n_res {
            let s = match modulation {
                Modulation::Qpsk => Complex32::new(
                    INV_SQRT2 * (1.0 - 2.0 * e_bits[2 * i] as f32),
                    INV_SQRT2 * (1.0 - 2.0 * e_bits[2 * i + 1] as f32),
                ),
                Modulation::Qam16 => {
                    const IS10: f32 = 0.316_227_76;
                    Complex32::new(
                        IS10 * (1.0 - 2.0 * e_bits[4 * i] as f32)
                            * (2.0 - (1.0 - 2.0 * e_bits[4 * i + 2] as f32)),
                        IS10 * (1.0 - 2.0 * e_bits[4 * i + 1] as f32)
                            * (2.0 - (1.0 - 2.0 * e_bits[4 * i + 3] as f32)),
                    )
                }
                Modulation::Qam64 => map_64qam_symbol(
                    e_bits[6 * i],
                    e_bits[6 * i + 1],
                    e_bits[6 * i + 2],
                    e_bits[6 * i + 3],
                    e_bits[6 * i + 4],
                    e_bits[6 * i + 5],
                ),
            };
            mod_syms.push(s);
        }

        let h0 = Complex32::from_polar(1.0, 0.3);
        let h1 = Complex32::from_polar(0.75, -0.8);
        let mut rx_grid = vec![Complex32::ZERO; n_sym_sf * n_sc];
        let h0_grid = vec![h0; n_sym_sf * n_sc];
        let h1_grid = vec![h1; n_sym_sf * n_sc];
        let mut m_idx = 0usize;
        for sym in ctrl_syms..n_sym_sf {
            let slot = (sym / 7) as u8;
            let l = (sym % 7) as u8;
            let base = sym * n_sc;
            let mut k0 = 0usize;
            let mut have = false;
            for k in 0..n_sc {
                if is_crs_re(pci, slot, l, k, 2, cp) {
                    continue;
                }
                if !have {
                    k0 = k;
                    have = true;
                } else {
                    let x0 = mod_syms[m_idx];
                    let x1 = mod_syms[m_idx + 1];
                    m_idx += 2;
                    // TS 36.211 §6.3.4.3 2-port SFBC:
                    //   y^(0)(2i) = x0,   y^(1)(2i)   = -x1*
                    //   y^(0)(2i+1) = x1, y^(1)(2i+1) =  x0*
                    rx_grid[base + k0] =
                        h0 * x0.scale(INV_SQRT2) + h1 * (-x1.conj()).scale(INV_SQRT2);
                    rx_grid[base + k] =
                        h0 * x1.scale(INV_SQRT2) + h1 * x0.conj().scale(INV_SQRT2);
                    have = false;
                }
            }
        }
        let mut llrs = vec![0.0f32; e_len];
        let got_len = demap_pdsch_llrs(
            &rx_grid,
            &h0_grid,
            Some(&h1_grid),
            0.05,
            pci,
            1,
            SI_RNTI,
            n_rb,
            ctrl_syms,
            0,
            6,
            modulation,
            cp,
            false,
            &mut llrs,
        )
        .unwrap();
        assert_eq!(got_len, e_len);

        let mut s0 = vec![0.0f32; k_cb + 4];
        let mut s1 = vec![0.0f32; k_cb + 4];
        let mut s2 = vec![0.0f32; k_cb + 4];
        let mut ext = vec![0.0f32; k_cb];
        let mut ext_tmp = vec![0.0f32; k_cb];
        let mut alpha_cp = vec![[0.0f32; 8]; (k_cb + TURBO_WIN - 1) / TURBO_WIN];
        let mut scratch = TurboScratch {
            ext: &mut ext,
            ext_tmp: &mut ext_tmp,
            alpha_cp: &mut alpha_cp,
        };
        let mut bits_out = vec![0u8; k_cb];
        let mut tb_out = vec![0u8; tb.len()];
        let out_bytes = decode_pdsch_from_llrs(
            &llrs,
            tbs_bits,
            0,
            TurboConfig::default(),
            &mut s0,
            &mut s1,
            &mut s2,
            &mut scratch,
            &mut bits_out,
            &mut tb_out,
        )
        .unwrap();
        assert_eq!(out_bytes, tb.len());
        assert_eq!(tb_out, tb);
    }
}

#[test]
fn pcfich_pdcch_dci_1a_1c_and_pdsch_sib_full_iq_roundtrip() {
    let mut rng = Rng(0x51b1_51b2);
    let pci = 151u16;
    let cp = CyclicPrefix::Normal;
    let n_rb_dl = 6usize;
    let n_fft = 128usize;
    let n_sc = n_rb_dl * N_SC_RB;
    let n_sym_sf = cp.symbols_per_subframe();

    let mib = Mib {
        dl_bw_prb: 6,
        phich_duration_extended: false,
        phich_resource_raw: 0,
        sfn_msb8: 12,
        sfn_mod4: 1,
        num_ant_ports: 1,
        spare: 0,
    };

    // Test both DCI 1C (SI-RNTI, QPSK, TBS=208) and DCI 1A (C-RNTI, 16QAM, TBS=440).
    let cases = [
        (
            DciGrant {
                format: DciFormat::Format1C,
                rnti: SI_RNTI,
                aggregation: 4,
                cce_start: 0,
                prb_start: 0,
                prb_len: 6,
                distributed: true,
                mcs: 7, // Table 7.1.7.2.3-1 -> 208 bits (26 bytes)
                harq_pid: 0,
                ndi: false,
                rv_idx: 0,
                tpc: 0,
                gap_value: 0,
            },
            Modulation::Qpsk,
            5u8,
            2u8, // CFI=2 -> 3 control symbols at 6 PRB
        ),
        (
            DciGrant {
                format: DciFormat::Format1A,
                rnti: 0x4567, // C-RNTI
                aggregation: 4,
                cce_start: 0,
                prb_start: 0,
                prb_len: 6,
                distributed: false,
                mcs: 6, // Table 7.1.7.2.1-1 (N_PRB=6, I_TBS=6) -> 440 bits (55 bytes)
                harq_pid: 2,
                ndi: true,
                rv_idx: 0,
                tpc: 1,
                gap_value: 0,
            },
            Modulation::Qam16,
            1u8,
            2u8,
        ),
    ];

    for (grant, modulation, sf_idx, cfi) in cases {
        let tbs_bits = grant.tbs_bits().unwrap();
        let n_bytes = (tbs_bits + 7) / 8;
        let mut sib_bytes = vec![0u8; n_bytes];
        for (i, b) in sib_bytes.iter_mut().enumerate() {
            *b = (0xa5u8.wrapping_add((i as u8).wrapping_mul(37))) ^ (rng.next_bit() * 0x11);
        }

        let mut iq = vec![Iq16::default(); cp.subframe_samples(n_fft)];
        let mut grid = vec![Complex32::ZERO; n_sym_sf * n_sc];
        let mut fft_work = vec![Complex32::ZERO; n_fft];
        let mut regs = vec![PdcchRegCoord { sym: 0, k_start: 0 }; 180];
        let mut wa = vec![0u8; 6144];
        let mut wb = vec![0u8; 6148];
        let mut wc = vec![0u8; 6148];
        let mut wd = vec![0u8; 6148];
        let mut e_buf = vec![0u8; 4096];

        encode_dl_sib_subframe(
            &sib_bytes,
            tbs_bits,
            pci,
            sf_idx,
            cfi,
            &mib,
            &grant,
            modulation,
            n_rb_dl,
            n_fft,
            cp,
            sf_idx == 5,
            5500.0,
            &mut iq,
            &mut grid,
            &mut fft_work,
            &mut regs,
            &mut wa,
            &mut wb,
            &mut wc,
            &mut wd,
            &mut e_buf,
        )
        .unwrap();

        // Add mild AWGN.
        add_awgn_iq16(&mut iq, 220.0, &mut rng);

        // Full RX chain: OFDM -> CRS -> PCFICH -> PDCCH blind DCI 1A/1C -> PDSCH -> Turbo -> CRC-24A.
        let mut rx_grid = vec![Complex32::ZERO; n_sym_sf * n_sc];
        let mut h0_grid = vec![Complex32::ZERO; n_sym_sf * n_sc];
        let mut llrs = vec![0.0f32; 4096];
        let mut s0 = vec![0.0f32; 6148];
        let mut s1 = vec![0.0f32; 6148];
        let mut s2 = vec![0.0f32; 6148];
        let mut ext = vec![0.0f32; 6144];
        let mut ext_tmp = vec![0.0f32; 6144];
        let mut alpha_cp = vec![[0.0f32; 8]; (6144 + TURBO_WIN - 1) / TURBO_WIN];
        let mut t_scratch = TurboScratch {
            ext: &mut ext,
            ext_tmp: &mut ext_tmp,
            alpha_cp: &mut alpha_cp,
        };
        let mut bits_buf = vec![0u8; 6144];
        let mut out_tb = vec![0u8; n_bytes];

        let (got_grant, meta, metrics) = decode_dl_subframe_tb(
            &iq,
            pci,
            sf_idx,
            0.0,
            SAMPLE_RATE_1P92M_HZ,
            n_rb_dl,
            n_fft,
            cp,
            &mib,
            &[SI_RNTI, 0x0010, 0x4567],
            modulation,
            sf_idx == 5,
            &mut fft_work,
            &mut rx_grid,
            &mut h0_grid,
            None,
            &mut regs,
            &mut llrs,
            &mut s0,
            &mut s1,
            &mut s2,
            &mut t_scratch,
            &mut bits_buf,
            &mut out_tb,
        )
        .unwrap();

        assert_eq!(got_grant.format, grant.format);
        assert_eq!(got_grant.rnti, grant.rnti);
        assert_eq!(got_grant.prb_start, grant.prb_start);
        assert_eq!(got_grant.prb_len, grant.prb_len);
        assert_eq!(got_grant.mcs, grant.mcs);
        assert_eq!(meta.bit_len, tbs_bits);
        assert_eq!(meta.byte_len, n_bytes);
        assert_eq!(out_tb, sib_bytes, "SIB TB mismatch for {:?}", grant.format);
        assert!(metrics.snr_db > 15.0);
    }

    // Verify DCI 1A/1C payload widths and RIV roundtrips across 6..100 PRB.
    assert_eq!(dci_1a_len_fdd(6), 21);
    assert_eq!(dci_1a_len_fdd(50), 27);
    assert_eq!(dci_1a_len_fdd(100), 28);
    assert_eq!(dci_1c_len(6), 8);
    assert_eq!(dci_1c_len(50), 13);
    assert_eq!(dci_1c_len(100), 15);
    for &n_rb in &[6usize, 15, 25, 50, 75, 100] {
        for len in [1usize, 2, n_rb / 2, n_rb] {
            let start = 0;
            let riv = encode_riv(n_rb, start, len);
            assert_eq!(decode_riv(n_rb, riv).unwrap(), (start, len));
        }
    }
}

#[test]
fn pcfich_pdcch_dci_1a_1c_and_pdsch_sib_4port_sfbc_fstd_full_iq_roundtrip() {
    use openmac_lte::phy::pdcch_pdsch::{decode_pcfich_4port, encode_dl_sib_subframe_ports};

    let mut rng = Rng(0x4f07_5fbc);
    let cp = CyclicPrefix::Normal;
    let n_rb_dl = 6usize;
    let n_fft = 128usize;
    let n_sc = n_rb_dl * N_SC_RB;
    let n_sym_sf = cp.symbols_per_subframe();
    let sf_samples = cp.subframe_samples(n_fft);

    // 1. Direct 4-port PCFICH decode for CFI = 1, 2, 3 with 4 independent channels + AWGN.
    let pci_pcfich = 246u16;
    for cfi in 1..=3u8 {
        let mut syms = [Complex32::ZERO; 16];
        encode_pcfich_symbols(cfi, pci_pcfich, 0, &mut syms).unwrap();
        let h = [
            Complex32::from_polar(1.0, 0.25),
            Complex32::from_polar(0.85, -0.7),
            Complex32::from_polar(0.92, 1.1),
            Complex32::from_polar(0.78, -1.4),
        ];
        let mut rx_sym0 = vec![Complex32::ZERO; n_sc];
        let mut rx_sym1 = vec![Complex32::ZERO; n_sc];
        let h0_sym0 = vec![h[0]; n_sc];
        let h1_sym0 = vec![h[1]; n_sc];

        // Populate ports 2 and 3 CRS on symbol 1 so `decode_pcfich_4port` estimates them.
        let mut crs_buf = [Complex32::ZERO; 12];
        for port in [2u8, 3u8] {
            let v = crs_v_offset(port, 0, 1, cp).unwrap();
            generate_crs_symbols(pci_pcfich, 0, 1, cp, n_rb_dl, &mut crs_buf).unwrap();
            let k_off = (v + (pci_pcfich as usize % 6)) % 6;
            for m in 0..12 {
                rx_sym1[6 * m + k_off] = crs_buf[m] * h[port as usize]
                    + Complex32::new(rng.next_gauss() * 0.08, rng.next_gauss() * 0.08);
            }
        }

        let mut idx = 0usize;
        for &k0 in &pcfich_reg_starts(pci_pcfich, n_rb_dl) {
            let mut prev_k = 0usize;
            let mut prev_s = Complex32::ZERO;
            let mut have_prev = false;
            let mut pair_idx = 0usize;
            for off in 0..6 {
                let k = (k0 + off) % n_sc;
                if is_crs_re(pci_pcfich, 0, 0, k, 4, cp) {
                    continue;
                }
                let s = syms[idx];
                idx += 1;
                if !have_prev {
                    prev_k = k;
                    prev_s = s;
                    have_prev = true;
                } else {
                    let (pa, pb) = if (pair_idx & 1) == 0 { (0, 2) } else { (1, 3) };
                    rx_sym0[prev_k] = (h[pa] * prev_s - h[pb] * s.conj()).scale(INV_SQRT2)
                        + Complex32::new(rng.next_gauss() * 0.18, rng.next_gauss() * 0.18);
                    rx_sym0[k] = (h[pa] * s + h[pb] * prev_s.conj()).scale(INV_SQRT2)
                        + Complex32::new(rng.next_gauss() * 0.18, rng.next_gauss() * 0.18);
                    have_prev = false;
                    pair_idx += 1;
                }
            }
        }
        assert_eq!(
            decode_pcfich_4port(&rx_sym0, &rx_sym1, &h0_sym0, &h1_sym0, None, pci_pcfich, 0, n_rb_dl, cp)
                .unwrap(),
            cfi
        );
    }

    // 2. Full IQ 4-port SFBC-FSTD: 4 distinct 2-tap multipath channels + CFO + AWGN.
    let mib4 = Mib {
        dl_bw_prb: 6,
        phich_duration_extended: false,
        phich_resource_raw: 0,
        sfn_msb8: 21,
        sfn_mod4: 3,
        num_ant_ports: 4,
        spare: 0,
    };
    let cases = [
        (
            151u16,
            DciGrant {
                format: DciFormat::Format1C,
                rnti: SI_RNTI,
                aggregation: 2, // 6 PRB, CFI=2, 4-port gives 3 CCEs
                cce_start: 0,
                prb_start: 0,
                prb_len: 6,
                distributed: true,
                mcs: 7, // 208 bits (26 bytes)
                harq_pid: 0,
                ndi: false,
                rv_idx: 0,
                tpc: 0,
                gap_value: 0,
            },
            Modulation::Qpsk,
            5u8,
            2u8,
            140.0f32,
        ),
        (
            246u16,
            DciGrant {
                format: DciFormat::Format1A,
                rnti: 0x4567,
                aggregation: 2,
                cce_start: 0,
                prb_start: 0,
                prb_len: 6,
                distributed: false,
                mcs: 6, // 440 bits (55 bytes)
                harq_pid: 1,
                ndi: true,
                rv_idx: 0,
                tpc: 0,
                gap_value: 0,
            },
            Modulation::Qam16,
            1u8,
            2u8,
            -110.0f32,
        ),
        (
            33u16,
            DciGrant {
                format: DciFormat::Format1C,
                rnti: SI_RNTI,
                aggregation: 1, // 6 PRB, CFI=1, 4-port gives 17 REGs = 1 CCE (tests sym 1 CRS skip)
                cce_start: 0,
                prb_start: 0,
                prb_len: 6,
                distributed: true,
                mcs: 7, // 208 bits (26 bytes)
                harq_pid: 0,
                ndi: false,
                rv_idx: 0,
                tpc: 0,
                gap_value: 0,
            },
            Modulation::Qpsk,
            2u8,
            1u8,
            90.0f32,
        ),
    ];

    let taps = [
        (Complex32::from_polar(1.00, 0.30), Complex32::from_polar(0.20, -1.05)),
        (Complex32::from_polar(0.88, -0.65), Complex32::from_polar(0.16, 0.85)),
        (Complex32::from_polar(0.94, 1.15), Complex32::from_polar(0.18, -0.55)),
        (Complex32::from_polar(0.82, -1.35), Complex32::from_polar(0.14, 1.40)),
    ];

    let mut grid4 = vec![Complex32::ZERO; 4 * n_sym_sf * n_sc];
    let mut fft_work = vec![Complex32::ZERO; n_fft];
    let mut regs = vec![PdcchRegCoord { sym: 0, k_start: 0 }; 180];
    let mut wa = vec![0u8; 6144];
    let mut wb = vec![0u8; 6148];
    let mut wc = vec![0u8; 6148];
    let mut wd = vec![0u8; 6148];
    let mut e_buf = vec![0u8; 4096];
    let mut rx_grid = vec![Complex32::ZERO; n_sym_sf * n_sc];
    let mut h0_grid = vec![Complex32::ZERO; n_sym_sf * n_sc];
    let mut h1_grid = vec![Complex32::ZERO; n_sym_sf * n_sc];
    let mut llrs = vec![0.0f32; 4096];
    let mut s0 = vec![0.0f32; 6148];
    let mut s1 = vec![0.0f32; 6148];
    let mut s2 = vec![0.0f32; 6148];
    let mut ext = vec![0.0f32; 6144];
    let mut ext_tmp = vec![0.0f32; 6144];
    let mut alpha_cp = vec![[0.0f32; 8]; (6144 + TURBO_WIN - 1) / TURBO_WIN];
    let mut bits_buf = vec![0u8; 6144];

    for (pci, grant, modulation, sf_idx, cfi, cfo_hz) in cases {
        let tbs_bits = grant.tbs_bits().unwrap();
        let n_bytes = (tbs_bits + 7) / 8;
        let mut sib_bytes = vec![0u8; n_bytes];
        for (i, b) in sib_bytes.iter_mut().enumerate() {
            *b = (0x5au8.wrapping_add((i as u8).wrapping_mul(29))) ^ (rng.next_bit() * 0x33);
        }

        let mut p0 = vec![Complex32::ZERO; sf_samples];
        let mut p1 = vec![Complex32::ZERO; sf_samples];
        let mut p2 = vec![Complex32::ZERO; sf_samples];
        let mut p3 = vec![Complex32::ZERO; sf_samples];
        {
            let mut port_slices: [&mut [Complex32]; 4] = [&mut p0, &mut p1, &mut p2, &mut p3];
            encode_dl_sib_subframe_ports(
                &sib_bytes,
                tbs_bits,
                pci,
                sf_idx,
                cfi,
                &mib4,
                &grant,
                modulation,
                n_rb_dl,
                n_fft,
                cp,
                sf_idx == 5,
                &mut port_slices,
                &mut grid4,
                &mut fft_work,
                &mut regs,
                &mut wa,
                &mut wb,
                &mut wc,
                &mut wd,
                &mut e_buf,
            )
            .unwrap();
        }

        let ports = [&p0, &p1, &p2, &p3];
        let mut combined = vec![Complex32::ZERO; sf_samples];
        for n in 0..sf_samples {
            let mut y = Complex32::ZERO;
            for (p, &(h0, h1)) in taps.iter().enumerate() {
                y += ports[p][n] * h0;
                if n >= 1 {
                    y += ports[p][n - 1] * h1;
                }
            }
            combined[n] = y;
        }
        let mut iq = vec![Iq16::default(); sf_samples];
        apply_cfo_and_quantise(&combined, cfo_hz, SAMPLE_RATE_1P92M_HZ, 5500.0, &mut iq);
        add_awgn_iq16(&mut iq, 240.0, &mut rng);

        let mut t_scratch = TurboScratch {
            ext: &mut ext,
            ext_tmp: &mut ext_tmp,
            alpha_cp: &mut alpha_cp,
        };
        let mut out_tb = vec![0u8; n_bytes];
        let (got_grant, meta, metrics) = decode_dl_subframe_tb(
            &iq,
            pci,
            sf_idx,
            cfo_hz,
            SAMPLE_RATE_1P92M_HZ,
            n_rb_dl,
            n_fft,
            cp,
            &mib4,
            &[SI_RNTI, 0x0010, 0x4567],
            modulation,
            sf_idx == 5,
            &mut fft_work,
            &mut rx_grid,
            &mut h0_grid,
            Some(&mut h1_grid),
            &mut regs,
            &mut llrs,
            &mut s0,
            &mut s1,
            &mut s2,
            &mut t_scratch,
            &mut bits_buf,
            &mut out_tb,
        )
        .unwrap();

        assert_eq!(got_grant.format, grant.format);
        assert_eq!(got_grant.rnti, grant.rnti);
        assert_eq!(got_grant.prb_start, grant.prb_start);
        assert_eq!(got_grant.prb_len, grant.prb_len);
        assert_eq!(got_grant.mcs, grant.mcs);
        assert_eq!(meta.bit_len, tbs_bits);
        assert_eq!(meta.byte_len, n_bytes);
        assert_eq!(out_tb, sib_bytes, "4-port SIB mismatch pci={pci} cfi={cfi} mod={modulation:?}");
        assert!(metrics.snr_db > 10.0, "expected solid 4-port SNR, got {}", metrics.snr_db);
    }

    // 3. Verify `encode_dl_sib_subframe` flat-channel helper for 2-port and 4-port.
    for num_ports in [2u8, 4u8] {
        let mib = Mib {
            num_ant_ports: num_ports,
            ..mib4
        };
        let grant = DciGrant {
            format: DciFormat::Format1C,
            rnti: SI_RNTI,
            aggregation: 2,
            cce_start: 0,
            prb_start: 0,
            prb_len: 6,
            distributed: true,
            mcs: 7,
            harq_pid: 0,
            ndi: false,
            rv_idx: 0,
            tpc: 0,
            gap_value: 0,
        };
        let tb: Vec<u8> = (0..26u8).map(|i| 0xc3u8.wrapping_add(i.wrapping_mul(11))).collect();
        let mut iq = vec![Iq16::default(); sf_samples];
        encode_dl_sib_subframe(
            &tb,
            208,
            151,
            1,
            2,
            &mib,
            &grant,
            Modulation::Qpsk,
            n_rb_dl,
            n_fft,
            cp,
            false,
            5500.0,
            &mut iq,
            &mut grid4[..n_sym_sf * n_sc],
            &mut fft_work,
            &mut regs,
            &mut wa,
            &mut wb,
            &mut wc,
            &mut wd,
            &mut e_buf,
        )
        .unwrap();
        add_awgn_iq16(&mut iq, 200.0, &mut rng);

        let mut t_scratch = TurboScratch {
            ext: &mut ext,
            ext_tmp: &mut ext_tmp,
            alpha_cp: &mut alpha_cp,
        };
        let mut out_tb = vec![0u8; 26];
        let (got_grant, meta, _) = decode_dl_subframe_tb(
            &iq,
            151,
            1,
            0.0,
            SAMPLE_RATE_1P92M_HZ,
            n_rb_dl,
            n_fft,
            cp,
            &mib,
            &[SI_RNTI],
            Modulation::Qpsk,
            false,
            &mut fft_work,
            &mut rx_grid,
            &mut h0_grid,
            Some(&mut h1_grid),
            &mut regs,
            &mut llrs,
            &mut s0,
            &mut s1,
            &mut s2,
            &mut t_scratch,
            &mut bits_buf,
            &mut out_tb,
        )
        .unwrap();
        assert_eq!(got_grant.rnti, SI_RNTI);
        assert_eq!(meta.bit_len, 208);
        assert_eq!(out_tb, tb, "flat helper mismatch num_ports={num_ports}");
    }
}
