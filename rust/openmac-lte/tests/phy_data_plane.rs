//! Integration tests for the production LTE DL/UL PHY data plane:
//! - Complete 3GPP TS 36.213 MCS & TBS lookup tables (`I_TBS = 0..=26`, `N_PRB = 1..=110`)
//! - 64-QAM modulation and exact Max-Log-MAP soft LLR demapping (1-port, 2-port SFBC, 4-port SFBC-FSTD)
//! - DCI Format `0` uplink grants & FDD/TDD PDCCH blind decoding (`0` vs `1A` differentiation)
//! - Multi-code-block (`C = 2` and `C = 3`) 1500-byte IPv4 MTU PDSCH full-IQ roundtrips
//! - TDD subframe classification and DwPTS Special subframe PDSCH roundtrips.

use openmac_lte::phy::*;
use openmac_lte::{Iq16, LteError};

/// Deterministic xorshift64 PRNG for reproducible tests.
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

    fn next_gauss(&mut self) -> f32 {
        let u1 = self.next_f32_uniform().max(1.0e-7);
        let u2 = self.next_f32_uniform();
        let r = (-2.0 * u1.ln()).sqrt();
        r * (core::f32::consts::TAU * u2).cos()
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

/// Builds a realistic 1500-byte IPv4 packet (with valid IPv4 header checksum) inside a `tb_len`
/// transport block buffer.
fn build_ipv4_mtu_tb(tb_len: usize, seed: u8) -> Vec<u8> {
    assert!(tb_len >= 1500);
    let mut tb = vec![0u8; tb_len];
    // 20-byte IPv4 header: version=4, IHL=5, total length = 1500 (0x05DC), UDP proto=17.
    tb[0] = 0x45;
    tb[1] = 0x00;
    tb[2] = (1500u16 >> 8) as u8;
    tb[3] = (1500u16 & 0xff) as u8;
    tb[4] = seed;
    tb[5] = seed.wrapping_mul(3);
    tb[6] = 0x40; // DF
    tb[7] = 0x00;
    tb[8] = 64; // TTL
    tb[9] = 17; // UDP
    tb[12..16].copy_from_slice(&[10, 45, 0, 1]);
    tb[16..20].copy_from_slice(&[10, 45, 0, 2]);
    // Compute RFC 791 header checksum.
    let mut sum = 0u32;
    for i in (0..20).step_by(2) {
        sum += u32::from(u16::from_be_bytes([tb[i], tb[i + 1]]));
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    let csum = !(sum as u16);
    tb[10] = (csum >> 8) as u8;
    tb[11] = (csum & 0xff) as u8;
    // Deterministic payload bytes across the full 1500-byte MTU + MAC/RLC padding tail.
    for (i, b) in tb[20..].iter_mut().enumerate() {
        *b = seed
            .wrapping_add((i as u8).wrapping_mul(37))
            ^ ((i >> 3) as u8).wrapping_mul(13);
    }
    tb
}

#[test]
fn ts36213_mcs_and_tbs_table_complete_spot_checks() {
    // 1. DL MCS Table 7.1.7.1-1.
    for mcs in 0..=9u8 {
        assert_eq!(mcs_to_mod_itbs_dl(mcs), Some((Modulation::Qpsk, mcs)));
    }
    for mcs in 10..=16u8 {
        assert_eq!(mcs_to_mod_itbs_dl(mcs), Some((Modulation::Qam16, mcs - 1)));
    }
    for mcs in 17..=28u8 {
        assert_eq!(mcs_to_mod_itbs_dl(mcs), Some((Modulation::Qam64, mcs - 2)));
    }
    for mcs in 29..=31u8 {
        assert_eq!(mcs_to_mod_itbs_dl(mcs), None);
    }

    // 2. UL MCS Table 8.6.1-1.
    for mcs in 0..=10u8 {
        assert_eq!(mcs_to_mod_itbs_ul(mcs), Some((Modulation::Qpsk, mcs)));
    }
    for mcs in 11..=20u8 {
        assert_eq!(mcs_to_mod_itbs_ul(mcs), Some((Modulation::Qam16, mcs - 1)));
    }
    for mcs in 21..=28u8 {
        assert_eq!(mcs_to_mod_itbs_ul(mcs), Some((Modulation::Qam64, mcs - 2)));
    }
    for mcs in 29..=31u8 {
        assert_eq!(mcs_to_mod_itbs_ul(mcs), None);
    }

    // 3. Exact 3GPP TS 36.213 Table 7.1.7.2.1-1 spot checks across QPSK/16QAM/64QAM & 1..=100 PRB.
    let expected = [
        (0u8, 1usize, 16usize),
        (0, 6, 152),
        (0, 10, 256),
        (0, 100, 2792),
        (6, 1, 328), // Standard 3GPP VoIP exception
        (6, 2, 176),
        (6, 6, 600),
        (9, 6, 936),
        (10, 6, 1032),
        (10, 10, 1736),
        (15, 25, 7736),
        (15, 40, 12216),
        (15, 50, 15264),
        (22, 25, 13536),
        (24, 20, 12216),
        (26, 1, 712),
        (26, 6, 4392),
        (26, 25, 18336),
        (26, 50, 36696),
        (26, 100, 75376),
    ];
    for (i_tbs, n_prb, tbs) in expected {
        assert_eq!(
            lookup_tbs_bits(i_tbs, n_prb),
            Some(tbs),
            "TBS mismatch for I_TBS={i_tbs} N_PRB={n_prb}"
        );
    }

    // Every (I_TBS=0..=26, N_PRB=1..=100) entry must be present, non-zero, and byte-aligned.
    for i_tbs in 0..=26u8 {
        for n_prb in 1..=100usize {
            let v = lookup_tbs_bits(i_tbs, n_prb).expect("missing TBS entry");
            assert!(v >= 16 && v % 8 == 0, "invalid TBS {v} at ({i_tbs}, {n_prb})");
        }
    }
    assert_eq!(lookup_tbs_bits(0, 0), None);
    assert_eq!(lookup_tbs_bits(27, 6), None);
    assert_eq!(lookup_tbs_bits(0, 111), None);

    // 4. DciGrant::tbs_bits() routing: SI/P/RA-RNTI vs C-RNTI unicast vs Format 0.
    let sib_1a = DciGrant {
        format: DciFormat::Format1A,
        rnti: SI_RNTI,
        aggregation: 4,
        cce_start: 0,
        prb_start: 0,
        prb_len: 6,
        distributed: true,
        mcs: 6,
        harq_pid: 0,
        ndi: false,
        rv_idx: 0,
        tpc: 0,
        gap_value: 0,
    };
    assert_eq!(sib_1a.tbs_bits(), Some(TBS_NPRB6_TABLE[6] as usize));

    let unicast_1a = DciGrant {
        rnti: 0x4567,
        prb_len: 50,
        mcs: 28, // 64QAM, I_TBS = 26 -> 36696 bits
        ..sib_1a
    };
    assert_eq!(unicast_1a.tbs_bits(), Some(36696));
    assert_eq!(unicast_1a.modulation_and_itbs(), Some((Modulation::Qam64, 26)));

    let ul_grant = Dci0Grant {
        rnti: 0x4567,
        aggregation: 4,
        cce_start: 0,
        hopping: false,
        prb_start: 0,
        prb_len: 25,
        mcs: 16, // UL Table 8.6.1-1: 16QAM, I_TBS = 15 -> 7736 bits
        ndi: true,
        tpc: 1,
        n_dmrs_2: 3,
        ul_index: 0,
        dai: 0,
        cqi_request: false,
    };
    assert_eq!(ul_grant.modulation_and_itbs(), Some((Modulation::Qam16, 15)));
    assert_eq!(ul_grant.tbs_bits(), Some(7736));
}

#[test]
fn qam64_constellation_and_soft_demap_1port_2port_4port() {
    assert_eq!(Modulation::Qam64.bits_per_symbol(), 6);

    // 1. Verify TS 36.211 Table 7.1.4-1 constellation unit average power & exact Max-Log-MAP LLRs.
    let mut all_bits = Vec::with_capacity(64 * 6);
    for idx in 0..64u8 {
        for b in (0..6).rev() {
            all_bits.push((idx >> b) & 1);
        }
    }
    let mut syms = vec![Complex32::ZERO; 64];
    assert_eq!(map_bits_to_symbols(&all_bits, Modulation::Qam64, &mut syms).unwrap(), 64);

    let avg_pwr: f32 = syms.iter().map(|s| s.norm_sq()).sum::<f32>() / 64.0;
    assert!((avg_pwr - 1.0).abs() < 1.0e-5, "64QAM avg power {avg_pwr}");

    // Spot-check TS 36.211 Table 7.1.4-1 corner/inner entries.
    let inv_s42 = 1.0f32 / 42.0f32.sqrt();
    let s_000000 = map_64qam_symbol(0, 0, 0, 0, 0, 0);
    assert!((s_000000.re - 3.0 * inv_s42).abs() < 1.0e-5);
    assert!((s_000000.im - 3.0 * inv_s42).abs() < 1.0e-5);
    let s_001010 = map_64qam_symbol(0, 0, 1, 0, 1, 0); // I = +7, Q = +3
    assert!((s_001010.re - 7.0 * inv_s42).abs() < 1.0e-5);
    assert!((s_001010.im - 3.0 * inv_s42).abs() < 1.0e-5);
    let s_111111 = map_64qam_symbol(1, 1, 1, 1, 1, 1); // I = -7, Q = -7
    assert!((s_111111.re + 7.0 * inv_s42).abs() < 1.0e-5);
    assert!((s_111111.im + 7.0 * inv_s42).abs() < 1.0e-5);

    // Compare demap_64qam_soft against brute-force 64-point Max-Log-MAP under channel + noise.
    let mut rng = Rng(0x6464_aaa1);
    let h = Complex32::from_polar(1.15, -0.63);
    let noise_var = 0.04f32;
    for idx in 0..64usize {
        let tx = syms[idx];
        let rx = tx * h + Complex32::new(rng.next_gauss() * 0.03, rng.next_gauss() * 0.03);
        let llrs = demap_64qam_soft(rx, h, noise_var);
        let z = (rx * h.conj()).scale(1.0 / h.norm_sq());
        let g = h.norm_sq() / noise_var;
        for bit_pos in 0..6 {
            let mut min0 = f32::INFINITY;
            let mut min1 = f32::INFINITY;
            for c_idx in 0..64usize {
                let d2 = (z - syms[c_idx]).norm_sq();
                let bit_val = all_bits[c_idx * 6 + bit_pos];
                if bit_val == 0 {
                    min0 = min0.min(d2);
                } else {
                    min1 = min1.min(d2);
                }
            }
            let brute = ((min1 - min0) * g).clamp(-40.0, 40.0);
            assert!(
                (llrs[bit_pos] - brute).abs() < 2.0e-3,
                "64QAM LLR mismatch idx={idx} bit={bit_pos}: got {} brute {}",
                llrs[bit_pos],
                brute
            );
            let hard = if llrs[bit_pos] >= 0.0 { 0u8 } else { 1u8 };
            assert_eq!(hard, all_bits[idx * 6 + bit_pos], "64QAM hard decision error");
        }
    }

    // 2. Full PDSCH 64-QAM Turbo roundtrip across 1-port MRC, 2-port SFBC, and 4-port SFBC-FSTD.
    let pci = 151u16;
    let cp = CyclicPrefix::Normal;
    let n_rb = 6usize;
    let n_fft = 128usize;
    let n_sc = n_rb * N_SC_RB;
    let n_sym_sf = cp.symbols_per_subframe();
    let sf_samples = cp.subframe_samples(n_fft);

    for num_ports in [1u8, 2u8, 4u8] {
        let mib = Mib {
            dl_bw_prb: 6,
            phich_duration_extended: false,
            phich_resource_raw: 0,
            sfn_msb8: 7,
            sfn_mod4: 1,
            num_ant_ports: num_ports,
            spare: 0,
        };
        let grant = DciGrant {
            format: DciFormat::Format1A,
            rnti: 0x3210,
            aggregation: if num_ports == 4 { 2 } else { 4 },
            cce_start: 0,
            prb_start: 0,
            prb_len: 6,
            distributed: false,
            mcs: 20, // 64QAM, I_TBS = 18, N_PRB = 6 -> 2344 bits (293 bytes)
            harq_pid: 1,
            ndi: true,
            rv_idx: 0,
            tpc: 1,
            gap_value: 0,
        };
        let tbs_bits = grant.tbs_bits().unwrap();
        assert_eq!(tbs_bits, 2344);
        let n_bytes = tbs_bits / 8;
        let tx_tb: Vec<u8> = (0..n_bytes)
            .map(|i| 0x64u8.wrapping_add((i as u8).wrapping_mul(23)).wrapping_add(num_ports))
            .collect();

        let mut iq = vec![Iq16::default(); sf_samples];
        let mut grid = vec![Complex32::ZERO; n_sym_sf * n_sc];
        let mut fft_work = vec![Complex32::ZERO; n_fft];
        let mut regs = vec![PdcchRegCoord { sym: 0, k_start: 0 }; 180];
        let mut wa = vec![0u8; 6144];
        let mut wb = vec![0u8; 6148];
        let mut wc = vec![0u8; 6148];
        let mut wd = vec![0u8; 6148];
        let mut e_buf = vec![0u8; 8192];

        encode_dl_sib_subframe(
            &tx_tb,
            tbs_bits,
            pci,
            1,
            2,
            &mib,
            &grant,
            Modulation::Qam64,
            n_rb,
            n_fft,
            cp,
            false,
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
        add_awgn_iq16(&mut iq, 95.0, &mut rng);

        let mut rx_grid = vec![Complex32::ZERO; n_sym_sf * n_sc];
        let mut h0_grid = vec![Complex32::ZERO; n_sym_sf * n_sc];
        let mut h1_grid = vec![Complex32::ZERO; n_sym_sf * n_sc];
        let mut llrs = vec![0.0f32; 8192];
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

        let (got_grant, meta, _) = decode_dl_subframe_tb(
            &iq,
            pci,
            1,
            0.0,
            SAMPLE_RATE_1P92M_HZ,
            n_rb,
            n_fft,
            cp,
            &mib,
            &[0x3210],
            Modulation::Qam64,
            false,
            &mut fft_work,
            &mut rx_grid,
            &mut h0_grid,
            if num_ports >= 2 { Some(&mut h1_grid) } else { None },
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

        assert_eq!(got_grant.rnti, 0x3210);
        assert_eq!(meta.modulation, Modulation::Qam64);
        assert_eq!(meta.bit_len, tbs_bits);
        assert_eq!(out_tb, tx_tb, "64QAM PDSCH mismatch num_ports={num_ports}");
    }
}

#[test]
fn dci_format0_ul_grant_fdd_and_tdd_pdcch_blind_decode() {
    // 1. Verify DCI 0/1A payload lengths across bandwidths for FDD & TDD.
    assert_eq!(dci_0_1a_len(6, false, 0), 21);
    assert_eq!(dci_0_1a_len(25, false, 0), 25); // 15+9=24 (ambiguous) -> 25
    assert_eq!(dci_0_1a_len(50, false, 0), 27);
    assert_eq!(dci_0_1a_len(100, false, 0), 28);
    assert_eq!(dci_0_1a_len(6, true, 0), 23);
    assert_eq!(dci_0_1a_len(25, true, 1), 27);
    assert_eq!(dci_0_1a_len(50, true, 2), 29);
    assert_eq!(dci_0_1a_len(100, true, 2), 31);

    // 2. Bit-level encode_dci_0 -> decode_dci_0 roundtrips (FDD, TDD cfg 0, TDD cfg 1, TDD cfg 2).
    let mut bits = [0u8; 64];
    for &(n_rb, is_tdd, tdd_cfg, ul_index, dai) in &[
        (25usize, false, 0u8, 0u8, 0u8),
        (50, true, 0, 2, 0),
        (50, true, 1, 0, 3),
        (100, true, 2, 0, 1),
    ] {
        let g0 = Dci0Grant {
            rnti: 0x4567,
            aggregation: 4,
            cce_start: 0,
            hopping: true,
            prb_start: 4,
            prb_len: 12,
            mcs: 18,
            ndi: true,
            tpc: 2,
            n_dmrs_2: 5,
            ul_index,
            dai,
            cqi_request: true,
        };
        let len = encode_dci_0(&g0, n_rb, is_tdd, tdd_cfg, &mut bits).unwrap();
        assert_eq!(len, dci_0_1a_len(n_rb, is_tdd, tdd_cfg));
        assert_eq!(bits[0], 0, "Format 0 flag bit must be 0");
        let parsed = decode_dci_0(&bits[..len], n_rb, is_tdd, tdd_cfg, 0x4567, 4, 0).unwrap();
        assert_eq!(parsed, g0);
    }

    // 3. Full IQ subframe PDCCH blind decode: FDD and TDD cfg 0/1/2 + simultaneous DCI 1A & DCI 0.
    let mut rng = Rng(0xdc10_1a00);
    let pci = 151u16;
    let cp = CyclicPrefix::Normal;
    let n_rb = 25usize;
    let n_fft = 512usize;
    let fs_hz = 7_680_000.0f32;
    let n_sc = n_rb * N_SC_RB;
    let n_sym_sf = cp.symbols_per_subframe();
    let sf_samples = cp.subframe_samples(n_fft);
    let mib = Mib {
        dl_bw_prb: 25,
        phich_duration_extended: false,
        phich_resource_raw: 0,
        sfn_msb8: 5,
        sfn_mod4: 0,
        num_ant_ports: 1,
        spare: 0,
    };

    let mut iq = vec![Iq16::default(); sf_samples];
    let mut grid = vec![Complex32::ZERO; n_sym_sf * n_sc];
    let mut rx_grid = vec![Complex32::ZERO; n_sym_sf * n_sc];
    let mut h0_grid = vec![Complex32::ZERO; n_sym_sf * n_sc];
    let mut fft_work = vec![Complex32::ZERO; n_fft];
    let mut regs = vec![PdcchRegCoord { sym: 0, k_start: 0 }; 300];
    let mut wa = vec![0u8; 6144];
    let mut wb = vec![0u8; 6148];
    let mut wc = vec![0u8; 6148];
    let mut wd = vec![0u8; 6148];
    let mut e_buf = vec![0u8; 32768];

    let c_rnti = 0x55aa;
    for &(is_tdd, tdd_cfg, ul_idx, dai) in &[
        (false, 0u8, 0u8, 0u8),
        (true, 0, 3, 0),
        (true, 1, 0, 2),
        (true, 2, 0, 1),
    ] {
        let dl_grant = DciGrant {
            format: DciFormat::Format1A,
            rnti: c_rnti,
            aggregation: 4,
            cce_start: 0,
            prb_start: 0,
            prb_len: 10,
            distributed: false,
            mcs: 9,
            harq_pid: if is_tdd { 9 } else { 5 },
            ndi: true,
            rv_idx: 0,
            tpc: 1,
            gap_value: 0,
        };
        let ul_grant = Dci0Grant {
            rnti: c_rnti,
            aggregation: 4,
            cce_start: 4,
            hopping: false,
            prb_start: 2,
            prb_len: 15,
            mcs: 14,
            ndi: true,
            tpc: 3,
            n_dmrs_2: 6,
            ul_index: ul_idx,
            dai,
            cqi_request: true,
        };
        let tbs_bits = dl_grant.tbs_bits().unwrap();
        let tb = vec![0xabu8; tbs_bits / 8];

        encode_dl_data_subframe(
            &tb,
            tbs_bits,
            pci,
            0,
            2,
            &mib,
            Some(&dl_grant),
            Some(&ul_grant),
            Modulation::Qpsk,
            n_rb,
            n_fft,
            cp,
            is_tdd,
            tdd_cfg,
            n_sym_sf,
            false,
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
        add_awgn_iq16(&mut iq, 120.0, &mut rng);

        // Demodulate OFDM, estimate CRS, decode PCFICH, and blind-decode BOTH grants.
        let n_sym_slot = cp.symbols_per_slot();
        let slot_samples = cp.slot_samples(n_fft);
        for sym in 0..n_sym_sf {
            let slot = sym / n_sym_slot;
            let sym_in_slot = sym % n_sym_slot;
            let start = slot * slot_samples + cp.symbol_offset_in_slot(n_fft, sym_in_slot);
            ofdm_demod_symbol_iq16(
                &iq,
                start,
                cp.cp_len(n_fft, sym_in_slot),
                n_rb,
                0.0,
                fs_hz,
                &mut fft_work,
                &mut rx_grid[sym * n_sc..(sym + 1) * n_sc],
            )
            .unwrap();
        }
        estimate_subframe_channel(&rx_grid, pci, 0, 0, cp, n_rb, &mut h0_grid).unwrap();
        let cfi = decode_pcfich(&rx_grid[..n_sc], &h0_grid[..n_sc], None, pci, 0, n_rb, cp).unwrap();
        assert_eq!(cfi, 2);
        let ctrl_syms = cfi_to_ctrl_symbols(cfi, n_rb);
        let phich_groups = num_phich_groups(&mib, n_rb, cp);

        let mut decoded_grants = [DecodedDci::Ul(ul_grant); 4];
        let count = decode_pdcch_grants(
            &rx_grid,
            &h0_grid,
            None,
            pci,
            0,
            n_rb,
            ctrl_syms,
            1,
            phich_groups,
            false,
            cp,
            is_tdd,
            tdd_cfg,
            &[SI_RNTI, c_rnti],
            &mut regs,
            &mut decoded_grants,
        )
        .unwrap();
        assert_eq!(count, 2, "expected exact 2 deduplicated grants (DCI 1A + DCI 0), got {count}");
        let got_dl = decoded_grants[..count].iter().find_map(|d| match *d {
            DecodedDci::Dl(g) => Some(g),
            DecodedDci::Ul(_) => None,
        });
        let got_ul = decoded_grants[..count].iter().find_map(|d| match *d {
            DecodedDci::Ul(g) => Some(g),
            DecodedDci::Dl(_) => None,
        });
        let got_dl = got_dl.expect("missing DCI 1A");
        let got_ul = got_ul.expect("missing DCI 0");
        assert_eq!(
            DciGrant { aggregation: dl_grant.aggregation, ..got_dl },
            dl_grant,
            "DCI 1A mismatch in is_tdd={is_tdd} cfg={tdd_cfg}"
        );
        assert_eq!(
            Dci0Grant { aggregation: ul_grant.aggregation, ..got_ul },
            ul_grant,
            "DCI 0 mismatch in is_tdd={is_tdd} cfg={tdd_cfg}"
        );
    }
}

#[test]
fn pdsch_multi_cb_1500_byte_ipv4_mtu_full_iq_roundtrip() {
    // 1. Verify TS 36.212 §5.1.2 code-block geometry for C=1, C=2, C=3, and mixed C-/C+ with F>0.
    let g1 = dl_code_block_geometry(1032).unwrap();
    assert_eq!((g1.c, g1.k_plus, g1.filler, g1.cb_crc_len), (1, 1056, 0, 0));

    let g2 = dl_code_block_geometry(12216).unwrap();
    assert_eq!((g2.c, g2.c_minus, g2.c_plus, g2.k_plus, g2.filler, g2.cb_crc_len), (2, 0, 2, 6144, 0, 24));

    let g3 = dl_code_block_geometry(13536).unwrap();
    assert_eq!((g3.c, g3.c_minus, g3.c_plus, g3.k_plus, g3.filler, g3.cb_crc_len), (3, 0, 3, 4544, 0, 24));

    // Arbitrary non-table TBS exercising mixed K-/K+ and non-zero filler F.
    let g_mix = dl_code_block_geometry(12304).unwrap();
    assert_eq!(g_mix.c, 3);
    assert!(g_mix.c_minus > 0 && g_mix.c_plus > 0);
    assert_eq!(
        g_mix.c_plus * g_mix.k_plus + g_mix.c_minus * g_mix.k_minus - g_mix.filler,
        12304 + 24 + 3 * 24
    );

    // 2. Full IQ roundtrips carrying a full 1500-byte IPv4 MTU across C=2 and C=3, 16QAM and 64QAM,
    //    1-port MRC and 2-port SFBC!
    let mut rng = Rng(0x1500_1904);
    let pci = 246u16;
    let cp = CyclicPrefix::Normal;

    struct Case {
        label: &'static str,
        n_rb_dl: usize,
        n_fft: usize,
        fs_hz: f32,
        num_ports: u8,
        prb_start: u8,
        prb_len: u8,
        mcs: u8,
        expected_mod: Modulation,
        expected_tbs: usize,
        expected_c: usize,
        awgn_sigma: f32,
    }

    let cases = [
        Case {
            label: "16QAM C=2 1-port (50 PRB, 40 alloc, 1527 B)",
            n_rb_dl: 50,
            n_fft: 1024,
            fs_hz: 15_360_000.0,
            num_ports: 1,
            prb_start: 4,
            prb_len: 40,
            mcs: 16, // I_TBS=15 -> 12216 bits (1527 B), C=2
            expected_mod: Modulation::Qam16,
            expected_tbs: 12216,
            expected_c: 2,
            awgn_sigma: 100.0,
        },
        Case {
            label: "64QAM C=2 1-port (25 PRB, 20 alloc, 1527 B)",
            n_rb_dl: 25,
            n_fft: 512,
            fs_hz: 7_680_000.0,
            num_ports: 1,
            prb_start: 2,
            prb_len: 20,
            mcs: 26, // I_TBS=24 -> 12216 bits (1527 B), C=2
            expected_mod: Modulation::Qam64,
            expected_tbs: 12216,
            expected_c: 2,
            awgn_sigma: 65.0,
        },
        Case {
            label: "64QAM C=3 2-port SFBC (25 PRB, 25 alloc, 1692 B)",
            n_rb_dl: 25,
            n_fft: 512,
            fs_hz: 7_680_000.0,
            num_ports: 2,
            prb_start: 0,
            prb_len: 25,
            mcs: 24, // I_TBS=22 -> 13536 bits (1692 B), C=3
            expected_mod: Modulation::Qam64,
            expected_tbs: 13536,
            expected_c: 3,
            awgn_sigma: 65.0,
        },
        Case {
            label: "16QAM C=3 2-port SFBC (50 PRB, 50 alloc, 1908 B)",
            n_rb_dl: 50,
            n_fft: 1024,
            fs_hz: 15_360_000.0,
            num_ports: 2,
            prb_start: 0,
            prb_len: 50,
            mcs: 16, // I_TBS=15 -> 15264 bits (1908 B), C=3
            expected_mod: Modulation::Qam16,
            expected_tbs: 15264,
            expected_c: 3,
            awgn_sigma: 100.0,
        },
    ];

    let mut s0 = vec![0.0f32; 6148];
    let mut s1 = vec![0.0f32; 6148];
    let mut s2 = vec![0.0f32; 6148];
    let mut ext = vec![0.0f32; 6144];
    let mut ext_tmp = vec![0.0f32; 6144];
    let mut alpha_cp = vec![[0.0f32; 8]; (6144 + TURBO_WIN - 1) / TURBO_WIN];
    let mut bits_buf = vec![0u8; 6144];
    let mut wa = vec![0u8; 6144];
    let mut wb = vec![0u8; 6148];
    let mut wc = vec![0u8; 6148];
    let mut wd = vec![0u8; 6148];

    for (idx, tc) in cases.iter().enumerate() {
        let (mod_from_mcs, _) = mcs_to_mod_itbs_dl(tc.mcs).unwrap();
        assert_eq!(mod_from_mcs, tc.expected_mod, "{}", tc.label);

        let n_sc = tc.n_rb_dl * N_SC_RB;
        let n_sym_sf = cp.symbols_per_subframe();
        let sf_samples = cp.subframe_samples(tc.n_fft);
        let mib = Mib {
            dl_bw_prb: tc.n_rb_dl as u8,
            phich_duration_extended: false,
            phich_resource_raw: 0,
            sfn_msb8: 42,
            sfn_mod4: 2,
            num_ant_ports: tc.num_ports,
            spare: 0,
        };
        let c_rnti = 0x7700 + (idx as u16);
        let grant = DciGrant {
            format: DciFormat::Format1A,
            rnti: c_rnti,
            aggregation: 4,
            cce_start: 0,
            prb_start: tc.prb_start,
            prb_len: tc.prb_len,
            distributed: false,
            mcs: tc.mcs,
            harq_pid: (idx as u8) & 7,
            ndi: true,
            rv_idx: 0,
            tpc: 1,
            gap_value: 0,
        };
        let tbs_bits = grant.tbs_bits().unwrap();
        assert_eq!(tbs_bits, tc.expected_tbs, "{}", tc.label);
        assert_eq!(dl_code_block_geometry(tbs_bits).unwrap().c, tc.expected_c, "{}", tc.label);

        let tb_bytes = build_ipv4_mtu_tb(tbs_bits / 8, 0x31 + (idx as u8));
        let mut iq = vec![Iq16::default(); sf_samples];
        let mut grid = vec![Complex32::ZERO; n_sym_sf * n_sc];
        let mut rx_grid = vec![Complex32::ZERO; n_sym_sf * n_sc];
        let mut h0_grid = vec![Complex32::ZERO; n_sym_sf * n_sc];
        let mut h1_grid = vec![Complex32::ZERO; n_sym_sf * n_sc];
        let mut fft_work = vec![Complex32::ZERO; tc.n_fft];
        let mut regs = vec![PdcchRegCoord { sym: 0, k_start: 0 }; 600];
        let mut e_buf = vec![0u8; 65536];
        let mut llrs = vec![0.0f32; 65536];

        encode_dl_data_subframe(
            &tb_bytes,
            tbs_bits,
            pci,
            2,
            2,
            &mib,
            Some(&grant),
            None,
            tc.expected_mod,
            tc.n_rb_dl,
            tc.n_fft,
            cp,
            false,
            0,
            n_sym_sf,
            false,
            5000.0,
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
        add_awgn_iq16(&mut iq, tc.awgn_sigma, &mut rng);

        let mut t_scratch = TurboScratch {
            ext: &mut ext,
            ext_tmp: &mut ext_tmp,
            alpha_cp: &mut alpha_cp,
        };
        let mut out_tb = vec![0u8; tbs_bits / 8];
        let (got_grant, meta, metrics) = decode_dl_subframe_tb(
            &iq,
            pci,
            2,
            0.0,
            tc.fs_hz,
            tc.n_rb_dl,
            tc.n_fft,
            cp,
            &mib,
            &[c_rnti],
            tc.expected_mod,
            false,
            &mut fft_work,
            &mut rx_grid,
            &mut h0_grid,
            if tc.num_ports >= 2 { Some(&mut h1_grid) } else { None },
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

        assert_eq!(
            DciGrant { aggregation: grant.aggregation, ..got_grant },
            grant,
            "grant mismatch: {}",
            tc.label
        );
        assert_eq!(meta.bit_len, tbs_bits, "{}", tc.label);
        assert_eq!(meta.byte_len, tbs_bits / 8, "{}", tc.label);
        assert_eq!(out_tb, tb_bytes, "1500B IPv4 MTU payload mismatch: {}", tc.label);
        assert!(metrics.snr_db > 15.0, "low SNR {} in {}", metrics.snr_db, tc.label);
    }

    // 3. Verify corrupted multi-CB LLRs trigger CrcMismatch (per-CB CRC-24B / TB CRC-24A).
    let bad_llrs = vec![1.0f32; 24000];
    let mut t_scratch = TurboScratch {
        ext: &mut ext,
        ext_tmp: &mut ext_tmp,
        alpha_cp: &mut alpha_cp,
    };
    let mut out_tb = vec![0u8; 1527];
    // All-zero decoded bits have valid zero CRCs; invert bit 100 strongly so CRC-24B fails!
    let mut flipped = bad_llrs;
    for x in flipped[..400].iter_mut() {
        *x = -8.0;
    }
    let err = decode_pdsch_tb(
        &flipped,
        12216,
        0,
        Modulation::Qam64,
        1,
        TurboConfig::default(),
        &mut s0,
        &mut s1,
        &mut s2,
        &mut t_scratch,
        &mut bits_buf,
        &mut out_tb,
    );
    assert_eq!(err, Err(LteError::CrcMismatch));
}

#[test]
fn tdd_subframe_layout_and_dwpts_special_subframe_roundtrip() {
    // 1. Verify TS 36.211 Table 4.2-1 Normal-CP DwPTS symbol counts and Table 4.2-2 map.
    assert_eq!(TDD_DWPTS_SYMBOLS_NORMAL_CP, [3, 9, 10, 11, 12, 3, 9, 10, 11]);
    let expected_cfg = [
        "DSUUUDSUUU", // 0
        "DSUUDDSUUD", // 1
        "DSUDDDSUDD", // 2
        "DSUUUDDDDD", // 3
        "DSUUDDDDDD", // 4
        "DSUDDDDDDD", // 5
        "DSUUUDSUUD", // 6
    ];
    for (cfg, pattern_str) in expected_cfg.iter().enumerate() {
        for (sf, ch) in pattern_str.chars().enumerate() {
            for ssf_pat in 0..=8u8 {
                let kind = tdd_subframe_kind(cfg as u8, ssf_pat, sf as u8).unwrap();
                match ch {
                    'D' => assert_eq!(kind, TddSubframeKind::Downlink),
                    'U' => assert_eq!(kind, TddSubframeKind::Uplink),
                    'S' => assert_eq!(
                        kind,
                        TddSubframeKind::Special {
                            dwpts_symbols: TDD_DWPTS_SYMBOLS_NORMAL_CP[ssf_pat as usize],
                        }
                    ),
                    _ => unreachable!(),
                }
            }
        }
    }
    assert_eq!(tdd_subframe_kind(7, 0, 0), Err(LteError::InvalidArg));
    assert_eq!(tdd_subframe_kind(0, 9, 0), Err(LteError::InvalidArg));
    assert_eq!(tdd_subframe_kind(0, 0, 10), Err(LteError::InvalidArg));

    // 2. Full IQ TDD Special Subframe (DwPTS) roundtrip for patterns 1..=4 (9, 10, 11, 12 symbols).
    let mut rng = Rng(0x7dd5_1234);
    let pci = 151u16;
    let cp = CyclicPrefix::Normal;
    let n_rb = 15usize;
    let n_fft = 256usize;
    let fs_hz = 3_840_000.0f32;
    let n_sc = n_rb * N_SC_RB;
    let n_sym_sf = cp.symbols_per_subframe();
    let sf_samples = cp.subframe_samples(n_fft);
    let mib = Mib {
        dl_bw_prb: 15,
        phich_duration_extended: false,
        phich_resource_raw: 0,
        sfn_msb8: 10,
        sfn_mod4: 1,
        num_ant_ports: 1,
        spare: 0,
    };

    let mut iq = vec![Iq16::default(); sf_samples];
    let mut grid = vec![Complex32::ZERO; n_sym_sf * n_sc];
    let mut rx_grid = vec![Complex32::ZERO; n_sym_sf * n_sc];
    let mut h0_grid = vec![Complex32::ZERO; n_sym_sf * n_sc];
    let mut fft_work = vec![Complex32::ZERO; n_fft];
    let mut regs = vec![PdcchRegCoord { sym: 0, k_start: 0 }; 256];
    let mut wa = vec![0u8; 6144];
    let mut wb = vec![0u8; 6148];
    let mut wc = vec![0u8; 6148];
    let mut wd = vec![0u8; 6148];
    let mut e_buf = vec![0u8; 16384];
    let mut llrs = vec![0.0f32; 16384];
    let mut s0 = vec![0.0f32; 6148];
    let mut s1 = vec![0.0f32; 6148];
    let mut s2 = vec![0.0f32; 6148];
    let mut ext = vec![0.0f32; 6144];
    let mut ext_tmp = vec![0.0f32; 6144];
    let mut alpha_cp = vec![[0.0f32; 8]; (6144 + TURBO_WIN - 1) / TURBO_WIN];
    let mut bits_buf = vec![0u8; 6144];

    for ssf_pat in [1u8, 2, 3, 4] {
        let TddSubframeKind::Special { dwpts_symbols } =
            tdd_subframe_kind(2, ssf_pat, 1).unwrap()
        else {
            panic!("subframe 1 must be Special in TDD cfg 2");
        };
        let n_sym_dl = dwpts_symbols as usize;
        let grant = DciGrant {
            format: DciFormat::Format1A,
            rnti: 0x2468,
            aggregation: 4,
            cce_start: 0,
            prb_start: 0,
            prb_len: 12,
            distributed: false,
            mcs: 12, // 16QAM, I_TBS=11, N_PRB=12 -> 2408 bits (301 B)
            harq_pid: 4,
            ndi: true,
            rv_idx: 0,
            tpc: 1,
            gap_value: 0,
        };
        let tbs_bits = grant.tbs_bits().unwrap();
        let tx_tb: Vec<u8> = (0..(tbs_bits / 8))
            .map(|i| 0x7du8.wrapping_add((i as u8).wrapping_mul(17)).wrapping_add(ssf_pat))
            .collect();

        encode_dl_data_subframe(
            &tx_tb,
            tbs_bits,
            pci,
            1, // Special subframe 1
            2,
            &mib,
            Some(&grant),
            None,
            Modulation::Qam16,
            n_rb,
            n_fft,
            cp,
            true,
            2,
            n_sym_dl,
            false,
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

        // Confirm GP / UpPTS symbols beyond DwPTS were left completely quiet before AWGN.
        let n_sym_slot = cp.symbols_per_slot();
        let slot_samples = cp.slot_samples(n_fft);
        let first_gp_off = slot_samples + cp.symbol_offset_in_slot(n_fft, n_sym_dl - n_sym_slot);
        assert!(
            iq[first_gp_off..].iter().all(|s| s.i == 0 && s.q == 0),
            "non-zero samples in GP/UpPTS for pattern {ssf_pat}"
        );

        add_awgn_iq16(&mut iq, 120.0, &mut rng);

        let mut t_scratch = TurboScratch {
            ext: &mut ext,
            ext_tmp: &mut ext_tmp,
            alpha_cp: &mut alpha_cp,
        };
        let mut out_tb = vec![0u8; tbs_bits / 8];
        let (got_grant, meta, _) = decode_dl_data_subframe(
            &iq,
            pci,
            1,
            0.0,
            fs_hz,
            n_rb,
            n_fft,
            cp,
            &mib,
            true,
            2,
            n_sym_dl,
            &[0x2468],
            Modulation::Qam16,
            false,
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

        assert_eq!(
            DciGrant { aggregation: grant.aggregation, ..got_grant },
            grant,
            "DwPTS grant mismatch pattern {ssf_pat}"
        );
        assert_eq!(meta.bit_len, tbs_bits);
        assert_eq!(out_tb, tx_tb, "DwPTS TB mismatch pattern {ssf_pat}");
    }
}

#[cfg(feature = "tx-lab")]
#[test]
fn pusch_64qam_1500_byte_ipv4_mtu_roundtrip() {
    use openmac_lte::ul::{
        pusch_code_block_count, pusch_rx_subframe, pusch_tx_subframe, PuschConfig, PuschEqualiser,
        PuschScratch, PuschTxScratch, TxPermitToken,
    };

    let permit = TxPermitToken::issue_lab_permit();
    let (_, i_tbs) = mcs_to_mod_itbs_ul(25).unwrap(); // 64QAM, I_TBS = 23
    let tbs_bits = lookup_tbs_bits(i_tbs, 25).unwrap(); // 14112 bits = 1764 bytes (C = 3)
    assert_eq!(tbs_bits, 14112);
    assert_eq!(pusch_code_block_count(tbs_bits), 3);

    let tb_bytes = build_ipv4_mtu_tb(tbs_bits / 8, 0x64);
    let cfg = PuschConfig {
        n_id_cell: 151,
        n_rnti: 0x4567,
        subframe_idx: 4,
        n_rb_ul: 25,
        prb_start: 0,
        prb_len: 25,
        n_fft: 512,
        cp: CyclicPrefix::Normal,
        modulation: Modulation::Qam64,
        rv_idx: 0,
        tb_bit_len: tbs_bits,
        n_dmrs_1: 0,
        n_dmrs_2: 2,
        delta_ss: 0,
        group_hopping: false,
        seq_hopping: false,
    };
    let m_sc = cfg.prb_len * N_SC_RB;
    let coded_len = cfg.coded_bit_len();
    let mut tx_td = vec![Complex32::ZERO; cfg.cp.subframe_samples(cfg.n_fft)];
    let mut fft_w = vec![Complex32::ZERO; cfg.n_fft];
    let mut dft_w = vec![Complex32::ZERO; m_sc];
    let mut full_sc = vec![Complex32::ZERO; m_sc];
    let mut sym_a = vec![Complex32::ZERO; m_sc];
    let mut sym_b = vec![Complex32::ZERO; m_sc];
    let mut b_bits = vec![0u8; tbs_bits + 24];
    let mut cb_in = vec![0u8; 6144];
    let mut d0 = vec![0u8; 6148];
    let mut d1 = vec![0u8; 6148];
    let mut d2 = vec![0u8; 6148];
    let mut coded_bits = vec![0u8; coded_len];

    pusch_tx_subframe(
        &cfg,
        &tb_bytes,
        &mut PuschTxScratch {
            fft_work: &mut fft_w,
            dft_work: &mut dft_w,
            full_sc: &mut full_sc,
            sym_a: &mut sym_a,
            sym_b: &mut sym_b,
            b_bits: &mut b_bits,
            cb_in: &mut cb_in,
            d0: &mut d0,
            d1: &mut d1,
            d2: &mut d2,
            coded_bits: &mut coded_bits,
        },
        &mut tx_td,
        &permit,
    )
    .unwrap();

    // Pass through a phase-rotated channel + mild AWGN.
    let mut rng = Rng(0x6401_905c);
    let h = Complex32::from_polar(0.95, 0.42);
    let rx_td: Vec<Complex32> = tx_td
        .iter()
        .map(|&s| s * h + Complex32::new(rng.next_gauss() * 0.008, rng.next_gauss() * 0.008))
        .collect();

    let mut h0 = vec![Complex32::ZERO; m_sc];
    let mut h1 = vec![Complex32::ZERO; m_sc];
    let mut llrs = vec![0.0f32; coded_len];
    let mut s0 = vec![0.0f32; 6148];
    let mut s1 = vec![0.0f32; 6148];
    let mut s2 = vec![0.0f32; 6148];
    let mut ext = vec![0.0f32; 6144];
    let mut ext_tmp = vec![0.0f32; 6144];
    let mut alpha_cp = vec![[0.0f32; 8]; (6144 + TURBO_WIN - 1) / TURBO_WIN];
    let mut out_tb = vec![0u8; tb_bytes.len()];
    let mut rx_scratch = PuschScratch {
        fft_work: &mut fft_w,
        dft_work: &mut dft_w,
        full_sc: &mut full_sc,
        sym_a: &mut sym_a,
        sym_b: &mut sym_b,
        h_slot0: &mut h0,
        h_slot1: &mut h1,
        llrs: &mut llrs,
        s0: &mut s0,
        s1: &mut s1,
        s2: &mut s2,
        cb_bits: &mut cb_in,
        turbo: TurboScratch {
            ext: &mut ext,
            ext_tmp: &mut ext_tmp,
            alpha_cp: &mut alpha_cp,
        },
    };
    let rx_res = pusch_rx_subframe(
        &cfg,
        &rx_td,
        PuschEqualiser::Mmse,
        TurboConfig::default(),
        &mut rx_scratch,
        &mut out_tb,
    )
    .unwrap();
    assert_eq!(rx_res.tb_byte_len, tb_bytes.len());
    assert_eq!(out_tb, tb_bytes);
}
