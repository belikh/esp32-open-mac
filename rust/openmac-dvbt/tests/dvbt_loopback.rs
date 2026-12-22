use core::mem::size_of;
use openmac_dvbt::band::{
    CodeRate, Constellation, DvbtBand, DvbtBandwidth, DvbtMode, DvbtParams, GuardInterval,
};
use openmac_dvbt::cofdm::{
    fft_radix2, is_pilot, is_tps_carrier, CONTINUAL_PILOTS_2K, CONTINUAL_PILOTS_8K,
    TPS_CARRIERS_2K, TPS_CARRIERS_8K,
};
use openmac_dvbt::interleave::{symbol_deinterleave, SymbolPermIter};
use openmac_dvbt::prbs::{
    MpegTsSync, PrbsDispersal, TsPacketInfo, TS_PACKET_LEN, TS_SYNC_BYTE, TS_SYNC_INVERTED,
};
use openmac_dvbt::rs::{rs_decode_204_188, RS_PACKET_LEN};
use openmac_dvbt::tps::{
    bch_decode_67_53, bch_encode_67_53, dbpsk_decode_carriers, dbpsk_encode, TpsFrame,
    TPS_CODEWORD_BITS, TPS_FRAME_BITS, TPS_INFO_BITS,
};
use openmac_dvbt::viterbi::ViterbiDecoder;
use openmac_dvbt::{DvbtError, IqF32};

#[cfg(feature = "tx-lab")]
use openmac_dvbt::cofdm::{derotate_cfo, invert_q_slice, qam_map, DvbtDemod, DvbtMod, PilotEstimator};
#[cfg(feature = "tx-lab")]
use openmac_dvbt::interleave::{
    bit_deinterleave_llrs, bit_interleave, symbol_deinterleave_llrs, symbol_interleave,
    ForneyDeinterleaver, ForneyInterleaver, FORNEY_BUF_LEN, FORNEY_TOTAL_DELAY,
};
#[cfg(feature = "tx-lab")]
use openmac_dvbt::rs::rs_encode_204_188;
#[cfg(feature = "tx-lab")]
use openmac_dvbt::viterbi::{conv_encode_punctured, quantise_llr};
#[cfg(feature = "tx-lab")]
use openmac_dvbt::TxPermitToken;

/// Deterministic xorshift64 PRNG for reproducible tests (zero external deps).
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

    fn next_u8(&mut self) -> u8 {
        (self.next_u64() >> 32) as u8
    }

    #[cfg(feature = "tx-lab")]
    fn next_f32_uniform(&mut self) -> f32 {
        ((self.next_u64() >> 40) as f32) / ((1u32 << 24) as f32)
    }

    /// Box-Muller approximate Gaussian sample (mean 0, std 1).
    #[cfg(feature = "tx-lab")]
    fn next_gaussian(&mut self) -> f32 {
        let u1 = self.next_f32_uniform().max(1e-6);
        let u2 = self.next_f32_uniform();
        (-2.0 * u1.ln()).sqrt() * (core::f32::consts::TAU * u2).cos()
    }
}

fn make_ts_packet(pid: u16, cc: u8, rng: &mut Rng) -> [u8; TS_PACKET_LEN] {
    let mut pkt = [0u8; TS_PACKET_LEN];
    pkt[0] = TS_SYNC_BYTE;
    pkt[1] = ((pid >> 8) as u8) & 0x1F;
    pkt[2] = (pid & 0xFF) as u8;
    pkt[3] = 0x10 | (cc & 0x0F); // payload only
    for b in pkt[4..].iter_mut() {
        *b = rng.next_u8();
    }
    pkt
}

#[test]
fn band_honesty_and_au_channels() {
    for band in [DvbtBand::VhfBandIII, DvbtBand::Uhf, DvbtBand::UhfAu] {
        assert!(!band.esp32s3_supported());
    }
    assert_eq!(DvbtBand::VhfBandIII.min_freq_hz(), 174_000_000);
    assert_eq!(DvbtBand::VhfBandIII.max_freq_hz(), 230_000_000);
    assert_eq!(DvbtBand::Uhf.min_freq_hz(), 470_000_000);
    assert_eq!(DvbtBand::Uhf.max_freq_hz(), 862_000_000);
    assert_eq!(DvbtBand::UhfAu.min_freq_hz(), 520_000_000);
    assert_eq!(DvbtBand::UhfAu.max_freq_hz(), 820_000_000);

    assert_eq!(DvbtBand::australia_vhf_channel_hz(7).unwrap(), 184_500_000);
    assert_eq!(DvbtBand::australia_vhf_channel_hz(10).unwrap(), 212_500_000);
    assert_eq!(DvbtBand::australia_vhf_channel_hz(5), Err(DvbtError::UnsupportedBand));
    assert_eq!(DvbtBand::australia_uhf_channel_hz(28).unwrap(), 529_500_000);
    assert_eq!(DvbtBand::australia_uhf_channel_hz(69).unwrap(), 816_500_000);
    assert_eq!(DvbtBand::australia_uhf_channel_hz(26), Err(DvbtError::UnsupportedBand));

    for bw in [DvbtBandwidth::Bw6M, DvbtBandwidth::Bw7M, DvbtBandwidth::Bw8M] {
        assert!(bw.baseband_fits_esp32s3_dump_engine());
    }
    assert_eq!(DvbtBandwidth::Bw7M.sample_rate_hz(), 8_000_000);
    assert_eq!(DvbtBandwidth::Bw8M.sample_rate_hz(), 9_142_857);

    let au = DvbtParams::AU_UHF_8K_64QAM_R3_4;
    assert!(!au.esp32s3_supported());
    assert!(au.baseband_fits_esp32s3_dump_engine());
    // AU 7 MHz 8K 64-QAM R3/4 GI 1/16 is ~23.04 Mbps (standard AU multiplex).
    let bps = au.payload_bitrate_bps();
    assert!(bps > 22_500_000 && bps < 23_500_000, "unexpected AU bitrate {bps}");

    // Ensure ViterbiDecoder fits comfortably inside < 3 KiB MCU stack budget.
    assert!(size_of::<ViterbiDecoder>() < 2048);
}

#[test]
fn prbs_and_ts_sync_roundtrip() {
    let mut rng = Rng(0x1234_5678_9ABC_DEF0);
    let orig: Vec<[u8; TS_PACKET_LEN]> =
        (0..16).map(|i| make_ts_packet(0x0100 + i as u16, i as u8, &mut rng)).collect();

    let mut tx = PrbsDispersal::new();
    let mut stream = vec![0xAAu8; 37]; // leading non-TS noise bytes
    for (i, p) in orig.iter().enumerate() {
        let mut scrambled = *p;
        tx.randomise_packet(&mut scrambled).unwrap();
        if i % 8 == 0 {
            assert_eq!(scrambled[0], TS_SYNC_INVERTED);
        } else {
            assert_eq!(scrambled[0], TS_SYNC_BYTE);
        }
        stream.extend_from_slice(&scrambled);
    }

    let mut sync = MpegTsSync::new(5, true);
    let off = sync.find_lock(&stream).expect("must lock on 0xB8/0x47 stream");
    assert_eq!(off, 37);
    assert!(sync.is_locked());

    let mut rx = PrbsDispersal::new();
    for (i, expected) in orig.iter().enumerate() {
        let mut pkt = [0u8; TS_PACKET_LEN];
        let start = off + i * TS_PACKET_LEN;
        pkt.copy_from_slice(&stream[start..start + TS_PACKET_LEN]);
        let _ = sync.validate_packet(&pkt).unwrap();
        rx.derandomise_packet(&mut pkt).unwrap();
        assert_eq!(&pkt, expected, "packet {i} mismatch after PRBS roundtrip");
        let info = TsPacketInfo::parse(&pkt).unwrap();
        assert_eq!(info.pid, 0x0100 + i as u16);
        assert_eq!(info.continuity_counter, (i as u8) & 0x0F);
    }
}

#[test]
fn rs_zero_codeword_rx_only_sanity() {
    let mut zeros = [0u8; RS_PACKET_LEN];
    assert_eq!(rs_decode_204_188(&mut zeros).unwrap(), 0);
    // Flip 2 bytes in all-zero codeword and verify exact recovery.
    zeros[5] = 0xAA;
    zeros[199] = 0x55;
    assert_eq!(rs_decode_204_188(&mut zeros).unwrap(), 2);
    assert!(zeros.iter().all(|&b| b == 0));
    // Flip 9 bytes -> uncorrectable, untouched.
    let mut bad = [0u8; RS_PACKET_LEN];
    for &p in &[0usize, 10, 20, 40, 80, 120, 160, 188, 203] {
        bad[p] = 0x3C;
    }
    let snap = bad;
    assert_eq!(rs_decode_204_188(&mut bad), Err(DvbtError::RsUncorrectable));
    assert_eq!(bad, snap);
}

#[test]
fn symbol_perm_2k_8k_bijectivity_rx_only() {
    for mode in [DvbtMode::Mode2k, DvbtMode::Mode8k] {
        let n = mode.data_carriers();
        let mut seen = vec![false; n];
        let mut count = 0usize;
        for h in SymbolPermIter::new(mode) {
            assert!(h < n);
            assert!(!seen[h]);
            seen[h] = true;
            count += 1;
        }
        assert_eq!(count, n);

        // Verify symbol_deinterleave runs cleanly on even/odd symbols.
        let src: Vec<u16> = (0..n).map(|i| i as u16).collect();
        let mut dst = vec![0u16; n];
        symbol_deinterleave(mode, 0, &src, &mut dst).unwrap();
        assert_ne!(dst, src);
        let mut dst_odd = vec![0u16; n];
        symbol_deinterleave(mode, 1, &dst, &mut dst_odd).unwrap();
        assert_eq!(dst_odd, src);
    }
}

#[test]
fn tps_bch_and_dbpsk_roundtrip() {
    let mut info = [0u8; TPS_INFO_BITS];
    let mut cw = [0u8; TPS_CODEWORD_BITS];
    for (i, b) in info.iter_mut().enumerate() {
        *b = ((i * 7 + 3) & 1) as u8;
    }
    bch_encode_67_53(&info, &mut cw);

    // Exhaustively test all 67 single-bit error positions.
    for pos in 0..TPS_CODEWORD_BITS {
        let mut bad = cw;
        bad[pos] ^= 1;
        let (dec, errs) = bch_decode_67_53(&bad).unwrap();
        assert_eq!(errs, 1);
        assert_eq!(dec, info);
    }

    // Test representative 2-bit errors across info and parity regions.
    for &(a, b) in &[(0usize, 1), (0, 66), (12, 45), (52, 53), (54, 65)] {
        let mut bad = cw;
        bad[a] ^= 1;
        bad[b] ^= 1;
        let (dec, errs) = bch_decode_67_53(&bad).unwrap();
        assert_eq!(errs, 2);
        assert_eq!(dec, info);
    }

    // 3-bit error must be rejected.
    let mut triple = cw;
    triple[3] ^= 1;
    triple[29] ^= 1;
    triple[60] ^= 1;
    assert_eq!(bch_decode_67_53(&triple), Err(DvbtError::TpsBchUncorrectable));

    // Full TPS frame + Cell ID + DBPSK over 17 carriers with phase rotation.
    let f0 = TpsFrame::new_non_hierarchical(
        0,
        Constellation::Qam64,
        CodeRate::R3_4,
        GuardInterval::Gi1_16,
        DvbtMode::Mode8k,
        Some(0x1A2B),
    );
    let f1 = TpsFrame::new_non_hierarchical(
        1,
        Constellation::Qam64,
        CodeRate::R3_4,
        GuardInterval::Gi1_16,
        DvbtMode::Mode8k,
        Some(0x1A2B),
    );
    let mut decoded_frames = Vec::new();
    for frame in [f0, f1] {
        let bits = frame.encode(0);
        let mut dbpsk = [0.0f32; TPS_FRAME_BITS];
        dbpsk_encode(&bits, &mut dbpsk);
        let mut rx_syms = vec![vec![IqF32::ZERO; 17]; TPS_FRAME_BITS];
        for k in 0..17 {
            let theta = k as f32 * 0.37 + 0.5;
            let prbs_sign = if k & 1 == 0 { 1.0 } else { -1.0 };
            let h = IqF32::new(theta.cos(), theta.sin()).scale(prbs_sign);
            for l in 0..TPS_FRAME_BITS {
                rx_syms[l][k] = h.scale(dbpsk[l]);
            }
        }
        let mut rx_bits = [0u8; TPS_FRAME_BITS];
        for l in 1..TPS_FRAME_BITS {
            rx_bits[l] = dbpsk_decode_carriers(&rx_syms[l - 1], &rx_syms[l]).unwrap();
        }
        let (dec, _) = TpsFrame::decode(&rx_bits).unwrap();
        assert_eq!(dec, frame);
        decoded_frames.push(dec);
    }
    assert_eq!(TpsFrame::combine_cell_id(&decoded_frames[0], &decoded_frames[1]), Some(0x1A2B));
}

#[test]
fn fft_2k_8k_and_carrier_counts() {
    let mut rng = Rng(0x7777_8888_9999_AAAA);
    for mode in [DvbtMode::Mode2k, DvbtMode::Mode8k] {
        let n = mode.fft_len();
        let orig: Vec<IqF32> = (0..n)
            .map(|_| {
                let a = (rng.next_u8() as f32 - 128.0) / 128.0;
                let b = (rng.next_u8() as f32 - 128.0) / 128.0;
                IqF32::new(a, b)
            })
            .collect();
        let mut buf = orig.clone();
        fft_radix2(&mut buf, false).unwrap();
        fft_radix2(&mut buf, true).unwrap();
        let max_err = orig
            .iter()
            .zip(buf.iter())
            .map(|(a, b)| ((a.i - b.i).powi(2) + (a.q - b.q).powi(2)).sqrt())
            .fold(0.0f32, f32::max);
        assert!(max_err < 1e-4, "mode {:?} FFT roundtrip error {max_err}", mode);

        for sym_idx in 0..4 {
            let mut n_pil = 0usize;
            let mut n_tps = 0usize;
            let mut n_dat = 0usize;
            for k in 0..=mode.k_max() {
                if is_pilot(mode, sym_idx, k) {
                    n_pil += 1;
                } else if is_tps_carrier(mode, k) {
                    n_tps += 1;
                } else {
                    n_dat += 1;
                }
            }
            assert_eq!(n_tps, mode.tps_carriers());
            assert_eq!(n_dat, mode.data_carriers());
            assert_eq!(n_pil + n_tps + n_dat, mode.active_carriers());
        }
    }
    assert_eq!(CONTINUAL_PILOTS_2K.len(), 45);
    assert_eq!(CONTINUAL_PILOTS_8K.len(), 177);
    assert_eq!(TPS_CARRIERS_2K.len(), 17);
    assert_eq!(TPS_CARRIERS_8K.len(), 68);
}

#[cfg(feature = "tx-lab")]
#[test]
fn rs_204_188_corrects_8_rejects_9() {
    let mut rng = Rng(0xDEAD_BEEF_CAFE_BABE);
    let pkt = make_ts_packet(0x0000, 3, &mut rng);
    let mut cw = [0u8; RS_PACKET_LEN];
    rs_encode_204_188(&pkt, &mut cw);

    // 0 errors.
    let mut clean = cw;
    assert_eq!(rs_decode_204_188(&mut clean).unwrap(), 0);
    assert_eq!(clean, cw);

    // 1, 4, and 8 arbitrary errors spanning sync, payload, and parity bytes.
    let positions = [0usize, 1, 33, 99, 145, 187, 188, 203];
    for &count in &[1usize, 4, 8] {
        let mut damaged = cw;
        for &p in &positions[..count] {
            damaged[p] ^= 0x5A ^ (p as u8);
            if damaged[p] == cw[p] {
                damaged[p] ^= 0xFF;
            }
        }
        let corrected = rs_decode_204_188(&mut damaged).unwrap();
        assert_eq!(corrected, count);
        assert_eq!(damaged, cw);
    }

    // 9 errors must be rejected and leave the buffer untouched.
    let mut nine_err = cw;
    for &p in &[0usize, 10, 20, 50, 80, 120, 160, 188, 203] {
        nine_err[p] ^= 0xA5;
    }
    let snapshot = nine_err;
    assert_eq!(rs_decode_204_188(&mut nine_err), Err(DvbtError::RsUncorrectable));
    assert_eq!(nine_err, snapshot);
}

#[cfg(feature = "tx-lab")]
#[test]
fn forney_byte_interleaver_and_burst_protection() {
    let mut rng = Rng(0x0102_0304_0506_0708);
    let mut tx_buf = [0u8; FORNEY_BUF_LEN];
    let mut rx_buf = [0u8; FORNEY_BUF_LEN];
    let mut inter = ForneyInterleaver::new(&mut tx_buf);
    let mut deinter = ForneyDeinterleaver::new(&mut rx_buf);

    let num_pkts = 28usize;
    let mut encoded = Vec::with_capacity(num_pkts * RS_PACKET_LEN);
    for i in 0..num_pkts {
        let p = make_ts_packet(0x0200 + i as u16, i as u8, &mut rng);
        let mut cw = [0u8; RS_PACKET_LEN];
        rs_encode_204_188(&p, &mut cw);
        encoded.extend_from_slice(&cw);
    }

    let mut channel = encoded.clone();
    inter.process_in_place(&mut channel);

    // Inject a contiguous 80-byte burst error after ramp-up (spread across 12 RS packets).
    let burst_start = 15 * RS_PACKET_LEN + 20;
    for b in &mut channel[burst_start..burst_start + 80] {
        *b ^= 0xFF;
    }

    deinter.process_in_place(&mut channel);

    // After exact FORNEY_TOTAL_DELAY = 11 * 204 bytes, every RS packet recovers cleanly.
    for i in 0..(num_pkts - 11) {
        let mut cw = [0u8; RS_PACKET_LEN];
        let s = FORNEY_TOTAL_DELAY + i * RS_PACKET_LEN;
        cw.copy_from_slice(&channel[s..s + RS_PACKET_LEN]);
        let errs = rs_decode_204_188(&mut cw).expect("RS must recover burst-spread packet");
        assert!(errs <= 8);
        assert_eq!(&cw[..], &encoded[i * RS_PACKET_LEN..(i + 1) * RS_PACKET_LEN]);
    }
}

#[cfg(feature = "tx-lab")]
#[test]
fn inner_bit_and_symbol_interleaver_roundtrips() {
    let mut rng = Rng(0xABCD_EF01_2345_6789);

    for c in [Constellation::Qpsk, Constellation::Qam16, Constellation::Qam64] {
        let n = 1512 * c.bits_per_symbol();
        let src: Vec<u8> = (0..n).map(|_| rng.next_u8() & 1).collect();
        let mut interleaved = vec![0u8; n];
        bit_interleave(c, &src, &mut interleaved).unwrap();
        let llrs_in: Vec<f32> = interleaved.iter().map(|&b| if b == 0 { 1.0 } else { -1.0 }).collect();
        let mut llrs_out = vec![0.0f32; n];
        bit_deinterleave_llrs(c, &llrs_in, &mut llrs_out).unwrap();
        for i in 0..n {
            let dec = if llrs_out[i] >= 0.0 { 0 } else { 1 };
            assert_eq!(dec, src[i]);
        }
    }

    for mode in [DvbtMode::Mode2k, DvbtMode::Mode8k] {
        let n = mode.data_carriers();
        let src: Vec<u16> = (0..n).map(|i| i as u16).collect();
        for sym_idx in [0usize, 1] {
            let mut mid = vec![0u16; n];
            let mut dst = vec![0u16; n];
            symbol_interleave(mode, sym_idx, &src, &mut mid).unwrap();
            symbol_deinterleave(mode, sym_idx, &mid, &mut dst).unwrap();
            assert_eq!(dst, src);
        }
    }
}

#[cfg(feature = "tx-lab")]
#[test]
fn viterbi_all_five_rates_with_errors() {
    let rates = [
        (CodeRate::R1_2, 18usize),
        (CodeRate::R2_3, 10usize),
        (CodeRate::R3_4, 7usize),
        (CodeRate::R5_6, 4usize),
        (CodeRate::R7_8, 3usize),
    ];
    let mut rng = Rng(0x55AA_33CC_9966_11EE);
    for (rate, inject_errs) in rates {
        let n_info = 1600usize;
        let info: Vec<u8> = (0..n_info).map(|_| rng.next_u8() & 1).collect();
        let mut coded = vec![0u8; (n_info + 6) * 2];
        let mut enc_st = 0u8;
        let mut punc = 0usize;
        let n_coded = conv_encode_punctured(rate, &info, 6, &mut enc_st, &mut punc, &mut coded).unwrap();

        let mut llrs: Vec<i16> =
            coded[..n_coded].iter().map(|&b| if b == 0 { 100 } else { -100 }).collect();
        let stride = (n_coded / inject_errs).max(1);
        for k in 0..inject_errs {
            let pos = (k * stride + 17) % n_coded;
            llrs[pos] = -llrs[pos];
        }

        let mut dec = ViterbiDecoder::new(rate, true);
        let mut out = vec![0u8; n_info + 32];
        let mut w = dec.push_llrs(&llrs, &mut out);
        w += dec.flush(true, &mut out[w..]);
        assert!(w >= n_info, "rate {:?} decoded only {w}/{n_info} bits", rate);
        assert_eq!(&out[..n_info], &info[..], "rate {:?} mismatch with {inject_errs} errors", rate);
    }
}

#[cfg(feature = "tx-lab")]
fn run_2k_cofdm_e2e(constellation: Constellation, rate: CodeRate, noise_std: f32) {
    let params = DvbtParams {
        band: DvbtBand::UhfAu,
        bandwidth: DvbtBandwidth::Bw7M,
        mode: DvbtMode::Mode2k,
        guard_interval: GuardInterval::Gi1_8,
        constellation,
        code_rate: rate,
    };
    let mode = params.mode;
    let n_fft = mode.fft_len();
    let n_cp = mode.cp_len(params.guard_interval);
    let sym_len = n_fft + n_cp;
    let v = constellation.bits_per_symbol();
    let coded_per_sym = mode.data_carriers() * v;
    let (cr_k, cr_n) = rate.ratio();

    let mut rng = Rng(0xC0FD_0000_0001 ^ (v as u64 * 17) ^ (cr_k as u64 * 91));

    let info_bits_per_sym = coded_per_sym * cr_k / cr_n;
    let total_info_bytes = (68 * info_bits_per_sym) / 8;
    let num_ts_pkts = total_info_bytes / RS_PACKET_LEN;
    assert!(num_ts_pkts >= 16);

    let orig_pkts: Vec<[u8; TS_PACKET_LEN]> = (0..num_ts_pkts)
        .map(|i| make_ts_packet(0x0100 + i as u16, i as u8, &mut rng))
        .collect();

    // TX Outer chain: PRBS -> RS(204,188) -> Forney(I=12, M=17).
    let mut prbs_tx = PrbsDispersal::new();
    let mut rs_stream = Vec::with_capacity(num_ts_pkts * RS_PACKET_LEN);
    for p in &orig_pkts {
        let mut s = *p;
        prbs_tx.randomise_packet(&mut s).unwrap();
        let mut cw = [0u8; RS_PACKET_LEN];
        rs_encode_204_188(&s, &mut cw);
        rs_stream.extend_from_slice(&cw);
    }
    let mut tx_forney_buf = [0u8; FORNEY_BUF_LEN];
    let mut forney_tx = ForneyInterleaver::new(&mut tx_forney_buf);
    forney_tx.process_in_place(&mut rs_stream);

    let mut info_bits = Vec::with_capacity(68 * info_bits_per_sym);
    for &b in &rs_stream {
        for bit_pos in (0..8).rev() {
            info_bits.push((b >> bit_pos) & 1);
        }
    }
    info_bits.resize(68 * info_bits_per_sym, 0);

    // Inner FEC: K=7 rate-1/2 + puncturing.
    let mut coded_bits = vec![0u8; 68 * coded_per_sym + 16];
    let mut conv_state = 0u8;
    let mut punc_pos = 0usize;
    let n_coded =
        conv_encode_punctured(rate, &info_bits, 0, &mut conv_state, &mut punc_pos, &mut coded_bits)
            .unwrap();
    assert!(n_coded >= 68 * coded_per_sym);

    // TPS frame encoded across all 68 symbols.
    let tps_tx = TpsFrame::new_non_hierarchical(
        0,
        constellation,
        rate,
        params.guard_interval,
        mode,
        Some(0x3B4C),
    );
    let tps_bits = tps_tx.encode(0);
    let mut tps_dbpsk = [0.0f32; TPS_FRAME_BITS];
    dbpsk_encode(&tps_bits, &mut tps_dbpsk);

    // Modulate 68 OFDM symbols via permit-gated DvbtMod.
    let tx_mod = DvbtMod::new(params, TxPermitToken::new_lab_loopback());
    let mut fft_buf = vec![IqF32::ZERO; n_fft];
    let mut bit_int = vec![0u8; coded_per_sym];
    let mut mapped_syms = vec![IqF32::ZERO; mode.data_carriers()];
    let mut int_syms = vec![IqF32::ZERO; mode.data_carriers()];
    let mut tx_iq = vec![IqF32::ZERO; 68 * sym_len];

    for l in 0..68usize {
        let slice = &coded_bits[l * coded_per_sym..(l + 1) * coded_per_sym];
        bit_interleave(constellation, slice, &mut bit_int).unwrap();
        for q in 0..mode.data_carriers() {
            mapped_syms[q] = qam_map(constellation, &bit_int[q * v..(q + 1) * v]).unwrap();
        }
        symbol_interleave(mode, l, &mapped_syms, &mut int_syms).unwrap();
        tx_mod
            .modulate_symbol(
                l,
                &int_syms,
                tps_dbpsk[l],
                &mut fft_buf,
                &mut tx_iq[l * sym_len..(l + 1) * sym_len],
            )
            .unwrap();
    }

    // Channel impairments: timing offset, 3-tap multipath (within GI), fractional CFO, AWGN, I-jQ.
    let timing_offset = 173usize;
    let taps: [(usize, IqF32); 3] = [
        (0, IqF32::new(1.0, 0.0)),
        (11, IqF32::new(0.11, 0.22)),
        (29, IqF32::new(-0.08, -0.09)),
    ];
    let true_cfo_hz = 380.0f32;
    let fs = params.bandwidth.sample_rate_hz() as f32;
    let true_cfo_rad = core::f32::consts::TAU * true_cfo_hz / fs;

    let mut rx_iq = vec![IqF32::ZERO; timing_offset + tx_iq.len()];
    for n in 0..timing_offset {
        rx_iq[n] = IqF32::new(rng.next_gaussian() * noise_std, rng.next_gaussian() * noise_std);
    }
    for n in 0..tx_iq.len() {
        let mut acc = IqF32::ZERO;
        for &(delay, tap) in &taps {
            if n >= delay {
                acc = acc.add(tx_iq[n - delay].mul(tap));
            }
        }
        let ph = true_cfo_rad * ((timing_offset + n) as f32);
        let rot = IqF32::new(ph.cos(), ph.sin());
        rx_iq[timing_offset + n] = acc.mul(rot).add(IqF32::new(
            rng.next_gaussian() * noise_std,
            rng.next_gaussian() * noise_std,
        ));
    }
    // Apply ESP32-S3 spectral inversion (`I - jQ`).
    invert_q_slice(&mut rx_iq);

    // ===== RX Pipeline =====
    let demod = DvbtDemod::new(params);
    invert_q_slice(&mut rx_iq);

    let sync = demod.sync_cp(&rx_iq, 8).expect("CP sync must succeed");
    let offset_err = (sync.symbol_start as isize - timing_offset as isize).abs();
    assert!(offset_err <= 20, "timing offset err {offset_err} too large (got {})", sync.symbol_start);
    let cfo_err_hz = (sync.cfo_hz(fs) - true_cfo_hz).abs();
    assert!(cfo_err_hz < 40.0, "CFO error {cfo_err_hz} Hz too large");

    let mut aligned = rx_iq[sync.symbol_start..].to_vec();
    derotate_cfo(&mut aligned, sync.cfo_rad_per_sample, 0.0);

    // Blindly detect scattered-pilot phase `sym_mod4` on symbol 0.
    let mut chan_est = vec![IqF32::ZERO; mode.active_carriers()];
    fft_buf.copy_from_slice(&aligned[n_cp..n_cp + n_fft]);
    fft_radix2(&mut fft_buf, false).unwrap();
    let (det_mod4, score) = PilotEstimator::detect_sym_mod4(mode, &fft_buf).unwrap();
    assert_eq!(det_mod4, 0, "expected sym_mod4 == 0 (score {score})");

    let mut raw_llrs = vec![0.0f32; coded_per_sym];
    let mut sym_llrs = vec![0.0f32; coded_per_sym];
    let mut bit_llrs = vec![0.0f32; coded_per_sym];
    let mut q_llrs = vec![0i16; coded_per_sym];
    let mut tps_syms = vec![vec![IqF32::ZERO; mode.tps_carriers()]; TPS_FRAME_BITS];
    let mut viterbi = ViterbiDecoder::new(rate, true);
    let mut rx_info_bits = Vec::with_capacity(68 * info_bits_per_sym);
    let mut v_out = vec![0u8; info_bits_per_sym + 64];
    let llr_scale = 70.0 * constellation.inv_norm_factor();

    for l in 0..68usize {
        let base = l * sym_len;
        if base + sym_len > aligned.len() {
            break;
        }
        demod
            .demod_symbol_with_cp(
                &aligned[base..base + sym_len],
                l,
                &mut fft_buf,
                &mut chan_est,
                &mut raw_llrs,
                &mut tps_syms[l],
            )
            .unwrap();
        symbol_deinterleave_llrs(mode, constellation, l, &raw_llrs, &mut sym_llrs).unwrap();
        bit_deinterleave_llrs(constellation, &sym_llrs, &mut bit_llrs).unwrap();
        for (dst, &llr) in q_llrs.iter_mut().zip(bit_llrs.iter()) {
            *dst = quantise_llr(llr, llr_scale);
        }
        let n = viterbi.push_llrs(&q_llrs, &mut v_out);
        rx_info_bits.extend_from_slice(&v_out[..n]);
    }
    let nf = viterbi.flush(false, &mut v_out);
    rx_info_bits.extend_from_slice(&v_out[..nf]);

    // Verify TPS decode across the 68 symbols.
    let mut tps_rx_bits = [0u8; TPS_FRAME_BITS];
    for l in 1..TPS_FRAME_BITS {
        tps_rx_bits[l] = dbpsk_decode_carriers(&tps_syms[l - 1], &tps_syms[l]).unwrap();
    }
    let (tps_dec, _) = TpsFrame::decode(&tps_rx_bits).expect("TPS BCH decode must succeed");
    assert_eq!(tps_dec, tps_tx);

    // Pack recovered info bits into bytes.
    let n_bytes = rx_info_bits.len() / 8;
    let mut rx_bytes = vec![0u8; n_bytes];
    for i in 0..n_bytes {
        let mut b = 0u8;
        for j in 0..8 {
            b = (b << 1) | (rx_info_bits[i * 8 + j] & 1);
        }
        rx_bytes[i] = b;
    }

    // Forney deinterleave -> RS(204,188) -> PRBS -> exact MPEG-2 TS verification.
    let mut rx_forney_buf = [0u8; FORNEY_BUF_LEN];
    let mut forney_rx = ForneyDeinterleaver::new(&mut rx_forney_buf);
    forney_rx.process_in_place(&mut rx_bytes);

    let mut ts_sync = MpegTsSync::new(3, true);
    let mut prbs_rx = PrbsDispersal::new();
    let max_pkts = num_ts_pkts.min((rx_bytes.len().saturating_sub(FORNEY_TOTAL_DELAY)) / RS_PACKET_LEN);
    assert!(max_pkts >= 15, "not enough decoded packets: {max_pkts}");

    let mut verified_pkts = 0usize;
    for i in 0..max_pkts {
        let off = FORNEY_TOTAL_DELAY + i * RS_PACKET_LEN;
        let mut cw = [0u8; RS_PACKET_LEN];
        cw.copy_from_slice(&rx_bytes[off..off + RS_PACKET_LEN]);
        let errs = rs_decode_204_188(&mut cw)
            .unwrap_or_else(|e| panic!("{constellation:?}/{rate:?} pkt {i} RS failed: {e:?}"));
        assert!(errs <= 8);
        let mut ts = [0u8; TS_PACKET_LEN];
        ts.copy_from_slice(&cw[..TS_PACKET_LEN]);
        let _ = ts_sync.validate_packet(&ts).unwrap();
        prbs_rx.derandomise_packet(&mut ts).unwrap();
        assert_eq!(ts, orig_pkts[i], "{constellation:?}/{rate:?} TS packet {i} mismatch");
        verified_pkts += 1;
    }
    assert!(verified_pkts >= 15, "expected >=15 bit-exact TS packets, got {verified_pkts}");
}

#[cfg(feature = "tx-lab")]
#[test]
fn e2e_2k_cofdm_qpsk_r1_2() {
    run_2k_cofdm_e2e(Constellation::Qpsk, CodeRate::R1_2, 0.005);
}

#[cfg(feature = "tx-lab")]
#[test]
fn e2e_2k_cofdm_16qam_r2_3() {
    run_2k_cofdm_e2e(Constellation::Qam16, CodeRate::R2_3, 0.0025);
}

#[cfg(feature = "tx-lab")]
#[test]
fn e2e_2k_cofdm_64qam_r3_4() {
    run_2k_cofdm_e2e(Constellation::Qam64, CodeRate::R3_4, 0.0012);
}

#[cfg(feature = "tx-lab")]
#[test]
// The 0.7071 QPSK test vectors below are deliberate 4-decimal approximations
// of 1/sqrt(2); the RMS assertion has far wider tolerance than the 6e-5 delta.
#[allow(clippy::approx_constant)]
fn dvbt_unit_rms_dac10_bounds_and_short_slice_guards() {
    use openmac_dvbt::cofdm::{demap_carrier_llrs, scale_to_iq16_dac10};

    // 1. qam_map and demap_carrier_llrs return InvalidArg on short slices (no panic).
    assert_eq!(qam_map(Constellation::Qam64, &[0, 1, 0]), Err(DvbtError::InvalidArg));
    let mut short_llr = [0.0f32; 2];
    assert_eq!(
        demap_carrier_llrs(Constellation::Qam16, IqF32::new(1.0, 0.0), IqF32::new(1.0, 0.0), &mut short_llr),
        Err(DvbtError::InvalidArg)
    );

    // 2. conv_encode_punctured rejects short output WITHOUT mutating state or punc_pos.
    let mut st = 0x15u8;
    let mut pp = 1usize;
    let mut tiny = [0u8; 4];
    assert_eq!(
        conv_encode_punctured(CodeRate::R3_4, &[1, 0, 1, 1, 0, 0, 1, 0], 0, &mut st, &mut pp, &mut tiny),
        Err(DvbtError::InvalidArg)
    );
    assert_eq!(st, 0x15);
    assert_eq!(pp, 1);

    // 3. DvbtMod unitary 1/sqrt(N_fft) scaling yields ~unit RMS and scale_to_iq16_dac10 stays in -511..=511.
    let params = DvbtParams {
        band: DvbtBand::UhfAu,
        bandwidth: DvbtBandwidth::Bw7M,
        mode: DvbtMode::Mode2k,
        guard_interval: GuardInterval::Gi1_8,
        constellation: Constellation::Qpsk,
        code_rate: CodeRate::R1_2,
    };
    let tx_mod = DvbtMod::new(params, TxPermitToken::new_lab_loopback());
    let data = vec![IqF32::new(0.7071, 0.7071); DvbtMode::Mode2k.data_carriers()];
    let mut fft_buf = vec![IqF32::ZERO; 2048];
    let mut time_sym = vec![IqF32::ZERO; 2048 + 256];
    tx_mod.modulate_symbol(0, &data, 1.0, &mut fft_buf, &mut time_sym).unwrap();
    let rms = (time_sym.iter().map(|s| s.norm_sq()).sum::<f32>() / time_sym.len() as f32).sqrt();
    assert!((0.75..=1.25).contains(&rms), "expected ~unit RMS, got {rms}");

    let mut dac = vec![[0i16; 2]; time_sym.len()];
    let written = scale_to_iq16_dac10(&time_sym, &mut dac, 140.0);
    assert_eq!(written, time_sym.len());
    for &[i, q] in &dac {
        assert!((-511..=511).contains(&i) && (-511..=511).contains(&q));
    }
}
