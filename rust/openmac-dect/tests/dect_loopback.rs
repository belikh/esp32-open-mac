//! Host IQ loopback and TDMA/MAC verification suite for `openmac-dect`.
//!
//! All DECT allocations (`1880..=1900 MHz` EU, `1920..=1930 MHz` US DECT 6.0, DECT-2020 NR+
//! `1.9 GHz`) lie outside the ESP32-S3 native RFPLL; these tests verify the stack on host IQ.

use openmac_dect::band::{
    DectBandError, ALL_DECT_BANDS, DECT2020_NR_PLUS_1900_BAND, EU_DECT_BAND, US_DECT60_BAND,
};
use openmac_dect::gfsk::{DectGfskConfig, DECT_BIT_RATE_BPS, DECT_DEVIATION_HZ};
use openmac_dect::mac::{
    demux_a_field, AFieldHeader, AFieldMessage, LogicalChannel, P32SlotScanner, RfpiClass,
    TaChannel,
};
use openmac_dect::tdma::{
    a_field_r_crc16, decode_p32_slot_bits, decode_p32_slot_iq, r_crc16_bytes, x_crc4, BFieldMode,
    DectDirection, BITS_PER_FRAME, BITS_PER_SLOT, SLOTS_PER_FRAME,
};
use openmac_dect::{IqSample, ESP32S3_SUPPORTED, TX_LAB_ENABLED};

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
    let pad = delay_samples.ceil() as usize;
    let mut out = Vec::with_capacity(clean.len() + pad);
    for n in 0..clean.len() {
        let src_t = n as f64 - delay_samples;
        let (bi, bq) = if src_t < 0.0 || src_t >= (clean.len() - 1) as f64 {
            (0.0, 0.0)
        } else {
            let i0 = src_t.floor() as usize;
            let f = src_t - i0 as f64;
            let a = clean[i0];
            let b = clean[i0 + 1];
            (
                a.i as f64 + f * (b.i as f64 - a.i as f64),
                a.q as f64 + f * (b.q as f64 - a.q as f64),
            )
        };
        let phi = std::f64::consts::TAU * cfo_hz * (n as f64 / sample_rate_hz as f64);
        let (s, c) = phi.sin_cos();
        let ri = bi * c - bq * s + rng.gauss() * noise_std;
        let rq = bi * s + bq * c + rng.gauss() * noise_std;
        let i_v = ri.clamp(i16::MIN as f64, i16::MAX as f64) as i16;
        let qp = rq.clamp(i16::MIN as f64, i16::MAX as f64) as i16;
        let q_v = if invert_q { qp.saturating_neg() } else { qp };
        out.push(IqSample::new(i_v, q_v));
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

fn host_modulate_dect_gfsk(bits: &[u8], sample_rate_hz: u32) -> Vec<IqSample> {
    let sps = sample_rate_hz as f64 / DECT_BIT_RATE_BPS as f64;
    let total = (bits.len() as f64 * sps).round() as usize;
    let alpha = std::f64::consts::PI * (2.0 / 2.0f64.ln()).sqrt() * 0.5;
    let dphase = std::f64::consts::TAU * (DECT_DEVIATION_HZ as f64 / sample_rate_hz as f64);
    let mut phase = 0.0f64;
    let mut out = Vec::with_capacity(total);

    for idx in 0..total {
        let u = (idx as f64 + 0.5) * (DECT_BIT_RATE_BPS as f64 / sample_rate_hz as f64);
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

fn push_bits_msb(out: &mut Vec<u8>, val: u32, count: usize) {
    for shift in (0..count).rev() {
        out.push(((val >> shift) & 1) as u8);
    }
}

fn host_build_p32_slot_bits(
    dir: DectDirection,
    a_header: u8,
    a_tail: &[u8; 5],
    b_in: &[u8; 40],
    b_mode: BFieldMode,
) -> Vec<u8> {
    let mut b = *b_in;
    if b_mode == BFieldMode::Protected {
        for sf in 0..4 {
            let base = sf * 10;
            let crc = r_crc16_bytes(&b[base..base + 8]).to_be_bytes();
            b[base + 8] = crc[0];
            b[base + 9] = crc[1];
        }
    }
    let a_crc = a_field_r_crc16(a_header, a_tail);
    let x_crc = x_crc4(&b);
    let mut bits = Vec::with_capacity(BITS_PER_SLOT);
    push_bits_msb(&mut bits, dir.preamble() as u32, 16);
    push_bits_msb(&mut bits, dir.sync_word() as u32, 16);
    push_bits_msb(&mut bits, a_header as u32, 8);
    for &byte in a_tail {
        push_bits_msb(&mut bits, byte as u32, 8);
    }
    push_bits_msb(&mut bits, a_crc as u32, 16);
    for &byte in &b {
        push_bits_msb(&mut bits, byte as u32, 8);
    }
    push_bits_msb(&mut bits, x_crc as u32, 4);
    push_bits_msb(&mut bits, x_crc as u32, 4);
    bits.resize(BITS_PER_SLOT, 0);
    bits
}

fn encode_rfpi_bytes(e_bit: bool, arc: u8, ari: u16, fpn: u32, rpn: u8) -> [u8; 5] {
    let body: u64 = match arc {
        0 => ((fpn as u64 & 0x1_FFFF) << 3) | (rpn as u64 & 0x07),
        1 => ((fpn as u64 & 0x1FFF) << 7) | (rpn as u64 & 0x7F),
        _ => ((fpn as u64 & 0x0FFF) << 8) | (rpn as u64 & 0xFF),
    };
    let v = ((e_bit as u64) << 39) | ((arc as u64 & 0x07) << 36) | ((ari as u64) << 20) | body;
    [
        ((v >> 32) & 0xFF) as u8,
        ((v >> 24) & 0xFF) as u8,
        ((v >> 16) & 0xFF) as u8,
        ((v >> 8) & 0xFF) as u8,
        (v & 0xFF) as u8,
    ]
}

#[test]
fn bands_report_esp32s3_unsupported_and_default_rx_gate() {
    assert!(!ESP32S3_SUPPORTED);
    for band in ALL_DECT_BANDS {
        assert!(!band.esp32s3_supported);
        assert_eq!(
            band.check_esp32s3_tune(),
            Err(DectBandError::UnsupportedByEsp32S3)
        );
    }
    assert_eq!(EU_DECT_BAND.carrier_count, 10);
    assert_eq!(EU_DECT_BAND.carrier_freq_khz(0).unwrap(), 1_897_344);
    assert_eq!(EU_DECT_BAND.carrier_freq_khz(9).unwrap(), 1_881_792);
    assert_eq!(
        EU_DECT_BAND.carrier_freq_khz(10),
        Err(DectBandError::InvalidCarrier)
    );
    assert_eq!(US_DECT60_BAND.carrier_count, 5);
    assert_eq!(US_DECT60_BAND.carrier_freq_khz(0).unwrap(), 1_921_536);
    assert_eq!(US_DECT60_BAND.carrier_freq_khz(4).unwrap(), 1_928_448);
    assert!(!DECT2020_NR_PLUS_1900_BAND.esp32s3_supported);

    #[cfg(not(feature = "tx-lab"))]
    assert!(!TX_LAB_ENABLED);
    #[cfg(feature = "tx-lab")]
    assert!(TX_LAB_ENABLED);
}

#[test]
fn dect_iq_loopback_rfp_pp_crc_and_channel_mux() {
    let fs = 9_216_000u32; // exact 8 samples per bit
    let gfsk = DectGfskConfig::new(fs, true).unwrap();

    let rfpi_tail = encode_rfpi_bytes(false, 0, 0x05A3, 0x1_0421, 3);
    let mut b_field = [0u8; 40];
    for (i, dst) in b_field.iter_mut().enumerate() {
        *dst = (i as u8).wrapping_mul(11).wrapping_add(5);
    }

    let cases = [
        (
            DectDirection::Rfp,
            AFieldHeader {
                ta: TaChannel::IdentitiesNFirst,
                q1: true,
                ba: 0b010,
                q2: false,
                raw: 0,
            }
            .encode(),
            rfpi_tail,
            LogicalChannel::N,
            BFieldMode::Protected,
            45_000.0,
            2.31,
        ),
        (
            DectDirection::Rfp,
            AFieldHeader {
                ta: TaChannel::SystemInfoQ,
                q1: false,
                ba: 0,
                q2: true,
                raw: 0,
            }
            .encode(),
            [0x03, 0x11, 0x22, 0x33, 0x44],
            LogicalChannel::Q,
            BFieldMode::Unprotected,
            -38_000.0,
            1.73,
        ),
        (
            DectDirection::Pp,
            AFieldHeader {
                ta: TaChannel::PagingP,
                q1: true,
                ba: 0b111,
                q2: true,
                raw: 0,
            }
            .encode(),
            [0xA0, 0xDE, 0xAD, 0xBE, 0xEF],
            LogicalChannel::P,
            BFieldMode::Unprotected,
            28_000.0,
            3.12,
        ),
        (
            DectDirection::Rfp,
            AFieldHeader {
                ta: TaChannel::MacControlM,
                q1: false,
                ba: 0b001,
                q2: false,
                raw: 0,
            }
            .encode(),
            [0x50, 0x01, 0x02, 0x03, 0x04],
            LogicalChannel::M,
            BFieldMode::Protected,
            -25_000.0,
            0.88,
        ),
    ];

    for (idx, (dir, hdr, tail, expected_ch, b_mode, cfo, delay)) in cases.into_iter().enumerate() {
        let bits = host_build_p32_slot_bits(dir, hdr, &tail, &b_field, b_mode);
        let clean = host_modulate_dect_gfsk(&bits, fs);
        let iq = apply_channel(&clean, fs, cfo, 20.0, delay, true, 0xD3C7_0000 + idx as u64);

        let (slot, stats) = decode_p32_slot_iq(&iq, &gfsk, idx as u8, b_mode).unwrap();
        assert_eq!(slot.direction, dir);
        assert!(slot.a_crc_ok);
        assert!(slot.x_crc_ok);
        assert!(slot.z_ok);
        assert_eq!(slot.b_subfield_crc_ok, [true; 4]);
        assert!(
            (stats.cfo_hz - cfo as i32).abs() < 25_000,
            "cfo est {} vs {}",
            stats.cfo_hz,
            cfo
        );

        let (parsed_hdr, msg) = demux_a_field(&slot);
        assert_eq!(parsed_hdr.logical_channel(), expected_ch);
        match msg {
            AFieldMessage::Identity(rfpi) => {
                assert_eq!(rfpi.class, RfpiClass::ClassA);
                assert_eq!(rfpi.ari_prefix, 0x05A3);
                assert_eq!(rfpi.fpn, 0x1_0421);
                assert_eq!(rfpi.rpn, 3);
            }
            AFieldMessage::SystemInfo(q) => assert_eq!(q.q_head, 0),
            AFieldMessage::Paging(p) => {
                assert!(p.extend_flag);
                assert_eq!(p.length_ind, 2);
            }
            AFieldMessage::MacControl(m) => {
                assert_eq!(m.command, 5);
                assert_eq!(m.params, [0x01, 0x02, 0x03, 0x04]);
            }
            other => panic!("unexpected channel message: {other:?}"),
        }
    }
}

#[test]
fn dect_10ms_multislot_frame_scan_and_crc_fault_detection() {
    let fs = 4_608_000u32; // exact 4 samples per bit
    let gfsk = DectGfskConfig::new(fs, true).unwrap();
    let sps = (fs / DECT_BIT_RATE_BPS) as usize;

    let mut frame_bits = vec![0u8; BITS_PER_FRAME];
    let rfpi_tail = encode_rfpi_bytes(true, 2, 0x7777, 0x0ABC, 0x19); // Class C
    let b_payload = [0x5Au8; 40];

    // Slot 0: RFP identities (N_T, valid CRC)
    let s0 = host_build_p32_slot_bits(
        DectDirection::Rfp,
        AFieldHeader {
            ta: TaChannel::IdentitiesNFirst,
            q1: true,
            ba: 0,
            q2: false,
            raw: 0,
        }
        .encode(),
        &rfpi_tail,
        &b_payload,
        BFieldMode::Unprotected,
    );
    frame_bits[0..BITS_PER_SLOT].copy_from_slice(&s0);

    // Slot 4: RFP system info (Q_T, corrupted A-field R-CRC bit)
    let mut s4 = host_build_p32_slot_bits(
        DectDirection::Rfp,
        AFieldHeader {
            ta: TaChannel::SystemInfoQ,
            q1: false,
            ba: 0,
            q2: true,
            raw: 0,
        }
        .encode(),
        &[0x10, 0x20, 0x30, 0x40, 0x50],
        &b_payload,
        BFieldMode::Unprotected,
    );
    s4[32 + 10] ^= 1;
    let off4 = 4 * BITS_PER_SLOT;
    frame_bits[off4..off4 + BITS_PER_SLOT].copy_from_slice(&s4);

    // Slot 12: PP slot with corrupted Z-field (collision flag) and valid A/X CRCs
    let mut s12 = host_build_p32_slot_bits(
        DectDirection::Pp,
        AFieldHeader {
            ta: TaChannel::CPlane0,
            q1: false,
            ba: 1,
            q2: false,
            raw: 0,
        }
        .encode(),
        &[1, 2, 3, 4, 5],
        &b_payload,
        BFieldMode::Unprotected,
    );
    s12[32 + 64 + 320 + 4] ^= 1; // flip first bit of Z-field
    let off12 = 12 * BITS_PER_SLOT;
    frame_bits[off12..off12 + BITS_PER_SLOT].copy_from_slice(&s12);

    // Slot 18: RFP slot with corrupted B-field (X-CRC fail)
    let mut s18 = host_build_p32_slot_bits(
        DectDirection::Rfp,
        AFieldHeader {
            ta: TaChannel::PagingP,
            q1: true,
            ba: 2,
            q2: true,
            raw: 0,
        }
        .encode(),
        &[0x22, 0x33, 0x44, 0x55, 0x66],
        &b_payload,
        BFieldMode::Unprotected,
    );
    s18[32 + 64 + 48] ^= 1;
    let off18 = 18 * BITS_PER_SLOT;
    frame_bits[off18..off18 + BITS_PER_SLOT].copy_from_slice(&s18);

    // Bit-level scan across all 24 slots.
    let scanner = P32SlotScanner::new(BFieldMode::Unprotected, 1);
    let bit_scan = scanner.scan_frame_bits(&EU_DECT_BAND, 2, &frame_bits).unwrap();
    assert_eq!(bit_scan.stats.slots_scanned, SLOTS_PER_FRAME as u8);
    assert_eq!(bit_scan.stats.active_slots, 4);
    assert_eq!(bit_scan.stats.r_crc_ok, 3);
    assert_eq!(bit_scan.stats.r_crc_fail, 1);
    assert_eq!(bit_scan.stats.x_crc_ok, 3);
    assert_eq!(bit_scan.stats.x_crc_fail, 1);
    assert_eq!(bit_scan.stats.z_fail, 1); // s12 flipped Z-field (s18 still has rx_z == rx_x)
    let rfpi0 = bit_scan.slots[0].rfpi.unwrap();
    assert_eq!(rfpi0.class, RfpiClass::ClassC);
    assert_eq!(rfpi0.ari_prefix, 0x7777);
    assert_eq!(rfpi0.fpn, 0x0ABC);
    assert_eq!(rfpi0.rpn, 0x19);
    assert_eq!(bit_scan.slots[12].direction, Some(DectDirection::Pp));
    assert_eq!(bit_scan.slots[12].channel, Some(LogicalChannel::C));
    assert!(!bit_scan.slots[1].active);

    // Direct corrupted slot check via decode_p32_slot_bits.
    let d18 = decode_p32_slot_bits(&s18, 18, BFieldMode::Unprotected, 0).unwrap();
    assert!(d18.a_crc_ok);
    assert!(!d18.x_crc_ok);

    // IQ scan of full 10 ms frame (`46,080` samples @ 4.608 MS/s) with invert_q, CFO, AWGN.
    let mut frame_iq = vec![IqSample::default(); BITS_PER_FRAME * sps];
    for (slot_idx, slot_bits) in [(0usize, &s0), (4, &s4), (12, &s12), (18, &s18)] {
        let clean = host_modulate_dect_gfsk(slot_bits, fs);
        let imp = apply_channel(&clean, fs, 22_000.0, 22.0, 0.85, true, 0xABCD + slot_idx as u64);
        let dst_off = slot_idx * BITS_PER_SLOT * sps;
        let len = imp.len().min(BITS_PER_SLOT * sps);
        frame_iq[dst_off..dst_off + len].copy_from_slice(&imp[..len]);
    }
    let iq_scan = scanner.scan_frame_iq(&EU_DECT_BAND, 2, &frame_iq, &gfsk).unwrap();
    assert_eq!(iq_scan.stats.carrier_freq_khz, EU_DECT_BAND.carrier_freq_khz(2).unwrap());
    assert_eq!(iq_scan.stats.active_slots, 4);
    assert_eq!(iq_scan.stats.r_crc_ok, 3);
    assert_eq!(iq_scan.stats.r_crc_fail, 1);
    assert_eq!(iq_scan.stats.x_crc_ok, 3);
    assert_eq!(iq_scan.stats.x_crc_fail, 1);
    assert!(iq_scan.slots[0].rfpi.is_some());
}

#[cfg(feature = "tx-lab")]
#[test]
fn tx_lab_dect_modulate_and_rfpi_roundtrip() {
    use openmac_dect::mac::Rfpi;
    use openmac_dect::tdma::modulate_p32_slot;
    use openmac_dect::TxPermitToken;

    let tok = TxPermitToken::for_lab();
    let gfsk = DectGfskConfig::new(9_216_000, true).unwrap();
    let rfpi_bytes = Rfpi::encode(false, RfpiClass::ClassB, 0x2468, 0x0555, 0x2A);
    let hdr = AFieldHeader {
        ta: TaChannel::IdentitiesN,
        q1: true,
        ba: 0b011,
        q2: false,
        raw: 0,
    }
    .encode();
    let b = [0x3Cu8; 40];
    let mut iq = vec![IqSample::default(); BITS_PER_SLOT * 8];
    let n = modulate_p32_slot(
        DectDirection::Rfp,
        hdr,
        &rfpi_bytes,
        &b,
        BFieldMode::Protected,
        &gfsk,
        &tok,
        &mut iq,
    )
    .unwrap();
    let (slot, _) = decode_p32_slot_iq(&iq[..n], &gfsk, 7, BFieldMode::Protected).unwrap();
    assert!(slot.a_crc_ok);
    assert!(slot.x_crc_ok);
    assert!(slot.z_ok);
    assert_eq!(slot.b_subfield_crc_ok, [true; 4]);
    let (_, msg) = demux_a_field(&slot);
    match msg {
        AFieldMessage::Identity(r) => {
            assert_eq!(r.class, RfpiClass::ClassB);
            assert_eq!(r.ari_prefix, 0x2468);
            assert_eq!(r.fpn, 0x0555);
            assert_eq!(r.rpn, 0x2A);
        }
        other => panic!("expected RFPI, got {other:?}"),
    }
}

#[test]
fn dect_x_crc4_samples_etsi_subset_and_gfsk_validation() {
    let base = [0xA5u8; 40];
    let c_base = x_crc4(&base);

    // Every sampled B-field byte per ETSI EN 300 175-3 §6.2.5.4 affects x_crc4.
    for &byte_idx in &[6usize, 7, 14, 15, 22, 23, 30, 31, 38, 39] {
        let mut mod_b = base;
        mod_b[byte_idx] ^= 0x01;
        assert_ne!(x_crc4(&mod_b), c_base, "sampled byte {byte_idx} must change x_crc4");
    }
    // Unsampled B-field byte (e.g. byte 2) does not change x_crc4.
    let mut unsampled = base;
    unsampled[2] ^= 0xFF;
    assert_eq!(x_crc4(&unsampled), c_base);

    // DectGfskConfig rejects zero sample rate.
    assert!(DectGfskConfig::new(0, false).is_err());
}

#[cfg(feature = "tx-lab")]
#[test]
fn dect_guard_window_is_silent_and_amplitude_validated() {
    use openmac_dect::gfsk::{modulate_bits_scaled, DectGfskError};
    use openmac_dect::tdma::{modulate_p32_slot, ACTIVE_SLOT_BITS};
    use openmac_dect::TxPermitToken;

    let tok = TxPermitToken::for_lab();
    let gfsk = DectGfskConfig::new(9_216_000, false).unwrap();
    let mut small = [IqSample::default(); 64];
    assert_eq!(
        modulate_bits_scaled(&gfsk, &[0, 1], 0, &tok, &mut small),
        Err(DectGfskError::InvalidAmplitude)
    );

    let mut iq = vec![IqSample::new(123, 456); BITS_PER_SLOT * 8];
    let n = modulate_p32_slot(
        DectDirection::Rfp,
        0x00,
        &[1, 2, 3, 4, 5],
        &[0x55; 40],
        BFieldMode::Unprotected,
        &gfsk,
        &tok,
        &mut iq,
    )
    .unwrap();
    assert_eq!(n, BITS_PER_SLOT * 8);
    // After the 1-bit TX power ramp-down edge, the remaining 55-bit guard space must be silent.
    let guard_start = ACTIVE_SLOT_BITS * 8;
    let ramp_samples = 8usize;
    assert!(
        iq[guard_start + ramp_samples..n]
            .iter()
            .all(|s| s.i == 0 && s.q == 0),
        "TDMA guard window must be zero-filled after ramp-down (no continuous CW tone)"
    );
}
