//! 3GPP TS 36.211 §6.6 / TS 36.212 §5.3.1 Physical Broadcast Channel (`PBCH`) / `MIB`.
//!
//! Supports `1`, `2`, and `4` antenna ports (CRC-16 masks `0x0000`, `0xFFFF`, `0x5555`),
//! single-port MRC and 2-port SFBC (Alamouti) combining, all four `40 ms` scrambling phases,
//! direct `1.0 ms` subframe-0 IQ decoding at `1.92 MS/s`, and unaligned multi-ms stream scanning.

use crate::phy::crs::{estimate_symbol_channel_freq, is_crs_re, GoldSeq};
use crate::phy::fft::{ofdm_demod_symbol_iq16, ofdm_mod_symbol, CyclicPrefix, N_SC_RB};
use crate::phy::math::{clamp_f32, log10_f32, max_f32, Complex32, INV_SQRT2};
use crate::phy::viterbi::{
    crc16_bits, rate_dematch_cc, rate_match_cc, tbcc_decode_viterbi, tbcc_encode,
};
use crate::{Iq16, LteError, LteResult};

/// Number of resource blocks spanned by PBCH (central `6 PRB` = `72` subcarriers).
pub const PBCH_PRB: usize = 6;
/// Number of subcarriers spanned by PBCH.
pub const PBCH_SC: usize = PBCH_PRB * N_SC_RB;
/// Number of PBCH bits transmitted per radio frame (normal CP: `240` REs × 2 bits).
pub const PBCH_BITS_NORMAL: usize = 480;
/// Number of PBCH bits transmitted per radio frame (extended CP: `216` REs × 2 bits).
pub const PBCH_BITS_EXTENDED: usize = 432;
/// Sample rate matching `6 PRB` / `128`-pt FFT (`1.92 MS/s`).
pub const SAMPLE_RATE_1P92M_HZ: f32 = 1_920_000.0;
/// Samples per `1.0 ms` subframe at `1.92 MS/s`.
pub const SUBFRAME_SAMPLES_1P92M: usize = 1920;

/// TS 36.212 Table 5.3.1.1-1 antenna-port CRC-16 masks.
pub const PBCH_MASK_1PORT: u16 = 0x0000;
pub const PBCH_MASK_2PORT: u16 = 0xffff;
pub const PBCH_MASK_4PORT: u16 = 0x5555;

/// Valid LTE downlink channel bandwidths in PRBs indexed by 3-bit MIB field.
const DL_BW_PRB_TABLE: [u8; 6] = [6, 15, 25, 50, 75, 100];

/// Decoded LTE Master Information Block (3GPP TS 36.331 §6.2.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Mib {
    /// Downlink system bandwidth in PRBs (`6`, `15`, `25`, `50`, `75`, or `100`).
    pub dl_bw_prb: u8,
    /// `false` = normal PHICH duration, `true` = extended PHICH duration.
    pub phich_duration_extended: bool,
    /// Raw 2-bit `phich-Resource` field (`0=1/6`, `1=1/2`, `2=1`, `3=2`).
    pub phich_resource_raw: u8,
    /// Upper 8 bits of the 10-bit System Frame Number.
    pub sfn_msb8: u8,
    /// Lower 2 bits of the 10-bit System Frame Number (from `40 ms` PBCH scrambling phase).
    pub sfn_mod4: u8,
    /// Detected eNodeB transmit antenna port count (`1`, `2`, or `4`).
    pub num_ant_ports: u8,
    /// Trailing 10 spare bits (always `0` in Release 8/9 broadcasts).
    pub spare: u16,
}

impl Mib {
    /// Full 10-bit System Frame Number (`0..=1023`).
    #[inline]
    pub const fn sfn(&self) -> u16 {
        ((self.sfn_msb8 as u16) << 2) | ((self.sfn_mod4 as u16) & 0x3)
    }

    /// Encodes the 24-bit BCH transport block (big-endian bit order).
    pub fn to_bits(&self) -> LteResult<[u8; 24]> {
        let bw_idx = match self.dl_bw_prb {
            6 => 0u8,
            15 => 1,
            25 => 2,
            50 => 3,
            75 => 4,
            100 => 5,
            _ => return Err(LteError::InvalidArg),
        };
        if self.phich_resource_raw > 3 || self.spare > 0x03ff {
            return Err(LteError::InvalidArg);
        }
        let mut bits = [0u8; 24];
        bits[0] = (bw_idx >> 2) & 1;
        bits[1] = (bw_idx >> 1) & 1;
        bits[2] = bw_idx & 1;
        bits[3] = u8::from(self.phich_duration_extended);
        bits[4] = (self.phich_resource_raw >> 1) & 1;
        bits[5] = self.phich_resource_raw & 1;
        for i in 0..8 {
            bits[6 + i] = (self.sfn_msb8 >> (7 - i)) & 1;
        }
        for i in 0..10 {
            bits[14 + i] = ((self.spare >> (9 - i)) & 1) as u8;
        }
        Ok(bits)
    }

    /// Parses a 24-bit BCH transport block, validating the 3-bit `dl-Bandwidth` code.
    pub fn from_bits(bits: &[u8; 24], sfn_mod4: u8, num_ant_ports: u8) -> LteResult<Self> {
        let bw_idx = ((bits[0] & 1) << 2) | ((bits[1] & 1) << 1) | (bits[2] & 1);
        if bw_idx as usize >= DL_BW_PRB_TABLE.len() {
            return Err(LteError::ParseError);
        }
        let mut sfn_msb8 = 0u8;
        for i in 0..8 {
            sfn_msb8 = (sfn_msb8 << 1) | (bits[6 + i] & 1);
        }
        let mut spare = 0u16;
        for i in 0..10 {
            spare = (spare << 1) | ((bits[14 + i] & 1) as u16);
        }
        Ok(Self {
            dl_bw_prb: DL_BW_PRB_TABLE[bw_idx as usize],
            phich_duration_extended: (bits[3] & 1) != 0,
            phich_resource_raw: ((bits[4] & 1) << 1) | (bits[5] & 1),
            sfn_msb8,
            sfn_mod4: sfn_mod4 & 0x3,
            num_ant_ports,
            spare,
        })
    }

    /// Returns the number of PHICH groups `N_g_group` numerator-scaled `N_g` as `(num, den)`
    /// (`1/6`, `1/2`, `1`, or `2`).
    pub const fn phich_ng_ratio(&self) -> (usize, usize) {
        match self.phich_resource_raw & 3 {
            0 => (1, 6),
            1 => (1, 2),
            2 => (1, 1),
            _ => (2, 1),
        }
    }
}

/// Extended PBCH decode result returned by [`decode_mib_from_stream`].
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct PbchDecodeResult {
    pub mib: Mib,
    /// Sample offset within the input slice where subframe 0 (`slot 0`, symbol `0`) begins.
    pub subframe0_offset: usize,
    /// Estimated CRS SNR in dB across slot 1 symbols `0` and `4`.
    pub snr_db: f32,
}

#[inline]
const fn pbch_mask_for_ports(num_ports: u8) -> Option<u16> {
    match num_ports {
        1 => Some(PBCH_MASK_1PORT),
        2 => Some(PBCH_MASK_2PORT),
        4 => Some(PBCH_MASK_4PORT),
        _ => None,
    }
}

/// Encodes a `Mib` into the `480` (normal CP) or `432` (extended CP) scrambled PBCH bits
/// for radio frame phase `mib.sfn_mod4` (`0..=3`).
pub fn encode_pbch_bits(
    mib: &Mib,
    pci: u16,
    cp: CyclicPrefix,
    out_bits: &mut [u8],
) -> LteResult<usize> {
    let chunk_bits = match cp {
        CyclicPrefix::Normal => PBCH_BITS_NORMAL,
        CyclicPrefix::Extended => PBCH_BITS_EXTENDED,
    };
    if out_bits.len() < chunk_bits {
        return Err(LteError::BufferTooSmall);
    }
    let mask = pbch_mask_for_ports(mib.num_ant_ports).ok_or(LteError::InvalidArg)?;
    let msg = mib.to_bits()?;
    let crc = crc16_bits(&msg) ^ mask;

    let mut payload = [0u8; 40];
    payload[..24].copy_from_slice(&msg);
    for i in 0..16 {
        payload[24 + i] = ((crc >> (15 - i)) & 1) as u8;
    }

    let mut d0 = [0u8; 40];
    let mut d1 = [0u8; 40];
    let mut d2 = [0u8; 40];
    tbcc_encode(&payload, &mut d0, &mut d1, &mut d2)?;

    let mut v_scratch = [0u8; 3 * 64]; // R = 2, K_pi = 64, kw = 192
    let mut e_full = [0u8; PBCH_BITS_NORMAL * 4];
    let total_e = chunk_bits * 4;
    rate_match_cc(&d0, &d1, &d2, &mut v_scratch, &mut e_full[..total_e])?;

    let phase = (mib.sfn_mod4 & 3) as usize;
    let start = phase * chunk_bits;
    let mut gold = GoldSeq::new(pci as u32);
    gold.skip(start);
    for i in 0..chunk_bits {
        out_bits[i] = e_full[start + i] ^ gold.next_bit();
    }
    Ok(chunk_bits)
}

/// Decodes one `480`-bit (normal CP) or `432`-bit (extended CP) PBCH soft LLR vector
/// (positive = bit `0`, negative = bit `1`) across all `4` scrambling phases and `3` antenna masks.
pub fn decode_pbch_llrs(rx_llrs: &[f32], pci: u16, cp: CyclicPrefix) -> LteResult<Mib> {
    let chunk_bits = match cp {
        CyclicPrefix::Normal => PBCH_BITS_NORMAL,
        CyclicPrefix::Extended => PBCH_BITS_EXTENDED,
    };
    if rx_llrs.len() < chunk_bits {
        return Err(LteError::BufferTooShort);
    }

    // Generate the full 40 ms scrambling sequence (1920 bits max) on the fly per phase.
    let mut descrambled = [0.0f32; PBCH_BITS_NORMAL];
    let mut s0 = [0.0f32; 40];
    let mut s1 = [0.0f32; 40];
    let mut s2 = [0.0f32; 40];
    let mut decoded = [0u8; 40];

    let mut best_mib: Option<Mib> = None;
    let mut best_score = 0.0f32;

    for phase in 0..4u8 {
        let mut gold = GoldSeq::new(pci as u32);
        gold.skip((phase as usize) * chunk_bits);
        for i in 0..chunk_bits {
            let c = gold.next_bit();
            descrambled[i] = if c == 0 { rx_llrs[i] } else { -rx_llrs[i] };
        }

        rate_dematch_cc(
            &descrambled[..chunk_bits],
            40,
            &mut s0,
            &mut s1,
            &mut s2,
        )?;
        tbcc_decode_viterbi(&s0, &s1, &s2, &mut decoded)?;

        let calc_crc = crc16_bits(&decoded[..24]);
        let mut rx_crc = 0u16;
        for i in 0..16 {
            rx_crc = (rx_crc << 1) | ((decoded[24 + i] & 1) as u16);
        }
        let xor_mask = calc_crc ^ rx_crc;
        let ports = match xor_mask {
            PBCH_MASK_1PORT => 1u8,
            PBCH_MASK_2PORT => 2u8,
            PBCH_MASK_4PORT => 4u8,
            _ => continue,
        };

        let mut msg = [0u8; 24];
        msg.copy_from_slice(&decoded[..24]);
        let mib = match Mib::from_bits(&msg, phase, ports) {
            Ok(m) => m,
            Err(_) => continue,
        };

        // Re-encode and score normalised soft correlation to reject random CRC hits on noise.
        let mut re_bits = [0u8; PBCH_BITS_NORMAL];
        if encode_pbch_bits(&mib, pci, cp, &mut re_bits[..chunk_bits]).is_err() {
            continue;
        }
        let mut corr = 0.0f32;
        let mut energy = 0.0f32;
        for i in 0..chunk_bits {
            let sign = if re_bits[i] == 0 { 1.0 } else { -1.0 };
            corr += sign * rx_llrs[i];
            energy += crate::phy::math::abs_f32(rx_llrs[i]);
        }
        let score = if energy > 1.0e-6 { corr / energy } else { 0.0 };
        // On a genuine PBCH frame, normalised soft agreement exceeds ~0.55 even near -5 dB SNR,
        // while pure noise stays below ~0.20 (`p < 1e-20` false positive rate above 0.48).
        if score > 0.48 && score > best_score {
            best_score = score;
            best_mib = Some(mib);
        }
    }

    best_mib.ok_or(LteError::CrcMismatch)
}

/// Checks whether a demodulated symbol/subcarrier in slot `1`, symbols `0..4` carries PBCH.
///
/// TS 36.211 §6.6.4 excludes CRS positions of all 4 antenna ports (`0..=3`).
#[inline]
const fn is_pbch_re(pci: u16, sym_in_slot1: u8, k: usize, cp: CyclicPrefix) -> bool {
    !is_crs_re(pci, 1, sym_in_slot1, k, 4, cp)
}

/// Extracts PBCH REs and performs channel estimation / combining (`1`-port MRC, `2`-port SFBC)
/// from slot `1` symbols `0..=4` of a `1.0 ms` (`1920`-sample) subframe-0 IQ capture at `1.92 MS/s`.
///
/// Stack usage stays under `2.5 KiB` (processes one OFDM symbol at a time using a single
/// `128`-pt FFT buffer).
fn decode_mib_from_subframe0_inner(
    samples_1p92m: &[Iq16],
    pci: u16,
    cfo_hz: f32,
    cp: CyclicPrefix,
) -> LteResult<(Mib, f32)> {
    if pci > 503 {
        return Err(LteError::InvalidArg);
    }
    let n_fft = 128usize;
    let sf_len = cp.subframe_samples(n_fft);
    if samples_1p92m.len() < sf_len {
        return Err(LteError::BufferTooShort);
    }
    let slot_len = cp.slot_samples(n_fft);
    let last_crs = cp.symbols_per_slot() - 3; // 4 normal, 3 extended

    let mut fft_work = [Complex32::ZERO; 128];
    let mut sym_sc = [Complex32::ZERO; PBCH_SC];
    let mut h0_sym0 = [Complex32::ZERO; PBCH_SC];
    let mut h0_last = [Complex32::ZERO; PBCH_SC];
    let mut h1_sym0 = [Complex32::ZERO; PBCH_SC];
    let mut h1_last = [Complex32::ZERO; PBCH_SC];

    // 1. Demodulate slot 1 CRS reference symbols (sym 0 and sym `last_crs`).
    let sym0_start = slot_len + cp.symbol_offset_in_slot(n_fft, 0);
    ofdm_demod_symbol_iq16(
        samples_1p92m,
        sym0_start,
        cp.cp_len(n_fft, 0),
        PBCH_PRB,
        cfo_hz,
        SAMPLE_RATE_1P92M_HZ,
        &mut fft_work,
        &mut sym_sc,
    )?;
    estimate_symbol_channel_freq(&sym_sc, pci, 1, 0, 0, cp, PBCH_PRB, &mut h0_sym0, None)?;
    estimate_symbol_channel_freq(&sym_sc, pci, 1, 0, 1, cp, PBCH_PRB, &mut h1_sym0, None)?;

    let last_start = slot_len + cp.symbol_offset_in_slot(n_fft, last_crs);
    ofdm_demod_symbol_iq16(
        samples_1p92m,
        last_start,
        cp.cp_len(n_fft, last_crs),
        PBCH_PRB,
        cfo_hz,
        SAMPLE_RATE_1P92M_HZ,
        &mut fft_work,
        &mut sym_sc,
    )?;
    estimate_symbol_channel_freq(
        &sym_sc,
        pci,
        1,
        last_crs as u8,
        0,
        cp,
        PBCH_PRB,
        &mut h0_last,
        None,
    )?;
    estimate_symbol_channel_freq(
        &sym_sc,
        pci,
        1,
        last_crs as u8,
        1,
        cp,
        PBCH_PRB,
        &mut h1_last,
        None,
    )?;

    // Estimate CRS SNR from adjacent port-0 CRS tones on slot 1 symbol 0 & `last_crs`.
    let mut rsrp_acc = 0.0f32;
    let mut diff_acc = 0.0f32;
    let mut cnt_r = 0usize;
    let mut cnt_d = 0usize;
    let nid_mod6 = pci as usize % 6;
    for (arr, v) in [(&h0_sym0, 0usize), (&h0_last, 3usize)] {
        let k_off = (v + nid_mod6) % 6;
        let mut prev = Complex32::ZERO;
        for m in 0..(2 * PBCH_PRB) {
            let h = arr[6 * m + k_off];
            rsrp_acc += h.norm_sq();
            cnt_r += 1;
            if m > 0 {
                diff_acc += (h - prev).norm_sq();
                cnt_d += 1;
            }
            prev = h;
        }
    }
    let raw_p = rsrp_acc / (cnt_r as f32);
    let noise_var = max_f32(0.5 * diff_acc / (cnt_d as f32), 1.0e-7);
    let rsrp_lin = max_f32(raw_p - noise_var, max_f32(raw_p * 0.01, 1.0e-9));
    let snr_db = 10.0 * log10_f32(rsrp_lin / noise_var);

    // 2. Build soft LLRs for both 1-port MRC and 2-port SFBC in one pass over symbols 0..4!
    let mut llrs_1p = [0.0f32; PBCH_BITS_NORMAL];
    let mut llrs_2p = [0.0f32; PBCH_BITS_NORMAL];
    let mut bit_idx = 0usize;
    let denom = last_crs as f32;
    let mut prev_r = Complex32::ZERO;
    let mut prev_h0 = Complex32::ZERO;
    let mut prev_h1 = Complex32::ZERO;
    let mut have_prev = false;

    for l in 0..4usize {
        let start = slot_len + cp.symbol_offset_in_slot(n_fft, l);
        ofdm_demod_symbol_iq16(
            samples_1p92m,
            start,
            cp.cp_len(n_fft, l),
            PBCH_PRB,
            cfo_hz,
            SAMPLE_RATE_1P92M_HZ,
            &mut fft_work,
            &mut sym_sc,
        )?;
        let alpha = (l as f32) / denom;

        for k in 0..PBCH_SC {
            if !is_pbch_re(pci, l as u8, k, cp) {
                continue;
            }
            let r = sym_sc[k];
            let h0 = h0_sym0[k] + (h0_last[k] - h0_sym0[k]).scale(alpha);
            let h1 = h1_sym0[k] + (h1_last[k] - h1_sym0[k]).scale(alpha);

            // 1-port MRC soft LLR (positive favours bit 0).
            let eq1 = r * h0.conj();
            llrs_1p[bit_idx] = eq1.re;
            llrs_1p[bit_idx + 1] = eq1.im;

            // 2-port SFBC (Alamouti TS 36.211 §6.3.4.3).
            if !have_prev {
                prev_r = r;
                prev_h0 = h0;
                prev_h1 = h1;
                have_prev = true;
            } else {
                let x0 = prev_h0.conj() * prev_r + h1 * r.conj();
                let x1 = prev_h1.conj() * prev_r - h0 * r.conj();
                llrs_2p[bit_idx - 2] = x0.re;
                llrs_2p[bit_idx - 1] = x0.im;
                llrs_2p[bit_idx] = x1.re;
                llrs_2p[bit_idx + 1] = x1.im;
                have_prev = false;
            }

            bit_idx += 2;
        }
    }

    // Normalise LLRs so scoring/Viterbi behaviour is independent of IQ amplitude scaling.
    let norm1 = max_f32(rsrp_lin, 1.0e-6);
    for x in llrs_1p[..bit_idx].iter_mut() {
        *x = clamp_f32(*x / norm1, -16.0, 16.0);
    }
    let mut p1_acc = 0.0f32;
    let k_off_p1 = (3 + nid_mod6) % 6;
    for m in 0..(2 * PBCH_PRB) {
        p1_acc += h1_sym0[6 * m + k_off_p1].norm_sq();
    }
    let norm2 = max_f32(rsrp_lin + p1_acc / ((2 * PBCH_PRB) as f32), 1.0e-6);
    for x in llrs_2p[..bit_idx].iter_mut() {
        *x = clamp_f32(*x / norm2, -16.0, 16.0);
    }

    // Try 2-port SFBC first (matching mask 2), then 1-port MRC (matching mask 1).
    if let Ok(mib) = decode_pbch_llrs(&llrs_2p[..bit_idx], pci, cp) {
        if mib.num_ant_ports == 2 {
            return Ok((mib, snr_db));
        }
    }
    if let Ok(mib) = decode_pbch_llrs(&llrs_1p[..bit_idx], pci, cp) {
        return Ok((mib, snr_db));
    }
    if let Ok(mib) = decode_pbch_llrs(&llrs_2p[..bit_idx], pci, cp) {
        return Ok((mib, snr_db));
    }
    Err(LteError::CrcMismatch)
}

/// Decodes the LTE `MIB` directly from a `1.0 ms` (`1920`-sample) subframe-0 IQ slice at `1.92 MS/s`.
///
/// Assumes normal cyclic prefix (`160/144` scaled to `10/9` samples at `N_FFT = 128`).
pub fn decode_mib_from_subframe0(samples_1p92m: &[Iq16], pci: u16, cfo_hz: f32) -> LteResult<Mib> {
    let (mib, _) = decode_mib_from_subframe0_inner(samples_1p92m, pci, cfo_hz, CyclicPrefix::Normal)?;
    Ok(mib)
}

/// Scans a multi-ms `1.92 MS/s` IQ capture for a valid `PBCH/MIB`, even when subframe 0 starts
/// at an arbitrary mid-buffer sample offset.
///
/// Strategy:
/// 1. Try slot-aligned offsets `0, 960, 1920, ...` (instant for PSS-aligned buffers).
/// 2. If not found, estimate the OFDM symbol boundary via normal-CP autocorrelation (`lag = 128`)
///    and test the 14 symbol start phases across every `1 ms` window in the buffer.
pub fn decode_mib_from_stream(
    samples_1p92m: &[Iq16],
    pci: u16,
    cfo_hz: f32,
) -> LteResult<PbchDecodeResult> {
    if samples_1p92m.len() < SUBFRAME_SAMPLES_1P92M {
        return Err(LteError::BufferTooShort);
    }

    let max_off = samples_1p92m.len() - SUBFRAME_SAMPLES_1P92M;

    // Fast path: check slot-aligned boundaries (0, 960, 1920, ...).
    let mut off = 0usize;
    while off <= max_off {
        if let Ok((mib, snr_db)) = decode_mib_from_subframe0_inner(
            &samples_1p92m[off..off + SUBFRAME_SAMPLES_1P92M],
            pci,
            cfo_hz,
            CyclicPrefix::Normal,
        ) {
            return Ok(PbchDecodeResult {
                mib,
                subframe0_offset: off,
                snr_db,
            });
        }
        off += SUBFRAME_SAMPLES_1P92M / 2;
    }

    // Fallback: locate OFDM symbol boundary mod 137 using CP autocorrelation inside the
    // highest-energy 1 ms chunk (handles both constant-power captures and bursts starting mid-buffer).
    let cp = CyclicPrefix::Normal;
    let n_fft = 128usize;
    let mut best_chunk_start = 0usize;
    let mut best_chunk_energy = -1.0f32;
    let mut chk = 0usize;
    while chk + SUBFRAME_SAMPLES_1P92M <= samples_1p92m.len() {
        let mut e = 0.0f32;
        // Subsample every 8th sample for fast energy localisation.
        let mut i = chk;
        while i < chk + SUBFRAME_SAMPLES_1P92M {
            let s = samples_1p92m[i];
            e += (s.i as f32) * (s.i as f32) + (s.q as f32) * (s.q as f32);
            i += 8;
        }
        if e > best_chunk_energy {
            best_chunk_energy = e;
            best_chunk_start = chk;
        }
        chk += SUBFRAME_SAMPLES_1P92M / 2;
    }

    let mut best_sym_phase = 0usize;
    let mut best_cp_mag = -1.0f32;
    for d in 0..137usize {
        let mut re = 0.0f32;
        let mut im = 0.0f32;
        for sym in 0..6usize {
            let base = best_chunk_start + d + sym * 137;
            if base + n_fft + 9 > samples_1p92m.len() {
                break;
            }
            for i in 0..9usize {
                let a = samples_1p92m[base + i];
                let b = samples_1p92m[base + i + n_fft];
                let ai = a.i as f32;
                let aq = a.q as f32;
                let bi = b.i as f32;
                let bq = b.q as f32;
                re += ai * bi + aq * bq;
                im += aq * bi - ai * bq;
            }
        }
        let mag2 = re * re + im * im;
        if mag2 > best_cp_mag {
            best_cp_mag = mag2;
            best_sym_phase = (best_chunk_start + d) % SUBFRAME_SAMPLES_1P92M;
        }
    }

    // Test every symbol start derived from `best_sym_phase` across the capture.
    let mut sf_base = 0usize;
    while sf_base <= max_off {
        for sym in 0..14usize {
            let slot_off = if sym < 7 {
                cp.symbol_offset_in_slot(n_fft, sym)
            } else {
                cp.slot_samples(n_fft) + cp.symbol_offset_in_slot(n_fft, sym - 7)
            };
            let cand = sf_base + ((best_sym_phase + slot_off) % SUBFRAME_SAMPLES_1P92M);
            // Try `cand` and `cand - 1` so ±1-sample CP rounding never lands late on next symbol.
            for adj in [0usize, 1usize] {
                if cand < adj {
                    continue;
                }
                let c = cand - adj;
                if c > max_off {
                    continue;
                }
                if let Ok((mib, snr_db)) = decode_mib_from_subframe0_inner(
                    &samples_1p92m[c..c + SUBFRAME_SAMPLES_1P92M],
                    pci,
                    cfo_hz,
                    cp,
                ) {
                    return Ok(PbchDecodeResult {
                        mib,
                        subframe0_offset: c,
                        snr_db,
                    });
                }
            }
        }
        sf_base += SUBFRAME_SAMPLES_1P92M;
    }

    Err(LteError::NotFound)
}

/// Generates a synthetic `1.0 ms` (`1920`-sample) subframe-0 IQ signal at `1.92 MS/s` containing
/// CRS (port `0` and optionally port `1`) plus `PBCH/MIB` (used by unit/integration tests and
/// hardware-free loopback checks).
///
/// `out_tx_port0` (and optional `out_tx_port1` for `2`-port SFBC) each hold `1920` complex samples.
pub fn encode_pbch_subframe0(
    mib: &Mib,
    pci: u16,
    cp: CyclicPrefix,
    out_tx_port0: &mut [Complex32],
    mut out_tx_port1: Option<&mut [Complex32]>,
) -> LteResult<()> {
    let n_fft = 128usize;
    let sf_len = cp.subframe_samples(n_fft);
    if out_tx_port0.len() < sf_len {
        return Err(LteError::BufferTooSmall);
    }
    if mib.num_ant_ports == 2 {
        let p1 = out_tx_port1.as_ref().ok_or(LteError::InvalidArg)?;
        if p1.len() < sf_len {
            return Err(LteError::BufferTooSmall);
        }
    }
    let chunk_bits = match cp {
        CyclicPrefix::Normal => PBCH_BITS_NORMAL,
        CyclicPrefix::Extended => PBCH_BITS_EXTENDED,
    };
    let mut pbch_bits = [0u8; PBCH_BITS_NORMAL];
    encode_pbch_bits(mib, pci, cp, &mut pbch_bits[..chunk_bits])?;

    let mut qpsk = [Complex32::ZERO; PBCH_BITS_NORMAL / 2];
    let n_sym_pbch = chunk_bits / 2;
    for i in 0..n_sym_pbch {
        let b0 = pbch_bits[2 * i] as f32;
        let b1 = pbch_bits[2 * i + 1] as f32;
        qpsk[i] = Complex32::new(INV_SQRT2 * (1.0 - 2.0 * b0), INV_SQRT2 * (1.0 - 2.0 * b1));
    }

    let n_sym_slot = cp.symbols_per_slot();
    let slot_len = cp.slot_samples(n_fft);
    let mut fft_work = [Complex32::ZERO; 128];
    let mut grid0 = [Complex32::ZERO; PBCH_SC];
    let mut grid1 = [Complex32::ZERO; PBCH_SC];
    let mut crs_buf = [Complex32::ZERO; 2 * PBCH_PRB];
    let mut pbch_idx = 0usize;

    for slot in 0..2u8 {
        for l in 0..n_sym_slot {
            for x in grid0.iter_mut() {
                *x = Complex32::ZERO;
            }
            for x in grid1.iter_mut() {
                *x = Complex32::ZERO;
            }

            // Insert CRS for port 0 (and port 1 if configured).
            if let Some(v0) = crate::phy::crs::crs_v_offset(0, slot, l as u8, cp) {
                crate::phy::crs::generate_crs_symbols(pci, slot, l as u8, cp, PBCH_PRB, &mut crs_buf)?;
                let k_off = (v0 + (pci as usize % 6)) % 6;
                for m in 0..(2 * PBCH_PRB) {
                    grid0[6 * m + k_off] = crs_buf[m];
                }
            }
            if mib.num_ant_ports >= 2 {
                if let Some(v1) = crate::phy::crs::crs_v_offset(1, slot, l as u8, cp) {
                    crate::phy::crs::generate_crs_symbols(
                        pci,
                        slot,
                        l as u8,
                        cp,
                        PBCH_PRB,
                        &mut crs_buf,
                    )?;
                    let k_off = (v1 + (pci as usize % 6)) % 6;
                    for m in 0..(2 * PBCH_PRB) {
                        grid1[6 * m + k_off] = crs_buf[m];
                    }
                }
            }

            // Insert PBCH into slot 1, symbols 0..4.
            if slot == 1 && l < 4 {
                if mib.num_ant_ports == 1 {
                    for (k, dst) in grid0.iter_mut().enumerate() {
                        if is_pbch_re(pci, l as u8, k, cp) {
                            *dst = qpsk[pbch_idx];
                            pbch_idx += 1;
                        }
                    }
                } else {
                    // 2-port SFBC (TS 36.211 §6.3.4.3).
                    let mut pair_k0 = 0usize;
                    let mut have_k0 = false;
                    for k in 0..PBCH_SC {
                        if !is_pbch_re(pci, l as u8, k, cp) {
                            continue;
                        }
                        if !have_k0 {
                            pair_k0 = k;
                            have_k0 = true;
                        } else {
                            let x0 = qpsk[pbch_idx];
                            let x1 = qpsk[pbch_idx + 1];
                            pbch_idx += 2;
                            grid0[pair_k0] = x0.scale(INV_SQRT2);
                            grid0[k] = (-x1.conj()).scale(INV_SQRT2);
                            grid1[pair_k0] = x1.scale(INV_SQRT2);
                            grid1[k] = x0.conj().scale(INV_SQRT2);
                            have_k0 = false;
                        }
                    }
                }
            }

            let off = (slot as usize) * slot_len + cp.symbol_offset_in_slot(n_fft, l);
            let cp_len = cp.cp_len(n_fft, l);
            ofdm_mod_symbol(&grid0, cp_len, PBCH_PRB, &mut fft_work, &mut out_tx_port0[off..])?;
            if let Some(ref mut p1) = out_tx_port1 {
                ofdm_mod_symbol(&grid1, cp_len, PBCH_PRB, &mut fft_work, &mut p1[off..])?;
            }
        }
    }

    Ok(())
}
