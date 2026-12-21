//! Clean-room FLRC (Fast Long-Range Communication) 2.4 GHz GFSK-like PHY (`BT = 0.5`).
//!
//! Features:
//! - `1.3 Mbit/s` and `650 kbit/s` bit rates (`BAND_2G4`)
//! - Gaussian pulse shaping (`BT = 0.5`, exact `erf` kernel, `L = 3` symbol span)
//! - Constraint-length-4 convolutional FEC (`Cr1_2` and punctured `Cr3_4`) with 8-state soft Viterbi
//! - 32-bit sync word correlation with local DC removal (CFO-invariant) and `CRC-16` check
//! - Spectral inversion support (`invert_q`) for ESP32-S3 `DUMP_CONFIG_IQ` (`I - jQ`)

use crate::band::{BandId, BandProfile};
#[cfg(any(test, feature = "tx-lab"))]
use crate::math::{abs_f32, erf_f32, sin_cos_turns};
use crate::math::{atan2_f32, read_iq_norm, sqrt_f32, Iq16};
use crate::ota::crc16_ccitt;
use crate::{ElrsError, ElrsResult};
#[cfg(any(test, feature = "tx-lab"))]
use crate::TxPermitToken;

/// Maximum payload length in bytes supported by [`FlrcWorkspace`].
pub const FLRC_MAX_PAYLOAD: usize = 48;
/// Maximum preamble length in bytes supported by [`FlrcConfig`].
pub const FLRC_MAX_PREAMBLE_BYTES: usize = 16;
/// Maximum coded bits buffered in the Viterbi traceback matrix.
pub const FLRC_MAX_CODED_BITS: usize = 1024;
/// Default 32-bit FLRC sync word (clean-room constant).
pub const FLRC_DEFAULT_SYNC_WORD: u32 = 0xA35C_9E47;
/// Minimum normalised sync-word correlation required to attempt Viterbi decoding.
const SYNC_CORR_MIN: f32 = 0.55;
/// Viterbi constraint length `K = 4` (8 states).
const NUM_STATES: usize = 8;
/// Tail bits appended to terminate the trellis cleanly at state `0`.
const TAIL_BITS: usize = 3;
/// Generator polynomials (`K = 4`, `d_free = 6`).
const G0_MASK: u8 = 0b1101;
const G1_MASK: u8 = 0b1111;

/// FLRC convolutional FEC coding rate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FlrcCodingRate {
    /// Rate 1/2 convolutional code (strongest sensitivity).
    Cr1_2,
    /// Rate 3/4 punctured convolutional code (higher throughput).
    Cr3_4,
}

/// FLRC modulation and demodulation configuration.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct FlrcConfig {
    pub band: BandId,
    pub bitrate_bps: u32,
    pub coding_rate: FlrcCodingRate,
    /// Gaussian filter bandwidth-time product (`BT = 0.5` for FLRC).
    pub bt: f32,
    /// Peak frequency deviation in Hz (`bitrate_bps / 4` gives modulation index `h = 0.5`).
    pub freq_dev_hz: f32,
    /// Samples per bit (`>= 4`).
    pub sps: usize,
    pub preamble_bytes: usize,
    pub sync_word: u32,
    /// Set `true` for ESP32-S3 `DUMP_CONFIG_IQ` captures (`I - jQ`).
    pub invert_q: bool,
}

impl FlrcConfig {
    /// Constructs a standard 2.4 GHz FLRC configuration (`BT = 0.5`, `h = 0.5`, `sps = 4`).
    pub fn new_2g4(bitrate_bps: u32, coding_rate: FlrcCodingRate) -> ElrsResult<Self> {
        let cfg = Self {
            band: BandId::Band2G4,
            bitrate_bps,
            coding_rate,
            bt: 0.5,
            freq_dev_hz: bitrate_bps as f32 * 0.25,
            sps: 4,
            preamble_bytes: 2,
            sync_word: FLRC_DEFAULT_SYNC_WORD,
            invert_q: false,
        };
        cfg.validate()?;
        Ok(cfg)
    }

    /// Validates band, bit rate, `BT`, deviation, and oversampling.
    pub fn validate(&self) -> ElrsResult<()> {
        BandProfile::by_id(self.band).check_flrc_bitrate(self.bitrate_bps)?;
        if self.sps < 4 || self.sps > 16 {
            return Err(ElrsError::InvalidArg);
        }
        if self.bt <= 0.1 || self.bt > 2.0 || self.freq_dev_hz <= 0.0 {
            return Err(ElrsError::InvalidArg);
        }
        if self.preamble_bytes == 0 || self.preamble_bytes > FLRC_MAX_PREAMBLE_BYTES {
            return Err(ElrsError::InvalidArg);
        }
        Ok(())
    }

    #[inline]
    pub fn sample_rate_hz(&self) -> f32 {
        self.bitrate_bps as f32 * self.sps as f32
    }
}

/// Caller-owned Viterbi traceback workspace (~1.2 KiB, zero heap).
pub struct FlrcWorkspace {
    traceback: [u8; FLRC_MAX_CODED_BITS / 2 + 16],
    decoded: [u8; FLRC_MAX_PAYLOAD + 4],
}

impl Default for FlrcWorkspace {
    fn default() -> Self {
        Self::new()
    }
}

impl FlrcWorkspace {
    pub const fn new() -> Self {
        Self {
            traceback: [0; FLRC_MAX_CODED_BITS / 2 + 16],
            decoded: [0; FLRC_MAX_PAYLOAD + 4],
        }
    }
}

/// Metadata returned on successful FLRC reception.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct FlrcRxResult {
    pub payload_len: usize,
    pub sync_sample: usize,
    pub sync_corr: f32,
    pub cfo_hz: f32,
    pub snr_db: f32,
    pub rssi_dbm: i8,
}

/// FLRC GFSK-like demodulator (always enabled).
pub struct FlrcDemodulator;

impl FlrcDemodulator {
    /// Searches `iq` for a valid FLRC frame, runs soft Viterbi decoding, and verifies `CRC-16`.
    pub fn demodulate(
        iq: &[Iq16],
        cfg: &FlrcConfig,
        ws: &mut FlrcWorkspace,
        out: &mut [u8],
    ) -> ElrsResult<FlrcRxResult> {
        cfg.validate()?;
        let sps = cfg.sps;
        let sync_len = 32 * sps;
        let min_coded = coded_bit_count(3, cfg.coding_rate);
        if iq.len() < sync_len + min_coded * sps + 2 {
            return Err(ElrsError::BufferTooShort);
        }

        // Precompute zero-mean 32-bit sync template (±1).
        let mut sync_tmpl = [0.0f32; 32];
        let mut tmpl_sum = 0.0f32;
        for (i, slot) in sync_tmpl.iter_mut().enumerate() {
            let bit = (cfg.sync_word >> (31 - i)) & 1;
            let v = if bit == 1 { 1.0 } else { -1.0 };
            *slot = v;
            tmpl_sum += v;
        }
        let tmpl_mean = tmpl_sum / 32.0;
        let mut tmpl_energy = 0.0f32;
        for slot in sync_tmpl.iter_mut() {
            *slot -= tmpl_mean;
            tmpl_energy += *slot * *slot;
        }
        let tmpl_norm = sqrt_f32(tmpl_energy);

        let nom_dphi = core::f32::consts::TAU * cfg.freq_dev_hz / cfg.sample_rate_hz();
        let max_start = iq.len().saturating_sub(sync_len + min_coded * sps + 1);
        let mut last_err = ElrsError::SyncNotFound;
        let mut start = 1usize;

        while start < max_start {
            // Compute local mean-removed normalised correlation over 32 sync bits.
            let mut sum_d = 0.0f32;
            for k in 0..32 {
                sum_d += bit_dphi(iq, start + k * sps, sps, cfg.invert_q);
            }
            let mean_d = sum_d / 32.0;
            let mut dot = 0.0f32;
            let mut e_d = 0.0f32;
            for k in 0..32 {
                let centered = bit_dphi(iq, start + k * sps, sps, cfg.invert_q) - mean_d;
                dot += centered * sync_tmpl[k];
                e_d += centered * centered;
            }
            let denom = tmpl_norm * sqrt_f32(e_d);
            let corr = if denom > 1e-6 { dot / denom } else { 0.0 };

            if corr >= SYNC_CORR_MIN {
                // Fine-step within ±sps/2 to peak sync correlation cleanly.
                let mut best_s = start;
                let mut best_corr = corr;
                let hi = (start + sps).min(max_start);
                let mut s = start + 1;
                while s < hi {
                    let c = sync_corr_at(iq, s, sps, &sync_tmpl, tmpl_norm, cfg.invert_q);
                    if c > best_corr {
                        best_corr = c;
                        best_s = s;
                    }
                    s += 1;
                }

                // Estimate DC CFO and effective deviation swing from the 32 sync bits.
                let mut cov = 0.0f32;
                let mut var_t = 0.0f32;
                let mut m_d = 0.0f32;
                let mut m_sym = 0.0f32;
                for k in 0..32 {
                    let sym = if ((cfg.sync_word >> (31 - k)) & 1) == 1 {
                        1.0
                    } else {
                        -1.0
                    };
                    m_d += bit_dphi(iq, best_s + k * sps, sps, cfg.invert_q);
                    m_sym += sym;
                }
                m_d /= 32.0;
                m_sym /= 32.0;
                for k in 0..32 {
                    let sym = if ((cfg.sync_word >> (31 - k)) & 1) == 1 {
                        1.0
                    } else {
                        -1.0
                    };
                    let dt = sym - m_sym;
                    let dd = bit_dphi(iq, best_s + k * sps, sps, cfg.invert_q) - m_d;
                    cov += dt * dd;
                    var_t += dt * dt;
                }
                let est_swing = if var_t > 1e-6 {
                    (cov / var_t).max(0.2 * nom_dphi)
                } else {
                    nom_dphi
                };
                let cfo_dphi = m_d - est_swing * m_sym;

                let data_start = best_s + 32 * sps;
                match decode_viterbi_frame(
                    iq,
                    data_start,
                    sps,
                    cfo_dphi,
                    est_swing,
                    cfg,
                    ws,
                    out,
                ) {
                    Ok(payload_len) => {
                        let cfo_hz = cfo_dphi * cfg.sample_rate_hz() / core::f32::consts::TAU;
                        let snr_db = estimate_flrc_snr_db(iq, best_s, sps, cfo_dphi, est_swing, cfg);
                        let rssi_dbm = estimate_rssi_dbm(iq, best_s, 32 * sps);
                        return Ok(FlrcRxResult {
                            payload_len,
                            sync_sample: best_s,
                            sync_corr: best_corr,
                            cfo_hz,
                            snr_db,
                            rssi_dbm,
                        });
                    }
                    Err(e) => {
                        last_err = e;
                        start = best_s + sps;
                        continue;
                    }
                }
            }
            start += 1;
        }

        Err(last_err)
    }
}

/// FLRC GFSK-like modulator (compiled only under `#[cfg(any(test, feature = "tx-lab"))]`).
#[cfg(any(test, feature = "tx-lab"))]
pub struct FlrcModulator;

#[cfg(any(test, feature = "tx-lab"))]
impl FlrcModulator {
    /// Returns the total coded bit count (excluding preamble and sync word).
    pub fn frame_samples(cfg: &FlrcConfig, payload_len: usize) -> ElrsResult<usize> {
        cfg.validate()?;
        if payload_len > FLRC_MAX_PAYLOAD {
            return Err(ElrsError::InvalidArg);
        }
        let uncoded_bytes = 1 + payload_len + 2;
        let coded_bits = coded_bit_count(uncoded_bytes, cfg.coding_rate);
        let total_bits = cfg.preamble_bytes * 8 + 32 + coded_bits;
        Ok(total_bits * cfg.sps)
    }

    /// Modulates `payload` into `out_iq` using `BT = 0.5` Gaussian FSK and convolutional FEC
    /// with explicit peak sample amplitude (`1..=i16::MAX`, e.g. `511` for a 10-bit DAC).
    pub fn modulate_scaled(
        _permit: &TxPermitToken,
        payload: &[u8],
        cfg: &FlrcConfig,
        amplitude: i16,
        out_iq: &mut [Iq16],
    ) -> ElrsResult<usize> {
        cfg.validate()?;
        if payload.len() > FLRC_MAX_PAYLOAD || amplitude <= 0 {
            return Err(ElrsError::InvalidArg);
        }
        let need = Self::frame_samples(cfg, payload.len())?;
        if out_iq.len() < need {
            return Err(ElrsError::BufferTooSmall);
        }

        // Assemble `[len, payload.., crc16_be]`.
        let mut raw = [0u8; FLRC_MAX_PAYLOAD + 3];
        raw[0] = payload.len() as u8;
        raw[1..1 + payload.len()].copy_from_slice(payload);
        let crc = crc16_ccitt(payload).to_be_bytes();
        raw[1 + payload.len()] = crc[0];
        raw[2 + payload.len()] = crc[1];
        let raw_len = 3 + payload.len();

        // Build packed bit stream: preamble + sync word + coded payload.
        let mut bits = [0u8; (FLRC_MAX_CODED_BITS + 256) / 8 + 1];
        let mut bit_len = 0usize;

        for _ in 0..cfg.preamble_bytes {
            for b in (0..8).rev() {
                push_bit(&mut bits, &mut bit_len, (0xAAu8 >> b) & 1)?;
            }
        }
        for b in (0..32).rev() {
            push_bit(&mut bits, &mut bit_len, ((cfg.sync_word >> b) & 1) as u8)?;
        }

        // Convolutional encoder (K=4, rate 1/2 or punctured 3/4) + 3 zero tail bits.
        let mut state = 0u8;
        let total_in_bits = raw_len * 8 + TAIL_BITS;
        let mut punc_idx = 0usize;
        for idx in 0..total_in_bits {
            let in_bit = if idx < raw_len * 8 {
                (raw[idx / 8] >> (7 - (idx % 8))) & 1
            } else {
                0
            };
            let reg = (state << 1) | in_bit;
            let g0 = ((reg & G0_MASK).count_ones() & 1) as u8;
            let g1 = ((reg & G1_MASK).count_ones() & 1) as u8;
            state = reg & 0x07;
            match cfg.coding_rate {
                FlrcCodingRate::Cr1_2 => {
                    push_bit(&mut bits, &mut bit_len, g0)?;
                    push_bit(&mut bits, &mut bit_len, g1)?;
                }
                FlrcCodingRate::Cr3_4 => {
                    // Puncture pattern [1, 1, 1, 0, 0, 1] over groups of 6 rate-1/2 bits.
                    let m0 = punc_idx % 6;
                    if matches!(m0, 0 | 1 | 2 | 5) {
                        push_bit(&mut bits, &mut bit_len, g0)?;
                    }
                    punc_idx += 1;
                    let m1 = punc_idx % 6;
                    if matches!(m1, 0 | 1 | 2 | 5) {
                        push_bit(&mut bits, &mut bit_len, g1)?;
                    }
                    punc_idx += 1;
                }
            }
        }

        // Gaussian pulse shaping (L = 3 symbols span) integrated into continuous phase.
        let sps = cfg.sps;
        let sps_f = sps as f32;
        let k_g = 5.336_446 * cfg.bt; // sqrt(2 / ln(2)) * pi * BT
        let freq_step = cfg.freq_dev_hz / cfg.sample_rate_hz();
        let amp = amplitude as f32;

        // Compute normalisation factor so discrete pulse taps integrate to sps.
        let mut g_sum = 0.0f32;
        for j in 0..(3 * sps) {
            let u = ((j as f32) + 0.5) / sps_f - 1.5;
            g_sum += 0.5 * (erf_f32(k_g * (u + 0.5)) - erf_f32(k_g * (u - 0.5)));
        }
        let g_scale = sps_f / g_sum.max(1e-6);

        let total_samples = bit_len * sps;
        let mut phase_turns = 0.0f32;
        for n in 0..total_samples {
            let cur_bit = (n / sps) as isize;
            let mut inst = 0.0f32;
            for b in (cur_bit - 2)..=(cur_bit + 2) {
                if b < 0 || b >= bit_len as isize {
                    continue;
                }
                let u = ((n as f32) + 0.5) / sps_f - ((b as f32) + 0.5);
                if abs_f32(u) >= 1.5 {
                    continue;
                }
                let g = 0.5 * (erf_f32(k_g * (u + 0.5)) - erf_f32(k_g * (u - 0.5))) * g_scale;
                let sym = if get_bit(&bits, b as usize) == 1 {
                    1.0f32
                } else {
                    -1.0f32
                };
                inst += sym * g;
            }
            phase_turns += inst * freq_step;
            let (s, c) = sin_cos_turns(phase_turns);
            let q = if cfg.invert_q { -s } else { s };
            out_iq[n] = Iq16::from_f32(c, q, amp);
        }

        Ok(total_samples)
    }

    /// Modulates `payload` into `out_iq` using `BT = 0.5` Gaussian FSK and convolutional FEC
    /// at default amplitude `24_000`.
    pub fn modulate(
        permit: &TxPermitToken,
        payload: &[u8],
        cfg: &FlrcConfig,
        out_iq: &mut [Iq16],
    ) -> ElrsResult<usize> {
        Self::modulate_scaled(permit, payload, cfg, 24_000, out_iq)
    }
}

#[cfg(any(test, feature = "tx-lab"))]
#[inline]
fn push_bit(buf: &mut [u8], len: &mut usize, bit: u8) -> ElrsResult<()> {
    let idx = *len;
    if idx / 8 >= buf.len() {
        return Err(ElrsError::BufferTooSmall);
    }
    if bit != 0 {
        buf[idx / 8] |= 1 << (7 - (idx % 8));
    } else {
        buf[idx / 8] &= !(1 << (7 - (idx % 8)));
    }
    *len = idx + 1;
    Ok(())
}

#[cfg(any(test, feature = "tx-lab"))]
#[inline]
fn get_bit(buf: &[u8], idx: usize) -> u8 {
    (buf[idx / 8] >> (7 - (idx % 8))) & 1
}

/// Computes the exact coded bit count for `uncoded_bytes` + 3 tail bits.
#[inline]
pub const fn coded_bit_count(uncoded_bytes: usize, cr: FlrcCodingRate) -> usize {
    let half_bits = (uncoded_bytes * 8 + TAIL_BITS) * 2;
    match cr {
        FlrcCodingRate::Cr1_2 => half_bits,
        FlrcCodingRate::Cr3_4 => {
            let groups = half_bits / 6;
            let rem = half_bits % 6;
            let extra = match rem {
                0 => 0,
                1 => 1,
                2 => 2,
                3..=5 => 3,
                _ => 4,
            };
            groups * 4 + extra
        }
    }
}

#[inline]
fn disc_sample(iq: &[Iq16], idx: usize, invert_q: bool) -> f32 {
    if idx == 0 || idx >= iq.len() {
        return 0.0;
    }
    let (r0, i0) = read_iq_norm(iq, idx - 1, invert_q);
    let (r1, i1) = read_iq_norm(iq, idx, invert_q);
    let re = r1 * r0 + i1 * i0;
    let im = i1 * r0 - r1 * i0;
    atan2_f32(im, re)
}

/// Averages the centre samples of a bit period for maximum AWGN resilience with low ISI.
#[inline]
fn bit_dphi(iq: &[Iq16], bit_start: usize, sps: usize, invert_q: bool) -> f32 {
    if sps <= 4 {
        let mid = bit_start + sps / 2;
        return 0.5 * (disc_sample(iq, mid, invert_q) + disc_sample(iq, mid + 1, invert_q));
    }
    let lo = bit_start + sps / 4 + 1;
    let hi = bit_start + (3 * sps) / 4 + 1;
    let mut acc = 0.0f32;
    let mut cnt = 0usize;
    let mut i = lo;
    while i < hi {
        acc += disc_sample(iq, i, invert_q);
        cnt += 1;
        i += 1;
    }
    if cnt > 0 {
        acc / cnt as f32
    } else {
        disc_sample(iq, bit_start + sps / 2, invert_q)
    }
}

fn sync_corr_at(
    iq: &[Iq16],
    start: usize,
    sps: usize,
    sync_tmpl: &[f32; 32],
    tmpl_norm: f32,
    invert_q: bool,
) -> f32 {
    let mut sum_d = 0.0f32;
    for k in 0..32 {
        sum_d += bit_dphi(iq, start + k * sps, sps, invert_q);
    }
    let mean_d = sum_d / 32.0;
    let mut dot = 0.0f32;
    let mut e_d = 0.0f32;
    for k in 0..32 {
        let c = bit_dphi(iq, start + k * sps, sps, invert_q) - mean_d;
        dot += c * sync_tmpl[k];
        e_d += c * c;
    }
    let denom = tmpl_norm * sqrt_f32(e_d);
    if denom > 1e-6 {
        dot / denom
    } else {
        0.0
    }
}

#[allow(clippy::too_many_arguments)]
fn decode_viterbi_frame(
    iq: &[Iq16],
    data_start: usize,
    sps: usize,
    cfo_dphi: f32,
    est_swing: f32,
    cfg: &FlrcConfig,
    ws: &mut FlrcWorkspace,
    out: &mut [u8],
) -> ElrsResult<usize> {
    let mut metrics = [-1e9f32; NUM_STATES];
    metrics[0] = 0.0;

    let mut coded_cursor = 0usize;
    let mut in_step = 0usize;
    let mut punc_pos = 0usize;
    let mut target_steps: Option<usize> = None;

    let read_llr = |idx: usize| -> Option<f32> {
        let pos = data_start + idx * sps;
        if pos + sps > iq.len() {
            return None;
        }
        let d = bit_dphi(iq, pos, sps, cfg.invert_q) - cfo_dphi;
        Some((d / est_swing).clamp(-3.0, 3.0))
    };

    let next_soft = |c_cur: &mut usize, p_pos: &mut usize| -> Option<f32> {
        match cfg.coding_rate {
            FlrcCodingRate::Cr1_2 => {
                let v = read_llr(*c_cur)?;
                *c_cur += 1;
                Some(v)
            }
            FlrcCodingRate::Cr3_4 => {
                let m = *p_pos % 6;
                *p_pos += 1;
                if matches!(m, 0 | 1 | 2 | 5) {
                    let v = read_llr(*c_cur)?;
                    *c_cur += 1;
                    Some(v)
                } else {
                    Some(0.0) // Punctured bit erasure.
                }
            }
        }
    };

    loop {
        if in_step >= ws.traceback.len() {
            return Err(ElrsError::BufferTooSmall);
        }
        let llr0 = next_soft(&mut coded_cursor, &mut punc_pos).ok_or(ElrsError::BufferTooShort)?;
        let llr1 = next_soft(&mut coded_cursor, &mut punc_pos).ok_or(ElrsError::BufferTooShort)?;

        let mut next_m = [-1e9f32; NUM_STATES];
        let mut tb_byte = 0u8;

        for next_s in 0..NUM_STATES {
            let in_bit = (next_s & 1) as u8;
            let prev0 = next_s >> 1;
            let prev1 = prev0 | 0x04;

            let reg0 = (prev0 as u8) << 1 | in_bit;
            let e00 = if ((reg0 & G0_MASK).count_ones() & 1) == 1 {
                1.0
            } else {
                -1.0
            };
            let e01 = if ((reg0 & G1_MASK).count_ones() & 1) == 1 {
                1.0
            } else {
                -1.0
            };
            let m0 = metrics[prev0] + llr0 * e00 + llr1 * e01;

            let reg1 = (prev1 as u8) << 1 | in_bit;
            let e10 = if ((reg1 & G0_MASK).count_ones() & 1) == 1 {
                1.0
            } else {
                -1.0
            };
            let e11 = if ((reg1 & G1_MASK).count_ones() & 1) == 1 {
                1.0
            } else {
                -1.0
            };
            let m1 = metrics[prev1] + llr0 * e10 + llr1 * e11;

            if m1 > m0 {
                next_m[next_s] = m1;
                tb_byte |= 1 << next_s;
            } else {
                next_m[next_s] = m0;
            }
        }
        metrics = next_m;
        ws.traceback[in_step] = tb_byte;
        in_step += 1;

        // Peek decoded length byte once 8 bits + 12-bit traceback lag have elapsed.
        if target_steps.is_none() && in_step == 20 {
            let mut best_s = 0usize;
            for s in 1..NUM_STATES {
                if metrics[s] > metrics[best_s] {
                    best_s = s;
                }
            }
            let mut st = best_s;
            let mut len_byte = 0u8;
            for step in (0..20).rev() {
                let bit = (st & 1) as u8;
                if step < 8 {
                    len_byte |= bit << (7 - step);
                }
                let pick1 = (ws.traceback[step] >> st) & 1;
                st = (st >> 1) | ((pick1 as usize) << 2);
            }
            let pkt_len = len_byte as usize;
            if pkt_len > FLRC_MAX_PAYLOAD {
                return Err(ElrsError::InvalidArg);
            }
            target_steps = Some((1 + pkt_len + 2) * 8 + TAIL_BITS);
        }

        if let Some(goal) = target_steps {
            if in_step == goal {
                break;
            }
        }
    }

    let total_steps = in_step;
    let total_bytes = (total_steps - TAIL_BITS) / 8;
    for b in ws.decoded[..total_bytes].iter_mut() {
        *b = 0;
    }

    // Trace back from terminated state 0.
    let mut st = 0usize;
    for step in (0..total_steps).rev() {
        let bit = (st & 1) as u8;
        if step < total_bytes * 8 {
            ws.decoded[step / 8] |= bit << (7 - (step % 8));
        }
        let pick1 = (ws.traceback[step] >> st) & 1;
        st = (st >> 1) | ((pick1 as usize) << 2);
    }

    let payload_len = ws.decoded[0] as usize;
    if payload_len > FLRC_MAX_PAYLOAD || 1 + payload_len + 2 != total_bytes {
        return Err(ElrsError::CrcMismatch);
    }
    let rx_crc = u16::from_be_bytes([ws.decoded[1 + payload_len], ws.decoded[2 + payload_len]]);
    if crc16_ccitt(&ws.decoded[1..1 + payload_len]) != rx_crc {
        return Err(ElrsError::CrcMismatch);
    }
    if payload_len > out.len() {
        return Err(ElrsError::BufferTooSmall);
    }
    out[..payload_len].copy_from_slice(&ws.decoded[1..1 + payload_len]);
    Ok(payload_len)
}

fn estimate_flrc_snr_db(
    iq: &[Iq16],
    sync_start: usize,
    sps: usize,
    cfo_dphi: f32,
    swing: f32,
    cfg: &FlrcConfig,
) -> f32 {
    let mut err_p = 0.0f32;
    for k in 0..32 {
        let sym = if ((cfg.sync_word >> (31 - k)) & 1) == 1 {
            1.0
        } else {
            -1.0
        };
        let d = bit_dphi(iq, sync_start + k * sps, sps, cfg.invert_q) - cfo_dphi;
        let e = d - sym * swing;
        err_p += e * e;
    }
    let noise_p = (err_p / 32.0).max(1e-6);
    10.0 * crate::math::log10_f32((swing * swing) / noise_p)
}

fn estimate_rssi_dbm(iq: &[Iq16], start: usize, len: usize) -> i8 {
    let end = (start + len).min(iq.len());
    let mut p = 0.0f32;
    let mut n = 0usize;
    for s in &iq[start..end] {
        let (i, q) = s.to_f32();
        p += i * i + q * q;
        n += 1;
    }
    let mean_p = (p / n.max(1) as f32).max(1e-9);
    (10.0 * crate::math::log10_f32(mean_p) - 10.0) as i8
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flrc_cr12_and_cr34_roundtrip_with_invert_q() {
        extern crate std;
        let permit = TxPermitToken::acquire_lab_only();
        let mut ws = FlrcWorkspace::new();
        let payload = [0xAAu8, 0x55, 0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC];

        for &(bitrate, cr, invert) in &[
            (1_300_000, FlrcCodingRate::Cr1_2, false),
            (1_300_000, FlrcCodingRate::Cr3_4, true),
            (650_000, FlrcCodingRate::Cr1_2, true),
            (650_000, FlrcCodingRate::Cr3_4, false),
        ] {
            let cfg = FlrcConfig {
                invert_q: invert,
                ..FlrcConfig::new_2g4(bitrate, cr).unwrap()
            };
            let need = FlrcModulator::frame_samples(&cfg, payload.len()).unwrap();
            let mut iq = std::vec![Iq16::default(); need + 40];
            let n = FlrcModulator::modulate(&permit, &payload, &cfg, &mut iq[17..]).unwrap();
            let mut out = [0u8; 32];
            let res = FlrcDemodulator::demodulate(&iq[..17 + n + 20], &cfg, &mut ws, &mut out).unwrap();
            assert_eq!(&out[..res.payload_len], &payload);
            assert!(res.sync_corr > 0.8);
        }
    }
}
