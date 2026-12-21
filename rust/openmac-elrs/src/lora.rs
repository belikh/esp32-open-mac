//! Clean-room LoRa Chirp Spread Spectrum (CSS) PHY supporting `SF5..=SF10`.
//!
//! Includes:
//! - Upchirp/downchirp preamble detection and SFD sync-word lock
//! - Joint CFO and fractional sample timing compensation via up/downchirp decoupling
//! - Iterative radix-2 FFT dechirp peak picking with parabolic sub-bin refinement
//! - Gray coding, Hamming `(4, 5..=8)` FEC, diagonal interleaving, 9-bit LFSR whitening
//! - Explicit header (protected by Hamming `(4, 8)` + CRC-8) and optional payload CRC-16
//! - Spectral inversion support (`invert_q`) for ESP32-S3 `DUMP_CONFIG_IQ` (`I - jQ`)
//!
//! Stack usage note: caller supplies [`LoraWorkspace`] so no function allocates large arrays on
//! the stack (MCU frames remain well under 3 KiB).

use crate::band::{BandId, BandProfile};
#[cfg(any(test, feature = "tx-lab"))]
use crate::math::floor_f32;
use crate::math::{
    abs_f32, fft_radix2_inplace, interp_iq, log10_f32, round_f32, sin_cos_turns, sqrt_f32, Iq16,
};
use crate::ota::{crc16_ccitt, crc8_dvb_s2};
use crate::{ElrsError, ElrsResult};
#[cfg(any(test, feature = "tx-lab"))]
use crate::TxPermitToken;

/// Maximum LoRa payload bytes supported by the fixed-capacity decoder.
pub const LORA_MAX_PAYLOAD: usize = 64;
/// Maximum interleaved symbol buffer capacity in [`LoraWorkspace`].
pub const LORA_MAX_SYMBOLS: usize = 256;
/// Maximum nibble/codeword buffer capacity in [`LoraWorkspace`].
pub const LORA_MAX_CODEWORDS: usize = 256;
/// Number of symbols in an explicit LoRa header block (always Hamming `(4, 8)`).
const HEADER_SYMBOLS: usize = 8;
/// Minimum preamble SNR threshold (post-FFT, dB) for candidate detection.
const PREAMBLE_SNR_MIN_DB: f32 = 9.5;
/// Minimum SFD downchirp SNR threshold (post-FFT, dB).
const SFD_SNR_MIN_DB: f32 = 8.0;

/// LoRa Hamming coding rate `(4, 5..=8)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CodingRate {
    /// Hamming `(4, 5)` — 1 parity bit (error detection).
    Cr4_5,
    /// Hamming `(4, 6)` — 2 parity bits (error detection).
    Cr4_6,
    /// Hamming `(4, 7)` — corrects 1 bit error per nibble.
    Cr4_7,
    /// Extended Hamming `(4, 8)` SECDED — corrects 1 bit error, detects 2 bit errors.
    Cr4_8,
}

impl CodingRate {
    /// Total bits per encoded codeword (`rdd`, in `5..=8`).
    #[inline]
    pub const fn code_bits(self) -> usize {
        match self {
            Self::Cr4_5 => 5,
            Self::Cr4_6 => 6,
            Self::Cr4_7 => 7,
            Self::Cr4_8 => 8,
        }
    }

    /// Compact 2-bit header encoding (`0..=3`).
    #[inline]
    pub const fn to_index(self) -> u8 {
        match self {
            Self::Cr4_5 => 0,
            Self::Cr4_6 => 1,
            Self::Cr4_7 => 2,
            Self::Cr4_8 => 3,
        }
    }

    /// Decodes a 2-bit header index back into a [`CodingRate`].
    #[inline]
    pub const fn from_index(idx: u8) -> Option<Self> {
        match idx {
            0 => Some(Self::Cr4_5),
            1 => Some(Self::Cr4_6),
            2 => Some(Self::Cr4_7),
            3 => Some(Self::Cr4_8),
            _ => None,
        }
    }
}

/// LoRa CSS modulation and demodulation configuration.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LoraConfig {
    pub band: BandId,
    pub bw_hz: u32,
    pub sf: u8,
    pub cr: CodingRate,
    /// Samples per chip (`1`, `2`, or `4`). Use `>= 2` for accurate fractional timing recovery.
    pub oversample: usize,
    pub preamble_len: usize,
    pub sync_word: u8,
    pub crc_enabled: bool,
    pub low_data_rate_opt: bool,
    /// Set `true` for ESP32-S3 `DUMP_CONFIG_IQ` captures (`I - jQ`).
    pub invert_q: bool,
}

impl LoraConfig {
    /// Constructs a validated 2.4 GHz ExpressLRS-style LoRa configuration.
    pub fn new_2g4(bw_hz: u32, sf: u8, cr: CodingRate) -> ElrsResult<Self> {
        let cfg = Self {
            band: BandId::Band2G4,
            bw_hz,
            sf,
            cr,
            oversample: 2,
            preamble_len: 8,
            sync_word: 0x12,
            crc_enabled: true,
            low_data_rate_opt: false,
            invert_q: false,
        };
        cfg.validate()?;
        Ok(cfg)
    }

    /// Constructs a validated host-only sub-GHz LoRa configuration (`BAND_915/868/433`).
    pub fn new_subghz(band: BandId, bw_hz: u32, sf: u8, cr: CodingRate) -> ElrsResult<Self> {
        let cfg = Self {
            band,
            bw_hz,
            sf,
            cr,
            oversample: 2,
            preamble_len: 8,
            sync_word: 0x12,
            crc_enabled: true,
            low_data_rate_opt: false,
            invert_q: false,
        };
        cfg.validate()?;
        Ok(cfg)
    }

    /// Validates band compatibility, spreading factor (`5..=10`), oversampling, and preamble.
    pub fn validate(&self) -> ElrsResult<()> {
        if self.sf < 5 || self.sf > 10 {
            return Err(ElrsError::UnsupportedConfig);
        }
        BandProfile::by_id(self.band).check_lora_config(self.bw_hz, self.sf)?;
        if !matches!(self.oversample, 1 | 2 | 4) {
            return Err(ElrsError::InvalidArg);
        }
        if self.preamble_len < 4 {
            return Err(ElrsError::InvalidArg);
        }
        if self.low_data_rate_opt && self.sf < 7 {
            return Err(ElrsError::UnsupportedConfig);
        }
        Ok(())
    }

    /// Complex sample rate (`bw_hz * oversample`).
    #[inline]
    pub const fn sample_rate_hz(&self) -> u32 {
        self.bw_hz * self.oversample as u32
    }

    /// Chips (FFT bins) per chirp symbol (`2^sf`).
    #[inline]
    pub const fn chip_count(&self) -> usize {
        1usize << self.sf
    }

    /// Complex samples per chirp symbol (`chip_count * oversample`).
    #[inline]
    pub const fn symbol_samples(&self) -> usize {
        self.chip_count() * self.oversample
    }

    /// Payload bits carried per chirp symbol (`sf`, or `sf - 2` under LDRO).
    #[inline]
    pub const fn ppm(&self) -> usize {
        if self.low_data_rate_opt && self.sf >= 7 {
            (self.sf - 2) as usize
        } else {
            self.sf as usize
        }
    }

    /// Encodes the 8-bit sync word into two unambiguous chirp symbols.
    #[inline]
    pub const fn sync_symbols(&self) -> (u16, u16) {
        let shift = self.sf - 4;
        (
            ((self.sync_word >> 4) as u16) << shift,
            ((self.sync_word & 0x0F) as u16) << shift,
        )
    }
}

/// Caller-owned working buffers for LoRa modulation/demodulation (`no_std`, zero heap).
pub struct LoraWorkspace<const MAX_N: usize = 1024> {
    re: [f32; MAX_N],
    im: [f32; MAX_N],
    symbols: [u16; LORA_MAX_SYMBOLS],
    codewords: [u8; LORA_MAX_CODEWORDS],
    bytes: [u8; LORA_MAX_PAYLOAD + 2],
}

/// Compact 2.4 GHz workspace supporting `SF5..=SF8` (`MAX_N = 256`).
pub type LoraWorkspace2G4 = LoraWorkspace<256>;
/// Full workspace supporting `SF5..=SF10` including sub-GHz (`MAX_N = 1024`).
pub type LoraWorkspaceSubGhz = LoraWorkspace<1024>;

impl<const MAX_N: usize> Default for LoraWorkspace<MAX_N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const MAX_N: usize> LoraWorkspace<MAX_N> {
    pub const fn new() -> Self {
        Self {
            re: [0.0; MAX_N],
            im: [0.0; MAX_N],
            symbols: [0; LORA_MAX_SYMBOLS],
            codewords: [0; LORA_MAX_CODEWORDS],
            bytes: [0; LORA_MAX_PAYLOAD + 2],
        }
    }
}

/// Metadata and decoded payload returned by [`LoraDemodulator::demodulate`].
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct LoraRxResult {
    pub payload_len: usize,
    pub coding_rate: CodingRate,
    pub crc_enabled: bool,
    pub crc_ok: bool,
    pub sfd_sample: f32,
    pub cfo_hz: f32,
    pub timing_offset_samples: f32,
    pub snr_db: f32,
    pub rssi_dbm: i8,
    pub bit_corrections: u16,
}

#[derive(Clone, Copy, Debug)]
struct FftPeak {
    bin: usize,
    frac_bin: f32,
    mag: f32,
    snr_db: f32,
}

#[derive(Clone, Copy, Debug)]
struct HeaderInfo {
    payload_len: usize,
    cr: CodingRate,
    crc_enabled: bool,
}

/// LoRa CSS demodulator (always enabled in RX-only and `tx-lab` builds).
pub struct LoraDemodulator;

impl LoraDemodulator {
    /// Searches `iq` for a valid LoRa packet matching `cfg` and writes decoded bytes into `out`.
    pub fn demodulate<const MAX_N: usize>(
        iq: &[Iq16],
        cfg: &LoraConfig,
        ws: &mut LoraWorkspace<MAX_N>,
        out: &mut [u8],
    ) -> ElrsResult<LoraRxResult> {
        cfg.validate()?;
        let n = cfg.chip_count();
        if n > MAX_N {
            return Err(ElrsError::BufferTooSmall);
        }
        let m = cfg.symbol_samples();
        let min_len = (4 + 2) * m + (9 * m) / 4 + HEADER_SYMBOLS * m;
        if iq.len() < min_len {
            return Err(ElrsError::BufferTooShort);
        }

        let n_f = n as f32;
        let m_f = m as f32;
        let (sw0, sw1) = cfg.sync_symbols();
        let mut last_err = ElrsError::SyncNotFound;

        let mut pos = 0usize;
        let mut run_len = 0usize;
        let mut run_k = 0.0f32;
        let mut last_pre_pos = 0usize;

        while pos + m <= iq.len() {
            let up = dechirp_fft(iq, pos as f32, n, cfg.oversample, false, 0.0, cfg.invert_q, ws);
            let k_signed = wrap_signed(up.frac_bin, n_f);

            if up.snr_db >= PREAMBLE_SNR_MIN_DB {
                if run_len == 0 || circular_dist(k_signed, run_k, n_f) <= 1.25 {
                    run_k = if run_len == 0 {
                        k_signed
                    } else {
                        run_k + wrap_signed(k_signed - run_k, n_f) / (run_len + 1) as f32
                    };
                    run_len += 1;
                    last_pre_pos = pos;
                    pos += m;
                    continue;
                }
            }

            if run_len >= 3 {
                // Scan forward from the end of the preamble run to find the SFD downchirps.
                let mut scan = pos;
                let scan_limit = (pos + (cfg.preamble_len + 4) * m).min(iq.len().saturating_sub(2 * m));
                let mut found_sfd: Option<usize> = None;
                while scan <= scan_limit {
                    let up_s =
                        dechirp_fft(iq, scan as f32, n, cfg.oversample, false, 0.0, cfg.invert_q, ws);
                    let dn_s =
                        dechirp_fft(iq, scan as f32, n, cfg.oversample, true, 0.0, cfg.invert_q, ws);
                    if dn_s.snr_db >= SFD_SNR_MIN_DB && dn_s.snr_db > up_s.snr_db {
                        let dn_next = dechirp_fft(
                            iq,
                            (scan + m) as f32,
                            n,
                            cfg.oversample,
                            true,
                            0.0,
                            cfg.invert_q,
                            ws,
                        );
                        if dn_next.snr_db >= SFD_SNR_MIN_DB - 1.5 {
                            found_sfd = Some(if dn_next.mag > dn_s.mag {
                                scan + m
                            } else {
                                scan
                            });
                            break;
                        }
                    }
                    // Update preamble reference if this is still a matching preamble chirp.
                    let ks = wrap_signed(up_s.frac_bin, n_f);
                    if up_s.snr_db >= PREAMBLE_SNR_MIN_DB && circular_dist(ks, run_k, n_f) <= 1.25 {
                        last_pre_pos = scan;
                    }
                    scan += m;
                }

                if let Some(d_ref) = found_sfd {
                    match lock_and_decode(iq, cfg, last_pre_pos, d_ref, sw0, sw1, ws, out) {
                        Ok(res) => return Ok(res),
                        Err(e) => {
                            last_err = e;
                            pos = d_ref + 2 * m;
                            run_len = 0;
                            continue;
                        }
                    }
                }
                let _ = m_f;
            }

            run_len = 0;
            pos += m;
        }

        Err(last_err)
    }
}

#[allow(clippy::too_many_arguments)]
fn lock_and_decode<const MAX_N: usize>(
    iq: &[Iq16],
    cfg: &LoraConfig,
    pre_pos: usize,
    d_ref: usize,
    sw0: u16,
    sw1: u16,
    ws: &mut LoraWorkspace<MAX_N>,
    out: &mut [u8],
) -> ElrsResult<LoraRxResult> {
    let n = cfg.chip_count();
    let n_f = n as f32;
    let m_f = cfg.symbol_samples() as f32;
    let osr_f = cfg.oversample as f32;

    let up_pre = dechirp_fft(
        iq,
        pre_pos as f32,
        n,
        cfg.oversample,
        false,
        0.0,
        cfg.invert_q,
        ws,
    );
    let dn_ref = dechirp_fft(
        iq,
        d_ref as f32,
        n,
        cfg.oversample,
        true,
        0.0,
        cfg.invert_q,
        ws,
    );

    let ku = wrap_signed(up_pre.frac_bin, n_f);
    let kd = wrap_signed(dn_ref.frac_bin, n_f);
    let df0 = 0.5 * (kd + ku);
    let dt0 = 0.5 * (kd - ku);
    // Secondary half-period ambiguity candidate when |dt| is near N/2.
    let (df1, dt1) = if dt0 > 0.0 {
        (df0 - 0.5 * n_f, dt0 - 0.5 * n_f)
    } else {
        (df0 + 0.5 * n_f, dt0 + 0.5 * n_f)
    };

    let mut best: Option<(f32, f32, f32)> = None; // (score, sfd_start, df)
    for &(df_c, dt_c) in &[(df0, dt0), (df1, dt1)] {
        if abs_f32(df_c) > 0.45 * n_f {
            continue;
        }
        for &shift_syms in &[0.0f32, -1.0, 1.0] {
            let sfd_cand = d_ref as f32 + dt_c * osr_f + shift_syms * m_f;
            if sfd_cand < 2.0 * m_f || sfd_cand + 2.25 * m_f + HEADER_SYMBOLS as f32 * m_f > iq.len() as f32 {
                continue;
            }
            let p_sw0 = dechirp_fft(iq, sfd_cand - 2.0 * m_f, n, cfg.oversample, false, df_c, cfg.invert_q, ws);
            let p_sw1 = dechirp_fft(iq, sfd_cand - m_f, n, cfg.oversample, false, df_c, cfg.invert_q, ws);
            let p_dn0 = dechirp_fft(iq, sfd_cand, n, cfg.oversample, true, df_c, cfg.invert_q, ws);
            let p_dn1 = dechirp_fft(iq, sfd_cand + m_f, n, cfg.oversample, true, df_c, cfg.invert_q, ws);

            let ok_sw0 = circular_dist(p_sw0.frac_bin, sw0 as f32, n_f) <= 1.25;
            let ok_sw1 = circular_dist(p_sw1.frac_bin, sw1 as f32, n_f) <= 1.25;
            let ok_dn = circular_dist(p_dn0.frac_bin, 0.0, n_f) <= 1.25
                && circular_dist(p_dn1.frac_bin, 0.0, n_f) <= 1.25;

            if ok_sw0 && ok_sw1 && ok_dn {
                let score = p_sw0.mag + p_sw1.mag + p_dn0.mag + p_dn1.mag;
                if best.map_or(true, |(s, _, _)| score > s) {
                    best = Some((score, sfd_cand, df_c));
                }
            }
        }
    }

    let (_, mut sfd_start, mut df) = best.ok_or(ElrsError::SyncNotFound)?;

    // Fine refinement pass on aligned preamble and SFD symbols.
    let ref_up_pos = if sfd_start >= 3.0 * m_f {
        sfd_start - 3.0 * m_f
    } else {
        pre_pos as f32
    };
    let fine_up = dechirp_fft(iq, ref_up_pos, n, cfg.oversample, false, df, cfg.invert_q, ws);
    let fine_dn = dechirp_fft(iq, sfd_start, n, cfg.oversample, true, df, cfg.invert_q, ws);
    let ku_r = wrap_signed(fine_up.frac_bin, n_f);
    let kd_r = wrap_signed(fine_dn.frac_bin, n_f);
    let df_res = 0.5 * (kd_r + ku_r);
    let dt_res = 0.5 * (kd_r - ku_r);
    if abs_f32(dt_res) <= 1.5 {
        sfd_start += dt_res * osr_f;
    }
    if abs_f32(df_res) <= 1.5 {
        df += df_res;
    }

    let payload_start = sfd_start + 2.25 * m_f;
    let ppm = cfg.ppm();
    let shift_ldro = if cfg.low_data_rate_opt && cfg.sf >= 7 {
        2
    } else {
        0
    };
    let sym_mask = (1usize << ppm) - 1;

    // Decode 8 explicit header symbols (always Hamming 4/8).
    let mut snr_acc = 0.0f32;
    let mut peak_mag_acc = 0.0f32;
    for i in 0..HEADER_SYMBOLS {
        let pos = payload_start + i as f32 * m_f;
        let p = dechirp_fft(iq, pos, n, cfg.oversample, false, df, cfg.invert_q, ws);
        snr_acc += p.snr_db;
        peak_mag_acc += p.mag;
        let raw_bin = if shift_ldro > 0 {
            ((p.bin + (1 << (shift_ldro - 1))) >> shift_ldro) & sym_mask
        } else {
            p.bin & sym_mask
        };
        ws.symbols[i] = bin_to_gray(raw_bin as u16);
    }

    deinterleave_block(&ws.symbols[..HEADER_SYMBOLS], 8, ppm, &mut ws.codewords[..ppm]);
    let mut corrections: u16 = 0;
    let mut hdr_nibbles = [0u8; 5];
    for i in 0..5 {
        let (nib, corr) = hamming_decode(ws.codewords[i], 8)?;
        hdr_nibbles[i] = nib;
        corrections += corr as u16;
    }
    let header = parse_header(&hdr_nibbles)?;
    if header.payload_len > LORA_MAX_PAYLOAD {
        return Err(ElrsError::InvalidArg);
    }
    if header.payload_len > out.len() {
        return Err(ElrsError::BufferTooSmall);
    }

    let total_bytes = header.payload_len + if header.crc_enabled { 2 } else { 0 };
    let total_nibbles = total_bytes * 2;
    let rdd = header.cr.code_bits();
    let num_blocks = (total_nibbles + ppm - 1) / ppm;
    let payload_syms = num_blocks * rdd;
    let total_syms = HEADER_SYMBOLS + payload_syms;
    if total_syms > LORA_MAX_SYMBOLS || num_blocks * ppm > LORA_MAX_CODEWORDS {
        return Err(ElrsError::BufferTooSmall);
    }
    let end_sample = payload_start + (total_syms as f32) * m_f;
    if end_sample > iq.len() as f32 + osr_f {
        return Err(ElrsError::BufferTooShort);
    }

    // Demodulate payload symbols.
    for i in 0..payload_syms {
        let pos = payload_start + (HEADER_SYMBOLS + i) as f32 * m_f;
        let p = dechirp_fft(iq, pos, n, cfg.oversample, false, df, cfg.invert_q, ws);
        snr_acc += p.snr_db;
        peak_mag_acc += p.mag;
        let raw_bin = if shift_ldro > 0 {
            ((p.bin + (1 << (shift_ldro - 1))) >> shift_ldro) & sym_mask
        } else {
            p.bin & sym_mask
        };
        ws.symbols[HEADER_SYMBOLS + i] = bin_to_gray(raw_bin as u16);
    }

    for b in 0..num_blocks {
        let s_off = HEADER_SYMBOLS + b * rdd;
        let c_off = b * ppm;
        deinterleave_block(
            &ws.symbols[s_off..s_off + rdd],
            rdd,
            ppm,
            &mut ws.codewords[c_off..c_off + ppm],
        );
    }

    for b in 0..total_bytes {
        let (lo, c0) = hamming_decode(ws.codewords[b * 2], rdd)?;
        let (hi, c1) = hamming_decode(ws.codewords[b * 2 + 1], rdd)?;
        corrections += (c0 + c1) as u16;
        ws.bytes[b] = lo | (hi << 4);
    }
    whiten_inplace(&mut ws.bytes[..total_bytes]);

    let crc_ok = if header.crc_enabled {
        let expected = crc16_ccitt(&ws.bytes[..header.payload_len]);
        let got = u16::from_be_bytes([ws.bytes[header.payload_len], ws.bytes[header.payload_len + 1]]);
        if expected != got {
            return Err(ElrsError::CrcMismatch);
        }
        true
    } else {
        true
    };

    out[..header.payload_len].copy_from_slice(&ws.bytes[..header.payload_len]);

    let avg_snr = snr_acc / (total_syms as f32);
    let avg_mag = (peak_mag_acc / (total_syms as f32)) / n_f;
    let rssi_dbm = (20.0 * log10_f32(avg_mag.max(1e-5)) - 10.0) as i8;
    let cfo_hz = df * (cfg.bw_hz as f32) / n_f;
    let timing_offset = sfd_start - d_ref as f32;

    Ok(LoraRxResult {
        payload_len: header.payload_len,
        coding_rate: header.cr,
        crc_enabled: header.crc_enabled,
        crc_ok,
        sfd_sample: sfd_start,
        cfo_hz,
        timing_offset_samples: timing_offset,
        snr_db: avg_snr,
        rssi_dbm,
        bit_corrections: corrections,
    })
}

/// LoRa CSS modulator (compiled only under `#[cfg(any(test, feature = "tx-lab"))]`).
#[cfg(any(test, feature = "tx-lab"))]
pub struct LoraModulator;

#[cfg(any(test, feature = "tx-lab"))]
impl LoraModulator {
    /// Computes the exact IQ sample count produced for a payload of `payload_len` bytes.
    pub fn frame_samples(cfg: &LoraConfig, payload_len: usize) -> ElrsResult<usize> {
        cfg.validate()?;
        if payload_len > LORA_MAX_PAYLOAD {
            return Err(ElrsError::InvalidArg);
        }
        let m = cfg.symbol_samples();
        let sfd_samples = (9 * m) / 4;
        let ppm = cfg.ppm();
        let rdd = cfg.cr.code_bits();
        let total_bytes = payload_len + if cfg.crc_enabled { 2 } else { 0 };
        let num_blocks = (total_bytes * 2 + ppm - 1) / ppm;
        let total_syms = cfg.preamble_len + 2 + HEADER_SYMBOLS + num_blocks * rdd;
        Ok(total_syms * m + sfd_samples)
    }

    /// Modulates `payload` into `out_iq` (`I + jQ`, or `I - jQ` when `cfg.invert_q` is set)
    /// with explicit peak sample amplitude (`1..=i16::MAX`, e.g. `511` for a 10-bit DAC).
    pub fn modulate_scaled<const MAX_N: usize>(
        _permit: &TxPermitToken,
        payload: &[u8],
        cfg: &LoraConfig,
        amplitude: i16,
        ws: &mut LoraWorkspace<MAX_N>,
        out_iq: &mut [Iq16],
    ) -> ElrsResult<usize> {
        cfg.validate()?;
        if payload.len() > LORA_MAX_PAYLOAD || amplitude <= 0 {
            return Err(ElrsError::InvalidArg);
        }
        let need = Self::frame_samples(cfg, payload.len())?;
        if out_iq.len() < need {
            return Err(ElrsError::BufferTooSmall);
        }

        let n = cfg.chip_count();
        let n_f = n as f32;
        let m = cfg.symbol_samples();
        let m_f = m as f32;
        let sfd_samples = (9 * m) / 4;
        let ppm = cfg.ppm();
        let rdd = cfg.cr.code_bits();
        let shift_ldro = if cfg.low_data_rate_opt && cfg.sf >= 7 {
            2
        } else {
            0
        };

        // Build explicit header (always Hamming 4/8).
        let hdr_nibbles = encode_header(payload.len(), cfg.cr, cfg.crc_enabled);
        for i in 0..ppm {
            let nib = if i < hdr_nibbles.len() {
                hdr_nibbles[i]
            } else {
                0
            };
            ws.codewords[i] = hamming_encode(nib, 8);
        }
        interleave_block(&ws.codewords[..ppm], 8, ppm, &mut ws.symbols[..HEADER_SYMBOLS]);

        // Build payload + optional CRC-16 -> LFSR whitening -> Hamming -> diagonal interleave.
        let total_bytes = payload.len() + if cfg.crc_enabled { 2 } else { 0 };
        ws.bytes[..payload.len()].copy_from_slice(payload);
        if cfg.crc_enabled {
            let crc = crc16_ccitt(payload).to_be_bytes();
            ws.bytes[payload.len()] = crc[0];
            ws.bytes[payload.len() + 1] = crc[1];
        }
        whiten_inplace(&mut ws.bytes[..total_bytes]);

        let num_blocks = (total_bytes * 2 + ppm - 1) / ppm;
        let total_cw = num_blocks * ppm;
        let payload_syms = num_blocks * rdd;
        if HEADER_SYMBOLS + payload_syms > LORA_MAX_SYMBOLS || total_cw > LORA_MAX_CODEWORDS {
            return Err(ElrsError::BufferTooSmall);
        }

        for i in 0..total_cw {
            let byte_idx = i / 2;
            let nib = if byte_idx < total_bytes {
                if i % 2 == 0 {
                    ws.bytes[byte_idx] & 0x0F
                } else {
                    (ws.bytes[byte_idx] >> 4) & 0x0F
                }
            } else {
                0
            };
            ws.codewords[i] = hamming_encode(nib, rdd);
        }
        for b in 0..num_blocks {
            let c_off = b * ppm;
            let s_off = HEADER_SYMBOLS + b * rdd;
            interleave_block(
                &ws.codewords[c_off..c_off + ppm],
                rdd,
                ppm,
                &mut ws.symbols[s_off..s_off + rdd],
            );
        }

        // Synthesise complex CSS waveform into out_iq.
        let amp = amplitude as f32;
        let mut cursor = 0usize;

        for _ in 0..cfg.preamble_len {
            write_chirp(&mut out_iq[cursor..cursor + m], 0, n_f, m_f, false, cfg.invert_q, amp);
            cursor += m;
        }
        let (sw0, sw1) = cfg.sync_symbols();
        write_chirp(&mut out_iq[cursor..cursor + m], sw0, n_f, m_f, false, cfg.invert_q, amp);
        cursor += m;
        write_chirp(&mut out_iq[cursor..cursor + m], sw1, n_f, m_f, false, cfg.invert_q, amp);
        cursor += m;

        // 2.25 base downchirps for the SFD.
        for k in 0..sfd_samples {
            let u = (k as f32 / m_f) - floor_f32(k as f32 / m_f);
            let phi = -chirp_phase(u, n_f);
            let (s, c) = sin_cos_turns(phi);
            let q = if cfg.invert_q { -s } else { s };
            out_iq[cursor + k] = Iq16::from_f32(c, q, amp);
        }
        cursor += sfd_samples;

        let total_data_syms = HEADER_SYMBOLS + payload_syms;
        for i in 0..total_data_syms {
            let sym = gray_to_bin(ws.symbols[i]) << shift_ldro;
            write_chirp(&mut out_iq[cursor..cursor + m], sym, n_f, m_f, false, cfg.invert_q, amp);
            cursor += m;
        }

        Ok(cursor)
    }

    /// Modulates `payload` into `out_iq` (`I + jQ`, or `I - jQ` when `cfg.invert_q` is set)
    /// at default amplitude `24_000`. Requires an explicit [`TxPermitToken`].
    pub fn modulate<const MAX_N: usize>(
        permit: &TxPermitToken,
        payload: &[u8],
        cfg: &LoraConfig,
        ws: &mut LoraWorkspace<MAX_N>,
        out_iq: &mut [Iq16],
    ) -> ElrsResult<usize> {
        Self::modulate_scaled(permit, payload, cfg, 24_000, ws, out_iq)
    }
}

#[inline]
fn chirp_phase(u: f32, n_f: f32) -> f32 {
    n_f * (0.5 * u * u - 0.5 * u)
}

#[cfg(any(test, feature = "tx-lab"))]
fn write_chirp(
    out: &mut [Iq16],
    sym: u16,
    n_f: f32,
    m_f: f32,
    down: bool,
    invert_q: bool,
    amp: f32,
) {
    let shift = (sym as f32) / n_f;
    for (k, dst) in out.iter_mut().enumerate() {
        let u = (k as f32) / m_f + shift;
        let v = u - floor_f32(u);
        let phi = if down {
            -chirp_phase(v, n_f)
        } else {
            chirp_phase(v, n_f)
        };
        let (s, c) = sin_cos_turns(phi);
        let q = if invert_q { -s } else { s };
        *dst = Iq16::from_f32(c, q, amp);
    }
}

#[allow(clippy::too_many_arguments)]
fn dechirp_fft<const MAX_N: usize>(
    iq: &[Iq16],
    start: f32,
    n: usize,
    oversample: usize,
    downchirp: bool,
    df_corr: f32,
    invert_q: bool,
    ws: &mut LoraWorkspace<MAX_N>,
) -> FftPeak {
    let n_f = n as f32;
    let osr_f = oversample as f32;
    let ref_sign = if downchirp { 1.0f32 } else { -1.0f32 };

    for idx in 0..n {
        let u = (idx as f32) / n_f;
        let (xr, xi) = interp_iq(iq, start + (idx as f32) * osr_f, invert_q);
        let phi = ref_sign * chirp_phase(u, n_f) - df_corr * u;
        let (sn, cs) = sin_cos_turns(phi);
        ws.re[idx] = xr * cs - xi * sn;
        ws.im[idx] = xr * sn + xi * cs;
    }

    fft_radix2_inplace(&mut ws.re[..n], &mut ws.im[..n]);

    let mut best_bin = 0usize;
    let mut best_p = 0.0f32;
    let mut total_p = 0.0f32;
    for k in 0..n {
        let p = ws.re[k] * ws.re[k] + ws.im[k] * ws.im[k];
        total_p += p;
        if p > best_p {
            best_p = p;
            best_bin = k;
        }
    }

    let l_bin = (best_bin + n - 1) % n;
    let r_bin = (best_bin + 1) % n;
    let p_l = ws.re[l_bin] * ws.re[l_bin] + ws.im[l_bin] * ws.im[l_bin];
    let p_r = ws.re[r_bin] * ws.re[r_bin] + ws.im[r_bin] * ws.im[r_bin];
    let excl_p = (total_p - best_p - p_l - p_r).max(1e-12);
    let noise_bins = (n.saturating_sub(3)).max(1) as f32;
    let noise_avg = excl_p / noise_bins;
    let snr_db = 10.0 * log10_f32((best_p / noise_avg).max(1e-6));

    // Parabolic sub-bin interpolation on magnitudes.
    let m_l = sqrt_f32(p_l);
    let m_c = sqrt_f32(best_p);
    let m_r = sqrt_f32(p_r);
    let denom = m_l - 2.0 * m_c + m_r;
    let delta = if abs_f32(denom) > 1e-9 {
        (0.5 * (m_l - m_r) / denom).clamp(-0.5, 0.5)
    } else {
        0.0
    };
    let mut frac_bin = best_bin as f32 + delta;
    if frac_bin < 0.0 {
        frac_bin += n_f;
    } else if frac_bin >= n_f {
        frac_bin -= n_f;
    }

    FftPeak {
        bin: best_bin,
        frac_bin,
        mag: m_c,
        snr_db,
    }
}

#[inline]
fn wrap_signed(x: f32, n_f: f32) -> f32 {
    let mut v = x - n_f * round_f32(x / n_f);
    if v >= 0.5 * n_f {
        v -= n_f;
    }
    v
}

#[inline]
fn circular_dist(a: f32, b: f32, n_f: f32) -> f32 {
    abs_f32(wrap_signed(a - b, n_f))
}

#[inline]
pub fn bin_to_gray(b: u16) -> u16 {
    b ^ (b >> 1)
}

#[inline]
pub fn gray_to_bin(mut g: u16) -> u16 {
    g ^= g >> 8;
    g ^= g >> 4;
    g ^= g >> 2;
    g ^= g >> 1;
    g
}

#[cfg(any(test, feature = "tx-lab"))]
fn encode_header(payload_len: usize, cr: CodingRate, crc_enabled: bool) -> [u8; 5] {
    let b0 = payload_len as u8;
    let b1 = (cr.to_index() << 1) | (crc_enabled as u8);
    let chk = crc8_dvb_s2(&[b0, b1]);
    [b0 & 0x0F, (b0 >> 4) & 0x0F, b1 & 0x0F, chk & 0x0F, (chk >> 4) & 0x0F]
}

fn parse_header(nibs: &[u8; 5]) -> ElrsResult<HeaderInfo> {
    let b0 = (nibs[0] & 0x0F) | ((nibs[1] & 0x0F) << 4);
    let b1 = nibs[2] & 0x0F;
    let chk_rx = (nibs[3] & 0x0F) | ((nibs[4] & 0x0F) << 4);
    if crc8_dvb_s2(&[b0, b1]) != chk_rx {
        return Err(ElrsError::CrcMismatch);
    }
    if b1 & 0x08 != 0 {
        return Err(ElrsError::CrcMismatch);
    }
    let cr = CodingRate::from_index((b1 >> 1) & 0x03).ok_or(ElrsError::CrcMismatch)?;
    Ok(HeaderInfo {
        payload_len: b0 as usize,
        cr,
        crc_enabled: (b1 & 1) != 0,
    })
}

/// Encodes a 4-bit nibble into a Hamming `(4, rdd)` codeword (`rdd` in `5..=8`).
///
/// Bit layout: `[d0, d1, d2, d3, p0, p1, p2, p3]` (LSB to MSB).
pub fn hamming_encode(nibble: u8, rdd: usize) -> u8 {
    let d0 = nibble & 1;
    let d1 = (nibble >> 1) & 1;
    let d2 = (nibble >> 2) & 1;
    let d3 = (nibble >> 3) & 1;
    let p0 = d0 ^ d1 ^ d2;
    let p1 = d1 ^ d2 ^ d3;
    let p2 = d0 ^ d1 ^ d3;
    let p3 = d0 ^ d2 ^ d3;
    let full = d0 | (d1 << 1) | (d2 << 2) | (d3 << 3) | (p0 << 4) | (p1 << 5) | (p2 << 6) | (p3 << 7);
    let mask = ((1u16 << rdd) - 1) as u8;
    full & mask
}

/// Decodes a Hamming `(4, rdd)` codeword returning `(nibble, corrected_bits)`.
pub fn hamming_decode(cw: u8, rdd: usize) -> ElrsResult<(u8, u8)> {
    let d0 = cw & 1;
    let d1 = (cw >> 1) & 1;
    let d2 = (cw >> 2) & 1;
    let d3 = (cw >> 3) & 1;
    let p0 = (cw >> 4) & 1;
    let p1 = (cw >> 5) & 1;
    let p2 = (cw >> 6) & 1;
    let p3 = (cw >> 7) & 1;

    match rdd {
        5 => {
            if (d0 ^ d1 ^ d2 ^ p0) != 0 {
                return Err(ElrsError::FecFailure);
            }
            Ok((cw & 0x0F, 0))
        }
        6 => {
            if (d0 ^ d1 ^ d2 ^ p0) != 0 || (d1 ^ d2 ^ d3 ^ p1) != 0 {
                return Err(ElrsError::FecFailure);
            }
            Ok((cw & 0x0F, 0))
        }
        7 | 8 => {
            let s0 = d0 ^ d1 ^ d2 ^ p0;
            let s1 = d1 ^ d2 ^ d3 ^ p1;
            let s2 = d0 ^ d1 ^ d3 ^ p2;
            let syn = s0 | (s1 << 1) | (s2 << 2);
            if rdd == 8 {
                let s3 = d0 ^ d2 ^ d3 ^ p3;
                let all_p = cw.count_ones() & 1;
                if syn == 0 && s3 == 0 {
                    return Ok((cw & 0x0F, 0));
                }
                if all_p == 0 {
                    // Even overall parity with non-zero syndrome indicates an uncorrectable 2-bit error.
                    return Err(ElrsError::FecFailure);
                }
                if syn == 0 && s3 != 0 {
                    // Error strictly in p3 parity bit.
                    return Ok((cw & 0x0F, 1));
                }
            }
            if syn == 0 {
                return Ok((cw & 0x0F, 0));
            }
            // Locate single-bit flip matching syndrome (s0, s1, s2).
            let flip_bit = match syn {
                0b101 => 0, // d0
                0b111 => 1, // d1
                0b011 => 2, // d2
                0b110 => 3, // d3
                0b001 => 4, // p0
                0b010 => 5, // p1
                0b100 => 6, // p2
                _ => return Err(ElrsError::FecFailure),
            };
            let fixed = cw ^ (1u8 << flip_bit);
            Ok((fixed & 0x0F, 1))
        }
        _ => Err(ElrsError::UnsupportedConfig),
    }
}

/// Diagonal interleaver mapping `ppm` codewords (each `rdd` bits) into `rdd` symbols (`ppm` bits).
#[cfg(any(test, feature = "tx-lab"))]
fn interleave_block(codewords: &[u8], rdd: usize, ppm: usize, syms: &mut [u16]) {
    for x in 0..rdd {
        let mut sym = 0u16;
        for y in 0..ppm {
            let cw_idx = (x + y) % ppm;
            let bit = (codewords[cw_idx] >> x) & 1;
            sym |= (bit as u16) << y;
        }
        syms[x] = sym;
    }
}

/// Inverse diagonal interleaver restoring `ppm` codewords (`rdd` bits) from `rdd` symbols.
fn deinterleave_block(syms: &[u16], rdd: usize, ppm: usize, codewords: &mut [u8]) {
    for cw in codewords.iter_mut() {
        *cw = 0;
    }
    for x in 0..rdd {
        let sym = syms[x];
        for y in 0..ppm {
            let cw_idx = (x + y) % ppm;
            let bit = ((sym >> y) & 1) as u8;
            codewords[cw_idx] |= bit << x;
        }
    }
}

/// Symmetric 9-bit LFSR whitening (`x^9 + x^5 + 1`, seed `0x1FF`).
fn whiten_inplace(data: &mut [u8]) {
    let mut lfsr: u16 = 0x1FF;
    for byte in data.iter_mut() {
        let mut mask = 0u8;
        for bit in 0..8 {
            mask |= ((lfsr & 1) as u8) << bit;
            let fb = (lfsr ^ (lfsr >> 4)) & 1;
            lfsr = (lfsr >> 1) | (fb << 8);
        }
        *byte ^= mask;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gray_hamming_and_interleave_roundtrip() {
        for v in 0..1024u16 {
            assert_eq!(bin_to_gray(gray_to_bin(v)), v);
        }
        for nib in 0..16u8 {
            for rdd in 5..=8usize {
                let cw = hamming_encode(nib, rdd);
                assert_eq!(hamming_decode(cw, rdd), Ok((nib, 0)));
                if rdd >= 7 {
                    for bit in 0..rdd {
                        let flipped = cw ^ (1u8 << bit);
                        assert_eq!(hamming_decode(flipped, rdd), Ok((nib, 1)));
                    }
                }
                if rdd == 8 {
                    let two_bit = cw ^ 0b0000_0011;
                    assert_eq!(hamming_decode(two_bit, rdd), Err(ElrsError::FecFailure));
                }
            }
        }
        let cw_in = [0xA5u8, 0x3C, 0x91, 0x7E, 0x0F, 0xC3, 0x55];
        let mut syms = [0u16; 8];
        let mut cw_out = [0u8; 7];
        interleave_block(&cw_in, 8, 7, &mut syms);
        deinterleave_block(&syms, 8, 7, &mut cw_out);
        assert_eq!(cw_in, cw_out);
    }

    #[test]
    fn lora_sf5_to_sf10_roundtrip_with_invert_q() {
        let permit = TxPermitToken::acquire_lab_only();
        let mut ws = LoraWorkspaceSubGhz::new();
        let payload = [0x10u8, 0x21, 0x32, 0x43, 0x54, 0x65, 0x76, 0x87];

        for &(band, bw, sf, invert) in &[
            (BandId::Band2G4, 500_000, 5, false),
            (BandId::Band2G4, 812_000, 6, true),
            (BandId::Band2G4, 250_000, 7, true),
            (BandId::Band915, 250_000, 8, false),
            (BandId::Band868, 125_000, 10, true),
        ] {
            let mut cfg = LoraConfig {
                band,
                bw_hz: bw,
                sf,
                cr: CodingRate::Cr4_8,
                oversample: 2,
                preamble_len: 8,
                sync_word: 0x12,
                crc_enabled: true,
                low_data_rate_opt: false,
                invert_q: invert,
            };
            let need = LoraModulator::frame_samples(&cfg, payload.len()).unwrap();
            let mut tx_iq = alloc_vec_iq(need + cfg.symbol_samples() * 2);
            let lead = cfg.symbol_samples();
            let n_samp = LoraModulator::modulate(&permit, &payload, &cfg, &mut ws, &mut tx_iq[lead..]).unwrap();
            let total = lead + n_samp + cfg.symbol_samples() / 2;
            let mut rx_buf = [0u8; 32];
            let res = LoraDemodulator::demodulate(&tx_iq[..total], &cfg, &mut ws, &mut rx_buf).unwrap();
            assert_eq!(&rx_buf[..res.payload_len], &payload);
            assert!(res.crc_ok);
            cfg.invert_q = !invert;
            assert!(LoraDemodulator::demodulate(&tx_iq[..total], &cfg, &mut ws, &mut rx_buf).is_err());
        }
    }

    extern crate std;
    fn alloc_vec_iq(n: usize) -> std::vec::Vec<Iq16> {
        std::vec![Iq16::default(); n]
    }
}
