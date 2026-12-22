//! IEC 62106 Radio Data System (RDS) 57 kHz BPSK demodulator and group decoder.
//!
//! Supports:
//! - 57 kHz bandpass filter and 2nd-order Costas PLL carrier recovery
//! - 1187.5 bps biphase (Manchester) differential BPSK symbol recovery
//! - 26-bit block synchronisation using generator `G(x) = 0x5B9` and exact
//!   offsets `A = 0x0FC`, `B = 0x198`, `C = 0x168`, `C' = 0x350`, `D = 0x1B4`
//! - Group 0A / 0B decoding (PI, PTY, TP, TA, MS, 8-character PS name)
//! - Group 2A / 2B decoding (64-character / 32-character RadioText with A/B flag reset)

use crate::math::{clamp_f32, sin_cos_rad, wrap_phase_rad, Biquad, TAU};
use crate::{AudioError, AudioResult};

/// RDS subcarrier frequency (Hz).
pub const RDS_SUBCARRIER_HZ: f32 = 57_000.0;
/// RDS bit rate (bps).
pub const RDS_BITRATE_BPS: f32 = 1_187.5;
/// IEC 62106 CRC generator polynomial: `x^10 + x^8 + x^7 + x^5 + x^4 + x^3 + 1`.
pub const RDS_POLY: u16 = 0x5B9;
/// Offset word for Block 1 (A).
pub const OFFSET_A: u16 = 0x0FC;
/// Offset word for Block 2 (B).
pub const OFFSET_B: u16 = 0x198;
/// Offset word for Block 3, group version A (C).
pub const OFFSET_C: u16 = 0x168;
/// Offset word for Block 3, group version B (C').
pub const OFFSET_C_PRIME: u16 = 0x350;
/// Offset word for Block 4 (D).
pub const OFFSET_D: u16 = 0x1B4;

/// Number of consecutive bad blocks permitted before dropping sync to re-search.
const MAX_BAD_BLOCKS_BEFORE_UNLOCK: u8 = 5;

/// Compute the 10-bit CRC syndrome `word26(x) mod G(x)` for a 26-bit RDS block.
///
/// For an error-free transmitted block encoded with `OFFSET_*`, the returned
/// syndrome equals the corresponding offset word directly.
#[inline]
pub const fn rds_syndrome(word26: u32) -> u16 {
    let poly = (RDS_POLY & 0x3FF) as u32;
    let mut reg: u32 = 0;
    let mut i = 26;
    while i > 0 {
        i -= 1;
        let bit = (word26 >> i) & 1;
        let msb = (reg >> 9) & 1;
        reg = ((reg << 1) | bit) & 0x3FF;
        if msb != 0 {
            reg ^= poly;
        }
    }
    reg as u16
}

/// Encode a 16-bit information word and 10-bit offset word into a 26-bit RDS block.
#[inline]
pub const fn rds_encode_block(info16: u16, offset: u16) -> u32 {
    let poly = (RDS_POLY & 0x3FF) as u32;
    let info = info16 as u32;
    let mut reg: u32 = 0;
    let mut i = 16;
    while i > 0 {
        i -= 1;
        let bit = (info >> i) & 1;
        let msb = (reg >> 9) & 1;
        reg = (reg << 1) & 0x3FF;
        if (msb ^ bit) != 0 {
            reg ^= poly;
        }
    }
    (info << 10) | ((reg ^ (offset as u32)) & 0x3FF)
}

/// Decoded RDS group payload summary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RdsGroup {
    pub block_a: u16,
    pub block_b: u16,
    pub block_c: u16,
    pub block_d: u16,
    pub group_type: u8,
    pub version_b: bool,
    pub used_c_prime: bool,
}

impl RdsGroup {
    /// Extract the Programme Identification (PI) code from Block A.
    #[inline]
    pub const fn pi_code(&self) -> u16 {
        self.block_a
    }

    /// Extract the 5-bit Programme Type (PTY) from Block B.
    #[inline]
    pub const fn pty(&self) -> u8 {
        ((self.block_b >> 5) & 0x1F) as u8
    }

    /// Extract the Traffic Programme (TP) flag from Block B.
    #[inline]
    pub const fn tp(&self) -> bool {
        (self.block_b & 0x0400) != 0
    }
}

/// Accumulating decoded RDS station metadata.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RdsInfo {
    pub pi_code: u16,
    pub pi_valid: bool,
    pub pty: u8,
    pub tp: bool,
    pub ta: bool,
    pub ms: bool,
    pub ps: [u8; 8],
    pub ps_mask: u8,
    pub rt: [u8; 64],
    pub rt_mask: u16,
    pub rt_ab_flag: bool,
    pub rt_len: u8,
    pub good_blocks: u32,
    pub bad_blocks: u32,
    pub groups_decoded: u32,
    pub c_prime_blocks: u32,
}

impl Default for RdsInfo {
    fn default() -> Self {
        Self {
            pi_code: 0,
            pi_valid: false,
            pty: 0,
            tp: false,
            ta: false,
            ms: false,
            ps: [b' '; 8],
            ps_mask: 0,
            rt: [b' '; 64],
            rt_mask: 0,
            rt_ab_flag: false,
            rt_len: 0,
            good_blocks: 0,
            bad_blocks: 0,
            groups_decoded: 0,
            c_prime_blocks: 0,
        }
    }
}

impl RdsInfo {
    /// True once all four 2-character PS segments (`0..=3`) have been received.
    #[inline]
    pub const fn ps_complete(&self) -> bool {
        (self.ps_mask & 0x0F) == 0x0F
    }

    /// Return the decoded 8-byte Programme Service (PS) name slice.
    #[inline]
    pub fn ps_bytes(&self) -> &[u8; 8] {
        &self.ps
    }

    /// Return the decoded RadioText slice up to `rt_len`.
    #[inline]
    pub fn rt_bytes(&self) -> &[u8] {
        &self.rt[..(self.rt_len as usize).min(64)]
    }
}

/// Complete IEC 62106 RDS 57 kHz BPSK demodulator and group decoder.
#[derive(Debug, Clone, Copy)]
pub struct RdsDecoder {
    // Front-end 57 kHz BPF + Costas PLL.
    bpf1: Biquad,
    bpf2: Biquad,
    lp_i: Biquad,
    lp_q: Biquad,
    nco_phase: f32,
    nco_freq_rad: f32,
    nominal_freq_rad: f32,
    pll_kp: f32,
    pll_ki: f32,

    // Biphase (Manchester) symbol timing & differential decoder.
    sym_phase: f32,
    sym_step: f32,
    half0_acc: f32,
    half1_acc: f32,
    prev_sym_sign: u8,
    prev_i_sample: f32,

    // Block framing & sync state machine.
    shift_reg: u32,
    bit_count: u8,
    block_idx: u8,
    synced: bool,
    candidate_sync: bool,
    bad_streak: u8,
    blocks: [u16; 4],
    block_valid_mask: u8,
    used_c_prime: bool,

    // Decoded metadata.
    info: RdsInfo,
}

impl RdsDecoder {
    /// Construct a new RDS decoder for a real-valued MPX stream sampled at `sample_rate_hz`.
    ///
    /// To resolve the 57 kHz subcarrier without aliasing, `sample_rate_hz` must be
    /// strictly greater than `118_000 Hz` (e.g. `171_000`, `190_000`, `228_000`, `240_000`).
    pub fn new(sample_rate_hz: u32) -> AudioResult<Self> {
        if sample_rate_hz < 118_000 {
            return Err(AudioError::UnsupportedSampleRate);
        }
        let fs = sample_rate_hz as f32;
        let nominal_freq_rad = TAU * RDS_SUBCARRIER_HZ / fs;
        Ok(Self {
            bpf1: Biquad::bandpass(fs, RDS_SUBCARRIER_HZ, 14.0),
            bpf2: Biquad::bandpass(fs, RDS_SUBCARRIER_HZ, 14.0),
            lp_i: Biquad::lowpass(fs, 2_400.0, core::f32::consts::FRAC_1_SQRT_2),
            lp_q: Biquad::lowpass(fs, 2_400.0, core::f32::consts::FRAC_1_SQRT_2),
            nco_phase: 0.0,
            nco_freq_rad: nominal_freq_rad,
            nominal_freq_rad,
            pll_kp: 0.08,
            pll_ki: 0.000_8,
            sym_phase: 0.0,
            sym_step: RDS_BITRATE_BPS / fs,
            half0_acc: 0.0,
            half1_acc: 0.0,
            prev_sym_sign: 0,
            prev_i_sample: 0.0,
            shift_reg: 0,
            bit_count: 0,
            block_idx: 0,
            synced: false,
            candidate_sync: false,
            bad_streak: 0,
            blocks: [0; 4],
            block_valid_mask: 0,
            used_c_prime: false,
            info: RdsInfo::default(),
        })
    }

    /// Return whether the 26-bit block synchroniser is currently locked.
    #[inline]
    pub fn is_synced(&self) -> bool {
        self.synced
    }

    /// Read accumulated decoded station metadata.
    #[inline]
    pub fn info(&self) -> &RdsInfo {
        &self.info
    }

    /// Reset demodulator filters, PLL, sync state, and decoded metadata.
    pub fn reset(&mut self) {
        self.bpf1.reset();
        self.bpf2.reset();
        self.lp_i.reset();
        self.lp_q.reset();
        self.nco_phase = 0.0;
        self.nco_freq_rad = self.nominal_freq_rad;
        self.sym_phase = 0.0;
        self.half0_acc = 0.0;
        self.half1_acc = 0.0;
        self.prev_sym_sign = 0;
        self.prev_i_sample = 0.0;
        self.shift_reg = 0;
        self.bit_count = 0;
        self.block_idx = 0;
        self.synced = false;
        self.candidate_sync = false;
        self.bad_streak = 0;
        self.blocks = [0; 4];
        self.block_valid_mask = 0;
        self.used_c_prime = false;
        self.info = RdsInfo::default();
    }

    /// Feed a slice of real-valued MPX samples (containing the 57 kHz RDS subcarrier).
    ///
    /// Returns the number of complete valid groups decoded during this call.
    pub fn process_mpx(&mut self, mpx: &[f32]) -> usize {
        let mut decoded = 0usize;
        let max_dev = 0.01 * self.nominal_freq_rad;

        for &sample in mpx {
            let bp = self.bpf2.process(self.bpf1.process(sample));
            let (s, c) = sin_cos_rad(self.nco_phase);
            let i_lp = self.lp_i.process(bp * c * 2.0);
            let q_lp = self.lp_q.process(-bp * s * 2.0);

            // Costas phase detector (insensitive to 180° carrier inversion).
            let err = clamp_f32(i_lp * q_lp, -1.0, 1.0);
            self.nco_freq_rad = clamp_f32(
                self.nco_freq_rad + self.pll_ki * err,
                self.nominal_freq_rad - max_dev,
                self.nominal_freq_rad + max_dev,
            );
            self.nco_phase = wrap_phase_rad(self.nco_phase + self.nco_freq_rad + self.pll_kp * err);

            // Simple mid-symbol transition nudge for Manchester timing recovery.
            if (self.prev_i_sample < 0.0 && i_lp >= 0.0) || (self.prev_i_sample >= 0.0 && i_lp < 0.0)
            {
                let timing_err = self.sym_phase - 0.5;
                self.sym_phase = clamp_f32(self.sym_phase - 0.04 * timing_err, 0.0, 1.0);
            }
            self.prev_i_sample = i_lp;

            // Integrate first and second half-symbols of each 1187.5 bps biphase symbol.
            if self.sym_phase < 0.5 {
                self.half0_acc += i_lp;
            } else {
                self.half1_acc += i_lp;
            }

            self.sym_phase += self.sym_step;
            if self.sym_phase >= 1.0 {
                self.sym_phase -= 1.0;
                let sym_metric = self.half0_acc - self.half1_acc;
                self.half0_acc = 0.0;
                self.half1_acc = 0.0;
                let sym_sign = if sym_metric >= 0.0 { 1u8 } else { 0u8 };
                let diff_bit = sym_sign ^ self.prev_sym_sign;
                self.prev_sym_sign = sym_sign;
                if self.push_bit(diff_bit).is_some() {
                    decoded += 1;
                }
            }
        }
        decoded
    }

    /// Push a slice of differentially decoded RDS bits (`0` or `1`).
    ///
    /// Returns the number of complete valid groups decoded during this call.
    pub fn push_bits(&mut self, bits: &[u8]) -> usize {
        let mut decoded = 0usize;
        for &b in bits {
            if self.push_bit(b & 1).is_some() {
                decoded += 1;
            }
        }
        decoded
    }

    /// Push one differentially decoded RDS bit into the 26-bit block synchroniser.
    ///
    /// Returns `Some(RdsGroup)` whenever a complete 4-block group passes syndrome checks.
    pub fn push_bit(&mut self, bit: u8) -> Option<RdsGroup> {
        let b = (bit & 1) as u32;
        self.shift_reg = ((self.shift_reg << 1) | b) & 0x03FF_FFFF;

        if !self.synced && !self.candidate_sync {
            let syn = rds_syndrome(self.shift_reg);
            if let Some(idx) = match_any_offset(syn) {
                self.blocks[idx as usize] = (self.shift_reg >> 10) as u16;
                self.block_valid_mask = 1 << idx;
                self.block_idx = (idx + 1) & 3;
                self.bit_count = 0;
                self.candidate_sync = true;
                self.used_c_prime = syn == OFFSET_C_PRIME;
            }
            return None;
        }

        self.bit_count += 1;
        if self.bit_count < 26 {
            return None;
        }
        self.bit_count = 0;

        let syn = rds_syndrome(self.shift_reg);
        let info16 = (self.shift_reg >> 10) as u16;
        let expected_idx = self.block_idx;

        let matched = match expected_idx {
            0 => syn == OFFSET_A,
            1 => syn == OFFSET_B,
            2 => {
                // Version B groups (Block B bit 11 set) use OFFSET_C_PRIME in Block 3.
                let ver_b = (self.blocks[1] & 0x0800) != 0;
                if ver_b {
                    syn == OFFSET_C_PRIME
                } else {
                    syn == OFFSET_C
                }
            }
            _ => syn == OFFSET_D,
        };

        if matched {
            self.synced = true;
            self.candidate_sync = false;
            self.bad_streak = 0;
            self.info.good_blocks = self.info.good_blocks.wrapping_add(1);
            if expected_idx == 2 && syn == OFFSET_C_PRIME {
                self.used_c_prime = true;
                self.info.c_prime_blocks = self.info.c_prime_blocks.wrapping_add(1);
            } else if expected_idx == 2 {
                self.used_c_prime = false;
            }
            self.blocks[expected_idx as usize] = info16;
            if expected_idx == 0 {
                self.block_valid_mask = 0b0001;
            } else {
                self.block_valid_mask |= 1 << expected_idx;
            }
            self.block_idx = (expected_idx + 1) & 3;

            if expected_idx == 3 {
                let complete = self.block_valid_mask == 0b1111;
                self.block_valid_mask = 0;
                if complete {
                    let group = RdsGroup {
                        block_a: self.blocks[0],
                        block_b: self.blocks[1],
                        block_c: self.blocks[2],
                        block_d: self.blocks[3],
                        group_type: ((self.blocks[1] >> 12) & 0x0F) as u8,
                        version_b: (self.blocks[1] & 0x0800) != 0,
                        used_c_prime: self.used_c_prime,
                    };
                    self.apply_group(group);
                    return Some(group);
                }
            }
            None
        } else {
            self.info.bad_blocks = self.info.bad_blocks.wrapping_add(1);
            self.block_valid_mask = 0;
            if self.candidate_sync {
                // Reject false candidate immediately and resume sliding search.
                self.candidate_sync = false;
                self.bit_count = 0;
                if let Some(idx) = match_any_offset(syn) {
                    self.blocks[idx as usize] = info16;
                    self.block_valid_mask = 1 << idx;
                    self.block_idx = (idx + 1) & 3;
                    self.candidate_sync = true;
                }
                return None;
            }

            self.bad_streak = self.bad_streak.saturating_add(1);
            self.block_idx = (expected_idx + 1) & 3;
            if self.bad_streak >= MAX_BAD_BLOCKS_BEFORE_UNLOCK {
                self.synced = false;
                self.candidate_sync = false;
                self.bad_streak = 0;
                self.bit_count = 0;
            }
            None
        }
    }

    fn apply_group(&mut self, g: RdsGroup) {
        self.info.groups_decoded = self.info.groups_decoded.wrapping_add(1);
        self.info.pi_code = g.pi_code();
        self.info.pi_valid = true;
        self.info.pty = g.pty();
        self.info.tp = g.tp();

        match g.group_type {
            // Group 0A / 0B: Basic tuning and switching + 8-character PS name.
            0 => {
                self.info.ta = (g.block_b & 0x0010) != 0;
                self.info.ms = (g.block_b & 0x0008) != 0;
                let seg = (g.block_b & 0x0003) as usize;
                let c0 = sanitise_rds_char((g.block_d >> 8) as u8);
                let c1 = sanitise_rds_char(g.block_d as u8);
                self.info.ps[seg * 2] = c0;
                self.info.ps[seg * 2 + 1] = c1;
                self.info.ps_mask |= 1 << seg;
            }
            // Group 2A / 2B: RadioText (64 chars for 2A, 32 chars for 2B).
            2 => {
                let ab = (g.block_b & 0x0010) != 0;
                if ab != self.info.rt_ab_flag {
                    self.info.rt_ab_flag = ab;
                    self.info.rt = [b' '; 64];
                    self.info.rt_mask = 0;
                    self.info.rt_len = 0;
                }
                let seg = (g.block_b & 0x000F) as usize;
                if !g.version_b {
                    // Group 2A: 4 chars per group from blocks C and D.
                    let chars = [
                        (g.block_c >> 8) as u8,
                        g.block_c as u8,
                        (g.block_d >> 8) as u8,
                        g.block_d as u8,
                    ];
                    let base = seg * 4;
                    for (j, &raw) in chars.iter().enumerate() {
                        let idx = base + j;
                        if raw == b'\r' {
                            self.info.rt_len = idx as u8;
                            break;
                        }
                        self.info.rt[idx] = sanitise_rds_char(raw);
                        if (idx + 1) as u8 > self.info.rt_len {
                            self.info.rt_len = (idx + 1) as u8;
                        }
                    }
                    self.info.rt_mask |= 1 << seg;
                } else {
                    // Group 2B: 2 chars per group from block D (block C' repeats PI).
                    let chars = [(g.block_d >> 8) as u8, g.block_d as u8];
                    let base = seg * 2;
                    for (j, &raw) in chars.iter().enumerate() {
                        let idx = base + j;
                        if raw == b'\r' {
                            self.info.rt_len = idx as u8;
                            break;
                        }
                        self.info.rt[idx] = sanitise_rds_char(raw);
                        if (idx + 1) as u8 > self.info.rt_len {
                            self.info.rt_len = (idx + 1) as u8;
                        }
                    }
                    self.info.rt_mask |= 1 << seg;
                }
            }
            _ => {}
        }
    }
}

#[inline]
const fn match_any_offset(syn: u16) -> Option<u8> {
    if syn == OFFSET_A {
        Some(0)
    } else if syn == OFFSET_B {
        Some(1)
    } else if syn == OFFSET_C || syn == OFFSET_C_PRIME {
        Some(2)
    } else if syn == OFFSET_D {
        Some(3)
    } else {
        None
    }
}

#[inline]
const fn sanitise_rds_char(c: u8) -> u8 {
    if c >= 0x20 && c <= 0x7E {
        c
    } else {
        b' '
    }
}
