//! DVB-T Transmission Parameter Signalling (`TPS`), `BCH(67, 53, t=2)`, and `DBPSK`.
//!
//! Per ETSI EN 300 744 §4.6, each 68-symbol OFDM frame carries 68 identical `DBPSK` bits
//! across all TPS carriers (`17` in 2K mode, `68` in 8K mode):
//! - `s0`: initialisation reference bit (modulated by pilot PRBS `w_k`)
//! - `s1..s16`: alternating sync word (`0x35EE` frames 0, 2; `0xCA11` frames 1, 3)
//! - `s17..s22`: length indicator (`23` without cell ID, `31` with cell ID)
//! - `s23..s24`: frame number (`0..=3`)
//! - `s25..s26`: constellation (`QPSK`, `16-QAM`, `64-QAM`)
//! - `s27..s29`: hierarchy information
//! - `s30..s32`: HP code rate
//! - `s33..s35`: LP code rate
//! - `s36..s37`: guard interval
//! - `s38..s39`: transmission mode (`2K`, `8K`)
//! - `s40..s47`: cell ID byte (MSB on frames 0/2, LSB on frames 1/3)
//! - `s48..s53`: reserved / DVB-H signalling bits (`0` in baseline DVB-T)
//! - `s54..s67`: `14`-bit shortened `BCH(67, 53, t=2)` parity over `s1..s53`

use crate::band::{CodeRate, Constellation, DvbtMode, GuardInterval, Hierarchy};
use crate::{DvbtError, DvbtResult, IqF32};

/// Total bits/symbols per TPS frame (`s0..s67`).
pub const TPS_FRAME_BITS: usize = 68;

/// Protected TPS information bits (`s1..s53`).
pub const TPS_INFO_BITS: usize = 53;

/// `BCH(67, 53, t=2)` parity bits (`s54..s67`).
pub const TPS_PARITY_BITS: usize = 14;

/// Total protected `BCH(67, 53)` codeword length (`s1..s67`).
pub const TPS_CODEWORD_BITS: usize = TPS_INFO_BITS + TPS_PARITY_BITS;

/// TPS sync word for even frames (0 and 2): `0011010111101110`.
pub const TPS_SYNC_EVEN: u16 = 0x35EE;

/// TPS sync word for odd frames (1 and 3): `1100101000010001`.
pub const TPS_SYNC_ODD: u16 = 0xCA11;

/// TPS length indicator when Cell ID is absent (`23`).
pub const TPS_LEN_NO_CELL_ID: u8 = 23;

/// TPS length indicator when Cell ID is transmitted (`31`).
pub const TPS_LEN_WITH_CELL_ID: u8 = 31;

/// `BCH(67, 53)` generator polynomial `h(x) = x^14 + x^9 + x^8 + x^6 + x^5 + x^4 + x^2 + x + 1`.
const BCH_GEN: u16 = 0x4377;

/// Primitive degree-7 factor of `h(x)`: `m1(x) = x^7 + x^3 + 1` (`0x89`).
const GF7_POLY: u8 = 0x89;

const fn build_gf7_exp() -> [u8; 254] {
    let mut exp = [0u8; 254];
    let mut x: u16 = 1;
    let mut i = 0;
    while i < 127 {
        exp[i] = x as u8;
        exp[i + 127] = x as u8;
        x <<= 1;
        if (x & 0x80) != 0 {
            x ^= GF7_POLY as u16;
        }
        i += 1;
    }
    exp
}

const fn build_gf7_log(exp: &[u8; 254]) -> [u8; 128] {
    let mut log = [0u8; 128];
    let mut i = 0;
    while i < 127 {
        log[exp[i] as usize] = i as u8;
        i += 1;
    }
    log
}

const GF7_EXP: [u8; 254] = build_gf7_exp();
const GF7_LOG: [u8; 128] = build_gf7_log(&GF7_EXP);

#[inline]
const fn gf7_mul(a: u8, b: u8) -> u8 {
    if a == 0 || b == 0 {
        0
    } else {
        GF7_EXP[GF7_LOG[a as usize] as usize + GF7_LOG[b as usize] as usize]
    }
}

#[inline]
const fn gf7_div(a: u8, b: u8) -> u8 {
    if a == 0 {
        0
    } else {
        GF7_EXP[GF7_LOG[a as usize] as usize + 127 - GF7_LOG[b as usize] as usize]
    }
}

/// Compute the 14-bit `BCH(67, 53, t=2)` remainder for a 67-bit sequence (MSB first).
fn bch_remainder(bits: &[u8], len: usize) -> u16 {
    let mut rem = 0u16;
    let mut i = 0;
    while i < len {
        let fb = ((rem >> 13) & 1) ^ ((bits[i] & 1) as u16);
        rem = (rem << 1) & 0x3FFF;
        if fb != 0 {
            rem ^= BCH_GEN & 0x3FFF;
        }
        i += 1;
    }
    rem
}

/// Encode 53 TPS info bits (`s1..s53`, each `0`/`1`) into a 67-bit `BCH(67, 53, t=2)` codeword.
pub fn bch_encode_67_53(info: &[u8; TPS_INFO_BITS], out: &mut [u8; TPS_CODEWORD_BITS]) {
    let mut i = 0;
    while i < TPS_INFO_BITS {
        out[i] = info[i] & 1;
        i += 1;
    }
    let mut rem = 0u16;
    i = 0;
    while i < TPS_INFO_BITS {
        let fb = ((rem >> 13) & 1) ^ (out[i] as u16);
        rem = (rem << 1) & 0x3FFF;
        if fb != 0 {
            rem ^= BCH_GEN & 0x3FFF;
        }
        i += 1;
    }
    let mut p = 0;
    while p < TPS_PARITY_BITS {
        out[TPS_INFO_BITS + p] = ((rem >> (TPS_PARITY_BITS - 1 - p)) & 1) as u8;
        p += 1;
    }
}

/// Evaluate `c(alpha^k)` in `GF(2^7) / (0x89)` over 67 bits (MSB first).
fn eval_gf7_syndrome(cw: &[u8; TPS_CODEWORD_BITS], root_power: usize) -> u8 {
    let root = GF7_EXP[root_power % 127];
    let mut acc = 0u8;
    let mut i = 0;
    while i < TPS_CODEWORD_BITS {
        acc = gf7_mul(acc, root) ^ (cw[i] & 1);
        i += 1;
    }
    acc
}

/// Decode and correct up to 2 bit errors in a 67-bit `BCH(67, 53, t=2)` codeword.
///
/// Returns `(corrected_info_53, errors_corrected)` or [`DvbtError::TpsBchUncorrectable`].
pub fn bch_decode_67_53(cw: &[u8; TPS_CODEWORD_BITS]) -> DvbtResult<([u8; TPS_INFO_BITS], usize)> {
    let mut work = [0u8; TPS_CODEWORD_BITS];
    let mut i = 0;
    while i < TPS_CODEWORD_BITS {
        work[i] = cw[i] & 1;
        i += 1;
    }

    let s1 = eval_gf7_syndrome(&work, 1);
    let s3 = eval_gf7_syndrome(&work, 3);
    if s1 == 0 && s3 == 0 {
        let mut info = [0u8; TPS_INFO_BITS];
        info.copy_from_slice(&work[..TPS_INFO_BITS]);
        return Ok((info, 0));
    }
    if s1 == 0 {
        // Impossible for 1 or 2 distinct error positions in GF(2^7).
        return Err(DvbtError::TpsBchUncorrectable);
    }

    let s1_sq = gf7_mul(s1, s1);
    let s1_cu = gf7_mul(s1_sq, s1);
    if s1_cu == s3 {
        // Single-bit error at exponent p = log(s1).
        let p = GF7_LOG[s1 as usize] as usize;
        if p >= TPS_CODEWORD_BITS {
            return Err(DvbtError::TpsBchUncorrectable);
        }
        work[TPS_CODEWORD_BITS - 1 - p] ^= 1;
        if bch_remainder(&work, TPS_CODEWORD_BITS) != 0 {
            return Err(DvbtError::TpsBchUncorrectable);
        }
        let mut info = [0u8; TPS_INFO_BITS];
        info.copy_from_slice(&work[..TPS_INFO_BITS]);
        return Ok((info, 1));
    }

    // Two-bit error locator: Lambda(x) = 1 + sigma1 * x + sigma2 * x^2.
    let sigma1 = s1;
    let sigma2 = gf7_div(s1_cu ^ s3, s1);
    let mut roots = [0usize; 2];
    let mut found = 0usize;

    let mut p = 0usize;
    while p < TPS_CODEWORD_BITS {
        let x_inv = if p == 0 { 1 } else { GF7_EXP[127 - p] };
        let x_inv2 = gf7_mul(x_inv, x_inv);
        let eval = 1 ^ gf7_mul(sigma1, x_inv) ^ gf7_mul(sigma2, x_inv2);
        if eval == 0 {
            if found >= 2 {
                return Err(DvbtError::TpsBchUncorrectable);
            }
            roots[found] = p;
            found += 1;
        }
        p += 1;
    }

    if found != 2 {
        return Err(DvbtError::TpsBchUncorrectable);
    }
    work[TPS_CODEWORD_BITS - 1 - roots[0]] ^= 1;
    work[TPS_CODEWORD_BITS - 1 - roots[1]] ^= 1;
    if bch_remainder(&work, TPS_CODEWORD_BITS) != 0 {
        return Err(DvbtError::TpsBchUncorrectable);
    }

    let mut info = [0u8; TPS_INFO_BITS];
    info.copy_from_slice(&work[..TPS_INFO_BITS]);
    Ok((info, 2))
}

/// Decoded DVB-T Transmission Parameter Signalling frame (`s1..s53`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TpsFrame {
    /// Frame number within the 4-frame super-frame (`0..=3`, bits `s23..s24`).
    pub frame_number: u8,
    /// Constellation modulation (`s25..s26`).
    pub constellation: Constellation,
    /// Hierarchy indicator (`s27..s29`).
    pub hierarchy: Hierarchy,
    /// High-priority (or non-hierarchical) inner code rate (`s30..s32`).
    pub hp_code_rate: CodeRate,
    /// Low-priority inner code rate (`s33..s35`; `R1_2` when non-hierarchical).
    pub lp_code_rate: CodeRate,
    /// Guard interval ratio (`s36..s37`).
    pub guard_interval: GuardInterval,
    /// Transmission FFT mode (`s38..s39`).
    pub mode: DvbtMode,
    /// Optional 8-bit half of Cell ID carried in `s40..s47` (MSB frames 0/2, LSB frames 1/3).
    pub cell_id_part: Option<u8>,
    /// Reserved / DVB-H signalling bits `s48..s53` (6 bits, `0` in baseline DVB-T).
    pub reserved_flags: u8,
}

impl TpsFrame {
    /// Construct a standard non-hierarchical TPS frame with optional 16-bit Cell ID.
    pub const fn new_non_hierarchical(
        frame_number: u8,
        constellation: Constellation,
        code_rate: CodeRate,
        guard_interval: GuardInterval,
        mode: DvbtMode,
        cell_id: Option<u16>,
    ) -> Self {
        let f = frame_number & 0x03;
        let cell_id_part = match cell_id {
            Some(id) => {
                if (f & 1) == 0 {
                    Some(((id >> 8) & 0xFF) as u8)
                } else {
                    Some((id & 0xFF) as u8)
                }
            }
            None => None,
        };
        Self {
            frame_number: f,
            constellation,
            hierarchy: Hierarchy::NonHierarchical,
            hp_code_rate: code_rate,
            lp_code_rate: CodeRate::R1_2,
            guard_interval,
            mode,
            cell_id_part,
            reserved_flags: 0,
        }
    }

    /// Encode this frame into 68 TPS bits (`s0..s67`, with `s0` = `ref_bit & 1`).
    pub fn encode(&self, ref_bit: u8) -> [u8; TPS_FRAME_BITS] {
        let mut bits = [0u8; TPS_FRAME_BITS];
        bits[0] = ref_bit & 1;

        let mut info = [0u8; TPS_INFO_BITS];
        let sync = if (self.frame_number & 1) == 0 { TPS_SYNC_EVEN } else { TPS_SYNC_ODD };
        write_bits(&mut info, 0, 16, sync as u32);
        let len_ind = if self.cell_id_part.is_some() {
            TPS_LEN_WITH_CELL_ID
        } else {
            TPS_LEN_NO_CELL_ID
        };
        write_bits(&mut info, 16, 6, len_ind as u32);
        write_bits(&mut info, 22, 2, (self.frame_number & 0x03) as u32);
        write_bits(&mut info, 24, 2, self.constellation.tps_bits() as u32);
        write_bits(&mut info, 26, 3, self.hierarchy.tps_bits() as u32);
        write_bits(&mut info, 29, 3, self.hp_code_rate.tps_bits() as u32);
        write_bits(&mut info, 32, 3, self.lp_code_rate.tps_bits() as u32);
        write_bits(&mut info, 35, 2, self.guard_interval.tps_bits() as u32);
        write_bits(&mut info, 37, 2, self.mode.tps_bits() as u32);
        write_bits(&mut info, 39, 8, self.cell_id_part.unwrap_or(0) as u32);
        write_bits(&mut info, 47, 6, (self.reserved_flags & 0x3F) as u32);

        let mut cw = [0u8; TPS_CODEWORD_BITS];
        bch_encode_67_53(&info, &mut cw);
        bits[1..].copy_from_slice(&cw);
        bits
    }

    /// Decode a 68-bit TPS frame (`s0..s67`), correcting up to 2 BCH errors in `s1..s67`.
    ///
    /// Returns `(TpsFrame, bch_errors_corrected)`.
    pub fn decode(bits: &[u8; TPS_FRAME_BITS]) -> DvbtResult<(Self, usize)> {
        let mut cw = [0u8; TPS_CODEWORD_BITS];
        cw.copy_from_slice(&bits[1..]);
        let (info, corrected) = bch_decode_67_53(&cw)?;

        let sync = read_bits(&info, 0, 16) as u16;
        let len_ind = read_bits(&info, 16, 6) as u8;
        let frame_number = read_bits(&info, 22, 2) as u8;

        let expected_sync = if (frame_number & 1) == 0 { TPS_SYNC_EVEN } else { TPS_SYNC_ODD };
        if sync != expected_sync {
            return Err(DvbtError::TpsSyncInvalid);
        }

        let cell_id_part = if len_ind == TPS_LEN_WITH_CELL_ID {
            Some(read_bits(&info, 39, 8) as u8)
        } else if len_ind == TPS_LEN_NO_CELL_ID {
            None
        } else {
            return Err(DvbtError::TpsSyncInvalid);
        };

        let constellation = Constellation::from_tps_bits(read_bits(&info, 24, 2) as u8)?;
        let hierarchy = Hierarchy::from_tps_bits(read_bits(&info, 26, 3) as u8)?;
        let hp_code_rate = CodeRate::from_tps_bits(read_bits(&info, 29, 3) as u8)?;
        let lp_code_rate = CodeRate::from_tps_bits(read_bits(&info, 32, 3) as u8)?;
        let guard_interval = GuardInterval::from_tps_bits(read_bits(&info, 35, 2) as u8);
        let mode = DvbtMode::from_tps_bits(read_bits(&info, 37, 2) as u8)?;
        let reserved_flags = (read_bits(&info, 47, 6) & 0x3F) as u8;

        Ok((
            Self {
                frame_number,
                constellation,
                hierarchy,
                hp_code_rate,
                lp_code_rate,
                guard_interval,
                mode,
                cell_id_part,
                reserved_flags,
            },
            corrected,
        ))
    }

    /// Combine the Cell ID halves from an even frame (MSB) and an odd frame (LSB).
    pub const fn combine_cell_id(even: &Self, odd: &Self) -> Option<u16> {
        match (even.cell_id_part, odd.cell_id_part) {
            (Some(msb), Some(lsb)) => Some(((msb as u16) << 8) | (lsb as u16)),
            _ => None,
        }
    }
}

/// Differentially encode `bits_68` (`s0` = reference bit `0`/`1`, `s1..s67` = payload) into
/// `DBPSK` symbols (`+1.0` or `-1.0`).
pub fn dbpsk_encode(bits_68: &[u8; TPS_FRAME_BITS], out: &mut [f32; TPS_FRAME_BITS]) {
    let mut phase = bits_68[0] & 1;
    out[0] = if phase == 0 { 1.0 } else { -1.0 };
    let mut i = 1;
    while i < TPS_FRAME_BITS {
        phase ^= bits_68[i] & 1;
        out[i] = if phase == 0 { 1.0 } else { -1.0 };
        i += 1;
    }
}

/// Coherently combine differential `DBPSK` decisions across all TPS carriers between
/// consecutive OFDM symbols (`prev` and `curr`).
///
/// Positive return value decodes as bit `0`, negative as bit `1`.
pub fn dbpsk_decode_carriers(prev: &[IqF32], curr: &[IqF32]) -> DvbtResult<u8> {
    if prev.is_empty() || prev.len() != curr.len() {
        return Err(DvbtError::InvalidArg);
    }
    let mut acc = 0.0f32;
    let mut i = 0;
    while i < prev.len() {
        // Re(conj(prev[i]) * curr[i]) = prev.i * curr.i + prev.q * curr.q.
        acc += prev[i].i * curr[i].i + prev[i].q * curr[i].q;
        i += 1;
    }
    Ok(if acc >= 0.0 { 0 } else { 1 })
}

#[inline]
fn write_bits(dst: &mut [u8], offset: usize, count: usize, value: u32) {
    let mut i = 0;
    while i < count {
        dst[offset + i] = ((value >> (count - 1 - i)) & 1) as u8;
        i += 1;
    }
}

#[inline]
fn read_bits(src: &[u8], offset: usize, count: usize) -> u32 {
    let mut acc = 0u32;
    let mut i = 0;
    while i < count {
        acc = (acc << 1) | ((src[offset + i] & 1) as u32);
        i += 1;
    }
    acc
}
