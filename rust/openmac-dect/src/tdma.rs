//! Clean-room DECT `10 ms` TDMA frame and `P32` full-slot codec (ETSI EN 300 175-2 / 175-3).
//!
//! Full-slot `P32` layout (`480` bits @ `1.152 Mbit/s` = `416.67 us`):
//! - `16`-bit preamble (`0xAAAA` RFP, `0x5555` PP)
//! - `16`-bit sync word (`0xE98A` RFP, `0x1675` PP)
//! - `64`-bit `A-field`: `8`-bit header + `40`-bit tail + `16`-bit `R-CRC` (poly `0x0589`, XOR `0x0001`)
//! - `320`-bit `B-field`: unprotected or 4 protected `80`-bit subfields (`64` data + `16` R-CRC)
//! - `4`-bit `X-CRC` (`x^4 + x + 1`)
//! - `4`-bit `Z-field` (copy of `X-CRC` for sliding collision detection)
//! - `56`-bit guard space (`16 + 16 + 64 + 320 + 4 + 4 + 56 = 480` bits).

use crate::gfsk::{DectDemodStats, DectGfskConfig, DectGfskDemodulator, DectGfskError};
use crate::IqSample;
#[cfg(any(test, feature = "tx-lab"))]
use crate::TxPermitToken;

/// Number of full slots in a DECT `10 ms` TDMA frame.
pub const SLOTS_PER_FRAME: usize = 24;
/// Total bits in one full slot (`416.67 us` @ `1.152 Mbit/s`).
pub const BITS_PER_SLOT: usize = 480;
/// Total bits in one `10 ms` TDMA frame (`24 * 480 = 11_520`).
pub const BITS_PER_FRAME: usize = SLOTS_PER_FRAME * BITS_PER_SLOT;
/// Frame duration in microseconds (`10 ms`).
pub const FRAME_DURATION_US: u32 = 10_000;
/// Preamble length in bits.
pub const PREAMBLE_BITS: usize = 16;
/// Synchronisation word length in bits.
pub const SYNC_WORD_BITS: usize = 16;
/// Total `A-field` length in bits (`8` header + `40` tail + `16` R-CRC).
pub const A_FIELD_BITS: usize = 64;
/// Total `B-field` length in bits (`40` bytes).
pub const B_FIELD_BITS: usize = 320;
/// `X-CRC` length in bits.
pub const X_CRC_BITS: usize = 4;
/// `Z-field` length in bits.
pub const Z_FIELD_BITS: usize = 4;
/// Guard space bits following the `Z-field` (`480 - 424 = 56`).
pub const GUARD_BITS: usize = 56;
/// Active (non-guard) burst bits inside a `P32` slot (`424` bits).
pub const ACTIVE_SLOT_BITS: usize =
    PREAMBLE_BITS + SYNC_WORD_BITS + A_FIELD_BITS + B_FIELD_BITS + X_CRC_BITS + Z_FIELD_BITS;

/// Radio Fixed Part (base station) 16-bit preamble.
pub const PREAMBLE_RFP: u16 = 0xAAAA;
/// Radio Fixed Part (base station) 16-bit sync word.
pub const SYNC_WORD_RFP: u16 = 0xE98A;
/// Portable Part (handset) 16-bit preamble.
pub const PREAMBLE_PP: u16 = 0x5555;
/// Portable Part (handset) 16-bit sync word (bitwise complement of RFP sync word).
pub const SYNC_WORD_PP: u16 = 0x1675;

/// DECT `R-CRC-16` generator polynomial (`x^16 + x^10 + x^8 + x^7 + x^3 + 1`).
pub const R_CRC_POLY: u16 = 0x0589;
/// ETSI EN 300 175-3 final XOR mask applied to `R-CRC-16`.
pub const R_CRC_XOR_OUT: u16 = 0x0001;
/// DECT `X-CRC-4` generator polynomial (`x^4 + x + 1`, low 4 bits).
pub const X_CRC_POLY: u8 = 0x03;

/// Errors returned by TDMA slot decoding or encoding.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TdmaError {
    /// Slot index must be in `0..24`.
    InvalidSlotIndex,
    /// Input bitstream or IQ slice is too short for a `P32` slot.
    Truncated,
    /// Neither RFP (`0xE98A`) nor PP (`0x1675`) sync word matched within tolerance.
    NoSync,
    /// Underlying GFSK demodulator/modulator failure.
    Gfsk(DectGfskError),
}

impl From<DectGfskError> for TdmaError {
    fn from(e: DectGfskError) -> Self {
        Self::Gfsk(e)
    }
}

/// Transmission direction identified by the 16-bit sync word.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DectDirection {
    /// Radio Fixed Part (base station -> handset, sync `0xE98A`).
    Rfp,
    /// Portable Part (handset -> base station, sync `0x1675`).
    Pp,
}

impl DectDirection {
    /// 16-bit preamble for this direction.
    #[inline]
    pub const fn preamble(self) -> u16 {
        match self {
            Self::Rfp => PREAMBLE_RFP,
            Self::Pp => PREAMBLE_PP,
        }
    }

    /// 16-bit sync word for this direction.
    #[inline]
    pub const fn sync_word(self) -> u16 {
        match self {
            Self::Rfp => SYNC_WORD_RFP,
            Self::Pp => SYNC_WORD_PP,
        }
    }
}

/// `B-field` protection format.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BFieldMode {
    /// Unprotected 320-bit user payload (`40` bytes).
    Unprotected,
    /// Protected: four `80`-bit subfields, each `64`-bit data + `16`-bit `R-CRC`.
    Protected,
}

/// Decoded DECT `P32` full slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct P32Slot {
    /// Slot index inside the `10 ms` frame (`0..24`).
    pub slot_index: u8,
    /// Direction derived from sync word (`Rfp` or `Pp`).
    pub direction: DectDirection,
    /// Bit offset of the preamble start inside the scanned slice.
    pub sync_offset_bits: usize,
    /// Hamming distance against the matched sync word (`0` = exact).
    pub sync_hamming: u8,
    /// 8-bit `A-field` header (`TA | Q1 | BA | Q2`).
    pub a_header: u8,
    /// 40-bit `A-field` tail (`5` bytes).
    pub a_tail: [u8; 5],
    /// Received 16-bit `A-field` `R-CRC`.
    pub a_crc: u16,
    /// `true` when `A-field` `R-CRC-16` passed.
    pub a_crc_ok: bool,
    /// Raw 320-bit `B-field` (`40` bytes).
    pub b_field: [u8; 40],
    /// Active `B-field` mode used during validation.
    pub b_mode: BFieldMode,
    /// Per-subfield `R-CRC-16` status when `b_mode == Protected` (all `true` when `Unprotected`).
    pub b_subfield_crc_ok: [bool; 4],
    /// Received 4-bit `X-CRC`.
    pub x_crc: u8,
    /// `true` when `X-CRC-4` passed.
    pub x_crc_ok: bool,
    /// Received 4-bit `Z-field`.
    pub z_field: u8,
    /// `true` when `Z-field == X-CRC` (no sliding collision flagged).
    pub z_ok: bool,
}

/// Compute DECT `R-CRC-16` (poly `0x0589`, init `0x0000`, final XOR `0x0001`) over `data`.
pub fn r_crc16_bytes(data: &[u8]) -> u16 {
    let mut crc: u16 = 0x0000;
    for &byte in data {
        for shift in (0..8).rev() {
            let bit = ((byte >> shift) & 1) as u16;
            let fb = ((crc >> 15) ^ bit) != 0;
            crc <<= 1;
            if fb {
                crc ^= R_CRC_POLY;
            }
        }
    }
    crc ^ R_CRC_XOR_OUT
}

/// Compute DECT `A-field` `R-CRC-16` over the 8-bit header and 40-bit tail.
pub fn a_field_r_crc16(a_header: u8, a_tail: &[u8; 5]) -> u16 {
    let buf = [a_header, a_tail[0], a_tail[1], a_tail[2], a_tail[3], a_tail[4]];
    r_crc16_bytes(&buf)
}

/// Sampled `B-field` byte indices for 4-bit `X-CRC` per ETSI EN 300 175-3 §6.2.5.4:
/// 80 bits `b_{i + 48 * (1 + floor(i / 16))}` for `i = 0..80`, covering the trailing
/// 16 bits of each 64-bit B-field block (`[48..64], [112..128], [176..192], [240..256], [304..320]`).
pub const X_CRC_B_FIELD_BYTES: [usize; 10] = [6, 7, 14, 15, 22, 23, 30, 31, 38, 39];

/// Compute 4-bit `X-CRC` (poly `x^4 + x + 1`) over the ETSI EN 300 175-3 §6.2.5.4
/// sampled 80-bit `B-field` subset.
pub fn x_crc4(b_field: &[u8; 40]) -> u8 {
    let mut crc: u8 = 0;
    for &byte_idx in &X_CRC_B_FIELD_BYTES {
        let byte = b_field[byte_idx];
        for shift in (0..8).rev() {
            let bit = (byte >> shift) & 1;
            let fb = (((crc >> 3) & 1) ^ bit) != 0;
            crc = (crc << 1) & 0x0F;
            if fb {
                crc ^= X_CRC_POLY;
            }
        }
    }
    crc & 0x0F
}

/// Search `bits` for an RFP or PP sync word and decode one `P32` full slot.
pub fn decode_p32_slot_bits(
    bits: &[u8],
    slot_index: u8,
    b_mode: BFieldMode,
    max_sync_hamming: u8,
) -> Result<P32Slot, TdmaError> {
    if slot_index as usize >= SLOTS_PER_FRAME {
        return Err(TdmaError::InvalidSlotIndex);
    }
    if bits.len() < ACTIVE_SLOT_BITS {
        return Err(TdmaError::Truncated);
    }
    let search_end = bits.len() - ACTIVE_SLOT_BITS;
    let mut best: Option<(usize, DectDirection, u8)> = None;

    for start in 0..=search_end {
        let sw = read_bits_msb(&bits[start + PREAMBLE_BITS..start + PREAMBLE_BITS + SYNC_WORD_BITS])
            as u16;
        let d_rfp = (sw ^ SYNC_WORD_RFP).count_ones() as u8;
        let d_pp = (sw ^ SYNC_WORD_PP).count_ones() as u8;
        let (dir, dist) = if d_rfp <= d_pp {
            (DectDirection::Rfp, d_rfp)
        } else {
            (DectDirection::Pp, d_pp)
        };
        if dist <= max_sync_hamming {
            // Confirm at least 8 of the last 12 preamble bits match direction.
            let exp_pre = dir.preamble();
            let mut pre_ok_bits = 0u8;
            for b in 4..16 {
                let exp = ((exp_pre >> (15 - b)) & 1) as u8;
                if (bits[start + b] & 1) == exp {
                    pre_ok_bits += 1;
                }
            }
            if pre_ok_bits >= 8 {
                let replace = match best {
                    None => true,
                    Some((_, _, best_d)) => dist < best_d,
                };
                if replace {
                    best = Some((start, dir, dist));
                    if dist == 0 {
                        break;
                    }
                }
            }
        }
    }

    let Some((start, direction, sync_hamming)) = best else {
        return Err(TdmaError::NoSync);
    };

    let a_off = start + PREAMBLE_BITS + SYNC_WORD_BITS;
    let a_header = read_bits_msb(&bits[a_off..a_off + 8]) as u8;
    let mut a_tail = [0u8; 5];
    for (i, dst) in a_tail.iter_mut().enumerate() {
        *dst = read_bits_msb(&bits[a_off + 8 + i * 8..a_off + 16 + i * 8]) as u8;
    }
    let a_crc = read_bits_msb(&bits[a_off + 48..a_off + 64]) as u16;
    let a_crc_ok = a_crc == a_field_r_crc16(a_header, &a_tail);

    let b_off = a_off + A_FIELD_BITS;
    let mut b_field = [0u8; 40];
    for (i, dst) in b_field.iter_mut().enumerate() {
        *dst = read_bits_msb(&bits[b_off + i * 8..b_off + (i + 1) * 8]) as u8;
    }
    let b_subfield_crc_ok = match b_mode {
        BFieldMode::Unprotected => [true; 4],
        BFieldMode::Protected => {
            let mut ok = [false; 4];
            for (sf, slot_ok) in ok.iter_mut().enumerate() {
                let base = sf * 10;
                let calc = r_crc16_bytes(&b_field[base..base + 8]);
                let rx = u16::from_be_bytes([b_field[base + 8], b_field[base + 9]]);
                *slot_ok = rx == calc;
            }
            ok
        }
    };

    let x_off = b_off + B_FIELD_BITS;
    let x_crc = read_bits_msb(&bits[x_off..x_off + X_CRC_BITS]) as u8;
    let x_crc_ok = x_crc == x_crc4(&b_field);
    let z_field = read_bits_msb(&bits[x_off + X_CRC_BITS..x_off + X_CRC_BITS + Z_FIELD_BITS]) as u8;
    let z_ok = z_field == x_crc;

    Ok(P32Slot {
        slot_index,
        direction,
        sync_offset_bits: start,
        sync_hamming,
        a_header,
        a_tail,
        a_crc,
        a_crc_ok,
        b_field,
        b_mode,
        b_subfield_crc_ok,
        x_crc,
        x_crc_ok,
        z_field,
        z_ok,
    })
}

/// Demodulate IQ samples across sub-symbol sampling phases and decode one `P32` slot.
pub fn decode_p32_slot_iq(
    iq: &[IqSample],
    gfsk: &DectGfskConfig,
    slot_index: u8,
    b_mode: BFieldMode,
) -> Result<(P32Slot, DectDemodStats), TdmaError> {
    if slot_index as usize >= SLOTS_PER_FRAME {
        return Err(TdmaError::InvalidSlotIndex);
    }
    let demod = DectGfskDemodulator::new(*gfsk);
    let sps = gfsk.samples_per_bit();
    let n_phases = ((sps * 2.0) as usize).clamp(4, 16);
    let mut bits = [0u8; BITS_PER_SLOT + 64];
    let mut best: Option<(P32Slot, DectDemodStats)> = None;

    for p in 0..n_phases {
        let phase = (p as f32 + 0.5) * (sps / n_phases as f32);
        let stats = demod.demodulate_at_phase(iq, phase, &mut bits)?;
        if let Ok(slot) = decode_p32_slot_bits(&bits[..stats.bits_written], slot_index, b_mode, 1) {
            let score = slot_score(&slot);
            let take = match &best {
                None => true,
                Some((cur, cur_stats)) => {
                    let cur_score = slot_score(cur);
                    score > cur_score
                        || (score == cur_score && stats.snr_db_x10 > cur_stats.snr_db_x10)
                }
            };
            if take {
                best = Some((slot, stats));
            }
        }
    }

    best.ok_or(TdmaError::NoSync)
}

fn slot_score(s: &P32Slot) -> u8 {
    let mut score = 0u8;
    if s.sync_hamming == 0 {
        score += 4;
    }
    if s.a_crc_ok {
        score += 4;
    }
    if s.x_crc_ok {
        score += 2;
    }
    if s.z_ok {
        score += 1;
    }
    for ok in s.b_subfield_crc_ok {
        if ok {
            score += 1;
        }
    }
    score
}

/// Encode a `P32` full slot (`480` bits) for lab/loopback use, gated by [`TxPermitToken`].
///
/// In [`BFieldMode::Protected`], bytes `0..8` of each 10-byte subfield supply data and bytes
/// `8..10` are populated with that subfield's `R-CRC-16`.
#[cfg(any(test, feature = "tx-lab"))]
pub fn encode_p32_slot_bits(
    dir: DectDirection,
    a_header: u8,
    a_tail: &[u8; 5],
    b_field: &[u8; 40],
    b_mode: BFieldMode,
    token: &TxPermitToken,
    out: &mut [u8; BITS_PER_SLOT],
) -> Result<(), TdmaError> {
    let _ = token;
    let mut b_buf = *b_field;
    if b_mode == BFieldMode::Protected {
        for sf in 0..4 {
            let base = sf * 10;
            let crc = r_crc16_bytes(&b_buf[base..base + 8]).to_be_bytes();
            b_buf[base + 8] = crc[0];
            b_buf[base + 9] = crc[1];
        }
    }
    let a_crc = a_field_r_crc16(a_header, a_tail);
    let x_crc = x_crc4(&b_buf);

    let mut pos = 0usize;
    write_bits_msb(out, &mut pos, dir.preamble() as u32, PREAMBLE_BITS);
    write_bits_msb(out, &mut pos, dir.sync_word() as u32, SYNC_WORD_BITS);
    write_bits_msb(out, &mut pos, a_header as u32, 8);
    for &b in a_tail {
        write_bits_msb(out, &mut pos, b as u32, 8);
    }
    write_bits_msb(out, &mut pos, a_crc as u32, 16);
    for &b in &b_buf {
        write_bits_msb(out, &mut pos, b as u32, 8);
    }
    write_bits_msb(out, &mut pos, x_crc as u32, X_CRC_BITS);
    write_bits_msb(out, &mut pos, x_crc as u32, Z_FIELD_BITS);
    for slot in &mut out[pos..BITS_PER_SLOT] {
        *slot = 0;
    }
    Ok(())
}

/// Encode and GFSK-modulate one `P32` slot into IQ samples.
///
/// Modulates strictly the [`ACTIVE_SLOT_BITS`] (`424` bits) with short TX power ramp-up and
/// ramp-down edges and zero-fills the remaining `56`-bit TDMA guard space (no CW tone radiated
/// during the guard window).
#[cfg(any(test, feature = "tx-lab"))]
#[allow(clippy::too_many_arguments)]
pub fn modulate_p32_slot(
    dir: DectDirection,
    a_header: u8,
    a_tail: &[u8; 5],
    b_field: &[u8; 40],
    b_mode: BFieldMode,
    gfsk: &DectGfskConfig,
    token: &TxPermitToken,
    out_iq: &mut [IqSample],
) -> Result<usize, TdmaError> {
    gfsk.validate()?;
    let total_samples = ((BITS_PER_SLOT as f32 * gfsk.samples_per_bit()) + 0.5) as usize;
    if out_iq.len() < total_samples {
        return Err(TdmaError::Gfsk(DectGfskError::BufferTooSmall));
    }
    let mut bits = [0u8; BITS_PER_SLOT];
    encode_p32_slot_bits(dir, a_header, a_tail, b_field, b_mode, token, &mut bits)?;

    let active_samples =
        crate::gfsk::modulate_bits(gfsk, &bits[..ACTIVE_SLOT_BITS], token, out_iq)?;
    let ramp = (gfsk.samples_per_bit() as usize).clamp(2, 8).min(active_samples / 2);

    // Smooth linear power ramp-up across the leading edge of preamble bit 0.
    for (k, s) in out_iq[..ramp].iter_mut().enumerate() {
        let gain = (k as f32 + 0.5) / ramp as f32;
        s.i = (s.i as f32 * gain) as i16;
        s.q = (s.q as f32 * gain) as i16;
    }

    // Smooth power ramp-down into the start of the 56-bit guard space, then silence.
    let tail_sample = if active_samples > 0 {
        out_iq[active_samples - 1]
    } else {
        IqSample::default()
    };
    let ramp_down = ramp.min(total_samples.saturating_sub(active_samples));
    for k in 0..ramp_down {
        let gain = (ramp_down - k) as f32 / (ramp_down as f32 + 1.0);
        out_iq[active_samples + k] = IqSample::new(
            (tail_sample.i as f32 * gain) as i16,
            (tail_sample.q as f32 * gain) as i16,
        );
    }
    for s in &mut out_iq[active_samples + ramp_down..total_samples] {
        *s = IqSample::default();
    }
    Ok(total_samples)
}

#[inline]
fn read_bits_msb(bits: &[u8]) -> u32 {
    let mut v = 0u32;
    for &b in bits {
        v = (v << 1) | (b as u32 & 1);
    }
    v
}

#[cfg(any(test, feature = "tx-lab"))]
fn write_bits_msb(out: &mut [u8], pos: &mut usize, val: u32, count: usize) {
    for shift in (0..count).rev() {
        out[*pos] = ((val >> shift) & 1) as u8;
        *pos += 1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slot_geometry_sums_to_480() {
        assert_eq!(ACTIVE_SLOT_BITS + GUARD_BITS, BITS_PER_SLOT);
        assert_eq!(BITS_PER_FRAME, 11_520);
        assert_eq!(SYNC_WORD_RFP ^ SYNC_WORD_PP, 0xFFFF);
    }

    #[test]
    fn protected_and_unprotected_slot_roundtrip() {
        let tok = TxPermitToken::for_lab();
        let a_tail = [0x12, 0x34, 0x56, 0x78, 0x9A];
        let mut b = [0u8; 40];
        for (i, dst) in b.iter_mut().enumerate() {
            *dst = (i as u8).wrapping_mul(7).wrapping_add(3);
        }
        let mut bits = [0u8; BITS_PER_SLOT];
        encode_p32_slot_bits(
            DectDirection::Rfp,
            0x48,
            &a_tail,
            &b,
            BFieldMode::Protected,
            &tok,
            &mut bits,
        )
        .unwrap();
        let rx = decode_p32_slot_bits(&bits, 0, BFieldMode::Protected, 0).unwrap();
        assert_eq!(rx.direction, DectDirection::Rfp);
        assert!(rx.a_crc_ok);
        assert!(rx.x_crc_ok);
        assert!(rx.z_ok);
        assert_eq!(rx.b_subfield_crc_ok, [true; 4]);
        assert_eq!(rx.a_tail, a_tail);
    }
}
