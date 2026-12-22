//! 3GPP TS 36.211 §6.11 Primary and Secondary Synchronisation Signals (`PSS`/`SSS`) for TDD
//! Frame Structure Type 2 (`1.4 MHz` / `6 PRB` and general `N_RB^DL >= 6`).
//!
//! Placement (Normal CP):
//! - **SSS**: `SF 0` (`is_sf5 = false`) and `SF 5` (`is_sf5 = true`), **symbol `13`** (slot `1` /
//!   `11`, sym `6`), central `62` active subcarriers + `10` guard nulls (`72` SCs).
//! - **PSS**: `SF 1` and `SF 6` (`DwPTS`), **symbol `2`** (slot `2` / `12`, sym `2`), central
//!   `62` active subcarriers + `10` guard nulls (`72` SCs).

use crate::phy::crs::generate_crs_symbols;
use crate::phy::fft::{ofdm_mod_symbol, CyclicPrefix, N_SC_RB};
use crate::phy::math::{sin_cos_f32, Complex32, PI};
use crate::phy::pbch::{encode_pbch_subframe0, Mib, PBCH_PRB};
use crate::{LteError, LteResult};

/// Number of active subcarriers in PSS and SSS (`62`, centred within `72` SCs).
pub const SYNC_ACTIVE_SCS: usize = 62;
/// Zadoff-Chu root indices for `N_ID^(2) = 0, 1, 2` (3GPP TS 36.211 Table 6.11.1.1-1).
pub const PSS_ROOTS: [usize; 3] = [25, 29, 34];

/// Generates the 62-subcarrier frequency-domain PSS sequence for `nid2` (`0..=2`)
/// per 3GPP TS 36.211 §6.11.1.1.
pub fn generate_pss_freq(nid2: u8) -> LteResult<[Complex32; SYNC_ACTIVE_SCS]> {
    let u = *PSS_ROOTS.get(nid2 as usize).ok_or(LteError::InvalidArg)? as f32;
    let mut out = [Complex32::ZERO; SYNC_ACTIVE_SCS];
    for n in 0..SYNC_ACTIVE_SCS {
        let phase = if n <= 30 {
            -PI * u * ((n * (n + 1)) as f32) / 63.0
        } else {
            -PI * u * (((n + 1) * (n + 2)) as f32) / 63.0
        };
        let (s, c) = sin_cos_f32(phase);
        out[n] = Complex32::new(c, s);
    }
    Ok(out)
}

/// Computes `(m0, m1)` from `N_ID^(1)` (`0..=167`) per 3GPP TS 36.211 §6.11.2.1.
pub fn sss_m0_m1(nid1: u16) -> LteResult<(usize, usize)> {
    if nid1 > 167 {
        return Err(LteError::InvalidArg);
    }
    let q_prime = (nid1 / 30) as usize;
    let q = (nid1 as usize + q_prime * (q_prime + 1) / 2) / 30;
    let m_prime = nid1 as usize + q * (q + 1) / 2;
    let m0 = m_prime % 31;
    let m1 = (m0 + (m_prime / 31) + 1) % 31;
    Ok((m0, m1))
}

/// Generates the 62-subcarrier frequency-domain SSS sequence for `(nid1, nid2, is_sf5)`
/// per 3GPP TS 36.211 §6.11.2.1.
pub fn generate_sss_freq(
    nid1: u16,
    nid2: u8,
    is_sf5: bool,
) -> LteResult<[Complex32; SYNC_ACTIVE_SCS]> {
    if nid2 > 2 {
        return Err(LteError::InvalidArg);
    }
    let (m0, m1) = sss_m0_m1(nid1)?;

    let mut s_tilde = [0i8; 31];
    let mut sx = [0u8; 31];
    sx[4] = 1;
    for i in 0..26 {
        sx[i + 5] = (sx[i + 2] + sx[i]) & 1;
    }
    for i in 0..31 {
        s_tilde[i] = 1 - 2 * (sx[i] as i8);
    }

    let mut c_tilde = [0i8; 31];
    let mut cx = [0u8; 31];
    cx[4] = 1;
    for i in 0..26 {
        cx[i + 5] = (cx[i + 3] + cx[i]) & 1;
    }
    for i in 0..31 {
        c_tilde[i] = 1 - 2 * (cx[i] as i8);
    }

    let mut z_tilde = [0i8; 31];
    let mut zx = [0u8; 31];
    zx[4] = 1;
    for i in 0..26 {
        zx[i + 5] = (zx[i + 4] + zx[i + 2] + zx[i + 1] + zx[i]) & 1;
    }
    for i in 0..31 {
        z_tilde[i] = 1 - 2 * (zx[i] as i8);
    }

    let mut out = [Complex32::ZERO; SYNC_ACTIVE_SCS];
    let nid2_u = nid2 as usize;
    for n in 0..31 {
        let s0 = s_tilde[(n + m0) % 31] as f32;
        let s1 = s_tilde[(n + m1) % 31] as f32;
        let c0 = c_tilde[(n + nid2_u) % 31] as f32;
        let c1 = c_tilde[(n + nid2_u + 3) % 31] as f32;
        let z0 = z_tilde[(n + (m0 % 8)) % 31] as f32;
        let z1 = z_tilde[(n + (m1 % 8)) % 31] as f32;
        if !is_sf5 {
            out[2 * n] = Complex32::new(s0 * c0, 0.0);
            out[2 * n + 1] = Complex32::new(s1 * c1 * z0, 0.0);
        } else {
            out[2 * n] = Complex32::new(s1 * c0, 0.0);
            out[2 * n + 1] = Complex32::new(s0 * c1 * z1, 0.0);
        }
    }
    Ok(out)
}

/// Injects TDD SSS (SF 0/5 sym 13) or TDD PSS (SF 1/6 DwPTS sym 2) into the central 6 PRBs
/// of a `[n_syms][n_rb_dl * 12]` frequency-domain resource grid.
pub fn inject_tdd_sync_into_grid(
    grid: &mut [Complex32],
    n_rb_dl: usize,
    pci: u16,
    subframe: u8,
    cp: CyclicPrefix,
) -> LteResult<()> {
    if n_rb_dl < PBCH_PRB || pci > 503 || subframe > 9 {
        return Err(LteError::InvalidArg);
    }
    let n_sc = n_rb_dl * N_SC_RB;
    let center_start = (n_sc - 72) / 2;
    let nid1 = pci / 3;
    let nid2 = (pci % 3) as u8;
    let n_sym_sf = cp.symbols_per_subframe();

    match subframe {
        0 | 5 => {
            let sym = n_sym_sf - 1;
            let row = sym * n_sc;
            if grid.len() < row + n_sc {
                return Err(LteError::BufferTooSmall);
            }
            // Zero guard subcarriers around the 62 active SCs.
            for k in 0..72 {
                grid[row + center_start + k] = Complex32::ZERO;
            }
            let sss = generate_sss_freq(nid1, nid2, subframe == 5)?;
            for (i, &v) in sss.iter().enumerate() {
                grid[row + center_start + 5 + i] = v;
            }
        }
        1 | 6 => {
            let sym = 2usize;
            let row = sym * n_sc;
            if grid.len() < row + n_sc {
                return Err(LteError::BufferTooSmall);
            }
            for k in 0..72 {
                grid[row + center_start + k] = Complex32::ZERO;
            }
            let pss = generate_pss_freq(nid2)?;
            for (i, &v) in pss.iter().enumerate() {
                grid[row + center_start + 5 + i] = v;
            }
        }
        _ => {}
    }
    Ok(())
}

/// Encodes a `1.4 MHz` (`6 PRB`) TDD `SF 0` carrying PBCH/MIB and (when `is_tdd == true`)
/// moves SSS to symbol `13` leaving `slot 0` symbols `5, 6` free for data/CRS.
pub fn encode_pbch_subframe0_duplex(
    mib: &Mib,
    pci: u16,
    cp: CyclicPrefix,
    is_tdd: bool,
    out_tx_port0: &mut [Complex32],
    out_tx_port1: Option<&mut [Complex32]>,
) -> LteResult<()> {
    encode_pbch_subframe0(mib, pci, cp, out_tx_port0, out_tx_port1)?;
    if !is_tdd {
        return Ok(());
    }
    let n_sc = PBCH_PRB * N_SC_RB;
    let n_fft = 128usize;
    let n_sym_slot = cp.symbols_per_slot();
    let sym_idx = cp.symbols_per_subframe() - 1;
    let mut sss_row = [Complex32::ZERO; 72];
    let sss = generate_sss_freq(pci / 3, (pci % 3) as u8, false)?;
    for (i, &v) in sss.iter().enumerate() {
        sss_row[5 + i] = v;
    }
    // Overwrite symbol 13 (slot 1 sym 6) in the time-domain buffer.
    let mut off = 0usize;
    for s in 0..sym_idx {
        off += cp.cp_len(n_fft, s % n_sym_slot) + n_fft;
    }
    let cp_len = cp.cp_len(n_fft, sym_idx % n_sym_slot);
    let mut fft_work = [Complex32::ZERO; 128];
    let sym_len = cp_len + n_fft;
    if off + sym_len > out_tx_port0.len() {
        return Err(LteError::BufferTooSmall);
    }
    ofdm_mod_symbol(
        &sss_row[..n_sc],
        cp_len,
        PBCH_PRB,
        &mut fft_work,
        &mut out_tx_port0[off..off + sym_len],
    )?;
    Ok(())
}

/// Encodes a `6 PRB` TDD Special Subframe `DwPTS` (`SF 1` or `SF 6`, SSP `0`: `3` symbols =
/// `412` samples at `1.92 MS/s`), placing Port-0 CRS on symbol `0` and TDD PSS on symbol `2`.
///
/// Symbols `0..=1` may be overwritten later by the `DwPTS` control late-patch (`A2`).
pub fn encode_tdd_special_subframe(
    pci: u16,
    subframe: u8,
    cp: CyclicPrefix,
    ctrl_grid_sym01: Option<&[Complex32; 2 * 72]>,
    out_samples: &mut [Complex32; 412],
) -> LteResult<()> {
    if pci > 503 || (subframe != 1 && subframe != 6) || cp != CyclicPrefix::Normal {
        return Err(LteError::InvalidArg);
    }
    let n_sc = PBCH_PRB * N_SC_RB;
    let mut grid = [Complex32::ZERO; 3 * 72];
    if let Some(ctrl) = ctrl_grid_sym01 {
        grid[..2 * n_sc].copy_from_slice(ctrl);
    } else {
        // CRS-only safe fallback on symbol 0 (Port 0).
        let mut crs_buf = [Complex32::ZERO; 2 * PBCH_PRB];
        generate_crs_symbols(pci, subframe * 2, 0, cp, PBCH_PRB, &mut crs_buf)?;
        let v_shift = (pci % 6) as usize;
        for m in 0..(2 * PBCH_PRB) {
            let k = 6 * m + v_shift;
            if k < n_sc {
                grid[k] = crs_buf[m];
            }
        }
    }
    // TDD PSS on symbol 2.
    let pss = generate_pss_freq((pci % 3) as u8)?;
    for (i, &v) in pss.iter().enumerate() {
        grid[2 * n_sc + 5 + i] = v;
    }

    let mut fft_work = [Complex32::ZERO; 128];
    let mut off = 0usize;
    for sym in 0..3usize {
        let cp_len = cp.cp_len(128, sym);
        let sym_len = cp_len + 128;
        ofdm_mod_symbol(
            &grid[sym * n_sc..(sym + 1) * n_sc],
            cp_len,
            PBCH_PRB,
            &mut fft_work,
            &mut out_samples[off..off + sym_len],
        )?;
        off += sym_len;
    }
    debug_assert_eq!(off, 412);
    Ok(())
}
