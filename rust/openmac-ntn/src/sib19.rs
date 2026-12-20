//! Clean-room 3GPP Rel-17 `SIB19` (`NTN-Config-r17`) ASN.1 UPER codec.
//!
//! Uses plain fixed-size structs with zero external crate dependencies so `openmac-lte`
//! or firmware callers can integrate directly without heap allocation.
//!
//! Quantisation scales follow 3GPP TS 38.331 Rel-17:
//! - `PositionStateVector-r17`: `INTEGER (-33554432..33554431)` x `1.3 m`
//! - `VelocityStateVector-r17`: `INTEGER (-131072..131071)` x `0.06 m/s`
//! - `ta-Common-r17`: `INTEGER (0..66820800)` x `4.072e-3 us`
//! - `ta-CommonDrift-r17`: `INTEGER (-257303..257303)` x `0.2` (`1e-3 us/s` = `ns/s` = `ppb/s`)
//! - `cellSpecificKoffset-r17`: `INTEGER (1..1023)` slots at `15 kHz` SCS (`1 ms` each)
//! - `kmac-r17`: `INTEGER (1..512)` slots at `15 kHz` SCS (`1 ms` each)

use crate::error::{NtnError, NtnResult};
use crate::math::round_i64;
use crate::orbit::{compute_link_geometry, propagate_ecef_state, EcefState, GeodeticPos, LinkGeometry, Vec3};

/// TS 38.331 `PositionStateVector-r17` bounds and step size (`1.3 m`).
pub const EPHEM_POS_MIN: i32 = -33_554_432;
pub const EPHEM_POS_MAX: i32 = 33_554_431;
pub const EPHEM_POS_STEP_M: f64 = 1.3;

/// TS 38.331 `VelocityStateVector-r17` bounds and step size (`0.06 m/s`).
pub const EPHEM_VEL_MIN: i32 = -131_072;
pub const EPHEM_VEL_MAX: i32 = 131_071;
pub const EPHEM_VEL_STEP_M_S: f64 = 0.06;

/// TS 38.331 `ta-Common-r17` bounds and step size (`4.072e-3 us`).
pub const TA_COMMON_MAX_RAW: u32 = 66_820_800;
pub const TA_COMMON_STEP_US: f64 = 4.072e-3;

/// TS 38.331 `ta-CommonDrift-r17` bounds and step size (`0.2 ns/s` = `0.2 ppb/s`).
pub const TA_DRIFT_MIN_RAW: i32 = -257_303;
pub const TA_DRIFT_MAX_RAW: i32 = 257_303;
pub const TA_DRIFT_STEP_PPB_S: f64 = 0.2;

/// TS 38.331 `cellSpecificKoffset-r17` and `kmac-r17` bounds.
pub const K_OFFSET_MIN: u16 = 1;
pub const K_OFFSET_MAX: u16 = 1023;
pub const K_MAC_MIN: u16 = 1;
pub const K_MAC_MAX: u16 = 512;

/// Bit-level unaligned packed encoding (UPER) writer backed by a caller slice.
pub struct UperWriter<'a> {
    buf: &'a mut [u8],
    bit_pos: usize,
}

impl<'a> UperWriter<'a> {
    #[inline]
    pub fn new(buf: &'a mut [u8]) -> Self {
        buf.fill(0);
        Self { buf, bit_pos: 0 }
    }

    /// Total bits written so far.
    #[inline]
    pub fn bits_written(&self) -> usize {
        self.bit_pos
    }

    /// Total whole bytes occupied (rounded up to octet boundary).
    #[inline]
    pub fn bytes_written(&self) -> usize {
        self.bit_pos.div_ceil(8)
    }

    /// Write a single bit (`bool`).
    #[inline]
    pub fn write_bool(&mut self, value: bool) -> NtnResult<()> {
        self.write_bits(u64::from(value), 1)
    }

    /// Write the lowest `num_bits` (`0..=64`) MSB-first.
    pub fn write_bits(&mut self, value: u64, num_bits: usize) -> NtnResult<()> {
        if num_bits > 64 {
            return Err(NtnError::InvalidConfig);
        }
        let needed_bytes = (self.bit_pos + num_bits).div_ceil(8);
        if needed_bytes > self.buf.len() {
            return Err(NtnError::BufferTooSmall);
        }
        for i in (0..num_bits).rev() {
            let bit = ((value >> i) & 1) as u8;
            let byte_idx = self.bit_pos >> 3;
            let shift = 7 - (self.bit_pos & 7);
            self.buf[byte_idx] |= bit << shift;
            self.bit_pos += 1;
        }
        Ok(())
    }

    /// Write a constrained unsigned integer in `min..=max` using minimal UPER bit-width.
    pub fn write_constrained_u64(&mut self, value: u64, min: u64, max: u64) -> NtnResult<()> {
        if value < min || value > max || min > max {
            return Err(NtnError::InvalidRange);
        }
        let range = max - min;
        if range == 0 {
            return Ok(());
        }
        let bits = 64 - range.leading_zeros() as usize;
        self.write_bits(value - min, bits)
    }

    /// Write a constrained signed integer in `min..=max`.
    pub fn write_constrained_i64(&mut self, value: i64, min: i64, max: i64) -> NtnResult<()> {
        if value < min || value > max || min > max {
            return Err(NtnError::InvalidRange);
        }
        let range = (max as i128 - min as i128) as u64;
        if range == 0 {
            return Ok(());
        }
        let offset = (value as i128 - min as i128) as u64;
        let bits = 64 - range.leading_zeros() as usize;
        self.write_bits(offset, bits)
    }
}

/// Bit-level unaligned packed encoding (UPER) reader backed by a caller slice.
pub struct UperReader<'a> {
    buf: &'a [u8],
    bit_pos: usize,
}

impl<'a> UperReader<'a> {
    #[inline]
    pub fn new(buf: &'a [u8]) -> Self {
        Self { buf, bit_pos: 0 }
    }

    /// Total bits consumed so far.
    #[inline]
    pub fn bits_read(&self) -> usize {
        self.bit_pos
    }

    /// Read a single bit as `bool`.
    #[inline]
    pub fn read_bool(&mut self) -> NtnResult<bool> {
        Ok(self.read_bits(1)? != 0)
    }

    /// Read `num_bits` (`0..=64`) MSB-first.
    pub fn read_bits(&mut self, num_bits: usize) -> NtnResult<u64> {
        if num_bits > 64 {
            return Err(NtnError::InvalidConfig);
        }
        if self.bit_pos + num_bits > self.buf.len() * 8 {
            return Err(NtnError::BitStreamEof);
        }
        let mut out = 0u64;
        for _ in 0..num_bits {
            let byte_idx = self.bit_pos >> 3;
            let shift = 7 - (self.bit_pos & 7);
            let bit = ((self.buf[byte_idx] >> shift) & 1) as u64;
            out = (out << 1) | bit;
            self.bit_pos += 1;
        }
        Ok(out)
    }

    /// Read a constrained unsigned integer in `min..=max` and check bounds.
    pub fn read_constrained_u64(&mut self, min: u64, max: u64) -> NtnResult<u64> {
        if min > max {
            return Err(NtnError::InvalidConfig);
        }
        let range = max - min;
        if range == 0 {
            return Ok(min);
        }
        let bits = 64 - range.leading_zeros() as usize;
        let offset = self.read_bits(bits)?;
        if offset > range {
            return Err(NtnError::InvalidSib19);
        }
        Ok(min + offset)
    }

    /// Read a constrained signed integer in `min..=max` and check bounds.
    pub fn read_constrained_i64(&mut self, min: i64, max: i64) -> NtnResult<i64> {
        if min > max {
            return Err(NtnError::InvalidConfig);
        }
        let range = (max as i128 - min as i128) as u64;
        if range == 0 {
            return Ok(min);
        }
        let bits = 64 - range.leading_zeros() as usize;
        let offset = self.read_bits(bits)?;
        if offset > range {
            return Err(NtnError::InvalidSib19);
        }
        Ok((min as i128 + offset as i128) as i64)
    }
}

/// TS 38.331 `EpochTime-r17` (`sfn-r17` 0..1023, `subFrameNumber-r17` 0..9).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EpochTime {
    pub sfn: u16,
    pub subframe: u8,
}

impl EpochTime {
    pub fn new(sfn: u16, subframe: u8) -> NtnResult<Self> {
        if sfn > 1023 || subframe > 9 {
            return Err(NtnError::InvalidRange);
        }
        Ok(Self { sfn, subframe })
    }
}

/// TS 38.331 `ntn-UlSyncValidityDuration-r17` enumerated durations in seconds (`T430`).
pub const UL_SYNC_VALIDITY_SECONDS: [u16; 16] = [
    5, 10, 15, 20, 25, 30, 35, 40, 45, 50, 55, 60, 120, 180, 240, 900,
];

fn validity_to_enum_idx(seconds: u16) -> NtnResult<u64> {
    for (idx, &val) in UL_SYNC_VALIDITY_SECONDS.iter().enumerate() {
        if val == seconds {
            return Ok(idx as u64);
        }
    }
    Err(NtnError::InvalidRange)
}

/// Link antenna polarisation per TS 38.331 `Polarization-r17`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Polarization {
    Rhcp = 0,
    Lhcp = 1,
    Linear = 2,
}

impl Polarization {
    fn from_code(code: u64) -> NtnResult<Self> {
        match code {
            0 => Ok(Self::Rhcp),
            1 => Ok(Self::Lhcp),
            2 => Ok(Self::Linear),
            _ => Err(NtnError::InvalidSib19),
        }
    }
}

/// Optional downlink and uplink polarisation configuration.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PolarizationInfo {
    pub dl: Option<Polarization>,
    pub ul: Option<Polarization>,
}

/// TS 38.331 `EphemerisInfo-r17` ECEF state vector in quantised integer units
/// (`1.3 m` position step, `0.06 m/s` velocity step).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Sib19Ephemeris {
    pub position_x: i32,
    pub position_y: i32,
    pub position_z: i32,
    pub velocity_vx: i32,
    pub velocity_vy: i32,
    pub velocity_vz: i32,
}

impl Sib19Ephemeris {
    /// Quantise a floating-point ECEF state vector into TS 38.331 integer units.
    pub fn from_ecef_state(state: &EcefState) -> NtnResult<Self> {
        let q_pos = |m: f64| -> NtnResult<i32> {
            let v = round_i64(m / EPHEM_POS_STEP_M);
            if !(EPHEM_POS_MIN as i64..=EPHEM_POS_MAX as i64).contains(&v) {
                return Err(NtnError::InvalidRange);
            }
            Ok(v as i32)
        };
        let q_vel = |mps: f64| -> NtnResult<i32> {
            let v = round_i64(mps / EPHEM_VEL_STEP_M_S);
            if !(EPHEM_VEL_MIN as i64..=EPHEM_VEL_MAX as i64).contains(&v) {
                return Err(NtnError::InvalidRange);
            }
            Ok(v as i32)
        };
        Ok(Self {
            position_x: q_pos(state.pos_m.x)?,
            position_y: q_pos(state.pos_m.y)?,
            position_z: q_pos(state.pos_m.z)?,
            velocity_vx: q_vel(state.vel_m_s.x)?,
            velocity_vy: q_vel(state.vel_m_s.y)?,
            velocity_vz: q_vel(state.vel_m_s.z)?,
        })
    }

    /// Reconstruct the ECEF state vector in metres and metres per second.
    #[inline]
    pub fn to_ecef_state(&self) -> EcefState {
        EcefState {
            pos_m: Vec3::new(
                self.position_x as f64 * EPHEM_POS_STEP_M,
                self.position_y as f64 * EPHEM_POS_STEP_M,
                self.position_z as f64 * EPHEM_POS_STEP_M,
            ),
            vel_m_s: Vec3::new(
                self.velocity_vx as f64 * EPHEM_VEL_STEP_M_S,
                self.velocity_vy as f64 * EPHEM_VEL_STEP_M_S,
                self.velocity_vz as f64 * EPHEM_VEL_STEP_M_S,
            ),
        }
    }

    /// Validate that all quantised components fit TS 38.331 ranges.
    pub fn validate(&self) -> NtnResult<()> {
        for &p in &[self.position_x, self.position_y, self.position_z] {
            if !(EPHEM_POS_MIN..=EPHEM_POS_MAX).contains(&p) {
                return Err(NtnError::InvalidRange);
            }
        }
        for &v in &[self.velocity_vx, self.velocity_vy, self.velocity_vz] {
            if !(EPHEM_VEL_MIN..=EPHEM_VEL_MAX).contains(&v) {
                return Err(NtnError::InvalidRange);
            }
        }
        Ok(())
    }
}

/// Decoded 3GPP Rel-17 `SIB19` (`NTN-Config-r17`) payload.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Sib19 {
    /// Reference SFN and subframe for ephemeris and TA parameters.
    pub epoch_time: Option<EpochTime>,
    /// `T430` uplink synchronisation validity duration in seconds (`5..=900` enum).
    pub ntn_ul_sync_validity_duration_s: u16,
    /// Scheduling offset `K_offset` in milliseconds (equals `cell_specific_koffset` at `15 kHz` SCS).
    pub k_offset_ms: u16,
    /// Optional `K_mac` feeder-link offset in milliseconds (`1..=512`).
    pub k_mac_ms: Option<u16>,
    /// Quantised ECEF satellite ephemeris state vector.
    pub ephemeris_ecef: Option<Sib19Ephemeris>,
    /// Common Timing Advance (`ta-Common-r17`) in microseconds.
    pub ta_common_us: f64,
    /// Common Timing Advance drift (`ta-CommonDrift-r17`) in `ns/s` (`ppb/s`).
    pub ta_common_drift_ppb_s: f64,
    /// TS 38.331 `cellSpecificKoffset-r17` (`1..=1023` slots at `15 kHz` SCS).
    pub cell_specific_koffset: u16,
    /// Optional downlink / uplink polarisation metadata.
    pub polarization_info: Option<PolarizationInfo>,
}

impl Sib19 {
    /// Convert `ta_common_us` to the TS 38.331 raw integer (`0..=66_820_800`).
    pub fn ta_common_raw(&self) -> NtnResult<u32> {
        if !self.ta_common_us.is_finite() || self.ta_common_us < 0.0 {
            return Err(NtnError::InvalidRange);
        }
        let raw = round_i64(self.ta_common_us / TA_COMMON_STEP_US);
        if !(0..=TA_COMMON_MAX_RAW as i64).contains(&raw) {
            return Err(NtnError::InvalidRange);
        }
        Ok(raw as u32)
    }

    /// Convert `ta_common_drift_ppb_s` to the TS 38.331 raw integer (`-257_303..=257_303`).
    pub fn ta_common_drift_raw(&self) -> NtnResult<i32> {
        if !self.ta_common_drift_ppb_s.is_finite() {
            return Err(NtnError::InvalidRange);
        }
        let raw = round_i64(self.ta_common_drift_ppb_s / TA_DRIFT_STEP_PPB_S);
        if !(TA_DRIFT_MIN_RAW as i64..=TA_DRIFT_MAX_RAW as i64).contains(&raw) {
            return Err(NtnError::InvalidRange);
        }
        Ok(raw as i32)
    }

    /// Validate field ranges and consistency before encoding or using for prediction.
    pub fn validate(&self) -> NtnResult<()> {
        if let Some(ep) = &self.epoch_time {
            if ep.sfn > 1023 || ep.subframe > 9 {
                return Err(NtnError::InvalidRange);
            }
        }
        let _ = validity_to_enum_idx(self.ntn_ul_sync_validity_duration_s)?;
        if !(K_OFFSET_MIN..=K_OFFSET_MAX).contains(&self.cell_specific_koffset)
            || self.k_offset_ms != self.cell_specific_koffset
        {
            return Err(NtnError::InvalidRange);
        }
        if let Some(kmac) = self.k_mac_ms {
            if !(K_MAC_MIN..=K_MAC_MAX).contains(&kmac) {
                return Err(NtnError::InvalidRange);
            }
        }
        if let Some(ephem) = &self.ephemeris_ecef {
            ephem.validate()?;
        }
        let _ = self.ta_common_raw()?;
        let _ = self.ta_common_drift_raw()?;
        Ok(())
    }

    /// Encode this `SIB19` message into ASN.1 UPER bytes, returning the occupied byte length.
    ///
    /// Layout follows `SIB19-r17` / `NTN-Config-r17` (non-extended, extension bit `0`):
    /// presence bitmap (`epoch_time`, `k_mac`, `ephemeris_ecef`, `polarization_info`),
    /// `ntn-UlSyncValidityDuration-r17` (4-bit enum), `cellSpecificKoffset-r17` (10 bits),
    /// `ta-Common-r17` (26 bits), `ta-CommonDrift-r17` (19 bits), plus optional IEs.
    pub fn encode_uper(&self, out: &mut [u8]) -> NtnResult<usize> {
        self.validate()?;
        let mut w = UperWriter::new(out);

        // Extension marker = 0.
        w.write_bool(false)?;
        // Optional field presence flags.
        w.write_bool(self.epoch_time.is_some())?;
        w.write_bool(self.k_mac_ms.is_some())?;
        w.write_bool(self.ephemeris_ecef.is_some())?;
        w.write_bool(self.polarization_info.is_some())?;

        if let Some(ep) = self.epoch_time {
            w.write_constrained_u64(ep.sfn as u64, 0, 1023)?;
            w.write_constrained_u64(ep.subframe as u64, 0, 9)?;
        }

        let val_idx = validity_to_enum_idx(self.ntn_ul_sync_validity_duration_s)?;
        w.write_constrained_u64(val_idx, 0, 15)?;
        w.write_constrained_u64(
            self.cell_specific_koffset as u64,
            K_OFFSET_MIN as u64,
            K_OFFSET_MAX as u64,
        )?;
        if let Some(kmac) = self.k_mac_ms {
            w.write_constrained_u64(kmac as u64, K_MAC_MIN as u64, K_MAC_MAX as u64)?;
        }

        let ta_raw = self.ta_common_raw()?;
        let drift_raw = self.ta_common_drift_raw()?;
        w.write_constrained_u64(ta_raw as u64, 0, TA_COMMON_MAX_RAW as u64)?;
        w.write_constrained_i64(
            drift_raw as i64,
            TA_DRIFT_MIN_RAW as i64,
            TA_DRIFT_MAX_RAW as i64,
        )?;

        if let Some(ephem) = self.ephemeris_ecef {
            w.write_constrained_i64(ephem.position_x as i64, EPHEM_POS_MIN as i64, EPHEM_POS_MAX as i64)?;
            w.write_constrained_i64(ephem.position_y as i64, EPHEM_POS_MIN as i64, EPHEM_POS_MAX as i64)?;
            w.write_constrained_i64(ephem.position_z as i64, EPHEM_POS_MIN as i64, EPHEM_POS_MAX as i64)?;
            w.write_constrained_i64(ephem.velocity_vx as i64, EPHEM_VEL_MIN as i64, EPHEM_VEL_MAX as i64)?;
            w.write_constrained_i64(ephem.velocity_vy as i64, EPHEM_VEL_MIN as i64, EPHEM_VEL_MAX as i64)?;
            w.write_constrained_i64(ephem.velocity_vz as i64, EPHEM_VEL_MIN as i64, EPHEM_VEL_MAX as i64)?;
        }

        if let Some(pol) = self.polarization_info {
            w.write_bool(pol.dl.is_some())?;
            w.write_bool(pol.ul.is_some())?;
            if let Some(dl) = pol.dl {
                w.write_constrained_u64(dl as u64, 0, 2)?;
            }
            if let Some(ul) = pol.ul {
                w.write_constrained_u64(ul as u64, 0, 2)?;
            }
        }

        Ok(w.bytes_written())
    }

    /// Decode a `SIB19` message from ASN.1 UPER bytes.
    pub fn decode_uper(bytes: &[u8]) -> NtnResult<Self> {
        let mut r = UperReader::new(bytes);
        let extended = r.read_bool()?;
        if extended {
            return Err(NtnError::InvalidSib19);
        }

        let has_epoch = r.read_bool()?;
        let has_kmac = r.read_bool()?;
        let has_ephem = r.read_bool()?;
        let has_pol = r.read_bool()?;

        let epoch_time = if has_epoch {
            let sfn = r.read_constrained_u64(0, 1023)? as u16;
            let subframe = r.read_constrained_u64(0, 9)? as u8;
            Some(EpochTime { sfn, subframe })
        } else {
            None
        };

        let val_idx = r.read_constrained_u64(0, 15)? as usize;
        let ntn_ul_sync_validity_duration_s = UL_SYNC_VALIDITY_SECONDS[val_idx];
        let cell_specific_koffset =
            r.read_constrained_u64(K_OFFSET_MIN as u64, K_OFFSET_MAX as u64)? as u16;
        let k_mac_ms = if has_kmac {
            Some(r.read_constrained_u64(K_MAC_MIN as u64, K_MAC_MAX as u64)? as u16)
        } else {
            None
        };

        let ta_raw = r.read_constrained_u64(0, TA_COMMON_MAX_RAW as u64)? as u32;
        let drift_raw =
            r.read_constrained_i64(TA_DRIFT_MIN_RAW as i64, TA_DRIFT_MAX_RAW as i64)? as i32;

        let ephemeris_ecef = if has_ephem {
            let position_x =
                r.read_constrained_i64(EPHEM_POS_MIN as i64, EPHEM_POS_MAX as i64)? as i32;
            let position_y =
                r.read_constrained_i64(EPHEM_POS_MIN as i64, EPHEM_POS_MAX as i64)? as i32;
            let position_z =
                r.read_constrained_i64(EPHEM_POS_MIN as i64, EPHEM_POS_MAX as i64)? as i32;
            let velocity_vx =
                r.read_constrained_i64(EPHEM_VEL_MIN as i64, EPHEM_VEL_MAX as i64)? as i32;
            let velocity_vy =
                r.read_constrained_i64(EPHEM_VEL_MIN as i64, EPHEM_VEL_MAX as i64)? as i32;
            let velocity_vz =
                r.read_constrained_i64(EPHEM_VEL_MIN as i64, EPHEM_VEL_MAX as i64)? as i32;
            Some(Sib19Ephemeris {
                position_x,
                position_y,
                position_z,
                velocity_vx,
                velocity_vy,
                velocity_vz,
            })
        } else {
            None
        };

        let polarization_info = if has_pol {
            let has_dl = r.read_bool()?;
            let has_ul = r.read_bool()?;
            let dl = if has_dl {
                Some(Polarization::from_code(r.read_constrained_u64(0, 2)?)?)
            } else {
                None
            };
            let ul = if has_ul {
                Some(Polarization::from_code(r.read_constrained_u64(0, 2)?)?)
            } else {
                None
            };
            Some(PolarizationInfo { dl, ul })
        } else {
            None
        };

        Ok(Self {
            epoch_time,
            ntn_ul_sync_validity_duration_s,
            k_offset_ms: cell_specific_koffset,
            k_mac_ms,
            ephemeris_ecef,
            ta_common_us: ta_raw as f64 * TA_COMMON_STEP_US,
            ta_common_drift_ppb_s: drift_raw as f64 * TA_DRIFT_STEP_PPB_S,
            cell_specific_koffset,
            polarization_info,
        })
    }

    /// Predict NTN link geometry, common/UE Timing Advance (`T_s`), and Doppler `dt_s` seconds
    /// after `epoch_time`. Returns `Err(NtnError::ValidityExpired)` when `dt_s` exceeds `T430`.
    pub fn predict_link(
        &self,
        ue: &GeodeticPos,
        carrier_hz: f64,
        dt_s: f64,
        min_elevation_deg: f64,
    ) -> NtnResult<LinkGeometry> {
        if !dt_s.is_finite() || dt_s < 0.0 || dt_s > self.ntn_ul_sync_validity_duration_s as f64 {
            return Err(NtnError::ValidityExpired);
        }
        let ephem = self.ephemeris_ecef.ok_or(NtnError::InvalidSib19)?;
        let sat_state = propagate_ecef_state(&ephem.to_ecef_state(), dt_s)?;
        // 1 ppb/s == 1 ns/s == 1e-3 us/s.
        let ta_common_at_t_us = self.ta_common_us + self.ta_common_drift_ppb_s * 1e-3 * dt_s;
        compute_link_geometry(ue, &sat_state, carrier_hz, ta_common_at_t_us, min_elevation_deg)
    }
}
