//! Zero-copy AQCI v1.1 wire parser and CSI cleaning pipeline.
//!
//! Wire layout matches `openmac-csi/src/stream.rs`:
//! - 16-byte header (`b"AQCI"`, version `1.1`, msg type `1`, format `1`)
//! - 28-byte fixed body
//! - `2 * n_subcarriers` bytes of interleaved signed `i8` `(I, Q)` pairs
//! - 16-byte directed trailer (`tx_node_id`, `rx_gain_db_q4`, `cfo_hz`,
//!   `relay_turnaround_us`, `sweep_id`)

use crate::math::{abs_f32, atan2_f32, clamp_f32, pow10_f32, sqrt_f32, wrap_pi};
use crate::SensingError;

pub const AQCI_WIRE_MAJOR: u8 = 1;
pub const AQCI_WIRE_MINOR_DIRECTED: u8 = 1;
pub const AQCI_MSG_TYPE_CSI: u8 = 1;
pub const AQCI_SC_FORMAT_INT8_IQ: u8 = 1;
pub const AQCI_FLAG_FIRST_WORD_INV: u8 = 0x01;
pub const AQCI_FLAG_LOOP_CCW: u8 = 0x02;

pub const AQCI_HEADER_LEN: usize = 16;
pub const AQCI_BODY_FIXED_LEN: usize = 28;
pub const AQCI_PREFIX_LEN: usize = AQCI_HEADER_LEN + AQCI_BODY_FIXED_LEN;
pub const AQCI_DIRECTED_TRAILER_LEN: usize = 16;
pub const AQCI_MAX_DATAGRAM_LEN: usize = 1472;
pub const AQCI_MAX_DIRECTED_SC: u16 = 706;

const MIN_FRAME_LEN: usize = AQCI_PREFIX_LEN + 2 + AQCI_DIRECTED_TRAILER_LEN;
const MAX_HAMPEL_RADIUS: usize = 3;
const MAX_HAMPEL_WIN: usize = MAX_HAMPEL_RADIUS * 2 + 1;

#[inline]
fn read_le16(buf: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([buf[off], buf[off + 1]])
}

#[inline]
fn read_le32(buf: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

#[inline]
fn read_le64(buf: &[u8], off: usize) -> u64 {
    u64::from_le_bytes([
        buf[off],
        buf[off + 1],
        buf[off + 2],
        buf[off + 3],
        buf[off + 4],
        buf[off + 5],
        buf[off + 6],
        buf[off + 7],
    ])
}

/// Borrowed zero-copy view of a validated AQCI v1.1 directed CSI frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AqciFrameView<'a> {
    pub node_id: u16,
    pub payload_len: u16,
    pub band: u8,
    pub channel: u8,
    pub bandwidth_mhz: u8,
    pub flags: u8,
    pub first_word_invalid: bool,
    pub loop_ccw: bool,
    pub sequence: u64,
    pub device_time_us: u64,
    pub boot_epoch: u16,
    pub subcarrier_offset: i16,
    pub n_subcarriers: u16,
    pub rssi_dbm: i8,
    pub noise_floor_dbm: i8,
    pub phy_flags: u16,
    pub iq_bytes: &'a [u8],
    pub tx_node_id: u16,
    pub rx_gain_db_q4: i16,
    pub cfo_hz: i32,
    pub relay_turnaround_us: u32,
    pub sweep_id: u32,
}

impl<'a> AqciFrameView<'a> {
    /// Parse and strictly validate an AQCI v1.1 wire datagram with zero allocation.
    pub fn parse(buf: &'a [u8]) -> Result<Self, SensingError> {
        if buf.len() < MIN_FRAME_LEN {
            return Err(SensingError::Truncated);
        }
        if &buf[0..4] != b"AQCI" {
            return Err(SensingError::BadMagic);
        }
        let major = buf[4];
        let minor = buf[5];
        if major != AQCI_WIRE_MAJOR || minor != AQCI_WIRE_MINOR_DIRECTED {
            return Err(SensingError::UnsupportedVersion { major, minor });
        }
        let msg_type = buf[6];
        if msg_type != AQCI_MSG_TYPE_CSI {
            return Err(SensingError::UnsupportedMsgType(msg_type));
        }
        let sc_format = buf[7];
        if sc_format != AQCI_SC_FORMAT_INT8_IQ {
            return Err(SensingError::UnsupportedScFormat(sc_format));
        }

        let node_id = read_le16(buf, 8);
        let payload_len = read_le16(buf, 10);
        let band = buf[12];
        let channel = buf[13];
        let bandwidth_mhz = buf[14];
        let flags = buf[15];

        let sequence = read_le64(buf, 16);
        let device_time_us = read_le64(buf, 24);
        let boot_epoch = read_le16(buf, 32);
        let subcarrier_offset = read_le16(buf, 34) as i16;
        let n_subcarriers = read_le16(buf, 36);
        let rssi_dbm = buf[38] as i8;
        let noise_floor_dbm = buf[39] as i8;
        let phy_flags = read_le16(buf, 40);

        if n_subcarriers == 0 || n_subcarriers > AQCI_MAX_DIRECTED_SC {
            return Err(SensingError::InvalidSubcarrierCount(n_subcarriers));
        }

        let iq_len = (n_subcarriers as usize) * 2;
        let expected_payload_len = AQCI_BODY_FIXED_LEN + iq_len;
        if payload_len as usize != expected_payload_len {
            return Err(SensingError::PayloadLengthMismatch {
                expected: expected_payload_len,
                actual: payload_len as usize,
            });
        }

        let expected_total = AQCI_HEADER_LEN + expected_payload_len + AQCI_DIRECTED_TRAILER_LEN;
        if expected_total > AQCI_MAX_DATAGRAM_LEN || buf.len() != expected_total {
            return Err(SensingError::PayloadLengthMismatch {
                expected: expected_total,
                actual: buf.len(),
            });
        }

        let iq_start = AQCI_PREFIX_LEN;
        let iq_end = iq_start + iq_len;
        let iq_bytes = &buf[iq_start..iq_end];
        let tr = &buf[iq_end..iq_end + AQCI_DIRECTED_TRAILER_LEN];

        Ok(Self {
            node_id,
            payload_len,
            band,
            channel,
            bandwidth_mhz,
            flags,
            first_word_invalid: (flags & AQCI_FLAG_FIRST_WORD_INV) != 0,
            loop_ccw: (flags & AQCI_FLAG_LOOP_CCW) != 0,
            sequence,
            device_time_us,
            boot_epoch,
            subcarrier_offset,
            n_subcarriers,
            rssi_dbm,
            noise_floor_dbm,
            phy_flags,
            iq_bytes,
            tx_node_id: read_le16(tr, 0),
            rx_gain_db_q4: read_le16(tr, 2) as i16,
            cfo_hz: read_le32(tr, 4) as i32,
            relay_turnaround_us: read_le32(tr, 8),
            sweep_id: read_le32(tr, 12),
        })
    }

    /// Number of subcarriers carried in this frame.
    #[inline]
    pub fn subcarrier_count(&self) -> usize {
        self.n_subcarriers as usize
    }

    /// Return raw `(I, Q)` pair at `idx`, or `None` if out of bounds.
    #[inline]
    pub fn subcarrier(&self, idx: usize) -> Option<(i8, i8)> {
        if idx >= self.n_subcarriers as usize {
            return None;
        }
        let off = idx * 2;
        Some((self.iq_bytes[off] as i8, self.iq_bytes[off + 1] as i8))
    }

    /// Return `true` when subcarrier index `idx` falls on DC or guard bands.
    pub fn is_dc_or_guard(&self, idx: usize) -> bool {
        let sc = self.subcarrier_offset as i32 + idx as i32;
        if sc == 0 {
            return true;
        }
        match self.bandwidth_mhz {
            20 => sc <= -27 || sc >= 27,
            40 => sc <= -59 || sc >= 59 || sc == -1 || sc == 1,
            _ => false,
        }
    }
}

/// Configuration for the AQCI subcarrier cleaning pipeline.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct CleanOptions {
    /// Zero out DC and guard subcarriers according to bandwidth metadata.
    pub null_dc_and_guard: bool,
    /// Normalise amplitudes by the directed-trailer `rx_gain_db_q4` gain.
    pub apply_agc_norm: bool,
    /// Unwrap phase across valid subcarriers and remove linear phase slope.
    pub remove_phase_slope: bool,
    /// Half-window radius (`0..=3`) for Hampel amplitude outlier rejection (`0` disables).
    pub hampel_window_radius: usize,
    /// Outlier threshold multiplier applied to `1.4826 * MAD`.
    pub hampel_sigma: f32,
}

impl Default for CleanOptions {
    fn default() -> Self {
        Self {
            null_dc_and_guard: true,
            apply_agc_norm: true,
            remove_phase_slope: true,
            hampel_window_radius: 2,
            hampel_sigma: 3.0,
        }
    }
}

fn median_in_place(vals: &mut [f32]) -> f32 {
    let n = vals.len();
    if n == 0 {
        return 0.0;
    }
    // Insertion sort on tiny stack slice (<= 7 elements).
    for i in 1..n {
        let key = vals[i];
        let mut j = i;
        while j > 0 && vals[j - 1] > key {
            vals[j] = vals[j - 1];
            j -= 1;
        }
        vals[j] = key;
    }
    if n % 2 == 1 {
        vals[n / 2]
    } else {
        0.5 * (vals[n / 2 - 1] + vals[n / 2])
    }
}

fn hampel_centre(
    centre: usize,
    n: usize,
    radius: usize,
    sigma: f32,
    raw_ring: &[f32; MAX_HAMPEL_WIN],
    out_amp: &[f32],
) -> f32 {
    let mut scratch = [0.0f32; MAX_HAMPEL_WIN];
    let mut devs = [0.0f32; MAX_HAMPEL_WIN];
    let lo = centre.saturating_sub(radius);
    let hi = (centre + radius).min(n - 1);
    let mut count = 0usize;
    for k in lo..=hi {
        let v = if k > centre {
            out_amp[k]
        } else {
            raw_ring[k % MAX_HAMPEL_WIN]
        };
        if v > 0.0 {
            scratch[count] = v;
            count += 1;
        }
    }
    let orig = raw_ring[centre % MAX_HAMPEL_WIN];
    if count < 3 {
        return orig;
    }
    let med = median_in_place(&mut scratch[..count]);
    let mut dcount = 0usize;
    for k in lo..=hi {
        let v = if k > centre {
            out_amp[k]
        } else {
            raw_ring[k % MAX_HAMPEL_WIN]
        };
        if v > 0.0 {
            devs[dcount] = abs_f32(v - med);
            dcount += 1;
        }
    }
    let mad = median_in_place(&mut devs[..dcount]);
    if orig > 0.0 && mad > 1e-9 && abs_f32(orig - med) > sigma * 1.4826 * mad {
        med
    } else {
        orig
    }
}

fn flush_pending(
    centre: usize,
    replacement: f32,
    pending: &mut [f32; MAX_HAMPEL_RADIUS + 1],
    pending_idx: &mut [usize; MAX_HAMPEL_RADIUS + 1],
    pending_len: &mut usize,
    out_amp: &mut [f32],
) {
    if *pending_len == pending.len() {
        out_amp[pending_idx[0]] = pending[0];
        for m in 1..*pending_len {
            pending[m - 1] = pending[m];
            pending_idx[m - 1] = pending_idx[m];
        }
        *pending_len -= 1;
    }
    pending[*pending_len] = replacement;
    pending_idx[*pending_len] = centre;
    *pending_len += 1;
}

/// Clean an AQCI frame's subcarriers into caller-supplied amplitude and phase slices.
///
/// Steps performed:
/// 1. First-word-invalid sanitisation (zeros first `min(2, n)` subcarriers, never OOB).
/// 2. Optional DC/guard band nulling.
/// 3. Optional AGC gain normalisation using `rx_gain_db_q4`.
/// 4. Optional phase unwrapping and least-squares linear phase-slope removal.
/// 5. Optional Hampel outlier rejection on amplitudes.
pub fn clean_subcarriers(
    frame: &AqciFrameView<'_>,
    opts: &CleanOptions,
    out_amp: &mut [f32],
    out_phase: &mut [f32],
) -> Result<usize, SensingError> {
    let n = frame.subcarrier_count();
    if out_amp.len() < n {
        return Err(SensingError::BufferTooSmall {
            needed: n,
            actual: out_amp.len(),
        });
    }
    if out_phase.len() < n {
        return Err(SensingError::BufferTooSmall {
            needed: n,
            actual: out_phase.len(),
        });
    }
    if opts.hampel_window_radius > MAX_HAMPEL_RADIUS {
        return Err(SensingError::InvalidArg);
    }

    let gain_scale = if opts.apply_agc_norm {
        let gain_db = clamp_f32(frame.rx_gain_db_q4 as f32 / 16.0, -40.0, 100.0);
        let lin = pow10_f32(gain_db / 20.0);
        if lin > 1e-6 && lin.is_finite() {
            1.0 / lin
        } else {
            1.0
        }
    } else {
        1.0
    };

    let invalid_prefix = if frame.first_word_invalid {
        n.min(2)
    } else {
        0
    };

    // Pass 1: extract amplitude & raw phase with sanitisation and AGC scaling.
    for i in 0..n {
        if i < invalid_prefix || (opts.null_dc_and_guard && frame.is_dc_or_guard(i)) {
            out_amp[i] = 0.0;
            out_phase[i] = 0.0;
            continue;
        }
        let off = i * 2;
        let re = frame.iq_bytes[off] as i8 as f32;
        let im = frame.iq_bytes[off + 1] as i8 as f32;
        let amp = sqrt_f32(re * re + im * im) * gain_scale;
        out_amp[i] = if amp.is_finite() { amp } else { 0.0 };
        out_phase[i] = if re == 0.0 && im == 0.0 {
            0.0
        } else {
            atan2_f32(im, re)
        };
    }

    // Pass 2: Hampel amplitude outlier filter using tiny stack ring (<= 7 floats).
    let radius = opts.hampel_window_radius;
    if radius > 0 && n >= 3 && opts.hampel_sigma > 0.0 {
        let mut raw_ring = [0.0f32; MAX_HAMPEL_WIN];
        let mut pending = [0.0f32; MAX_HAMPEL_RADIUS + 1];
        let mut pending_idx = [0usize; MAX_HAMPEL_RADIUS + 1];
        let mut pending_len = 0usize;

        for i in 0..n {
            raw_ring[i % MAX_HAMPEL_WIN] = out_amp[i];
            if i < radius {
                continue;
            }
            let centre = i - radius;
            let replacement =
                hampel_centre(centre, n, radius, opts.hampel_sigma, &raw_ring, out_amp);
            flush_pending(
                centre,
                replacement,
                &mut pending,
                &mut pending_idx,
                &mut pending_len,
                out_amp,
            );
        }
        // Flush tail centres once all future samples have been inspected.
        for centre in n.saturating_sub(radius)..n {
            let replacement =
                hampel_centre(centre, n, radius, opts.hampel_sigma, &raw_ring, out_amp);
            flush_pending(
                centre,
                replacement,
                &mut pending,
                &mut pending_idx,
                &mut pending_len,
                out_amp,
            );
        }
        for m in 0..pending_len {
            out_amp[pending_idx[m]] = pending[m];
        }
    }

    // Pass 3: unwrap phase and remove linear phase slope across valid subcarriers.
    if opts.remove_phase_slope {
        let mut prev_valid = false;
        let mut prev_raw = 0.0f32;
        let mut acc = 0.0f32;
        let mut sx = 0.0f32;
        let mut sy = 0.0f32;
        let mut sxx = 0.0f32;
        let mut sxy = 0.0f32;
        let mut count = 0u32;

        for i in 0..n {
            if out_amp[i] <= 0.0 {
                out_phase[i] = 0.0;
                continue;
            }
            let raw = out_phase[i];
            let unwrapped = if prev_valid {
                acc += wrap_pi(raw - prev_raw);
                acc
            } else {
                acc = raw;
                raw
            };
            prev_raw = raw;
            prev_valid = true;
            out_phase[i] = unwrapped;

            let x = i as f32;
            sx += x;
            sy += unwrapped;
            sxx += x * x;
            sxy += x * unwrapped;
            count += 1;
        }

        if count >= 2 {
            let cf = count as f32;
            let denom = cf * sxx - sx * sx;
            if abs_f32(denom) > 1e-12 {
                let slope = (cf * sxy - sx * sy) / denom;
                let intercept = (sy - slope * sx) / cf;
                for i in 0..n {
                    if out_amp[i] > 0.0 {
                        out_phase[i] -= slope * (i as f32) + intercept;
                    }
                }
            }
        }
    }

    Ok(n)
}
