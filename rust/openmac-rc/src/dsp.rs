//! Shared RF/baseband DSP primitives, fixed-point maths, and RX/TX safety types.
//!
//! All DSP routines operate strictly in pure integer / fixed-point `core` arithmetic
//! with zero heap allocation and small stack frames, suitable for `#![no_std]` MCU builds
//! on ESP32-S3 (`2400..=2483 MHz`, up to `16 MS/s` IQ).

/// Supported 2.4 GHz ISM band descriptor for ESP32-S3 capture and lab testing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BandInfo {
    /// Human-readable band name.
    pub name: &'static str,
    /// Inclusive lower RF edge in MHz.
    pub min_freq_mhz: u16,
    /// Inclusive upper RF edge in MHz.
    pub max_freq_mhz: u16,
    /// Maximum supported baseband IQ sample rate in Hz.
    pub max_iq_rate_hz: u32,
    /// Whether ESP32-S3 RFPLL can tune this band natively.
    pub esp32s3_supported: bool,
}

impl BandInfo {
    /// Returns `true` when `freq_mhz` falls within the band.
    #[inline]
    pub const fn contains_mhz(&self, freq_mhz: u16) -> bool {
        freq_mhz >= self.min_freq_mhz && freq_mhz <= self.max_freq_mhz
    }

    /// Returns `true` when `rate_hz` is non-zero and within the band IQ limit.
    #[inline]
    pub const fn supports_rate_hz(&self, rate_hz: u32) -> bool {
        rate_hz > 0 && rate_hz <= self.max_iq_rate_hz
    }
}

/// 2.4 GHz ISM band natively supported by the ESP32-S3 RFPLL (`<= 16 MS/s` IQ).
pub const ISM_24_BAND: BandInfo = BandInfo {
    name: "2.4 GHz ISM",
    min_freq_mhz: 2400,
    max_freq_mhz: 2483,
    max_iq_rate_hz: 16_000_000,
    esp32s3_supported: true,
};

/// Protocols implemented by `openmac-rc`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RcProtocol {
    Dsmx,
    Fasst,
    Afhds2a,
    FrskyD16,
}

/// Errors returned by codec, demodulator, and lab-TX routines.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RcError {
    InvalidConfig,
    InvalidFrequency,
    InvalidRate,
    BufferTooShort,
    SyncNotFound,
    CrcMismatch,
    InvalidLength,
    InvalidFrame,
    TxNotPermitted,
    UnsupportedChannel,
}

/// Signed 16-bit complex baseband IQ sample.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct IqSample {
    pub i: i16,
    pub q: i16,
}

impl IqSample {
    /// Construct a new IQ sample.
    #[inline]
    pub const fn new(i: i16, q: i16) -> Self {
        Self { i, q }
    }

    /// Zero IQ sample.
    #[inline]
    pub const fn zero() -> Self {
        Self { i: 0, q: 0 }
    }

    /// Complex conjugate (`I - jQ`).
    #[inline]
    pub const fn conj(self) -> Self {
        Self {
            i: self.i,
            q: self.q.saturating_neg(),
        }
    }

    /// Instantaneous squared magnitude `I^2 + Q^2` without overflow.
    #[inline]
    pub const fn power_u64(self) -> u64 {
        let i = self.i as i64;
        let q = self.q as i64;
        (i * i + q * q) as u64
    }
}

/// Apply ESP32-S3 spectral inversion compensation (`I - jQ`) to a single sample.
#[inline]
pub const fn invert_q_sample(sample: IqSample) -> IqSample {
    sample.conj()
}

/// Apply ESP32-S3 spectral inversion compensation (`I - jQ`) in place.
#[inline]
pub fn invert_q_in_place(samples: &mut [IqSample]) {
    for sample in samples {
        sample.q = sample.q.saturating_neg();
    }
}

/// Zero-allocation decimated, optionally Q-inverted view over an IQ slice.
#[derive(Clone, Copy, Debug)]
pub struct IqView<'a> {
    samples: &'a [IqSample],
    factor: usize,
    invert_q: bool,
}

impl<'a> IqView<'a> {
    /// Create a view decimating by integer `factor` (`>= 1`) with optional `I - jQ` flip.
    #[inline]
    pub const fn new(samples: &'a [IqSample], factor: usize, invert_q: bool) -> Self {
        let f = if factor == 0 { 1 } else { factor };
        Self {
            samples,
            factor: f,
            invert_q,
        }
    }

    /// Number of decimated samples available.
    #[inline]
    pub const fn len(&self) -> usize {
        self.samples.len() / self.factor
    }

    /// Returns `true` when there are no decimated samples.
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Effective decimation factor.
    #[inline]
    pub const fn factor(&self) -> usize {
        self.factor
    }

    /// Fetch the boxcar-averaged decimated sample at `idx`.
    #[inline]
    pub fn get(&self, idx: usize) -> IqSample {
        let base = idx * self.factor;
        if self.factor == 1 {
            let s = self.samples[base];
            return if self.invert_q { s.conj() } else { s };
        }
        let mut sum_i: i32 = 0;
        let mut sum_q: i32 = 0;
        let end = base + self.factor;
        let mut k = base;
        while k < end {
            sum_i += self.samples[k].i as i32;
            sum_q += self.samples[k].q as i32;
            k += 1;
        }
        let f = self.factor as i32;
        let i = (sum_i / f).clamp(i16::MIN as i32, i16::MAX as i32) as i16;
        let q_raw = (sum_q / f).clamp(i16::MIN as i32, i16::MAX as i32) as i16;
        let q = if self.invert_q {
            q_raw.saturating_neg()
        } else {
            q_raw
        };
        IqSample { i, q }
    }
}

/// Boxcar-decimate `input` by integer `factor`, returning the number of samples written.
pub fn decimate_iq(input: &[IqSample], factor: usize, invert_q: bool, output: &mut [IqSample]) -> usize {
    if factor == 0 {
        return 0;
    }
    let view = IqView::new(input, factor, invert_q);
    let count = view.len().min(output.len());
    for (idx, dst) in output.iter_mut().take(count).enumerate() {
        *dst = view.get(idx);
    }
    count
}

/// Maximum number of proportional RC channels represented in [`RcChannels`].
pub const MAX_RC_CHANNELS: usize = 16;
/// Maximum normalised RC channel value (`11`-bit `0..=2047`, centre `1024`).
pub const RC_CHANNEL_MAX: u16 = 2047;

/// Compact normalised RC channel frame (`0..=2047`, centre `1024`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RcChannels {
    pub values: [u16; MAX_RC_CHANNELS],
    pub valid_count: u8,
    pub failsafe: bool,
    pub frame_lost: bool,
    /// Auxiliary digital switch bitmask (e.g. FASST Multi DG1 = bit 0, DG2 = bit 1).
    pub digital: u8,
}

impl Default for RcChannels {
    fn default() -> Self {
        Self::new()
    }
}

impl RcChannels {
    /// Initialise all channels to mid-stick (`1024`) with `valid_count = 0`.
    #[inline]
    pub const fn new() -> Self {
        Self {
            values: [1024; MAX_RC_CHANNELS],
            valid_count: 0,
            failsafe: false,
            frame_lost: false,
            digital: 0,
        }
    }

    /// Populate from a slice of normalised `0..=2047` values.
    pub fn from_slice(src: &[u16], failsafe: bool) -> Self {
        let mut ch = Self::new();
        let n = src.len().min(MAX_RC_CHANNELS);
        for (i, &v) in src.iter().take(n).enumerate() {
            ch.values[i] = v.min(RC_CHANNEL_MAX);
        }
        ch.valid_count = n as u8;
        ch.failsafe = failsafe;
        ch
    }

    /// Set a single channel, clamped to `0..=2047`.
    #[inline]
    pub fn set(&mut self, index: usize, value: u16) {
        if index < MAX_RC_CHANNELS {
            self.values[index] = value.min(RC_CHANNEL_MAX);
            if index + 1 > self.valid_count as usize {
                self.valid_count = (index + 1) as u8;
            }
        }
    }

    /// Read a channel value, returning `1024` if out of range.
    #[inline]
    pub const fn get(&self, index: usize) -> u16 {
        if index < MAX_RC_CHANNELS {
            self.values[index]
        } else {
            1024
        }
    }

    /// Convert PWM microseconds (`1000..=2000 us`) into normalised `0..=2047`.
    #[inline]
    pub const fn us_to_norm(us: u16) -> u16 {
        let clamped = if us < 1000 {
            1000
        } else if us > 2000 {
            2000
        } else {
            us
        };
        (((clamped as u32 - 1000) * RC_CHANNEL_MAX as u32 + 500) / 1000) as u16
    }

    /// Convert normalised `0..=2047` into PWM microseconds (`1000..=2000 us`).
    #[inline]
    pub const fn norm_to_us(norm: u16) -> u16 {
        let clamped = if norm > RC_CHANNEL_MAX {
            RC_CHANNEL_MAX
        } else {
            norm
        };
        (1000 + (clamped as u32 * 1000 + 1023) / RC_CHANNEL_MAX as u32) as u16
    }

    /// Convert a 10-bit value (`0..=1023`) into normalised `0..=2047`.
    #[inline]
    pub const fn from_10bit(val: u16) -> u16 {
        let clamped = if val > 1023 { 1023 } else { val };
        ((clamped as u32 * RC_CHANNEL_MAX as u32 + 511) / 1023) as u16
    }

    /// Convert normalised `0..=2047` into 10-bit (`0..=1023`).
    #[inline]
    pub const fn to_10bit(norm: u16) -> u16 {
        let clamped = if norm > RC_CHANNEL_MAX {
            RC_CHANNEL_MAX
        } else {
            norm
        };
        ((clamped as u32 * 1023 + 1023) / RC_CHANNEL_MAX as u32) as u16
    }
}

/// Explicit transmit permit token required by every `tx-lab` / test frame builder and modulator.
///
/// The constructor is compiled only when `cfg(any(test, feature = "tx-lab"))` is active, so
/// default RX-only builds cannot forge a token or link any transmit builder.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TxPermitToken {
    freq_mhz: u16,
    _private: (),
}

impl TxPermitToken {
    /// Target ISM frequency authorised by this token.
    #[inline]
    pub const fn freq_mhz(&self) -> u16 {
        self.freq_mhz
    }

    /// Validate that this token targets the 2.4 GHz ISM band.
    #[inline]
    pub const fn validate_ism_24(&self) -> Result<(), RcError> {
        if ISM_24_BAND.contains_mhz(self.freq_mhz) {
            Ok(())
        } else {
            Err(RcError::InvalidFrequency)
        }
    }

    /// Issue a lab-only permit token when every explicit safety flag is set and `freq_mhz`
    /// lies within the 2.4 GHz ISM band.
    #[cfg(any(test, feature = "tx-lab"))]
    pub const fn issue_lab_permit(
        explicit_tx_enabled: bool,
        shielded_lab_confirmed: bool,
        band_authorised: bool,
        freq_mhz: u16,
    ) -> Result<Self, RcError> {
        if !explicit_tx_enabled || !shielded_lab_confirmed || !band_authorised {
            return Err(RcError::TxNotPermitted);
        }
        if !ISM_24_BAND.contains_mhz(freq_mhz) {
            return Err(RcError::InvalidFrequency);
        }
        Ok(Self {
            freq_mhz,
            _private: (),
        })
    }
}

// ---------------------------------------------------------------------------
// Pure fixed-point maths (CORDIC atan2 & sin/cos, integer sqrt, SNR proxy)
// ---------------------------------------------------------------------------

/// `atan(2^-k)` scaled so `pi == 32768` (`0x8000`).
const CORDIC_ATAN_Q15: [i32; 14] = [
    8192, // atan(1)      = pi/4
    4836, // atan(1/2)
    2555, // atan(1/4)
    1297, // atan(1/8)
    651,  // atan(1/16)
    326,  // atan(1/32)
    163,  // atan(1/64)
    81,   // atan(1/128)
    41,   // atan(1/256)
    20,   // atan(1/512)
    10,   // atan(1/1024)
    5,    // atan(1/2048)
    3,    // atan(1/4096)
    1,    // atan(1/8192)
];

/// CORDIC reciprocal gain `1 / K_14` in Q15 (`0.607253 * 32768 = 19898`).
const CORDIC_INV_GAIN_Q15: i32 = 19898;

/// Compute `atan2(y, x)` scaled so `[-pi, pi)` maps to `[-32768, 32767]`.
///
/// Uses 14-iteration integer CORDIC with zero divisions and zero floating point.
pub fn atan2_q15(y: i32, x: i32) -> i32 {
    if x == 0 && y == 0 {
        return 0;
    }
    // Scale inputs to stay safely clear of overflow during the 1.647x CORDIC growth.
    let abs_x = x.unsigned_abs();
    let abs_y = y.unsigned_abs();
    let max_abs = abs_x.max(abs_y);
    let (mut cx, mut cy) = if max_abs > 0x0FFF_FFFF {
        (x >> 5, y >> 5)
    } else if max_abs < 0x0001_0000 {
        let shift = max_abs.leading_zeros().saturating_sub(14).min(14);
        (x << shift, y << shift)
    } else {
        (x, y)
    };

    let mut angle: i32 = 0;
    if cx < 0 {
        if cy >= 0 {
            let nx = cy;
            let ny = -cx;
            cx = nx;
            cy = ny;
            angle = 16384; // +pi/2
        } else {
            let nx = -cy;
            let ny = cx;
            cx = nx;
            cy = ny;
            angle = -16384; // -pi/2
        }
    }

    for (k, &atan_k) in CORDIC_ATAN_Q15.iter().enumerate() {
        let dx = cy >> k;
        let dy = cx >> k;
        if cy >= 0 {
            cx += dx;
            cy -= dy;
            angle += atan_k;
        } else {
            cx -= dx;
            cy += dy;
            angle -= atan_k;
        }
    }
    angle.clamp(-32768, 32767)
}

/// Compute `(sin(phase), cos(phase))` in Q15 where `phase` spans `[0, 65536)` for `[0, 2*pi)`.
pub fn sin_cos_q15(phase: u16) -> (i16, i16) {
    // Fold into [-pi/2, pi/2] keeping track of sign for cos.
    let mut z = phase as i16 as i32; // [-32768, 32767]
    let flip = if z > 16384 {
        z -= 32768;
        true
    } else if z < -16384 {
        z += 32768;
        true
    } else {
        false
    };

    let mut x = CORDIC_INV_GAIN_Q15;
    let mut y: i32 = 0;
    for (k, &atan_k) in CORDIC_ATAN_Q15.iter().enumerate() {
        let dx = y >> k;
        let dy = x >> k;
        if z >= 0 {
            x -= dx;
            y += dy;
            z -= atan_k;
        } else {
            x += dx;
            y -= dy;
            z += atan_k;
        }
    }
    if flip {
        x = -x;
        y = -y;
    }
    (
        y.clamp(-32767, 32767) as i16,
        x.clamp(-32767, 32767) as i16,
    )
}

/// Exact integer square root `floor(sqrt(n))`.
pub const fn isqrt_u64(n: u64) -> u32 {
    if n < 2 {
        return n as u32;
    }
    let mut bit: u64 = 1u64 << ((63 - n.leading_zeros()) & !1);
    let mut rem = n;
    let mut res: u64 = 0;
    while bit != 0 {
        if rem >= res + bit {
            rem -= res + bit;
            res = (res >> 1) + bit;
        } else {
            res >>= 1;
        }
        bit >>= 2;
    }
    res as u32
}

/// Approximate `10 * log10(num / den) * 10` (i.e. dB in tenths of a dB).
///
/// Uses bit-position coarse `log2` plus a 16-entry linear mantissa table.
pub fn ratio_to_db_x10(num: u64, den: u64) -> i16 {
    if num == 0 {
        return -1000;
    }
    if den == 0 {
        return 1000;
    }
    let log2_q8 = |v: u64| -> i32 {
        let exp = 63 - v.leading_zeros() as i32;
        let frac = if exp >= 4 {
            ((v >> (exp - 4)) & 0x0F) as usize
        } else {
            ((v << (4 - exp)) & 0x0F) as usize
        };
        // log2(1 + k/16) * 256 rounded to nearest integer.
        const FRAC_Q8: [i32; 16] = [
            0, 22, 43, 64, 82, 101, 118, 134, 150, 165, 179, 193, 206, 219, 232, 244,
        ];
        (exp << 8) + FRAC_Q8[frac]
    };
    let diff_q8 = log2_q8(num) - log2_q8(den);
    // 100 * log10(2) = 30.103 ~= 7706 / 256.
    ((diff_q8 as i64 * 7706) >> 16).clamp(-1000, 1000) as i16
}

/// Estimate signal level in tenths of dBFS relative to full-scale `i16::MAX^2`.
pub fn power_to_dbfs_x10(mean_power: u64) -> i16 {
    const FULL_SCALE_SQ: u64 = (i16::MAX as u64) * (i16::MAX as u64);
    ratio_to_db_x10(mean_power, FULL_SCALE_SQ)
}

/// Compute `CRC-16/CCITT-FALSE` (poly `0x1021`, init `0xFFFF`).
pub const fn crc16_ccitt(data: &[u8]) -> u16 {
    crc16_ccitt_seeded(data, 0xFFFF)
}

/// Compute `CRC-16/CCITT` (poly `0x1021`) with an explicit initial seed.
pub const fn crc16_ccitt_seeded(data: &[u8], init: u16) -> u16 {
    let mut crc = init;
    let mut i = 0;
    while i < data.len() {
        crc ^= (data[i] as u16) << 8;
        let mut b = 0;
        while b < 8 {
            if (crc & 0x8000) != 0 {
                crc = (crc << 1) ^ 0x1021;
            } else {
                crc <<= 1;
            }
            b += 1;
        }
        i += 1;
    }
    crc
}

// ---------------------------------------------------------------------------
// Clean-room GFSK / FSK discriminator demodulator (with CFO & timing sync)
// ---------------------------------------------------------------------------

/// Physical parameters for a GFSK / FSK link.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GfskConfig {
    pub sample_rate_hz: u32,
    pub bit_rate_bps: u32,
    pub deviation_hz: u32,
    /// Set `true` for raw ESP32-S3 IQ (`I - jQ`).
    pub invert_q: bool,
}

impl GfskConfig {
    /// Validate basic Nyquist and non-zero constraints.
    pub const fn validate(&self) -> Result<(), RcError> {
        if self.sample_rate_hz == 0 || self.bit_rate_bps == 0 || self.deviation_hz == 0 {
            return Err(RcError::InvalidConfig);
        }
        // Require at least 2 samples per bit for discriminator timing recovery.
        if self.sample_rate_hz < self.bit_rate_bps.saturating_mul(2) {
            return Err(RcError::InvalidRate);
        }
        if self.deviation_hz >= self.sample_rate_hz / 2 {
            return Err(RcError::InvalidConfig);
        }
        Ok(())
    }

    /// Samples per bit in Q8 fixed-point (`256 == 1.0` sample/bit).
    #[inline]
    pub const fn sps_q8(&self) -> u32 {
        (((self.sample_rate_hz as u64) << 8) / self.bit_rate_bps as u64) as u32
    }

    /// Expected positive frequency-discriminator reading for a `+deviation_hz` tone.
    #[inline]
    pub const fn expected_dphi(&self) -> i32 {
        (((self.deviation_hz as u64) << 16) / self.sample_rate_hz as u64) as i32
    }

    /// Return a copy of this configuration with an integer decimation factor applied.
    #[inline]
    pub const fn decimated(&self, factor: usize) -> Self {
        let f = if factor == 0 { 1 } else { factor as u32 };
        Self {
            sample_rate_hz: self.sample_rate_hz / f,
            bit_rate_bps: self.bit_rate_bps,
            deviation_hz: self.deviation_hz,
            invert_q: self.invert_q,
        }
    }
}

/// Result metadata returned by [`GfskDemod::find_and_read`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GfskPacketMeta {
    /// Decimated sample index where the first payload bit was sampled.
    pub payload_start_idx: usize,
    /// Estimated carrier-frequency DC offset in discriminator units.
    pub cfo_dphi: i32,
    /// Estimated carrier frequency offset in Hz.
    pub cfo_hz: i32,
    /// Estimated mean signal power in tenths of dBFS.
    pub rssi_dbfs_x10: i16,
    /// Discriminator eye SNR proxy in tenths of dB.
    pub snr_db_x10: i16,
    /// Bit errors tolerated during sync word match.
    pub sync_bit_errors: u8,
}

/// Instantaneous differential phase `arg(view[idx] * conj(view[idx - 1]))` in Q15 (`pi = 32768`).
#[inline]
pub fn discrim_at(view: &IqView<'_>, idx: usize) -> i32 {
    if idx == 0 || idx >= view.len() {
        return 0;
    }
    let a = view.get(idx - 1);
    let b = view.get(idx);
    let ai = a.i as i64;
    let aq = a.q as i64;
    let bi = b.i as i64;
    let bq = b.q as i64;
    let re = bi * ai + bq * aq;
    let im = bq * ai - bi * aq;
    // Right-shift uniformly so values fit comfortably inside i32.
    let re_i32 = (re >> 1) as i32;
    let im_i32 = (im >> 1) as i32;
    atan2_q15(im_i32, re_i32)
}

/// Averaged differential phase around fractional sample index `pos_q8`, averaged across `half_win`
/// samples either side to suppress AWGN while remaining sharp enough for GFSK symbols.
#[inline]
fn discrim_filtered_q8(view: &IqView<'_>, pos_q8: u32, half_win: usize) -> i32 {
    let center = (pos_q8 >> 8) as usize;
    let frac = (pos_q8 & 0xFF) as i32;
    let len = view.len();
    if len < 2 {
        return 0;
    }
    if half_win == 0 {
        let i0 = center.clamp(1, len - 1);
        let i1 = (center + 1).clamp(1, len - 1);
        let d0 = discrim_at(view, i0);
        let d1 = discrim_at(view, i1);
        return d0 + (((d1 - d0) * frac) >> 8);
    }
    // Average across [centre - half_win, centre + half_win] with interpolated endpoints.
    let mut sum: i64 = 0;
    let mut cnt: i64 = 0;
    let start = center.saturating_sub(half_win).max(1);
    let end = (center + half_win).min(len - 1);
    let mut idx = start;
    while idx <= end {
        sum += discrim_at(view, idx) as i64;
        cnt += 1;
        idx += 1;
    }
    if cnt == 0 {
        0
    } else {
        (sum / cnt) as i32
    }
}

/// Zero-allocation streaming GFSK/FSK discriminator demodulator.
///
/// Tracks CFO DC offset directly from the incoming preamble/sync window, searches across
/// sub-symbol timing phases, applies light Gardner timing recovery across the payload, and
/// invokes a caller-supplied validation callback so CRC checks immediately reject false syncs.
#[derive(Clone, Copy, Debug)]
pub struct GfskDemod {
    pub config: GfskConfig,
    /// Half-window length (in decimated samples) for discriminator boxcar filtering.
    half_win: usize,
}

impl GfskDemod {
    /// Create a demodulator for `config`.
    pub fn new(config: GfskConfig) -> Result<Self, RcError> {
        config.validate()?;
        let sps = (config.sps_q8() >> 8) as usize;
        // Average over ~half a symbol period to maximise AWGN suppression without smearing ISI.
        let half_win = (sps / 4).min(8);
        Ok(Self { config, half_win })
    }

    /// Compute DC-corrected discriminator value for a symbol at `pos_q8`.
    #[inline]
    fn sample_sym(&self, view: &IqView<'_>, pos_q8: u32, dc_dphi: i32) -> i32 {
        discrim_filtered_q8(view, pos_q8, self.half_win) - dc_dphi
    }

    /// Convert a raw discriminator DC offset to Hz.
    #[inline]
    pub const fn dphi_to_hz(&self, dphi: i32) -> i32 {
        ((dphi as i64 * self.config.sample_rate_hz as i64) >> 16) as i32
    }

    /// Quantise a DC-corrected discriminator value into a soft bit in `[-127, 127]`.
    #[inline]
    pub fn soft_slice(&self, val: i32) -> i8 {
        let exp = self.config.expected_dphi().max(1);
        ((val as i64 * 127) / exp as i64).clamp(-127, 127) as i8
    }

    /// Demodulate a slice of bytes starting at `start_pos_q8` using Gardner TED tracking.
    pub fn read_bytes_from(
        &self,
        view: &IqView<'_>,
        start_pos_q8: u32,
        dc_dphi: i32,
        msb_first: bool,
        out_bytes: &mut [u8],
        out_soft: Option<&mut [i8]>,
    ) -> (i16, i16) {
        let sps_q8 = self.config.sps_q8();
        let half_sps_q8 = sps_q8 / 2;
        let max_pos_q8 = (view.len().saturating_sub(1) as u32) << 8;
        let mut pos_q8 = start_pos_q8;
        let mut prev_y: i32 = 0;
        let mut sig_acc: u64 = 0;
        let mut noise_acc: u64 = 0;
        let mut bit_idx: usize = 0;
        let expected = self.config.expected_dphi().max(1);
        let mut power_acc: u64 = 0;
        let mut power_cnt: u64 = 0;
        // Normalise Gardner gain against expected symbol amplitude.
        let ted_shift = (sps_q8 >> 8).max(1) as i64;
        let mut soft_opt = out_soft;

        for byte in out_bytes.iter_mut() {
            let mut acc_byte: u8 = 0;
            for b in 0..8 {
                if pos_q8 > max_pos_q8 {
                    break;
                }
                let y = self.sample_sym(view, pos_q8, dc_dphi);
                let bit = y >= 0;
                if msb_first {
                    acc_byte |= (bit as u8) << (7 - b);
                } else {
                    acc_byte |= (bit as u8) << b;
                }
                if let Some(ref mut soft) = soft_opt {
                    if bit_idx < soft.len() {
                        soft[bit_idx] = self.soft_slice(y);
                    }
                }
                let mag = y.unsigned_abs() as u64;
                sig_acc += mag;
                let err = (y.unsigned_abs() as i32 - expected).unsigned_abs() as u64;
                noise_acc += err;

                let si = (pos_q8 >> 8) as usize;
                if si < view.len() {
                    power_acc += view.get(si).power_u64();
                    power_cnt += 1;
                }

                // Light Gardner TED update clamped to +/- 1/8 sample per bit to avoid runaway.
                if bit_idx > 0 && pos_q8 >= half_sps_q8 {
                    let y_mid = self.sample_sym(view, pos_q8 - half_sps_q8, dc_dphi);
                    let diff = (y - prev_y) as i64;
                    let norm_err = (diff * y_mid as i64) / ((expected as i64) * (expected as i64));
                    let nudge = (norm_err * ted_shift * 8).clamp(-32, 32) as i32;
                    let next = (pos_q8 as i64 + sps_q8 as i64 - nudge as i64).max(256);
                    pos_q8 = next as u32;
                } else {
                    pos_q8 = pos_q8.saturating_add(sps_q8);
                }
                prev_y = y;
                bit_idx += 1;
            }
            *byte = acc_byte;
        }

        let mean_pow = if power_cnt > 0 { power_acc / power_cnt } else { 0 };
        let rssi_dbfs_x10 = power_to_dbfs_x10(mean_pow);
        let snr_db_x10 = if bit_idx > 0 {
            let mean_sig = sig_acc / bit_idx as u64;
            let mean_noise = (noise_acc / bit_idx as u64).max(1);
            ratio_to_db_x10(mean_sig * mean_sig, mean_noise * mean_noise)
        } else {
            -1000
        };
        (rssi_dbfs_x10, snr_db_x10)
    }

    /// Search `view` for `sync_word` (`sync_bits` MSB-first, `<= 32` bits), decode `payload_len`
    /// bytes into `out_buf`, and invoke `accept` to verify protocol CRC/framing.
    ///
    /// Returns the metadata of the first accepted frame.
    #[allow(clippy::too_many_arguments)]
    pub fn find_and_read<F>(
        &self,
        view: &IqView<'_>,
        sync_word: u32,
        sync_bits: u8,
        max_sync_errors: u8,
        msb_first: bool,
        out_buf: &mut [u8],
        mut accept: F,
    ) -> Option<GfskPacketMeta>
    where
        F: FnMut(&[u8]) -> bool,
    {
        if sync_bits == 0 || sync_bits > 32 || out_buf.is_empty() {
            return None;
        }
        let sps_q8 = self.config.sps_q8();
        let total_bits = sync_bits as usize + out_buf.len() * 8;
        let min_samples = (((total_bits as u64) * sps_q8 as u64) >> 8) as usize + 4;
        if view.len() < min_samples {
            return None;
        }
        let mask: u32 = if sync_bits == 32 {
            u32::MAX
        } else {
            (1u32 << sync_bits) - 1
        };
        let target_sync = sync_word & mask;
        // Scan sub-symbol offsets across [0, sps) in quarter-sample steps (capped at 4 phases).
        let sps_int = (sps_q8 >> 8).max(1);
        let phase_count = sps_int.clamp(2, 4);
        let phase_step_q8 = sps_q8 / phase_count;
        let max_start_q8 = ((view.len().saturating_sub(2) as u32) << 8)
            .saturating_sub((total_bits.saturating_sub(1)) as u32 * sps_q8);
        let pre_len_bits = 8usize;
        // Skip dead-air / very quiet regions (< 4 counts RMS: ~ -42 dBFS on 10-bit IQ,
        // ~ -78 dBFS on 16-bit IQ) via integer I^2 + Q^2 before computing atan2_q15.
        const MIN_SYNC_SAMPLE_POWER: u64 = 16;
        let est_bits = sync_bits as usize;
        let min_win_pow = MIN_SYNC_SAMPLE_POWER * (est_bits as u64);
        let tail_offset_q8 = (est_bits as u32 - 1) * sps_q8;

        for phase in 0..phase_count {
            let phase_offset_q8 = phase * phase_step_q8 + (1u32 << 8);
            // Rolling power and discriminator rings avoid recomputing I^2 + Q^2 and
            // atan2_q15 across overlapping sync candidates (256 B stack, zero heap).
            let mut p_ring = [0u32; 32];
            let mut d_ring = [0i32; 32];
            let mut p_head: usize = 0;
            let mut p_filled: bool = false;
            let mut win_pow_sum: u64 = 0;
            let mut d_head: usize = 0;
            let mut d_filled: bool = false;
            let mut pos_q8 = phase_offset_q8;
            while pos_q8 <= max_start_q8 {
                if !p_filled {
                    win_pow_sum = 0;
                    for (k, slot) in p_ring.iter_mut().take(est_bits).enumerate() {
                        let si = ((pos_q8 + k as u32 * sps_q8) >> 8) as usize;
                        let p = view.get(si).power_u64().min(u32::MAX as u64) as u32;
                        *slot = p;
                        win_pow_sum += p as u64;
                    }
                    p_head = 0;
                    p_filled = true;
                } else {
                    let old_p = p_ring[p_head] as u64;
                    let si = ((pos_q8 + tail_offset_q8) >> 8) as usize;
                    let new_p = view.get(si).power_u64().min(u32::MAX as u64) as u32;
                    p_ring[p_head] = new_p;
                    win_pow_sum = win_pow_sum - old_p + new_p as u64;
                    p_head += 1;
                    if p_head == est_bits {
                        p_head = 0;
                    }
                }

                if win_pow_sum < min_win_pow {
                    d_filled = false;
                    let next = pos_q8.saturating_add(sps_q8);
                    if next == pos_q8 {
                        break;
                    }
                    pos_q8 = next;
                    continue;
                }

                if !d_filled {
                    for (k, slot) in d_ring.iter_mut().take(est_bits).enumerate() {
                        *slot =
                            discrim_filtered_q8(view, pos_q8 + k as u32 * sps_q8, self.half_win);
                    }
                    d_head = 0;
                    d_filled = true;
                } else {
                    d_ring[d_head] =
                        discrim_filtered_q8(view, pos_q8 + tail_offset_q8, self.half_win);
                    d_head += 1;
                    if d_head == est_bits {
                        d_head = 0;
                    }
                }

                // Step 1: fast local DC estimate over the cached candidate sync window.
                let mut sum_pos: i64 = 0;
                let mut cnt_pos: i64 = 0;
                let mut sum_neg: i64 = 0;
                let mut cnt_neg: i64 = 0;
                let mut sum_all: i64 = 0;
                let mut min_v: i32 = i32::MAX;
                let mut max_v: i32 = i32::MIN;
                let mut idx = d_head;
                for _ in 0..est_bits {
                    let v = d_ring[idx];
                    idx += 1;
                    if idx == est_bits {
                        idx = 0;
                    }
                    sum_all += v as i64;
                    if v < min_v {
                        min_v = v;
                    }
                    if v > max_v {
                        max_v = v;
                    }
                }
                let rough_dc = if max_v > min_v {
                    // Blend midpoint and mean to tolerate both balanced and skewed sync words.
                    let mid = ((max_v as i64 + min_v as i64) / 2) as i32;
                    let mean = (sum_all / est_bits as i64) as i32;
                    (mid * 3 + mean) / 4
                } else {
                    (sum_all / est_bits as i64) as i32
                };

                // Quick sync correlation under rough_dc using the cached values.
                let mut rx_sync: u32 = 0;
                let mut idx = d_head;
                for _ in 0..est_bits {
                    let v = d_ring[idx] - rough_dc;
                    idx += 1;
                    if idx == est_bits {
                        idx = 0;
                    }
                    rx_sync = (rx_sync << 1) | ((v >= 0) as u32);
                }
                let sync_err = (rx_sync ^ target_sync).count_ones() as u8;
                if sync_err <= max_sync_errors {
                    // Refine DC offset using known sync-word bit polarities (immune to skew!).
                    let mut idx = d_head;
                    for k in 0..est_bits {
                        let expected_bit = (target_sync >> (est_bits - 1 - k)) & 1;
                        let v = d_ring[idx];
                        idx += 1;
                        if idx == est_bits {
                            idx = 0;
                        }
                        if expected_bit != 0 {
                            sum_pos += v as i64;
                            cnt_pos += 1;
                        } else {
                            sum_neg += v as i64;
                            cnt_neg += 1;
                        }
                    }
                    let refined_dc = if cnt_pos > 0 && cnt_neg > 0 {
                        (((sum_pos / cnt_pos) + (sum_neg / cnt_neg)) / 2) as i32
                    } else {
                        rough_dc
                    };
                    // First fine-tune fractional timing offset using `refined_dc` so preamble
                    // and sync CFO refinement are evaluated right at the symbol eye centre.
                    let mut best_pos_q8 = pos_q8;
                    let mut best_eye: i64 = i64::MIN;
                    let fine_step = (sps_q8 / 8).max(16);
                    for offset_idx in -4i32..=4 {
                        let cand = pos_q8 as i64 + offset_idx as i64 * fine_step as i64;
                        if cand < 256 {
                            continue;
                        }
                        let mut eye: i64 = 0;
                        for k in 0..est_bits {
                            let expected_bit = (target_sync >> (est_bits - 1 - k)) & 1;
                            let v = discrim_filtered_q8(
                                view,
                                cand as u32 + k as u32 * sps_q8,
                                self.half_win,
                            ) - refined_dc;
                            eye += if expected_bit != 0 { v as i64 } else { -(v as i64) };
                        }
                        if eye > best_eye {
                            best_eye = eye;
                            best_pos_q8 = cand as u32;
                        }
                    }

                    // Recompute CFO DC offset at the eye-centred `best_pos_q8`, blending the
                    // sync-word balanced estimate with the alternating preamble mean.
                    let mut c_pos: i64 = 0;
                    let mut c_pos_n: i64 = 0;
                    let mut c_neg: i64 = 0;
                    let mut c_neg_n: i64 = 0;
                    for k in 0..est_bits {
                        let expected_bit = (target_sync >> (est_bits - 1 - k)) & 1;
                        let v = discrim_filtered_q8(
                            view,
                            best_pos_q8 + k as u32 * sps_q8,
                            self.half_win,
                        );
                        if expected_bit != 0 {
                            c_pos += v as i64;
                            c_pos_n += 1;
                        } else {
                            c_neg += v as i64;
                            c_neg_n += 1;
                        }
                    }
                    let centred_sync_dc = if c_pos_n > 0 && c_neg_n > 0 {
                        (((c_pos / c_pos_n) + (c_neg / c_neg_n)) / 2) as i32
                    } else {
                        refined_dc
                    };
                    // Skip the preamble bit immediately adjacent to sync (`k = 1`) to eliminate
                    // edge ISI from the first sync bit.
                    let final_dc = if best_pos_q8 >= (pre_len_bits as u32 + 2) * sps_q8 {
                        let mut p_sum: i64 = 0;
                        let mut p_min: i32 = i32::MAX;
                        let mut p_max: i32 = i32::MIN;
                        let mut p_cnt: i64 = 0;
                        for k in 2..=(pre_len_bits + 1) {
                            let p_pos = best_pos_q8 - k as u32 * sps_q8;
                            let pv = discrim_filtered_q8(view, p_pos, self.half_win);
                            p_sum += pv as i64;
                            if pv < p_min {
                                p_min = pv;
                            }
                            if pv > p_max {
                                p_max = pv;
                            }
                            p_cnt += 1;
                        }
                        if p_cnt == pre_len_bits as i64
                            && (p_max as i64 - p_min as i64) >= self.config.expected_dphi() as i64
                        {
                            ((centred_sync_dc as i64 + p_sum / p_cnt) / 2) as i32
                        } else {
                            centred_sync_dc
                        }
                    } else {
                        centred_sync_dc
                    };

                    // Ensure sync eye has real energy above flat silence.
                    let min_eye = (self.config.expected_dphi() as i64 * est_bits as i64) / 8;
                    if best_eye >= min_eye {
                        let payload_pos_q8 = best_pos_q8 + est_bits as u32 * sps_q8;
                        let (rssi_dbfs_x10, snr_db_x10) = self.read_bytes_from(
                            view,
                            payload_pos_q8,
                            final_dc,
                            msb_first,
                            out_buf,
                            None,
                        );
                        if accept(out_buf) {
                            return Some(GfskPacketMeta {
                                payload_start_idx: (payload_pos_q8 >> 8) as usize,
                                cfo_dphi: final_dc,
                                cfo_hz: self.dphi_to_hz(final_dc),
                                rssi_dbfs_x10,
                                snr_db_x10,
                                sync_bit_errors: sync_err,
                            });
                        }
                    }
                }

                pos_q8 = pos_q8.saturating_add(sps_q8);
            }
        }
        None
    }
}

// ---------------------------------------------------------------------------
// Clean-room Gaussian-filtered FSK modulator (strictly tx-lab / unit tests)
// ---------------------------------------------------------------------------

/// Pure integer approximation of `exp(-x)` for `x >= 0` in Q24 (`1.0 == 1<<24`).
///
/// Range-reduces `x` modulo `ln(2)` and evaluates a degree-5 Taylor polynomial.
#[cfg(any(test, feature = "tx-lab"))]
fn exp_neg_q24(x_q16: u32) -> i64 {
    const LN2_Q16: u32 = 45426; // 0.693147 * 65536
    const ONE_Q24: i64 = 1 << 24;
    let k = x_q16 / LN2_Q16;
    if k >= 24 {
        return 0;
    }
    let r_q16 = (x_q16 % LN2_Q16) as i64;
    // Scale r to Q24: r_q24 = r_q16 << 8.
    let r = r_q16 << 8;
    let mut term = ONE_Q24;
    let mut sum = ONE_Q24;
    // 5 terms suffice because r <= ln(2) ~= 0.693 (error < 1e-4).
    for n in 1..=6i64 {
        term = (term * r) / (n * ONE_Q24);
        if n % 2 == 1 {
            sum -= term;
        } else {
            sum += term;
        }
    }
    sum.max(0) >> k
}

/// Pure integer Abramowitz & Stegun 7.1.26 approximation of `erf(x)` in Q24 (`1.0 == 1<<24`).
///
/// `x_q24` is signed Q24 (`1.0 == 1<<24`). Accurate to `< 2e-5` across all `x`.
#[cfg(any(test, feature = "tx-lab"))]
fn erf_q24(x_q24: i64) -> i64 {
    const ONE: i64 = 1 << 24;
    const P: i64 = 5_496_066; // 0.3275911 * 2^24
    const A1: i64 = 4_275_331; //  0.254829592 * 2^24
    const A2: i64 = -4_773_063; // -0.284496736 * 2^24
    const A3: i64 = 23_847_366; //  1.421413741 * 2^24
    const A4: i64 = -24_379_847; // -1.453152027 * 2^24
    const A5: i64 = 17_807_428; //  1.061405429 * 2^24

    let neg = x_q24 < 0;
    let ax = x_q24.abs();
    // For |x| >= 4.0, erf(x) == +/- 1.0 to within 1.5e-8.
    if ax >= (4 * ONE) {
        return if neg { -ONE } else { ONE };
    }
    let denom = ONE + (((P as i128 * ax as i128) >> 24) as i64);
    let t = (((ONE as i128) << 24) / denom as i128) as i64;
    let mut poly = A5;
    poly = (((poly as i128 * t as i128) >> 24) as i64) + A4;
    poly = (((poly as i128 * t as i128) >> 24) as i64) + A3;
    poly = (((poly as i128 * t as i128) >> 24) as i64) + A2;
    poly = (((poly as i128 * t as i128) >> 24) as i64) + A1;
    poly = ((poly as i128 * t as i128) >> 24) as i64;

    // x^2 in Q16: ((ax >> 8)^2) >> 16.
    let ax_q16 = (ax >> 8) as u64;
    let x2_q16 = ((ax_q16 * ax_q16) >> 16).min(u32::MAX as u64) as u32;
    let exp_val = exp_neg_q24(x2_q16);
    let y = ONE - (((poly as i128 * exp_val as i128) >> 24) as i64);
    let clamped = y.clamp(0, ONE);
    if neg { -clamped } else { clamped }
}

/// Rect-convolved GFSK Gaussian pulse response `0.5 * (erf(alpha*(u+0.5)) - erf(alpha*(u-0.5)))`
/// in Q24 (`1.0 == 1<<24`), evaluated directly with zero stack table.
///
/// `u_q12` is distance from symbol centre in symbol periods (`4096 == 1.0 Ts`).
/// `bt_x10` is the bandwidth-time product multiplied by 10 (e.g. `5` for `BT = 0.5`).
#[cfg(any(test, feature = "tx-lab"))]
fn gaussian_weight_q24(u_q12: i32, bt_x10: u8) -> i64 {
    let abs_u = u_q12.unsigned_abs();
    // Truncate outside +/- 2.0 symbol periods where rect-convolved GFSK pulse is < 1e-6.
    if abs_u > 8192 {
        return 0;
    }
    // alpha = pi * BT * sqrt(2 / ln(2)) ~= 5.336446 * BT.
    // In Q12: 5.336446 * 4096 / 10 = 2185.81 -> 2186 per 0.1 BT.
    let alpha_q12 = (bt_x10 as i64) * 2186;
    // Q12 * Q12 = Q24.
    let x_plus_q24 = alpha_q12 * (u_q12 as i64 + 2048);
    let x_minus_q24 = alpha_q12 * (u_q12 as i64 - 2048);
    ((erf_q24(x_plus_q24) - erf_q24(x_minus_q24)) >> 1).max(0)
}

/// Modulate a bit stream (packed bytes, MSB- or LSB-first) using constant-envelope GFSK.
///
/// Strictly gated behind `#[cfg(any(test, feature = "tx-lab"))]` and requires a valid
/// [`TxPermitToken`].
#[cfg(any(test, feature = "tx-lab"))]
pub fn gfsk_modulate_bytes(
    bytes: &[u8],
    cfg: &GfskConfig,
    amplitude: i16,
    bt_x10: u8,
    msb_first: bool,
    permit: &TxPermitToken,
    out: &mut [IqSample],
) -> Result<usize, RcError> {
    permit.validate_ism_24()?;
    cfg.validate()?;
    if bt_x10 == 0 || amplitude <= 0 {
        return Err(RcError::InvalidConfig);
    }
    let total_bits = bytes.len() * 8;
    let sps_q8 = cfg.sps_q8() as u64;
    let total_samples = ((total_bits as u64 * sps_q8) >> 8) as usize;
    if out.len() < total_samples {
        return Err(RcError::BufferTooShort);
    }
    let bit_at = |idx: i32| -> i64 {
        if idx < 0 || idx as usize >= total_bits {
            return if idx < 0 { 1 } else { -1 };
        }
        let ui = idx as usize;
        let b = bytes[ui / 8];
        let shift = if msb_first { 7 - (ui % 8) } else { ui % 8 };
        if ((b >> shift) & 1) != 0 { 1 } else { -1 }
    };

    // Phase step in Q32 units per sample for full +deviation_hz.
    let dev_phase_q32 = (((cfg.deviation_hz as u64) << 32) / cfg.sample_rate_hz as u64) as i64;
    let mut phase_q32: u32 = 0;

    for (n, dst) in out.iter_mut().take(total_samples).enumerate() {
        // Fractional symbol coordinate `t_q12` (4096 == 1.0 symbol).
        let t_q12 = ((((n as u64) << 20) / sps_q8) as i64) - 2048;
        let sym_k = (t_q12 + 2048) >> 12;
        let frac_q12 = t_q12 - (sym_k << 12);

        // Convolve neighbouring symbols {-2..=+2} with normalised Gaussian weights on the fly.
        let mut w_sum: i64 = 0;
        let mut b_sum: i64 = 0;
        for d in -2i32..=2 {
            let u_q12 = frac_q12 as i32 - d * 4096;
            let w = gaussian_weight_q24(u_q12, bt_x10);
            w_sum += w;
            b_sum += w * bit_at(sym_k as i32 + d);
        }
        let shaped_q24 = if w_sum > 0 {
            (b_sum << 24) / w_sum
        } else {
            bit_at(sym_k as i32) << 24
        };
        let dphi_q32 = ((dev_phase_q32 as i128 * shaped_q24 as i128) >> 24) as i64;
        phase_q32 = phase_q32.wrapping_add(dphi_q32 as u32);
        let (sin_q15, cos_q15) = sin_cos_q15((phase_q32 >> 16) as u16);
        let i = ((cos_q15 as i32 * amplitude as i32) >> 15) as i16;
        let q_raw = ((sin_q15 as i32 * amplitude as i32) >> 15) as i16;
        let q = if cfg.invert_q {
            q_raw.saturating_neg()
        } else {
            q_raw
        };
        *dst = IqSample { i, q };
    }
    Ok(total_samples)
}

// ---------------------------------------------------------------------------
// Clean-room DSSS / O-QPSK chip correlator & PN64 despreader
// ---------------------------------------------------------------------------

/// Correlate a packed 64-chip word against `pn64` (returns `[-64, 64]`).
///
/// Exact match returns `+64`; exact complement returns `-64`.
#[inline]
pub const fn pn64_correlate_hard(chips: u64, pn64: u64) -> i32 {
    let matches = (!(chips ^ pn64)).count_ones() as i32;
    matches * 2 - 64
}

/// Correlate 64 soft chip metrics (`[-127, 127]`) against `pn64` (chip 0 = LSB).
#[inline]
pub fn pn64_correlate_soft(soft_chips: &[i8; 64], pn64: u64) -> i32 {
    let mut acc: i32 = 0;
    for (idx, &s) in soft_chips.iter().enumerate() {
        let sign = if ((pn64 >> idx) & 1) != 0 { 1 } else { -1 };
        acc += (s as i32) * sign;
    }
    acc
}

/// Correlate 32 soft chip metrics (`[-127, 127]`) against a 32-chip PN code (chip 0 = LSB).
#[inline]
pub fn pn32_correlate_soft(soft_chips: &[i8], pn32: u32) -> i32 {
    let mut acc: i32 = 0;
    let n = soft_chips.len().min(32);
    for (idx, &s) in soft_chips.iter().take(n).enumerate() {
        let sign = if ((pn32 >> idx) & 1) != 0 { 1 } else { -1 };
        acc += (s as i32) * sign;
    }
    acc
}

/// Generate a clean-room 32-bit Sylvester-Hadamard Walsh row (`row` in `0..8`, stride 4)
/// whitened by `mask`.
///
/// Any two distinct rows have exact zero cross-correlation, while XORing with a pseudo-random
/// LFSR `mask` keeps autocorrelation sidelobes low for frame synchronisation.
pub const fn clean_room_walsh32_pn(row: u8, mask: u32) -> u32 {
    // Rows use orthogonal basis indices {0, 4, 8, 12, 16, 20, 24, 28}.
    let r = (row & 0x07) as u32 * 4;
    let mut code: u32 = 0;
    let mut c: u32 = 0;
    while c < 32 {
        let parity = (c & r).count_ones() & 1;
        code |= parity << c;
        c += 1;
    }
    code ^ mask
}

/// Clean-room 32-chip LFSR whitening mask for low nibble (fixed algebraic seed `0xA7C3`).
pub const CLEAN_ROOM_PN_MASK_LO: u32 = 0x9D3A_6E51;
/// Clean-room 32-chip LFSR whitening mask for high nibble (fixed algebraic seed `0x591B`).
pub const CLEAN_ROOM_PN_MASK_HI: u32 = 0x4B72_C8E6;

/// Encode one byte into a clean-room 64-chip PN64 word (`low nibble` in bits `0..32`,
/// `high nibble` in bits `32..64`).
///
/// Each 4-bit nibble selects one of 8 orthogonal Walsh-32 rows (bits `0..3`) and its polarity
/// (bit `3`), giving 16 antipodal/orthogonal codes per nibble with `16`-chip minimum distance
/// (and `32`-chip antipodal distance) after XORing with a clean-room whitening mask.
pub const fn pn64_encode_byte(byte: u8) -> u64 {
    let lo = byte & 0x0F;
    let hi = (byte >> 4) & 0x0F;
    let mut lo_pn = clean_room_walsh32_pn(lo & 0x07, CLEAN_ROOM_PN_MASK_LO);
    if (lo & 0x08) != 0 {
        lo_pn = !lo_pn;
    }
    let mut hi_pn = clean_room_walsh32_pn(hi & 0x07, CLEAN_ROOM_PN_MASK_HI);
    if (hi & 0x08) != 0 {
        hi_pn = !hi_pn;
    }
    (lo_pn as u64) | ((hi_pn as u64) << 32)
}

/// Despread a 64-chip soft metric block into the nearest byte and its cumulative correlation score.
pub fn pn64_decode_byte_soft(soft_chips: &[i8; 64]) -> (u8, i32) {
    let lo_slice = &soft_chips[0..32];
    let hi_slice = &soft_chips[32..64];

    let mut best_lo: u8 = 0;
    let mut best_lo_score: i32 = i32::MIN;
    for row in 0..8u8 {
        let pn = clean_room_walsh32_pn(row, CLEAN_ROOM_PN_MASK_LO);
        let c = pn32_correlate_soft(lo_slice, pn);
        let abs_c = c.abs();
        if abs_c > best_lo_score {
            best_lo_score = abs_c;
            best_lo = if c >= 0 { row } else { row | 0x08 };
        }
    }

    let mut best_hi: u8 = 0;
    let mut best_hi_score: i32 = i32::MIN;
    for row in 0..8u8 {
        let pn = clean_room_walsh32_pn(row, CLEAN_ROOM_PN_MASK_HI);
        let c = pn32_correlate_soft(hi_slice, pn);
        let abs_c = c.abs();
        if abs_c > best_hi_score {
            best_hi_score = abs_c;
            best_hi = if c >= 0 { row } else { row | 0x08 };
        }
    }

    (best_lo | (best_hi << 4), best_lo_score + best_hi_score)
}

/// Despread a hard 64-chip word into the nearest byte and its match margin (`[0, 64]`).
pub fn pn64_decode_byte_hard(chips: u64) -> (u8, i32) {
    let lo_chips = chips as u32;
    let hi_chips = (chips >> 32) as u32;
    let mut best_lo: u8 = 0;
    let mut best_lo_abs: i32 = -1;
    let mut best_hi: u8 = 0;
    let mut best_hi_abs: i32 = -1;
    for row in 0..8u8 {
        let m_lo = (!(lo_chips ^ clean_room_walsh32_pn(row, CLEAN_ROOM_PN_MASK_LO))).count_ones() as i32;
        let c_lo = m_lo * 2 - 32;
        if c_lo.abs() > best_lo_abs {
            best_lo_abs = c_lo.abs();
            best_lo = if c_lo >= 0 { row } else { row | 0x08 };
        }
        let m_hi = (!(hi_chips ^ clean_room_walsh32_pn(row, CLEAN_ROOM_PN_MASK_HI))).count_ones() as i32;
        let c_hi = m_hi * 2 - 32;
        if c_hi.abs() > best_hi_abs {
            best_hi_abs = c_hi.abs();
            best_hi = if c_hi >= 0 { row } else { row | 0x08 };
        }
    }
    (best_lo | (best_hi << 4), best_lo_abs + best_hi_abs)
}

/// Parameters for non-coherent O-QPSK / MSK `1 Mchip/s` DSSS links.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DsssConfig {
    pub sample_rate_hz: u32,
    pub chip_rate_hz: u32,
    /// Set `true` for raw ESP32-S3 IQ (`I - jQ`).
    pub invert_q: bool,
}

impl DsssConfig {
    /// Validate chip rate and sample rate (`>= 2` samples per chip).
    pub const fn validate(&self) -> Result<(), RcError> {
        if self.sample_rate_hz == 0 || self.chip_rate_hz == 0 {
            return Err(RcError::InvalidConfig);
        }
        if self.sample_rate_hz < self.chip_rate_hz.saturating_mul(2) {
            return Err(RcError::InvalidRate);
        }
        Ok(())
    }

    /// Samples per chip in Q8 fixed-point.
    #[inline]
    pub const fn spc_q8(&self) -> u32 {
        (((self.sample_rate_hz as u64) << 8) / self.chip_rate_hz as u64) as u32
    }

    /// Expected phase step magnitude per sample for half-sine O-QPSK/MSK (`±chip_rate / 4`).
    #[inline]
    pub const fn expected_dphi(&self) -> i32 {
        (((self.chip_rate_hz as u64) << 14) / self.sample_rate_hz as u64) as i32
    }

    /// Return a copy with an integer decimation factor applied.
    #[inline]
    pub const fn decimated(&self, factor: usize) -> Self {
        let f = if factor == 0 { 1 } else { factor as u32 };
        Self {
            sample_rate_hz: self.sample_rate_hz / f,
            chip_rate_hz: self.chip_rate_hz,
            invert_q: self.invert_q,
        }
    }
}

/// Metadata returned when a PN64-spread DSSS frame matches.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DsssFrameMeta {
    pub payload_start_chip: usize,
    pub cfo_dphi: i32,
    pub cfo_hz: i32,
    pub sync_corr: i32,
    pub rssi_dbfs_x10: i16,
    pub snr_db_x10: i16,
}

/// Non-coherent O-QPSK / MSK DSSS chip demodulator and PN64 despreader.
///
/// Half-sine O-QPSK maps consecutive chips into `±pi/2` phase shifts (`±chip_rate / 4`), so
/// differential-phase chip recovery is invariant to carrier phase, tolerant to CFO via DC
/// removal, and gains ~18 dB of processing gain from 64-chip PN despreading.
#[derive(Clone, Copy, Debug)]
pub struct DsssDemod {
    pub config: DsssConfig,
    half_win: usize,
}

impl DsssDemod {
    /// Construct a new DSSS demodulator.
    pub fn new(config: DsssConfig) -> Result<Self, RcError> {
        config.validate()?;
        let spc = (config.spc_q8() >> 8) as usize;
        let half_win = (spc / 4).min(4);
        Ok(Self { config, half_win })
    }

    /// Convert raw discriminator DC offset to Hz.
    #[inline]
    pub const fn dphi_to_hz(&self, dphi: i32) -> i32 {
        ((dphi as i64 * self.config.sample_rate_hz as i64) >> 16) as i32
    }

    /// Read a soft chip metric in `[-127, 127]` at fractional position `pos_q8`.
    #[inline]
    fn soft_chip_at(&self, view: &IqView<'_>, pos_q8: u32, dc_dphi: i32) -> i8 {
        let d = discrim_filtered_q8(view, pos_q8, self.half_win) - dc_dphi;
        let exp = self.config.expected_dphi().max(1);
        ((d as i64 * 127) / exp as i64).clamp(-127, 127) as i8
    }

    /// Search `view` for a 64-chip PN `sync_pn`, despread `out_bytes.len()` PN64-encoded bytes,
    /// and verify via `accept`.
    pub fn find_and_despread<F>(
        &self,
        view: &IqView<'_>,
        sync_pn: u64,
        min_sync_corr: i32,
        out_bytes: &mut [u8],
        mut accept: F,
    ) -> Option<DsssFrameMeta>
    where
        F: FnMut(&[u8]) -> bool,
    {
        if out_bytes.is_empty() {
            return None;
        }
        let spc_q8 = self.config.spc_q8();
        let total_chips = 64 + out_bytes.len() * 64;
        let min_samples = (((total_chips as u64) * spc_q8 as u64) >> 8) as usize + 4;
        if view.len() < min_samples {
            return None;
        }
        let spc_int = (spc_q8 >> 8).max(1);
        let phase_count = spc_int.clamp(2, 4);
        let phase_step_q8 = spc_q8 / phase_count;
        let max_start_q8 = ((view.len().saturating_sub(1) as u32) << 8)
            .saturating_sub((total_chips.saturating_sub(1)) as u32 * spc_q8);
        let expected = self.config.expected_dphi().max(1);

        for phase in 0..phase_count {
            let mut pos_q8 = phase * phase_step_q8 + (1u32 << 8);
            while pos_q8 <= max_start_q8 {
                // Estimate local DC offset across the 64-chip candidate sync window.
                let mut sum: i64 = 0;
                for c in 0..64u32 {
                    sum += discrim_filtered_q8(view, pos_q8 + c * spc_q8, self.half_win) as i64;
                }
                let rough_dc = (sum / 64) as i32;

                // Correlate hard chips against `sync_pn`.
                let mut hard_chips: u64 = 0;
                for c in 0..64u32 {
                    let v =
                        discrim_filtered_q8(view, pos_q8 + c * spc_q8, self.half_win) - rough_dc;
                    if v >= 0 {
                        hard_chips |= 1u64 << c;
                    }
                }
                let hard_corr = pn64_correlate_hard(hard_chips, sync_pn);
                if hard_corr >= min_sync_corr {
                    // Refine DC offset using known sync chip signs.
                    let mut sum_pos: i64 = 0;
                    let mut cnt_pos: i64 = 0;
                    let mut sum_neg: i64 = 0;
                    let mut cnt_neg: i64 = 0;
                    for c in 0..64u32 {
                        let v = discrim_filtered_q8(view, pos_q8 + c * spc_q8, self.half_win);
                        if ((sync_pn >> c) & 1) != 0 {
                            sum_pos += v as i64;
                            cnt_pos += 1;
                        } else {
                            sum_neg += v as i64;
                            cnt_neg += 1;
                        }
                    }
                    let refined_dc = if cnt_pos > 0 && cnt_neg > 0 {
                        (((sum_pos / cnt_pos) + (sum_neg / cnt_neg)) / 2) as i32
                    } else {
                        rough_dc
                    };

                    // Fine timing search around pos_q8 using soft correlation.
                    let mut best_pos_q8 = pos_q8;
                    let mut best_soft_corr: i32 = i32::MIN;
                    let fine_step = (spc_q8 / 8).max(16);
                    for off in -3i32..=3 {
                        let cand = pos_q8 as i64 + off as i64 * fine_step as i64;
                        if cand < 256 {
                            continue;
                        }
                        let mut corr: i32 = 0;
                        for c in 0..64u32 {
                            let s = self.soft_chip_at(view, cand as u32 + c * spc_q8, refined_dc);
                            let sign = if ((sync_pn >> c) & 1) != 0 { 1 } else { -1 };
                            corr += s as i32 * sign;
                        }
                        if corr > best_soft_corr {
                            best_soft_corr = corr;
                            best_pos_q8 = cand as u32;
                        }
                    }

                    // Despread payload bytes with soft PN64 correlation.
                    let mut chip_pos_q8 = best_pos_q8 + 64 * spc_q8;
                    let mut sig_abs_sum: u64 = 0;
                    let mut sig_sq_sum: u64 = 0;
                    let mut pow_acc: u64 = 0;
                    let mut pow_cnt: u64 = 0;
                    let mut soft_block = [0i8; 64];

                    for byte in out_bytes.iter_mut() {
                        for (c, slot) in soft_block.iter_mut().enumerate() {
                            let cp = chip_pos_q8 + c as u32 * spc_q8;
                            let d = discrim_filtered_q8(view, cp, self.half_win) - refined_dc;
                            *slot = ((d as i64 * 127) / expected as i64).clamp(-127, 127) as i8;
                            let a = d.unsigned_abs() as u64;
                            sig_abs_sum += a;
                            sig_sq_sum += a * a;
                            let si = (cp >> 8) as usize;
                            if si < view.len() {
                                pow_acc += view.get(si).power_u64();
                                pow_cnt += 1;
                            }
                        }
                        let (decoded, _score) = pn64_decode_byte_soft(&soft_block);
                        *byte = decoded;
                        chip_pos_q8 = chip_pos_q8.saturating_add(64 * spc_q8);
                    }

                    if accept(out_bytes) {
                        let total_c = (out_bytes.len() * 64) as u64;
                        let mean_pow = if pow_cnt > 0 { pow_acc / pow_cnt } else { 0 };
                        let mean_sig = sig_abs_sum / total_c.max(1);
                        let mean_sq = sig_sq_sum / total_c.max(1);
                        let var = mean_sq.saturating_sub(mean_sig * mean_sig).max(1);
                        return Some(DsssFrameMeta {
                            payload_start_chip: (best_pos_q8 >> 8) as usize,
                            cfo_dphi: refined_dc,
                            cfo_hz: self.dphi_to_hz(refined_dc),
                            sync_corr: best_soft_corr,
                            rssi_dbfs_x10: power_to_dbfs_x10(mean_pow),
                            snr_db_x10: ratio_to_db_x10(mean_sig * mean_sig, var),
                        });
                    }
                }
                pos_q8 = pos_q8.saturating_add(spc_q8);
            }
        }
        None
    }
}

/// Modulate a slice of `u64` 64-chip PN words (LSB chip first per word) as constant-envelope
/// half-sine O-QPSK / MSK (`±pi/2` phase shift per chip).
///
/// Strictly gated behind `#[cfg(any(test, feature = "tx-lab"))]` and requires a [`TxPermitToken`].
#[cfg(any(test, feature = "tx-lab"))]
pub fn dsss_modulate_pn64_words(
    words: &[u64],
    cfg: &DsssConfig,
    amplitude: i16,
    permit: &TxPermitToken,
    out: &mut [IqSample],
) -> Result<usize, RcError> {
    permit.validate_ism_24()?;
    cfg.validate()?;
    if amplitude <= 0 {
        return Err(RcError::InvalidConfig);
    }
    let total_chips = words.len() * 64;
    let spc_q8 = cfg.spc_q8() as u64;
    let total_samples = ((total_chips as u64 * spc_q8) >> 8) as usize;
    if out.len() < total_samples {
        return Err(RcError::BufferTooShort);
    }
    // Exact MSK constant chip frequency (+/- chip_rate/4 Hz): integrates to exact +/- pi/2
    // (0x4000_0000 in Q32) per chip regardless of samples-per-chip, eliminating Riemann
    // integration error and spectral bloat at low oversampling ratios.
    let mut phase_q32: u32 = 0;
    let chip_phase_q32 = (((cfg.chip_rate_hz as u64) << 30) / cfg.sample_rate_hz as u64) as i64;
    for (n, dst) in out.iter_mut().take(total_samples).enumerate() {
        let chip_idx = (((n as u64) * cfg.chip_rate_hz as u64) / cfg.sample_rate_hz as u64) as usize;
        let chip_bit = if chip_idx < total_chips {
            (words[chip_idx / 64] >> (chip_idx % 64)) & 1
        } else {
            0
        };
        let sign: i64 = if chip_bit != 0 { 1 } else { -1 };
        phase_q32 = phase_q32.wrapping_add((sign * chip_phase_q32) as u32);
        let (sin_q15, cos_q15) = sin_cos_q15((phase_q32 >> 16) as u16);
        let i = ((cos_q15 as i32 * amplitude as i32) >> 15) as i16;
        let q_raw = ((sin_q15 as i32 * amplitude as i32) >> 15) as i16;
        let q = if cfg.invert_q {
            q_raw.saturating_neg()
        } else {
            q_raw
        };
        *dst = IqSample { i, q };
    }
    Ok(total_samples)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fixed_point_trig_and_sqrt_accuracy() {
        assert_eq!(isqrt_u64(0), 0);
        assert_eq!(isqrt_u64(1), 1);
        assert_eq!(isqrt_u64(144), 12);
        assert_eq!(isqrt_u64(1_000_000), 1000);
        assert_eq!(isqrt_u64(u64::MAX), u32::MAX);

        for deg in (0..360).step_by(5) {
            let phase = ((deg as u32 * 65536) / 360) as u16;
            let (s, c) = sin_cos_q15(phase);
            let expected_s = ((deg as f64).to_radians().sin() * 32767.0).round() as i32;
            let expected_c = ((deg as f64).to_radians().cos() * 32767.0).round() as i32;
            assert!((s as i32 - expected_s).abs() <= 16, "deg={deg} s={s} exp={expected_s}");
            assert!((c as i32 - expected_c).abs() <= 16, "deg={deg} c={c} exp={expected_c}");
            let ang = atan2_q15(s as i32, c as i32);
            let err = (ang - phase as i16 as i32).abs();
            let wrapped_err = err.min(65536 - err);
            assert!(wrapped_err <= 32, "deg={deg} err={wrapped_err}");
        }
    }

    #[test]
    fn pn64_orthogonality_and_error_correction() {
        for b in 0u8..=255 {
            let w = pn64_encode_byte(b);
            assert_eq!(pn64_decode_byte_hard(w), (b, 64));
            // Flip up to 3 chips in each nibble (6 chips total); Walsh-32 must still recover.
            let flipped = w ^ 0x0000_0007_0000_0007;
            assert_eq!(pn64_decode_byte_hard(flipped).0, b);
        }
    }

    #[test]
    fn permit_token_rejects_unauthorised_or_out_of_band() {
        assert_eq!(
            TxPermitToken::issue_lab_permit(false, true, true, 2440),
            Err(RcError::TxNotPermitted)
        );
        assert_eq!(
            TxPermitToken::issue_lab_permit(true, false, true, 2440),
            Err(RcError::TxNotPermitted)
        );
        assert_eq!(
            TxPermitToken::issue_lab_permit(true, true, false, 2440),
            Err(RcError::TxNotPermitted)
        );
        assert_eq!(
            TxPermitToken::issue_lab_permit(true, true, true, 2399),
            Err(RcError::InvalidFrequency)
        );
        assert!(TxPermitToken::issue_lab_permit(true, true, true, 2400).is_ok());
        assert!(TxPermitToken::issue_lab_permit(true, true, true, 2483).is_ok());
    }
}
