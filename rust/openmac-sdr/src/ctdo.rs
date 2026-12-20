//! Zero-Wire Carrier-Tower-Disciplined Oscillator (CTDO).
//!
//! Tracks passive commercial LTE cell observations over time to discipline the
//! ESP32-S3's 40 MHz crystal oscillator with **zero GPS, zero sync wire, and
//! zero RF transmission**. Commercial eNodeBs are GPS/GNSS-disciplined to
//! stratum-1 frequency stability, giving an opportunistic reference across
//! Australia/Brisbane Bands 1, 3 (subset), 7, and 40.
//!
//! Pure `core` (`#![no_std]` compatible), zero heap allocation.

#![allow(dead_code)]

use crate::lte_scan::LteCellObservation;
use crate::SdrError;

/// Maximum safe crystal frequency correction magnitude (`±100 ppm`).
pub const CTDO_MAX_CORR_PPB: i32 = 100_000;
/// Compact persisted NVS record length in bytes.
pub const CTDO_NVS_RECORD_LEN: usize = 16;
/// Default ESP32-S3 CPU clock frequency in MHz.
pub const CTDO_DEFAULT_CPU_MHZ: u32 = 240;

const NVS_MAGIC: [u8; 2] = *b"CT";
const NVS_VERSION: u8 = 1;
const HIST_CAP: usize = 7;

/// Lock-state progression of the CTDO frequency/epoch tracker.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum CtdoLockState {
    /// No valid tower observation has been accepted yet.
    Unlocked = 0,
    /// Gathering consistent observations to narrow frequency uncertainty.
    Acquiring = 1,
    /// Frequency correction converged and actively disciplined.
    Locked = 2,
    /// No fresh observation within `holdover_timeout_ms`; holding last estimate.
    Holdover = 3,
}

impl CtdoLockState {
    #[inline]
    const fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(CtdoLockState::Unlocked),
            1 => Some(CtdoLockState::Acquiring),
            2 => Some(CtdoLockState::Locked),
            3 => Some(CtdoLockState::Holdover),
            _ => None,
        }
    }
}

/// Tuning parameters for [`CtdoState`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CtdoConfig {
    /// Hard clamp on reported `corr_ppb` (`±max_corr_ppb`).
    pub max_corr_ppb: i32,
    /// Reject observations whose absolute `xtal_ppb` exceeds this sanity bound.
    pub max_input_ppb: i32,
    /// Minimum PSS in-band SNR in tenths of a dB (`30` = `3.0 dB`).
    pub min_snr_db_x10: i16,
    /// Accepted observations required before transitioning `Acquiring -> Locked`.
    pub acquiring_obs: u32,
    /// Maximum uncertainty (ppb) permitted to enter or return to `Locked`.
    pub lock_uncertainty_ppb: u32,
    /// Base median-gate half-width (ppb) for outlier rejection.
    pub gate_base_ppb: i32,
    /// Huber clipping bound (ppb) applied to innovations once acquiring completes.
    pub huber_delta_ppb: i32,
    /// Steady-state EWMA gain in Q8 (`64` = `0.25`).
    pub ewma_alpha_q8: u16,
    /// Elapsed milliseconds without an accepted update before entering `Holdover`.
    pub holdover_timeout_ms: u32,
    /// Uncertainty growth rate (ppb per minute) while in `Holdover`.
    pub holdover_drift_ppb_per_min: u32,
    /// Consecutive outliers before re-seeding the median tracker (guards against
    /// large crystal temperature jumps or rebooting onto a different baseline).
    pub max_consecutive_outliers: u8,
}

impl Default for CtdoConfig {
    fn default() -> Self {
        Self::default_config()
    }
}

impl CtdoConfig {
    /// Conservative defaults suited to an ESP32-S3 40 MHz crystal oscillator.
    #[inline]
    pub const fn default_config() -> Self {
        Self {
            max_corr_ppb: CTDO_MAX_CORR_PPB,
            max_input_ppb: 150_000,
            min_snr_db_x10: 30,
            acquiring_obs: 4,
            lock_uncertainty_ppb: 1_000,
            gate_base_ppb: 2_000,
            huber_delta_ppb: 500,
            ewma_alpha_q8: 64,
            holdover_timeout_ms: 60_000,
            holdover_drift_ppb_per_min: 50,
            max_consecutive_outliers: 5,
        }
    }
}

/// Immutable status snapshot exported by [`CtdoState::snapshot`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CtdoSnapshot {
    /// Current lock state.
    pub state: CtdoLockState,
    /// Estimated crystal frequency error in ppb, clamped to `±max_corr_ppb`.
    pub corr_ppb: i32,
    /// Estimated 1-sigma frequency uncertainty in ppb.
    pub uncertainty_ppb: u32,
    /// Physical-layer cell ID of the anchor tower (`0..=503`).
    pub locked_pci: u16,
    /// Downlink centre frequency of the anchor tower in MHz.
    pub locked_freq_mhz: u32,
    /// Total accepted observations since creation or reset.
    pub obs_count: u32,
    /// Total rejected outlier observations.
    pub outlier_count: u32,
    /// Timestamp (ms) of the most recently accepted observation.
    pub last_update_ms: u64,
    /// Estimated `ccount` modulo the drift-corrected 5 ms LTE frame period.
    pub epoch_ccount_5ms: u32,
}

/// Stateful, outlier-rejecting Huber / median-gated EWMA oscillator discipliner.
#[derive(Debug, Clone, Copy)]
pub struct CtdoState {
    config: CtdoConfig,
    cpu_mhz: u32,
    state: CtdoLockState,
    corr_ppb_q8: i64,
    uncertainty_ppb: u32,
    locked_pci: u16,
    locked_freq_mhz: u32,
    locked_snr_db_x10: i16,
    obs_count: u32,
    outlier_count: u32,
    consecutive_outliers: u8,
    last_update_ms: u64,
    epoch_ccount_5ms: u32,
    last_pss_ccount: u32,
    has_epoch: bool,
    hist: [i32; HIST_CAP],
    hist_len: u8,
    hist_head: u8,
}

impl Default for CtdoState {
    fn default() -> Self {
        Self::new(CTDO_DEFAULT_CPU_MHZ)
    }
}

impl CtdoState {
    /// Create a fresh, unlocked CTDO tracker for the given CPU clock in MHz.
    #[inline]
    pub const fn new(cpu_mhz: u32) -> Self {
        Self::with_config(cpu_mhz, CtdoConfig::default_config())
    }

    /// Create a fresh, unlocked CTDO tracker with custom configuration.
    #[inline]
    pub const fn with_config(cpu_mhz: u32, config: CtdoConfig) -> Self {
        Self {
            config,
            cpu_mhz: if cpu_mhz == 0 {
                CTDO_DEFAULT_CPU_MHZ
            } else {
                cpu_mhz
            },
            state: CtdoLockState::Unlocked,
            corr_ppb_q8: 0,
            uncertainty_ppb: 50_000,
            locked_pci: 0,
            locked_freq_mhz: 0,
            locked_snr_db_x10: -300,
            obs_count: 0,
            outlier_count: 0,
            consecutive_outliers: 0,
            last_update_ms: 0,
            epoch_ccount_5ms: 0,
            last_pss_ccount: 0,
            has_epoch: false,
            hist: [0; HIST_CAP],
            hist_len: 0,
            hist_head: 0,
        }
    }

    /// Clear all state back to [`CtdoLockState::Unlocked`].
    pub fn reset(&mut self) {
        *self = Self::with_config(self.cpu_mhz, self.config);
    }

    /// Current crystal correction in ppb (`corr_ppb_q8 >> 8`, rounded, clamped).
    #[inline]
    pub fn corr_ppb(&self) -> i32 {
        let rounded = if self.corr_ppb_q8 >= 0 {
            (self.corr_ppb_q8 + 128) >> 8
        } else {
            -((-self.corr_ppb_q8 + 128) >> 8)
        };
        rounded.clamp(-self.config.max_corr_ppb as i64, self.config.max_corr_ppb as i64) as i32
    }

    /// Drift-corrected 5 ms LTE half-frame period expressed in raw `ccount` cycles.
    ///
    /// Multiple Aquila mesh nodes locking onto the same commercial LTE tower use
    /// this corrected period to remain phase-aligned on a common wireless 5 ms grid.
    #[inline]
    pub fn period_5ms_cycles(&self) -> u32 {
        let nom = (self.cpu_mhz as i128) * 5_000i128;
        let corr = self.corr_ppb() as i128;
        let num = nom * (1_000_000_000i128 + corr);
        let cycles = (num + 500_000_000i128) / 1_000_000_000i128;
        cycles.max(1) as u32
    }

    /// Predict the next wrapping `ccount` aligned to the locked tower's 5 ms PSS grid.
    ///
    /// Returns `None` if no observation has anchored the 5 ms epoch yet.
    pub fn predict_next_epoch_ccount(&self, now_ccount: u32) -> Option<u32> {
        if !self.has_epoch {
            return None;
        }
        let period = self.period_5ms_cycles();
        let diff = now_ccount.wrapping_sub(self.last_pss_ccount) as i32;
        if diff < 0 {
            // Anchor is ahead of `now_ccount`; step backwards if multiple periods ahead.
            let back_steps = ((-diff) as u32) / period;
            Some(self.last_pss_ccount.wrapping_sub(back_steps.wrapping_mul(period)))
        } else {
            let steps = ((diff as u32) / period).wrapping_add(1);
            Some(self.last_pss_ccount.wrapping_add(steps.wrapping_mul(period)))
        }
    }

    /// Process a passive LTE cell observation.
    ///
    /// Returns `true` if the observation was accepted into the tracker, or
    /// `false` if rejected for low SNR, out-of-range frequency error, or failing
    /// the median/Huber outlier gate.
    pub fn update(
        &mut self,
        obs: &LteCellObservation,
        now_ms: u64,
        sample_rate_hz: u32,
    ) -> bool {
        if obs.snr_db_x10 < self.config.min_snr_db_x10
            || obs.xtal_ppb.abs() > self.config.max_input_ppb
            || obs.pci > 503
            || obs.rf_mhz == 0
        {
            self.outlier_count = self.outlier_count.saturating_add(1);
            return false;
        }

        let x_clamped = obs
            .xtal_ppb
            .clamp(-self.config.max_corr_ppb, self.config.max_corr_ppb);
        let pss_ccount = obs.pss_ccount(sample_rate_hz, self.cpu_mhz);

        if self.obs_count == 0 || self.state == CtdoLockState::Unlocked {
            self.seed_from_observation(obs, x_clamped, pss_ccount, now_ms);
            return true;
        }

        // Compare against running median of recent accepted observations.
        let med = self.median_hist();
        let residual = x_clamped.saturating_sub(med);
        if self.obs_count >= 2 {
            let gate = self.outlier_gate_ppb();
            if residual.abs() > gate {
                self.outlier_count = self.outlier_count.saturating_add(1);
                self.consecutive_outliers = self.consecutive_outliers.saturating_add(1);
                if self.config.max_consecutive_outliers > 0
                    && self.consecutive_outliers >= self.config.max_consecutive_outliers
                {
                    // Sustained step change (e.g. cold boot or large thermal shift):
                    // re-acquire around the new baseline rather than stalling forever.
                    self.seed_from_observation(obs, x_clamped, pss_ccount, now_ms);
                    return true;
                }
                return false;
            }
        }

        self.consecutive_outliers = 0;
        self.push_hist(x_clamped);
        self.obs_count = self.obs_count.saturating_add(1);
        self.last_update_ms = now_ms;

        // Huber-clipped innovation for steady-state EWMA; faster gain while acquiring.
        let current = self.corr_ppb();
        let raw_delta = (x_clamped - current) as i64;
        let alpha_q8 = if self.obs_count <= 2 {
            128i64 // 0.50 during initial convergence
        } else if self.state == CtdoLockState::Acquiring {
            96i64 // 0.375 while acquiring
        } else {
            self.config.ewma_alpha_q8.clamp(1, 255) as i64
        };
        let delta = if self.obs_count >= 3 && self.state != CtdoLockState::Acquiring {
            let h = self.config.huber_delta_ppb as i64;
            raw_delta.clamp(-h, h)
        } else {
            raw_delta
        };

        let max_q8 = (self.config.max_corr_ppb as i64) << 8;
        self.corr_ppb_q8 = (self.corr_ppb_q8 + alpha_q8 * delta).clamp(-max_q8, max_q8);

        // Update uncertainty from MAD + SNR floor.
        let new_med = self.median_hist();
        let mad = self.mad_hist(new_med);
        let snr_floor = snr_uncertainty_floor_ppb(obs.snr_db_x10);
        let meas_unc = mad.max(snr_floor);
        if self.obs_count <= 2 {
            self.uncertainty_ppb = (self.uncertainty_ppb + meas_unc) / 2;
        } else {
            // Smooth convergence (3/4 old + 1/4 new).
            self.uncertainty_ppb = ((self.uncertainty_ppb as u64 * 3 + meas_unc as u64 + 2) / 4)
                .min(self.config.max_corr_ppb as u64) as u32;
        }

        // Update anchor cell if same tower, or switch when unlocked/stronger SNR.
        let same_cell = obs.pci == self.locked_pci && obs.rf_mhz == self.locked_freq_mhz;
        if same_cell {
            self.locked_snr_db_x10 = obs.snr_db_x10;
            self.update_epoch(pss_ccount);
        } else if self.state != CtdoLockState::Locked || obs.snr_db_x10 > self.locked_snr_db_x10 {
            self.locked_pci = obs.pci;
            self.locked_freq_mhz = obs.rf_mhz;
            self.locked_snr_db_x10 = obs.snr_db_x10;
            self.last_pss_ccount = pss_ccount;
            self.epoch_ccount_5ms = pss_ccount % self.period_5ms_cycles();
            self.has_epoch = true;
        }

        // Advance lock state.
        if self.obs_count >= self.config.acquiring_obs
            && self.uncertainty_ppb <= self.config.lock_uncertainty_ppb
        {
            self.state = CtdoLockState::Locked;
        } else {
            self.state = CtdoLockState::Acquiring;
        }

        true
    }

    /// Check elapsed time since the last accepted observation and transition into
    /// [`CtdoLockState::Holdover`] with growing uncertainty when stale.
    pub fn poll_holdover(&mut self, now_ms: u64) {
        if self.state != CtdoLockState::Locked && self.state != CtdoLockState::Holdover {
            return;
        }
        let elapsed_ms = now_ms.saturating_sub(self.last_update_ms);
        if elapsed_ms < self.config.holdover_timeout_ms as u64 {
            return;
        }
        self.state = CtdoLockState::Holdover;
        let extra_ms = elapsed_ms - self.config.holdover_timeout_ms as u64;
        let drift_add = (extra_ms.saturating_mul(self.config.holdover_drift_ppb_per_min as u64))
            / 60_000u64;
        let max_u = self.config.max_corr_ppb as u32;
        self.uncertainty_ppb = self
            .uncertainty_ppb
            .saturating_add(drift_add.min(max_u as u64) as u32)
            .min(max_u);
    }

    /// Return an immutable status snapshot of the discipliner.
    #[inline]
    pub fn snapshot(&self) -> CtdoSnapshot {
        CtdoSnapshot {
            state: self.state,
            corr_ppb: self.corr_ppb(),
            uncertainty_ppb: self.uncertainty_ppb,
            locked_pci: self.locked_pci,
            locked_freq_mhz: self.locked_freq_mhz,
            obs_count: self.obs_count,
            outlier_count: self.outlier_count,
            last_update_ms: self.last_update_ms,
            epoch_ccount_5ms: self.epoch_ccount_5ms,
        }
    }

    /// Serialise the tracker state into a compact 16-byte CRC-16/CCITT-protected record.
    ///
    /// Layout (little-endian):
    /// - `0..2`: magic `b"CT"`
    /// - `2`: format version (`1`)
    /// - `3`: state flags (`bits 0..1` = [`CtdoLockState`], `bit 2` = valid lock/holdover)
    /// - `4..8`: `corr_ppb` (`i32`)
    /// - `8..10`: `uncertainty_ppb` (`u16`, saturated at `65_535`)
    /// - `10..12`: `locked_pci` (`u16`)
    /// - `12..14`: `locked_freq_mhz` (`u16`)
    /// - `14..16`: CRC-16/CCITT-FALSE over bytes `0..14`
    pub fn to_nvs_record(&self) -> [u8; CTDO_NVS_RECORD_LEN] {
        let mut buf = [0u8; CTDO_NVS_RECORD_LEN];
        buf[0] = NVS_MAGIC[0];
        buf[1] = NVS_MAGIC[1];
        buf[2] = NVS_VERSION;
        let valid_bit = if matches!(self.state, CtdoLockState::Locked | CtdoLockState::Holdover) {
            1u8 << 2
        } else {
            0
        };
        buf[3] = (self.state as u8) | valid_bit;
        let corr = self.corr_ppb().to_le_bytes();
        buf[4..8].copy_from_slice(&corr);
        let unc = (self.uncertainty_ppb.min(u16::MAX as u32) as u16).to_le_bytes();
        buf[8..10].copy_from_slice(&unc);
        let pci = self.locked_pci.to_le_bytes();
        buf[10..12].copy_from_slice(&pci);
        let freq = (self.locked_freq_mhz.min(u16::MAX as u32) as u16).to_le_bytes();
        buf[12..14].copy_from_slice(&freq);
        let crc = crc16_ccitt(&buf[..14]).to_le_bytes();
        buf[14..16].copy_from_slice(&crc);
        buf
    }

    /// Parse and CRC-validate a 16-byte NVS record into a [`CtdoSnapshot`].
    pub fn from_nvs_record(record: &[u8; CTDO_NVS_RECORD_LEN]) -> Option<CtdoSnapshot> {
        if record[0] != NVS_MAGIC[0] || record[1] != NVS_MAGIC[1] || record[2] != NVS_VERSION {
            return None;
        }
        let stored_crc = u16::from_le_bytes([record[14], record[15]]);
        if crc16_ccitt(&record[..14]) != stored_crc {
            return None;
        }
        let state = CtdoLockState::from_u8(record[3] & 0x03)?;
        let corr_ppb = i32::from_le_bytes([record[4], record[5], record[6], record[7]]);
        if corr_ppb.abs() > CTDO_MAX_CORR_PPB {
            return None;
        }
        let uncertainty_ppb = u16::from_le_bytes([record[8], record[9]]) as u32;
        let locked_pci = u16::from_le_bytes([record[10], record[11]]);
        if locked_pci > 503 {
            return None;
        }
        let locked_freq_mhz = u16::from_le_bytes([record[12], record[13]]) as u32;

        Some(CtdoSnapshot {
            state,
            corr_ppb,
            uncertainty_ppb,
            locked_pci,
            locked_freq_mhz,
            obs_count: 0,
            outlier_count: 0,
            last_update_ms: 0,
            epoch_ccount_5ms: 0,
        })
    }

    /// Restore a previously persisted NVS record as a warm-start `Holdover` baseline.
    pub fn load_nvs_record(
        &mut self,
        record: &[u8; CTDO_NVS_RECORD_LEN],
        now_ms: u64,
    ) -> Result<CtdoSnapshot, SdrError> {
        let snap = Self::from_nvs_record(record).ok_or(SdrError::IntegrityFailed)?;
        if snap.state == CtdoLockState::Unlocked {
            self.reset();
            return Ok(self.snapshot());
        }
        self.corr_ppb_q8 = (snap.corr_ppb as i64) << 8;
        self.uncertainty_ppb = snap.uncertainty_ppb.max(self.config.lock_uncertainty_ppb);
        self.locked_pci = snap.locked_pci;
        self.locked_freq_mhz = snap.locked_freq_mhz;
        self.state = CtdoLockState::Holdover;
        self.obs_count = 1;
        self.last_update_ms = now_ms;
        self.consecutive_outliers = 0;
        self.hist = [0; HIST_CAP];
        self.hist[0] = snap.corr_ppb;
        self.hist_len = 1;
        self.hist_head = 1;
        self.has_epoch = false;
        self.epoch_ccount_5ms = 0;
        Ok(self.snapshot())
    }

    fn seed_from_observation(
        &mut self,
        obs: &LteCellObservation,
        x_clamped: i32,
        pss_ccount: u32,
        now_ms: u64,
    ) {
        self.corr_ppb_q8 = (x_clamped as i64) << 8;
        self.uncertainty_ppb = snr_uncertainty_floor_ppb(obs.snr_db_x10).max(2_000);
        self.locked_pci = obs.pci;
        self.locked_freq_mhz = obs.rf_mhz;
        self.locked_snr_db_x10 = obs.snr_db_x10;
        self.obs_count = 1;
        self.consecutive_outliers = 0;
        self.last_update_ms = now_ms;
        self.last_pss_ccount = pss_ccount;
        self.epoch_ccount_5ms = pss_ccount % self.period_5ms_cycles();
        self.has_epoch = true;
        self.hist = [0; HIST_CAP];
        self.hist[0] = x_clamped;
        self.hist_len = 1;
        self.hist_head = 1;
        self.state = CtdoLockState::Acquiring;
    }

    fn update_epoch(&mut self, pss_ccount: u32) {
        let period = self.period_5ms_cycles();
        let new_phase = pss_ccount % period;
        if !self.has_epoch {
            self.last_pss_ccount = pss_ccount;
            self.epoch_ccount_5ms = new_phase;
            self.has_epoch = true;
            return;
        }
        // Modular signed phase residual across the 5 ms boundary, smoothed gently.
        let mut diff = new_phase as i64 - self.epoch_ccount_5ms as i64;
        let half = (period as i64) / 2;
        if diff > half {
            diff -= period as i64;
        } else if diff < -half {
            diff += period as i64;
        }
        let smoothed = (self.epoch_ccount_5ms as i64 + diff / 4).rem_euclid(period as i64);
        self.epoch_ccount_5ms = smoothed as u32;
        self.last_pss_ccount = pss_ccount;
    }

    fn outlier_gate_ppb(&self) -> i32 {
        let wide = self
            .config
            .gate_base_ppb
            .saturating_add(self.uncertainty_ppb.saturating_mul(3) as i32);
        if self.state == CtdoLockState::Locked {
            wide.min(10_000)
        } else {
            wide.min(25_000)
        }
    }

    fn push_hist(&mut self, val: i32) {
        let idx = self.hist_head as usize;
        self.hist[idx] = val;
        self.hist_head = ((idx + 1) % HIST_CAP) as u8;
        if (self.hist_len as usize) < HIST_CAP {
            self.hist_len += 1;
        }
    }

    fn median_hist(&self) -> i32 {
        let n = self.hist_len as usize;
        if n == 0 {
            return self.corr_ppb();
        }
        let mut tmp = [0i32; HIST_CAP];
        tmp[..n].copy_from_slice(&self.hist[..n]);
        insertion_sort(&mut tmp[..n]);
        if n & 1 == 1 {
            tmp[n / 2]
        } else {
            ((tmp[n / 2 - 1] as i64 + tmp[n / 2] as i64) / 2) as i32
        }
    }

    fn mad_hist(&self, med: i32) -> u32 {
        let n = self.hist_len as usize;
        if n < 2 {
            return 2_000;
        }
        let mut devs = [0i32; HIST_CAP];
        for i in 0..n {
            devs[i] = self.hist[i].saturating_sub(med).abs();
        }
        insertion_sort(&mut devs[..n]);
        let mad = if n & 1 == 1 {
            devs[n / 2]
        } else {
            ((devs[n / 2 - 1] as i64 + devs[n / 2] as i64) / 2) as i32
        };
        // Scale MAD -> 1-sigma equivalent (~1.4826 * MAD).
        ((mad as u64 * 1_483) / 1_000) as u32
    }
}

fn insertion_sort(slice: &mut [i32]) {
    for i in 1..slice.len() {
        let key = slice[i];
        let mut j = i;
        while j > 0 && slice[j - 1] > key {
            slice[j] = slice[j - 1];
            j -= 1;
        }
        slice[j] = key;
    }
}

#[inline]
const fn snr_uncertainty_floor_ppb(snr_db_x10: i16) -> u32 {
    if snr_db_x10 >= 200 {
        50
    } else if snr_db_x10 >= 120 {
        150
    } else if snr_db_x10 >= 60 {
        350
    } else {
        700
    }
}

/// Convert crystal frequency error (`corr_ppb`) into an additive timestamp drift
/// correction in thousandths of a microsecond per second (`ns/s`).
///
/// Sign convention: a crystal running fast by `+10_000 ppb` (`+10 ppm`) causes
/// raw microsecond counters to gain `+10.000 us/s`, so this function returns
/// **`-10_000`** (`true_us = raw_us + elapsed_s * (corr / 1000)`).
#[inline]
pub const fn drift_correction_us_per_sec_x1000(corr_ppb: i32) -> i32 {
    corr_ppb.saturating_neg()
}

/// Standard CRC-16/CCITT-FALSE (polynomial `0x1021`, initial `0xFFFF`).
pub const fn crc16_ccitt(data: &[u8]) -> u16 {
    let mut crc: u16 = 0xffff;
    let mut i = 0usize;
    while i < data.len() {
        crc ^= (data[i] as u16) << 8;
        let mut bit = 0;
        while bit < 8 {
            if (crc & 0x8000) != 0 {
                crc = (crc << 1) ^ 0x1021;
            } else {
                crc <<= 1;
            }
            bit += 1;
        }
        i += 1;
    }
    crc
}
