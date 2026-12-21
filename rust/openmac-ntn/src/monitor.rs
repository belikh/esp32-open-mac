//! Combined `SIB19`, orbital propagator, and live Doppler link monitor.
//!
//! Operates RX-only by default. Uplink Doppler pre-compensation is strictly gated behind
//! `#[cfg(any(test, feature = "tx-lab"))]` and requires a [`TxPermitToken`].

use crate::error::{NtnError, NtnResult};
use crate::mss_burst::MssDemodResult;
use crate::orbit::{apply_doppler_ramp, GeodeticPos, LinkGeometry};
#[cfg(any(test, feature = "tx-lab"))]
use crate::orbit::apply_doppler_ramp_tx;
use crate::sib19::Sib19;
use crate::Iq16;
#[cfg(any(test, feature = "tx-lab"))]
use crate::TxPermitToken;

/// Tracks NTN link validity (`T430`), predicted slant geometry, timing advance, and live Doppler.
#[derive(Clone, Copy, Debug)]
pub struct NtnLinkMonitor {
    sib19: Sib19,
    ue_pos: GeodeticPos,
    dl_carrier_hz: f64,
    min_elevation_deg: f64,
    last_geometry: Option<LinkGeometry>,
    last_dt_s: f64,
    tracked_doppler_hz: f64,
    tracked_drift_hz_s: f64,
    validity_expired: bool,
}

impl NtnLinkMonitor {
    /// Initialise a link monitor from a decoded `SIB19`, UE geodetic position, and DL carrier.
    pub fn new(
        sib19: Sib19,
        ue_pos: GeodeticPos,
        dl_carrier_hz: f64,
        min_elevation_deg: f64,
    ) -> NtnResult<Self> {
        sib19.validate()?;
        if !dl_carrier_hz.is_finite() || dl_carrier_hz <= 0.0 || !min_elevation_deg.is_finite() {
            return Err(NtnError::InvalidConfig);
        }
        Ok(Self {
            sib19,
            ue_pos,
            dl_carrier_hz,
            min_elevation_deg,
            last_geometry: None,
            last_dt_s: 0.0,
            tracked_doppler_hz: 0.0,
            tracked_drift_hz_s: 0.0,
            validity_expired: false,
        })
    }

    /// Replace the active `SIB19` ephemeris/TA block and clear any expired validity flag.
    pub fn update_sib19(&mut self, sib19: Sib19) -> NtnResult<()> {
        sib19.validate()?;
        self.sib19 = sib19;
        self.validity_expired = false;
        self.last_dt_s = 0.0;
        Ok(())
    }

    /// Propagate satellite ephemeris and common TA to `dt_s` seconds after `epoch_time`.
    /// Sets `validity_expired` and returns `Err(NtnError::ValidityExpired)` once `T430` lapses.
    pub fn step(&mut self, dt_s: f64) -> NtnResult<LinkGeometry> {
        match self
            .sib19
            .predict_link(&self.ue_pos, self.dl_carrier_hz, dt_s, self.min_elevation_deg)
        {
            Ok(geom) => {
                self.last_geometry = Some(geom);
                self.last_dt_s = dt_s;
                self.tracked_doppler_hz = geom.doppler_hz;
                self.tracked_drift_hz_s = geom.doppler_drift_hz_s;
                self.validity_expired = false;
                Ok(geom)
            }
            Err(NtnError::ValidityExpired) => {
                self.validity_expired = true;
                Err(NtnError::ValidityExpired)
            }
            Err(e) => Err(e),
        }
    }

    /// Blend live burst Doppler/drift measurements into the active tracking estimate.
    pub fn update_from_burst(&mut self, demod: &MssDemodResult, alpha: f64) {
        let a = alpha.clamp(0.0, 1.0);
        self.tracked_doppler_hz =
            (1.0 - a) * self.tracked_doppler_hz + a * demod.est_doppler_hz as f64;
        self.tracked_drift_hz_s =
            (1.0 - a) * self.tracked_drift_hz_s + a * demod.est_drift_hz_s as f64;
    }

    /// Return the most recent computed `LinkGeometry`, if `step` has succeeded at least once.
    #[inline]
    pub fn last_geometry(&self) -> Option<LinkGeometry> {
        self.last_geometry
    }

    /// Return the currently tracked downlink Doppler shift in Hz.
    #[inline]
    pub fn tracked_doppler_hz(&self) -> f64 {
        self.tracked_doppler_hz
    }

    /// Return the currently tracked downlink Doppler drift rate in Hz/s.
    #[inline]
    pub fn tracked_drift_hz_s(&self) -> f64 {
        self.tracked_drift_hz_s
    }

    /// Whether `SIB19` validity (`T430`) has expired since the last valid `SIB19`.
    #[inline]
    pub fn is_validity_expired(&self) -> bool {
        self.validity_expired
    }

    /// Post-compensate received downlink IQ samples using the tracked Doppler shift and drift.
    pub fn compensate_dl_iq(
        &self,
        input: &[Iq16],
        sample_rate_hz: f64,
        invert_q: bool,
        output: &mut [Iq16],
    ) -> NtnResult<usize> {
        apply_doppler_ramp(
            input,
            sample_rate_hz,
            -self.tracked_doppler_hz,
            -self.tracked_drift_hz_s,
            invert_q,
            output,
        )
    }

    /// Pre-compensate uplink IQ samples for satellite motion so the waveform lands on-frequency
    /// at the spacecraft payload. Requires `tx-lab` and a valid [`TxPermitToken`], and refuses
    /// transmission when `SIB19` validity (`T430`) has expired.
    #[cfg(any(test, feature = "tx-lab"))]
    pub fn precompensate_ul_iq(
        &self,
        _permit: &TxPermitToken,
        ul_carrier_hz: f64,
        input: &[Iq16],
        sample_rate_hz: f64,
        invert_q: bool,
        output: &mut [Iq16],
    ) -> NtnResult<usize> {
        if self.validity_expired || self.last_geometry.is_none() {
            return Err(NtnError::ValidityExpired);
        }
        if !ul_carrier_hz.is_finite() || ul_carrier_hz <= 0.0 {
            return Err(NtnError::InvalidConfig);
        }
        let scale = ul_carrier_hz / self.dl_carrier_hz;
        // Apply Doppler pre-compensation in standard I + jQ, then conjugate output Q if the TX
        // front end is spectrally inverted (`I - jQ`).
        apply_doppler_ramp_tx(
            input,
            sample_rate_hz,
            -self.tracked_doppler_hz * scale,
            -self.tracked_drift_hz_s * scale,
            invert_q,
            output,
        )
    }
}
