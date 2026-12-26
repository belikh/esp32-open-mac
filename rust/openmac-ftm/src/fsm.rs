//! Initiator and Responder IEEE 802.11mc FTM burst state machines.
//!
//! Both FSMs are completely `no_std`, alloc-free, and decoupled from hardware
//! capture via the [`TimestampSource`] trait.

use crate::estimator::{OutlierFilterConfig, RangingSummary, RttEstimator, RttSample, MAX_RTT_SAMPLES};
use crate::frame::{FtmActionFrame, FtmRequestFrame};
use crate::params::{BurstDuration, FtmAzParams, FtmParameters, FtmStatus};
use crate::timestamp::{TimestampError, TimestampReading, TimestampSource};
use crate::FtmError;

/// State of the FTM Initiator burst state machine.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InitiatorState {
    /// Ready to start a new ranging session.
    Idle,
    /// FTM Request sent; awaiting the initial FTM response (with Parameters IE).
    AwaitingInitialFtm,
    /// Burst instance active and collecting `(t1, t2, t3, t4)` measurements.
    BurstActive,
    /// Ranging completed cleanly with summary available.
    Completed,
    /// Session failed or timed out.
    Failed(FtmError),
}

/// Configuration for the FTM Initiator FSM.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct InitiatorConfig {
    /// Desired FTM Parameters IE included in the initial FTM Request.
    pub params: FtmParameters,
    /// Optional IEEE 802.11az parameter hook.
    pub az_params: Option<FtmAzParams>,
    /// Outlier filter settings for aggregating burst samples.
    pub outlier_filter: OutlierFilterConfig,
}

/// Initiator-side IEEE 802.11mc FTM burst state machine.
#[derive(Clone, Debug)]
pub struct InitiatorFsm<const N: usize = MAX_RTT_SAMPLES> {
    config: InitiatorConfig,
    negotiated: Option<FtmParameters>,
    state: InitiatorState,
    bursts_remaining: u16,
    ftms_remaining_in_burst: u8,
    last_dialog_token: Option<u8>,
    estimator: RttEstimator<N>,
}

impl<const N: usize> InitiatorFsm<N> {
    /// Create a new Initiator FSM in [`InitiatorState::Idle`].
    pub const fn new(config: InitiatorConfig) -> Self {
        Self {
            config,
            negotiated: None,
            state: InitiatorState::Idle,
            bursts_remaining: 0,
            ftms_remaining_in_burst: 0,
            last_dialog_token: None,
            estimator: RttEstimator::new(config.outlier_filter),
        }
    }

    /// Current FSM state.
    #[inline]
    pub const fn state(&self) -> InitiatorState {
        self.state
    }

    /// Negotiated FTM parameters received from the responder, if any.
    #[inline]
    pub const fn negotiated_params(&self) -> Option<FtmParameters> {
        self.negotiated
    }

    /// Access the underlying RTT estimator.
    #[inline]
    pub const fn estimator(&self) -> &RttEstimator<N> {
        &self.estimator
    }

    /// Reset back to [`InitiatorState::Idle`] and clear collected samples.
    pub fn reset(&mut self) {
        self.negotiated = None;
        self.state = InitiatorState::Idle;
        self.bursts_remaining = 0;
        self.ftms_remaining_in_burst = 0;
        self.last_dialog_token = None;
        self.estimator.reset();
    }

    /// Build an initial FTM Request (`trigger = 1`) and move to
    /// [`InitiatorState::AwaitingInitialFtm`].
    pub fn start_session(&mut self, out: &mut [u8]) -> Result<usize, FtmError> {
        self.reset();
        let req = FtmRequestFrame {
            trigger: true,
            lci_request: None,
            civic_request: None,
            params: Some(self.config.params),
            az_params: self.config.az_params,
        };
        let written = req.encode(out)?;
        self.state = InitiatorState::AwaitingInitialFtm;
        Ok(written)
    }

    /// Build a stop FTM Request (`trigger = 0`) and move back to `Idle`.
    pub fn build_stop_request(&mut self, out: &mut [u8]) -> Result<usize, FtmError> {
        let req = FtmRequestFrame {
            trigger: false,
            lci_request: None,
            civic_request: None,
            params: None,
            az_params: None,
        };
        let written = req.encode(out)?;
        self.state = InitiatorState::Idle;
        Ok(written)
    }

    /// Handle an incoming FTM Action frame using `ts_source` to retrieve the
    /// locally captured `t2` (RX of previous FTM) and `t3` (TX of ACK).
    ///
    /// Returns `Some(RttSample)` whenever the incoming frame's
    /// `follow_up_dialog_token` completes a 4-timestamp measurement.
    pub fn on_rx_ftm<T: TimestampSource>(
        &mut self,
        frame: &FtmActionFrame<'_>,
        ts_source: &T,
    ) -> Result<Option<RttSample>, FtmError> {
        match self.state {
            InitiatorState::AwaitingInitialFtm | InitiatorState::BurstActive => {}
            _ => return Err(FtmError::InvalidState),
        }

        // First response typically carries negotiated FTM Parameters IE.
        if let Some(params) = frame.params {
            match params.status {
                FtmStatus::Successful => {
                    self.negotiated = Some(params);
                    self.bursts_remaining = params.num_bursts().unwrap_or(1);
                    self.ftms_remaining_in_burst = if params.ftms_per_burst == 0 {
                        self.config.params.ftms_per_burst
                    } else {
                        params.ftms_per_burst
                    };
                    self.state = InitiatorState::BurstActive;
                }
                FtmStatus::RequestIncapable | FtmStatus::RequestFailed => {
                    let err = FtmError::Rejected(params.status);
                    self.state = InitiatorState::Failed(err);
                    return Err(err);
                }
                FtmStatus::Reserved => {
                    if self.state == InitiatorState::AwaitingInitialFtm {
                        let err = FtmError::Rejected(params.status);
                        self.state = InitiatorState::Failed(err);
                        return Err(err);
                    }
                    return Ok(None);
                }
            }
        } else if self.state == InitiatorState::AwaitingInitialFtm {
            self.state = InitiatorState::BurstActive;
        }

        let mut produced = None;
        if frame.follow_up_dialog_token != 0 {
            let follow_tok = frame.follow_up_dialog_token;
            if let (Some(t2), Some(t3)) = (
                ts_source.last_rx_timestamp(follow_tok),
                ts_source.last_tx_timestamp(follow_tok),
            ) {
                let sample = RttSample::from_timestamps(
                    follow_tok,
                    frame.tod_t1,
                    t2.ts_100ps,
                    t3.ts_100ps,
                    frame.toa_t4,
                    frame.tod_error.max_error_100ps,
                    frame.toa_error.max_error_100ps,
                );
                // Ignore capacity overflow only after recording as many as fit.
                let _ = self.estimator.push(sample);
                produced = Some(sample);
            }
        }

        if frame.dialog_token == 0 {
            if self.bursts_remaining > 1 {
                self.bursts_remaining -= 1;
            } else {
                self.bursts_remaining = 0;
                self.state = InitiatorState::Completed;
            }
        } else {
            self.last_dialog_token = Some(frame.dialog_token);
            self.ftms_remaining_in_burst = self.ftms_remaining_in_burst.saturating_sub(1);
        }

        Ok(produced)
    }

    /// Record a timeout failure for the current session.
    pub fn on_timeout(&mut self) {
        if matches!(
            self.state,
            InitiatorState::AwaitingInitialFtm | InitiatorState::BurstActive
        ) {
            self.state = InitiatorState::Failed(FtmError::Timeout);
        }
    }

    /// Compute the aggregated ranging summary from collected samples.
    pub fn summary(&self) -> Result<RangingSummary, FtmError> {
        self.estimator.summarize()
    }
}

/// State of the FTM Responder burst state machine.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ResponderState {
    /// Waiting for an FTM Request frame.
    Idle,
    /// FTM Request accepted; ready to transmit the initial FTM Action frame.
    Negotiated,
    /// Actively transmitting FTM frames within a burst.
    BurstActive,
    /// Burst/session completed.
    Completed,
}

/// Capabilities and limits enforced by the FTM Responder.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ResponderConfig {
    /// Maximum supported burst exponent (`num_bursts = 1 << exp`).
    pub max_num_bursts_exp: u8,
    /// Maximum supported FTMs per burst (`2..=31`).
    pub max_ftms_per_burst: u8,
    /// Minimum supported interval between FTM frames (100 µs units).
    pub min_delta_ftm_100us: u8,
    /// Maximum supported burst duration.
    pub max_burst_duration: BurstDuration,
    /// Whether ASAP ranging is supported.
    pub asap_capable: bool,
    /// Optional IEEE 802.11az parameter hook.
    pub az_params: Option<FtmAzParams>,
}

impl Default for ResponderConfig {
    fn default() -> Self {
        Self {
            max_num_bursts_exp: 2, // up to 4 bursts
            max_ftms_per_burst: 16,
            min_delta_ftm_100us: 5, // 500 µs
            max_burst_duration: BurstDuration::Ms64,
            asap_capable: true,
            az_params: None,
        }
    }
}

/// Responder-side IEEE 802.11mc FTM burst state machine.
#[derive(Clone, Debug)]
pub struct ResponderFsm {
    config: ResponderConfig,
    negotiated: Option<FtmParameters>,
    state: ResponderState,
    next_dialog_token: u8,
    pending_follow_up_token: u8,
    ftms_remaining_in_burst: u8,
    include_params_next: bool,
}

impl ResponderFsm {
    /// Create a new Responder FSM in [`ResponderState::Idle`].
    pub const fn new(config: ResponderConfig) -> Self {
        Self {
            config,
            negotiated: None,
            state: ResponderState::Idle,
            next_dialog_token: 1,
            pending_follow_up_token: 0,
            ftms_remaining_in_burst: 0,
            include_params_next: false,
        }
    }

    /// Current FSM state.
    #[inline]
    pub const fn state(&self) -> ResponderState {
        self.state
    }

    /// Negotiated FTM parameters, if a session is active.
    #[inline]
    pub const fn negotiated_params(&self) -> Option<FtmParameters> {
        self.negotiated
    }

    /// Reset to [`ResponderState::Idle`].
    pub fn reset(&mut self) {
        self.negotiated = None;
        self.state = ResponderState::Idle;
        self.next_dialog_token = 1;
        self.pending_follow_up_token = 0;
        self.ftms_remaining_in_burst = 0;
        self.include_params_next = false;
    }

    /// Process an incoming FTM Request frame and negotiate parameters.
    pub fn on_rx_request(&mut self, req: &FtmRequestFrame<'_>) -> Result<FtmParameters, FtmError> {
        if !req.trigger {
            self.reset();
            return Ok(FtmParameters {
                status: FtmStatus::Successful,
                ..FtmParameters::default()
            });
        }

        let requested = req.params.unwrap_or_default();
        let num_bursts_exp = if requested.num_bursts_exp == 15 {
            0
        } else {
            requested.num_bursts_exp.min(self.config.max_num_bursts_exp)
        };
        let ftms_per_burst = if requested.ftms_per_burst == 0 {
            self.config.max_ftms_per_burst.min(8)
        } else {
            requested
                .ftms_per_burst
                .clamp(2, self.config.max_ftms_per_burst.max(2))
        };
        let min_delta_ftm_100us = requested
            .min_delta_ftm_100us
            .max(self.config.min_delta_ftm_100us);
        let burst_duration = match (
            requested.burst_duration.as_micros(),
            self.config.max_burst_duration.as_micros(),
        ) {
            (Some(r), Some(m)) if r <= m => requested.burst_duration,
            _ => self.config.max_burst_duration,
        };

        let negotiated = FtmParameters {
            status: FtmStatus::Successful,
            status_value: 0,
            num_bursts_exp,
            burst_duration,
            min_delta_ftm_100us,
            partial_tsf_timer: requested.partial_tsf_timer,
            partial_tsf_no_pref: requested.partial_tsf_no_pref,
            asap_capable: self.config.asap_capable,
            asap: requested.asap && self.config.asap_capable,
            ftms_per_burst,
            format_and_bw: requested.format_and_bw,
            burst_period_100ms: requested.burst_period_100ms,
        };

        self.negotiated = Some(negotiated);
        self.state = ResponderState::Negotiated;
        self.next_dialog_token = 1;
        self.pending_follow_up_token = 0;
        self.ftms_remaining_in_burst = ftms_per_burst;
        self.include_params_next = true;
        Ok(negotiated)
    }

    /// Encode the next outgoing FTM Action frame, pulling `(t1, t4)` for the
    /// previous frame from `ts_source`.
    ///
    /// Returns `(dialog_token_sent, bytes_written)`.
    pub fn build_next_ftm<T: TimestampSource>(
        &mut self,
        ts_source: &T,
        out: &mut [u8],
    ) -> Result<(u8, usize), FtmError> {
        match self.state {
            ResponderState::Negotiated | ResponderState::BurstActive => {}
            _ => return Err(FtmError::InvalidState),
        }

        let follow_tok = self.pending_follow_up_token;
        let (t1, t4) = if follow_tok != 0 {
            let tx = ts_source
                .last_tx_timestamp(follow_tok)
                .unwrap_or(TimestampReading::new(0, TimestampError::default()));
            let rx = ts_source
                .last_rx_timestamp(follow_tok)
                .unwrap_or(TimestampReading::new(0, TimestampError::default()));
            (tx, rx)
        } else {
            (
                TimestampReading::new(0, TimestampError::default()),
                TimestampReading::new(0, TimestampError::default()),
            )
        };

        let is_final = self.ftms_remaining_in_burst <= 1;
        let dialog_token = if is_final {
            0
        } else {
            let tok = self.next_dialog_token;
            self.next_dialog_token = if tok == u8::MAX { 1 } else { tok + 1 };
            tok
        };

        let frame = FtmActionFrame {
            dialog_token,
            follow_up_dialog_token: follow_tok,
            tod_t1: t1.ts_100ps,
            toa_t4: t4.ts_100ps,
            tod_error: t1.error,
            toa_error: t4.error,
            lci_report: None,
            civic_report: None,
            params: if self.include_params_next {
                self.negotiated
            } else {
                None
            },
            az_params: if self.include_params_next {
                self.config.az_params
            } else {
                None
            },
        };

        let written = frame.encode(out)?;
        self.include_params_next = false;
        self.pending_follow_up_token = dialog_token;

        if is_final {
            self.ftms_remaining_in_burst = 0;
            self.state = ResponderState::Completed;
        } else {
            self.ftms_remaining_in_burst = self.ftms_remaining_in_burst.saturating_sub(1);
            self.state = ResponderState::BurstActive;
        }

        Ok((dialog_token, written))
    }
}
