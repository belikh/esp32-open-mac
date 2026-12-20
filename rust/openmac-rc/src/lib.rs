//! Clean-room pure-Rust `#![no_std]` 2.4 GHz proprietary RC links suite
//! (DSMX, Futaba FASST, Flysky AFHDS-2A, FrSky ACCST D16).
//!
//! All four protocols reside natively inside the ESP32-S3 RFPLL tuning range
//! (`2400..=2483 MHz`, `<= 16 MS/s` IQ). Default builds are strictly receive-only;
//! frame encoders and baseband modulators are gated behind `#[cfg(any(test, feature = "tx-lab"))]`
//! and require an explicit [`TxPermitToken`].

#![cfg_attr(not(test), no_std)]

pub mod afhds2a;
pub mod dsmx;
pub mod dsp;
pub mod fasst;
pub mod frsky;
pub mod scanner;

pub use dsp::{
    decimate_iq, invert_q_in_place, invert_q_sample, BandInfo, IqSample, RcChannels, RcError,
    RcProtocol, TxPermitToken, ISM_24_BAND, MAX_RC_CHANNELS, RC_CHANNEL_MAX,
};
pub use scanner::{RcAutoScanner, ScanResult};
