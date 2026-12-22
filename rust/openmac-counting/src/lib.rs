#![no_std]

#[cfg(feature = "alloc")]
extern crate alloc;
#[cfg(any(test, feature = "std"))]
extern crate std;

pub mod classify;
pub mod payload;
pub mod privacy;
pub mod tracker;

pub use classify::{classify_ble_mac, classify_wifi_mac, is_multicast, oui, MacClass};
pub use payload::format_pax_json;
#[cfg(feature = "alloc")]
pub use payload::format_pax_json_string;
pub use privacy::{siphash_2_4, Pseudonymiser};
pub use tracker::{
    DwellBuckets, Observation, ObserveOutcome, PaxSnapshot, PaxTracker, TrackerConfig, MAX_SLOTS,
};

/// Radio technology that observed a frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RadioKind {
    Wifi,
    Ble,
}

/// Errors returned by privacy-safe counting and payload formatting.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CountingError {
    /// Caller-supplied output slice is too small.
    BufferTooSmall { needed: usize, actual: usize },
    /// Invalid configuration or input parameter.
    InvalidArg,
}
