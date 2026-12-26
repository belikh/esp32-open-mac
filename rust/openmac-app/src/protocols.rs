//! Optional re-exports for the `no_std` protocol crates.
//!
//! Each crate is gated behind a default-OFF `proto-*` Cargo feature (or
//! `protocols-all` to enable all 14) so the default firmware binary remains
//! unchanged in size.

#[cfg(feature = "proto-anqp")]
pub use openmac_anqp;
#[cfg(feature = "proto-async")]
pub use openmac_async;
#[cfg(feature = "proto-awdl")]
pub use openmac_awdl;
#[cfg(feature = "proto-dpp")]
pub use openmac_dpp;
#[cfg(feature = "proto-dswifi")]
pub use openmac_dswifi;
#[cfg(feature = "proto-espnow")]
pub use openmac_espnow;
#[cfg(feature = "proto-ftm")]
pub use openmac_ftm;
#[cfg(feature = "proto-nan")]
pub use openmac_nan;
#[cfg(feature = "proto-ocb")]
pub use openmac_ocb;
#[cfg(feature = "proto-p2p")]
pub use openmac_p2p;
#[cfg(feature = "proto-psp")]
pub use openmac_psp;
#[cfg(feature = "proto-smartconfig")]
pub use openmac_smartconfig;
#[cfg(feature = "proto-tdma")]
pub use openmac_tdma;
#[cfg(feature = "proto-wapi")]
pub use openmac_wapi;
