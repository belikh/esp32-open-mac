//! Clean-room pure-Rust DECT physical/MAC/TDMA stack (`1.88-1.93 GHz` GFSK).
//!
//! **Hardware honesty notice:** Both EU DECT (`1880..=1900 MHz`), US DECT 6.0 (`1920..=1930 MHz`),
//! and DECT-2020 NR+ (`1.9 GHz`) lie **outside** the ESP32-S3 native RFPLL tuning range
//! (`~2.0-2.8 GHz`). Every band descriptor sets `esp32s3_supported = false`; this crate is
//! verified against host IQ waveforms only.
//!
//! Default builds are strictly RX-only; TX framing and modulation helpers are gated behind
//! `#[cfg(any(test, feature = "tx-lab"))]` and require an explicit [`TxPermitToken`].

#![no_std]

pub mod band;
pub mod gfsk;
pub mod mac;
pub mod tdma;

/// Whether the ESP32-S3 RFPLL natively supports DECT frequencies (`1.88-1.93 GHz`).
/// Always `false`.
pub const ESP32S3_SUPPORTED: bool = false;

/// Compile-time flag indicating whether the `tx-lab` feature is enabled.
pub const TX_LAB_ENABLED: bool = cfg!(feature = "tx-lab");

/// Signed 16-bit complex baseband IQ sample.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct IqSample {
    /// In-phase component.
    pub i: i16,
    /// Quadrature component.
    pub q: i16,
}

impl IqSample {
    /// Construct a sample directly from `(i, q)`.
    #[inline]
    pub const fn new(i: i16, q: i16) -> Self {
        Self { i, q }
    }

    /// Construct a sample from hardware IQ, negating `q` when `invert_q` is `true`
    /// to compensate for `I - jQ` spectral inversion.
    #[inline]
    pub const fn from_raw(i: i16, q: i16, invert_q: bool) -> Self {
        let q_adj = if invert_q { q.saturating_neg() } else { q };
        Self { i, q: q_adj }
    }

    /// Return this sample with `q` optionally negated (`I - jQ` correction).
    #[inline]
    pub const fn with_invert_q(self, invert_q: bool) -> Self {
        Self::from_raw(self.i, self.q, invert_q)
    }
}

/// Explicit capability token required by all `tx-lab` TX builders and modulators.
///
/// Only compiled when `test` or `feature = "tx-lab"` is active. Never transmit on
/// licensed or shared DECT spectrum without authorisation or shielding.
#[cfg(any(test, feature = "tx-lab"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TxPermitToken {
    _private: (),
}

#[cfg(any(test, feature = "tx-lab"))]
impl TxPermitToken {
    /// Mint a lab-only transmission permit token for loopback tests or shielded benches.
    #[inline]
    pub const fn for_lab() -> Self {
        Self { _private: () }
    }
}
