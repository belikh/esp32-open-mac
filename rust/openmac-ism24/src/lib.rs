//! Clean-room pure-Rust 2.4 GHz GFSK packet links: Nordic Enhanced ShockBurst (ESB) and ANT+.
//!
//! Operates natively inside the ESP32-S3 2.4 GHz RFPLL tuning range (`2400..=2483 MHz`).
//! Default builds are strictly RX-only; TX framing and modulation helpers are gated behind
//! `#[cfg(any(test, feature = "tx-lab"))]` and require an explicit [`TxPermitToken`].

#![no_std]

pub mod ant;
pub mod esb;
pub mod gfsk;

/// Lower edge of the 2.4 GHz ISM band covered by this crate (MHz).
pub const BAND_START_MHZ: u16 = 2400;

/// Upper edge of the 2.4 GHz ISM band covered by this crate (MHz).
pub const BAND_END_MHZ: u16 = 2483;

/// Whether the ESP32-S3 RFPLL natively covers this crate's band (`2400..=2483 MHz`).
pub const ESP32S3_SUPPORTED: bool = true;

/// Compile-time flag indicating whether the `tx-lab` feature is enabled.
pub const TX_LAB_ENABLED: bool = cfg!(feature = "tx-lab");

/// Band capability descriptor for 2.4 GHz ISM links.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BandInfo {
    /// Human-readable band name.
    pub name: &'static str,
    /// Lower band edge in MHz.
    pub start_mhz: u16,
    /// Upper band edge in MHz.
    pub end_mhz: u16,
    /// True when ESP32-S3 hardware can tune this band natively.
    pub esp32s3_supported: bool,
}

/// Static band metadata for 2.4 GHz ISM (ESB and ANT+).
pub const ISM24_BAND: BandInfo = BandInfo {
    name: "2.4 GHz ISM (ESB / ANT+)",
    start_mhz: BAND_START_MHZ,
    end_mhz: BAND_END_MHZ,
    esp32s3_supported: ESP32S3_SUPPORTED,
};

/// Returns `true` when `freq_mhz` lies within the ESP32-S3-supported 2.4 GHz ISM band.
#[inline]
pub const fn is_esp32s3_freq_supported(freq_mhz: u16) -> bool {
    freq_mhz >= BAND_START_MHZ && freq_mhz <= BAND_END_MHZ
}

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
    /// to compensate for ESP32-S3 `DUMP_CONFIG_IQ` spectral inversion (`I - jQ`).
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
/// Only compiled when `test` or `feature = "tx-lab"` is active. Never use lab TX helpers
/// on live shared spectrum without appropriate licensing or shielding.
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
