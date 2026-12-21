//! Clean-room pure-Rust COFDM / DVB-T (`ETSI EN 300 744`) PHY, FEC, and framing crate.
//!
//! # Architecture
//! - [`band`]: VHF Band III / UHF band definitions, Australian 7 MHz channel plans,
//!   DVB-T transmission parameters, and explicit RF honesty flags
//!   (`esp32s3_supported == false` because VHF/UHF lies outside the native ESP32-S3
//!   ~2.0–2.8 GHz RFPLL, while 7/8 MHz baseband fits inside the 16 MS/s dump engine
//!   behind an external downconverter).
//! - [`prbs`]: ETSI EN 300 744 §4.3.1 energy dispersal PRBS (`1 + X^14 + X^15`,
//!   seed `0x00A9`, `0xB8`/`0x47` sync inversion every 8 TS packets) and
//!   [`MpegTsSync`] 188-byte packet synchroniser.
//! - [`rs`]: Shortened Reed-Solomon `RS(204, 188, t=8)` over `GF(2^8)` (`0x11D`),
//!   with Berlekamp-Massey + Chien search + Forney decoder (and `tx-lab`/test encoder).
//! - [`interleave`]: Forney convolutional byte interleaver/deinterleaver (`I=12, M=17`),
//!   inner bit interleaver/deinterleaver (`v=2, 4, 6`, 126-bit blocks), and `2K`/`8K`
//!   LFSR symbol interleaver/deinterleaver.
//! - [`viterbi`]: `K=7` rate-1/2 convolutional encoder (`tx-lab`/test) with ETSI
//!   puncturing (`1/2, 2/3, 3/4, 5/6, 7/8`) and soft-decision punctured Viterbi decoder.
//! - [`tps`]: Transmission Parameter Signalling (`TPS`) 68-bit framing, `BCH(67, 53, t=2)`
//!   codec, and coherent-combined `DBPSK` modulation/demodulation.
//! - [`cofdm`]: Zero-heap radix-2 `2048`/`8192`-pt FFT/IFFT, continual/scattered pilots,
//!   GI cyclic-prefix timing & fractional CFO synchroniser, pilot channel estimator with
//!   linear interpolation, `QPSK`/`16QAM`/`64QAM` Gray mapper (`tx-lab`/test) and max-log
//!   soft LLR demapper, RX-only [`DvbtDemod`], and `tx-lab`/test [`DvbtMod`] gated by
//!   [`TxPermitToken`].
//!
//! Default builds are strictly receive-only and `#![no_std]` with zero dependencies.
//! All large buffers (`2K`/`8K` FFT scratch, Forney delay lines, symbol buffers) are
//! caller-supplied to keep MCU stack usage below 3 KiB.

#![no_std]

pub mod band;
pub mod cofdm;
pub mod interleave;
mod math;
pub mod prbs;
pub mod rs;
pub mod tps;
pub mod viterbi;

pub use band::{
    CodeRate, Constellation, DvbtBand, DvbtBandwidth, DvbtMode, DvbtParams, GuardInterval,
    Hierarchy,
};
pub use cofdm::{
    invert_q, invert_q_slice, scale_to_iq16_dac10, CpSyncResult, DvbtDemod, PilotEstimator,
    CONTINUAL_PILOTS_2K, CONTINUAL_PILOTS_8K, TPS_CARRIERS_2K, TPS_CARRIERS_8K,
};
#[cfg(any(test, feature = "tx-lab"))]
pub use cofdm::DvbtMod;
pub use interleave::{
    bit_deinterleave_llrs, symbol_deinterleave, ForneyDeinterleaver, SymbolPermIter,
    BIT_INTERLEAVER_BLOCK, FORNEY_BUF_LEN, FORNEY_I, FORNEY_M,
};
#[cfg(any(test, feature = "tx-lab"))]
pub use interleave::{bit_interleave, symbol_interleave, ForneyInterleaver};
pub use prbs::{
    MpegTsSync, TsPacketInfo, MUX_FRAME_PACKETS, PRBS_POLY_MASK, PRBS_SEED, TS_PACKET_LEN,
    TS_SYNC_BYTE, TS_SYNC_INVERTED,
};
pub use rs::{rs_decode_204_188, RS_DATA_LEN, RS_PACKET_LEN, RS_PARITY_LEN, RS_T};
#[cfg(any(test, feature = "tx-lab"))]
pub use rs::rs_encode_204_188;
pub use tps::{
    bch_decode_67_53, bch_encode_67_53, TpsFrame, TPS_FRAME_BITS, TPS_INFO_BITS, TPS_PARITY_BITS,
    TPS_SYNC_EVEN, TPS_SYNC_ODD,
};
pub use viterbi::{puncture_pattern, ViterbiDecoder, CONV_G1, CONV_G2, CONV_STATES};
#[cfg(any(test, feature = "tx-lab"))]
pub use viterbi::conv_encode_punctured;

/// Errors returned by `openmac-dvbt` operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DvbtError {
    /// Caller supplied a slice or parameter with an invalid length or value.
    InvalidArg,
    /// Frequency or band is not supported by the target RF front end.
    UnsupportedBand,
    /// Reed-Solomon `RS(204, 188)` block contained more than 8 byte errors.
    RsUncorrectable,
    /// `TPS` `BCH(67, 53)` codeword contained more than 2 bit errors.
    TpsBchUncorrectable,
    /// `TPS` sync word or reserved field encoding was invalid.
    TpsSyncInvalid,
    /// Cyclic-prefix timing/CFO synchroniser did not find a valid symbol peak.
    SyncNotFound,
    /// Pilot/carrier phase did not match any scattered-pilot phase `0..=3`.
    PilotSyncLost,
    /// MPEG-TS sync byte (`0x47`/`0xB8`) missing or packet lock lost.
    TsSyncLost,
    /// Transmit/modulate operation refused without a valid permit token.
    TxForbidden,
}

/// Convenience result alias for `openmac-dvbt`.
pub type DvbtResult<T> = Result<T, DvbtError>;

/// Complex single-precision floating-point baseband sample (`I + jQ`).
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct IqF32 {
    pub i: f32,
    pub q: f32,
}

impl IqF32 {
    /// Construct a new complex sample `i + j*q`.
    #[inline]
    pub const fn new(i: f32, q: f32) -> Self {
        Self { i, q }
    }

    /// Zero complex sample.
    pub const ZERO: Self = Self { i: 0.0, q: 0.0 };

    /// Return the squared magnitude `i^2 + q^2`.
    #[inline]
    pub fn norm_sq(self) -> f32 {
        self.i * self.i + self.q * self.q
    }

    /// Return the complex conjugate `i - j*q`.
    #[inline]
    pub const fn conj(self) -> Self {
        Self { i: self.i, q: -self.q }
    }

    /// Return `self * rhs`.
    #[inline]
    pub fn mul(self, rhs: Self) -> Self {
        Self {
            i: self.i * rhs.i - self.q * rhs.q,
            q: self.i * rhs.q + self.q * rhs.i,
        }
    }

    /// Return `self + rhs`.
    #[inline]
    pub fn add(self, rhs: Self) -> Self {
        Self { i: self.i + rhs.i, q: self.q + rhs.q }
    }

    /// Return `self - rhs`.
    #[inline]
    pub fn sub(self, rhs: Self) -> Self {
        Self { i: self.i - rhs.i, q: self.q - rhs.q }
    }

    /// Multiply by a real scalar.
    #[inline]
    pub fn scale(self, s: f32) -> Self {
        Self { i: self.i * s, q: self.q * s }
    }
}

/// Complex signed 16-bit baseband sample (`I + jQ`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Iq16 {
    pub i: i16,
    pub q: i16,
}

impl Iq16 {
    /// Construct a new `Iq16` sample.
    #[inline]
    pub const fn new(i: i16, q: i16) -> Self {
        Self { i, q }
    }

    /// Convert to normalised `IqF32` (dividing by `32768.0`).
    #[inline]
    pub fn to_f32(self) -> IqF32 {
        const SCALE: f32 = 1.0 / 32768.0;
        IqF32::new(self.i as f32 * SCALE, self.q as f32 * SCALE)
    }
}

/// Non-forgeable capability token gating lab/loopback DVB-T modulation paths.
///
/// The token cannot be constructed in default RX-only builds; a constructor is
/// compiled only under `#[cfg(any(test, feature = "tx-lab"))]`.
#[derive(Debug)]
pub struct TxPermitToken {
    _priv: (),
}

impl TxPermitToken {
    /// Issue a permit token strictly for host loopback or lab-bench TX testing.
    ///
    /// Note: DVB-T VHF/UHF frequencies remain outside ESP32-S3 native RFPLL range
    /// regardless of this token (`band::esp32s3_supported() == false`).
    #[cfg(any(test, feature = "tx-lab"))]
    #[inline]
    pub const fn new_lab_loopback() -> Self {
        Self { _priv: () }
    }
}
