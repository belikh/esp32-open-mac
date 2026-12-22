//! Clean-room pure-Rust Software-Defined Radio (SDR), passive LTE cell scanner,
//! Carrier-Tower-Disciplined Oscillator (CTDO), and hardware-discovery suite for
//! ESP32-S3 (zero proprietary blobs, zero external modem/SDR hardware).
//!
//! Architecture:
//! - `regs`, `lo`, `capture`, `probe`: ESP32-S3 MAC dump engine, 5/6 LO divider
//!   (1842..2209 MHz), RFPLL fast-lock cache, direct 24-bit SDM sub-kHz tuning,
//!   burst/3-bank-span/continuous-ring capture, and undocumented register probing.
//! - `dsp`, `protocol`, `classifier`: fixed-point Q15 FFT spectrum, two-stage
//!   decimation (`IQS1`), `esp-sdr`-compatible command/frame protocol with CRC32,
//!   and real-time 2.4 GHz multi-protocol signal fingerprinting.
//! - `lte_tables`, `lte_scan`, `ctdo`: 100% receive-only 3GPP PSS/SSS cell
//!   scanner and wireless crystal-ppb discipliner (CTDO) for Aquila / Wi-Fi / BLE.
//! - `tx_lab`: strictly feature-gated (`tx-lab`), regulatory-locked 3-bank
//!   arbitrary I/Q DAC waveform engine (off by default in all firmware builds).

#![cfg_attr(target_os = "none", no_std)]
#![cfg_attr(target_arch = "xtensa", feature(asm_experimental_arch))]

pub mod capture;
pub mod classifier;
pub mod ctdo;
pub mod dsp;
pub mod estimator;
pub mod lo;
pub mod lte_scan;
pub mod lte_tables;
pub mod probe;
pub mod protocol;
pub mod regs;
pub mod runtime;
pub mod spectrum;
pub mod stream;
pub mod tx_lab;

/// Errors returned by `openmac-sdr` operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SdrError {
    /// Target chip or build does not support the requested hardware path.
    UnsupportedTarget,
    /// Invalid parameter (sample count, rate, frequency, gain, bandwidth, etc.).
    InvalidArg,
    /// Radio or capture engine is not initialised.
    NotReady,
    /// Requested capture bank overlaps static `.bss`/`.data`/`.iram` or is unreserved.
    BankUnavailable,
    /// Capture or DAC playback timed out waiting for hardware completion.
    Timeout,
    /// Sentinel check failed (truncated capture or late bank switch).
    IntegrityFailed,
    /// RFPLL VCO status reported out-of-window after tuning.
    PllOutOfWindow,
    /// Transmit rejected by regulatory/lab safety guard.
    TxForbidden,
    /// Protocol or command parse error.
    ParseError,
}

/// Supported ESP32-S3 dump-engine sample rates.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SdrRate {
    /// 80 MS/s native (`rate_code = 0`).
    Msps80,
    /// 40 MS/s (`rate_code = 1`, `DUMP_CTRL` bit 15).
    Msps40,
    /// 16 MS/s (`rate_code = 6`, `DUMP_CTRL` bit 16).
    Msps16,
}

impl SdrRate {
    /// Nominal sample rate in samples per second.
    #[inline]
    pub const fn hz(self) -> u32 {
        match self {
            SdrRate::Msps80 => 80_000_000,
            SdrRate::Msps40 => 40_000_000,
            SdrRate::Msps16 => 16_000_000,
        }
    }

    /// `esp-sdr` protocol rate code (`0`, `1`, or `6`).
    #[inline]
    pub const fn code(self) -> u8 {
        match self {
            SdrRate::Msps80 => 0,
            SdrRate::Msps40 => 1,
            SdrRate::Msps16 => 6,
        }
    }

    /// Decode an `esp-sdr` protocol rate code.
    #[inline]
    pub const fn from_code(code: u8) -> Option<Self> {
        match code {
            0 => Some(SdrRate::Msps80),
            1 => Some(SdrRate::Msps40),
            6 => Some(SdrRate::Msps16),
            _ => None,
        }
    }

    /// `DUMP_CTRL_REG` (`0x6003_3d5c`) divider bits (bits 15..=16) for RX.
    #[inline]
    pub const fn rx_ctrl_bits(self) -> u32 {
        match self {
            SdrRate::Msps80 => 0,
            SdrRate::Msps40 => 1 << 15,
            SdrRate::Msps16 => 1 << 16,
        }
    }
}

/// Unpacked ESP32-S3 raw baseband sample (10-bit signed I/Q + 8-bit gain index).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct IqSample {
    pub i: i16,
    pub q: i16,
    pub gain: u8,
}

impl IqSample {
    /// Unpack one 32-bit dump-engine word:
    /// bits 9:0 = signed 10-bit I, bits 19:10 = signed 10-bit Q, bits 27:20 = gain index.
    #[inline]
    pub const fn from_raw(word: u32) -> Self {
        let i = ((word & 0x3ff) as i16) << 6 >> 6;
        let q = (((word >> 10) & 0x3ff) as i16) << 6 >> 6;
        let gain = ((word >> 20) & 0xff) as u8;
        Self { i, q, gain }
    }

    /// Pack signed 10-bit I/Q (clamped to `-512..=511`) and 8-bit gain into a 32-bit word.
    #[inline]
    pub const fn to_raw(self) -> u32 {
        let i = if self.i < -512 {
            -512
        } else if self.i > 511 {
            511
        } else {
            self.i
        };
        let q = if self.q < -512 {
            -512
        } else if self.q > 511 {
            511
        } else {
            self.q
        };
        ((i as u32) & 0x3ff) | (((q as u32) & 0x3ff) << 10) | ((self.gain as u32) << 20)
    }

    /// Truncate to signed 8-bit I/Q (upper 8 bits of each 10-bit component).
    #[inline]
    pub const fn to_i8(self) -> (i8, i8) {
        ((self.i >> 2) as i8, (self.q >> 2) as i8)
    }
}
