//! Clean-room pure-Rust LTE Release 8/9 baseband, SoftSIM, and UE protocol stack.
//!
//! Architecture:
//! - `phy`: DL physical channels (`CRS`, `TBCC` Viterbi, `Turbo` Max-Log-MAP, `PBCH/MIB`,
//!   `PCFICH`, `PDCCH/DCI`, `PDSCH` soft LLR demapper).
//! - `sim`: Pure-Rust AES-128 / CMAC / CTR / `EEA2` / `EIA2`, 3GPP TS 35.206 `Milenage`,
//!   TS 33.401 `KDF`, and SoftSIM profile loader (zero hardcoded credentials).
//! - `stack`: ASN.1 UPER (`SIB1`/`SIB2`/`RRC`), `MAC`/`RLC`/`PDCP`, `NAS` (EMM/ESM),
//!   UE Attach FSM, and host fake-eNodeB loopback harness.
//!
//! Cellular RF transmission is never enabled by default; `tx-lab` stays off in firmware builds.

#![cfg_attr(all(not(test), any(target_arch = "xtensa", target_os = "none")), no_std)]
#![cfg_attr(target_arch = "xtensa", feature(asm_experimental_arch))]

pub mod error;
pub mod modem;
pub mod phy;
pub mod sim;
pub mod sim_adapter;
pub mod stack;
pub mod ul;

pub use error::{LteError, LteResult};

/// Complex signed 16-bit baseband I/Q sample (standard orientation `I + jQ`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Iq16 {
    pub i: i16,
    pub q: i16,
}

impl Iq16 {
    #[inline]
    pub const fn new(i: i16, q: i16) -> Self {
        Self { i, q }
    }
}
