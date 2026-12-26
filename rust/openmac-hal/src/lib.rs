#![cfg_attr(all(not(test), any(target_arch = "xtensa", target_os = "none")), no_std)]
#![cfg_attr(target_arch = "xtensa", feature(asm_experimental_arch))]
#![allow(non_camel_case_types, non_upper_case_globals)]

pub mod hardware;
pub mod hwinit;
pub mod regs;
pub mod wmm;

pub use hardware::*;
pub use hwinit::*;
