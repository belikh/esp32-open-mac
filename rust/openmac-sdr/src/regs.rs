//! ESP32-S3 MAC dump engine, analogue I2C, and SRAM ownership register map.
//!
//! All definitions are clean-room register constants and bitfield helpers
//! verified against ESP32-S3 silicon documentation and public RF hardware notes.
//! This module relies only on `core` so it builds cleanly under `#![no_std]`.

use crate::{SdrError, SdrRate};

// ---------------------------------------------------------------------------
// MAC dump engine & SRAM ownership MMIO registers
// ---------------------------------------------------------------------------

/// Baseband capture control register (sample count, divider, mode, trigger, done, enable).
pub const DUMP_CTRL_REG: u32 = 0x6003_3d5c;

/// Current circular write index register (low 14 bits, mod 16,384 words).
pub const DUMP_WRITE_INDEX_REG: u32 = 0x6003_3d60;

/// DAC-side mirror of `DUMP_CTRL_REG` (8 bytes above `DUMP_CTRL_REG`).
pub const DAC_TRIG_REG: u32 = 0x6003_3d64;

/// Four 6-bit lane mux selectors (bits 23:0) plus 8 auxiliary bits (bits 31:24).
pub const DUMP_CONFIG_REG: u32 = 0x6003_3d90;

/// `SENSITIVE_INTERNAL_SRAM_USAGE_3_REG`: bits 3:0 hold `MAC_DUMP_USAGE` one-hot bank ownership.
pub const SRAM_USAGE_3_REG: u32 = 0x600c_101c;

/// Wi-Fi baseband AGC gain override / calibrated maximum register.
pub const AGC_FORCE_REG: u32 = 0x6001_c02c;

/// Live Wi-Fi baseband AGC gain index register (bits 7:0).
pub const AGC_LIVE_REG: u32 = 0x6001_c06c;

/// Hardware RF frequency-memory read data register.
pub const PHY_FREQ_MEM_DATA_REG: u32 = 0x6000_e0c0;

/// Hardware RF frequency-memory control register (entry address in bits 7:0, write strobe bit 9).
pub const PHY_FREQ_MEM_CTRL_REG: u32 = 0x6000_e0c4;

/// Hardware RF frequency-memory write data register.
pub const PHY_FREQ_MEM_WDATA_REG: u32 = 0x6000_e148;

/// Hardware RF frequency-sequencer busy status register (bit 31 high while busy).
pub const PHY_FREQ_BUSY_REG: u32 = 0x6000_e168;

// ---------------------------------------------------------------------------
// Capture SRAM banks & DIRAM alias geometry
// ---------------------------------------------------------------------------

/// Capture / DAC bank 0 base address (64 KiB, `MAC_DUMP_USAGE` bit 0).
pub const DUMP_BANK0_BASE: u32 = 0x3fcb_0000;

/// Capture / DAC bank 1 base address (64 KiB, `MAC_DUMP_USAGE` bit 1).
pub const DUMP_BANK1_BASE: u32 = 0x3fcc_0000;

/// Capture bank 2 base address (64 KiB, `MAC_DUMP_USAGE` bit 2; default snapshot bank).
pub const DUMP_BANK2_BASE: u32 = 0x3fcd_0000;

/// Byte size of one ESP32-S3 dump SRAM bank (64 KiB).
pub const DUMP_BANK_SIZE: usize = 0x0001_0000;

/// Number of 32-bit sample words in one 64 KiB bank.
pub const DUMP_BANK_WORDS: usize = 16_384;

/// Bitmask for wrapping a word index modulo `DUMP_BANK_WORDS`.
pub const DUMP_RING_MASK: u32 = (DUMP_BANK_WORDS as u32) - 1;

/// Maximum words permitted in a single linear burst capture (leaves 4 guard words).
pub const DUMP_BURST_MAX_WORDS: usize = 16_380;

/// Total usable dump banks (bank 3 overlaps ROM data and must never be used).
pub const DUMP_BANKS: usize = 3;

/// Base addresses indexed by bank number (`0..3`).
pub const DUMP_BANK_BASES: [u32; DUMP_BANKS] = [DUMP_BANK0_BASE, DUMP_BANK1_BASE, DUMP_BANK2_BASE];

/// Default bank rotation order for 3-bank span capture (`0x3fcd_0000 -> 0x3fcc_0000 -> 0x3fcb_0000`).
pub const SPAN_BANK_ORDER: [usize; DUMP_BANKS] = [2, 1, 0];

/// Start of ESP32-S3 shared D/IRAM on the DRAM bus.
pub const DIRAM_DRAM_START: u32 = 0x3fc8_8000;

/// Start of ESP32-S3 shared D/IRAM on the IRAM bus.
pub const DIRAM_IRAM_START: u32 = 0x4037_8000;

/// Address offset between the IRAM and DRAM views of shared D/IRAM.
pub const DIRAM_I_TO_D_OFFSET: u32 = DIRAM_IRAM_START - DIRAM_DRAM_START;

/// Upper bound of static/heap IRAM in ESP-IDF v5.x (`0x403c_b700`).
pub const DIRAM_IRAM_END_LIMIT: u32 = 0x403c_b700;

// ---------------------------------------------------------------------------
// Analogue RF/BB I2C block & register coordinates
// ---------------------------------------------------------------------------

/// RFPLL capacitor & status block (`0x62`, decimal 98).
pub const RFPLL_CAP_BLOCK: u8 = 0x62;

/// RFPLL fractional-N SDM block (`0x63`, decimal 99).
pub const RFPLL_SDM_BLOCK: u8 = 0x63;

/// RFPLL I2C host index (matches `openmac-phy` / ESP32-S3 RFPLL bus).
pub const RFPLL_HOST: u8 = 1;

/// RFPLL VCO status register (`0x62:1:12`).
pub const RFPLL_STATUS_REG: u8 = 12;

/// VCO window status mask (bits 3:2: `0` = inside window, `1` = below, `2` = above).
pub const RFPLL_STATUS_VCO_MASK: u8 = 0x0c;

/// RFPLL SDM latch control register (`0x63:1:0`).
pub const RFPLL_SDM_LATCH_REG: u8 = 0;

/// Value written before updating SDM bytes (`0x63:1:0 = 0x07`).
pub const RFPLL_SDM_UNLOCK_VAL: u8 = 0x07;

/// Value written to latch updated SDM bytes (`0x63:1:0 = 0x17`).
pub const RFPLL_SDM_LOCK_VAL: u8 = 0x17;

/// RFPLL SDM integer byte register (`0x63:1:3`).
pub const RFPLL_SDM_BYTE0_REG: u8 = 3;

/// RFPLL SDM fraction high-byte register (`0x63:1:4`).
pub const RFPLL_SDM_BYTE1_REG: u8 = 4;

/// RFPLL SDM fraction low-byte register (`0x63:1:5`).
pub const RFPLL_SDM_BYTE2_REG: u8 = 5;

/// Clock-generator block holding the 5/6 LO divider bit (`0x65:0[4]` / host 1 on S3).
pub const CKGEN_BLOCK: u8 = 0x65;

/// Clock-generator I2C host index used for ESP32-S3 LO divider switching.
pub const CKGEN_HOST: u8 = 1;

/// Register inside `CKGEN_BLOCK` containing the 5/6 LO divider enable bit.
pub const CKGEN_LO_DIV_REG: u8 = 0;

/// Bit 4 inside `CKGEN_BLOCK:0` selects the 5/6 receive LO divider.
pub const CKGEN_LO_DIV_5_6_MASK: u8 = 1 << 4;

/// Baseband top-level analogue block (`0x67`, decimal 103).
pub const BBTOP_BLOCK: u8 = 0x67;

/// Host index documented for `BBTOP` low-pass filter capacitor writes (`0x67:0:4/5`).
pub const BBTOP_HOST: u8 = 0;

/// Analogue RX I-channel low-pass filter capacitor register (`0x67:0:4`).
pub const BBTOP_LPF_REG_I: u8 = 4;

/// Analogue RX Q-channel low-pass filter capacitor register (`0x67:0:5`).
pub const BBTOP_LPF_REG_Q: u8 = 5;

/// 6-bit capacitor code mask in `BBTOP_LPF_REG_{I,Q}`.
pub const BBTOP_LPF_DCAP_MASK: u8 = 0x3f;

// ---------------------------------------------------------------------------
// Sentinels & control bit definitions
// ---------------------------------------------------------------------------

/// Marker word written across a burst buffer prior to capture to detect truncation.
pub const BURST_SENTINEL: u32 = 0xa5a0_055a;

/// Marker word written across ring/span guard windows to prove gapless handoffs.
pub const RING_SENTINEL: u32 = 0xa5c3_3c5a;

/// `DUMP_CTRL_REG` word count mask (bits 14:0).
pub const DUMP_CTRL_COUNT_MASK: u32 = 0x0000_7fff;

/// `DUMP_CTRL_REG` 3-bit clock/wide field shift (bits 17:15).
pub const DUMP_CTRL_CLK_SHIFT: u32 = 15;

/// `DUMP_CTRL_REG` 3-bit clock/wide field mask (bits 17:15).
pub const DUMP_CTRL_CLK_MASK: u32 = 0x7 << DUMP_CTRL_CLK_SHIFT;

/// `DUMP_CTRL_REG` 40 MS/s divider bit (bit 15).
pub const DUMP_CTRL_40MSPS_BIT: u32 = 1 << 15;

/// `DUMP_CTRL_REG` 16 MS/s divider bit (bit 16).
pub const DUMP_CTRL_16MSPS_BIT: u32 = 1 << 16;

/// `DUMP_CTRL_REG` circular / wide mode bit (bit 17).
pub const DUMP_CTRL_CIRCULAR_BIT: u32 = 1 << 17;

/// Combined circular mode value: bit 17 plus count bit 14 (16,384 words).
pub const DUMP_CTRL_CIRCULAR_MODE: u32 = DUMP_CTRL_CIRCULAR_BIT | (1 << 14);

/// `DUMP_CTRL_REG` hardware completion flag (bit 18).
pub const DUMP_CTRL_DONE_BIT: u32 = 1 << 18;

/// `DUMP_CTRL_REG` capture start trigger pulse (bit 19).
pub const DUMP_CTRL_TRIGGER_BIT: u32 = 1 << 19;

/// `DUMP_CTRL_REG` source selector shift (bits 23:20 for 4-bit probe, 27:20 full byte).
pub const DUMP_CTRL_SOURCE_SHIFT: u32 = 20;

/// `DUMP_CTRL_REG` 4-bit source selector mask (bits 23:20).
pub const DUMP_CTRL_SOURCE4_MASK: u32 = 0x0f << DUMP_CTRL_SOURCE_SHIFT;

/// `DUMP_CTRL_REG` full 8-bit source field mask (bits 27:20).
pub const DUMP_CTRL_SOURCE8_MASK: u32 = 0xff << DUMP_CTRL_SOURCE_SHIFT;

/// `DUMP_CTRL_REG` 3-bit mode selector shift (bits 30:28).
pub const DUMP_CTRL_MODE_SHIFT: u32 = 28;

/// `DUMP_CTRL_REG` 3-bit mode selector mask (bits 30:28).
pub const DUMP_CTRL_MODE_MASK: u32 = 0x7 << DUMP_CTRL_MODE_SHIFT;

/// `DUMP_CTRL_REG` enable / run flag (bit 31).
pub const DUMP_CTRL_ENABLE_BIT: u32 = 1 << 31;

/// Default burst capture timeout in microseconds (20 ms).
pub const DUMP_TIMEOUT_US: u32 = 20_000;

/// `DAC_TRIG_REG` 80 MS/s rate bit (bit 15; clear selects 40 MS/s).
pub const DAC_CTRL_80MSPS_BIT: u32 = 1 << 15;

/// Default `DUMP_CONFIG_REG` selecting receive I/Q lanes `0, 1, 2, 3`.
pub const DUMP_CONFIG_IQ: u32 = (0 << 0) | (1 << 6) | (2 << 12) | (3 << 18);

/// `SRAM_USAGE_3_REG` bit mask for `MAC_DUMP_USAGE` (bits 3:0).
pub const SRAM_MAC_DUMP_USAGE_MASK: u32 = 0x0000_000f;

/// `SRAM_USAGE_3_REG` shift for `MAC_DUMP_USAGE`.
pub const SRAM_MAC_DUMP_USAGE_SHIFT: u32 = 0;

/// `AGC_FORCE_REG` force-enable bit (bit 23).
pub const AGC_FORCE_EN_BIT: u32 = 1 << 23;

/// `AGC_FORCE_REG` forced gain index shift (bits 31:24).
pub const AGC_FORCE_GAIN_SHIFT: u32 = 24;

/// `AGC_FORCE_REG` forced gain index mask (bits 31:24).
pub const AGC_FORCE_GAIN_MASK: u32 = 0xff00_0000;

/// `AGC_FORCE_REG` maximum calibrated gain index shift (bits 14:8).
pub const AGC_GAIN_MAX_SHIFT: u32 = 8;

/// `AGC_FORCE_REG` maximum calibrated gain index mask (bits 14:8).
pub const AGC_GAIN_MAX_MASK: u32 = 0x0000_7f00;

/// Highest calibrated RX gain index considered valid on ESP32-S3.
pub const AGC_GAIN_MAX_VALID: u8 = 82;

/// `PHY_FREQ_MEM_CTRL_REG` address field mask (bits 7:0).
pub const PHY_FREQ_MEM_ADDR_MASK: u32 = 0x0000_00ff;

/// `PHY_FREQ_MEM_CTRL_REG` write-strobe bit (bit 9).
pub const PHY_FREQ_MEM_WR_STROBE_BIT: u32 = 1 << 9;

// ---------------------------------------------------------------------------
// Bitfield encoders / decoders
// ---------------------------------------------------------------------------

/// Structured view of `DUMP_CTRL_REG` (`0x6003_3d5c`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DumpCtrl {
    /// Sample count (bits 14:0; `1 << 14` = 16,384 in circular mode).
    pub count: u16,
    /// Bits 17:15 clock divider / wide-mode field (`0..=7`).
    pub clk_bits: u8,
    /// Bit 18 hardware completion flag.
    pub done: bool,
    /// Bit 19 start trigger pulse.
    pub trigger: bool,
    /// Bits 27:20 data source byte (low nibble `0..=15` selects primary source).
    pub source: u8,
    /// Bits 30:28 dump mode (`0..=7`).
    pub mode: u8,
    /// Bit 31 enable / run flag.
    pub enable: bool,
}

impl DumpCtrl {
    /// Build a linear RX burst control word for `rate` and `count` (`1..=16_380`).
    pub fn burst(rate: SdrRate, count: usize) -> Result<Self, SdrError> {
        if count == 0 || count > DUMP_BURST_MAX_WORDS {
            return Err(SdrError::InvalidArg);
        }
        let clk_bits = ((rate.rx_ctrl_bits() >> DUMP_CTRL_CLK_SHIFT) & 0x7) as u8;
        Ok(Self {
            count: count as u16,
            clk_bits,
            done: false,
            trigger: false,
            source: 0,
            mode: 0,
            enable: true,
        })
    }

    /// Build a circular 16,384-word IQ ring control word (with `enable = false` initially).
    pub const fn circular_iq(rate: SdrRate) -> Self {
        let rate_clk = ((rate.rx_ctrl_bits() >> DUMP_CTRL_CLK_SHIFT) & 0x3) as u8;
        Self {
            count: DUMP_BANK_WORDS as u16,
            clk_bits: rate_clk | 0x4, // bit 17 selects circular mode
            done: false,
            trigger: false,
            source: 0,
            mode: 0,
            enable: false,
        }
    }

    /// Build a bounded probe control word sweeping `clk_div` (`0..=7`), `source` (`0..=15`),
    /// and `mode` (`0..=7`).
    pub fn probe(clk_div: u8, source: u8, mode: u8, count: usize) -> Result<Self, SdrError> {
        if clk_div > 7 || source > 15 || mode > 7 || count == 0 || count > DUMP_BURST_MAX_WORDS {
            return Err(SdrError::InvalidArg);
        }
        Ok(Self {
            count: count as u16,
            clk_bits: clk_div,
            done: false,
            trigger: false,
            source,
            mode,
            enable: true,
        })
    }

    /// Encode this structure into the raw 32-bit `DUMP_CTRL_REG` word.
    #[inline]
    pub const fn encode(self) -> u32 {
        let mut word = (self.count as u32) & DUMP_CTRL_COUNT_MASK;
        word |= ((self.clk_bits as u32) & 0x7) << DUMP_CTRL_CLK_SHIFT;
        if self.done {
            word |= DUMP_CTRL_DONE_BIT;
        }
        if self.trigger {
            word |= DUMP_CTRL_TRIGGER_BIT;
        }
        word |= (self.source as u32) << DUMP_CTRL_SOURCE_SHIFT;
        word |= ((self.mode as u32) & 0x7) << DUMP_CTRL_MODE_SHIFT;
        if self.enable {
            word |= DUMP_CTRL_ENABLE_BIT;
        }
        word
    }

    /// Decode a raw 32-bit `DUMP_CTRL_REG` value.
    #[inline]
    pub const fn decode(raw: u32) -> Self {
        Self {
            count: (raw & DUMP_CTRL_COUNT_MASK) as u16,
            clk_bits: ((raw & DUMP_CTRL_CLK_MASK) >> DUMP_CTRL_CLK_SHIFT) as u8,
            done: (raw & DUMP_CTRL_DONE_BIT) != 0,
            trigger: (raw & DUMP_CTRL_TRIGGER_BIT) != 0,
            source: ((raw & DUMP_CTRL_SOURCE8_MASK) >> DUMP_CTRL_SOURCE_SHIFT) as u8,
            mode: ((raw & DUMP_CTRL_MODE_MASK) >> DUMP_CTRL_MODE_SHIFT) as u8,
            enable: (raw & DUMP_CTRL_ENABLE_BIT) != 0,
        }
    }

    /// Return true when both bit 17 and bit 14 are set (circular 16,384-word ring mode).
    #[inline]
    pub const fn is_circular(self) -> bool {
        (self.clk_bits & 0x4) != 0 && (self.count & (1 << 14)) != 0
    }
}

/// Structured view of `DUMP_CONFIG_REG` (`0x6003_3d90`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DumpConfig {
    /// 6-bit lane 0 mux code (bits 5:0).
    pub lane0: u8,
    /// 6-bit lane 1 mux code (bits 11:6).
    pub lane1: u8,
    /// 6-bit lane 2 mux code (bits 17:12).
    pub lane2: u8,
    /// 6-bit lane 3 mux code (bits 23:18).
    pub lane3: u8,
    /// 8-bit auxiliary configuration field (bits 31:24).
    pub aux: u8,
}

impl DumpConfig {
    /// Standard receive I/Q lane selection (`0, 1, 2, 3`, `aux = 0`).
    pub const IQ_DEFAULT: Self = Self {
        lane0: 0,
        lane1: 1,
        lane2: 2,
        lane3: 3,
        aux: 0,
    };

    /// Construct four identical lane mux codes (useful when isolating one mux source).
    #[inline]
    pub const fn uniform(lane: u8, aux: u8) -> Self {
        let code = lane & 0x3f;
        Self {
            lane0: code,
            lane1: code,
            lane2: code,
            lane3: code,
            aux,
        }
    }

    /// Construct consecutive lane codes starting at `base` (mod 64).
    #[inline]
    pub const fn consecutive(base: u8, aux: u8) -> Self {
        Self {
            lane0: base & 0x3f,
            lane1: base.wrapping_add(1) & 0x3f,
            lane2: base.wrapping_add(2) & 0x3f,
            lane3: base.wrapping_add(3) & 0x3f,
            aux,
        }
    }

    /// Encode this lane selection into a 32-bit `DUMP_CONFIG_REG` value.
    #[inline]
    pub const fn encode(self) -> u32 {
        ((self.lane0 as u32) & 0x3f)
            | (((self.lane1 as u32) & 0x3f) << 6)
            | (((self.lane2 as u32) & 0x3f) << 12)
            | (((self.lane3 as u32) & 0x3f) << 18)
            | ((self.aux as u32) << 24)
    }

    /// Decode a raw 32-bit `DUMP_CONFIG_REG` value.
    #[inline]
    pub const fn decode(raw: u32) -> Self {
        Self {
            lane0: (raw & 0x3f) as u8,
            lane1: ((raw >> 6) & 0x3f) as u8,
            lane2: ((raw >> 12) & 0x3f) as u8,
            lane3: ((raw >> 18) & 0x3f) as u8,
            aux: ((raw >> 24) & 0xff) as u8,
        }
    }
}

// ---------------------------------------------------------------------------
// Bank ownership helpers
// ---------------------------------------------------------------------------

/// Return the base DRAM address of dump bank `bank` (`0..=2`).
#[inline]
pub const fn bank_base(bank: usize) -> Result<u32, SdrError> {
    if bank < DUMP_BANKS {
        Ok(DUMP_BANK_BASES[bank])
    } else {
        Err(SdrError::InvalidArg)
    }
}

/// Return the one-hot `MAC_DUMP_USAGE` bit for bank `bank` (`0..=2`).
#[inline]
pub const fn bank_usage_bit(bank: usize) -> Result<u32, SdrError> {
    if bank < DUMP_BANKS {
        Ok(1u32 << (SRAM_MAC_DUMP_USAGE_SHIFT + bank as u32))
    } else {
        Err(SdrError::InvalidArg)
    }
}

/// Merge a new `MAC_DUMP_USAGE` bank mask into a previously saved `SRAM_USAGE_3_REG` value.
#[inline]
pub const fn apply_bank_owner(saved_reg: u32, bank_mask: u32) -> u32 {
    (saved_reg & !SRAM_MAC_DUMP_USAGE_MASK)
        | ((bank_mask << SRAM_MAC_DUMP_USAGE_SHIFT) & SRAM_MAC_DUMP_USAGE_MASK)
}

/// Extract the 4-bit `MAC_DUMP_USAGE` ownership mask from `SRAM_USAGE_3_REG`.
#[inline]
pub const fn decode_bank_owner(reg: u32) -> u8 {
    ((reg & SRAM_MAC_DUMP_USAGE_MASK) >> SRAM_MAC_DUMP_USAGE_SHIFT) as u8
}

// ---------------------------------------------------------------------------
// Dynamic SRAM safety check
// ---------------------------------------------------------------------------

/// Linker-reported static memory end addresses used to guard capture banks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SramBounds {
    /// `_data_end` symbol address (DRAM view).
    pub data_end: u32,
    /// `_bss_end` symbol address (DRAM view).
    pub bss_end: u32,
    /// `_iram_end` symbol address (IRAM view; converted through `DIRAM_I_TO_D_OFFSET`).
    pub iram_end: u32,
}

impl SramBounds {
    /// Translate `_iram_end` into its equivalent DRAM alias address when it lies in shared D/IRAM.
    #[inline]
    pub const fn iram_end_as_dram(self) -> Option<u32> {
        if self.iram_end >= DIRAM_IRAM_START {
            Some(self.iram_end.saturating_sub(DIRAM_I_TO_D_OFFSET))
        } else {
            None
        }
    }

    /// Return the highest DRAM address occupied by static `.data`, `.bss`, or shared `.iram`.
    #[inline]
    pub const fn highest_static_dram_end(self) -> u32 {
        let mut high = if self.data_end >= self.bss_end {
            self.data_end
        } else {
            self.bss_end
        };
        if let Some(iram_dram) = self.iram_end_as_dram() {
            if iram_dram > high {
                high = iram_dram;
            }
        }
        high
    }
}

/// Verify that dump bank `bank` does not overlap static `.data`, `.bss`, or D/IRAM `.iram`.
pub const fn check_bank_safe(bank: usize, bounds: SramBounds) -> Result<(), SdrError> {
    let base = match bank_base(bank) {
        Ok(addr) => addr,
        Err(e) => return Err(e),
    };
    if bounds.highest_static_dram_end() > base {
        Err(SdrError::BankUnavailable)
    } else {
        Ok(())
    }
}

/// Verify that all three capture/DAC banks (`0..3`) sit strictly above static SRAM sections.
pub const fn check_all_banks_safe(bounds: SramBounds) -> Result<(), SdrError> {
    let mut i = 0;
    while i < DUMP_BANKS {
        if let Err(e) = check_bank_safe(i, bounds) {
            return Err(e);
        }
        i += 1;
    }
    Ok(())
}

/// Query live linker bounds (`_data_end`, `_bss_end`, `_iram_end`) on ESP32-S3 firmware builds.
#[cfg(all(target_arch = "xtensa", openmac_target_esp32s3))]
pub fn live_sram_bounds() -> Result<SramBounds, SdrError> {
    extern "C" {
        static _data_end: u8;
        static _bss_end: u8;
        static _iram_end: u8;
    }
    // Safety: linker symbols only have their addresses read; never dereferenced.
    Ok(SramBounds {
        data_end: core::ptr::addr_of!(_data_end) as u32,
        bss_end: core::ptr::addr_of!(_bss_end) as u32,
        iram_end: core::ptr::addr_of!(_iram_end) as u32,
    })
}

/// On non-Xtensa / host builds, linker section symbols do not exist.
#[cfg(not(all(target_arch = "xtensa", openmac_target_esp32s3)))]
pub fn live_sram_bounds() -> Result<SramBounds, SdrError> {
    Err(SdrError::UnsupportedTarget)
}

/// Return `true` when the 64 KiB SRAM bank at `base_addr` lies entirely within
/// this build's `.reserved_memory_address` range (`runtime::reserved_bank_range()`).
#[inline]
pub const fn bank_is_reserved(base_addr: u32) -> bool {
    let (start, end) = crate::runtime::reserved_bank_range();
    let bank_end = match base_addr.checked_add(DUMP_BANK_SIZE as u32) {
        Some(e) => e,
        None => return false,
    };
    base_addr >= start && bank_end <= end
}

/// Check bank safety against both the compile-time reservation range and live
/// ESP32-S3 linker bounds (`_data_end`, `_bss_end`, `_iram_end`).
pub fn check_bank_safe_live(bank: usize) -> Result<(), SdrError> {
    let base = bank_base(bank)?;
    if !bank_is_reserved(base) {
        return Err(SdrError::BankUnavailable);
    }
    let bounds = live_sram_bounds()?;
    check_bank_safe(bank, bounds)
}

/// Read the Xtensa `ccount` cycle counter on ESP32-S3 (`0` on host builds).
#[cfg(all(target_arch = "xtensa", openmac_target_esp32s3))]
#[inline]
pub fn read_ccount() -> u32 {
    let count: u32;
    // Safety: reading the CPU cycle counter register has no memory side effects.
    unsafe {
        core::arch::asm!("rsr {0}, ccount", out(reg) count, options(nomem, nostack));
    }
    count
}

/// Host stub returning `0` when the Xtensa `ccount` register is unavailable.
#[cfg(not(all(target_arch = "xtensa", openmac_target_esp32s3)))]
#[inline]
pub fn read_ccount() -> u32 {
    0
}
