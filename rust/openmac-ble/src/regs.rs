//! ESP32-S3 RivieraWaves RW-BLE 5.0 (IP v9) hardware register map and EMI MMU helpers.

use openmac_idf_sys::mmio::{clear_bits32, rmw32, set_bits32, write32};

pub const RWBLE_BASE: u32 = 0x6003_1000;

pub const RWBLECNTL: u32 = RWBLE_BASE + 0x000;
pub const VERSION: u32 = RWBLE_BASE + 0x004;
pub const RWBLECONF: u32 = RWBLE_BASE + 0x008;
pub const INTCNTL0: u32 = RWBLE_BASE + 0x00c;
pub const INTSTAT0: u32 = RWBLE_BASE + 0x010;
pub const INTACK0: u32 = RWBLE_BASE + 0x018;
pub const SLOTCLK: u32 = RWBLE_BASE + 0x01c;
pub const FINETIMECNT: u32 = RWBLE_BASE + 0x020;
pub const CURRENTRXDESCPTR: u32 = RWBLE_BASE + 0x024;
pub const PRIO_ADVCHMAP: u32 = RWBLE_BASE + 0x050;
pub const ERRORTYPESTAT: u32 = RWBLE_BASE + 0x060;

pub const RADIOCNTL0: u32 = RWBLE_BASE + 0x070;
pub const RADIOCNTL1: u32 = RWBLE_BASE + 0x074;
pub const RADIOCNTL2: u32 = RWBLE_BASE + 0x078;
pub const RADIOCNTL3: u32 = RWBLE_BASE + 0x07c;

pub const RADIOPWRUPDN0: u32 = RWBLE_BASE + 0x080;
pub const RADIOPWRUPDN1: u32 = RWBLE_BASE + 0x084;
pub const RADIOPWRUPDN2: u32 = RWBLE_BASE + 0x088;
pub const RADIOPWRUPDN3: u32 = RWBLE_BASE + 0x08c;

pub const RADIOTXRXTIM0: u32 = RWBLE_BASE + 0x090;
pub const RADIOTXRXTIM1: u32 = RWBLE_BASE + 0x094;
pub const RADIOTXRXTIM2: u32 = RWBLE_BASE + 0x098;
pub const RADIOTXRXTIM3: u32 = RWBLE_BASE + 0x09c;

pub const COEXCNTL: u32 = RWBLE_BASE + 0x0d0;
pub const TIMGENCNTL: u32 = RWBLE_BASE + 0x0e0;
pub const ACTSCHCNTL: u32 = RWBLE_BASE + 0x100;
pub const MISC_1120: u32 = RWBLE_BASE + 0x120;
pub const WLCNTL0: u32 = RWBLE_BASE + 0x130;
pub const WLCNTL1: u32 = RWBLE_BASE + 0x134;
pub const WLCNTL2: u32 = RWBLE_BASE + 0x138;
pub const WLCNTL3: u32 = RWBLE_BASE + 0x13c;
pub const MISC_1148: u32 = RWBLE_BASE + 0x148;
pub const WLCOEX_CNTL: u32 = RWBLE_BASE + 0x150;
pub const RALCNTL0: u32 = RWBLE_BASE + 0x170;
pub const RALCNTL1: u32 = RWBLE_BASE + 0x174;
pub const PRAND0: u32 = RWBLE_BASE + 0x178;
pub const PRAND1: u32 = RWBLE_BASE + 0x17c;

pub const EM_EN0: u32 = RWBLE_BASE + 0x2c4;
pub const EM_EN1: u32 = RWBLE_BASE + 0x2c8;
pub const RXBUF_THRESH: u32 = RWBLE_BASE + 0x2d4;
pub const FSMERR_REG: u32 = RWBLE_BASE + 0x2dc;
pub const EM_EN2: u32 = RWBLE_BASE + 0x300;

pub const EXPECTED_VERSION_S3: u32 = 0x0900_1b00;

pub const RWBLECNTL_EN_BIT: u32 = 1 << 8;
pub const RWBLECNTL_MASTER_SOFT_RST_BIT: u32 = 1 << 31;

pub const INT_HSLOT: u32 = 1 << 0;
pub const INT_TX: u32 = 1 << 1;
pub const INT_RX: u32 = 1 << 2;
pub const INT_SW: u32 = 1 << 3;
pub const INT_ENDEVT: u32 = 1 << 5;
pub const INT_SKIPEVT: u32 = 1 << 6;
pub const INT_ERROR: u32 = 1 << 8;
pub const INT_TIMESTAMP: u32 = 1 << 10;

pub const ACTSCHCNTL_START_ACT: u32 = 1 << 31;
pub const SLOTCLK_SAMP_BIT: u32 = 1 << 31;
pub const SLOTCLK_MASK: u32 = 0x0fff_ffff;
pub const FINETIMECNT_MAX_HUS: u16 = 624;

pub const EM_SLOT_COUNT: usize = 56;

/// Return the MMIO address of EMI mapping register `idx` (`0..56`).
#[inline(always)]
pub const fn em_base_reg(idx: usize) -> u32 {
    assert!(idx < EM_SLOT_COUNT, "openmac-ble: EMI slot index out of range");
    if idx < 48 {
        0x6003_1204 + (idx as u32) * 4
    } else {
        0x6003_12e0 + ((idx - 48) as u32) * 4
    }
}

/// Encode a 4-byte-aligned Exchange Memory offset (`0x0000..0xfffc`) and internal DMA DRAM
/// pointer (`0x3fc0_0000..0x3fcf_fffc`) into an ESP32-S3 EMI mapping register word.
#[inline(always)]
pub const fn encode_em_base(em_offset: u16, dram_ptr: u32) -> u32 {
    (((em_offset as u32) >> 2) << 18) | ((dram_ptr & 0x000f_ffff) >> 2)
}

/// Decode an ESP32-S3 EMI mapping register word back to `(em_offset, dram_ptr)`.
#[inline(always)]
pub const fn decode_em_base(reg: u32) -> (u16, u32) {
    let em_offset = (((reg >> 18) & 0x3fff) << 2) as u16;
    let dram_ptr = 0x3fc0_0000 | ((reg & 0x0003_ffff) << 2);
    (em_offset, dram_ptr)
}

/// Program one EMI mapping slot and set its enable bit.
pub unsafe fn em_map_slot(idx: usize, em_offset: u16, dram_ptr: u32) {
    if !openmac_idf_sys::IS_ESP32S3 || idx >= EM_SLOT_COUNT {
        return;
    }
    write32(em_base_reg(idx), encode_em_base(em_offset, dram_ptr));
    if idx < 32 {
        set_bits32(EM_EN0, 1u32 << idx);
    } else if idx < 48 {
        set_bits32(EM_EN1, 1u32 << (idx - 32));
    } else {
        set_bits32(EM_EN2, 1u32 << (idx - 48));
    }
}

/// Clear all 56 EMI slot enable bits.
pub unsafe fn em_clear_all_slots() {
    if !openmac_idf_sys::IS_ESP32S3 {
        return;
    }
    write32(EM_EN0, 0);
    write32(EM_EN1, 0);
    write32(EM_EN2, 0);
}

/// Write a disabled EMI sentinel slot so the preceding slot has an explicit upper EM bound.
pub unsafe fn em_write_sentinel(idx: usize, em_offset: u16) {
    if !openmac_idf_sys::IS_ESP32S3 || idx >= EM_SLOT_COUNT {
        return;
    }
    write32(em_base_reg(idx), encode_em_base(em_offset, 0));
}

/// Program ESP32-S3 RW-BLE 5.0 RF interface timing and radio control registers
/// (clean-room equivalent of `r_rf_rw_v9_le_init`).
pub unsafe fn rf_rw_v9_le_init() {
    if !openmac_idf_sys::IS_ESP32S3 {
        return;
    }
    clear_bits32(RADIOCNTL1, 1 << 13);

    for addr in [RADIOPWRUPDN0, RADIOPWRUPDN1, RADIOPWRUPDN2, RADIOPWRUPDN3] {
        rmw32(addr, 0x0000_00ff, 100);
        rmw32(addr, 0x00ff_0000, 25 << 18);
    }
    for addr in [RADIOTXRXTIM0, RADIOTXRXTIM1, RADIOTXRXTIM2, RADIOTXRXTIM3] {
        rmw32(addr, 0x0000_007f, 13);
    }

    set_bits32(RWBLECNTL, 0x0000_000f);
    rmw32(TIMGENCNTL, !0xfc00_ffff, 223 << 17);
    rmw32(TIMGENCNTL, 0x0000_01ff, 250);

    write32(RADIOCNTL0, 0);
    set_bits32(RADIOCNTL1, 129 << 5);
    write32(RADIOCNTL2, 0x0cc0_0100);
    rmw32(RADIOCNTL2, !0xfff8_ffff, 1 << 16);

    write32(RADIOTXRXTIM1, 0x0002_0202);
    write32(RADIOTXRXTIM2, 0x0f02_0202);
    write32(RADIOTXRXTIM3, 0x0f02_0202);

    // BTBB TX delay offset (default sdk_cfg_priv_opts[58] = 0, base = 100)
    rmw32(0x6001_1050, 0x0000_07ff, (100u32 << 3) & 0x7f8);
    clear_bits32(0x6001_1868, !0xffff_c7df);

    // Calibrated ESP32-S3 LE T_IFS (150 us) RX/TX turnaround delays (matches r_lld_reset_reg)
    write32(RADIOTXRXTIM0, 0x0020_0408);
    write32(RADIOTXRXTIM1, 0x0002_0407);
    write32(RADIOTXRXTIM2, 0x0f02_0407);
    write32(RADIOTXRXTIM3, 0x0a02_0008);
    set_bits32(0x6001_104c, 0x0000_0004);
}
