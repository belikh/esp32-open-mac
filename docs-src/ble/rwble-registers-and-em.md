---
title: RW-BLE registers and Exchange Memory
summary: ESP32-S3 RW-BLE 5.0 MMIO register map, RF turnaround calibration, 56-slot EMI MMU encoding, Exchange Memory pool layout, and volatile hardware descriptors.
section: ble
order: 20
icon: memory
audience: developers
status: stable
---

`rust/openmac-ble/src/regs.rs` and `rust/openmac-ble/src/em.rs` map the ESP32-S3 RivieraWaves RW-BLE 5.0 (IP v9) peripheral at `RWBLE_BASE = 0x6003_1000` and allocate its DMA Exchange Memory in internal SRAM (`0x3fc0_0000..0x3fcf_fffc`).

## RW-BLE 5.0 MMIO register map

RW-BLE control, interrupt, clock, radio timing, whitelist, resolving list, and EMI mapping registers sit in a `0x304`-byte aperture starting at `0x6003_1000`. All registers use 32-bit MMIO helpers (`read32`, `write32`, `rmw32`, `set_bits32`, `clear_bits32`) from `openmac_idf_sys::mmio`.

| Symbol | Offset | Address | Reset / programmed value | Role |
| --- | --- | --- | --- | --- |
| `RWBLECNTL` | `0x000` | `0x6003_1000` | `0x0010_060f \| (1 << 8)` | Master control (`RWBLECNTL_EN_BIT`, `RWBLECNTL_MASTER_SOFT_RST_BIT`, `RXWINSZDEF = 7`). |
| `VERSION` | `0x004` | `0x6003_1004` | `0x0900_1b00` (RO) | Hardware IP version checked against `EXPECTED_VERSION_S3`. |
| `RWBLECONF` | `0x008` | `0x6003_1008` | RO | Hardware feature configuration word. |
| `INTCNTL0` | `0x00c` | `0x6003_100c` | `0x0000_0166` | Interrupt enable mask (`INT_RX \| INT_TX \| INT_ENDEVT \| INT_SKIPEVT \| INT_ERROR`). |
| `INTSTAT0` | `0x010` | `0x6003_1010` | RO | Active interrupt status read by `rwble_isr`. |
| `INTACK0` | `0x018` | `0x6003_1018` | W1C | Interrupt acknowledge register written with `stat` inside `rwble_isr`. |
| `SLOTCLK` | `0x01c` | `0x6003_101c` | `SLOTCLK_SAMP_BIT` (`1 << 31`) | 28-bit half-slot counter (`312.5 us` ticks, `SLOTCLK_MASK = 0x0fff_ffff`). |
| `FINETIMECNT` | `0x020` | `0x6003_1020` | `0..=624` (RO) | Sub-slot down-counter in half-microseconds (`FINETIMECNT_MAX_HUS = 624`). |
| `CURRENTRXDESCPTR` | `0x024` | `0x6003_1024` | `0x0000_1000` | Initial EM byte offset of `RXDESC[0]` (`EM_RXDESC_OFFSET`). |
| `PRIO_ADVCHMAP` | `0x050` | `0x6003_1050` | `0x8080_8080` | Priority and advertising channel map defaults. |
| `ERRORTYPESTAT` | `0x060` | `0x6003_1060` | RO | Error cause flags latched into `S_LAST_ERR_STAT` on `INT_ERROR`. |
| `RADIOCNTL0` | `0x070` | `0x6003_1070` | `0x0000_0000` | Radio SPI / control interface config 0. |
| `RADIOCNTL1` | `0x074` | `0x6003_1074` | `(129 << 5)` | Radio interface config 1 (`bit 13` cleared, `XRFSEL` set). |
| `RADIOCNTL2` | `0x078` | `0x6003_1078` | `0x0cc1_0100` | Radio frequency-table base (`EM_FT_OFFSET = 0x0100` in low bits). |
| `RADIOCNTL3` | `0x07c` | `0x6003_107c` | HW default | Radio interface config 3. |
| `RADIOPWRUPDN0..3` | `0x080..0x08c` | `0x6003_1080..108c` | `txpwr_up=100`, `rxpwr_up=25<<18` | TX/RX ramp-up and ramp-down delays per PHY rate. |
| `RADIOTXRXTIM0..3` | `0x090..0x09c` | `0x6003_1090..109c` | Calibrated `T_IFS` words | TX/RX path delays (`0x0020_0408`, `0x0002_0407`, `0x0f02_0407`, `0x0a02_0008`). |
| `COEXCNTL` | `0x0d0` | `0x6003_10d0` | Clear bit 12 | BLE hardware coexistence control. |
| `TIMGENCNTL` | `0x0e0` | `0x6003_10e0` | `pref_time=250`, `prefetch_abort=223<<17` | Event prefetch and abort timing generator. |
| `ACTSCHCNTL` | `0x100` | `0x6003_1100` | `ACTSCHCNTL_START_ACT \| idx` | Activity scheduler trigger (`(1 << 31) \| (et_idx & 0x0f)`). |
| `MISC_1120` | `0x120` | `0x6003_1120` | `0xffff_02d9` | RW-BLE internal PHY/arbiter misc control. |
| `WLCNTL0..3` | `0x130..0x13c` | `0x6003_1130..113c` | `0x000c_0c00` / `0x0000_0c00` | Whitelist base pointer (`EM_WL_OFFSET = 0x0c00`) and size (`12`). |
| `MISC_1148` | `0x148` | `0x6003_1148` | `16` | Internal FIFO / arbitration threshold. |
| `WLCOEX_CNTL` | `0x150` | `0x6003_1150` | `\|= 0x0000_0003` | Whitelist / WLAN coexistence enable bits. |
| `RALCNTL0..1` | `0x170..0x174` | `0x6003_1170..1174` | `0x000a_0c60` / `0x0000_0c60` | Resolving Address List base (`EM_RAL_OFFSET = 0x0c60`) and size (`10`). |
| `PRAND0` | `0x178` | `0x6003_1178` | `0x8000_0000 \| seed[21:0]` | Hardware whitening / RPA PRNG seed 0. |
| `PRAND1` | `0x17c` | `0x6003_117c` | `0x8000_0000 \| seed_rot[21:0]` | Hardware whitening / RPA PRNG seed 1. |
| `EM_EN0` | `0x2c4` | `0x6003_12c4` | Bitmask slots `0..31` | EMI MMU slot enable register 0. |
| `EM_EN1` | `0x2c8` | `0x6003_12c8` | Bitmask slots `32..47` | EMI MMU slot enable register 1 (bits `0..15`). |
| `RXBUF_THRESH` | `0x2d4` | `0x6003_12d4` | `255` (`0x0000_01ff` mask) | Maximum RX buffer byte threshold. |
| `FSMERR_REG` | `0x2dc` | `0x6003_12dc` | RO | Finite State Machine error state latched on `INT_ERROR`. |
| `EM_EN2` | `0x300` | `0x6003_1300` | Bitmask slots `48..55` | EMI MMU slot enable register 2 (bits `0..7`). |

### Core control, clock, and interrupt bitfields

`RWBLECNTL` (`0x6003_1000`) governs master enable, soft reset, and RX window defaults. `program_rwble_core_regs()` writes `0x0010_0607` before `rf_rw_v9_le_init()` ORs `0x0000_000f`, and `ble_hw_init()` sets `RWBLECNTL_EN_BIT` (`1 << 8`) once Exchange Memory and interrupts are ready.

| Register | Bit slice / mask | Value programmed | Function |
| --- | --- | --- | --- |
| `RWBLECNTL` | `[31]` | `RWBLECNTL_MASTER_SOFT_RST_BIT` | Self-clearing master soft reset (`rwble_soft_reset` polls up to `10_000` reads). |
| `RWBLECNTL` | `[20]` | `1` (`0x0010_0000`) | `MD_DSB` / core mode bit programmed in `0x0010_0607`. |
| `RWBLECNTL` | `[10:9]` | `0x3` (`0x0000_0600`) | `ADVERTFILT_EN` and `SYNCERR` filter bits in `0x0010_0607`. |
| `RWBLECNTL` | `[8]` | `RWBLECNTL_EN_BIT` (`1 << 8`) | Enables the RW-BLE 5.0 baseband state machine. |
| `RWBLECNTL` | `[3:0]` | `0x0f` (`7 \| 0x0f`) | `RXWINSZDEF` and low core enable flags set by `rf_rw_v9_le_init()`. |
| `SLOTCLK` | `[31]` | `SLOTCLK_SAMP_BIT` (`1 << 31`) | Write `1` to latch current `SLOTCLK` and `FINETIMECNT`; clears when ready. |
| `SLOTCLK` | `[27:0]` | `SLOTCLK_MASK` (`0x0fff_ffff`) | 28-bit half-slot counter (`312.5 us` resolution, wraps every `~23.3 hours`). |
| `FINETIMECNT` | `[9:0]` | `0..=624` | Sub-half-slot down-counter converted via `624 - fine_raw`. |
| `ACTSCHCNTL` | `[31]` | `ACTSCHCNTL_START_ACT` (`1 << 31`) | Triggers hardware fetch of `ET[idx]` in bits `[3:0]`. |
| `TIMGENCNTL` | `[25:17]` | `223 << 17` | Prefetch abort deadline (`!0xfc00_ffff` mask). |
| `TIMGENCNTL` | `[8:0]` | `250` (`0x0000_01ff` mask) | Event prefetch time before target slot. |
| `PRAND0` / `PRAND1` | `[31]`, `[21:0]` | `0x8000_0000 \| seed` | Enables PRNG (`bit 31`) seeded from `esp_timer_get_time() ^ 0x5a5a_3c3c`. |

Interrupt bits in `INTCNTL0`, `INTSTAT0`, and `INTACK0` map as follows:

| Constant | Bit | Value | Meaning |
| --- | --- | --- | --- |
| `INT_HSLOT` | `0` | `1 << 0` | Half-slot (`312.5 us`) timer tick (left masked in `INTCNTL0`). |
| `INT_TX` | `1` | `1 << 1` | Packet transmission completed (`S_TX_IRQ`). |
| `INT_RX` | `2` | `1 << 2` | Packet reception completed (`S_RX_IRQ`); wakes `openmac_ble`. |
| `INT_SW` | `3` | `1 << 3` | Software-triggered interrupt (left masked). |
| `INT_ENDEVT` | `5` | `1 << 5` | Scheduled ET event finished (`S_END_IRQ`); wakes `openmac_ble`. |
| `INT_SKIPEVT` | `6` | `1 << 6` | Scheduled ET event skipped by arbiter (`S_SKIP_IRQ`); wakes `openmac_ble`. |
| `INT_ERROR` | `8` | `1 << 8` | Hardware or FSM error (`S_ERR_IRQ`); triggers `ble_recover_fsm()`. |
| `INT_TIMESTAMP` | `10` | `1 << 10` | Timestamp compare interrupt (left masked). |

## RF interface timing and BTBB calibration

`rf_rw_v9_le_init()` in `rust/openmac-ble/src/regs.rs` replaces the proprietary `r_rf_rw_v9_le_init` and `r_lld_reset_reg` sequences with calibrated ESP32-S3 timing values. Every step is gated on `openmac_idf_sys::IS_ESP32S3`.

1. Clear bit `13` of `RADIOCNTL1`, then set `100` in bits `[7:0]` (TX power-up delay) and `25 << 18` in bits `[23:16]` (RX power-up delay) across `RADIOPWRUPDN0..3`.
2. Write initial TX delay `13` (`0x0000_007f` mask) into `RADIOTXRXTIM0..3`.
3. Set `RWBLECNTL` low nibble `0x0f`, then program `TIMGENCNTL` with `prefetch_abort = 223 << 17` and `prefetch_time = 250`.
4. Zero `RADIOCNTL0`, set `129 << 5` in `RADIOCNTL1`, and write `0x0cc0_0100` followed by `1 << 16` into `RADIOCNTL2` (pointing `RADIOCNTL2` to `EM_FT_OFFSET = 0x0100`).
5. Configure the BT baseband TX delay offset at `0x6001_1050` (`(100 << 3) & 0x7f8` with mask `0x0000_07ff`), clear `!0xffff_c7df` on `0x6001_1868`, and set bit `0x04` in `0x6001_104c`.
6. Write the calibrated LE `T_IFS` (`150 us`) turnaround words to `RADIOTXRXTIM0..3`.

| Register | Value | Role |
| --- | --- | --- |
| `RADIOTXRXTIM0` | `0x0020_0408` | 1M PHY turnaround: `RXPATHDLY = 4`, `TXPATHDLY = 8`, `RFRXTMOFF = 0x20`. |
| `RADIOTXRXTIM1` | `0x0002_0407` | 2M PHY turnaround: `RXPATHDLY = 4`, `TXPATHDLY = 7`. |
| `RADIOTXRXTIM2` | `0x0f02_0407` | Coded PHY S=8 turnaround: `RXPATHDLY = 4`, `TXPATHDLY = 7`. |
| `RADIOTXRXTIM3` | `0x0a02_0008` | Coded PHY S=2 / CTE turnaround (`TXPATHDLY = 8`). |

`rx_sync_to_anchor()` in `rust/openmac-ble/src/conn.rs` relies directly on `RADIOTXRXTIM0.RXPATHDLY = 4`, adding `4 us` to the 1M `40 us` preamble-plus-Access-Address length (`sync_delay_us = 44 us`, or `88` half-microseconds).

`program_rwble_core_regs()` also programs the hardware whitelist (`WLCNTL0..3` at `EM_WL_OFFSET = 0x0c00`), resolving address list (`RALCNTL0..1` at `EM_RAL_OFFSET = 0x0c60`), `RXBUF_THRESH = 255`, `WLCOEX_CNTL |= 0x03`, `CURRENTRXDESCPTR = EM_RXDESC_OFFSET` (`0x1000`), and calls `openmac_phy::btbb::coex_pti_v2()` after reset.

## Exchange Memory Interface (EMI) MMU

ESP32-S3 maps the RW-BLE Exchange Memory byte address space (`0x0000..0xfffc`) onto arbitrary 4-byte-aligned buffers in internal DMA DRAM (`0x3fc0_0000..0x3fcf_fffc`) through `EM_SLOT_COUNT = 56` hardware address translation slots.

::diagram ble-rwble-em-layout ESP32-S3 RW-BLE 5.0 56-slot EMI MMU mapping from hardware registers to internal DMA DRAM pools and descriptor rings

The 56 slot registers are split across two non-contiguous MMIO ranges computed by `em_base_reg(idx)`:

```rust title="EMI slot MMIO address calculation (rust/openmac-ble/src/regs.rs)"
pub const fn em_base_reg(idx: usize) -> u32 {
    assert!(idx < EM_SLOT_COUNT, "openmac-ble: EMI slot index out of range");
    if idx < 48 {
        0x6003_1204 + (idx as u32) * 4
    } else {
        0x6003_12e0 + ((idx - 48) as u32) * 4
    }
}
```

Slots `0..47` span `0x6003_1204..0x6003_12c0`, and slots `48..55` resume at `0x6003_12e0..0x6003_12fc` after `EM_EN0`, `EM_EN1`, `RXBUF_THRESH`, and `FSMERR_REG`. Passing `idx >= 56` panics at compile time or runtime (`openmac-ble: EMI slot index out of range`).

Each mapping register packs two 4-byte-aligned addresses into one 32-bit word:

| Bit slice | Function | Encoding | Decoding |
| --- | --- | --- | --- |
| `[31:18]` | 14-bit EM word offset | `(em_offset >> 2) << 18` | `(((reg >> 18) & 0x3fff) << 2) as u16` |
| `[17:0]` | 18-bit DRAM word offset | `(dram_ptr & 0x000f_ffff) >> 2` | `0x3fc0_0000 \| ((reg & 0x0003_ffff) << 2)` |

Verified encoding and decoding round-trips from `rust/openmac-ble/tests/ble_hw.rs` confirm exact alignment with `r_emi_em_base_init`:

| EM offset (`u16`) | DRAM pointer (`u32`) | Encoded register word | Notes |
| --- | --- | --- | --- |
| `0x0400` | `0x3fc0_0000` | `0x0400_0000` (`1 << 26`) | Matches `r_emi_em_base_init` `CS` base slot check. |
| `0x0000` | `0x3fc9_1000` | `0x0002_4400` | Slot 0 (`EM_ET` + `EM_FT`). |
| `0x0400` | `0x3fc9_2000` | `0x0402_4800` | Slot 1 (`EM_CS`). |
| `0x0c00` | `0x3fc9_3400` | `0x0c02_4d00` | Slot 2 (`EM_WL` + `EM_RAL`). |
| `0x1000` | `0x3fc9_4004` | `0x1002_5001` | Slot 3 (`EM_RXDESC`), 4-byte offset check. |
| `0x7800` | `0x3fca_0000` | `0x7802_8000` | Slot 7 (`EM_RXBUF[0]`). |

`em_map_slot(idx, em_offset, dram_ptr)` writes `em_base_reg(idx)` and sets the corresponding enable bit in `EM_EN0` (`idx < 32`), `EM_EN1` (`32..47`), or `EM_EN2` (`48..55`). Hardware determines each slot's upper EM offset bound from the next slot's base address. Therefore `em_init_hardware()` calls `em_clear_all_slots()`, programs slots `0..=16`, and calls `em_write_sentinel(17, 0xa000)` to write a disabled sentinel slot (`EM_EN0` bit `17 = 0`) at `0xa000` so `RXBUF[9]` at `0x9c00` has an explicit end bound.

### Slot-by-slot EMI MMU register allocation

| Slot range | MMIO register range | Enable register & bits | Assignment in `openmac-ble` |
| --- | --- | --- | --- |
| `0..=6` | `0x6003_1204..0x6003_121c` | `EM_EN0` bits `[6:0]` | `ET`/`FT`, `CS[0..12]`, `WL`/`RAL`, `RXDESC`, `TXDESC`, `ADV_DATA`, `SCAN_RSP` + `TXBUF0/1`. |
| `7..=16` | `0x6003_1220..0x6003_1244` | `EM_EN0` bits `[16:7]` | Ten `272`-byte `EM_RXBUF[0..9]` DMA buffers mapped at `0x7800 + i * 0x400`. |
| `17` | `0x6003_1248` | `EM_EN0` bit `17` (`0`) | Disabled sentinel (`0xa000`) bounding `EM_RXBUF[9]`. |
| `18..=31` | `0x6003_124c..0x6003_1280` | `EM_EN0` bits `[31:18]` (`0`) | Unused (`em_clear_all_slots()` clears enable bits). |
| `32..=47` | `0x6003_1284..0x6003_12c0` | `EM_EN1` bits `[15:0]` (`0`) | Unused (`em_clear_all_slots()` clears enable bits). |
| `48..=55` | `0x6003_12e0..0x6003_12fc` | `EM_EN2` bits `[7:0]` (`0`) | Upper `8` EMI slots after `FSMERR_REG`; unused. |

## Exchange Memory pool layout and allocation

`EmPools` in `rust/openmac-ble/src/em.rs` allocates `17` separate zeroed internal DMA DRAM blocks on first `ble_hw_init()` via `alloc_dma_zeroed(size)`. Each allocation requests `MALLOC_CAP_DMA | MALLOC_CAP_INTERNAL` and verifies `(addr & 0xfff0_0003) == 0x3fc0_0000` (inside `0x3fc0_0000..0x3fcf_fffc` and 4-byte aligned). If any allocation fails, `em_init_hardware()` prints `free_dma` and `largest_dma`, frees all partial buffers via `EmPools::free_all()`, and returns `Err(-5)`.

| EMI slot | EM base offset | Pool size (bytes) | `EmPools` pointer | Contents |
| --- | --- | --- | --- | --- |
| `0` | `0x0000` (`EM_ET_OFFSET`) | `328` (`0x148` = `EM_ET_SLOT_SIZE`) | `et_ft` | `ET[0..16]` (`256` B) followed at `0x0100` (`EM_FT_OFFSET`) by `40`-byte RF frequency table. |
| `1` | `0x0400` (`EM_CS_OFFSET`) | `1080` (`0x438` = `EM_CS_SLOT_SIZE`) | `cs` | `CS[0..12]` (`12 x 90 B` `ControlStruct` entries). |
| `2` | `0x0c00` (`EM_WL_OFFSET`) | `616` (`0x268` = `EM_WL_RAL_SLOT_SIZE`) | `wl_ral` | Whitelist (`0x0c00`) and Resolving Address List (`EM_RAL_OFFSET = 0x0c60`). |
| `3` | `0x1000` (`EM_RXDESC_OFFSET`) | `200` (`EM_RXDESC_SLOT_SIZE`) | `rxdesc` | `RXDESC[0..10]` (`10 x 20 B` circular descriptor ring). |
| `4` | `0x1400` (`EM_TXDESC_OFFSET`) | `112` (`EM_TXDESC_SLOT_SIZE`) | `txdesc` | `TXDESC[0..8]` (`8 x 14 B` descriptors; `[0..1]` ADV, `[2..3]` Conn). |
| `5` | `0x1c00` (`EM_ADV_DATA_OFFSET`) | `256` (`0x100` = `EM_ADV_BUF_SIZE`) | `adv_buf` | Legacy advertising payload bytes (`<= 31 B`). |
| `6` | `0x2000` (`EM_SCAN_RSP_OFFSET`) | `256` (`0x100` = `EM_ADV_BUF_SIZE`) | `scan_rsp_buf` | `SCAN_RSP` (`0x2000`), `EM_CONN_TXBUF0_OFFSET` (`0x2040`), `EM_CONN_TXBUF1_OFFSET` (`0x2080`). |
| `7..16` | `0x7800 + i * 0x400` | `10 x 272` (`0x110` = `EM_RXBUF_SIZE`) | `rx_bufs[0..10]` | Ten `272`-byte RX DMA payload buffers referenced by `RXDESC[0..10]`. |
| `17` | `0xa000` | `0` (disabled) | none | Sentinel upper bound written by `em_write_sentinel(17, 0xa000)`. |

Total internal DMA allocation across all `17` buffers is `5,572` bytes (`328 + 1080 + 616 + 200 + 112 + 256 + 256 + 2720`). Sharing `scan_rsp_buf` (`256` B) for `SCAN_RSP` (`0x2000..0x201f`), `TXBUF0` (`0x2040..0x207f`), and `TXBUF1` (`0x2080..0x20bf`) saves an extra DMA block and EMI slot. Compile-time assertions in `em.rs` enforce every size and non-overlap invariant:

```rust title="Compile-time Exchange Memory layout assertions (rust/openmac-ble/src/em.rs)"
const _: () = assert!(size_of::<EtEntry>() == 16);
const _: () = assert!(size_of::<ControlStruct>() == 90);
const _: () = assert!(size_of::<TxDesc>() == 14);
const _: () = assert!(size_of::<RxDesc>() == 20);
const _: () = assert!(EM_CS_SLOT_SIZE == 0x438);
const _: () = assert!(EM_RXDESC_SLOT_SIZE == 200);
const _: () = assert!(EM_TXDESC_SLOT_SIZE == 112);
const _: () = assert!(EM_TXDESC_SLOT_SIZE % 4 == 0);
const _: () = assert!((EM_CONN_TXBUF0_OFFSET as usize) >= (EM_SCAN_RSP_OFFSET as usize) + 31);
const _: () = assert!((EM_CONN_TXBUF1_OFFSET as usize) >= (EM_CONN_TXBUF0_OFFSET as usize) + 0x40);
const _: () = assert!((EM_CONN_TXBUF1_OFFSET as usize) + 0x40 <= (EM_SCAN_RSP_OFFSET as usize) + EM_ADV_BUF_SIZE);
```

After mapping the EMI slots, `em_init_hardware()` calls `em_reset_rings(pools)` to populate four structures:

1. Write `EM_FT` (`et_ft + 0x0100`) with `[0, 2, 4, ..., 78]` (`EM_FT_LEN = 40`), mapping each 2 MHz RF step `0..=39` to `2402 + table[ch]` MHz (`2402..2480` MHz). RW-BLE converts logical BLE channels (`0..=36` data and `37`, `38`, `39` advertising) into physical RF indices when looking up `EM_FT` via `RADIOCNTL2` (`0x0cc1_0100`).
2. Initialise all `16` `EtEntry` slots with `extab0 = ET_STATUS_TERM_NORMAL << 3` (`24`).
3. Clear all `12` `ControlStruct` entries and set each entry's `linklbl` to its own index `0..11`.
4. Link `RXDESC[0..10]` into a closed ring where `rxptr` points to `rxdesc_em_offset((i + 1) % 10)` (`RXDONE` bit `15` clear) and `rxdataptr` points to `EM_RXBUF_BASE_OFFSET + (i as u16) * 0x400`.

### `EmPools` memory lifecycle and recovery reuse

`EmPools` exposes direct unchecked accessors (`et_mut`, `cs_mut`, `txdesc_mut`, `rxdesc_mut`) guarded by `assert!` bounds checks (`EM_ET_COUNT = 16`, `EM_CS_COUNT = 12`, `EM_TXDESC_COUNT = 8`, `EM_RXDESC_COUNT = 10`) and `is_allocated()` (`!self.et_ft.is_null()`).

- On partial allocation failure during `em_init_hardware()`, `EmPools::free_all()` walks every pointer (`et_ft`, `cs`, `wl_ral`, `rxdesc`, `txdesc`, `adv_buf`, `scan_rsp_buf`, and `rx_bufs[0..10]`), calls `heap_caps_free` on non-null slots, and resets each pointer to `ptr::null_mut()`.
- On subsequent calls to `ble_hw_init()` or during `ble_recover_fsm()` after an `INT_ERROR`, `pools.is_allocated()` is already `true`, so `openmac-ble` keeps the existing DMA pools and EMI slot mappings intact and runs only `em_reset_rings(pools)` to restore clean `ET`, `CS`, `FT`, and `RXDESC` state without risking heap fragmentation.

Offset helpers compute EM addresses with bounds checks: `cs_em_ptr_words(cs_idx)` returns `(EM_CS_OFFSET >> 1) + cs_idx * 45` (`0x0200` for `CS[0]`, `0x022d` for `CS[1]`, `0x025a` for `CS[2]`), `txdesc_em_offset(idx)` returns `0x1400 + idx * 14` (`0x1400` for `TXDESC[0]`, `0x141c` for `TXDESC[2]`), and `rxdesc_em_offset(idx)` returns `0x1000 + idx * 20` (`0x1000` for `RXDESC[0]`). Passing `cs_idx >= 12`, `tx_idx >= 8`, or `rx_idx >= 10` panics immediately.

### Exact Exchange Memory descriptor byte addresses

| Structure / entry | EM byte range | 16-bit word pointer | Role in `openmac-ble` |
| --- | --- | --- | --- |
| `ET[0..15]` | `0x0000..0x00ff` | `0x0000 + i * 8` | `16` Exchange Table slots (`16` B each) indexed by `ACTSCHCNTL[3:0]`. |
| `EM_FT[0..39]` | `0x0100..0x0127` | `0x0080 + i / 2` | `40`-byte RF channel table (`2402 + 2 * i` MHz). |
| `CS[0]` (ADV) | `0x0400..0x0459` | `cs_em_ptr_words(0) = 0x0200` | Legacy non-connectable or connectable advertiser state. |
| `CS[1]` (Scan) | `0x045a..0x04b3` | `cs_em_ptr_words(1) = 0x022d` | Passive 1M scanner state (`rxlinklbl = 1`). |
| `CS[2]` (Conn) | `0x04b4..0x050d` | `cs_em_ptr_words(2) = 0x025a` | Peripheral connection state (`rxlinklbl = 2`). |
| `CS[3..11]` | `0x050e..0x0837` | `0x0287..0x03ef` | Zeroed and initialised with `linklbl = i`; unused. |
| `RXDESC[0..9]` | `0x1000..0x10c7` | `0x0800 + i * 10` | Shared `10`-slot circular RX descriptor ring (`20` B/entry). |
| `TXDESC[0]` | `0x1400..0x140d` | `0x0a00` | `ADV_NONCONN_IND` or `ADV_IND` TX descriptor. |
| `TXDESC[1]` | `0x140e..0x141b` | `0x0a07` | `SCAN_RSP` TX descriptor chained from `TXDESC[0]` in GATT mode. |
| `TXDESC[2..3]` | `0x141c..0x1437` | `0x0a0e`, `0x0a15` | Data Channel ping-pong TX ring for `CS[2]`. |
| `EM_ADV_DATA` | `0x1c00..0x1cff` | `0x0e00` | `31`-byte legacy AD payload buffer (`pools.adv_buf`). |
| `EM_SCAN_RSP` | `0x2000..0x201f` | `0x1000` | `18`-byte `SCAN_RSP` payload (`pools.scan_rsp_buf[0..31]`). |
| `EM_CONN_TXBUF0` | `0x2040..0x207f` | `0x1020` | `TXDESC[2]` payload buffer (`pools.scan_rsp_buf[0x40..0x80]`). |
| `EM_CONN_TXBUF1` | `0x2080..0x20bf` | `0x1040` | `TXDESC[3]` payload buffer (`pools.scan_rsp_buf[0x80..0xc0]`). |
| `EM_RXBUF[0..9]` | `0x7800 + i * 0x400` | `0x3c00 + i * 0x200` | `10` x `272`-byte RX payload buffers in EMI slots `7..=16`. |

## Hardware descriptors and volatile DMA barriers

All four descriptor structs use `#[repr(C)]` so field layouts match RW-BLE IP v9 silicon directly.

### Exchange Table entry (`EtEntry`)

`pack_et_entry(cs_idx, target_hs, target_hus, dur_hs, pti)` constructs a 16-byte scheduling entry written into `ET[et_idx]` before `ACTSCHCNTL` is kicked.

| Word | Field | Bit layout / formula |
| --- | --- | --- |
| `0` | `extab0` | `[14:11]` `sch_prio1 = 0x0f`, `[5:3]` `status = 0` (`ET_STATUS_READY`), `[2:0]` `mode = 2` (`ET_MODE_BLE`). |
| `1` | `rawstp0` | `(target_hs & 0xffff) as u16` (low 16 bits of target half-slot). |
| `2` | `rawstp1` | `((target_hs >> 16) & 0x0fff) as u16` (upper 12 bits of 28-bit target half-slot). |
| `3` | `finestp` | `(624 - clamped_hus) & 0x03ff` (`target_hus` clamped to `FINETIMECNT_MAX_HUS = 624`). |
| `4` | `csptr` | `cs_em_ptr_words(cs_idx) = (EM_CS_OFFSET >> 1) + cs_idx * 45` (`0x0200` for `CS[0]`). |
| `5` | `priobw` | `0x8000 \| (dur_hs & 0x7fff)` (bit `15` selects half-slot duration units). |
| `6` | `priolvl` | `0x0f0f` (min/max scheduler priority). |
| `7` | `pti_prio` | `(clamped_pti as u16) << 8` (`pti` clamped to `BLE_PTI_MAX = 15` so bits `[15:12]` stay `0`). |

Clamping `pti` to `0..=15` inside `pack_et_entry` prevents values `>= 16` from overflowing bits `[11:8]` of `pti_prio` into bit `12` and corrupting adjacent coexistence priority fields. Hardware updates `extab0[5:3]` as the event runs; `et_is_finished()` polls `((extab0 >> 3) & 0x07) >= 3` (`ET_STATUS_TERM_NORMAL`).

For `pack_et_entry(0, 0x0123_4567, 100, 8, 15)`, `et_cs_and_txdesc_packing` in `rust/openmac-ble/tests/ble_hw.rs` verifies the resulting `8` words: `extab0 = 0x7802`, `rawstp0 = 0x4567`, `rawstp1 = 0x0123`, `finestp = 524` (`624 - 100`), `csptr = 0x0200`, `priobw = 0x8008`, `priolvl = 0x0f0f`, and `pti_prio = 0x0f00` (`15 << 8`).

### Control Structure (`ControlStruct`)

`ControlStruct` holds `45` 16-bit words (`90` B). Every accessor uses `ptr::write_volatile` (`write_word`) and `ptr::read_volatile` (`read_word`) so the compiler never reorders, caches, or merges Exchange Memory accesses. `em.rs` defines seven RW-BLE activity format constants for `CNTL[4:0]`:

| Format constant | Value | Activity type | Used by `openmac-ble` |
| --- | --- | --- | --- |
| `CS_FORMAT_MASTER_CONN` | `0x02` | Central connection | Reserved (not scheduled). |
| `CS_FORMAT_SLAVE_CONN` | `0x03` | Peripheral connection | `CS[2]` (`conn.rs`). |
| `CS_FORMAT_LDC_ADV` | `0x04` | Low-duty-cycle legacy advertising | `CS[0]` (`adv.rs`). |
| `CS_FORMAT_HDC_ADV` | `0x05` | High-duty-cycle directed advertising | Reserved. |
| `CS_FORMAT_EXT_ADV` | `0x06` | Extended advertising | Reserved. |
| `CS_FORMAT_PASSIVE_SCAN` | `0x08` | Passive legacy 1M scanning | `CS[1]` (`scan.rs`). |
| `CS_FORMAT_ACTIVE_SCAN` | `0x09` | Active legacy 1M scanning | Reserved. |

Each `ControlStruct` helper maps cleanly to specific 16-bit words inside the 90-byte descriptor:

| Word index | Register role | Accessor / invariant |
| --- | --- | --- |
| `0` | `CNTL` | `set_cntl`: format (`0x02..=0x09`), `CS_CNTL_RXBCN` (`1 << 5`), `PTI_EN` (`1 << 10`). |
| `1` | `LINKCNTL` | `set_linklbl` (bits `[4:0]`), `set_adv_linkcntl` (bit `11` + `tx_add` bit `7`), `set_conn_linkcntl` (bit `11` + `cs_idx`). Preserves hardware `SN`/`NESN` bits during active connections. |
| `2` | `THRCNTL_RATECNTL` | `set_thrcntl_ratecntl`: `0` for ADV 1M, `0x1000` (`RXTHR = 1`) for scan, `0x1100` (`RXTHR = 1, TXTHR = 1`) for slave connection. |
| `3..=5` | `BDADDR[0..2]` | `set_bdaddr(&mac)`: reverses MSB-first eFuse MAC `[m0..m5]` into LSB-first over-the-air `AdvA` (`words[3] = [m5,m4]`, `words[4] = [m3,m2]`, `words[5] = [m1,m0]`). |
| `6..=7` | `SYNCWORD[0..1]` | `set_syncword`: low and high 16-bit halves of Access Address (`0x8e89_bed6` for ADV/Scan). |
| `8..=9` | `CRCINIT[0..1]` | `set_crcinit`: 24-bit `CRCInit` (`0x0055_5555` for ADV/Scan). |
| `10` | `FILTPOL_RALCNTL` | `set_filtpol_ralcntl`: `0` accepts all advertisers. |
| `11` | `HOPCNTL` | `set_hopcntl`: `FH_EN` (`1 << 15`), `hop` (`[12:8]`), and channel/unmapped index (`[5:0]`). |
| `12` | `TXRXCNTL` | `set_txrxcntl`: masks `val & 0x000f` to the 4-bit TX power index (`0..=15`). |
| `13` | `RXWINCNTL` | `set_rxwincntl`: microsecond window (`<= 8191`) or half-slot mode (`0x8000 \| half_slots`). |
| `14` | `TXDESCPTR` | `set_txdescptr`: byte EM offset of first `TxDesc` (`txdesc_em_offset(idx)`). |
| `16` | `ADV_LEGACY` / `MAXRXTIME` | `set_adv_legacy(true)` writes `0x0008`; `set_maxrxtime(hs)` writes scan max RX duration. |
| `17..=19` | `CHMAP[0..2]` / `ADVCHMAP` | `set_chmap` writes 37-bit data channel map (`chm[4] & 0x1f`); `set_advchmap` sets `[7:5]` (`0x07` = ch 37/38/39). |
| `20` | `MAXRXBYTE` | `set_maxrxbyte`: `64` bytes on `CS[2]` connections. |
| `21` | `CONN_MAXRXTIME` | `set_conn_maxrxtime`: `0` (unbounded within event duration). |
| `40` | `EVTCNT` | `set_evtcnt`: 16-bit BLE connection event counter for `connEventCount` and LLCP instants. |

### `ControlStruct` sub-field bit masks

Several `ControlStruct` words pack multiple Link Layer controls into one 16-bit slot:

| Word | Field | Bit slice | Bit semantics |
| --- | --- | --- | --- |
| `0` (`CNTL`) | `PTI_EN` | `[10]` | Enables hardware 4-bit coexistence PTI output from `EtEntry.pti_prio`. |
| `0` (`CNTL`) | `RXBCN` | `[5]` | `CS_CNTL_RXBCN`: enables beacon/advertising PDU reception during scans. |
| `0` (`CNTL`) | `FORMAT` | `[4:0]` | Activity format code (`0x02..=0x09`). |
| `1` (`LINKCNTL`) | `LINK_EN` | `[11]` | Link layer state enable (`1 << 11` in `set_adv_linkcntl` and `set_conn_linkcntl`). |
| `1` (`LINKCNTL`) | `TXADD` | `[7]` | Peer/local random address flag (`1 << 7` when `tx_add_random` is true). |
| `1` (`LINKCNTL`) | `LINKLBL` | `[4:0]` | Copied by hardware into `RxDesc.rxlinklbl[4:0]` for every packet received during this event. |
| `11` (`HOPCNTL`) | `FH_EN` | `[15]` | Enables channel selection (`1 << 15`). |
| `11` (`HOPCNTL`) | `HOPINT` | `[12:8]` | 5-bit `hopIncrement` (`5..=16`) for CSA#1 connections (`0` for ADV/Scan). |
| `11` (`HOPCNTL`) | `CH_IDX` | `[5:0]` | Advertising/scan start channel (`0x25..=0x27` = ch `37..39`) or `lastUnmappedChannel` (`0..=36`). |
| `13` (`RXWINCNTL`) | `RXWIDE` | `[15]` | `0` = `[13:0]` in microseconds (`<= 8191`); `1` = `[13:0]` in half-slots (`312.5 us`). |
| `19` (`CHMAP2` / `ADVCHMAP`) | `ADVCHMAP` | `[7:5]` | Primary advertising channel mask (`bit 5` = ch `37`, `bit 6` = ch `38`, `bit 7` = ch `39`). |
| `19` (`CHMAP2`) | `CHM[36:32]` | `[4:0]` | Upper 5 data channel enable bits (`chm[4] & 0x1f`) alongside `words[17..=18]` (`chm[0..4]`). |

For an advertising `ControlStruct` configured with `bd_addr = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66]`, `Access Address = 0x8e89_bed6`, `CRCInit = 0x0055_5555`, `set_adv_legacy(true)`, and `set_advchmap(0x07)`, `et_cs_and_txdesc_packing` verifies these exact word values: `words[0] = 0x0404`, `words[1] = 0x0800`, `words[3] = 0x5566`, `words[4] = 0x3344`, `words[5] = 0x1122`, `words[6] = 0xbed6`, `words[7] = 0x8e89`, `words[8] = 0x5555`, `words[9] = 0x0055`, `words[16] = 0x0008`, and `words[19] = 0x00e0`.

### `TxDesc` and `RxDesc` word maps and fences

`TxDesc` (`14` B, `7` `u16` words) and `RxDesc` (`20` B, `10` `u16` words) govern packet DMA transfers between RW-BLE and internal DRAM:

| Struct | Word | Field | Bit layout / hardware semantics |
| --- | --- | --- | --- |
| `TxDesc` | `0` | `txptr` | `[15]` `TXDONE` (`0` = owned by HW, `1` = done); `[14:0]` next `TxDesc` EM byte offset (`0` = end). |
| `TxDesc` | `1` | `txphadv` | Advertising `txphadv` (`[15:8]` length incl. `AdvA`, `[6]` `TxAdd`, `[3:0]` PDU) or data `txphce` (`[15:8]` len, `[4]` `MD`, `[1:0]` `LLID`). |
| `TxDesc` | `2` | `txdataptr` | EM byte offset of TX payload (`EM_ADV_DATA_OFFSET`, `EM_SCAN_RSP_OFFSET`, or `EM_CONN_TXBUF0/1_OFFSET`). |
| `TxDesc` | `3..6` | `aux0..aux3` | Extended / auxiliary descriptor fields (zeroed for legacy 1M and 1M data). |
| `RxDesc` | `0` | `rxptr` | `[15]` `RXDONE` (`1` = filled by HW, `0` = owned by HW); `[14:0]` next `RxDesc` EM byte offset. |
| `RxDesc` | `1` | `rxstat` | Status flags: `0x0009` sync/CRC latch bits, `0x0010` `NESNERR` duplicate, `0x006f` Sync/RXTime/Len/CRC/MIC errors. |
| `RxDesc` | `2` | `rxphadv` | Advertising `rxphadv` (`[15:8]` payload len, `[6]` `TxAdd`, `[3:0]` PDU) or data `rxphce` (`[15:8]` len, `[1:0]` `LLID`). |
| `RxDesc` | `3` | `rxchass` | `[13:8]` RF channel index (`0..=39`), `[7:0]` signed `i8` RSSI in dBm. |
| `RxDesc` | `4..5` | `rxclknsync0..1` | 28-bit `SLOTCLK` half-slot timestamp captured at packet sync (`rxclknsync0 \| ((rxclknsync1 & 0x0fff) << 16)`). |
| `RxDesc` | `6` | `rxfcntsync` | 10-bit `FINETIMECNT` down-counter captured at packet sync (`& 0x03ff`). |
| `RxDesc` | `7` | `rxlinklbl` | `[4:0]` `ControlStruct` link label (`0` = ADV, `1` = Scan, `2` = Conn). |
| `RxDesc` | `8` | `rxrssi_pad` | Extended RSSI / padding word. |
| `RxDesc` | `9` | `rxdataptr` | EM byte offset of `EM_RXBUF[i]` (`0x7800 + i * 0x400`). |

Strict atomic fences pair with volatile writes around every DMA handoff:

- Before kicking `ACTSCHCNTL` in `ble_schedule_et()`, `openmac-ble` writes `ET[idx]` via `ptr::write_volatile` and emits `fence(Ordering::Release)`.
- Inside `pump_tx()`, Core 0 checks `(txptr & 0x8000) != 0`, emits `fence(Ordering::Acquire)`, copies payload bytes and `txphadv`, emits `fence(Ordering::Release)`, and clears `TXDONE` (`txptr = next_desc`).
- Inside `ble_drain_rx()`, Core 0 checks `(rxptr & 0x8000) != 0`, emits `fence(Ordering::Acquire)` before reading `rxstat` and `rx_bufs[cur]`, and emits `fence(Ordering::Release)` before clearing `rxptr` back to hardware.

`pack_adv_txph(pdu_type, tx_add_random, ad_len)` clamps `ad_len` to `31` before adding `6` for the hardware-prepended `AdvA`, ensuring `txphadv >> 8` never exceeds `37`. `pack_data_txph(llid, md, len)` places `len` in `[15:8]`, `MD` (`More Data`) in bit `4`, and `llid` (`1`, `2`, or `3`) in `[1:0]`.

:::see-also
- [[ble/overview|BLE 5.0 controller overview]]
- [[ble/advertising-and-scanning|Advertising, scanning, and scheduler]]
- [[ble/connections-and-llcp|Connections, timing, and LLCP]]
:::
