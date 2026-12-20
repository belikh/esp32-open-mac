//! ESP32-S3 RW-BLE 5.0 Exchange Memory (EM) DMA pools and hardware descriptors.

use core::mem::size_of;
use core::ptr;

use crate::regs::FINETIMECNT_MAX_HUS;
#[cfg(any(target_arch = "xtensa", target_os = "none"))]
use crate::regs::{em_clear_all_slots, em_map_slot, em_write_sentinel};

pub const EM_ET_OFFSET: u16 = 0x0000;
pub const EM_FT_OFFSET: u16 = 0x0100;
pub const EM_CS_OFFSET: u16 = 0x0400;
pub const EM_WL_OFFSET: u16 = 0x0c00;
pub const EM_RAL_OFFSET: u16 = 0x0c60;
pub const EM_RXDESC_OFFSET: u16 = 0x1000;
pub const EM_TXDESC_OFFSET: u16 = 0x1400;
pub const EM_ADV_DATA_OFFSET: u16 = 0x1c00;
pub const EM_SCAN_RSP_OFFSET: u16 = 0x2000;
pub const EM_CONN_TXBUF0_OFFSET: u16 = EM_SCAN_RSP_OFFSET + 0x40;
pub const EM_CONN_TXBUF1_OFFSET: u16 = EM_SCAN_RSP_OFFSET + 0x80;
pub const EM_RXBUF_BASE_OFFSET: u16 = 0x7800;

pub const EM_ET_COUNT: usize = 16;
pub const EM_CS_COUNT: usize = 12;
pub const EM_RXDESC_COUNT: usize = 10;
pub const EM_TXDESC_COUNT: usize = 8;
pub const EM_FT_LEN: usize = 40;

pub const EM_ET_SLOT_SIZE: usize = 0x148;
pub const EM_CS_SLOT_SIZE: usize = EM_CS_COUNT * size_of::<ControlStruct>(); // 0x438
pub const EM_WL_RAL_SLOT_SIZE: usize = 0x268;
pub const EM_RXDESC_SLOT_SIZE: usize = EM_RXDESC_COUNT * size_of::<RxDesc>(); // 200
pub const EM_TXDESC_SLOT_SIZE: usize = 0x4ec;
pub const EM_ADV_BUF_SIZE: usize = 0x100;
pub const EM_RXBUF_SIZE: usize = 0x110;

pub const ET_MODE_BLE: u16 = 2;
pub const ET_STATUS_READY: u16 = 0;
pub const ET_STATUS_TERM_NORMAL: u16 = 3;

pub const CS_FORMAT_MASTER_CONN: u16 = 0x02;
pub const CS_FORMAT_SLAVE_CONN: u16 = 0x03;
pub const CS_FORMAT_LDC_ADV: u16 = 0x04;
pub const CS_FORMAT_HDC_ADV: u16 = 0x05;
pub const CS_FORMAT_EXT_ADV: u16 = 0x06;
pub const CS_FORMAT_PASSIVE_SCAN: u16 = 0x08;
pub const CS_FORMAT_ACTIVE_SCAN: u16 = 0x09;
pub const CS_CNTL_RXBCN: u16 = 1 << 5;

/// 16-byte RivieraWaves Exchange Table (ET) entry.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct EtEntry {
    pub extab0: u16,
    pub rawstp0: u16,
    pub rawstp1: u16,
    pub finestp: u16,
    pub csptr: u16,
    pub priobw: u16,
    pub priolvl: u16,
    pub pti_prio: u16,
}

/// 90-byte RivieraWaves RW-BLE 5.0 Control Structure (CS).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct ControlStruct {
    pub words: [u16; 45],
}

impl Default for ControlStruct {
    fn default() -> Self {
        Self { words: [0; 45] }
    }
}

impl ControlStruct {
    #[inline(always)]
    pub fn clear(&mut self) {
        self.words = [0; 45];
    }
    #[inline(always)]
    pub fn set_cntl(&mut self, val: u16) {
        self.words[0] = val;
    }
    #[inline(always)]
    pub fn set_linklbl(&mut self, cs_idx: u8) {
        self.words[1] = (self.words[1] & !0x1f) | ((cs_idx as u16) & 0x1f);
    }
    #[inline(always)]
    pub fn set_adv_linkcntl(&mut self, cs_idx: u8, tx_add_random: bool) {
        let tx_add = if tx_add_random { 1u16 << 7 } else { 0 };
        self.words[1] = (1u16 << 11) | tx_add | ((cs_idx as u16) & 0x1f);
    }
    #[inline(always)]
    pub fn set_conn_linkcntl(&mut self, cs_idx: u8) {
        self.words[1] = (1u16 << 11) | ((cs_idx as u16) & 0x1f);
    }
    #[inline(always)]
    pub fn set_thrcntl_ratecntl(&mut self, val: u16) {
        self.words[2] = val;
    }
    /// Set local BD_ADDR from standard MSB-first eFuse MAC (`[m0, m1, m2, m3, m4, m5]`),
    /// stored LSB-first for BLE over-the-air `AdvA`.
    #[inline(always)]
    pub fn set_bdaddr(&mut self, mac: &[u8; 6]) {
        self.words[3] = u16::from_le_bytes([mac[5], mac[4]]);
        self.words[4] = u16::from_le_bytes([mac[3], mac[2]]);
        self.words[5] = u16::from_le_bytes([mac[1], mac[0]]);
    }
    #[inline(always)]
    pub fn set_syncword(&mut self, aa: u32) {
        self.words[6] = (aa & 0xffff) as u16;
        self.words[7] = (aa >> 16) as u16;
    }
    #[inline(always)]
    pub fn set_crcinit(&mut self, crcinit: u32) {
        self.words[8] = (crcinit & 0xffff) as u16;
        self.words[9] = ((crcinit >> 16) & 0x00ff) as u16;
    }
    #[inline(always)]
    pub fn set_filtpol_ralcntl(&mut self, val: u16) {
        self.words[10] = val;
    }
    #[inline(always)]
    pub fn set_hopcntl(&mut self, val: u16) {
        self.words[11] = val;
    }
    #[inline(always)]
    pub fn set_txrxcntl(&mut self, val: u16) {
        self.words[12] = val;
    }
    #[inline(always)]
    pub fn set_rxwincntl(&mut self, val: u16) {
        self.words[13] = val;
    }
    #[inline(always)]
    pub fn set_txdescptr(&mut self, em_offset: u16) {
        self.words[14] = em_offset;
    }
    #[inline(always)]
    pub fn set_adv_legacy(&mut self, legacy: bool) {
        self.words[16] = if legacy { 0x0008 } else { 0 };
    }
    #[inline(always)]
    pub fn set_maxrxtime(&mut self, half_slots: u16) {
        self.words[16] = half_slots;
    }
    #[inline(always)]
    pub fn set_advchmap(&mut self, chmap: u8) {
        self.words[19] = (self.words[19] & !0x00e0) | (((chmap as u16) & 0x07) << 5);
    }
    #[inline(always)]
    pub fn set_chmap(&mut self, chm: &[u8; 5]) {
        self.words[17] = u16::from_le_bytes([chm[0], chm[1]]);
        self.words[18] = u16::from_le_bytes([chm[2], chm[3]]);
        self.words[19] = (chm[4] & 0x1f) as u16;
    }
    #[inline(always)]
    pub fn set_maxrxbyte(&mut self, bytes: u16) {
        self.words[20] = bytes;
    }
    #[inline(always)]
    pub fn set_conn_maxrxtime(&mut self, val: u16) {
        self.words[21] = val;
    }
    #[inline(always)]
    pub fn set_evtcnt(&mut self, cnt: u16) {
        self.words[40] = cnt;
    }
}

/// 14-byte RivieraWaves RW-BLE 5.0 TX Descriptor.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct TxDesc {
    pub txptr: u16,
    pub txphadv: u16,
    pub txdataptr: u16,
    pub aux0: u16,
    pub aux1: u16,
    pub aux2: u16,
    pub aux3: u16,
}

/// 20-byte RivieraWaves RW-BLE 5.0 RX Descriptor.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct RxDesc {
    pub rxptr: u16,
    pub rxstat: u16,
    pub rxphadv: u16,
    pub rxchass: u16,
    pub rxclknsync0: u16,
    pub rxclknsync1: u16,
    pub rxfcntsync: u16,
    pub rxlinklbl: u16,
    pub rxrssi_pad: u16,
    pub rxdataptr: u16,
}

const _: () = assert!(size_of::<EtEntry>() == 16);
const _: () = assert!(size_of::<ControlStruct>() == 90);
const _: () = assert!(size_of::<TxDesc>() == 14);
const _: () = assert!(size_of::<RxDesc>() == 20);
const _: () = assert!(EM_CS_SLOT_SIZE == 0x438);
const _: () = assert!(EM_RXDESC_SLOT_SIZE == 200);

/// Compute the 16-bit word-addressed `CSPTR` value for `CS[cs_idx]`.
#[inline(always)]
pub const fn cs_em_ptr_words(cs_idx: usize) -> u16 {
    (EM_CS_OFFSET >> 1) + (cs_idx as u16) * 45
}

/// Compute the byte EM offset for `TXDESC[idx]`.
#[inline(always)]
pub const fn txdesc_em_offset(idx: usize) -> u16 {
    EM_TXDESC_OFFSET + (idx as u16) * 14
}

/// Compute the byte EM offset for `RXDESC[idx]`.
#[inline(always)]
pub const fn rxdesc_em_offset(idx: usize) -> u16 {
    EM_RXDESC_OFFSET + (idx as u16) * 20
}

/// Pack an `EtEntry` for scheduling a BLE activity.
pub const fn pack_et_entry(
    cs_idx: usize,
    target_hs: u32,
    target_hus: u16,
    dur_hs: u16,
    pti: u8,
) -> EtEntry {
    let clamped_hus = if target_hus > FINETIMECNT_MAX_HUS {
        FINETIMECNT_MAX_HUS
    } else {
        target_hus
    };
    EtEntry {
        extab0: (0x0fu16 << 11) | (ET_STATUS_READY << 3) | (ET_MODE_BLE & 0x07),
        rawstp0: (target_hs & 0xffff) as u16,
        rawstp1: ((target_hs >> 16) & 0x0fff) as u16,
        finestp: (FINETIMECNT_MAX_HUS - clamped_hus) & 0x03ff,
        csptr: cs_em_ptr_words(cs_idx),
        priobw: 0x8000 | (dur_hs & 0x7fff),
        priolvl: 0x0f0f,
        pti_prio: ((pti as u16) & 0x1f) << 8,
    }
}

/// Pack a legacy advertising `TXDESC` header (`txphadv`).
///
/// `pdu_type`: `0x00` = `ADV_IND`, `0x02` = `ADV_NONCONN_IND`, `0x04` = `SCAN_RSP`, `0x06` = `ADV_SCAN_IND`.
/// `ad_len`: advertising payload bytes excluding the 6-byte AdvA (prepended by hardware from `CS.bdaddr`).
#[inline(always)]
pub const fn pack_adv_txph(pdu_type: u8, tx_add_random: bool, ad_len: u8) -> u16 {
    let len_field = ((ad_len as u16) + 6) << 8;
    let tx_add = if tx_add_random { 1u16 << 6 } else { 0 };
    len_field | tx_add | ((pdu_type as u16) & 0x0f)
}

/// Pack a BLE Data Channel `TXDESC` header (`txphce`).
///
/// `llid`: `1` = Empty/L2CAP Continuation, `2` = L2CAP Start, `3` = LLCP Control.
#[inline(always)]
pub const fn pack_data_txph(llid: u8, md: bool, len: u8) -> u16 {
    ((len as u16) << 8) | if md { 1u16 << 4 } else { 0 } | ((llid as u16) & 0x03)
}

/// Runtime pointers to DMA-allocated Exchange Memory regions.
pub struct EmPools {
    pub et_ft: *mut u8,
    pub cs: *mut ControlStruct,
    pub wl_ral: *mut u8,
    pub rxdesc: *mut RxDesc,
    pub txdesc: *mut TxDesc,
    pub adv_buf: *mut u8,
    pub scan_rsp_buf: *mut u8,
    pub rx_bufs: [*mut u8; EM_RXDESC_COUNT],
}

impl EmPools {
    pub const fn empty() -> Self {
        Self {
            et_ft: ptr::null_mut(),
            cs: ptr::null_mut(),
            wl_ral: ptr::null_mut(),
            rxdesc: ptr::null_mut(),
            txdesc: ptr::null_mut(),
            adv_buf: ptr::null_mut(),
            scan_rsp_buf: ptr::null_mut(),
            rx_bufs: [ptr::null_mut(); EM_RXDESC_COUNT],
        }
    }

    pub fn is_allocated(&self) -> bool {
        !self.et_ft.is_null()
    }

    #[inline(always)]
    pub unsafe fn et_mut(&self, idx: usize) -> *mut EtEntry {
        (self.et_ft as *mut EtEntry).add(idx)
    }

    #[inline(always)]
    pub unsafe fn cs_mut(&self, idx: usize) -> *mut ControlStruct {
        self.cs.add(idx)
    }

    #[inline(always)]
    pub unsafe fn txdesc_mut(&self, idx: usize) -> *mut TxDesc {
        self.txdesc.add(idx)
    }

    #[inline(always)]
    pub unsafe fn rxdesc_mut(&self, idx: usize) -> *mut RxDesc {
        self.rxdesc.add(idx)
    }
}

#[cfg(any(target_arch = "xtensa", target_os = "none"))]
unsafe fn alloc_dma_zeroed(size: usize) -> *mut u8 {
    use openmac_idf_sys::raw::{
        heap_caps_calloc, heap_caps_get_free_size, heap_caps_get_largest_free_block,
        MALLOC_CAP_DMA, MALLOC_CAP_INTERNAL,
    };
    extern "C" {
        fn printf(fmt: *const core::ffi::c_char, ...) -> core::ffi::c_int;
    }
    let caps = MALLOC_CAP_DMA | MALLOC_CAP_INTERNAL;
    let p = heap_caps_calloc(1, size, caps) as *mut u8;
    if p.is_null() {
        let free_dma = heap_caps_get_free_size(caps);
        let largest_dma = heap_caps_get_largest_free_block(caps);
        printf(
            c"ble em alloc fail: size=%lu free_dma=%lu largest_dma=%lu\n".as_ptr(),
            size as u32,
            free_dma as u32,
            largest_dma as u32,
        );
    }
    assert!(!p.is_null(), "openmac-ble: DMA alloc failed");
    let addr = p as u32;
    if (addr & 0xfff0_0003) != 0x3fc0_0000 {
        printf(c"ble em bad addr: 0x%08lx size=%lu\n".as_ptr(), addr, size as u32);
    }
    assert!(
        (addr & 0xfff0_0003) == 0x3fc0_0000,
        "openmac-ble: EM buffer not 4-byte aligned in internal DRAM"
    );
    p
}

/// Allocate DMA Exchange Memory regions, program the ESP32-S3 EMI MMU slots,
/// populate the 40-byte RF frequency table (`0x0100`), initialise `ET[0..16]`,
/// `CS[0..12]`, and the `RXDESC[0..10]` ring.
#[cfg(any(target_arch = "xtensa", target_os = "none"))]
pub unsafe fn em_init_hardware(pools: &mut EmPools) {
    if !pools.is_allocated() {
        pools.et_ft = alloc_dma_zeroed(EM_ET_SLOT_SIZE);
        pools.cs = alloc_dma_zeroed(EM_CS_SLOT_SIZE) as *mut ControlStruct;
        pools.wl_ral = alloc_dma_zeroed(EM_WL_RAL_SLOT_SIZE);
        pools.rxdesc = alloc_dma_zeroed(EM_RXDESC_SLOT_SIZE) as *mut RxDesc;
        pools.txdesc = alloc_dma_zeroed(EM_TXDESC_SLOT_SIZE) as *mut TxDesc;
        pools.adv_buf = alloc_dma_zeroed(EM_ADV_BUF_SIZE);
        pools.scan_rsp_buf = alloc_dma_zeroed(EM_ADV_BUF_SIZE);
        for i in 0..EM_RXDESC_COUNT {
            pools.rx_bufs[i] = alloc_dma_zeroed(EM_RXBUF_SIZE);
        }
    }

    em_clear_all_slots();
    em_map_slot(0, EM_ET_OFFSET, pools.et_ft as u32);
    em_map_slot(1, EM_CS_OFFSET, pools.cs as u32);
    em_map_slot(2, EM_WL_OFFSET, pools.wl_ral as u32);
    em_map_slot(3, EM_RXDESC_OFFSET, pools.rxdesc as u32);
    em_map_slot(4, EM_TXDESC_OFFSET, pools.txdesc as u32);
    em_map_slot(5, EM_ADV_DATA_OFFSET, pools.adv_buf as u32);
    em_map_slot(6, EM_SCAN_RSP_OFFSET, pools.scan_rsp_buf as u32);
    for i in 0..EM_RXDESC_COUNT {
        em_map_slot(
            7 + i,
            EM_RXBUF_BASE_OFFSET + (i as u16) * 0x400,
            pools.rx_bufs[i] as u32,
        );
    }
    em_write_sentinel(17, 0xa000);

    // Populate RF Frequency Table at EM offset 0x0100: [0, 2, 4, ..., 78] (2402 + table[ch] MHz)
    let ft_ptr = pools.et_ft.add(EM_FT_OFFSET as usize);
    for ch in 0..EM_FT_LEN {
        ptr::write_volatile(ft_ptr.add(ch), (ch as u8) * 2);
    }

    // Initialise ET[0..16] with status = TERM_NORMAL (3 << 3 = 24)
    for i in 0..EM_ET_COUNT {
        let et = pools.et_mut(i);
        ptr::write_volatile(
            et,
            EtEntry {
                extab0: ET_STATUS_TERM_NORMAL << 3,
                ..EtEntry::default()
            },
        );
    }

    // Initialise CS[0..12] linklbl = cs_idx
    for i in 0..EM_CS_COUNT {
        let cs = &mut *pools.cs_mut(i);
        cs.clear();
        cs.set_linklbl(i as u8);
    }

    // Initialise RXDESC[0..10] circular ring
    for i in 0..EM_RXDESC_COUNT {
        let next_idx = (i + 1) % EM_RXDESC_COUNT;
        let rx = pools.rxdesc_mut(i);
        ptr::write_volatile(
            rx,
            RxDesc {
                rxptr: rxdesc_em_offset(next_idx),
                rxdataptr: EM_RXBUF_BASE_OFFSET + (i as u16) * 0x400,
                ..RxDesc::default()
            },
        );
    }
}
