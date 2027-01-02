//! Pure-Rust replacement for `main/hardware.c` (ESP32 / ESP32-S3 Wi-Fi MAC DMA & hardware task).

use core::cell::UnsafeCell;
use core::ffi::c_void;
use core::ptr;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU8, Ordering};

use openmac_idf_sys::mmio;
use openmac_idf_sys::rtos::Spinlock;
use openmac_idf_sys::sdkconfig;
use openmac_idf_sys::IS_ESP32S3;

use rust_crate::ffi::{
    dma_list_item, rs_chan_bw_t, rs_key_cipher_t, rs_operating_mode_t, rs_rx_hw_crypto_status_t,
    rs_smart_frame_t, rs_tx_ampdu_batch_t, rs_tx_status_t, wifi_promiscuous_pkt_openmac_t,
    NUM_VIRTUAL_INTERFACES, RS_AMPDU_MAX_SUBFRAMES, RS_TX_FLAG_AMPDU, RS_TX_FLAG_HT40,
    RS_TX_FLAG_HW_ENCRYPT, RS_TX_FLAG_NO_ACK, RS_TX_FLAG_REPORT_STATUS,
};
use rust_crate::frame::{write_hw_ccmp_tx_frame, MacHeader};

use crate::hwinit::{hal_mac_tsf_reset_openmac, hwinit};
use crate::regs::*;

const AMPDU_MAX_SUBFRAMES: usize = RS_AMPDU_MAX_SUBFRAMES as usize;
const NUM_VIFS: u8 = NUM_VIRTUAL_INTERFACES as u8;

#[repr(transparent)]
struct SyncCell<T>(UnsafeCell<T>);
unsafe impl<T> Sync for SyncCell<T> {}
impl<T> SyncCell<T> {
    const fn new(v: T) -> Self {
        Self(UnsafeCell::new(v))
    }
    #[inline(always)]
    fn get(&self) -> *mut T {
        self.0.get()
    }
}

#[cfg_attr(any(target_arch = "xtensa", target_os = "none"), no_mangle)]
pub static mut iface_1_mac_addr: [u8; 6] = [0; 6];

#[cfg_attr(any(target_arch = "xtensa", target_os = "none"), no_mangle)]
pub static mut iface_2_mac_addr: [u8; 6] = [0; 6];

#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum HardwareQueueEntryType {
    Rx = 0,
    Tx = 1,
    ChangeChannel = 2,
    TxPwctrl = 3,
    CoexStart = 4,
    CoexSchm = 5,
    CoexTbtt = 6,
    CoexStatus = 7,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct RxQueueEntry {
    pub interrupt_received: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct TxQueueEntry {
    pub packet: *mut u8,
    pub len: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct ChangeChannelQueueEntry {
    pub channel: u8,
    pub bw: rs_chan_bw_t,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct CoexStatusQueueEntry {
    pub connected: bool,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub union HardwareQueueContent {
    pub rx: RxQueueEntry,
    pub tx: TxQueueEntry,
    pub change_channel: ChangeChannelQueueEntry,
    pub coex_status: CoexStatusQueueEntry,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct HardwareQueueEntry {
    pub entry_type: HardwareQueueEntryType,
    pub content: HardwareQueueContent,
}

unsafe impl Send for HardwareQueueEntry {}

impl HardwareQueueEntry {
    #[inline(always)]
    const fn zeroed(entry_type: HardwareQueueEntryType) -> Self {
        Self {
            entry_type,
            content: HardwareQueueContent {
                rx: RxQueueEntry {
                    interrupt_received: 0,
                },
            },
        }
    }
}

// ---------------------------------------------------------------------------
// Target / Host platform abstraction for FreeRTOS, PHY, CSI, Coex, & Rust MAC
// ---------------------------------------------------------------------------

#[cfg(any(target_arch = "xtensa", target_os = "none"))]
mod platform {
    use super::*;
    use openmac_idf_sys::raw as idf;
    use openmac_idf_sys::rtos::{PD_FALSE, PD_TRUE, QUEUE_SEND_TO_BACK, QUEUE_TYPE_BASE};

    extern "C" {
        pub fn chip_v7_set_chan(channel: u8, bw: u8);
        pub fn chip_v7_set_chan_nomac(channel: u8, bw: u8);
        pub fn ram_disable_wifi_agc();
        pub fn ram_enable_wifi_agc();
        pub fn disable_wifi_agc();
        pub fn enable_wifi_agc();
        pub fn tx_pwctrl_background(a: i32, b: i32);
        pub fn phy_s3_reapply_rx_gain();
        pub fn heap_caps_free(ptr: *mut c_void);

        pub fn c_recycle_tx_smart_frame(frame: *mut rs_smart_frame_t);
        pub fn rs_get_smart_frame(size_required: usize) -> *mut rs_smart_frame_t;
        pub fn c_post_tx_status(status: *const rs_tx_status_t);
        pub fn c_hand_rx_to_mac_stack(item: *mut dma_list_item);
        pub fn c_mac_task();

        fn xTaskCreatePinnedToCore(
            px_task_code: Option<unsafe extern "C" fn(*mut c_void)>,
            pc_name: *const core::ffi::c_char,
            us_stack_depth: u32,
            pv_parameters: *mut c_void,
            ux_priority: u32,
            px_created_task: *mut idf::TaskHandle_t,
            x_core_id: i32,
        ) -> i32;
    }

    pub type QueueHandle = idf::QueueHandle_t;
    pub type SemaphoreHandle = idf::SemaphoreHandle_t;

    #[inline(always)]
    pub fn ms_to_ticks(ms: u32) -> idf::TickType_t {
        let hz = idf::configTICK_RATE_HZ as u64;
        (((ms as u64) * hz + 999) / 1000) as idf::TickType_t
    }

    #[inline(always)]
    pub unsafe fn queue_create(len: u32, item_size: u32) -> QueueHandle {
        idf::xQueueGenericCreate(len, item_size, QUEUE_TYPE_BASE)
    }

    #[inline(always)]
    pub unsafe fn sem_create_counting(max: u32, init: u32) -> SemaphoreHandle {
        idf::xQueueCreateCountingSemaphore(max, init)
    }

    #[inline(always)]
    pub unsafe fn queue_send_to_back(q: QueueHandle, item: *const c_void, ticks: u32) -> bool {
        idf::xQueueGenericSend(q, item, ticks, QUEUE_SEND_TO_BACK) == PD_TRUE
    }

    #[inline(always)]
    #[cfg_attr(target_arch = "xtensa", link_section = ".iram1.openmac")]
    pub unsafe fn queue_send_from_isr(
        q: QueueHandle,
        item: *const c_void,
        hptw: *mut i32,
    ) -> bool {
        idf::xQueueGenericSendFromISR(q, item, hptw, QUEUE_SEND_TO_BACK) == PD_TRUE
    }

    #[inline(always)]
    pub unsafe fn queue_receive(q: QueueHandle, buf: *mut c_void, ticks: u32) -> bool {
        idf::xQueueReceive(q, buf, ticks) == PD_TRUE
    }

    #[inline(always)]
    #[cfg_attr(target_arch = "xtensa", link_section = ".iram1.openmac")]
    pub unsafe fn sem_take_from_isr(s: SemaphoreHandle, hptw: *mut i32) -> bool {
        idf::xQueueReceiveFromISR(s, ptr::null_mut(), hptw) == PD_TRUE
    }

    #[inline(always)]
    #[cfg_attr(target_arch = "xtensa", link_section = ".iram1.openmac")]
    pub unsafe fn sem_give_from_isr(s: SemaphoreHandle, hptw: *mut i32) -> bool {
        idf::xQueueGiveFromISR(s, hptw) == PD_TRUE
    }

    #[inline(always)]
    pub unsafe fn sem_give(s: SemaphoreHandle) -> bool {
        idf::xQueueGenericSend(s, ptr::null(), 0, QUEUE_SEND_TO_BACK) == PD_TRUE
    }

    #[inline(always)]
    #[cfg_attr(target_arch = "xtensa", link_section = ".iram1.openmac")]
    pub unsafe fn in_isr_context() -> bool {
        idf::xPortInIsrContext() != 0
    }

    #[inline(always)]
    #[cfg_attr(target_arch = "xtensa", link_section = ".iram1.openmac")]
    pub unsafe fn yield_from_isr(hptw: i32) {
        if hptw != PD_FALSE {
            idf::_frxt_setup_switch();
        }
    }

    #[inline(always)]
    pub unsafe fn task_delay_ms(ms: u32) {
        idf::vTaskDelay(ms_to_ticks(ms));
    }

    #[inline(always)]
    pub unsafe fn time_us() -> i64 {
        idf::esp_timer_get_time()
    }

    #[inline(always)]
    pub unsafe fn dma_malloc(size: usize) -> *mut u8 {
        idf::heap_caps_malloc(size, idf::MALLOC_CAP_DMA | idf::MALLOC_CAP_INTERNAL) as *mut u8
    }

    #[inline(always)]
    pub unsafe fn dma_free(ptr: *mut u8, _size: usize) {
        if !ptr.is_null() {
            heap_caps_free(ptr as *mut c_void);
        }
    }

    #[inline(always)]
    pub unsafe fn dma_free_bytes() -> usize {
        idf::heap_caps_get_free_size(idf::MALLOC_CAP_DMA | idf::MALLOC_CAP_INTERNAL)
    }

    #[inline(always)]
    pub unsafe fn setup_wifi_interrupt(handler: unsafe extern "C" fn(*mut c_void)) {
        if let Some(pwr_src) = openmac_idf_sys::WIFI_PWR_INTR_SOURCE {
            idf::esp_rom_route_intr_matrix(0, pwr_src, idf::ETS_WMAC_INUM);
        }
        idf::esp_rom_route_intr_matrix(
            0,
            idf::periph_interrupt_t_ETS_WIFI_MAC_INTR_SOURCE,
            idf::ETS_WMAC_INUM,
        );
        idf::xt_set_interrupt_handler(
            idf::ETS_WMAC_INUM as i32,
            Some(handler),
            ptr::null_mut(),
        );
        idf::xt_ints_on(1u32 << idf::ETS_WMAC_INUM);
    }

    #[inline(always)]
    pub unsafe fn start_mac_task() {
        let mac_task_stack: u32 = if IS_ESP32S3 { 24576 } else { 16384 };
        let fn_ptr: unsafe extern "C" fn(*mut c_void) = core::mem::transmute(c_mac_task as *const ());
        let res = xTaskCreatePinnedToCore(
            Some(fn_ptr),
            b"rs_wifi\0".as_ptr() as *const core::ffi::c_char,
            mac_task_stack,
            ptr::null_mut(),
            22,
            ptr::null_mut(),
            0,
        );
        assert!(res == PD_TRUE, "xTaskCreatePinnedToCore(rs_wifi) failed");
    }

    #[inline(always)]
    pub unsafe fn phy_set_chan_and_agc(primary_channel: u8, phy_bw: u8, init_mac_fn: unsafe fn()) {
        if IS_ESP32S3 {
            chip_v7_set_chan(primary_channel, phy_bw);
            ram_disable_wifi_agc();
            init_mac_fn();
            ram_enable_wifi_agc();
            phy_s3_reapply_rx_gain();
            openmac_csi::csi::openmac_csi_reapply_hw_config();
        } else {
            chip_v7_set_chan_nomac(primary_channel, phy_bw);
            disable_wifi_agc();
            init_mac_fn();
            enable_wifi_agc();
        }
    }

    #[inline(always)]
    #[cfg_attr(target_arch = "xtensa", link_section = ".iram1.openmac")]
    pub unsafe fn csi_isr_latch_rx_gain() {
        openmac_csi::csi::openmac_csi_isr_latch_rx_gain();
    }

    #[inline(always)]
    pub unsafe fn csi_note_tx_us(ts: i64) {
        openmac_csi::csi::openmac_csi_note_tx_us(ts);
    }

    #[inline(always)]
    pub unsafe fn csi_process_rx_dma_item(
        item: *mut dma_list_item,
        ch: u8,
        bw: rs_chan_bw_t,
    ) {
        openmac_csi::csi::openmac_csi_process_rx_dma_item(item, ch, bw);
    }

    #[inline(always)]
    pub unsafe fn coex_init(ch: u8) {
        openmac_coex::openmac_coex_init(ch);
    }
    #[inline(always)]
    pub unsafe fn coex_on_channel_change(ch: u8) {
        openmac_coex::openmac_coex_on_channel_change(ch);
    }
    #[inline(always)]
    pub unsafe fn coex_tx_prepare(slot: u32, frame: *const u8, len: usize, out_evt: *mut u8) {
        openmac_coex::openmac_coex_tx_prepare(slot, frame, len, out_evt);
    }
    #[inline(always)]
    pub unsafe fn coex_tx_complete(evt: u8) {
        openmac_coex::openmac_coex_tx_complete(evt);
    }
    #[inline(always)]
    pub unsafe fn coex_handle_start_event() {
        openmac_coex::openmac_coex_handle_start_event();
    }
    #[inline(always)]
    pub unsafe fn coex_handle_schm_event() {
        openmac_coex::openmac_coex_handle_schm_event();
    }
    #[inline(always)]
    pub unsafe fn coex_handle_tbtt_event() {
        openmac_coex::openmac_coex_handle_tbtt_event();
    }
    #[inline(always)]
    pub unsafe fn coex_handle_status_event(connected: bool) {
        openmac_coex::openmac_coex_handle_status_event(connected);
    }
    #[inline(always)]
    pub unsafe fn coex_watchdog_tick(now_us: i64) {
        openmac_coex::openmac_coex_watchdog_tick(now_us);
    }

    #[inline(always)]
    pub fn log_msg(level: u8, msg: &str) {
        rust_crate::ffi::log_msg(level, "hardware", msg);
    }
}

#[cfg(not(any(target_arch = "xtensa", target_os = "none")))]
pub mod platform {
    use super::*;
    use std::collections::VecDeque;
    use std::sync::Mutex;

    pub type QueueHandle = *mut c_void;
    pub type SemaphoreHandle = *mut c_void;

    #[derive(Clone, Copy, Debug)]
    pub struct RecordedTxStatus {
        pub peer_mac: [u8; 6],
        pub rate: u32,
        pub flags: u8,
        pub retry_count: u8,
        pub acked: bool,
    }

    #[derive(Default)]
    pub struct HostMockState {
        pub queue: VecDeque<HardwareQueueEntry>,
        pub queue_cap: usize,
        pub time_us: i64,
        pub phy_set_chan_calls: u32,
        pub phy_last_chan: u8,
        pub phy_last_bw: u8,
        pub agc_disable_calls: u32,
        pub agc_enable_calls: u32,
        pub coex_chan_calls: u32,
        pub coex_last_chan: u8,
        pub coex_tx_prepare_calls: u32,
        pub coex_tx_complete_calls: u32,
        pub coex_last_req_evt: u8,
        pub pwctrl_calls: u32,
        pub recycled_frames: Vec<usize>,
        pub tx_statuses: Vec<RecordedTxStatus>,
        pub sem_take_fail: bool,
        pub queue_send_fail: bool,
        pub dma_malloc_calls: usize,
        pub dma_malloc_fail_after: Option<usize>,
        pub dma_free_calls: usize,
        pub dma_free_bytes: usize,
        pub rx_handed_to_mac: usize,
    }

    pub static HOST_MOCK: Mutex<HostMockState> = Mutex::new(HostMockState {
        queue: VecDeque::new(),
        queue_cap: 32,
        time_us: 100_000,
        phy_set_chan_calls: 0,
        phy_last_chan: 0,
        phy_last_bw: 0,
        agc_disable_calls: 0,
        agc_enable_calls: 0,
        coex_chan_calls: 0,
        coex_last_chan: 0,
        coex_tx_prepare_calls: 0,
        coex_tx_complete_calls: 0,
        coex_last_req_evt: 0,
        pwctrl_calls: 0,
        recycled_frames: Vec::new(),
        tx_statuses: Vec::new(),
        sem_take_fail: false,
        queue_send_fail: false,
        dma_malloc_calls: 0,
        dma_malloc_fail_after: None,
        dma_free_calls: 0,
        dma_free_bytes: usize::MAX,
        rx_handed_to_mac: 0,
    });

    static DUMMY_QUEUE_TOKEN: AtomicU32 = AtomicU32::new(1);
    static DUMMY_SEM_TOKEN: AtomicU32 = AtomicU32::new(1);

    pub fn host_reset_mock(queue_cap: usize, time_us: i64) {
        let mut st = HOST_MOCK.lock().unwrap();
        st.queue.clear();
        st.queue_cap = queue_cap;
        st.time_us = time_us;
        st.phy_set_chan_calls = 0;
        st.phy_last_chan = 0;
        st.phy_last_bw = 0;
        st.agc_disable_calls = 0;
        st.agc_enable_calls = 0;
        st.coex_chan_calls = 0;
        st.coex_last_chan = 0;
        st.coex_tx_prepare_calls = 0;
        st.coex_tx_complete_calls = 0;
        st.coex_last_req_evt = 0;
        st.pwctrl_calls = 0;
        st.recycled_frames.clear();
        st.tx_statuses.clear();
        st.sem_take_fail = false;
        st.queue_send_fail = false;
        st.dma_malloc_calls = 0;
        st.dma_malloc_fail_after = None;
        st.dma_free_calls = 0;
        st.dma_free_bytes = usize::MAX;
        st.rx_handed_to_mac = 0;
    }

    pub fn ms_to_ticks(ms: u32) -> u32 {
        ms
    }

    pub unsafe fn queue_create(len: u32, _item_size: u32) -> QueueHandle {
        let mut st = HOST_MOCK.lock().unwrap();
        st.queue.clear();
        st.queue_cap = len as usize;
        &DUMMY_QUEUE_TOKEN as *const AtomicU32 as *mut c_void
    }

    pub unsafe fn sem_create_counting(_max: u32, _init: u32) -> SemaphoreHandle {
        &DUMMY_SEM_TOKEN as *const AtomicU32 as *mut c_void
    }

    pub unsafe fn queue_send_to_back(q: QueueHandle, item: *const c_void, _ticks: u32) -> bool {
        if q.is_null() || item.is_null() {
            return false;
        }
        let mut st = HOST_MOCK.lock().unwrap();
        if st.queue_send_fail || st.queue.len() >= st.queue_cap {
            return false;
        }
        st.queue.push_back(*(item as *const HardwareQueueEntry));
        true
    }

    pub unsafe fn queue_send_from_isr(
        q: QueueHandle,
        item: *const c_void,
        hptw: *mut i32,
    ) -> bool {
        if !hptw.is_null() {
            *hptw = 0;
        }
        queue_send_to_back(q, item, 0)
    }

    pub unsafe fn queue_receive(q: QueueHandle, buf: *mut c_void, _ticks: u32) -> bool {
        if q.is_null() || buf.is_null() {
            return false;
        }
        let mut st = HOST_MOCK.lock().unwrap();
        if let Some(entry) = st.queue.pop_front() {
            *(buf as *mut HardwareQueueEntry) = entry;
            true
        } else {
            false
        }
    }

    pub unsafe fn sem_take_from_isr(_s: SemaphoreHandle, hptw: *mut i32) -> bool {
        if !hptw.is_null() {
            *hptw = 0;
        }
        !HOST_MOCK.lock().unwrap().sem_take_fail
    }

    pub unsafe fn sem_give_from_isr(_s: SemaphoreHandle, hptw: *mut i32) -> bool {
        if !hptw.is_null() {
            *hptw = 0;
        }
        true
    }

    pub unsafe fn sem_give(_s: SemaphoreHandle) -> bool {
        true
    }

    pub unsafe fn in_isr_context() -> bool {
        false
    }

    pub unsafe fn yield_from_isr(_hptw: i32) {}
    pub unsafe fn task_delay_ms(_ms: u32) {}

    pub unsafe fn time_us() -> i64 {
        HOST_MOCK.lock().unwrap().time_us
    }

    pub unsafe fn dma_malloc(size: usize) -> *mut u8 {
        {
            let mut st = HOST_MOCK.lock().unwrap();
            let call_idx = st.dma_malloc_calls;
            st.dma_malloc_calls += 1;
            if let Some(limit) = st.dma_malloc_fail_after {
                if call_idx >= limit {
                    return ptr::null_mut();
                }
            }
            if st.dma_free_bytes != usize::MAX {
                st.dma_free_bytes = st.dma_free_bytes.saturating_sub(size);
            }
        }
        let layout = std::alloc::Layout::from_size_align(size.max(4), 4).unwrap();
        std::alloc::alloc_zeroed(layout)
    }

    pub unsafe fn dma_free(ptr: *mut u8, size: usize) {
        if !ptr.is_null() {
            {
                let mut st = HOST_MOCK.lock().unwrap();
                st.dma_free_calls += 1;
                if st.dma_free_bytes != usize::MAX {
                    st.dma_free_bytes = st.dma_free_bytes.saturating_add(size);
                }
            }
            let layout = std::alloc::Layout::from_size_align(size.max(4), 4).unwrap();
            std::alloc::dealloc(ptr, layout);
        }
    }

    pub unsafe fn dma_free_bytes() -> usize {
        HOST_MOCK.lock().unwrap().dma_free_bytes
    }

    pub unsafe fn setup_wifi_interrupt(_handler: unsafe extern "C" fn(*mut c_void)) {}
    pub unsafe fn start_mac_task() {}

    pub unsafe fn phy_set_chan_and_agc(primary_channel: u8, phy_bw: u8, init_mac_fn: unsafe fn()) {
        {
            let mut st = HOST_MOCK.lock().unwrap();
            st.phy_set_chan_calls += 1;
            st.phy_last_chan = primary_channel;
            st.phy_last_bw = phy_bw;
            st.agc_disable_calls += 1;
        }
        init_mac_fn();
        {
            let mut st = HOST_MOCK.lock().unwrap();
            st.agc_enable_calls += 1;
        }
    }

    pub unsafe fn tx_pwctrl_background(_a: i32, _b: i32) {
        HOST_MOCK.lock().unwrap().pwctrl_calls += 1;
    }
    pub unsafe fn c_recycle_tx_smart_frame(frame: *mut rs_smart_frame_t) {
        HOST_MOCK.lock().unwrap().recycled_frames.push(frame as usize);
    }
    pub unsafe fn rs_get_smart_frame(_size_required: usize) -> *mut rs_smart_frame_t {
        ptr::null_mut()
    }
    pub unsafe fn c_post_tx_status(status: *const rs_tx_status_t) {
        if !status.is_null() {
            let s = &*status;
            HOST_MOCK.lock().unwrap().tx_statuses.push(RecordedTxStatus {
                peer_mac: s.peer_mac,
                rate: s.rate,
                flags: s.flags,
                retry_count: s.retry_count,
                acked: s.acked,
            });
        }
    }
    pub unsafe fn c_hand_rx_to_mac_stack(_item: *mut dma_list_item) {
        HOST_MOCK.lock().unwrap().rx_handed_to_mac += 1;
    }
    pub unsafe fn csi_isr_latch_rx_gain() {}
    pub unsafe fn csi_note_tx_us(_ts: i64) {}
    pub unsafe fn csi_process_rx_dma_item(
        _item: *mut dma_list_item,
        _ch: u8,
        _bw: rs_chan_bw_t,
    ) {
    }
    pub unsafe fn coex_init(_ch: u8) {}
    pub unsafe fn coex_on_channel_change(ch: u8) {
        let mut st = HOST_MOCK.lock().unwrap();
        st.coex_chan_calls += 1;
        st.coex_last_chan = ch;
    }
    pub unsafe fn coex_tx_prepare(
        slot: u32,
        frame: *const u8,
        len: usize,
        out_evt: *mut u8,
    ) {
        openmac_coex::openmac_coex_tx_prepare(slot, frame, len, out_evt);
        let mut st = HOST_MOCK.lock().unwrap();
        st.coex_tx_prepare_calls += 1;
        if !out_evt.is_null() {
            st.coex_last_req_evt = *out_evt;
        }
    }
    pub unsafe fn coex_tx_complete(evt: u8) {
        openmac_coex::openmac_coex_tx_complete(evt);
        let mut st = HOST_MOCK.lock().unwrap();
        st.coex_tx_complete_calls += 1;
    }
    pub unsafe fn coex_handle_start_event() {}
    pub unsafe fn coex_handle_schm_event() {}
    pub unsafe fn coex_handle_tbtt_event() {}
    pub unsafe fn coex_handle_status_event(_connected: bool) {}
    pub unsafe fn coex_watchdog_tick(_now_us: i64) {}
    pub fn log_msg(_level: u8, _msg: &str) {}
}

// ---------------------------------------------------------------------------
// Hardware state
// ---------------------------------------------------------------------------

static RX_QUEUE_RESOURCES: SyncCell<platform::SemaphoreHandle> = SyncCell::new(ptr::null_mut());
static HARDWARE_EVENT_QUEUE: SyncCell<platform::QueueHandle> = SyncCell::new(ptr::null_mut());
static PENDING_DMA_INT_CAUSE: AtomicU32 = AtomicU32::new(0);
static S_TX_PAUSED: AtomicBool = AtomicBool::new(false);
static LAST_PWCTRL_US: SyncCell<i64> = SyncCell::new(0);

static RX_CHAIN_BEGIN: SyncCell<*mut dma_list_item> = SyncCell::new(ptr::null_mut());
static RX_CHAIN_LAST: SyncCell<*mut dma_list_item> = SyncCell::new(ptr::null_mut());
static S_RX_POOL: SyncCell<[*mut dma_list_item; RX_BUFFER_AMOUNT]> =
    SyncCell::new([ptr::null_mut(); RX_BUFFER_AMOUNT]);
static RX_CHAIN_ALLOCATED: AtomicU32 = AtomicU32::new(0);
static LAST_RX_ACTIVITY_US: SyncCell<i64> = SyncCell::new(0);
const RX_WATCHDOG_INIT_US: i64 = 4_000_000;
const RX_WATCHDOG_MAX_US: i64 = 16_000_000;
static RX_WATCHDOG_THRESHOLD_US: SyncCell<i64> = SyncCell::new(RX_WATCHDOG_INIT_US);
static RX_WATCHDOG_TRIGGER_COUNT: AtomicU32 = AtomicU32::new(0);
static RX_CHAIN_MUX: Spinlock = Spinlock::new();

static INTERRUPT_COUNT: AtomicU32 = AtomicU32::new(0);
static TX_SUBMIT_COUNT: AtomicU32 = AtomicU32::new(0);
static TX_COMPLETE_COUNT: AtomicU32 = AtomicU32::new(0);
static RX_FRAME_COUNT: AtomicU32 = AtomicU32::new(0);
static TX_TIMEOUT_RECLAIM_COUNT: AtomicU32 = AtomicU32::new(0);
static S_HW_READY: AtomicBool = AtomicBool::new(false);

const DEFAULT_MODE_U8: u8 = if sdkconfig::CONFIG_OPENMAC_MODE_MESH_AP {
    rs_operating_mode_t::RS_MODE_MESH_AP as u8
} else if sdkconfig::CONFIG_OPENMAC_MODE_MESH {
    rs_operating_mode_t::RS_MODE_MESH as u8
} else {
    rs_operating_mode_t::RS_MODE_STA as u8
};
static S_OPERATING_MODE: AtomicU8 = AtomicU8::new(DEFAULT_MODE_U8);

static S_CURRENT_CHANNEL: AtomicU8 = AtomicU8::new(1);
static S_CURRENT_BW: AtomicU8 = AtomicU8::new(rs_chan_bw_t::RS_BW_20 as u8);
static S_HT40_CTRL_SAVED: AtomicBool = AtomicBool::new(false);
static S_HT40_CTRL_DEFAULT: AtomicU32 = AtomicU32::new(0);

const MAX_PRE_AIR_REARMS: u8 = 3;

#[repr(C, align(4))]
#[derive(Clone, Copy)]
struct TxHardwareSlot {
    dma: [dma_list_item; AMPDU_MAX_SUBFRAMES * 2],
    ampdu_hdr: [[u32; 2]; AMPDU_MAX_SUBFRAMES],
    frames: [*mut rs_smart_frame_t; AMPDU_MAX_SUBFRAMES],
    frame_count: u8,
    peer_mac: [u8; 6],
    rate: u32,
    orig_rate: u32,
    flags: u8,
    crypto_key_slot: u8,
    retries_limit: u8,
    retries_done: u8,
    pre_air_rearms: u8,
    report_status: bool,
    tx_ctx: *mut c_void,
    tx_start_us: i64,
    coex_req_event: u8,
    dma_desc_count: u8,
    last_tx_was_ampdu: bool,
    in_use: bool,
    hw_armed: bool,
}

impl TxHardwareSlot {
    const fn zeroed() -> Self {
        Self {
            dma: [dma_list_item {
                _bitfield_align_1: [],
                _bitfield_1: rust_crate::ffi::__BindgenBitfieldUnit::new([0; 4]),
                packet: ptr::null_mut(),
                next: ptr::null_mut(),
            }; AMPDU_MAX_SUBFRAMES * 2],
            ampdu_hdr: [[0; 2]; AMPDU_MAX_SUBFRAMES],
            frames: [ptr::null_mut(); AMPDU_MAX_SUBFRAMES],
            frame_count: 0,
            peer_mac: [0; 6],
            rate: 0,
            orig_rate: 0,
            flags: 0,
            crypto_key_slot: 0,
            retries_limit: 0,
            retries_done: 0,
            pre_air_rearms: 0,
            report_status: false,
            tx_ctx: ptr::null_mut(),
            tx_start_us: 0,
            coex_req_event: 0,
            dma_desc_count: 0,
            last_tx_was_ampdu: false,
            in_use: false,
            hw_armed: false,
        }
    }
}

#[cfg_attr(target_arch = "xtensa", link_section = ".dram1.openmac")]
static TX_SLOTS: SyncCell<[TxHardwareSlot; TX_SLOT_CNT]> =
    SyncCell::new([TxHardwareSlot::zeroed(); TX_SLOT_CNT]);
static TX_SLOTS_MUX: Spinlock = Spinlock::new();
static S_AMPDU_STAGE: SyncCell<[[*mut u8; AMPDU_MAX_SUBFRAMES]; TX_SLOT_CNT]> =
    SyncCell::new([[ptr::null_mut(); AMPDU_MAX_SUBFRAMES]; TX_SLOT_CNT]);
static S_AMPDU_STAGE_INITED: AtomicBool = AtomicBool::new(false);
static S_TX_SLOTS_FULL_COUNT: AtomicU32 = AtomicU32::new(0);
/// TX completion telemetry: count of successful (non-retry, ACKed)
/// completions with a frame, plus accumulated/max arm-to-complete latency
/// in microseconds. Distinct from `TX_COMPLETE_COUNT`, which also counts
/// retry-exhausted completions.
static TX_OK_COMPLETE_COUNT: AtomicU32 = AtomicU32::new(0);
/// Wrapping microsecond sum (the xtensa core has no `AtomicU64`); averages
/// stay exact for runs well under the ~3 h wrap horizon, matching the
/// `g_wifi_mac_time_delta_openmac` precedent.
static TX_COMPLETE_LAT_SUM_US: AtomicU32 = AtomicU32::new(0);
static TX_COMPLETE_LAT_MAX_US: AtomicU32 = AtomicU32::new(0);
/// Count of `submit_tx_frames` rejections other than slot-full (validation,
/// paused TX). Slot-full rejections are tracked by `S_TX_SLOTS_FULL_COUNT`.
static TX_SUBMIT_FAIL_COUNT: AtomicU32 = AtomicU32::new(0);

/// Cumulative software-CCMP encrypt/decrypt timing noted by `rust_crate`
/// (see `crypto::crypto_timing`). Accumulators live here because the
/// rust_crate target core configuration does not expose `AtomicU64`.
static CRYPTO_ENC_N: AtomicU32 = AtomicU32::new(0);
/// Wrapping microsecond sum; see `TX_COMPLETE_LAT_SUM_US`.
static CRYPTO_ENC_SUM_US: AtomicU32 = AtomicU32::new(0);
static CRYPTO_DEC_N: AtomicU32 = AtomicU32::new(0);
/// Wrapping microsecond sum; see `TX_COMPLETE_LAT_SUM_US`.
static CRYPTO_DEC_SUM_US: AtomicU32 = AtomicU32::new(0);

/// Notes one software-CCMP encrypt of `dt_us` microseconds (called from the
/// rust_crate crypto wrapper).
#[no_mangle]
pub unsafe extern "C" fn openmac_crypto_note_enc(dt_us: i64) {
    CRYPTO_ENC_N.fetch_add(1, Ordering::Relaxed);
    CRYPTO_ENC_SUM_US.fetch_add(dt_us.max(0) as u32, Ordering::Relaxed);
}

/// Notes one software-CCMP decrypt of `dt_us` microseconds (called from the
/// rust_crate crypto wrapper).
#[no_mangle]
pub unsafe extern "C" fn openmac_crypto_note_dec(dt_us: i64) {
    CRYPTO_DEC_N.fetch_add(1, Ordering::Relaxed);
    CRYPTO_DEC_SUM_US.fetch_add(dt_us.max(0) as u32, Ordering::Relaxed);
}

/// Reads the cumulative software-CCMP timing counters for the stats line.
#[no_mangle]
pub unsafe extern "C" fn openmac_crypto_stats(
    enc_n: *mut u32,
    enc_sum_us: *mut u32,
    dec_n: *mut u32,
    dec_sum_us: *mut u32,
) {
    if !enc_n.is_null() {
        *enc_n = CRYPTO_ENC_N.load(Ordering::Relaxed);
    }
    if !enc_sum_us.is_null() {
        *enc_sum_us = CRYPTO_ENC_SUM_US.load(Ordering::Relaxed);
    }
    if !dec_n.is_null() {
        *dec_n = CRYPTO_DEC_N.load(Ordering::Relaxed);
    }
    if !dec_sum_us.is_null() {
        *dec_sum_us = CRYPTO_DEC_SUM_US.load(Ordering::Relaxed);
    }
}

/// Reads the TX pipeline telemetry counters for the periodic stats line.
#[no_mangle]
pub unsafe extern "C" fn openmac_hw_tx_stats(
    complete_count: *mut u32,
    lat_sum_us: *mut u32,
    lat_max_us: *mut u32,
    slots_full: *mut u32,
    submit_fail: *mut u32,
) {
    if !complete_count.is_null() {
        *complete_count = TX_OK_COMPLETE_COUNT.load(Ordering::Relaxed);
    }
    if !lat_sum_us.is_null() {
        *lat_sum_us = TX_COMPLETE_LAT_SUM_US.load(Ordering::Relaxed);
    }
    if !lat_max_us.is_null() {
        *lat_max_us = TX_COMPLETE_LAT_MAX_US.load(Ordering::Relaxed);
    }
    if !slots_full.is_null() {
        *slots_full = S_TX_SLOTS_FULL_COUNT.load(Ordering::Relaxed);
    }
    if !submit_fail.is_null() {
        *submit_fail = TX_SUBMIT_FAIL_COUNT.load(Ordering::Relaxed);
    }
}
static S_TX_BA_RETRY_COUNT: AtomicU32 = AtomicU32::new(0);

#[derive(Clone, Copy)]
struct HwCryptoSlotEntry {
    mac: [u8; 6],
    cipher: rs_key_cipher_t,
    is_pairwise: bool,
    active: bool,
}

impl HwCryptoSlotEntry {
    const fn zeroed() -> Self {
        Self {
            mac: [0; 6],
            cipher: rs_key_cipher_t::RS_KEY_CIPHER_NONE,
            is_pairwise: false,
            active: false,
        }
    }
}

static S_HW_CRYPTO_SLOTS: SyncCell<[HwCryptoSlotEntry; HW_CRYPTO_MAX_SLOTS]> =
    SyncCell::new([HwCryptoSlotEntry::zeroed(); HW_CRYPTO_MAX_SLOTS]);
static S_HW_CRYPTO_ACTIVE_MASK: SyncCell<u32> = SyncCell::new(0);
static S_HW_CRYPTO_INIT_DONE: AtomicBool = AtomicBool::new(false);
static S_HW_CRYPTO_MUX: Spinlock = Spinlock::new();

#[derive(Clone, Copy)]
pub struct HwBaRxSession {
    pub peer_mac: [u8; 6],
    pub tid: u8,
    pub ssn: u16,
    pub win_size: u8,
    pub if_idx: u8,
    pub active: bool,
}

impl HwBaRxSession {
    const fn zeroed() -> Self {
        Self {
            peer_mac: [0; 6],
            tid: 0,
            ssn: 0,
            win_size: 0,
            if_idx: 0,
            active: false,
        }
    }
}

static S_BA_RX_SESSIONS: SyncCell<[HwBaRxSession; HW_BA_RX_MAX_SESSIONS]> =
    SyncCell::new([HwBaRxSession::zeroed(); HW_BA_RX_MAX_SESSIONS]);
static S_BA_RX_ACTIVE_COUNT: SyncCell<u8> = SyncCell::new(0);
static S_RX_BA_IF_IDX: AtomicU8 = AtomicU8::new(0);
static S_BA_RX_MUX: Spinlock = Spinlock::new();

// ---------------------------------------------------------------------------
// Register address helpers
// ---------------------------------------------------------------------------

#[inline(always)]
const fn tx_plcp0_addr(slot: u32) -> u32 {
    MAC_TX_PLCP0_BASE - MAC_TX_PLCP0_STRIDE * slot
}

#[inline(always)]
const fn tx_config_addr(slot: u32) -> u32 {
    WIFI_TX_CONFIG_BASE - WIFI_TX_CONFIG_STRIDE * slot
}

#[inline(always)]
const fn tx_plcp1_addr(slot: u32) -> u32 {
    MAC_TX_PLCP1_BASE - MAC_TX_SLOT_STRIDE * slot
}

#[inline(always)]
const fn tx_plcp2_addr(slot: u32) -> u32 {
    MAC_TX_PLCP2_BASE - MAC_TX_SLOT_STRIDE * slot
}

#[inline(always)]
const fn tx_ht_sig_addr(slot: u32) -> u32 {
    MAC_TX_HT_SIG_BASE - MAC_TX_SLOT_STRIDE * slot
}

#[inline(always)]
const fn tx_ht_unknown_addr(slot: u32) -> u32 {
    MAC_TX_HT_UNKNOWN_BASE - MAC_TX_SLOT_STRIDE * slot
}

#[inline(always)]
const fn tx_pti_addr(slot: u32) -> u32 {
    MAC_TX_PTI_BASE - MAC_TX_SLOT_STRIDE * slot
}

#[inline(always)]
const fn tx_duration_addr(slot: u32) -> u32 {
    MAC_TX_DURATION_BASE - MAC_TX_SLOT_STRIDE * slot
}

#[inline(always)]
const fn tx_pmd_addr(slot: u32) -> u32 {
    MAC_TX_PMD_BASE - MAC_TX_SLOT_STRIDE * slot
}

#[inline(always)]
const fn tx_ba_bm1_addr(slot: u32) -> u32 {
    MAC_TX_BA_BM1_BASE - MAC_TX_SLOT_STRIDE * slot
}

#[inline(always)]
const fn tx_ba_bm0_addr(slot: u32) -> u32 {
    MAC_TX_BA_BM0_BASE - MAC_TX_SLOT_STRIDE * slot
}

#[inline(always)]
const fn tx_ba_hdr_addr(slot: u32) -> u32 {
    MAC_TX_BA_HDR_BASE - MAC_TX_SLOT_STRIDE * slot
}

#[inline(always)]
fn mode_from_u8(v: u8) -> rs_operating_mode_t {
    match v {
        0 => rs_operating_mode_t::RS_MODE_MESH,
        1 => rs_operating_mode_t::RS_MODE_STA,
        2 => rs_operating_mode_t::RS_MODE_AP,
        4 => rs_operating_mode_t::RS_MODE_MESH_AP,
        _ => rs_operating_mode_t::RS_MODE_APSTA,
    }
}

#[inline(always)]
fn is_mesh_mode(mode: rs_operating_mode_t) -> bool {
    matches!(
        mode,
        rs_operating_mode_t::RS_MODE_MESH | rs_operating_mode_t::RS_MODE_MESH_AP
    )
}

#[inline(always)]
fn bw_from_u8(v: u8) -> rs_chan_bw_t {
    match v {
        1 => rs_chan_bw_t::RS_BW_40_ABOVE,
        2 => rs_chan_bw_t::RS_BW_40_BELOW,
        _ => rs_chan_bw_t::RS_BW_20,
    }
}

#[inline(always)]
fn assert_dma_internal_ptr<T>(ptr: *const T) {
    assert!(!ptr.is_null(), "DMA pointer is null");
    #[cfg(any(target_arch = "xtensa", target_os = "none"))]
    {
        let addr = ptr as usize as u32;
        assert!((addr & 0x3) == 0, "DMA pointer unaligned");
        assert!(
            (addr & DMA_SRAM_ADDR_MASK) == DMA_SRAM_ADDR_PREFIX,
            "DMA pointer not in internal SRAM"
        );
    }
}

// ---------------------------------------------------------------------------
// Hardware RX Block Ack table
// ---------------------------------------------------------------------------

/// ESP-IDF `ic_add_rx_ba` / `ic_reset_rx_ba` (`esp32s3/libnet80211.a`) always
/// programs hardware RX BA slots with `hw_win = 64` (7-bit field `[19:13]` in
/// `0x6003_3280`) and global `WIFI_MAC_BA_WIN_CFG` `max_win = 63` regardless of
/// the software reorder buffer depth, so out-of-order concurrent A-MPDU TX
/// slots never overrun the hardware scoreboard bitmap.
const HW_BA_RX_HW_WIN_SIZE: u8 = 64;
const HW_BA_RX_MAX_WIN_CFG: u32 = 63;

unsafe fn hw_ba_rx_program_slot(
    slot: u8,
    peer_mac: *const u8,
    tid: u8,
    ssn: u16,
    win_size: u8,
    if_idx: u8,
) {
    if (slot as usize) >= HW_BA_RX_HW_SLOTS || peer_mac.is_null() {
        return;
    }
    let mac = core::slice::from_raw_parts(peer_mac, 6);
    let base = WIFI_MAC_RX_BA_AGREEMENT_BASE - (slot as u32) * WIFI_MAC_RX_BA_AGREEMENT_STRIDE;
    let mac_lo = (mac[0] as u32)
        | ((mac[1] as u32) << 8)
        | ((mac[2] as u32) << 16)
        | ((mac[3] as u32) << 24);
    let mac_hi = (mac[4] as u32) | ((mac[5] as u32) << 8) | (((if_idx as u32) & 0x03) << 16);
    let ssn_win = ((ssn as u32) & 0x0fff) | (((win_size as u32) & 0x7f) << 13);
    let ctrl = 0xc000_0005u32 | (((tid as u32) & 0x0f) << 12);

    // Write 0 to base+0x00 first (matching `hal_agreement_clr_rx_ba` in
    // `esp32s3/libpp.a`) so updating an already-active `(peer_mac, tid)` slot
    // clears both bit 31 and bit 30, forcing WDEV silicon to re-latch live
    // `win_start` `[31:20]` from `ssn` `[11:0]` without disturbing other slots.
    mmio::write32(base, 0);
    mmio::write32(base + 0x08, mac_lo);
    mmio::write32(base + 0x04, mac_hi);
    mmio::write32(base + 0x0c, ssn_win);
    mmio::write32(base + 0x10, 0);
    mmio::write32(base + 0x14, 0);
    mmio::write32(base, ctrl);
}

unsafe fn hw_ba_rx_clear_slot(slot: u8) {
    if (slot as usize) >= HW_BA_RX_HW_SLOTS {
        return;
    }
    let base = WIFI_MAC_RX_BA_AGREEMENT_BASE - (slot as u32) * WIFI_MAC_RX_BA_AGREEMENT_STRIDE;
    mmio::write32(base, mmio::read32(base) & 0x7fff_ffff);
    mmio::write32(base + 0x10, 0);
    mmio::write32(base + 0x14, 0);
    mmio::write32(base, mmio::read32(base) | 0x8000_0000);
    mmio::write32(base, 0);
}

// ---------------------------------------------------------------------------
// Channel & event queue requests
// ---------------------------------------------------------------------------

fn validate_channel_bw(primary_channel: u8, bw: rs_chan_bw_t) -> bool {
    if primary_channel < 1 || primary_channel > 13 {
        return false;
    }
    match bw {
        rs_chan_bw_t::RS_BW_20 => true,
        rs_chan_bw_t::RS_BW_40_ABOVE => primary_channel <= 9,
        rs_chan_bw_t::RS_BW_40_BELOW => primary_channel >= 5,
        #[allow(unreachable_patterns)]
        _ => false,
    }
}

fn validate_channel_bw_raw(primary_channel: u8, bw_raw: u32) -> Option<rs_chan_bw_t> {
    let bw = match bw_raw {
        0 => rs_chan_bw_t::RS_BW_20,
        1 => rs_chan_bw_t::RS_BW_40_ABOVE,
        2 => rs_chan_bw_t::RS_BW_40_BELOW,
        _ => return None,
    };
    if validate_channel_bw(primary_channel, bw) {
        Some(bw)
    } else {
        None
    }
}

/// Maps `(primary_channel, bw)` to the `(rf_channel, phy_bw)` arguments
/// expected by the target PHY channel switch entry point:
/// - ESP32-S3 (`chip_v7_set_chan`, matching `chm_set_current_channel` ->
///   `set_chanfreq` in `esp32s3/libnet80211.a` and ROM `rom_bb_bss_cbw40`):
///   `RS_BW_20` -> `(primary_channel, 0)`,
///   `RS_BW_40_ABOVE` -> `(primary_channel + 2, 2)` (`+10 MHz` centre, 40 MHz lower primary),
///   `RS_BW_40_BELOW` -> `(primary_channel - 2, 3)` (`-10 MHz` centre, 40 MHz upper primary).
/// - Classic ESP32 (`chip_v7_set_chan_nomac`):
///   `RS_BW_20` -> `(primary_channel, 0)`,
///   `RS_BW_40_ABOVE` -> `(primary_channel, 1)`,
///   `RS_BW_40_BELOW` -> `(primary_channel, 0xff)` (`-1i8`).
#[inline(always)]
pub const fn phy_chan_and_bw_for_target(
    is_esp32s3: bool,
    primary_channel: u8,
    bw: rs_chan_bw_t,
) -> (u8, u8) {
    if is_esp32s3 {
        match bw {
            rs_chan_bw_t::RS_BW_40_ABOVE => (primary_channel.saturating_add(2), 2),
            rs_chan_bw_t::RS_BW_40_BELOW => (primary_channel.saturating_sub(2), 3),
            _ => (primary_channel, 0),
        }
    } else {
        match bw {
            rs_chan_bw_t::RS_BW_40_ABOVE => (primary_channel, 1),
            rs_chan_bw_t::RS_BW_40_BELOW => (primary_channel, 0xff),
            _ => (primary_channel, 0),
        }
    }
}

#[no_mangle]
pub unsafe extern "C" fn openmac_hw_change_channel_ex(primary_channel: u8, bw: u32) {
    let Some(bw) = validate_channel_bw_raw(primary_channel, bw) else {
        platform::log_msg(1, "ignoring invalid channel/bw combination");
        return;
    };
    let q = *HARDWARE_EVENT_QUEUE.get();
    if q.is_null() {
        platform::log_msg(2, "channel change requested before hardware queue init");
        return;
    }
    let msg = HardwareQueueEntry {
        entry_type: HardwareQueueEntryType::ChangeChannel,
        content: HardwareQueueContent {
            change_channel: ChangeChannelQueueEntry {
                channel: primary_channel,
                bw,
            },
        },
    };
    if !platform::queue_send_to_back(
        q,
        &msg as *const HardwareQueueEntry as *const c_void,
        platform::ms_to_ticks(50),
    ) {
        platform::log_msg(1, "queueing channel change request failed");
    }
}

#[no_mangle]
pub unsafe extern "C" fn request_channel_change(channel: u8) {
    openmac_hw_change_channel_ex(channel, rs_chan_bw_t::RS_BW_20 as u32);
}

#[no_mangle]
pub unsafe extern "C" fn request_tx_pwctrl_background() {
    let q = *HARDWARE_EVENT_QUEUE.get();
    if q.is_null() {
        return;
    }
    let msg = HardwareQueueEntry::zeroed(HardwareQueueEntryType::TxPwctrl);
    let _ = platform::queue_send_to_back(q, &msg as *const HardwareQueueEntry as *const c_void, 0);
}

unsafe fn post_coex_event(msg: &HardwareQueueEntry) {
    let q = *HARDWARE_EVENT_QUEUE.get();
    if q.is_null() {
        return;
    }
    if platform::in_isr_context() {
        let mut hptw: i32 = 0;
        let _ = platform::queue_send_from_isr(
            q,
            msg as *const HardwareQueueEntry as *const c_void,
            &mut hptw,
        );
        platform::yield_from_isr(hptw);
    } else {
        let _ = platform::queue_send_to_back(
            q,
            msg as *const HardwareQueueEntry as *const c_void,
            0,
        );
    }
}

#[no_mangle]
pub unsafe extern "C" fn request_coex_start() {
    post_coex_event(&HardwareQueueEntry::zeroed(
        HardwareQueueEntryType::CoexStart,
    ));
}

#[no_mangle]
pub unsafe extern "C" fn request_coex_schm() {
    post_coex_event(&HardwareQueueEntry::zeroed(
        HardwareQueueEntryType::CoexSchm,
    ));
}

#[no_mangle]
pub unsafe extern "C" fn request_coex_tbtt() {
    post_coex_event(&HardwareQueueEntry::zeroed(
        HardwareQueueEntryType::CoexTbtt,
    ));
}

#[no_mangle]
pub unsafe extern "C" fn request_coex_mesh_status(connected: bool) {
    let msg = HardwareQueueEntry {
        entry_type: HardwareQueueEntryType::CoexStatus,
        content: HardwareQueueContent {
            coex_status: CoexStatusQueueEntry { connected },
        },
    };
    post_coex_event(&msg);
}

#[no_mangle]
pub unsafe extern "C" fn openmac_hw_wait_ready(timeout_ms: u32) -> bool {
    let deadline_us = platform::time_us() + (timeout_ms as i64) * 1000;
    while !S_HW_READY.load(Ordering::Acquire) {
        if platform::time_us() >= deadline_us {
            return false;
        }
        platform::task_delay_ms(10);
    }
    true
}

// ---------------------------------------------------------------------------
// Operating mode & HW crypto key table
// ---------------------------------------------------------------------------

/// One-shot mirror of ESP-IDF `hal_crypto_init` (libpp.a hal_crypto.o
/// disassembly): per-interface ctrl regs <- 0x0003_0000, three engine state
/// regs <- 0, and base+0x40 |= 0x19. base+0x40 is NOT a slot mask; the
/// per-slot enable is the valid-bitmap write in `openmac_hw_crypto_set_key`.
unsafe fn hw_crypto_init_locked() {
    if S_HW_CRYPTO_INIT_DONE.load(Ordering::Relaxed) {
        return;
    }
    let base = WIFI_CRYPTO_BASE_ADDR;
    // hal_crypto_init baseline.
    mmio::write32(base + 0x00, WIFI_CRYPTO_INIT_CTRL_VAL);
    mmio::write32(base + 0x04, WIFI_CRYPTO_INIT_CTRL_VAL);
    mmio::write32(base + 0x08, 0);
    mmio::write32(base + 0x0c, 0);
    mmio::write32(base + 0x10, 0);
    // hal_crypto_enable equivalent (wDev_Insert_KeyEntry calls it after every
    // key insert). Bench-verified division of labour on ESP32-S3: WDEV does
    // NOT encrypt TX data frames from the key table (Protected frames with a
    // key-slot descriptor go out as raw passthrough — captured on the AP peer
    // as mic=0000000000000000 + plaintext payload), so the runtime software-
    // encrypts TX like ESP-IDF's net80211 ccmp_encap does. The engine enable
    // bits (0x103) arm the RX decryption path, which is what the key table
    // and valid bitmap feed. ctrl0 = STA iface, ctrl1 carries the bit-28 AP
    // form; both are written because ESP-IDF selects one by a context flag.
    mmio::write32(base + 0x00, WIFI_CRYPTO_ENABLE_CTRL_STA);
    mmio::write32(base + 0x04, WIFI_CRYPTO_ENABLE_CTRL_AP);
    let st10 = mmio::read32(base + 0x10);
    mmio::write32(base + 0x10, st10 & WIFI_CRYPTO_ENABLE_STATE10_MASK);
    let c0 = mmio::read32(base + 0x00);
    mmio::write32(base + 0x00, c0 & 0x3fff_ffff);
    let c1 = mmio::read32(base + 0x04);
    mmio::write32(base + 0x04, c1 & 0x3fff_ffff);
    let misc = mmio::read32(base + 0x40);
    mmio::write32(base + 0x40, misc | WIFI_CRYPTO_INIT_MISC_VAL);
    S_HW_CRYPTO_INIT_DONE.store(true, Ordering::Relaxed);
}

#[no_mangle]
pub unsafe extern "C" fn openmac_hw_set_operating_mode(mode: rs_operating_mode_t) {
    S_OPERATING_MODE.store(mode as u8, Ordering::Release);
    if !is_mesh_mode(mode) {
        mmio::clear_bits32(WIFI_RX_SNIFFER_CTRL, (1 << 15) | 0xe0);
    }
}

#[no_mangle]
pub extern "C" fn openmac_hw_get_operating_mode() -> rs_operating_mode_t {
    mode_from_u8(S_OPERATING_MODE.load(Ordering::Acquire))
}

#[no_mangle]
pub unsafe extern "C" fn openmac_hw_crypto_set_key(
    slot: u8,
    mac: *const u8,
    cipher: rs_key_cipher_t,
    key: *const u8,
    is_pairwise: bool,
) -> bool {
    if (slot as usize) >= HW_CRYPTO_MAX_SLOTS || mac.is_null() || key.is_null() {
        return false;
    }
    if cipher != rs_key_cipher_t::RS_KEY_CIPHER_CCMP_128 {
        return false;
    }
    // Bench-verified on ESP32-S3: while WIFI_RX_SNIFFER_CTRL bit 15 is set
    // (required for 4-addr mesh RX in RS_MODE_MESH and RS_MODE_MESH_AP),
    // hardware RX crypto leaves raw ciphertext untouched with rx_state == 0.
    // Refuse hardware keys in mesh modes so every runtime path there stays
    // on software CCMP-128.
    if is_mesh_mode(mode_from_u8(S_OPERATING_MODE.load(Ordering::Relaxed))) {
        return false;
    }
    // Hardware CCMP is gated OFF on firmware targets until the ESP32-S3
    // hardware RX decryption arming is proven on silicon. Bench evidence
    // (dual-ESP32-S3, Dec 2026):
    //  - TX: WDEV does NOT encrypt data frames from the key table. With the
    //    key table ported correctly (readback-verified at base+0xC00, valid
    //    bit set, engine ctrl initialised), hardware TX still emitted the
    //    frame as raw passthrough — the AP peer captured
    //    `mic=0000000000000000` plus a plaintext LLC/SNAP+IP payload.
    //    ESP-IDF's own net80211 software-encrypts TX (ccmp_encap ->
    //    ccmp_encrypt callback), matching the required policy: software TX.
    //  - RX: with init (0x0003_0000), the hal_crypto_enable-equivalent
    //    (0x0003_0103 / 0x1003_0103 + state-mask + bit-30 clears), the
    //    ported key table and valid bitmap all written and read back,
    //    hardware RX still did not decrypt: DHCP offers arrived as raw
    //    ciphertext with rx_state == 0, the shadow-match status heuristic
    //    reported HW_OK, and the runtime delivered ciphertext as plaintext
    //    (silent LLC-parse drops, no lease). The pure-software build leases
    //    instantly on the same bench, isolating the failure to RX arming.
    //    Unknowns left open: hal_crypto_enable's a3/a5 argument semantics,
    //    ctrl0-vs-ctrl1 selection, the 0x200 feature bit, and the
    //    base+0xC2c "using key" register.
    // Returning false here keeps every runtime path (STA TX/RX, AP RX,
    // mesh) on software CCMP-128 — the proven-good configuration. The
    // register port below stays in tree, host-tested against the
    // ESP-IDF-verified layout, for when RX arming is nailed down.
    if cfg!(target_arch = "xtensa") {
        return false;
    }

    let mac_s = core::slice::from_raw_parts(mac, 6);
    let key_s = core::slice::from_raw_parts(key, 16);

    let mac_lo = (mac_s[0] as u32)
        | ((mac_s[1] as u32) << 8)
        | ((mac_s[2] as u32) << 16)
        | ((mac_s[3] as u32) << 24);
    // ESP-IDF hal_crypto_set_key_entry ground truth (libpp.a disassembly,
    // full layout documented in regs.rs): word1 = MAC high 2 bytes |
    // cipher field << 18. The CCMP path of the ESP-IDF encoder writes no
    // other control bits for a 16-byte CCMP key (the 1<<26 marker is the
    // GCMP-256 length flag; TKIP_CCMP and GCMP256 use special forms).
    let mac_hi = (mac_s[4] as u32) | ((mac_s[5] as u32) << 8);
    let mac_hi_ctrl = mac_hi | (HW_CRYPTO_CIPHER_FIELD_CCMP_128 << 18);

    let mut key_words = [0u32; 4];
    for i in 0..4usize {
        let base = i * 4;
        key_words[i] = (key_s[base] as u32)
            | ((key_s[base + 1] as u32) << 8)
            | ((key_s[base + 2] as u32) << 16)
            | ((key_s[base + 3] as u32) << 24);
    }

    let slot_base = WIFI_CRYPTO_KEY_TABLE_BASE + (slot as u32) * WIFI_CRYPTO_KEY_SLOT_STRIDE;
    let valid_addr = WIFI_CRYPTO_BASE_ADDR + WIFI_CRYPTO_KEY_VALID_OFF;

    S_HW_CRYPTO_MUX.enter();
    hw_crypto_init_locked();
    mmio::write32(slot_base, mac_lo);
    mmio::write32(slot_base + 0x04, mac_hi_ctrl);
    mmio::write32(slot_base + 0x08, key_words[0]);
    mmio::write32(slot_base + 0x0c, key_words[1]);
    mmio::write32(slot_base + 0x10, key_words[2]);
    mmio::write32(slot_base + 0x14, key_words[3]);
    // CCMP-128 uses key words 2..5 only; zero the remaining slot words so a
    // re-used slot never carries stale GCMP-256 material.
    mmio::write32(slot_base + 0x18, 0);
    mmio::write32(slot_base + 0x1c, 0);
    mmio::write32(slot_base + 0x20, 0);
    mmio::write32(slot_base + 0x24, 0);
    // Mandatory per-slot valid bit (hal_crypto_is_key_valid reads this).
    let valid = mmio::read32(valid_addr);
    mmio::write32(valid_addr, valid | (1u32 << slot));

    let entry = &mut (*S_HW_CRYPTO_SLOTS.get())[slot as usize];
    entry.mac.copy_from_slice(mac_s);
    entry.cipher = cipher;
    entry.is_pairwise = is_pairwise;
    entry.active = true;
    *S_HW_CRYPTO_ACTIVE_MASK.get() |= 1u32 << slot;
    S_HW_CRYPTO_MUX.exit();

    for w in &mut key_words {
        ptr::write_volatile(w, 0);
    }
    true
}

/// Non-destructive silicon probe result for one hardware crypto key slot.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HwCryptoSlotProbe {
    pub slot_base: u32,
    pub orig_w0: u32,
    pub orig_w1: u32,
    pub active: bool,
    pub rw_ok: bool,
    pub gcmp128_bits: u8,
    pub gcmp256_bits: u8,
}

/// Bench experiment (CLI `crypto hwtx`): program a test key into a hardware
/// crypto key-table slot, arm the CCMP engine exactly the way the decoded
/// ESP-IDF `wDev_Insert_KeyEntry` + `hal_crypto_enable(ifx, 4, flag)` path
/// does (libpp.a disassembly), transmit one hardware-encrypted CCMP frame,
/// then disarm the engine and clear the valid bit again.
///
/// Register sequence:
/// - key-table entry at base+0xC00 (stride 0x28) + valid bit at base+0x14
/// - ctrl0/ctrl1 |= 0x8000_0000 (bit 31) when `arm_ctrl31`
/// - state10 (base+0x10) |= 0x003f_ffc0 (16-slot bitmap) when `arm_bitmap`
/// - ctrl0/ctrl1 |= 0x0000_0200 (bit 9) when `feat_bit9`
///
/// The frame carries [`RS_TX_FLAG_HW_ENCRYPT`] and `slot`. A peer without the
/// test key reports a MIC failure over a ciphertext payload when the S3 WDEV
/// really encrypts (the AP's first-failure dump shows `mic!=0` plus a
/// random-looking payload); an unarmed passthrough shows `mic=0` plus the
/// plaintext payload. The engine is armed only for the ~10 ms the test frame
/// needs to reach the air, so live software-CCMP traffic is not disturbed.
///
/// Bench-proven ESP32-S3 TX-crypto rules (Dec 2026):
/// 1. No valid key in the table: protected frames transmit with the invalid
///    PLCP key slot 0x1f (raw passthrough) — the normal software-encryption
///    configuration.
/// 2. A valid key present + protected frame + PLCP slot 0x1f: the hardware
///    rejects the frame — normal traffic collapses to ~0 Mbps. Any experiment
///    must clear the valid bit when done (this function does; `hwdisarm`
///    clears the whole bitmap).
/// 3. Valid key + valid PLCP slot + engine unarmed: raw passthrough
///    (mic=0 + plaintext observed at the AP).
/// 4. Valid key + valid PLCP slot + engine armed (ctrl bit 31 + state10
///    bitmap, the decoded `hal_crypto_enable(ifx, 4, flag)` form): the frame
///    never reaches the air (no completion, no ACK) with the key-table
///    layout openmac programs — either the entry layout is incomplete
///    (IDF's word1 carries slot/param-dependent fields beyond
///    `mac_hi | cipher << 18`) or the S3 engine does not service TX at all.
///    ESP-IDF's own net80211 software-encrypts TX (ccmp_encap), which is
///    consistent with an RX-only hardware engine.
#[no_mangle]
pub unsafe extern "C" fn openmac_hw_crypto_tx_test(
    slot: u8,
    src_mac: *const u8,
    dst_mac: *const u8,
    key: *const u8,
    pn: u32,
    arm_ctrl31: bool,
    arm_bitmap: bool,
    feat_bit9: bool,
    mode: u8,
) -> bool {
    if (slot as usize) >= HW_CRYPTO_MAX_SLOTS
        || src_mac.is_null()
        || dst_mac.is_null()
        || ((mode != 0) && key.is_null())
    {
        return false;
    }
    let base = WIFI_CRYPTO_BASE_ADDR;
    let slot_base = WIFI_CRYPTO_KEY_TABLE_BASE + (slot as u32) * WIFI_CRYPTO_KEY_SLOT_STRIDE;
    let valid_addr = base + WIFI_CRYPTO_KEY_VALID_OFF;

    S_HW_CRYPTO_MUX.enter();
    hw_crypto_init_locked();

    // mode 0: plain QoS data frame (no key, no engine arm, no protection) —
    // exercises the direct-submit path alone.
    // mode 1: Protected + CCMP header, no key programmed, no arm, no
    // HW_ENCRYPT flag (key slot stays invalid 0x1f) — the unarmed-passthrough
    // control.
    // mode 2: key programmed + engine armed + HW_ENCRYPT flag with the key
    // slot — the hardware-TX-encryption experiment.
    if mode != 0 {
        // Key-table entry, same layout as openmac_hw_crypto_set_key: w0 = MAC
        // low, w1 = MAC high | CCMP cipher field << 18, w2..w4 = key material.
        let mac_s = core::slice::from_raw_parts(src_mac, 6);
        let key_s = core::slice::from_raw_parts(key, 16);
        let mac_lo = (mac_s[0] as u32)
            | ((mac_s[1] as u32) << 8)
            | ((mac_s[2] as u32) << 16)
            | ((mac_s[3] as u32) << 24);
        let mac_hi = (mac_s[4] as u32) | ((mac_s[5] as u32) << 8);
        mmio::write32(slot_base, mac_lo);
        mmio::write32(
            slot_base + 0x04,
            mac_hi | (HW_CRYPTO_CIPHER_FIELD_CCMP_128 << 18),
        );
        for i in 0..4usize {
            let b = i * 4;
            mmio::write32(
                slot_base + 0x08 + (i as u32) * 4,
                (key_s[b] as u32)
                    | ((key_s[b + 1] as u32) << 8)
                    | ((key_s[b + 2] as u32) << 16)
                    | ((key_s[b + 3] as u32) << 24),
            );
        }
        mmio::set_bits32(valid_addr, 1u32 << slot);

        // Arm the engine the way hal_crypto_enable(ifx, 4, flag) arms CCMP
        // (mode 2 only; modes 0/1 leave the engine as initialised).
        if mode == 2 {
            if arm_ctrl31 {
                mmio::set_bits32(base + 0x00, 0x8000_0000);
                mmio::set_bits32(base + 0x04, 0x8000_0000);
            }
            if arm_bitmap {
                mmio::set_bits32(base + 0x10, 0x003f_ffc0);
            }
            if feat_bit9 {
                mmio::set_bits32(base + 0x00, 0x0000_0200);
                mmio::set_bits32(base + 0x04, 0x0000_0200);
            }
        }
    }
    S_HW_CRYPTO_MUX.exit();

    // STA -> AP QoS data frame (from_ds = 1). Modes 1/2 go through
    // write_hw_ccmp_tx_frame, which forces Protected = 1, inserts the CCMP
    // header and reserves 8 zero MIC bytes for the engine. The frame is
    // written straight into a pool-allocated smart frame: the TX completion
    // path recycles it through c_recycle_tx_smart_frame, which aborts on
    // pointers outside the pool.
    let smart = platform::rs_get_smart_frame(320);
    if smart.is_null() {
        return false;
    }
    let s = &mut *smart;
    let src6: [u8; 6] = ptr::read_unaligned(src_mac as *const [u8; 6]);
    let dst6: [u8; 6] = ptr::read_unaligned(dst_mac as *const [u8; 6]);
    let plain = [0x41u8; 200];
    let out = core::slice::from_raw_parts_mut(s.payload, s.payload_size);
    let frame_len = if mode == 0 {
        let hdr = MacHeader::data_3addr(Some(0), false, true, dst6, src6, dst6, 1);
        let mut w = rust_crate::frame::BufWriter::new(out);
        if hdr.write(&mut w).is_err() || w.write_bytes(&plain).is_err() {
            return false;
        }
        w.written().len()
    } else {
        let hdr = MacHeader::data_3addr(Some(0), false, true, dst6, src6, dst6, 1);
        match write_hw_ccmp_tx_frame(out, &hdr, pn as u64, 0, &plain) {
            Ok(n) => n,
            Err(_) => return false,
        }
    };
    // Reserve the 4-byte hardware FCS exactly like populate_smart_frame:
    // payload_length must include the FCS space or the peer's hardware drops
    // the frame on the FCS check before any RX indication.
    ptr::write_bytes(s.payload.add(frame_len), 0, 4);
    s.payload_length = frame_len + 4;
    s.rate = 0x1f;
    s.flags = if mode == 2 { RS_TX_FLAG_HW_ENCRYPT as u8 } else { 0 };
    s.crypto_key_slot = if mode == 2 { slot } else { 0 };
    s.tid = 0;
    s.tx_retries_limit = 3;
    s.tx_ctx = ptr::null_mut();
    let ok = transmit_80211_frame(smart);

    if mode != 0 {
        // Let the frame reach the air before disarming the engine, then make
        // the experiment self-cleaning: a residual valid key bit makes the
        // hardware reject every later protected frame whose PLCP key slot is
        // the invalid 0x1f (bench-proven: normal software-encrypted traffic
        // collapses to ~0 Mbps while a valid key sits in the table), so the
        // valid bit must not outlive the test.
        if mode == 2 {
            platform::task_delay_ms(10);
        }
        S_HW_CRYPTO_MUX.enter();
        if mode == 2 {
            if arm_ctrl31 {
                mmio::clear_bits32(base + 0x00, 0x8000_0000);
                mmio::clear_bits32(base + 0x04, 0x8000_0000);
            }
            if arm_bitmap {
                mmio::clear_bits32(base + 0x10, 0x003f_ffc0);
            }
            if feat_bit9 {
                mmio::clear_bits32(base + 0x00, 0x0000_0200);
                mmio::clear_bits32(base + 0x04, 0x0000_0200);
            }
        }
        mmio::clear_bits32(valid_addr, 1u32 << slot);
        S_HW_CRYPTO_MUX.exit();
    }
    ok
}

/// Disarms the CCMP engine and clears the whole key-valid bitmap (CLI
/// `crypto hwdisarm`). Clearing the valid bitmap matters beyond tidiness:
/// while any key slot is valid, the hardware rejects protected frames whose
/// PLCP key slot is the invalid 0x1f, which collapses normal software-
/// encrypted traffic to ~0 Mbps (bench-proven on ESP32-S3). Key-table
/// entry bytes stay behind but are inert without their valid bit.
#[no_mangle]
pub unsafe extern "C" fn openmac_hw_crypto_disarm() {
    let base = WIFI_CRYPTO_BASE_ADDR;
    S_HW_CRYPTO_MUX.enter();
    mmio::clear_bits32(base + 0x00, 0x8000_0000 | 0x0000_0200);
    mmio::clear_bits32(base + 0x04, 0x8000_0000 | 0x0000_0200);
    mmio::clear_bits32(base + 0x10, 0x003f_ffc0);
    mmio::write32(base + 0x14, 0);
    S_HW_CRYPTO_MUX.exit();
}

/// Non-destructively probes a hardware crypto key slot (`0..=31`).
///
/// Active slots are reported read-only and never overwritten. Inactive slots save
/// all 8 words, write a sentinel with enable bit `0`, read back key/cipher bits,
/// and restore the original 8 words before releasing `S_HW_CRYPTO_MUX`.
#[no_mangle]
pub unsafe extern "C" fn openmac_hw_crypto_probe_slot(
    slot: u8,
    out: *mut HwCryptoSlotProbe,
) -> bool {
    if slot >= 32 || out.is_null() {
        return false;
    }
    let slot_base = WIFI_CRYPTO_KEY_TABLE_BASE + (slot as u32) * WIFI_CRYPTO_KEY_SLOT_STRIDE;

    S_HW_CRYPTO_MUX.enter();
    let active = (*S_HW_CRYPTO_ACTIVE_MASK.get() & (1u32 << slot)) != 0;
    let mut saved = [0u32; 8];
    for (i, word) in saved.iter_mut().enumerate() {
        *word = mmio::read32(slot_base + (i as u32) * 4);
    }
    let mut res = HwCryptoSlotProbe {
        slot_base,
        orig_w0: saved[0],
        orig_w1: saved[1],
        active,
        rw_ok: false,
        gcmp128_bits: 0,
        gcmp256_bits: 0,
    };
    if !active {
        let sent_w0 = 0xA55A_0000u32 | (slot as u32);
        let sent_w2 = 0x5AA5_1234u32;
        mmio::write32(slot_base, sent_w0);
        mmio::write32(slot_base + 0x08, sent_w2);
        let rb_w0 = mmio::read32(slot_base);
        let rb_w2 = mmio::read32(slot_base + 0x08);
        res.rw_ok = rb_w0 == sent_w0 && rb_w2 == sent_w2;

        mmio::write32(slot_base + 0x04, 5u32 << 16);
        res.gcmp128_bits = ((mmio::read32(slot_base + 0x04) >> 16) & 0x7) as u8;
        mmio::write32(slot_base + 0x04, 6u32 << 16);
        res.gcmp256_bits = ((mmio::read32(slot_base + 0x04) >> 16) & 0x7) as u8;

        for (i, &word) in saved.iter().enumerate() {
            mmio::write32(slot_base + (i as u32) * 4, word);
        }
    }
    S_HW_CRYPTO_MUX.exit();

    ptr::write(out, res);
    true
}

#[no_mangle]
pub unsafe extern "C" fn openmac_hw_crypto_clear_key(slot: u8) {
    if (slot as usize) >= HW_CRYPTO_MAX_SLOTS {
        return;
    }
    let slot_base = WIFI_CRYPTO_KEY_TABLE_BASE + (slot as u32) * WIFI_CRYPTO_KEY_SLOT_STRIDE;
    let valid_addr = WIFI_CRYPTO_BASE_ADDR + WIFI_CRYPTO_KEY_VALID_OFF;

    S_HW_CRYPTO_MUX.enter();
    let mut off = 0u32;
    while off < WIFI_CRYPTO_KEY_SLOT_STRIDE {
        mmio::write32(slot_base + off, 0);
        off += 4;
    }
    let valid = mmio::read32(valid_addr);
    mmio::write32(valid_addr, valid & !(1u32 << slot));
    (*S_HW_CRYPTO_SLOTS.get())[slot as usize] = HwCryptoSlotEntry::zeroed();
    *S_HW_CRYPTO_ACTIVE_MASK.get() &= !(1u32 << slot);
    S_HW_CRYPTO_MUX.exit();
}

#[no_mangle]
pub unsafe extern "C" fn openmac_hw_dma_get_hw_crypto_status(
    item: *const dma_list_item,
) -> rs_rx_hw_crypto_status_t {
    if item.is_null() || (*item).packet.is_null() {
        return rs_rx_hw_crypto_status_t::RS_RX_CRYPTO_NONE;
    }
    let pkt = &*(*item).packet;
    if pkt.rx_ctrl.sig_len() < 24 {
        return rs_rx_hw_crypto_status_t::RS_RX_CRYPTO_NONE;
    }

    let pl = pkt.payload.as_ptr();
    let fc0 = *pl;
    let fc1 = *pl.add(1);
    if (fc1 & 0x40) == 0 {
        return rs_rx_hw_crypto_status_t::RS_RX_CRYPTO_NONE;
    }

    let rx_state = pkt.rx_ctrl.rx_state() as u8;
    let ftype = (fc0 >> 2) & 0x03;
    let is_mc = (*pl.add(4) & 0x01) != 0;
    let is_4addr = (fc1 & 0x03) == 0x03;

    // 4-address mesh frames, non-data frames, and multicast/broadcast frames are
    // handled in software CCMP-128. Return NONE before inspecting rx_state so
    // they never trigger spurious HW_KEY_MISS / HW_MIC_ERR drops.
    if is_4addr || ftype != 2 || is_mc {
        return rs_rx_hw_crypto_status_t::RS_RX_CRYPTO_NONE;
    }

    if rx_state == 0 {
        if is_mesh_mode(openmac_hw_get_operating_mode()) {
            return rs_rx_hw_crypto_status_t::RS_RX_CRYPTO_NONE;
        }
        let ta = core::slice::from_raw_parts(pl.add(10), 6);
        let mut hw_key_matched = false;
        S_HW_CRYPTO_MUX.enter();
        if *S_HW_CRYPTO_ACTIVE_MASK.get() != 0 {
            let slots = &*S_HW_CRYPTO_SLOTS.get();
            for s in slots.iter() {
                if s.active && s.is_pairwise && s.mac == ta {
                    hw_key_matched = true;
                    break;
                }
            }
        }
        S_HW_CRYPTO_MUX.exit();
        return if hw_key_matched {
            rs_rx_hw_crypto_status_t::RS_RX_CRYPTO_HW_OK
        } else {
            rs_rx_hw_crypto_status_t::RS_RX_CRYPTO_NONE
        };
    }

    if rx_state == 0x40 || rx_state == 0x44 || rx_state == 0x05 || rx_state == 0x10 {
        return rs_rx_hw_crypto_status_t::RS_RX_CRYPTO_HW_KEY_MISS;
    }

    rs_rx_hw_crypto_status_t::RS_RX_CRYPTO_HW_MIC_ERR
}

// ---------------------------------------------------------------------------
// Hardware RX Block Ack setup / teardown
// ---------------------------------------------------------------------------

#[no_mangle]
pub unsafe extern "C" fn openmac_hw_ba_rx_setup_vif(
    peer_mac: *const u8,
    tid: u8,
    ssn: u16,
    win_size: u8,
    if_idx: u8,
) -> bool {
    if peer_mac.is_null() || tid >= 8 || win_size == 0 || win_size > 64 {
        return false;
    }
    let peer = core::slice::from_raw_parts(peer_mac, 6);
    let vif = if_idx & 0x03;

    let mut stored = false;
    let mut hw_slot: Option<usize> = None;

    S_BA_RX_MUX.enter();
    let sessions = &mut *S_BA_RX_SESSIONS.get();
    let mut free_idx: Option<usize> = None;
    for (i, s) in sessions.iter_mut().enumerate() {
        if s.active && s.tid == tid && s.peer_mac == peer {
            s.ssn = ssn & 0x0fff;
            s.win_size = win_size;
            s.if_idx = vif;
            stored = true;
            hw_slot = Some(i);
            break;
        }
        if !s.active && free_idx.is_none() {
            free_idx = Some(i);
        }
    }
    if !stored {
        if let Some(idx) = free_idx {
            let s = &mut sessions[idx];
            s.peer_mac.copy_from_slice(peer);
            s.tid = tid;
            s.ssn = ssn & 0x0fff;
            s.win_size = win_size;
            s.if_idx = vif;
            s.active = true;
            *S_BA_RX_ACTIVE_COUNT.get() += 1;
            stored = true;
            hw_slot = Some(idx);
        }
    }

    if stored {
        if let Some(slot) = hw_slot {
            if slot < HW_BA_RX_HW_SLOTS {
                hw_ba_rx_program_slot(
                    slot as u8,
                    peer_mac,
                    tid,
                    ssn & 0x0fff,
                    HW_BA_RX_HW_WIN_SIZE,
                    vif,
                );
            }
        }
        mmio::set_bits32(WIFI_MAC_RX_AGG_CTRL, 1 << 27);
        let win_cfg = (mmio::read32(WIFI_MAC_BA_WIN_CFG) & !(0x3f << 8))
            | (HW_BA_RX_MAX_WIN_CFG << 8)
            | 126;
        mmio::write32(WIFI_MAC_BA_WIN_CFG, win_cfg);
    }
    S_BA_RX_MUX.exit();

    stored
}

#[no_mangle]
pub unsafe extern "C" fn openmac_hw_ba_rx_setup(
    peer_mac: *const u8,
    tid: u8,
    ssn: u16,
    win_size: u8,
) -> bool {
    openmac_hw_ba_rx_setup_vif(
        peer_mac,
        tid,
        ssn,
        win_size,
        S_RX_BA_IF_IDX.load(Ordering::Relaxed),
    )
}

unsafe fn sync_hw_ba_rx_agg_ctrl_locked() {
    if *S_BA_RX_ACTIVE_COUNT.get() == 0 {
        mmio::clear_bits32(WIFI_MAC_RX_AGG_CTRL, 1 << 27);
    } else {
        let sessions = &*S_BA_RX_SESSIONS.get();
        for (i, s) in sessions.iter().enumerate().take(HW_BA_RX_HW_SLOTS) {
            if s.active {
                hw_ba_rx_program_slot(
                    i as u8,
                    s.peer_mac.as_ptr(),
                    s.tid,
                    s.ssn & 0x0fff,
                    HW_BA_RX_HW_WIN_SIZE,
                    s.if_idx & 0x03,
                );
            } else {
                hw_ba_rx_clear_slot(i as u8);
            }
        }
        mmio::set_bits32(WIFI_MAC_RX_AGG_CTRL, 1 << 27);
        let win_cfg = (mmio::read32(WIFI_MAC_BA_WIN_CFG) & !(0x3f << 8))
            | (HW_BA_RX_MAX_WIN_CFG << 8)
            | 126;
        mmio::write32(WIFI_MAC_BA_WIN_CFG, win_cfg);
    }
}

#[no_mangle]
pub unsafe extern "C" fn openmac_hw_ba_rx_teardown(peer_mac: *const u8, tid: u8) {
    if peer_mac.is_null() || tid >= 8 {
        return;
    }
    let peer = core::slice::from_raw_parts(peer_mac, 6);

    S_BA_RX_MUX.enter();
    let sessions = &mut *S_BA_RX_SESSIONS.get();
    for (i, s) in sessions.iter_mut().enumerate() {
        if s.active && s.tid == tid && s.peer_mac == peer {
            if i < HW_BA_RX_HW_SLOTS {
                hw_ba_rx_clear_slot(i as u8);
            }
            *s = HwBaRxSession::zeroed();
            let cnt = &mut *S_BA_RX_ACTIVE_COUNT.get();
            if *cnt > 0 {
                *cnt -= 1;
            }
            break;
        }
    }
    if *S_BA_RX_ACTIVE_COUNT.get() == 0 {
        mmio::clear_bits32(WIFI_MAC_RX_AGG_CTRL, 1 << 27);
    }
    S_BA_RX_MUX.exit();
}

// ---------------------------------------------------------------------------
// TX DMA slot programming, A-MPDU staging, & completion/reclaim
// ---------------------------------------------------------------------------

unsafe fn ensure_tx_ampdu_stage_allocated() {
    if !IS_ESP32S3 || S_AMPDU_STAGE_INITED.load(Ordering::Acquire) {
        return;
    }
    TX_SLOTS_MUX.enter();
    if !S_AMPDU_STAGE_INITED.load(Ordering::Relaxed) {
        const AMPDU_STAGE_MIN_DMA_HEADROOM: usize = 16 * 1024;
        let stage = &mut *S_AMPDU_STAGE.get();
        for s in 0..TX_SLOT_CNT {
            for i in 0..AMPDU_MAX_SUBFRAMES {
                if stage[s][i].is_null() {
                    if platform::dma_free_bytes()
                        < AMPDU_STAGE_MIN_DMA_HEADROOM.saturating_add(AMPDU_STAGE_BUF_SIZE)
                    {
                        break;
                    }
                    stage[s][i] = platform::dma_malloc(AMPDU_STAGE_BUF_SIZE);
                }
            }
        }
        S_AMPDU_STAGE_INITED.store(true, Ordering::Release);
    }
    TX_SLOTS_MUX.exit();
}

#[inline(always)]
unsafe fn tx_dma_memory_barrier() {
    core::sync::atomic::fence(Ordering::SeqCst);
    #[cfg(target_arch = "xtensa")]
    core::arch::asm!("memw", options(nostack, preserves_flags));
}

#[inline(always)]
unsafe fn clear_tx_complete_w1c(bits: u32) {
    mmio::write32(WIFI_TXQ_CLR_STATE_COMPLETE, bits);
    #[cfg(not(any(target_arch = "xtensa", target_os = "none")))]
    mmio::clear_bits32(WIFI_TXQ_GET_STATE_COMPLETE, bits);
}

#[inline(always)]
unsafe fn clear_tx_error_w1c(bits: u32) {
    mmio::write32(WIFI_TXQ_CLR_STATE_ERROR, bits);
    #[cfg(not(any(target_arch = "xtensa", target_os = "none")))]
    mmio::clear_bits32(WIFI_TXQ_GET_STATE_ERROR, bits);
}

#[inline(always)]
unsafe fn clear_dma_int_w1c(bits: u32) {
    mmio::write32(WIFI_DMA_INT_CLR, bits);
    #[cfg(not(any(target_arch = "xtensa", target_os = "none")))]
    mmio::clear_bits32(WIFI_DMA_INT_STATUS, bits);
}

#[inline(always)]
unsafe fn is_high_priority_tx_frame(frame: &rs_smart_frame_t, count: u8, flags: u8) -> bool {
    if count != 1 || (flags & (RS_TX_FLAG_AMPDU as u8)) != 0 || frame.payload_length < 2 {
        return false;
    }
    let fc0 = *frame.payload;
    let ftype = (fc0 >> 2) & 0x03;
    // Management (beacons, auth, assoc, action) and Control (BAR, BA) frames.
    if ftype == 0 || ftype == 1 {
        return true;
    }
    if ftype == 2 {
        // Unencrypted LLC/SNAP EAPOL (EtherType 0x888E) in 3-addr non-QoS or QoS frames.
        let has_qos = (fc0 & 0x80) != 0;
        let llc_off = if has_qos { 26 } else { 24 };
        if frame.payload_length >= llc_off + 8 {
            let llc = core::slice::from_raw_parts(frame.payload.add(llc_off), 8);
            if llc == [0xaa, 0xaa, 0x03, 0x00, 0x00, 0x00, 0x88, 0x8e] {
                return true;
            }
        }
        // PTK-encrypted EAPOL (e.g. Group Key M2): single unicast data frame without
        // REPORT_STATUS or NO_ACK flags.
        if (flags & ((RS_TX_FLAG_REPORT_STATUS | RS_TX_FLAG_NO_ACK) as u8)) == 0 {
            return true;
        }
    }
    false
}

#[inline(always)]
unsafe fn single_control_subtype(f0: &rs_smart_frame_t, count: usize) -> Option<u8> {
    if count == 1 && !f0.payload.is_null() && f0.payload_length >= 2 {
        let fc0 = *f0.payload;
        if (fc0 & 0x0c) == 0x04 {
            return Some((fc0 >> 4) & 0x0f);
        }
    }
    None
}

unsafe fn program_tx_slot_hw(slot: u32, backoff_slots: u32) {
    let sl = &mut (*TX_SLOTS.get())[slot as usize];
    let count = sl.frame_count as usize;
    let mut rate = sl.rate;
    let ctrl_stype = if count == 1 && !sl.frames[0].is_null() {
        single_control_subtype(&*sl.frames[0], count)
    } else {
        None
    };
    if let Some(stype) = ctrl_stype {
        sl.flags &= !(RS_TX_FLAG_AMPDU as u8);
        match stype {
            0x9 | 0xc | 0xd | 0xe | 0xf => {
                sl.flags |= RS_TX_FLAG_NO_ACK as u8;
                sl.retries_limit = 1;
            }
            0x8 | 0xa => {
                sl.flags &= !(RS_TX_FLAG_NO_ACK as u8);
            }
            _ => {}
        }
    }
    let flags = sl.flags;
    let crypto_key_slot = sl.crypto_key_slot;

    let mut is_ampdu =
        ctrl_stype.is_none() && (((flags & (RS_TX_FLAG_AMPDU as u8)) != 0) || (count > 1));
    if count == 1 && sl.retries_done > 0 && (flags & (RS_TX_FLAG_AMPDU as u8)) != 0 {
        is_ampdu = false;
    }
    if is_ampdu && rate < 0x10 {
        rate = 0x10;
        sl.rate = rate;
        if sl.retries_done == 0 {
            sl.orig_rate = rate;
        }
    }

    let is_ht: u32 = if (0x10..=0x1f).contains(&rate) { 1 } else { 0 };
    let is_short_gi: u32 = if (0x18..=0x1f).contains(&rate) { 1 } else { 0 };
    let mcs = rate & 0x07;
    let is_ht40: u32 = if is_ht != 0 && (flags & (RS_TX_FLAG_HT40 as u8)) != 0 {
        1
    } else {
        0
    };
    // Use invalid slot 0x1f when HW encryption is disabled so software-encrypted
    // frames with FC.Protected=1 never collide with an active pairwise key in slot 0.
    let hw_key_slot: u32 = if (flags & (RS_TX_FLAG_HW_ENCRYPT as u8)) != 0
        && (crypto_key_slot as usize) < HW_CRYPTO_MAX_SLOTS
    {
        crypto_key_slot as u32
    } else {
        0x1f
    };
    let no_ack = (flags & (RS_TX_FLAG_NO_ACK as u8)) != 0;
    sl.last_tx_was_ampdu = is_ampdu && is_ht != 0;

    let mut total_len: u32 = 0;
    for i in 0..count {
        total_len += (*sl.frames[i]).payload_length as u32;
    }

    let hdr_len: u16 = if IS_ESP32S3 { 8 } else { 4 };

    if is_ampdu && is_ht != 0 {
        let stage = &*S_AMPDU_STAGE.get();
        let mut can_stage = true;
        for i in 0..count {
            let f = &*sl.frames[i];
            if stage[slot as usize][i].is_null()
                || (f.payload_length + hdr_len as usize) > AMPDU_STAGE_BUF_SIZE
            {
                can_stage = false;
                break;
            }
        }
        if can_stage {
            sl.dma_desc_count = count as u8;
            for i in 0..count {
                let f = &*sl.frames[i];
                let buf = stage[slot as usize][i];
                let next_ptr = if (i + 1) < count {
                    &mut sl.dma[i + 1] as *mut dma_list_item
                } else {
                    ptr::null_mut()
                };
                let tx_item = &mut sl.dma[i];
                assert_dma_internal_ptr(tx_item);
                assert_dma_internal_ptr(buf);

                let hdr0: u32 = if IS_ESP32S3 {
                    (f.payload_length as u32) & 0x3fff
                } else {
                    (f.payload_length as u32) & 0xfff
                };
                ptr::write_bytes(buf, 0, hdr_len as usize);
                ptr::copy_nonoverlapping(hdr0.to_le_bytes().as_ptr(), buf, 4);
                ptr::copy_nonoverlapping(f.payload, buf.add(hdr_len as usize), f.payload_length);

                ptr::write_bytes(tx_item, 0, 1);
                tx_item.set_owner(1);
                tx_item.set_has_data(if (i + 1) == count { 1 } else { 0 });
                tx_item.set__unknown(0x20);
                let len = hdr_len + (f.payload_length as u16);
                tx_item.set_length(len);
                tx_item.set_size(AMPDU_STAGE_BUF_SIZE.min(4095) as u16);
                tx_item.packet = buf as *mut wifi_promiscuous_pkt_openmac_t;
                tx_item.next = next_ptr;
            }
        } else {
            sl.dma_desc_count = (count * 2) as u8;
            for i in 0..count {
                let f = &*sl.frames[i];
                let hdr_ptr = sl.ampdu_hdr[i].as_mut_ptr();
                assert_dma_internal_ptr(hdr_ptr);
                sl.ampdu_hdr[i][0] = if IS_ESP32S3 {
                    (f.payload_length as u32) & 0x3fff
                } else {
                    (f.payload_length as u32) & 0xfff
                };
                sl.ampdu_hdr[i][1] = 0;

                let pay_ptr = &mut sl.dma[i * 2 + 1] as *mut dma_list_item;
                let next_hdr = if (i + 1) < count {
                    &mut sl.dma[(i + 1) * 2] as *mut dma_list_item
                } else {
                    ptr::null_mut()
                };

                {
                    let hdr_item = &mut sl.dma[i * 2];
                    assert_dma_internal_ptr(hdr_item);
                    ptr::write_bytes(hdr_item, 0, 1);
                    hdr_item.set_owner(1);
                    hdr_item.set_has_data(0);
                    hdr_item.set__unknown(0x20);
                    hdr_item.set_length(hdr_len);
                    hdr_item.set_size(hdr_len);
                    hdr_item.packet = hdr_ptr as *mut wifi_promiscuous_pkt_openmac_t;
                    hdr_item.next = pay_ptr;
                }
                {
                    let pay_item = &mut sl.dma[i * 2 + 1];
                    assert_dma_internal_ptr(pay_item);
                    ptr::write_bytes(pay_item, 0, 1);
                    pay_item.set_owner(1);
                    pay_item.set_has_data(if (i + 1) == count { 1 } else { 0 });
                    pay_item.set_length(f.payload_length as u16);
                    pay_item.set_size(f.payload_size.min(4095) as u16);
                    pay_item.packet = f.payload as *mut wifi_promiscuous_pkt_openmac_t;
                    pay_item.next = next_hdr;
                }
            }
        }
    } else {
        sl.dma_desc_count = count as u8;
        for i in 0..count {
            let f = &*sl.frames[i];
            let next_ptr = if (i + 1) < count {
                &mut sl.dma[i + 1] as *mut dma_list_item
            } else {
                ptr::null_mut()
            };
            let tx_item = &mut sl.dma[i];
            assert_dma_internal_ptr(tx_item);

            ptr::write_bytes(tx_item, 0, 1);
            tx_item.set_owner(1);
            tx_item.set_has_data(if (i + 1) == count { 1 } else { 0 });
            tx_item.set_length(f.payload_length as u16);
            tx_item.set_size(f.payload_size.min(4095) as u16);
            tx_item.packet = f.payload as *mut wifi_promiscuous_pkt_openmac_t;
            tx_item.next = next_ptr;
        }
    }

    let head_item = &sl.dma[0] as *const dma_list_item;

    let mut plcp_total_len = total_len;
    if is_ampdu && is_ht != 0 {
        let mut ampdu_len: u32 = 0;
        for i in 0..count {
            ampdu_len += 4 + ((*sl.frames[i]).payload_length as u32);
            if (i + 1) < count {
                ampdu_len = (ampdu_len + 3) & !3;
            }
        }
        plcp_total_len = ampdu_len;
    }

    let ack_wait_bit = match ctrl_stype {
        Some(0x9 | 0xc | 0xd | 0xe | 0xf) => 0,
        // `ppFillAMPDUBar` + `mac_tx_set_plcp0` (`esp32s3/libpp.a`): Compressed BAR
        // (`0x84`) sets `BA_WAIT` (`1 << 25`) while keeping `PLCP2` / `HT-SIG` non-AMPDU.
        Some(0x8) => MAC_TX_PLCP0_BA_WAIT_BIT,
        Some(0xa) => MAC_TX_PLCP0_ACK_WAIT_BIT,
        _ => {
            if no_ack {
                0
            } else if is_ampdu {
                MAC_TX_PLCP0_BA_WAIT_BIT
            } else {
                MAC_TX_PLCP0_ACK_WAIT_BIT
            }
        }
    };

    mmio::write32(
        tx_plcp0_addr(slot),
        ((head_item as usize as u32) & 0x000f_ffff)
            | 0x0020_0000
            | (if is_ht == 0 { 0x0040_0000 } else { 0 })
            | ack_wait_bit,
    );

    let plcp1_len = plcp_total_len & 0xfff;
    let plcp1_base = plcp1_len
        | ((rate & 0x1f) << 12)
        | ((hw_key_slot & 0x1f) << 17)
        | ((is_ht & 0x1) << 25);
    if IS_ESP32S3 {
        mmio::write32(tx_plcp1_addr(slot), plcp1_base);
        // Preserve Coex PTI bits [31:4] in PLCP2 while updating A-MPDU mode in [3:0].
        mmio::rmw32(
            tx_plcp2_addr(slot),
            0x0f,
            if is_ampdu && is_ht != 0 { 1 } else { 0 },
        );
        let rate_class: u32 = if rate <= 0x1f {
            if rate >= 0x10 {
                if mcs < 3 { 11 } else { 9 }
            } else if rate < 8 {
                rate
            } else {
                11
            }
        } else {
            0
        };
        let pti = mmio::read32(tx_pti_addr(slot));
        mmio::write32(
            tx_pti_addr(slot),
            (pti & 0xff3f_c020) | ((rate_class & 0xff) << 6) | 0x20 | (1 << 22),
        );
    } else {
        mmio::write32(tx_plcp1_addr(slot), 0x1000_0000 | plcp1_base);
        mmio::write32(
            tx_plcp2_addr(slot),
            (if is_ampdu && is_ht != 0 { 0x10 } else { 0 }) | 0x20,
        );
    }

    // Protect the 16 us SIFS + 44 us ACK window (60 us) against hidden/3-node
    // single-channel collisions on unicast non-AMPDU frames. Control frames
    // ((fc0 & 0x0c) == 0x04, e.g. PS-Poll carrying AID in bytes [2..4]) never
    // have their header bytes modified, and IEEE 802.11 CCMP AAD excludes
    // Duration/ID so updating [2..4] on software-encrypted MPDUs preserves MIC.
    let nav_us: u32 = if !no_ack && !sl.last_tx_was_ampdu && count == 1 {
        60
    } else {
        0
    };
    if nav_us != 0 && !sl.frames[0].is_null() {
        let f0 = &*sl.frames[0];
        if !f0.payload.is_null() && f0.payload_length >= 4 {
            let fc0 = *f0.payload;
            if (fc0 & 0x0c) != 0x04 && *f0.payload.add(2) == 0 && *f0.payload.add(3) == 0 {
                let nav_le = (nav_us as u16).to_le_bytes();
                *f0.payload.add(2) = nav_le[0];
                *f0.payload.add(3) = nav_le[1];
            }
        }
    }
    let duration_id = if !sl.frames[0].is_null() {
        let f0 = &*sl.frames[0];
        if !f0.payload.is_null() && f0.payload_length >= 4 {
            u16::from_le_bytes([*f0.payload.add(2), *f0.payload.add(3)]) as u32
        } else {
            0
        }
    } else {
        0
    };
    // ESP-IDF writes the 802.11 Duration/ID value into both halfwords of this
    // register. Keep PS-Poll AIDs and existing NAV values intact; the 60 us
    // fallback above only fills an otherwise-zero unicast duration.
    mmio::write32(tx_duration_addr(slot), duration_id | (duration_id << 16));

    if IS_ESP32S3 {
        mmio::write32(
            tx_ht_unknown_addr(slot),
            (plcp_total_len & 0x7_ffff)
                | (if is_ampdu && count > 1 { 2 << 22 } else { 1 << 22 })
                | ((rate & 0x7) << 28),
        );
    }

    if is_ht != 0 {
        let ht_len = plcp_total_len.min(0xffff);
        let ht_sig = mcs
            | (is_ht40 << 7)
            | ((ht_len & 0xffff) << 8)
            | (1 << 24)
            | (1 << 25)
            | (1 << 26)
            | ((if is_ampdu { 1 } else { 0 }) << 27)
            | (is_short_gi << 31);
        mmio::write32(tx_ht_sig_addr(slot), ht_sig);
        if !IS_ESP32S3 {
            mmio::write32(
                tx_ht_unknown_addr(slot),
                (ht_len & 0xffff) | (if is_ampdu && count > 1 { 0x0009_0000 } else { 0x0005_0000 }),
            );
        }
    }

    let mut tx_cfg = mmio::read32(tx_config_addr(slot));
    tx_cfg &= 0xf000_0000;
    tx_cfg |= WIFI_TX_CONFIG_TX_EN_BIT
        | ((backoff_slots & 0x3ff) << WIFI_TX_CONFIG_BACKOFF_SHIFT)
        | WIFI_TX_CONFIG_DEFAULT_TIMEOUT;
    mmio::write32(tx_config_addr(slot), tx_cfg);
}

#[inline(always)]
unsafe fn try_alloc_tx_slot(
    slot_start: usize,
    frames: *const *mut rs_smart_frame_t,
    count: u8,
    peer_mac: [u8; 6],
    rate: u32,
    flags: u8,
    crypto_key_slot: u8,
    retries_limit: u8,
    tx_ctx: *mut c_void,
) -> Option<usize> {
    let mut allocated = None;
    TX_SLOTS_MUX.enter();
    if !S_TX_PAUSED.load(Ordering::Acquire) {
        let slots = &mut *TX_SLOTS.get();
        for i in slot_start..TX_SLOT_CNT {
            if !slots[i].in_use {
                slots[i].in_use = true;
                slots[i].frame_count = count;
                for k in 0..AMPDU_MAX_SUBFRAMES {
                    slots[i].frames[k] = if k < (count as usize) {
                        *frames.add(k)
                    } else {
                        ptr::null_mut()
                    };
                }
                slots[i].peer_mac = peer_mac;
                slots[i].rate = rate;
                slots[i].orig_rate = rate;
                slots[i].flags = flags;
                slots[i].crypto_key_slot = crypto_key_slot;
                slots[i].retries_limit = retries_limit;
                slots[i].retries_done = 0;
                slots[i].pre_air_rearms = 0;
                slots[i].report_status = (flags & (RS_TX_FLAG_REPORT_STATUS as u8)) != 0;
                slots[i].tx_ctx = tx_ctx;
                slots[i].tx_start_us = platform::time_us();
                slots[i].coex_req_event = 0;
                slots[i].dma_desc_count = 0;
                slots[i].last_tx_was_ampdu = false;
                slots[i].hw_armed = false;
                clear_tx_error_w1c(tx_slot_err_mask(i as u32));
                clear_tx_complete_w1c(1u32 << (i as u32));
                allocated = Some(i);
                break;
            }
        }
    }
    TX_SLOTS_MUX.exit();
    allocated
}

unsafe fn submit_tx_frames(
    frames: *const *mut rs_smart_frame_t,
    count: u8,
    rate: u32,
    flags: u8,
    crypto_key_slot: u8,
    _tid: u8,
    raw_retries_limit: u8,
    tx_ctx: *mut c_void,
) -> bool {
    if frames.is_null() || count == 0 || (count as usize) > AMPDU_MAX_SUBFRAMES {
        TX_SUBMIT_FAIL_COUNT.fetch_add(1, Ordering::Relaxed);
        return false;
    }

    for i in 0..(count as usize) {
        let f = *frames.add(i);
        if f.is_null()
            || (*f).payload.is_null()
            || (*f).payload_length == 0
            || (*f).payload_length > (*f).payload_size
            || (*f).payload_length > 4063
        {
            TX_SUBMIT_FAIL_COUNT.fetch_add(1, Ordering::Relaxed);
            return false;
        }
        assert_dma_internal_ptr((*f).payload);
    }

    let mut retries_limit = if raw_retries_limit != 0 {
        raw_retries_limit
    } else {
        HW_DEFAULT_TX_RETRIES
    };
    if retries_limit > HW_MAX_TX_RETRIES {
        retries_limit = HW_MAX_TX_RETRIES;
    }

    let mut peer_mac = [0u8; 6];
    let f0 = &**frames;
    if f0.payload_length >= 10 {
        ptr::copy_nonoverlapping(f0.payload.add(4), peer_mac.as_mut_ptr(), 6);
    }

    let mut flags = flags;
    if let Some(stype) = single_control_subtype(f0, count as usize) {
        flags &= !(RS_TX_FLAG_AMPDU as u8);
        match stype {
            // BlockAck (0x94), CTS (0xc4), ACK (0xd4), CF-End / CF-End+CF-Ack (0xe4/0xf4)
            // never elicit an ACK/BA response; force NO_ACK and single attempt.
            0x9 | 0xc | 0xd | 0xe | 0xf => {
                flags |= RS_TX_FLAG_NO_ACK as u8;
                retries_limit = 1;
            }
            // BAR (0x84) awaits SIFS BlockAck (`BA_WAIT`); PS-Poll (0xa4) awaits ACK (`ACK_WAIT`).
            0x8 | 0xa => {
                flags &= !(RS_TX_FLAG_NO_ACK as u8);
            }
            _ => {}
        }
    }

    let high_prio = is_high_priority_tx_frame(f0, count, flags);
    let slot_start = if high_prio || TX_SLOT_CNT <= 1 { 0 } else { 1 };

    // Reclaim any already-completed TX slots inline so multi-packet bursts and
    // unpacked A-MSDUs on `rust_mac_task` free completed slots immediately,
    // then return in 0 us when all data slots remain busy so `MacRuntime`'s
    // software TX FIFO buffers packets 4..N without stalling RX DMA draining.
    if !S_TX_PAUSED.load(Ordering::Acquire)
        && (mmio::read32(WIFI_TXQ_GET_STATE_COMPLETE) & TX_SLOT_MASK) != 0
    {
        process_tx_complete_inner(false);
    }

    let slot_opt = try_alloc_tx_slot(
        slot_start,
        frames,
        count,
        peer_mac,
        rate,
        flags,
        crypto_key_slot,
        retries_limit,
        tx_ctx,
    );

    let Some(slot) = slot_opt else {
        S_TX_SLOTS_FULL_COUNT.fetch_add(1, Ordering::Relaxed);
        return false;
    };

    let init_backoff = ((platform::time_us() as u32) ^ (slot as u32)) & 0x0f;
    program_tx_slot_hw(slot as u32, init_backoff);

    let mut coex_req_evt: u8 = 0;
    platform::coex_tx_prepare(slot as u32, f0.payload, f0.payload_length, &mut coex_req_evt);

    TX_SLOTS_MUX.enter();
    if S_TX_PAUSED.load(Ordering::Acquire) {
        let sl = &mut (*TX_SLOTS.get())[slot];
        sl.in_use = false;
        sl.hw_armed = false;
        sl.frame_count = 0;
        sl.frames = [ptr::null_mut(); AMPDU_MAX_SUBFRAMES];
        sl.coex_req_event = 0;
        sl.last_tx_was_ampdu = false;
        sl.dma_desc_count = 0;
        TX_SLOTS_MUX.exit();
        TX_SUBMIT_FAIL_COUNT.fetch_add(1, Ordering::Relaxed);
        if coex_req_evt != 0 {
            platform::coex_tx_complete(coex_req_evt);
        }
        return false;
    }
    (*TX_SLOTS.get())[slot].coex_req_event = coex_req_evt;
    clear_tx_error_w1c(tx_slot_err_mask(slot as u32));
    clear_tx_complete_w1c(1u32 << slot);
    let now = platform::time_us();
    (*TX_SLOTS.get())[slot].tx_start_us = now;
    (*TX_SLOTS.get())[slot].hw_armed = true;
    tx_dma_memory_barrier();
    mmio::set_bits32(tx_plcp0_addr(slot as u32), 0xc000_0000);
    TX_SLOTS_MUX.exit();

    platform::csi_note_tx_us(now);
    TX_SUBMIT_COUNT.fetch_add(1, Ordering::Relaxed);
    true
}

#[no_mangle]
pub unsafe extern "C" fn transmit_80211_frame(frame: *mut rs_smart_frame_t) -> bool {
    if frame.is_null() {
        return false;
    }
    let single = [frame];
    submit_tx_frames(
        single.as_ptr(),
        1,
        (*frame).rate,
        (*frame).flags,
        (*frame).crypto_key_slot,
        (*frame).tid,
        (*frame).tx_retries_limit,
        (*frame).tx_ctx,
    )
}

#[no_mangle]
pub unsafe extern "C" fn openmac_hw_transmit_ampdu_batch(
    batch: *const rs_tx_ampdu_batch_t,
) -> bool {
    if batch.is_null() || (*batch).count == 0 || ((*batch).count as usize) > AMPDU_MAX_SUBFRAMES {
        return false;
    }
    let b = &*batch;
    if b.count > 1 {
        ensure_tx_ampdu_stage_allocated();
    }
    let flags = b.flags | (RS_TX_FLAG_AMPDU as u8);
    let mut retries_limit = HW_DEFAULT_TX_RETRIES;
    if !b.frames[0].is_null() && (*b.frames[0]).tx_retries_limit != 0 {
        retries_limit = (*b.frames[0]).tx_retries_limit;
    }

    if submit_tx_frames(
        b.frames.as_ptr(),
        b.count,
        b.rate,
        flags,
        b.crypto_key_slot,
        b.tid,
        retries_limit,
        b.tx_ctx,
    ) {
        return true;
    }

    for i in 0..(b.count as usize) {
        if !b.frames[i].is_null() {
            platform::c_recycle_tx_smart_frame(b.frames[i]);
        }
    }
    false
}

// ---------------------------------------------------------------------------
// MAC pause/resume & channel switching
// ---------------------------------------------------------------------------

unsafe fn deinit_mac() {
    if IS_ESP32S3 {
        mmio::set_bits32(MAC_CTRL_REG, 0x00ff_1000);
        openmac_idf_sys::rtos::delay_us(20);
        while (mmio::read32(MAC_CTRL_REG) & 0x6000) != 0 {}
        openmac_idf_sys::rtos::delay_us(5);
    } else {
        mmio::set_bits32(MAC_CTRL_REG, 0x17ff);
        openmac_idf_sys::rtos::delay_us(32);
        while (mmio::read32(MAC_CTRL_REG) & 0x2000) != 0 {}
    }
}

unsafe fn init_mac() {
    if IS_ESP32S3 {
        mmio::clear_bits32(MAC_CTRL_REG, 0x00ff_1000);
    } else {
        mmio::clear_bits32(MAC_CTRL_REG, !0xffff_e800);
    }
}

unsafe fn quiesce_tx_slots_for_channel_switch() {
    #[cfg(any(target_arch = "xtensa", target_os = "none"))]
    {
        for _ in 0..20 {
            process_tx_complete();
            TX_SLOTS_MUX.enter();
            let any_active = (*TX_SLOTS.get()).iter().any(|sl| sl.in_use);
            TX_SLOTS_MUX.exit();
            if !any_active {
                return;
            }
            platform::task_delay_ms(1);
        }
    }
    #[cfg(not(any(target_arch = "xtensa", target_os = "none")))]
    {
        process_tx_complete();
    }

    for slot in 0..(TX_SLOT_CNT as u32) {
        let mut snap = TxHardwareSlot::zeroed();
        let mut had_frame = false;

        TX_SLOTS_MUX.enter();
        let sl = &mut (*TX_SLOTS.get())[slot as usize];
        if sl.in_use {
            mmio::clear_bits32(tx_config_addr(slot), WIFI_TX_CONFIG_TX_EN_BIT);
            mmio::clear_bits32(tx_plcp0_addr(slot), 0xc000_0000);
            clear_tx_error_w1c(tx_slot_err_mask(slot));
            clear_tx_complete_w1c(1u32 << slot);
            snap = *sl;
            had_frame = snap.frame_count > 0;
            sl.in_use = false;
            sl.hw_armed = false;
            sl.frame_count = 0;
            sl.frames = [ptr::null_mut(); AMPDU_MAX_SUBFRAMES];
            sl.tx_start_us = 0;
            sl.coex_req_event = 0;
            sl.report_status = false;
            sl.tx_ctx = ptr::null_mut();
            sl.last_tx_was_ampdu = false;
            sl.dma_desc_count = 0;
        }
        TX_SLOTS_MUX.exit();

        if had_frame {
            release_and_report_tx_slot(&snap, false, snap.retries_done);
        } else if snap.coex_req_event != 0 {
            platform::coex_tx_complete(snap.coex_req_event);
        }
    }
}

pub unsafe fn change_channel_to_ex(primary_channel: u8, bw: rs_chan_bw_t) {
    if !validate_channel_bw(primary_channel, bw) {
        platform::log_msg(1, "ignoring invalid channel/bw");
        return;
    }

    let (phy_chan, phy_bw) = phy_chan_and_bw_for_target(IS_ESP32S3, primary_channel, bw);

    S_TX_PAUSED.store(true, Ordering::Release);
    quiesce_tx_slots_for_channel_switch();

    deinit_mac();

    if !IS_ESP32S3 {
        // Classic ESP32 calls `chip_v7_set_chan_nomac` (skipping ROM MAC offset).
        // On ESP32-S3, `chip_v7_set_chan` invokes ROM `rom_mac_tx_chan_offset` on
        // `0x6003_3400`, whereas `0x6003_32b8` sits inside RX BA slot 1 (`0x6003_3298..0x6003_32bc`).
        if !S_HT40_CTRL_SAVED.load(Ordering::Relaxed) {
            S_HT40_CTRL_DEFAULT.store(
                mmio::read32(WIFI_MAC_HT40_CTRL) | WIFI_MAC_HT_MODE_BIT,
                Ordering::Relaxed,
            );
            S_HT40_CTRL_SAVED.store(true, Ordering::Relaxed);
        }
        let def = S_HT40_CTRL_DEFAULT.load(Ordering::Relaxed);
        let ht40_val = match bw {
            rs_chan_bw_t::RS_BW_20 => def,
            rs_chan_bw_t::RS_BW_40_ABOVE => {
                (def | WIFI_MAC_HT40_EN_BIT) & !WIFI_MAC_HT40_SEC_BELOW_BIT
            }
            rs_chan_bw_t::RS_BW_40_BELOW => {
                def | WIFI_MAC_HT40_EN_BIT | WIFI_MAC_HT40_SEC_BELOW_BIT
            }
            #[allow(unreachable_patterns)]
            _ => def,
        };
        mmio::write32(WIFI_MAC_HT40_CTRL, ht40_val);
    }

    platform::phy_set_chan_and_agc(phy_chan, phy_bw, init_mac);

    S_BA_RX_MUX.enter();
    sync_hw_ba_rx_agg_ctrl_locked();
    S_BA_RX_MUX.exit();

    S_CURRENT_CHANNEL.store(primary_channel, Ordering::Relaxed);
    S_CURRENT_BW.store(bw as u8, Ordering::Relaxed);
    S_TX_PAUSED.store(false, Ordering::Release);
    platform::coex_on_channel_change(primary_channel);
}

// ---------------------------------------------------------------------------
// TX completion & stuck-slot reclaim
// ---------------------------------------------------------------------------

unsafe fn release_and_report_tx_slot(snap: &TxHardwareSlot, acked: bool, retry_count: u8) {
    if snap.coex_req_event != 0 {
        platform::coex_tx_complete(snap.coex_req_event);
    }
    if snap.report_status {
        let st = rs_tx_status_t {
            peer_mac: snap.peer_mac,
            rate: snap.orig_rate,
            flags: snap.flags,
            retry_count,
            acked,
            tx_ctx: snap.tx_ctx,
        };
        platform::c_post_tx_status(&st);
    }
    let n = (snap.frame_count as usize).min(AMPDU_MAX_SUBFRAMES);
    for i in 0..n {
        if !snap.frames[i].is_null() {
            platform::c_recycle_tx_smart_frame(snap.frames[i]);
        }
    }
}

#[inline(always)]
const fn step_down_ht_retry_rate(rate: u32) -> u32 {
    let lgi = rate & !0x08;
    let mcs = lgi & 0x07;
    0x10 | mcs.saturating_sub(2)
}

pub unsafe fn process_tx_complete() {
    process_tx_complete_inner(true);
}

unsafe fn process_tx_complete_inner(allow_inline_pwctrl: bool) {
    loop {
        TX_SLOTS_MUX.enter();
        let mask = mmio::read32(WIFI_TXQ_GET_STATE_COMPLETE) & TX_SLOT_MASK;
        if mask == 0 {
            TX_SLOTS_MUX.exit();
            break;
        }
        let slot = mask.trailing_zeros();
        // WIFI_TXQ_CLR_STATE_COMPLETE is write-1-to-clear; never RMW.
        clear_tx_complete_w1c(1u32 << slot);

        let err = mmio::read32(WIFI_TXQ_GET_STATE_ERROR);
        let slot_err_mask = tx_slot_err_mask(slot);
        // `WIFI_TXQ_GET_STATE_ERROR` bits `[10:0]` report TX collisions/ACK misses
        // (`lmacProcessCollisions_task`) and bits `[23:16]` report TXQ medium/CCA
        // watchdog timeouts (`lmacProcessTxTimeout`); both are retryable TX outcomes.
        let slot_had_err = (err & slot_err_mask) != 0;
        if slot_had_err {
            clear_tx_error_w1c(slot_err_mask);
        }

        if (slot as usize) < TX_SLOT_CNT {
            let pmd = mmio::read32(tx_pmd_addr(slot));
            let pmd_status = mac_tx_pmd_status(pmd);
            let mut snap = TxHardwareSlot::zeroed();
            let mut done_frames = [ptr::null_mut::<rs_smart_frame_t>(); AMPDU_MAX_SUBFRAMES];
            let mut done_count: usize = 0;
            let mut had_frame = false;
            let mut retrying = false;
            let mut ack_failed = false;
            let mut need_reprogram_backoff: Option<u32> = None;

            {
                let sl = &mut (*TX_SLOTS.get())[slot as usize];
                if sl.in_use && sl.hw_armed {
                    let no_ack = (sl.flags & (RS_TX_FLAG_NO_ACK as u8)) != 0;
                    let is_ampdu_slot = sl.last_tx_was_ampdu;
                    let mut tx_failed = slot_had_err || (!no_ack && pmd_status != 0);

                    let mut ba_partial_retry = false;
                    if !tx_failed && !no_ack && is_ampdu_slot && sl.frame_count > 0 {
                        let ba_hdr = mmio::read32(tx_ba_hdr_addr(slot));
                        let ba_bm0 = mmio::read32(tx_ba_bm0_addr(slot));
                        let ba_bm1 = mmio::read32(tx_ba_bm1_addr(slot));
                        let ba_bm = ((ba_bm1 as u64) << 32) | (ba_bm0 as u64);
                        let ba_ssn = (ba_hdr & 0x0fff) as u16;

                        if ba_bm == 0 {
                            // Zero bits set in Block Ack bitmap means 0 subframes were ACKed.
                            tx_failed = true;
                        } else {
                            let mut keep_cnt: usize = 0;
                            let mut keep_frames =
                                [ptr::null_mut::<rs_smart_frame_t>(); AMPDU_MAX_SUBFRAMES];
                            let n = (sl.frame_count as usize).min(AMPDU_MAX_SUBFRAMES);
                            for i in 0..n {
                                let f = sl.frames[i];
                                let mut sub_acked = true;
                                if !f.is_null()
                                    && !(*f).payload.is_null()
                                    && (*f).payload_length >= 24
                                {
                                    let seq_raw = (*(*f).payload.add(22) as u16)
                                        | ((*(*f).payload.add(23) as u16) << 8);
                                    let seq = seq_raw >> 4;
                                    let diff = seq.wrapping_sub(ba_ssn) & 0x0fff;
                                    if diff < 64 {
                                        sub_acked = ((ba_bm >> diff) & 1) != 0;
                                    } else {
                                        let behind = ba_ssn.wrapping_sub(seq) & 0x0fff;
                                        sub_acked = behind > 0 && behind < 2048;
                                    }
                                }
                                if sub_acked {
                                    done_frames[done_count] = f;
                                    done_count += 1;
                                } else {
                                    keep_frames[keep_cnt] = f;
                                    keep_cnt += 1;
                                }
                            }

                            if keep_cnt > 0 {
                                if sl.retries_done < sl.retries_limit {
                                    ba_partial_retry = true;
                                    sl.frame_count = keep_cnt as u8;
                                    for k in 0..AMPDU_MAX_SUBFRAMES {
                                        sl.frames[k] = if k < keep_cnt {
                                            keep_frames[k]
                                        } else {
                                            ptr::null_mut()
                                        };
                                    }
                                } else {
                                    done_count = 0;
                                    tx_failed = true;
                                }
                            } else {
                                done_count = 0;
                            }
                        }
                    }

                    if (tx_failed && !no_ack && sl.retries_done < sl.retries_limit)
                        || ba_partial_retry
                    {
                        sl.retries_done += 1;
                        sl.pre_air_rearms = 0;
                        // Set IEEE 802.11 FC.Retry bit on Data/Management frames only
                        // (IEEE 802.11-2020 s9.2.4.1.8 requires Retry=0 on Control frames).
                        let n_rem = (sl.frame_count as usize).min(AMPDU_MAX_SUBFRAMES);
                        for i in 0..n_rem {
                            let f = sl.frames[i];
                            if !f.is_null()
                                && !(*f).payload.is_null()
                                && (*f).payload_length >= 2
                                && (*(*f).payload & 0x0c) != 0x04
                            {
                                *(*f).payload.add(1) |= 0x08;
                            }
                        }

                        let cw_exp = ((sl.retries_done as u32) + 3).min(8);
                        let cw_mask = (1u32 << cw_exp) - 1;
                        let backoff = ((platform::time_us() as u32)
                            ^ (slot * 37)
                            ^ ((sl.retries_done as u32) * 13))
                            & cw_mask;

                        // 3-stage HT multi-rate retry fallback for single-MPDU transmissions:
                        // on retries 2, 5, and 8 (paired with tx_retries_limit = 10),
                        // clear Short GI and step down 2 MCS indices (floored at
                        // 0x10 = MCS0 LGI, never 1 Mbps DSSS), spanning ~15 ms across
                        // phone BT/BLE coexistence slices while reprogramming PLCP1/HT-SIG.
                        let mut rate_stepped_down = false;
                        if !sl.last_tx_was_ampdu
                            && sl.frame_count == 1
                            && (0x11..=0x1f).contains(&sl.rate)
                            && (sl.retries_done == 2
                                || sl.retries_done == 5
                                || sl.retries_done == 8)
                        {
                            let next_rate = step_down_ht_retry_rate(sl.rate);
                            if next_rate != sl.rate {
                                sl.rate = next_rate;
                                rate_stepped_down = true;
                            }
                        }

                        let need_reprogram = rate_stepped_down
                            || ba_partial_retry
                            || sl.last_tx_was_ampdu
                            || (sl.frame_count == 1
                                && (sl.flags & (RS_TX_FLAG_AMPDU as u8)) != 0);
                        if need_reprogram {
                            if ba_partial_retry {
                                S_TX_BA_RETRY_COUNT.fetch_add(1, Ordering::Relaxed);
                            }
                            need_reprogram_backoff = Some(backoff);
                        } else {
                            let desc_n = (sl.dma_desc_count as usize)
                                .max(n_rem)
                                .min(sl.dma.len());
                            for i in 0..desc_n {
                                sl.dma[i].set_owner(1);
                            }
                            // Re-assert TX_EN and DEFAULT_TIMEOUT alongside backoff in case
                            // hardware cleared or modified them on the failed attempt.
                            let cfg = (mmio::read32(tx_config_addr(slot)) & 0xf000_0000)
                                | WIFI_TX_CONFIG_TX_EN_BIT
                                | ((backoff & 0x3ff) << WIFI_TX_CONFIG_BACKOFF_SHIFT)
                                | WIFI_TX_CONFIG_DEFAULT_TIMEOUT;
                            mmio::write32(tx_config_addr(slot), cfg);
                            clear_tx_error_w1c(slot_err_mask);
                            clear_tx_complete_w1c(1u32 << slot);
                            sl.tx_start_us = platform::time_us();
                            tx_dma_memory_barrier();
                            mmio::set_bits32(tx_plcp0_addr(slot), 0xc000_0000);
                        }
                        retrying = true;
                    } else {
                        ack_failed = tx_failed;
                        snap = *sl;
                        had_frame = snap.frame_count > 0;
                        // Telemetry: accumulate arm-to-complete latency for
                        // successful (non-retry, ACKed) completions only.
                        if !tx_failed && had_frame && snap.tx_start_us != 0 {
                            let lat_us = (platform::time_us() - snap.tx_start_us).max(0) as u32;
                            TX_OK_COMPLETE_COUNT.fetch_add(1, Ordering::Relaxed);
                            TX_COMPLETE_LAT_SUM_US.fetch_add(lat_us, Ordering::Relaxed);
                            TX_COMPLETE_LAT_MAX_US.fetch_max(lat_us, Ordering::Relaxed);
                        }
                        sl.in_use = false;
                        sl.hw_armed = false;
                        sl.frame_count = 0;
                        sl.frames = [ptr::null_mut(); AMPDU_MAX_SUBFRAMES];
                        sl.tx_start_us = 0;
                        sl.coex_req_event = 0;
                        sl.report_status = false;
                        sl.tx_ctx = ptr::null_mut();
                        sl.last_tx_was_ampdu = false;
                        sl.dma_desc_count = 0;
                        sl.pre_air_rearms = 0;
                    }
                }
            }

            if let Some(backoff) = need_reprogram_backoff {
                program_tx_slot_hw(slot, backoff);
                let sl = &mut (*TX_SLOTS.get())[slot as usize];
                let f0 = sl.frames[0];
                if !f0.is_null() && !(*f0).payload.is_null() {
                    let mut dummy_evt = 0u8;
                    let evt_ptr = if sl.coex_req_event == 0 {
                        &mut sl.coex_req_event as *mut u8
                    } else {
                        &mut dummy_evt as *mut u8
                    };
                    platform::coex_tx_prepare(
                        slot,
                        (*f0).payload,
                        (*f0).payload_length,
                        evt_ptr,
                    );
                }
                clear_tx_error_w1c(slot_err_mask);
                clear_tx_complete_w1c(1u32 << slot);
                sl.tx_start_us = platform::time_us();
                tx_dma_memory_barrier();
                mmio::set_bits32(tx_plcp0_addr(slot), 0xc000_0000);
            }
            TX_SLOTS_MUX.exit();

            for i in 0..done_count {
                if !done_frames[i].is_null() {
                    platform::c_recycle_tx_smart_frame(done_frames[i]);
                }
            }

            if retrying {
                continue;
            }

            if had_frame {
                TX_COMPLETE_COUNT.fetch_add(1, Ordering::Relaxed);
                let acked = !ack_failed;
                release_and_report_tx_slot(&snap, acked, snap.retries_done);
            }
        } else {
            TX_SLOTS_MUX.exit();
        }

        let now_us = platform::time_us();
        let mut run_pwctrl = false;
        TX_SLOTS_MUX.enter();
        let last_pw = *LAST_PWCTRL_US.get();
        if last_pw == 0 || now_us.saturating_sub(last_pw) >= 500_000 {
            *LAST_PWCTRL_US.get() = now_us;
            run_pwctrl = true;
        }
        TX_SLOTS_MUX.exit();
        if run_pwctrl {
            if allow_inline_pwctrl {
                platform::tx_pwctrl_background(1, 0);
            } else {
                request_tx_pwctrl_background();
            }
        }
    }
}

struct LogBuf<const N: usize> {
    buf: [u8; N],
    pos: usize,
}

impl<const N: usize> LogBuf<N> {
    const fn new() -> Self {
        Self {
            buf: [0; N],
            pos: 0,
        }
    }

    fn push_str(&mut self, s: &str) {
        let bytes = s.as_bytes();
        let avail = N.saturating_sub(self.pos);
        let n = bytes.len().min(avail);
        self.buf[self.pos..self.pos + n].copy_from_slice(&bytes[..n]);
        self.pos += n;
    }

    fn push_u32_dec(&mut self, mut v: u32) {
        let mut tmp = [0u8; 10];
        let mut len = 0usize;
        if v == 0 {
            tmp[0] = b'0';
            len = 1;
        } else {
            while v > 0 && len < tmp.len() {
                tmp[len] = b'0' + (v % 10) as u8;
                v /= 10;
                len += 1;
            }
        }
        while len > 0 {
            len -= 1;
            if self.pos < N {
                self.buf[self.pos] = tmp[len];
                self.pos += 1;
            }
        }
    }

    fn push_hex(&mut self, v: u32, digits: usize) {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let d = digits.min(8);
        for i in (0..d).rev() {
            if self.pos < N {
                self.buf[self.pos] = HEX[((v >> (i * 4)) & 0xf) as usize];
                self.pos += 1;
            }
        }
    }

    fn as_str(&self) -> &str {
        core::str::from_utf8(&self.buf[..self.pos]).unwrap_or("")
    }
}

pub unsafe fn reclaim_tx_errors_and_timeouts(force_err_check: bool) {
    for slot in 0..(TX_SLOT_CNT as u32) {
        let slot_bit = 1u32 << slot;
        let slot_err_mask = tx_slot_err_mask(slot);

        let mut snap = TxHardwareSlot::zeroed();
        let mut timed_out = false;
        let mut hw_err_idle = false;
        let mut had_frame = false;
        let mut retrying = false;
        let mut dbg_plcp0: u32 = 0;
        let mut dbg_tx_cfg: u32 = 0;
        let mut dbg_comp: u32 = 0;
        let mut dbg_err: u32 = 0;
        let mut dbg_own: u32 = 0;
        let mut dbg_fc0: u32 = 0;
        let mut dbg_age_ms: u32 = 0;

        TX_SLOTS_MUX.enter();
        let complete_mask = mmio::read32(WIFI_TXQ_GET_STATE_COMPLETE) & TX_SLOT_MASK;
        let err = mmio::read32(WIFI_TXQ_GET_STATE_ERROR);
        if (complete_mask & slot_bit) == 0 {
            let mut need_reprogram_backoff: Option<u32> = None;
            {
                let sl = &mut (*TX_SLOTS.get())[slot as usize];
                if sl.in_use && sl.hw_armed {
                    let now_us = platform::time_us();
                    let age_us = now_us - sl.tx_start_us;
                    let plcp0 = mmio::read32(tx_plcp0_addr(slot));
                    let tx_cfg = mmio::read32(tx_config_addr(slot));
                    // `plcp0[31:30]` (`hal_mac_txq_enable`) never auto-clears in silicon;
                    // WDEV clears `WIFI_TX_CONFIG_TX_EN_BIT` (bit 25) on collision/timeout.
                    let tx_cfg_idle = (tx_cfg & WIFI_TX_CONFIG_TX_EN_BIT) == 0;
                    let slot_collision_err = (err & slot_bit) != 0;
                    let slot_timeout_err = (err & (1u32 << (16 + slot))) != 0;
                    let slot_err = (err & slot_err_mask) != 0;
                    let no_ack = (sl.flags & (RS_TX_FLAG_NO_ACK as u8)) != 0;

                    if slot_timeout_err
                        || (slot_err && (force_err_check || tx_cfg_idle || age_us > 450))
                    {
                        hw_err_idle = true;
                    } else if age_us > TX_SLOT_TIMEOUT_US {
                        timed_out = true;
                    }

                    if timed_out || hw_err_idle {
                        let dma_unfetched = sl.frame_count > 0 && sl.dma[0].owner() != 0;
                        mmio::clear_bits32(tx_config_addr(slot), WIFI_TX_CONFIG_TX_EN_BIT);
                        mmio::clear_bits32(tx_plcp0_addr(slot), 0xc000_0000);
                        clear_tx_error_w1c(slot_err_mask);
                        clear_tx_complete_w1c(slot_bit);

                        if !timed_out
                            && slot_collision_err
                            && !slot_timeout_err
                            && dma_unfetched
                            && sl.pre_air_rearms < MAX_PRE_AIR_REARMS
                        {
                            // Pre-air EDCA internal virtual collision or BT/PTI abort (`own == 1`):
                            // DMA never fetched the frame onto the air. Re-arm (including `no_ack`
                            // beacons and multicast QoS data) without setting `FC.Retry` or burning
                            // `retries_done` / Minstrel rate step-downs.
                            sl.pre_air_rearms += 1;
                            let cw_exp = ((sl.pre_air_rearms as u32) + 3).min(6);
                            let cw_mask = (1u32 << cw_exp) - 1;
                            let backoff = ((now_us as u32)
                                ^ (slot * 37)
                                ^ ((sl.pre_air_rearms as u32) * 17))
                                & cw_mask;
                            need_reprogram_backoff = Some(backoff);
                            retrying = true;
                        } else if !timed_out
                            && !no_ack
                            && sl.frame_count > 0
                            && sl.retries_done < sl.retries_limit
                        {
                            sl.retries_done += 1;
                            sl.pre_air_rearms = 0;
                            let n_rem = (sl.frame_count as usize).min(AMPDU_MAX_SUBFRAMES);
                            for i in 0..n_rem {
                                let f = sl.frames[i];
                                if !f.is_null()
                                    && !(*f).payload.is_null()
                                    && (*f).payload_length >= 2
                                    && (*(*f).payload & 0x0c) != 0x04
                                {
                                    *(*f).payload.add(1) |= 0x08;
                                }
                            }
                            if sl.retries_done >= 3 && (0x18..=0x1f).contains(&sl.rate) {
                                sl.rate -= 8;
                            }
                            if sl.retries_done >= 5 && (0x11..=0x17).contains(&sl.rate) {
                                sl.rate = (sl.rate - 2).max(0x10);
                            }
                            let cw_exp = ((sl.retries_done as u32) + 3).min(8);
                            let cw_mask = (1u32 << cw_exp) - 1;
                            let backoff = ((now_us as u32)
                                ^ (slot * 37)
                                ^ ((sl.retries_done as u32) * 13))
                                & cw_mask;
                            need_reprogram_backoff = Some(backoff);
                            retrying = true;
                        } else {
                            dbg_plcp0 = plcp0;
                            dbg_tx_cfg = tx_cfg;
                            dbg_comp = complete_mask;
                            dbg_err = err;
                            dbg_own = sl.dma[0].owner() as u32;
                            dbg_fc0 =
                                if !sl.frames[0].is_null() && !(*sl.frames[0]).payload.is_null() {
                                    *(*sl.frames[0]).payload as u32
                                } else {
                                    0
                                };
                            dbg_age_ms = (age_us.max(0) / 1000) as u32;

                            snap = *sl;
                            had_frame = snap.frame_count > 0;
                            sl.in_use = false;
                            sl.hw_armed = false;
                            sl.frame_count = 0;
                            sl.frames = [ptr::null_mut(); AMPDU_MAX_SUBFRAMES];
                            sl.tx_start_us = 0;
                            sl.coex_req_event = 0;
                            sl.report_status = false;
                            sl.tx_ctx = ptr::null_mut();
                            sl.last_tx_was_ampdu = false;
                            sl.dma_desc_count = 0;
                            sl.pre_air_rearms = 0;
                        }
                    }
                } else if !sl.in_use && (err & slot_err_mask) != 0 {
                    clear_tx_error_w1c(slot_err_mask);
                }
            }

            if let Some(backoff) = need_reprogram_backoff {
                program_tx_slot_hw(slot, backoff);
                let sl = &mut (*TX_SLOTS.get())[slot as usize];
                if sl.coex_req_event == 0 {
                    let f0 = sl.frames[0];
                    if !f0.is_null() && !(*f0).payload.is_null() {
                        platform::coex_tx_prepare(
                            slot,
                            (*f0).payload,
                            (*f0).payload_length,
                            &mut sl.coex_req_event as *mut u8,
                        );
                    }
                }
                clear_tx_error_w1c(slot_err_mask);
                clear_tx_complete_w1c(slot_bit);
                sl.tx_start_us = platform::time_us();
                tx_dma_memory_barrier();
                mmio::set_bits32(tx_plcp0_addr(slot), 0xc000_0000);
            }
        }
        TX_SLOTS_MUX.exit();

        if retrying {
            continue;
        }

        if had_frame {
            let cnt = TX_TIMEOUT_RECLAIM_COUNT.fetch_add(1, Ordering::Relaxed) + 1;
            if cnt <= 5 || (cnt % 50) == 0 {
                let mut lb = LogBuf::<192>::new();
                lb.push_str(if timed_out {
                    "reclaimed stuck tx slot (timeout) s="
                } else {
                    "reclaimed stuck tx slot (hw_err) s="
                });
                lb.push_u32_dec(slot);
                lb.push_str(" fc=0x");
                lb.push_hex(dbg_fc0, 2);
                lb.push_str(" r=0x");
                lb.push_hex(snap.rate, 2);
                lb.push_str(" fl=0x");
                lb.push_hex(snap.flags as u32, 2);
                lb.push_str(" rt=");
                lb.push_u32_dec(snap.retries_done as u32);
                lb.push_str(" own=");
                lb.push_u32_dec(dbg_own);
                lb.push_str(" age=");
                lb.push_u32_dec(dbg_age_ms);
                lb.push_str(" plcp0=0x");
                lb.push_hex(dbg_plcp0, 8);
                lb.push_str(" cfg=0x");
                lb.push_hex(dbg_tx_cfg, 8);
                lb.push_str(" err=0x");
                lb.push_hex(dbg_err, 8);
                lb.push_str(" cmp=0x");
                lb.push_hex(dbg_comp, 2);
                platform::log_msg(2, lb.as_str());
            }
            release_and_report_tx_slot(&snap, false, snap.retries_limit);
        } else if snap.coex_req_event != 0 {
            platform::coex_tx_complete(snap.coex_req_event);
        }
    }
}

// ---------------------------------------------------------------------------
// Wi-Fi MAC ISR & RX DMA ring
// ---------------------------------------------------------------------------

#[no_mangle]
#[cfg_attr(target_arch = "xtensa", link_section = ".iram1.openmac")]
pub unsafe extern "C" fn wifi_interrupt_handler(_args: *mut c_void) {
    INTERRUPT_COUNT.fetch_add(1, Ordering::Relaxed);

    let mut cause = mmio::read32(WIFI_DMA_INT_STATUS);
    let pwr_cause = mmio::read32(WIFI_PWR_INT_STATUS);
    if pwr_cause != 0 {
        mmio::write32(WIFI_PWR_INT_CLR, pwr_cause);
    }
    if cause == 0 {
        return;
    }
    clear_dma_int_w1c(cause);

    if IS_ESP32S3 && (cause & (1 << 3)) != 0 {
        platform::csi_isr_latch_rx_gain();
        cause &= !(1 << 3);
        if cause == 0 {
            return;
        }
    }

    let rx_sem = *RX_QUEUE_RESOURCES.get();
    let mut queued = false;
    if !rx_sem.is_null() && platform::sem_take_from_isr(rx_sem, ptr::null_mut()) {
        let queue_entry = HardwareQueueEntry {
            entry_type: HardwareQueueEntryType::Rx,
            content: HardwareQueueContent {
                rx: RxQueueEntry {
                    interrupt_received: cause,
                },
            },
        };
        let mut hptw: i32 = 0;
        let q = *HARDWARE_EVENT_QUEUE.get();
        if platform::queue_send_from_isr(
            q,
            &queue_entry as *const HardwareQueueEntry as *const c_void,
            &mut hptw,
        ) {
            queued = true;
        } else {
            let _ = platform::sem_give_from_isr(rx_sem, &mut hptw);
        }
        platform::yield_from_isr(hptw);
    }
    if !queued {
        PENDING_DMA_INT_CAUSE.fetch_or(cause, Ordering::Release);
    }
}

pub unsafe fn setup_interrupt() {
    platform::setup_wifi_interrupt(wifi_interrupt_handler);
}

#[inline(always)]
unsafe fn set_rx_base_address(item: *mut dma_list_item) {
    mmio::write32(WIFI_BASE_RX_DSCR, item as usize as u32);
}

#[inline(always)]
unsafe fn update_rx_chain() {
    mmio::set_bits32(WIFI_MAC_BITMASK_084, 0x1);
    #[cfg(any(target_arch = "xtensa", target_os = "none"))]
    while (mmio::read32(WIFI_MAC_BITMASK_084) & 0x1) != 0 {}
    #[cfg(not(any(target_arch = "xtensa", target_os = "none")))]
    mmio::clear_bits32(WIFI_MAC_BITMASK_084, 0x1);
}

unsafe fn setup_rx_chain() {
    let mut prev: *mut dma_list_item = ptr::null_mut();
    RX_CHAIN_MUX.enter();
    mmio::clear_bits32(WIFI_MAC_BITMASK_084, 0x8000_0000);
    *RX_CHAIN_BEGIN.get() = ptr::null_mut();
    *RX_CHAIN_LAST.get() = ptr::null_mut();
    *S_RX_POOL.get() = [ptr::null_mut(); RX_BUFFER_AMOUNT];

    const MIN_BASELINE_RX_BUFFERS: usize = 8;
    const MIN_POST_RX_DMA_FREE_BYTES: usize = 64 * 1024;
    let per_buf_bytes = core::mem::size_of::<dma_list_item>() + RX_BUFFER_SIZE;
    let mut allocated: u32 = 0;

    for i in 0..RX_BUFFER_AMOUNT {
        if i >= MIN_BASELINE_RX_BUFFERS
            && platform::dma_free_bytes()
                < MIN_POST_RX_DMA_FREE_BYTES.saturating_add(per_buf_bytes)
        {
            break;
        }
        let item =
            platform::dma_malloc(core::mem::size_of::<dma_list_item>()) as *mut dma_list_item;
        if i >= MIN_BASELINE_RX_BUFFERS && item.is_null() {
            break;
        }
        assert_dma_internal_ptr(item);

        let packet = platform::dma_malloc(RX_BUFFER_SIZE);
        if i >= MIN_BASELINE_RX_BUFFERS && packet.is_null() {
            platform::dma_free(item as *mut u8, core::mem::size_of::<dma_list_item>());
            break;
        }
        assert_dma_internal_ptr(packet);

        ptr::write_bytes(item, 0, 1);
        (*item).set_has_data(0);
        (*item).set_owner(1);
        (*item).set_size(RX_BUFFER_SIZE as u16);
        (*item).set_length(RX_BUFFER_SIZE as u16);
        (*item).packet = packet as *mut wifi_promiscuous_pkt_openmac_t;
        (*item).next = prev;
        prev = item;
        if (*RX_CHAIN_LAST.get()).is_null() {
            *RX_CHAIN_LAST.get() = item;
        }
        (*S_RX_POOL.get())[allocated as usize] = item;
        allocated += 1;
    }
    RX_CHAIN_ALLOCATED.store(allocated, Ordering::Relaxed);
    *RX_CHAIN_BEGIN.get() = prev;
    *LAST_RX_ACTIVITY_US.get() = platform::time_us();
    *RX_WATCHDOG_THRESHOLD_US.get() = RX_WATCHDOG_INIT_US;
    set_rx_base_address(prev);
    update_rx_chain();
    RX_CHAIN_MUX.exit();
}

#[inline(always)]
pub const fn is_rx_dscr_idle(reg_val: u32) -> bool {
    (reg_val & 0x000f_ffff) == 0
}

pub unsafe fn recover_rx_chain() {
    RX_CHAIN_MUX.enter();
    mmio::clear_bits32(WIFI_MAC_BITMASK_084, 0x8000_0000);
    let begin = *RX_CHAIN_BEGIN.get();
    if !begin.is_null() {
        set_rx_base_address(begin);
        update_rx_chain();
        mmio::set_bits32(WIFI_MAC_BITMASK_084, 0x8000_0000);
    }
    RX_CHAIN_MUX.exit();
}

/// Reloads `WIFI_BASE_RX_DSCR` only when RX DMA is idle, TX/MAC recovery is not
/// paused, and the head descriptor at `RX_CHAIN_BEGIN` is owned by hardware
/// with no unread payload (`owner != 0 && has_data == 0`). Never skips past an
/// unread or aborted head descriptor so software FIFO order is preserved.
unsafe fn restart_rx_dma_if_idle_locked() {
    if S_TX_PAUSED.load(Ordering::Acquire) || !is_rx_dscr_idle(mmio::read32(WIFI_NEXT_RX_DSCR)) {
        return;
    }
    let begin = *RX_CHAIN_BEGIN.get();
    if !begin.is_null() && (*begin).owner() != 0 && (*begin).has_data() == 0 {
        mmio::clear_bits32(WIFI_MAC_BITMASK_084, 0x8000_0000);
        set_rx_base_address(begin);
        update_rx_chain();
        mmio::set_bits32(WIFI_MAC_BITMASK_084, 0x8000_0000);
    }
}

#[cfg_attr(any(target_arch = "xtensa", target_os = "none"), no_mangle)]
pub unsafe extern "C" fn rs_recycle_dma_item(item: *mut dma_list_item) {
    if item.is_null() {
        return;
    }
    let sz = (*item).size();
    (*item).set_length(sz);
    (*item).set_has_data(0);
    (*item).set_owner(1);
    (*item).next = ptr::null_mut();

    RX_CHAIN_MUX.enter();
    let paused = S_TX_PAUSED.load(Ordering::Acquire);
    let begin = *RX_CHAIN_BEGIN.get();
    if !begin.is_null() {
        let last = *RX_CHAIN_LAST.get();
        (*last).next = item;
        *RX_CHAIN_LAST.get() = item;
        if !paused {
            if (mmio::read32(WIFI_MAC_BITMASK_084) & 0x8000_0000) == 0 {
                if (*begin).owner() != 0 && (*begin).has_data() == 0 {
                    set_rx_base_address(begin);
                    update_rx_chain();
                    mmio::set_bits32(WIFI_MAC_BITMASK_084, 0x8000_0000);
                }
            } else {
                update_rx_chain();
                restart_rx_dma_if_idle_locked();
            }
        }
    } else {
        *RX_CHAIN_BEGIN.get() = item;
        *RX_CHAIN_LAST.get() = item;
        if !paused {
            mmio::clear_bits32(WIFI_MAC_BITMASK_084, 0x8000_0000);
            set_rx_base_address(item);
            update_rx_chain();
            mmio::set_bits32(WIFI_MAC_BITMASK_084, 0x8000_0000);
        }
    }
    RX_CHAIN_MUX.exit();
}

pub unsafe fn should_accept_rx_frame(pkt: *const wifi_promiscuous_pkt_openmac_t) -> bool {
    let max_sig_len =
        RX_BUFFER_SIZE.saturating_sub(core::mem::size_of::<wifi_promiscuous_pkt_openmac_t>());
    if pkt.is_null()
        || (*pkt).rx_ctrl.sig_len() < 20
        || ((*pkt).rx_ctrl.sig_len() as usize) > max_sig_len
    {
        return false;
    }

    let pl = (*pkt).payload.as_ptr();
    let sig_len = (*pkt).rx_ctrl.sig_len() as u16;
    let fc0 = *pl;
    let fc1 = *pl.add(1);
    let ftype = (fc0 >> 2) & 0x03;
    let stype = (fc0 >> 4) & 0x0f;
    let to_from_ds = fc1 & 0x03;
    let ra = core::slice::from_raw_parts(pl.add(4), 6);

    let is_mc = (ra[0] & 0x01) != 0;
    let ra_match_1 = ra == &*ptr::addr_of!(iface_1_mac_addr);
    let ra_match_2 = ra == &*ptr::addr_of!(iface_2_mac_addr);
    let mode = openmac_hw_get_operating_mode();

    let ra_ok = match mode {
        rs_operating_mode_t::RS_MODE_MESH | rs_operating_mode_t::RS_MODE_STA => {
            is_mc || ra_match_1
        }
        _ => is_mc || ra_match_1 || ra_match_2,
    };

    if !ra_ok {
        return false;
    }

    if ftype == 1 {
        if stype == 8 || stype == 9 {
            return sig_len >= 24 && !is_mc;
        }
        if stype == 10 {
            return sig_len >= 20 && !is_mc;
        }
        return false;
    }

    if sig_len < 28 {
        return false;
    }

    if ftype == 0 {
        return true;
    }

    if ftype == 2 {
        if mode == rs_operating_mode_t::RS_MODE_MESH {
            if is_mc {
                return to_from_ds == 0x02 || to_from_ds == 0x03;
            }
            return to_from_ds == 0x03;
        }
        if mode == rs_operating_mode_t::RS_MODE_MESH_AP {
            if is_mc {
                return to_from_ds == 0x01 || to_from_ds == 0x02 || to_from_ds == 0x03;
            }
            return to_from_ds == 0x01 || to_from_ds == 0x03;
        }
        return to_from_ds != 0x03;
    }

    false
}

pub unsafe fn handle_rx_messages() {
    let mut received = 0usize;
    while received < RX_BUFFER_AMOUNT {
        let mut current: *mut dma_list_item = ptr::null_mut();
        let mut had_data = false;
        RX_CHAIN_MUX.enter();
        let begin = *RX_CHAIN_BEGIN.get();
        if !begin.is_null() && ((*begin).has_data() != 0 || (*begin).owner() == 0) {
            current = begin;
            had_data = (*current).has_data() != 0;
            let next = (*current).next;
            *RX_CHAIN_BEGIN.get() = next;
            if next.is_null() {
                *RX_CHAIN_LAST.get() = ptr::null_mut();
            }
            (*current).next = ptr::null_mut();
            if had_data {
                *LAST_RX_ACTIVITY_US.get() = platform::time_us();
                *RX_WATCHDOG_THRESHOLD_US.get() = RX_WATCHDOG_INIT_US;
            }
        }
        RX_CHAIN_MUX.exit();

        if current.is_null() {
            break;
        }
        received += 1;

        if !had_data {
            // Hardware cleared owner=0 without setting has_data=1 (PHY/CRC/sniffer abort):
            // recycle immediately so it can never head-of-line block valid frames behind it.
            rs_recycle_dma_item(current);
            continue;
        }

        platform::csi_process_rx_dma_item(
            current,
            S_CURRENT_CHANNEL.load(Ordering::Relaxed),
            bw_from_u8(S_CURRENT_BW.load(Ordering::Relaxed)),
        );

        if !should_accept_rx_frame((*current).packet) {
            rs_recycle_dma_item(current);
            continue;
        }

        RX_FRAME_COUNT.fetch_add(1, Ordering::Relaxed);
        platform::c_hand_rx_to_mac_stack(current);
    }
}

/// Stepped-backoff RX idle watchdog (`4 s -> 8 s -> 16 s`) performing a full
/// WDEV MAC RX recovery when no RX frames arrive within the active threshold.
pub unsafe fn check_rx_idle_watchdog(now_us: i64) -> bool {
    let stale = {
        RX_CHAIN_MUX.enter();
        let thresh =
            (*RX_WATCHDOG_THRESHOLD_US.get()).clamp(RX_WATCHDOG_INIT_US, RX_WATCHDOG_MAX_US);
        let s = now_us.saturating_sub(*LAST_RX_ACTIVITY_US.get()) >= thresh;
        RX_CHAIN_MUX.exit();
        s
    };
    if !stale {
        return false;
    }

    handle_rx_messages();

    let mut diag_chain_len: u32 = 0;
    let diag_alloc = RX_CHAIN_ALLOCATED.load(Ordering::Relaxed);
    let diag_next_dscr = mmio::read32(WIFI_NEXT_RX_DSCR);
    let diag_bm084 = mmio::read32(WIFI_MAC_BITMASK_084);
    let diag_int_cnt = INTERRUPT_COUNT.load(Ordering::Relaxed);
    let diag_rx_cnt = RX_FRAME_COUNT.load(Ordering::Relaxed);
    let diag_agg = mmio::read32(WIFI_MAC_RX_AGG_CTRL);

    RX_CHAIN_MUX.enter();
    let now_after = platform::time_us();
    let thresh = (*RX_WATCHDOG_THRESHOLD_US.get()).clamp(RX_WATCHDOG_INIT_US, RX_WATCHDOG_MAX_US);
    if now_after.saturating_sub(*LAST_RX_ACTIVITY_US.get()) < thresh {
        RX_CHAIN_MUX.exit();
        return false;
    }
    *LAST_RX_ACTIVITY_US.get() = now_after;
    *RX_WATCHDOG_THRESHOLD_US.get() = (thresh * 2).min(RX_WATCHDOG_MAX_US);
    let mut c_ptr = *RX_CHAIN_BEGIN.get();
    while !c_ptr.is_null() && (diag_chain_len as usize) <= RX_BUFFER_AMOUNT {
        diag_chain_len += 1;
        c_ptr = (*c_ptr).next;
    }
    RX_CHAIN_MUX.exit();

    let trig_cnt = RX_WATCHDOG_TRIGGER_COUNT.fetch_add(1, Ordering::Relaxed) + 1;
    if trig_cnt <= 5 || (trig_cnt % 15) == 0 {
        let mut lb = LogBuf::<192>::new();
        lb.push_str("rx idle watchdog chain_len=");
        lb.push_u32_dec(diag_chain_len);
        lb.push_str(" alloc=");
        lb.push_u32_dec(diag_alloc);
        lb.push_str(" next_dscr=0x");
        lb.push_hex(diag_next_dscr, 8);
        lb.push_str(" bm084=0x");
        lb.push_hex(diag_bm084, 8);
        lb.push_str(" int_cnt=");
        lb.push_u32_dec(diag_int_cnt);
        lb.push_str(" rx_cnt=");
        lb.push_u32_dec(diag_rx_cnt);
        lb.push_str(" agg=0x");
        lb.push_hex(diag_agg, 8);
        platform::log_msg(2, lb.as_str());
    }

    S_TX_PAUSED.store(true, Ordering::Release);
    quiesce_tx_slots_for_channel_switch();
    deinit_mac();

    RX_CHAIN_MUX.enter();
    mmio::clear_bits32(WIFI_MAC_BITMASK_084, 0x8000_0000);
    let begin = *RX_CHAIN_BEGIN.get();
    if !begin.is_null() {
        let mut cur = begin;
        let mut tail = begin;
        let mut steps = 0usize;
        while !cur.is_null() && steps <= RX_BUFFER_AMOUNT {
            let sz = (*cur).size();
            (*cur).set_length(sz);
            (*cur).set_has_data(0);
            (*cur).set_owner(1);
            tail = cur;
            cur = (*cur).next;
            steps += 1;
        }
        *RX_CHAIN_LAST.get() = tail;
    }
    RX_CHAIN_MUX.exit();

    #[cfg(any(target_arch = "xtensa", target_os = "none"))]
    {
        let ch = S_CURRENT_CHANNEL.load(Ordering::Relaxed).clamp(1, 13);
        let bw = bw_from_u8(S_CURRENT_BW.load(Ordering::Relaxed));
        let (phy_chan, phy_bw) = phy_chan_and_bw_for_target(IS_ESP32S3, ch, bw);
        platform::phy_set_chan_and_agc(phy_chan, phy_bw, init_mac);
    }
    #[cfg(not(any(target_arch = "xtensa", target_os = "none")))]
    {
        init_mac();
    }

    S_BA_RX_MUX.enter();
    sync_hw_ba_rx_agg_ctrl_locked();
    S_BA_RX_MUX.exit();

    RX_CHAIN_MUX.enter();
    let post_begin = *RX_CHAIN_BEGIN.get();
    if !post_begin.is_null() {
        // Always reload `WIFI_BASE_RX_DSCR` and pulse `update_rx_chain()` AFTER `init_mac()`
        // releases WDEV reset, regardless of `diag_chain_len`, so WDEV RX DMA never wakes
        // unseeded after reset release.
        if (*post_begin).owner() != 0 && (*post_begin).has_data() == 0 {
            set_rx_base_address(post_begin);
            update_rx_chain();
        }
        mmio::set_bits32(WIFI_MAC_BITMASK_084, 0x8000_0000);
    }
    *LAST_RX_ACTIVITY_US.get() = platform::time_us();
    RX_CHAIN_MUX.exit();

    S_TX_PAUSED.store(false, Ordering::Release);
    true
}

// ---------------------------------------------------------------------------
// Hardware MAC / BSSID / RX policy filters
// ---------------------------------------------------------------------------

unsafe fn set_enable_mac_addr_filter(slot: u8, enable: bool) {
    assert!(slot <= 1);
    let addr = WIFI_MAC_ADDR_ACK_ENABLE_SLOT_0 + 8 * (slot as u32);
    if enable {
        mmio::set_bits32(addr, 0x1_0000);
    } else {
        mmio::clear_bits32(addr, 0x1_0000);
    }
}

unsafe fn set_mac_addr_filter(slot: u8, addr: *const u8) {
    assert!(slot <= 1);
    assert!(!addr.is_null());
    let a = core::slice::from_raw_parts(addr, 6);
    let s = slot as u32;
    mmio::write32(
        WIFI_MAC_ADDR_SLOT_0 + s * 8,
        (a[0] as u32) | ((a[1] as u32) << 8) | ((a[2] as u32) << 16) | ((a[3] as u32) << 24),
    );
    mmio::write32(
        WIFI_MAC_ADDR_SLOT_0 + s * 8 + 4,
        (a[4] as u32) | ((a[5] as u32) << 8),
    );
    mmio::write32(WIFI_MAC_ADDR_SLOT_0 + s * 8 + 32, !0u32);
    mmio::set_bits32(WIFI_MAC_ADDR_ACK_ENABLE_SLOT_0 + s * 8, 0xffff);
}

unsafe fn set_enable_bssid_filter(slot: u8, enable: bool) {
    assert!(slot <= 1);
    let reg = WIFI_BSSID_FILTER_ADDR_SLOT_0 + ((slot as u32) * 2 + 9) * 4;
    if enable {
        mmio::set_bits32(reg, 0x1_0000);
    } else {
        mmio::clear_bits32(reg, 0x1_0000);
    }
}

#[no_mangle]
pub unsafe extern "C" fn set_bssid_filter(slot: u8, addr: *const u8) {
    assert!(slot <= 1);
    assert!(!addr.is_null());
    let a = core::slice::from_raw_parts(addr, 6);
    let base = WIFI_BSSID_FILTER_ADDR_SLOT_0 + (slot as u32) * 8;
    mmio::clear_bits32(base + 36, 0x1_0000);
    mmio::write32(
        base,
        (a[0] as u32) | ((a[1] as u32) << 8) | ((a[2] as u32) << 16) | ((a[3] as u32) << 24),
    );
    mmio::write32(base + 4, (a[4] as u32) | ((a[5] as u32) << 8));
    mmio::write32(base + 32, !0u32);
    mmio::write32(base + 36, 0xffff);
    mmio::set_bits32(base + 36, 0x1_0000);
}

#[no_mangle]
pub unsafe extern "C" fn set_some_kind_of_rx_policy(slot: u8, enable: bool) {
    assert!(slot <= 1);
    let reg = WIFI_RX_POLICY_SLOT_0 + 4 * (slot as u32);
    if enable {
        mmio::set_bits32(reg, 0x110);
    } else {
        mmio::clear_bits32(reg, 0x110);
    }
}

#[no_mangle]
pub unsafe extern "C" fn filters_set_scanning_mode(interface: u8, own_mac: *const u8) {
    if interface >= NUM_VIFS || own_mac.is_null() {
        return;
    }
    if !is_mesh_mode(openmac_hw_get_operating_mode()) {
        mmio::clear_bits32(WIFI_RX_SNIFFER_CTRL, (1 << 15) | 0xe0);
    }
    S_RX_BA_IF_IDX.store(interface & 0x03, Ordering::Relaxed);
    set_mac_addr_filter(interface, own_mac);
    set_bssid_filter(interface, own_mac);
    set_enable_mac_addr_filter(interface, true);
    set_enable_bssid_filter(interface, true);
    set_some_kind_of_rx_policy(interface, true);
}

#[no_mangle]
pub unsafe extern "C" fn filters_set_client_mode(
    interface: u8,
    own_mac: *const u8,
    bssid: *const u8,
) {
    if interface >= NUM_VIFS || own_mac.is_null() || bssid.is_null() {
        return;
    }
    if !is_mesh_mode(openmac_hw_get_operating_mode()) {
        mmio::clear_bits32(WIFI_RX_SNIFFER_CTRL, (1 << 15) | 0xe0);
    }
    S_RX_BA_IF_IDX.store(interface & 0x03, Ordering::Relaxed);
    set_mac_addr_filter(interface, own_mac);
    set_bssid_filter(interface, bssid);
    set_enable_mac_addr_filter(interface, true);
    set_enable_bssid_filter(interface, true);
    set_some_kind_of_rx_policy(interface, false);
}

#[no_mangle]
pub unsafe extern "C" fn filters_set_ap_mode(interface: u8, bssid: *const u8) {
    if interface >= NUM_VIFS || bssid.is_null() {
        return;
    }
    if !is_mesh_mode(openmac_hw_get_operating_mode()) {
        mmio::clear_bits32(WIFI_RX_SNIFFER_CTRL, (1 << 15) | 0xe0);
        S_RX_BA_IF_IDX.store(interface & 0x03, Ordering::Relaxed);
    }
    set_mac_addr_filter(interface, bssid);
    set_bssid_filter(interface, bssid);
    set_enable_mac_addr_filter(interface, true);
    set_enable_bssid_filter(interface, false);
    set_some_kind_of_rx_policy(interface, false);

    if !is_mesh_mode(openmac_hw_get_operating_mode()) {
        hal_mac_tsf_reset_openmac(1);
    }
    mmio::set_bits32(WIFI_MAC_BITMASK_084, 0x8000_0000);
}

#[no_mangle]
pub unsafe extern "C" fn filters_set_mesh_mode(interface: u8, own_mac: *const u8) {
    if interface >= NUM_VIFS || own_mac.is_null() {
        return;
    }
    S_RX_BA_IF_IDX.store(interface & 0x03, Ordering::Relaxed);
    S_BA_RX_MUX.enter();
    if *S_BA_RX_ACTIVE_COUNT.get() == 0 {
        mmio::clear_bits32(WIFI_MAC_RX_AGG_CTRL, 1 << 27);
    }
    S_BA_RX_MUX.exit();
    set_mac_addr_filter(interface, own_mac);
    set_enable_mac_addr_filter(interface, true);
    set_enable_bssid_filter(interface, false);
    mmio::clear_bits32(WIFI_RX_POLICY_SLOT_0 + 4 * (interface as u32), 0x02);
    set_some_kind_of_rx_policy(interface, true);
    // Bench-verified on ESP32-S3 (#225/#227): clearing bits [15], [7:5] (0xe0),
    // and [3:0] (0x0f) (`0x6003_30e4 = 0x7000`) passes 4-addr unicast + broadcast
    // mesh data, cold ARP, HWMP PREQ/PREP, and SIFS Auto-ACK while avoiding
    // global sniffer bit 15 (which wedged `WIFI_MAC_RX_AGG_CTRL` bit 27 RX BA).
    mmio::clear_bits32(WIFI_RX_SNIFFER_CTRL, (1 << 15) | 0xe0 | 0x0f);
    mmio::set_bits32(WIFI_MAC_BITMASK_084, 0x8000_0000);
}

// ---------------------------------------------------------------------------
// Main hardware FreeRTOS task
// ---------------------------------------------------------------------------

#[inline(always)]
unsafe fn dispatch_hardware_queue_entry(
    queue_entry: &HardwareQueueEntry,
    rx_sem: platform::SemaphoreHandle,
    pending_cause: &mut u32,
) {
    match queue_entry.entry_type {
        HardwareQueueEntryType::Rx => {
            *pending_cause |= queue_entry.content.rx.interrupt_received;
            let _ = platform::sem_give(rx_sem);
        }
        HardwareQueueEntryType::Tx => {}
        HardwareQueueEntryType::ChangeChannel => {
            let cc = queue_entry.content.change_channel;
            change_channel_to_ex(cc.channel, cc.bw);
        }
        HardwareQueueEntryType::TxPwctrl => {
            platform::tx_pwctrl_background(1, 0);
        }
        HardwareQueueEntryType::CoexStart => {
            platform::coex_handle_start_event();
        }
        HardwareQueueEntryType::CoexSchm => {
            platform::coex_handle_schm_event();
        }
        HardwareQueueEntryType::CoexTbtt => {
            platform::coex_handle_tbtt_event();
        }
        HardwareQueueEntryType::CoexStatus => {
            platform::coex_handle_status_event(queue_entry.content.coex_status.connected);
        }
    }
}

/// Pops one event from `HARDWARE_EVENT_QUEUE` (waiting up to `wait_ticks`),
/// then drains up to 32 additional queued events non-blockingly so `rx_sem`
/// permits are returned in batches without a 1-event-per-loop bottleneck.
pub unsafe fn drain_hardware_event_queue_once(pending_cause: &mut u32, wait_ticks: u32) -> usize {
    let q = *HARDWARE_EVENT_QUEUE.get();
    let rx_sem = *RX_QUEUE_RESOURCES.get();
    if q.is_null() {
        return 0;
    }
    let mut drained = 0usize;
    let mut queue_entry = HardwareQueueEntry::zeroed(HardwareQueueEntryType::Rx);
    if platform::queue_receive(
        q,
        &mut queue_entry as *mut HardwareQueueEntry as *mut c_void,
        wait_ticks,
    ) {
        dispatch_hardware_queue_entry(&queue_entry, rx_sem, pending_cause);
        drained += 1;
        for _ in 0..32 {
            if !platform::queue_receive(
                q,
                &mut queue_entry as *mut HardwareQueueEntry as *mut c_void,
                0,
            ) {
                break;
            }
            dispatch_hardware_queue_entry(&queue_entry, rx_sem, pending_cause);
            drained += 1;
        }
    }
    drained
}

#[no_mangle]
pub unsafe extern "C" fn wifi_hardware_task(_pv_arguments: *mut c_void) {
    let init_channel: u8 = sdkconfig::CONFIG_OPENMAC_MESH_CHANNEL as u8;

    let q = platform::queue_create(
        (RX_BUFFER_AMOUNT + 32) as u32,
        core::mem::size_of::<HardwareQueueEntry>() as u32,
    );
    assert!(!q.is_null());
    *HARDWARE_EVENT_QUEUE.get() = q;

    let rx_sem_cap = (RX_BUFFER_AMOUNT + 16) as u32;
    let rx_sem = platform::sem_create_counting(rx_sem_cap, rx_sem_cap);
    assert!(!rx_sem.is_null());
    *RX_QUEUE_RESOURCES.get() = rx_sem;

    hwinit();
    S_BA_RX_MUX.enter();
    sync_hw_ba_rx_agg_ctrl_locked();
    S_BA_RX_MUX.exit();
    platform::coex_init(init_channel);
    setup_interrupt();
    setup_rx_chain();

    set_enable_mac_addr_filter(0, false);
    set_enable_bssid_filter(0, false);
    set_enable_mac_addr_filter(1, false);
    set_enable_bssid_filter(1, false);
    set_some_kind_of_rx_policy(0, false);
    set_some_kind_of_rx_policy(1, false);

    change_channel_to_ex(init_channel, rs_chan_bw_t::RS_BW_20);
    mmio::set_bits32(WIFI_MAC_BITMASK_084, 0x8000_0000);
    S_HW_READY.store(true, Ordering::Release);

    {
        let mut lb = LogBuf::<96>::new();
        lb.push_str("Wi-Fi hardware ready rx_bufs=");
        lb.push_u32_dec(RX_CHAIN_ALLOCATED.load(Ordering::Relaxed));
        lb.push_str(" free_dma=");
        lb.push_u32_dec(platform::dma_free_bytes().min(u32::MAX as usize) as u32);
        platform::log_msg(3, lb.as_str());
    }
    platform::start_mac_task();

    let mut last_stats_us = platform::time_us();
    let mut last_reclaim_us = last_stats_us;
    RX_CHAIN_MUX.enter();
    *LAST_RX_ACTIVITY_US.get() = last_stats_us;
    *RX_WATCHDOG_THRESHOLD_US.get() = RX_WATCHDOG_INIT_US;
    RX_CHAIN_MUX.exit();

    loop {
        let mut pending_cause = PENDING_DMA_INT_CAUSE.swap(0, Ordering::Acquire);
        let rx_ready_pre = {
            RX_CHAIN_MUX.enter();
            let begin = *RX_CHAIN_BEGIN.get();
            let ready = !begin.is_null() && ((*begin).has_data() != 0 || (*begin).owner() == 0);
            RX_CHAIN_MUX.exit();
            ready
        };
        let tx_err_mask = TX_SLOT_MASK | (TX_SLOT_MASK << 16);
        let tx_complete_ready =
            (mmio::read32(WIFI_TXQ_GET_STATE_COMPLETE) & TX_SLOT_MASK) != 0;
        let tx_err_ready = (mmio::read32(WIFI_TXQ_GET_STATE_ERROR) & tx_err_mask) != 0;
        let tx_any_active = {
            TX_SLOTS_MUX.enter();
            let active = (*TX_SLOTS.get()).iter().any(|sl| sl.in_use);
            TX_SLOTS_MUX.exit();
            active
        };
        let wait_ticks = if pending_cause != 0 || rx_ready_pre || tx_complete_ready {
            0
        } else if tx_err_ready || tx_any_active {
            // Yield 1 tick (1 ms at 1000 Hz) while TX slots are in flight or within
            // their 450 us error grace so TX completions drain within <= 1 ms without
            // priority-23 wifi_hardware_task starving priority-22 rs_wifi or IDLE0.
            1
        } else {
            platform::ms_to_ticks(2).max(1)
        };
        let _ = drain_hardware_event_queue_once(&mut pending_cause, wait_ticks);

        // Also absorb any ISR causes latched while draining the event queue.
        pending_cause |= PENDING_DMA_INT_CAUSE.swap(0, Ordering::Acquire);

        if (pending_cause & 0x60_0000) != 0 {
            platform::log_msg(1, "fatal MAC DMA error, recovering RX chain");
            recover_rx_chain();
        }
        let rx_ready = {
            RX_CHAIN_MUX.enter();
            let begin = *RX_CHAIN_BEGIN.get();
            let ready = !begin.is_null() && ((*begin).has_data() != 0 || (*begin).owner() == 0);
            RX_CHAIN_MUX.exit();
            ready
        };
        if (pending_cause & 0x0100_4024) != 0 || rx_ready {
            handle_rx_messages();
        }
        if is_rx_dscr_idle(mmio::read32(WIFI_NEXT_RX_DSCR)) {
            RX_CHAIN_MUX.enter();
            restart_rx_dma_if_idle_locked();
            RX_CHAIN_MUX.exit();
        }

        // Always drain completed TX slots on every iteration to prevent missed TX IRQs.
        process_tx_complete();

        let now_us = platform::time_us();
        let irq_tx_err = (pending_cause & (0x8_0000 | 0x100)) != 0;
        let hw_tx_err = (mmio::read32(WIFI_TXQ_GET_STATE_ERROR) & tx_err_mask) != 0;
        if irq_tx_err || hw_tx_err || now_us.saturating_sub(last_reclaim_us) >= 5_000 {
            reclaim_tx_errors_and_timeouts(irq_tx_err);
            last_reclaim_us = now_us;
        }
        let _ = check_rx_idle_watchdog(now_us);

        platform::coex_watchdog_tick(now_us);
        if now_us - last_stats_us >= 5_000_000 {
            last_stats_us = now_us;
        }
    }
}

// ---------------------------------------------------------------------------
// Host test inspection helpers
// ---------------------------------------------------------------------------

#[cfg(not(any(target_arch = "xtensa", target_os = "none")))]
pub mod host_test {
    use super::*;

    pub unsafe fn init_event_queue(cap: u32) {
        let q = platform::queue_create(cap, core::mem::size_of::<HardwareQueueEntry>() as u32);
        *HARDWARE_EVENT_QUEUE.get() = q;
        let rx_sem = platform::sem_create_counting(cap, cap);
        *RX_QUEUE_RESOURCES.get() = rx_sem;
        PENDING_DMA_INT_CAUSE.store(0, Ordering::SeqCst);
    }

    pub unsafe fn pop_event_queue() -> Option<HardwareQueueEntry> {
        let q = *HARDWARE_EVENT_QUEUE.get();
        let mut entry = HardwareQueueEntry::zeroed(HardwareQueueEntryType::Rx);
        if platform::queue_receive(q, &mut entry as *mut HardwareQueueEntry as *mut c_void, 0) {
            Some(entry)
        } else {
            None
        }
    }

    pub fn take_pending_dma_int_cause() -> u32 {
        PENDING_DMA_INT_CAUSE.swap(0, Ordering::AcqRel)
    }

    pub unsafe fn reset_tx_state() {
        TX_SLOTS_MUX.enter();
        *TX_SLOTS.get() = [TxHardwareSlot::zeroed(); TX_SLOT_CNT];
        *LAST_PWCTRL_US.get() = 0;
        S_TX_PAUSED.store(false, Ordering::SeqCst);
        TX_SLOTS_MUX.exit();
    }

    pub fn set_tx_paused(paused: bool) {
        S_TX_PAUSED.store(paused, Ordering::SeqCst);
    }

    pub unsafe fn tx_slot_in_use(slot: usize) -> bool {
        (*TX_SLOTS.get())[slot].in_use
    }

    pub unsafe fn tx_slot_last_was_ampdu(slot: usize) -> bool {
        (*TX_SLOTS.get())[slot].last_tx_was_ampdu
    }

    pub unsafe fn tx_slot_rate(slot: usize) -> u32 {
        (*TX_SLOTS.get())[slot].rate
    }

    pub unsafe fn tx_slot_retries_done(slot: usize) -> u8 {
        (*TX_SLOTS.get())[slot].retries_done
    }

    pub unsafe fn tx_slot_pre_air_rearms(slot: usize) -> u8 {
        (*TX_SLOTS.get())[slot].pre_air_rearms
    }

    pub unsafe fn tx_slot_retries_limit(slot: usize) -> u8 {
        (*TX_SLOTS.get())[slot].retries_limit
    }

    pub unsafe fn tx_slot_flags(slot: usize) -> u8 {
        (*TX_SLOTS.get())[slot].flags
    }

    pub unsafe fn tx_slot_dma_owner(slot: usize, idx: usize) -> u8 {
        (*TX_SLOTS.get())[slot].dma[idx].owner()
    }

    pub unsafe fn tx_slot_dma_size(slot: usize, idx: usize) -> u16 {
        (*TX_SLOTS.get())[slot].dma[idx].size()
    }

    pub unsafe fn tx_slot_clear_dma_owner(slot: usize, idx: usize) {
        (*TX_SLOTS.get())[slot].dma[idx].set_owner(0);
    }

    pub unsafe fn reset_crypto_state() {
        *S_HW_CRYPTO_SLOTS.get() = [HwCryptoSlotEntry::zeroed(); HW_CRYPTO_MAX_SLOTS];
        *S_HW_CRYPTO_ACTIVE_MASK.get() = 0;
        S_HW_CRYPTO_INIT_DONE.store(false, Ordering::Relaxed);
    }

    pub unsafe fn reset_ba_state() {
        *S_BA_RX_SESSIONS.get() = [HwBaRxSession::zeroed(); HW_BA_RX_MAX_SESSIONS];
        *S_BA_RX_ACTIVE_COUNT.get() = 0;
    }

    pub unsafe fn ba_rx_active_count() -> u8 {
        *S_BA_RX_ACTIVE_COUNT.get()
    }

    pub unsafe fn ba_rx_session(idx: usize) -> HwBaRxSession {
        (*S_BA_RX_SESSIONS.get())[idx]
    }

    pub fn reset_ht40_saved() {
        S_HT40_CTRL_SAVED.store(false, Ordering::Relaxed);
        S_HT40_CTRL_DEFAULT.store(0, Ordering::Relaxed);
    }

    pub fn rx_ba_if_idx() -> u8 {
        S_RX_BA_IF_IDX.load(Ordering::Relaxed)
    }

    pub fn timeout_reclaim_count() -> u32 {
        TX_TIMEOUT_RECLAIM_COUNT.load(Ordering::Relaxed)
    }

    pub fn reset_timeout_reclaim_count() {
        TX_TIMEOUT_RECLAIM_COUNT.store(0, Ordering::Relaxed);
    }

    pub unsafe fn call_setup_rx_chain_and_count() -> usize {
        setup_rx_chain();
        let mut cnt = 0usize;
        let mut cur = *RX_CHAIN_BEGIN.get();
        while !cur.is_null() && cnt < 64 {
            cnt += 1;
            cur = (*cur).next;
        }
        cnt
    }

    pub unsafe fn set_rx_chain_bounds(begin: *mut dma_list_item, last: *mut dma_list_item) {
        RX_CHAIN_MUX.enter();
        *RX_CHAIN_BEGIN.get() = begin;
        *RX_CHAIN_LAST.get() = last;
        *LAST_RX_ACTIVITY_US.get() = platform::time_us();
        *RX_WATCHDOG_THRESHOLD_US.get() = RX_WATCHDOG_INIT_US;
        RX_CHAIN_MUX.exit();
    }

    pub unsafe fn rx_watchdog_threshold_us() -> i64 {
        RX_CHAIN_MUX.enter();
        let v = *RX_WATCHDOG_THRESHOLD_US.get();
        RX_CHAIN_MUX.exit();
        v
    }

    pub unsafe fn rx_pool_item(idx: usize) -> *mut dma_list_item {
        (*S_RX_POOL.get())[idx]
    }

    pub fn tx_slots_full_count() -> u32 {
        S_TX_SLOTS_FULL_COUNT.load(Ordering::Relaxed)
    }

    pub fn reset_tx_slots_full_count() {
        S_TX_SLOTS_FULL_COUNT.store(0, Ordering::Relaxed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    static UNIT_LOCK: Mutex<()> = Mutex::new(());

    fn make_frame(buf: &mut [u8], frame: &mut rs_smart_frame_t, len: usize) {
        buf[0] = 0x08;
        buf[1] = 0x00;
        buf[4..10].copy_from_slice(&[0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x01]);
        frame.payload = buf.as_mut_ptr();
        frame.payload_length = len;
        frame.payload_size = buf.len();
        frame.rate = 0x0b;
        frame.flags = RS_TX_FLAG_REPORT_STATUS as u8;
        frame.crypto_key_slot = 0x1f;
        frame.tid = 0;
        frame.tx_retries_limit = 3;
        frame.tx_ctx = ptr::null_mut();
    }

    #[test]
    fn reclaim_does_not_cross_slot_false_trigger() {
        let _g = UNIT_LOCK.lock().unwrap();
        mmio::mock_reset();
        platform::host_reset_mock(16, 100_000);
        unsafe {
            host_test::reset_tx_state();
            host_test::reset_timeout_reclaim_count();

            let mut buf = [0u8; 64];
            let mut f = std::mem::zeroed::<rs_smart_frame_t>();
            make_frame(&mut buf, &mut f, 32);
            assert!(transmit_80211_frame(&mut f));
            // Non-high-priority frame uses slot 1.
            assert!(host_test::tx_slot_in_use(1));

            // Simulate PLCP idle on slot 1, and an error bit belonging only to slot 2.
            mmio::clear_bits32(tx_plcp0_addr(1), 0xc000_0000);
            mmio::mock_set_reg(WIFI_TXQ_GET_STATE_ERROR, 1u32 << 2);
            platform::HOST_MOCK.lock().unwrap().time_us = 120_000; // age 20ms > 10ms

            reclaim_tx_errors_and_timeouts(true);
            assert!(host_test::tx_slot_in_use(1));
            assert_eq!(host_test::timeout_reclaim_count(), 0);

            // Setting slot 1's TXQ medium-timeout bit (bit 17 = `1 << (16 + 1)`) retries up to
            // `tx_retries_limit` (3) and reclaims on the 4th timeout once retries are exhausted.
            for r in 1..=3u8 {
                mmio::mock_set_reg(WIFI_TXQ_GET_STATE_ERROR, 1u32 << (16 + 1));
                reclaim_tx_errors_and_timeouts(true);
                assert!(host_test::tx_slot_in_use(1));
                assert_eq!(host_test::tx_slot_retries_done(1), r);
                assert_eq!(host_test::timeout_reclaim_count(), 0);
            }
            mmio::mock_set_reg(WIFI_TXQ_GET_STATE_ERROR, 1u32 << (16 + 1));
            reclaim_tx_errors_and_timeouts(true);
            assert!(!host_test::tx_slot_in_use(1));
            assert_eq!(host_test::timeout_reclaim_count(), 1);
        }
    }

    #[test]
    fn reclaim_clears_slot_err_even_when_plcp_remains_armed() {
        let _g = UNIT_LOCK.lock().unwrap();
        mmio::mock_reset();
        platform::host_reset_mock(16, 100_000);
        unsafe {
            host_test::reset_tx_state();
            host_test::reset_timeout_reclaim_count();

            let mut buf = [0u8; 64];
            let mut f = std::mem::zeroed::<rs_smart_frame_t>();
            make_frame(&mut buf, &mut f, 32);
            *f.payload = 0x80; // Beacon
            f.flags = RS_TX_FLAG_NO_ACK as u8;
            f.rate = 0x00;
            assert!(transmit_80211_frame(&mut f));
            assert!(host_test::tx_slot_in_use(0) || host_test::tx_slot_in_use(1));
            let s = if host_test::tx_slot_in_use(1) { 1 } else { 0 };

            // Live ESP32-S3 symptom on NO_ACK beacon: plcp0[31:30] still 0xc, err has slot bit, cmp == 0.
            // While `own == 1` (pre-air virtual/PTI collision), wait during the 450 us grace window
            // if TX_EN is still high, then re-arm up to 3 times without dropping the beacon.
            mmio::set_bits32(tx_plcp0_addr(s as u32), 0xc000_0000);
            mmio::mock_set_reg(WIFI_TXQ_GET_STATE_ERROR, 1u32 << s);
            mmio::mock_set_reg(WIFI_TXQ_GET_STATE_COMPLETE, 0);

            platform::HOST_MOCK.lock().unwrap().time_us = 100_300;
            reclaim_tx_errors_and_timeouts(false);
            assert!(host_test::tx_slot_in_use(s));
            assert_eq!(host_test::tx_slot_pre_air_rearms(s), 0);

            platform::HOST_MOCK.lock().unwrap().time_us = 100_500;
            reclaim_tx_errors_and_timeouts(false);
            assert!(host_test::tx_slot_in_use(s));
            assert_eq!(host_test::tx_slot_pre_air_rearms(s), 1);

            // Once DMA has fetched the NO_ACK beacon (`own == 0`), a subsequent error reclaims immediately.
            host_test::tx_slot_clear_dma_owner(s, 0);
            mmio::set_bits32(tx_plcp0_addr(s as u32), 0xc000_0000);
            mmio::mock_set_reg(WIFI_TXQ_GET_STATE_ERROR, 1u32 << s);
            platform::HOST_MOCK.lock().unwrap().time_us += 600;
            reclaim_tx_errors_and_timeouts(false);
            assert!(!host_test::tx_slot_in_use(s));
            assert_eq!(host_test::timeout_reclaim_count(), 1);
            assert_eq!(mmio::read32(tx_plcp0_addr(s as u32)) & 0xc000_0000, 0);
        }
    }

    #[test]
    fn reclaim_retries_ampdu_slot_err_with_rate_stepdown_before_dropping() {
        let _g = UNIT_LOCK.lock().unwrap();
        mmio::mock_reset();
        platform::host_reset_mock(16, 200_000);
        unsafe {
            host_test::reset_tx_state();
            host_test::reset_timeout_reclaim_count();

            let mut buf = [0u8; 64];
            let mut f = std::mem::zeroed::<rs_smart_frame_t>();
            make_frame(&mut buf, &mut f, 36);
            *f.payload = 0x88; // QoS Data
            f.rate = 0x1f; // MCS7 SGI
            f.flags = (RS_TX_FLAG_AMPDU | RS_TX_FLAG_REPORT_STATUS) as u8;
            f.tx_retries_limit = 6;
            assert!(transmit_80211_frame(&mut f));
            assert!(host_test::tx_slot_in_use(1));
            assert!(host_test::tx_slot_last_was_ampdu(1));

            let expected_rates = [0x1f, 0x1f, 0x17, 0x17, 0x15, 0x13];
            for (i, &exp_rate) in expected_rates.iter().enumerate() {
                // Simulate ESP32-S3 on-air BA_WAIT miss (`own == 0`): plcp0 stays armed (0xc000_0000),
                // slot_err set, cmp == 0.
                host_test::tx_slot_clear_dma_owner(1, 0);
                mmio::set_bits32(tx_plcp0_addr(1), 0xc000_0000);
                mmio::mock_set_reg(WIFI_TXQ_GET_STATE_ERROR, 1u32 << 1);
                mmio::mock_set_reg(WIFI_TXQ_GET_STATE_COMPLETE, 0);
                platform::HOST_MOCK.lock().unwrap().time_us += 2_000;

                reclaim_tx_errors_and_timeouts(true);
                assert!(host_test::tx_slot_in_use(1));
                assert_eq!(host_test::tx_slot_retries_done(1), (i + 1) as u8);
                assert_eq!(host_test::tx_slot_rate(1), exp_rate);
                // Single-frame AMPDU retry falls back to non-AMPDU ACK_WAIT!
                assert!(!host_test::tx_slot_last_was_ampdu(1));
                assert_ne!(*f.payload.add(1) & 0x08, 0); // FC.Retry set
                assert_eq!(host_test::timeout_reclaim_count(), 0);
            }

            // 7th on-air error (retries_done == retries_limit == 6) finally reclaims and reports failure.
            host_test::tx_slot_clear_dma_owner(1, 0);
            mmio::set_bits32(tx_plcp0_addr(1), 0xc000_0000);
            mmio::mock_set_reg(WIFI_TXQ_GET_STATE_ERROR, 1u32 << 1);
            reclaim_tx_errors_and_timeouts(true);
            assert!(!host_test::tx_slot_in_use(1));
            assert_eq!(host_test::timeout_reclaim_count(), 1);
        }
    }

    #[test]
    fn retry_reasserts_tx_en_and_default_timeout() {
        let _g = UNIT_LOCK.lock().unwrap();
        mmio::mock_reset();
        platform::host_reset_mock(16, 200_000);
        unsafe {
            host_test::reset_tx_state();

            let mut buf = [0u8; 64];
            let mut f = std::mem::zeroed::<rs_smart_frame_t>();
            make_frame(&mut buf, &mut f, 32);
            assert!(transmit_80211_frame(&mut f));
            assert!(host_test::tx_slot_in_use(1));

            // Simulate hardware clearing TX_EN and timeout before reporting error+complete.
            mmio::mock_set_reg(tx_config_addr(1), 0x1000_0000);
            mmio::mock_set_reg(WIFI_TXQ_GET_STATE_COMPLETE, 1u32 << 1);
            mmio::mock_set_reg(WIFI_TXQ_GET_STATE_ERROR, 1u32 << 1);

            process_tx_complete();
            assert!(host_test::tx_slot_in_use(1));
            assert_eq!(host_test::tx_slot_retries_done(1), 1);
            let cfg = mmio::read32(tx_config_addr(1));
            assert_ne!(cfg & WIFI_TX_CONFIG_TX_EN_BIT, 0);
            assert_eq!(cfg & 0x0fff, WIFI_TX_CONFIG_DEFAULT_TIMEOUT);
        }
    }

    #[test]
    fn rx_crypto_status_returns_none_for_4addr_and_mcast_even_on_hw_err_state() {
        let _g = UNIT_LOCK.lock().unwrap();
        mmio::mock_reset();
        unsafe {
            host_test::reset_crypto_state();
            openmac_hw_set_operating_mode(rs_operating_mode_t::RS_MODE_MESH_AP);

            let mut pkt_buf = [0u8; std::mem::size_of::<wifi_promiscuous_pkt_openmac_t>() + 48];
            let pkt = pkt_buf.as_mut_ptr() as *mut wifi_promiscuous_pkt_openmac_t;
            let mut item: dma_list_item = std::mem::zeroed();
            item.packet = pkt;
            (*pkt).rx_ctrl.set_sig_len(40);
            let pl = (*pkt).payload.as_mut_ptr();
            *pl.add(0) = 0x08; // Data
            *pl.add(1) = 0x43; // Protected + 4-addr (ToDS=1, FromDS=1)
            *pl.add(4) = 0x02;
            (*pkt).rx_ctrl.set_rx_state(0x41); // Non-zero MIC err state

            assert_eq!(
                openmac_hw_dma_get_hw_crypto_status(&item),
                rs_rx_hw_crypto_status_t::RS_RX_CRYPTO_NONE
            );

            // 2-addr multicast data frame with Protected=1 and non-zero rx_state
            *pl.add(1) = 0x42;
            *pl.add(4) = 0xff;
            assert_eq!(
                openmac_hw_dma_get_hw_crypto_status(&item),
                rs_rx_hw_crypto_status_t::RS_RX_CRYPTO_NONE
            );
        }
    }

    #[test]
    fn mesh_ap_filter_setup_preserves_mesh_ba_if_idx() {
        let _g = UNIT_LOCK.lock().unwrap();
        mmio::mock_reset();
        unsafe {
            let mesh_mac: [u8; 6] = [0x02, 0x10, 0x20, 0x30, 0x40, 0x08];
            let ap_mac: [u8; 6] = [0x02, 0x10, 0x20, 0x30, 0x40, 0x09];
            openmac_hw_set_operating_mode(rs_operating_mode_t::RS_MODE_MESH_AP);
            filters_set_mesh_mode(0, mesh_mac.as_ptr());
            assert_eq!(host_test::rx_ba_if_idx(), 0);
            filters_set_ap_mode(1, ap_mac.as_ptr());
            assert_eq!(host_test::rx_ba_if_idx(), 0);

            // Outside mesh mode, AP mode still selects its own slot index.
            openmac_hw_set_operating_mode(rs_operating_mode_t::RS_MODE_APSTA);
            filters_set_ap_mode(1, ap_mac.as_ptr());
            assert_eq!(host_test::rx_ba_if_idx(), 1);
        }
    }

    #[test]
    fn ba_rx_setup_vif_programs_explicit_if_idx() {
        let _g = UNIT_LOCK.lock().unwrap();
        mmio::mock_reset();
        unsafe {
            host_test::reset_ba_state();
            let mesh_mac: [u8; 6] = [0x02, 0x10, 0x20, 0x30, 0x40, 0x08];
            let phone_mac: [u8; 6] = [0x02, 0xa0, 0xb0, 0xc0, 0xd0, 0x35];
            openmac_hw_set_operating_mode(rs_operating_mode_t::RS_MODE_MESH_AP);
            filters_set_mesh_mode(0, mesh_mac.as_ptr());
            assert_eq!(host_test::rx_ba_if_idx(), 0);

            // SoftAP client setup explicitly specifies VIF slot 1 even while S_RX_BA_IF_IDX == 0.
            assert!(openmac_hw_ba_rx_setup_vif(phone_mac.as_ptr(), 0, 0x10, 8, 1));
            let s0 = host_test::ba_rx_session(0);
            assert!(s0.active);
            assert_eq!(s0.if_idx, 1);
            let mac_hi = mmio::read32(WIFI_MAC_RX_BA_AGREEMENT_BASE + 0x04);
            assert_eq!((mac_hi >> 16) & 0x03, 1);
        }
    }

    #[test]
    fn hw_crypto_mesh_gate_and_idf_key_table_layout() {
        let _g = UNIT_LOCK.lock().unwrap();
        mmio::mock_reset();
        unsafe {
            host_test::reset_crypto_state();
            let phone: [u8; 6] = [0x02, 0xa0, 0xb0, 0xc0, 0xd0, 0x35];
            let mesh_peer: [u8; 6] = [0x10, 0x22, 0x33, 0x44, 0x55, 0x66];
            let key: [u8; 16] = [0x42; 16];
            let base = WIFI_CRYPTO_BASE_ADDR;
            let slot_base = WIFI_CRYPTO_KEY_TABLE_BASE + 8 * WIFI_CRYPTO_KEY_SLOT_STRIDE;

            // Mesh modes refuse hardware keys: WIFI_RX_SNIFFER_CTRL bit 15
            // (required for 4-addr mesh RX) leaves RX ciphertext un-decrypted
            // with rx_state == 0 (bench-verified on ESP32-S3).
            openmac_hw_set_operating_mode(rs_operating_mode_t::RS_MODE_MESH_AP);
            assert!(!openmac_hw_crypto_set_key(
                8,
                phone.as_ptr(),
                rs_key_cipher_t::RS_KEY_CIPHER_CCMP_128,
                key.as_ptr(),
                true,
            ));
            openmac_hw_set_operating_mode(rs_operating_mode_t::RS_MODE_MESH);
            assert!(!openmac_hw_crypto_set_key(
                8,
                phone.as_ptr(),
                rs_key_cipher_t::RS_KEY_CIPHER_CCMP_128,
                key.as_ptr(),
                true,
            ));
            assert_eq!(mmio::read32(base + WIFI_CRYPTO_KEY_VALID_OFF), 0);

            let mut pkt_buf = [0u8; std::mem::size_of::<wifi_promiscuous_pkt_openmac_t>() + 48];
            let pkt = pkt_buf.as_mut_ptr() as *mut wifi_promiscuous_pkt_openmac_t;
            let mut item: dma_list_item = std::mem::zeroed();
            item.packet = pkt;
            (*pkt).rx_ctrl.set_sig_len(40);
            (*pkt).rx_ctrl.set_rx_state(0);
            let pl = (*pkt).payload.as_mut_ptr();

            openmac_hw_set_operating_mode(rs_operating_mode_t::RS_MODE_MESH_AP);
            *pl.add(0) = 0x88;
            *pl.add(1) = 0x41; // ToDS=1, FromDS=0, Protected=1
            *pl.add(4) = 0x02;
            ptr::copy_nonoverlapping(phone.as_ptr(), pl.add(10), 6);
            assert_eq!(
                openmac_hw_dma_get_hw_crypto_status(&item),
                rs_rx_hw_crypto_status_t::RS_RX_CRYPTO_NONE
            );

            // Non-mesh mode programs the ESP-IDF-verified key-table layout.
            openmac_hw_set_operating_mode(rs_operating_mode_t::RS_MODE_APSTA);
            assert!(openmac_hw_crypto_set_key(
                8,
                phone.as_ptr(),
                rs_key_cipher_t::RS_KEY_CIPHER_CCMP_128,
                key.as_ptr(),
                true,
            ));
            // hal_crypto_init + hal_crypto_enable mirror.
            assert_eq!(mmio::read32(base + 0x00), WIFI_CRYPTO_ENABLE_CTRL_STA);
            assert_eq!(mmio::read32(base + 0x04), WIFI_CRYPTO_ENABLE_CTRL_AP);
            assert_eq!(mmio::read32(base + 0x08), 0);
            assert_eq!(mmio::read32(base + 0x0c), 0);
            assert_eq!(mmio::read32(base + 0x10), 0);
            assert_eq!(
                mmio::read32(base + 0x40) & WIFI_CRYPTO_INIT_MISC_VAL,
                WIFI_CRYPTO_INIT_MISC_VAL
            );
            // Slot words: MAC lo, MAC hi | cipher field 4 << 18, raw key, zeros.
            assert_eq!(mmio::read32(slot_base), 0xc0b0_a002);
            assert_eq!(mmio::read32(slot_base + 0x04), 0x0010_35d0);
            for w in 0..4 {
                assert_eq!(mmio::read32(slot_base + 0x08 + w * 4), 0x4242_4242);
            }
            for w in 4..10 {
                assert_eq!(mmio::read32(slot_base + 0x08 + w * 4), 0);
            }
            // Mandatory per-slot valid bit.
            assert_ne!(
                mmio::read32(base + WIFI_CRYPTO_KEY_VALID_OFF) & (1u32 << 8),
                0
            );
            // Slot 8 active + pairwise + TA match => hardware RX crypto OK.
            assert_eq!(
                openmac_hw_dma_get_hw_crypto_status(&item),
                rs_rx_hw_crypto_status_t::RS_RX_CRYPTO_HW_OK
            );

            // 4-addr data still always returns NONE regardless of mode.
            *pl.add(1) = 0x43;
            ptr::copy_nonoverlapping(mesh_peer.as_ptr(), pl.add(10), 6);
            assert_eq!(
                openmac_hw_dma_get_hw_crypto_status(&item),
                rs_rx_hw_crypto_status_t::RS_RX_CRYPTO_NONE
            );

            // Clear removes the valid bit and zeroes the slot.
            openmac_hw_crypto_clear_key(8);
            assert_eq!(
                mmio::read32(base + WIFI_CRYPTO_KEY_VALID_OFF) & (1u32 << 8),
                0
            );
            assert_eq!(mmio::read32(slot_base), 0);
            assert_eq!(mmio::read32(slot_base + 0x04), 0);
        }
    }

    #[test]
    fn ps_poll_control_frame_accepted_in_mesh_ap() {
        let _g = UNIT_LOCK.lock().unwrap();
        mmio::mock_reset();
        unsafe {
            iface_1_mac_addr = [0x02, 0x10, 0x20, 0x30, 0x40, 0x08];
            iface_2_mac_addr = [0x02, 0x10, 0x20, 0x30, 0x40, 0x09];
            openmac_hw_set_operating_mode(rs_operating_mode_t::RS_MODE_MESH_AP);

            let mut pkt_buf = [0u8; std::mem::size_of::<wifi_promiscuous_pkt_openmac_t>() + 32];
            let pkt = pkt_buf.as_mut_ptr() as *mut wifi_promiscuous_pkt_openmac_t;
            let pl = (*pkt).payload.as_mut_ptr();
            // PS-Poll: ftype=1, stype=10 -> fc0 = 0xa4; 16B MAC + 4B FCS = 20B
            *pl.add(0) = 0xa4;
            *pl.add(1) = 0x00;
            ptr::copy_nonoverlapping(ptr::addr_of!(iface_2_mac_addr) as *const u8, pl.add(4), 6);
            (*pkt).rx_ctrl.set_sig_len(20);
            assert!(should_accept_rx_frame(pkt));

            // Truncated (<20B) or multicast PS-Poll rejected.
            (*pkt).rx_ctrl.set_sig_len(19);
            assert!(!should_accept_rx_frame(pkt));
            (*pkt).rx_ctrl.set_sig_len(20);
            *pl.add(4) = 0xff;
            assert!(!should_accept_rx_frame(pkt));
        }
    }

    #[test]
    fn setup_rx_chain_gracefully_handles_oom_past_ten_buffers() {
        let _g = UNIT_LOCK.lock().unwrap();
        mmio::mock_reset();
        platform::host_reset_mock(16, 100_000);
        unsafe {
            assert_eq!(RX_BUFFER_SIZE, 3968);
            assert_eq!(RX_BUFFER_AMOUNT, 20);
            // Fail on the 19th dma_malloc call: 9 full (item+packet) pairs = 18 calls,
            // then buffer #9 (i=9 >= 8) gets item (call 18) and fails on packet (call 19) -> frees item and breaks with 9 buffers.
            platform::HOST_MOCK.lock().unwrap().dma_malloc_fail_after = Some(19);
            let allocated = host_test::call_setup_rx_chain_and_count();
            assert_eq!(allocated, 9);
            assert_eq!(platform::HOST_MOCK.lock().unwrap().dma_free_calls, 1);

            // Also verify 64 KiB internal DMA headroom cap stops expansion past 8 before starving interface_init().
            platform::host_reset_mock(16, 100_000);
            let per_buf = core::mem::size_of::<dma_list_item>() + RX_BUFFER_SIZE;
            // Budget for 8 baseline + 1 extra buffer + 64 KiB headroom (10th buffer would dip below 64 KiB).
            platform::HOST_MOCK.lock().unwrap().dma_free_bytes = 64 * 1024 + 9 * per_buf + 64;
            let capped = host_test::call_setup_rx_chain_and_count();
            assert_eq!(capped, 9);
            assert!(platform::dma_free_bytes() >= 64 * 1024);
        }
    }

    #[test]
    fn submit_tx_frames_reclaims_completed_slot_inline_when_data_slots_full() {
        let _g = UNIT_LOCK.lock().unwrap();
        mmio::mock_reset();
        platform::host_reset_mock(32, 100_000);
        unsafe {
            host_test::reset_tx_state();
            host_test::reset_tx_slots_full_count();

            // Fill all 3 ESP32-S3 bulk data slots (slots 1..TX_SLOT_CNT).
            let mut bufs = [[0u8; 64]; TX_SLOT_CNT + 1];
            let mut frames = [std::mem::zeroed::<rs_smart_frame_t>(); TX_SLOT_CNT + 1];
            for i in 0..(TX_SLOT_CNT + 1) {
                make_frame(&mut bufs[i], &mut frames[i], 48);
                *frames[i].payload = 0x88; // QoS Data (non-high-prio -> slots 1..TX_SLOT_CNT)
            }
            for i in 0..(TX_SLOT_CNT - 1) {
                assert!(transmit_80211_frame(&mut frames[i]));
            }
            for s in 1..TX_SLOT_CNT {
                assert!(host_test::tx_slot_in_use(s));
            }

            // Without any hardware completion, 4th bulk data frame returns false and increments full count.
            assert!(!transmit_80211_frame(&mut frames[TX_SLOT_CNT - 1]));
            assert_eq!(host_test::tx_slots_full_count(), 1);

            // Hardware completes slot 2 while wifi_hardware_task hasn't woken yet:
            // inline process_tx_complete_inner(false) inside submit_tx_frames frees slot 2 and succeeds!
            mmio::mock_set_reg(WIFI_TXQ_GET_STATE_COMPLETE, 1u32 << 2);
            assert!(transmit_80211_frame(&mut frames[TX_SLOT_CNT]));
            assert!(host_test::tx_slot_in_use(2));
            assert_eq!(host_test::tx_slots_full_count(), 1);
            assert_eq!(platform::HOST_MOCK.lock().unwrap().recycled_frames.len(), 1);
            // Inline path must never run PHY tx_pwctrl_background directly on rust_mac_task.
            assert_eq!(platform::HOST_MOCK.lock().unwrap().pwctrl_calls, 0);
        }
    }

    #[test]
    fn tx_duration_register_mirrors_duration_id_and_unicast_nav_fallback() {
        let _g = UNIT_LOCK.lock().unwrap();
        mmio::mock_reset();
        platform::host_reset_mock(32, 100_000);
        unsafe {
            host_test::reset_tx_state();

            // 1. Unicast QoS Data frame with Duration/ID == 0 gets 60 us in register and payload[2..4].
            let mut data_buf = [0u8; 64];
            let mut data_f = std::mem::zeroed::<rs_smart_frame_t>();
            make_frame(&mut data_buf, &mut data_f, 48);
            *data_f.payload = 0x88;
            assert!(transmit_80211_frame(&mut data_f));
            assert_eq!(mmio::read32(tx_duration_addr(1)), 0x003c_003c);
            assert_eq!(u16::from_le_bytes([data_buf[2], data_buf[3]]), 60);

            mmio::mock_set_reg(WIFI_TXQ_GET_STATE_COMPLETE, 1u32 << 1);
            process_tx_complete();

            // A supplied Duration value is preserved and mirrored to both halves.
            let mut duration_buf = [0u8; 64];
            let mut duration_f = std::mem::zeroed::<rs_smart_frame_t>();
            make_frame(&mut duration_buf, &mut duration_f, 48);
            duration_buf[2..4].copy_from_slice(&0x1234u16.to_le_bytes());
            assert!(transmit_80211_frame(&mut duration_f));
            assert_eq!(mmio::read32(tx_duration_addr(1)), 0x1234_1234);
            assert_eq!(u16::from_le_bytes([duration_buf[2], duration_buf[3]]), 0x1234);

            mmio::mock_set_reg(WIFI_TXQ_GET_STATE_COMPLETE, 1u32 << 1);
            process_tx_complete();

            // 2. Control frame (PS-Poll fc0 = 0xa4) carrying AID 0xc002 in [2..4] must preserve [2..4]!
            let mut ctrl_buf = [0u8; 32];
            let mut ctrl_f = std::mem::zeroed::<rs_smart_frame_t>();
            make_frame(&mut ctrl_buf, &mut ctrl_f, 16);
            ctrl_buf[0] = 0xa4; // Control PS-Poll ((fc0 & 0x0c) == 0x04)
            ctrl_buf[2..4].copy_from_slice(&0xc002u16.to_le_bytes());
            ctrl_f.flags = 0; // High-priority control frame -> slot 0
            assert!(transmit_80211_frame(&mut ctrl_f));
            assert_eq!(mmio::read32(tx_duration_addr(0)), 0xc002_c002);
            assert_eq!([ctrl_buf[2], ctrl_buf[3]], 0xc002u16.to_le_bytes());

            mmio::mock_set_reg(WIFI_TXQ_GET_STATE_COMPLETE, 1u32 << 0);
            process_tx_complete();

            // 3. NO_ACK broadcast beacon keeps Duration == 0 in both register and payload[2..4].
            let mut bcn_buf = [0u8; 64];
            let mut bcn_f = std::mem::zeroed::<rs_smart_frame_t>();
            make_frame(&mut bcn_buf, &mut bcn_f, 48);
            bcn_buf[0] = 0x80; // Beacon
            bcn_f.flags = RS_TX_FLAG_NO_ACK as u8;
            assert!(transmit_80211_frame(&mut bcn_f));
            assert_eq!(mmio::read32(tx_duration_addr(0)), 0);
            assert_eq!([bcn_buf[2], bcn_buf[3]], [0x00, 0x00]);
        }
    }

    #[test]
    fn single_mpdu_ht_retry_steps_down_rate_and_reprograms_plcp_while_reporting_orig_rate() {
        let _g = UNIT_LOCK.lock().unwrap();
        mmio::mock_reset();
        platform::host_reset_mock(32, 300_000);
        unsafe {
            host_test::reset_tx_state();

            let mut buf = [0u8; 64];
            let mut f = std::mem::zeroed::<rs_smart_frame_t>();
            make_frame(&mut buf, &mut f, 48);
            *f.payload = 0x88; // Single-MPDU QoS Data (non-AMPDU)
            f.rate = 0x1f; // MCS7 Short GI
            f.flags = RS_TX_FLAG_REPORT_STATUS as u8;
            f.tx_retries_limit = 10;
            assert!(transmit_80211_frame(&mut f));
            assert!(host_test::tx_slot_in_use(1));
            assert_eq!(host_test::tx_slot_rate(1), 0x1f);
            assert_ne!(mmio::read32(tx_ht_sig_addr(1)) & (1u32 << 31), 0); // SGI set

            // Expected 3-stage step-down at retries (2, 5, 8):
            // r1: 0x1f, r2..4: 0x15 (MCS5 LGI), r5..7: 0x13 (MCS3 LGI), r8: 0x11 (MCS1 LGI).
            let expected = [0x1f, 0x15, 0x15, 0x15, 0x13, 0x13, 0x13, 0x11];
            for (idx, &exp_rate) in expected.iter().enumerate() {
                mmio::mock_set_reg(WIFI_TXQ_GET_STATE_ERROR, 1u32 << 1);
                mmio::mock_set_reg(WIFI_TXQ_GET_STATE_COMPLETE, 1u32 << 1);
                process_tx_complete();
                let rt = (idx + 1) as u8;
                assert_eq!(host_test::tx_slot_retries_done(1), rt);
                assert_eq!(host_test::tx_slot_rate(1), exp_rate);
                assert_ne!(buf[1] & 0x08, 0); // IEEE 802.11 FC.Retry set
                if rt >= 2 {
                    assert_eq!((mmio::read32(tx_plcp1_addr(1)) >> 12) & 0x1f, exp_rate);
                    assert_eq!(mmio::read32(tx_ht_sig_addr(1)) & 0x07, exp_rate & 0x07);
                    assert_eq!(mmio::read32(tx_ht_sig_addr(1)) & (1u32 << 31), 0);
                }
            }

            // Succeeds on Retry 8 -> TX status reports orig_rate (0x1f) and retry_count == 8!
            mmio::mock_set_reg(WIFI_TXQ_GET_STATE_COMPLETE, 1u32 << 1);
            process_tx_complete();
            assert!(!host_test::tx_slot_in_use(1));
            let st = platform::HOST_MOCK.lock().unwrap();
            assert_eq!(st.tx_statuses.len(), 1);
            assert!(st.tx_statuses[0].acked);
            assert_eq!(st.tx_statuses[0].retry_count, 8);
            assert_eq!(st.tx_statuses[0].rate, 0x1f);

            // Verify floor at 0x10 (MCS0 LGI, never 1 Mbps DSSS).
            assert_eq!(step_down_ht_retry_rate(0x18), 0x10);
            assert_eq!(step_down_ht_retry_rate(0x11), 0x10);
        }
    }

    #[test]
    fn rs_recycle_dma_item_never_skips_unread_head_and_respects_tx_paused() {
        let _g = UNIT_LOCK.lock().unwrap();
        mmio::mock_reset();
        host_test::set_tx_paused(false);
        unsafe {
            assert!(is_rx_dscr_idle(0x0));
            assert!(is_rx_dscr_idle(0x3fc0_0000));
            assert!(is_rx_dscr_idle(0x3ff0_0000));
            assert!(!is_rx_dscr_idle(0x3fc0_0004));

            let mut items: [dma_list_item; 3] = std::mem::zeroed();
            // items[0]: unread frame at head (owner=0, has_data=1).
            items[0].set_size(RX_BUFFER_SIZE as u16);
            items[0].set_owner(0);
            items[0].set_has_data(1);
            items[0].next = &mut items[1] as *mut dma_list_item;

            // items[1]: free descriptor behind items[0].
            items[1].set_size(RX_BUFFER_SIZE as u16);
            items[1].set_owner(1);
            items[1].set_has_data(0);
            items[1].next = ptr::null_mut();

            items[2].set_size(RX_BUFFER_SIZE as u16);

            host_test::set_rx_chain_bounds(
                &mut items[0] as *mut dma_list_item,
                &mut items[1] as *mut dma_list_item,
            );
            mmio::mock_set_reg(WIFI_NEXT_RX_DSCR, 0x3fc0_0000);
            mmio::mock_set_reg(WIFI_BASE_RX_DSCR, 0);
            mmio::mock_set_reg(WIFI_MAC_BITMASK_084, 0);

            // Must NOT skip past unread head items[0]!
            rs_recycle_dma_item(&mut items[2] as *mut dma_list_item);
            assert_eq!(mmio::read32(WIFI_BASE_RX_DSCR), 0);

            // While S_TX_PAUSED is true, recycling onto an empty chain links descriptors
            // without touching WIFI_BASE_RX_DSCR or WIFI_MAC_BITMASK_084.
            host_test::set_rx_chain_bounds(ptr::null_mut(), ptr::null_mut());
            host_test::set_tx_paused(true);
            rs_recycle_dma_item(&mut items[1] as *mut dma_list_item);
            assert_eq!(mmio::read32(WIFI_BASE_RX_DSCR), 0);
            assert_eq!(mmio::read32(WIFI_MAC_BITMASK_084) & 0x8000_0000, 0);

            // Once unpaused and head is free (owner=1, has_data=0), recycling restarts DMA at head!
            host_test::set_tx_paused(false);
            rs_recycle_dma_item(&mut items[2] as *mut dma_list_item);
            assert_eq!(
                mmio::read32(WIFI_BASE_RX_DSCR),
                (&items[1] as *const dma_list_item as usize) as u32
            );
            assert_ne!(mmio::read32(WIFI_MAC_BITMASK_084) & 0x8000_0000, 0);

            host_test::set_rx_chain_bounds(ptr::null_mut(), ptr::null_mut());
        }
    }

    #[test]
    fn handle_rx_messages_drains_aborted_head_descriptor_and_watchdog_recovers() {
        let _g = UNIT_LOCK.lock().unwrap();
        mmio::mock_reset();
        platform::host_reset_mock(16, 100_000);
        host_test::set_tx_paused(false);
        unsafe {
            host_test::reset_ba_state();
            iface_1_mac_addr = [0x02, 0x10, 0x20, 0x30, 0x40, 0x08];
            openmac_hw_set_operating_mode(rs_operating_mode_t::RS_MODE_MESH_AP);

            let mut pkt0_buf = [0u8; std::mem::size_of::<wifi_promiscuous_pkt_openmac_t>() + 48];
            let mut pkt1_buf = [0u8; std::mem::size_of::<wifi_promiscuous_pkt_openmac_t>() + 48];
            let pkt1 = pkt1_buf.as_mut_ptr() as *mut wifi_promiscuous_pkt_openmac_t;
            (*pkt1).rx_ctrl.set_sig_len(40);
            let pl1 = (*pkt1).payload.as_mut_ptr();
            *pl1.add(0) = 0x80; // Beacon mgmt frame
            *pl1.add(1) = 0x00;
            ptr::copy_nonoverlapping([0xffu8; 6].as_ptr(), pl1.add(4), 6);

            let mut items: [dma_list_item; 2] = std::mem::zeroed();
            // items[0]: aborted by HW (owner=0, has_data=0) — previously wedged the entire ring!
            items[0].set_size(RX_BUFFER_SIZE as u16);
            items[0].set_owner(0);
            items[0].set_has_data(0);
            items[0].packet = pkt0_buf.as_mut_ptr() as *mut wifi_promiscuous_pkt_openmac_t;
            items[0].next = &mut items[1] as *mut dma_list_item;

            // items[1]: valid received frame behind items[0] (owner=0, has_data=1).
            items[1].set_size(RX_BUFFER_SIZE as u16);
            items[1].set_owner(0);
            items[1].set_has_data(1);
            items[1].packet = pkt1;
            items[1].next = ptr::null_mut();

            host_test::set_rx_chain_bounds(
                &mut items[0] as *mut dma_list_item,
                &mut items[1] as *mut dma_list_item,
            );
            mmio::mock_set_reg(WIFI_NEXT_RX_DSCR, 0x3fc0_0000);

            handle_rx_messages();

            // items[0] was recycled back onto the chain (owner=1, has_data=0), and items[1] was delivered to MAC!
            assert_eq!(platform::HOST_MOCK.lock().unwrap().rx_handed_to_mac, 1);
            assert_eq!(items[0].owner(), 1);
            assert_eq!(items[0].has_data(), 0);
            assert_eq!(host_test::rx_watchdog_threshold_us(), 4_000_000);

            // At +2.1s (< 4.0s initial stepped threshold), watchdog does not fire yet.
            platform::HOST_MOCK.lock().unwrap().time_us = 2_200_000;
            assert!(!check_rx_idle_watchdog(2_200_000));

            // At +4.1s with 0 active BA sessions and stale bit 27 set in WIFI_MAC_RX_AGG_CTRL,
            // watchdog fires, clears bit 27, re-arms descriptors, steps threshold to 8s, and re-enables RX!
            items[0].set_owner(0);
            mmio::mock_set_reg(WIFI_MAC_RX_AGG_CTRL, 1 << 27);
            mmio::mock_set_reg(WIFI_MAC_BITMASK_084, 0);
            platform::HOST_MOCK.lock().unwrap().time_us = 4_200_000;
            assert!(check_rx_idle_watchdog(4_200_000));
            assert_eq!(items[0].owner(), 1);
            assert_eq!(mmio::read32(WIFI_MAC_RX_AGG_CTRL) & (1 << 27), 0);
            assert_ne!(mmio::read32(WIFI_MAC_BITMASK_084) & 0x8000_0000, 0);
            assert_eq!(host_test::rx_watchdog_threshold_us(), 8_000_000);

            // Next consecutive idle trigger requires 8s and steps up to 16s cap.
            platform::HOST_MOCK.lock().unwrap().time_us = 10_000_000;
            assert!(!check_rx_idle_watchdog(10_000_000));
            platform::HOST_MOCK.lock().unwrap().time_us = 12_300_000;
            assert!(check_rx_idle_watchdog(12_300_000));
            assert_eq!(host_test::rx_watchdog_threshold_us(), 16_000_000);

            host_test::set_rx_chain_bounds(ptr::null_mut(), ptr::null_mut());
        }
    }

    #[test]
    fn event_queue_batch_drain_and_ba_teardown_clears_agg_ctrl_bit27() {
        let _g = UNIT_LOCK.lock().unwrap();
        mmio::mock_reset();
        platform::host_reset_mock(48, 100_000);
        unsafe {
            host_test::init_event_queue(48);
            host_test::reset_ba_state();

            // Push 20 RX queue events and verify a single drain_hardware_event_queue_once call drains all 20.
            for i in 0..20u32 {
                mmio::mock_set_reg(WIFI_DMA_INT_STATUS, 0x24 | ((i & 1) << 14));
                wifi_interrupt_handler(ptr::null_mut());
            }
            let mut cause = 0u32;
            let drained = drain_hardware_event_queue_once(&mut cause, 0);
            assert_eq!(drained, 20);
            assert_ne!(cause & 0x24, 0);
            assert!(host_test::pop_event_queue().is_none());

            // Verify openmac_hw_ba_rx_teardown clears WIFI_MAC_RX_AGG_CTRL bit 27 when last session closes.
            let p1 = [0x02, 0x11, 0x22, 0x33, 0x44, 0x01];
            let p2 = [0x02, 0x11, 0x22, 0x33, 0x44, 0x02];
            assert!(openmac_hw_ba_rx_setup_vif(p1.as_ptr(), 0, 1, 8, 0));
            assert!(openmac_hw_ba_rx_setup_vif(p2.as_ptr(), 0, 1, 8, 1));
            assert_ne!(mmio::read32(WIFI_MAC_RX_AGG_CTRL) & (1 << 27), 0);
            openmac_hw_ba_rx_teardown(p1.as_ptr(), 0);
            assert_ne!(mmio::read32(WIFI_MAC_RX_AGG_CTRL) & (1 << 27), 0);
            openmac_hw_ba_rx_teardown(p2.as_ptr(), 0);
            assert_eq!(mmio::read32(WIFI_MAC_RX_AGG_CTRL) & (1 << 27), 0);

            // Verify S_RX_POOL records allocated descriptors during setup_rx_chain().
            let n = host_test::call_setup_rx_chain_and_count();
            assert_eq!(n, RX_BUFFER_AMOUNT);
            for i in 0..n {
                assert!(!host_test::rx_pool_item(i).is_null());
            }
            host_test::set_rx_chain_bounds(ptr::null_mut(), ptr::null_mut());
        }
    }

    #[test]
    fn fast_tx_err_reclaim_450us_and_empty_watchdog_recycle_rearms_rx() {
        let _g = UNIT_LOCK.lock().unwrap();
        mmio::mock_reset();
        platform::host_reset_mock(16, 100_000);
        unsafe {
            host_test::reset_tx_state();
            host_test::reset_timeout_reclaim_count();
            host_test::reset_ba_state();

            // 1) Slow 1 Mbps DSSS frame WITHOUT slot_err is never prematurely timed out at 200 ms (< 500 ms).
            let mut bcast_buf = [0u8; 64];
            let mut bcast_f = std::mem::zeroed::<rs_smart_frame_t>();
            make_frame(&mut bcast_buf, &mut bcast_f, 48);
            *bcast_f.payload = 0x88; // QoS Data -> slot 1
            bcast_f.flags = RS_TX_FLAG_NO_ACK as u8;
            bcast_f.rate = 0x00; // 1 Mbps DSSS
            assert!(transmit_80211_frame(&mut bcast_f));
            assert!(host_test::tx_slot_in_use(1));
            platform::HOST_MOCK.lock().unwrap().time_us = 300_000; // +200 ms, err == 0
            reclaim_tx_errors_and_timeouts(false);
            assert!(host_test::tx_slot_in_use(1));
            mmio::mock_set_reg(WIFI_TXQ_GET_STATE_COMPLETE, 1u32 << 1);
            process_tx_complete();
            assert!(!host_test::tx_slot_in_use(1));

            // 2) Unicast frame hitting WIFI_TXQ_GET_STATE_ERROR (cmp == 0, plcp0 armed) retries
            // immediately via reclaim_tx_errors_and_timeouts(false) once age_us > 450 us (500 us).
            let mut uni_buf = [0u8; 64];
            let mut uni_f = std::mem::zeroed::<rs_smart_frame_t>();
            make_frame(&mut uni_buf, &mut uni_f, 48);
            *uni_f.payload = 0x88;
            uni_f.flags = RS_TX_FLAG_REPORT_STATUS as u8;
            uni_f.rate = 0x1e; // MCS6 SGI
            uni_f.tx_retries_limit = 10;
            platform::HOST_MOCK.lock().unwrap().time_us = 400_000;
            assert!(transmit_80211_frame(&mut uni_f));
            assert!(host_test::tx_slot_in_use(1));
            // Simulate DMA having fetched the frame onto the air (`owner = 0`) before ACK miss.
            host_test::tx_slot_clear_dma_owner(1, 0);
            mmio::set_bits32(tx_plcp0_addr(1), 0xc000_0000);
            mmio::mock_set_reg(WIFI_TXQ_GET_STATE_ERROR, 1u32 << 1);
            mmio::mock_set_reg(WIFI_TXQ_GET_STATE_COMPLETE, 0);

            platform::HOST_MOCK.lock().unwrap().time_us = 400_400; // 400 us <= 450 us grace
            reclaim_tx_errors_and_timeouts(false);
            assert_eq!(host_test::tx_slot_retries_done(1), 0);

            platform::HOST_MOCK.lock().unwrap().time_us = 400_500; // 500 us > 450 us grace -> retries!
            reclaim_tx_errors_and_timeouts(false);
            assert!(host_test::tx_slot_in_use(1));
            assert_eq!(host_test::tx_slot_retries_done(1), 1);
            assert_eq!(mmio::read32(WIFI_TXQ_GET_STATE_ERROR) & (1u32 << 1), 0);
            assert_ne!(mmio::read32(tx_plcp0_addr(1)) & 0xc000_0000, 0);

            // Clean up slot 1 via normal completion.
            mmio::mock_set_reg(WIFI_TXQ_GET_STATE_COMPLETE, 1u32 << 1);
            process_tx_complete();
            assert!(!host_test::tx_slot_in_use(1));

            // 3) Empty-chain RX idle watchdog clears bit 31 while RX_CHAIN_BEGIN == null;
            // recycling a DMA descriptor back onto the empty chain re-programs WIFI_BASE_RX_DSCR
            // and re-asserts WIFI_MAC_BITMASK_084 bit 31 (0x8000_0000).
            host_test::set_rx_chain_bounds(ptr::null_mut(), ptr::null_mut());
            mmio::mock_set_reg(WIFI_MAC_BITMASK_084, 0x8000_0000);
            *LAST_RX_ACTIVITY_US.get() = 0;
            *RX_WATCHDOG_THRESHOLD_US.get() = RX_WATCHDOG_INIT_US;
            platform::HOST_MOCK.lock().unwrap().time_us = 5_000_000;
            assert!(check_rx_idle_watchdog(5_000_000));
            assert_eq!(mmio::read32(WIFI_MAC_BITMASK_084) & 0x8000_0000, 0);

            let mut pkt = std::mem::zeroed::<wifi_promiscuous_pkt_openmac_t>();
            let mut item = dma_list_item {
                _bitfield_align_1: [],
                _bitfield_1: rust_crate::ffi::__BindgenBitfieldUnit::new([0; 4]),
                packet: &mut pkt as *mut wifi_promiscuous_pkt_openmac_t,
                next: ptr::null_mut(),
            };
            item.set_size(RX_BUFFER_SIZE as u16);
            rs_recycle_dma_item(&mut item as *mut dma_list_item);
            assert_ne!(mmio::read32(WIFI_MAC_BITMASK_084) & 0x8000_0000, 0);
            assert_eq!(
                mmio::read32(WIFI_BASE_RX_DSCR),
                (&mut item as *mut dma_list_item) as usize as u32
            );
            host_test::set_rx_chain_bounds(ptr::null_mut(), ptr::null_mut());
        }
    }
}
