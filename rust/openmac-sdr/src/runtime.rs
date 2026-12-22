//! ESP32-S3 live runtime bridge for `openmac-sdr` (pure Rust; RX by default, TX
//! behind the `tx-lab` feature).
//!
//! Reserves dump-engine SRAM bank(s) through ESP-IDF's `.reserved_memory_address`
//! linker section without C files, provides heap-backed burst/FFT/classifier/probe
//! operations safe for an 8 KiB FreeRTOS CLI stack, and optional 3-bank arbitrary
//! I/Q DAC transmit via `openmac_sdr_tx_cw` / `openmac_sdr_tx_twotone` when the
//! `tx-lab` feature is enabled.

#[cfg(all(target_arch = "xtensa", openmac_target_esp32s3))]
#[repr(C)]
struct SocReservedRegion {
    start: usize,
    end: usize,
}

#[cfg(all(
    target_arch = "xtensa",
    openmac_target_esp32s3,
    feature = "reserve-all-banks"
))]
#[used]
#[link_section = ".reserved_memory_address"]
static OPENMAC_SDR_RESERVED_BANKS: SocReservedRegion = SocReservedRegion {
    start: 0x3fcb_0000,
    end: 0x3fce_0000,
};

#[cfg(all(
    target_arch = "xtensa",
    openmac_target_esp32s3,
    all(feature = "reserve-two-banks", not(feature = "reserve-all-banks"))
))]
#[used]
#[link_section = ".reserved_memory_address"]
static OPENMAC_SDR_RESERVED_BANKS: SocReservedRegion = SocReservedRegion {
    start: 0x3fcc_0000,
    end: 0x3fce_0000,
};

#[cfg(all(
    target_arch = "xtensa",
    openmac_target_esp32s3,
    not(any(feature = "reserve-two-banks", feature = "reserve-all-banks"))
))]
#[used]
#[link_section = ".reserved_memory_address"]
static OPENMAC_SDR_RESERVED_BANKS: SocReservedRegion = SocReservedRegion {
    start: 0x3fcd_0000,
    end: 0x3fce_0000,
};

/// Return the `(start, end)` DRAM range reserved by `openmac-sdr` in this build.
pub const fn reserved_bank_range() -> (u32, u32) {
    #[cfg(feature = "reserve-all-banks")]
    {
        (0x3fcb_0000, 0x3fce_0000)
    }
    #[cfg(all(feature = "reserve-two-banks", not(feature = "reserve-all-banks")))]
    {
        (0x3fcc_0000, 0x3fce_0000)
    }
    #[cfg(not(any(feature = "reserve-two-banks", feature = "reserve-all-banks")))]
    {
        (0x3fcd_0000, 0x3fce_0000)
    }
}

#[cfg(all(target_arch = "xtensa", openmac_target_esp32s3))]
mod device {
    use core::cell::UnsafeCell;
    #[cfg(feature = "tx-lab")]
    use core::ffi::c_long;
    use core::ffi::{c_char, c_int, c_uint, c_ulong, c_void};
    use core::slice;
    use core::sync::atomic::{AtomicBool, Ordering};
    use openmac_idf_sys::rtos::Spinlock;

    #[cfg(any(feature = "reserve-two-banks", feature = "reserve-all-banks"))]
    use crate::capture::{
        Boxcar8Decimator, PingPongStatus, PingPongTracker, PINGPONG_1P92M_SAMPLES_PER_MS,
        PINGPONG_MAX_MS, PINGPONG_MAX_PAIRS, PINGPONG_RAW_SAMPLES_PER_MS,
        PINGPONG_START_BACKSCAN,
    };
    use crate::classifier::{detect_burst_edge, edge_time_ps};
    use crate::ctdo::{CtdoLockState, CtdoState};
    use crate::dsp::{
        apply_hann_window, bin_freq_offset_hz, estimate_iq_imbalance,
        estimate_noise_floor_dbfs_x10, fft_q15, fft_shift_index, power_spectrum_dbfs_x10,
        remove_dc_offset, C16,
    };
    use crate::lo::{
        apply_xtal_ppb_to_phy_freq_mem, compute_rfpll_sdm, RadioLo, RxGainMode, DEFAULT_XTAL_HZ,
    };
    use crate::lte_scan::{
        decimate_16m_to_1p92m, scan_lte_1p92m_detailed, LteScanConfig, PssPeakSummary,
    };
    use crate::lte_tables::LteDuplex;
    use crate::probe::empirical_ksps;
    #[cfg(any(feature = "reserve-two-banks", feature = "reserve-all-banks"))]
    use crate::regs::{DUMP_BANK_WORDS, DUMP_RING_MASK, RING_SENTINEL};
    use crate::regs::{
        apply_bank_owner, bank_base, bank_usage_bit, check_bank_safe_live, live_sram_bounds,
        read_ccount, DumpConfig, DumpCtrl, AGC_FORCE_REG, AGC_LIVE_REG, BBTOP_BLOCK, BBTOP_HOST,
        BBTOP_LPF_REG_I, BBTOP_LPF_REG_Q, BURST_SENTINEL, CKGEN_BLOCK, CKGEN_HOST,
        CKGEN_LO_DIV_REG, DAC_TRIG_REG, DUMP_CONFIG_IQ, DUMP_CONFIG_REG, DUMP_CTRL_DONE_BIT,
        DUMP_CTRL_ENABLE_BIT, DUMP_CTRL_REG, DUMP_CTRL_TRIGGER_BIT, DUMP_TIMEOUT_US,
        DUMP_WRITE_INDEX_REG, RFPLL_CAP_BLOCK, RFPLL_HOST, RFPLL_SDM_BLOCK, SRAM_USAGE_3_REG,
    };
    use crate::{IqSample, SdrError, SdrRate};
    use openmac_idf_sys::mmio::{read32, write32};

    const MALLOC_CAP_SPIRAM: u32 = 1 << 10;
    const MALLOC_CAP_INTERNAL: u32 = 1 << 11;
    const MALLOC_CAP_8BIT: u32 = 1 << 2;

    extern "C" {
        fn printf(fmt: *const c_char, ...) -> c_int;
        fn calloc(nmemb: usize, size: usize) -> *mut c_void;
        fn free(ptr: *mut c_void);
        fn heap_caps_calloc(nmemb: usize, size: usize, caps: u32) -> *mut c_void;
        fn heap_caps_get_free_size(caps: u32) -> usize;
        fn heap_caps_get_largest_free_block(caps: u32) -> usize;
        fn ets_get_cpu_frequency() -> u32;
        fn vTaskDelay(ticks_to_delay: u32);
    }

    #[inline]
    unsafe fn alloc_psram_only(nmemb: usize, size: usize) -> *mut c_void {
        heap_caps_calloc(nmemb, size, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT)
    }

    #[inline]
    fn cpu_hz() -> u32 {
        let mhz = unsafe { ets_get_cpu_frequency() };
        if mhz >= 40 && mhz <= 300 {
            mhz * 1_000_000
        } else {
            160_000_000
        }
    }

    struct SyncCell<T>(UnsafeCell<T>);
    unsafe impl<T> Sync for SyncCell<T> {}

    struct SdrRuntimeState {
        inited: bool,
        freq_mhz: u32,
        fofs_khz: i32,
        gain_auto: bool,
        gain_idx: u8,
        bw_mhz: u32,
        lo: Option<RadioLo>,
        ctdo: CtdoState,
    }

    impl SdrRuntimeState {
        const fn new() -> Self {
            Self {
                inited: false,
                freq_mhz: 2412,
                fofs_khz: 0,
                gain_auto: true,
                gain_idx: 40,
                bw_mhz: 0,
                lo: None,
                ctdo: CtdoState::new(160),
            }
        }
    }

    struct SpinlockGuard<'a>(&'a Spinlock);
    impl<'a> SpinlockGuard<'a> {
        #[inline(always)]
        fn lock(lock: &'a Spinlock) -> Self {
            lock.enter();
            Self(lock)
        }
    }
    impl Drop for SpinlockGuard<'_> {
        #[inline(always)]
        fn drop(&mut self) {
            self.0.exit();
        }
    }

    static S_STATE_LOCK: Spinlock = Spinlock::new();
    static S_STATE: SyncCell<SdrRuntimeState> = SyncCell(UnsafeCell::new(SdrRuntimeState::new()));
    static S_RADIO_BUSY: AtomicBool = AtomicBool::new(false);

    struct RadioSessionGuard;
    impl RadioSessionGuard {
        fn try_acquire() -> Result<Self, SdrError> {
            if S_RADIO_BUSY
                .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                Ok(Self)
            } else {
                Err(SdrError::NotReady)
            }
        }
    }
    impl Drop for RadioSessionGuard {
        fn drop(&mut self) {
            S_RADIO_BUSY.store(false, Ordering::Release);
        }
    }

    /// Execute `f` with exclusive interrupt-safe spinlock access to `S_STATE`.
    /// Must only be held for short, non-blocking state reads/updates.
    #[inline]
    unsafe fn with_state<R>(f: impl FnOnce(&mut SdrRuntimeState) -> R) -> R {
        let _guard = SpinlockGuard::lock(&S_STATE_LOCK);
        f(&mut *S_STATE.0.get())
    }

    unsafe fn state_mut() -> &'static mut SdrRuntimeState {
        &mut *S_STATE.0.get()
    }

    fn err_name(e: SdrError) -> *const c_char {
        match e {
            SdrError::UnsupportedTarget => c"unsupported".as_ptr(),
            SdrError::InvalidArg => c"invalid_arg".as_ptr(),
            SdrError::NotReady => c"not_ready".as_ptr(),
            SdrError::BankUnavailable => c"bank_unavailable".as_ptr(),
            SdrError::Timeout => c"timeout".as_ptr(),
            SdrError::IntegrityFailed => c"integrity".as_ptr(),
            SdrError::PllOutOfWindow => c"pll_out_of_window".as_ptr(),
            SdrError::TxForbidden => c"tx_forbidden".as_ptr(),
            SdrError::ParseError => c"parse".as_ptr(),
        }
    }

    fn lock_state_name(s: CtdoLockState) -> *const c_char {
        match s {
            CtdoLockState::Unlocked => c"UNLOCKED".as_ptr(),
            CtdoLockState::Acquiring => c"ACQUIRING".as_ptr(),
            CtdoLockState::Locked => c"LOCKED".as_ptr(),
            CtdoLockState::Holdover => c"HOLDOVER".as_ptr(),
        }
    }

    fn now_ms() -> u64 {
        (openmac_idf_sys::rtos::time_us().max(0) as u64) / 1000
    }

    unsafe fn ensure_lo(st: &mut SdrRuntimeState) -> Result<&mut RadioLo, SdrError> {
        if st.lo.is_none() {
            openmac_phy::init::esp_wifi_bt_power_domain_on();
            let mut lo = RadioLo::new();
            lo.set_fast_lock(true, 300);
            st.lo = Some(lo);
            if st.ctdo.snapshot().obs_count == 0 {
                st.ctdo = CtdoState::new(cpu_hz() / 1_000_000);
            }
        }
        st.inited = true;
        Ok(st.lo.as_mut().unwrap())
    }

    unsafe fn run_raw_ctrl_capture(
        dump_cfg: u32,
        dump_ctrl: u32,
        sample_count: usize,
        bank: usize,
        scratch: &mut [u32],
    ) -> Result<(u32, bool), SdrError> {
        check_bank_safe_live(bank)?;
        let base = bank_base(bank)?;
        let owner_bit = bank_usage_bit(bank)?;
        let bank_ptr = base as *mut u32;

        for i in 0..sample_count {
            bank_ptr.add(i).write_volatile(BURST_SENTINEL);
        }

        let saved_owner = read32(SRAM_USAGE_3_REG);
        let saved_cfg = read32(DUMP_CONFIG_REG);
        let start_us = openmac_idf_sys::rtos::time_us();
        let start_cyc = read_ccount();

        write32(DUMP_CTRL_REG, 0);
        write32(DUMP_CONFIG_REG, dump_cfg);
        write32(SRAM_USAGE_3_REG, apply_bank_owner(saved_owner, owner_bit));
        write32(DUMP_CTRL_REG, dump_ctrl);
        write32(DUMP_CTRL_REG, dump_ctrl | DUMP_CTRL_TRIGGER_BIT);
        write32(DUMP_CTRL_REG, dump_ctrl);

        let mut done = false;
        while openmac_idf_sys::rtos::time_us().saturating_sub(start_us) < DUMP_TIMEOUT_US as i64 {
            if (read32(DUMP_CTRL_REG) & DUMP_CTRL_DONE_BIT) != 0 {
                done = true;
                break;
            }
        }
        let elapsed_cyc = read_ccount().wrapping_sub(start_cyc);
        write32(DUMP_CTRL_REG, 0);
        write32(DUMP_CONFIG_REG, saved_cfg);
        write32(SRAM_USAGE_3_REG, saved_owner);

        for (i, dst) in scratch.iter_mut().take(sample_count).enumerate() {
            *dst = bank_ptr.add(i).read_volatile();
        }
        Ok((elapsed_cyc, !done))
    }

    pub unsafe extern "C" fn openmac_sdr_print_status() {
        let (inited, freq_mhz, fofs_khz, gain_auto, gain_idx, bw_mhz, snap) = with_state(|st| {
            (
                st.inited,
                st.freq_mhz,
                st.fofs_khz,
                st.gain_auto,
                st.gain_idx,
                st.bw_mhz,
                st.ctdo.snapshot(),
            )
        });
        let (res_start, res_end) = super::reserved_bank_range();
        let b0 = check_bank_safe_live(0).is_ok();
        let b1 = check_bank_safe_live(1).is_ok();
        let b2 = check_bank_safe_live(2).is_ok();
        let free_int = heap_caps_get_free_size(MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT);
        let largest_int = heap_caps_get_largest_free_block(MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT);
        let free_psram = heap_caps_get_free_size(MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
        let largest_psram = heap_caps_get_largest_free_block(MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);

        printf(
            c"sdr: inited=%d cpu=%luMHz reserved=0x%08lx..0x%08lx (%lu KiB) safe=[b0:%d b1:%d b2:%d]\n".as_ptr(),
            inited as c_int,
            (cpu_hz() / 1_000_000) as c_ulong,
            res_start as c_ulong,
            res_end as c_ulong,
            ((res_end - res_start) / 1024) as c_ulong,
            b0 as c_int,
            b1 as c_int,
            b2 as c_int,
        );
        if let Ok(b) = live_sram_bounds() {
            printf(
                c"sdr: bounds data_end=0x%08lx bss_end=0x%08lx iram_end=0x%08lx free_int=%lu largest_int=%lu free_psram=%lu largest_psram=%lu\n"
                    .as_ptr(),
                b.data_end as c_ulong,
                b.bss_end as c_ulong,
                b.iram_end as c_ulong,
                free_int as c_ulong,
                largest_int as c_ulong,
                free_psram as c_ulong,
                largest_psram as c_ulong,
            );
        }
        #[cfg(feature = "tx-lab")]
        {
            let permit = tx::get_permit();
            let stats = crate::tx_lab::tx_stats().snapshot();
            let denials = stats
                .permit_denials
                .saturating_add(stats.bank_denials)
                .saturating_add(stats.pll_unlock_denials);
            printf(
                c"sdr: freq=%lu MHz fofs=%ld kHz gain=%s(%u) bw=%lu MHz tx_lab=enabled permit=%d tx_banks=%u bursts=%lu/%lu to=%lu ab=%lu deny=%lu\n".as_ptr(),
                freq_mhz as c_ulong,
                fofs_khz as c_int,
                if gain_auto { c"auto".as_ptr() } else { c"manual".as_ptr() },
                gain_idx as c_uint,
                bw_mhz as c_ulong,
                permit.explicit_tx_enabled as c_int,
                crate::tx_lab::reserved_tx_bank_count() as c_uint,
                stats.bursts_succeeded as c_ulong,
                stats.bursts_attempted as c_ulong,
                stats.timeouts as c_ulong,
                stats.aborts as c_ulong,
                denials as c_ulong,
            );
        }
        #[cfg(not(feature = "tx-lab"))]
        {
            printf(
                c"sdr: freq=%lu MHz fofs=%ld kHz gain=%s(%u) bw=%lu MHz tx_lab=disabled (rx-only)\n".as_ptr(),
                freq_mhz as c_ulong,
                fofs_khz as c_int,
                if gain_auto { c"auto".as_ptr() } else { c"manual".as_ptr() },
                gain_idx as c_uint,
                bw_mhz as c_ulong,
            );
        }
        printf(
            c"sdr: ctdo=%s corr_ppb=%ld unc_ppb=%lu pci=%u freq=%lu MHz obs=%lu\n".as_ptr(),
            lock_state_name(snap.state),
            snap.corr_ppb as c_int,
            snap.uncertainty_ppb as c_ulong,
            snap.locked_pci as c_uint,
            snap.locked_freq_mhz as c_ulong,
            snap.obs_count as c_ulong,
        );
    }

    pub unsafe extern "C" fn openmac_sdr_set_freq(freq_mhz: u32) -> c_int {
        let _session = match RadioSessionGuard::try_acquire() {
            Ok(g) => g,
            Err(e) => {
                printf(c"sdr freq err: %s\n".as_ptr(), err_name(e));
                return -1;
            }
        };
        let (corr, fofs) = with_state(|st| {
            st.freq_mhz = freq_mhz;
            (st.ctdo.corr_ppb(), st.fofs_khz)
        });
        let st = state_mut();
        let lo = match ensure_lo(st) {
            Ok(l) => l,
            Err(e) => {
                printf(c"sdr freq err: %s\n".as_ptr(), err_name(e));
                return -1;
            }
        };
        let t0 = read_ccount();
        let res = lo.tune(freq_mhz, fofs, corr, now_ms());
        let dt_us = read_ccount().wrapping_sub(t0) / (cpu_hz() / 1_000_000);
        match res {
            Ok(plan) => {
                printf(
                    c"sdr freq: %lu MHz div5_6=%d pll=%lu MHz+%ld kHz sdm=%02x:%02x:%02x res=%ld Hz dt=%lu us vco=OK\n"
                        .as_ptr(),
                    plan.rf_mhz as c_ulong,
                    plan.use_div_5_6 as c_int,
                    plan.pll_mhz as c_ulong,
                    plan.pll_offset_khz as c_int,
                    plan.sdm.bytes[0] as c_uint,
                    plan.sdm.bytes[1] as c_uint,
                    plan.sdm.bytes[2] as c_uint,
                    plan.sdm.residual_hz as c_int,
                    dt_us as c_ulong,
                );
                0
            }
            Err(SdrError::PllOutOfWindow) => {
                printf(
                    c"sdr freq: %lu MHz dt=%lu us vco=OUT_OF_WINDOW\n".as_ptr(),
                    freq_mhz as c_ulong,
                    dt_us as c_ulong,
                );
                -2
            }
            Err(e) => {
                printf(c"sdr freq err: %s\n".as_ptr(), err_name(e));
                -1
            }
        }
    }

    pub unsafe extern "C" fn openmac_sdr_set_sdm_hz(rf_hz: u64) -> c_int {
        let _session = match RadioSessionGuard::try_acquire() {
            Ok(g) => g,
            Err(e) => {
                printf(c"sdr sdm err: %s\n".as_ptr(), err_name(e));
                return -1;
            }
        };
        let corr = with_state(|st| st.ctdo.corr_ppb());
        let st = state_mut();
        let lo = match ensure_lo(st) {
            Ok(l) => l,
            Err(e) => {
                printf(c"sdr sdm err: %s\n".as_ptr(), err_name(e));
                return -1;
            }
        };
        let t0 = read_ccount();
        let res = lo.tune_direct_sdm(rf_hz, DEFAULT_XTAL_HZ, corr);
        let dt_us = read_ccount().wrapping_sub(t0) / (cpu_hz() / 1_000_000);
        let calc = compute_rfpll_sdm(rf_hz, DEFAULT_XTAL_HZ, corr);
        match res {
            Ok(sdm) => {
                printf(
                    c"sdr sdm: rf=%lu Hz div5_6=%d bytes=%02x:%02x:%02x word=0x%06lx res=%ld Hz dt=%lu us vco=OK\n"
                        .as_ptr(),
                    (rf_hz as u32) as c_ulong,
                    sdm.divided as c_int,
                    sdm.bytes[0] as c_uint,
                    sdm.bytes[1] as c_uint,
                    sdm.bytes[2] as c_uint,
                    sdm.word24 as c_ulong,
                    sdm.residual_hz as c_int,
                    dt_us as c_ulong,
                );
                0
            }
            Err(e) => {
                printf(
                    c"sdr sdm: rf=%lu Hz bytes=%02x:%02x:%02x res=%ld Hz dt=%lu us err=%s\n"
                        .as_ptr(),
                    (rf_hz as u32) as c_ulong,
                    calc.bytes[0] as c_uint,
                    calc.bytes[1] as c_uint,
                    calc.bytes[2] as c_uint,
                    calc.residual_hz as c_int,
                    dt_us as c_ulong,
                    err_name(e),
                );
                -1
            }
        }
    }

    pub unsafe extern "C" fn openmac_sdr_set_fofs(fofs_khz: i32) {
        with_state(|st| st.fofs_khz = fofs_khz);
        printf(c"sdr fofs: %ld kHz\n".as_ptr(), fofs_khz as c_int);
    }

    pub unsafe extern "C" fn openmac_sdr_set_gain(auto: bool, idx: u8) -> c_int {
        let st = state_mut();
        let lo = match ensure_lo(st) {
            Ok(l) => l,
            Err(e) => {
                printf(c"sdr gain err: %s\n".as_ptr(), err_name(e));
                return -1;
            }
        };
        let mode = if auto {
            RxGainMode::Auto
        } else {
            RxGainMode::Manual(idx)
        };
        match lo.set_gain_mode(mode) {
            Ok(()) => {
                st.gain_auto = auto;
                st.gain_idx = idx;
                printf(
                    c"sdr gain: %s(%u)\n".as_ptr(),
                    if auto { c"auto".as_ptr() } else { c"manual".as_ptr() },
                    idx as c_uint,
                );
                0
            }
            Err(e) => {
                printf(c"sdr gain err: %s\n".as_ptr(), err_name(e));
                -1
            }
        }
    }

    pub unsafe extern "C" fn openmac_sdr_set_bw(bw_mhz: u32) -> c_int {
        let st = state_mut();
        let lo = match ensure_lo(st) {
            Ok(l) => l,
            Err(e) => {
                printf(c"sdr bw err: %s\n".as_ptr(), err_name(e));
                return -1;
            }
        };
        if bw_mhz == 0 {
            lo.set_lpf_auto();
            st.bw_mhz = 0;
            printf(c"sdr bw: auto/wide\n".as_ptr());
            return 0;
        }
        match lo.set_lpf_mhz(bw_mhz) {
            Ok(dcap) => {
                st.bw_mhz = bw_mhz;
                printf(c"sdr bw: %lu MHz (dcap=%u)\n".as_ptr(), bw_mhz as c_ulong, dcap as c_uint);
                0
            }
            Err(e) => {
                printf(c"sdr bw err: %s\n".as_ptr(), err_name(e));
                -1
            }
        }
    }

    /// Zero-table compact word statistics helper so CLI stack stays small.
    fn analyze_lite(words: &[u32], sentinel: u32) -> (u32, u32, u32, u8, u32) {
        let mut nonzero = 0u32;
        let mut sent = 0u32;
        let mut toggle = 0u32;
        let mut first: Option<u32> = None;
        for &w in words {
            if w == sentinel {
                sent += 1;
                continue;
            }
            if w != 0 {
                nonzero += 1;
            }
            if let Some(f) = first {
                toggle |= w ^ f;
            } else {
                first = Some(w);
            }
        }
        let mut tr = 0u32;
        if words.len() > 1 {
            let mut prev = words[0];
            for &w in &words[1..] {
                if w != prev {
                    tr += 1;
                    prev = w;
                }
            }
        }
        (sent, nonzero, tr, toggle.count_ones() as u8, toggle)
    }

    pub unsafe extern "C" fn openmac_sdr_capture_and_report(
        count: usize,
        rate_code: u8,
        do_fft: bool,
    ) -> c_int {
        let Some(rate) = SdrRate::from_code(rate_code) else {
            printf(c"sdr cap err: bad rate %u (use 0=80M, 1=40M, 6=16M)\n".as_ptr(), rate_code as c_uint);
            return -1;
        };
        let n = count.clamp(256, 1024);
        let cyc = match capture_bank2_in_place(n, rate) {
            Ok(c) => c,
            Err(e) => {
                printf(c"sdr cap err: %s\n".as_ptr(), err_name(e));
                return -1;
            }
        };
        let Ok(bank2_base) = bank_base(2) else {
            printf(c"sdr cap err: invalid bank\n".as_ptr());
            return -1;
        };
        let bank_ptr = bank2_base as *const u32;
        let (mut min_i, mut max_i) = (i16::MAX, i16::MIN);
        let (mut min_q, mut max_q) = (i16::MAX, i16::MIN);
        let mut gain_min = u8::MAX;
        let mut gain_max = u8::MIN;
        for i in 0..n {
            let s = IqSample::from_raw(bank_ptr.add(i).read_volatile());
            if s.i < min_i { min_i = s.i; }
            if s.i > max_i { max_i = s.i; }
            if s.q < min_q { min_q = s.q; }
            if s.q > max_q { max_q = s.q; }
            if s.gain < gain_min { gain_min = s.gain; }
            if s.gain > gain_max { gain_max = s.gain; }
        }
        let emp_ksps = empirical_ksps(n as u32, cyc, cpu_hz());
        printf(
            c"sdr cap: n=%lu rate=%luM emp=%lu kS/s cyc=%lu I=[%d,%d] Q=[%d,%d] gain=[%u,%u]\n"
                .as_ptr(),
            n as c_ulong,
            (rate.hz() / 1_000_000) as c_ulong,
            emp_ksps as c_ulong,
            cyc as c_ulong,
            min_i as c_int,
            max_i as c_int,
            min_q as c_int,
            max_q as c_int,
            gain_min as c_uint,
            gain_max as c_uint,
        );

        let fft_n = if n >= 512 { 512 } else { 256 };
        let c16_ptr = calloc(fft_n, core::mem::size_of::<C16>()) as *mut C16;
        let db_ptr = calloc(fft_n, core::mem::size_of::<i16>()) as *mut i16;
        if !c16_ptr.is_null() && !db_ptr.is_null() {
            let c16 = slice::from_raw_parts_mut(c16_ptr, fft_n);
            let db = slice::from_raw_parts_mut(db_ptr, fft_n);
            for i in 0..fft_n {
                let mut s = IqSample::from_raw(bank_ptr.add(i).read_volatile());
                // ESP32-S3 DUMP_CONFIG_IQ hardware conjugates Q (R = -1); negate to report true RF sign.
                s.q = s.q.saturating_neg();
                c16[i] = C16::from_iq_sample(s);
            }
            let dc = remove_dc_offset(c16);
            if let Some(edge) = detect_burst_edge(c16, rate, 100) {
                let t_ps = edge_time_ps(&edge, rate);
                printf(
                    c"sdr edge: idx=%lu frac_q16=%u unc=%lu ps t=%lu ns\n".as_ptr(),
                    edge.sample_idx as c_ulong,
                    edge.frac_q16 as c_uint,
                    edge.uncertainty_ps as c_ulong,
                    ((t_ps / 1000) as u32) as c_ulong,
                );
            }
            let imb = estimate_iq_imbalance(c16);
            if do_fft {
                apply_hann_window(c16);
                if fft_q15(c16).is_ok() && power_spectrum_dbfs_x10(c16, db).is_ok() {
                    let floor = estimate_noise_floor_dbfs_x10(db, rate, 20_000_000);
                    let mut peak_bin = 0usize;
                    let mut peak_db = i16::MIN;
                    for (i, &v) in db.iter().enumerate() {
                        if v > peak_db {
                            peak_db = v;
                            peak_bin = i;
                        }
                    }
                    let peak_hz = bin_freq_offset_hz(peak_bin, fft_n, rate.hz());
                    printf(
                        c"sdr fft(%lu): dc=(%d,%d) imb=(%ld mdB,%ld ddeg) floor=%d.%d dBFS peak=%d.%d dBFS @ %ld Hz\n"
                            .as_ptr(),
                        fft_n as c_ulong,
                        dc.i as c_int,
                        dc.q as c_int,
                        imb.gain_err_mdb as c_int,
                        imb.phase_err_ddeg as c_int,
                        (floor / 10) as c_int,
                        (floor.unsigned_abs() % 10) as c_int,
                        (peak_db / 10) as c_int,
                        (peak_db.unsigned_abs() % 10) as c_int,
                        peak_hz as c_int,
                    );
                    if rate.hz() >= 12_000_000 {
                        let mut neg5_db = i16::MIN;
                        let mut pos5_db = i16::MIN;
                        for (i, &v) in db.iter().enumerate() {
                            let f = bin_freq_offset_hz(i, fft_n, rate.hz());
                            if (-6_000_000..=-4_000_000).contains(&f) && v > neg5_db {
                                neg5_db = v;
                            } else if (4_000_000..=6_000_000).contains(&f) && v > pos5_db {
                                pos5_db = v;
                            }
                        }
                        if neg5_db > i16::MIN && pos5_db > i16::MIN {
                            let neg5_dbc = neg5_db.saturating_sub(peak_db);
                            let pos5_dbc = pos5_db.saturating_sub(peak_db);
                            let snr_x10 = peak_db.saturating_sub(floor);
                            printf(
                                c"sdr zoh: neg5=%d.%d dBFS (%d.%d dBc) pos5=%d.%d dBFS (%d.%d dBc) snr=%d.%d dB\n"
                                    .as_ptr(),
                                (neg5_db / 10) as c_int,
                                (neg5_db.unsigned_abs() % 10) as c_int,
                                (neg5_dbc / 10) as c_int,
                                (neg5_dbc.unsigned_abs() % 10) as c_int,
                                (pos5_db / 10) as c_int,
                                (pos5_db.unsigned_abs() % 10) as c_int,
                                (pos5_dbc / 10) as c_int,
                                (pos5_dbc.unsigned_abs() % 10) as c_int,
                                (snr_x10 / 10) as c_int,
                                (snr_x10.unsigned_abs() % 10) as c_int,
                            );
                        }
                    }
                    let mut spark = [0u8; 33];
                    let levels = b" .:-=+*#%@";
                    let step = fft_n / 32;
                    for b in 0..32 {
                        let mut mx = i16::MIN;
                        for k in 0..step {
                            let sidx = fft_shift_index(b * step + k, fft_n);
                            if db[sidx] > mx {
                                mx = db[sidx];
                            }
                        }
                        let norm = ((mx as i32 - floor as i32) * 9 / 400).clamp(0, 9) as usize;
                        spark[b] = levels[norm];
                    }
                    printf(c"sdr spec: |%s|\n".as_ptr(), spark.as_ptr() as *const c_char);
                }
            }
        }
        if !c16_ptr.is_null() { free(c16_ptr as *mut c_void); }
        if !db_ptr.is_null() { free(db_ptr as *mut c_void); }
        0
    }

    pub unsafe extern "C" fn openmac_sdr_probe_regs() {
        printf(c"sdr probe regs (read-only, zero TX):\n".as_ptr());
        for off in (0x50u32..=0xfcu32).step_by(4) {
            let addr = 0x6003_3d00 + off;
            let val = read32(addr);
            if val != 0 || addr == DUMP_CTRL_REG || addr == DUMP_WRITE_INDEX_REG || addr == DAC_TRIG_REG || addr == DUMP_CONFIG_REG {
                printf(c"  0x%08lx = 0x%08lx\n".as_ptr(), addr as c_ulong, val as c_ulong);
            }
        }
        printf(
            c"  SRAM_USAGE_3(0x%08lx)=0x%08lx AGC_FORCE=0x%08lx AGC_LIVE=0x%08lx\n".as_ptr(),
            SRAM_USAGE_3_REG as c_ulong,
            read32(SRAM_USAGE_3_REG) as c_ulong,
            read32(AGC_FORCE_REG) as c_ulong,
            read32(AGC_LIVE_REG) as c_ulong,
        );
        let funcs_ptr = openmac_phy::esp32s3::init::g_phyFuns;
        if !funcs_ptr.is_null() {
            let funcs = &*funcs_ptr;
            if let Some(rd) = funcs.i2c_readReg {
                printf(
                    c"  CKGEN(0x65:0)=0x%02x BBTOP(0x67:4,5)=0x%02x,0x%02x RFPLL(0x62:12)=0x%02x\n".as_ptr(),
                    rd(CKGEN_BLOCK, CKGEN_HOST, CKGEN_LO_DIV_REG) as c_uint,
                    rd(BBTOP_BLOCK, BBTOP_HOST, BBTOP_LPF_REG_I) as c_uint,
                    rd(BBTOP_BLOCK, BBTOP_HOST, BBTOP_LPF_REG_Q) as c_uint,
                    rd(RFPLL_CAP_BLOCK, RFPLL_HOST, 12) as c_uint,
                );
                printf(
                    c"  RFPLL(0x63:0..5)=%02x %02x %02x %02x %02x %02x\n".as_ptr(),
                    rd(RFPLL_SDM_BLOCK, RFPLL_HOST, 0) as c_uint,
                    rd(RFPLL_SDM_BLOCK, RFPLL_HOST, 1) as c_uint,
                    rd(RFPLL_SDM_BLOCK, RFPLL_HOST, 2) as c_uint,
                    rd(RFPLL_SDM_BLOCK, RFPLL_HOST, 3) as c_uint,
                    rd(RFPLL_SDM_BLOCK, RFPLL_HOST, 4) as c_uint,
                    rd(RFPLL_SDM_BLOCK, RFPLL_HOST, 5) as c_uint,
                );
            }
        }
    }

    pub unsafe extern "C" fn openmac_sdr_probe_lanes() -> c_int {
        const N: usize = 256;
        let ptr = calloc(N, core::mem::size_of::<u32>()) as *mut u32;
        if ptr.is_null() {
            printf(c"sdr probe lanes err: oom\n".as_ptr());
            return -1;
        }
        let scratch = slice::from_raw_parts_mut(ptr, N);
        let ctrl = match DumpCtrl::burst(SdrRate::Msps80, N) {
            Ok(c) => c.encode(),
            Err(e) => {
                free(ptr as *mut c_void);
                printf(c"sdr probe lanes err: %s\n".as_ptr(), err_name(e));
                return -1;
            }
        };
        printf(c"sdr probe lanes (0..=63, n=256, 80M, bank=2):\n".as_ptr());
        let mut interesting = 0u32;
        for lane in 0u8..=63 {
            let cfg = DumpConfig::uniform(lane, 0).encode();
            match run_raw_ctrl_capture(cfg, ctrl, N, 2, scratch) {
                Ok((_cyc, timed_out)) => {
                    let (sent, nz, tr, bits, mask) = analyze_lite(scratch, BURST_SENTINEL);
                    if nz > 0 || timed_out {
                        interesting += 1;
                        printf(
                            c"  lane=%2u to=%d nz=%lu tr=%lu bits=%u sent=%lu mask=0x%08lx s0=0x%08lx\n"
                                .as_ptr(),
                            lane as c_uint,
                            timed_out as c_int,
                            nz as c_ulong,
                            tr as c_ulong,
                            bits as c_uint,
                            sent as c_ulong,
                            mask as c_ulong,
                            scratch[0] as c_ulong,
                        );
                    }
                }
                Err(e) => {
                    printf(c"  lane=%2u err=%s\n".as_ptr(), lane as c_uint, err_name(e));
                    break;
                }
            }
        }
        printf(c"sdr probe lanes done: %lu non-dead / 64\n".as_ptr(), interesting as c_ulong);
        free(ptr as *mut c_void);
        0
    }

    pub unsafe extern "C" fn openmac_sdr_probe_ctrl() -> c_int {
        const N: usize = 512;
        let ptr = calloc(N, core::mem::size_of::<u32>()) as *mut u32;
        if ptr.is_null() {
            printf(c"sdr probe ctrl err: oom\n".as_ptr());
            return -1;
        }
        let scratch = slice::from_raw_parts_mut(ptr, N);
        printf(c"sdr probe ctrl (clk_div 0..7, src 0..15, mode 0..7, n=512):\n".as_ptr());

        // 1. Clock divider sweep (source=0, mode=0)
        for clk in 0u8..=7 {
            let Ok(ctrl) = DumpCtrl::probe(clk, 0, 0, N) else { continue };
            match run_raw_ctrl_capture(DUMP_CONFIG_IQ, ctrl.encode(), N, 2, scratch) {
                Ok((cyc, timed_out)) => {
                    let ksps = empirical_ksps(N as u32, cyc, cpu_hz());
                    let (sent, _nz, tr, bits, _mask) = analyze_lite(scratch, BURST_SENTINEL);
                    printf(
                        c"  clk=%u src=0 mode=0 to=%d cyc=%lu ksps=%lu tr=%lu bits=%u sent=%lu\n"
                            .as_ptr(),
                        clk as c_uint,
                        timed_out as c_int,
                        cyc as c_ulong,
                        ksps as c_ulong,
                        tr as c_ulong,
                        bits as c_uint,
                        sent as c_ulong,
                    );
                }
                Err(e) => {
                    printf(c"  clk=%u err=%s\n".as_ptr(), clk as c_uint, err_name(e));
                    break;
                }
            }
        }
        // 2. Source sweep (clk=0, mode=0)
        for src in 1u8..=15 {
            let Ok(ctrl) = DumpCtrl::probe(0, src, 0, N) else { continue };
            match run_raw_ctrl_capture(DUMP_CONFIG_IQ, ctrl.encode(), N, 2, scratch) {
                Ok((cyc, timed_out)) => {
                    let ksps = empirical_ksps(N as u32, cyc, cpu_hz());
                    let (_sent, _nz, tr, bits, _mask) = analyze_lite(scratch, BURST_SENTINEL);
                    printf(
                        c"  clk=0 src=%2u mode=0 to=%d cyc=%lu ksps=%lu tr=%lu bits=%u s0=0x%08lx\n"
                            .as_ptr(),
                        src as c_uint,
                        timed_out as c_int,
                        cyc as c_ulong,
                        ksps as c_ulong,
                        tr as c_ulong,
                        bits as c_uint,
                        scratch[0] as c_ulong,
                    );
                }
                Err(e) => {
                    printf(c"  src=%u err=%s\n".as_ptr(), src as c_uint, err_name(e));
                    break;
                }
            }
        }
        // 3. Mode sweep (clk=0, src=0)
        for mode in 1u8..=7 {
            let Ok(ctrl) = DumpCtrl::probe(0, 0, mode, N) else { continue };
            match run_raw_ctrl_capture(DUMP_CONFIG_IQ, ctrl.encode(), N, 2, scratch) {
                Ok((cyc, timed_out)) => {
                    let ksps = empirical_ksps(N as u32, cyc, cpu_hz());
                    let (_sent, _nz, tr, bits, _mask) = analyze_lite(scratch, BURST_SENTINEL);
                    printf(
                        c"  clk=0 src=0 mode=%u to=%d cyc=%lu ksps=%lu tr=%lu bits=%u s0=0x%08lx\n"
                            .as_ptr(),
                        mode as c_uint,
                        timed_out as c_int,
                        cyc as c_ulong,
                        ksps as c_ulong,
                        tr as c_ulong,
                        bits as c_uint,
                        scratch[0] as c_ulong,
                    );
                }
                Err(e) => {
                    printf(c"  mode=%u err=%s\n".as_ptr(), mode as c_uint, err_name(e));
                    break;
                }
            }
        }
        free(ptr as *mut c_void);
        0
    }

    pub unsafe extern "C" fn openmac_sdr_probe_coex() -> c_int {
        const N: usize = 512;
        let ptr = calloc(N, core::mem::size_of::<u32>()) as *mut u32;
        if ptr.is_null() {
            printf(c"sdr probe coex err: oom\n".as_ptr());
            return -1;
        }
        let scratch = slice::from_raw_parts_mut(ptr, N);
        let ctrl = DumpCtrl::burst(SdrRate::Msps80, N).unwrap().encode();
        match run_raw_ctrl_capture(DUMP_CONFIG_IQ, ctrl, N, 2, scratch) {
            Ok((cyc, timed_out)) => {
                let ksps = empirical_ksps(N as u32, cyc, cpu_hz());
                let (sent, nz, tr, bits, _mask) = analyze_lite(scratch, BURST_SENTINEL);
                printf(
                    c"sdr coex: to=%d cyc=%lu ksps=%lu nz=%lu tr=%lu bits=%u sent=%lu s0=0x%08lx\n"
                        .as_ptr(),
                    timed_out as c_int,
                    cyc as c_ulong,
                    ksps as c_ulong,
                    nz as c_ulong,
                    tr as c_ulong,
                    bits as c_uint,
                    sent as c_ulong,
                    scratch[0] as c_ulong,
                );
            }
            Err(e) => {
                printf(c"sdr coex err: %s\n".as_ptr(), err_name(e));
            }
        }
        free(ptr as *mut c_void);
        0
    }

    pub unsafe extern "C" fn openmac_sdr_vco_sweep() -> c_int {
        let st = state_mut();
        let corr = st.ctdo.corr_ppb();
        let lo = match ensure_lo(st) {
            Ok(l) => l,
            Err(e) => {
                printf(c"sdr vco err: %s\n".as_ptr(), err_name(e));
                return -1;
            }
        };
        printf(c"sdr vco sweep (1800..=2900 MHz, step 50 MHz):\n".as_ptr());
        for mhz in (1800u32..=2900).step_by(50) {
            let t0 = read_ccount();
            let res = lo.tune(mhz, 0, corr, now_ms());
            let dt_us = read_ccount().wrapping_sub(t0) / (cpu_hz() / 1_000_000);
            let ok = res.is_ok();
            let div = (1842u32..2210).contains(&mhz);
            printf(
                c"  %4lu MHz div5_6=%d vco=%s dt=%lu us\n".as_ptr(),
                mhz as c_ulong,
                div as c_int,
                if ok { c"LOCK".as_ptr() } else { c"OUT ".as_ptr() },
                dt_us as c_ulong,
            );
        }
        0
    }

    unsafe fn capture_bank2_in_place(count: usize, rate: SdrRate) -> Result<u32, SdrError> {
        let _session = RadioSessionGuard::try_acquire()?;
        check_bank_safe_live(2)?;
        let base = bank_base(2)?;
        let owner_bit = bank_usage_bit(2)?;
        let bank_ptr = base as *mut u32;
        for i in 0..count {
            bank_ptr.add(i).write_volatile(BURST_SENTINEL);
        }
        let ctrl = DumpCtrl::burst(rate, count)?.encode();
        let saved_owner = read32(SRAM_USAGE_3_REG);
        let start_us = openmac_idf_sys::rtos::time_us();
        let start_cyc = read_ccount();
        write32(DUMP_CTRL_REG, 0);
        write32(DUMP_CONFIG_REG, DUMP_CONFIG_IQ);
        write32(SRAM_USAGE_3_REG, apply_bank_owner(saved_owner, owner_bit));
        write32(DUMP_CTRL_REG, ctrl);
        write32(DUMP_CTRL_REG, ctrl | DUMP_CTRL_TRIGGER_BIT);
        write32(DUMP_CTRL_REG, ctrl);
        let mut done = false;
        while openmac_idf_sys::rtos::time_us().saturating_sub(start_us) < DUMP_TIMEOUT_US as i64 {
            if (read32(DUMP_CTRL_REG) & DUMP_CTRL_DONE_BIT) != 0 {
                done = true;
                break;
            }
        }
        let elapsed_cyc = read_ccount().wrapping_sub(start_cyc);
        write32(DUMP_CTRL_REG, 0);
        write32(SRAM_USAGE_3_REG, saved_owner);
        if !done {
            return Err(SdrError::Timeout);
        }
        if bank_ptr.read_volatile() == BURST_SENTINEL
            || bank_ptr.add(count - 1).read_volatile() == BURST_SENTINEL
        {
            return Err(SdrError::IntegrityFailed);
        }
        Ok(elapsed_cyc)
    }

    /// Verify ESP32-S3 Bank 2 circular-ring mode empirically.
    ///
    /// Note: on ESP32-S3 rev v0.2, `SRAM_USAGE_3_REG` exclusively owns the active
    /// bank for the dump engine while enabled (concurrent CPU reads to the active
    /// bank return latched word 0). Gapless streaming therefore requires 2-bank
    /// ping-pong (`Bank 1` <-> `Bank 2`); single-bank builds use full 16,380-word
    /// (`1.024 ms`) bursts released back to CPU between captures.
    pub unsafe extern "C" fn openmac_sdr_ring_test(dur_ms_arg: u32) -> c_int {
        if let Err(e) = check_bank_safe_live(2) {
            printf(c"sdr ring err: %s\n".as_ptr(), err_name(e));
            return -1;
        }
        let Ok(bank2_base) = bank_base(2) else {
            printf(c"sdr ring err: invalid bank\n".as_ptr());
            return -1;
        };
        let Ok(owner_bit) = bank_usage_bit(2) else {
            printf(c"sdr ring err: invalid bank\n".as_ptr());
            return -1;
        };
        let bank_ptr = bank2_base as *mut u32;
        // Single-writer assumption: `SRAM_USAGE_3_REG` bank ownership is only
        // touched by SDR capture sessions while the session guard is held; a
        // concurrent writer would race this save/restore (see the mmio module
        // docs in openmac-idf-sys for the locked-RMW alternatives).
        let saved_owner = read32(SRAM_USAGE_3_REG);
        let saved_cfg = read32(DUMP_CONFIG_REG);
        let hold_us = (dur_ms_arg.clamp(1, 20) as i64) * 1_000;

        for i in 0..128usize {
            bank_ptr.add(i).write_volatile(BURST_SENTINEL);
        }
        // Circular mode (0x80034000) advances without TRIGGER_BIT; pulsing TRIGGER_BIT stalls it.
        let ctrl_base = DumpCtrl::circular_iq(SdrRate::Msps16).encode() & !DUMP_CTRL_ENABLE_BIT;
        write32(DUMP_CTRL_REG, 0);
        write32(DUMP_CONFIG_REG, DUMP_CONFIG_IQ);
        write32(DUMP_CTRL_REG, ctrl_base);
        write32(SRAM_USAGE_3_REG, apply_bank_owner(saved_owner, owner_bit));
        write32(DUMP_CTRL_REG, ctrl_base | DUMP_CTRL_ENABLE_BIT);
        let w0 = read32(DUMP_WRITE_INDEX_REG);
        let t0 = openmac_idf_sys::rtos::time_us();
        while openmac_idf_sys::rtos::time_us().saturating_sub(t0) < hold_us {}
        let w1 = read32(DUMP_WRITE_INDEX_REG);
        let ctrl_rd = read32(DUMP_CTRL_REG);
        write32(DUMP_CTRL_REG, 0);
        write32(DUMP_CONFIG_REG, saved_cfg);
        write32(SRAM_USAGE_3_REG, saved_owner);

        let mut sent = 0u32;
        for i in 0..128usize {
            if bank_ptr.add(i).read_volatile() == BURST_SENTINEL {
                sent += 1;
            }
        }
        printf(
            c"sdr ring: hold=%ldus w0=0x%04lx w1=0x%04lx ctrl=0x%08lx sent=%lu b[0..4]=%08lx %08lx %08lx %08lx\n"
                .as_ptr(),
            hold_us as c_int,
            w0 as c_ulong,
            w1 as c_ulong,
            ctrl_rd as c_ulong,
            sent as c_ulong,
            bank_ptr.add(0).read_volatile() as c_ulong,
            bank_ptr.add(1).read_volatile() as c_ulong,
            bank_ptr.add(2).read_volatile() as c_ulong,
            bank_ptr.add(3).read_volatile() as c_ulong,
        );
        0
    }

    pub unsafe extern "C" fn openmac_sdr_lte_scan(freq_mhz: u32, bursts_arg: u32) -> c_int {
        let st = state_mut();
        let corr = st.ctdo.corr_ppb();
        if openmac_sdr_set_freq(freq_mhz) != 0 {
            printf(c"sdr lte: warning - PLL may be out of window at %lu MHz\n".as_ptr(), freq_mhz as c_ulong);
        }
        // Tighten live multi-burst thresholds to reject 0.15-level noise false alarms
        // while keeping real cells down to roughly -4 dB SNR detectable.
        let scan_cfg = LteScanConfig {
            min_pss_corr_x10k: 2_500,
            min_sss_corr_x10k: 3_500,
            ..LteScanConfig::default()
        };

        // Full Bank 2 burst capture (16,380 words = 1.024 ms @ 16 MS/s -> 1,965 samples @ 1.92 MS/s).
        // With 8 MB Octal PSRAM active, allocate the full burst + decimated buffers in PSRAM
        // (zero internal DRAM pressure, safe alongside BLE/Wi-Fi). Falls back to 8,250-word
        // streamed bursts in internal DRAM on PSRAM-less boards.
        let n_bursts = if bursts_arg == 0 { 32 } else { bursts_arg.clamp(4, 128) };
        let full_16m = 16_380usize;
        let full_dec = 1_968usize;
        let psram_raw = alloc_psram_only(full_16m, core::mem::size_of::<IqSample>()) as *mut IqSample;
        let psram_dec = alloc_psram_only(full_dec, core::mem::size_of::<IqSample>()) as *mut IqSample;
        let use_psram = !psram_raw.is_null() && !psram_dec.is_null();

        const FALLBACK_16M: usize = 8_250;
        const CHUNK: usize = 250;
        let (chunk_ptr, dec_ptr, total_16m, dec_cap) = if use_psram {
            (psram_raw, psram_dec, full_16m, full_dec)
        } else {
            if !psram_raw.is_null() { free(psram_raw as *mut c_void); }
            if !psram_dec.is_null() { free(psram_dec as *mut c_void); }
            (
                calloc(CHUNK, core::mem::size_of::<IqSample>()) as *mut IqSample,
                calloc(1_000, core::mem::size_of::<IqSample>()) as *mut IqSample,
                FALLBACK_16M,
                1_000usize,
            )
        };
        if chunk_ptr.is_null() || dec_ptr.is_null() {
            if !chunk_ptr.is_null() { free(chunk_ptr as *mut c_void); }
            if !dec_ptr.is_null() { free(dec_ptr as *mut c_void); }
            let largest = heap_caps_get_largest_free_block(MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT);
            printf(
                c"sdr lte err: oom (largest_int=%lu, need=6000+1500)\n".as_ptr(),
                largest as c_ulong,
            );
            return -1;
        }
        let dec = slice::from_raw_parts_mut(dec_ptr, dec_cap);
        let bank_ptr = match bank_base(2) {
            Ok(b) => b as *const u32,
            Err(e) => {
                free(chunk_ptr as *mut c_void);
                free(dec_ptr as *mut c_void);
                printf(c"sdr lte err: %s\n".as_ptr(), err_name(e));
                return -1;
            }
        };

        let mut found = None;
        let mut best_peak = PssPeakSummary::default();
        let mut last_dec_n = 0usize;
        let mut max_pwr_x10 = i16::MIN;
        let mut last_gain = 0u8;

        for _attempt in 0..n_bursts {
            // Yield 1 RTOS tick between bursts so IDLE1 feeds the task watchdog.
            vTaskDelay(1);
            let ccount_anchor = read_ccount();
            if let Err(e) = capture_bank2_in_place(total_16m, SdrRate::Msps16) {
                free(chunk_ptr as *mut c_void);
                free(dec_ptr as *mut c_void);
                printf(c"sdr lte cap err: %s\n".as_ptr(), err_name(e));
                return -1;
            }
            let dec_pos = if use_psram {
                let raw = slice::from_raw_parts_mut(chunk_ptr, total_16m);
                for (j, dst) in raw.iter_mut().enumerate() {
                    let mut s = IqSample::from_raw(bank_ptr.add(j).read_volatile());
                    // Empirically verified on live Band 1 (2160 MHz, PCI 151 FDD): ESP32-S3
                    // DUMP_CONFIG_IQ delivers spectrally inverted baseband (I - jQ).
                    s.q = s.q.saturating_neg();
                    *dst = s;
                }
                last_gain = raw[total_16m - 1].gain;
                decimate_16m_to_1p92m(raw, dec)
            } else {
                let chunk = slice::from_raw_parts_mut(chunk_ptr, CHUNK);
                let mut dpos = 0usize;
                let mut spos = 0usize;
                while spos + CHUNK <= total_16m && dpos + 32 <= dec_cap {
                    for (j, dst) in chunk.iter_mut().enumerate() {
                        let mut s = IqSample::from_raw(bank_ptr.add(spos + j).read_volatile());
                        s.q = s.q.saturating_neg();
                        *dst = s;
                    }
                    last_gain = chunk[CHUNK - 1].gain;
                    dpos += decimate_16m_to_1p92m(chunk, &mut dec[dpos..]);
                    spos += CHUNK;
                }
                dpos
            };
            last_dec_n = dec_pos;
            if let Ok((obs, pk)) = scan_lte_1p92m_detailed(
                &dec[..dec_pos],
                freq_mhz,
                ccount_anchor,
                &scan_cfg,
            ) {
                if pk.power_db_x10 > max_pwr_x10 {
                    max_pwr_x10 = pk.power_db_x10;
                }
                if pk.score_x10k > best_peak.score_x10k {
                    best_peak = pk;
                }
                if let Some(o) = obs {
                    found = Some(o);
                    break;
                }
            }
        }
        match found {
            Some(mut o) => {
                // `o.xtal_ppb` is the residual error measured *after* tuning with `corr` ppb applied,
                // so add `corr` to give CTDO the true absolute crystal error (prevents halving).
                o.xtal_ppb = o.xtal_ppb.saturating_add(corr);
                let _ = st.ctdo.update(&o, now_ms(), 1_920_000);
                let snap = st.ctdo.snapshot();
                let dup = match o.duplex {
                    LteDuplex::Fdd => c"FDD".as_ptr(),
                    LteDuplex::Tdd => c"TDD".as_ptr(),
                };
                printf(
                    c"sdr lte: HIT %lu MHz pci=%u dup=%s sf=%u pss=%u.%02u sss=%u.%02u snr=%d.%ddB pwr=%d.%ddB cfo=%ldHz xtal=%ldppb gain=%u ctdo=%s(%ldppb)\n"
                        .as_ptr(),
                    freq_mhz as c_ulong,
                    o.pci as c_uint,
                    dup,
                    o.subframe as c_uint,
                    (o.pss_corr_x10k / 100) as c_uint,
                    (o.pss_corr_x10k % 100) as c_uint,
                    (o.sss_corr_x10k / 100) as c_uint,
                    (o.sss_corr_x10k % 100) as c_uint,
                    (o.snr_db_x10 / 10) as c_int,
                    (o.snr_db_x10.unsigned_abs() % 10) as c_int,
                    (o.power_db_x10 / 10) as c_int,
                    (o.power_db_x10.unsigned_abs() % 10) as c_int,
                    o.cfo_hz as c_int,
                    o.xtal_ppb as c_int,
                    last_gain as c_uint,
                    lock_state_name(snap.state),
                    snap.corr_ppb as c_int,
                );
            }
            None => {
                let pwr_disp = if max_pwr_x10 == i16::MIN { 0 } else { max_pwr_x10 };
                printf(
                    c"sdr lte: no cell in %lux%s bursts @ %lu MHz (dec=%lu best_pss=%u.%02u nid2=%u cfo=%ldHz pwr=%d.%ddB gain=%u corr=%ldppb)\n"
                        .as_ptr(),
                    n_bursts as c_ulong,
                    if use_psram { c"1.02ms(psram)".as_ptr() } else { c"0.52ms(dram)".as_ptr() },
                    freq_mhz as c_ulong,
                    last_dec_n as c_ulong,
                    (best_peak.score_x10k / 100) as c_uint,
                    (best_peak.score_x10k % 100) as c_uint,
                    best_peak.nid2 as c_uint,
                    best_peak.coarse_cfo_hz as c_int,
                    (pwr_disp / 10) as c_int,
                    (pwr_disp.unsigned_abs() % 10) as c_int,
                    last_gain as c_uint,
                    corr as c_int,
                );
            }
        }
        free(chunk_ptr as *mut c_void);
        free(dec_ptr as *mut c_void);
        0
    }

    /// Deep empirical characterisation of undocumented `DUMP_CTRL_REG` modes, sources,
    /// and clock dividers using differential `ccount` timing (cancels trigger overhead).
    pub unsafe extern "C" fn openmac_sdr_probe_deep() -> c_int {
        let hz = cpu_hz();
        printf(c"sdr deep probe (cpu=%lu MHz, read/capture-only, zero TX):\n".as_ptr(), (hz / 1_000_000) as c_ulong);
        const MAX_N: usize = 1024;
        let ptr = calloc(MAX_N, core::mem::size_of::<u32>()) as *mut u32;
        if ptr.is_null() {
            printf(c"sdr deep err: oom\n".as_ptr());
            return -1;
        }
        let buf = slice::from_raw_parts_mut(ptr, MAX_N);

        // 1. Differential sample-rate measurement for clk=0..3, src=0, mode=0
        printf(c"[clk diff rate]\n".as_ptr());
        for clk in 0u8..=3 {
            let (Ok(c1), Ok(c2)) = (DumpCtrl::probe(clk, 0, 0, 256), DumpCtrl::probe(clk, 0, 0, 768)) else { continue };
            if let (Ok((t1, false)), Ok((t2, false))) = (
                run_raw_ctrl_capture(DUMP_CONFIG_IQ, c1.encode(), 256, 2, &mut buf[..256]),
                run_raw_ctrl_capture(DUMP_CONFIG_IQ, c2.encode(), 768, 2, &mut buf[..768]),
            ) {
                let dcyc = t2.saturating_sub(t1);
                let true_ksps = empirical_ksps(512, dcyc, hz);
                printf(
                    c"  clk=%u t256=%lu t768=%lu dcyc=%lu true_ksps=%lu s0=0x%08lx s1=0x%08lx s2=0x%08lx s3=0x%08lx\n"
                        .as_ptr(),
                    clk as c_uint,
                    t1 as c_ulong,
                    t2 as c_ulong,
                    dcyc as c_ulong,
                    true_ksps as c_ulong,
                    buf[0] as c_ulong,
                    buf[1] as c_ulong,
                    buf[2] as c_ulong,
                    buf[3] as c_ulong,
                );
            }
        }

        // 2. Differential rate + raw word signatures for mode=0..4 (src=0, clk=0)
        printf(c"[mode diff rate & samples]\n".as_ptr());
        for mode in 0u8..=4 {
            let (Ok(c1), Ok(c2)) = (DumpCtrl::probe(0, 0, mode, 256), DumpCtrl::probe(0, 0, mode, 768)) else { continue };
            let r1 = run_raw_ctrl_capture(DUMP_CONFIG_IQ, c1.encode(), 256, 2, &mut buf[..256]);
            let r2 = run_raw_ctrl_capture(DUMP_CONFIG_IQ, c2.encode(), 768, 2, &mut buf[..768]);
            if let (Ok((t1, to1)), Ok((t2, to2))) = (r1, r2) {
                let dcyc = t2.saturating_sub(t1);
                let true_ksps = if !to1 && !to2 { empirical_ksps(512, dcyc, hz) } else { 0 };
                let (mut mn_i, mut mx_i, mut mn_q, mut mx_q) = (i16::MAX, i16::MIN, i16::MAX, i16::MIN);
                let (mut hi_min, mut hi_max) = (u8::MAX, u8::MIN);
                for &w in &buf[..256] {
                    let s = IqSample::from_raw(w);
                    if s.i < mn_i { mn_i = s.i; }
                    if s.i > mx_i { mx_i = s.i; }
                    if s.q < mn_q { mn_q = s.q; }
                    if s.q > mx_q { mx_q = s.q; }
                    let hb = (w >> 24) as u8;
                    if hb < hi_min { hi_min = hb; }
                    if hb > hi_max { hi_max = hb; }
                }
                printf(
                    c"  mode=%u to=%d/%d t256=%lu t768=%lu dcyc=%lu true_ksps=%lu I=[%d,%d] Q=[%d,%d] hi=[%02x,%02x]\n"
                        .as_ptr(),
                    mode as c_uint,
                    to1 as c_int,
                    to2 as c_int,
                    t1 as c_ulong,
                    t2 as c_ulong,
                    dcyc as c_ulong,
                    true_ksps as c_ulong,
                    mn_i as c_int,
                    mx_i as c_int,
                    mn_q as c_int,
                    mx_q as c_int,
                    hi_min as c_uint,
                    hi_max as c_uint,
                );
                printf(
                    c"    w[0..4]=%08lx %08lx %08lx %08lx | w[4..8]=%08lx %08lx %08lx %08lx\n"
                        .as_ptr(),
                    buf[0] as c_ulong, buf[1] as c_ulong, buf[2] as c_ulong, buf[3] as c_ulong,
                    buf[4] as c_ulong, buf[5] as c_ulong, buf[6] as c_ulong, buf[7] as c_ulong,
                );
            }
        }

        // 3. Source tap signatures (clk=0, mode=0, n=256 vs 768)
        printf(c"[src taps]\n".as_ptr());
        for src in [0u8, 1, 2, 3, 6, 7, 14, 15] {
            let (Ok(c1), Ok(c2)) = (DumpCtrl::probe(0, src, 0, 256), DumpCtrl::probe(0, src, 0, 768)) else { continue };
            if let (Ok((t1, false)), Ok((t2, false))) = (
                run_raw_ctrl_capture(DUMP_CONFIG_IQ, c1.encode(), 256, 2, &mut buf[..256]),
                run_raw_ctrl_capture(DUMP_CONFIG_IQ, c2.encode(), 768, 2, &mut buf[..768]),
            ) {
                let dcyc = t2.saturating_sub(t1);
                let true_ksps = empirical_ksps(512, dcyc, hz);
                let (mut mn_i, mut mx_i, mut mn_q, mut mx_q) = (i16::MAX, i16::MIN, i16::MAX, i16::MIN);
                let (mut g_min, mut g_max) = (u8::MAX, u8::MIN);
                for &w in &buf[..256] {
                    let s = IqSample::from_raw(w);
                    if s.i < mn_i { mn_i = s.i; }
                    if s.i > mx_i { mx_i = s.i; }
                    if s.q < mn_q { mn_q = s.q; }
                    if s.q > mx_q { mx_q = s.q; }
                    if s.gain < g_min { g_min = s.gain; }
                    if s.gain > g_max { g_max = s.gain; }
                }
                printf(
                    c"  src=%2u dcyc=%lu true_ksps=%lu I=[%d,%d] Q=[%d,%d] g=[%02x,%02x] w0=%08lx w1=%08lx w2=%08lx\n"
                        .as_ptr(),
                    src as c_uint,
                    dcyc as c_ulong,
                    true_ksps as c_ulong,
                    mn_i as c_int, mx_i as c_int,
                    mn_q as c_int, mx_q as c_int,
                    g_min as c_uint, g_max as c_uint,
                    buf[0] as c_ulong, buf[1] as c_ulong, buf[2] as c_ulong,
                );
            }
        }

        // 4. Live lanes 0..4 and 23 raw words + IQ-with-state6 / IQ-with-strobe co-capture!
        printf(c"[lane samples & co-capture]\n".as_ptr());
        let c_lane = DumpCtrl::burst(SdrRate::Msps80, 128).unwrap().encode();
        for lane in [0u8, 1, 2, 3, 4, 23] {
            let cfg = DumpConfig::uniform(lane, 0).encode();
            if let Ok((_, false)) = run_raw_ctrl_capture(cfg, c_lane, 128, 2, &mut buf[..128]) {
                printf(
                    c"  lane=%2u w0..4=%08lx %08lx %08lx %08lx\n".as_ptr(),
                    lane as c_uint,
                    buf[0] as c_ulong, buf[1] as c_ulong, buf[2] as c_ulong, buf[3] as c_ulong,
                );
            }
        }
        for (name, lane3) in [
            (c"iq+state6(l4)".as_ptr(), crate::probe::LANE_BB_STATE6),
            (c"iq+strobe(l23)".as_ptr(), crate::probe::LANE_HW_STROBE_BIT5),
        ] {
            let cfg = crate::probe::dump_cfg_iq_with_lane3(lane3, 0);
            if let Ok((_, false)) = run_raw_ctrl_capture(cfg, c_lane, 128, 2, &mut buf[..128]) {
                let mut hi_tr = 0u32;
                let mut prev_hi = (buf[0] >> 24) as u8;
                let mut hi_nz = 0u32;
                for &w in &buf[..128] {
                    let hi = (w >> 24) as u8;
                    if hi != 0 { hi_nz += 1; }
                    if hi != prev_hi { hi_tr += 1; prev_hi = hi; }
                }
                printf(
                    c"  cocap %s cfg=0x%06lx hi_nz=%lu hi_tr=%lu w0..4=%08lx %08lx %08lx %08lx\n"
                        .as_ptr(),
                    name,
                    cfg as c_ulong,
                    hi_nz as c_ulong,
                    hi_tr as c_ulong,
                    buf[0] as c_ulong, buf[1] as c_ulong, buf[2] as c_ulong, buf[3] as c_ulong,
                );
            }
        }

        free(ptr as *mut c_void);
        0
    }

    pub unsafe extern "C" fn openmac_sdr_ctdo_apply() -> c_int {
        let st = state_mut();
        let ppb = st.ctdo.corr_ppb();
        match apply_xtal_ppb_to_phy_freq_mem(ppb) {
            Ok(delta) => {
                printf(
                    c"sdr ctdo apply: corr_ppb=%ld delta_ppb=%ld -> 85 HW freq-mem slots updated\n"
                        .as_ptr(),
                    ppb as c_int,
                    delta as c_int,
                );
                0
            }
            Err(e) => {
                printf(
            c"sdr ctdo apply err: %s\n".as_ptr(),
            err_name(e),
        );
                -1
            }
        }
    }

    #[cfg(any(feature = "reserve-two-banks", feature = "reserve-all-banks"))]
    #[cfg_attr(target_arch = "xtensa", link_section = ".iram1.openmac")]
    #[inline(never)]
    unsafe fn fill_words_unrolled(mut ptr: *mut u32, mut count: usize, val: u32) {
        while count >= 8 {
            *ptr.add(0) = val;
            *ptr.add(1) = val;
            *ptr.add(2) = val;
            *ptr.add(3) = val;
            *ptr.add(4) = val;
            *ptr.add(5) = val;
            *ptr.add(6) = val;
            *ptr.add(7) = val;
            ptr = ptr.add(8);
            count -= 8;
        }
        while count != 0 {
            *ptr = val;
            ptr = ptr.add(1);
            count -= 1;
        }
    }

    #[cfg(any(feature = "reserve-two-banks", feature = "reserve-all-banks"))]
    #[inline]
    unsafe fn fill_pingpong_sentinel(bank_idx: usize, at: u32, count: usize) {
        // `bank_idx` comes from the ping-pong tracker (0..DUMP_BANKS); an
        // invalid index is a programming error — skip the fill rather than
        // panic under `panic = "abort"`.
        let Ok(bank_base_addr) = bank_base(bank_idx) else {
            return;
        };
        let base = bank_base_addr as *mut u32;
        let start = (at & DUMP_RING_MASK) as usize;
        let first = count.min(DUMP_BANK_WORDS - start);
        fill_words_unrolled(base.add(start), first, RING_SENTINEL);
        let rem = count - first;
        if rem != 0 {
            fill_words_unrolled(base, rem, RING_SENTINEL);
        }
        core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
        core::arch::asm!("memw", options(nostack, preserves_flags));
    }

    /// Capture contiguous `1.92 MS/s` baseband I/Q frames using 2-bank ping-pong
    /// (`Bank 2` `0x3fcd_0000` <-> `Bank 1` `0x3fcc_0000`) with zero-multiply online
    /// `÷8` boxcar drainage into PSRAM (`2.0 MS/s`) followed by exact integer `24:25`
    /// Catmull-Rom resampling into `out_iq` (recommended to reside in Octal PSRAM).
    ///
    /// Samples are written as `[i, q]` pairs in standard `I + jQ` orientation
    /// (signed 10-bit range `-512..=511`, matching `openmac-lte::Iq16`) with `Q`
    /// already negated to compensate `DUMP_CONFIG_IQ` spectral inversion.
    ///
    /// Returns the number of `1.92 MS/s` samples written (`>= 0`) on success, or:
    /// - `-1`: invalid argument (`out_iq` null, `max_samples == 0`, or `target_ms` not in `1..=40`)
    /// - `-2`: unavailable (banks 1/2 overlap static SRAM or build lacks `reserve-two-banks`)
    /// - `-3`: PSRAM allocation failed
    /// - `-4`: hardware capture timeout or wrap limit reached
    /// - `-5`: fatal seam/integrity failure (see `*out_overruns`)
    #[cfg(any(feature = "reserve-two-banks", feature = "reserve-all-banks"))]
    pub unsafe extern "C" fn openmac_sdr_pingpong_capture_1p92m(
        out_iq: *mut [i16; 2],
        max_samples: usize,
        target_ms: u32,
        out_overruns: *mut u32,
    ) -> i32 {
        if !out_overruns.is_null() {
            *out_overruns = 0;
        }
        if out_iq.is_null() || max_samples == 0 || target_ms == 0 || target_ms > PINGPONG_MAX_MS {
            return -1;
        }
        if let Err(e) = check_bank_safe_live(1).and_then(|_| check_bank_safe_live(2)) {
            printf(c"sdr pingpong err: banks 1/2 %s\n".as_ptr(), err_name(e));
            return -2;
        }

        let target_samples = max_samples.min((target_ms as usize) * PINGPONG_1P92M_SAMPLES_PER_MS);
        let stop_raw = ((target_ms as usize) * PINGPONG_RAW_SAMPLES_PER_MS)
            .min((target_samples.saturating_add(32).saturating_mul(25)) / 3);
        let cap_2m = (stop_raw + PINGPONG_MAX_PAIRS + PINGPONG_START_BACKSCAN + 64) / 8;
        let buf_2m_ptr = alloc_psram_only(cap_2m, core::mem::size_of::<[i16; 2]>()) as *mut [i16; 2];
        if buf_2m_ptr.is_null() {
            printf(
                c"sdr pingpong err: psram oom (need %lu bytes)\n".as_ptr(),
                (cap_2m * core::mem::size_of::<[i16; 2]>()) as c_ulong,
            );
            return -3;
        }

        let buf_2m = slice::from_raw_parts_mut(buf_2m_ptr, cap_2m);
        let mut tracker = PingPongTracker::new();
        let mut boxcar = Boxcar8Decimator::new();
        let hz = cpu_hz();
        let max_bank_cyc = PingPongTracker::max_bank_cycles(hz);
        let hard_wrap_cyc = PingPongTracker::hard_wrap_cycles(hz);
        let ctrl_base = DumpCtrl::circular_iq(SdrRate::Msps16).encode() & !DUMP_CTRL_ENABLE_BIT;
        let max_wall_us = (target_ms as i64 + 15) * 1_000;

        // Yield before the contiguous capture window so IDLE1 feeds the task watchdog.
        vTaskDelay(1);

        // Pre-fill both ping-pong banks completely before arming the dump engine.
        fill_pingpong_sentinel(2, 0, DUMP_BANK_WORDS);
        fill_pingpong_sentinel(1, 0, DUMP_BANK_WORDS);

        let saved_ctrl = read32(DUMP_CTRL_REG);
        let saved_cfg = read32(DUMP_CONFIG_REG);
        // Single-writer assumption: bank ownership in `SRAM_USAGE_3_REG` is
        // only modified by SDR capture sessions while the session guard is
        // held; a concurrent writer would race this save/restore.
        let saved_owner = read32(SRAM_USAGE_3_REG);

        let mut fail_diag: (u64, usize, u32, u32, u32, u32, u32, i64, u8) =
            (0, 0, 0, 0, 0, 0, 0, 0, 0);
        let capture_res: Result<usize, i32> = (|| {
            let mut pos_2m = 0usize;
            let mut raw_drained = 0usize;
            let mut last_drain_cyc = 0u32;
            let mut last_paint_cyc = 0u32;
            let wall_start_us = openmac_idf_sys::rtos::time_us();

            // Arm circular 16 MS/s IQ mode on Bank 2 (`0x8003_4000`, TRIGGER_BIT = 0).
            write32(DUMP_CTRL_REG, 0);
            write32(DUMP_CONFIG_REG, DUMP_CONFIG_IQ);
            write32(DUMP_CTRL_REG, ctrl_base);
            // Invalid bank index is a programming-error class, not a hardware
            // overrun: `fail_diag`/`record_overrun` describe RF timing failures
            // and are intentionally not populated here. Unreachable on healthy
            // hardware (tracker indices are bounded by `DUMP_BANKS`); the
            // closure's exit path still restores every register it touched.
            let Ok(owner_bit) = bank_usage_bit(tracker.active_bank()) else {
                return Err(-4);
            };
            write32(SRAM_USAGE_3_REG, apply_bank_owner(saved_owner, owner_bit));
            write32(DUMP_CTRL_REG, ctrl_base | DUMP_CTRL_ENABLE_BIT);
            let mut active_start_cyc = read_ccount();
            let mut active_origin = read32(DUMP_WRITE_INDEX_REG) & DUMP_RING_MASK;

            loop {
                loop {
                    let wi = read32(DUMP_WRITE_INDEX_REG) & DUMP_RING_MASK;
                    if PingPongTracker::should_switch(active_origin, wi).is_some() {
                        break;
                    }
                    let now_cyc = read_ccount();
                    let el = now_cyc.wrapping_sub(active_start_cyc);
                    if PingPongTracker::check_age(now_cyc, active_start_cyc, hard_wrap_cyc)
                        == PingPongStatus::AgeExceeded
                    {
                        fail_diag = (
                            tracker.unit_seq(),
                            tracker.active_bank(),
                            active_origin,
                            wi,
                            el,
                            last_drain_cyc,
                            last_paint_cyc,
                            openmac_idf_sys::rtos::time_us().saturating_sub(wall_start_us),
                            1,
                        );
                        tracker.record_overrun(PingPongStatus::AgeExceeded);
                        return Err(-4);
                    }
                    if openmac_idf_sys::rtos::time_us().saturating_sub(wall_start_us) > max_wall_us
                    {
                        fail_diag = (
                            tracker.unit_seq(),
                            tracker.active_bank(),
                            active_origin,
                            wi,
                            el,
                            last_drain_cyc,
                            last_paint_cyc,
                            openmac_idf_sys::rtos::time_us().saturating_sub(wall_start_us),
                            2,
                        );
                        tracker.record_overrun(PingPongStatus::AgeExceeded);
                        return Err(-4);
                    }
                }

                let wi_switch = read32(DUMP_WRITE_INDEX_REG) & DUMP_RING_MASK;
                let elapsed_cyc = read_ccount().wrapping_sub(active_start_cyc);
                let finished_bank = tracker.active_bank();
                let finished_origin = active_origin;
                let next_bank = tracker.next_bank();

                // Exclusively hand the alternate bank to the dump engine before reading `finished_bank`.
                // Programming-error class (see the arming site above): no
                // `fail_diag`/`record_overrun`; register restore still runs.
                let Ok(next_owner_bit) = bank_usage_bit(next_bank) else {
                    return Err(-4);
                };
                write32(SRAM_USAGE_3_REG, apply_bank_owner(saved_owner, next_owner_bit));
                active_start_cyc = read_ccount();
                active_origin = read32(DUMP_WRITE_INDEX_REG) & DUMP_RING_MASK;

                // Programming-error class (see the arming site above): no
                // `fail_diag`/`record_overrun`; register restore still runs.
                let Ok(finished_base) = bank_base(finished_bank) else {
                    return Err(-4);
                };
                let bank_ref = &*(finished_base as *const [u32; DUMP_BANK_WORDS]);
                let unit = match tracker.record_switch(
                    bank_ref,
                    finished_origin,
                    wi_switch,
                    Some(elapsed_cyc),
                    Some(max_bank_cyc),
                ) {
                    Ok(u) => u,
                    Err(st) => {
                        fail_diag = (
                            tracker.unit_seq(),
                            finished_bank,
                            finished_origin,
                            wi_switch,
                            elapsed_cyc,
                            last_drain_cyc,
                            last_paint_cyc,
                            openmac_idf_sys::rtos::time_us().saturating_sub(wall_start_us),
                            st as u8 + 10,
                        );
                        return Err(-5);
                    }
                };

                let d0 = read_ccount();
                pos_2m += boxcar.push_bank_wrap(
                    bank_ref,
                    unit.first,
                    unit.count,
                    true,
                    &mut buf_2m[pos_2m..],
                );
                last_drain_cyc = read_ccount().wrapping_sub(d0);
                raw_drained += unit.count;

                if raw_drained >= stop_raw {
                    break;
                }

                // Repaint disjoint start/end sentinel guards for this bank's next visit (`seq + 2`).
                let p0 = read_ccount();
                fill_pingpong_sentinel(
                    finished_bank,
                    unit.next_sentinels.start_origin,
                    unit.next_sentinels.start_len,
                );
                fill_pingpong_sentinel(
                    finished_bank,
                    unit.next_sentinels.end_origin,
                    unit.next_sentinels.end_len,
                );
                last_paint_cyc = read_ccount().wrapping_sub(p0);
            }

            Ok(pos_2m)
        })();

        // Always disarm the dump engine and restore all three registers on every exit path.
        write32(DUMP_CTRL_REG, 0);
        let disarm_us = openmac_idf_sys::rtos::time_us();
        write32(DUMP_CONFIG_REG, saved_cfg);
        write32(SRAM_USAGE_3_REG, saved_owner);
        write32(DUMP_CTRL_REG, saved_ctrl & !DUMP_CTRL_ENABLE_BIT);
        LAST_PINGPONG_DISARM_SEQ.fetch_add(1, core::sync::atomic::Ordering::Release);
        LAST_PINGPONG_DISARM_LO.store(disarm_us as u32, core::sync::atomic::Ordering::Relaxed);
        LAST_PINGPONG_DISARM_HI.store(
            ((disarm_us as u64) >> 32) as u32,
            core::sync::atomic::Ordering::Relaxed,
        );
        LAST_PINGPONG_DISARM_SEQ.fetch_add(1, core::sync::atomic::Ordering::Release);

        // Yield after the capture window so IDLE1 feeds the task watchdog before resampling.
        vTaskDelay(1);

        if !out_overruns.is_null() {
            *out_overruns = tracker.overruns();
        }

        let pos_2m = match capture_res {
            Ok(n) => n,
            Err(code) => {
                printf(
                    c"sdr pingpong diag: rc=%ld reason=%u seq=%lu bank=%lu orig=0x%04lx wi=0x%04lx el_cyc=%lu hard=%lu drain_cyc=%lu paint_cyc=%lu wall_us=%ld\n"
                        .as_ptr(),
                    code as c_int,
                    fail_diag.8 as c_uint,
                    fail_diag.0 as c_ulong,
                    fail_diag.1 as c_ulong,
                    fail_diag.2 as c_ulong,
                    fail_diag.3 as c_ulong,
                    fail_diag.4 as c_ulong,
                    hard_wrap_cyc as c_ulong,
                    fail_diag.5 as c_ulong,
                    fail_diag.6 as c_ulong,
                    fail_diag.7 as c_int,
                );
                free(buf_2m_ptr as *mut c_void);
                return code;
            }
        };

        let out_slice = slice::from_raw_parts_mut(out_iq, target_samples);
        let written = crate::capture::resample_2m_to_1p92m_cubic(&buf_2m[..pos_2m], out_slice);
        free(buf_2m_ptr as *mut c_void);
        vTaskDelay(1);
        written as i32
    }

    /// Returns the latched `esp_timer_get_time()` (`us`) recorded immediately when the last
    /// [`openmac_sdr_pingpong_capture_1p92m`] stopped the dump engine (before `vTaskDelay`/resample).
    #[no_mangle]
    pub extern "C" fn openmac_sdr_last_pingpong_disarm_us() -> i64 {
        loop {
            let s1 = LAST_PINGPONG_DISARM_SEQ.load(core::sync::atomic::Ordering::Acquire);
            if (s1 & 1) != 0 {
                core::hint::spin_loop();
                continue;
            }
            let lo = LAST_PINGPONG_DISARM_LO.load(core::sync::atomic::Ordering::Relaxed) as u64;
            let hi = LAST_PINGPONG_DISARM_HI.load(core::sync::atomic::Ordering::Relaxed) as u64;
            let s2 = LAST_PINGPONG_DISARM_SEQ.load(core::sync::atomic::Ordering::Acquire);
            if s1 == s2 {
                return ((hi << 32) | lo) as i64;
            }
        }
    }

    static LAST_PINGPONG_DISARM_SEQ: core::sync::atomic::AtomicU32 =
        core::sync::atomic::AtomicU32::new(0);
    static LAST_PINGPONG_DISARM_LO: core::sync::atomic::AtomicU32 =
        core::sync::atomic::AtomicU32::new(0);
    static LAST_PINGPONG_DISARM_HI: core::sync::atomic::AtomicU32 =
        core::sync::atomic::AtomicU32::new(0);

    /// Honest fallback when firmware is built without `reserve-two-banks` / `reserve-all-banks`.
    #[cfg(not(any(feature = "reserve-two-banks", feature = "reserve-all-banks")))]
    pub unsafe extern "C" fn openmac_sdr_pingpong_capture_1p92m(
        out_iq: *mut [i16; 2],
        max_samples: usize,
        target_ms: u32,
        out_overruns: *mut u32,
    ) -> i32 {
        if !out_overruns.is_null() {
            *out_overruns = 0;
        }
        if out_iq.is_null()
            || max_samples == 0
            || target_ms == 0
            || target_ms > crate::capture::PINGPONG_MAX_MS
        {
            return -1;
        }
        printf(
            c"sdr pingpong unavailable: rebuild openmac-sdr with feature reserve-two-banks\n"
                .as_ptr(),
        );
        -2
    }

    // ---------------------------------------------------------------------------
    // Transmit (tx-lab feature): arbitrary I/Q DAC playback via the multi-bank
    // (1..=3 reserved banks) streaming engine. Compiled ONLY when `feature = "tx-lab"`
    // is enabled on ESP32-S3 Xtensa.
    // ---------------------------------------------------------------------------
    #[cfg(feature = "tx-lab")]
    mod tx {
        use super::*;
        use crate::tx_lab::{
            advance_phase_for_seam, cos_u32, dac_disarm, dac_fire_banks, hann_ramp_weight,
            phase_step_u32, plan_multi_bank_frame, resolve_power_step_for_chip, round_clamp_dac,
            seam_cycles_for_cpu, sin_u32, soft_clip_dac, tx_clear_abort, tx_request_abort,
            tx_stats, validate_tx_permit, BankSelect, TxPermit, TxPowerStep, TxRate,
            TX_ARM_GUARD_US, TX_MAX_AMPLITUDE, TX_POWER_LADDER, TX_PRE_SPIN_US, TX_SAMPLES_MAX,
            TX_ZERO_TAIL_SAMPLES,
        };

        /// Default samples streamed per active bank for CW and two-tone lab tests
        /// (102.4 us/bank at 40 MS/s, 51.2 us/bank at 80 MS/s; safely exceeds
        /// `guard + pre_spin` = 22 us at both 160 MHz and 240 MHz CPU clocks).
        const N_PER_BANK: usize = 4096;
        const RAMP_SAMPLES: usize = 32;

        static S_TX_PERMIT_LOCK: Spinlock = Spinlock::new();
        static S_TX_PERMIT: SyncCell<TxPermit> = SyncCell(UnsafeCell::new(TxPermit::denied()));

        pub unsafe fn get_permit() -> TxPermit {
            let _g = SpinlockGuard::lock(&S_TX_PERMIT_LOCK);
            *S_TX_PERMIT.0.get()
        }

        pub unsafe fn tx_set_permit(
            explicit: bool,
            shielded: bool,
            authorised: bool,
            ack: bool,
            allow_power: bool,
        ) -> c_int {
            let _g = SpinlockGuard::lock(&S_TX_PERMIT_LOCK);
            *S_TX_PERMIT.0.get() = TxPermit {
                explicit_tx_enabled: explicit,
                shielded_lab_confirmed: shielded,
                band_authorised: authorised,
                operator_ack: ack,
                allow_above_min_power: allow_power,
            };
            0
        }

        pub unsafe fn tx_permit_show() {
            let p = get_permit();
            printf(
                c"sdr tx permit: explicit=%d shielded=%d authorised=%d ack=%d allow_power=%d\n"
                    .as_ptr(),
                p.explicit_tx_enabled as c_int,
                p.shielded_lab_confirmed as c_int,
                p.band_authorised as c_int,
                p.operator_ack as c_int,
                p.allow_above_min_power as c_int,
            );
        }

        pub unsafe fn tx_print_status() {
            let p = get_permit();
            let stats = tx_stats().snapshot();
            let chip_ver = openmac_phy::esp32s3::cal::phy_s3_get_chip_ver();
            let banks = available_tx_banks();
            printf(
                c"sdr tx: feature=tx-lab chip=V%u banks=%u/%u permit=[e=%d s=%d a=%d k=%d p=%d]\n"
                    .as_ptr(),
                chip_ver as c_uint,
                banks as c_uint,
                crate::tx_lab::reserved_tx_bank_count() as c_uint,
                p.explicit_tx_enabled as c_int,
                p.shielded_lab_confirmed as c_int,
                p.band_authorised as c_int,
                p.operator_ack as c_int,
                p.allow_above_min_power as c_int,
            );
            printf(
                c"sdr tx stats: attempted=%lu ok=%lu timeout=%lu abort=%lu deny_permit=%lu deny_bank=%lu deny_pll=%lu samples=%lu\n"
                    .as_ptr(),
                stats.bursts_attempted as c_ulong,
                stats.bursts_succeeded as c_ulong,
                stats.timeouts as c_ulong,
                stats.aborts as c_ulong,
                stats.permit_denials as c_ulong,
                stats.bank_denials as c_ulong,
                stats.pll_unlock_denials as c_ulong,
                (stats.total_samples as u32) as c_ulong,
            );
        }

        pub unsafe fn tx_abort() -> c_int {
            tx_request_abort();
            printf(c"sdr tx: abort requested\n".as_ptr());
            0
        }

        /// Count contiguous TX banks (`0..=3`, starting at `Bank0`) that are both
        /// reserved in `.reserved_memory_address` and clear of live `.data/.bss/.iram`.
        unsafe fn available_tx_banks() -> usize {
            let mut n = 0usize;
            for bank in BankSelect::ALL {
                if bank.is_reserved() && check_bank_safe_live(bank.regs_bank_index()).is_ok() {
                    n += 1;
                } else {
                    break;
                }
            }
            n
        }

        /// RAII guard for the ESP32-S3 TX front end.
        ///
        /// Pauses background `phy_track_pll`, saves dump/SRAM registers, tunes
        /// `RadioLo` and verifies VCO lock, enables PBUS debug/TX PA at the
        /// chip-revision-aware power step, and unconditionally disarms DAC +
        /// shuts down TX PA/clock + restores registers + resumes `phy_track_pll`
        /// on `Drop`.
        struct TxFrontendGuard {
            saved_dump_ctrl: u32,
            saved_dump_cfg: u32,
            saved_sram_usage: u32,
            tx_active: bool,
            power_step: TxPowerStep,
            chip_ver: u8,
        }

        impl TxFrontendGuard {
            unsafe fn enter(
                lo: &mut RadioLo,
                freq_mhz: u32,
                fofs_khz: i32,
                corr_ppb: i32,
                requested_step: u8,
                permit: &TxPermit,
            ) -> Result<Self, SdrError> {
                openmac_phy::common::phy_track_pll_pause(true);
                let mut guard = Self {
                    saved_dump_ctrl: read32(DUMP_CTRL_REG),
                    saved_dump_cfg: read32(DUMP_CONFIG_REG),
                    saved_sram_usage: read32(SRAM_USAGE_3_REG),
                    tx_active: false,
                    power_step: TX_POWER_LADDER[0],
                    chip_ver: 0,
                };

                // Disarm capture & DAC engines before tuning and front-end switching.
                write32(DUMP_CTRL_REG, 0);
                write32(DAC_TRIG_REG, 0);

                if let Err(e) = lo.tune(freq_mhz, fofs_khz, corr_ppb, now_ms()) {
                    if e == SdrError::PllOutOfWindow {
                        tx_stats().record_pll_unlock_denial();
                    }
                    return Err(e);
                }

                let chip_ver = openmac_phy::esp32s3::cal::phy_s3_get_chip_ver();
                let step = resolve_power_step_for_chip(requested_step as usize, chip_ver, permit);
                guard.chip_ver = chip_ver;
                guard.power_step = step;

                let funcs_ptr = openmac_phy::esp32s3::init::g_phyFuns;
                if funcs_ptr.is_null() {
                    return Err(SdrError::NotReady);
                }
                let funcs = &*funcs_ptr;
                if let Some(f) = funcs.pbus_debugmode {
                    f();
                }
                if let Some(f) = funcs.pbus_xpd_rx_off {
                    f();
                }
                if let Some(f) = funcs.set_txclk_en {
                    f(1);
                }
                if let Some(f) = funcs.pbus_xpd_tx_on {
                    f(step.gain_mem_index as u16, step.bb_code);
                }
                if let (Some(to_idx), Some(set_dco)) = (funcs.txbbgain_to_index, funcs.pbus_set_dco)
                {
                    let tx_idx = (to_idx(step.bb_code) as usize).min(3);
                    let dco_ptr = (*core::ptr::addr_of!(openmac_phy::esp32s3::init::phy_param))
                        .fields
                        .pbus_dco_tbl
                        .as_ptr()
                        .add(tx_idx * 4);
                    set_dco(dco_ptr);
                }
                guard.tx_active = true;
                core::sync::atomic::compiler_fence(Ordering::SeqCst);
                core::arch::asm!("memw", options(nostack, preserves_flags));
                Ok(guard)
            }
        }

        impl Drop for TxFrontendGuard {
            fn drop(&mut self) {
                unsafe {
                    dac_disarm(self.saved_sram_usage);
                    if self.tx_active {
                        let funcs_ptr = openmac_phy::esp32s3::init::g_phyFuns;
                        if !funcs_ptr.is_null() {
                            let funcs = &*funcs_ptr;
                            if let Some(f) = funcs.pbus_xpd_tx_off {
                                f();
                            }
                            if let Some(f) = funcs.set_txclk_en {
                                f(0);
                            }
                            if let Some(f) = funcs.pbus_workmode {
                                f();
                            }
                        }
                        self.tx_active = false;
                    }
                    write32(DUMP_CONFIG_REG, self.saved_dump_cfg);
                    write32(DUMP_CTRL_REG, self.saved_dump_ctrl & !DUMP_CTRL_ENABLE_BIT);
                    core::sync::atomic::compiler_fence(Ordering::SeqCst);
                    core::arch::asm!("memw", options(nostack, preserves_flags));
                    openmac_phy::common::phy_track_pll_pause(false);
                }
            }
        }

        /// Stream a phase-continuous CW waveform directly into `bank_count` reserved
        /// SRAM banks (zero stack array allocation) with leading/trailing Hann ramps
        /// and a 4-sample zero tail on the final bank.
        unsafe fn stream_cw_to_banks(
            bank_count: usize,
            n_per_bank: usize,
            tone_hz: i32,
            rate: TxRate,
            amp: i16,
            cpu_mhz: u32,
            seam_cycles: u32,
        ) -> Result<(), SdrError> {
            let sr = rate.hz();
            if !(0..=TX_MAX_AMPLITUDE).contains(&amp) || tone_hz.unsigned_abs() > sr / 2 {
                return Err(SdrError::InvalidArg);
            }
            let step = phase_step_u32(tone_hz, sr);
            let amp_f = amp as f32;
            let mut phase = 0u32;

            for b in 0..bank_count {
                let bank = BankSelect::ALL[b];
                if !bank.is_reserved() {
                    tx_stats().record_bank_denial();
                    return Err(SdrError::BankUnavailable);
                }
                let ptr = bank.base_addr() as *mut u32;
                let is_first = b == 0;
                let is_last = b + 1 == bank_count;
                let active_end = if is_last {
                    n_per_bank.saturating_sub(TX_ZERO_TAIL_SAMPLES)
                } else {
                    n_per_bank
                };
                let ramp_len = RAMP_SAMPLES.min(active_end / 2);

                for idx in 0..n_per_bank {
                    let sample = if idx >= active_end {
                        IqSample { i: 0, q: 0, gain: 0 }
                    } else {
                        let mut w = 1.0f32;
                        if is_first && idx < ramp_len {
                            w *= hann_ramp_weight(idx, ramp_len);
                        }
                        if is_last && idx >= active_end - ramp_len {
                            w *= hann_ramp_weight(active_end - 1 - idx, ramp_len);
                        }
                        let a = amp_f * w;
                        IqSample {
                            i: round_clamp_dac(a * cos_u32(phase)),
                            q: round_clamp_dac(a * sin_u32(phase)),
                            gain: 0,
                        }
                    };
                    ptr.add(idx).write_volatile(sample.to_raw());
                    phase = phase.wrapping_add(step);
                }
                if !is_last {
                    phase = advance_phase_for_seam(phase, tone_hz, rate, cpu_mhz, seam_cycles);
                }
            }
            Ok(())
        }

        /// Stream a phase-continuous two-tone IMD waveform directly into `bank_count`
        /// reserved SRAM banks (zero stack array allocation).
        #[allow(clippy::too_many_arguments)]
        unsafe fn stream_twotone_to_banks(
            bank_count: usize,
            n_per_bank: usize,
            tone1_hz: i32,
            tone2_hz: i32,
            rate: TxRate,
            amp: i16,
            cpu_mhz: u32,
            seam_cycles: u32,
        ) -> Result<(), SdrError> {
            let sr = rate.hz();
            let nyq = sr / 2;
            if !(0..=TX_MAX_AMPLITUDE).contains(&amp)
                || tone1_hz.unsigned_abs() > nyq
                || tone2_hz.unsigned_abs() > nyq
            {
                return Err(SdrError::InvalidArg);
            }
            let step1 = phase_step_u32(tone1_hz, sr);
            let step2 = phase_step_u32(tone2_hz, sr);
            let half_amp = (amp as f32) * 0.5;
            let mut ph1 = 0u32;
            let mut ph2 = 0u32;

            for b in 0..bank_count {
                let bank = BankSelect::ALL[b];
                if !bank.is_reserved() {
                    tx_stats().record_bank_denial();
                    return Err(SdrError::BankUnavailable);
                }
                let ptr = bank.base_addr() as *mut u32;
                let is_first = b == 0;
                let is_last = b + 1 == bank_count;
                let active_end = if is_last {
                    n_per_bank.saturating_sub(TX_ZERO_TAIL_SAMPLES)
                } else {
                    n_per_bank
                };
                let ramp_len = RAMP_SAMPLES.min(active_end / 2);

                for idx in 0..n_per_bank {
                    let sample = if idx >= active_end {
                        IqSample { i: 0, q: 0, gain: 0 }
                    } else {
                        let mut w = 1.0f32;
                        if is_first && idx < ramp_len {
                            w *= hann_ramp_weight(idx, ramp_len);
                        }
                        if is_last && idx >= active_end - ramp_len {
                            w *= hann_ramp_weight(active_end - 1 - idx, ramp_len);
                        }
                        let a = half_amp * w;
                        IqSample {
                            i: round_clamp_dac(a * (cos_u32(ph1) + cos_u32(ph2))),
                            q: round_clamp_dac(a * (sin_u32(ph1) + sin_u32(ph2))),
                            gain: 0,
                        }
                    };
                    ptr.add(idx).write_volatile(sample.to_raw());
                    ph1 = ph1.wrapping_add(step1);
                    ph2 = ph2.wrapping_add(step2);
                }
                if !is_last {
                    ph1 = advance_phase_for_seam(ph1, tone1_hz, rate, cpu_mhz, seam_cycles);
                    ph2 = advance_phase_for_seam(ph2, tone2_hz, rate, cpu_mhz, seam_cycles);
                }
            }
            Ok(())
        }

        pub unsafe fn tx_cw(
            freq_mhz: u32,
            tone_hz: i32,
            amplitude: i16,
            power_step: u8,
            rate_code: u8,
        ) -> c_int {
            let rate = match TxRate::from_code(rate_code) {
                Some(r) => r,
                None => {
                    printf(
                        c"sdr tx err: bad rate %u (use 0=80M, 1=40M)\n".as_ptr(),
                        rate_code as c_uint,
                    );
                    return -1;
                }
            };

            let permit = get_permit();
            if let Err(e) = validate_tx_permit(freq_mhz, &permit) {
                tx_stats().record_permit_denial();
                printf(c"sdr tx err: %s\n".as_ptr(), err_name(e));
                return -1;
            }

            let _session = match RadioSessionGuard::try_acquire() {
                Ok(g) => g,
                Err(e) => {
                    printf(c"sdr tx err: %s\n".as_ptr(), err_name(e));
                    return -1;
                }
            };

            let bank_count = available_tx_banks();
            if bank_count == 0 {
                tx_stats().record_bank_denial();
                printf(c"sdr tx err: bank_unavailable\n".as_ptr());
                return -1;
            }

            let amp = amplitude.clamp(0, TX_MAX_AMPLITUDE);
            let cpu_mhz = cpu_hz() / 1_000_000;
            let seam_cycles = seam_cycles_for_cpu(cpu_mhz);
            tx_clear_abort();

            let (fofs, corr) = with_state(|st| (st.fofs_khz, st.ctdo.corr_ppb()));
            let st = state_mut();
            let lo = match ensure_lo(st) {
                Ok(l) => l,
                Err(e) => {
                    printf(c"sdr tx err: %s\n".as_ptr(), err_name(e));
                    return -1;
                }
            };

            let guard = match TxFrontendGuard::enter(lo, freq_mhz, fofs, corr, power_step, &permit)
            {
                Ok(g) => g,
                Err(e) => {
                    printf(c"sdr tx err: %s\n".as_ptr(), err_name(e));
                    return -1;
                }
            };

            if let Err(e) = stream_cw_to_banks(
                bank_count,
                N_PER_BANK,
                tone_hz,
                rate,
                amp,
                cpu_mhz,
                seam_cycles,
            ) {
                printf(c"sdr tx err: %s\n".as_ptr(), err_name(e));
                return -1;
            }

            let counts = [N_PER_BANK; 3];
            let target = read_ccount().wrapping_add(cpu_mhz.saturating_mul(2_000));
            let schedule = match plan_multi_bank_frame(
                &counts[..bank_count],
                rate,
                cpu_mhz,
                target,
                seam_cycles,
            ) {
                Ok(s) => s,
                Err(e) => {
                    printf(c"sdr tx err: schedule %s\n".as_ptr(), err_name(e));
                    return -1;
                }
            };

            let step_info = guard.power_step;
            let chip_ver = guard.chip_ver;
            let saved_sram = guard.saved_sram_usage;
            let res = dac_fire_banks(freq_mhz, &permit, &schedule, saved_sram);
            drop(guard);

            match res {
                Ok(()) => {
                    printf(
                        c"sdr tx cw: %lu MHz tone=%ld Hz amp=%u step=%u(V%u pbus=0x%02x bb=0x%x %d qdB) rate=%luM banks=%u ok\n"
                            .as_ptr(),
                        freq_mhz as c_ulong,
                        tone_hz as c_long,
                        amp as c_uint,
                        crate::tx_lab::clamp_power_step(power_step as usize, &permit) as c_uint,
                        chip_ver as c_uint,
                        step_info.gain_mem_index as c_uint,
                        step_info.bb_code as c_uint,
                        step_info.power_qdb as c_int,
                        rate.mhz() as c_ulong,
                        bank_count as c_uint,
                    );
                    0
                }
                Err(e) => {
                    printf(c"sdr tx err: %s\n".as_ptr(), err_name(e));
                    -1
                }
            }
        }

        pub unsafe fn tx_twotone(
            freq_mhz: u32,
            tone1_hz: i32,
            tone2_hz: i32,
            amplitude: i16,
            power_step: u8,
            rate_code: u8,
        ) -> c_int {
            let rate = match TxRate::from_code(rate_code) {
                Some(r) => r,
                None => {
                    printf(
                        c"sdr tx err: bad rate %u (use 0=80M, 1=40M)\n".as_ptr(),
                        rate_code as c_uint,
                    );
                    return -1;
                }
            };

            let permit = get_permit();
            if let Err(e) = validate_tx_permit(freq_mhz, &permit) {
                tx_stats().record_permit_denial();
                printf(c"sdr tx err: %s\n".as_ptr(), err_name(e));
                return -1;
            }

            let _session = match RadioSessionGuard::try_acquire() {
                Ok(g) => g,
                Err(e) => {
                    printf(c"sdr tx err: %s\n".as_ptr(), err_name(e));
                    return -1;
                }
            };

            let bank_count = available_tx_banks();
            if bank_count == 0 {
                tx_stats().record_bank_denial();
                printf(c"sdr tx err: bank_unavailable\n".as_ptr());
                return -1;
            }

            let amp = amplitude.clamp(0, TX_MAX_AMPLITUDE);
            let cpu_mhz = cpu_hz() / 1_000_000;
            let seam_cycles = seam_cycles_for_cpu(cpu_mhz);
            tx_clear_abort();

            let (fofs, corr) = with_state(|st| (st.fofs_khz, st.ctdo.corr_ppb()));
            let st = state_mut();
            let lo = match ensure_lo(st) {
                Ok(l) => l,
                Err(e) => {
                    printf(c"sdr tx err: %s\n".as_ptr(), err_name(e));
                    return -1;
                }
            };

            let guard = match TxFrontendGuard::enter(lo, freq_mhz, fofs, corr, power_step, &permit)
            {
                Ok(g) => g,
                Err(e) => {
                    printf(c"sdr tx err: %s\n".as_ptr(), err_name(e));
                    return -1;
                }
            };

            if let Err(e) = stream_twotone_to_banks(
                bank_count,
                N_PER_BANK,
                tone1_hz,
                tone2_hz,
                rate,
                amp,
                cpu_mhz,
                seam_cycles,
            ) {
                printf(c"sdr tx err: %s\n".as_ptr(), err_name(e));
                return -1;
            }

            let counts = [N_PER_BANK; 3];
            let target = read_ccount().wrapping_add(cpu_mhz.saturating_mul(2_000));
            let schedule = match plan_multi_bank_frame(
                &counts[..bank_count],
                rate,
                cpu_mhz,
                target,
                seam_cycles,
            ) {
                Ok(s) => s,
                Err(e) => {
                    printf(c"sdr tx err: schedule %s\n".as_ptr(), err_name(e));
                    return -1;
                }
            };

            let step_info = guard.power_step;
            let chip_ver = guard.chip_ver;
            let saved_sram = guard.saved_sram_usage;
            let res = dac_fire_banks(freq_mhz, &permit, &schedule, saved_sram);
            drop(guard);

            match res {
                Ok(()) => {
                    printf(
                        c"sdr tx twotone: %lu MHz t1=%ld t2=%ld amp=%u step=%u(V%u pbus=0x%02x bb=0x%x %d qdB) rate=%luM banks=%u ok\n"
                            .as_ptr(),
                        freq_mhz as c_ulong,
                        tone1_hz as c_long,
                        tone2_hz as c_long,
                        amp as c_uint,
                        crate::tx_lab::clamp_power_step(power_step as usize, &permit) as c_uint,
                        chip_ver as c_uint,
                        step_info.gain_mem_index as c_uint,
                        step_info.bb_code as c_uint,
                        step_info.power_qdb as c_int,
                        rate.mhz() as c_ulong,
                        bank_count as c_uint,
                    );
                    0
                }
                Err(e) => {
                    printf(c"sdr tx err: %s\n".as_ptr(), err_name(e));
                    -1
                }
            }
        }

        /// Stream arbitrary baseband `[I, Q]` samples (from any protocol crate)
        /// directly into `1..=3` reserved SRAM banks with linear upsampling,
        /// soft-clipping, Hann edge ramps, and zero-tail, then transmit via DAC.
        #[allow(clippy::too_many_arguments)]
        pub unsafe fn tx_iq_burst(
            freq_mhz: u32,
            input_iq: *const [i16; 2],
            input_len: usize,
            in_rate_hz: u32,
            max_amp: i16,
            power_step: u8,
            rate_code: u8,
            invert_q: bool,
        ) -> c_int {
            if input_iq.is_null()
                || input_len == 0
                || in_rate_hz == 0
                || !(0..=TX_MAX_AMPLITUDE).contains(&max_amp)
            {
                return -1;
            }
            let rate = match TxRate::from_code(rate_code) {
                Some(r) => r,
                None => return -1,
            };
            let out_hz = rate.hz();
            if in_rate_hz > out_hz {
                return -1;
            }

            let permit = get_permit();
            if validate_tx_permit(freq_mhz, &permit).is_err() {
                tx_stats().record_permit_denial();
                return -1;
            }

            let _session = match RadioSessionGuard::try_acquire() {
                Ok(g) => g,
                Err(_) => return -1,
            };

            let max_banks = available_tx_banks();
            if max_banks == 0 {
                tx_stats().record_bank_denial();
                return -1;
            }

            let out_active = ((input_len as u64).saturating_mul(out_hz as u64)
                / (in_rate_hz as u64)) as usize;
            if out_active == 0 {
                return -1;
            }
            let total_samples = out_active.saturating_add(TX_ZERO_TAIL_SAMPLES);
            if total_samples > max_banks * TX_SAMPLES_MAX {
                return -1;
            }

            let cpu_mhz = cpu_hz() / 1_000_000;
            let cps = match rate.cycles_per_sample(cpu_mhz) {
                Some(c) => c,
                None => return -1,
            };
            let min_chain_samples = (((TX_ARM_GUARD_US + TX_PRE_SPIN_US) * cpu_mhz) + cps - 1) / cps;

            // Partition `total_samples` across 1..=max_banks banks while respecting TX_SAMPLES_MAX.
            let mut counts = [0usize; 3];
            let mut used_banks = 0usize;
            let mut rem = total_samples;
            while rem > 0 && used_banks < max_banks {
                let take = rem.min(TX_SAMPLES_MAX);
                counts[used_banks] = take;
                rem -= take;
                used_banks += 1;
            }
            if rem > 0 || used_banks == 0 {
                return -1;
            }
            for &c in &counts[..used_banks - 1] {
                if (c as u32) < min_chain_samples {
                    return -1;
                }
            }

            let input = slice::from_raw_parts(input_iq, input_len);
            let mut peak = 0i32;
            for &[i, q] in input {
                let ai = (i as i32).abs();
                let aq = (q as i32).abs();
                if ai > peak {
                    peak = ai;
                }
                if aq > peak {
                    peak = aq;
                }
            }
            let scale = if max_amp == 0 {
                0.0f32
            } else if peak > (max_amp as i32) {
                (max_amp as f32) / (peak as f32)
            } else {
                1.0f32
            };

            let (fofs, corr) = with_state(|st| (st.fofs_khz, st.ctdo.corr_ppb()));
            let st = state_mut();
            let lo = match ensure_lo(st) {
                Ok(l) => l,
                Err(_) => return -1,
            };

            tx_clear_abort();
            let guard = match TxFrontendGuard::enter(lo, freq_mhz, fofs, corr, power_step, &permit)
            {
                Ok(g) => g,
                Err(_) => return -1,
            };

            let ramp_len = if out_active >= 4 {
                (out_active / 16).clamp(1, RAMP_SAMPLES)
            } else {
                0
            };
            let den = out_hz as u64;
            let last_in = input_len - 1;
            let mut global_k = 0usize;

            for b in 0..used_banks {
                let bank = BankSelect::ALL[b];
                let ptr = bank.base_addr() as *mut u32;
                let n_bank = counts[b];
                for local_idx in 0..n_bank {
                    let sample = if global_k >= out_active {
                        IqSample { i: 0, q: 0, gain: 0 }
                    } else {
                        let num = (global_k as u64) * (in_rate_hz as u64);
                        let idx = ((num / den) as usize).min(last_in);
                        let next = (idx + 1).min(last_in);
                        let frac = ((num % den) as f32) / (den as f32);

                        let i0 = input[idx][0] as f32;
                        let q0 = input[idx][1] as f32;
                        let i1 = input[next][0] as f32;
                        let q1 = input[next][1] as f32;

                        let mut w = scale;
                        if ramp_len > 0 && global_k < ramp_len {
                            w *= hann_ramp_weight(global_k, ramp_len);
                        }
                        if ramp_len > 0 && global_k >= out_active - ramp_len {
                            w *= hann_ramp_weight(out_active - 1 - global_k, ramp_len);
                        }

                        let i_val = (i0 + (i1 - i0) * frac) * w;
                        let mut q_val = (q0 + (q1 - q0) * frac) * w;
                        if invert_q {
                            q_val = -q_val;
                        }
                        IqSample {
                            i: soft_clip_dac(i_val, max_amp),
                            q: soft_clip_dac(q_val, max_amp),
                            gain: 0,
                        }
                    };
                    ptr.add(local_idx).write_volatile(sample.to_raw());
                    global_k += 1;
                }
            }

            let seam_cycles = seam_cycles_for_cpu(cpu_mhz);
            let target = read_ccount().wrapping_add(cpu_mhz.saturating_mul(2_000));
            let schedule = match plan_multi_bank_frame(
                &counts[..used_banks],
                rate,
                cpu_mhz,
                target,
                seam_cycles,
            ) {
                Ok(s) => s,
                Err(_) => return -1,
            };

            let saved_sram = guard.saved_sram_usage;
            let res = dac_fire_banks(freq_mhz, &permit, &schedule, saved_sram);
            drop(guard);
            if res.is_ok() { 0 } else { -1 }
        }
    }

    #[cfg(feature = "tx-lab")]
    pub unsafe extern "C" fn openmac_sdr_tx_permit(
        explicit: c_int,
        shielded: c_int,
        authorised: c_int,
        ack: c_int,
        allow_power: c_int,
    ) -> c_int {
        tx::tx_set_permit(
            explicit != 0,
            shielded != 0,
            authorised != 0,
            ack != 0,
            allow_power != 0,
        );
        tx::tx_permit_show();
        0
    }

    #[cfg(feature = "tx-lab")]
    pub unsafe extern "C" fn openmac_sdr_tx_permit_show() {
        tx::tx_permit_show();
    }

    #[cfg(feature = "tx-lab")]
    pub unsafe extern "C" fn openmac_sdr_tx_status() {
        tx::tx_print_status();
    }

    #[cfg(feature = "tx-lab")]
    pub unsafe extern "C" fn openmac_sdr_tx_abort() -> c_int {
        tx::tx_abort()
    }

    #[cfg(feature = "tx-lab")]
    pub unsafe extern "C" fn openmac_sdr_tx_cw(
        freq_mhz: u32,
        tone_hz: i32,
        amplitude: i16,
        power_step: u8,
        rate_code: u8,
    ) -> c_int {
        tx::tx_cw(freq_mhz, tone_hz, amplitude, power_step, rate_code)
    }

    #[cfg(feature = "tx-lab")]
    pub unsafe extern "C" fn openmac_sdr_tx_twotone(
        freq_mhz: u32,
        tone1_hz: i32,
        tone2_hz: i32,
        amplitude: i16,
        power_step: u8,
        rate_code: u8,
    ) -> c_int {
        tx::tx_twotone(freq_mhz, tone1_hz, tone2_hz, amplitude, power_step, rate_code)
    }

    #[cfg(feature = "tx-lab")]
    #[allow(clippy::too_many_arguments)]
    pub unsafe extern "C" fn openmac_sdr_tx_iq_burst(
        freq_mhz: u32,
        input_iq: *const [i16; 2],
        input_len: usize,
        in_rate_hz: u32,
        max_amp: i16,
        power_step: u8,
        rate_code: u8,
        invert_q: bool,
    ) -> c_int {
        tx::tx_iq_burst(
            freq_mhz,
            input_iq,
            input_len,
            in_rate_hz,
            max_amp,
            power_step,
            rate_code,
            invert_q,
        )
    }

    /// Stream an arbitrary-length `5.00 MS/s` packed DAC10 buffer via `Bank 0 <-> Bank 1`
    /// (`ZOH8` -> `40 MS/s`), gated on the live operator `TxPermit`.
    #[cfg(feature = "tx-lab")]
    pub unsafe extern "C" fn openmac_sdr_tx_stream_5m_2bank(
        freq_mhz: u32,
        words_5m: *const u32,
        words_len: usize,
        power_step: u8,
    ) -> c_int {
        if words_5m.is_null() || words_len == 0 {
            return -1;
        }
        let permit = tx::get_permit();
        let mut session = match crate::tx_lab::TddRadioSession::open(
            freq_mhz,
            power_step as usize,
            &permit,
        ) {
            Ok(s) => s,
            Err(_) => {
                crate::tx_lab::tx_stats().record_permit_denial();
                return -1;
            }
        };
        if session.tdd_switch_to_tx(&permit).is_err() {
            let _ = session.tdd_switch_to_rx();
            return -1;
        }
        let slice = core::slice::from_raw_parts(words_5m, words_len);
        let rc = match session.dac_stream_2bank_window(slice, &permit) {
            Ok(n) => n as c_int,
            Err(_) => -2,
        };
        let _ = session.tdd_switch_to_rx();
        rc
    }

    // RX-only stubs when `tx-lab` is disabled: ZERO TX MMIO symbols compiled.
    #[cfg(not(feature = "tx-lab"))]
    pub unsafe extern "C" fn openmac_sdr_tx_permit(
        _explicit: c_int,
        _shielded: c_int,
        _authorised: c_int,
        _ack: c_int,
        _allow_power: c_int,
    ) -> c_int {
        printf(c"sdr tx: disabled (rx-only build)\n".as_ptr());
        -1
    }

    #[cfg(not(feature = "tx-lab"))]
    pub unsafe extern "C" fn openmac_sdr_tx_permit_show() {
        printf(c"sdr tx: disabled (rx-only build)\n".as_ptr());
    }

    #[cfg(not(feature = "tx-lab"))]
    pub unsafe extern "C" fn openmac_sdr_tx_status() {
        printf(c"sdr tx: disabled (rx-only build)\n".as_ptr());
    }

    #[cfg(not(feature = "tx-lab"))]
    pub unsafe extern "C" fn openmac_sdr_tx_abort() -> c_int {
        0
    }

    #[cfg(not(feature = "tx-lab"))]
    pub unsafe extern "C" fn openmac_sdr_tx_cw(
        _freq_mhz: u32,
        _tone_hz: i32,
        _amplitude: i16,
        _power_step: u8,
        _rate_code: u8,
    ) -> c_int {
        printf(c"sdr tx: disabled (rx-only build)\n".as_ptr());
        -1
    }

    #[cfg(not(feature = "tx-lab"))]
    pub unsafe extern "C" fn openmac_sdr_tx_twotone(
        _freq_mhz: u32,
        _tone1_hz: i32,
        _tone2_hz: i32,
        _amplitude: i16,
        _power_step: u8,
        _rate_code: u8,
    ) -> c_int {
        printf(c"sdr tx: disabled (rx-only build)\n".as_ptr());
        -1
    }

    #[cfg(not(feature = "tx-lab"))]
    #[allow(clippy::too_many_arguments)]
    pub unsafe extern "C" fn openmac_sdr_tx_iq_burst(
        _freq_mhz: u32,
        _input_iq: *const [i16; 2],
        _input_len: usize,
        _in_rate_hz: u32,
        _max_amp: i16,
        _power_step: u8,
        _rate_code: u8,
        _invert_q: bool,
    ) -> c_int {
        -1
    }

    #[cfg(not(feature = "tx-lab"))]
    pub unsafe extern "C" fn openmac_sdr_tx_stream_5m_2bank(
        _freq_mhz: u32,
        _words_5m: *const u32,
        _words_len: usize,
        _power_step: u8,
    ) -> c_int {
        -1
    }

}

#[cfg(all(target_arch = "xtensa", openmac_target_esp32s3))]
pub use device::*;

/// Host / non-ESP32-S3 fallback matching `openmac_sdr_last_pingpong_disarm_us`.
#[cfg(not(all(target_arch = "xtensa", openmac_target_esp32s3)))]
pub extern "C" fn openmac_sdr_last_pingpong_disarm_us() -> i64 {
    0
}

/// Host / non-ESP32-S3 fallback matching the Xtensa `openmac_sdr_pingpong_capture_1p92m` ABI.
#[cfg(not(all(target_arch = "xtensa", openmac_target_esp32s3)))]
pub unsafe extern "C" fn openmac_sdr_pingpong_capture_1p92m(
    out_iq: *mut [i16; 2],
    max_samples: usize,
    target_ms: u32,
    out_overruns: *mut u32,
) -> i32 {
    if !out_overruns.is_null() {
        *out_overruns = 0;
    }
    if out_iq.is_null()
        || max_samples == 0
        || target_ms == 0
        || target_ms > crate::capture::PINGPONG_MAX_MS
    {
        return -1;
    }
    -2
}
