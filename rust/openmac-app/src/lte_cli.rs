//! ESP32-S3 LTE modem runtime, `lte0` data-plane bridge, band scanner, and CLI.
//!
//! Keeps `openmac_cli`'s stack frame small (< 3 KiB) by placing all large
//! capture, PHY, UE, and eNodeB buffers in Octal PSRAM via `alloc_psram_only`
//! (with internal heap fallback only for tiny job descriptors) and executing
//! heavy PHY/protocol workloads on short-lived or background FreeRTOS tasks.
//!
//! Regulatory boundary: hardware RF transmission is compiled only under
//! `feature = "tx-lab"` and always requires an active operator `TxPermit`
//! validated by `openmac-sdr` before any register is touched.

use openmac_lte::sim::Plmn as SimPlmn;
use openmac_lte::stack::loopback::ipv4_checksum;
use openmac_lte::stack::plmn::format_plmn_label;
use openmac_lte::stack::traits::PlmnId;
use openmac_lte::ul::bands::{DuplexMode, LteBandSpec, SUPPORTED_BANDS};

/// IPv4 protocol number for ICMP.
pub const IP_PROTO_ICMP: u8 = 1;
/// ICMP Echo Request type (RFC 792).
pub const ICMP_TYPE_ECHO_REQUEST: u8 = 8;
/// ICMP Echo Reply type (RFC 792).
pub const ICMP_TYPE_ECHO_REPLY: u8 = 0;

/// Single band sweep descriptor for `lte scan`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ScanBandRange {
    pub band: u8,
    pub dl_min_mhz: u32,
    pub dl_max_mhz: u32,
    pub default_step_mhz: u32,
    pub is_tdd: bool,
}

const SCAN_B40: [ScanBandRange; 1] = [ScanBandRange {
    band: 40,
    dl_min_mhz: 2300,
    dl_max_mhz: 2400,
    default_step_mhz: 5,
    is_tdd: true,
}];

const SCAN_B41: [ScanBandRange; 1] = [ScanBandRange {
    band: 41,
    dl_min_mhz: 2500,
    dl_max_mhz: 2690,
    default_step_mhz: 5,
    is_tdd: true,
}];

const SCAN_B38: [ScanBandRange; 1] = [ScanBandRange {
    band: 38,
    dl_min_mhz: 2570,
    dl_max_mhz: 2620,
    default_step_mhz: 5,
    is_tdd: true,
}];

const SCAN_B7: [ScanBandRange; 1] = [ScanBandRange {
    band: 7,
    dl_min_mhz: 2620,
    dl_max_mhz: 2690,
    default_step_mhz: 5,
    is_tdd: false,
}];

const SCAN_B1: [ScanBandRange; 1] = [ScanBandRange {
    band: 1,
    dl_min_mhz: 2110,
    dl_max_mhz: 2170,
    default_step_mhz: 5,
    is_tdd: false,
}];

// ESP32-S3 5/6 LO divider reaches 1842..=1880 MHz in Band 3.
const SCAN_B3: [ScanBandRange; 1] = [ScanBandRange {
    band: 3,
    dl_min_mhz: 1845,
    dl_max_mhz: 1880,
    default_step_mhz: 5,
    is_tdd: false,
}];

/// Default band sweep list for `lte scan all` (ESP32-S3 reachable bands).
pub const SCAN_BANDS_ALL: [ScanBandRange; 5] = [
    SCAN_B40[0],
    SCAN_B41[0],
    SCAN_B7[0],
    SCAN_B1[0],
    SCAN_B3[0],
];

/// Resolves a CLI band selector (`b40`, `b41`, `b38`, `b7`, `b1`, `b3`, or `all`).
pub fn select_scan_bands(selector: &str) -> Option<&'static [ScanBandRange]> {
    if selector.eq_ignore_ascii_case("all") {
        Some(&SCAN_BANDS_ALL)
    } else if selector.eq_ignore_ascii_case("b40") || selector == "40" {
        Some(&SCAN_B40)
    } else if selector.eq_ignore_ascii_case("b41") || selector == "41" {
        Some(&SCAN_B41)
    } else if selector.eq_ignore_ascii_case("b38") || selector == "38" {
        Some(&SCAN_B38)
    } else if selector.eq_ignore_ascii_case("b7") || selector == "7" {
        Some(&SCAN_B7)
    } else if selector.eq_ignore_ascii_case("b1") || selector == "1" {
        Some(&SCAN_B1)
    } else if selector.eq_ignore_ascii_case("b3") || selector == "3" {
        Some(&SCAN_B3)
    } else {
        None
    }
}

/// Result of checking whether an ESP32-S3 can perform LTE UL/DL attach at `freq_mhz`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AttachBandCheck {
    /// Native single-LO TDD band (Band 40 / Band 41) — no duplexer needed.
    SupportedTdd(&'static LteBandSpec),
    /// FDD band whose DL and UL both fit the RFPLL, but requires half-duplex retuning.
    HalfDuplexFdd(&'static LteBandSpec),
    /// Band is DL-reachable or outside native ESP32-S3 UL RFPLL range.
    UnsupportedUl(&'static LteBandSpec),
    /// Frequency does not fall inside any known E-UTRA band profile.
    UnknownBand,
}

/// Classifies `freq_mhz` against `openmac_lte::ul::bands::SUPPORTED_BANDS`.
///
/// Prioritises native TDD bands (B40/B41) over overlapping FDD bands (B7) so
/// 2620..=2690 MHz TDD cells remain directly selectable.
pub fn check_attach_band_support(freq_mhz: u32) -> AttachBandCheck {
    if freq_mhz == 0 || freq_mhz > u16::MAX as u32 {
        return AttachBandCheck::UnknownBand;
    }
    let f = freq_mhz as u16;
    for b in SUPPORTED_BANDS {
        if b.duplex == DuplexMode::Tdd && b.contains_dl_mhz(f) {
            return if b.esp32s3_dl_supported && b.esp32s3_ul_supported {
                AttachBandCheck::SupportedTdd(b)
            } else {
                AttachBandCheck::UnsupportedUl(b)
            };
        }
    }
    for b in SUPPORTED_BANDS {
        if b.duplex == DuplexMode::Fdd && b.contains_dl_mhz(f) {
            return if b.esp32s3_dl_supported && b.esp32s3_ul_supported {
                AttachBandCheck::HalfDuplexFdd(b)
            } else {
                AttachBandCheck::UnsupportedUl(b)
            };
        }
    }
    AttachBandCheck::UnknownBand
}

/// Converts a SoftSIM ASCII-digit `Plmn` into a stack decimal-digit `PlmnId`.
pub fn sim_plmn_to_plmn_id(p: &SimPlmn) -> PlmnId {
    let mut mcc = [0u8; 3];
    let mut mnc = [0u8; 3];
    for i in 0..3 {
        mcc[i] = p.mcc[i].saturating_sub(b'0');
    }
    let ml = (p.mnc_len as usize).min(3);
    for i in 0..ml {
        mnc[i] = p.mnc[i].saturating_sub(b'0');
    }
    PlmnId::new(mcc, mnc, p.mnc_len)
}

/// Formats `plmn` into a NUL-terminated buffer using `format_plmn_label`.
///
/// Returns the byte length excluding the trailing NUL terminator.
pub fn format_plmn_cstr(plmn: &PlmnId, out: &mut [u8; 64]) -> usize {
    let n = format_plmn_label(plmn, &mut out[..63]);
    out[n] = 0;
    n
}

/// Formats up to `max_bytes` (capped at 8) of `bytes` as space-separated hex into `out`.
///
/// Returns the byte length excluding the trailing NUL terminator.
pub fn format_hex_prefix(bytes: &[u8], max_bytes: usize, out: &mut [u8; 32]) -> usize {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let count = bytes.len().min(max_bytes).min(8);
    let mut pos = 0usize;
    for (idx, &b) in bytes.iter().take(count).enumerate() {
        if idx > 0 && pos < 31 {
            out[pos] = b' ';
            pos += 1;
        }
        if pos + 2 <= 31 {
            out[pos] = HEX[(b >> 4) as usize];
            out[pos + 1] = HEX[(b & 0x0f) as usize];
            pos += 2;
        }
    }
    out[pos] = 0;
    pos
}

/// Computes 5 inter-burst sleep intervals (ms) to sweep a 20 ms SIB1 window
/// phase-aligned to the predicted subframe-5 arrival from a 1.92 MS/s MIB capture.
///
/// - Burst 0 aligns to the next predicted SF 5 (`5 ms` after SF 0 modulo `10 ms`).
/// - Burst 1 fires `10 ms` later (opposite even/odd radio frame parity for SIB1).
/// - Bursts 2..4 step by `5 ms`, `2 ms`, and `2 ms` to cover half-frame ambiguity
///   and resampling latency jitter across the full 20 ms SIB1 period.
pub fn compute_sib1_stagger_delays_ms(
    subframe0_offset: usize,
    total_samples: usize,
    elapsed_us: i64,
) -> [u32; 5] {
    // At 1.92 MS/s: 1,920 samples = 1,000 us.
    let tail_samples = total_samples.saturating_sub(subframe0_offset) as i64;
    let tail_us = (tail_samples * 1_000) / 1_920;
    let since_sf0_us = tail_us.saturating_add(elapsed_us.max(0));
    let phase_us = since_sf0_us.rem_euclid(10_000);
    let to_sf5_us = (5_000 - phase_us).rem_euclid(10_000);
    // Lead by ~500 us so the 1.024 ms burst straddles SF 5 cleanly.
    let first_ms = ((to_sf5_us + 500) / 1_000).clamp(0, 10) as u32;
    [first_ms, 10, 5, 2, 2]
}

/// Reflects a valid RFC 792 IPv4 ICMP Echo Request (`type=8, code=0`) into an
/// ICMP Echo Reply (`type=0, code=0`) in `out_reply`.
///
/// Verifies IPv4 version, header length, total length, IPv4 header checksum,
/// ICMP protocol/type/code, and ICMP checksum before emitting the reply.
/// Returns `Some(reply_len)` on match or `None` for non-echo or invalid packets.
pub fn reflect_icmp_echo(ul_pkt: &[u8], out_reply: &mut [u8]) -> Option<usize> {
    if ul_pkt.len() < 28 || (ul_pkt[0] >> 4) != 4 {
        return None;
    }
    let ihl = ((ul_pkt[0] & 0x0f) as usize) * 4;
    if ihl < 20 || ul_pkt.len() < ihl + 8 {
        return None;
    }
    let total_len = u16::from_be_bytes([ul_pkt[2], ul_pkt[3]]) as usize;
    if total_len != ul_pkt.len() || total_len < ihl + 8 || out_reply.len() < total_len {
        return None;
    }
    if ul_pkt[9] != IP_PROTO_ICMP {
        return None;
    }
    if ipv4_checksum(&ul_pkt[..ihl]) != 0 {
        return None;
    }
    let icmp = &ul_pkt[ihl..total_len];
    if icmp[0] != ICMP_TYPE_ECHO_REQUEST || icmp[1] != 0 {
        return None;
    }
    if ipv4_checksum(icmp) != 0 {
        return None;
    }

    out_reply[..total_len].copy_from_slice(&ul_pkt[..total_len]);
    // Swap IPv4 source and destination addresses and refresh TTL.
    out_reply[12..16].copy_from_slice(&ul_pkt[16..20]);
    out_reply[16..20].copy_from_slice(&ul_pkt[12..16]);
    out_reply[8] = 64;
    out_reply[10] = 0;
    out_reply[11] = 0;
    let ip_csum = ipv4_checksum(&out_reply[..ihl]);
    out_reply[10..12].copy_from_slice(&ip_csum.to_be_bytes());

    // Convert ICMP Echo Request (8) -> Echo Reply (0) and recompute checksum.
    out_reply[ihl] = ICMP_TYPE_ECHO_REPLY;
    out_reply[ihl + 2] = 0;
    out_reply[ihl + 3] = 0;
    let icmp_csum = ipv4_checksum(&out_reply[ihl..total_len]);
    out_reply[ihl + 2..ihl + 4].copy_from_slice(&icmp_csum.to_be_bytes());
    Some(total_len)
}

/// Synthesises a real 3GPP PRACH preamble into 10-bit signed DAC `[I, Q]` samples
/// (`1.92 MS/s`) and verifies DAC10 packing via `openmac_sdr::tx_lab::pack_baseband_to_dac10`.
///
/// Strictly compiled only under `feature = "tx-lab"`. All scratch buffers are
/// caller-supplied (PSRAM on device) so zero large arrays sit on the stack.
#[cfg(feature = "tx-lab")]
#[allow(clippy::too_many_arguments)]
pub fn synthesize_prach_dac10(
    sib2: &openmac_lte::stack::uper::Sib2,
    n_rb_ul: usize,
    format: openmac_lte::ul::prach::PrachFormat,
    preamble_id: u8,
    zc_fd: &mut [openmac_lte::phy::Complex32],
    fft_work: &mut [openmac_lte::phy::Complex32],
    dft_work: &mut [openmac_lte::phy::Complex32],
    sym_out: &mut [openmac_lte::phy::Complex32],
    prach_c: &mut [openmac_lte::phy::Complex32],
    out_iq: &mut [[i16; 2]],
    dac_preview: &mut [openmac_sdr::IqSample],
) -> openmac_lte::LteResult<(usize, usize)> {
    use openmac_lte::ul::harq::scale_and_clip_to_dac10;
    use openmac_lte::ul::prach::{
        prach_freq_offset_bins, synthesize_prach_tx, PrachConfig, PrachRootSpec,
    };
    use openmac_lte::ul::TxPermitToken;
    use openmac_sdr::tx_lab::{pack_baseband_to_dac10, TxRate};

    let ul_prb = n_rb_ul.max(6);
    let max_ra = ul_prb.saturating_sub(6);
    let n_prb_ra = (sib2.prach_freq_offset as usize).min(max_ra);
    let freq_offset_bins = prach_freq_offset_bins(format, n_prb_ra, ul_prb)?;
    let root = match format {
        openmac_lte::ul::prach::PrachFormat::Format4 => {
            PrachRootSpec::Logical(sib2.root_seq_index % 138)
        }
        _ => PrachRootSpec::Logical(sib2.root_seq_index % 838),
    };
    let zcz_config = match format {
        openmac_lte::ul::prach::PrachFormat::Format4 => sib2.zero_correlation_zone.min(6),
        _ if sib2.high_speed_flag => sib2.zero_correlation_zone.min(14),
        _ => sib2.zero_correlation_zone.min(15),
    };
    let cfg = PrachConfig {
        format,
        root,
        zcz_config,
        high_speed_flag: sib2.high_speed_flag && format != openmac_lte::ul::prach::PrachFormat::Format4,
        freq_offset_bins,
    };
    let token = TxPermitToken::issue_lab_permit();
    let total = synthesize_prach_tx(
        &cfg,
        preamble_id,
        zc_fd,
        fft_work,
        dft_work,
        sym_out,
        prach_c,
        &token,
    )?;

    // Peak-normalise PRACH complex envelope into signed 10-bit DAC range (-420..=420).
    let mut peak = 0.0f32;
    for c in &prach_c[..total] {
        let m = openmac_lte::phy::abs_f32(c.re).max(openmac_lte::phy::abs_f32(c.im));
        if m > peak {
            peak = m;
        }
    }
    let scale = if peak > 1.0e-6 { 420.0 / peak } else { 1.0 };
    let n_iq = scale_and_clip_to_dac10(&prach_c[..total], out_iq, scale);

    // Validate DAC10 upsampling / soft-clip / zero-tail packing on a bounded slice.
    let preview_in = (dac_preview.len().saturating_sub(8) * 192 / 4_000).clamp(1, n_iq);
    let packed = pack_baseband_to_dac10(
        &out_iq[..preview_in],
        1_920_000,
        dac_preview,
        TxRate::Msps40,
        420,
        false,
    )
    .map_err(|_| openmac_lte::LteError::InvalidArg)?;
    Ok((n_iq, packed))
}

#[cfg(openmac_has_app_bindings)]
pub mod device {
    use super::{
        check_attach_band_support, format_plmn_cstr, reflect_icmp_echo, select_scan_bands,
        sim_plmn_to_plmn_id, AttachBandCheck,
    };
    #[cfg(all(target_arch = "xtensa", openmac_target_esp32s3))]
    use super::{compute_sib1_stagger_delays_ms, format_hex_prefix, ScanBandRange};
    use crate::bindings;
    use crate::util::{atoi, calloc, free, pd_ms_to_ticks, printf, strcmp, strlen, SyncCell};
    use core::ffi::{c_char, c_int, c_uint, c_ulong, c_ulonglong, c_void};
    use core::mem;
    use core::ptr;
    use core::slice;
    use core::sync::atomic::{AtomicBool, Ordering};
    use openmac_idf_sys::rtos::Spinlock;
    use openmac_lte::sim::{zeroize, SimProfile};
    use openmac_lte::sim_adapter::{SimCrypto, SoftUsim};
    use openmac_lte::stack::loopback::{
        decode_ipv4_tcp, decode_ipv4_udp, encode_ipv4_tcp, encode_ipv4_udp, FakeEnodeB,
        FakeEnodeBConfig, TcpHeader, TCP_ACK, TCP_FIN, TCP_PSH, TCP_SYN,
    };
    use openmac_lte::stack::traits::{BearerInfo, IpSink, PlmnId};
    use openmac_lte::stack::ue::{LteUe, UeConfig, UeState, MAX_IP_FRAME_LEN};
    use openmac_lte::{LteError, LteResult};

    const MALLOC_CAP_SPIRAM: u32 = 1 << 10;
    const MALLOC_CAP_INTERNAL: u32 = 1 << 11;
    const MALLOC_CAP_8BIT: u32 = 1 << 2;

    const LOOPBACK_TASK_STACK: u32 = 12_288;
    const SESSION_TASK_STACK: u32 = 12_288;
    const LOOPBACK_QUEUE_CAP: usize = 512;
    const LOOPBACK_UDP_LEN: usize = 200;

    const NVS_SIM_NS: *const c_char = c"openmac_sim".as_ptr();
    const NVS_SIM_KEY: *const c_char = c"profile".as_ptr();
    const NVS_READONLY: c_int = 0;
    const NVS_READWRITE: c_int = 1;
    const ESP_ERR_NVS_NOT_FOUND: bindings::esp_err_t = 0x1102;
    const SIM_TLV_MAX_BYTES: usize = 192;

    extern "C" {
        fn heap_caps_calloc(nmemb: usize, size: usize, caps: u32) -> *mut c_void;
        fn heap_caps_get_free_size(caps: u32) -> usize;
        fn heap_caps_get_largest_free_block(caps: u32) -> usize;
        fn uxTaskGetStackHighWaterMark(xTask: bindings::TaskHandle_t) -> bindings::UBaseType_t;
        fn xTaskCreatePinnedToCoreWithCaps(
            pvTaskCode: Option<unsafe extern "C" fn(*mut c_void)>,
            pcName: *const c_char,
            usStackDepth: u32,
            pvParameters: *mut c_void,
            uxPriority: u32,
            pvCreatedTask: *mut bindings::TaskHandle_t,
            xCoreID: c_int,
            uxMemoryCaps: u32,
        ) -> c_int;
        fn vTaskDeleteWithCaps(xTaskToDelete: bindings::TaskHandle_t);
        fn nvs_open(
            namespace_name: *const c_char,
            open_mode: c_int,
            out_handle: *mut u32,
        ) -> bindings::esp_err_t;
        fn nvs_set_blob(
            handle: u32,
            key: *const c_char,
            value: *const c_void,
            length: usize,
        ) -> bindings::esp_err_t;
        fn nvs_get_blob(
            handle: u32,
            key: *const c_char,
            out_value: *mut c_void,
            length: *mut usize,
        ) -> bindings::esp_err_t;
        fn nvs_erase_key(handle: u32, key: *const c_char) -> bindings::esp_err_t;
        fn nvs_commit(handle: u32) -> bindings::esp_err_t;
        fn nvs_close(handle: u32);
    }

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum LteSessionMode {
        Idle,
        #[cfg_attr(
            not(all(feature = "tx-lab", target_arch = "xtensa", openmac_target_esp32s3)),
            allow(dead_code)
        )]
        Attached,
        Loopback,
    }

    impl LteSessionMode {
        fn as_cstr(self) -> *const c_char {
            match self {
                Self::Idle => c"IDLE".as_ptr(),
                Self::Attached => c"ATTACHED".as_ptr(),
                Self::Loopback => c"LOOPBACK".as_ptr(),
            }
        }
    }

    #[derive(Clone, Copy)]
    struct LteSessionMeta {
        mode: LteSessionMode,
        freq_mhz: u32,
        band: u8,
        pci: u16,
        plmn: Option<PlmnId>,
        tac: u16,
        cell_id: u32,
        bearer: Option<BearerInfo>,
        ul_pumped: u32,
        dl_pumped: u32,
        icmp_reflected: u32,
        prach_tx_count: u32,
    }

    impl LteSessionMeta {
        const fn idle() -> Self {
            Self {
                mode: LteSessionMode::Idle,
                freq_mhz: 0,
                band: 0,
                pci: 0,
                plmn: None,
                tac: 0,
                cell_id: 0,
                bearer: None,
                ul_pumped: 0,
                dl_pumped: 0,
                icmp_reflected: 0,
                prach_tx_count: 0,
            }
        }
    }

    static S_SIM_PROFILE: SyncCell<Option<SimProfile>> = SyncCell::new(None);
    static S_LTE_SESSION_LOCK: Spinlock = Spinlock::new();
    static S_LTE_SESSION: SyncCell<LteSessionMeta> = SyncCell::new(LteSessionMeta::idle());
    static S_LTE_SESSION_RUNNING: AtomicBool = AtomicBool::new(false);
    static S_LTE_SESSION_STOP: AtomicBool = AtomicBool::new(false);
    static S_LTE_SESSION_READY: AtomicBool = AtomicBool::new(false);
    static S_LOOPBACK_DONE: AtomicBool = AtomicBool::new(false);
    static S_LOOPBACK_RUNNING: AtomicBool = AtomicBool::new(false);

    #[inline]
    unsafe fn with_session<R>(f: impl FnOnce(&mut LteSessionMeta) -> R) -> R {
        S_LTE_SESSION_LOCK.enter();
        let res = f(&mut *S_LTE_SESSION.get());
        S_LTE_SESSION_LOCK.exit();
        res
    }

    #[inline]
    unsafe fn alloc_psram_only(nmemb: usize, size: usize) -> *mut c_void {
        heap_caps_calloc(nmemb, size, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT)
    }

    #[inline]
    unsafe fn alloc_psram_or_heap(nmemb: usize, size: usize) -> *mut c_void {
        let p = alloc_psram_only(nmemb, size);
        if !p.is_null() {
            p
        } else {
            calloc(nmemb, size)
        }
    }

    #[inline]
    fn stack_hwm_bytes() -> u32 {
        unsafe { uxTaskGetStackHighWaterMark(ptr::null_mut()) as u32 }
    }

    unsafe fn print_c_slice(bytes: &[u8], buf: &mut [u8; 65]) -> *const c_char {
        let n = bytes.len().min(buf.len() - 1);
        buf[..n].copy_from_slice(&bytes[..n]);
        buf[n] = 0;
        buf.as_ptr() as *const c_char
    }

    unsafe fn cstr_to_str<'a>(p: *const c_char) -> &'a str {
        if p.is_null() {
            return "";
        }
        let len = strlen(p);
        let bytes = slice::from_raw_parts(p as *const u8, len);
        core::str::from_utf8(bytes).unwrap_or("")
    }

    unsafe fn nvs_has_sim_profile() -> bool {
        let mut handle: u32 = 0;
        if nvs_open(NVS_SIM_NS, NVS_READONLY, &mut handle) != bindings::APP_ESP_OK {
            return false;
        }
        let mut len: usize = 0;
        let rc = nvs_get_blob(handle, NVS_SIM_KEY, ptr::null_mut(), &mut len);
        nvs_close(handle);
        rc == bindings::APP_ESP_OK && len > 0 && len <= SIM_TLV_MAX_BYTES
    }

    fn encode_sim_tlv(p: &SimProfile, out: &mut [u8; SIM_TLV_MAX_BYTES]) -> LteResult<usize> {
        use openmac_lte::sim::tlv_tag;
        let mut pos = 0usize;
        let mut push = |tag: u8, val: &[u8]| -> LteResult<()> {
            if val.len() > 255 || pos + 2 + val.len() > out.len() {
                return Err(LteError::BufferTooSmall);
            }
            out[pos] = tag;
            out[pos + 1] = val.len() as u8;
            out[pos + 2..pos + 2 + val.len()].copy_from_slice(val);
            pos += 2 + val.len();
            Ok(())
        };
        let iccid = p.iccid_str().as_bytes();
        if !iccid.is_empty() {
            push(tlv_tag::ICCID, iccid)?;
        }
        push(tlv_tag::IMSI, p.imsi_str().as_bytes())?;
        let sn_id = p.plmn.to_sn_id();
        push(tlv_tag::PLMN, &sn_id)?;
        push(tlv_tag::K, &p.k)?;
        push(tlv_tag::OPC, &p.opc)?;
        push(tlv_tag::AMF, &p.amf)?;
        let sqn_be = p.sqn.to_be_bytes();
        push(tlv_tag::SQN, &sqn_be[2..8])?;
        let apn = p.apn_str().as_bytes();
        if !apn.is_empty() {
            push(tlv_tag::APN, apn)?;
        }
        Ok(pos)
    }

    unsafe fn print_sim_status() {
        let nvs_saved = if nvs_has_sim_profile() { 1 } else { 0 };
        let slot = &*S_SIM_PROFILE.get();
        let Some(p) = slot.as_ref() else {
            printf(
                c"lte sim: loaded=0 nvs_saved=%d (no active profile in RAM)\n".as_ptr(),
                nvs_saved as c_int,
            );
            return;
        };
        let mut imsi_c = [0u8; 65];
        let mut apn_c = [0u8; 65];
        let mut iccid_c = [0u8; 65];
        let mut plmn_c = [0u8; 64];
        let plmn_id = sim_plmn_to_plmn_id(&p.plmn);
        format_plmn_cstr(&plmn_id, &mut plmn_c);
        printf(
            c"lte sim: loaded=1 nvs_saved=%d imsi=%s plmn=%s amf=%02x%02x sqn=0x%012llx apn=%s iccid=%s k=<redacted> opc=<redacted>\n"
                .as_ptr(),
            nvs_saved as c_int,
            print_c_slice(p.imsi_str().as_bytes(), &mut imsi_c),
            plmn_c.as_ptr() as *const c_char,
            p.amf[0] as c_uint,
            p.amf[1] as c_uint,
            p.sqn as c_ulonglong,
            if p.apn_str().is_empty() {
                c"-".as_ptr()
            } else {
                print_c_slice(p.apn_str().as_bytes(), &mut apn_c)
            },
            if p.iccid_str().is_empty() {
                c"-".as_ptr()
            } else {
                print_c_slice(p.iccid_str().as_bytes(), &mut iccid_c)
            },
        );
    }

    #[inline(never)]
    unsafe fn cli_handle_lte_status() {
        let (res_start, res_end) = openmac_sdr::runtime::reserved_bank_range();
        let res_kib = (res_end.saturating_sub(res_start)) / 1024;
        let ring_ready = (res_end.saturating_sub(res_start)) >= 128 * 1024;
        let sim_plmn = (*S_SIM_PROFILE.get())
            .as_ref()
            .map(|p| sim_plmn_to_plmn_id(&p.plmn));
        let sess = with_session(|s| *s);
        let free_int = heap_caps_get_free_size(MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT);
        let largest_int = heap_caps_get_largest_free_block(MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT);
        let free_psram = heap_caps_get_free_size(MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
        let tx_lab_str = if cfg!(feature = "tx-lab") {
            c"enabled".as_ptr()
        } else {
            c"disabled (rx-only)".as_ptr()
        };

        let mut cell_plmn_c = [0u8; 64];
        let cell_plmn_ptr = if let Some(ref plmn) = sess.plmn {
            format_plmn_cstr(plmn, &mut cell_plmn_c);
            cell_plmn_c.as_ptr() as *const c_char
        } else {
            c"-".as_ptr()
        };
        let mut sim_plmn_c = [0u8; 64];
        let sim_plmn_ptr = if let Some(ref plmn) = sim_plmn {
            format_plmn_cstr(plmn, &mut sim_plmn_c);
            sim_plmn_c.as_ptr() as *const c_char
        } else {
            c"-".as_ptr()
        };

        printf(
            c"lte: state=%s freq=%luMHz band=B%u pci=%u plmn=%s tac=0x%04x cell_id=0x%07lx\n"
                .as_ptr(),
            sess.mode.as_cstr(),
            sess.freq_mhz as c_ulong,
            sess.band as c_uint,
            sess.pci as c_uint,
            cell_plmn_ptr,
            sess.tac as c_uint,
            sess.cell_id as c_ulong,
        );
        printf(
            c"lte: sim_loaded=%d sim_plmn=%s tx_lab=%s sdr_ring=%s reserved=0x%08lx..0x%08lx (%lu KiB)\n"
                .as_ptr(),
            if sim_plmn.is_some() { 1 } else { 0 } as c_int,
            sim_plmn_ptr,
            tx_lab_str,
            if ring_ready {
                c"enabled".as_ptr()
            } else {
                c"disabled".as_ptr()
            },
            res_start as c_ulong,
            res_end as c_ulong,
            res_kib as c_ulong,
        );
        if let Some(b) = sess.bearer {
            printf(
                c"lte: bearer=%u ip=%u.%u.%u.%u gw=%u.%u.%u.%u dns=%u.%u.%u.%u mtu=%u ul_pumped=%lu dl_pumped=%lu icmp_reply=%lu prach_tx=%lu\n"
                    .as_ptr(),
                b.eps_bearer_id as c_uint,
                b.ipv4[0] as c_uint,
                b.ipv4[1] as c_uint,
                b.ipv4[2] as c_uint,
                b.ipv4[3] as c_uint,
                b.gw[0] as c_uint,
                b.gw[1] as c_uint,
                b.gw[2] as c_uint,
                b.gw[3] as c_uint,
                b.dns1[0] as c_uint,
                b.dns1[1] as c_uint,
                b.dns1[2] as c_uint,
                b.dns1[3] as c_uint,
                b.mtu as c_uint,
                sess.ul_pumped as c_ulong,
                sess.dl_pumped as c_ulong,
                sess.icmp_reflected as c_ulong,
                sess.prach_tx_count as c_ulong,
            );
        }
        crate::lte_netif::device::lte_netif_print_status();
        printf(
            c"lte: free_int=%lu largest_int=%lu free_psram=%lu cli_hwm=%lu\n".as_ptr(),
            free_int as c_ulong,
            largest_int as c_ulong,
            free_psram as c_ulong,
            stack_hwm_bytes() as c_ulong,
        );
    }

    #[inline(never)]
    unsafe fn cli_handle_lte_bands() {
        use openmac_lte::ul::{DuplexMode, SUPPORTED_BANDS};
        let tx_note = if cfg!(feature = "tx-lab") {
            c"tx-lab compiled; TxPermit required".as_ptr()
        } else {
            c"rx-only build".as_ptr()
        };
        printf(
            c"lte bands (ESP32-S3 native RFPLL 2000..=2800 MHz; %s):\n".as_ptr(),
            tx_note,
        );
        for b in SUPPORTED_BANDS {
            let dup = match b.duplex {
                DuplexMode::Tdd => c"TDD".as_ptr(),
                DuplexMode::Fdd => c"FDD".as_ptr(),
            };
            printf(
                c"  B%-2u %s DL=%u..%uMHz UL=%u..%uMHz dl_s3=%d ul_s3=%d duplexer=%d retune=%uMHz\n"
                    .as_ptr(),
                b.band as c_uint,
                dup,
                b.dl_low_mhz as c_uint,
                b.dl_high_mhz as c_uint,
                b.ul_low_mhz as c_uint,
                b.ul_high_mhz as c_uint,
                if b.esp32s3_dl_supported { 1 } else { 0 } as c_int,
                if b.esp32s3_ul_supported { 1 } else { 0 } as c_int,
                if b.requires_duplexer { 1 } else { 0 } as c_int,
                b.retune_delta_mhz as c_uint,
            );
            let note = b.note.as_bytes();
            printf(
                c"      %.*s\n".as_ptr(),
                note.len() as c_int,
                note.as_ptr() as *const c_char,
            );
        }
    }

    #[inline(never)]
    unsafe fn cli_handle_lte_sim(argc: usize, argv: &[*mut c_char]) {
        if argc < 3 || strcmp(argv[2], c"status".as_ptr()) == 0 {
            print_sim_status();
            return;
        }
        if strcmp(argv[2], c"provision".as_ptr()) == 0 {
            if argc < 4 {
                printf(c"usage: lte sim provision <imsi> [apn]\n".as_ptr());
                return;
            }
            let imsi_len = strlen(argv[3]);
            let imsi = slice::from_raw_parts(argv[3] as *const u8, imsi_len);
            if imsi_len < 6 || imsi_len > 15 || !imsi.iter().all(|b| b.is_ascii_digit()) {
                printf(c"lte sim provision err: imsi must be 6..15 ASCII digits\n".as_ptr());
                return;
            }
            let apn = if argc >= 5 {
                let alen = strlen(argv[4]);
                slice::from_raw_parts(argv[4] as *const u8, alen)
            } else {
                b"internet"
            };
            let mut k_hex = [0u8; 32];
            let mut opc_hex = [0u8; 32];
            let read_hex32 = |out: &mut [u8; 32]| -> bool {
                let mut n = 0usize;
                loop {
                    let ch = crate::util::getchar();
                    if ch < 0 {
                        bindings::vTaskDelay(1);
                        continue;
                    }
                    let b = ch as u8;
                    if b == b'\r' || b == b'\n' {
                        if n == 0 {
                            continue;
                        }
                        break;
                    }
                    if n < out.len() && b.is_ascii_hexdigit() {
                        out[n] = b;
                        n += 1;
                    } else {
                        return false;
                    }
                }
                n == 32
            };
            printf(c"lte sim provision: enter K (32 hex, un-echoed):\n".as_ptr());
            if !read_hex32(&mut k_hex) {
                openmac_lte::sim::crypto::zeroize(&mut k_hex);
                printf(c"lte sim provision err: bad K hex (aborted)\n".as_ptr());
                return;
            }
            printf(c"lte sim provision: enter OPc (32 hex, un-echoed):\n".as_ptr());
            if !read_hex32(&mut opc_hex) {
                openmac_lte::sim::crypto::zeroize(&mut k_hex);
                openmac_lte::sim::crypto::zeroize(&mut opc_hex);
                printf(c"lte sim provision err: bad OPc hex (aborted)\n".as_ptr());
                return;
            }
            // Format KV strictly inside a transient stack buffer, then zeroise immediately.
            let mut kv = [0u8; 192];
            let mut pos = 0usize;
            let mut push_bytes = |src: &[u8], pos: &mut usize| -> bool {
                if *pos + src.len() > kv.len() {
                    return false;
                }
                kv[*pos..*pos + src.len()].copy_from_slice(src);
                *pos += src.len();
                true
            };
            let ok = push_bytes(b"imsi=", &mut pos)
                && push_bytes(imsi, &mut pos)
                && push_bytes(b"\nplmn=001-01\nk=", &mut pos)
                && push_bytes(&k_hex, &mut pos)
                && push_bytes(b"\nopc=", &mut pos)
                && push_bytes(&opc_hex, &mut pos)
                && push_bytes(b"\napn=", &mut pos)
                && push_bytes(apn, &mut pos)
                && push_bytes(b"\n", &mut pos);
            openmac_lte::sim::crypto::zeroize(&mut k_hex);
            openmac_lte::sim::crypto::zeroize(&mut opc_hex);
            if !ok {
                openmac_lte::sim::crypto::zeroize(&mut kv);
                printf(c"lte sim provision err: profile text too long\n".as_ptr());
                return;
            }
            let parsed = core::str::from_utf8(&kv[..pos])
                .map_err(|_| LteError::ParseError)
                .and_then(SimProfile::parse_kv);
            openmac_lte::sim::crypto::zeroize(&mut kv);
            match parsed {
                Ok(prof) => {
                    *S_SIM_PROFILE.get() = Some(prof);
                    printf(c"lte sim provision: stored in RAM (K/OPc not shown)\n".as_ptr());
                    print_sim_status();
                }
                Err(e) => {
                    printf(c"lte sim provision err: %s\n".as_ptr(), lte_err_name(e));
                }
            }
            return;
        }
        if strcmp(argv[2], c"clear".as_ptr()) == 0 {
            let old = (*S_SIM_PROFILE.get()).take();
            drop(old);
            let mut nvs_erased = 0i32;
            let mut handle: u32 = 0;
            if nvs_open(NVS_SIM_NS, NVS_READWRITE, &mut handle) == bindings::APP_ESP_OK {
                let er = nvs_erase_key(handle, NVS_SIM_KEY);
                if er == bindings::APP_ESP_OK {
                    let _ = nvs_commit(handle);
                    nvs_erased = 1;
                } else if er != ESP_ERR_NVS_NOT_FOUND {
                    printf(
                        c"lte sim clear warn: nvs_erase_key=%s\n".as_ptr(),
                        bindings::esp_err_to_name(er),
                    );
                }
                nvs_close(handle);
            }
            printf(
                c"lte sim: cleared (zeroised in RAM, nvs_erased=%d)\n".as_ptr(),
                nvs_erased as c_int,
            );
            return;
        }
        if strcmp(argv[2], c"save".as_ptr()) == 0 {
            let slot = &*S_SIM_PROFILE.get();
            let Some(prof) = slot.as_ref() else {
                printf(c"lte sim save err: no active profile in RAM\n".as_ptr());
                return;
            };
            let mut tlv = [0u8; SIM_TLV_MAX_BYTES];
            let encoded = encode_sim_tlv(prof, &mut tlv);
            let len = match encoded {
                Ok(n) => n,
                Err(e) => {
                    zeroize(&mut tlv);
                    printf(c"lte sim save err: %s\n".as_ptr(), lte_err_name(e));
                    return;
                }
            };
            let mut handle: u32 = 0;
            let rc = nvs_open(NVS_SIM_NS, NVS_READWRITE, &mut handle);
            if rc != bindings::APP_ESP_OK {
                zeroize(&mut tlv);
                printf(
                    c"lte sim save err: nvs_open=%s\n".as_ptr(),
                    bindings::esp_err_to_name(rc),
                );
                return;
            }
            let set_rc = nvs_set_blob(handle, NVS_SIM_KEY, tlv.as_ptr() as *const c_void, len);
            zeroize(&mut tlv);
            if set_rc != bindings::APP_ESP_OK {
                nvs_close(handle);
                printf(
                    c"lte sim save err: nvs_set_blob=%s\n".as_ptr(),
                    bindings::esp_err_to_name(set_rc),
                );
                return;
            }
            let com_rc = nvs_commit(handle);
            nvs_close(handle);
            if com_rc != bindings::APP_ESP_OK {
                printf(
                    c"lte sim save err: nvs_commit=%s\n".as_ptr(),
                    bindings::esp_err_to_name(com_rc),
                );
                return;
            }
            printf(
                c"lte sim: saved to NVS namespace=openmac_sim bytes=%lu (k=<redacted> opc=<redacted>)\n"
                    .as_ptr(),
                len as c_ulong,
            );
            return;
        }
        if strcmp(argv[2], c"load".as_ptr()) == 0 {
            if argc < 4 {
                let mut handle: u32 = 0;
                let open_rc = nvs_open(NVS_SIM_NS, NVS_READONLY, &mut handle);
                if open_rc != bindings::APP_ESP_OK {
                    printf(
                        c"lte sim load err: nvs_open=%s (use 'lte sim load <kv>' for RAM load)\n"
                            .as_ptr(),
                        bindings::esp_err_to_name(open_rc),
                    );
                    return;
                }
                let mut tlv = [0u8; SIM_TLV_MAX_BYTES];
                let mut len = tlv.len();
                let get_rc = nvs_get_blob(
                    handle,
                    NVS_SIM_KEY,
                    tlv.as_mut_ptr() as *mut c_void,
                    &mut len,
                );
                nvs_close(handle);
                if get_rc != bindings::APP_ESP_OK {
                    zeroize(&mut tlv);
                    printf(
                        c"lte sim load err: nvs_get_blob=%s\n".as_ptr(),
                        bindings::esp_err_to_name(get_rc),
                    );
                    return;
                }
                let parsed = SimProfile::parse_tlv(&tlv[..len]);
                zeroize(&mut tlv);
                match parsed {
                    Ok(prof) => {
                        *S_SIM_PROFILE.get() = Some(prof);
                        print_sim_status();
                    }
                    Err(e) => {
                        printf(c"lte sim load err: %s\n".as_ptr(), lte_err_name(e));
                    }
                }
                return;
            }
            let mut kv_buf = [0u8; SIM_TLV_MAX_BYTES];
            let mut pos = 0usize;
            for arg_ptr in argv.iter().take(argc).skip(3) {
                let len = strlen(*arg_ptr);
                let src = slice::from_raw_parts(*arg_ptr as *const u8, len);
                for &b in src {
                    if pos >= kv_buf.len() {
                        zeroize(&mut kv_buf);
                        zeroize_cli_args(argc, argv, 3);
                        printf(c"lte sim load err: profile text too long (max 192 B)\n".as_ptr());
                        return;
                    }
                    kv_buf[pos] = if b == b',' || b == b';' { b'\n' } else { b };
                    pos += 1;
                }
                if pos < kv_buf.len() {
                    kv_buf[pos] = b'\n';
                    pos += 1;
                }
            }
            // Scrub raw key material from the CLI input buffer immediately.
            zeroize_cli_args(argc, argv, 3);

            let parsed = core::str::from_utf8(&kv_buf[..pos])
                .map_err(|_| LteError::ParseError)
                .and_then(SimProfile::parse_kv);
            zeroize(&mut kv_buf);

            match parsed {
                Ok(prof) => {
                    *S_SIM_PROFILE.get() = Some(prof);
                    print_sim_status();
                }
                Err(e) => {
                    printf(c"lte sim load err: %s\n".as_ptr(), lte_err_name(e));
                }
            }
            return;
        }
        printf(c"usage: lte sim status | save | load [kv] | clear\n".as_ptr());
    }

    unsafe fn zeroize_cli_args(argc: usize, argv: &[*mut c_char], start_idx: usize) {
        for arg_ptr in argv.iter().take(argc).skip(start_idx) {
            if !arg_ptr.is_null() {
                let len = strlen(*arg_ptr);
                let s = slice::from_raw_parts_mut(*arg_ptr as *mut u8, len);
                zeroize(s);
            }
        }
    }

    fn lte_err_name(e: LteError) -> *const c_char {
        match e {
            LteError::InvalidArg => c"invalid_arg".as_ptr(),
            LteError::BufferTooShort => c"buffer_too_short".as_ptr(),
            LteError::BufferTooSmall => c"buffer_too_small".as_ptr(),
            LteError::CrcMismatch => c"crc_mismatch".as_ptr(),
            LteError::AuthFailed => c"auth_failed".as_ptr(),
            LteError::SqnSyncFailure => c"sqn_sync_failure".as_ptr(),
            LteError::Unsupported => c"unsupported".as_ptr(),
            LteError::NotFound => c"not_found".as_ptr(),
            LteError::InvalidState => c"invalid_state".as_ptr(),
            LteError::ParseError => c"parse_error".as_ptr(),
        }
    }

    #[repr(C)]
    struct LoopbackSink {
        dl_buf: [u8; LOOPBACK_QUEUE_CAP],
        dl_len: usize,
        dl_ready: bool,
        ul_buf: [u8; LOOPBACK_QUEUE_CAP],
        ul_len: usize,
        ul_ready: bool,
    }

    impl IpSink for LoopbackSink {
        fn on_dl_ipv4(&mut self, packet: &[u8]) -> LteResult<()> {
            if packet.len() > self.dl_buf.len() {
                return Err(LteError::BufferTooSmall);
            }
            self.dl_buf[..packet.len()].copy_from_slice(packet);
            self.dl_len = packet.len();
            self.dl_ready = true;
            Ok(())
        }

        fn poll_ul_ipv4(&mut self, out: &mut [u8]) -> LteResult<Option<usize>> {
            if !self.ul_ready {
                return Ok(None);
            }
            if out.len() < self.ul_len {
                return Err(LteError::BufferTooSmall);
            }
            out[..self.ul_len].copy_from_slice(&self.ul_buf[..self.ul_len]);
            let n = self.ul_len;
            self.ul_ready = false;
            self.ul_len = 0;
            Ok(Some(n))
        }
    }

    /// Full-MTU PSRAM-backed `IpSink` bridging `lte0` <-> `LteUe`.
    #[repr(C)]
    struct NetifBridgeSink {
        dl_buf: [u8; MAX_IP_FRAME_LEN],
        dl_len: usize,
        dl_ready: bool,
        ul_buf: [u8; MAX_IP_FRAME_LEN],
        ul_len: usize,
        ul_ready: bool,
    }

    impl IpSink for NetifBridgeSink {
        fn on_dl_ipv4(&mut self, packet: &[u8]) -> LteResult<()> {
            if packet.len() > self.dl_buf.len() {
                return Err(LteError::BufferTooSmall);
            }
            self.dl_buf[..packet.len()].copy_from_slice(packet);
            self.dl_len = packet.len();
            self.dl_ready = true;
            Ok(())
        }

        fn poll_ul_ipv4(&mut self, out: &mut [u8]) -> LteResult<Option<usize>> {
            if !self.ul_ready {
                return Ok(None);
            }
            if out.len() < self.ul_len {
                return Err(LteError::BufferTooSmall);
            }
            out[..self.ul_len].copy_from_slice(&self.ul_buf[..self.ul_len]);
            let n = self.ul_len;
            self.ul_ready = false;
            self.ul_len = 0;
            Ok(Some(n))
        }
    }

    struct LoopbackSummary {
        ok: bool,
        resync: bool,
        detach: bool,
        udp_bytes: usize,
        tcp_bytes: usize,
        elapsed_ms: u32,
        hwm_bytes: u32,
        plmn: PlmnId,
        emm_name: [u8; 64],
        emm_name_len: u8,
        fail_stage: *const c_char,
    }

    impl LoopbackSummary {
        const fn fail(stage: *const c_char) -> Self {
            Self {
                ok: false,
                resync: false,
                detach: false,
                udp_bytes: 0,
                tcp_bytes: 0,
                elapsed_ms: 0,
                hwm_bytes: 0,
                plmn: PlmnId::new([0, 0, 1], [0, 1, 0], 2),
                emm_name: [0u8; 64],
                emm_name_len: 0,
                fail_stage: stage,
            }
        }
    }

    unsafe fn build_autn(
        m: &openmac_lte::sim::Milenage,
        rand: &[u8; 16],
        sqn: u64,
        amf: &[u8; 2],
    ) -> [u8; 16] {
        let sqn_b = openmac_lte::sim::sqn_to_bytes(sqn);
        let keys = m.f2345(rand);
        let mac_a = m.f1(rand, &sqn_b, amf);
        let mut autn = [0u8; 16];
        for i in 0..6 {
            autn[i] = sqn_b[i] ^ keys.ak[i];
        }
        autn[6..8].copy_from_slice(amf);
        autn[8..16].copy_from_slice(&mac_a);
        autn
    }

    unsafe fn pump_loopback<I: IpSink>(
        ue: &mut LteUe,
        enb: &mut FakeEnodeB,
        sec: &SimCrypto,
        usim: &mut SoftUsim,
        sink: &mut I,
        frame: &mut [u8; 400],
    ) -> LteResult<()> {
        for _ in 0..160 {
            let mut moved = false;
            while let Some(len) = ue.poll_ul_mac_pdu(sec, sink, frame, 140)? {
                enb.on_ul_mac_pdu(&frame[..len], sec, sec)?;
                moved = true;
            }
            while let Some(len) = enb.poll_dl_mac_pdu(frame)? {
                ue.on_dl_mac_pdu(&frame[..len], sec, sec, usim, sink)?;
                moved = true;
            }
            if !moved {
                break;
            }
        }
        Ok(())
    }

    fn build_lab_test_profile() -> LteResult<SimProfile> {
        // Public 3GPP TS 35.207 V19.0.0 Test Set 1 lab test vector (NOT a real subscriber SIM).
        let profile_kv = "\
            imsi=001010123456789\n\
            plmn=001-01\n\
            k=465b5ce8b199b49faa5f0a2ee238a6bc\n\
            op=cdc202d5123e20f62b6d676ac72cb318\n\
            amf=b9b9\n\
            sqn=0xff9bb4d0b607\n\
            apn=internet\n";
        SimProfile::parse_kv(profile_kv)
    }

    unsafe fn run_loopback_inner(summary: &mut LoopbackSummary) {
        let t0_us = bindings::esp_timer_get_time();

        let Ok(profile) = build_lab_test_profile() else {
            *summary = LoopbackSummary::fail(c"profile_parse".as_ptr());
            return;
        };

        let ue_ptr = alloc_psram_or_heap(1, mem::size_of::<LteUe>()) as *mut LteUe;
        let enb_ptr = alloc_psram_or_heap(1, mem::size_of::<FakeEnodeB>()) as *mut FakeEnodeB;
        let sink_ptr = alloc_psram_or_heap(1, mem::size_of::<LoopbackSink>()) as *mut LoopbackSink;
        let pkt_ptr = alloc_psram_or_heap(1, MAX_IP_FRAME_LEN) as *mut u8;
        let frame_ptr = alloc_psram_or_heap(1, 400) as *mut [u8; 400];
        if ue_ptr.is_null()
            || enb_ptr.is_null()
            || sink_ptr.is_null()
            || pkt_ptr.is_null()
            || frame_ptr.is_null()
        {
            if !ue_ptr.is_null() { free(ue_ptr as *mut c_void); }
            if !enb_ptr.is_null() { free(enb_ptr as *mut c_void); }
            if !sink_ptr.is_null() { free(sink_ptr as *mut c_void); }
            if !pkt_ptr.is_null() { free(pkt_ptr as *mut c_void); }
            if !frame_ptr.is_null() { free(frame_ptr as *mut c_void); }
            *summary = LoopbackSummary::fail(c"oom".as_ptr());
            return;
        }

        let res: Result<(), *const c_char> = (|| {
            let net_mil = profile.to_milenage();
            let rand = [
                0x23, 0x55, 0x3c, 0xbe, 0x96, 0x37, 0xa8, 0x9d, 0x21, 0x8a, 0xe6, 0x4d, 0xae,
                0x47, 0xbf, 0x35,
            ];
            let sqn_ms = profile.sqn;
            let sqn_stale = sqn_ms - 0x0107;
            let sqn_fresh = sqn_ms + 0x0019;
            let autn_stale = build_autn(&net_mil, &rand, sqn_stale, &profile.amf);
            let autn_fresh = build_autn(&net_mil, &rand, sqn_fresh, &profile.amf);
            let exp_auts = net_mil.build_auts(&rand, sqn_ms);
            let exp_f = net_mil.f2345(&rand);

            let mut cfg = FakeEnodeBConfig::lab_default();
            cfg.simulate_sqn_mismatch_once = true;
            cfg.rand_challenge = rand;
            cfg.autn_stale = autn_stale;
            cfg.autn_fresh = autn_fresh;
            cfg.expected_res = exp_f.res;
            cfg.expected_res_len = 8;
            cfg.expected_auts = exp_auts;
            cfg.ck = exp_f.ck;
            cfg.ik = exp_f.ik;
            cfg.sqn_xor_ak.copy_from_slice(&autn_fresh[0..6]);

            let ue_cfg = UeConfig::default()
                .with_apn(b"internet")
                .map_err(|_| c"ue_cfg".as_ptr())?;
            LteUe::init_in_place(ue_ptr, ue_cfg);
            FakeEnodeB::init_in_place(enb_ptr, cfg);
            let ue = &mut *ue_ptr;
            let enb = &mut *enb_ptr;
            let sink = &mut *sink_ptr;
            let pkt = slice::from_raw_parts_mut(pkt_ptr, MAX_IP_FRAME_LEN);
            let frame = &mut *frame_ptr;
            let mut usim = SoftUsim::from_profile(&profile);
            let sec = SimCrypto;

            // 1. Cell selection from real UPER SIB1/SIB2.
            let mut s1 = [0u8; 64];
            let mut s2 = [0u8; 64];
            let (mib, l1, l2) = enb
                .broadcast_sibs(&mut s1, &mut s2)
                .map_err(|_| c"sib_encode".as_ptr())?;
            ue.select_cell(mib, &s1[..l1], &s2[..l2])
                .map_err(|_| c"select_cell".as_ptr())?;
            if let Some(sib1) = ue.sib1() {
                if sib1.plmn_count > 0 {
                    summary.plmn = sib1.plmn_list[0].plmn;
                }
            }

            // 2. RRC Connection Request + RAR.
            let mlen = ue
                .build_rrc_connection_request(frame)
                .map_err(|_| c"rrc_req".as_ptr())?;
            enb.on_ul_mac_pdu(&frame[..mlen], &sec, &sec)
                .map_err(|_| c"enb_rrc_req".as_ptr())?;
            let rar = enb.take_pending_rar().ok_or(c"rar_missing".as_ptr())?;
            ue.on_rar(&rar, Some(7)).map_err(|_| c"ue_rar".as_ptr())?;

            // 3. Full real-crypto attach with AUTS resync.
            pump_loopback(ue, enb, &sec, &mut usim, sink, frame)
                .map_err(|_| c"attach_pump".as_ptr())?;
            if ue.auth_sync_failures() != 1 || !enb.resync_received || !enb.is_attached() {
                return Err(c"attach_verify".as_ptr());
            }
            let bearer = ue.bearer().ok_or(c"bearer_missing".as_ptr())?;
            if ue.state() != UeState::Attached(bearer) || usim.sqn() != sqn_fresh {
                return Err(c"attach_state".as_ptr());
            }
            if let Some(emm) = ue.emm_info() {
                let n = (emm.full_name_len as usize).min(summary.emm_name.len());
                summary.emm_name[..n].copy_from_slice(&emm.full_name[..n]);
                summary.emm_name_len = n as u8;
            }
            summary.resync = true;

            // 4. Real IPv4/UDP echo (200 B payload forces multi-segment RLC AM over encrypted DRB1).
            let ue_ip = bearer.ipv4;
            let peer_ip = [10, 45, 0, 1];
            let mut udp_pay = [0u8; LOOPBACK_UDP_LEN];
            for (i, b) in udp_pay.iter_mut().enumerate() {
                *b = ((i * 11) ^ 0x5a) as u8;
            }
            let ulen = encode_ipv4_udp(ue_ip, peer_ip, 50000, 5353, &udp_pay, pkt)
                .map_err(|_| c"udp_enc".as_ptr())?;
            sink.ul_buf[..ulen].copy_from_slice(&pkt[..ulen]);
            sink.ul_len = ulen;
            sink.ul_ready = true;
            pump_loopback(ue, enb, &sec, &mut usim, sink, frame)
                .map_err(|_| c"udp_pump".as_ptr())?;
            if !sink.dl_ready {
                return Err(c"udp_missing".as_ptr());
            }
            let rx_udp = decode_ipv4_udp(&sink.dl_buf[..sink.dl_len])
                .map_err(|_| c"udp_dec".as_ptr())?;
            if rx_udp.payload != udp_pay.as_slice() {
                return Err(c"udp_mismatch".as_ptr());
            }
            sink.dl_ready = false;
            summary.udp_bytes = udp_pay.len();

            // 5. Real IPv4/TCP 3-way handshake, payload echo, and FIN+ACK close.
            let syn_len = encode_ipv4_tcp(
                ue_ip,
                peer_ip,
                TcpHeader {
                    src_port: 49152,
                    dst_port: 8080,
                    seq: 1000,
                    ack: 0,
                    flags: TCP_SYN,
                    window: 4096,
                },
                &[],
                pkt,
            )
            .map_err(|_| c"tcp_syn_enc".as_ptr())?;
            sink.ul_buf[..syn_len].copy_from_slice(&pkt[..syn_len]);
            sink.ul_len = syn_len;
            sink.ul_ready = true;
            pump_loopback(ue, enb, &sec, &mut usim, sink, frame)
                .map_err(|_| c"tcp_syn_pump".as_ptr())?;
            if !sink.dl_ready {
                return Err(c"tcp_synack_missing".as_ptr());
            }
            let syn_ack = decode_ipv4_tcp(&sink.dl_buf[..sink.dl_len])
                .map_err(|_| c"tcp_synack_dec".as_ptr())?;
            if syn_ack.header.flags != (TCP_SYN | TCP_ACK) || syn_ack.header.ack != 1001 {
                return Err(c"tcp_synack_bad".as_ptr());
            }
            sink.dl_ready = false;
            let server_ack = syn_ack.header.seq.wrapping_add(1);

            let ack_len = encode_ipv4_tcp(
                ue_ip,
                peer_ip,
                TcpHeader {
                    src_port: 49152,
                    dst_port: 8080,
                    seq: 1001,
                    ack: server_ack,
                    flags: TCP_ACK,
                    window: 4096,
                },
                &[],
                pkt,
            )
            .map_err(|_| c"tcp_ack_enc".as_ptr())?;
            sink.ul_buf[..ack_len].copy_from_slice(&pkt[..ack_len]);
            sink.ul_len = ack_len;
            sink.ul_ready = true;
            pump_loopback(ue, enb, &sec, &mut usim, sink, frame)
                .map_err(|_| c"tcp_ack_pump".as_ptr())?;

            let tcp_msg = b"openmac-lte real-crypto ts35.207 tcp echo!";
            let dlen = encode_ipv4_tcp(
                ue_ip,
                peer_ip,
                TcpHeader {
                    src_port: 49152,
                    dst_port: 8080,
                    seq: 1001,
                    ack: server_ack,
                    flags: TCP_PSH | TCP_ACK,
                    window: 4096,
                },
                tcp_msg,
                pkt,
            )
            .map_err(|_| c"tcp_data_enc".as_ptr())?;
            sink.ul_buf[..dlen].copy_from_slice(&pkt[..dlen]);
            sink.ul_len = dlen;
            sink.ul_ready = true;
            pump_loopback(ue, enb, &sec, &mut usim, sink, frame)
                .map_err(|_| c"tcp_data_pump".as_ptr())?;
            if !sink.dl_ready {
                return Err(c"tcp_echo_missing".as_ptr());
            }
            let echo = decode_ipv4_tcp(&sink.dl_buf[..sink.dl_len])
                .map_err(|_| c"tcp_echo_dec".as_ptr())?;
            if echo.header.flags != (TCP_PSH | TCP_ACK)
                || echo.payload != tcp_msg.as_slice()
                || echo.header.ack != 1001 + tcp_msg.len() as u32
            {
                return Err(c"tcp_echo_bad".as_ptr());
            }
            sink.dl_ready = false;
            summary.tcp_bytes = tcp_msg.len();

            let flen = encode_ipv4_tcp(
                ue_ip,
                peer_ip,
                TcpHeader {
                    src_port: 49152,
                    dst_port: 8080,
                    seq: 1001 + tcp_msg.len() as u32,
                    ack: echo.header.seq.wrapping_add(tcp_msg.len() as u32),
                    flags: TCP_FIN | TCP_ACK,
                    window: 4096,
                },
                &[],
                pkt,
            )
            .map_err(|_| c"tcp_fin_enc".as_ptr())?;
            sink.ul_buf[..flen].copy_from_slice(&pkt[..flen]);
            sink.ul_len = flen;
            sink.ul_ready = true;
            pump_loopback(ue, enb, &sec, &mut usim, sink, frame)
                .map_err(|_| c"tcp_fin_pump".as_ptr())?;
            if !sink.dl_ready {
                return Err(c"tcp_finack_missing".as_ptr());
            }
            let fin_ack = decode_ipv4_tcp(&sink.dl_buf[..sink.dl_len])
                .map_err(|_| c"tcp_finack_dec".as_ptr())?;
            if fin_ack.header.flags != (TCP_FIN | TCP_ACK) {
                return Err(c"tcp_finack_bad".as_ptr());
            }
            sink.dl_ready = false;

            // 6. Clean security-protected DetachRequest.
            ue.initiate_detach(false, &sec, &sec)
                .map_err(|_| c"detach_init".as_ptr())?;
            pump_loopback(ue, enb, &sec, &mut usim, sink, frame)
                .map_err(|_| c"detach_pump".as_ptr())?;
            if !enb.detach_received {
                return Err(c"detach_missing".as_ptr());
            }
            summary.detach = true;
            Ok(())
        })();

        // Drop in-place to zeroise all UE/eNodeB keys before freeing heap/PSRAM memory.
        ptr::drop_in_place(ue_ptr);
        ptr::drop_in_place(enb_ptr);
        free(ue_ptr as *mut c_void);
        free(enb_ptr as *mut c_void);
        free(sink_ptr as *mut c_void);
        free(pkt_ptr as *mut c_void);
        free(frame_ptr as *mut c_void);

        summary.elapsed_ms = (bindings::esp_timer_get_time().saturating_sub(t0_us) / 1000) as u32;
        summary.hwm_bytes = stack_hwm_bytes();
        match res {
            Ok(()) => summary.ok = true,
            Err(stage) => {
                summary.ok = false;
                summary.fail_stage = stage;
            }
        }
    }

    unsafe extern "C" fn lte_loopback_task(arg: *mut c_void) {
        let summary = &mut *(arg as *mut LoopbackSummary);
        run_loopback_inner(summary);
        S_LOOPBACK_DONE.store(true, Ordering::Release);
        bindings::vTaskDelete(ptr::null_mut());
    }

    // -----------------------------------------------------------------------
    // Persistent `lte0` data-plane bridge session (`lte loopback netif` / `lte attach loopback`)
    // -----------------------------------------------------------------------

    #[repr(C)]
    struct LoopbackNetifJob {
        apn: [u8; 64],
        apn_len: u8,
        ok: bool,
        fail_stage: *const c_char,
    }

    #[repr(C)]
    struct LoopbackNetifRuntime {
        ue: LteUe,
        enb: FakeEnodeB,
        sink: NetifBridgeSink,
        ul_pkt: [u8; MAX_IP_FRAME_LEN],
        dl_reply: [u8; MAX_IP_FRAME_LEN],
        frame: [u8; 400],
    }

    unsafe extern "C" fn lte_loopback_netif_task(arg: *mut c_void) {
        let job = &mut *(arg as *mut LoopbackNetifJob);
        let apn_slice = &job.apn[..job.apn_len as usize];

        let rt_ptr =
            alloc_psram_or_heap(1, mem::size_of::<LoopbackNetifRuntime>()) as *mut LoopbackNetifRuntime;
        if rt_ptr.is_null() {
            job.ok = false;
            job.fail_stage = c"psram_oom".as_ptr();
            S_LTE_SESSION_READY.store(true, Ordering::Release);
            S_LTE_SESSION_RUNNING.store(false, Ordering::Release);
            bindings::vTaskDelete(ptr::null_mut());
            return;
        }

        // Use loaded SIM profile if present, else fall back cleanly to TS 35.207 Set 1 lab vector.
        let lab_fallback;
        let profile_ref: &SimProfile = if let Some(ref loaded) = *S_SIM_PROFILE.get() {
            loaded
        } else {
            let Ok(p) = build_lab_test_profile() else {
                free(rt_ptr as *mut c_void);
                job.ok = false;
                job.fail_stage = c"profile_parse".as_ptr();
                S_LTE_SESSION_READY.store(true, Ordering::Release);
                S_LTE_SESSION_RUNNING.store(false, Ordering::Release);
                bindings::vTaskDelete(ptr::null_mut());
                return;
            };
            lab_fallback = p;
            &lab_fallback
        };

        let net_mil = profile_ref.to_milenage();
        let rand = [
            0x23, 0x55, 0x3c, 0xbe, 0x96, 0x37, 0xa8, 0x9d, 0x21, 0x8a, 0xe6, 0x4d, 0xae, 0x47,
            0xbf, 0x35,
        ];
        let sqn_fresh = profile_ref.sqn.wrapping_add(0x0010);
        let autn_fresh = build_autn(&net_mil, &rand, sqn_fresh, &profile_ref.amf);
        let exp_f = net_mil.f2345(&rand);
        let sim_plmn_id = sim_plmn_to_plmn_id(&profile_ref.plmn);

        let mut cfg = FakeEnodeBConfig::lab_default();
        cfg.sib1.plmn_list[0].plmn = sim_plmn_id;
        cfg.guti.plmn = sim_plmn_id;
        cfg.simulate_sqn_mismatch_once = false;
        cfg.rand_challenge = rand;
        cfg.autn_fresh = autn_fresh;
        cfg.expected_res = exp_f.res;
        cfg.expected_res_len = 8;
        cfg.ck = exp_f.ck;
        cfg.ik = exp_f.ik;
        cfg.sqn_xor_ak.copy_from_slice(&autn_fresh[0..6]);

        let effective_apn: &[u8] = if !apn_slice.is_empty() {
            apn_slice
        } else if !profile_ref.apn_str().is_empty() {
            profile_ref.apn_str().as_bytes()
        } else {
            b"internet"
        };
        let Ok(ue_cfg) = UeConfig::default().with_apn(effective_apn) else {
            free(rt_ptr as *mut c_void);
            job.ok = false;
            job.fail_stage = c"ue_cfg".as_ptr();
            S_LTE_SESSION_READY.store(true, Ordering::Release);
            S_LTE_SESSION_RUNNING.store(false, Ordering::Release);
            bindings::vTaskDelete(ptr::null_mut());
            return;
        };

        LteUe::init_in_place(ptr::addr_of_mut!((*rt_ptr).ue), ue_cfg);
        FakeEnodeB::init_in_place(ptr::addr_of_mut!((*rt_ptr).enb), cfg);
        let rt = &mut *rt_ptr;
        let mut usim = SoftUsim::from_profile(profile_ref);
        let sec = SimCrypto;

        let attach_res: Result<BearerInfo, *const c_char> = (|| {
            let mut s1 = [0u8; 64];
            let mut s2 = [0u8; 64];
            let (mib, l1, l2) = rt
                .enb
                .broadcast_sibs(&mut s1, &mut s2)
                .map_err(|_| c"sib_encode".as_ptr())?;
            rt.ue
                .select_cell(mib, &s1[..l1], &s2[..l2])
                .map_err(|_| c"select_cell".as_ptr())?;
            let mlen = rt
                .ue
                .build_rrc_connection_request(&mut rt.frame)
                .map_err(|_| c"rrc_req".as_ptr())?;
            rt.enb
                .on_ul_mac_pdu(&rt.frame[..mlen], &sec, &sec)
                .map_err(|_| c"enb_rrc_req".as_ptr())?;
            let rar = rt.enb.take_pending_rar().ok_or(c"rar_missing".as_ptr())?;
            rt.ue.on_rar(&rar, Some(7)).map_err(|_| c"ue_rar".as_ptr())?;
            pump_loopback(
                &mut rt.ue,
                &mut rt.enb,
                &sec,
                &mut usim,
                &mut rt.sink,
                &mut rt.frame,
            )
            .map_err(|_| c"attach_pump".as_ptr())?;
            if !rt.enb.is_attached() {
                return Err(c"attach_incomplete".as_ptr());
            }
            let bearer = rt.ue.bearer().ok_or(c"bearer_missing".as_ptr())?;
            if crate::lte_netif::device::lte_netif_attach_bearer(bearer) != bindings::APP_ESP_OK {
                return Err(c"netif_attach".as_ptr());
            }
            Ok(bearer)
        })();

        let bearer = match attach_res {
            Ok(b) => b,
            Err(stage) => {
                ptr::drop_in_place(ptr::addr_of_mut!((*rt_ptr).ue));
                ptr::drop_in_place(ptr::addr_of_mut!((*rt_ptr).enb));
                free(rt_ptr as *mut c_void);
                job.ok = false;
                job.fail_stage = stage;
                S_LTE_SESSION_READY.store(true, Ordering::Release);
                S_LTE_SESSION_RUNNING.store(false, Ordering::Release);
                bindings::vTaskDelete(ptr::null_mut());
                return;
            }
        };

        with_session(|s| {
            *s = LteSessionMeta {
                mode: LteSessionMode::Loopback,
                freq_mhz: 2350,
                band: 40,
                pci: 1,
                plmn: Some(sim_plmn_id),
                tac: cfg.sib1.tac,
                cell_id: cfg.sib1.cell_id,
                bearer: Some(bearer),
                ul_pumped: 0,
                dl_pumped: 0,
                icmp_reflected: 0,
                prach_tx_count: 0,
            };
        });
        job.ok = true;
        // Signal the CLI caller; do not touch `job` after releasing ready.
        S_LTE_SESSION_READY.store(true, Ordering::Release);

        // Live data-plane loop pumping lwIP `lte0` <-> `LteUe` <-> `FakeEnodeB`.
        while !S_LTE_SESSION_STOP.load(Ordering::Acquire) {
            let mut moved_any = false;
            for _ in 0..4 {
                match crate::lte_netif::device::lte_netif_poll_ul_ipv4(&mut rt.ul_pkt) {
                    Ok(Some(ulen)) => {
                        moved_any = true;
                        rt.sink.ul_buf[..ulen].copy_from_slice(&rt.ul_pkt[..ulen]);
                        rt.sink.ul_len = ulen;
                        rt.sink.ul_ready = true;
                        rt.sink.dl_ready = false;

                        let _ = pump_loopback(
                            &mut rt.ue,
                            &mut rt.enb,
                            &sec,
                            &mut usim,
                            &mut rt.sink,
                            &mut rt.frame,
                        );

                        let mut dl_inc = 0u32;
                        let mut icmp_inc = 0u32;
                        if rt.sink.dl_ready {
                            if crate::lte_netif::device::lte_netif_deliver_dl_ipv4(
                                &rt.sink.dl_buf[..rt.sink.dl_len],
                            )
                            .is_ok()
                            {
                                dl_inc = 1;
                            }
                            rt.sink.dl_ready = false;
                        } else if let Some(rlen) =
                            reflect_icmp_echo(&rt.ul_pkt[..ulen], &mut rt.dl_reply)
                        {
                            if crate::lte_netif::device::lte_netif_deliver_dl_ipv4(
                                &rt.dl_reply[..rlen],
                            )
                            .is_ok()
                            {
                                dl_inc = 1;
                                icmp_inc = 1;
                            }
                        }

                        with_session(|s| {
                            s.ul_pumped = s.ul_pumped.saturating_add(1);
                            s.dl_pumped = s.dl_pumped.saturating_add(dl_inc);
                            s.icmp_reflected = s.icmp_reflected.saturating_add(icmp_inc);
                        });
                    }
                    _ => break,
                }
            }
            if !moved_any {
                bindings::vTaskDelay(pd_ms_to_ticks(10).max(1));
            } else {
                bindings::vTaskDelay(1);
            }
        }

        // Clean security-protected EMM DetachRequest + key zeroisation + netif teardown.
        let _ = rt.ue.initiate_detach(false, &sec, &sec);
        let _ = pump_loopback(
            &mut rt.ue,
            &mut rt.enb,
            &sec,
            &mut usim,
            &mut rt.sink,
            &mut rt.frame,
        );
        ptr::drop_in_place(ptr::addr_of_mut!((*rt_ptr).ue));
        ptr::drop_in_place(ptr::addr_of_mut!((*rt_ptr).enb));
        zeroize(&mut rt.ul_pkt);
        zeroize(&mut rt.dl_reply);
        zeroize(&mut rt.frame);
        free(rt_ptr as *mut c_void);

        crate::lte_netif::device::lte_netif_detach_bearer();
        with_session(|s| *s = LteSessionMeta::idle());
        S_LTE_SESSION_STOP.store(false, Ordering::Release);
        S_LTE_SESSION_RUNNING.store(false, Ordering::Release);
        bindings::vTaskDelete(ptr::null_mut());
    }

    #[inline(never)]
    unsafe fn start_loopback_netif_session(apn_opt: Option<*const c_char>) {
        if S_LTE_SESSION_RUNNING.swap(true, Ordering::AcqRel) {
            printf(c"lte loopback netif: session already active (run 'lte detach' first)\n".as_ptr());
            return;
        }
        let job_ptr = calloc(1, mem::size_of::<LoopbackNetifJob>()) as *mut LoopbackNetifJob;
        if job_ptr.is_null() {
            S_LTE_SESSION_RUNNING.store(false, Ordering::Release);
            printf(c"lte loopback netif: FAIL (oom)\n".as_ptr());
            return;
        }
        let job = &mut *job_ptr;
        job.ok = false;
        job.fail_stage = c"not_started".as_ptr();
        if let Some(apn_ptr) = apn_opt {
            let s = cstr_to_str(apn_ptr).as_bytes();
            let n = s.len().min(job.apn.len());
            job.apn[..n].copy_from_slice(&s[..n]);
            job.apn_len = n as u8;
        }

        S_LTE_SESSION_STOP.store(false, Ordering::Release);
        S_LTE_SESSION_READY.store(false, Ordering::Release);
        let core_id = if cfg!(openmac_target_esp32s3) {
            1
        } else {
            bindings::APP_TSK_NO_AFFINITY
        };
        let created = bindings::xTaskCreatePinnedToCore(
            Some(lte_loopback_netif_task),
            c"lte_session".as_ptr(),
            SESSION_TASK_STACK,
            job_ptr as *mut c_void,
            4,
            ptr::null_mut(),
            core_id,
        );
        if created != bindings::APP_PD_PASS {
            let largest = heap_caps_get_largest_free_block(MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT);
            free(job_ptr as *mut c_void);
            S_LTE_SESSION_RUNNING.store(false, Ordering::Release);
            printf(
                c"lte loopback netif: FAIL (task create failed, largest_int=%lu need=%lu)\n"
                    .as_ptr(),
                largest as c_ulong,
                SESSION_TASK_STACK as c_ulong,
            );
            return;
        }

        let mut waited_ms = 0u32;
        while !S_LTE_SESSION_READY.load(Ordering::Acquire) && waited_ms < 10_000 {
            bindings::vTaskDelay(pd_ms_to_ticks(10).max(1));
            waited_ms += 10;
        }
        if !S_LTE_SESSION_READY.load(Ordering::Acquire) {
            printf(c"lte loopback netif: FAIL (attach timeout)\n".as_ptr());
            return;
        }

        let ok = (*job_ptr).ok;
        let stage = (*job_ptr).fail_stage;
        free(job_ptr as *mut c_void);

        if ok {
            let sess = with_session(|s| *s);
            let mut plmn_c = [0u8; 64];
            let plmn_ptr = if let Some(ref p) = sess.plmn {
                format_plmn_cstr(p, &mut plmn_c);
                plmn_c.as_ptr() as *const c_char
            } else {
                c"-".as_ptr()
            };
            if let Some(b) = sess.bearer {
                printf(
                    c"lte loopback netif: UP lte0 ip=%u.%u.%u.%u gw=%u.%u.%u.%u dns=%u.%u.%u.%u mtu=%u plmn=%s (try 'ping %u.%u.%u.%u' or 'lte detach')\n"
                        .as_ptr(),
                    b.ipv4[0] as c_uint,
                    b.ipv4[1] as c_uint,
                    b.ipv4[2] as c_uint,
                    b.ipv4[3] as c_uint,
                    b.gw[0] as c_uint,
                    b.gw[1] as c_uint,
                    b.gw[2] as c_uint,
                    b.gw[3] as c_uint,
                    b.dns1[0] as c_uint,
                    b.dns1[1] as c_uint,
                    b.dns1[2] as c_uint,
                    b.dns1[3] as c_uint,
                    b.mtu as c_uint,
                    plmn_ptr,
                    b.gw[0] as c_uint,
                    b.gw[1] as c_uint,
                    b.gw[2] as c_uint,
                    b.gw[3] as c_uint,
                );
            }
        } else {
            printf(c"lte loopback netif: FAIL stage=%s\n".as_ptr(), stage);
        }
    }

    #[inline(never)]
    unsafe fn cli_handle_lte_loopback(argc: usize, argv: &[*mut c_char]) {
        if argc >= 3 && strcmp(argv[2], c"netif".as_ptr()) == 0 {
            let apn_opt = if argc >= 4 {
                Some(argv[3] as *const c_char)
            } else {
                None
            };
            start_loopback_netif_session(apn_opt);
            return;
        }
        if S_LOOPBACK_RUNNING.swap(true, Ordering::AcqRel) {
            printf(c"lte loopback: already running\n".as_ptr());
            return;
        }
        let summary_ptr = calloc(1, mem::size_of::<LoopbackSummary>()) as *mut LoopbackSummary;
        if summary_ptr.is_null() {
            S_LOOPBACK_RUNNING.store(false, Ordering::Release);
            printf(c"lte loopback: FAIL (oom)\n".as_ptr());
            return;
        }
        ptr::write(summary_ptr, LoopbackSummary::fail(c"not_started".as_ptr()));
        S_LOOPBACK_DONE.store(false, Ordering::Release);

        let core_id = if cfg!(openmac_target_esp32s3) {
            1
        } else {
            bindings::APP_TSK_NO_AFFINITY
        };
        let created = bindings::xTaskCreatePinnedToCore(
            Some(lte_loopback_task),
            c"lte_loop".as_ptr(),
            LOOPBACK_TASK_STACK,
            summary_ptr as *mut c_void,
            4,
            ptr::null_mut(),
            core_id,
        );
        if created != bindings::APP_PD_PASS {
            let largest = heap_caps_get_largest_free_block(MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT);
            free(summary_ptr as *mut c_void);
            S_LOOPBACK_RUNNING.store(false, Ordering::Release);
            printf(
                c"lte loopback: FAIL (task create failed, largest_int=%lu need=%lu)\n".as_ptr(),
                largest as c_ulong,
                LOOPBACK_TASK_STACK as c_ulong,
            );
            return;
        }

        let mut waited_ms = 0u32;
        while !S_LOOPBACK_DONE.load(Ordering::Acquire) && waited_ms < 10_000 {
            bindings::vTaskDelay(pd_ms_to_ticks(10).max(1));
            waited_ms += 10;
        }
        if !S_LOOPBACK_DONE.load(Ordering::Acquire) {
            printf(
                c"lte loopback: FAIL (timeout after %lu ms)\n".as_ptr(),
                waited_ms as c_ulong,
            );
            return;
        }
        bindings::vTaskDelay(pd_ms_to_ticks(20).max(2));

        let s = &*summary_ptr;
        if s.ok {
            let mut plmn_c = [0u8; 64];
            format_plmn_cstr(&s.plmn, &mut plmn_c);
            let mut emm_c = [0u8; 65];
            let emm_ptr = if s.emm_name_len > 0 {
                print_c_slice(&s.emm_name[..s.emm_name_len as usize], &mut emm_c)
            } else {
                c"none".as_ptr()
            };
            printf(
                c"lte loopback: PASS plmn=%s emm=%s dt=%lu ms resync=%d udp=%lu B tcp=%lu B detach=%d task_hwm=%lu cli_hwm=%lu\n"
                    .as_ptr(),
                plmn_c.as_ptr() as *const c_char,
                emm_ptr,
                s.elapsed_ms as c_ulong,
                s.resync as c_int,
                s.udp_bytes as c_ulong,
                s.tcp_bytes as c_ulong,
                s.detach as c_int,
                s.hwm_bytes as c_ulong,
                stack_hwm_bytes() as c_ulong,
            );
        } else {
            printf(
                c"lte loopback: FAIL stage=%s dt=%lu ms task_hwm=%lu cli_hwm=%lu\n".as_ptr(),
                s.fail_stage,
                s.elapsed_ms as c_ulong,
                s.hwm_bytes as c_ulong,
                stack_hwm_bytes() as c_ulong,
            );
        }
        free(summary_ptr as *mut c_void);
        S_LOOPBACK_RUNNING.store(false, Ordering::Release);
    }

    #[inline(never)]
    unsafe fn cli_handle_lte_detach() {
        let was_running = S_LTE_SESSION_RUNNING.load(Ordering::Acquire);
        if was_running {
            S_LTE_SESSION_STOP.store(true, Ordering::Release);
            let mut waited_ms = 0u32;
            while S_LTE_SESSION_RUNNING.load(Ordering::Acquire) && waited_ms < 2_500 {
                bindings::vTaskDelay(pd_ms_to_ticks(10).max(1));
                waited_ms += 10;
            }
            if S_LTE_SESSION_RUNNING.load(Ordering::Acquire) {
                printf(
                    c"lte detach warn: session task still winding down after %lu ms\n".as_ptr(),
                    waited_ms as c_ulong,
                );
            }
        }
        crate::lte_netif::device::lte_netif_detach_bearer();
        with_session(|s| *s = LteSessionMeta::idle());
        printf(c"lte detach: ok (state=IDLE lte0=down ip=0.0.0.0)\n".as_ptr());
    }

    // -----------------------------------------------------------------------
    // ESP32-S3 Live RF PHY Helpers (`mib`, `sib`, `scan`, `attach`)
    // -----------------------------------------------------------------------

    #[cfg(all(target_arch = "xtensa", openmac_target_esp32s3))]
    fn pingpong_err_name(rc: i32) -> *const c_char {
        match rc {
            -1 => c"invalid_arg".as_ptr(),
            -2 => c"unavailable_single_bank".as_ptr(),
            -3 => c"psram_oom".as_ptr(),
            -4 => c"timeout".as_ptr(),
            -5 => c"seam_overrun".as_ptr(),
            _ => c"unknown".as_ptr(),
        }
    }

    #[cfg(all(target_arch = "xtensa", openmac_target_esp32s3))]
    fn phich_ng_str(raw: u8) -> *const c_char {
        match raw & 0x03 {
            0 => c"1/6".as_ptr(),
            1 => c"1/2".as_ptr(),
            2 => c"1".as_ptr(),
            _ => c"2".as_ptr(),
        }
    }

    #[cfg(all(target_arch = "xtensa", openmac_target_esp32s3))]
    const MIB_TASK_STACK: u32 = 18_432;
    #[cfg(all(target_arch = "xtensa", openmac_target_esp32s3))]
    const SIB_TASK_STACK: u32 = 18_432;
    #[cfg(all(target_arch = "xtensa", openmac_target_esp32s3))]
    const SCAN_TASK_STACK: u32 = 18_432;
    #[cfg(all(target_arch = "xtensa", openmac_target_esp32s3))]
    const ATTACH_TASK_STACK: u32 = 20_480;

    #[cfg(all(target_arch = "xtensa", openmac_target_esp32s3))]
    struct MibJob {
        mhz: u32,
        ms: u32,
        done: AtomicBool,
        hwm_bytes: u32,
    }

    #[cfg(all(target_arch = "xtensa", openmac_target_esp32s3))]
    static S_MIB_RUNNING: AtomicBool = AtomicBool::new(false);
    #[cfg(all(target_arch = "xtensa", openmac_target_esp32s3))]
    static S_SIB_RUNNING: AtomicBool = AtomicBool::new(false);
    #[cfg(all(target_arch = "xtensa", openmac_target_esp32s3))]
    static S_SCAN_RUNNING: AtomicBool = AtomicBool::new(false);

    #[cfg(all(target_arch = "xtensa", openmac_target_esp32s3))]
    #[derive(Clone, Copy)]
    enum DecodedSib {
        Sib1(openmac_lte::stack::uper::Sib1),
        Sib2(openmac_lte::stack::uper::Sib2),
        Other,
    }

    #[cfg(all(target_arch = "xtensa", openmac_target_esp32s3))]
    unsafe fn report_decoded_sib_tb(
        tb: &[u8],
        sf_idx: u8,
        rnti: u16,
        snr_db: f32,
        verbose: bool,
    ) -> DecodedSib {
        use openmac_lte::stack::uper::{Sib1, Sib2};
        let snr_x10 = (snr_db * 10.0) as i32;
        if let Ok(s1) = Sib1::decode(tb) {
            if verbose {
                let mut plmn_c = [0u8; 64];
                if s1.plmn_count > 0 {
                    format_plmn_cstr(&s1.plmn_list[0].plmn, &mut plmn_c);
                } else {
                    plmn_c[0] = b'-';
                    plmn_c[1] = 0;
                }
                let q_rx_dbm = (s1.q_rx_lev_min as c_int) * 2;
                if let Some(tdd) = s1.tdd_config {
                    printf(
                        c"lte sib: OK SIB1 sf=%u rnti=0x%04x plmn=%s tac=0x%04x cell_id=0x%07lx band=%u q_rx_lev_min=%ddBm tdd=sa%u/ssp%u barred=%d snr=%d.%ddB bytes=%lu\n"
                            .as_ptr(),
                        sf_idx as c_uint,
                        rnti as c_uint,
                        plmn_c.as_ptr() as *const c_char,
                        s1.tac as c_uint,
                        s1.cell_id as c_ulong,
                        s1.freq_band_indicator as c_uint,
                        q_rx_dbm,
                        tdd.subframe_assignment as c_uint,
                        tdd.special_subframe_pattern as c_uint,
                        if s1.cell_barred { 1 } else { 0 } as c_int,
                        (snr_x10 / 10) as c_int,
                        (snr_x10.unsigned_abs() % 10) as c_uint,
                        tb.len() as c_ulong,
                    );
                } else {
                    printf(
                        c"lte sib: OK SIB1 sf=%u rnti=0x%04x plmn=%s tac=0x%04x cell_id=0x%07lx band=%u q_rx_lev_min=%ddBm barred=%d snr=%d.%ddB bytes=%lu\n"
                            .as_ptr(),
                        sf_idx as c_uint,
                        rnti as c_uint,
                        plmn_c.as_ptr() as *const c_char,
                        s1.tac as c_uint,
                        s1.cell_id as c_ulong,
                        s1.freq_band_indicator as c_uint,
                        q_rx_dbm,
                        if s1.cell_barred { 1 } else { 0 } as c_int,
                        (snr_x10 / 10) as c_int,
                        (snr_x10.unsigned_abs() % 10) as c_uint,
                        tb.len() as c_ulong,
                    );
                }
            }
            DecodedSib::Sib1(s1)
        } else if let Ok(s2) = Sib2::decode(tb) {
            if verbose {
                printf(
                    c"lte sib: OK SIB2 sf=%u rnti=0x%04x ul_bw=%uPRB prach_cfg=%u rsi=%u hs=%d prach_fofs=%u t300=%ums snr=%d.%ddB bytes=%lu\n"
                        .as_ptr(),
                    sf_idx as c_uint,
                    rnti as c_uint,
                    s2.ul_bw_prb as c_uint,
                    s2.prach_config_index as c_uint,
                    s2.root_seq_index as c_uint,
                    if s2.high_speed_flag { 1 } else { 0 } as c_int,
                    s2.prach_freq_offset as c_uint,
                    s2.t300_ms as c_uint,
                    (snr_x10 / 10) as c_int,
                    (snr_x10.unsigned_abs() % 10) as c_uint,
                    tb.len() as c_ulong,
                );
            }
            DecodedSib::Sib2(s2)
        } else {
            if verbose {
                let mut hex_c = [0u8; 32];
                format_hex_prefix(tb, 8, &mut hex_c);
                printf(
                    c"lte sib: OK TB (non-SIB1/SIB2 UPER) sf=%u rnti=0x%04x snr=%d.%ddB bytes=%lu hex=[%s]\n"
                        .as_ptr(),
                    sf_idx as c_uint,
                    rnti as c_uint,
                    (snr_x10 / 10) as c_int,
                    (snr_x10.unsigned_abs() % 10) as c_uint,
                    tb.len() as c_ulong,
                    hex_c.as_ptr() as *const c_char,
                );
            }
            DecodedSib::Other
        }
    }

    #[cfg(all(target_arch = "xtensa", openmac_target_esp32s3))]
    #[allow(clippy::too_many_arguments)]
    unsafe fn try_decode_sib_subframe(
        samples: &[openmac_lte::Iq16],
        pci: u16,
        subframe_idx: u8,
        cfo_hz: f32,
        n_rb_dl: usize,
        n_fft: usize,
        mib: &openmac_lte::phy::Mib,
        is_tdd: bool,
        verbose: bool,
        out_raw_tb: Option<&mut ([u8; 256], usize)>,
    ) -> LteResult<DecodedSib> {
        use openmac_lte::phy::{
            decode_dl_data_subframe, decode_dl_subframe_tb, Complex32, CyclicPrefix, Modulation,
            PdcchRegCoord, TurboScratch, N_SC_RB, SI_RNTI, TURBO_MAX_K, TURBO_WIN,
        };
        let cp = CyclicPrefix::Normal;
        let n_sc = n_rb_dl * N_SC_RB;
        let n_sym_sf = cp.symbols_per_subframe();
        let grid_len = n_sym_sf * n_sc;
        let reg_len = (3 * 3 * n_rb_dl).max(180);
        let llr_len = grid_len * 2;
        let d_len = TURBO_MAX_K + 4;
        let n_win = TURBO_MAX_K.div_ceil(TURBO_WIN);
        let need_h1 = mib.num_ant_ports >= 2;

        let fft_ptr = alloc_psram_only(n_fft, mem::size_of::<Complex32>()) as *mut Complex32;
        let rx_ptr = alloc_psram_only(grid_len, mem::size_of::<Complex32>()) as *mut Complex32;
        let h0_ptr = alloc_psram_only(grid_len, mem::size_of::<Complex32>()) as *mut Complex32;
        let h1_ptr = if need_h1 {
            alloc_psram_only(grid_len, mem::size_of::<Complex32>()) as *mut Complex32
        } else {
            ptr::null_mut()
        };
        let reg_ptr = alloc_psram_only(reg_len, mem::size_of::<PdcchRegCoord>()) as *mut PdcchRegCoord;
        let llr_ptr = alloc_psram_only(llr_len, mem::size_of::<f32>()) as *mut f32;
        let s0_ptr = alloc_psram_only(d_len, mem::size_of::<f32>()) as *mut f32;
        let s1_ptr = alloc_psram_only(d_len, mem::size_of::<f32>()) as *mut f32;
        let s2_ptr = alloc_psram_only(d_len, mem::size_of::<f32>()) as *mut f32;
        let ext_ptr = alloc_psram_only(TURBO_MAX_K, mem::size_of::<f32>()) as *mut f32;
        let ext2_ptr = alloc_psram_only(TURBO_MAX_K, mem::size_of::<f32>()) as *mut f32;
        let acp_ptr = alloc_psram_only(n_win, mem::size_of::<[f32; 8]>()) as *mut [f32; 8];
        let bits_ptr = alloc_psram_only(TURBO_MAX_K, mem::size_of::<u8>()) as *mut u8;

        let oom = fft_ptr.is_null()
            || rx_ptr.is_null()
            || h0_ptr.is_null()
            || (need_h1 && h1_ptr.is_null())
            || reg_ptr.is_null()
            || llr_ptr.is_null()
            || s0_ptr.is_null()
            || s1_ptr.is_null()
            || s2_ptr.is_null()
            || ext_ptr.is_null()
            || ext2_ptr.is_null()
            || acp_ptr.is_null()
            || bits_ptr.is_null();

        let result = if oom {
            Err(LteError::BufferTooSmall)
        } else {
            let mut tb = [0u8; 256];
            let mut turbo_scratch = TurboScratch {
                ext: slice::from_raw_parts_mut(ext_ptr, TURBO_MAX_K),
                ext_tmp: slice::from_raw_parts_mut(ext2_ptr, TURBO_MAX_K),
                alpha_cp: slice::from_raw_parts_mut(acp_ptr, n_win),
            };
            let h1_opt = if need_h1 {
                Some(slice::from_raw_parts_mut(h1_ptr, grid_len))
            } else {
                None
            };
            let sample_rate_hz = (n_fft as f32) * 15_000.0;
            let skip_sync_pbch = subframe_idx == 0 || subframe_idx == 5;
            // Both `decode_dl_subframe_tb` (FDD) and `decode_dl_data_subframe` (TDD)
            // blind-decode PDCCH DCI 1A and DCI 1C for `SI_RNTI`.
            let dec = if is_tdd {
                decode_dl_data_subframe(
                    samples,
                    pci,
                    subframe_idx,
                    cfo_hz,
                    sample_rate_hz,
                    n_rb_dl,
                    n_fft,
                    cp,
                    mib,
                    true,
                    0,
                    n_sym_sf,
                    &[SI_RNTI],
                    Modulation::Qpsk,
                    skip_sync_pbch,
                    slice::from_raw_parts_mut(fft_ptr, n_fft),
                    slice::from_raw_parts_mut(rx_ptr, grid_len),
                    slice::from_raw_parts_mut(h0_ptr, grid_len),
                    h1_opt,
                    slice::from_raw_parts_mut(reg_ptr, reg_len),
                    slice::from_raw_parts_mut(llr_ptr, llr_len),
                    slice::from_raw_parts_mut(s0_ptr, d_len),
                    slice::from_raw_parts_mut(s1_ptr, d_len),
                    slice::from_raw_parts_mut(s2_ptr, d_len),
                    &mut turbo_scratch,
                    slice::from_raw_parts_mut(bits_ptr, TURBO_MAX_K),
                    &mut tb,
                )
            } else {
                decode_dl_subframe_tb(
                    samples,
                    pci,
                    subframe_idx,
                    cfo_hz,
                    sample_rate_hz,
                    n_rb_dl,
                    n_fft,
                    cp,
                    mib,
                    &[SI_RNTI],
                    Modulation::Qpsk,
                    skip_sync_pbch,
                    slice::from_raw_parts_mut(fft_ptr, n_fft),
                    slice::from_raw_parts_mut(rx_ptr, grid_len),
                    slice::from_raw_parts_mut(h0_ptr, grid_len),
                    h1_opt,
                    slice::from_raw_parts_mut(reg_ptr, reg_len),
                    slice::from_raw_parts_mut(llr_ptr, llr_len),
                    slice::from_raw_parts_mut(s0_ptr, d_len),
                    slice::from_raw_parts_mut(s1_ptr, d_len),
                    slice::from_raw_parts_mut(s2_ptr, d_len),
                    &mut turbo_scratch,
                    slice::from_raw_parts_mut(bits_ptr, TURBO_MAX_K),
                    &mut tb,
                )
            };
            match dec {
                Ok((grant, meta, _metrics)) => {
                    let kind = report_decoded_sib_tb(
                        &tb[..meta.byte_len],
                        subframe_idx,
                        grant.rnti,
                        meta.snr_db,
                        verbose,
                    );
                    if let Some((dst_buf, dst_len)) = out_raw_tb {
                        let copy_n = meta.byte_len.min(dst_buf.len());
                        dst_buf[..copy_n].copy_from_slice(&tb[..copy_n]);
                        *dst_len = copy_n;
                    }
                    Ok(kind)
                }
                Err(e) => Err(e),
            }
        };

        if !fft_ptr.is_null() { free(fft_ptr as *mut c_void); }
        if !rx_ptr.is_null() { free(rx_ptr as *mut c_void); }
        if !h0_ptr.is_null() { free(h0_ptr as *mut c_void); }
        if !h1_ptr.is_null() { free(h1_ptr as *mut c_void); }
        if !reg_ptr.is_null() { free(reg_ptr as *mut c_void); }
        if !llr_ptr.is_null() { free(llr_ptr as *mut c_void); }
        if !s0_ptr.is_null() { free(s0_ptr as *mut c_void); }
        if !s1_ptr.is_null() { free(s1_ptr as *mut c_void); }
        if !s2_ptr.is_null() { free(s2_ptr as *mut c_void); }
        if !ext_ptr.is_null() { free(ext_ptr as *mut c_void); }
        if !ext2_ptr.is_null() { free(ext2_ptr as *mut c_void); }
        if !acp_ptr.is_null() { free(acp_ptr as *mut c_void); }
        if !bits_ptr.is_null() { free(bits_ptr as *mut c_void); }
        result
    }

    /// Captures up to 5 staggered 16 MS/s Bank 2 bursts across a 20 ms SIB1 window
    /// for 15/25/50 PRB cells, decoding both SF 5 and SF 0 with DCI 1A & 1C.
    #[cfg(all(target_arch = "xtensa", openmac_target_esp32s3))]
    #[allow(clippy::too_many_arguments)]
    unsafe fn decode_wideband_sib_staggered(
        pci: u16,
        cfo_hz: f32,
        mib: &openmac_lte::phy::Mib,
        is_tdd: bool,
        subframe0_offset: usize,
        cap_samples: usize,
        cap_done_us: i64,
        max_bursts: usize,
        verbose: bool,
        out_sib1: &mut Option<(openmac_lte::stack::uper::Sib1, [u8; 256], usize)>,
        out_sib2: &mut Option<(openmac_lte::stack::uper::Sib2, [u8; 256], usize)>,
    ) -> (bool, LteError) {
        use openmac_lte::phy::{fft_len_for_prb, CyclicPrefix};
        use openmac_lte::Iq16;
        use openmac_sdr::capture::{burst_capture_raw, BurstConfig};
        use openmac_sdr::regs::DUMP_BURST_MAX_WORDS;
        use openmac_sdr::{IqSample, SdrRate};

        let n_rb = mib.dl_bw_prb as usize;
        let Some(n_fft) = fft_len_for_prb(n_rb) else {
            return (false, LteError::Unsupported);
        };
        let target_fs = (n_fft as u32) * 15_000;
        let sf_samples = CyclicPrefix::Normal.subframe_samples(n_fft);

        let words_ptr = alloc_psram_only(DUMP_BURST_MAX_WORDS, mem::size_of::<u32>()) as *mut u32;
        let rs_ptr = alloc_psram_only(sf_samples, mem::size_of::<Iq16>()) as *mut Iq16;
        if words_ptr.is_null() || rs_ptr.is_null() {
            if !words_ptr.is_null() { free(words_ptr as *mut c_void); }
            if !rs_ptr.is_null() { free(rs_ptr as *mut c_void); }
            return (false, LteError::BufferTooSmall);
        }
        let words = slice::from_raw_parts_mut(words_ptr, DUMP_BURST_MAX_WORDS);
        let rs = slice::from_raw_parts_mut(rs_ptr, sf_samples);
        let Ok(cfg) = BurstConfig::new(DUMP_BURST_MAX_WORDS, SdrRate::Msps16) else {
            free(words_ptr as *mut c_void);
            free(rs_ptr as *mut c_void);
            return (false, LteError::InvalidArg);
        };

        let elapsed_us = bindings::esp_timer_get_time().saturating_sub(cap_done_us);
        let delays = compute_sib1_stagger_delays_ms(subframe0_offset, cap_samples, elapsed_us);
        let attempts = max_bursts.clamp(1, delays.len());
        let mut any_ok = false;
        let mut last_err = LteError::NotFound;

        for (b_idx, &wait_ms) in delays.iter().take(attempts).enumerate() {
            if wait_ms > 0 {
                bindings::vTaskDelay(pd_ms_to_ticks(wait_ms).max(1));
            } else {
                bindings::vTaskDelay(1);
            }
            match burst_capture_raw(&cfg, words) {
                Ok(res) if !res.timed_out && res.sentinel_hits == 0 => {
                    // Linear resample 16 MS/s -> target_fs; raw Bank 2 needs `q` negation.
                    let step = 16_000_000.0f32 / (target_fs as f32);
                    let max_idx = res.count.saturating_sub(2);
                    for (i, dst) in rs.iter_mut().enumerate() {
                        let pos = (i as f32) * step;
                        let idx = (pos as usize).min(max_idx);
                        let frac = pos - (idx as f32);
                        let mut s0 = IqSample::from_raw(words[idx]);
                        let mut s1 = IqSample::from_raw(words[idx + 1]);
                        s0.q = s0.q.saturating_neg();
                        s1.q = s1.q.saturating_neg();
                        let ii = (s0.i as f32) + ((s1.i - s0.i) as f32) * frac;
                        let qq = (s0.q as f32) + ((s1.q - s0.q) as f32) * frac;
                        *dst = Iq16::new(ii as i16, qq as i16);
                    }
                    for sf in [5u8, 0u8] {
                        bindings::vTaskDelay(1);
                        let mut raw_tb = ([0u8; 256], 0usize);
                        match try_decode_sib_subframe(
                            rs,
                            pci,
                            sf,
                            cfo_hz,
                            n_rb,
                            n_fft,
                            mib,
                            is_tdd,
                            verbose,
                            Some(&mut raw_tb),
                        ) {
                            Ok(DecodedSib::Sib1(s1)) => {
                                any_ok = true;
                                *out_sib1 = Some((s1, raw_tb.0, raw_tb.1));
                            }
                            Ok(DecodedSib::Sib2(s2)) => {
                                any_ok = true;
                                *out_sib2 = Some((s2, raw_tb.0, raw_tb.1));
                            }
                            Ok(DecodedSib::Other) => {
                                any_ok = true;
                            }
                            Err(e) => {
                                last_err = e;
                            }
                        }
                    }
                    if out_sib1.is_some() && out_sib2.is_some() {
                        break;
                    }
                }
                Ok(res) => {
                    if verbose {
                        printf(
                            c"lte sib: burst %lu/%lu incomplete (timeout=%d sentinels=%lu)\n"
                                .as_ptr(),
                            (b_idx + 1) as c_ulong,
                            attempts as c_ulong,
                            if res.timed_out { 1 } else { 0 } as c_int,
                            res.sentinel_hits as c_ulong,
                        );
                    }
                }
                Err(_) => {
                    last_err = LteError::InvalidState;
                }
            }
        }

        free(words_ptr as *mut c_void);
        free(rs_ptr as *mut c_void);
        (any_ok, last_err)
    }

    #[cfg(all(target_arch = "xtensa", openmac_target_esp32s3))]
    unsafe extern "C" fn lte_mib_task(arg: *mut c_void) {
        let job = &mut *(arg as *mut MibJob);
        run_lte_mib_inner(job.mhz, job.ms);
        job.hwm_bytes = stack_hwm_bytes();
        job.done.store(true, Ordering::Release);
        bindings::vTaskDelete(ptr::null_mut());
    }

    #[cfg(all(target_arch = "xtensa", openmac_target_esp32s3))]
    #[inline(never)]
    unsafe fn cli_handle_lte_mib(argc: usize, argv: &[*mut c_char]) {
        use openmac_sdr::capture::PINGPONG_MAX_MS;

        if argc < 3 {
            printf(c"usage: lte mib <mhz> [ms]\n".as_ptr());
            return;
        }
        let mhz = atoi(argv[2]).max(0) as u32;
        if mhz == 0 {
            printf(c"lte mib err: invalid frequency\n".as_ptr());
            return;
        }
        let ms = if argc >= 4 {
            (atoi(argv[3]).max(1) as u32).min(PINGPONG_MAX_MS)
        } else {
            25
        };
        if S_MIB_RUNNING.swap(true, Ordering::AcqRel) {
            printf(c"lte mib: already running\n".as_ptr());
            return;
        }
        let job_ptr = calloc(1, mem::size_of::<MibJob>()) as *mut MibJob;
        if job_ptr.is_null() {
            S_MIB_RUNNING.store(false, Ordering::Release);
            printf(c"lte mib err: oom\n".as_ptr());
            return;
        }
        ptr::write(
            job_ptr,
            MibJob {
                mhz,
                ms,
                done: AtomicBool::new(false),
                hwm_bytes: 0,
            },
        );
        let created = bindings::xTaskCreatePinnedToCore(
            Some(lte_mib_task),
            c"lte_mib".as_ptr(),
            MIB_TASK_STACK,
            job_ptr as *mut c_void,
            4,
            ptr::null_mut(),
            1,
        );
        if created != bindings::APP_PD_PASS {
            let largest = heap_caps_get_largest_free_block(MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT);
            free(job_ptr as *mut c_void);
            S_MIB_RUNNING.store(false, Ordering::Release);
            printf(
                c"lte mib err: task create failed (largest_int=%lu need=%lu)\n".as_ptr(),
                largest as c_ulong,
                MIB_TASK_STACK as c_ulong,
            );
            return;
        }
        let mut waited_ms = 0u32;
        while !(*job_ptr).done.load(Ordering::Acquire) && waited_ms < 30_000 {
            bindings::vTaskDelay(pd_ms_to_ticks(10).max(1));
            waited_ms += 10;
        }
        if !(*job_ptr).done.load(Ordering::Acquire) {
            printf(
                c"lte mib err: task timeout after %lu ms\n".as_ptr(),
                waited_ms as c_ulong,
            );
            return;
        }
        bindings::vTaskDelay(pd_ms_to_ticks(20).max(2));
        free(job_ptr as *mut c_void);
        S_MIB_RUNNING.store(false, Ordering::Release);
    }

    #[cfg(all(target_arch = "xtensa", openmac_target_esp32s3))]
    #[inline(never)]
    unsafe fn run_lte_mib_inner(mhz: u32, ms: u32) {
        use openmac_lte::phy::{decode_mib_from_stream, SUBFRAME_SAMPLES_1P92M};
        use openmac_lte::Iq16;
        use openmac_sdr::lte_scan::{
            scan_lte_1p92m_detailed, scan_lte_1p92m_tdd_13bin, LteDuplex, LteScanConfig,
            PssPeakSummary,
        };
        use openmac_sdr::runtime::{openmac_sdr_pingpong_capture_1p92m, openmac_sdr_set_freq};
        use openmac_sdr::IqSample;

        let is_tdd_band = (2300..=2400).contains(&mhz) || (2500..=2690).contains(&mhz);
        let max_samples = (ms as usize) * SUBFRAME_SAMPLES_1P92M;
        let win_len = if is_tdd_band { 2_560 } else { SUBFRAME_SAMPLES_1P92M };
        let win_step = if is_tdd_band { 1_920 } else { SUBFRAME_SAMPLES_1P92M - 512 };

        let raw_ptr = alloc_psram_only(max_samples, mem::size_of::<[i16; 2]>()) as *mut [i16; 2];
        let win_ptr = alloc_psram_only(win_len, mem::size_of::<IqSample>()) as *mut IqSample;
        let lte_ptr = alloc_psram_only(max_samples, mem::size_of::<Iq16>()) as *mut Iq16;
        if raw_ptr.is_null() || win_ptr.is_null() || lte_ptr.is_null() {
            if !raw_ptr.is_null() { free(raw_ptr as *mut c_void); }
            if !win_ptr.is_null() { free(win_ptr as *mut c_void); }
            if !lte_ptr.is_null() { free(lte_ptr as *mut c_void); }
            printf(
                c"lte mib err: psram oom (need %lu B for %lu ms)\n".as_ptr(),
                (max_samples * (mem::size_of::<[i16; 2]>() + mem::size_of::<Iq16>())
                    + win_len * mem::size_of::<IqSample>()) as c_ulong,
                ms as c_ulong,
            );
            return;
        }

        if openmac_sdr_set_freq(mhz) != 0 {
            printf(
                c"lte mib: warning - PLL may be out of window at %lu MHz\n".as_ptr(),
                mhz as c_ulong,
            );
        }

        let is_tdd_band = (2300..=2400).contains(&mhz) || (2500..=2690).contains(&mhz);
        let scan_cfg = LteScanConfig {
            min_pss_corr_x10k: 2_000,
            min_sss_corr_x10k: 2_500,
            enable_fdd: !is_tdd_band,
            enable_tdd: true,
            ..LteScanConfig::default()
        };

        let raw = slice::from_raw_parts_mut(raw_ptr, max_samples);
        let win = slice::from_raw_parts_mut(win_ptr, win_len);
        let lte = slice::from_raw_parts_mut(lte_ptr, max_samples);

        for attempt in 1u32..=3 {
            bindings::vTaskDelay(1);
            let t0_us = bindings::esp_timer_get_time();
            let mut overruns: u32 = 0;
            let rc = openmac_sdr_pingpong_capture_1p92m(raw_ptr, max_samples, ms, &mut overruns);
            if rc < 0 {
                printf(
                    c"lte mib [%lu/3] cap err: %s (rc=%ld overruns=%lu)\n".as_ptr(),
                    attempt as c_ulong,
                    pingpong_err_name(rc),
                    rc as c_int,
                    overruns as c_ulong,
                );
                continue;
            }
            let n = (rc as usize).min(max_samples);
            if n < win_len {
                printf(
                    c"lte mib [%lu/3] cap too short: n=%lu overruns=%lu\n".as_ptr(),
                    attempt as c_ulong,
                    n as c_ulong,
                    overruns as c_ulong,
                );
                continue;
            }

            let mut best_peak = PssPeakSummary::default();
            let mut max_pwr_x10 = i16::MIN;
            let mut hit: Option<(openmac_sdr::lte_scan::LteCellObservation, usize)> = None;
            let mut w_start = 0usize;
            let mut w_count = 0usize;
            while w_start + win_len <= n && w_count < 10 {
                bindings::vTaskDelay(1);
                for (j, dst) in win.iter_mut().enumerate() {
                    let p = raw[w_start + j];
                    *dst = IqSample { i: p[0], q: p[1], gain: 0 };
                }
                let scan_res = if is_tdd_band {
                    scan_lte_1p92m_tdd_13bin(win, mhz, 0, &scan_cfg)
                } else {
                    scan_lte_1p92m_detailed(win, mhz, 0, &scan_cfg)
                };
                if let Ok((obs, pk)) = scan_res {
                    if pk.power_db_x10 > max_pwr_x10 {
                        max_pwr_x10 = pk.power_db_x10;
                    }
                    if pk.score_x10k > best_peak.score_x10k {
                        best_peak = pk;
                    }
                    if let Some(o) = obs {
                        hit = Some((o, w_start));
                        break;
                    }
                }
                w_start += win_step;
                w_count += 1;
            }

            let Some((obs, obs_base)) = hit else {
                let pwr_disp = if max_pwr_x10 == i16::MIN { 0 } else { max_pwr_x10 };
                let dt_ms = (bindings::esp_timer_get_time().saturating_sub(t0_us) / 1000) as u32;
                printf(
                    c"lte mib [%lu/3]: no cell @ %lu MHz (n=%lu ms=%lu best_pss=%u.%02u nid2=%u cfo=%ldHz pwr=%d.%ddB overruns=%lu dt=%lu ms)\n"
                        .as_ptr(),
                    attempt as c_ulong,
                    mhz as c_ulong,
                    n as c_ulong,
                    ms as c_ulong,
                    (best_peak.score_x10k / 100) as c_uint,
                    (best_peak.score_x10k % 100) as c_uint,
                    best_peak.nid2 as c_uint,
                    best_peak.coarse_cfo_hz as c_int,
                    (pwr_disp / 10) as c_int,
                    (pwr_disp.unsigned_abs() % 10) as c_int,
                    overruns as c_ulong,
                    dt_ms as c_ulong,
                );
                continue;
            };

            let dup_s = match obs.duplex {
                LteDuplex::Fdd => c"FDD".as_ptr(),
                LteDuplex::Tdd => c"TDD".as_ptr(),
            };
            printf(
                c"lte mib [%lu/3]: cell %lu MHz pci=%u dup=%s sf=%u pss=%u.%02u sss=%u.%02u snr=%d.%ddB pwr=%d.%ddB cfo=%ldHz n=%lu overruns=%lu\n"
                    .as_ptr(),
                attempt as c_ulong,
                mhz as c_ulong,
                obs.pci as c_uint,
                dup_s,
                obs.subframe as c_uint,
                (obs.pss_corr_x10k / 100) as c_uint,
                (obs.pss_corr_x10k % 100) as c_uint,
                (obs.sss_corr_x10k / 100) as c_uint,
                (obs.sss_corr_x10k % 100) as c_uint,
                (obs.snr_db_x10 / 10) as c_int,
                (obs.snr_db_x10.unsigned_abs() % 10) as c_int,
                (obs.power_db_x10 / 10) as c_int,
                (obs.power_db_x10.unsigned_abs() % 10) as c_int,
                obs.cfo_hz as c_int,
                n as c_ulong,
                overruns as c_ulong,
            );

            for i in 0..n {
                let p = raw[i];
                lte[i] = Iq16::new(p[0], p[1]);
            }

            let mut decoded = None;
            let mut tries = 0u32;
            let mut last_err = LteError::NotFound;
            if obs.duplex == LteDuplex::Fdd {
                let pss_global = obs_base + obs.pss_sample_idx;
                let base_mod = ((pss_global as isize) - 832).rem_euclid(9_600) as usize;
                let mut sf_base = base_mod;
                'search: while sf_base + SUBFRAME_SAMPLES_1P92M <= n {
                    for delta in [0isize, -1, 1, -2, 2, -3, 3] {
                        let cand = (sf_base as isize) + delta;
                        if cand < 0 { continue; }
                        let off = cand as usize;
                        if off + SUBFRAME_SAMPLES_1P92M > n { continue; }
                        tries += 1;
                        if tries % 5 == 0 {
                            bindings::vTaskDelay(1);
                        }
                        match decode_mib_from_stream(
                            &lte[off..off + SUBFRAME_SAMPLES_1P92M],
                            obs.pci,
                            obs.cfo_hz as f32,
                        ) {
                            Ok(mut res) => {
                                res.subframe0_offset = off;
                                decoded = Some(res);
                                break 'search;
                            }
                            Err(e) => {
                                last_err = e;
                            }
                        }
                    }
                    sf_base += 9_600;
                }
            } else {
                // TDD Config 1 / SSP 0: DwPTS Sym 2 (PSS FFT) starts 1920 + 138 + 137 + 9 = 2204
                // samples after the start of SF 0 (or SF 5); anchor directly and step by 9600.
                let pss_global = obs_base + obs.pss_sample_idx;
                let base_mod = ((pss_global as isize) - 2_204).rem_euclid(9_600) as usize;
                let mut sf_base = base_mod;
                'tdd_search: while sf_base + SUBFRAME_SAMPLES_1P92M <= n {
                    for delta in [0isize, -1, 1, -2, 2, -3, 3] {
                        let cand = (sf_base as isize) + delta;
                        if cand < 0 { continue; }
                        let off = cand as usize;
                        if off + SUBFRAME_SAMPLES_1P92M > n { continue; }
                        tries += 1;
                        bindings::vTaskDelay(1);
                        match decode_mib_from_stream(
                            &lte[off..off + SUBFRAME_SAMPLES_1P92M],
                            obs.pci,
                            obs.cfo_hz as f32,
                        ) {
                            Ok(mut res) => {
                                res.subframe0_offset = off;
                                decoded = Some(res);
                                break 'tdd_search;
                            }
                            Err(e) => {
                                last_err = e;
                            }
                        }
                    }
                    sf_base += 9_600;
                }
            }

            let dt_ms = (bindings::esp_timer_get_time().saturating_sub(t0_us) / 1000) as u32;
            match decoded {
                Some(res) => {
                    let mib = res.mib;
                    let snr_x10 = (res.snr_db * 10.0) as i32;
                    printf(
                        c"lte mib: OK %lu MHz pci=%u bw=%uPRB sfn=%u (msb8=%u mod4=%u) ports=%u phich=%s/%s snr=%d.%ddB sf0_off=%lu cfo=%ldHz overruns=%lu tries=%lu dt=%lu ms cli_hwm=%lu\n"
                            .as_ptr(),
                        mhz as c_ulong,
                        obs.pci as c_uint,
                        mib.dl_bw_prb as c_uint,
                        mib.sfn() as c_uint,
                        mib.sfn_msb8 as c_uint,
                        mib.sfn_mod4 as c_uint,
                        mib.num_ant_ports as c_uint,
                        if mib.phich_duration_extended {
                            c"ext".as_ptr()
                        } else {
                            c"norm".as_ptr()
                        },
                        phich_ng_str(mib.phich_resource_raw),
                        (snr_x10 / 10) as c_int,
                        (snr_x10.unsigned_abs() % 10) as c_uint,
                        res.subframe0_offset as c_ulong,
                        obs.cfo_hz as c_int,
                        overruns as c_ulong,
                        tries as c_ulong,
                        dt_ms as c_ulong,
                        stack_hwm_bytes() as c_ulong,
                    );
                    free(raw_ptr as *mut c_void);
                    free(win_ptr as *mut c_void);
                    free(lte_ptr as *mut c_void);
                    return;
                }
                None => {
                    printf(
                        c"lte mib [%lu/3]: FAIL (PBCH/MIB err=%s after %lu tries; pci=%u cfo_hz=%ld pwr_db=%d.%d corr_ppb=%ld overruns=%lu dt=%lu ms cli_hwm=%lu)\n"
                            .as_ptr(),
                        attempt as c_ulong,
                        lte_err_name(last_err),
                        tries as c_ulong,
                        obs.pci as c_uint,
                        obs.cfo_hz as c_int,
                        (obs.power_db_x10 / 10) as c_int,
                        (obs.power_db_x10.unsigned_abs() % 10) as c_int,
                        obs.xtal_ppb as c_int,
                        overruns as c_ulong,
                        dt_ms as c_ulong,
                        stack_hwm_bytes() as c_ulong,
                    );
                }
            }
        }

        free(raw_ptr as *mut c_void);
        free(win_ptr as *mut c_void);
        free(lte_ptr as *mut c_void);
    }

    #[cfg(not(all(target_arch = "xtensa", openmac_target_esp32s3)))]
    #[inline(never)]
    unsafe fn cli_handle_lte_mib(_argc: usize, _argv: &[*mut c_char]) {
        printf(c"lte mib: ESP32-S3 target only\n".as_ptr());
    }

    #[cfg(all(target_arch = "xtensa", openmac_target_esp32s3))]
    static S_SIB_CAPS_STACK: AtomicBool = AtomicBool::new(false);
    #[cfg(all(target_arch = "xtensa", openmac_target_esp32s3))]
    unsafe extern "C" fn lte_sib_task(arg: *mut c_void) {
        let job = &mut *(arg as *mut MibJob);
        run_lte_sib_inner(job.mhz, job.ms);
        job.hwm_bytes = stack_hwm_bytes();
        job.done.store(true, Ordering::Release);
        if S_SIB_CAPS_STACK.load(Ordering::Acquire) {
            vTaskDeleteWithCaps(ptr::null_mut());
        } else {
            bindings::vTaskDelete(ptr::null_mut());
        }
    }

    #[cfg(all(target_arch = "xtensa", openmac_target_esp32s3))]
    #[inline(never)]
    unsafe fn cli_handle_lte_sib(argc: usize, argv: &[*mut c_char]) {
        use openmac_sdr::capture::PINGPONG_MAX_MS;

        if argc < 3 {
            printf(c"usage: lte sib <mhz> [ms]\n".as_ptr());
            return;
        }
        let mhz = atoi(argv[2]).max(0) as u32;
        if mhz == 0 {
            printf(c"lte sib err: invalid frequency\n".as_ptr());
            return;
        }
        let ms = if argc >= 4 {
            (atoi(argv[3]).max(1) as u32).min(PINGPONG_MAX_MS)
        } else {
            30
        };
        if S_SIB_RUNNING.swap(true, Ordering::AcqRel) {
            printf(c"lte sib: already running\n".as_ptr());
            return;
        }
        let job_ptr = calloc(1, mem::size_of::<MibJob>()) as *mut MibJob;
        if job_ptr.is_null() {
            S_SIB_RUNNING.store(false, Ordering::Release);
            printf(c"lte sib err: oom\n".as_ptr());
            return;
        }
        ptr::write(
            job_ptr,
            MibJob {
                mhz,
                ms,
                done: AtomicBool::new(false),
                hwm_bytes: 0,
            },
        );
        S_SIB_CAPS_STACK.store(false, Ordering::Release);
        let mut created = bindings::xTaskCreatePinnedToCore(
            Some(lte_sib_task),
            c"lte_sib".as_ptr(),
            SIB_TASK_STACK,
            job_ptr as *mut c_void,
            4,
            ptr::null_mut(),
            1,
        );
        if created != bindings::APP_PD_PASS {
            S_SIB_CAPS_STACK.store(true, Ordering::Release);
            created = xTaskCreatePinnedToCoreWithCaps(
                Some(lte_sib_task),
                c"lte_sib".as_ptr(),
                32_768,
                job_ptr as *mut c_void,
                4,
                ptr::null_mut(),
                1,
                MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT,
            );
        }
        if created != bindings::APP_PD_PASS {
            let largest = heap_caps_get_largest_free_block(MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT);
            free(job_ptr as *mut c_void);
            S_SIB_RUNNING.store(false, Ordering::Release);
            printf(
                c"lte sib err: task create failed (largest_int=%lu need=%lu)\n".as_ptr(),
                largest as c_ulong,
                SIB_TASK_STACK as c_ulong,
            );
            return;
        }
        let mut waited_ms = 0u32;
        while !(*job_ptr).done.load(Ordering::Acquire) && waited_ms < 30_000 {
            bindings::vTaskDelay(pd_ms_to_ticks(10).max(1));
            waited_ms += 10;
        }
        if !(*job_ptr).done.load(Ordering::Acquire) {
            printf(
                c"lte sib err: task timeout after %lu ms\n".as_ptr(),
                waited_ms as c_ulong,
            );
            return;
        }
        bindings::vTaskDelay(pd_ms_to_ticks(20).max(2));
        free(job_ptr as *mut c_void);
        S_SIB_RUNNING.store(false, Ordering::Release);
    }

    #[cfg(all(target_arch = "xtensa", openmac_target_esp32s3))]
    #[inline(never)]
    unsafe fn run_lte_sib_inner(mhz: u32, ms: u32) {
        use openmac_lte::phy::{decode_mib_from_stream, fft_len_for_prb, SUBFRAME_SAMPLES_1P92M};
        use openmac_lte::Iq16;
        use openmac_sdr::lte_scan::{
            scan_lte_1p92m_detailed, scan_lte_1p92m_tdd_13bin, LteDuplex, LteScanConfig,
            PssPeakSummary,
        };
        use openmac_sdr::runtime::{openmac_sdr_pingpong_capture_1p92m, openmac_sdr_set_freq};
        use openmac_sdr::IqSample;

        let is_tdd_band = (2300..=2400).contains(&mhz) || (2500..=2690).contains(&mhz);
        let max_samples = (ms as usize) * SUBFRAME_SAMPLES_1P92M;
        let win_len = if is_tdd_band { 2_560 } else { SUBFRAME_SAMPLES_1P92M };
        let win_step = if is_tdd_band { 1_920 } else { SUBFRAME_SAMPLES_1P92M - 512 };

        let raw_ptr = alloc_psram_only(max_samples, mem::size_of::<[i16; 2]>()) as *mut [i16; 2];
        let win_ptr = alloc_psram_only(win_len, mem::size_of::<IqSample>()) as *mut IqSample;
        let lte_ptr = alloc_psram_only(max_samples, mem::size_of::<Iq16>()) as *mut Iq16;
        if raw_ptr.is_null() || win_ptr.is_null() || lte_ptr.is_null() {
            if !raw_ptr.is_null() { free(raw_ptr as *mut c_void); }
            if !win_ptr.is_null() { free(win_ptr as *mut c_void); }
            if !lte_ptr.is_null() { free(lte_ptr as *mut c_void); }
            printf(c"lte sib err: psram oom\n".as_ptr());
            return;
        }

        if openmac_sdr_set_freq(mhz) != 0 {
            printf(
                c"lte sib: warning - PLL may be out of window at %lu MHz\n".as_ptr(),
                mhz as c_ulong,
            );
        }

        let raw = slice::from_raw_parts_mut(raw_ptr, max_samples);
        let win = slice::from_raw_parts_mut(win_ptr, win_len);
        let lte = slice::from_raw_parts_mut(lte_ptr, max_samples);

        let mut overruns: u32 = 0;
        let rc = openmac_sdr_pingpong_capture_1p92m(raw_ptr, max_samples, ms, &mut overruns);
        let cap_done_us = bindings::esp_timer_get_time();
        if rc < 0 {
            printf(
                c"lte sib cap err: %s (rc=%ld overruns=%lu)\n".as_ptr(),
                pingpong_err_name(rc),
                rc as c_int,
                overruns as c_ulong,
            );
            free(raw_ptr as *mut c_void);
            free(win_ptr as *mut c_void);
            free(lte_ptr as *mut c_void);
            return;
        }
        let n = (rc as usize).min(max_samples);

        let is_tdd_band = (2300..=2400).contains(&mhz) || (2500..=2690).contains(&mhz);
        let scan_cfg = LteScanConfig {
            min_pss_corr_x10k: 2_000,
            min_sss_corr_x10k: 2_500,
            enable_fdd: !is_tdd_band,
            enable_tdd: true,
            ..LteScanConfig::default()
        };
        let mut best_peak = PssPeakSummary::default();
        let mut hit = None;
        let mut w_start = 0usize;
        let mut w_count = 0usize;
        let max_w = if is_tdd_band { 6usize } else { 10usize };
        while w_start + win_len <= n && w_count < max_w {
            bindings::vTaskDelay(1);
            for (j, dst) in win.iter_mut().enumerate() {
                let p = raw[w_start + j];
                *dst = IqSample { i: p[0], q: p[1], gain: 0 };
            }
            let scan_res = if is_tdd_band {
                scan_lte_1p92m_tdd_13bin(win, mhz, 0, &scan_cfg)
            } else {
                scan_lte_1p92m_detailed(win, mhz, 0, &scan_cfg)
            };
            if let Ok((obs, pk)) = scan_res {
                if pk.score_x10k > best_peak.score_x10k {
                    best_peak = pk;
                }
                if let Some(o) = obs {
                    hit = Some((o, w_start));
                    break;
                }
            }
            w_start += win_step;
            w_count += 1;
        }
        let Some((obs, obs_base)) = hit else {
            printf(
                c"lte sib: no cell @ %lu MHz (n=%lu best_pss=%u.%02u overruns=%lu)\n".as_ptr(),
                mhz as c_ulong,
                n as c_ulong,
                (best_peak.score_x10k / 100) as c_uint,
                (best_peak.score_x10k % 100) as c_uint,
                overruns as c_ulong,
            );
            free(raw_ptr as *mut c_void);
            free(win_ptr as *mut c_void);
            free(lte_ptr as *mut c_void);
            return;
        };

        for i in 0..n {
            let p = raw[i];
            lte[i] = Iq16::new(p[0], p[1]);
        }

        let is_tdd = obs.duplex == LteDuplex::Tdd;
        let mut decoded = None;
        let pss_global = obs_base + obs.pss_sample_idx;
        let anchor_off = if is_tdd { 2_204isize } else { 832isize };
        let base_mod = ((pss_global as isize) - anchor_off).rem_euclid(9_600) as usize;
        let mut sf_base = base_mod;
        'search: while sf_base + SUBFRAME_SAMPLES_1P92M <= n {
            for delta in [0isize, -1, 1, -2, 2, -3, 3] {
                let cand = (sf_base as isize) + delta;
                if cand < 0 { continue; }
                let off = cand as usize;
                if off + SUBFRAME_SAMPLES_1P92M > n { continue; }
                bindings::vTaskDelay(1);
                if let Ok(mut res) = decode_mib_from_stream(
                    &lte[off..off + SUBFRAME_SAMPLES_1P92M],
                    obs.pci,
                    obs.cfo_hz as f32,
                ) {
                    res.subframe0_offset = off;
                    decoded = Some(res);
                    break 'search;
                }
            }
            sf_base += 9_600;
        }

        let Some(mib_res) = decoded else {
            printf(
                c"lte sib: FAIL (MIB not decoded for pci=%u @ %lu MHz, overruns=%lu)\n".as_ptr(),
                obs.pci as c_uint,
                mhz as c_ulong,
                overruns as c_ulong,
            );
            free(raw_ptr as *mut c_void);
            free(win_ptr as *mut c_void);
            free(lte_ptr as *mut c_void);
            return;
        };

        let mib = mib_res.mib;
        let snr_x10 = (mib_res.snr_db * 10.0) as i32;
        printf(
            c"lte sib: MIB %lu MHz pci=%u dup=%s bw=%uPRB sfn=%u ports=%u snr=%d.%ddB sf0_off=%lu cfo=%ldHz\n"
                .as_ptr(),
            mhz as c_ulong,
            obs.pci as c_uint,
            if is_tdd { c"TDD".as_ptr() } else { c"FDD".as_ptr() },
            mib.dl_bw_prb as c_uint,
            mib.sfn() as c_uint,
            mib.num_ant_ports as c_uint,
            (snr_x10 / 10) as c_int,
            (snr_x10.unsigned_abs() % 10) as c_uint,
            mib_res.subframe0_offset as c_ulong,
            obs.cfo_hz as c_int,
        );

        if mib.dl_bw_prb > 50 {
            printf(
                c"lte sib: bw=%uPRB exceeds ESP32-S3 16 MS/s dump engine (PDCCH spans full BW; SIB decode unavailable on native hardware)\n"
                    .as_ptr(),
                mib.dl_bw_prb as c_uint,
            );
            free(raw_ptr as *mut c_void);
            free(win_ptr as *mut c_void);
            free(lte_ptr as *mut c_void);
            return;
        }

        if mib.num_ant_ports >= 4 {
            printf(c"lte sib: using 4-port SFBC-FSTD PCFICH/PDCCH/PDSCH decode\n".as_ptr());
        }

        if mib.dl_bw_prb == 6 {
            let mut last_err = LteError::NotFound;
            let mut any_ok = false;
            let mut tried = 0u32;
            let mut off = mib_res.subframe0_offset;
            let mut sf = 0u8;
            while off + SUBFRAME_SAMPLES_1P92M <= n && tried < 40 {
                if sf == 4 || sf == 5 {
                    bindings::vTaskDelay(1);
                    tried += 1;
                    match try_decode_sib_subframe(
                        &lte[off..off + SUBFRAME_SAMPLES_1P92M],
                        obs.pci,
                        sf,
                        obs.cfo_hz as f32,
                        6,
                        128,
                        &mib,
                        is_tdd,
                        true,
                        None,
                    ) {
                        Ok(_) => any_ok = true,
                        Err(e) => last_err = e,
                    }
                }
                off += SUBFRAME_SAMPLES_1P92M;
                sf = (sf + 1) % 10;
            }
            if !any_ok {
                printf(
                    c"lte sib: no SIB TB decoded across %lu 6PRB subframes (last_err=%s)\n"
                        .as_ptr(),
                    tried as c_ulong,
                    lte_err_name(last_err),
                );
            }
            free(raw_ptr as *mut c_void);
            free(win_ptr as *mut c_void);
            free(lte_ptr as *mut c_void);
            return;
        }

        let Some(n_fft) = fft_len_for_prb(mib.dl_bw_prb as usize) else {
            printf(
                c"lte sib: unsupported bw=%uPRB\n".as_ptr(),
                mib.dl_bw_prb as c_uint,
            );
            free(raw_ptr as *mut c_void);
            free(win_ptr as *mut c_void);
            free(lte_ptr as *mut c_void);
            return;
        };
        let target_fs = (n_fft as u32) * 15_000;
        printf(
            c"lte sib: bw=%uPRB fits 16 MS/s dump engine (need %lu.%02lu MS/s); firing up to 5 phase-staggered Bank 2 bursts across 20 ms SIB1 window\n"
                .as_ptr(),
            mib.dl_bw_prb as c_uint,
            (target_fs / 1_000_000) as c_ulong,
            ((target_fs % 1_000_000) / 10_000) as c_ulong,
        );

        let mut sib1_out = None;
        let mut sib2_out = None;
        let (ok_any, last_err) = decode_wideband_sib_staggered(
            obs.pci,
            obs.cfo_hz as f32,
            &mib,
            is_tdd,
            mib_res.subframe0_offset,
            n,
            cap_done_us,
            5,
            true,
            &mut sib1_out,
            &mut sib2_out,
        );
        if !ok_any {
            printf(
                c"lte sib: no SIB TB decoded across 5 staggered %uPRB bursts (last_err=%s)\n"
                    .as_ptr(),
                mib.dl_bw_prb as c_uint,
                lte_err_name(last_err),
            );
        }

        free(raw_ptr as *mut c_void);
        free(win_ptr as *mut c_void);
        free(lte_ptr as *mut c_void);
    }

    #[cfg(not(all(target_arch = "xtensa", openmac_target_esp32s3)))]
    #[inline(never)]
    unsafe fn cli_handle_lte_sib(_argc: usize, _argv: &[*mut c_char]) {
        printf(c"lte sib: ESP32-S3 target only\n".as_ptr());
    }

    // -----------------------------------------------------------------------
    // Band Scanner (`lte scan [band|all] [step_mhz]`)
    // -----------------------------------------------------------------------

    #[cfg(all(target_arch = "xtensa", openmac_target_esp32s3))]
    const MAX_SCAN_HITS: usize = 64;

    #[cfg(all(target_arch = "xtensa", openmac_target_esp32s3))]
    #[derive(Clone, Copy)]
    struct ScanHit {
        mhz: u32,
        band: u8,
        pci: u16,
        bw_prb: u8,
        ports: u8,
        sfn: u16,
        has_mib: bool,
        has_sib1: bool,
        plmn: PlmnId,
        tac: u16,
        cell_id: u32,
        snr_db_x10: i16,
    }

    #[cfg(all(target_arch = "xtensa", openmac_target_esp32s3))]
    struct ScanJob {
        ranges: &'static [ScanBandRange],
        single: Option<ScanBandRange>,
        step_override: u32,
        done: AtomicBool,
    }

    #[cfg(all(target_arch = "xtensa", openmac_target_esp32s3))]
    unsafe extern "C" fn lte_scan_task(arg: *mut c_void) {
        let job = &mut *(arg as *mut ScanJob);
        if let Some(one) = job.single {
            run_lte_scan_inner(core::slice::from_ref(&one), job.step_override);
        } else {
            run_lte_scan_inner(job.ranges, job.step_override);
        }
        job.done.store(true, Ordering::Release);
        bindings::vTaskDelete(ptr::null_mut());
    }

    #[cfg(all(target_arch = "xtensa", openmac_target_esp32s3))]
    #[inline(never)]
    unsafe fn run_lte_scan_inner(ranges: &[ScanBandRange], step_override: u32) {
        use openmac_lte::phy::{decode_mib_from_stream, SUBFRAME_SAMPLES_1P92M};
        use openmac_lte::Iq16;
        use openmac_sdr::lte_scan::{
            scan_lte_1p92m_detailed, scan_lte_1p92m_tdd_13bin, LteDuplex, LteScanConfig,
        };
        use openmac_sdr::runtime::{openmac_sdr_pingpong_capture_1p92m, openmac_sdr_set_freq};
        use openmac_sdr::IqSample;

        const SCAN_CAP_MS: u32 = 20;
        let max_samples = (SCAN_CAP_MS as usize) * SUBFRAME_SAMPLES_1P92M;
        let win_len = SUBFRAME_SAMPLES_1P92M;
        let win_step = SUBFRAME_SAMPLES_1P92M - 512;

        let raw_ptr = alloc_psram_only(max_samples, mem::size_of::<[i16; 2]>()) as *mut [i16; 2];
        let win_ptr = alloc_psram_only(win_len, mem::size_of::<IqSample>()) as *mut IqSample;
        let lte_ptr = alloc_psram_only(max_samples, mem::size_of::<Iq16>()) as *mut Iq16;
        let hits_ptr = alloc_psram_only(MAX_SCAN_HITS, mem::size_of::<ScanHit>()) as *mut ScanHit;
        if raw_ptr.is_null() || win_ptr.is_null() || lte_ptr.is_null() || hits_ptr.is_null() {
            if !raw_ptr.is_null() { free(raw_ptr as *mut c_void); }
            if !win_ptr.is_null() { free(win_ptr as *mut c_void); }
            if !lte_ptr.is_null() { free(lte_ptr as *mut c_void); }
            if !hits_ptr.is_null() { free(hits_ptr as *mut c_void); }
            printf(c"lte scan err: psram oom\n".as_ptr());
            return;
        }

        let raw = slice::from_raw_parts_mut(raw_ptr, max_samples);
        let win = slice::from_raw_parts_mut(win_ptr, win_len);
        let lte = slice::from_raw_parts_mut(lte_ptr, max_samples);
        let hits = slice::from_raw_parts_mut(hits_ptr, MAX_SCAN_HITS);
        let mut hit_count = 0usize;
        let mut freqs_checked = 0u32;

        let scan_cfg = LteScanConfig {
            min_pss_corr_x10k: 2_000,
            min_sss_corr_x10k: 2_500,
            ..LteScanConfig::default()
        };

        let t0_us = bindings::esp_timer_get_time();
        printf(c"lte scan: sweeping %lu band(s)...\n".as_ptr(), ranges.len() as c_ulong);

        for r in ranges {
            let step = if step_override > 0 {
                step_override
            } else {
                r.default_step_mhz
            };
            let mut mhz = r.dl_min_mhz;
            while mhz <= r.dl_max_mhz {
                bindings::vTaskDelay(1);
                freqs_checked += 1;
                if openmac_sdr_set_freq(mhz) != 0 {
                    mhz = mhz.saturating_add(step);
                    continue;
                }
                let mut overruns: u32 = 0;
                let rc =
                    openmac_sdr_pingpong_capture_1p92m(raw_ptr, max_samples, SCAN_CAP_MS, &mut overruns);
                let cap_done_us = bindings::esp_timer_get_time();
                if rc <= 0 {
                    mhz = mhz.saturating_add(step);
                    continue;
                }
                let n = (rc as usize).min(max_samples);

                let mut found = None;
                let mut w_start = 0usize;
                let mut w_count = 0usize;
                let tdd_cfg = LteScanConfig {
                    min_pss_corr_x10k: 2_000,
                    min_sss_corr_x10k: 2_500,
                    enable_fdd: !r.is_tdd,
                    enable_tdd: true,
                    ..scan_cfg
                };
                while w_start + win_len <= n && w_count < 10 {
                    bindings::vTaskDelay(1);
                    for (j, dst) in win.iter_mut().enumerate() {
                        let p = raw[w_start + j];
                        *dst = IqSample { i: p[0], q: p[1], gain: 0 };
                    }
                    let scan_res = if r.is_tdd {
                        scan_lte_1p92m_tdd_13bin(win, mhz, 0, &tdd_cfg)
                    } else {
                        scan_lte_1p92m_detailed(win, mhz, 0, &tdd_cfg)
                    };
                    if let Ok((Some(o), _pk)) = scan_res {
                        found = Some((o, w_start));
                        break;
                    }
                    w_start += win_step;
                    w_count += 1;
                }

                if let Some((obs, obs_base)) = found {
                    for i in 0..n {
                        let p = raw[i];
                        lte[i] = Iq16::new(p[0], p[1]);
                    }
                    let is_tdd = obs.duplex == LteDuplex::Tdd;
                    let mut mib_res = None;
                    let pss_global = obs_base + obs.pss_sample_idx;
                    let anchor_off = if is_tdd { 2_204isize } else { 832isize };
                    let base_mod = ((pss_global as isize) - anchor_off).rem_euclid(9_600) as usize;
                    let mut sf_base = base_mod;
                    'mib: while sf_base + SUBFRAME_SAMPLES_1P92M <= n {
                        for delta in [0isize, -1, 1, -2, 2] {
                            let cand = (sf_base as isize) + delta;
                            if cand < 0 { continue; }
                            let off = cand as usize;
                            if off + SUBFRAME_SAMPLES_1P92M > n { continue; }
                            bindings::vTaskDelay(1);
                            if let Ok(mut res) = decode_mib_from_stream(
                                &lte[off..off + SUBFRAME_SAMPLES_1P92M],
                                obs.pci,
                                obs.cfo_hz as f32,
                            ) {
                                res.subframe0_offset = off;
                                mib_res = Some(res);
                                break 'mib;
                            }
                        }
                        sf_base += 9_600;
                    }

                    let mut entry = ScanHit {
                        mhz,
                        band: r.band,
                        pci: obs.pci,
                        bw_prb: 0,
                        ports: 0,
                        sfn: 0,
                        has_mib: false,
                        has_sib1: false,
                        plmn: PlmnId::default(),
                        tac: 0,
                        cell_id: 0,
                        snr_db_x10: obs.snr_db_x10,
                    };

                    if let Some(mr) = mib_res {
                        let mib = mr.mib;
                        entry.has_mib = true;
                        entry.bw_prb = mib.dl_bw_prb;
                        entry.ports = mib.num_ant_ports;
                        entry.sfn = mib.sfn();
                        entry.snr_db_x10 = (mr.snr_db * 10.0) as i16;

                        if mib.dl_bw_prb == 6 {
                            let mut off = mr.subframe0_offset;
                            let mut sf = 0u8;
                            let mut tries = 0u32;
                            while off + SUBFRAME_SAMPLES_1P92M <= n && tries < 20 {
                                if sf == 5 {
                                    bindings::vTaskDelay(1);
                                    tries += 1;
                                    if let Ok(DecodedSib::Sib1(s1)) = try_decode_sib_subframe(
                                        &lte[off..off + SUBFRAME_SAMPLES_1P92M],
                                        obs.pci,
                                        sf,
                                        obs.cfo_hz as f32,
                                        6,
                                        128,
                                        &mib,
                                        is_tdd,
                                        false,
                                        None,
                                    ) {
                                        entry.has_sib1 = true;
                                        if s1.plmn_count > 0 {
                                            entry.plmn = s1.plmn_list[0].plmn;
                                        }
                                        entry.tac = s1.tac;
                                        entry.cell_id = s1.cell_id;
                                        if s1.freq_band_indicator > 0 {
                                            entry.band = s1.freq_band_indicator;
                                        }
                                        break;
                                    }
                                }
                                off += SUBFRAME_SAMPLES_1P92M;
                                sf = (sf + 1) % 10;
                            }
                        } else if mib.dl_bw_prb <= 50 {
                            let mut sib1_out = None;
                            let mut sib2_out = None;
                            let _ = decode_wideband_sib_staggered(
                                obs.pci,
                                obs.cfo_hz as f32,
                                &mib,
                                is_tdd,
                                mr.subframe0_offset,
                                n,
                                cap_done_us,
                                3,
                                false,
                                &mut sib1_out,
                                &mut sib2_out,
                            );
                            if let Some((s1, _, _)) = sib1_out {
                                entry.has_sib1 = true;
                                if s1.plmn_count > 0 {
                                    entry.plmn = s1.plmn_list[0].plmn;
                                }
                                entry.tac = s1.tac;
                                entry.cell_id = s1.cell_id;
                                if s1.freq_band_indicator > 0 {
                                    entry.band = s1.freq_band_indicator;
                                }
                            }
                        }
                    }

                    if hit_count < MAX_SCAN_HITS {
                        hits[hit_count] = entry;
                        hit_count += 1;
                    }
                }
                mhz = mhz.saturating_add(step);
            }
        }

        let dt_ms = (bindings::esp_timer_get_time().saturating_sub(t0_us) / 1000) as u32;
        printf(
            c"\nMHz  | Band | PCI | BW    | Ports | SFN  | PLMN / Carrier           | TAC    | CellID    | SNR\n"
                .as_ptr(),
        );
        printf(
            c"-----+------+-----+-------+-------+------+--------------------------+--------+-----------+--------\n"
                .as_ptr(),
        );
        for h in hits.iter().take(hit_count) {
            let mut plmn_c = [0u8; 64];
            let plmn_ptr = if h.has_sib1 {
                format_plmn_cstr(&h.plmn, &mut plmn_c);
                plmn_c.as_ptr() as *const c_char
            } else {
                c"-".as_ptr()
            };
            if h.has_sib1 {
                printf(
                    c"%4lu | B%-3u | %3u | %2uPRB | %5u | %4u | %-24s | 0x%04x | 0x%07lx | %d.%ddB\n"
                        .as_ptr(),
                    h.mhz as c_ulong,
                    h.band as c_uint,
                    h.pci as c_uint,
                    h.bw_prb as c_uint,
                    h.ports as c_uint,
                    h.sfn as c_uint,
                    plmn_ptr,
                    h.tac as c_uint,
                    h.cell_id as c_ulong,
                    (h.snr_db_x10 / 10) as c_int,
                    (h.snr_db_x10.unsigned_abs() % 10) as c_uint,
                );
            } else if h.has_mib {
                printf(
                    c"%4lu | B%-3u | %3u | %2uPRB | %5u | %4u | %-24s | -      | -         | %d.%ddB\n"
                        .as_ptr(),
                    h.mhz as c_ulong,
                    h.band as c_uint,
                    h.pci as c_uint,
                    h.bw_prb as c_uint,
                    h.ports as c_uint,
                    h.sfn as c_uint,
                    plmn_ptr,
                    (h.snr_db_x10 / 10) as c_int,
                    (h.snr_db_x10.unsigned_abs() % 10) as c_uint,
                );
            } else {
                printf(
                    c"%4lu | B%-3u | %3u | -     | -     | -    | %-24s | -      | -         | %d.%ddB\n"
                        .as_ptr(),
                    h.mhz as c_ulong,
                    h.band as c_uint,
                    h.pci as c_uint,
                    plmn_ptr,
                    (h.snr_db_x10 / 10) as c_int,
                    (h.snr_db_x10.unsigned_abs() % 10) as c_uint,
                );
            }
        }
        printf(
            c"lte scan: done (%lu hits across %lu frequencies in %lu ms)\n".as_ptr(),
            hit_count as c_ulong,
            freqs_checked as c_ulong,
            dt_ms as c_ulong,
        );

        free(raw_ptr as *mut c_void);
        free(win_ptr as *mut c_void);
        free(lte_ptr as *mut c_void);
        free(hits_ptr as *mut c_void);
    }

    #[cfg(all(target_arch = "xtensa", openmac_target_esp32s3))]
    #[inline(never)]
    unsafe fn cli_handle_lte_scan(argc: usize, argv: &[*mut c_char]) {
        let sel = if argc >= 3 { cstr_to_str(argv[2]) } else { "all" };
        let Some(ranges) = select_scan_bands(sel) else {
            printf(
                c"usage: lte scan [b40|b41|b38|b7|b1|b3|all] [step_mhz|freq_mhz]\n".as_ptr(),
            );
            return;
        };
        let (single, step_override) = if argc >= 4 {
            let v = atoi(argv[3]);
            if (1800..=2800).contains(&v) && ranges.len() == 1 {
                (
                    Some(ScanBandRange {
                        band: ranges[0].band,
                        dl_min_mhz: v as u32,
                        dl_max_mhz: v as u32,
                        default_step_mhz: 1,
                        is_tdd: ranges[0].is_tdd,
                    }),
                    1u32,
                )
            } else {
                (None, (v.clamp(1, 20)) as u32)
            }
        } else {
            (None, 0u32)
        };
        if S_SCAN_RUNNING.swap(true, Ordering::AcqRel) {
            printf(c"lte scan: already running\n".as_ptr());
            return;
        }
        let job_ptr = calloc(1, mem::size_of::<ScanJob>()) as *mut ScanJob;
        if job_ptr.is_null() {
            S_SCAN_RUNNING.store(false, Ordering::Release);
            printf(c"lte scan err: oom\n".as_ptr());
            return;
        }
        ptr::write(
            job_ptr,
            ScanJob {
                ranges,
                single,
                step_override,
                done: AtomicBool::new(false),
            },
        );
        let created = bindings::xTaskCreatePinnedToCore(
            Some(lte_scan_task),
            c"lte_scan".as_ptr(),
            SCAN_TASK_STACK,
            job_ptr as *mut c_void,
            4,
            ptr::null_mut(),
            1,
        );
        if created != bindings::APP_PD_PASS {
            let largest = heap_caps_get_largest_free_block(MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT);
            free(job_ptr as *mut c_void);
            S_SCAN_RUNNING.store(false, Ordering::Release);
            printf(
                c"lte scan err: task create failed (largest_int=%lu need=%lu)\n".as_ptr(),
                largest as c_ulong,
                SCAN_TASK_STACK as c_ulong,
            );
            return;
        }
        let mut waited_ms = 0u32;
        while !(*job_ptr).done.load(Ordering::Acquire) && waited_ms < 180_000 {
            bindings::vTaskDelay(pd_ms_to_ticks(20).max(1));
            waited_ms += 20;
        }
        if !(*job_ptr).done.load(Ordering::Acquire) {
            printf(
                c"lte scan err: timeout after %lu ms\n".as_ptr(),
                waited_ms as c_ulong,
            );
            return;
        }
        bindings::vTaskDelay(pd_ms_to_ticks(20).max(2));
        free(job_ptr as *mut c_void);
        S_SCAN_RUNNING.store(false, Ordering::Release);
    }

    #[cfg(not(all(target_arch = "xtensa", openmac_target_esp32s3)))]
    #[inline(never)]
    unsafe fn cli_handle_lte_scan(argc: usize, argv: &[*mut c_char]) {
        let sel = if argc >= 3 { cstr_to_str(argv[2]) } else { "all" };
        let _ = select_scan_bands(sel);
        printf(c"lte scan: ESP32-S3 target only\n".as_ptr());
    }

    // -----------------------------------------------------------------------
    // Real RF Attach (`lte attach <mhz> [apn]`)
    // -----------------------------------------------------------------------

    #[cfg(all(target_arch = "xtensa", openmac_target_esp32s3))]
    struct RfAttachJob {
        mhz: u32,
        ul_mhz: u32,
        band_num: u8,
        apn: [u8; 64],
        apn_len: u8,
        done: AtomicBool,
    }

    #[cfg(all(target_arch = "xtensa", openmac_target_esp32s3))]
    static S_ATTACH_CAPS_STACK: AtomicBool = AtomicBool::new(false);
    #[cfg(all(target_arch = "xtensa", openmac_target_esp32s3))]
    unsafe extern "C" fn lte_rf_attach_task(arg: *mut c_void) {
        let job = &mut *(arg as *mut RfAttachJob);
        run_lte_rf_attach_inner(
            job.mhz,
            job.ul_mhz,
            job.band_num,
            &job.apn[..job.apn_len as usize],
        );
        job.done.store(true, Ordering::Release);
        S_LTE_SESSION_RUNNING.store(false, Ordering::Release);
        if S_ATTACH_CAPS_STACK.load(Ordering::Acquire) {
            vTaskDeleteWithCaps(ptr::null_mut());
        } else {
            bindings::vTaskDelete(ptr::null_mut());
        }
    }

    #[cfg(all(target_arch = "xtensa", openmac_target_esp32s3))]
    #[inline(never)]
    unsafe fn run_lte_rf_attach_inner(mhz: u32, ul_mhz: u32, band_num: u8, apn_cli: &[u8]) {
        use openmac_lte::phy::{decode_mib_from_stream, SUBFRAME_SAMPLES_1P92M};
        use openmac_lte::stack::traits::MibInfo;
        use openmac_lte::Iq16;
        use openmac_sdr::lte_scan::{
            scan_lte_1p92m_detailed, scan_lte_1p92m_tdd_13bin, LteDuplex, LteScanConfig,
        };
        use openmac_sdr::runtime::{openmac_sdr_pingpong_capture_1p92m, openmac_sdr_set_freq};
        use openmac_sdr::IqSample;

        const ATTACH_CAP_MS: u32 = 40;
        let is_tdd_band = (2300..=2400).contains(&mhz) || (2500..=2690).contains(&mhz);
        let max_samples = (ATTACH_CAP_MS as usize) * SUBFRAME_SAMPLES_1P92M;
        let win_len = if is_tdd_band { 2_560 } else { SUBFRAME_SAMPLES_1P92M };
        let win_step = if is_tdd_band { 1_920 } else { SUBFRAME_SAMPLES_1P92M - 512 };

        let raw_ptr = alloc_psram_only(max_samples, mem::size_of::<[i16; 2]>()) as *mut [i16; 2];
        let win_ptr = alloc_psram_only(win_len, mem::size_of::<IqSample>()) as *mut IqSample;
        let lte_ptr = alloc_psram_only(max_samples, mem::size_of::<Iq16>()) as *mut Iq16;
        if raw_ptr.is_null() || win_ptr.is_null() || lte_ptr.is_null() {
            if !raw_ptr.is_null() { free(raw_ptr as *mut c_void); }
            if !win_ptr.is_null() { free(win_ptr as *mut c_void); }
            if !lte_ptr.is_null() { free(lte_ptr as *mut c_void); }
            printf(c"lte attach err: psram oom\n".as_ptr());
            return;
        }

        if openmac_sdr_set_freq(mhz) != 0 {
            printf(
                c"lte attach err: RFPLL out of window at %lu MHz\n".as_ptr(),
                mhz as c_ulong,
            );
            free(raw_ptr as *mut c_void);
            free(win_ptr as *mut c_void);
            free(lte_ptr as *mut c_void);
            return;
        }

        let raw = slice::from_raw_parts_mut(raw_ptr, max_samples);
        let win = slice::from_raw_parts_mut(win_ptr, win_len);
        let lte = slice::from_raw_parts_mut(lte_ptr, max_samples);

        let is_tdd_band = (2300..=2400).contains(&mhz) || (2500..=2690).contains(&mhz);
        let scan_cfg = LteScanConfig {
            min_pss_corr_x10k: 2_000,
            min_sss_corr_x10k: 2_500,
            enable_fdd: !is_tdd_band,
            enable_tdd: true,
            ..LteScanConfig::default()
        };

        let mut final_obs = None;
        let mut final_mib_res = None;
        let mut final_disarm_us: i64 = 0;
        let mut final_n: usize = 0;
        let mut sib1_out = None;
        let mut sib2_out = None;

        for _attempt in 0..6u8 {
            // Re-lock RX PBUS on every retry in case background Wi-Fi TX disturbed it.
            let _ = openmac_sdr_set_freq(mhz);
            let mut overruns: u32 = 0;
            let rc = openmac_sdr_pingpong_capture_1p92m(raw_ptr, max_samples, ATTACH_CAP_MS, &mut overruns);
            let cap_done_us = openmac_sdr::runtime::openmac_sdr_last_pingpong_disarm_us();
            if rc <= 0 {
                printf(
                    c"lte attach err: capture failed (%s, rc=%ld)\n".as_ptr(),
                    pingpong_err_name(rc),
                    rc as c_int,
                );
                continue;
            }
            let n = (rc as usize).min(max_samples);

            let mut hit = None;
            let mut w_start = 0usize;
            let mut w_count = 0usize;
            let max_w = if is_tdd_band { 6usize } else { 10usize };
            while w_start + win_len <= n && w_count < max_w {
                bindings::vTaskDelay(1);
                for (j, dst) in win.iter_mut().enumerate() {
                    let p = raw[w_start + j];
                    *dst = IqSample { i: p[0], q: p[1], gain: 0 };
                }
                let scan_res = if is_tdd_band {
                    scan_lte_1p92m_tdd_13bin(win, mhz, 0, &scan_cfg)
                } else {
                    scan_lte_1p92m_detailed(win, mhz, 0, &scan_cfg)
                };
                if let Ok((Some(o), _)) = scan_res {
                    hit = Some((o, w_start));
                    break;
                }
                w_start += win_step;
                w_count += 1;
            }
            let Some((obs, obs_base)) = hit else {
                continue;
            };
            for i in 0..n {
                let p = raw[i];
                lte[i] = Iq16::new(p[0], p[1]);
            }

            let is_tdd = obs.duplex == LteDuplex::Tdd;
            let mut decoded = None;
            let pss_global = obs_base + obs.pss_sample_idx;
            let anchor_off = if is_tdd { 2_204isize } else { 832isize };
            let base_mod = ((pss_global as isize) - anchor_off).rem_euclid(9_600) as usize;
            let mut sf_base = base_mod;
            'search: while sf_base + SUBFRAME_SAMPLES_1P92M <= n {
                for delta in [0isize, -1, 1, -2, 2, -3, 3] {
                    let cand = (sf_base as isize) + delta;
                    if cand < 0 { continue; }
                    let off = cand as usize;
                    if off + SUBFRAME_SAMPLES_1P92M > n { continue; }
                    bindings::vTaskDelay(1);
                    if let Ok(mut res) = decode_mib_from_stream(
                        &lte[off..off + SUBFRAME_SAMPLES_1P92M],
                        obs.pci,
                        obs.cfo_hz as f32,
                    ) {
                        res.subframe0_offset = off;
                        decoded = Some(res);
                        break 'search;
                    }
                }
                sf_base += 9_600;
            }
            let Some(mib_res) = decoded else {
                continue;
            };
            let mib = mib_res.mib;
            if mib.dl_bw_prb > 50 {
                final_obs = Some(obs);
                final_mib_res = Some(mib_res);
                final_disarm_us = cap_done_us;
                final_n = n;
                break;
            }

            if mib.dl_bw_prb == 6 {
                let mut off = mib_res.subframe0_offset;
                let mut sf = 0u8;
                let mut tries = 0u32;
                while off + SUBFRAME_SAMPLES_1P92M <= n && tries < 24 {
                    if sf == 4 || sf == 5 {
                        bindings::vTaskDelay(1);
                        tries += 1;
                        let mut raw_tb = ([0u8; 256], 0usize);
                        match try_decode_sib_subframe(
                            &lte[off..off + SUBFRAME_SAMPLES_1P92M],
                            obs.pci,
                            sf,
                            obs.cfo_hz as f32,
                            6,
                            128,
                            &mib,
                            is_tdd,
                            true,
                            Some(&mut raw_tb),
                        ) {
                            Ok(DecodedSib::Sib1(s1)) => sib1_out = Some((s1, raw_tb.0, raw_tb.1)),
                            Ok(DecodedSib::Sib2(s2)) => sib2_out = Some((s2, raw_tb.0, raw_tb.1)),
                            _ => {}
                        }
                        if sib1_out.is_some() && sib2_out.is_some() {
                            break;
                        }
                    }
                    off += SUBFRAME_SAMPLES_1P92M;
                    sf = (sf + 1) % 10;
                }
            } else {
                let _ = decode_wideband_sib_staggered(
                    obs.pci,
                    obs.cfo_hz as f32,
                    &mib,
                    is_tdd,
                    mib_res.subframe0_offset,
                    n,
                    cap_done_us,
                    5,
                    true,
                    &mut sib1_out,
                    &mut sib2_out,
                );
            }
            final_obs = Some(obs);
            final_mib_res = Some(mib_res);
            final_disarm_us = cap_done_us;
            final_n = n;
            if sib1_out.is_some() && sib2_out.is_some() {
                break;
            }
        }

        let Some(obs) = final_obs else {
            printf(
                c"lte attach err: no LTE cell detected @ %lu MHz (B%u)\n".as_ptr(),
                mhz as c_ulong,
                band_num as c_uint,
            );
            free(raw_ptr as *mut c_void);
            free(win_ptr as *mut c_void);
            free(lte_ptr as *mut c_void);
            return;
        };
        let is_tdd = obs.duplex == LteDuplex::Tdd;
        let Some(mib_res) = final_mib_res else {
            printf(
                c"lte attach err: MIB decode failed for pci=%u @ %lu MHz\n".as_ptr(),
                obs.pci as c_uint,
                mhz as c_ulong,
            );
            free(raw_ptr as *mut c_void);
            free(win_ptr as *mut c_void);
            free(lte_ptr as *mut c_void);
            return;
        };
        let mib = mib_res.mib;
        if mib.dl_bw_prb > 50 {
            printf(
                c"lte attach err: cell pci=%u bw=%uPRB exceeds 16 MS/s dump engine (cannot decode SIB1/SIB2)\n"
                    .as_ptr(),
                obs.pci as c_uint,
                mib.dl_bw_prb as c_uint,
            );
            free(raw_ptr as *mut c_void);
            free(win_ptr as *mut c_void);
            free(lte_ptr as *mut c_void);
            return;
        }

        free(raw_ptr as *mut c_void);
        free(win_ptr as *mut c_void);
        free(lte_ptr as *mut c_void);

        let Some((sib1, sib1_bytes, sib1_len)) = sib1_out else {
            printf(
                c"lte attach err: SIB1 not decoded for pci=%u @ %lu MHz (cannot select cell)\n"
                    .as_ptr(),
                obs.pci as c_uint,
                mhz as c_ulong,
            );
            return;
        };

        let mut plmn_c = [0u8; 64];
        let cell_plmn = if sib1.plmn_count > 0 {
            format_plmn_cstr(&sib1.plmn_list[0].plmn, &mut plmn_c);
            sib1.plmn_list[0].plmn
        } else {
            plmn_c[0] = b'-';
            plmn_c[1] = 0;
            PlmnId::default()
        };

        printf(
            c"lte attach: cell %lu MHz pci=%u plmn=%s tac=0x%04x cell_id=0x%07lx band=B%u barred=%d\n"
                .as_ptr(),
            mhz as c_ulong,
            obs.pci as c_uint,
            plmn_c.as_ptr() as *const c_char,
            sib1.tac as c_uint,
            sib1.cell_id as c_ulong,
            sib1.freq_band_indicator as c_uint,
            if sib1.cell_barred { 1 } else { 0 } as c_int,
        );
        if sib1.cell_barred {
            printf(c"lte attach err: cell is barred (refusing attach)\n".as_ptr());
            return;
        }
        let Some((sib2, sib2_bytes, sib2_len)) = sib2_out else {
            printf(
                c"lte attach err: SIB2 not decoded for pci=%u (PRACH config unavailable)\n"
                    .as_ptr(),
                obs.pci as c_uint,
            );
            return;
        };

        // Initialise LteUe in PSRAM and perform real cell selection.
        let ue_ptr = alloc_psram_or_heap(1, mem::size_of::<LteUe>()) as *mut LteUe;
        if ue_ptr.is_null() {
            printf(c"lte attach err: psram oom for LteUe\n".as_ptr());
            return;
        }
        let apn_bytes: &[u8] = if !apn_cli.is_empty() {
            apn_cli
        } else if let Some(ref p) = *S_SIM_PROFILE.get() {
            if !p.apn_str().is_empty() {
                p.apn_str().as_bytes()
            } else {
                b"internet"
            }
        } else {
            b"internet"
        };
        let Ok(ue_cfg) = UeConfig::default().with_apn(apn_bytes) else {
            free(ue_ptr as *mut c_void);
            printf(c"lte attach err: invalid APN\n".as_ptr());
            return;
        };
        LteUe::init_in_place(ue_ptr, ue_cfg);
        let ue = &mut *ue_ptr;
        let mib_info = MibInfo {
            dl_bw_prb: mib.dl_bw_prb,
            sfn: mib.sfn(),
            num_ant_ports: mib.num_ant_ports,
        };
        if let Err(e) = ue.select_cell(mib_info, &sib1_bytes[..sib1_len], &sib2_bytes[..sib2_len]) {
            printf(
                c"lte attach err: select_cell failed (%s)\n".as_ptr(),
                lte_err_name(e),
            );
            ptr::drop_in_place(ue_ptr);
            free(ue_ptr as *mut c_void);
            return;
        }

        #[cfg(feature = "tx-lab")]
        {
            use openmac_lte::phy::{sin_cos_f32, Complex32};
            use openmac_lte::ul::prach::PrachFormat;
            use openmac_sdr::runtime::{
                openmac_sdr_tx_iq_burst, openmac_sdr_tx_status, openmac_sdr_tx_stream_5m_2bank,
            };
            use openmac_sdr::tx_lab::{
                reserved_tx_bank_count, resample_1p92m_to_5m_packed_q, tx_stats, TDD_TX_INVERT_Q,
                TX_SAMPLES_MAX,
            };

            openmac_sdr_tx_status();

            // Select Format 0 on TDD (matches SIB2 prach_cfg=0 via 2-bank 5 MS/s streaming)
            // or when >= 3 banks are reserved; otherwise Format 4 (single-bank short preamble).
            let tx_banks = reserved_tx_bank_count();
            let prach_fmt = if is_tdd || tx_banks >= 3 {
                PrachFormat::Format0
            } else {
                PrachFormat::Format4
            };
            let dft_len = prach_fmt.fft_len_1p92m();
            let total_len = prach_fmt.total_samples_1p92m();
            let n_zc = prach_fmt.n_zc();

            let zc_ptr = alloc_psram_only(n_zc, mem::size_of::<Complex32>()) as *mut Complex32;
            let fw_ptr = alloc_psram_only(dft_len, mem::size_of::<Complex32>()) as *mut Complex32;
            let dw_ptr = alloc_psram_only(dft_len, mem::size_of::<Complex32>()) as *mut Complex32;
            let so_ptr = alloc_psram_only(dft_len, mem::size_of::<Complex32>()) as *mut Complex32;
            let pc_ptr = alloc_psram_only(total_len, mem::size_of::<Complex32>()) as *mut Complex32;
            let iq_ptr = alloc_psram_only(total_len, mem::size_of::<[i16; 2]>()) as *mut [i16; 2];
            let pv_ptr = alloc_psram_only(512, mem::size_of::<openmac_sdr::IqSample>())
                as *mut openmac_sdr::IqSample;

            let oom = zc_ptr.is_null()
                || fw_ptr.is_null()
                || dw_ptr.is_null()
                || so_ptr.is_null()
                || pc_ptr.is_null()
                || iq_ptr.is_null()
                || pv_ptr.is_null();
            if oom {
                if !zc_ptr.is_null() { free(zc_ptr as *mut c_void); }
                if !fw_ptr.is_null() { free(fw_ptr as *mut c_void); }
                if !dw_ptr.is_null() { free(dw_ptr as *mut c_void); }
                if !so_ptr.is_null() { free(so_ptr as *mut c_void); }
                if !pc_ptr.is_null() { free(pc_ptr as *mut c_void); }
                if !iq_ptr.is_null() { free(iq_ptr as *mut c_void); }
                if !pv_ptr.is_null() { free(pv_ptr as *mut c_void); }
                printf(c"lte attach err: psram oom for PRACH synthesis\n".as_ptr());
                ptr::drop_in_place(ue_ptr);
                free(ue_ptr as *mut c_void);
                return;
            }

            let ul_bw = if sib2.ul_bw_prb >= 6 {
                sib2.ul_bw_prb as usize
            } else {
                mib.dl_bw_prb as usize
            };
            let preamble_id: u8 = 7;
            let synth = super::synthesize_prach_dac10(
                &sib2,
                ul_bw,
                prach_fmt,
                preamble_id,
                slice::from_raw_parts_mut(zc_ptr, n_zc),
                slice::from_raw_parts_mut(fw_ptr, dft_len),
                slice::from_raw_parts_mut(dw_ptr, dft_len),
                slice::from_raw_parts_mut(so_ptr, dft_len),
                slice::from_raw_parts_mut(pc_ptr, total_len),
                slice::from_raw_parts_mut(iq_ptr, total_len),
                slice::from_raw_parts_mut(pv_ptr, 512),
            );

            free(zc_ptr as *mut c_void);
            free(fw_ptr as *mut c_void);
            free(dw_ptr as *mut c_void);
            free(so_ptr as *mut c_void);
            free(pc_ptr as *mut c_void);
            free(pv_ptr as *mut c_void);

            let (n_iq, _packed_preview) = match synth {
                Ok(v) => v,
                Err(e) => {
                    free(iq_ptr as *mut c_void);
                    printf(
                        c"lte attach err: PRACH synthesis failed (%s)\n".as_ptr(),
                        lte_err_name(e),
                    );
                    ptr::drop_in_place(ue_ptr);
                    free(ue_ptr as *mut c_void);
                    return;
                }
            };

            // Apply CFO pre-correction (+obs.cfo_hz) so UE UL lands near 0 Hz at eNodeB RX.
            let cfo_hz = obs.cfo_hz as f32;
            let iq_slice = slice::from_raw_parts_mut(iq_ptr, n_iq);
            if openmac_lte::phy::abs_f32(cfo_hz) >= 1.0 {
                let phase_step = core::f32::consts::TAU * cfo_hz / 1_920_000.0;
                for (k, s) in iq_slice.iter_mut().enumerate() {
                    let (sn, cs) = sin_cos_f32(phase_step * (k as f32));
                    let xi = s[0] as f32;
                    let xq = s[1] as f32;
                    s[0] = (xi * cs - xq * sn).clamp(-420.0, 420.0) as i16;
                    s[1] = (xi * sn + xq * cs).clamp(-420.0, 420.0) as i16;
                }
            }

            // `openmac_sdr_tx_stream_5m_2bank` / `tx_iq_burst` enforce `validate_tx_permit`.
            let stats_before = tx_stats().snapshot();
            let (tx_rc, tx_len, tx_slices) = if is_tdd && tx_banks >= 2 {
                let w_cap = (n_iq * 250) / 96 + 64;
                let in_p = alloc_psram_only(n_iq, mem::size_of::<(i16, i16)>()) as *mut (i16, i16);
                let w_p = alloc_psram_only(w_cap, mem::size_of::<u32>()) as *mut u32;
                if in_p.is_null() || w_p.is_null() {
                    if !in_p.is_null() { free(in_p as *mut c_void); }
                    if !w_p.is_null() { free(w_p as *mut c_void); }
                    free(iq_ptr as *mut c_void);
                    printf(c"lte attach err: psram oom for 5M PRACH stream\n".as_ptr());
                    ptr::drop_in_place(ue_ptr);
                    free(ue_ptr as *mut c_void);
                    return;
                }
                let in_pairs = slice::from_raw_parts_mut(in_p, n_iq);
                for (dst, src) in in_pairs.iter_mut().zip(iq_slice.iter()) {
                    *dst = (src[0], src[1]);
                }
                let words = slice::from_raw_parts_mut(w_p, w_cap);
                let res = resample_1p92m_to_5m_packed_q(in_pairs, 32_768, TDD_TX_INVERT_Q, words);
                let rc = match res {
                    Ok(nw) => {
                        // Synchronise PRACH Format 0 TX to eNodeB's even-SFN SF 3 (+3,000 us after SF 0).
                        // Fire up to 3 bursts spaced +20,000 us apart (210 us pre-roll lead).
                        let t_sf0_us = final_disarm_us
                            - (((final_n.saturating_sub(mib_res.subframe0_offset)) as i64 * 1_000)
                                / 1_920);
                        let first_even_sf3_us = t_sf0_us
                            + if (mib.sfn() & 1) == 0 {
                                3_000
                            } else {
                                13_000
                            };
                        let mut last_rc = -1;
                        let mut target_us = first_even_sf3_us - 210;
                        let now_us = bindings::esp_timer_get_time();
                        if target_us <= now_us + 2_000 {
                            let step = ((now_us + 2_000 - target_us) + 19_999) / 20_000;
                            target_us += step * 20_000;
                        }
                        for _shot in 0..3u8 {
                            let cur = bindings::esp_timer_get_time();
                            if target_us > cur + 1_500 {
                                let ms = ((target_us - cur - 1_500) / 1_000) as u32;
                                if ms > 0 {
                                    bindings::vTaskDelay(ms);
                                }
                            }
                            while bindings::esp_timer_get_time() < target_us {}
                            last_rc = openmac_sdr_tx_stream_5m_2bank(ul_mhz, w_p, nw, 0);
                            if last_rc < 0 {
                                break;
                            }
                            target_us += 20_000;
                        }
                        last_rc
                    }
                    Err(_) => -3,
                };
                free(in_p as *mut c_void);
                free(w_p as *mut c_void);
                (rc, n_iq, rc.max(0) as u32)
            } else {
                let max_in_for_banks =
                    (tx_banks.saturating_mul(TX_SAMPLES_MAX).saturating_sub(4) * 192) / 4_000;
                let tx_len = n_iq.min(max_in_for_banks);
                let rc = openmac_sdr_tx_iq_burst(
                    ul_mhz,
                    iq_ptr as *const [i16; 2],
                    tx_len,
                    1_920_000,
                    420,
                    0,
                    1, // 40 MS/s DAC playback
                    TDD_TX_INVERT_Q,
                );
                (rc, tx_len, 0u32)
            };
            free(iq_ptr as *mut c_void);

            if tx_rc < 0 || (!is_tdd && tx_rc != 0) {
                let stats_after = tx_stats().snapshot();
                if stats_after.permit_denials > stats_before.permit_denials {
                    printf(
                        c"lte attach err: TxForbidden — run 'sdr tx permit 1 1 1 1 0' first (zero RF emitted)\n"
                            .as_ptr(),
                    );
                } else if stats_after.bank_denials > stats_before.bank_denials {
                    printf(
                        c"lte attach err: BankUnavailable — rebuild with reserve-all-banks\n"
                            .as_ptr(),
                    );
                } else if stats_after.pll_unlock_denials > stats_before.pll_unlock_denials {
                    printf(
                        c"lte attach err: PllOutOfWindow at UL %lu MHz\n".as_ptr(),
                        ul_mhz as c_ulong,
                    );
                } else {
                    printf(
                        c"lte attach err: PRACH TX failed (rc=%ld banks=%lu)\n".as_ptr(),
                        tx_rc as c_int,
                        tx_banks as c_ulong,
                    );
                }
                ptr::drop_in_place(ue_ptr);
                free(ue_ptr as *mut c_void);
                return;
            }

            with_session(|s| {
                s.prach_tx_count = s.prach_tx_count.saturating_add(1);
                s.freq_mhz = mhz;
                s.band = band_num;
                s.pci = obs.pci;
                s.plmn = Some(cell_plmn);
                s.tac = sib1.tac;
                s.cell_id = sib1.cell_id;
            });

            printf(
                c"lte attach: PRACH fmt=%u preamble=%u sent @ %lu MHz (%lu samples @ 1.92 MS/s, cfo_corr=%+ldHz, slices=%lu); monitoring RAR window on %lu MHz...\n"
                    .as_ptr(),
                if prach_fmt == PrachFormat::Format0 { 0 } else { 4 } as c_uint,
                preamble_id as c_uint,
                ul_mhz as c_ulong,
                tx_len as c_ulong,
                obs.cfo_hz as c_int,
                tx_slices as c_ulong,
                mhz as c_ulong,
            );

            // Retune back to DL if FDD and monitor RA response window honestly.
            if ul_mhz != mhz {
                let _ = openmac_sdr_set_freq(mhz);
            }
            // Wait one RA response window (~10 ms); if a live bearer becomes attached,
            // bring `lte0` UP and mark session `Attached`.
            bindings::vTaskDelay(pd_ms_to_ticks(10).max(1));
            if let Some(bearer) = ue.bearer() {
                if crate::lte_netif::device::lte_netif_attach_bearer(bearer) == bindings::APP_ESP_OK
                {
                    with_session(|s| {
                        s.mode = LteSessionMode::Attached;
                        s.bearer = Some(bearer);
                    });
                }
            } else {
                // Honest RF boundary: never fabricate a RAR or EPS bearer when no live eNodeB responds.
                printf(
                    c"lte attach: no RAR received in RA response window (cell=%s pci=%u; lte0 remains down — use 'lte loopback netif' for local lte0 ping test)\n"
                        .as_ptr(),
                    plmn_c.as_ptr() as *const c_char,
                    obs.pci as c_uint,
                );
            }
        }

        #[cfg(not(feature = "tx-lab"))]
        {
            let _ = (ul_mhz, cell_plmn, sib2);
            printf(
                c"lte attach: RX-only build (tx-lab disabled); selected cell %s pci=%u, PRACH TX not compiled — rebuild with --features tx-lab or run 'lte loopback netif'\n"
                    .as_ptr(),
                plmn_c.as_ptr() as *const c_char,
                obs.pci as c_uint,
            );
        }

        ptr::drop_in_place(ue_ptr);
        free(ue_ptr as *mut c_void);
    }

    #[inline(never)]
    unsafe fn cli_handle_lte_attach(argc: usize, argv: &[*mut c_char]) {
        if argc < 3 {
            printf(c"usage: lte attach <mhz|loopback> [apn]\n".as_ptr());
            return;
        }
        let apn_opt = if argc >= 4 {
            Some(argv[3] as *const c_char)
        } else {
            None
        };
        if strcmp(argv[2], c"loopback".as_ptr()) == 0 {
            start_loopback_netif_session(apn_opt);
            return;
        }

        if S_LTE_SESSION_RUNNING.load(Ordering::Acquire) {
            printf(c"lte attach err: session already active (run 'lte detach' first)\n".as_ptr());
            return;
        }
        if (*S_SIM_PROFILE.get()).is_none() {
            printf(c"lte attach err: no SIM profile loaded — run 'lte sim load ...'\n".as_ptr());
            return;
        }

        let mhz = atoi(argv[2]).max(0) as u32;
        let (band_num, ul_mhz) = match check_attach_band_support(mhz) {
            AttachBandCheck::SupportedTdd(b) => (b.band, mhz),
            AttachBandCheck::HalfDuplexFdd(b) => {
                printf(
                    c"lte attach warn: B%u FDD requires %u MHz DL/UL retune without external duplexer (half-duplex experimental)\n"
                        .as_ptr(),
                    b.band as c_uint,
                    b.retune_delta_mhz as c_uint,
                );
                (b.band, mhz.saturating_sub(b.retune_delta_mhz as u32))
            }
            AttachBandCheck::UnsupportedUl(b) => {
                printf(
                    c"lte attach err: B%u (%lu MHz) UL (%u..%u MHz) unsupported on native ESP32-S3 RFPLL (RX-only band)\n"
                        .as_ptr(),
                    b.band as c_uint,
                    mhz as c_ulong,
                    b.ul_low_mhz as c_uint,
                    b.ul_high_mhz as c_uint,
                );
                return;
            }
            AttachBandCheck::UnknownBand => {
                printf(
                    c"lte attach err: %lu MHz outside known ESP32-S3 LTE bands (see 'lte bands')\n"
                        .as_ptr(),
                    mhz as c_ulong,
                );
                return;
            }
        };

        #[cfg(all(target_arch = "xtensa", openmac_target_esp32s3))]
        {
            if S_LTE_SESSION_RUNNING.swap(true, Ordering::AcqRel) {
                printf(c"lte attach err: session already active\n".as_ptr());
                return;
            }
            let job_ptr = calloc(1, mem::size_of::<RfAttachJob>()) as *mut RfAttachJob;
            if job_ptr.is_null() {
                S_LTE_SESSION_RUNNING.store(false, Ordering::Release);
                printf(c"lte attach err: oom\n".as_ptr());
                return;
            }
            ptr::write(
                job_ptr,
                RfAttachJob {
                    mhz,
                    ul_mhz,
                    band_num,
                    apn: [0u8; 64],
                    apn_len: 0,
                    done: AtomicBool::new(false),
                },
            );
            let job = &mut *job_ptr;
            if let Some(apn_ptr) = apn_opt {
                let s = cstr_to_str(apn_ptr).as_bytes();
                let n = s.len().min(job.apn.len());
                job.apn[..n].copy_from_slice(&s[..n]);
                job.apn_len = n as u8;
            }

            S_ATTACH_CAPS_STACK.store(false, Ordering::Release);
            let mut created = bindings::xTaskCreatePinnedToCore(
                Some(lte_rf_attach_task),
                c"lte_attach".as_ptr(),
                ATTACH_TASK_STACK,
                job_ptr as *mut c_void,
                4,
                ptr::null_mut(),
                1,
            );
            if created != bindings::APP_PD_PASS {
                S_ATTACH_CAPS_STACK.store(true, Ordering::Release);
                created = xTaskCreatePinnedToCoreWithCaps(
                    Some(lte_rf_attach_task),
                    c"lte_attach".as_ptr(),
                    32_768,
                    job_ptr as *mut c_void,
                    4,
                    ptr::null_mut(),
                    1,
                    MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT,
                );
            }
            if created != bindings::APP_PD_PASS {
                let largest =
                    heap_caps_get_largest_free_block(MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT);
                free(job_ptr as *mut c_void);
                S_LTE_SESSION_RUNNING.store(false, Ordering::Release);
                printf(
                    c"lte attach err: task create failed (largest_int=%lu need=%lu)\n".as_ptr(),
                    largest as c_ulong,
                    ATTACH_TASK_STACK as c_ulong,
                );
                return;
            }
            let mut waited_ms = 0u32;
            while !(*job_ptr).done.load(Ordering::Acquire) && waited_ms < 45_000 {
                bindings::vTaskDelay(pd_ms_to_ticks(10).max(1));
                waited_ms += 10;
            }
            if !(*job_ptr).done.load(Ordering::Acquire) {
                printf(
                    c"lte attach err: timeout after %lu ms\n".as_ptr(),
                    waited_ms as c_ulong,
                );
                return;
            }
            bindings::vTaskDelay(pd_ms_to_ticks(20).max(2));
            free(job_ptr as *mut c_void);
        }

        #[cfg(not(all(target_arch = "xtensa", openmac_target_esp32s3)))]
        {
            let _ = (band_num, ul_mhz, apn_opt);
            printf(
                c"lte attach: RF attach is ESP32-S3 target only (use 'lte attach loopback')\n"
                    .as_ptr(),
            );
        }
    }

    #[inline(never)]
    pub unsafe fn cli_handle_lte(argc: usize, argv: &[*mut c_char]) {
        if argc < 2 || strcmp(argv[1], c"status".as_ptr()) == 0 {
            cli_handle_lte_status();
        } else if strcmp(argv[1], c"bands".as_ptr()) == 0 {
            cli_handle_lte_bands();
        } else if strcmp(argv[1], c"netif".as_ptr()) == 0 {
            let mut argv8 = [ptr::null_mut(); 8];
            let n = argc.min(8);
            argv8[..n].copy_from_slice(&argv[..n]);
            crate::lte_netif::device::cli_handle_lte_netif(n, &argv8);
        } else if strcmp(argv[1], c"sim".as_ptr()) == 0 {
            cli_handle_lte_sim(argc, argv);
        } else if strcmp(argv[1], c"scan".as_ptr()) == 0 {
            cli_handle_lte_scan(argc, argv);
        } else if strcmp(argv[1], c"mib".as_ptr()) == 0 {
            cli_handle_lte_mib(argc, argv);
        } else if strcmp(argv[1], c"sib".as_ptr()) == 0 {
            cli_handle_lte_sib(argc, argv);
        } else if strcmp(argv[1], c"attach".as_ptr()) == 0 {
            cli_handle_lte_attach(argc, argv);
        } else if strcmp(argv[1], c"detach".as_ptr()) == 0 {
            cli_handle_lte_detach();
        } else if strcmp(argv[1], c"ping".as_ptr()) == 0 {
            if argc < 3 {
                printf(c"usage: lte ping <dst_ip> [count]\n".as_ptr());
                return;
            }
            if !crate::lte_netif::device::lte_netif_has_bearer() {
                printf(c"lte ping err: lte0 bearer is down (attach first)\n".as_ptr());
                return;
            }
            let ip_len = strlen(argv[2]);
            let ip_str = slice::from_raw_parts(argv[2] as *const u8, ip_len);
            let mut octets = [0u8; 4];
            let mut oi = 0usize;
            let mut valid = true;
            if let Ok(s) = core::str::from_utf8(ip_str) {
                for part in s.split('.') {
                    if oi >= 4 {
                        valid = false;
                        break;
                    }
                    match part.parse::<u8>() {
                        Ok(v) => octets[oi] = v,
                        Err(_) => {
                            valid = false;
                            break;
                        }
                    }
                    oi += 1;
                }
            } else {
                valid = false;
            }
            if !valid || oi != 4 {
                printf(c"lte ping err: invalid IPv4 address\n".as_ptr());
                return;
            }
            let count = if argc >= 4 {
                let cs = slice::from_raw_parts(argv[3] as *const u8, strlen(argv[3]));
                core::str::from_utf8(cs)
                    .ok()
                    .and_then(|s| s.parse::<u32>().ok())
                    .unwrap_or(4)
                    .clamp(1, 20)
            } else {
                4
            };
            printf(
                c"lte ping: dst=%u.%u.%u.%u count=%lu bearer=UP (ICMP echo waits on live RF attach RAR)\n"
                    .as_ptr(),
                octets[0] as c_uint,
                octets[1] as c_uint,
                octets[2] as c_uint,
                octets[3] as c_uint,
                count as c_ulong,
            );
        } else if strcmp(argv[1], c"bench".as_ptr()) == 0 {
            if argc < 3 {
                printf(c"usage: lte bench capture16m <mhz> [count] | rx-hops [windows]\n".as_ptr());
                return;
            }
            if strcmp(argv[2], c"capture16m".as_ptr()) == 0 {
                if argc < 4 {
                    printf(c"usage: lte bench capture16m <mhz> [count]\n".as_ptr());
                    return;
                }
                use openmac_sdr::runtime::{openmac_sdr_capture_and_report, openmac_sdr_set_freq};
                let parse_arg = |p: *const c_char| -> Option<u32> {
                    let s = slice::from_raw_parts(p as *const u8, strlen(p));
                    core::str::from_utf8(s).ok()?.parse::<u32>().ok()
                };
                let mhz = parse_arg(argv[3]).unwrap_or(2350);
                let count = if argc >= 5 {
                    parse_arg(argv[4]).unwrap_or(1024) as usize
                } else {
                    1024
                };
                if openmac_sdr_set_freq(mhz) != 0 {
                    printf(c"lte bench capture16m err: set_freq %lu failed\n".as_ptr(), mhz as c_ulong);
                    return;
                }
                let rc = openmac_sdr_capture_and_report(count, 6, true);
                printf(
                    c"lte bench capture16m: mhz=%lu rate=16M count=%lu rc=%d\n".as_ptr(),
                    mhz as c_ulong,
                    count as c_ulong,
                    rc as c_int,
                );
            } else if strcmp(argv[2], c"rx-hops".as_ptr()) == 0 {
                use openmac_sdr::runtime::openmac_sdr_pingpong_capture_1p92m;
                let parse_arg = |p: *const c_char| -> Option<u32> {
                    let s = slice::from_raw_parts(p as *const u8, strlen(p));
                    core::str::from_utf8(s).ok()?.parse::<u32>().ok()
                };
                let windows = if argc >= 4 {
                    parse_arg(argv[3]).unwrap_or(1000).clamp(1, 5000)
                } else {
                    1000
                };
                let max_samples = 3_840usize; // 2 ms @ 1.92 MS/s
                let raw_ptr = alloc_psram_only(max_samples, core::mem::size_of::<[i16; 2]>())
                    as *mut [i16; 2];
                if raw_ptr.is_null() {
                    printf(c"lte bench rx-hops err: PSRAM alloc failed\n".as_ptr());
                    return;
                }
                let mut ok = 0u32;
                let mut err = 0u32;
                let mut total_overruns = 0u32;
                for _ in 0..windows {
                    let mut ov = 0u32;
                    let rc = openmac_sdr_pingpong_capture_1p92m(raw_ptr, max_samples, 2, &mut ov);
                    if rc >= 0 {
                        ok += 1;
                    } else {
                        err += 1;
                    }
                    total_overruns = total_overruns.saturating_add(ov);
                }
                free(raw_ptr as *mut c_void);
                printf(
                    c"lte bench rx-hops: windows=%lu ok=%lu err=%lu overruns=%lu\n".as_ptr(),
                    windows as c_ulong,
                    ok as c_ulong,
                    err as c_ulong,
                    total_overruns as c_ulong,
                );
            } else {
                printf(c"usage: lte bench capture16m <mhz> [count] | rx-hops [windows]\n".as_ptr());
            }
        } else if strcmp(argv[1], c"loopback".as_ptr()) == 0 {
            cli_handle_lte_loopback(argc, argv);
        } else {
            printf(
                c"usage: lte scan [band|all] | mib <mhz> [ms] | sib <mhz> [ms] | attach <mhz|loopback> [apn] | detach | ping <dst_ip> [count] | bench capture16m|rx-hops | loopback [netif] | status | bands | netif status|init | sim status|save|load [kv]|provision <imsi> [apn]|clear\n"
                    .as_ptr(),
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_icmp_echo_request(
        src: [u8; 4],
        dst: [u8; 4],
        ident: u16,
        seq: u16,
        payload: &[u8],
    ) -> Vec<u8> {
        let total = 20 + 8 + payload.len();
        let mut pkt = vec![0u8; total];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&(total as u16).to_be_bytes());
        pkt[8] = 64;
        pkt[9] = IP_PROTO_ICMP;
        pkt[12..16].copy_from_slice(&src);
        pkt[16..20].copy_from_slice(&dst);
        let ip_csum = ipv4_checksum(&pkt[..20]);
        pkt[10..12].copy_from_slice(&ip_csum.to_be_bytes());

        pkt[20] = ICMP_TYPE_ECHO_REQUEST;
        pkt[21] = 0;
        pkt[24..26].copy_from_slice(&ident.to_be_bytes());
        pkt[26..28].copy_from_slice(&seq.to_be_bytes());
        pkt[28..].copy_from_slice(payload);
        let icmp_csum = ipv4_checksum(&pkt[20..]);
        pkt[22..24].copy_from_slice(&icmp_csum.to_be_bytes());
        pkt
    }

    #[test]
    fn plmn_carrier_label_formatting() {
        let telstra = PlmnId::new([5, 0, 5], [0, 1, 0], 2);
        let mut buf = [0u8; 64];
        let n = format_plmn_cstr(&telstra, &mut buf);
        assert_eq!(&buf[..n], b"505-01 (Telstra, AU)");
        assert_eq!(buf[n], 0);

        let sim_plmn = SimPlmn::parse("505-02").unwrap();
        let optus = sim_plmn_to_plmn_id(&sim_plmn);
        let n2 = format_plmn_cstr(&optus, &mut buf);
        assert_eq!(&buf[..n2], b"505-02 (Optus, AU)");
    }

    #[test]
    fn hex_prefix_formatting() {
        let mut buf = [0u8; 32];
        let n = format_hex_prefix(&[0xde, 0xad, 0xbe, 0xef, 0x01, 0x02, 0x03, 0x04, 0x99], 8, &mut buf);
        assert_eq!(&buf[..n], b"de ad be ef 01 02 03 04");
        assert_eq!(buf[n], 0);

        let n_short = format_hex_prefix(&[0x0a, 0xff], 8, &mut buf);
        assert_eq!(&buf[..n_short], b"0a ff");
    }

    #[test]
    fn scan_band_selector_and_attach_band_checks() {
        assert_eq!(select_scan_bands("all").unwrap().len(), 5);
        assert_eq!(select_scan_bands("B40").unwrap()[0].band, 40);
        assert_eq!(select_scan_bands("b41").unwrap()[0].band, 41);
        assert_eq!(select_scan_bands("7").unwrap()[0].band, 7);
        assert_eq!(select_scan_bands("b1").unwrap()[0].band, 1);
        assert_eq!(select_scan_bands("b3").unwrap()[0].band, 3);
        assert!(select_scan_bands("b99").is_none());

        assert!(matches!(check_attach_band_support(2350), AttachBandCheck::SupportedTdd(b) if b.band == 40));
        assert!(matches!(check_attach_band_support(2550), AttachBandCheck::SupportedTdd(b) if b.band == 41));
        assert!(matches!(check_attach_band_support(2140), AttachBandCheck::UnsupportedUl(b) if b.band == 1));
        assert!(matches!(check_attach_band_support(1850), AttachBandCheck::UnsupportedUl(b) if b.band == 3));
        assert_eq!(check_attach_band_support(900), AttachBandCheck::UnknownBand);
    }

    #[test]
    fn sib1_stagger_delays_cover_window() {
        let d = compute_sib1_stagger_delays_ms(0, 19_200, 0);
        assert!(d[0] <= 10);
        assert_eq!(d[1], 10);
        assert_eq!(d[2], 5);
    }

    #[test]
    fn icmp_echo_reflection_roundtrip_and_validation() {
        let req = build_icmp_echo_request([10, 45, 0, 2], [10, 45, 0, 1], 0x1234, 7, b"ping-lte0!");
        let mut reply = [0u8; 128];
        let rlen = reflect_icmp_echo(&req, &mut reply).expect("valid echo reply");
        assert_eq!(rlen, req.len());
        assert_eq!(&reply[12..16], &[10, 45, 0, 1]);
        assert_eq!(&reply[16..20], &[10, 45, 0, 2]);
        assert_eq!(ipv4_checksum(&reply[..20]), 0);
        assert_eq!(reply[20], ICMP_TYPE_ECHO_REPLY);
        assert_eq!(reply[21], 0);
        assert_eq!(ipv4_checksum(&reply[20..rlen]), 0);
        assert_eq!(&reply[28..rlen], b"ping-lte0!");

        // Corrupt checksum must be rejected.
        let mut bad = req.clone();
        bad[28] ^= 0xff;
        assert!(reflect_icmp_echo(&bad, &mut reply).is_none());

        // Non-echo ICMP type must be rejected.
        let mut non_echo = req;
        non_echo[20] = 3; // Destination Unreachable
        non_echo[22] = 0;
        non_echo[23] = 0;
        let c = ipv4_checksum(&non_echo[20..]);
        non_echo[22..24].copy_from_slice(&c.to_be_bytes());
        assert!(reflect_icmp_echo(&non_echo, &mut reply).is_none());
    }

    #[cfg(feature = "tx-lab")]
    #[test]
    fn prach_dac10_pipeline_under_tx_lab() {
        use openmac_lte::phy::Complex32;
        use openmac_lte::stack::uper::Sib2;
        use openmac_lte::ul::prach::PrachFormat;
        use openmac_sdr::IqSample;

        let sib2 = Sib2 {
            ul_earfcn: None,
            ul_bw_prb: 25,
            prach_config_index: 3,
            root_seq_index: 22,
            high_speed_flag: false,
            zero_correlation_zone: 1,
            prach_freq_offset: 2,
            t300_ms: 1000,
            t301_ms: 1000,
            t310_ms: 1000,
            t311_ms: 10000,
            n310: 10,
            n311: 1,
        };
        let fmt = PrachFormat::Format4;
        let mut zc_fd = vec![Complex32::ZERO; fmt.n_zc()];
        let mut fft_work = vec![Complex32::ZERO; fmt.fft_len_1p92m()];
        let mut dft_work = vec![Complex32::ZERO; fmt.fft_len_1p92m()];
        let mut sym_out = vec![Complex32::ZERO; fmt.fft_len_1p92m()];
        let mut prach_c = vec![Complex32::ZERO; fmt.total_samples_1p92m()];
        let mut out_iq = vec![[0i16; 2]; fmt.total_samples_1p92m()];
        let mut dac_preview = vec![IqSample::default(); 512];

        let (n_iq, packed) = synthesize_prach_dac10(
            &sib2,
            25,
            fmt,
            7,
            &mut zc_fd,
            &mut fft_work,
            &mut dft_work,
            &mut sym_out,
            &mut prach_c,
            &mut out_iq,
            &mut dac_preview,
        )
        .expect("PRACH synthesis + DAC10 packing");
        assert_eq!(n_iq, fmt.total_samples_1p92m());
        assert!(packed > 8);
        assert!(out_iq.iter().any(|&[i, q]| i != 0 || q != 0));
    }
}
