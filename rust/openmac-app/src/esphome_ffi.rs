//! C FFI dispatchers exposing existing `openmac-app` radio handlers and
//! native 2.4 GHz analytics crates (`openmac-counting`, `openmac-droneid`,
//! `openmac-sensing`) to ESPHome components.

#[cfg(openmac_has_app_bindings)]
use core::ffi::c_int;
#[cfg(openmac_has_app_bindings)]
use core::slice;
use core::sync::atomic::{AtomicBool, Ordering};

use openmac_counting::{Observation, PaxTracker, RadioKind, TrackerConfig};
use openmac_droneid::{
    find_ble_odid, find_vendor_ie_odid, parse_frame, OdidMessage, ODID_MAX_PACK_MESSAGES,
};
use openmac_sensing::{
    clean_subcarriers, AqciFrameView, CleanOptions, FeatureExtractor, PresenceConfig,
    PresenceDetector, PresenceState, MAX_SUBCARRIERS,
};

const SENSING_WIN: usize = 16;
const SENSING_SC: usize = 64;

/// Privacy-safe people-counting snapshot exported across C FFI.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct OpenmacCountingSnapshot {
    pub epoch: u32,
    pub window_s: u32,
    pub wifi_unique: u32,
    pub ble_unique: u32,
    pub total_unique: u32,
    pub dwell_mean_s: u32,
    pub dwell_median_s: u32,
    pub multicast_dropped: u32,
    pub randomised_coalesced: u32,
}

/// Latest decoded OpenDroneID event exported across C FFI.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct OpenmacDroneIdStatus {
    pub seen: bool,
    pub has_location: bool,
    pub packet_count: u32,
    pub lat_e7: i32,
    pub lon_e7: i32,
    pub altitude_dm: i32,
    pub speed_cm_s: u32,
}

/// Latest CSI analytics state exported across C FFI.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct OpenmacSensingStatus {
    pub frames: u32,
    pub presence_state: u8, // 0=Empty, 1=OccupiedStatic, 2=OccupiedMoving
    pub motion: bool,
    pub rssi_dbm: i8,
    pub confidence_permille: u16,
    pub distance_cm: u32,
}

struct SpinLock {
    locked: AtomicBool,
}

impl SpinLock {
    const fn new() -> Self {
        Self {
            locked: AtomicBool::new(false),
        }
    }

    #[inline]
    fn with<R>(&self, f: impl FnOnce() -> R) -> R {
        while self
            .locked
            .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            core::hint::spin_loop();
        }
        let out = f();
        self.locked.store(false, Ordering::Release);
        out
    }
}

#[cfg(openmac_has_app_bindings)]
static COUNTING_LOCK: SpinLock = SpinLock::new();
#[cfg(openmac_has_app_bindings)]
static DRONEID_LOCK: SpinLock = SpinLock::new();
#[cfg(openmac_has_app_bindings)]
static SENSING_LOCK: SpinLock = SpinLock::new();

#[cfg(openmac_has_app_bindings)]
static mut COUNTING_TRACKER: Option<PaxTracker> = None;
#[cfg(openmac_has_app_bindings)]
static mut DRONEID_LAST: OpenmacDroneIdStatus = OpenmacDroneIdStatus {
    seen: false,
    has_location: false,
    packet_count: 0,
    lat_e7: 0,
    lon_e7: 0,
    altitude_dm: 0,
    speed_cm_s: 0,
};
#[cfg(openmac_has_app_bindings)]
static mut SENSING_STATUS: OpenmacSensingStatus = OpenmacSensingStatus {
    frames: 0,
    presence_state: 0,
    motion: false,
    rssi_dbm: -90,
    confidence_permille: 0,
    distance_cm: 0,
};
#[cfg(openmac_has_app_bindings)]
static mut SENSING_FEATURES: Option<FeatureExtractor<SENSING_WIN, SENSING_SC>> = None;
#[cfg(openmac_has_app_bindings)]
static mut SENSING_PRESENCE: Option<PresenceDetector> = None;

fn update_droneid_from_msg(state: &mut OpenmacDroneIdStatus, msg: &OdidMessage) {
    state.seen = true;
    state.packet_count = state.packet_count.saturating_add(1);
    if let OdidMessage::Location(loc) = msg {
        state.has_location = true;
        state.lat_e7 = loc.lat_e7;
        state.lon_e7 = loc.lon_e7;
        let alt_m = (loc.geodetic_alt_raw as i32) * 5 - 10_000;
        state.altitude_dm = alt_m;
        let mult: u32 = if loc.speed_mult == 0 { 25 } else { 75 };
        state.speed_cm_s = (loc.speed_raw as u32) * mult;
    }
}

fn empty_odid_msg() -> OdidMessage {
    OdidMessage::Reserved {
        msg_type: 0x06,
        raw: [0u8; 24],
    }
}

pub fn decode_droneid_ble_into(state: &mut OpenmacDroneIdStatus, ad_bytes: &[u8]) -> bool {
    let Ok(frame) = find_ble_odid(ad_bytes) else {
        return false;
    };
    let mut msgs = [empty_odid_msg(); ODID_MAX_PACK_MESSAGES];
    let Ok(n) = parse_frame(frame.payload, &mut msgs) else {
        return false;
    };
    for msg in &msgs[..n] {
        update_droneid_from_msg(state, msg);
    }
    n > 0
}

pub fn decode_droneid_wifi_into(state: &mut OpenmacDroneIdStatus, ie_bytes: &[u8]) -> bool {
    let Ok(frame) = find_vendor_ie_odid(ie_bytes) else {
        return false;
    };
    let mut msgs = [empty_odid_msg(); ODID_MAX_PACK_MESSAGES];
    let Ok(n) = parse_frame(frame.payload, &mut msgs) else {
        return false;
    };
    for msg in &msgs[..n] {
        update_droneid_from_msg(state, msg);
    }
    n > 0
}

pub fn feed_aqci_into(
    features: &mut FeatureExtractor<SENSING_WIN, SENSING_SC>,
    presence: &mut PresenceDetector,
    status: &mut OpenmacSensingStatus,
    frame_bytes: &[u8],
) -> bool {
    let Ok(view) = AqciFrameView::parse(frame_bytes) else {
        return false;
    };
    let mut amps = [0.0f32; MAX_SUBCARRIERS];
    let mut phases = [0.0f32; MAX_SUBCARRIERS];
    let Ok(n) = clean_subcarriers(&view, &CleanOptions::default(), &mut amps, &mut phases) else {
        return false;
    };
    let feat = features.push_frame(&amps[..n.min(SENSING_SC)]);
    let (state, conf_permille, dist_m) = presence.update(&feat, view.rssi_dbm);
    status.frames = status.frames.saturating_add(1);
    status.presence_state = match state {
        PresenceState::Empty => 0,
        PresenceState::OccupiedStatic => 1,
        PresenceState::OccupiedMoving => 2,
    };
    status.motion = state == PresenceState::OccupiedMoving;
    status.rssi_dbm = view.rssi_dbm;
    status.confidence_permille = conf_permille;
    status.distance_cm = if dist_m.is_finite() && dist_m > 0.0 {
        (dist_m * 100.0) as u32
    } else {
        0
    };
    true
}

pub fn observe_counting(
    tracker: &mut PaxTracker,
    radio: RadioKind,
    mac: [u8; 6],
    ble_addr_random: bool,
    rssi_dbm: i8,
    channel: u8,
    ts_ms: u64,
) {
    let obs = Observation {
        radio,
        mac,
        ble_addr_random,
        rssi_dbm,
        channel,
        ts_ms,
    };
    let _ = tracker.observe(&obs);
}

pub fn snapshot_counting(tracker: &mut PaxTracker, ts_ms: u64) -> OpenmacCountingSnapshot {
    let snap = tracker.snapshot(ts_ms);
    OpenmacCountingSnapshot {
        epoch: snap.epoch,
        window_s: snap.window_s,
        wifi_unique: snap.wifi_unique,
        ble_unique: snap.ble_unique,
        total_unique: snap.total_unique,
        dwell_mean_s: snap.dwell_mean_s,
        dwell_median_s: snap.dwell_median_s,
        multicast_dropped: snap.multicast_dropped as u32,
        randomised_coalesced: snap.randomised_coalesced as u32,
    }
}

#[cfg(test)]
mod spinlock_tests {
    use super::SpinLock;

    #[test]
    fn spinlock_runs_closure_and_releases() {
        let lock = SpinLock::new();
        assert_eq!(lock.with(|| 42), 42);
        assert_eq!(lock.with(|| 99), 99);
    }
}

#[cfg(openmac_has_app_bindings)]
pub mod device {
    use super::*;
    use core::ffi::c_char;
    use core::ptr;

    const MAX_ARGV: usize = 8;

    unsafe fn pack_argv8(
        argc: c_int,
        argv: *const *const c_char,
    ) -> (usize, [*mut c_char; MAX_ARGV]) {
        let mut out = [ptr::null_mut(); MAX_ARGV];
        if argc <= 0 || argv.is_null() {
            return (0, out);
        }
        let n = (argc as usize).min(MAX_ARGV);
        let mut count = 0;
        while count < n {
            let p = *argv.add(count);
            if p.is_null() {
                break;
            }
            out[count] = p as *mut c_char;
            count += 1;
        }
        (count, out)
    }

    #[inline]
    unsafe fn counting_mut() -> &'static mut PaxTracker {
        if COUNTING_TRACKER.is_none() {
            COUNTING_TRACKER = Some(PaxTracker::new(TrackerConfig::default(), [0u8; 16], 0));
        }
        COUNTING_TRACKER.as_mut().unwrap()
    }

    /// Execute an `lte` subcommand.
    ///
    /// # Safety
    /// `argv` must be valid for `argc` pointers to NUL-terminated C strings.
    #[no_mangle]
    pub unsafe extern "C" fn openmac_lte_exec(argc: c_int, argv: *const *const c_char) {
        let (n, packed) = pack_argv8(argc, argv);
        crate::lte_cli::device::cli_handle_lte(n, &packed[..n]);
    }

    /// Execute an `elrs` subcommand.
    ///
    /// # Safety
    /// `argv` must be valid for `argc` pointers to NUL-terminated C strings.
    #[no_mangle]
    pub unsafe extern "C" fn openmac_elrs_exec(argc: c_int, argv: *const *const c_char) {
        let (n, packed) = pack_argv8(argc, argv);
        crate::radio_cli::device::cli_handle_elrs(n, &packed);
    }

    /// Execute an `rc` subcommand.
    ///
    /// # Safety
    /// `argv` must be valid for `argc` pointers to NUL-terminated C strings.
    #[no_mangle]
    pub unsafe extern "C" fn openmac_rc_exec(argc: c_int, argv: *const *const c_char) {
        let (n, packed) = pack_argv8(argc, argv);
        crate::radio_cli::device::cli_handle_rc(n, &packed);
    }

    /// Execute an `ism` subcommand.
    ///
    /// # Safety
    /// `argv` must be valid for `argc` pointers to NUL-terminated C strings.
    #[no_mangle]
    pub unsafe extern "C" fn openmac_ism_exec(argc: c_int, argv: *const *const c_char) {
        let (n, packed) = pack_argv8(argc, argv);
        crate::radio_cli::device::cli_handle_ism(n, &packed);
    }

    /// Execute a `dect` subcommand.
    ///
    /// # Safety
    /// `argv` must be valid for `argc` pointers to NUL-terminated C strings.
    #[no_mangle]
    pub unsafe extern "C" fn openmac_dect_exec(argc: c_int, argv: *const *const c_char) {
        let (n, packed) = pack_argv8(argc, argv);
        crate::radio_cli::device::cli_handle_dect(n, &packed);
    }

    /// Execute an `ntn` subcommand.
    ///
    /// # Safety
    /// `argv` must be valid for `argc` pointers to NUL-terminated C strings.
    #[no_mangle]
    pub unsafe extern "C" fn openmac_ntn_exec(argc: c_int, argv: *const *const c_char) {
        let (n, packed) = pack_argv8(argc, argv);
        crate::radio_cli::device::cli_handle_ntn(n, &packed);
    }

    /// Execute a `dvbt` subcommand.
    ///
    /// # Safety
    /// `argv` must be valid for `argc` pointers to NUL-terminated C strings.
    #[no_mangle]
    pub unsafe extern "C" fn openmac_dvbt_exec(argc: c_int, argv: *const *const c_char) {
        let (n, packed) = pack_argv8(argc, argv);
        crate::radio_cli::device::cli_handle_dvbt(n, &packed);
    }

    /// Record a Wi-Fi probe observation into the privacy-safe people counter.
    ///
    /// # Safety
    /// `mac` must point to 6 readable bytes.
    #[no_mangle]
    pub unsafe extern "C" fn openmac_counting_observe_wifi(
        mac: *const u8,
        rssi_dbm: i8,
        channel: u8,
        ts_ms: u64,
    ) {
        if mac.is_null() {
            return;
        }
        let mut m = [0u8; 6];
        ptr::copy_nonoverlapping(mac, m.as_mut_ptr(), 6);
        COUNTING_LOCK.with(|| {
            observe_counting(counting_mut(), RadioKind::Wifi, m, false, rssi_dbm, channel, ts_ms);
        });
    }

    /// Record a BLE advertisement observation into the privacy-safe people counter.
    ///
    /// # Safety
    /// `mac` must point to 6 readable bytes.
    #[no_mangle]
    pub unsafe extern "C" fn openmac_counting_observe_ble(
        mac: *const u8,
        ble_addr_random: bool,
        rssi_dbm: i8,
        channel: u8,
        ts_ms: u64,
    ) {
        if mac.is_null() {
            return;
        }
        let mut m = [0u8; 6];
        ptr::copy_nonoverlapping(mac, m.as_mut_ptr(), 6);
        COUNTING_LOCK.with(|| {
            observe_counting(
                counting_mut(),
                RadioKind::Ble,
                m,
                ble_addr_random,
                rssi_dbm,
                channel,
                ts_ms,
            );
        });
    }

    /// Read a privacy-safe people-counting snapshot into `out`.
    ///
    /// # Safety
    /// `out` must be valid for writing `OpenmacCountingSnapshot`.
    #[no_mangle]
    pub unsafe extern "C" fn openmac_counting_get_snapshot(
        ts_ms: u64,
        out: *mut OpenmacCountingSnapshot,
    ) {
        if out.is_null() {
            return;
        }
        *out = COUNTING_LOCK.with(|| snapshot_counting(counting_mut(), ts_ms));
    }

    /// Feed raw BLE AD bytes into the OpenDroneID decoder.
    ///
    /// # Safety
    /// `data` must be readable for `len` bytes.
    #[no_mangle]
    pub unsafe extern "C" fn openmac_droneid_feed_ble_ad(data: *const u8, len: usize) -> c_int {
        if data.is_null() || len == 0 {
            return 0;
        }
        let bytes = slice::from_raw_parts(data, len);
        DRONEID_LOCK.with(|| i32::from(decode_droneid_ble_into(&mut DRONEID_LAST, bytes)))
    }

    /// Feed raw Wi-Fi IE bytes into the OpenDroneID decoder.
    ///
    /// # Safety
    /// `data` must be readable for `len` bytes.
    #[no_mangle]
    pub unsafe extern "C" fn openmac_droneid_feed_wifi_ie(data: *const u8, len: usize) -> c_int {
        if data.is_null() || len == 0 {
            return 0;
        }
        let bytes = slice::from_raw_parts(data, len);
        DRONEID_LOCK.with(|| i32::from(decode_droneid_wifi_into(&mut DRONEID_LAST, bytes)))
    }

    /// Copy the latest decoded OpenDroneID status into `out`.
    ///
    /// # Safety
    /// `out` must be valid for writing `OpenmacDroneIdStatus`.
    #[no_mangle]
    pub unsafe extern "C" fn openmac_droneid_get_status(out: *mut OpenmacDroneIdStatus) {
        if !out.is_null() {
            *out = DRONEID_LOCK.with(|| DRONEID_LAST);
        }
    }

    /// Feed an AQCI v1.1 CSI datagram into the presence/motion analytics engine.
    ///
    /// # Safety
    /// `data` must be readable for `len` bytes.
    #[no_mangle]
    pub unsafe extern "C" fn openmac_sensing_feed_aqci(data: *const u8, len: usize) -> c_int {
        if data.is_null() || len == 0 {
            return 0;
        }
        let bytes = slice::from_raw_parts(data, len);
        SENSING_LOCK.with(|| {
            if SENSING_FEATURES.is_none() {
                SENSING_FEATURES = Some(FeatureExtractor::<SENSING_WIN, SENSING_SC>::new());
            }
            if SENSING_PRESENCE.is_none() {
                SENSING_PRESENCE = Some(PresenceDetector::new(PresenceConfig::default()));
            }
            i32::from(feed_aqci_into(
                SENSING_FEATURES.as_mut().unwrap(),
                SENSING_PRESENCE.as_mut().unwrap(),
                &mut SENSING_STATUS,
                bytes,
            ))
        })
    }

    /// Copy the latest CSI analytics status into `out`.
    ///
    /// # Safety
    /// `out` must be valid for writing `OpenmacSensingStatus`.
    #[no_mangle]
    pub unsafe extern "C" fn openmac_sensing_get_status(out: *mut OpenmacSensingStatus) {
        if !out.is_null() {
            *out = SENSING_LOCK.with(|| SENSING_STATUS);
        }
    }

    unsafe extern "C" fn ble_adv_rx_trampoline(
        addr: *const u8,
        addr_random: bool,
        rssi_dbm: i8,
        channel: u8,
        ad_ptr: *const u8,
        ad_len: usize,
    ) {
        let ts_ms = (crate::bindings::esp_timer_get_time() / 1000) as u64;
        openmac_counting_observe_ble(addr, addr_random, rssi_dbm, channel, ts_ms);
        if ad_len > 0 && !ad_ptr.is_null() {
            let _ = openmac_droneid_feed_ble_ad(ad_ptr, ad_len);
        }
    }

    unsafe extern "C" fn csi_aqci_trampoline(data: *const u8, len: usize) {
        let _ = openmac_sensing_feed_aqci(data, len);
    }

    /// Attach on-device BLE and CSI RX fast-path hooks into counting, droneid, and sensing.
    ///
    /// # Safety
    /// Call after BLE/CSI subsystems are initialised; safe to call multiple times (idempotent).
    #[no_mangle]
    pub unsafe extern "C" fn openmac_esphome_hooks_init() {
        openmac_ble::scan::openmac_ble_register_adv_rx_hook(Some(ble_adv_rx_trampoline));
        openmac_csi::stream::aquila_stream_register_aqci_hook(Some(csi_aqci_trampoline));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counting_ffi_tracks_wifi_and_ble_without_multicast() {
        let mut tracker = PaxTracker::new(TrackerConfig::default(), [0x11; 16], 0);
        observe_counting(&mut tracker, RadioKind::Wifi, [0x02, 1, 2, 3, 4, 5], false, -60, 1, 1000);
        observe_counting(&mut tracker, RadioKind::Ble, [0x42, 1, 2, 3, 4, 5], true, -65, 37, 1500);
        observe_counting(&mut tracker, RadioKind::Wifi, [0x01, 0, 0, 0, 0, 1], false, -70, 6, 1600);
        let snap = snapshot_counting(&mut tracker, 2000);
        assert_eq!(snap.wifi_unique, 1);
        assert_eq!(snap.ble_unique, 1);
        assert_eq!(snap.total_unique, 2);
        assert_eq!(snap.multicast_dropped, 1);
    }

    #[test]
    fn droneid_rejects_empty_and_junk() {
        let mut st = OpenmacDroneIdStatus::default();
        assert!(!decode_droneid_ble_into(&mut st, &[1, 2, 3]));
        assert!(!decode_droneid_wifi_into(&mut st, &[0xDD, 2, 0, 0]));
        assert!(!st.seen);
        assert_eq!(st.packet_count, 0);
    }

    #[test]
    fn sensing_rejects_bad_aqci() {
        let mut feat = FeatureExtractor::<SENSING_WIN, SENSING_SC>::new();
        let mut pres = PresenceDetector::new(PresenceConfig::default());
        let mut st = OpenmacSensingStatus::default();
        assert!(!feed_aqci_into(&mut feat, &mut pres, &mut st, b"NOPE"));
        assert_eq!(st.frames, 0);
    }
}
