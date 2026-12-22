//! Bounded L3 raw-IPv4 `esp_netif` bridge (`IpSink`) for `openmac-app`.
//!
//! Creates and inspects an `esp_netif` instance (`if_key = "OPENMAC_LTE"`,
//! `if_desc = "lte0"`) without auto-starting DHCP, without asserting link-up,
//! and without fabricating IP addresses. Reports `down` and `0.0.0.0` until a
//! real EPS bearer attaches.
//!
//! Packet buffering uses fixed-capacity zero-heap FIFO rings
//! ([`LTE_NETIF_RING_CAP`] `×` [`LTE_NETIF_MTU_MAX`] `= 6,000 B` each,
//! `12,000 B` total for DL and UL). On ESP32-S3, the sink is allocated once in
//! Octal PSRAM so internal DRAM stays untouched.
//!
//! Netstack note: `CONFIG_LWIP_PPP_SUPPORT` is disabled in this project's
//! `sdkconfig`, so `ESP_NETIF_NETSTACK_DEFAULT_PPP` / `ESP_NETIF_FLAG_IS_PPP`
//! returns `ESP_ERR_NOT_SUPPORTED` in `esp_netif_lwip.c`. Instead of using the
//! Wi-Fi Ethernet netstack, `lte0` registers a custom raw L3 IPv4 lwIP vanilla
//! netstack (`StaticLteNetstackConfig` with `lte_lwip_init`, `lte_lwip_input`,
//! and `lte_lwip_output`) with `flags = 0` so lwIP dispatches straight to
//! `ip_input` with no PPP or Ethernet/ARP framing.

use openmac_lte::stack::traits::{BearerInfo, IpSink};
use openmac_lte::{LteError, LteResult};

/// Maximum IPv4 packet queued in the `lte0` bridge before rejection.
pub const LTE_NETIF_MTU_MAX: usize = 1500;
/// Minimum valid IPv4 header length in bytes (no options).
pub const IPV4_MIN_HEADER_LEN: usize = 20;
/// Fixed slot count per direction (`4 × 1500 B = 6,000 B` RX, `6,000 B` TX; `12,000 B` total).
pub const LTE_NETIF_RING_CAP: usize = 4;

#[derive(Clone, Copy)]
struct PacketSlot {
    len: u16,
    data: [u8; LTE_NETIF_MTU_MAX],
}

impl PacketSlot {
    const fn empty() -> Self {
        Self {
            len: 0,
            data: [0u8; LTE_NETIF_MTU_MAX],
        }
    }
}

/// Fixed-capacity, zero-heap FIFO ring buffer for IPv4 packets.
pub struct PacketRing<const N: usize> {
    slots: [PacketSlot; N],
    head: usize,
    tail: usize,
    count: usize,
}

impl<const N: usize> Default for PacketRing<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> PacketRing<N> {
    pub const fn new() -> Self {
        Self {
            slots: [PacketSlot::empty(); N],
            head: 0,
            tail: 0,
            count: 0,
        }
    }

    #[inline]
    pub const fn len(&self) -> usize {
        self.count
    }

    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.count == 0
    }

    #[inline]
    pub const fn is_full(&self) -> bool {
        self.count >= N
    }

    /// Resets ring pointers and slot lengths without allocating.
    pub fn clear(&mut self) {
        self.head = 0;
        self.tail = 0;
        self.count = 0;
        for slot in &mut self.slots {
            slot.len = 0;
        }
    }

    /// Enqueues `packet` at the tail, returning `BufferTooSmall` when full.
    pub fn push(&mut self, packet: &[u8]) -> LteResult<()> {
        if packet.is_empty() || packet.len() > LTE_NETIF_MTU_MAX {
            return Err(LteError::InvalidArg);
        }
        if N == 0 || self.count >= N {
            return Err(LteError::BufferTooSmall);
        }
        let slot = &mut self.slots[self.tail];
        slot.data[..packet.len()].copy_from_slice(packet);
        slot.len = packet.len() as u16;
        self.tail = (self.tail + 1) % N;
        self.count += 1;
        Ok(())
    }

    /// Dequeues the oldest packet into `out`.
    ///
    /// Leaves the packet queued and returns `BufferTooSmall` if `out` is too short.
    pub fn pop_into(&mut self, out: &mut [u8]) -> LteResult<Option<usize>> {
        if self.count == 0 {
            return Ok(None);
        }
        let slot = &mut self.slots[self.head];
        let len = slot.len as usize;
        if out.len() < len {
            return Err(LteError::BufferTooSmall);
        }
        out[..len].copy_from_slice(&slot.data[..len]);
        slot.len = 0;
        self.head = (self.head + 1) % N;
        self.count -= 1;
        Ok(Some(len))
    }
}

/// Validates a raw IPv4 packet against IPv4 header rules and the bearer MTU.
///
/// Enforces `version == 4`, `20 <= IHL <= total_len <= bearer_mtu <= 1500`, and
/// exact slice length equality (`packet.len() == total_len`).
pub fn validate_ipv4_packet(packet: &[u8], bearer_mtu: u16) -> LteResult<usize> {
    let mtu = bearer_mtu as usize;
    if !(IPV4_MIN_HEADER_LEN..=LTE_NETIF_MTU_MAX).contains(&mtu) {
        return Err(LteError::InvalidArg);
    }
    if packet.len() < IPV4_MIN_HEADER_LEN {
        return Err(LteError::InvalidArg);
    }
    if (packet[0] >> 4) != 4 {
        return Err(LteError::InvalidArg);
    }
    let ihl = ((packet[0] & 0x0F) as usize) * 4;
    let total_len = u16::from_be_bytes([packet[2], packet[3]]) as usize;
    if ihl < IPV4_MIN_HEADER_LEN || total_len < ihl || total_len > mtu || packet.len() != total_len {
        return Err(LteError::InvalidArg);
    }
    Ok(total_len)
}

/// Host-testable bearer/bridge state backing `lte0` (`IpSink`).
#[derive(Clone, Copy, Debug)]
pub struct LteBearerState {
    pub initialised: bool,
    pub bearer: Option<BearerInfo>,
    pub dl_packets: u32,
    pub dl_drops: u32,
    pub ul_packets: u32,
    pub ul_drops: u32,
}

impl Default for LteBearerState {
    fn default() -> Self {
        Self::new()
    }
}

impl LteBearerState {
    pub const fn new() -> Self {
        Self {
            initialised: false,
            bearer: None,
            dl_packets: 0,
            dl_drops: 0,
            ul_packets: 0,
            ul_drops: 0,
        }
    }

    #[inline]
    pub const fn is_up(&self) -> bool {
        self.bearer.is_some()
    }

    #[inline]
    pub const fn ipv4(&self) -> [u8; 4] {
        match self.bearer {
            Some(b) => b.ipv4,
            None => [0, 0, 0, 0],
        }
    }

    #[inline]
    pub const fn gw(&self) -> [u8; 4] {
        match self.bearer {
            Some(b) => b.gw,
            None => [0, 0, 0, 0],
        }
    }

    #[inline]
    pub const fn mtu(&self) -> u16 {
        match self.bearer {
            Some(b) => b.mtu,
            None => 0,
        }
    }

    /// Clears bearer state so `lte0` immediately reports `down` / `0.0.0.0`.
    pub fn detach(&mut self) {
        self.bearer = None;
    }
}

/// Bounded L3 raw-IPv4 `IpSink` hook used by `openmac_lte::stack::ue::LteUe`.
///
/// - Detached: rejects packets honestly with [`LteError::InvalidState`].
/// - Attached: validates IPv4 version, IHL, `total_len`, and `mtu <= 1500`
///   (returning [`LteError::InvalidArg`] on malformed or oversized packets), and
///   buffers into fixed `4 × 1500 B` FIFO rings (returning
///   [`LteError::BufferTooSmall`] under back-pressure).
pub struct LteNetifSink {
    pub state: LteBearerState,
    dl_ring: PacketRing<LTE_NETIF_RING_CAP>,
    ul_ring: PacketRing<LTE_NETIF_RING_CAP>,
}

impl Default for LteNetifSink {
    fn default() -> Self {
        Self::new()
    }
}

impl LteNetifSink {
    pub const fn new() -> Self {
        Self {
            state: LteBearerState::new(),
            dl_ring: PacketRing::new(),
            ul_ring: PacketRing::new(),
        }
    }

    /// Attaches a real EPS bearer after validating its MTU (`20..=1500`).
    ///
    /// Clears any stale packets from prior sessions so traffic never leaks across bearers.
    pub fn attach_bearer(&mut self, bearer: BearerInfo) -> LteResult<()> {
        let mtu = bearer.mtu as usize;
        if !(IPV4_MIN_HEADER_LEN..=LTE_NETIF_MTU_MAX).contains(&mtu) {
            return Err(LteError::InvalidArg);
        }
        self.dl_ring.clear();
        self.ul_ring.clear();
        self.state.bearer = Some(bearer);
        Ok(())
    }

    /// Detaches any active bearer, resets IP to `0.0.0.0`, and flushes both rings.
    pub fn detach_bearer(&mut self) {
        self.state.detach();
        self.dl_ring.clear();
        self.ul_ring.clear();
    }

    /// Current downlink queue depth (`0..=LTE_NETIF_RING_CAP`).
    #[inline]
    pub const fn dl_queued(&self) -> usize {
        self.dl_ring.len()
    }

    /// Current uplink queue depth (`0..=LTE_NETIF_RING_CAP`).
    #[inline]
    pub const fn ul_queued(&self) -> usize {
        self.ul_ring.len()
    }

    /// Queues a validated uplink IPv4 packet produced by `lte_driver_transmit` (or host tests).
    pub fn queue_ul_ipv4(&mut self, packet: &[u8]) -> LteResult<()> {
        let Some(bearer) = self.state.bearer else {
            self.state.ul_drops = self.state.ul_drops.saturating_add(1);
            return Err(LteError::InvalidState);
        };
        if let Err(e) = validate_ipv4_packet(packet, bearer.mtu) {
            self.state.ul_drops = self.state.ul_drops.saturating_add(1);
            return Err(e);
        }
        if let Err(e) = self.ul_ring.push(packet) {
            self.state.ul_drops = self.state.ul_drops.saturating_add(1);
            return Err(e);
        }
        self.state.ul_packets = self.state.ul_packets.saturating_add(1);
        Ok(())
    }

    /// Pops the oldest queued downlink IPv4 packet into `out`.
    pub fn pop_dl_ipv4(&mut self, out: &mut [u8]) -> LteResult<Option<usize>> {
        if self.state.bearer.is_none() {
            return Ok(None);
        }
        self.dl_ring.pop_into(out)
    }

    /// Validates a downlink IPv4 packet against the active bearer and increments `dl_packets`
    /// without pushing a copy into `dl_ring` (used when injecting directly into a started netif).
    pub fn accept_dl_direct(&mut self, packet: &[u8]) -> LteResult<()> {
        let Some(bearer) = self.state.bearer else {
            self.state.dl_drops = self.state.dl_drops.saturating_add(1);
            return Err(LteError::InvalidState);
        };
        if let Err(e) = validate_ipv4_packet(packet, bearer.mtu) {
            self.state.dl_drops = self.state.dl_drops.saturating_add(1);
            return Err(e);
        }
        self.state.dl_packets = self.state.dl_packets.saturating_add(1);
        Ok(())
    }
}

impl IpSink for LteNetifSink {
    fn on_dl_ipv4(&mut self, packet: &[u8]) -> LteResult<()> {
        let Some(bearer) = self.state.bearer else {
            self.state.dl_drops = self.state.dl_drops.saturating_add(1);
            return Err(LteError::InvalidState);
        };
        if let Err(e) = validate_ipv4_packet(packet, bearer.mtu) {
            self.state.dl_drops = self.state.dl_drops.saturating_add(1);
            return Err(e);
        }
        if let Err(e) = self.dl_ring.push(packet) {
            self.state.dl_drops = self.state.dl_drops.saturating_add(1);
            return Err(e);
        }
        self.state.dl_packets = self.state.dl_packets.saturating_add(1);
        Ok(())
    }

    fn poll_ul_ipv4(&mut self, out: &mut [u8]) -> LteResult<Option<usize>> {
        if self.state.bearer.is_none() {
            return Ok(None);
        }
        self.ul_ring.pop_into(out)
    }
}

#[cfg(openmac_has_app_bindings)]
pub mod device {
    use super::{LteBearerState, LteNetifSink};
    use crate::bindings;
    use crate::util::{calloc, ip4_octets, printf, strcmp, SyncCell};
    use core::ffi::{c_char, c_int, c_uint, c_ulong, c_void};
    use core::mem;
    use core::ptr;
    use core::slice;
    use core::sync::atomic::{AtomicBool, Ordering};
    use openmac_idf_sys::rtos::Spinlock;
    use openmac_lte::stack::traits::{BearerInfo, IpSink};
    use openmac_lte::{LteError, LteResult};

    const MALLOC_CAP_SPIRAM: u32 = 1 << 10;
    const MALLOC_CAP_8BIT: u32 = 1 << 2;

    extern "C" {
        fn heap_caps_calloc(nmemb: usize, size: usize, caps: u32) -> *mut c_void;
        fn esp_netif_destroy(esp_netif: *mut bindings::esp_netif_t);
        fn esp_netif_set_dns_info(
            esp_netif: *mut bindings::esp_netif_t,
            type_: bindings::esp_netif_dns_type_t,
            dns: *mut bindings::esp_netif_dns_info_t,
        ) -> bindings::esp_err_t;
    }

    #[repr(C)]
    struct LteNetifDriver {
        base: bindings::esp_netif_driver_base_t,
        started: bool,
    }

    #[repr(C)]
    struct RawEspNetifConfig {
        base: *const bindings::esp_netif_inherent_config_t,
        driver: *const bindings::esp_netif_driver_ifconfig_t,
        stack: *const bindings::esp_netif_netstack_config_t,
    }

    // Guards shared LTE netif state, `S_LTE_SINK`, and `S_LTE_TX_SCRATCH` across tasks.
    static S_LTE_LOCK: Spinlock = Spinlock::new();
    static S_LTE_NETIF: SyncCell<*mut bindings::esp_netif_t> = SyncCell::new(ptr::null_mut());
    static S_LWIP_NETIF: SyncCell<*mut bindings::netif> = SyncCell::new(ptr::null_mut());
    static S_LTE_DRIVER: SyncCell<*mut LteNetifDriver> = SyncCell::new(ptr::null_mut());
    // Allocated once in PSRAM on ESP32-S3 so the 12 KiB RX/TX rings consume zero internal DRAM.
    static S_LTE_SINK: SyncCell<*mut LteNetifSink> = SyncCell::new(ptr::null_mut());
    // 1500 B PSRAM scratch buffer used by `lte_lwip_output` to linearise chained pbufs without stack bloat.
    static S_LTE_TX_SCRATCH: SyncCell<*mut u8> = SyncCell::new(ptr::null_mut());
    static S_LTE_TX_SCRATCH_BUSY: AtomicBool = AtomicBool::new(false);

    // Raw L3 IPv4 lwIP vanilla netstack (`no PPP`, `no Ethernet/ARP`).
    // Must stay `'static` because `esp_netif_new` retains the pointer.
    #[repr(C)]
    struct StaticLteNetstackConfig {
        init_fn: bindings::init_fn_t,
        input_fn: bindings::input_fn_t,
    }
    const _: () = assert!(
        core::mem::size_of::<StaticLteNetstackConfig>()
            == bindings::APP_NETIF_STACK_CFG_SIZE as usize
    );
    const _: () = assert!(
        core::mem::align_of::<StaticLteNetstackConfig>()
            == bindings::APP_NETIF_STACK_CFG_ALIGN as usize
    );
    const _: () = assert!(
        core::mem::offset_of!(StaticLteNetstackConfig, init_fn)
            == bindings::APP_NETIF_STACK_LWIP_INIT_OFF as usize
    );
    const _: () = assert!(
        core::mem::offset_of!(StaticLteNetstackConfig, input_fn)
            == bindings::APP_NETIF_STACK_LWIP_INPUT_OFF as usize
    );
    unsafe impl Sync for StaticLteNetstackConfig {}

    static S_LTE_NETSTACK_CFG: StaticLteNetstackConfig = StaticLteNetstackConfig {
        init_fn: Some(lte_lwip_init),
        input_fn: Some(lte_lwip_input),
    };

    /// Project a field of the opaque lwIP `struct netif` at a build-time offset.
    ///
    /// # Safety
    ///
    /// - `netif` must be a valid, live pointer to an lwIP `struct netif`
    ///   (callers null-check before use).
    /// - `offset` must be one of the `bindings::APP_NETIF_*_OFF` constants.
    ///   These are **not** hand-maintained: `build.rs` generates them as
    ///   `offsetof(struct netif, <field>)` from the pinned ESP-IDF headers at
    ///   build time (see the wrapper source in `build.rs`), so they track the
    ///   exact struct layout this firmware compiles against.
    /// - `T` must match the C field type at that offset (currently `u16` for
    ///   `mtu`, `u8` for `flags`, function-pointer types for `output` /
    ///   `linkoutput` / `input`, `*mut c_void` for `state`, `[c_char; 2]` for
    ///   the first bytes of `name`).
    ///
    /// On an ESP-IDF upgrade, revalidate: the constants regenerate
    /// automatically, but the `T` choices above must be re-checked against the
    /// new headers (a type change at a still-valid offset is the one failure
    /// mode compile-time asserts cannot catch while `bindings::netif` stays
    /// opaque to bindgen).
    #[inline]
    unsafe fn netif_field_ptr<T>(netif: *mut bindings::netif, offset: usize) -> *mut T {
        (netif as *mut u8).add(offset) as *mut T
    }

    unsafe fn ensure_tx_scratch() -> *mut u8 {
        S_LTE_LOCK.enter();
        let cur = *S_LTE_TX_SCRATCH.get();
        S_LTE_LOCK.exit();
        if !cur.is_null() {
            return cur;
        }
        let mut alloc =
            heap_caps_calloc(1, super::LTE_NETIF_MTU_MAX, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT)
                as *mut u8;
        if alloc.is_null() {
            alloc = calloc(1, super::LTE_NETIF_MTU_MAX) as *mut u8;
        }
        if alloc.is_null() {
            return ptr::null_mut();
        }
        S_LTE_LOCK.enter();
        let existing = *S_LTE_TX_SCRATCH.get();
        let winner = if existing.is_null() {
            *S_LTE_TX_SCRATCH.get() = alloc;
            alloc
        } else {
            existing
        };
        S_LTE_LOCK.exit();
        if winner != alloc {
            crate::util::free(alloc as *mut c_void);
        }
        winner
    }

    unsafe extern "C" fn lte_lwip_output(
        netif: *mut bindings::netif,
        p: *mut bindings::pbuf,
        _ipaddr: *const bindings::ip4_addr_t,
    ) -> bindings::err_t {
        if netif.is_null() || p.is_null() {
            return bindings::APP_ERR_IF as bindings::err_t;
        }
        let tot_len = (*p).tot_len as usize;
        if !(super::IPV4_MIN_HEADER_LEN..=super::LTE_NETIF_MTU_MAX).contains(&tot_len) {
            return bindings::APP_ERR_IF as bindings::err_t;
        }
        let esp_netif =
            *netif_field_ptr::<*mut c_void>(netif, bindings::APP_NETIF_STATE_OFF)
                as *mut bindings::esp_netif_t;
        if esp_netif.is_null() {
            return bindings::APP_ERR_IF as bindings::err_t;
        }
        let scratch = ensure_tx_scratch();
        if scratch.is_null() {
            return bindings::APP_ERR_MEM as bindings::err_t;
        }
        if S_LTE_TX_SCRATCH_BUSY
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            return bindings::APP_ERR_MEM as bindings::err_t;
        }
        let copied =
            bindings::pbuf_copy_partial(p, scratch as *mut c_void, tot_len as u16, 0) as usize;
        let rc = if copied != tot_len {
            bindings::APP_ERR_IF as bindings::err_t
        } else {
            match bindings::esp_netif_transmit(esp_netif, scratch as *mut c_void, tot_len) {
                bindings::APP_ESP_OK => bindings::APP_ERR_OK as bindings::err_t,
                bindings::APP_ESP_ERR_NO_MEM => bindings::APP_ERR_MEM as bindings::err_t,
                _ => bindings::APP_ERR_IF as bindings::err_t,
            }
        };
        S_LTE_TX_SCRATCH_BUSY.store(false, Ordering::Release);
        rc
    }

    unsafe extern "C" fn lte_lwip_init(netif: *mut bindings::netif) -> bindings::err_t {
        if netif.is_null() {
            return bindings::APP_ERR_IF as bindings::err_t;
        }
        S_LTE_LOCK.enter();
        *S_LWIP_NETIF.get() = netif;
        let sink = *S_LTE_SINK.get();
        let mtu = if !sink.is_null() && (*sink).state.mtu() > 0 {
            (*sink).state.mtu()
        } else {
            super::LTE_NETIF_MTU_MAX as u16
        };
        S_LTE_LOCK.exit();

        let name = netif_field_ptr::<[c_char; 2]>(netif, bindings::APP_NETIF_NAME_OFF);
        (*name)[0] = b'l' as c_char;
        (*name)[1] = b't' as c_char;
        *netif_field_ptr::<u16>(netif, bindings::APP_NETIF_MTU_OFF) = mtu;
        *netif_field_ptr::<bindings::netif_output_fn>(netif, bindings::APP_NETIF_OUTPUT_OFF) =
            Some(lte_lwip_output);
        *netif_field_ptr::<bindings::netif_linkoutput_fn>(
            netif,
            bindings::APP_NETIF_LINKOUTPUT_OFF,
        ) = None;
        // Raw L3 IPv4 point-to-point netif: no NETIF_FLAG_ETHERNET, no NETIF_FLAG_ETHARP.
        *netif_field_ptr::<u8>(netif, bindings::APP_NETIF_FLAGS_OFF) = 0;
        bindings::APP_ERR_OK as bindings::err_t
    }

    #[cfg(openmac_netif_recv_ret)]
    unsafe extern "C" fn lte_lwip_input(
        h: *mut c_void,
        buffer: *mut c_void,
        len: usize,
        l2_buff: *mut c_void,
    ) -> bindings::esp_err_t {
        lte_lwip_input_inner(h, buffer, len, l2_buff)
    }

    #[cfg(not(openmac_netif_recv_ret))]
    unsafe extern "C" fn lte_lwip_input(
        h: *mut c_void,
        buffer: *mut c_void,
        len: usize,
        l2_buff: *mut c_void,
    ) {
        let _ = lte_lwip_input_inner(h, buffer, len, l2_buff);
    }

    unsafe fn lte_lwip_input_inner(
        h: *mut c_void,
        buffer: *mut c_void,
        len: usize,
        l2_buff: *mut c_void,
    ) -> bindings::esp_err_t {
        let netif = h as *mut bindings::netif;
        if netif.is_null() {
            return bindings::APP_ESP_ERR_INVALID_ARG;
        }
        let esp_netif = *netif_field_ptr::<*mut c_void>(netif, bindings::APP_NETIF_STATE_OFF);
        let flags = *netif_field_ptr::<u8>(netif, bindings::APP_NETIF_FLAGS_OFF);
        let is_up = (flags & bindings::APP_NETIF_FLAG_UP) != 0;
        let mut rc = bindings::APP_ESP_FAIL;
        if is_up
            && !buffer.is_null()
            && (super::IPV4_MIN_HEADER_LEN..=super::LTE_NETIF_MTU_MAX).contains(&len)
        {
            let input_fn = *netif_field_ptr::<bindings::netif_input_fn>(
                netif,
                bindings::APP_NETIF_INPUT_OFF,
            );
            if let Some(input_cb) = input_fn {
                let p = bindings::pbuf_alloc(
                    bindings::APP_PBUF_RAW,
                    len as u16,
                    bindings::APP_PBUF_RAM,
                );
                if !p.is_null() {
                    if bindings::pbuf_take(p, buffer, len as u16) == bindings::APP_ERR_OK as bindings::err_t
                    {
                        if input_cb(p, netif) == bindings::APP_ERR_OK as bindings::err_t {
                            rc = bindings::APP_ESP_OK;
                        } else {
                            bindings::pbuf_free(p);
                        }
                    } else {
                        bindings::pbuf_free(p);
                    }
                } else {
                    rc = bindings::APP_ESP_ERR_NO_MEM;
                }
            }
        }
        if !l2_buff.is_null() && !esp_netif.is_null() {
            bindings::esp_netif_free_rx_buffer(esp_netif, l2_buff);
        }
        rc
    }

    unsafe fn ensure_sink() -> *mut LteNetifSink {
        S_LTE_LOCK.enter();
        let cur = *S_LTE_SINK.get();
        S_LTE_LOCK.exit();
        if !cur.is_null() {
            return cur;
        }
        let size = mem::size_of::<LteNetifSink>();
        let mut raw = heap_caps_calloc(1, size, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
        if raw.is_null() && !cfg!(openmac_target_esp32s3) {
            raw = calloc(1, size);
        }
        if raw.is_null() {
            return ptr::null_mut();
        }
        // Initialise logical state fields in place without placing a 12 KiB temporary on stack.
        let sink = raw as *mut LteNetifSink;
        (*sink).state = LteBearerState::new();
        (*sink).dl_ring.clear();
        (*sink).ul_ring.clear();

        S_LTE_LOCK.enter();
        let existing = *S_LTE_SINK.get();
        let winner = if existing.is_null() {
            *S_LTE_SINK.get() = sink;
            sink
        } else {
            existing
        };
        S_LTE_LOCK.exit();
        if winner != sink {
            crate::util::free(raw);
        }
        winner
    }

    unsafe extern "C" fn lte_driver_transmit(
        _h: *mut c_void,
        buffer: *mut c_void,
        len: usize,
    ) -> bindings::esp_err_t {
        S_LTE_LOCK.enter();
        let sink = *S_LTE_SINK.get();
        let rc = if sink.is_null() {
            bindings::APP_ESP_ERR_INVALID_STATE
        } else if buffer.is_null() || len == 0 {
            (*sink).state.ul_drops = (*sink).state.ul_drops.saturating_add(1);
            bindings::APP_ESP_ERR_INVALID_ARG
        } else {
            // `_g_esp_netif_netstack` is raw L3 IPv4 (`lte_lwip_init`/`lte_lwip_output`);
            // `queue_ul_ipv4` still enforces valid IPv4 header + MTU bounds.
            let pkt = slice::from_raw_parts(buffer as *const u8, len);
            match (*sink).queue_ul_ipv4(pkt) {
                Ok(()) => bindings::APP_ESP_OK,
                Err(LteError::InvalidState) => bindings::APP_ESP_ERR_INVALID_STATE,
                Err(LteError::InvalidArg) => bindings::APP_ESP_ERR_INVALID_ARG,
                Err(_) => bindings::APP_ESP_ERR_NO_MEM,
            }
        };
        S_LTE_LOCK.exit();
        rc
    }

    unsafe extern "C" fn lte_driver_transmit_wrap(
        h: *mut c_void,
        buffer: *mut c_void,
        len: usize,
        _netstack_buf: *mut c_void,
    ) -> bindings::esp_err_t {
        lte_driver_transmit(h, buffer, len)
    }

    unsafe extern "C" fn lte_driver_free_rx(_h: *mut c_void, buffer: *mut c_void) {
        if !buffer.is_null() {
            crate::util::free(buffer);
        }
    }

    unsafe extern "C" fn lte_driver_post_attach(
        esp_netif: *mut bindings::esp_netif_t,
        args: *mut c_void,
    ) -> bindings::esp_err_t {
        if esp_netif.is_null() || args.is_null() {
            return bindings::APP_ESP_ERR_INVALID_ARG;
        }
        let driver = args as *mut LteNetifDriver;
        (*driver).base.netif = esp_netif;
        let mut ifcfg: bindings::esp_netif_driver_ifconfig_t = mem::zeroed();
        ifcfg.handle = driver as *mut c_void;
        ifcfg.transmit = Some(lte_driver_transmit);
        ifcfg.transmit_wrap = Some(lte_driver_transmit_wrap);
        ifcfg.driver_free_rx_buffer = Some(lte_driver_free_rx);
        bindings::esp_netif_set_driver_config(esp_netif, &ifcfg)
    }

    /// Initialises the honest `lte0` `esp_netif` handle and PSRAM-backed packet rings (idempotent).
    ///
    /// Leaves the interface `down` with IP `0.0.0.0` until a real EPS bearer attaches.
    pub unsafe fn lte_netif_init() -> bindings::esp_err_t {
        let sink = ensure_sink();
        if sink.is_null() {
            return bindings::APP_ESP_ERR_NO_MEM;
        }
        S_LTE_LOCK.enter();
        let already = !(*S_LTE_NETIF.get()).is_null();
        S_LTE_LOCK.exit();
        if already {
            return bindings::APP_ESP_OK;
        }
        let existing = bindings::esp_netif_get_handle_from_ifkey(c"OPENMAC_LTE".as_ptr());
        if !existing.is_null() {
            S_LTE_LOCK.enter();
            *S_LTE_NETIF.get() = existing;
            (*sink).state.initialised = true;
            S_LTE_LOCK.exit();
            return bindings::APP_ESP_OK;
        }

        // `flags = 0` disables DHCP client, auto-up, GARP, and IPv6 autoconfig so `lte0`
        // stays honestly down / 0.0.0.0 until a real EPS bearer attaches.
        // Uses a custom raw L3 IPv4 lwIP vanilla netstack (`lte_lwip_init`/`lte_lwip_input`):
        // zero PPP overhead and zero fake Ethernet/ARP framing.
        let mut base_cfg = bindings::_g_esp_netif_inherent_sta_config;
        base_cfg.flags = 0;
        base_cfg.ip_info = ptr::null();
        base_cfg.get_ip_event = 0;
        base_cfg.lost_ip_event = 0;
        base_cfg.if_key = c"OPENMAC_LTE".as_ptr();
        base_cfg.if_desc = c"lte0".as_ptr();
        base_cfg.route_prio = 5;

        let cfg = RawEspNetifConfig {
            base: &base_cfg,
            driver: ptr::null(),
            stack: &S_LTE_NETSTACK_CFG as *const StaticLteNetstackConfig
                as *const bindings::esp_netif_netstack_config_t,
        };
        let netif = bindings::esp_netif_new(
            &cfg as *const RawEspNetifConfig as *const bindings::esp_netif_config_t,
        );
        if netif.is_null() {
            return bindings::APP_ESP_ERR_NO_MEM;
        }

        let driver = calloc(1, mem::size_of::<LteNetifDriver>()) as *mut LteNetifDriver;
        if driver.is_null() {
            esp_netif_destroy(netif);
            return bindings::APP_ESP_ERR_NO_MEM;
        }
        (*driver).base.post_attach = Some(lte_driver_post_attach);
        (*driver).started = false;

        let err = bindings::esp_netif_attach(netif, driver as *mut c_void);
        if err != bindings::APP_ESP_OK {
            crate::util::free(driver as *mut c_void);
            esp_netif_destroy(netif);
            return err;
        }

        let zero_ip: bindings::esp_netif_ip_info_t = mem::zeroed();
        let _ = bindings::esp_netif_set_ip_info(netif, &zero_ip);

        S_LTE_LOCK.enter();
        *S_LTE_NETIF.get() = netif;
        *S_LTE_DRIVER.get() = driver;
        (*sink).state.initialised = true;
        S_LTE_LOCK.exit();
        bindings::APP_ESP_OK
    }

    /// Returns whether `lte0` has been initialised.
    pub unsafe fn lte_netif_is_inited() -> bool {
        S_LTE_LOCK.enter();
        let res = !(*S_LTE_NETIF.get()).is_null();
        S_LTE_LOCK.exit();
        res
    }

    /// Returns whether a real EPS bearer is currently attached to `lte0`.
    pub unsafe fn lte_netif_has_bearer() -> bool {
        S_LTE_LOCK.enter();
        let sink = *S_LTE_SINK.get();
        let up = !sink.is_null() && (*sink).state.is_up();
        S_LTE_LOCK.exit();
        up
    }

    /// Attaches a real EPS bearer to `lte0`, updates `esp_netif` IPv4/DNS/MTU info, and starts the link.
    pub unsafe fn lte_netif_attach_bearer(bearer: BearerInfo) -> bindings::esp_err_t {
        let init_err = lte_netif_init();
        if init_err != bindings::APP_ESP_OK {
            return init_err;
        }
        S_LTE_LOCK.enter();
        let sink = *S_LTE_SINK.get();
        let netif = *S_LTE_NETIF.get();
        let drv = *S_LTE_DRIVER.get();
        let attach_res = if sink.is_null() {
            Err(LteError::BufferTooSmall)
        } else {
            (*sink).attach_bearer(bearer)
        };
        let was_started = !drv.is_null() && (*drv).started;
        S_LTE_LOCK.exit();

        if sink.is_null() {
            return bindings::APP_ESP_ERR_NO_MEM;
        }
        if attach_res.is_err() {
            return bindings::APP_ESP_ERR_INVALID_ARG;
        }
        if !netif.is_null() {
            let mut ip_info: bindings::esp_netif_ip_info_t = mem::zeroed();
            ip_info.ip.addr = u32::from_ne_bytes(bearer.ipv4);
            ip_info.gw.addr = u32::from_ne_bytes(bearer.gw);
            ip_info.netmask.addr = u32::from_ne_bytes([255, 255, 255, 0]);
            let err = bindings::esp_netif_set_ip_info(netif, &ip_info);
            if err != bindings::APP_ESP_OK {
                S_LTE_LOCK.enter();
                (*sink).detach_bearer();
                S_LTE_LOCK.exit();
                return err;
            }
            if bearer.dns1 != [0, 0, 0, 0] {
                let mut dns_info: bindings::esp_netif_dns_info_t = mem::zeroed();
                dns_info.ip.u_addr.ip4.addr = u32::from_ne_bytes(bearer.dns1);
                let _ = esp_netif_set_dns_info(
                    netif,
                    bindings::esp_netif_dns_type_t_ESP_NETIF_DNS_MAIN,
                    &mut dns_info,
                );
            }
            if !drv.is_null() && !was_started {
                bindings::esp_netif_action_start(
                    netif as *mut c_void,
                    ptr::null(),
                    0,
                    ptr::null_mut(),
                );
                bindings::esp_netif_action_connected(
                    netif as *mut c_void,
                    ptr::null(),
                    0,
                    ptr::null_mut(),
                );
                S_LTE_LOCK.enter();
                (*drv).started = true;
                S_LTE_LOCK.exit();
            }
            S_LTE_LOCK.enter();
            let lwip_netif = *S_LWIP_NETIF.get();
            S_LTE_LOCK.exit();
            if !lwip_netif.is_null() {
                *netif_field_ptr::<u16>(lwip_netif, bindings::APP_NETIF_MTU_OFF) = bearer.mtu;
            }
        }
        bindings::APP_ESP_OK
    }

    /// Validates and delivers a downlink raw IPv4 packet straight into the `lte0` lwIP
    /// raw L3 netstack when a bearer is attached and started (or buffers into `dl_ring`
    /// when queued-only / not yet started). Returns `Err` when detached or invalid.
    pub unsafe fn lte_netif_deliver_dl_ipv4(packet: &[u8]) -> LteResult<()> {
        S_LTE_LOCK.enter();
        let sink = *S_LTE_SINK.get();
        if sink.is_null() {
            S_LTE_LOCK.exit();
            return Err(LteError::InvalidState);
        }
        let netif = *S_LTE_NETIF.get();
        let drv = *S_LTE_DRIVER.get();
        let direct = !netif.is_null() && !drv.is_null() && (*drv).started;
        let res = if direct {
            (*sink).accept_dl_direct(packet)
        } else {
            (*sink).on_dl_ipv4(packet)
        };
        S_LTE_LOCK.exit();

        res?;
        if direct {
            let _ = bindings::esp_netif_receive(
                netif,
                packet.as_ptr() as *mut c_void,
                packet.len(),
                ptr::null_mut(),
            );
        }
        Ok(())
    }

    /// Drains the oldest queued downlink raw IPv4 packet into `out`.
    pub unsafe fn lte_netif_poll_dl_ipv4(out: &mut [u8]) -> LteResult<Option<usize>> {
        S_LTE_LOCK.enter();
        let sink = *S_LTE_SINK.get();
        let res = if sink.is_null() {
            Ok(None)
        } else {
            (*sink).pop_dl_ipv4(out)
        };
        S_LTE_LOCK.exit();
        res
    }

    /// Polls an uplink IPv4 packet queued by `lte_driver_transmit` (`Ok(None)` when detached/empty).
    pub unsafe fn lte_netif_poll_ul_ipv4(out: &mut [u8]) -> LteResult<Option<usize>> {
        S_LTE_LOCK.enter();
        let sink = *S_LTE_SINK.get();
        let res = if sink.is_null() {
            Ok(None)
        } else {
            (*sink).poll_ul_ipv4(out)
        };
        S_LTE_LOCK.exit();
        res
    }

    /// Detaches any active bearer, flushes both rings, and resets `lte0` to `down` / `0.0.0.0`.
    pub unsafe fn lte_netif_detach_bearer() {
        S_LTE_LOCK.enter();
        let sink = *S_LTE_SINK.get();
        if !sink.is_null() {
            (*sink).detach_bearer();
        }
        let netif = *S_LTE_NETIF.get();
        let drv = *S_LTE_DRIVER.get();
        let was_started = !drv.is_null() && (*drv).started;
        S_LTE_LOCK.exit();

        if !netif.is_null() {
            let zero_ip: bindings::esp_netif_ip_info_t = mem::zeroed();
            let _ = bindings::esp_netif_set_ip_info(netif, &zero_ip);
            if !drv.is_null() && was_started {
                bindings::esp_netif_action_disconnected(
                    netif as *mut c_void,
                    ptr::null(),
                    0,
                    ptr::null_mut(),
                );
                bindings::esp_netif_action_stop(
                    netif as *mut c_void,
                    ptr::null(),
                    0,
                    ptr::null_mut(),
                );
                S_LTE_LOCK.enter();
                (*drv).started = false;
                *S_LWIP_NETIF.get() = ptr::null_mut();
                S_LTE_LOCK.exit();
            }
        }
    }

    /// Prints honest `lte0` link, bearer, IP, queue depth, and drop-counter status.
    pub unsafe fn lte_netif_print_status() {
        S_LTE_LOCK.enter();
        let netif = *S_LTE_NETIF.get();
        let sink = *S_LTE_SINK.get();
        let snap = if netif.is_null() || sink.is_null() {
            None
        } else {
            let sink_ref = &*sink;
            Some((sink_ref.state, sink_ref.dl_queued(), sink_ref.ul_queued()))
        };
        S_LTE_LOCK.exit();

        let Some((state, dl_q, ul_q)) = snap else {
            printf(
                c"lte netif: if=lte0 inited=0 state=down bearer=none ip=0.0.0.0 gw=0.0.0.0 (no bearer attached; rx-only)\n"
                    .as_ptr(),
            );
            return;
        };
        let mut ip: bindings::esp_netif_ip_info_t = mem::zeroed();
        let _ = bindings::esp_netif_get_ip_info(netif, &mut ip);
        let (i0, i1, i2, i3) = ip4_octets(ip.ip.addr);
        let (g0, g1, g2, g3) = ip4_octets(ip.gw.addr);
        let up = bindings::esp_netif_is_netif_up(netif) && state.is_up();
        let bearer_id: c_int = match state.bearer {
            Some(BearerInfo { eps_bearer_id, .. }) => eps_bearer_id as c_int,
            None => -1,
        };
        printf(
            c"lte netif: if=lte0 key=OPENMAC_LTE stack=raw_l3_ipv4 inited=1 state=%s bearer=%d mtu=%u ip=%u.%u.%u.%u gw=%u.%u.%u.%u dl=%lu ul=%lu dl_q=%lu ul_q=%lu dl_drop=%lu ul_drop=%lu\n"
                .as_ptr(),
            if up { c"up".as_ptr() } else { c"down".as_ptr() },
            bearer_id,
            state.mtu() as c_uint,
            i0, i1, i2, i3,
            g0, g1, g2, g3,
            state.dl_packets as c_ulong,
            state.ul_packets as c_ulong,
            dl_q as c_ulong,
            ul_q as c_ulong,
            state.dl_drops as c_ulong,
            state.ul_drops as c_ulong,
        );
    }

    #[inline(never)]
    pub unsafe fn cli_handle_lte_netif(argc: usize, argv: &[*mut c_char; 8]) {
        if argc < 3 || strcmp(argv[2], c"status".as_ptr()) == 0 {
            lte_netif_print_status();
        } else if strcmp(argv[2], c"init".as_ptr()) == 0 {
            let err = lte_netif_init();
            if err == bindings::APP_ESP_OK {
                lte_netif_print_status();
            } else {
                printf(
                    c"lte netif init err: %s (0x%x)\n".as_ptr(),
                    bindings::esp_err_to_name(err),
                    err as c_uint,
                );
            }
        } else {
            printf(c"usage: lte netif status | init\n".as_ptr());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_ipv4_pkt(total_len: usize, seed: u8) -> Vec<u8> {
        assert!(total_len >= IPV4_MIN_HEADER_LEN);
        let mut pkt = vec![0u8; total_len];
        pkt[0] = 0x45; // IPv4, IHL = 5 (20 bytes)
        let len_be = (total_len as u16).to_be_bytes();
        pkt[2] = len_be[0];
        pkt[3] = len_be[1];
        pkt[8] = 64; // TTL
        pkt[9] = 17; // UDP
        pkt[12..16].copy_from_slice(&[10, 45, 0, 2]);
        pkt[16..20].copy_from_slice(&[10, 45, 0, 1]);
        for (i, b) in pkt[20..].iter_mut().enumerate() {
            *b = seed.wrapping_add(i as u8);
        }
        pkt
    }

    fn test_bearer(mtu: u16) -> BearerInfo {
        BearerInfo {
            ipv4: [10, 45, 0, 2],
            dns1: [10, 45, 0, 1],
            gw: [10, 45, 0, 1],
            mtu,
            eps_bearer_id: 5,
        }
    }

    #[test]
    fn detached_lte_netif_reports_down_and_zero_ip() {
        let mut sink = LteNetifSink::new();
        assert!(!sink.state.is_up());
        assert_eq!(sink.state.ipv4(), [0, 0, 0, 0]);
        assert_eq!(sink.state.gw(), [0, 0, 0, 0]);
        assert_eq!(sink.state.mtu(), 0);
        let pkt = make_ipv4_pkt(40, 1);
        assert_eq!(sink.on_dl_ipv4(&pkt), Err(LteError::InvalidState));
        assert_eq!(sink.queue_ul_ipv4(&pkt), Err(LteError::InvalidState));
        assert_eq!(sink.state.dl_drops, 1);
        assert_eq!(sink.state.ul_drops, 1);
        let mut buf = [0u8; 64];
        assert_eq!(sink.poll_ul_ipv4(&mut buf), Ok(None));
        assert_eq!(sink.pop_dl_ipv4(&mut buf), Ok(None));
    }

    #[test]
    fn attach_detach_lifecycle_and_stale_flush() {
        let mut sink = LteNetifSink::new();
        // Reject invalid bearer MTUs without attaching.
        assert_eq!(sink.attach_bearer(test_bearer(0)), Err(LteError::InvalidArg));
        assert_eq!(sink.attach_bearer(test_bearer(19)), Err(LteError::InvalidArg));
        assert_eq!(sink.attach_bearer(test_bearer(1501)), Err(LteError::InvalidArg));
        assert!(!sink.state.is_up());

        sink.attach_bearer(test_bearer(1400)).unwrap();
        assert!(sink.state.is_up());
        assert_eq!(sink.state.ipv4(), [10, 45, 0, 2]);
        assert_eq!(sink.state.gw(), [10, 45, 0, 1]);
        assert_eq!(sink.state.mtu(), 1400);

        let pkt = make_ipv4_pkt(48, 0xA0);
        sink.on_dl_ipv4(&pkt).unwrap();
        sink.queue_ul_ipv4(&pkt).unwrap();
        assert_eq!(sink.dl_queued(), 1);
        assert_eq!(sink.ul_queued(), 1);

        // Detach resets link state and flushes both rings.
        sink.detach_bearer();
        assert!(!sink.state.is_up());
        assert_eq!(sink.state.ipv4(), [0, 0, 0, 0]);
        assert_eq!(sink.state.gw(), [0, 0, 0, 0]);
        assert_eq!(sink.dl_queued(), 0);
        assert_eq!(sink.ul_queued(), 0);
        assert_eq!(sink.on_dl_ipv4(&pkt), Err(LteError::InvalidState));
        assert_eq!(sink.queue_ul_ipv4(&pkt), Err(LteError::InvalidState));

        let mut buf = [0u8; LTE_NETIF_MTU_MAX];
        assert_eq!(sink.poll_ul_ipv4(&mut buf), Ok(None));
        assert_eq!(sink.pop_dl_ipv4(&mut buf), Ok(None));
    }

    #[test]
    fn ipv4_header_validation_and_mtu_rejection() {
        let mut sink = LteNetifSink::new();
        sink.attach_bearer(test_bearer(1400)).unwrap();

        // Short packet (< 20 B).
        assert_eq!(sink.on_dl_ipv4(&[0x45; 19]), Err(LteError::InvalidArg));

        // Non-IPv4 version (IPv6 = 6).
        let mut ipv6 = make_ipv4_pkt(40, 0);
        ipv6[0] = 0x60;
        assert_eq!(sink.on_dl_ipv4(&ipv6), Err(LteError::InvalidArg));
        assert_eq!(sink.queue_ul_ipv4(&ipv6), Err(LteError::InvalidArg));

        // Bad IHL (< 5 words = 20 B) and IHL > total_len.
        let mut bad_ihl = make_ipv4_pkt(20, 0);
        bad_ihl[0] = 0x44;
        assert_eq!(sink.on_dl_ipv4(&bad_ihl), Err(LteError::InvalidArg));
        let mut huge_ihl = make_ipv4_pkt(20, 0);
        huge_ihl[0] = 0x46; // 24-byte header inside 20-byte packet
        assert_eq!(sink.on_dl_ipv4(&huge_ihl), Err(LteError::InvalidArg));

        // total_len mismatch (truncated / trailing garbage).
        let mut trunc = make_ipv4_pkt(40, 0);
        let big = 60u16.to_be_bytes();
        trunc[2] = big[0];
        trunc[3] = big[1];
        assert_eq!(sink.on_dl_ipv4(&trunc), Err(LteError::InvalidArg));

        let mut trailing = make_ipv4_pkt(40, 0);
        trailing.push(0xFF);
        assert_eq!(sink.on_dl_ipv4(&trailing), Err(LteError::InvalidArg));

        // Exceeds bearer MTU (1400) and absolute max MTU (1500).
        let over_bearer = make_ipv4_pkt(1401, 1);
        assert_eq!(sink.on_dl_ipv4(&over_bearer), Err(LteError::InvalidArg));
        assert_eq!(sink.queue_ul_ipv4(&over_bearer), Err(LteError::InvalidArg));
        let over_max = make_ipv4_pkt(1501, 2);
        assert_eq!(sink.on_dl_ipv4(&over_max), Err(LteError::InvalidArg));

        // Exact bearer MTU succeeds.
        let at_mtu = make_ipv4_pkt(1400, 3);
        assert_eq!(sink.on_dl_ipv4(&at_mtu), Ok(()));
        assert_eq!(sink.state.dl_packets, 1);
        assert_eq!(sink.state.dl_drops, 8);
        assert_eq!(sink.state.ul_drops, 2);
    }

    #[test]
    fn ring_backpressure_and_dl_ul_fifo_roundtrip() {
        let mut sink = LteNetifSink::new();
        sink.attach_bearer(test_bearer(LTE_NETIF_MTU_MAX as u16)).unwrap();

        let mut pkts = Vec::new();
        for i in 0..LTE_NETIF_RING_CAP {
            let p = make_ipv4_pkt(28 + i * 10, (i as u8) * 17);
            sink.on_dl_ipv4(&p).unwrap();
            sink.queue_ul_ipv4(&p).unwrap();
            pkts.push(p);
        }
        assert_eq!(sink.dl_queued(), LTE_NETIF_RING_CAP);
        assert_eq!(sink.ul_queued(), LTE_NETIF_RING_CAP);

        // Fifth packet triggers back-pressure without corrupting queued entries.
        let overflow = make_ipv4_pkt(1500, 0xEE);
        assert_eq!(sink.on_dl_ipv4(&overflow), Err(LteError::BufferTooSmall));
        assert_eq!(sink.queue_ul_ipv4(&overflow), Err(LteError::BufferTooSmall));
        assert_eq!(sink.state.dl_drops, 1);
        assert_eq!(sink.state.ul_drops, 1);

        // Undersized poll buffer returns BufferTooSmall without dropping the head packet.
        let mut tiny = [0u8; 20];
        assert_eq!(sink.pop_dl_ipv4(&mut tiny), Err(LteError::BufferTooSmall));
        assert_eq!(sink.poll_ul_ipv4(&mut tiny), Err(LteError::BufferTooSmall));
        assert_eq!(sink.dl_queued(), LTE_NETIF_RING_CAP);
        assert_eq!(sink.ul_queued(), LTE_NETIF_RING_CAP);

        // Full FIFO round-trip matches byte-for-byte in both directions.
        let mut buf = [0u8; LTE_NETIF_MTU_MAX];
        for expected in &pkts {
            let dn = sink.pop_dl_ipv4(&mut buf).unwrap().expect("dl pkt");
            assert_eq!(&buf[..dn], expected.as_slice());
            let un = sink.poll_ul_ipv4(&mut buf).unwrap().expect("ul pkt");
            assert_eq!(&buf[..un], expected.as_slice());
        }
        assert_eq!(sink.pop_dl_ipv4(&mut buf), Ok(None));
        assert_eq!(sink.poll_ul_ipv4(&mut buf), Ok(None));
        assert_eq!(sink.state.dl_packets, LTE_NETIF_RING_CAP as u32);
        assert_eq!(sink.state.ul_packets, LTE_NETIF_RING_CAP as u32);

        // Ring wrap-around accepts fresh packets cleanly after draining.
        sink.on_dl_ipv4(&overflow).unwrap();
        let wn = sink.pop_dl_ipv4(&mut buf).unwrap().expect("wrapped dl");
        assert_eq!(&buf[..wn], overflow.as_slice());
    }

    #[test]
    fn direct_dl_delivery_does_not_leak_dl_ring() {
        let mut sink = LteNetifSink::new();
        let pkt = make_ipv4_pkt(64, 0x33);

        // Detached direct delivery must fail and bump dl_drops.
        assert_eq!(sink.accept_dl_direct(&pkt), Err(LteError::InvalidState));
        assert_eq!(sink.state.dl_drops, 1);

        sink.attach_bearer(test_bearer(1400)).unwrap();

        // Oversized packet must fail without incrementing dl_packets.
        let oversized = make_ipv4_pkt(1401, 0x11);
        assert_eq!(sink.accept_dl_direct(&oversized), Err(LteError::InvalidArg));
        assert_eq!(sink.state.dl_packets, 0);
        assert_eq!(sink.state.dl_drops, 2);

        // Delivering well past LTE_NETIF_RING_CAP directly must never wedge dl_ring.
        for i in 0..(LTE_NETIF_RING_CAP * 5) {
            let p = make_ipv4_pkt(40 + (i % 16), i as u8);
            sink.accept_dl_direct(&p).unwrap();
        }
        assert_eq!(sink.state.dl_packets, (LTE_NETIF_RING_CAP * 5) as u32);
        assert_eq!(sink.dl_queued(), 0);
    }
}
