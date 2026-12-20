//! Honest `lte0` `esp_netif` driver bridge for `openmac-app`.
//!
//! Creates and inspects an `esp_netif` instance (`if_key = "OPENMAC_LTE"`,
//! `if_desc = "lte0"`) without auto-starting DHCP, without asserting link-up,
//! and without fabricating IP addresses. Reports `down` and `0.0.0.0` until a
//! real EPS bearer attaches.

use openmac_lte::stack::traits::{BearerInfo, IpSink};
use openmac_lte::{LteError, LteResult};

/// Maximum IPv4 packet queued in the `lte0` bridge before back-pressure.
pub const LTE_NETIF_MTU_MAX: usize = 1500;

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

    /// Clears bearer state so `lte0` immediately reports `down` / `0.0.0.0`.
    pub fn detach(&mut self) {
        self.bearer = None;
    }
}

/// Narrow `IpSink` hook used by `openmac_lte::stack::ue::LteUe`.
///
/// Rejects packets honestly with [`LteError::InvalidState`] when no bearer is
/// attached, and returns [`LteError::Unsupported`] on raw-IP delivery when the
/// underlying `esp_netif` uses an Ethernet-framed Wi-Fi netstack (no L3 TUN
/// netstack is wired on ESP32-S3 yet).
pub struct LteNetifSink {
    pub state: LteBearerState,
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
        }
    }
}

impl IpSink for LteNetifSink {
    fn on_dl_ipv4(&mut self, packet: &[u8]) -> LteResult<()> {
        if self.state.bearer.is_none() || packet.is_empty() {
            self.state.dl_drops = self.state.dl_drops.saturating_add(1);
            return Err(LteError::InvalidState);
        }
        // Raw L3 IPv4 injection requires a real TUN/point-to-point netstack;
        // do not silently drop or forge delivery.
        self.state.dl_drops = self.state.dl_drops.saturating_add(1);
        Err(LteError::Unsupported)
    }

    fn poll_ul_ipv4(&mut self, _out: &mut [u8]) -> LteResult<Option<usize>> {
        if self.state.bearer.is_none() {
            return Ok(None);
        }
        Ok(None)
    }
}

#[cfg(openmac_has_app_bindings)]
pub mod device {
    use super::LteNetifSink;
    use crate::bindings;
    use crate::util::{calloc, ip4_octets, printf, strcmp, SyncCell};
    use core::ffi::{c_char, c_int, c_uint, c_ulong, c_void};
    use core::mem;
    use core::ptr;
    use openmac_lte::stack::traits::{BearerInfo, IpSink};
    use openmac_lte::LteResult;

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

    static S_LTE_NETIF: SyncCell<*mut bindings::esp_netif_t> = SyncCell::new(ptr::null_mut());
    static S_LTE_DRIVER: SyncCell<*mut LteNetifDriver> = SyncCell::new(ptr::null_mut());
    static S_LTE_SINK: SyncCell<LteNetifSink> = SyncCell::new(LteNetifSink::new());

    unsafe extern "C" fn lte_driver_transmit(
        _h: *mut c_void,
        _buffer: *mut c_void,
        _len: usize,
    ) -> bindings::esp_err_t {
        let sink = &mut *S_LTE_SINK.get();
        sink.state.ul_drops = sink.state.ul_drops.saturating_add(1);
        bindings::APP_ESP_ERR_INVALID_STATE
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
        let driver = args as *mut LteNetifDriver;
        (*driver).base.netif = esp_netif;
        let mut ifcfg: bindings::esp_netif_driver_ifconfig_t = mem::zeroed();
        ifcfg.handle = driver as *mut c_void;
        ifcfg.transmit = Some(lte_driver_transmit);
        ifcfg.transmit_wrap = Some(lte_driver_transmit_wrap);
        ifcfg.driver_free_rx_buffer = Some(lte_driver_free_rx);
        bindings::esp_netif_set_driver_config(esp_netif, &ifcfg)
    }

    /// Initialises the honest `lte0` `esp_netif` handle (idempotent).
    ///
    /// Leaves the interface `down` with IP `0.0.0.0` until a real EPS bearer attaches.
    pub unsafe fn lte_netif_init() -> bindings::esp_err_t {
        if !(*S_LTE_NETIF.get()).is_null() {
            return bindings::APP_ESP_OK;
        }
        let existing = bindings::esp_netif_get_handle_from_ifkey(c"OPENMAC_LTE".as_ptr());
        if !existing.is_null() {
            *S_LTE_NETIF.get() = existing;
            (*S_LTE_SINK.get()).state.initialised = true;
            return bindings::APP_ESP_OK;
        }

        // flags = 0 disables DHCP client, auto-up, GARP, and IPv6 autoconfig so `lte0`
        // stays honestly down / 0.0.0.0 until a real EPS bearer attaches.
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
            stack: bindings::_g_esp_netif_netstack_default_wifi_sta,
        };
        let netif = bindings::esp_netif_new(
            &cfg as *const RawEspNetifConfig as *const bindings::esp_netif_config_t,
        );
        if netif.is_null() {
            return bindings::APP_ESP_ERR_NO_MEM;
        }

        let driver = calloc(1, mem::size_of::<LteNetifDriver>()) as *mut LteNetifDriver;
        if driver.is_null() {
            return bindings::APP_ESP_ERR_NO_MEM;
        }
        (*driver).base.post_attach = Some(lte_driver_post_attach);
        (*driver).started = false;

        let err = bindings::esp_netif_attach(netif, driver as *mut c_void);
        if err != bindings::APP_ESP_OK {
            crate::util::free(driver as *mut c_void);
            return err;
        }

        let zero_ip: bindings::esp_netif_ip_info_t = mem::zeroed();
        let _ = bindings::esp_netif_set_ip_info(netif, &zero_ip);

        *S_LTE_NETIF.get() = netif;
        *S_LTE_DRIVER.get() = driver;
        (*S_LTE_SINK.get()).state.initialised = true;
        bindings::APP_ESP_OK
    }

    /// Returns whether `lte0` has been initialised.
    pub unsafe fn lte_netif_is_inited() -> bool {
        !(*S_LTE_NETIF.get()).is_null()
    }

    /// Returns whether a real EPS bearer is currently attached to `lte0`.
    pub unsafe fn lte_netif_has_bearer() -> bool {
        (*S_LTE_SINK.get()).state.is_up()
    }

    /// Passes a downlink IPv4 packet through the `IpSink` hook (returns `Err` when detached).
    pub unsafe fn lte_netif_deliver_dl_ipv4(packet: &[u8]) -> LteResult<()> {
        (*S_LTE_SINK.get()).on_dl_ipv4(packet)
    }

    /// Polls an uplink IPv4 packet from the `IpSink` hook (`Ok(None)` when detached/empty).
    pub unsafe fn lte_netif_poll_ul_ipv4(out: &mut [u8]) -> LteResult<Option<usize>> {
        (*S_LTE_SINK.get()).poll_ul_ipv4(out)
    }

    /// Detaches any active bearer state and resets `lte0` to `down` / `0.0.0.0`.
    pub unsafe fn lte_netif_detach_bearer() {
        let sink = &mut *S_LTE_SINK.get();
        sink.state.detach();
        let netif = *S_LTE_NETIF.get();
        if !netif.is_null() {
            let zero_ip: bindings::esp_netif_ip_info_t = mem::zeroed();
            let _ = bindings::esp_netif_set_ip_info(netif, &zero_ip);
            let drv = *S_LTE_DRIVER.get();
            if !drv.is_null() && (*drv).started {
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
                (*drv).started = false;
            }
        }
    }

    /// Prints honest `lte0` link, bearer, IP, and drop-counter status.
    pub unsafe fn lte_netif_print_status() {
        let netif = *S_LTE_NETIF.get();
        let sink = &*S_LTE_SINK.get();
        if netif.is_null() {
            printf(
                c"lte netif: if=lte0 inited=0 state=down bearer=none ip=0.0.0.0 gw=0.0.0.0 (no bearer attached; rx-only)\n"
                    .as_ptr(),
            );
            return;
        }
        let mut ip: bindings::esp_netif_ip_info_t = mem::zeroed();
        let _ = bindings::esp_netif_get_ip_info(netif, &mut ip);
        let (i0, i1, i2, i3) = ip4_octets(ip.ip.addr);
        let (g0, g1, g2, g3) = ip4_octets(ip.gw.addr);
        let up = bindings::esp_netif_is_netif_up(netif) && sink.state.is_up();
        let bearer_id: c_int = match sink.state.bearer {
            Some(BearerInfo { eps_bearer_id, .. }) => eps_bearer_id as c_int,
            None => -1,
        };
        printf(
            c"lte netif: if=lte0 key=OPENMAC_LTE inited=1 state=%s bearer=%d ip=%u.%u.%u.%u gw=%u.%u.%u.%u dl=%lu ul=%lu dl_drop=%lu ul_drop=%lu (rx-only; waits for real bearer)\n"
                .as_ptr(),
            if up { c"up".as_ptr() } else { c"down".as_ptr() },
            bearer_id,
            i0, i1, i2, i3,
            g0, g1, g2, g3,
            sink.state.dl_packets as c_ulong,
            sink.state.ul_packets as c_ulong,
            sink.state.dl_drops as c_ulong,
            sink.state.ul_drops as c_ulong,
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

    #[test]
    fn detached_lte_netif_reports_down_and_zero_ip() {
        let mut sink = LteNetifSink::new();
        assert!(!sink.state.is_up());
        assert_eq!(sink.state.ipv4(), [0, 0, 0, 0]);
        assert_eq!(sink.state.gw(), [0, 0, 0, 0]);
        assert_eq!(sink.on_dl_ipv4(&[0x45, 0x00]), Err(LteError::InvalidState));
        assert_eq!(sink.state.dl_drops, 1);
        let mut buf = [0u8; 64];
        assert_eq!(sink.poll_ul_ipv4(&mut buf), Ok(None));
    }
}
